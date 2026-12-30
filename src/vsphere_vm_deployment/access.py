"""`vmdeploy access setup / remove`: a dedicated least-privilege deploy account, prepared by an administrator.

An administrator signs in once. The tool shows exactly what it will create and changes nothing until the
administrator confirms. It then creates:

* a role (default `vmdeploy-deployer`) holding exactly the deploy privileges listed in data/privileges.yaml;
* on vCenter, a companion read-only role (`<role>-read`) granted at the top of the inventory, so the account
  can discover datacenters, hosts, datastores and networks (granting the built-in Read-only role instead
  would make it impossible to tell our permission apart from one an administrator created);
* permissions for the deploy account: the deploy role on the chosen VM folder (propagating, so the account
  can manage the VMs it creates there), on the chosen cluster or standalone host (NOT propagating:
  VMs inherit permissions from their cluster/host and resource pool too, so a propagating grant there would
  hand the account every existing VM on it; vCenter applies a cluster's or host's permissions to its root
  resource pool, which itself cannot hold permissions), and on each chosen datastore and network;
* optionally a new, empty VM folder for the account, labelled with the custom attribute `vmdeploy`
  ("Created by vmdeploy access setup for <user>") so anyone can see where it came from in the vSphere Client,
  and so `remove` can name it;
* on a standalone ESXi host only, the local user itself, with a generated password. vCenter Single Sign-On
  users cannot be created through the public vSphere API, so on vCenter an existing SSO or Active
  Directory user is used.

`remove` takes away the access `setup` gave (permissions and roles) and never touches what an administrator set up by hand.
The role names lead to it, but a name, an account or a set of privileges proves nothing (anyone may have made such a role):
`setup_roles` says which roles are shown to be setup's, by their ID. No other role is ever deleted here, no existing role's
privileges are ever changed, and there is no option to do so anyway: an administrator does that in the vSphere Client.
The folder, the custom attribute and the local user stay, because vSphere does not tell whether something hidden from the
administrator's account uses them (UNSEEN); they are named with what a person can do. A setup that fails or is interrupted takes
the access away again under the same rules, and says what is left.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import string
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace

from pyVmomi import vim, vmodl
from pyVmomi.VmomiSupport import GetVmodlType

from . import localstate
from .connection import Connection
from .errors import ConfigError, DeploymentError, UserAborted, VmDeployError
from .logsetup import FILE_ONLY
from .privileges import known_privilege_ids, reads_whole_inventory, required_privileges
from .tasks import fault_message, wait_task
from .trust import endpoint_key
from .ui import warn

log = logging.getLogger(__name__)

DEFAULT_ROLE = "vmdeploy-deployer"
READ_SUFFIX = "-read"
IMAGES_SUFFIX = "-images"
# Image datastores: find ISOs/OVAs and copy them server-side. FileManagement is what CopyDatastoreFile needs on
# the source; it also allows deleting files there, which the plan says.
IMAGE_PRIVILEGES = ["Datastore.Browse", "Datastore.FileManagement"]
# Every other datastore: see (list and read) image files only, so the image picker shows everything in vCenter.
BROWSE_SUFFIX = "-browse"
BROWSE_PRIVILEGES = ["Datastore.Browse"]
DEPLOY_GROUPS = ("folder", "resource_pool", "datastore", "network", "virtual_machine", "compatibility_upgrade",
                 "vtpm")
LOCAL_USER_MARKER = "Created by vmdeploy access setup"
FOLDER_MARKER_FIELD = "vmdeploy"  # custom attribute on folders created by setup
_FOLDER_NAME_BAD = re.compile(r"[/\\%]")
_IMPLICIT = {"System.Anonymous", "System.View", "System.Read"}  # every role has these; the API adds them itself
_ESXI_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,30}$")
_ROLE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


# ------------------------------------------------------------------------------------------ plan
@dataclass
class Grant:
    entity: object
    label: str  # human-readable, e.g. "VM folder /Servers"
    role: str  # role name
    propagate: bool


@dataclass
class AccessPlan:
    role_name: str
    privileges: list[str]
    principal: str  # vCenter: DOMAIN\user; ESXi: local user name
    grants: list[Grant]
    create_local_user: bool = False
    password: str | None = field(default=None, repr=False)
    new_folder: tuple[object, str] | None = None  # (parent folder, name): created by apply()

    @property
    def read_role_name(self) -> str:
        return self.role_name + READ_SUFFIX

    @property
    def images_role_name(self) -> str:
        return self.role_name + IMAGES_SUFFIX

    @property
    def browse_role_name(self) -> str:
        return self.role_name + BROWSE_SUFFIX


def deploy_privileges(known: set[str] | None) -> list[str]:
    """Every privilege a deployment needs, minus the implicit System.* ones and any ID the server lacks."""
    groups = required_privileges()
    ids = {p for g in DEPLOY_GROUPS for p in groups.get(g, [])} - _IMPLICIT
    if known:
        ids &= known
    return sorted(ids)


def validate_role_name(name: str) -> str:
    if not _ROLE_RE.fullmatch(name):
        raise ConfigError(f"Invalid role name '{name}'.", hint="Use letters, digits, '.', '_' or '-' (max 64).")
    return name


def normalize_principal(user: str) -> str:
    """vCenter permissions name users as DOMAIN\\user. Accept that or user@domain (UPN)."""
    user = user.strip()
    if "\\" in user:
        domain, name = user.split("\\", 1)
    elif "@" in user:
        name, domain = user.rsplit("@", 1)
    else:
        raise ConfigError(f"'{user}' has no domain.",
                          hint="Give the user as user@domain (e.g. svc-deploy@vsphere.local) or DOMAIN\\user.")
    if not domain or not name:
        raise ConfigError(f"'{user}' is not a valid user name.")
    return f"{domain.upper()}\\{name}"


def validate_esxi_user(name: str) -> str:
    if not _ESXI_USER_RE.fullmatch(name):
        raise ConfigError(f"Invalid ESXi user name '{name}'.",
                          hint="Use lower-case letters, digits, '_', '.' or '-', starting with a letter (max 31).")
    if name == "root":
        raise ConfigError("Refusing to use 'root' as the deploy account.")
    return name


def generate_password(length: int = 24) -> str:
    """Meets ESXi's default password policy (all four character classes). No quotes, backslashes or '$',
    so the password is safe to paste into any shell."""
    symbols = "!#%+-=@_~"
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
                and any(c in symbols for c in pw)):
            return pw


def suggest_folder_name(principal: str, taken: set[str]) -> str:
    """'vmdeploy-test-deployer@vsphere.local' -> 'vmdeploy-test-deployer'; 'jdoe@corp' -> 'vmdeploy-jdoe'."""
    user = principal.split("\\")[-1].split("@")[0].strip() or "deployer"
    base = user if user.lower().startswith("vmdeploy") else f"vmdeploy-{user}"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    return name


def split_folder_path(value: str) -> tuple[str, str]:
    """'Lab/Apps/vmdeploy-x' or '/Lab/Apps/vmdeploy-x' -> ('/Lab/Apps', 'vmdeploy-x'); 'x' -> ('/', 'x')."""
    parts = [p for p in value.strip().strip("/").split("/") if p]
    if not parts:
        return "/", ""
    return ("/" + "/".join(parts[:-1])) if len(parts) > 1 else "/", parts[-1]


def child_names(folder_paths, parent: str) -> set[str]:
    """Names of the folders directly inside `parent` ('/' = the datacenter's top VM folder)."""
    prefix = "" if parent == "/" else parent
    return {p[len(prefix) + 1:] for p in folder_paths
            if p != "/" and p.startswith(prefix + "/") and "/" not in p[len(prefix) + 1:]}


def folder_name_error(name: str, taken: set[str]) -> str | None:
    if not name.strip():
        return "A folder name is required"
    if len(name) > 80:
        return "Folder names can be at most 80 characters"
    if _FOLDER_NAME_BAD.search(name):
        return "Folder names may not contain / \\ or %"
    if name in taken:
        return f"A folder named '{name}' already exists here"
    return None


def build_vcenter_plan(conn: Connection, *, principal: str, role_name: str, folder: tuple[str, object],
                       compute: tuple[str, object] | list[tuple[str, object]],
                       datastores: list[tuple[str, object]],
                       networks: list[tuple[str, object]], new_folder: tuple[object, str] | None = None,
                       image_datastores: list[tuple[str, object]] | None = None,
                       browse_datastores: list[tuple[str, object]] | None = None) -> AccessPlan:
    """folder/compute/datastores/networks are (label, managed object) pairs chosen by the administrator.
    `compute` is the cluster, or the standalone host's ComputeResource (never its root resource pool: vCenter
    rejects permissions on that sub-entity with "Operation not allowed on sub-entity: Resources"), or a list of
    them: a batch deploys to several hosts or clusters.
    With `new_folder` (parent, name) the folder is created by apply(); its grant has no entity until then."""
    role_name = validate_role_name(role_name)
    read_role = role_name + READ_SUFFIX
    grants = [Grant(conn.content.rootFolder, "Top of the inventory (read-only, to discover it)", read_role, True),
              Grant(None, f"New VM folder {folder[0]} (created by vmdeploy)", role_name, True) if new_folder
              else Grant(folder[1], f"VM folder {folder[0]}", role_name, True)]
    grants += [Grant(obj, f"{label} (placement only)", role_name, False)
               for label, obj in ([compute] if isinstance(compute, tuple) else compute)]
    from .inventory import display  # vCenter's %2f etc. shown as typed

    grants += [Grant(obj, f"Datastore {display(name)}", role_name, False) for name, obj in datastores]
    grants += [Grant(obj, f"Network {display(name)}", role_name, False) for name, obj in networks]
    deploy_ds = {name for name, _ in datastores}  # these already allow browsing and copying
    grants += [Grant(obj, f"Image datastore {display(name)} (find and copy ISO/OVA files)", role_name + IMAGES_SUFFIX,
                     False)
               for name, obj in image_datastores or [] if name not in deploy_ds]
    covered = deploy_ds | {name for name, _ in image_datastores or []}
    grants += [Grant(obj, f"Datastore {display(name)} (see image files)", role_name + BROWSE_SUFFIX, False)
               for name, obj in browse_datastores or [] if name not in covered]
    return AccessPlan(role_name, deploy_privileges(known_privilege_ids(conn)), normalize_principal(principal), grants,
                      new_folder=new_folder)


def build_esxi_plan(conn: Connection, *, username: str, role_name: str) -> AccessPlan:
    """A standalone ESXi host has a single host, so the role is granted on the whole host."""
    role_name = validate_role_name(role_name)
    return AccessPlan(role_name, deploy_privileges(known_privilege_ids(conn)), validate_esxi_user(username),
                      [Grant(conn.content.rootFolder, "This ESXi host (all datastores and networks)", role_name, True)],
                      create_local_user=True, password=generate_password())


# ------------------------------------------------------------------------------------------ checks
def _roles_by_name(am) -> dict[str, object]:
    return {r.name: r for r in am.roleList or []}


def _extra(role) -> set[str]:
    """A role's privileges, without those every role has."""
    return set(role.privilege or []) - _IMPLICIT


@dataclass
class SetupRoles:
    """The roles on the server with the names a setup uses (`role_name` and its companions)."""
    ids: dict[str, int]
    ours: set[str]  # names of those shown to be setup's
    permissions: dict[str, list]  # role name -> every permission that uses the role
    accounts: set[str]  # accounts (lower case) setup is known to have given this access to
    doubts: dict[str, str] = field(default_factory=dict)  # name -> why that role is not taken for setup's
    grants: list[dict] = field(default_factory=list)  # the permissions setup is known to have set (as in load_grants)

    def for_its_account(self, perm) -> bool:
        """Is it a permission of an account that setup prepared? It only ever prepares a user, never a group."""
        return not perm.group and any(_same_account(perm.principal, a) for a in self.accounts)

    def recorded(self, perm) -> bool:
        """Is it on record that setup set this very permission? The account and the role do not say so: an administrator may
        have given the same account the same role on another object, or changed what setup set. The object, the role's ID
        and whether it applies to objects inside must be the recorded ones (an object holds one permission per account)."""
        return not perm.group and any(
            (g["entity"], g["role_id"], g["propagate"]) == (_id(perm.entity), perm.roleId, bool(perm.propagate))
            and _same_account(g["principal"], perm.principal) for g in self.grants)

    def set_up(self, perm) -> bool:
        """Did setup set this permission: on record, for an account the server bears out as setup's?"""
        return self.for_its_account(perm) and self.recorded(perm)


def _id(entity) -> str | None:
    return getattr(entity, "_moId", None)


def _grant(server: str, principal: str, entity, role_id: int, propagate: bool) -> dict:
    return {"server": server, "principal": principal, "kind": type(entity).__name__, "entity": _id(entity),
            "role_id": role_id, "propagate": propagate}


def _same_account(a: str, b: str) -> bool:
    """DOMAIN\\user in either form: vCenter may name an Active Directory domain CORP where setup was given
    corp.example.com."""
    (a_domain, _, a_name), (b_domain, _, b_name) = a.lower().rpartition("\\"), b.lower().rpartition("\\")
    if a_name != b_name:
        return False
    short_and_full = bool(a_domain and b_domain) and ("." in a_domain) != ("." in b_domain)
    return a_domain == b_domain or (short_and_full and a_domain.split(".")[0] == b_domain.split(".")[0])


def role_names(role_name: str) -> list[str]:
    """The names a setup uses, the deploy role first and the read-only one last: `remove` deletes them in this order, so
    that one it was stopped in can be finished (setup_roles needs the read-only role to recognise the deploy role)."""
    return [role_name, role_name + IMAGES_SUFFIX, role_name + BROWSE_SUFFIX, role_name + READ_SUFFIX]


def role_admin(conn: Connection) -> str:
    """Where an administrator manages roles that are not setup's."""
    return ("the vSphere Client (Administration > Access Control > Roles)" if conn.is_vcenter else
            "the ESXi Host Client (Host > Manage > Security & users > Roles)")


def setup_roles(conn: Connection, role_name: str) -> SetupRoles:
    """Which of the roles named like this setup's did setup create? vSphere keeps no note of who made a role, and
    neither its name, nor the accounts that have it, nor its privileges say so. It takes the role's ID:

    * this computer's history has it for a role of that name on this very server (its UUID), or the label setup put on
      the account's folder has it. A role deleted and made anew by someone gets another ID, so it is not ours;
    * the history is a local file, and a label can be edited: neither is believed against what the server says now. A
      role with a privilege setup does not give, one of the server's own roles, or one this computer has another ID
      for is not ours; nor is a deploy role on vCenter without the read-only role setup always makes with it.

    That guards against mistakes. It is not proof: a role made by hand with a setup role's name, its privileges or fewer,
    and an ID that somebody also put on record would pass.

    The same goes for the permissions with these roles: setup's are those this computer has on record. On another computer
    only two can be told: the read-only role at the top of the inventory, and the deploy role on the folder whose label
    names the account and the role's ID. Every setup sets those, and an object holds one permission per account.

    Setups of 0.2.0 and earlier left no ID (and could have taken over an existing role), so their roles are not
    recognised. `doubts` says why a role is not ours."""
    from .inventory import server_uuid

    am = conn.content.authorizationManager
    now = _roles_by_name(am)
    found = {n: now[n] for n in role_names(role_name) if n in now}
    if not found:
        return SetupRoles({}, set(), {}, set())
    perms = {n: listed_permissions(am.RetrieveRolePermissions(roleId=r.roleId)) for n, r in found.items()}
    server = (server_uuid(conn) or "").lower()
    recorded: dict[str, set[int]] = {}
    for r in load_roles():
        if server and r["server"].lower() == server:
            recorded.setdefault(r["name"], set()).add(r["id"])
    labels = [(owner.lower(), ids, f) for f, _n, owner, role, ids in _marked_folders(conn) if role == role_name and ids]
    labelled = set().union(*(ids for _owner, ids, _f in labels))
    made = {role_name: set(deploy_privileges(None)), role_name + READ_SUFFIX: set(),
            role_name + IMAGES_SUFFIX: set(IMAGE_PRIVILEGES), role_name + BROWSE_SUFFIX: set(BROWSE_PRIVILEGES)}

    def doubt(name: str, role) -> str | None:
        ids = recorded.get(name, set())
        if getattr(role, "system", False):
            return "it is one of the server's own roles"
        if ids - {role.roleId}:
            return "this computer has a record of another role of that name, with another ID"
        if role.roleId not in ids | labelled:
            return "neither this computer nor a folder's label has a record that `vmdeploy access setup` created it"
        extra = sorted(_extra(role) - made[name])
        if extra:
            return f"it has privileges that setup does not give ({', '.join(extra[:3])}{', ...' if extra[3:] else ''})"
        return None

    doubts = {n: why for n, r in found.items() if (why := doubt(n, r))}
    read = role_name + READ_SUFFIX
    if conn.is_vcenter and role_name in found and role_name not in doubts and (read not in found or read in doubts):
        doubts[role_name] = f"role {read}, which setup always makes with it, is " + (
            "not setup's either" if read in found else "not there")

    # Which permissions are setup's? Those of an account it is known to have set up, if the server bears that out.
    main = found.get(role_name)
    ours = [(owner, folder) for owner, ids, folder in labels if main is not None and main.roleId in ids]
    accounts = {owner for owner, _folder in ours}
    accounts |= {e["principal"].lower() for e in load_history()
                 if server and not e.get("removed") and str(e.get("server") or "").lower() == server
                 and e.get("role") == role_name}

    def borne_out(account: str) -> bool:
        if not conn.is_vcenter:
            return _made_by_setup(_find_local_user(conn, account))
        return any(not p.group and _same_account(p.principal, account) for p in perms.get(read, []))

    accounts = {a for a in accounts if borne_out(a)}
    root, top = conn.content.rootFolder, found.get(read if conn.is_vcenter else role_name)
    objects = {_id(e): e for e in (root, *(folder for _owner, folder in ours))}
    grants = [g for g in load_grants() if server and g["server"].lower() == server]
    grants += [_grant(server, a, root, top.roleId, True) for a in accounts if top is not None]
    grants += [_grant(server, owner, folder, main.roleId, True) for owner, folder in ours]
    perms = {n: _with_objects(conn, held, grants, objects) for n, held in perms.items()}
    return SetupRoles({n: r.roleId for n, r in found.items()}, found.keys() - doubts.keys(), perms, accounts, doubts, grants)


def listed_permissions(perms) -> list:
    """The permissions a server listed. No list at all does not say that there are none."""
    if perms is None:
        raise DeploymentError("The server gave no list of permissions.")
    return list(perms)


def _with_objects(conn: Connection, held: list, grants: list[dict], objects: dict[str, object]) -> list:
    """A role's permissions, each with its object. Some servers do not name it (vcsim): then the objects setup is on record
    for are asked. One that is on none of them stays without an object, and so is not taken for setup's."""
    nameless = [p for p in held if p.entity is None]
    out = [p for p in held if p.entity is not None]
    roles = {p.roleId for p in nameless}
    for moid, kind in {g["entity"]: g["kind"] for g in grants if g["role_id"] in roles}.items():
        entity = objects.get(moid) or _object(conn, kind, moid)
        try:
            there = listed_permissions(conn.content.authorizationManager.RetrieveEntityPermissions(entity=entity, inherited=False))
        except vmodl.MethodFault as e:  # deleted since
            log.debug("could not read the permissions on %s %s: %s", kind, moid, e)
            continue
        for p in there:
            same = next((q for q in nameless if (q.principal, q.group, q.roleId, q.propagate)
                         == (p.principal, p.group, p.roleId, p.propagate)), None)
            if same is not None:
                nameless = [q for q in nameless if q is not same]
                out.append(SimpleNamespace(entity=entity, principal=p.principal, group=p.group, roleId=p.roleId,
                                           propagate=p.propagate))
    return out + nameless


def _object(conn: Connection, kind: str, moid: str):
    """The object of a recorded permission (load_grants lets only kinds through that can have one)."""
    return GetVmodlType(kind)(moid, conn.content.rootFolder._stub)  # noqa: SLF001


def refuse_other_roles(conn: Connection, role_name: str, needed, plan: AccessPlan | None = None) -> SetupRoles:
    """Stop when a role setup needs (`needed`: names) exists but is not shown to be setup's. With `plan`, stop too when one of
    setup's own roles has other privileges than this setup needs: setup never changes the privileges of an existing role,
    because that changes what every account that has it can do, and not every permission with it may be shown."""
    roles = setup_roles(conn, role_name)
    other = [n for n in needed if n in roles.doubts]
    if other:
        used = sum(len(roles.permissions[n]) for n in other)
        raise ConfigError(
            f"Role {', '.join(other)} already exists on this server and is not known to be from `vmdeploy access setup`: "
            f"{roles.doubts[other[0]]} ({used} permission(s) use it). Setup never changes such a role. Nothing was "
            "changed.",
            hint="Choose another name with --role-name. If an earlier setup made it (version 0.2.0 or older, or on another "
                 f"computer) and nobody else uses it, delete it in {role_admin(conn)} first: "
                 "see the README, \"When a role is not recognised\".")
    if plan is not None and (differ := role_differences(conn, plan)):
        raise ConfigError(
            "Setup needs other privileges than its existing role has, and never changes the privileges of an existing role: "
            f"that would change what every account that has it may do. {' '.join(differ)} Nothing was changed.",
            hint=f"An administrator decides how to go on: see who has the role, change it in {role_admin(conn)} and run setup "
                 "again, or run `vmdeploy access remove` and then `vmdeploy access setup`. Setup for another account can also "
                 "use roles of its own with --role-name. See the README, \"When setup needs other privileges\".")
    return roles


def role_differences(conn: Connection, plan: AccessPlan) -> list[str]:
    """How the existing roles differ from what this setup needs, one sentence per role."""
    existing, out = _roles_by_name(conn.content.authorizationManager), []
    for name in sorted({g.role for g in plan.grants} & existing.keys()):
        has, needs = _extra(existing[name]), _role_privileges(plan, name)
        parts = [f"{verb} {', '.join(sorted(ids))}" for verb, ids in (("lacks", needs - has), ("has beyond that", has - needs))
                 if ids]
        if parts:
            out.append(f"Role {name} {' and '.join(parts)}.")
    return out


def remaining_permissions(conn: Connection, principals) -> list[str] | None:
    """What these accounts have by now, one line each ("ACCOUNT: role R on OBJECT"), for the report. Only permissions on
    objects that this account sees are listed, and none of vCenter's global ones. None: the list could not be read."""
    am = conn.content.authorizationManager
    try:
        roles = {r.roleId: r.name for r in am.roleList or []}
        held = [p for p in listed_permissions(am.RetrieveAllPermissions())
                if not p.group and any(_same_account(p.principal, a) for a in principals)]
    except Exception as e:  # noqa: BLE001 - not known is not "none"
        log.warning("Could not read what is left of the permissions: %s", fault_message(e), extra=FILE_ONLY)
        return None
    return sorted({f"{p.principal}: role {roles.get(p.roleId, f'with ID {p.roleId}')} on {entity_label(p.entity)}" for p in held})


def _whose(perms: list) -> str:
    """Who has these permissions, and on what."""
    who = sorted({(f"group {p.principal}" if p.group else p.principal) + f" on {entity_label(p.entity)}" for p in perms})
    return (", ".join(who[:5]) + (f" and {len(who) - 5} more" if len(who) > 5 else "")) or "nobody"


def existing_roles(conn: Connection, plan: AccessPlan) -> list[str]:
    """The roles this setup uses that are there already (setup's own, with just these privileges: refuse_other_roles)."""
    return sorted({g.role for g in plan.grants} & _roles_by_name(conn.content.authorizationManager).keys())


def conflicts(conn: Connection, plan: AccessPlan) -> list[str]:
    """Objects on which the account already has a permission that setup did not create. Setting ours there
    would *replace* it (vSphere keeps one permission per account per object), e.g. demote an administrator. One that
    is just what setup would set is no conflict: it stays as it is (apply)."""
    am = conn.content.authorizationManager
    roles = setup_roles(conn, plan.role_name)
    ours = {roles.ids[n] for n in roles.ours}
    found = []
    for g in plan.grants:
        if g.entity is None:  # a folder setup will create: nobody has permissions on it yet
            continue
        for p in listed_permissions(am.RetrieveEntityPermissions(entity=g.entity, inherited=False)):
            if not _same_account(p.principal, plan.principal) or p.group:
                continue
            if p.roleId in ours and (_as_planned(p, g, roles.ids.get(g.role)) or roles.recorded(_on(p, g.entity))):
                continue
            role = next((r.name for r in am.roleList if r.roleId == p.roleId), str(p.roleId))
            found.append(f"{g.label}: already has role '{role}'"
                         + (", set or changed by someone else than the setup on record (remove that permission in the "
                            "vSphere Client if it is not needed)" if p.roleId in ours else ""))
    return found


def _as_planned(perm, grant: Grant, role_id: int | None) -> bool:
    return perm.roleId == role_id and bool(perm.propagate) == grant.propagate


def _on(perm, entity):
    """The permission with its object, which is known because it was asked (a server may leave it out)."""
    return SimpleNamespace(entity=entity, principal=perm.principal, group=perm.group, roleId=perm.roleId,
                           propagate=perm.propagate)


def _role_privileges(plan: AccessPlan, role: str) -> set[str]:
    return {plan.role_name: set(plan.privileges), plan.images_role_name: set(IMAGE_PRIVILEGES),
            plan.browse_role_name: set(BROWSE_PRIVILEGES)}.get(role, set())


def inherited_rights(conn: Connection, plan: AccessPlan) -> list[str] | None:
    """Objects where the account already holds rights setup would not grant, through a group (e.g. vCenter's
    Administrators) or a permission higher up. A permission set on the object itself replaces those there
    (vSphere: an explicit permission on an object overrides propagated ones, and a user's permission overrides
    its groups'), so setup would quietly reduce what the account can do. `conflicts` covers permissions on the
    objects themselves. None: vCenter could not tell (the check is skipped, and the caller says so)."""
    if plan.create_local_user:
        return []  # a brand-new local user has no rights yet
    am = conn.content.authorizationManager
    checks = []  # (entity to ask about, label, privileges our grant gives there)
    for g in plan.grants:
        entity = g.entity
        if entity is None and plan.new_folder:  # a folder setup will create inherits from its parent
            entity = plan.new_folder[0]
        if entity is not None:
            checks.append((entity, g.label, _role_privileges(plan, g.role)))
    if not checks:
        return []
    try:
        results = am.FetchUserPrivilegeOnEntities(entities=[e for e, _l, _p in checks], userName=plan.principal)
    except Exception as e:  # noqa: BLE001 - older servers / simulators: cannot tell
        log.debug("FetchUserPrivilegeOnEntities failed for %s: %s", plan.principal, e)
        return None
    held = {}
    for r in results or []:
        held[getattr(r.entity, "_moId", id(r.entity))] = set(r.privileges or [])
    found = []
    for entity, label, ours in checks:
        extra = sorted(held.get(getattr(entity, "_moId", id(entity)), set()) - ours - _IMPLICIT)
        if extra:
            sample = ", ".join(extra[:3]) + (f" and {len(extra) - 3} more" if len(extra) > 3 else "")
            found.append(f"{label}: already holds {len(extra)} privilege(s) setup would not grant ({sample})")
    return found


def rights_at_top(conn: Connection, principal: str) -> list[str] | None:
    """Privileges the account already holds at the top of the inventory (its own permission there, a group's, or
    vCenter's global ones), beyond what every account has. Asked straight after the user is named: setup puts a
    read-only permission there, which would replace them, so an account with any is refused before the
    placement questions. A rerun of setup passes (its read role holds nothing extra). None: vCenter cannot tell."""
    try:
        res = conn.content.authorizationManager.FetchUserPrivilegeOnEntities(
            entities=[conn.content.rootFolder], userName=principal)
    except Exception as e:  # noqa: BLE001
        log.debug("FetchUserPrivilegeOnEntities failed for %s: %s", principal, e)
        return None
    held = set()
    for r in res or []:
        held |= set(r.privileges or [])
    return sorted(held - _IMPLICIT)


def vms_in_folder(conn: Connection, folder) -> list[str]:
    """Names of the VMs already in a folder (and its subfolders), read in one request: the deploy account gets
    rights over them."""
    from .inventory import vm_properties

    return sorted(str(props.get("name", "?")) for _vm, props in vm_properties(conn, ["name"], root=folder))


def delete_vm(vm, label: str | None = None) -> None:
    """Power off (if needed) and delete a VM and its disks. Every command that deletes a VM (`destroy`, `access
    remove`, `deploy --replace`, the clean-up of a failed import) does it here, so each deletion is in the log."""
    if vm.runtime.powerState == vim.VirtualMachinePowerState.poweredOn:
        wait_task(vm.PowerOffVM_Task(), what="Power off")
    wait_task(vm.Destroy_Task(), what="Delete VM")
    log.info("Deleted VM %s (%s)", label or "?", getattr(vm, "_moId", "?"), extra=FILE_ONLY)


def local_user_exists(conn: Connection, username: str) -> bool:
    return bool(_find_local_user(conn, username))


def _made_by_setup(user) -> bool:
    return user is not None and (user.fullName or "") == LOCAL_USER_MARKER


def _find_local_user(conn: Connection, username: str):
    try:
        results = conn.content.userDirectory.RetrieveUserGroups(
            searchStr=username, exactMatch=True, findUsers=True, findGroups=False)
    except vim.fault.NotFound:
        return None
    return next((r for r in results or [] if r.principal == username), None)


# ------------------------------------------------------------------------------------------ apply
def apply(conn: Connection, plan: AccessPlan) -> None:
    """Create everything in the plan and record it on this computer (which roles setup made, for whom). A role that
    exists is used only when it is setup's own and has just the privileges this setup needs; it is never changed. A new role is
    known by the ID that the server answers with, never by its name: without that ID, setup stops.

    On a failure or Ctrl+C, take the access away again, then raise. An interruption can come before the server's answer, so
    how to undo a change is noted before it is asked for, and undoing starts by looking at what is there. What could not be
    undone, or not be told apart from someone else's, is left alone and named in the error. A new folder, the custom attribute
    and a local user are never deleted, only named: nothing shows that no one uses them (_Kept). The folder comes last, so that
    few failures leave one. The roles are recorded as they are made: a setup that was killed can be finished off by
    `access remove`."""
    from .inventory import server_uuid

    needed = {g.role for g in plan.grants}
    own = refuse_other_roles(conn, plan.role_name, needed, plan)
    content = conn.content
    am = content.authorizationManager
    if plan.create_local_user and _find_local_user(conn, plan.principal) is not None:
        raise ConfigError(f"The host already has a local user '{plan.principal}'. Nothing was changed.",
                          hint="Choose another name with --user.")
    server = server_uuid(conn)
    history = _read_history()  # put back when everything was undone
    undo: list[tuple[str, Callable[[], str | None]]] = []

    def change(what: str, make: Callable, revert: Callable[[], str | None]):
        """Make one change. `revert` undoes it, or returns what is left to look at."""
        undo.append((what, revert))
        try:
            return make()
        except vmodl.MethodFault:  # the server answered: it did not do it
            undo.pop()
            raise

    step = "starting"
    try:
        role_ids: dict[str, int] = {}
        listed: set[str] = set()  # the new roles that the server has listed with the ID it gave for them
        # the read-only role first, and recorded: the deploy role is only recognised with it (setup_roles)
        for name, privs in ((plan.read_role_name, []), (plan.role_name, plan.privileges),
                            (plan.images_role_name, IMAGE_PRIVILEGES), (plan.browse_role_name, BROWSE_PRIVILEGES)):
            if name not in needed:
                continue
            step = f"creating role {name}"
            existing = _roles_by_name(am)
            if name in existing:
                rid = existing[name].roleId
                if name not in own.ours or own.ids[name] != rid:  # made since the check above
                    raise DeploymentError(f"role {name} was created by someone else in the meantime")
                if _extra(existing[name]) != set(privs):  # changed since the check above: setup does not change it back
                    raise DeploymentError(f"the privileges of role {name} were changed by someone else in the meantime")
                role_ids[name] = rid
            else:
                earlier = {r.roleId for r in existing.values()}
                made = change(f"role {name}",
                              lambda name=name, privs=privs: am.AddAuthorizationRole(name=name, privIds=privs),
                              lambda name=name, earlier=earlier: _undo_role(conn, name, role_ids.get(name), name in listed, earlier))
                # Setup's role is the one with the ID that the server answered. Its name is no proof: another role may have it by now.
                if made is None or made in earlier:
                    raise DeploymentError(f"the server did not say which role it made as {name}")
                role_ids[name] = made  # before anything else is asked: undoing finds it by its ID, whatever it is called by then
                now = {r.roleId: r.name for r in am.roleList or []}
                if made not in now:
                    raise DeploymentError(f"the server lists no role with the ID that it gave for {name}: someone else deleted the role "
                                          "right after it was made, or the ID is wrong")
                listed.add(name)
                if now[made] != name:
                    raise DeploymentError(f"role {name} was renamed by someone else right after it was made"
                                          + (", and another role has its name now" if name in now.values() else ""))
                record_roles(server, {name: made})
                log.info("Created role %s (%d privileges)", name, len(privs))
        step = "recording the setup on this computer"  # how a later setup or remove knows these roles are its own
        record_setup(conn.profile.endpoint, plan.principal, created_local_user=plan.create_local_user,
                     server=server, role=plan.role_name, role_ids=role_ids)

        if plan.create_local_user:
            step = f"creating local user {plan.principal}"
            spec = vim.host.LocalAccountManager.AccountSpecification(
                id=plan.principal, password=plan.password, description=LOCAL_USER_MARKER)
            change(f"local user {plan.principal}", lambda: content.accountManager.CreateUser(user=spec),
                   lambda: _undo_user(conn, plan.principal))
            log.info("Created local user %s", plan.principal)

        others = []
        for g in sorted(plan.grants, key=lambda g: g.entity is None):  # the new folder last: undoing does not delete it
            if g.entity is None:
                parent, name = plan.new_folder
                made_folder: list = []
                key = _marker_key(content)
                if key is None:
                    step = f"creating custom attribute '{FOLDER_MARKER_FIELD}'"
                    fields, made_key = {f.key for f in content.customFieldsManager.field or []}, []
                    made = change(f"custom attribute '{FOLDER_MARKER_FIELD}'",
                                  lambda: content.customFieldsManager.AddCustomFieldDef(name=FOLDER_MARKER_FIELD, moType=vim.Folder),
                                  lambda fields=fields, made_key=made_key: _undo_marker(conn, fields, *made_key))
                    made_key.append(key := made.key)
                step = f"creating folder {name}"
                there = set(_folders(conn))
                new = change(f"folder {name}", lambda parent=parent, name=name: parent.CreateFolder(name=name),
                             lambda name=name, made_folder=made_folder, there=there: _undo_folder(
                                 conn, name, made_folder[0] if made_folder else None, there))
                made_folder.append(new)
                log.info("Created VM folder %s", name)
                step = f"labelling folder {name}"
                content.customFieldsManager.SetField(entity=new, key=key,
                                                     value=_label(plan.principal, plan.role_name, role_ids.values()))
                g.entity = new
            step = f"granting {g.role} on {g.label}"
            # A re-run of setup finds the account's earlier permission here: on failure it is put back, not removed, so
            # access that worked keeps working. One that setup is not known to have set is never replaced or taken over.
            prev = _own_permission(am, g.entity, plan.principal)
            if prev is not None and not own.recorded(_on(prev, g.entity)):
                if not _as_planned(prev, g, role_ids[g.role]):
                    raise DeploymentError(f"{plan.principal} has a permission there that setup is not known to have set")
                others.append(g.label)
                continue
            perm = vim.AuthorizationManager.Permission(principal=plan.principal, group=False,
                                                       roleId=role_ids[g.role], propagate=g.propagate)
            change(f"permission on {g.label}" + (" (previous role)" if prev else ""),
                   lambda g=g, perm=perm: am.SetEntityPermissions(entity=g.entity, permission=[perm]),
                   lambda g=g, prev=prev: _undo_permission(am, g, plan.principal, role_ids[g.role], prev))
            log.info("Granted role %s to %s on %s (propagate=%s)", g.role, plan.principal, g.label, g.propagate)
            step = f"recording the permission on {g.label}"  # `access remove` takes away only what is on record
            record_grant(server, plan.principal, g.entity, role_ids[g.role], g.propagate)
        if others:
            warn(f"{plan.principal} already had this very permission on {'; '.join(others)}, and this computer has no record "
                 "that setup set it. It was left as it is, and `vmdeploy access remove` will keep it.")
    except BaseException as e:
        cancelled = isinstance(e, KeyboardInterrupt)
        log.error("Access setup %s while %s; undoing %d change(s)",
                  "was cancelled" if cancelled else f"failed ({e})", step, len(undo))
        if cancelled:
            warn("Cancelled: undoing the changes made so far. This takes a moment.")
        left, kept = _undo_all(undo)
        if not left:
            try:
                _unrecord(history, conn.profile.endpoint, plan.principal, server, needed)
                if kept and plan.create_local_user:  # `access audit` reminds of the user that is still there
                    record_setup(conn.profile.endpoint, plan.principal, created_local_user=True, server=server,
                                 role=plan.role_name)
                    record_removed(conn.profile.endpoint, [plan.principal])
            except (OSError, VmDeployError) as why:  # why the setup failed matters more, and is what is said below
                log.warning("The account history still names the setup that was undone: %s", why)
        hint = ("Not everything could be undone or checked: " + "; ".join(left) + ". Run `vmdeploy access remove`, which "
                f"removes what it can tell is setup's, and check the rest in {role_admin(conn)}." if left else
                "The access was taken away again, and anything changed was put back." if kept else
                "Everything created so far was removed again, and anything changed was put back.")
        if kept:
            kinds = dict.fromkeys(k.kind for k in kept)
            hint += (f" Still there: {'; '.join(kept)}. {UNSEEN} If nobody uses it, {'; '.join(BY_HAND[k] for k in kinds)}."
                     + (" To use the folder for the next setup, name it with --folder." if "folder" in kinds else "")
                     + (" Or choose another name for the next setup with --user." if "user" in kinds else ""))
        if cancelled:
            raise UserAborted(f"Access setup was cancelled while {step}.", hint=hint) from e
        if not isinstance(e, Exception):
            raise
        msg = getattr(e, "msg", None) or str(e)
        if isinstance(e, vim.fault.UserNotFound):
            msg = f"vCenter does not know the user {plan.principal}."
            hint += " Check the name and domain (vCenter > Administration > Users and Groups)."
        raise VmDeployError(f"Access setup failed while {step}: {msg}", hint=hint) from e


class _Kept(str):
    """Something that undoing leaves on purpose, and names: it gives nobody access by itself, and only a person can tell that
    nobody uses it. `kind`: how to delete it (BY_HAND)."""
    kind: str

    def __new__(cls, text: str, kind: str):
        self = super().__new__(cls, text)
        self.kind = kind
        return self


# Why a folder, the custom attribute and a local ESXi user are never deleted, and how a person does it. vSphere does not say
# that something is denied to the signed-in account: a VM in the folder, another folder with a value for the attribute, a
# permission of the user. Read access at the top of the inventory does not rule it out.
UNSEEN = ("vmdeploy does not delete this: vSphere does not tell whether something uses it that is hidden from your account. "
          "Check it with an account that sees everything.")
BY_HAND = {
    "folder": "remove the folder in the vSphere Client (Remove from Inventory; not Delete from Disk, which also deletes the "
              "files of every VM in it)",
    "attribute": "delete the custom attribute in the vSphere Client (Tags & Custom Attributes > Custom Attributes), which also "
                 "deletes its value on every object",
    "user": "delete the user in the ESXi Host Client (Host > Manage > Security & users > Users), which also ends every other "
            "permission it has"}


def _undo_all(undo: list[tuple[str, Callable[[], str | None]]]) -> tuple[list[str], list[str]]:
    """Undo the changes, the last one first; each is tried whatever happens to the others (also when Ctrl+C is pressed
    again). Returns what is left and should not be, and what is kept on purpose (_Kept), for the error."""
    left, kept = [], []
    for what, revert in reversed(undo):
        try:
            why = revert()
        except BaseException as e:  # noqa: BLE001 - reported
            why = f"{what}: " + ("interrupted again while undoing it" if isinstance(e, KeyboardInterrupt) else
                                 fault_message(e) or type(e).__name__)
        if why:
            log.error("Not undone: %s", why, extra=FILE_ONLY)
            (kept if isinstance(why, _Kept) else left).append(why)
    return left, kept


def _undo_role(conn: Connection, name: str, rid: int | None, listed: bool, earlier: set[int]) -> str | None:
    """`rid`: the ID that the server gave for the new role, if it did. `listed`: it was in the server's list of roles after that.
    `earlier`: the IDs of the roles that were there before setup asked for this one."""
    am = conn.content.authorizationManager
    now = {r.roleId: r.name for r in am.roleList or []}
    if not now:  # a server always has roles of its own
        return f"whether role {name} is there could not be read"
    if rid not in now:
        if listed:  # someone else deleted it since
            return None
        # Interrupted before the server said that it made the role, or no role has the ID that it gave: that ID may be wrong
        if name in now.values():
            return (f"a role {name} is there now, and whether setup or someone else made it is not known (delete it if nobody "
                    "uses it)")
        return _maybe_renamed("role", name, [n for i, n in now.items() if i not in earlier])
    if now[rid] != name:
        return f"role {name} was renamed to {now[rid]} by someone else since, so it was left"
    am.RemoveAuthorizationRole(roleId=rid, failIfUsed=True)  # True: never with someone else's permission
    return None


def _maybe_renamed(kind: str, name: str, new: list[str]) -> str | None:
    """The server's answer was lost or named nothing that is there, and nothing has this name. These are there now and were not
    before: one may be setup's."""
    return (f"whether {kind} {name} was made is not known: {', '.join(sorted(new))} is new there, and may be it under "
            "another name") if new else None


def _undo_user(conn: Connection, name: str) -> str | None:
    user = _find_local_user(conn, name)
    if user is None:
        return None
    if not _made_by_setup(user):
        return f"a local user {name} is there that setup did not create"
    return _Kept(f"local ESXi user {name}", "user")


def _folders(conn: Connection) -> dict[str, str]:
    """Every folder this account sees, wherever it is: ID -> name."""
    from .inventory import collect, display

    return {_id(f): display(props.get("name", "?")) for f, props in collect(conn, vim.Folder, ["name"], strict=True)}


def _undo_folder(conn: Connection, name: str, folder, earlier: set) -> str | None:
    """`earlier`: the IDs of all folders that were there before. Without the server's answer nothing proves that no folder was
    made: one that this account may not see is in no list."""
    if folder is None:  # interrupted before the server's answer: a folder of that name may be someone else's
        now = _folders(conn)
        if not now or reads_whole_inventory(conn) is not True:  # a datacenter always has folders of its own
            return _Kept(f"whether folder {name} was made could not be read", "folder")
        new = [n for i, n in now.items() if i not in earlier]
        if name in new:
            return _Kept(f"a folder {name} is there now, and whether setup or someone else made it is not known", "folder")
        return _Kept(_maybe_renamed("folder", name, new) or
                     f"whether folder {name} was made is not known: this account sees no new folder, and may not see every one", "folder")
    from .inventory import display

    try:
        now = display(folder.name)
    except vmodl.fault.ManagedObjectNotFound:  # someone deleted it
        return None
    except Exception as e:  # noqa: BLE001 - named all the same
        log.debug("could not read the new folder again: %s", e)
        now = name
    return _Kept(f"VM folder {name}" + (f", which someone renamed to {now}" if now != name else ""), "folder")


def custom_values(obj, props: dict) -> dict[int, str | None]:
    """An object's custom attribute values (attribute key -> value). A server may leave out a list that is empty. A list
    that is left out is asked for once more by itself: then a refusal is an error, and not taken for "none"."""
    values = props.get("customValue")
    return {v.key: getattr(v, "value", "?") for v in (obj.customValue if values is None else values) or []}


def _undo_marker(conn: Connection, earlier: set[int], key: int | None = None) -> str | None:
    """`earlier`: the keys of the custom attributes that were there before."""
    fields = conn.content.customFieldsManager.field or []
    if key is None:  # interrupted before the server's answer
        if _marker(conn.content) is not None:
            return _Kept(f"a custom attribute '{FOLDER_MARKER_FIELD}' is there now, and whether setup or someone else made it is "
                         "not known", "attribute")
        if not fields:  # none at all, or not said
            return _Kept(f"whether custom attribute '{FOLDER_MARKER_FIELD}' was made could not be read", "attribute")
        new = _maybe_renamed("custom attribute", f"'{FOLDER_MARKER_FIELD}'", [f.name for f in fields if f.key not in earlier])
        return new and _Kept(new, "attribute")
    name = next((f.name for f in fields if f.key == key), None)
    if fields and name is None:  # someone deleted it
        return None
    return _Kept(f"custom attribute '{FOLDER_MARKER_FIELD}', which " + (
        "the next setup with a new folder uses again" if name in (None, FOLDER_MARKER_FIELD) else f"someone renamed to {name}"), "attribute")


def _folders_only(made) -> bool:
    """Is this custom attribute for folders only, as setup's is? Then no other object can have a value for it."""
    return getattr(made, "managedObjectType", None) is vim.Folder


def attribute_values(conn: Connection, made) -> tuple[list[tuple[object, str | None]], set[str]]:
    """The objects that this account sees with a value for this custom attribute, each with it; and the IDs of those of which
    that could not be read."""
    from .inventory import collect, properties_of

    top = conn.content.rootFolder  # no view lists the folder it starts at
    folders_only = _folders_only(made)
    refused: list = []
    rows = [*collect(conn, vim.Folder if folders_only else vim.ManagedEntity, ["customValue"], strict=True, refused=refused),
            (top, properties_of(conn, vim.Folder, [top], ["customValue"], refused=refused)[_id(top)])]
    unread, found = {_id(obj) for obj, _path in refused}, []
    for obj, props in rows:
        if _id(obj) in unread:
            continue
        if "customValue" not in props and not (folders_only or obj is top):  # not asked for one by one: these can be many
            unread.add(_id(obj))
        elif made.key in (values := custom_values(obj, props)):
            found.append((obj, values[made.key]))
    return found, unread


def _named(found: list) -> str:
    """The objects of attribute_values, as text."""
    return (", ".join(entity_label(o) + ("" if value else " (empty value)") for o, value in found[:5])
            + (f" and {len(found) - 5} more" if found[5:] else ""))


def attribute_use(conn: Connection, made, own: set[str]) -> tuple[str, str]:
    """What has a value for setup's custom attribute, as far as this account sees, for the report; and which of it is not
    among `own` (IDs of the folders of the setup this is about). An empty value counts: someone may use the attribute there."""
    what = "folder" if _folders_only(made) else "object"
    try:
        found, unread = attribute_values(conn, made)
    except Exception as e:  # noqa: BLE001 - not known is not "unused"
        return f"which {what}s use it could not be read ({fault_message(e) or type(e).__name__})", ""
    some = f" ({len(unread)} could not be read)" if unread else ""
    if found:
        return (f"it is set on {_named(found)}, and maybe on others that your account does not see{some}",
                _named([(o, value) for o, value in found if _id(o) not in own]))
    return f"it is set on no {what} that your account sees{some}", ""


def _own_permission(am, entity, principal: str):
    """The permission set for this account on the object itself, or None."""
    return next((x for x in listed_permissions(am.RetrieveEntityPermissions(entity=entity, inherited=False))
                 if _same_account(x.principal, principal) and not x.group), None)


def _undo_permission(am, grant: Grant, principal: str, rid: int, prev) -> str | None:
    """Take away the permission setup just set, or put back the one it replaced. Only when setup's is still there: someone who
    took it away or changed it since meant to, and undoing must not give that access again."""
    now = _own_permission(am, grant.entity, principal)
    is_now, was = (None if p is None else (p.roleId, bool(p.propagate)) for p in (now, prev))
    if is_now == was:  # interrupted before the server changed it
        return None
    if now is None:
        return f"the permission of {principal} on {grant.label} was removed by someone else, so it was not put back"
    if is_now != (rid, bool(grant.propagate)):
        return f"the permission of {principal} on {grant.label} was changed by someone else, so it was left"
    if prev is not None:
        am.SetEntityPermissions(entity=grant.entity, permission=[vim.AuthorizationManager.Permission(
            principal=prev.principal, group=False, roleId=prev.roleId, propagate=prev.propagate)])
    else:
        am.RemoveEntityPermission(entity=grant.entity, user=now.principal, isGroup=False)
    return None


# ------------------------------------------------------------------------------------------ find / remove
@dataclass
class KeptRole:
    """A role named like setup's that `access remove` keeps."""
    name: str
    role_id: int
    permissions: list[object]  # those that stay with it
    ours: bool  # setup created it, but others have it too; False: it is not shown to be setup's
    doubt: str = ""  # not ours: why

    def why(self) -> str:
        if self.ours and not self.permissions:
            return "the server says it is still in use"
        given = _whose(self.permissions)
        return (f"setup created it, but it is also given to {given}, and nothing shows that setup did that" if self.ours
                else f"it is not known to be setup's: {self.doubt or 'nothing shows it'} (given to: {given})")


@dataclass
class ExistingAccess:
    """What `access remove` finds. `roles` and `permissions` are deleted. `kept`, the folders, the custom attribute and the
    local users never are (UNSEEN). Without `permissions`, the access was taken away before, or this is another setup's role
    name: then nothing shows that an account named here has no access any more."""
    roles: dict[str, int]  # name -> roleId
    permissions: list[object]  # vim.AuthorizationManager.Permission
    local_users: list[str] = field(default_factory=list)  # ESXi users that lose the permission setup gave them
    # other ESXi users that setup is on record to have made -> is the record known to be of this very host (its ID)?
    recorded_users: dict[str, bool] = field(default_factory=dict)
    folders: list[tuple[object, str, int]] = field(default_factory=list)  # (folder, name, items inside) setup made
    owners: dict[str, str] = field(default_factory=dict)  # ID of a folder in `folders` -> the account it was made for
    other_folders: list[tuple[str, str]] = field(default_factory=list)  # (name, account) made for other setups
    kept: list[KeptRole] = field(default_factory=list)
    main_id: int | None = None  # the deploy role's ID, deleted or kept
    seen: set[str] | None = None  # without `permissions`: the accounts that are seen to have access; None: not read
    unrecorded: bool = False  # setup's own account has permissions with its roles that are not on record here
    removed: list[object] = field(default_factory=list)  # the permissions remove() has taken away so far
    changed: list[object] = field(default_factory=list)  # those it left, because someone changed them since the plan

    @property
    def nothing_to_remove(self) -> bool:
        return not (self.roles or self.permissions)

    @property
    def empty(self) -> bool:
        return self.nothing_to_remove and not self.kept and not self.folders

    def principals(self) -> list[str]:
        """The accounts (not groups) that lose their access."""
        return sorted({p.principal for p in self.permissions if not p.group})

    def others(self) -> str:
        """The folders of other accounts or setups, as text."""
        return ", ".join(f"{name} (for {owner or 'an unknown account'})" for name, owner in self.other_folders)

    def _deploy_permissions(self) -> list:
        """Setup's permissions that let an account deploy into a folder, and that `remove` takes away."""
        return [p for p in self.permissions if p.roleId == self.main_id and p.propagate and not p.group and p.entity is not None
                and type(p.entity).__name__.endswith("Folder")]

    def vm_folders(self, conn: Connection) -> list[tuple[object, set[str]]]:
        """The folders whose VMs are looked at, each with the accounts that lose their deploy permission on that very folder.
        That a folder was made for an account, or that the account loses a permission elsewhere, does not count: a folder of
        setup's without such a permission has no account here, and all its VMs are kept."""
        if not conn.is_vcenter:
            return []
        deploy = self._deploy_permissions()
        folders = {_id(p.entity): p.entity for p in deploy}
        for f, _name, _items in self.folders:
            folders.setdefault(_id(f), f)
        return [(f, {p.principal for p in deploy if _id(p.entity) == moid}) for moid, f in folders.items()]


def find_existing(conn: Connection, role_name: str = DEFAULT_ROLE) -> ExistingAccess:
    """What `access remove` would delete: the roles setup created and the permissions it set; and what else setup made, which
    stays. A role of setup's name that is not shown to be setup's is kept with all its permissions, and so is one of its own
    with permissions that setup is not known to have set, for whichever account: only setup's permissions are removed then."""
    found = setup_roles(conn, role_name)
    roles, mine, kept = {}, [], []
    for name, rid in found.ids.items():
        others = [p for p in found.permissions[name] if name not in found.ours or not found.set_up(p)]
        mine += [p for p in found.permissions[name] if p not in others]
        if others or name not in found.ours:
            kept.append(KeptRole(name, rid, others, name in found.ours, found.doubts.get(name, "")))
        else:
            roles[name] = rid
    principals = {p.principal.lower() for p in mine}  # only setup's own accounts have a part in its folders
    marked = _marked_folders(conn)
    seen = None if principals else _accounts_with_access(conn)

    def ours(owner: str, role: str) -> bool:
        """Is this labelled folder part of this setup? Never one labelled for another role. With permissions of
        this role: a folder made for one of its accounts. Without any, one whose account is not seen to have access: it is
        named as left over, and no more than that. Its account may have access all the same (`_accounts_with_access`), so none
        of its VMs is deleted (vms_in_folders). A folder whose account is seen to have access belongs to an active setup, e.g.
        after a mistyped --role-name."""
        if role and role != role_name:
            return False
        if principals:
            return owner.lower() in principals
        return bool(owner) and not any(_same_account(owner, a) for a in seen or ())

    local = [] if conn.is_vcenter else sorted({p.principal for p in mine if not p.group})
    return ExistingAccess(
        roles, mine, local, {} if conn.is_vcenter else {u: by_id for u, by_id in _recorded_users(conn, role_name).items() if u not in local},
        [(f, f.name, n) for f, n, owner, role, _ids in marked if ours(owner, role)],
        {_id(f): owner for f, _n, owner, _role, _ids in marked},
        [(f.name, owner) for f, _n, owner, role, _ids in marked if not ours(owner, role)], kept, seen=seen,
        main_id=found.ids.get(role_name),
        unrecorded=any(found.for_its_account(p) for k in kept if k.ours for p in k.permissions))


def _recorded_users(conn: Connection, role_name: str) -> dict[str, bool]:
    """The ESXi users that setup made on this host for this role from this computer, whatever became of their access; each with
    whether the host's ID says that it is this host. An entry of an earlier version names no role and no server: it counts for
    every role. Where one of the two IDs is not known, the address must do, and another host may have it by now."""
    from .inventory import server_uuid

    server = (server_uuid(conn) or "").lower()
    found: dict[str, bool] = {}
    for e in sorted(load_history(), key=lambda e: e["principal"]):
        there = str(e.get("server") or "").lower()
        by_id = bool(there and server)
        if e.get("role") in (None, role_name) and (there == server if by_id else same_endpoint(e["endpoint"], conn.profile.endpoint)):
            found[e["principal"]] = found.get(e["principal"], False) or by_id
    return found


def _recorded_user_state(conn: Connection, name: str, by_id: bool) -> tuple[str, bool] | None:
    """What this account sees of a user that setup is on record to have made, and whether it is taken for that very user; None:
    the host does not have it any more. `by_id`: the record is known to be of this host."""
    doubts = [] if by_id else ["the record was matched to this host by its address only, which another host may have by now"]
    try:
        user = _find_local_user(conn, name)
    except Exception as e:  # noqa: BLE001 - not known is not "gone"
        state = f"whether it still exists could not be read ({fault_message(e) or type(e).__name__})"
        doubts.append("whether it is still the one that setup made is not known")  # the host's ID says nothing of its users
    else:
        if user is None:
            return None
        left = remaining_permissions(conn, [name])
        state = ("what access it has could not be read" if left is None else f"it still has access ({'; '.join(left)})" if left
                 else "your account sees no permission of it, but it may have one that is hidden, or access through a group")
        if not _made_by_setup(user):
            doubts.append("the host does not describe it as made by setup")
    return (f"{state}; {', and '.join(doubts)}, so it may be another user of the same name" if doubts else state), not doubts


def for_a_person(conn: Connection, found: ExistingAccess) -> list[tuple[str, str, str]]:
    """What stays after `access remove` for a person to check: (what, its state now, what to do with it)."""
    from .inventory import display

    out = []
    for f, name, _items in found.folders:
        try:
            n = len(f.childEntity or [])
            state = f"it holds {n} item(s) that your account sees" if n else "it looks empty to your account"
        except vmodl.fault.ManagedObjectNotFound:  # someone deleted it
            continue
        except Exception as e:  # noqa: BLE001
            state = f"what is in it could not be read ({fault_message(e) or type(e).__name__})"
        if not found.permissions:
            owner = found.owners[_id(f)]
            state += (f"; whether {owner}, for whom setup made it, still has access could not be read" if found.seen is None else
                      f"; your account sees no access of {owner}, for whom setup made it, but it may have some that is hidden, "
                      "global or through a group")
        out.append((f"VM folder {display(name)}", state, f"To delete it: {BY_HAND['folder']}"))
    if conn.is_vcenter and (made := _marker(conn.content)) is not None:
        state, elsewhere = attribute_use(conn, made, {_id(f) for f, _name, _items in found.folders})
        if found.other_folders:
            state += f"; in use by folders of other accounts or setups: {found.others()}"
        out.append((f"Custom attribute '{FOLDER_MARKER_FIELD}'", state,
                    f"Do not delete it: that would also delete its value on {elsewhere or 'their folders'}"
                    if elsewhere or found.other_folders else
                    "To delete it, once an account that sees everything has shown that nothing else uses it: "
                    + BY_HAND["attribute"]))
    out += [(f"Local ESXi user {u}", "whether it is used for anything else is not known here", f"To delete it: {BY_HAND['user']}")
            for u in found.local_users]
    for u, by_id in found.recorded_users.items():
        if (seen := _recorded_user_state(conn, u, by_id)) is not None:
            state, sure = seen
            out.append((f"Local ESXi user {u}", state, ("To delete it" if sure else "To delete it, if it is the one that setup made")
                        + f": {BY_HAND['user']}"))
    return out


def _given_on(conn: Connection, entity, mine: list) -> str:
    """Why this object stays: permissions on it that are not among `mine` (setup's). They would go with it, and say that
    somebody else uses it."""
    def same(p, q) -> bool:
        return ((p.principal, p.group, p.roleId, bool(p.propagate)) == (q.principal, q.group, q.roleId, bool(q.propagate))
                and _id(q.entity) == _id(entity))

    try:
        held = listed_permissions(conn.content.authorizationManager.RetrieveEntityPermissions(entity=entity, inherited=False))
    except Exception as e:  # noqa: BLE001 - not known is not "none"
        return f"the permissions on {entity_label(entity)} could not be read ({fault_message(e) or type(e).__name__})"
    others = [_on(p, entity) for p in held if not any(same(p, q) for q in mine)]
    return f"there are permissions that setup is not known to have set ({_whose(others)})" if others else ""


def _accounts_with_access(conn: Connection) -> set[str] | None:
    """The accounts that are seen to have a permission, with a role that still exists; None if that cannot be read. An account
    that is not among them may have access all the same: a permission on an object that is hidden from the signed-in account,
    a global one, and one through a group are not listed, and nothing says that something is missing, whatever that account
    may read at the top of the inventory."""
    am = conn.content.authorizationManager
    try:
        live = {r.roleId for r in am.roleList or []}
        found = {p.principal for p in listed_permissions(am.RetrieveAllPermissions()) if p.roleId in live}
        return found if live else None  # a server always has roles of its own
    except Exception as e:  # noqa: BLE001
        log.debug("could not read all permissions: %s", e)
        return None


def _marker(content):
    """The custom attribute for setup's folders, or None."""
    cfm = getattr(content, "customFieldsManager", None)
    return next((f for f in (cfm.field if cfm else None) or [] if f.name == FOLDER_MARKER_FIELD), None)


def _marker_key(content) -> int | None:
    made = _marker(content)
    return None if made is None else made.key


def _label(principal: str, role_name: str, role_ids) -> str:
    """The label of a folder: for whom, and which roles, on the server itself: another computer has no history of this setup.
    Labels of 0.2.0 and earlier have no IDs, or no role either."""
    return (f"{LOCAL_USER_MARKER} for {principal}" + (f"; role {role_name}" if role_name else "")
            + (f"; ids {','.join(str(i) for i in sorted(role_ids))}" if role_ids else ""))


_LABEL_IDS = re.compile(r"; ids (-?\d+(?:,-?\d+)*)$")


def _marked_folders(conn: Connection) -> list[tuple[object, int, str, str, set[int]]]:
    """Folders setup created: (folder, number of items inside, account it was created for, role or "" for labels
    written before the role was recorded, the IDs of that setup's roles: none in labels of 0.2.0 and earlier)."""
    if not conn.is_vcenter:
        return []
    content = conn.content
    key = _marker_key(content)
    if key is None:
        return []
    view = content.viewManager.CreateContainerView(content.rootFolder, [vim.Folder], True)
    try:
        out = []
        for f in view.view:
            value = next((cv.value for cv in getattr(f, "customValue", None) or [] if cv.key == key), None)
            if value and value.startswith(LOCAL_USER_MARKER):
                ids = m.group(1) if (m := _LABEL_IDS.search(value)) else ""
                text = _LABEL_IDS.sub("", value)
                owner, _, role = (text.split(" for ", 1)[1] if " for " in text else "").partition("; role ")
                out.append((f, len(f.childEntity or []), owner, role, {int(i) for i in ids.split(",") if i}))
        return out
    finally:
        view.Destroy()


def missing_from_role(conn: Connection, role_name: str) -> list[str] | None:
    """Deploy privileges the server does NOT hold in the role (vCenter can drop some silently).
    None if the role is not visible to this account."""
    role = _roles_by_name(conn.content.authorizationManager).get(role_name)
    if role is None:
        return None
    held = set(role.privilege or [])
    return [p for p in deploy_privileges(known_privilege_ids(conn)) if p not in held]


def find_all_setups(conn: Connection) -> list[str]:
    """Role names that look like ours (for `doctor`, which only mentions them): any role with a companion '-read' role,
    or the default. Not proof that setup created them (setup_roles)."""
    try:
        names = set(_roles_by_name(conn.content.authorizationManager))
    except Exception:  # noqa: BLE001
        return []
    return sorted(n for n in names if n == DEFAULT_ROLE or (n + READ_SUFFIX) in names)


# ------------------------------------------------------------------------------------------ history
_HISTORY_HINT = ("It only lists the accounts and roles `vmdeploy access setup` made from this computer. Restore it from a "
                 "backup, or delete it.")


def _history_path():
    from .paths import config_dir

    return config_dir() / "access_history.json"


def _read_history() -> dict:
    """The saved history; {} when there is none, or it is damaged: then nothing is known, so no role is taken for
    setup's on its word. A damaged file is kept when the next one is written (_change_history)."""
    try:
        return localstate.read_json(_history_path(), _HISTORY_HINT) or {}
    except (ConfigError, OSError) as e:
        log.warning("Account history not used: %s", e)
        return {}


def load_history() -> list[dict]:
    """Accounts `access setup` was used with from this computer: endpoint, server, principal, role, setup/removed dates
    (server and role: not in entries written by 0.2.0 or earlier). Nothing secret: it lets `access audit` remind you
    about accounts that may no longer be needed. An entry that is not of this form is left out."""
    return _accounts_in(_read_history())


def _accounts_in(doc: dict) -> list[dict]:
    entries = doc.get("accounts")
    return [e for e in entries if isinstance(e, dict) and isinstance(e.get("endpoint"), str)
            and isinstance(e.get("principal"), str)] if isinstance(entries, list) else []


def load_roles() -> list[dict]:
    """The roles `access setup` created from this computer: server (its UUID), name and ID. A role made later with the
    same name has another ID. This is a file anyone using this account can edit: setup_roles checks it against the
    server. An entry that is not of this form is left out."""
    return _roles_in(_read_history())


def _roles_in(doc: dict) -> list[dict]:
    roles = doc.get("roles")
    return [r for r in roles if isinstance(r, dict) and isinstance(r.get("server"), str) and isinstance(r.get("name"), str)
            and type(r.get("id")) is int] if isinstance(roles, list) else []


def load_grants() -> list[dict]:
    """The permissions `access setup` set from this computer: server (its UUID), account, object (its kind and ID), role ID
    and whether it applies to objects inside. Not in files written by 0.2.0 or earlier. Like the roles, checked against the
    server where it is used. An entry that is not of this form is left out."""
    return _grants_in(_read_history())


def _grants_in(doc: dict) -> list[dict]:
    grants = doc.get("grants")
    return [g for g in grants if isinstance(g, dict)
            and all(isinstance(g.get(k), str) and g[k] for k in ("server", "principal", "kind", "entity"))
            and type(g.get("role_id")) is int and type(g.get("propagate")) is bool
            and _can_have_permissions(g["kind"])] if isinstance(grants, list) else []


def _can_have_permissions(kind: str) -> bool:
    try:
        return issubclass(GetVmodlType(kind), vim.ManagedEntity)
    except (KeyError, TypeError, ValueError, AttributeError):  # an edited entry
        return False


def _change_history(change: Callable[[list[dict], list[dict]], tuple[list[dict], list[dict]]]) -> None:
    """Replace the recorded (accounts, roles) with what `change` makes of them, while no other run does the same."""
    _rewrite_history(lambda accounts, roles, grants: (*change(accounts, roles), grants))


def _change_grants(change: Callable[[list[dict]], list[dict]]) -> None:
    _rewrite_history(lambda accounts, roles, grants: (accounts, roles, change(grants)))


def _rewrite_history(change: Callable[[list[dict], list[dict], list[dict]], tuple[list[dict], list[dict], list[dict]]]) -> None:
    p = _history_path()
    with localstate.changing(p):
        try:
            doc = localstate.read_json(p, _HISTORY_HINT) or {}
        except ConfigError as e:
            aside = p.with_name(f"{p.name}.damaged-{datetime.now():%Y%m%d-%H%M%S}")
            os.replace(p, aside)
            warn(f"{e.message} It was kept as {aside.name}, and a new one is written.")
            doc = {}
        accounts, roles, grants = change(_accounts_in(doc), _roles_in(doc), _grants_in(doc))
        localstate.write(p, json.dumps({"accounts": accounts, "roles": roles, "grants": grants}, indent=2))


def same_endpoint(a: str, b: str) -> bool:
    """One server, however the letters of its host name were typed (see trust.endpoint_key)."""
    return endpoint_key(a) == endpoint_key(b)


def _same_entry(entry: dict, endpoint: str, principal: str) -> bool:
    return same_endpoint(entry["endpoint"], endpoint) and entry["principal"].lower() == principal.lower()


def record_setup(endpoint: str, principal: str, *, created_local_user: bool = False, server: str | None = None,
                 role: str | None = None, role_ids: dict[str, int] | None = None) -> None:
    """Remember a setup: the account, and with a known `server` (inventory.server_uuid) the roles it uses there."""
    entry = {"endpoint": endpoint, "principal": principal, "setup": datetime.now(UTC).isoformat(timespec="seconds"),
             "removed": None, "created_by_vmdeploy": created_local_user, "server": server, "role": role}
    _change_history(lambda accounts, roles: (
        [e for e in accounts if not _same_entry(e, endpoint, principal)] + [entry], _with_roles(roles, server, role_ids)))


def _with_roles(roles: list[dict], server: str | None, role_ids: dict[str, int] | None) -> list[dict]:
    """The recorded roles, with these ones of this server instead of any of the same names."""
    ids = role_ids if server and role_ids else {}
    return ([r for r in roles if not (r["server"] == server and r["name"] in ids)]
            + [{"server": server, "name": n, "id": i} for n, i in ids.items()])


def record_roles(server: str | None, role_ids: dict[str, int]) -> None:
    """Remember roles setup just created, before anything else is done with them."""
    _change_history(lambda accounts, roles: (accounts, _with_roles(roles, server, role_ids)))


def record_grant(server: str | None, principal: str, entity, role_id: int, propagate: bool) -> None:
    """Remember a permission setup just set, instead of the one it had set for this account on this object before."""
    if not server or not _id(entity):  # it could not be recognised again
        return
    new = _grant(server, principal, entity, role_id, propagate)
    _change_grants(lambda grants: [g for g in grants if not _same_place(g, new)] + [new])


def _same_place(a: dict, b: dict) -> bool:
    return (a["server"], a["entity"], a["principal"].lower()) == (b["server"], b["entity"], b["principal"].lower())


def _unrecord(before: dict, endpoint: str, principal: str, server: str | None, names) -> None:
    """A setup was undone: this account, its permissions and these roles are recorded as in `before` again. What other runs
    recorded in the meantime stays."""
    def mine(r: dict) -> bool:
        return r["server"] == server and r["name"] in names

    def its(g: dict) -> bool:
        return g["server"] == server and g["principal"].lower() == principal.lower()

    _rewrite_history(lambda accounts, roles, grants: (
        [e for e in accounts if not _same_entry(e, endpoint, principal)]
        + [e for e in _accounts_in(before) if _same_entry(e, endpoint, principal)],
        [r for r in roles if not mine(r)] + [r for r in _roles_in(before) if mine(r)],
        [g for g in grants if not its(g)] + [g for g in _grants_in(before) if its(g)]))


def forget_access(conn: Connection, role_ids, permissions) -> None:
    """These roles and permissions were deleted from this server. A permission someone sets there later is not setup's."""
    from .inventory import server_uuid

    server, gone = server_uuid(conn), set(role_ids)
    places = {(_id(p.entity), p.roleId) for p in permissions}

    def there(r: dict, role_id: int) -> bool:
        return r["server"] != server or role_id not in gone

    _rewrite_history(lambda accounts, roles, grants: (
        accounts, [r for r in roles if there(r, r["id"])],
        [g for g in grants if there(g, g["role_id"]) and not (g["server"] == server and (g["entity"], g["role_id"]) in places
         and any(_same_account(g["principal"], p.principal) for p in permissions))]))


def record_removed(endpoint: str, principals) -> None:
    now = datetime.now(UTC).isoformat(timespec="seconds")
    _change_history(lambda accounts, roles: (
        [{**e, "removed": now} if any(_same_entry(e, endpoint, p) for p in principals) else e for e in accounts], roles))


def account_exists(conn: Connection, principal: str) -> bool | None:
    """Does the user still exist? None if the server cannot tell."""
    domain, _, name = principal.rpartition("\\")
    try:
        ud = conn.content.userDirectory
        domains = [d for d in (ud.domainList or []) if d.lower() == domain.lower()] if domain else [None]
        if domain and not domains:
            domains = [domain]
        for d in domains:
            # Not exactMatch: vCenter's exact match is case-sensitive ("administrator" does not find
            # "Administrator"), while sign-in names are not. The comparison below is exact, ignoring case.
            for r in ud.RetrieveUserGroups(domain=d, searchStr=name or principal, exactMatch=False,
                                           findUsers=True, findGroups=False) or []:
                found = r.principal.split("\\")[-1].split("@")[0]
                if found.lower() == (name or principal).lower():
                    return True
        return False
    except vim.fault.NotFound:
        return False
    except Exception as e:  # noqa: BLE001
        log.debug("user lookup failed for %s: %s", principal, e)
        return None


def user_missing(conn: Connection, principal: str) -> bool:
    """`access setup` on vCenter: True only when the directory says the user does not exist (vmdeploy cannot
    create vCenter users). Unknown counts as present: vCenter itself then reports it when granting access."""
    return account_exists(conn, principal) is False


def accounts_named_vmdeploy(conn: Connection) -> list[str]:
    """Users whose name starts with 'vmdeploy' in the server's user directory (SSO/AD domains, or ESXi)."""
    out: set[str] = set()
    try:
        ud = conn.content.userDirectory
        for d in (ud.domainList or [None]) if conn.is_vcenter else [None]:
            try:
                for r in ud.RetrieveUserGroups(domain=d, searchStr="vmdeploy", exactMatch=False,
                                               findUsers=True, findGroups=False) or []:
                    if r.principal.split("\\")[-1].lower().startswith("vmdeploy"):
                        out.add(f"{d.upper()}\\{r.principal.split(chr(92))[-1]}" if d else r.principal)
            except Exception as e:  # noqa: BLE001 - one directory (e.g. AD) failing must not stop the others
                log.debug("directory search in %s failed: %s", d, e)
    except Exception as e:  # noqa: BLE001
        log.debug("user directory unavailable: %s", e)
    return sorted(out)


def entity_label(entity) -> str:
    if entity is None:
        return "an object the server did not name"
    from .inventory import display

    kind = type(entity).__name__.rsplit(".", 1)[-1]
    try:
        return f"{kind} {display(entity.name)}"
    except Exception:  # noqa: BLE001
        return kind


@dataclass
class FolderVM:
    vm: object  # vim.VirtualMachine
    name: str
    ours: bool  # deployed by vmdeploy (its Notes carry the marker), as read for the plan
    folder: object = None  # the account's folder it was found in
    accounts: frozenset[str] = frozenset()  # the accounts that lose their deploy permission on that folder
    kept: str = ""  # why it is not deleted although vmdeploy deployed it
    deleted: bool = False  # by delete_planned


VM_ORIGIN = ["config.annotation", "config.instanceUuid"]


def _not_from(server: str | None, props: dict, accounts) -> str:
    """Why this VM (`props`: VM_ORIGIN) does not count as deployed by one of these accounts; "" when it does. Its Notes must
    name the very account, this server and the VM's own ID: a copy of a VM has the Notes of the original. Notes can be edited,
    so this guards against mistakes; it is no proof."""
    from . import vmnotes

    account, there, uuid = vmnotes.origin(props.get("config.annotation"))
    if not (account and there and uuid):
        return "its Notes do not say which account deployed it (it was deployed by an earlier version, or that could not be noted)"
    if uuid.lower() != (props.get("config.instanceUuid") or "").lower():
        return "its Notes are about another VM: it may be a copy"
    if not server or there.lower() != server.lower():
        return "it was deployed through another server" if server else "which server this is could not be read"
    if account.lower() not in {a.lower() for a in accounts}:  # exactly: CORP and corp.example.com may be two domains
        return (f"{account} deployed it, and this run takes no deploy permission on the folder away from that account, which may "
                "still use it")
    return ""


def _not_taken_away(conn: Connection, folder, account: str, mine: list) -> str:
    """Why the deploy permission of this very account on this very folder is not there as it was planned to be taken away; ""
    when it is. Asked right before a VM is deleted: then the plan's answer may be old."""
    def its(p) -> bool:
        return not p.group and p.principal.lower() == account.lower()  # exactly, as in _not_from

    planned = next((p for p in mine if its(p) and _id(p.entity) == _id(folder)), None)
    try:
        now = next((p for p in listed_permissions(conn.content.authorizationManager.RetrieveEntityPermissions(
            entity=folder, inherited=False)) if its(p)), None)
    except Exception as e:  # noqa: BLE001 - not known is not "still there"
        return f"the permission of {account} on {entity_label(folder)} could not be read ({fault_message(e) or type(e).__name__})"
    if planned is None or now is None or (now.roleId, bool(now.propagate)) != (planned.roleId, bool(planned.propagate)):
        return f"the deploy permission of {account} on {entity_label(folder)} is not there any more as it was in the plan"
    return ""


def _in_use_by_others(conn: Connection, vm, folder, mine: list, asked: dict[str, str] | None = None) -> str:
    """Why `access remove` must not delete this VM of the account's; "" when nothing speaks against it. It stays when it, or a
    folder between it and the account's `folder`, has a permission that is not among `mine` (setup's), and when it is not in
    that folder any more. `asked`: answers to use again, for the plan."""
    asked = {} if asked is None else asked
    try:
        node = vm
        while node is not None:
            if _id(node) not in asked:
                asked[_id(node)] = _given_on(conn, node, mine)
            if asked[_id(node)] or _id(node) == _id(folder):
                return asked[_id(node)]
            # A VM in a vApp, and a vApp, have no `parent` that is a VM folder. The vApp around it comes first: a vApp in a vApp
            # may name the folder of the outermost one too.
            node = (getattr(node, "parentVApp", None) or getattr(node, "parentFolder", None)
                    or (None if isinstance(node, vim.VirtualApp) else node.parent))
        return "it is not in the account's folder any more"
    except Exception as e:  # noqa: BLE001 - not known is not "nobody"
        return f"who else uses it could not be read ({fault_message(e) or type(e).__name__})"


def vms_in_folders(conn: Connection, folders: list[tuple[object, set[str]]], mine: list) -> list[tuple[str, list[FolderVM]]]:
    """(folder name, its VMs and its subfolders' VMs sorted by name) per folder, with each VM's name and Notes
    read in one request per folder (it was a request per VM and property). Each VM is listed once: with a
    permission on a parent of setup's folder, the child's VMs were listed (and their deletion attempted) twice. A
    failed read stops here, before the plan, rather than show every VM as not deployed by vmdeploy. `folders`: each with the
    accounts that lose their deploy permission on it (ExistingAccess.vm_folders); a VM that none of them deployed is kept, so
    without any, every VM is (_not_from). `mine`: the permissions that setup set; with others on it, a VM is kept too
    (_in_use_by_others)."""
    from . import vmnotes
    from .inventory import server_uuid, vm_properties

    out, listed, asked = [], {}, {}
    server = server_uuid(conn) if folders else None
    for folder, accounts in folders:
        label = folder._moId  # noqa: SLF001 - known without a request, should reading the name fail too
        try:
            label = folder.name
            rows = vm_properties(conn, ["name", *VM_ORIGIN], root=folder)
        except Exception as e:  # noqa: BLE001
            why = e.message if isinstance(e, VmDeployError) else f"Could not read the VMs: {fault_message(e)}"
            # Not "nothing was changed": a certificate may have been remembered on this computer while connecting.
            raise DeploymentError(f"{why} (folder {label}). No access was taken away, and nothing in vSphere was changed.",
                                  hint="Run `vmdeploy access remove` again.") from e
        vms = []
        for vm, props in sorted(rows, key=lambda r: str(r[1].get("name", "?"))):
            marked = vmnotes.is_marked(props.get("config.annotation"))
            why = (_not_from(server, props, accounts) or _in_use_by_others(conn, vm, folder, mine, asked)) if marked else ""
            if (seen := listed.get(vm._moId)) is not None:  # noqa: SLF001
                if seen.kept and marked and not why:  # an account of this folder, which is inside the other one, deployed it
                    seen.folder, seen.accounts, seen.kept = folder, frozenset(accounts), ""
                continue
            r = FolderVM(vm, str(props.get("name", "?")), marked, folder, frozenset(accounts), why)
            listed[vm._moId] = r  # noqa: SLF001
            vms.append(r)
        if vms:
            out.append((label, vms))
    return out


def delete_planned(conn: Connection, folder_vms: list[tuple[str, list[FolderVM]]], mine: list, warn,
                   on_removed: Callable[[str], None] | None = None) -> tuple[list[str], list]:
    """Delete the VMs the plan listed as deployed by an account that loses its deploy permission on their folder, and used by
    nobody else (`mine`: setup's permissions). Each one is read again right before its deletion: who has access and where it is,
    then its Notes, ID and CD/DVD drives in one small request, not its whole configuration, and last whether that permission of
    the account is still there. It is kept if that changed, if it can no longer be read or if its Notes no longer say so; `warn`
    says why. `on_removed` is told of each deletion as it happens. Returns (what was deleted, the vmdeploy ISO copies those VMs used, as (datacenter name, path))."""
    from . import isocopies, vmnotes
    from .inventory import server_uuid, vm_properties_of

    done: list[str] = []
    isos: list[tuple[str | None, str]] = []
    server = server_uuid(conn) if folder_vms else None

    def keep(text: str) -> None:
        log.warning("%s", text, extra=FILE_ONLY)
        warn(text)

    for _folder, recs in folder_vms:
        for r in recs:
            if not r.ours:
                keep(f"Kept VM '{r.name}': it was not deployed by vmdeploy.")
                continue
            if why := r.kept or _in_use_by_others(conn, r.vm, r.folder, mine):
                keep(f"Kept VM '{r.name}': {why}.")
                continue
            try:
                props = vm_properties_of(conn, r.vm, [*VM_ORIGIN, "config.hardware.device"])
            except DeploymentError as e:
                keep(f"Kept VM '{r.name}': {e.message}")
                continue
            if not vmnotes.is_marked(props.get("config.annotation")):
                keep(f"Kept VM '{r.name}': its Notes no longer mark it as deployed by vmdeploy.")
                continue
            if why := _not_from(server, props, r.accounts):
                keep(f"Kept VM '{r.name}': {why}.")
                continue
            attached = [path for _dc, path in isocopies.copies_attached(props.get("config.hardware.device"), None)]
            dc = isocopies.datacenter_of(r.vm) if attached else None  # its own datacenter, only when needed
            account, _server, _uuid = vmnotes.origin(props.get("config.annotation"))
            if why := _not_taken_away(conn, r.folder, account, mine):
                keep(f"Kept VM '{r.name}': {why}.")
                continue
            delete_vm(r.vm, r.name)  # logged there
            r.deleted = True
            isos += [(dc, path) for path in attached]
            done.append(f"VM {r.name} (powered off and deleted)")
            if on_removed is not None:
                on_removed(done[-1])
    return done, isos


def remove(conn: Connection, existing: ExistingAccess, on_removed: Callable[[str], None] | None = None) -> list[str]:
    """Delete the permissions and roles that setup created, and nothing else: a folder, the custom attribute and an ESXi user
    stay (UNSEEN). Returns what was removed; each removal is logged, and passed to `on_removed`, as it happens (a failure
    part-way still shows what was done).

    Permissions are removed one by one, by their object, unless someone changed them since the plan. A role is deleted only
    when nothing uses it by then and it has its name, and the server refuses it too while anything does: a permission set
    since the plan, or one that this account does not see, for whichever account, keeps the role (it moves to
    `existing.kept`). The read-only role and its permissions come last: with them gone, a removal that was stopped half-way
    could not tell what is setup's when it is run again."""
    am = conn.content.authorizationManager
    done: list[str] = []

    def removed(text: str) -> None:
        done.append(text)
        log.info("Removed: %s", text, extra=FILE_ONLY)
        if on_removed is not None:
            on_removed(text)

    def last(name: str) -> bool:
        return name.endswith(READ_SUFFIX)

    read_ids = {rid for name, rid in existing.roles.items() if last(name)}
    read_ids |= {k.role_id for k in existing.kept if last(k.name)}
    for p in sorted((p for p in existing.permissions if p.entity is not None),
                    key=lambda p: getattr(p, "roleId", None) in read_ids):
        # Looked at again: the question may have been open for long, and the server removes whatever is there by now.
        now = _own_permission(am, p.entity, p.principal)
        if now is not None and (now.roleId, bool(now.propagate)) != (p.roleId, bool(p.propagate)):
            log.warning("Permission of %s on %s was changed since the plan: not removed", p.principal,
                        entity_label(p.entity), extra=FILE_ONLY)
            existing.changed.append(p)
            continue
        if now is not None:
            am.RemoveEntityPermission(entity=p.entity, user=p.principal, isGroup=p.group)
            removed(f"Permission for {p.principal} on {entity_label(p.entity)}")
        existing.removed.append(p)
    for name, rid in sorted(existing.roles.items(), key=lambda r: last(r[0])):
        if renamed := next((r.name for r in am.roleList or [] if r.roleId == rid and r.name != name), None):
            del existing.roles[name]
            existing.kept.append(KeptRole(name, rid, listed_permissions(am.RetrieveRolePermissions(roleId=rid)), False,
                                          f"someone renamed it to {renamed} since the plan"))
            continue
        others, in_use = listed_permissions(am.RetrieveRolePermissions(roleId=rid)), False
        if not others:
            try:
                am.RemoveAuthorizationRole(roleId=rid, failIfUsed=True)  # True: refused while anything uses it
            except vim.fault.RemoveFailed as e:
                in_use = True
                others = listed_permissions(am.RetrieveRolePermissions(roleId=rid))
                log.warning("Role %s was not deleted: %s", name, e, extra=FILE_ONLY)
        if others or in_use:
            del existing.roles[name]
            existing.kept.append(KeptRole(name, rid, others, True))
        else:
            removed(f"Role {name}")
    return done
