"""`vmdeploy access setup / remove` logic against an in-memory fake of the vSphere authorization API."""

import json
import re
import string
from collections import Counter
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from pyVmomi import VmomiSupport, vim, vmodl
from terminal import CTRL_C, at_a_terminal, shown_before

from vsphere_vm_deployment import access, paths
from vsphere_vm_deployment.errors import ConfigError, VmDeployError
from vsphere_vm_deployment.privileges import required_privileges

READS = ("Retrieve", "Has")  # how the methods of this server begin that change nothing: every other one is a change
# What the program looks for and may not find here: these are properties, and a read that some tests add. (An ESXi host has no custom
# attributes, and only something in a vApp has a `parentVApp`.)
MAY_BE_MISSING = {"customFieldsManager", "domainList", "sessionList", "childEntity", "parentFolder", "parentVApp", "FetchUserPrivilegeOnEntities",
                  "config.files.vmPathName", "runtime.connectionState", "runtime.powerState"}
MISSED = []


class OnServer:
    """The connection, or something on the in-memory server. What is looked for and is not there fails, as on a server, and the program
    may go on after that: so it also fails the test (see _never), unless it is in the list above. How a name is written says nothing about
    what a method does. Only names like __deepcopy__ are left out: Python itself looks for them."""

    def __init__(self, **has):
        vars(self).update(has)

    def __getattr__(self, name):
        if not name.startswith("__") and name not in MAY_BE_MISSING:
            MISSED.append(name)
        raise AttributeError(name)


class Entity(OnServer):
    """An object of the inventory. As with pyVmomi, two with the same ID are the same object."""

    def __init__(self, name):
        self.name = self._moId = name

    def __eq__(self, other):
        return isinstance(other, Entity) and other._moId == self._moId

    def __hash__(self):
        return hash(self._moId)

    def __repr__(self):
        return f"Entity({self.name})"


Entity.__name__ = "vim.ManagedEntity"  # pyVmomi's name for the type: it goes into setup's record


@pytest.fixture(autouse=True)
def _known_server(monkeypatch):
    """The fakes have no inventory: every server, an ESXi host too, says who it is through `about`."""
    from vsphere_vm_deployment import inventory

    monkeypatch.setattr(inventory, "server_uuid", lambda conn: conn.about.instanceUuid)


@pytest.fixture(autouse=True)
def _never(monkeypatch):
    """In no test here does the program look for something that this server does not have, except what MAY_BE_MISSING lists. On purpose,
    there is no method for these, whatever happens: a role's privileges are changed (UpdateAuthorizationRole), a folder, the custom
    attribute or an ESXi user is deleted (Destroy_Task, RemoveCustomFieldDef, RemoveUser). Someone else may use them. The vSphere library's
    own objects, which a test makes or an error names, have every method of their kind: what is called on them, or read, goes to a
    connection, and theirs has nothing."""
    made = VmomiSupport.ManagedObject.__init__
    monkeypatch.setattr(VmomiSupport.ManagedObject, "__init__", lambda self, moid, stub=None, guid=None: made(self, moid, stub or OnServer(), guid))
    MISSED.clear()
    yield
    assert MISSED == []


class FakeAuthManager(OnServer):
    def __init__(self, known, fail_on_grant=None):
        self.privilegeList = [NS(privId=p) for p in known]
        self._roles = {-1: NS(roleId=-1, name="Admin", privilege=[]), -2: NS(roleId=-2, name="ReadOnly", privilege=[])}
        self._next = 100
        self.perms = {}  # (entity, principal lower) -> NS
        self.fail_on_grant = fail_on_grant
        self.grants = 0
        self.sees_all = True  # does the signed-in account have read access at the top?

    @property
    def roleList(self):
        return list(self._roles.values())

    def AddAuthorizationRole(self, name, privIds):  # noqa: N802 - vSphere API names
        self._next += 1
        self._roles[self._next] = NS(roleId=self._next, name=name, privilege=list(privIds))
        return self._next

    def RemoveAuthorizationRole(self, roleId, failIfUsed):  # noqa: N802, N803
        if failIfUsed and self.RetrieveRolePermissions(roleId):
            raise vim.fault.RemoveFailed()
        del self._roles[roleId]
        self.perms = {k: v for k, v in self.perms.items() if v.roleId != roleId}

    def SetEntityPermissions(self, entity, permission):  # noqa: N802
        self.grants += 1
        if self.fail_on_grant == self.grants:
            raise RuntimeError("simulated failure")
        for p in permission:
            self.perms[(entity, p.principal.lower())] = NS(entity=entity, principal=p.principal, group=p.group,
                                                          roleId=p.roleId, propagate=p.propagate)

    def RetrieveEntityPermissions(self, entity, inherited):  # noqa: N802
        return [p for (e, _), p in self.perms.items() if e == entity]

    def RetrieveRolePermissions(self, roleId):  # noqa: N802, N803
        return [p for p in self.perms.values() if p.roleId == roleId]

    def RetrieveAllPermissions(self):  # noqa: N802
        return list(self.perms.values())

    def RemoveEntityPermission(self, entity, user, isGroup):  # noqa: N802, N803
        del self.perms[(entity, user.lower())]

    def HasPrivilegeOnEntities(self, entity, sessionId, privId):  # noqa: N802, N803
        return [NS(privAvailability=[NS(privId=i, isGranted=self.sees_all or i != "System.Read")
                                     for i in privId])]


class FakeAccounts(OnServer):
    def __init__(self):
        self.users, self.passwords = {}, {}  # name -> description; name -> password

    def CreateUser(self, user):  # noqa: N802
        self.users[user.id], self.passwords[user.id] = user.description, user.password


class FakeDirectory(OnServer):
    def __init__(self, accounts):
        self.accounts = accounts

    def RetrieveUserGroups(self, searchStr, exactMatch, findUsers, findGroups, **_):  # noqa: N802, N803
        return [NS(principal=n, fullName=d, group=False) for n, d in self.accounts.users.items() if n == searchStr]


ALL_IDS = {p for ids in required_privileges().values() for p in ids}


class FakeConn(OnServer):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def make_conn(*, vcenter=True, fail_on_grant=None):
    accounts = FakeAccounts()
    content = OnServer(authorizationManager=FakeAuthManager(ALL_IDS, fail_on_grant), rootFolder=Entity("root"),
                       accountManager=accounts, userDirectory=FakeDirectory(accounts),
                       sessionManager=OnServer(currentSession=NS(key="session")))
    return FakeConn(content=content, is_vcenter=vcenter, user="admin", rest_credentials=None,
                    about=NS(instanceUuid="11111111-2222-3333-4444-555555555555"),
                    profile=NS(endpoint="vc.example.com:443", name="admin", host="vc.example.com", port=443))


def vcenter_plan(conn, principal="svc-deploy@vsphere.local", **more):
    return access.build_vcenter_plan(conn, principal=principal, role_name="vmdeploy-deployer",
                                     folder=("/Lab", Entity("Lab")), compute=("Cluster C1", Entity("C1")),
                                     datastores=[("ds1", Entity("ds1"))], networks=[("VM Network", Entity("net"))], **more)


# ------------------------------------------------------------------------------------------ helpers
@pytest.mark.parametrize(("given", "expected"), [
    ("svc-deploy@vsphere.local", "VSPHERE.LOCAL\\svc-deploy"),
    ("vsphere.example.internal\\svc", "VSPHERE.EXAMPLE.INTERNAL\\svc"),
    (" deployer@corp.example.com ", "CORP.EXAMPLE.COM\\deployer"),
])
def test_normalize_principal(given, expected):
    assert access.normalize_principal(given) == expected


@pytest.mark.parametrize("bad", ["svc-deploy", "@vsphere.local", "svc@"])
def test_normalize_principal_rejects_names_without_domain(bad):
    with pytest.raises(ConfigError):
        access.normalize_principal(bad)


def test_generated_password_meets_esxi_policy_and_is_shell_safe():
    for _ in range(50):
        pw = access.generate_password()
        assert len(pw) == 24
        assert any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
        assert any(c in string.punctuation for c in pw)
        assert not set(pw) & set("'\"`$\\ []")


def test_deploy_role_has_only_deploy_privileges():
    privs = access.deploy_privileges(ALL_IDS)
    assert "VApp.Import" in privs and "Network.Assign" in privs
    assert not {"System.Read", "Authorization.ModifyRoles", "Host.Local.ManageUserGroups"} & set(privs)
    for_administrators = [required_privileges()[g] for g in ("access_admin", "access_admin_folder", "access_admin_label", "keyprovider_admin")]
    assert not {p for group in for_administrators for p in group} & set(privs)
    assert "Network.Assign" not in access.deploy_privileges(ALL_IDS - {"Network.Assign"})  # unknown IDs dropped


def test_esxi_user_name_rules():
    assert access.validate_esxi_user("vmdeploy") == "vmdeploy"
    for bad in ("root", "Admin", "1abc", "a b"):
        with pytest.raises(ConfigError):
            access.validate_esxi_user(bad)


# ------------------------------------------------------------------------------------------ setup
def test_vcenter_setup_creates_scoped_permissions():
    conn = make_conn()
    plan = vcenter_plan(conn)
    access.apply(conn, plan)
    am = conn.content.authorizationManager
    names = {r.name: r for r in am.roleList}
    assert set(names) >= {"vmdeploy-deployer", "vmdeploy-deployer-read"}
    assert names["vmdeploy-deployer-read"].privilege == []
    granted = {(p.entity.name, am._roles[p.roleId].name, p.propagate) for p in am.perms.values()}
    assert granted == {("root", "vmdeploy-deployer-read", True), ("Lab", "vmdeploy-deployer", True),
                       ("C1", "vmdeploy-deployer", False), ("ds1", "vmdeploy-deployer", False),
                       ("net", "vmdeploy-deployer", False)}
    assert all(p.principal == "VSPHERE.LOCAL\\svc-deploy" for p in am.perms.values())


def test_esxi_setup_creates_local_user_with_marker():
    conn = make_conn(vcenter=False)
    plan = access.build_esxi_plan(conn, username="vmdeploy", role_name="vmdeploy-deployer")
    access.apply(conn, plan)
    assert conn.content.accountManager.users == {"vmdeploy": access.LOCAL_USER_MARKER}
    assert access.local_user_exists(conn, "vmdeploy")
    [perm] = conn.content.authorizationManager.perms.values()
    assert perm.entity.name == "root" and perm.propagate


def test_failed_setup_takes_the_access_away_and_names_the_user_that_stays():
    """The user was deleted again. Whether someone gave it a permission in the meantime, on an object that is hidden from the
    administrator's account, the host does not say."""
    conn = make_conn(vcenter=False, fail_on_grant=1)
    plan = access.build_esxi_plan(conn, username="vmdeploy", role_name="vmdeploy-deployer")
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, plan)
    assert "The access was taken away again" in e.value.hint and "Still there: local ESXi user vmdeploy." in e.value.hint
    assert access.UNSEEN in e.value.hint and access.BY_HAND["user"] in e.value.hint and "--user" in e.value.hint
    assert "folder" not in e.value.hint and "custom attribute" not in e.value.hint  # an ESXi host has none
    assert "while granting vmdeploy-deployer on This ESXi host" in e.value.message  # says which step failed
    am = conn.content.authorizationManager
    assert conn.content.accountManager.users == {"vmdeploy": access.LOCAL_USER_MARKER}
    assert "vmdeploy-deployer" not in {r.name for r in am.roleList} and am.perms == {}
    [entry] = access.load_history()  # so that `access audit` names the user
    assert entry["principal"] == "vmdeploy" and entry["removed"] and entry["created_by_vmdeploy"]
    assert access.load_roles() == access.load_grants() == []


def test_a_failed_rerun_puts_the_earlier_access_back_instead_of_removing_it():
    """Re-running setup for a working account and failing part-way removed the account's earlier permissions (code
    review). Now they are put back as they were."""
    conn = make_conn()
    am = conn.content.authorizationManager

    def plan(**images):
        return access.build_vcenter_plan(conn, principal="svc-deploy@vsphere.local", role_name=ROLE,
                                         folder=("/Lab", Entity("Lab")), compute=("Cluster C1", Entity("C1")),
                                         networks=[("net", Entity("net"))], **images)

    access.apply(conn, plan(datastores=[("ds1", Entity("ds1"))], image_datastores=[("ds2", Entity("ds2"))]))
    del am.perms[Entity("C1"), SVC.lower()]  # of the earlier setup, one permission is gone
    before, recorded = state(conn), access.load_grants()
    am.fail_on_grant = am.grants + 5  # after ds2 was changed from the images role to the deploy role: the network fails
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, plan(datastores=[("ds1", Entity("ds1")), ("ds2", Entity("ds2"))]))
    assert "put back" in e.value.hint
    assert state(conn) == before and access.load_grants() == recorded  # as they were, and nothing new


def test_existing_permission_for_the_user_is_reported_not_overwritten():
    conn = make_conn()
    am = conn.content.authorizationManager
    am.perms[(conn.content.rootFolder, "vsphere.local\\svc-deploy")] = NS(
        entity=conn.content.rootFolder, principal="VSPHERE.LOCAL\\svc-deploy", group=False, roleId=-1, propagate=True)
    clash = access.conflicts(conn, vcenter_plan(conn))
    assert clash == ["Top of the inventory (read-only, to discover it): already has role 'Admin'"]


def _rights(conn, by_entity):
    """vCenter's effective privileges of the account per object (groups and inheritance resolved)."""
    calls = []

    def fetch(entities, userName):
        calls.append(userName)
        return [NS(entity=e, privileges=sorted(by_entity.get(e.name, set()))) for e in entities]

    conn.content.authorizationManager.FetchUserPrivilegeOnEntities = fetch
    return calls


def test_an_administrator_through_a_group_is_refused_before_anything_changes():
    """vCenter's Administrators group at the top: a user permission there (and on the folder etc.) would replace
    it, so setup would quietly demote the account. Found from the account's effective privileges."""
    conn = make_conn()
    admin = set(ALL_IDS) | {"Authorization.ModifyPermissions", "Sys.Admin.Example"}
    calls = _rights(conn, {n: admin for n in ("root", "Lab", "C1", "ds1", "net")})
    found = access.inherited_rights(conn, vcenter_plan(conn))
    assert calls == ["VSPHERE.LOCAL\\svc-deploy"]
    assert len(found) == 5 and all("privilege(s) setup would not grant" in f for f in found)
    assert any(f.startswith("Top of the inventory") and "Authorization.ModifyPermissions" in f for f in found)
    assert conn.content.authorizationManager.perms == {}  # a check only


def test_a_dedicated_account_or_a_rerun_of_setup_passes():
    conn = make_conn()
    plan = vcenter_plan(conn)
    _rights(conn, {})  # a new user: nothing beyond System.*
    assert access.inherited_rights(conn, plan) == []
    # Setup ran before for this account: it holds exactly what setup grants, which is not a reason to refuse.
    ours = set(plan.privileges) | {"System.Read", "System.View", "System.Anonymous"}
    _rights(conn, {"Lab": ours, "C1": ours, "ds1": ours, "net": ours, "root": {"System.Read"}})
    assert access.inherited_rights(conn, plan) == []


def test_a_new_folder_is_checked_through_its_parent():
    conn = make_conn()
    plan = vcenter_plan(conn)
    plan.new_folder = (Entity("Parent"), "Deploy")
    folder = next(g for g in plan.grants if getattr(g.entity, "name", None) == "Lab")
    folder.entity = None  # created by apply(): nobody has permissions on it yet, but it inherits from Parent
    _rights(conn, {"Parent": {"VirtualMachine.Interact.Backup.Example"}})
    found = access.inherited_rights(conn, plan)
    assert found and "VirtualMachine.Interact.Backup.Example" in found[0]


def test_rights_at_the_top_are_checked_before_the_placement_questions():
    conn = make_conn()
    calls = _rights(conn, {"root": {"Authorization.ModifyPermissions", "Global.Settings", "System.Read"}})
    assert access.rights_at_top(conn, "VSPHERE.LOCAL\\administrator") == ["Authorization.ModifyPermissions",
                                                                          "Global.Settings"]
    assert calls == ["VSPHERE.LOCAL\\administrator"]
    _rights(conn, {"root": {"System.Read", "System.View", "System.Anonymous"}})  # dedicated, or a setup rerun
    assert access.rights_at_top(conn, "VSPHERE.LOCAL\\svc-deploy") == []
    assert access.rights_at_top(make_conn(), "VSPHERE.LOCAL\\svc-deploy") is None  # cannot tell: later checks


def test_when_vcenter_cannot_tell_the_check_says_so():
    conn = make_conn()  # the fake has no FetchUserPrivilegeOnEntities, like an older server or vcsim
    assert access.inherited_rights(conn, vcenter_plan(conn)) is None


# ------------------------------------------------------------------------------------------ remove
def test_remove_deletes_only_what_setup_created():
    conn = make_conn()
    am = conn.content.authorizationManager
    other = Entity("other-folder")
    am.perms[(other, "vsphere.local\\someone")] = NS(entity=other, principal="VSPHERE.LOCAL\\someone",
                                                     group=False, roleId=-2, propagate=True)
    access.apply(conn, vcenter_plan(conn))

    found = access.find_existing(conn)
    assert len(found.permissions) == 5 and found.principals() == ["VSPHERE.LOCAL\\svc-deploy"]
    done = access.remove(conn, found)

    assert len(done) == 7  # 5 permissions + 2 roles
    assert list(am.perms) == [(other, "vsphere.local\\someone")]  # the administrator's own permission is untouched
    assert {r.name for r in am.roleList} == {"Admin", "ReadOnly"}
    assert access.find_existing(conn).empty


def test_a_role_without_permissions_never_claims_other_setups_folders(monkeypatch):
    """Code review: with no permission of the role (e.g. a mistyped --role-name), every folder vmdeploy ever made
    counted as this role's, and `access remove --delete-vms` deleted them and the VMs inside."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))  # svc-deploy holds vmdeploy-deployer
    mine, theirs, left, other_role = (Entity("svc-deploy-vms"), Entity("bob-vms"), Entity("old-vms"),
                                      Entity("ci-vms"))
    am = conn.content.authorizationManager
    bob_role = am.AddAuthorizationRole(name="team-b", privIds=["System.Read"])
    am.SetEntityPermissions(Entity("x"), [NS(principal="VSPHERE.LOCAL\\bob", group=False, roleId=bob_role,
                                            propagate=True)])
    monkeypatch.setattr(access, "_marked_folders", lambda c: [
        (mine, 0, "VSPHERE.LOCAL\\svc-deploy", "vmdeploy-deployer", {101, 102}),
        (theirs, 3, "VSPHERE.LOCAL\\bob", "", set()),  # an older label; bob still has access
        (left, 1, "VSPHERE.LOCAL\\gone", "", set()),  # left behind: its account has no access
        (other_role, 2, "VSPHERE.LOCAL\\gone2", "vmdeploy-ci", {7})])  # made for another role
    found = access.find_existing(conn)
    assert [name for _f, name, _n in found.folders] == ["svc-deploy-vms"]
    assert {name for name, _owner in found.other_folders} == {"bob-vms", "old-vms", "ci-vms"}
    typo = access.find_existing(conn, "vmdeploy-deployr")  # no such role: no permissions
    assert [name for _f, name, _n in typo.folders] == ["old-vms"]  # only the one whose account is not seen to have access
    assert {name for name, _owner in typo.other_folders} == {"svc-deploy-vms", "bob-vms", "ci-vms"}


def test_setup_records_the_role_on_the_folder_it_creates(setup_server):
    conn, plan, _stop = setup_server(True)
    access.apply(conn, plan)
    [folder] = conn.lab.childEntity
    ids = ",".join(str(role(conn, ROLE + end).roleId) for end in ("-read", "", "-images", "-browse"))
    assert [(v.key, v.value) for v in folder.customValue] == [
        (9, f"{access.LOCAL_USER_MARKER} for VSPHERE.LOCAL\\svc-deploy; role {ROLE}; ids {ids}")]


@pytest.mark.parametrize(("label", "expected"), [
    (" for CORP\\svc; role vmdeploy-deployer; ids 101,102", ("CORP\\svc", "vmdeploy-deployer", {101, 102})),
    (" for CORP\\svc; role vmdeploy-deployer", ("CORP\\svc", "vmdeploy-deployer", set())),  # 0.2.0
    (" for CORP\\svc", ("CORP\\svc", "", set())),
    (" for CORP\\svc; role x; ids 1,two", ("CORP\\svc", "x; ids 1,two", set())),  # edited: names no role of ours
])
def test_the_label_is_read_back(label, expected):
    folder = OnServer(childEntity=[1], customValue=[NS(key=9, value=access.LOCAL_USER_MARKER + label)])
    views = OnServer(CreateContainerView=lambda *a: OnServer(view=[folder], Destroy=lambda: None))
    conn = OnServer(is_vcenter=True, content=OnServer(rootFolder=None, viewManager=views, customFieldsManager=OnServer(
        field=[NS(name="vmdeploy", key=9)])))
    [(_folder, items, *rest)] = access._marked_folders(conn)
    assert (items, tuple(rest)) == (1, expected)


def test_remove_on_esxi_keeps_every_user():
    conn = make_conn(vcenter=False)
    access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name="vmdeploy-deployer"))
    conn.content.accountManager.users["alice"] = "Alice"
    rid = next(r.roleId for r in conn.content.authorizationManager.roleList if r.name == "vmdeploy-deployer")
    conn.content.authorizationManager.SetEntityPermissions(
        Entity("x"), [NS(principal="alice", group=False, roleId=rid, propagate=False)])

    found = access.find_existing(conn)
    assert found.local_users == ["vmdeploy"]
    access.remove(conn, found)
    assert conn.content.accountManager.users == {"vmdeploy": access.LOCAL_USER_MARKER, "alice": "Alice"}
    [perm] = conn.content.authorizationManager.perms.values()  # alice's own permission, and so the role, stay
    assert (perm.principal, perm.roleId) == ("alice", rid) and [k.name for k in found.kept] == ["vmdeploy-deployer"]


def test_doctor_detects_setups():
    conn = make_conn()
    assert access.find_all_setups(conn) == []
    access.apply(conn, vcenter_plan(conn))
    assert access.find_all_setups(conn) == ["vmdeploy-deployer"]


# ------------------------------------------------------------------------------------------ folders
@pytest.mark.parametrize(("value", "expected"), [
    ("vmdeploy-ops", ("/", "vmdeploy-ops")),
    ("/vmdeploy-ops", ("/", "vmdeploy-ops")),
    ("Lab/Apps/vmdeploy-ops", ("/Lab/Apps", "vmdeploy-ops")),
    ("/Lab/vmdeploy-ops/", ("/Lab", "vmdeploy-ops")),
])
def test_split_folder_path(value, expected):
    assert access.split_folder_path(value) == expected


def test_child_names_and_suggestions():
    paths = {"/", "/Lab", "/Lab/Apps", "/Lab/vmdeploy-deployer", "/vmdeploy-deployer", "/Other"}
    assert access.child_names(paths, "/") == {"Lab", "vmdeploy-deployer", "Other"}
    assert access.child_names(paths, "/Lab") == {"Apps", "vmdeploy-deployer"}
    assert access.suggest_folder_name("deployer@vsphere.local", set()) == "vmdeploy-deployer"
    assert access.suggest_folder_name("vmdeploy-test-deployer@vsphere.local", set()) == "vmdeploy-test-deployer"
    assert access.suggest_folder_name("deployer@vsphere.local", {"vmdeploy-deployer"}) == "vmdeploy-deployer-2"
    assert access.folder_name_error("a/b", set()) and access.folder_name_error("Lab", {"Lab"})


@pytest.mark.parametrize(("raw", "expected"), [
    ("[LocalDS_0]/DC0_H0_VM0", "[LocalDS_0] DC0_H0_VM0"),           # vcsim
    ("[datastore1] vmdeploy-test-ubuntu01/", "[datastore1] vmdeploy-test-ubuntu01"),  # vCenter
    ("[datastore1] a/b", "[datastore1] a/b"),
    ("[my ds] vm", "[my ds] vm"),
])
def test_datastore_paths_are_normalised(raw, expected):
    from vsphere_vm_deployment.audit import ds_folder

    assert ds_folder(raw) == expected


# ------------------------------------------------------------------------------------------ account reminders
def test_history_records_setup_and_removal(isolated_dirs):
    access.record_setup("vc:443", r"VSPHERE.LOCAL\svc-deploy")
    access.record_setup("vc:443", r"VSPHERE.LOCAL\svc-deploy")  # a second setup replaces the entry
    [e] = access.load_history()
    assert e["principal"] == r"VSPHERE.LOCAL\svc-deploy" and e["removed"] is None
    access.record_removed("vc:443", [r"vsphere.local\SVC-DEPLOY"])
    assert access.load_history()[0]["removed"]
    assert "password" not in (isolated_dirs / "cfg" / "access_history.json").read_text(encoding="utf-8")


def _directory(users):
    def retrieve(domain, searchStr, exactMatch, findUsers, findGroups):  # noqa: N803
        return [NS(principal=u) for u in users
                # like vCenter: the exact match is case-sensitive, the substring search is not
                if (u == searchStr if exactMatch else searchStr.lower() in u.lower())]

    return OnServer(domainList=["vsphere.local", "corp.example.com"], RetrieveUserGroups=retrieve)


def test_account_lookup_and_vmdeploy_named_accounts():
    conn = OnServer(is_vcenter=True, content=OnServer(userDirectory=_directory(["vmdeploy-test-deployer", "alice"])))
    assert access.account_exists(conn, r"VSPHERE.LOCAL\vmdeploy-test-deployer") is True
    assert access.account_exists(conn, r"VSPHERE.LOCAL\gone") is False
    # The SSO administrator is "Administrator"; people type it in lower case (found in real-environment testing).
    conn = OnServer(is_vcenter=True, content=OnServer(userDirectory=_directory(["Administrator", "admin-backup"])))
    assert access.account_exists(conn, r"VSPHERE.LOCAL\administrator") is True
    assert access.account_exists(conn, r"VSPHERE.LOCAL\admin") is False  # a substring is not the user
    conn = OnServer(is_vcenter=True, content=OnServer(userDirectory=_directory(["vmdeploy-test-deployer", "alice"])))
    assert r"VSPHERE.LOCAL\vmdeploy-test-deployer" in access.accounts_named_vmdeploy(conn)
    assert not any("alice" in a for a in access.accounts_named_vmdeploy(conn))


# ------------------------------------------------------------------------------------------ image datastores
def test_image_datastores_get_their_own_browse_and_copy_role():
    conn = make_conn()
    library, ds1 = Entity("library"), Entity("ds1")
    plan = access.build_vcenter_plan(conn, principal="svc@vsphere.local", role_name="vmdeploy-deployer",
                                     folder=("/Lab", Entity("Lab")), compute=("Host h1", Entity("h1")),
                                     datastores=[("ds1", ds1)], networks=[("net", Entity("net"))],
                                     image_datastores=[("library", library), ("ds1", ds1)])  # ds1 is already a deploy ds
    images = [g for g in plan.grants if g.role == "vmdeploy-deployer-images"]
    assert [g.entity.name for g in images] == ["library"] and not images[0].propagate
    access.apply(conn, plan)
    am = conn.content.authorizationManager
    role = next(r for r in am.roleList if r.name == "vmdeploy-deployer-images")
    assert sorted(role.privilege) == ["Datastore.Browse", "Datastore.FileManagement"]
    found = access.find_existing(conn)
    assert "vmdeploy-deployer-images" in found.roles
    access.remove(conn, found)
    assert not {r.name for r in am.roleList} & {"vmdeploy-deployer", "vmdeploy-deployer-read",
                                                "vmdeploy-deployer-images"}


def test_see_every_datastore_copy_rights_only_where_images_are():
    conn = make_conn()
    ds1, library, other = Entity("ds1"), Entity("library"), Entity("other")
    plan = access.build_vcenter_plan(conn, principal="svc@vsphere.local", role_name="vmdeploy-deployer",
                                     folder=("/Lab", Entity("Lab")), compute=("Host h1", Entity("h1")),
                                     datastores=[("ds1", ds1)], networks=[("net", Entity("net"))],
                                     image_datastores=[("library", library)],
                                     browse_datastores=[("library", library), ("other", other), ("ds1", ds1)])
    by_role = {}
    for g in plan.grants:
        by_role.setdefault(g.role, []).append(g.entity.name if g.entity else None)
    assert by_role["vmdeploy-deployer-images"] == ["library"]
    assert by_role["vmdeploy-deployer-browse"] == ["other"]  # one permission per datastore, the widest one wins
    access.apply(conn, plan)
    role = next(r for r in conn.content.authorizationManager.roleList if r.name == "vmdeploy-deployer-browse")
    assert role.privilege == ["Datastore.Browse"]
    found = access.find_existing(conn)
    assert {"vmdeploy-deployer-browse", "vmdeploy-deployer-images"} <= set(found.roles)


def test_several_hosts_and_clusters_each_get_a_placement_grant():
    """A batch deploys to several hosts: `access setup` granted only one (found in real testing)."""
    plan = access.build_vcenter_plan(make_conn(), principal="svc@vsphere.local", role_name="vmdeploy-deployer",
                                     folder=("/Lab", Entity("Lab")),
                                     compute=[("Host h1", Entity("h1")), ("Host h2", Entity("h2")),
                                              ("Cluster C1", Entity("C1"))],
                                     datastores=[("ds1", Entity("ds1"))], networks=[("VM Network", Entity("net"))])
    placement = [g for g in plan.grants if g.label.endswith("(placement only)")]
    assert [g.label for g in placement] == ["Host h1 (placement only)", "Host h2 (placement only)",
                                            "Cluster C1 (placement only)"]
    assert not any(g.propagate for g in placement)


def test_a_chosen_host_left_without_a_datastore_or_network_is_caught(capsys):
    """A host whose only datastore was not ticked is one the account cannot deploy to: easy to miss in a long
    list (found in real testing). Interactive: choose again or keep; given on the command line: a warning."""
    from vsphere_vm_deployment.cli import _pick_covering

    answers = iter([["ds-a"], "again", ["ds-a", "ds-c"]])
    asked = []
    p = NS(interactive=True, checkbox=lambda q, c, **k: asked.append(q) or next(answers),
           select=lambda q, c, **k: asked.append(q) or next(answers), record=lambda *a: None)
    where = {"ds-a": {"h1", "h2"}, "ds-c": {"h3"}}
    choices = [("ds-a", "ds-a"), ("ds-c", "ds-c")]
    got = _pick_covering(p, None, "Datastores:", choices, "--datastore", {"h1", "h2", "h3"}, where.get, "datastore")
    assert got == ["ds-a", "ds-c"] and asked == ["Datastores:", "Choose the datastores again?", "Datastores:"]
    assert "No chosen datastore on h3" in capsys.readouterr().err
    got = _pick_covering(p, ["ds-a"], "Datastores:", choices, "--datastore", {"h1", "h3"}, where.get, "datastore")
    assert got == ["ds-a"] and "No chosen datastore on h3" in capsys.readouterr().err


def test_checklists_say_how_to_pick_many_and_a_long_one_asks_a_pattern_first(monkeypatch, capsys):
    """questionary's type-to-filter let its select-all (Ctrl+A) also pick the entries the filter hid: an access
    setup could grant every datastore while the screen showed eight. A long list now asks for a pattern first and
    lists only the matches, so `a` takes what is listed; a pattern that matches nothing pickable is asked again."""
    from vsphere_vm_deployment import ui

    seen, patterns = [], []
    typed = iter(["*south*", "*east*"])
    monkeypatch.setattr(ui.questionary, "text", lambda q, **k: patterns.append(q) or NS(unsafe_ask=lambda: next(typed)))
    monkeypatch.setattr(ui.questionary, "checkbox", lambda q, **k: seen.append(k) or NS(unsafe_ask=lambda: ["a"]))
    p = ui.Prompter(interactive=False)
    p.interactive = True  # pytest has no terminal
    p.checkbox("Hosts:", [(f"h{i}", f"h{i}") for i in range(4)])
    assert patterns == [] and "a selects all" in seen[0]["instruction"]
    hosts = [(f"esx-{side}-{i:02}  (16 cores)", f"esx-{side}-{i:02}") for side in ("east", "west") for i in range(10)]
    p.checkbox("Datastores the account may use:", hosts)
    assert len(patterns) == 2 and "20 to choose from" in patterns[0]
    assert "Nothing that can be picked matches '*south*'" in capsys.readouterr().err
    assert [c.value for c in seen[1]["choices"]] == [f"esx-east-{i:02}" for i in range(10)]
    assert not seen[1].get("use_search_filter") and "a selects all listed" in seen[1]["instruction"]


def test_a_long_checklist_takes_a_retrys_answer_before_any_pattern(monkeypatch):
    from vsphere_vm_deployment import ui

    monkeypatch.setattr(ui.questionary, "text", lambda q, **k: pytest.fail("no pattern question on a retry"))
    p = ui.Prompter(interactive=False)
    p.interactive = True
    p.replay = {"batch.targets": [["host", "esx-17"]]}
    hosts = [(f"esx-{i:02}", ("host", f"esx-{i:02}")) for i in range(30)]
    assert p.checkbox("Deploy to:", hosts, field_name="batch.targets") == [("host", "esx-17")]


def test_checklist_patterns():
    from vsphere_vm_deployment.ui import matches

    assert matches("esx-east-01  (16 cores, 256 GB)", "esx-east-*")  # the whole label
    assert matches("esx-east-01  (16 cores, 256 GB)", "*01")  # or the name before its details
    assert matches("ssd-01  (2.1 TB free)", "SSD") and not matches("ssd-01", "sas")  # text: contained, any case
    assert matches("Cluster Lab: every usable host (4)", "cluster*") and not matches("esx-a", "esx-[b-z]")


# ------------------------------------------------------------------------------------------ whose role is it
ROLE, READ = "vmdeploy-deployer", "vmdeploy-deployer-read"
SVC = "VSPHERE.LOCAL\\svc-deploy"


def role(conn, name):
    return next((r for r in conn.content.authorizationManager.roleList if r.name == name), None)


def documented_roles():
    """What each role allows, as docs/least-privilege.md lists it: the plan of a setup refers to that list. The last column names a
    companion role; a name with a dot in front goes on where the one before it left off. The System privileges are in every role:
    the server adds them."""
    doc = (Path(__file__).parents[2] / "docs" / "least-privilege.md").read_text(encoding="utf-8")
    roles, full = {name: set() for name in (ROLE, READ, ROLE + "-images", ROLE + "-browse")}, ""
    for line in doc.partition("## Privileges\n")[2].partition("\n## ")[0].splitlines():
        if "`" in line:
            _, _on, names, why, _ = line.split("|")
            allows = roles[next((name for name in roles if name != ROLE and f"`{name}`" in why), ROLE)]
            for name in re.findall(r"`([\w.]+)`", names):
                full = full.rpartition(".")[0] + name if name.startswith(".") else name
                if not full.startswith("System."):
                    allows.add(full)
    return roles


def profiles():
    from vsphere_vm_deployment.profiles import ProfileStore

    return [(p.name, p.host, p.port, p.auth.value, p.username, p.remember_secret) for p in ProfileStore().list()]


def give(conn, name, principal, *, where="somewhere", group=False, privileges=None, inside=True):
    """Someone gives an account a role in the vSphere Client (`inside`: also for what is in that object); with `privileges`, they create
    the role first."""
    am = conn.content.authorizationManager
    if privileges is not None:
        am.AddAuthorizationRole(name=name, privIds=privileges)
    am.SetEntityPermissions(Entity(where), [NS(principal=principal, group=group, roleId=role(conn, name).roleId,
                                               propagate=inside)])


def state(conn):
    """Every role with its privileges, and every permission: what an unrelated change would show up in."""
    am = conn.content.authorizationManager
    return ({r.name: (r.roleId, sorted(r.privilege)) for r in am.roleList},
            {(e.name, who, p.group, p.roleId, p.propagate) for (e, who), p in am.perms.items()})


@pytest.fixture
def cli(monkeypatch):
    """Run a command signed in to `conn`, as a script does (--yes) or by someone who gives these answers (terminal.Person)."""
    from typer.testing import CliRunner

    from vsphere_vm_deployment import cli as commands
    from vsphere_vm_deployment import ui

    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(access, "vms_in_folder", lambda conn, folder: [])  # the fake server has no VMs

    def run(conn, *args, answers=None):
        if answers is None:
            monkeypatch.setattr(ui, "_has_terminal", lambda: False)
        else:
            at_a_terminal(monkeypatch, *answers)
        prompter = ui.Prompter(interactive=answers is not None)
        monkeypatch.setattr(commands, "_connect", lambda *a: (conn, prompter))
        r = CliRunner().invoke(commands.app, ["access", *args, *([] if answers is not None else ["--yes"])])
        return r, " ".join(r.output.split())

    return run


def test_setup_never_changes_a_role_it_did_not_create():
    """Any role of the right name was taken for setup's own: its privileges were replaced, for everyone who had it."""
    conn = make_conn()
    give(conn, ROLE, "CORP\\operators", group=True, privileges=["VirtualMachine.Interact.PowerOn", "Alarm.Create"])
    before = state(conn)
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, vcenter_plan(conn))
    assert state(conn) == before
    assert "Nothing was changed" in e.value.message and "--role-name" in e.value.hint
    assert "Administration > Access Control > Roles" in e.value.hint


@pytest.mark.parametrize("suffix", ["-read", "-images", "-browse"])
def test_nor_a_companion_role(suffix):
    conn = make_conn()
    give(conn, ROLE + suffix, "CORP\\auditors", group=True, privileges=["Alarm.Create"])
    plan = access.build_vcenter_plan(conn, principal="svc-deploy@vsphere.local", role_name=ROLE,
                                     folder=("/Lab", Entity("Lab")), compute=("Host h1", Entity("h1")),
                                     datastores=[("ds1", Entity("ds1"))], networks=[("net", Entity("net"))],
                                     image_datastores=[("library", Entity("library"))],
                                     browse_datastores=[("other", Entity("other"))])
    before = state(conn)
    with pytest.raises(VmDeployError):
        access.apply(conn, plan)
    assert state(conn) == before


def test_a_role_that_only_looks_like_setups_is_not_proof():
    """E.g. the role made by hand from the documentation: same name, same privileges, and nothing about setup."""
    conn = make_conn()
    give(conn, ROLE, SVC, privileges=access.deploy_privileges(ALL_IDS))
    give(conn, READ, SVC, privileges=[], where="root")
    before = state(conn)
    assert access.find_existing(conn).roles == {}
    with pytest.raises(VmDeployError):
        access.apply(conn, vcenter_plan(conn))
    assert state(conn) == before


def test_a_role_that_appears_while_setup_runs_is_not_changed():
    conn = make_conn()
    am = conn.content.authorizationManager
    real = am.AddAuthorizationRole

    def add(name, privIds):  # noqa: N803 - between setup's check and its deploy role, someone makes one
        if name == READ:
            am.AddAuthorizationRole = real
            give(conn, ROLE, "CORP\\bob", privileges=["Alarm.Create"])
        return real(name, privIds)

    am.AddAuthorizationRole = add
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, vcenter_plan(conn))
    assert "Everything created so far was removed again" in e.value.hint
    assert role(conn, ROLE).privilege == ["Alarm.Create"] and len(am.perms) == 1 and role(conn, READ) is None


def test_a_rerun_uses_setups_own_role_as_it_is():
    conn = make_conn()
    assert access.existing_roles(conn, vcenter_plan(conn)) == []
    access.apply(conn, vcenter_plan(conn))
    before, rid = state(conn), role(conn, ROLE).roleId
    assert access.existing_roles(conn, vcenter_plan(conn)) == [ROLE, READ]
    assert access.role_differences(conn, vcenter_plan(conn)) == []
    access.apply(conn, vcenter_plan(conn))
    assert state(conn) == before
    [entry] = access.load_history()
    assert (entry["principal"], entry["role"], entry["removed"]) == (SVC, ROLE, None)
    assert {(r["name"], r["id"]) for r in access.load_roles()} == {(ROLE, rid), (READ, role(conn, READ).roleId)}


def lacks_one(conn, plan):
    role(conn, ROLE).privilege.remove("Network.Assign")  # e.g. a newer vmdeploy needs one more


def has_one_more(conn, plan):
    plan.privileges.remove("Network.Assign")  # e.g. a newer vmdeploy needs one less


def has_another(conn, plan):
    lacks_one(conn, plan)
    plan.privileges.remove("VApp.Import")


@pytest.mark.parametrize(("differs", "says"), [
    (lacks_one, f"Role {ROLE} lacks Network.Assign."), (has_one_more, f"Role {ROLE} has beyond that Network.Assign."),
    (has_another, f"Role {ROLE} lacks Network.Assign and has beyond that VApp.Import.")])
@pytest.mark.parametrize("someone", [None, "CORP\\bob"])
def test_setup_never_changes_the_privileges_of_its_own_role(differs, says, someone):
    """It brought its role up to date when only setup's own accounts were seen to have it. A permission on an object that is
    hidden from the administrator's account is not in that list, and its account would have been given the new privileges."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    if someone:
        give(conn, ROLE, someone, where="prod")
    plan = vcenter_plan(conn)
    differs(conn, plan)
    before = state(conn), access.load_history(), access.load_roles(), access.load_grants()
    with pytest.raises(ConfigError, match="never changes the privileges of an existing role") as e:
        access.apply(conn, plan)
    assert (state(conn), access.load_history(), access.load_roles(), access.load_grants()) == before
    assert says in e.value.message and "Nothing was changed" in e.value.message
    assert all(x in e.value.hint for x in ("change it in", "access remove", "--role-name", '"When setup needs other privileges"'))


def test_the_setup_command_shows_no_plan_when_its_role_differs(cli):
    conn = make_conn(vcenter=False)
    assert cli(conn, "setup", "--user", "deployer", "--no-remember")[0].exit_code == 0
    role(conn, ROLE).privilege.remove("Network.Assign")
    before = state(conn), dict(conn.content.accountManager.users)
    r, out = cli(conn, "setup", "--user", "second", "--no-remember")
    assert r.exit_code == 2 and f"Role {ROLE} lacks Network.Assign." in out and "Plan:" not in out, r.output
    assert (state(conn), conn.content.accountManager.users) == before
    r, out = cli(conn, "setup", "--user", "second", "--no-remember", "--role-name", "team-b")  # one of the ways out
    assert r.exit_code == 0 and "Network.Assign" in role(conn, "team-b").privilege, r.output


def test_the_setup_command_says_which_roles_it_uses_as_they_are(cli):
    conn = make_conn(vcenter=False)
    assert "Already there" not in cli(conn, "setup", "--user", "deployer", "--no-remember")[1]
    r, out = cli(conn, "setup", "--user", "second", "--no-remember")
    assert r.exit_code == 0 and f"Already there from an earlier setup, and left as they are: {ROLE}." in out, r.output


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_setup_shows_its_plan_before_it_asks(cli, setup_server, answer):
    """The administrator agrees to this plan. Without a yes, nothing is changed. With a yes, there is what it says besides all that was
    there, and nothing else was changed on the way."""
    conn, _plan, stop = setup_server(False)
    others(conn, "root")
    before, made = everything(conn), stop()  # `made`: every change, as it is made
    r, out = cli(conn, "setup", "--user", "deployer", "--no-remember", "--new-profile", "esx", answers=[("Create this access?", answer)])
    plan = shown_before("Create this access?", out)
    allowed = documented_roles()[ROLE]
    for text in ("nothing has been changed yet", "Account: deployer (new local user, password generated)",
                 f"Role {ROLE}: {len(allowed)} deploy privileges (docs/least-privilege.md lists them)",
                 "This ESXi host (all datastores and networks)", "Local profile: esx"):
        assert text in plan
    assert r.exit_code == (0 if answer == "yes" else 130), r.output
    if answer != "yes":
        assert made == [] and everything(conn) == before and profiles() == []
        return
    assert Counter(made) == {"AddAuthorizationRole": 1, "CreateUser": 1, "SetEntityPermissions": 1}
    password = conn.content.accountManager.passwords["deployer"]
    assert on_server(conn) == besides(before[0], conn, {ROLE: allowed}, {("root", "deployer", ROLE, True)}, user=("deployer", password))
    assert f"Password for deployer: {password}" in out
    assert profiles() == [("esx", "vc.example.com", 443, "password", "deployer", False)]


def test_setup_goes_on_after_an_administrator_changed_the_role():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    rid = role(conn, ROLE).roleId
    role(conn, ROLE).privilege.remove("Network.Assign")
    with pytest.raises(ConfigError):
        access.apply(conn, vcenter_plan(conn))
    role(conn, ROLE).privilege.append("Network.Assign")
    access.apply(conn, vcenter_plan(conn))
    assert role(conn, ROLE).roleId == rid


def test_removing_and_setting_up_again_makes_the_role_anew():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    role(conn, ROLE).privilege.remove("Network.Assign")
    found = access.find_existing(conn)
    access.remove(conn, found)
    access.forget_access(conn, found.roles.values(), found.removed)
    access.apply(conn, vcenter_plan(conn))
    assert set(role(conn, ROLE).privilege) == set(access.deploy_privileges(ALL_IDS)) and len(access.load_grants()) == 5


def test_a_role_that_is_changed_right_after_the_check_is_not_changed_back(monkeypatch):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    real = access.refuse_other_roles

    def check(*a):
        own = real(*a)
        role(conn, ROLE).privilege.remove("Network.Assign")
        return own

    monkeypatch.setattr(access, "refuse_other_roles", check)
    before = state(conn)[1]
    with pytest.raises(VmDeployError, match=f"the privileges of role {ROLE} were changed by someone else in the meantime"):
        access.apply(conn, vcenter_plan(conn))
    assert "Network.Assign" not in role(conn, ROLE).privilege and state(conn)[1] == before


def a_rerun_that_fails(conn, meanwhile, *, at=1):
    """Setup is run again, and the nth permission cannot be set. `meanwhile`: what someone does before."""
    access.apply(conn, vcenter_plan(conn))
    am, real = conn.content.authorizationManager, conn.content.authorizationManager.SetEntityPermissions
    asked = []

    def fail(entity, permission):
        asked.append(entity)
        if len(asked) < at:
            return real(entity, permission)
        am.SetEntityPermissions = real
        meanwhile(conn)
        raise RuntimeError("simulated failure")

    am.SetEntityPermissions = fail
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, vcenter_plan(conn))
    return e.value.hint


def test_undoing_a_rerun_leaves_the_roles_that_were_there():
    conn = make_conn()
    assert "anything changed was put back" in a_rerun_that_fails(conn, lambda conn: None, at=3)
    assert role(conn, ROLE) and role(conn, READ) and len(conn.content.authorizationManager.perms) == 5


def test_undoing_a_rerun_leaves_a_role_that_someone_else_changed_meanwhile():
    conn = make_conn()
    hint = a_rerun_that_fails(conn, lambda conn: role(conn, ROLE).privilege.append("Alarm.Create"))
    assert "Alarm.Create" in role(conn, ROLE).privilege and "Not everything" not in hint


@pytest.mark.parametrize("propagate, said", [(None, "was removed by someone else, so it was not put back"),
                                             (False, "was changed by someone else, so it was left")])
def test_undoing_does_not_give_access_again_that_someone_took_away_meanwhile(propagate, said):
    """A setup that is run again sets the account's permissions once more. Undoing put back what was there before, also when
    an administrator had taken it away, or limited it to the object itself, while the setup was running."""
    conn = make_conn()
    top = (conn.content.rootFolder, SVC.lower())

    def take_away(conn):
        perms = conn.content.authorizationManager.perms
        assert perms[top].propagate
        if propagate is None:
            del perms[top]
        else:
            perms[top].propagate = propagate

    hint = a_rerun_that_fails(conn, take_away, at=2)
    left = conn.content.authorizationManager.perms.get(top)
    assert f"the permission of {SVC} on " in hint and said in hint
    assert (left is None) if propagate is None else (left.propagate is False)


def test_a_new_role_that_someone_renamed_is_named_when_a_setup_is_undone(monkeypatch):
    conn = make_conn()
    am = conn.content.authorizationManager

    def fail(entity, permission):
        role(conn, ROLE).name = "operators"
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(am, "SetEntityPermissions", fail, raising=False)
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, vcenter_plan(conn))
    assert f"role {ROLE} was renamed to operators by someone else since, so it was left" in e.value.hint
    assert role(conn, "operators") is not None and role(conn, READ) is None


def test_no_list_of_a_roles_permissions_is_not_an_empty_one():
    """What it would allow: changing or deleting a role that others have."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    found, before = access.find_existing(conn), state(conn)
    conn.content.authorizationManager.RetrieveRolePermissions = lambda roleId: None
    for act in (lambda: access.apply(conn, vcenter_plan(conn)), lambda: access.find_existing(conn)):
        with pytest.raises(VmDeployError, match="gave no list of permissions"):
            act()
    assert state(conn) == before
    with pytest.raises(VmDeployError, match="gave no list of permissions"):
        access.remove(conn, found)
    assert role(conn, ROLE) is not None


def test_a_role_recreated_by_someone_else_or_on_another_server_is_not_setups():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    assert set(access.find_existing(conn).roles) == {ROLE, READ}
    conn.about.instanceUuid = "99999999-8888-7777-6666-555555555555"  # the same role IDs, another vCenter
    conn.profile.endpoint = "other.example.com:443"
    assert access.find_existing(conn).roles == {}

    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    conn.content.authorizationManager.RemoveAuthorizationRole(role(conn, ROLE).roleId, False)
    give(conn, ROLE, SVC, privileges=access.deploy_privileges(ALL_IDS))
    assert ROLE not in access.find_existing(conn).roles


def _setup_by_an_earlier_version(conn, monkeypatch, evidence):
    """The access as 0.2.0 left it: no role recorded, only the account's history entry or the folder's label."""
    access.apply(conn, vcenter_plan(conn))
    access._history_path().unlink(missing_ok=True)
    if evidence == "history":
        access.record_setup("vc.example.com:443", SVC)
    label = {"label": (Entity("svc-vms"), 0, SVC, ROLE, set()), "old label": (Entity("svc-vms"), 0, SVC, "", set()),
             }.get(evidence)
    monkeypatch.setattr(access, "_marked_folders", lambda c: [label] if label else [])


@pytest.mark.parametrize("evidence", ["history", "label", "old label", "none"])
def test_access_set_up_by_an_earlier_version_is_not_guessed(cli, monkeypatch, evidence):
    """0.2.0 noted who it set up, not which roles it made, and it took over existing roles: that note is no proof."""
    conn = make_conn()
    _setup_by_an_earlier_version(conn, monkeypatch, evidence)
    before = state(conn)
    found = access.find_existing(conn)
    assert found.roles == {} and found.permissions == [] and [k.name for k in found.kept] == [ROLE, READ]
    with pytest.raises(VmDeployError, match="Nothing was changed"):
        access.apply(conn, vcenter_plan(conn))
    r, out = cli(conn, "remove")
    assert r.exit_code == 2 and "Nothing was changed" in out and "Access Control > Roles" in out
    assert state(conn) == before


def test_the_label_on_the_folder_is_recognised_on_another_computer(cli, monkeypatch):
    """The roles are, and the two permissions every setup sets. Which others it set, only the first computer knows."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    ids = {role(conn, ROLE).roleId, role(conn, READ).roleId}
    record = access._history_path().read_bytes()
    access._history_path().unlink()
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("Lab"), 0, SVC, ROLE, ids)])
    monkeypatch.setattr(access, "vms_in_folders", lambda *a: [])
    found = access.find_existing(conn)
    assert set(found.roles) == {READ} and {p.entity.name for p in found.permissions} == {"root", "Lab"}
    [kept] = found.kept
    assert kept.ours and {p.entity.name for p in kept.permissions} == {"C1", "ds1", "net"} and found.unrecorded
    before = state(conn)
    r, out = cli(conn, "remove", answers=[("Remove all of this?", "no")])
    assert r.exit_code == 130 and state(conn) == before
    assert "If that was another one, cancel and run `vmdeploy access remove` there" in out
    assert all(f"{SVC} on ManagedEntity {name}" in out for name in ("C1", "ds1", "net"))
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("ci-vms"), 0, SVC, "vmdeploy-ci", ids)])
    assert access.find_existing(conn).roles == {}  # a label for another setup
    access._history_path().write_bytes(record)  # the first computer
    there = access.find_existing(conn)
    assert len(there.permissions) == 5 and there.kept == [] and not there.unrecorded


def _claim(conn, name, rid, server=None):
    """Someone edits this computer's record: this role is said to be setup's."""
    access._change_history(lambda accounts, roles: (accounts, [
        *(r for r in roles if r["name"] != name), {"server": server or conn.about.instanceUuid, "name": name, "id": rid}]))


def test_an_edited_record_does_not_make_a_role_setups(cli):
    conn = make_conn()
    give(conn, ROLE, "CORP\\operators", group=True, privileges=["VirtualMachine.Interact.PowerOn"])
    before = state(conn)
    _claim(conn, ROLE, role(conn, ROLE).roleId)
    assert "always makes with it, is not there" in access.setup_roles(conn, ROLE).doubts[ROLE]
    assert cli(conn, "remove")[0].exit_code == 2 and state(conn) == before

    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    role(conn, ROLE).privilege.append("Authorization.ModifyRoles")  # not the role setup made, whatever the record says
    assert "Authorization.ModifyRoles" in access.setup_roles(conn, ROLE).doubts[ROLE]
    assert ROLE not in access.find_existing(conn).roles


def test_the_servers_own_roles_are_never_setups():
    conn = make_conn()
    _claim(conn, "ReadOnly", -2)
    conn.content.authorizationManager._roles[-2].system = True
    _claim(conn, "ReadOnly-read", role(conn, "ReadOnly").roleId)
    assert "own roles" in access.setup_roles(conn, "ReadOnly").doubts["ReadOnly"]


def test_a_record_of_another_role_of_that_name_is_a_reason_to_stop(monkeypatch):
    """Stale: the role this computer made is gone, and a label (perhaps copied) names the one there now."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    ids = {role(conn, ROLE).roleId, role(conn, READ).roleId}
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("svc-vms"), 0, SVC, ROLE, ids)])
    assert set(access.find_existing(conn).roles) == {ROLE, READ}
    _claim(conn, ROLE, 7)
    assert "with another ID" in access.setup_roles(conn, ROLE).doubts[ROLE]


@pytest.mark.parametrize("content", [
    "[]", "null", "{", '{"accounts": 5, "roles": "x"}', '{"accounts": [1, {"endpoint": 5}], "roles": [null, {"name": 1}]}',
    '{"roles": [{"server": "11111111-2222-3333-4444-555555555555", "name": "vmdeploy-deployer", "id": true}]}',
    '{"roles": [{"server": "11111111-2222-3333-4444-555555555555", "name": "vmdeploy-deployer", "id": "101"}]}'])
def test_a_damaged_record_proves_nothing_and_breaks_nothing(content):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    access._history_path().write_text(content, encoding="utf-8")
    assert access.load_history() == [] and access.load_roles() == []
    assert access.find_existing(conn).roles == {}


def test_an_unknown_server_proves_nothing():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    conn.about.instanceUuid = None
    assert access.find_existing(conn).roles == {}


def test_remove_keeps_a_role_setup_did_not_create(cli):
    """`access remove` deleted any role of that name with every permission that used it, in the whole inventory."""
    conn = make_conn()
    give(conn, ROLE, "CORP\\operators", group=True, privileges=["VirtualMachine.Interact.PowerOn"])
    give(conn, ROLE, "CORP\\bob", where="prod")
    before = state(conn)
    for answers in (None, []):  # as a script, and at a terminal, where nothing is asked
        r, out = cli(conn, "remove", answers=answers)
        assert state(conn) == before
        assert r.exit_code == 2 and "Nothing was changed" in out and "Administration > Access Control > Roles" in out
        assert "group CORP\\operators" in out and "CORP\\bob" in out


def test_a_refusal_names_what_setup_left_too(cli, with_folder, monkeypatch):
    """Nothing is removed because of the role; the folder and the attribute were not mentioned then."""
    monkeypatch.setattr(access, "load_roles", list)
    new_folder(with_folder).customValue[0].value = f"{access.LOCAL_USER_MARKER} for {SVC}; role {ROLE}"  # as in 0.2.0: no IDs
    before = everything(with_folder)
    r, out = cli(with_folder, "remove", "--delete-vms")
    assert r.exit_code == 2 and "Nothing was changed. Role" in out and "not known to be setup's" in out, r.output
    assert everything(with_folder) == before
    assert "Not deleted: Custom attribute 'vmdeploy' (it is set on Folder Deploy, and maybe on others" in out
    assert f"in use by folders of other accounts or setups: Deploy (for {SVC})" in out and access.UNSEEN in out
    assert "elete it:" not in out  # neither how to delete it: the access may be in use
    with_folder.content.authorizationManager.perms.clear()  # the account is not seen to have access any more
    before = everything(with_folder)
    r, out = cli(with_folder, "remove", "--delete-vms")
    assert r.exit_code == 2 and everything(with_folder) == before, r.output
    assert f"Not deleted: VM folder Deploy (it looks empty to your account; {NOT_SEEN}); Custom attribute" in out


def test_a_refusal_on_an_esxi_host_names_the_user_that_setup_made(cli):
    conn = esxi_with_setup()
    am = conn.content.authorizationManager
    am.perms.clear()
    am.RemoveAuthorizationRole(roleId=role(conn, ROLE).roleId, failIfUsed=True)
    give(conn, ROLE, "operators", group=True, privileges=[])  # someone made another role of that name
    before = state(conn), users(conn)
    r, out = cli(conn, "remove")
    assert r.exit_code == 2 and (state(conn), users(conn)) == before, r.output
    assert f"Not deleted: Local ESXi user vmdeploy ({HIDDEN}). {access.UNSEEN} {ELSEWHERE}" in out
    assert access.BY_HAND["user"] not in out
    del conn.content.accountManager.users["vmdeploy"]
    r, out = cli(conn, "remove")
    assert r.exit_code == 2 and "Not deleted:" not in out and ELSEWHERE in out, r.output


def test_no_option_deletes_such_a_role(cli):
    """The administrator uses the vSphere Client for a role that is not setup's: there is no way around that here."""
    conn = make_conn()
    give(conn, ROLE, "CORP\\operators", group=True, privileges=["VirtualMachine.Interact.PowerOn"])
    before = state(conn)
    r, out = cli(conn, "remove", "--delete-role", ROLE)
    assert r.exit_code == 2 and "No such option" in out and state(conn) == before
    assert not hasattr(access.ExistingAccess, "delete_role")


def test_a_companion_role_of_someone_else_is_kept_when_setups_roles_go(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE + "-images", "CORP\\bob", privileges=["Datastore.Browse"])
    r, out = cli(conn, "remove")
    assert r.exit_code == 0, r.output
    assert role(conn, ROLE) is None and role(conn, READ) is None and role(conn, ROLE + "-images")
    assert [p.principal for p in conn.content.authorizationManager.perms.values()] == ["CORP\\bob"]
    assert f"Role {ROLE}-images is kept" in out and "Manage it in the vSphere Client" in out


def test_remove_leaves_what_others_were_given_with_setups_role(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE, "CORP\\operators", group=True, where="prod")
    r, out = cli(conn, "remove")
    assert r.exit_code == 0, r.output
    [left] = conn.content.authorizationManager.perms.values()
    assert (left.principal, left.entity.name) == ("CORP\\operators", "prod")
    assert role(conn, ROLE).roleId == left.roleId and role(conn, READ) is None
    assert f"Role {ROLE} is kept: setup created it, but it is also given to group CORP\\operators" in out
    before = state(conn)
    r, out = cli(conn, "remove")  # again: without its read-only role, it is not shown to be setup's any more
    assert r.exit_code == 2 and "Nothing was changed" in out and state(conn) == before


# ------------------------------------------------------------------------------------------ whose permission is it
class VmFolder(Entity):
    pass


VmFolder.__name__ = "vim.Folder"


def places(conn):
    return {p.entity.name for p in conn.content.authorizationManager.perms.values()}


def test_an_administrators_own_permission_for_the_same_account_is_kept(cli, monkeypatch):
    """The same account, setup's own role, another object: the account alone was taken as the sign that setup had set it, so
    `access remove` took it away, and with --delete-vms the VMs in that folder too."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    theirs = VmFolder("admins-folder")
    conn.content.authorizationManager.SetEntityPermissions(theirs, [
        NS(principal=SVC, group=False, roleId=role(conn, ROLE).roleId, propagate=True)])
    looked_in = []
    monkeypatch.setattr(access, "vms_in_folders", lambda c, folders, mine: looked_in.extend(folders) or [])
    r, out = cli(conn, "remove", "--delete-vms")
    assert r.exit_code == 0, r.output
    assert places(conn) == {"admins-folder"} and theirs not in looked_in
    assert role(conn, ROLE) is not None and role(conn, READ) is None
    assert f"it is also given to {SVC} on Folder admins-folder, and nothing shows that setup did that" in out
    before = state(conn)
    assert cli(conn, "remove")[0].exit_code == 2 and state(conn) == before


@pytest.mark.parametrize("change", ["applies to objects inside", "another of setup's roles", "taken away and given elsewhere"])
def test_a_permission_someone_changed_is_not_setups_any_more(change):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    am = conn.content.authorizationManager
    changed = am.perms[Entity("C1"), SVC.lower()]
    if change == "applies to objects inside":
        changed.propagate = True
    elif change == "another of setup's roles":
        changed.roleId = role(conn, READ).roleId
    else:
        del am.perms[Entity("C1"), SVC.lower()]
        give(conn, ROLE, SVC, where="C2")
        changed = am.perms[Entity("C2"), SVC.lower()]
    found = access.find_existing(conn)
    assert len(found.permissions) == 4 and [p for k in found.kept for p in k.permissions] == [changed]
    access.remove(conn, found)
    assert list(am.perms.values()) == [changed]


@pytest.mark.parametrize("change", ["role", "applies to objects inside", "gone"])
def test_a_permission_changed_while_the_question_was_open_is_kept(cli, change):
    """The server removes the account's permission on an object, whichever it is by then."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    am = conn.content.authorizationManager
    real = access.find_existing

    def find(*a):
        found = real(*a)
        now = am.perms.pop((Entity("C1"), SVC.lower()))
        if change != "gone":
            am.perms[Entity("C1"), SVC.lower()] = NS(**{**vars(now), **(
                {"roleId": -1} if change == "role" else {"propagate": True})})
        return found

    with pytest.MonkeyPatch.context() as m:
        m.setattr(access, "find_existing", find)
        r, out = cli(conn, "remove")
    assert r.exit_code == 0, r.output
    assert places(conn) == (set() if change == "gone" else {"C1"})
    assert ("on ManagedEntity C1 was changed by someone else in the meantime, so it was kept" in out) == (change != "gone")
    assert (role(conn, ROLE) is not None) == (change == "applies to objects inside") and role(conn, READ) is None


def test_permissions_of_other_accounts_and_groups_stay_with_an_administrators_own():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE, "CORP\\bob", where="prod")
    give(conn, ROLE, SVC, where="prod", group=False)
    give(conn, ROLE, "CORP\\operators", where="Lab", group=True)  # on an object where setup has set one too
    found = access.find_existing(conn)
    access.remove(conn, found)
    assert {(p.principal, p.entity.name) for p in conn.content.authorizationManager.perms.values()} == {
        ("CORP\\bob", "prod"), (SVC, "prod"), ("CORP\\operators", "Lab")}


def test_setup_neither_replaces_nor_takes_over_a_permission_it_did_not_set(capsys):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    am = conn.content.authorizationManager

    def plan():
        p = vcenter_plan(conn)
        p.grants.append(access.Grant(Entity("ds9"), "Datastore ds9", ROLE, False))
        return p

    give(conn, ROLE, SVC, where="ds9")  # it applies to objects inside: not what setup would set
    before = state(conn)
    [clash] = access.conflicts(conn, plan())
    assert clash.startswith(f"Datastore ds9: already has role '{ROLE}', set or changed by someone else")
    with pytest.raises(VmDeployError, match="a permission there that setup is not known to have set"):
        access.apply(conn, plan())
    assert state(conn) == before

    am.perms[Entity("ds9"), SVC.lower()].propagate = False  # just what setup would set: used, but still theirs
    before = state(conn)
    assert access.conflicts(conn, plan()) == []
    access.apply(conn, plan())
    assert state(conn) == before and "was left as it is" in " ".join(capsys.readouterr().err.split())
    access.remove(conn, access.find_existing(conn))
    assert places(conn) == {"ds9"}


def test_a_rerun_repairs_an_access_of_which_the_read_only_permission_is_gone(capsys):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    before = state(conn)
    del conn.content.authorizationManager.perms[conn.content.rootFolder, SVC.lower()]
    assert access.find_existing(conn).permissions == []  # as before: the server does not bear out the account
    access.apply(conn, vcenter_plan(conn))
    assert state(conn) == before and "no record" not in capsys.readouterr().err
    assert len(access.find_existing(conn).permissions) == 5


def test_access_set_up_before_permissions_were_recorded_keeps_what_cannot_be_told(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    access._change_grants(lambda grants: [])  # the roles' IDs are on record, the permissions are not
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and places(conn) == {"Lab", "C1", "ds1", "net"}  # setup always sets the one at the top
    assert role(conn, ROLE) is not None and "Only the computer that ran `vmdeploy access setup` knows" in out


@pytest.mark.parametrize("entry", [None, 5, {}, {"entity": 5}, {"propagate": "yes"}, {"role_id": True}, {"kind": "vim.VirtualDisk"},
                                   {"kind": "no.such.Thing"}, {"entity": ""}])
def test_a_damaged_permission_record_is_left_out(entry):
    good = {"server": "s", "principal": SVC, "kind": "vim.Folder", "entity": "group-v1", "role_id": 7, "propagate": True}
    bad = {**good, **entry} if isinstance(entry, dict) and entry else entry
    access._history_path().write_text(json.dumps({"grants": [bad, good]}), encoding="utf-8")
    assert access.load_grants() == [good]
    access._history_path().write_text(json.dumps({"grants": good}), encoding="utf-8")
    assert access.load_grants() == []


def test_a_removed_permission_that_is_given_again_by_hand_is_not_setups(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE, "CORP\\bob", where="prod")  # so setup's role stays
    assert cli(conn, "remove")[0].exit_code == 0 and places(conn) == {"prod"}
    assert access.load_grants() == [] and [r["name"] for r in access.load_roles()] == [ROLE]


def test_a_removal_that_stops_part_way_is_finished_by_the_next_one(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    am = conn.content.authorizationManager
    real, calls = am.RemoveEntityPermission, []

    def remove(**k):
        calls.append(k)
        if len(calls) == 3:
            raise RuntimeError("connection lost")
        real(**k)

    am.RemoveEntityPermission = remove
    r, out = cli(conn, "remove")
    assert r.exit_code != 0 and "stopped part-way" in out and len(am.perms) == 3 == len(access.load_grants())
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and am.perms == {} and role(conn, ROLE) is None and role(conn, READ) is None
    assert access.load_grants() == [] and access.load_roles() == []


class NamelessAuthManager(FakeAuthManager):
    """Like vcsim: it does not say on which object a permission is."""

    def _nameless(self, perms):
        return [NS(**{**vars(p), "entity": None}) for p in perms]

    def RetrieveRolePermissions(self, roleId):  # noqa: N802, N803
        return self._nameless(super().RetrieveRolePermissions(roleId))

    def RetrieveEntityPermissions(self, entity, inherited):  # noqa: N802
        return self._nameless(super().RetrieveEntityPermissions(entity, inherited))


@pytest.mark.parametrize("extra", [False, True])
def test_on_a_server_that_names_no_objects_only_setups_permissions_go(cli, monkeypatch, extra):
    """The role was deleted there with whatever used it: `failIfUsed` was off as soon as one permission had no object."""
    conn = make_conn()
    am = conn.content.authorizationManager = NamelessAuthManager(ALL_IDS)
    monkeypatch.setattr(access, "_object", lambda c, kind, moid: Entity(moid))
    access.apply(conn, vcenter_plan(conn))
    access.apply(conn, vcenter_plan(conn))  # a rerun knows its own there too
    if extra:
        give(conn, ROLE, SVC, where="admins-folder")
    real, asked = am.RemoveAuthorizationRole, []
    am.RemoveAuthorizationRole = lambda roleId, failIfUsed: asked.append(failIfUsed) or real(roleId, failIfUsed)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and places(conn) == ({"admins-folder"} if extra else set()), r.output
    assert (role(conn, ROLE) is not None) == extra and role(conn, READ) is None and asked and all(asked)
    assert ("an object the server did not name" in out) == extra


def test_an_esxi_host_that_does_not_say_who_made_its_user(cli, monkeypatch):
    """vcsim's: then nothing bears out that the user is setup's, and what it has stays."""
    conn = make_conn(vcenter=False)
    monkeypatch.setattr(access, "_made_by_setup", lambda user: False)
    access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    before = state(conn)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and state(conn) == before and users(conn) == {"vmdeploy"}, r.output
    assert f"Kept role {ROLE}: setup created it, but it is also given to vmdeploy on" in out


def test_an_esxi_host_that_names_no_objects(cli, monkeypatch):
    conn = make_conn(vcenter=False)
    am = conn.content.authorizationManager = NamelessAuthManager(ALL_IDS)
    monkeypatch.setattr(access, "_object", lambda c, kind, moid: Entity(moid))
    access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    r, _out = cli(conn, "remove")
    assert r.exit_code == 0, r.output
    assert am.perms == {} and role(conn, ROLE) is None and users(conn) == {"vmdeploy"}


def test_a_recorded_object_becomes_the_servers_own_again():
    conn = OnServer(content=OnServer(rootFolder=OnServer(_stub=OnServer())))
    for kind in (vim.Folder, vim.ClusterComputeResource, vim.Datastore, vim.dvs.DistributedVirtualPortgroup):
        g = access._grant("s", SVC, kind("x-1"), 7, True)
        assert access._grants_in({"grants": [json.loads(json.dumps(g))]}) == [g]
        made = access._object(conn, g["kind"], g["entity"])
        assert type(made) is kind and made._moId == "x-1" and made._stub is conn.content.rootFolder._stub


def esxi_with_setup():
    """An ESXi host with setup's user and role, and an administrator's own role."""
    conn = make_conn(vcenter=False)
    access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    conn.content.authorizationManager.AddAuthorizationRole(name="Auditor", privIds=["Alarm.Create"])
    return conn


def users(conn):
    return set(conn.content.accountManager.users)


@pytest.mark.parametrize("args", [["vmdeploy"], ["alice", "--delete-user", "vmdeploy"]])
@pytest.mark.parametrize("terminal", [True, False])
def test_delete_user_stops_before_it_connects(monkeypatch, args, terminal):
    """It would end every permission of the user, also those that nobody is shown. Scripts that still pass it are told."""
    from typer.testing import CliRunner

    from vsphere_vm_deployment import cli as commands

    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(commands, "_connect", lambda *a: pytest.fail("connected"))
    r = CliRunner().invoke(commands.app, ["access", "remove", "--delete-user", *args, *([] if terminal else ["--yes"])])
    out = " ".join(r.output.split())
    assert r.exit_code == 2 and "--delete-user is no longer available, and nothing was changed" in out, r.output
    assert access.UNSEEN in out and access.BY_HAND["user"] in out


def test_the_help_does_not_offer_to_delete_a_user():
    from typer.testing import CliRunner

    from vsphere_vm_deployment import cli as commands

    assert "--delete-user" not in CliRunner().invoke(commands.app, ["access", "remove", "--help"]).output


STILL_HAS = "Permissions these accounts still have:"


@pytest.mark.parametrize(("who", "group", "named"), [
    ("vmdeploy", False, True), ("vmdeploy", True, False), ("alice", False, False), ("CORP\\vmdeploy", False, False)])
def test_remove_says_what_the_user_can_still_use(cli, who, group, named):
    """The permission is not setup's, so it stays, and with it what the user can do."""
    conn = esxi_with_setup()
    give(conn, "Auditor", who, group=group, where="someones-vm")
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and users(conn) == {"vmdeploy"} and places(conn) == {"someones-vm"}, r.output
    assert role(conn, ROLE) is None
    assert (f"{STILL_HAS} vmdeploy: role Auditor on ManagedEntity someones-vm. Check them in the ESXi Host Client" in out) == named
    assert (f"{STILL_HAS} none that your account sees." in out) != named
    assert "Local ESXi user vmdeploy" in out and access.BY_HAND["user"] in out


# ------------------------------------------------------------------------------------------ the ESXi user, in a later run
HIDDEN = "your account sees no permission of it, but it may have one that is hidden, or access through a group"
ELSEWHERE = "Users of the host that a setup from another computer made are not known here."


def recorded(**changes):
    """Change every entry of the record of accounts on this computer; None takes a value away."""
    access._change_history(lambda accounts, roles: (
        [{k: v for k, v in {**e, **changes}.items() if v is not None} for e in accounts], roles))


def after_a_removal(cli):
    conn = esxi_with_setup()
    r, _out = cli(conn, "remove")
    assert r.exit_code == 0 and conn.content.authorizationManager.perms == {}, r.output
    return conn


def test_a_later_removal_still_names_the_user_that_stays(cli):
    """The plan and the report took the user from the permission that is removed: the next run said nothing of it."""
    conn = after_a_removal(cli)
    before = state(conn), users(conn), access.load_history()
    for _ in range(2):
        r, out = cli(conn, "remove")
        assert r.exit_code == 0 and "No access created by" in out, r.output
        assert f"- Local ESXi user vmdeploy: {HIDDEN}. To delete it: {access.BY_HAND['user']}." in out and ELSEWHERE in out
    assert (state(conn), users(conn), access.load_history()) == before


def test_the_user_of_a_setup_that_failed_is_named_too(cli):
    conn = make_conn(vcenter=False, fail_on_grant=1)
    with pytest.raises(VmDeployError):
        access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and f"- Local ESXi user vmdeploy: {HIDDEN}. " in out, r.output


def test_a_user_that_someone_deleted_is_not_named(cli):
    conn = after_a_removal(cli)
    del conn.content.accountManager.users["vmdeploy"]
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and "Local ESXi user" not in out and ELSEWHERE in out, r.output


def test_a_user_of_whom_nothing_can_be_read_is_named(cli):
    conn = after_a_removal(cli)

    def fail(**k):
        raise vim.fault.NoPermission(msg="Permission to perform this operation was denied.")

    conn.content.userDirectory.RetrieveUserGroups = fail
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and "Local ESXi user vmdeploy: whether it still exists could not be read (Permission to perform" in out
    # The host's ID is known, but not whether someone deleted the user and made another one.
    assert f"operation was denied.); {NOT_LOOKED_UP}{ANOTHER}. {IF_IT_IS}" in out and BY_ADDRESS not in out, r.output
    assert f"To delete it: {access.BY_HAND['user']}" not in out


def test_the_access_that_a_user_has_by_now_is_named(cli):
    conn = after_a_removal(cli)
    give(conn, "Auditor", "vmdeploy", where="db01")
    r, out = cli(conn, "remove")
    assert "Local ESXi user vmdeploy: it still has access (vmdeploy: role Auditor on ManagedEntity db01). To" in out, r.output
    cannot_list(conn.content.authorizationManager)
    r, out = cli(conn, "remove")
    assert "Local ESXi user vmdeploy: what access it has could not be read. To" in out, r.output


def test_a_user_that_the_host_does_not_call_setups_is_named_as_uncertain(cli):
    """Deleted by hand, and someone made another one of that name; or a host that reports no descriptions."""
    conn = after_a_removal(cli)
    conn.content.accountManager.users["vmdeploy"] = "Backup operator"
    r, out = cli(conn, "remove")
    assert f"{HIDDEN}; the host does not describe it as made by setup{ANOTHER}. {IF_IT_IS}" in out, r.output


@pytest.mark.parametrize(("changes", "named"), [
    ({}, True), ({"role": None}, True), ({"role": "team-b"}, False), ({"server": None}, True),
    ({"endpoint": "192.0.2.9:443"}, True),  # the same host under another address
    ({"server": "99999999-2222-3333-4444-555555555555"}, False), ({"server": None, "endpoint": "other.example.com:443"}, False),
    ({"server": None, "endpoint": "VC.example.com:443"}, True), ({"server": 5}, False)])
def test_only_users_of_this_host_and_role_are_named(cli, changes, named):
    conn = after_a_removal(cli)
    recorded(**changes)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and ("Local ESXi user vmdeploy" in out) == named, r.output


BY_ADDRESS = "the record was matched to this host by its address only, which another host may have by now"
NOT_LOOKED_UP = "whether it is still the one that setup made is not known"
ANOTHER = ", so it may be another user of the same name"
IF_IT_IS = f"To delete it, if it is the one that setup made: {access.BY_HAND['user']}."


@pytest.mark.parametrize("unknown", ["in the record", "now"])
def test_a_user_that_is_matched_by_the_hosts_address_is_named_as_uncertain(cli, monkeypatch, unknown):
    """Another host may have the address by now, with a user of the same name."""
    from vsphere_vm_deployment import inventory

    conn = after_a_removal(cli)
    r, out = cli(conn, "remove")
    assert BY_ADDRESS not in out and IF_IT_IS not in out and ANOTHER not in out, r.output
    if unknown == "now":
        monkeypatch.setattr(inventory, "server_uuid", lambda conn: None)
    else:
        recorded(server=None)
    r, out = cli(conn, "remove")
    assert f"Local ESXi user vmdeploy: {HIDDEN}; {BY_ADDRESS}{ANOTHER}. {IF_IT_IS}" in out, r.output
    conn.content.accountManager.users["vmdeploy"] = "Backup operator"
    r, out = cli(conn, "remove")
    assert f"{BY_ADDRESS}, and the host does not describe it as made by setup{ANOTHER}. {IF_IT_IS}" in out, r.output

    def fail(**k):
        raise vim.fault.NoPermission(msg="Permission denied.")

    conn.content.userDirectory.RetrieveUserGroups = fail
    r, out = cli(conn, "remove")
    assert f"whether it still exists could not be read (Permission denied.); {BY_ADDRESS}, and {NOT_LOOKED_UP}{ANOTHER}. {IF_IT_IS}" in out, r.output


@pytest.mark.parametrize("certain_first", [True, False])
def test_one_record_with_the_hosts_id_is_enough(cli, certain_first):
    conn = after_a_removal(cli)
    [entry] = access.load_history()
    both = [entry, {**entry, "server": None}]
    access._change_history(lambda accounts, roles: (both if certain_first else both[::-1], roles))
    r, out = cli(conn, "remove")
    assert out.count("- Local ESXi user vmdeploy: ") == 1 and BY_ADDRESS not in out, r.output


def test_a_removal_for_a_second_user_names_the_first_one_too(cli):
    conn = after_a_removal(cli)
    access.apply(conn, access.build_esxi_plan(conn, username="second", role_name=ROLE))
    r, out = removal(cli, conn)
    plan, report = out.split(IF_NOBODY)
    assert r.exit_code == 0 and users(conn) == {"vmdeploy", "second"}, r.output
    for part in (plan, report):
        assert part.count("Local ESXi user second") == part.count("Local ESXi user vmdeploy") == 1
    assert "Local ESXi user second: whether it is used for anything else is not known here." in report and ELSEWHERE not in out


def test_a_user_is_named_when_its_role_was_kept(cli):
    conn = esxi_with_setup()
    give(conn, ROLE, "alice")
    for _ in range(2):
        r, out = cli(conn, "remove")
        assert r.exit_code == 0 and role(conn, ROLE) and out.count("- Local ESXi user vmdeploy: ") == 1, r.output
    assert "Kept role vmdeploy-deployer: " in out and "Local ESXi user alice" not in out


def test_a_vcenter_removal_names_no_local_user(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    conn.content.accountManager.users[SVC] = "Deploy account"  # vCenter's directory knows it too
    cli(conn, "remove")
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and "No access created by" in out and "Local ESXi user" not in out and ELSEWHERE not in out, r.output


def cannot_list(am):
    def fail():
        raise vim.fault.NoPermission()

    am.RetrieveAllPermissions = fail


def gives_no_list(am):
    am.RetrieveAllPermissions = lambda: None


def no_read_access_at_the_top(am):
    am.sees_all = False


def lists_not_even_setups_own(am):
    am.RetrieveAllPermissions = lambda: []


PARTIAL = [cannot_list, gives_no_list, no_read_access_at_the_top, lists_not_even_setups_own]


def test_the_report_says_that_a_permission_changed_meanwhile_is_still_there(cli):
    conn = esxi_with_setup()

    def change(conn):
        perms = conn.content.authorizationManager.perms
        [(place, perm)] = perms.items()
        perms[place] = NS(**{**vars(perm), "propagate": False})

    r, out = removal(cli, conn, meanwhile=change)
    assert r.exit_code == 0 and "was changed by someone else in the meantime, so it was kept" in out, r.output
    assert f"{STILL_HAS} vmdeploy: role {ROLE} on ManagedEntity root." in out and "Local ESXi user vmdeploy: whether it is used" in out


@pytest.mark.parametrize("partial", PARTIAL)
def test_a_local_user_stays_whatever_is_seen_of_its_permissions(cli, partial):
    conn = esxi_with_setup()
    partial(conn.content.authorizationManager)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and users(conn) == {"vmdeploy"}, r.output
    assert role(conn, ROLE) is None and conn.content.authorizationManager.perms == {}  # what is setup's goes all the same
    assert (f"{STILL_HAS} could not be read. Check them in the ESXi Host Client" in out) == (partial in (cannot_list, gives_no_list))
    assert "one on an object that is hidden from your account and one through a group are not listed here" in out


def test_a_permission_whose_role_is_not_listed_is_named_too():
    conn = make_conn()
    am = conn.content.authorizationManager
    am.perms[Entity("db01"), SVC.lower()] = NS(entity=Entity("db01"), principal=SVC, group=False, roleId=77, propagate=False)
    assert access.remaining_permissions(conn, ["vsphere.local\\SVC-deploy"]) == [f"{SVC}: role with ID 77 on ManagedEntity db01"]
    assert access.remaining_permissions(conn, ["VSPHERE.LOCAL\\other"]) == []


def test_the_report_names_a_role_that_stays_and_who_has_it(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE, "CORP\\bob", where="prod")
    r, out = cli(conn, "remove")
    report = out.split("Still there, for you to delete by hand if nobody uses it:")[1]
    assert f"Role {ROLE}: setup created it, but it is also given to CORP\\bob on ManagedEntity prod" in report, r.output
    assert "Manage it in the vSphere Client (Administration > Access Control > Roles)" in report


def test_remove_says_what_a_vcenter_account_can_still_use(cli):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, "Auditor", SVC, where="prod", privileges=["Alarm.Create"])
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and places(conn) == {"prod"}, r.output
    assert f"{STILL_HAS} {SVC}: role Auditor on ManagedEntity prod. Check them in the vSphere Client" in out
    assert "a global permission and one through a group are not listed here" in out
    assert f"The account itself: {SVC}. " in out
    assert "cannot delete vCenter Single Sign-On users" in out


def has_access(am):
    am.SetEntityPermissions(Entity("x"), [NS(principal=SVC, group=False, roleId=-2, propagate=True)])


def has_access_under_its_short_domain(am):
    am.SetEntityPermissions(Entity("x"), [NS(principal="VSPHERE\\svc-deploy", group=False, roleId=-2, propagate=True)])


def lists_no_roles(am):
    has_access(am)
    am._roles = {}


@pytest.mark.parametrize("change", [has_access, has_access_under_its_short_domain])
def test_a_folder_whose_account_has_access_belongs_to_another_setup(monkeypatch, change):
    conn = make_conn()
    change(conn.content.authorizationManager)
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("svc-vms"), 2, SVC, ROLE, set())])
    found = access.find_existing(conn)
    assert found.folders == [] and found.other_folders == [("svc-vms", SVC)]


def test_a_folder_whose_label_names_no_account_is_not_taken_for_this_setups(monkeypatch):
    conn = make_conn()
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("old"), 2, "", "", set())])
    found = access.find_existing(conn)
    assert found.folders == [] and found.others() == "old (for an unknown account)"


NOT_READ = f"whether {SVC}, for whom setup made it, still has access could not be read"
NOT_SEEN = f"your account sees no access of {SVC}, for whom setup made it, but it may have some that is hidden, global or through a group"


@pytest.mark.parametrize(("sees", "says"), [
    (lambda am: None, NOT_SEEN), (no_read_access_at_the_top, NOT_SEEN), (cannot_list, NOT_READ), (gives_no_list, NOT_READ),
    (lists_no_roles, NOT_READ)])
def test_a_left_folder_is_named_with_what_is_known_of_its_account(cli, with_folder, sees, says):
    """An account that is not seen to have access may have it. Read access at the top does not rule that out."""
    removal(cli, with_folder)
    sees(with_folder.content.authorizationManager)
    before = everything(with_folder)
    for args in ((), ("--delete-vms",)):
        r, out = cli(with_folder, "remove", *args)
        assert r.exit_code == 0 and everything(with_folder) == before, r.output
        assert f"- VM folder Deploy: it looks empty to your account; {says}. To delete it: {access.BY_HAND['folder']}" in out
        assert NOTHING in out and "was removed before" not in out


def test_what_is_known_of_the_account_is_said_only_when_none_of_its_access_is_taken_away(cli, with_folder):
    _r, out = removal(cli, with_folder)
    assert "VM folder Deploy: it looks empty to your account. To delete it: " in out and "for whom setup made it" not in out


def test_a_folder_left_by_an_earlier_remove_is_still_setups_when_its_role_was_kept(monkeypatch):
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    give(conn, ROLE, "CORP\\operators", group=True, where="prod")
    monkeypatch.setattr(access, "_marked_folders", lambda c: [(Entity("svc-vms"), 2, SVC, ROLE, set())])
    found = access.find_existing(conn)
    assert [name for _f, name, _n in found.folders] == ["svc-vms"]
    access.remove(conn, found)  # the folder still holds VMs, so it stays
    again = access.find_existing(conn)
    assert [name for _f, name, _n in again.folders] == ["svc-vms"] and again.other_folders == []


def test_a_role_given_to_someone_after_the_plan_is_kept():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    found = access.find_existing(conn)
    assert ROLE in found.roles
    give(conn, ROLE, "CORP\\bob", where="prod")
    done = access.remove(conn, found)
    [left] = conn.content.authorizationManager.perms.values()
    assert left.principal == "CORP\\bob" and f"Role {ROLE}" not in done and f"Role {READ}" in done
    assert [(k.name, "CORP\\bob" in k.why()) for k in found.kept] == [(ROLE, True)]


def test_the_server_has_the_last_word_on_a_role_in_use():
    """Given to someone between the last look and the deletion: failIfUsed makes the server refuse."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    found = access.find_existing(conn)
    am, looked = conn.content.authorizationManager, []
    real = am.RetrieveRolePermissions

    def look(roleId):  # noqa: N803
        seen = real(roleId)
        if not looked and roleId == found.main_id:
            looked.append(roleId)
            give(conn, ROLE, "CORP\\bob", where="prod")
        return seen

    am.RetrieveRolePermissions = look
    access.remove(conn, found)
    assert role(conn, ROLE) is not None and [p.principal for p in am.perms.values()] == ["CORP\\bob"]


def test_an_account_vcenter_names_with_its_short_domain_is_still_setups():
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn, "svc@corp.example.com"))
    for p in conn.content.authorizationManager.perms.values():
        p.principal = "CORP\\svc"
    found = access.find_existing(conn)
    assert found.kept == [] and len(found.permissions) == 5
    assert not access._same_account("OTHER\\svc", "corp.example.com\\svc")
    assert not access._same_account("corp.example.net\\svc", "corp.example.com\\svc")
    assert not access._same_account("svc", "corp.example.com\\svc")


def test_a_setup_that_cannot_be_recorded_is_rolled_back(monkeypatch):
    """Unrecorded, its roles could not be told from anyone else's later."""
    conn = make_conn()
    before = state(conn)

    def fail(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(access, "record_setup", fail)
    with pytest.raises(VmDeployError, match="while recording the setup on this computer"):
        access.apply(conn, vcenter_plan(conn))
    assert state(conn) == before


@pytest.mark.parametrize("vcenter", [True, False])
def test_the_setup_command_stops_before_any_question(cli, vcenter):
    conn = make_conn(vcenter=vcenter)
    give(conn, ROLE, "operators", group=True, privileges=["VirtualMachine.Interact.PowerOn"])
    before = state(conn)
    r, out = cli(conn, "setup", "--user", "deployer", "--no-remember")
    assert state(conn) == before and conn.content.accountManager.users == {}
    assert r.exit_code == 2 and "already exists on this server" in out and "Nothing was changed" in out


def test_setup_and_remove_on_an_esxi_host_still_work(cli):
    conn = make_conn(vcenter=False)
    r, out = cli(conn, "setup", "--user", "deployer", "--no-remember", "--new-profile", "esx-deployer")
    assert r.exit_code == 0, r.output
    assert list(conn.content.accountManager.users) == ["deployer"] and role(conn, ROLE)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0, r.output
    assert list(conn.content.accountManager.users) == ["deployer"] and role(conn, ROLE) is None
    assert conn.content.authorizationManager.perms == {} and "Local profile esx-deployer" in out
    [entry] = access.load_history()
    assert entry["removed"] and entry["created_by_vmdeploy"]  # `access audit` names the user as long as it exists
    before = state(conn)
    r, out = cli(conn, "remove")
    assert r.exit_code == 0 and "No access created by" in out and "Local ESXi user deployer: " in out, r.output
    r, out = cli(conn, "setup", "--user", "deployer", "--no-remember")  # the user is in the way, and is not taken over
    assert r.exit_code == 2 and "already exists on this host. Nothing was changed." in out and state(conn) == before
    assert access.BY_HAND["user"] in out and "--user" in out
    r, out = cli(conn, "setup", "--user", "deployer2", "--no-remember")
    assert r.exit_code == 0 and role(conn, ROLE), r.output


# ------------------------------------------------------------------------------------------ interrupted setup
class Folder(Entity):
    def __init__(self, name, parent=None):
        super().__init__(name)
        self.parent, self.childEntity, self.customValue = parent, [], []
        if parent is not None:
            parent.childEntity.append(self)

    def CreateFolder(self, name):  # noqa: N802 - vSphere API names
        return Folder(name, self)

    def deleted_by_someone(self):
        self.parent.childEntity.remove(self)
        self.parent = None

    def inside(self):
        """Everything in it, at any depth."""
        return [x for c in self.childEntity for x in (c, *(c.inside() if isinstance(c, Folder) else ()))]


Folder.__name__ = "vim.Folder"  # pyVmomi's name, as in setup's record


MARK, SERVER = "[deployed-by: vsphere-vm-deployment]", "11111111-2222-3333-4444-555555555555"


def notes_of(vm, account=SVC, server=SERVER, uuid=None):
    """What vmdeploy writes into the Notes of a VM."""
    return f"{MARK}\nversion: 0.2.0\naccount: {account}\nserver: {server}\ninstance-uuid: {uuid or 'id-of-' + vm}"


class Vm(Entity):
    def __init__(self, name, parent=None, notes=None):
        super().__init__(name)
        self.parent, self.customValue = parent, []
        setattr(self, "config.annotation", notes_of(name) if notes is None else notes)
        setattr(self, "config.instanceUuid", f"id-of-{name}")
        setattr(self, "config.hardware.device", [])
        self.runtime = NS(powerState=vim.VirtualMachinePowerState.poweredOn)
        if parent is not None:
            parent.childEntity.append(self)

    def PowerOffVM_Task(self):  # noqa: N802
        self.runtime.powerState = vim.VirtualMachinePowerState.poweredOff

    def Destroy_Task(self):  # noqa: N802
        if self.runtime.powerState == vim.VirtualMachinePowerState.poweredOn:
            raise vim.fault.InvalidPowerState()
        self.parent.childEntity.remove(self)


class Reads:
    """The bulk reads of an inventory of these fakes. The server can refuse a property of an object, or leave it out."""

    def __init__(self, monkeypatch):
        from vsphere_vm_deployment import inventory

        self.refuses, self.omits = set(), set()  # (name of the object, property)
        self.hides = set()  # names of objects that are denied to this account: they are in no list, and nothing says so
        self.fails = None  # the kind of object of which a bulk read fails
        monkeypatch.setattr(inventory, "collect", self.collect)
        monkeypatch.setattr(inventory, "properties_of", self.properties_of)

    def read(self, o, paths, refused):
        no = {(o.name, x) for x in paths} & self.refuses
        if refused is not None:
            refused += [(o, x) for _name, x in no]
        got = {x: getattr(o, x) for x in paths if hasattr(o, x) and (o.name, x) not in no | self.omits}
        if "childEntity" in got:
            got["childEntity"] = [c for c in got["childEntity"] if c.name not in self.hides]
        return got

    def collect(self, conn, kind, paths, *, root=None, strict=False, refused=None):
        if kind is self.fails:
            raise RuntimeError("session expired")
        kinds = {vim.Folder: Folder, vim.VirtualMachine: Vm, vim.ManagedEntity: Entity}[kind]
        return [(o, self.read(o, paths, refused)) for o in (root or conn.content.rootFolder).inside()
                if isinstance(o, kinds) and o.name not in self.hides]

    def properties_of(self, conn, kind, objs, paths, *, refused=None):
        assert kind is vim.Folder
        for o in objs:
            if o is not conn.content.rootFolder and o.parent is None:
                raise vmodl.fault.ManagedObjectNotFound(obj=vim.Folder("group-v1"))
        return {o._moId: self.read(o, paths, refused) for o in objs}


class FakeFields(OnServer):
    def __init__(self):
        self.field = []

    def AddCustomFieldDef(self, name, moType=None, **_):  # noqa: N802, N803
        self.field.append(NS(name=name, key=9, managedObjectType=moType))
        return self.field[-1]

    def SetField(self, entity, key, value):  # noqa: N802
        entity.customValue = [v for v in entity.customValue if v.key != key] + [NS(key=key, value=value)]


@pytest.fixture
def setup_server(monkeypatch):
    """A server for a whole setup (new folder, all four roles) on which the nth change can go wrong: `stop(n, error,
    done)` raises `error` at that change, `done` says whether the server had already made it (its answer is lost). It returns the
    list of all changes from then on, by the name of the method, which grows as they are made. So does `conn.changes()`."""
    monkeypatch.setattr(access, "wait_task", lambda task, **k: task)

    def make(vcenter=True):
        conn = make_conn(vcenter=vcenter)
        c = conn.content
        c.rootFolder = Folder("root")
        lab = Folder("Lab", c.rootFolder)
        c.customFieldsManager = FakeFields()
        c.viewManager = OnServer(CreateContainerView=lambda root, *a: OnServer(view=[f for f in root.inside() if isinstance(f, Folder)],
                                                                               Destroy=lambda: None))
        conn.reads = Reads(monkeypatch)
        if vcenter:
            plan = access.build_vcenter_plan(
                conn, principal="svc-deploy@vsphere.local", role_name=ROLE, folder=("/Lab/Deploy", None),
                compute=("Host h1", Entity("h1")), datastores=[("ds1", Entity("ds1"))], networks=[("net", Entity("net"))],
                image_datastores=[("library", Entity("library"))], browse_datastores=[("other", Entity("other"))])
            plan.new_folder = (lab, "Deploy")
        else:
            plan = access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE)
        conn.lab, made = lab, []

        def stop(at=0, error=None, done=False):
            for owner in (FakeAuthManager, FakeAccounts, FakeDirectory, Folder, Vm, FakeFields):
                for name, real in [*vars(owner).items()]:
                    if name[0].isupper() and not name.startswith(READS):
                        def call(self, *a, _real=real, _name=name, **k):
                            made.append(_name)
                            if len(made) == at and not done:
                                raise error
                            out = _real(self, *a, **k)
                            if len(made) == at:
                                raise error
                            return out
                        monkeypatch.setattr(owner, name, call)
            return made
        conn.changes = stop
        return conn, plan, stop
    return make


def plain(x):
    """What something on the server holds, as data to compare: every attribute that it has, whatever it is called."""
    if isinstance(x, OnServer):
        return f"-> {vars(x).get('_moId', type(x).__name__)}"  # it has entries of its own: see on_server
    if isinstance(x, list):
        return sorted(map(plain, x), key=repr)
    return {name: plain(value) for name, value in vars(x).items()} if isinstance(x, NS) else x


def on_server(conn):
    """All that the server holds, as {where it is: what it is}. No kind of thing and no attribute is picked by its name here, so none is
    forgotten. Left out are only the two numbers that the fake counts its calls with, and methods that a test replaced."""
    def holds(x, *but):
        return [(name, value) for name, value in vars(x).items() if name not in but and not callable(value)]

    things, root = {}, conn.content.rootFolder
    for manager, x in holds(conn.content, "rootFolder"):
        for name, value in holds(x, "_next", "grants"):
            each = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else [("", value)]
            things |= {(manager, name, *map(plain, key if isinstance(key, tuple) else (key,))): plain(one) for key, one in each}
    for folder, o in [(None, root), *((f, o) for f in (root, *root.inside()) if isinstance(f, Folder) for o in f.childEntity)]:
        things["inventory", plain(folder), plain(o)] = {name: plain(value) for name, value in holds(o, "childEntity")}
    return things


def everything(conn):
    """What is on the server, and what vmdeploy keeps on this computer: its records about access, and its other files."""
    files = {f.name: f.read_bytes() for f in paths.config_dir().iterdir() if f.name not in ("access_history.json", ".vmdeploy.lock")}
    return on_server(conn), access.load_history(), access.load_roles(), access.load_grants(), files


def others(conn, where):
    """What others have on the server: a role that two of them were given, one for an object and what is in it, the other just for an object
    that the setup is about too (`where`); a role that nobody was given, a folder with a VM, a custom attribute with a value, and a local
    user with a password."""
    give(conn, "Operators", "CORP\\operators", where="prod", group=True, privileges=["VirtualMachine.Interact.PowerOn"])
    give(conn, "Operators", "CORP\\bob", where=where, inside=False)
    conn.content.authorizationManager.AddAuthorizationRole(name="Unused", privIds=["Alarm.Create"])
    vm, fields, accounts = Vm("app01", Folder("Old", conn.lab)), conn.content.customFieldsManager, conn.content.accountManager
    setattr(vm, "config.hardware.device", [NS(key=2000, fileName="[ds1] app01/app01.vmdk")])
    fields.field.append(NS(name="Owner", key=3, managedObjectType=vim.VirtualMachine))
    fields.SetField(vm, 3, "Alice")
    accounts.users["backup"], accounts.passwords["backup"] = "Backup software", "synthetic-backup"


def besides(before, conn, allowed, permissions, folder=None, attribute=False, user=None):
    """The server as it was `before` (see on_server), and besides only this: roles that allow just what `allowed` says; permissions as
    (object, account, role, does it also apply to what is inside); the new folder with this label ("": without one); the custom
    attribute; a user as (name, password)."""
    ids = {name: role(conn, name).roleId for name in allowed}
    new = {("authorizationManager", "_roles", ids[name]): {"roleId": ids[name], "name": name, "privilege": sorted(privileges)}
           for name, privileges in allowed.items()}
    new |= {("authorizationManager", "perms", f"-> {on}", who.lower()): {
        "entity": f"-> {on}", "principal": who, "group": False, "roleId": ids[name], "propagate": inside} for on, who, name, inside in permissions}
    if folder is not None:
        new["inventory", "-> Lab", "-> Deploy"] = {"name": "Deploy", "_moId": "Deploy", "parent": "-> Lab",
                                                   "customValue": [{"key": 9, "value": folder}] if folder else []}
    if attribute:
        new["customFieldsManager", "field", 1] = {"name": "vmdeploy", "key": 9, "managedObjectType": vim.Folder}
    if user is not None:
        new |= {("accountManager", "users", user[0]): access.LOCAL_USER_MARKER, ("accountManager", "passwords", user[0]): user[1]}
    assert not before.keys() & new.keys()
    return before | new


def test_what_the_server_does_not_have_is_seen(setup_server):
    """The program may catch the error and go on, so the error alone is not enough."""
    conn, _plan, _stop = setup_server(True)
    c, vm = conn.content, Vm("app01", conn.lab)
    tries = [(conn, "si"), (c, "fileManager"), (conn.lab, "Rename_Task"), (conn.lab, "setCustomValue"), (conn.lab, "_InvokeMethod"),
             (vm, "ReconfigVM_Task"), (vm, "startDpuFailover"), (c.accountManager, "UpdateUser"), (c.userDirectory, "anything"),
             (c.authorizationManager, "ResetEntityPermissions"), (c.customFieldsManager, "RemoveCustomFieldDef"),
             (c.sessionManager, "TerminateSession"), (c.viewManager.CreateContainerView(conn.lab), "ResetListView")]
    assert not any(hasattr(x, name) for x, name in [*tries, (vm, "parentVApp")])
    named = vmodl.fault.ManagedObjectNotFound(obj=vim.Folder("group-v1")).obj  # as an error names it
    for call in (lambda: named.Rename_Task(newName="another"), lambda: named.name):
        with pytest.raises(AttributeError):
            call()
    seen = [*MISSED]
    MISSED.clear()  # this is not a test of the program
    assert seen == [*(name for _x, name in tries), "InvokeMethod", "InvokeAccessor"]


def test_a_change_of_anything_on_the_server_is_seen(setup_server):
    """What the tests below compare before and after has every attribute of every object in it."""
    conn, plan, _stop = setup_server(True)
    others(conn, "ds1")
    access.apply(conn, plan)
    before, c = on_server(conn), conn.content
    for x in [*vars(c).values(), *c.rootFolder.inside(), *c.authorizationManager._roles.values(), *c.authorizationManager.perms.values(),
              *c.customFieldsManager.field, *(value for o in c.rootFolder.inside() for value in o.customValue)]:
        for name, value in [*vars(x).items()]:
            another = [Vm("another")] if value == [] else {"another": 1} if value == {} else type(value)() if isinstance(value, list | dict) else "another"
            setattr(x, name, another)
            assert (on_server(conn) != before) == (name not in ("_next", "grants")), (x, name)
            setattr(x, name, value)
    assert on_server(conn) == before


LISTED = [  # what the list of a setup says, and the object that it is about
    ("Top of the inventory (read-only, to discover it)", READ, "yes", "root"), ("New VM folder /Lab/Deploy (created by vmdeploy)", ROLE, "yes", "Deploy"),
    ("Host h1 (placement only)", ROLE, "no", "h1"), ("Datastore ds1", ROLE, "no", "ds1"), ("Network net", ROLE, "no", "net"),
    ("Image datastore library (find and copy ISO/OVA files)", ROLE + "-images", "no", "library"),
    ("Datastore other (see image files)", ROLE + "-browse", "no", "other")]


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_setup_on_a_vcenter_lists_every_permission_before_it_asks(cli, setup_server, monkeypatch, answer):
    """The administrator agrees to this list. Without a yes, nothing is changed. With a yes, these permissions are set, the roles allow
    what the documentation lists, and that is all: what others have is as it was, and nothing else was changed on the way. Which
    rights the account has besides, through a group or from higher up, only a server can say: this one does not, and the plan says so."""
    from vsphere_vm_deployment import inventory, isolib

    conn, _plan, stop = setup_server(True)
    others(conn, "ds1")
    before, made = everything(conn), stop()  # `made`: every change, as it is made
    dc = inventory.DatacenterInventory(
        "DC", OnServer(), OnServer(), hosts={"h1": NS(cluster=None, obj=OnServer(parent=Entity("h1")))}, folders={"/": conn.content.rootFolder, "/Lab": conn.lab},
        datastores={n: inventory.DatastoreInfo(n, Entity(n), "VMFS", 10, 5, 0, True, "normal", {"h1"}) for n in ("ds1", "library", "other")},
        networks={"net": inventory.NetworkInfo("net", Entity("net"), "standard")})
    monkeypatch.setattr(inventory, "discover", lambda conn: inventory.Inventory({"DC": dc}, True))
    monkeypatch.setattr(isolib, "find_images", lambda dc: [NS(datastore="library")])
    r, out = cli(conn, "setup", "--datacenter", "DC", "--user", "svc-deploy@vsphere.local", "--new-folder", "/Lab/Deploy", "--compute", "h1",
                 "--datastore", "ds1", "--network", "net", "--image-datastore", "all", "--new-profile", "svc", "--no-remember",
                 answers=[("Create this access?", answer)])
    plan, (shown, _question, _after) = shown_before("Create this access?", out), r.output.partition("Create this access?")
    # with its titles: most consoles draw them between heavy lines, older Windows ones between the same lines as the rest
    rows = [tuple(cell.strip() for cell in line[1:-1].replace("┃", "│").split("│")) for line in shown.splitlines() if line[:1] in ("│", "┃")]
    assert rows == [("Granted on", "Role", "Also applies to objects inside"), *(row[:3] for row in LISTED)], r.output
    allowed = documented_roles()
    for text in (f"Account: {SVC}", f"Role {ROLE}: {len(allowed[ROLE])} deploy privileges (docs/least-privilege.md lists them)",
                 f"Could not check whether {SVC} already has rights through a group or a permission higher up",
                 'New VM folder: /Lab/Deploy, labelled in the vSphere Client (Custom Attributes: vmdeploy = "Created by vmdeploy access setup")',
                 "the account can list and read the files there", "also lets it rename or delete files",
                 "Deploy rights apply only to VMs in /Lab/Deploy and its subfolders", "Local profile: svc"):
        assert text in plan
    assert r.exit_code == (0 if answer == "yes" else 130), r.output
    if answer != "yes":
        assert made == [] and everything(conn) == before and profiles() == []
        return
    assert Counter(made) == {"AddAuthorizationRole": len(allowed), "SetEntityPermissions": len(LISTED), "CreateFolder": 1, "AddCustomFieldDef": 1, "SetField": 1}
    [label] = find(conn, "Deploy").customValue
    assert label.value.startswith(f"Created by vmdeploy access setup for {SVC}; role {ROLE}; ")
    assert on_server(conn) == besides(before[0], conn, allowed, {(on, SVC, name, inside == "yes") for _what, name, inside, on in LISTED},
                                      folder=label.value, attribute=True)
    assert profiles() == [("svc", "vc.example.com", 443, "password", "svc-deploy@vsphere.local", False)]


@pytest.mark.parametrize(("answer", "works"), [("yes", True), ("yes", False), ("no", True), (None, True)])
def test_the_password_of_a_new_user_is_saved_only_after_a_yes(cli, monkeypatch, answer, works):
    """Otherwise it is shown, once, at the end: with a no, with --yes alone, and when the keychain does not take it."""
    from vsphere_vm_deployment import credentials

    saved, conn = [], make_conn(vcenter=False)
    monkeypatch.setattr(credentials, "keychain_available", lambda: True)
    monkeypatch.setattr(credentials, "set_secret", lambda profile, value: saved.append((profile.name, value)) or works)
    r, out = cli(conn, "setup", "--user", "deployer", "--new-profile", "esx", answers=answer and [
        ("Save the generated password in the OS keychain?", answer), ("Create this access?", "yes")])
    password, kept = conn.content.accountManager.passwords["deployer"], answer == "yes" and works
    assert r.exit_code == 0 and saved == [("esx", password)] * (answer == "yes"), r.output
    assert out.count(password) == (0 if kept else 1) and (f"Password for deployer: {password} Shown once." in out) == (not kept)
    assert ("Local profile: esx (password in the OS keychain)" in out) == (answer == "yes")
    assert profiles() == [("esx", "vc.example.com", 443, "password", "deployer", kept)]


@pytest.mark.parametrize("vcenter", [True, False])
@pytest.mark.parametrize("done", [False, True])
@pytest.mark.parametrize("error", [KeyboardInterrupt(), RuntimeError("connection lost")])
@pytest.mark.parametrize("at", range(1, 16))
def test_a_setup_stopped_at_any_change_leaves_no_access_and_names_what_stays(setup_server, vcenter, done, error, at):
    """Ctrl+C left every role, user, folder and permission made so far behind, without a word. What others have stays as it was, and
    nothing is changed on the way but what this setup made."""
    conn, plan, stop = setup_server(vcenter)
    others(conn, "ds1" if vcenter else "root")
    before = everything(conn)
    made = stop(at, error, done)
    try:
        access.apply(conn, plan)
    except VmDeployError as e:
        assert ("cancelled" in e.message) == isinstance(error, KeyboardInterrupt)
        (server, *records), what = everything(conn), made[at - 1]
        by_setup, lost = made[:at if done else at - 1], done and what == "AddAuthorizationRole"
        assert Counter(made[at:]) == Counter(RemoveEntityPermission=by_setup.count("SetEntityPermissions"),
                                             RemoveAuthorizationRole=by_setup.count("AddAuthorizationRole") - lost)
        if "Everything created so far was removed again" in e.hint:
            assert (server, *records) == before and "Still there" not in e.hint
            return
        if lost:  # the answer: the role may be someone else's, so it is named and left
            [new] = [name for name in documented_roles() if role(conn, name)]
            assert f"a role {new} is there now" in e.hint and "vmdeploy access remove" in e.hint
            assert server == besides(before[0], conn, {new: documented_roles()[new]}, ())
            return
        folder, attribute, user = ("CreateFolder" in by_setup, "AddCustomFieldDef" in by_setup, "CreateUser" in by_setup)
        labels = [v.value for v in find(conn, "Deploy").customValue] if folder else []
        assert len(labels) == by_setup.count("SetField")
        assert server == besides(before[0], conn, {}, (), folder="".join(labels) if folder else None, attribute=attribute,
                                 user=(plan.principal, plan.password) if user else None)  # so no role and no permission is left
        assert "The access was taken away again" in e.hint and "Still there: " in e.hint and access.UNSEEN in e.hint
        # An answer that was lost: no list can prove that nothing was made.
        assert ("folder Deploy" in e.hint) == (folder or what == "CreateFolder")
        assert ("custom attribute 'vmdeploy'" in e.hint) == (attribute or what == "AddCustomFieldDef")
        if done and what in ("CreateFolder", "AddCustomFieldDef"):
            thing = "a folder Deploy" if what == "CreateFolder" else "a custom attribute 'vmdeploy'"
            assert f"{thing} is there now, and whether setup or someone else made it is not known" in e.hint
        assert ("local ESXi user vmdeploy" in e.hint) == user
        for text, there in (("folder", "folder Deploy" in e.hint), ("attribute", "custom attribute 'vmdeploy'" in e.hint), ("user", user)):
            assert (access.BY_HAND[text] in e.hint) == there
        if user:  # `access audit` names the user
            assert [x["removed"] is not None and x["created_by_vmdeploy"] for x in records[0]] == [True] and records[1:] == list(before[2:])
        else:
            assert records == list(before[1:])
    else:
        assert at > len(made)  # all changes were made


@pytest.mark.parametrize("at", range(1, 7))
def test_a_setup_that_fails_at_a_permission_leaves_no_folder(setup_server, at):
    """The folder comes after the permissions on what is there already: these are what a server refuses, and undoing does not
    delete a folder."""
    conn, plan, _stop = setup_server(True)
    before = everything(conn)
    assert "Everything created so far was removed again" in undone(conn, plan, lambda c: None, at=at)
    assert everything(conn) == before


def test_every_change_of_a_setup_was_covered_above(setup_server):
    conn, plan, stop = setup_server(True)
    made = stop()
    access.apply(conn, plan)
    assert set(made) == {"AddAuthorizationRole", "SetEntityPermissions", "CreateFolder", "AddCustomFieldDef", "SetField"} and len(made) < 16


def test_a_second_ctrl_c_does_not_stop_the_undoing(setup_server, monkeypatch):
    conn, plan, stop = setup_server(True)
    stop(10, KeyboardInterrupt())  # the last permission on something that is there already
    am, real, hit = conn.content.authorizationManager, conn.content.authorizationManager.RemoveEntityPermission, []

    def remove(**k):
        hit.append(k)
        if len(hit) == 1:
            raise KeyboardInterrupt
        return real(**k)

    am.RemoveEntityPermission = remove
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, plan)
    assert e.value.exit_code == 130 and "interrupted again while undoing it" in e.value.hint
    assert len(am.perms) == 1 and conn.lab.childEntity == []  # everything else is undone
    [kept] = [r.name for r in am.roleList if r.roleId > 0]  # the role of the permission that is still there
    assert kept in e.value.hint
    assert access.load_roles()  # so that `access remove` can finish it


def test_a_history_that_cannot_be_changed_back_does_not_hide_why_the_setup_failed(setup_server, monkeypatch):
    conn, plan, stop = setup_server(True)
    before = state(conn)
    stop(10, RuntimeError("connection lost"))

    def busy(*args):
        raise ConfigError("Another vmdeploy run is changing access_history.json.")

    monkeypatch.setattr(access, "_unrecord", busy)
    with pytest.raises(VmDeployError, match="connection lost") as e:
        access.apply(conn, plan)
    assert "Everything created so far was removed again" in e.value.hint and state(conn) == before


def test_undoing_never_takes_what_someone_else_did_meanwhile(setup_server):
    conn, plan, _stop = setup_server(True)
    am = conn.content.authorizationManager

    def meanwhile(conn):
        new_folder(conn).childEntity.append(Entity("someones-vm"))  # a VM was put in the new folder
        am.perms[(conn.content.rootFolder, SVC.lower())].roleId = -2  # and the first permission was changed by hand
        give(conn, READ, "CORP\\bob")  # and a role given to someone

    hint = undone(conn, plan, meanwhile)
    assert [x.name for x in new_folder(conn).childEntity] == ["someones-vm"] and "Still there: VM folder Deploy; " in hint
    assert am.perms[(conn.content.rootFolder, SVC.lower())].roleId == -2 and "was changed by someone else" in hint
    assert role(conn, READ) and "CORP\\bob" in {p.principal for p in am.perms.values()}


def test_setup_stops_when_the_server_already_has_that_local_user(setup_server):
    conn, plan, stop = setup_server(False)
    conn.content.accountManager.users["vmdeploy"] = "Someone's"
    before = everything(conn)
    with pytest.raises(VmDeployError):
        access.apply(conn, plan)
    assert everything(conn) == before


# ------------------------------------------------------------------------------------------ what someone else did meanwhile
def bob_gets(conn, where, name="Auditor"):
    """Someone gives another account a permission there."""
    am = conn.content.authorizationManager
    rid = role(conn, name).roleId if role(conn, name) else am.AddAuthorizationRole(name=name, privIds=[])
    am.perms[(where, "corp\\bob")] = NS(entity=where, principal="CORP\\bob", group=False, roleId=rid, propagate=True)


def undone(conn, plan, meanwhile, at=7):
    """A setup that fails at this permission (the 7th is the one on the new folder, after everything else), and what someone
    else did just before. Returns the hint of the error."""
    am, granted = conn.content.authorizationManager, []
    real = am.SetEntityPermissions

    def grant(entity, permission):
        granted.append(entity)
        if len(granted) == at:
            meanwhile(conn)
            raise RuntimeError("connection lost")
        return real(entity, permission)

    am.SetEntityPermissions = grant
    with pytest.raises(VmDeployError, match="connection lost") as e:
        access.apply(conn, plan)
    return e.value.hint


def new_folder(conn):
    return next(f for f in conn.content.rootFolder.inside() if f._moId == "Deploy")


def moved(conn):
    f = new_folder(conn)
    conn.lab.childEntity.remove(f)
    f.parent = Folder("Archive", conn.content.rootFolder)
    f.parent.childEntity.append(f)


def unseen_vm(conn):
    """In no list, and nothing says so."""
    conn.reads.hides.add("secret")
    Vm("secret", new_folder(conn))


def its_vm(conn):
    Vm("web01", new_folder(conn))


FOLDER_SITUATIONS = [
    lambda c: None,  # empty, and nobody else is seen to have anything to do with it
    unseen_vm, moved,
    lambda c: bob_gets(c, new_folder(c)),
    its_vm,
    lambda c: setattr(c.content.authorizationManager, "sees_all", False),
    lambda c: setattr(c.reads, "fails", vim.ManagedEntity),
    lambda c: c.reads.refuses.add(("Deploy", "childEntity")),
    lambda c: new_folder(c).customValue.clear(),
]


@pytest.mark.parametrize("change", FOLDER_SITUATIONS)
def test_undoing_never_deletes_the_new_folder(setup_server, change):
    """An empty folder with setup's label was deleted. A VM in it that is denied to the administrator's account would have been
    taken out of the inventory with it."""
    conn, plan, _stop = setup_server(True)
    hint = undone(conn, plan, change)
    assert new_folder(conn) and conn.content.customFieldsManager.field
    assert "The access was taken away again" in hint and "Still there: VM folder Deploy; custom attribute 'vmdeploy', which" in hint
    assert all(x in hint for x in (access.UNSEEN, access.BY_HAND["folder"], access.BY_HAND["attribute"], "--folder")), hint
    assert role(conn, ROLE) is None and SVC not in {p.principal for p in conn.content.authorizationManager.perms.values()}


def test_undoing_says_what_someone_renamed(setup_server):
    conn, plan, _stop = setup_server(True)

    def change(conn):
        new_folder(conn).name = "Finance"
        conn.content.customFieldsManager.field[0].name = "team"

    hint = undone(conn, plan, change)
    assert "VM folder Deploy, which someone renamed to Finance; custom attribute 'vmdeploy', which someone renamed to team." in hint


def test_a_folder_left_by_a_failed_setup_is_used_for_the_next_one_and_named_by_remove(setup_server, cli):
    conn, plan, _stop = setup_server(True)
    am, real = conn.content.authorizationManager, conn.content.authorizationManager.SetEntityPermissions
    undone(conn, plan, lambda c: None)
    am.SetEntityPermissions = real
    before = everything(conn)
    r, out = cli(conn, "remove")  # the access is gone already
    assert r.exit_code == 0 and NOTHING in out and "VM folder Deploy" in out, r.output
    assert everything(conn) == before
    access.apply(conn, access.build_vcenter_plan(
        conn, principal="svc-deploy@vsphere.local", role_name=ROLE, folder=("/Lab/Deploy", new_folder(conn)),
        compute=("Host h1", Entity("h1")), datastores=[("ds1", Entity("ds1"))], networks=[("net", Entity("net"))]))
    assert (new_folder(conn), SVC.lower()) in am.perms and [name for _f, name, _n in access.find_existing(conn).folders] == ["Deploy"]


def test_a_new_folder_and_attribute_that_someone_else_deleted_are_not_named(setup_server):
    conn, plan, _stop = setup_server(True)
    conn.content.customFieldsManager.field.append(NS(name="owner", key=3, managedObjectType=vim.VirtualMachine))

    def delete(conn):
        new_folder(conn).deleted_by_someone()
        del conn.content.customFieldsManager.field[1]

    def gone(self):
        if self.parent is None and self._moId == "Deploy":
            raise vmodl.fault.ManagedObjectNotFound(obj=vim.Folder("group-v1"))
        return self._name

    with pytest.MonkeyPatch.context() as m:
        m.setattr(Folder, "name", property(gone, lambda self, name: setattr(self, "_name", name)), raising=False)
        for f in (conn.content.rootFolder, conn.lab):
            f._name = f.__dict__["name"]
        before = everything(conn)
        assert "Everything created so far was removed again" in undone(conn, plan, delete)
    assert everything(conn) == before


def label_on(name, value="cost centre 7"):
    def change(conn):
        f = conn.content.rootFolder if name == "root" else Folder(name, conn.content.rootFolder)
        conn.content.customFieldsManager.SetField(f, 9, value)
    return change


def test_an_attribute_that_was_there_before_is_not_named(setup_server):
    conn, plan, _stop = setup_server(True)
    conn.content.customFieldsManager.AddCustomFieldDef("vmdeploy", vim.Folder)
    hint = undone(conn, plan, lambda c: None)
    assert "Still there: VM folder Deploy. " in hint and access.BY_HAND["attribute"] not in hint
    assert conn.content.customFieldsManager.field


@pytest.mark.parametrize(("what", "kind"), [("AddAuthorizationRole", "role"), ("CreateFolder", "folder"),
                                            ("AddCustomFieldDef", "custom attribute")])
@pytest.mark.parametrize("someone", ["renamed it", "did nothing", "made another one"])
def test_what_was_made_and_renamed_before_the_server_answered_is_named(setup_server, what, kind, someone):
    """The name was not there, so the setup was called undone."""
    conn, plan, _stop = setup_server(True)
    Folder("Production", conn.lab)
    conn.content.customFieldsManager.field.append(NS(name="owner", key=3, managedObjectType=vim.VirtualMachine))
    owner = {"role": conn.content.authorizationManager, "folder": conn.lab}.get(kind, conn.content.customFieldsManager)
    real = getattr(owner, what)

    def lost(name, **k):
        if someone != "did nothing":
            real(name="Team", **k)  # setup's own, renamed since, or somebody else's: it cannot be told
        raise RuntimeError("connection lost")

    setattr(owner, what, lost)
    with pytest.raises(VmDeployError, match="connection lost") as e:
        access.apply(conn, plan)
    if someone == "did nothing":  # a new folder can be denied to this account, and then it is in no list
        assert ("whether folder Deploy was made is not known: this account sees no new folder" if kind == "folder" else
                "Everything created so far was removed again") in e.value.hint
    else:
        name = {"role": READ, "folder": "Deploy"}.get(kind, "'vmdeploy'")
        assert f"whether {kind} {name} was made is not known: Team is new there" in e.value.hint


@pytest.mark.parametrize("answer", ["its ID", "no ID", "an ID that no role has"])
def test_a_new_role_that_is_renamed_before_setup_looks_it_up_is_named(answer):
    conn = make_conn()
    am = conn.content.authorizationManager
    real = am.AddAuthorizationRole

    def add(name, privIds):  # noqa: N803
        rid = real(name, privIds)
        am._roles[rid].name = "Auditors"
        return {"its ID": rid, "no ID": None}.get(answer, 0)

    am.AddAuthorizationRole = add
    says = {"its ID": f"role {READ} was renamed by someone else", "no ID": f"did not say which role it made as {READ}"}
    with pytest.raises(VmDeployError, match=says.get(answer, f"lists no role with the ID that it gave for {READ}")) as e:
        access.apply(conn, vcenter_plan(conn))
    assert (f"role {READ} was renamed to Auditors" if answer == "its ID" else
            f"whether role {READ} was made is not known: Auditors") in e.value.hint
    assert role(conn, "Auditors")


EVERY_ROLE = [READ, ROLE, ROLE + "-images", ROLE + "-browse"]  # in the order in which setup makes them


def whole_plan(conn):
    """A plan that needs each of these roles."""
    return vcenter_plan(conn, image_datastores=[("library", Entity("library"))], browse_datastores=[("other", Entity("other"))])


def takes_its_name(conn, name, privileges, renamed=False):
    """Someone deletes the role of this name, or renames it, and makes another one of the same name. Returns that one's ID."""
    am, old = conn.content.authorizationManager, role(conn, name)
    if renamed:
        old.name = "Auditors"
    else:
        am.perms = {k: p for k, p in am.perms.items() if p.roleId != old.roleId}
        del am._roles[old.roleId]
    return FakeAuthManager.AddAuthorizationRole(am, name, privileges)


@pytest.mark.parametrize("renamed", [False, True])
@pytest.mark.parametrize("privileges", [None, ["Authorization.ModifyPermissions"]])
@pytest.mark.parametrize("taken", EVERY_ROLE)
def test_a_role_that_takes_the_name_of_the_new_one_right_away_is_not_setups(taken, privileges, renamed):
    """When the ID that the server gave was not in its list, setup took the role of that name for its own. The account got
    whatever that role allows, and `access remove` would have deleted it. `privileges`: None for the same as setup's."""
    conn = make_conn()
    am, real, theirs = conn.content.authorizationManager, conn.content.authorizationManager.AddAuthorizationRole, []

    def add(name, privIds):  # noqa: N803
        rid = real(name, privIds)
        if name == taken:
            theirs.append(takes_its_name(conn, name, privIds if privileges is None else privileges, renamed))
        return rid

    am.AddAuthorizationRole = add
    says = f"role {taken} was renamed by .*, and another role has its name now" if renamed else f"lists no role with the ID that it gave for {taken}:"
    with pytest.raises(VmDeployError, match=says) as e:
        access.apply(conn, whole_plan(conn))
    assert role(conn, taken).roleId == theirs[0] and am.perms == {}  # it is there as before, and the account did not get it
    assert {r.name for r in am.roleList if r.roleId > 0} == ({taken, "Auditors"} if renamed else {taken})  # the others are gone
    assert theirs[0] not in {r["id"] for r in access.load_roles()} and access.load_grants() == []
    assert (f"role {taken} was renamed to Auditors by someone else since, so it was left" if renamed else
            f"a role {taken} is there now, and whether setup or someone else made it is not known") in e.value.hint
    before = state(conn)
    assert access.find_existing(conn).roles == {}
    with pytest.raises(ConfigError, match=f"Role {taken} already exists .* is not known to be from `vmdeploy access setup`"):
        access.apply(conn, whole_plan(conn))
    assert state(conn) == before


FIRST = "the ID of setup's first role"


@pytest.mark.parametrize(("asked", "answer"), [
    (name, answer) for name in EVERY_ROLE for answer in ("no ID", "another role's ID", FIRST, "an ID that no role has")
    if (name, answer) != (EVERY_ROLE[0], FIRST)])
def test_setup_stops_when_the_server_does_not_say_which_role_is_the_new_one(asked, answer):
    """A role of the right name is there then, but nothing shows that it is the one setup asked for. With an ID that no role
    has, setup said that everything was removed again, and the role was still there."""
    conn = make_conn()
    am, real, made = conn.content.authorizationManager, conn.content.authorizationManager.AddAuthorizationRole, []
    team = real(name="team-b", privIds=["Alarm.Create"])

    def add(name, privIds):  # noqa: N803
        made.append(real(name, privIds))
        wrong = {"no ID": None, "another role's ID": team, FIRST: made[0], "an ID that no role has": 0}
        return wrong[answer] if name == asked else made[-1]

    am.AddAuthorizationRole = add
    says = f"lists no role with the ID that it gave for {asked}:" if answer == "an ID that no role has" else f"did not say which role it made as {asked}$"
    with pytest.raises(VmDeployError, match=f"the server {says}") as e:
        access.apply(conn, whole_plan(conn))
    assert f"a role {asked} is there now, and whether setup or someone else made it is not known" in e.value.hint
    assert {r.name for r in am.roleList if r.roleId > 0} == {"team-b", asked} and am.perms == {}  # named, not guessed
    assert made[-1] not in {r["id"] for r in access.load_roles()} and access.load_grants() == []


@pytest.mark.parametrize("gone", EVERY_ROLE)
def test_a_new_role_that_someone_deletes_right_away_leaves_nothing_to_undo(gone):
    conn = make_conn()
    am, real, before = conn.content.authorizationManager, conn.content.authorizationManager.AddAuthorizationRole, state(conn)

    def add(name, privIds):  # noqa: N803
        rid = real(name, privIds)
        if name == gone:
            del am._roles[rid]
        return rid

    am.AddAuthorizationRole = add
    with pytest.raises(VmDeployError, match=f"lists no role with the ID that it gave for {gone}: someone else deleted the role") as e:
        access.apply(conn, whole_plan(conn))
    assert "Everything created so far was removed again" in e.value.hint and state(conn) == before


def test_a_new_role_is_undone_by_its_id_when_the_roles_cannot_be_read_right_after(monkeypatch):
    conn = make_conn()
    am, real, new = conn.content.authorizationManager, conn.content.authorizationManager.AddAuthorizationRole, []
    before, roles = state(conn), type(am).roleList

    def read(self):
        if new:
            new.clear()
            raise RuntimeError("connection lost")
        return roles.fget(self)

    am.AddAuthorizationRole = lambda name, privIds: (new.append(name), real(name, privIds))[1]
    monkeypatch.setattr(type(am), "roleList", property(read))
    with pytest.raises(VmDeployError, match="connection lost") as e:
        access.apply(conn, vcenter_plan(conn))
    assert "Everything created so far was removed again" in e.value.hint and state(conn) == before


@pytest.mark.parametrize("taken", EVERY_ROLE)
def test_a_rerun_does_not_use_a_role_that_took_the_name_of_setups_own(monkeypatch, taken):
    """Right after the check that it is setup's own."""
    conn = make_conn()
    access.apply(conn, whole_plan(conn))
    real, theirs = access.refuse_other_roles, []

    def check(*a):
        own = real(*a)
        theirs.append(takes_its_name(conn, taken, role(conn, taken).privilege))
        return own

    monkeypatch.setattr(access, "refuse_other_roles", check)
    with pytest.raises(VmDeployError, match=f"role {taken} was created by someone else in the meantime"):
        access.apply(conn, whole_plan(conn))
    assert role(conn, taken).roleId == theirs[0]
    assert theirs[0] not in {p.roleId for p in conn.content.authorizationManager.perms.values()}


@pytest.mark.parametrize("taken", EVERY_ROLE)
def test_undoing_leaves_a_role_that_took_the_name_of_the_new_one(taken):
    conn = make_conn()
    am, theirs = conn.content.authorizationManager, []

    def fail(entity, permission):
        theirs.append(takes_its_name(conn, taken, role(conn, taken).privilege))
        raise RuntimeError("simulated failure")

    am.SetEntityPermissions = fail
    with pytest.raises(VmDeployError, match="simulated failure") as e:
        access.apply(conn, whole_plan(conn))
    assert [(r.name, r.roleId) for r in am.roleList if r.roleId > 0] == [(taken, theirs[0])]
    assert "Everything created so far was removed again" in e.value.hint  # setup's own was there with its ID, and is gone


def test_no_list_of_roles_does_not_say_that_the_new_ones_are_gone(monkeypatch):
    conn = make_conn()
    am = conn.content.authorizationManager

    def lost(entity, permission):
        monkeypatch.setattr(type(am), "roleList", property(lambda self: []))
        raise RuntimeError("connection lost")

    am.SetEntityPermissions = lost
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, vcenter_plan(conn))
    assert f"whether role {ROLE} is there could not be read" in e.value.hint


@pytest.mark.parametrize("change", [
    lambda c: None,
    lambda c: c.content.authorizationManager.perms.update({(Entity("db01"), "vmdeploy"): NS(
        entity=Entity("db01"), principal="vmdeploy", group=False, roleId=-2, propagate=False)}),
    lambda c: setattr(c.content.authorizationManager, "RetrieveAllPermissions", lambda: None),
])
def test_undoing_never_deletes_the_new_local_user(change):
    """Deleting the user ends every permission it has, also one that is not shown."""
    conn = make_conn(vcenter=False)
    am = conn.content.authorizationManager

    def lost(entity, permission):
        change(conn)
        raise RuntimeError("connection lost")

    am.SetEntityPermissions = lost
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    assert "Still there: local ESXi user vmdeploy." in e.value.hint and access.BY_HAND["user"] in e.value.hint
    assert conn.content.accountManager.users and role(conn, ROLE) is None


def test_a_user_that_someone_else_made_meanwhile_is_not_called_setups():
    conn = make_conn(vcenter=False)

    def lost(user):
        conn.content.accountManager.users["vmdeploy"] = "Someone's"
        raise RuntimeError("connection lost")

    conn.content.accountManager.CreateUser = lost
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, access.build_esxi_plan(conn, username="vmdeploy", role_name=ROLE))
    assert "a local user vmdeploy is there that setup did not create" in e.value.hint and "Still there" not in e.value.hint


def removal(cli, conn, *args, meanwhile=None, vms=None):
    """`access remove` by someone who agrees to it, and what someone else does while that question is open. `vms`: what they
    choose for the VMs, where that is asked."""
    def yes():
        if meanwhile is not None:
            meanwhile(conn)
        return "yes"

    about_vms = [] if vms is None else [("The account's folder still holds", vms)]
    return cli(conn, "remove", *args, answers=[*about_vms, ("Remove all of this?", yes)])


@pytest.fixture
def with_folder(setup_server):
    conn, plan, _stop = setup_server(True)
    access.apply(conn, plan)
    return conn


def lost_folder(conn, plan, then):
    """A setup of which the server's answer to the new folder is lost, and what happens right after it was made."""
    real = conn.lab.CreateFolder

    def lost(name):
        then(conn, real(name=name))
        raise RuntimeError("connection lost")

    conn.lab.CreateFolder = lost
    with pytest.raises(VmDeployError, match="connection lost") as e:
        access.apply(conn, plan)
    return e.value.hint


def test_a_new_folder_that_was_renamed_and_moved_before_the_answer_is_named(setup_server):
    conn, plan, _stop = setup_server(True)

    def change(conn, folder):
        folder.name = "Team"
        moved(conn)

    assert "whether folder Deploy was made is not known: Archive, Team is new there" in lost_folder(conn, plan, change)


@pytest.mark.parametrize("change", [lambda c, f: c.reads.hides.update({"Lab", "Deploy"}),
                                    lambda c, f: setattr(c.content.authorizationManager, "sees_all", False)])
def test_no_list_of_folders_does_not_say_that_none_was_made(setup_server, change):
    conn, plan, _stop = setup_server(True)
    assert "whether folder Deploy was made could not be read" in lost_folder(conn, plan, change)


def test_a_new_folder_that_alone_is_hidden_is_not_called_undone(setup_server):
    """The other folders are all in the list, so it looked complete."""
    conn, plan, _stop = setup_server(True)
    hint = lost_folder(conn, plan, lambda c, f: c.reads.hides.add("Deploy"))
    assert "whether folder Deploy was made is not known: this account sees no new folder, and may not see every one" in hint
    assert new_folder(conn)


@pytest.mark.parametrize("some", [True, False])
def test_no_list_of_attributes_does_not_say_that_none_was_made(setup_server, some):
    conn, plan, _stop = setup_server(True)
    cfm = conn.content.customFieldsManager
    if some:
        cfm.field.append(NS(name="owner", key=3, managedObjectType=vim.VirtualMachine))

    def lost(**k):
        cfm.field = []
        raise RuntimeError("connection lost")

    cfm.AddCustomFieldDef = lost
    with pytest.raises(VmDeployError) as e:
        access.apply(conn, plan)
    assert "whether custom attribute 'vmdeploy' was made could not be read" in e.value.hint


NOTHING = "Nothing: no permission or role that `vmdeploy access setup` made"
IF_NOBODY = "Still there, for you to delete by hand if nobody uses it:"


@pytest.mark.parametrize("change", FOLDER_SITUATIONS)
@pytest.mark.parametrize("later", [True, False])
def test_remove_takes_the_access_away_and_names_the_folder_and_the_attribute(cli, with_folder, change, later):
    """They were deleted when they looked unused to the administrator's account."""
    if not later:
        change(with_folder)
    r, out = removal(cli, with_folder, meanwhile=change if later else None, vms="Keep them" if change is its_vm and not later else None)
    assert r.exit_code == 0 and new_folder(with_folder) and with_folder.content.customFieldsManager.field, r.output
    assert role(with_folder, ROLE) is None and SVC not in {p.principal for p in with_folder.content.authorizationManager.perms.values()}
    if change is FOLDER_SITUATIONS[-1] and not later:  # without its label, nothing says that the folder is setup's
        assert "VM folder Deploy" not in out
        return
    plan, report = shown_before("Remove all of this?", out), out.split(IF_NOBODY)[1]
    assert "Not deleted: VM folder Deploy (" in plan and access.UNSEEN in plan
    assert all(x in report for x in ("VM folder Deploy", access.BY_HAND["folder"], "Custom attribute 'vmdeploy'",
                                     access.BY_HAND["attribute"], "The account itself", SVC))


@pytest.mark.parametrize(("change", "state"), [
    (lambda c: None, "it looks empty to your account"), (unseen_vm, "it holds 1 item(s) that your account sees"),
    (lambda c: Vm("web01", new_folder(c)), "it holds 1 item(s) that your account sees")])
def test_the_report_says_what_the_folder_holds(cli, with_folder, change, state):
    change(with_folder)
    assert (state, f"To delete it: {access.BY_HAND['folder']}") in [x[1:] for x in access.for_a_person(with_folder, access.find_existing(with_folder))]


def test_a_folder_that_cannot_be_read_or_is_gone_does_not_stop_the_report(with_folder):
    found = access.find_existing(with_folder)

    class Lost(Entity):
        error = vim.fault.NoPermission(msg="Permission to perform this operation was denied.")

        @property
        def childEntity(self):  # noqa: N802
            raise self.error

    found.folders = [(Lost("Deploy"), "Deploy", 0)]
    assert "what is in it could not be read (Permission to perform" in access.for_a_person(with_folder, found)[0][1]
    Lost.error = vmodl.fault.ManagedObjectNotFound(obj=vim.Folder("group-v1"))
    assert [what for what, _state, _todo in access.for_a_person(with_folder, found)] == ["Custom attribute 'vmdeploy'"]


@pytest.mark.parametrize(("change", "says"), [
    (lambda c: None, "it is set on Folder Deploy, and maybe on others that your account does not see"),
    (label_on("Finance"), "it is set on Folder Deploy, Folder Finance, and maybe on others"),
    (label_on("root"), "it is set on Folder Deploy, Folder root, and maybe on others"),  # no view lists the folder it starts at
    # An empty value counts: someone may have cleared it, or not filled it in yet.
    (label_on("Finance", ""), "it is set on Folder Deploy, Folder Finance (empty value), and maybe on others"),
    (label_on("Finance", None), "it is set on Folder Deploy, Folder Finance (empty value), and maybe on others"),
    (lambda c: (new_folder(c).deleted_by_someone(), label_on("Finance", "")(c)),
     "it is set on Folder Finance (empty value), and maybe on others"),
    (lambda c: new_folder(c).deleted_by_someone(), "it is set on no folder that your account sees. To"),
    (lambda c: (new_folder(c).deleted_by_someone(), c.reads.refuses.add(("Lab", "customValue"))),
     "it is set on no folder that your account sees (1 could not be read)"),
    (lambda c: setattr(c.reads, "fails", vim.Folder), "which folders use it could not be read (session expired)")])
def test_the_report_says_where_the_custom_attribute_is_in_use(cli, with_folder, change, says):
    """The plan said that no other folder uses it. An account sees only the folders it is not denied."""
    change(with_folder)
    r, out = removal(cli, with_folder)
    assert r.exit_code == 0 and says in out and "no other folder uses it" not in out, r.output
    assert with_folder.content.customFieldsManager.field
    other = next((x for x in ("Finance (empty value)", "Finance", "root") if f"Folder {x}" in says), None)
    assert (f"Do not delete it: that would also delete its value on Folder {other}." in out) == bool(other)
    assert (f"{CHECKED}{access.BY_HAND['attribute']}" in out) == (not other) and "To delete it: delete the custom attribute" not in out


CHECKED = "To delete it, once an account that sees everything has shown that nothing else uses it: "


@pytest.mark.parametrize(("unread", "value", "named"), [
    (False, "cost centre 7", "Vm db01"), (False, "", "Vm db01 (empty value)"), (True, "cost centre 7", "")])
def test_a_value_of_the_custom_attribute_on_another_kind_of_object_counts_too(cli, with_folder, unread, value, named):
    """Someone made the attribute before setup did, for every kind of object."""
    [made] = with_folder.content.customFieldsManager.field
    made.managedObjectType = None
    vm = Vm("db01", with_folder.lab)
    vm.customValue = [NS(key=9, value=value)]
    if unread:
        with_folder.reads.omits.add(("db01", "customValue"))
    r, out = removal(cli, with_folder)
    assert r.exit_code == 0, r.output
    if unread:
        assert "it is set on Folder Deploy, and maybe on others that your account does not see (1 could not be read). " + CHECKED in out
    else:
        assert f"it is set on Folder Deploy, {named}, and maybe on others" in out
        assert f"Do not delete it: that would also delete its value on {named}." in out and access.BY_HAND["attribute"] not in out


def test_only_the_first_few_objects_with_the_custom_attribute_are_named(cli, with_folder):
    for n in range(7):
        label_on(f"team-{n}")(with_folder)
    _r, out = removal(cli, with_folder)
    assert "and 3 more, and maybe on others" in out and "Do not delete it: that would also delete its value on Folder team-0, " in out
    assert "Folder team-4 and 2 more." in out


def test_the_custom_attribute_of_other_setups_stays_when_its_use_cannot_be_read(cli, with_folder):
    other = Folder("ci-vms", with_folder.lab)
    with_folder.content.customFieldsManager.SetField(other, 9, access._label("CORP\\ci", "vmdeploy-ci", [7, 8]))
    with_folder.reads.fails = vim.Folder
    _r, out = removal(cli, with_folder)
    assert "which folders use it could not be read (session expired); in use by folders of other accounts or setups: ci-vms" in out
    assert "Do not delete it: that would also delete its value on their folders." in out and access.BY_HAND["attribute"] not in out


def test_the_custom_attribute_is_not_offered_for_deletion_while_another_setup_has_a_folder(cli, with_folder):
    other = Folder("ci-vms", with_folder.lab)
    with_folder.content.customFieldsManager.SetField(other, 9, access._label("CORP\\ci", "vmdeploy-ci", [7, 8]))
    says = ("it is set on Folder Deploy, Folder ci-vms, and maybe on others that your account does not see; in use by folders of "
            "other accounts or setups: ci-vms (for CORP\\ci)")
    r, out = removal(cli, with_folder)
    plan, report = shown_before("Remove all of this?", out), out.split(IF_NOBODY)[1]
    assert r.exit_code == 0 and "VM folder Deploy" in report, r.output
    assert "Not touched: folders vmdeploy created for other accounts or setups: ci-vms (for CORP\\ci)." in plan
    assert f"Custom attribute 'vmdeploy' ({says})" in plan  # it stays, so it is named, before and after
    assert f"- Custom attribute 'vmdeploy': {says}. Do not delete it: " in report
    r, again = cli(with_folder, "remove")
    assert r.exit_code == 0 and f"- Custom attribute 'vmdeploy': {says}. Do not delete it: " in again, r.output
    assert access.BY_HAND["attribute"] not in out + again and with_folder.content.customFieldsManager.field


def test_the_custom_attribute_of_other_setups_is_named_when_nothing_of_this_one_is_there(cli, with_folder):
    before = everything(with_folder)
    r, out = cli(with_folder, "remove", "--role-name", "vmdeploy-deployr")  # mistyped: the account of the folder has access
    assert r.exit_code == 0 and "No access created by" in out and everything(with_folder) == before, r.output
    assert f"in use by folders of other accounts or setups: Deploy (for {SVC}). Do not delete it: " in out
    assert access.BY_HAND["attribute"] not in out and "VM folder Deploy" not in out


def test_remove_keeps_a_role_that_someone_renamed_while_the_question_was_open(cli, with_folder):
    r, out = removal(cli, with_folder, meanwhile=lambda c: setattr(role(c, ROLE), "name", "Operators"))
    assert r.exit_code == 0 and "someone renamed it to Operators since the plan" in out, r.output
    assert role(with_folder, "Operators") and role(with_folder, READ) is None


@pytest.mark.parametrize("taken", EVERY_ROLE)
def test_remove_leaves_a_role_that_took_the_name_of_setups_own_while_the_question_was_open(cli, with_folder, taken):
    am, theirs = with_folder.content.authorizationManager, []

    def held(roleId):  # noqa: N803 - as a server does: setup's role is not there any more
        if roleId not in am._roles:
            raise vim.fault.NotFound()
        return FakeAuthManager.RetrieveRolePermissions(am, roleId)

    am.RetrieveRolePermissions = held
    out = removal(cli, with_folder, meanwhile=lambda c: theirs.append(takes_its_name(c, taken, ["Alarm.Create"])))[1]
    assert role(with_folder, taken).roleId == theirs[0] and f"Removed: Role {taken} " not in f"{out} "


def test_the_audit_finds_the_attribute_on_the_top_folder(with_folder):
    from vsphere_vm_deployment import audit

    label_on("root")(with_folder)
    [section] = [s for s in audit.run(with_folder) if s.title == "Custom attribute"]
    assert section.rows == [("vmdeploy", "Folder Deploy, Folder root")]


def test_the_audit_does_not_call_an_attribute_orphaned_when_an_object_was_not_read(with_folder, monkeypatch):
    from vsphere_vm_deployment import audit, inventory

    new_folder(with_folder).deleted_by_someone()

    def section():
        return next(s for s in audit.run(with_folder) if s.title == "Custom attribute")

    assert section().rows == [("vmdeploy", "nothing that this account sees")] and not section().note
    with_folder.reads.refuses.add(("Lab", "customValue"))
    assert section().rows == [("vmdeploy", "not known")] and "Whether 1 object(s) use it could not be read" in section().note
    with_folder.reads.refuses.clear()
    with_folder.content.authorizationManager.sees_all = False
    assert section().rows == [("vmdeploy", "not known")] and "There may be more" in section().note
    with_folder.content.authorizationManager.sees_all = True
    monkeypatch.setattr(inventory, "properties_of", lambda *a, **k: {})  # no answer for the top folder
    assert section().rows == [] and "Could not check" in section().note


def audited(conn, title):
    from vsphere_vm_deployment import audit

    return next(s for s in audit.run(conn) if s.title == title)


def test_the_audit_asks_again_for_values_that_the_server_left_out(with_folder):
    with_folder.reads.omits.update({("Deploy", "customValue"), ("Deploy", "childEntity")})
    Vm("web01", new_folder(with_folder))
    assert audited(with_folder, "Custom attribute").rows == [("vmdeploy", "Folder Deploy")]
    assert audited(with_folder, "VM folders").rows == [("Deploy", "labelled by setup", "1")]


def test_the_audit_does_not_know_who_uses_an_attribute_for_everything_when_a_value_is_left_out(with_folder):
    """Any object can have a value for it, too many to ask one by one."""
    new_folder(with_folder).deleted_by_someone()
    Vm("web01", with_folder.lab)
    with_folder.content.customFieldsManager.field[0].managedObjectType = None
    assert audited(with_folder, "Custom attribute").rows == [("vmdeploy", "nothing that this account sees")]
    with_folder.reads.omits.add(("web01", "customValue"))
    section = audited(with_folder, "Custom attribute")
    assert section.rows == [("vmdeploy", "not known")] and "Whether 1 object(s) use it could not be read" in section.note


def test_the_audit_names_a_folder_that_it_could_only_read_in_part(with_folder):
    folder = new_folder(with_folder)
    folder.name = "vmdeploy-ops"
    with_folder.reads.refuses.update({("vmdeploy-ops", "customValue"), ("vmdeploy-ops", "childEntity")})
    section = audited(with_folder, "VM folders")
    assert section.rows == [("vmdeploy-ops", "name only", "not known")] and "1 folder(s) could not be read completely" in section.note


@pytest.mark.parametrize("title", ["VM folders", "VMs", "Files on datastores not used by any VM"])
def test_the_audit_says_what_an_account_that_does_not_see_everything_may_miss(with_folder, monkeypatch, title):
    from vsphere_vm_deployment import inventory

    real = inventory.collect
    monkeypatch.setattr(inventory, "collect", lambda conn, kind, *a, **k: [] if kind is vim.Datastore else real(conn, kind, *a, **k))
    assert not audited(with_folder, title).note
    with_folder.content.authorizationManager.sees_all = False
    assert "may not see every" in audited(with_folder, title).note and not audited(with_folder, title).clean


@pytest.mark.parametrize("unread", [True, False])
@pytest.mark.parametrize("sees_all", [True, False])
def test_the_audit_warns_of_each_reason_why_a_listed_file_may_be_in_use(with_folder, monkeypatch, unread, sees_all):
    """With both, only the first was said: once the unread VMs were cleared up, nothing spoke against deleting the files."""
    from vsphere_vm_deployment import audit, inventory

    browser = OnServer(SearchDatastoreSubFolders_Task=lambda **k: [NS(folderPath="[ds1] old/", file=[NS(path="old.vmx")])],
                       SearchDatastore_Task=lambda **k: NS(file=[]))
    vm = {"config.files.vmPathName": "[ds1] web01/web01.vmx", "config.hardware.device": [] if unread else [vim.vm.device.VirtualDisk()]}
    rows = {vim.Datastore: [(Entity("ds1"), {"name": "ds1", "summary.accessible": True, "browser": browser})],
            vim.VirtualMachine: [(Entity("web01"), vm)]}
    real = inventory.collect
    monkeypatch.setattr(inventory, "collect", lambda conn, kind, *a, **k: rows.get(kind) or real(conn, kind, *a, **k))
    monkeypatch.setattr(audit, "wait_task", lambda task, **k: task)
    with_folder.content.authorizationManager.sees_all = sees_all
    section = audited(with_folder, "Files on datastores not used by any VM")
    assert section.rows == [("ds1", "[ds1] old", "old.vmx")]
    assert ("The configuration of 1 VM(s) could not be read" in section.note) == unread
    assert ("before an administrator who sees everything has checked it" in section.note) != sees_all


def test_the_audit_does_not_offer_that_access_remove_deletes_what_stays(with_folder):
    for title in ("Custom attribute", "VM folders"):
        advice = audited(with_folder, title).advice
        assert "vmdeploy does not delete" in advice and "access remove" not in advice and "in the vSphere Client" in advice


@pytest.mark.parametrize("title", ["Custom attribute", "VM folders"])
def test_the_audit_says_both_what_it_could_not_read_and_what_it_may_not_see(with_folder, title):
    """The second was left out when there was the first: with that cleared up, the list looked complete."""
    with_folder.reads.refuses.update({("Lab", "customValue"), ("Lab", "childEntity")})
    assert "could not be read" in audited(with_folder, title).note
    with_folder.content.authorizationManager.sees_all = False
    note = audited(with_folder, title).note
    assert "could not be read" in note and "may not see every" in note


# ------------------------------------------------------------------------------------------ VMs in the account's folder
@pytest.fixture
def with_vms(with_folder, monkeypatch):
    """The account's folder with two VMs that vmdeploy deployed (one in a subfolder), and one it did not."""
    from vsphere_vm_deployment import inventory

    folder = new_folder(with_folder)
    Vm("web01", folder)
    Vm("db01", Folder("Databases", folder)).PowerOffVM_Task()
    Vm("dc01", folder, notes="domain controller")
    monkeypatch.setattr(inventory, "vm_properties_of", lambda conn, vm, paths: {x: getattr(vm, x) for x in paths})
    return with_folder


def vms(conn):
    return {v.name for v in conn.content.rootFolder.inside() if isinstance(v, Vm)}


def find(conn, name):
    return next(o for o in conn.content.rootFolder.inside() if o.name == name)


def test_vms_that_the_account_deployed_and_nobody_else_uses_are_deleted(cli, with_vms):
    r, out = removal(cli, with_vms, "--delete-vms")
    assert r.exit_code == 0 and vms(with_vms) == {"dc01"}, r.output
    assert "no, not even by vmdeploy: KEPT" in out and "VM web01 (powered off and deleted)" in out
    assert "VM(s) deployed by vmdeploy:" not in out  # none is left


def test_remove_lists_what_goes_and_what_stays_before_it_asks(cli, with_vms, monkeypatch):
    """The administrator agrees to this list. Without a yes, nothing is changed. With a yes, it is what happens, and that is all: what
    others have is as it was, and nothing else was changed on the way."""
    from vsphere_vm_deployment import credentials
    from vsphere_vm_deployment.profiles import Profile, ProfileStore

    for name, host, user in (("svc", with_vms.profile.host, SVC), ("admin", with_vms.profile.host, "admin"), ("svc-elsewhere", "vc2.example.com", SVC)):
        ProfileStore().save(Profile(name=name, host=host, username=user))
    forgotten, saved = [], ProfileStore().list()
    monkeypatch.setattr(credentials, "delete_secrets", lambda profile: forgotten.append(profile.name) or (["password"], True))
    others(with_vms, "ds1")
    before, found, made = everything(with_vms), access.find_existing(with_vms), with_vms.changes()  # `made`: every change
    for no in (CTRL_C, "no"):
        r, _out = cli(with_vms, "remove", "--delete-vms", answers=[("Remove all of this?", no)])
        assert r.exit_code == 130 and made == [] and everything(with_vms) == before, r.output
        assert ProfileStore().list() == saved and forgotten == []
    shown, _question, _after = r.output.partition("Remove all of this?")
    rows = [tuple(cell.strip() for cell in line[1:-1].split("│")) for line in shown.splitlines() if line.startswith("│")]
    assert len(found.permissions) == 7 and len(found.roles) == 4  # all that the setup made
    assert sorted(row for row in rows if row[0] not in ("What", "VM in the account's folder")) == sorted([
        *(("Permission", f"{p.principal} on {access.entity_label(p.entity)}") for p in found.permissions),
        *(("Role", name) for name in found.roles), ("Local profile", "svc and its saved password, if any"),
        ("web01", "Deploy", "yes"), ("db01", "Deploy", "yes"), ("dc01", "Deploy", "no, not even by vmdeploy: KEPT")]), r.output
    r, _out = removal(cli, with_vms, "--delete-vms")
    left = access.find_existing(with_vms)
    assert r.exit_code == 0 and left.permissions == [] and left.roles == {} and forgotten == ["svc"], r.output
    assert ProfileStore().list() == [p for p in saved if p.name != "svc"]
    assert Counter(made) == {"RemoveEntityPermission": 7, "RemoveAuthorizationRole": 4, "PowerOffVM_Task": 1, "Destroy_Task": 2}  # db01 was off
    gone = {("inventory", "-> Deploy", "-> web01"), ("inventory", "-> Databases", "-> db01"),
            *(("authorizationManager", "_roles", number) for number in found.roles.values()),
            *(("authorizationManager", "perms", plain(p.entity), SVC.lower()) for p in found.permissions)}
    assert len(gone) == 13 and on_server(with_vms) == {where: what for where, what in before[0].items() if where not in gone}
    assert {r.name for r in with_vms.content.authorizationManager.roleList} == {"Admin", "ReadOnly", "Operators", "Unused"}
    assert vms(with_vms) == {"dc01", "app01"}


CLONE = "its Notes are about another VM: it may be a copy"
UNKNOWN = "its Notes do not say which account deployed it"
OTHERS_VMS = [
    (MARK, UNKNOWN),  # of an earlier version
    (f"{MARK}\nversion: 0.2.0\nbatch: b-1", UNKNOWN),
    (notes_of("web01").replace("server:", "host:"), UNKNOWN), (notes_of("web01").replace("instance-uuid:", "id:"), UNKNOWN),
    (notes_of("web01", account="VSPHERE.LOCAL\\Administrator"), "VSPHERE.LOCAL\\Administrator deployed it"),
    (notes_of("web01", account="VSPHERE\\svc-deploy"), "VSPHERE\\svc-deploy deployed it"),  # maybe another domain
    (notes_of("web01", account="svc-deploy"), "svc-deploy deployed it"),
    (notes_of("web01", server="99999999-2222-3333-4444-555555555555"), "it was deployed through another server"),
    (notes_of("template"), CLONE),
    (f"{notes_of('web01')}\n\n{MARK}\nversion: 0.2.0", UNKNOWN),  # the last block counts
]


@pytest.mark.parametrize("later", [False, True])
@pytest.mark.parametrize(("notes", "why"), OTHERS_VMS)
def test_a_vm_that_the_account_is_not_shown_to_have_deployed_is_kept(cli, with_vms, notes, why, later):
    """Every VM that vmdeploy deployed, for whomever, was deleted with the account: they all carry the same marker."""
    def change(conn):
        setattr(find(conn, "web01"), "config.annotation", notes)

    if not later:
        change(with_vms)
    r, out = removal(cli, with_vms, "--delete-vms", meanwhile=change if later else None)
    assert r.exit_code == 0 and vms(with_vms) == {"web01", "dc01"}, r.output
    assert f"Kept VM 'web01': {why}" in out and (f"KEPT: {why}" in out) != later
    assert "1 VM(s) deployed by vmdeploy: web01. " in out and "`vmdeploy destroy NAME`" in out  # the one that vmdeploy deployed, for a person to decide


@pytest.mark.parametrize("server", [None, ""])
def test_no_vm_is_deleted_when_the_server_does_not_say_who_it_is(cli, with_vms, monkeypatch, server):
    from vsphere_vm_deployment import inventory

    monkeypatch.setattr(inventory, "server_uuid", lambda conn: server)
    found = [(new_folder(with_vms), {SVC})]
    [(_folder, recs)] = access.vms_in_folders(with_vms, found, access.find_existing(with_vms).permissions)
    assert {r.kept for r in recs if r.ours} == {"which server this is could not be read"}


def test_the_case_of_the_accounts_name_and_the_ids_does_not_matter(cli, with_vms):
    setattr(find(with_vms, "web01"), "config.annotation", notes_of("web01", SVC.lower(), SERVER.upper(), "ID-OF-WEB01"))
    r, _out = removal(cli, with_vms, "--delete-vms")
    assert vms(with_vms) == {"dc01"}, r.output


def test_a_vm_whose_id_changed_or_is_not_said_is_kept(cli, with_vms):
    setattr(find(with_vms, "web01"), "config.instanceUuid", "another")
    setattr(find(with_vms, "db01"), "config.instanceUuid", None)
    r, out = removal(cli, with_vms, "--delete-vms")
    assert vms(with_vms) == {"web01", "db01", "dc01"} and out.count(f"KEPT: {CLONE}") == 2, r.output


def test_only_the_accounts_of_the_folder_count(with_vms):
    """Two accounts with folders of their own, removed together: neither's VM in the other's folder goes."""
    other = Folder("Other", with_vms.lab)
    Vm("web02", other)
    mine = access.find_existing(with_vms).permissions
    listed = access.vms_in_folders(with_vms, [(new_folder(with_vms), {SVC}), (other, {"VSPHERE.LOCAL\\other"})], mine)
    assert {r.name: r.kept for _f, recs in listed for r in recs if r.ours} == {
        "web01": "", "db01": "", "web02": not_theirs(SVC)}


def test_a_vm_in_a_folder_inside_another_accounts_folder_is_its_own_accounts(with_vms):
    """It is listed once, under the outer folder, whose account did not deploy it."""
    outer, inner = with_vms.lab, new_folder(with_vms)
    mine = [*access.find_existing(with_vms).permissions,
            NS(entity=outer, principal="VSPHERE.LOCAL\\other", group=False, roleId=102, propagate=True)]
    with_vms.content.authorizationManager.perms[outer, "vsphere.local\\other"] = mine[-1]
    Vm("web02", outer, notes=notes_of("web02", "VSPHERE.LOCAL\\other"))
    for folders in ([(outer, {"VSPHERE.LOCAL\\other"}), (inner, {SVC})], [(inner, {SVC}), (outer, {"VSPHERE.LOCAL\\other"})]):
        listed = access.vms_in_folders(with_vms, folders, mine)
        recs = [r for _f, recs in listed for r in recs]
        assert sorted((r.name, r.kept, r.ours) for r in recs) == [("db01", "", True), ("dc01", "", False), ("web01", "", True),
                                                                  ("web02", "", True)]
        assert {r.name: r.folder.name for r in recs if r.ours} == {"db01": "Deploy", "web01": "Deploy", "web02": "Lab"}


def not_theirs(account):
    return f"{account} deployed it, and this run takes no deploy permission on the folder away from that account, which may still use it"


MAY_USE = not_theirs(SVC)


@pytest.mark.parametrize("terminal", [True, False])
@pytest.mark.parametrize("args", [(), ("--delete-vms",)])
def test_vms_left_after_the_access_was_removed_are_named_and_never_deleted(cli, with_vms, args, terminal):
    """That no permission of the account is seen does not show that it has no access: its VMs may be in use."""
    r, out = cli(with_vms, "remove")
    assert r.exit_code == 0 and len(vms(with_vms)) == 3 and "2 VM(s) deployed by vmdeploy: db01, web01. " in out, r.output
    assert "--delete-vms deletes the ones that this account deployed, but only together with its access" in out
    before = everything(with_vms)
    r, out = cli(with_vms, "remove", *args, answers=[] if terminal else None)  # there is nothing to ask
    assert r.exit_code == 0 and len(vms(with_vms)) == 3 and everything(with_vms) == before, r.output
    assert NOTHING in out and out.count(f"KEPT: {MAY_USE}") == 2 and "3 VM(s) in the account's folder are kept." in out
    assert "2 VM(s) deployed by vmdeploy: db01, web01. To delete one: `vmdeploy destroy NAME`" in out


def test_vms_are_kept_when_only_the_roles_are_left_to_remove(cli, with_vms):
    """Someone took the account's permissions away by hand; it may have others."""
    with_vms.content.authorizationManager.perms.clear()
    r, out = removal(cli, with_vms, "--delete-vms")
    assert r.exit_code == 0 and len(vms(with_vms)) == 3 and role(with_vms, ROLE) is None, r.output
    assert f"Kept VM 'web01': {MAY_USE}." in out and f"Role {ROLE}" in out


def test_a_vm_of_someone_else_in_a_left_folder_is_named_as_theirs(cli, with_vms):
    setattr(find(with_vms, "web01"), "config.annotation", notes_of("web01", account="CORP\\bob"))
    cli(with_vms, "remove")
    r, out = cli(with_vms, "remove", "--delete-vms")
    assert "KEPT: " + not_theirs("CORP\\bob") in out and out.count(f"KEPT: {MAY_USE}") == 1 and len(vms(with_vms)) == 3, r.output


# Which permission makes a VM go: this account's, for deploying, on this folder, and one that this run takes away
def folder_permission(conn, name="Deploy", who=SVC):
    return find(conn, name), who.lower()


def takes_it_away(conn):
    del conn.content.authorizationManager.perms[folder_permission(conn)]


def changes_it(**to):
    def change(conn):
        perms, key = conn.content.authorizationManager.perms, folder_permission(conn)
        perms[key] = NS(**{**vars(perms[key]), **to})
    return change


def moves_it(conn):
    perms, key = conn.content.authorizationManager.perms, folder_permission(conn)
    old, elsewhere = perms.pop(key), Folder("Elsewhere", conn.lab)
    perms[elsewhere, SVC.lower()] = NS(**{**vars(old), "entity": elsewhere})


def leaves_only(*names):
    """Someone took all of the account's permissions away by hand but those on these objects."""
    def change(conn):
        am = conn.content.authorizationManager
        am.perms = {(e, who): p for (e, who), p in am.perms.items() if e.name in names}
    return change


GONE = [takes_it_away, leaves_only("root"), leaves_only("ds1", "root"), leaves_only("h1", "net", "ds1", "library", "other", "root"),
        moves_it, changes_it(propagate=False), changes_it(roleId=-2), changes_it(roleId=-1)]


@pytest.mark.parametrize("later", [False, True])
@pytest.mark.parametrize("change", GONE)
def test_no_other_permission_of_the_account_makes_a_vm_go(cli, with_vms, change, later):
    """The folder's label and any one permission of the account were enough: this run may not even touch its access there."""
    def someone(conn):
        change(conn)
        conn.left = [e.name for e, _who in conn.content.authorizationManager.perms]

    if not later:
        someone(with_vms)
    r, out = removal(cli, with_vms, "--delete-vms", meanwhile=someone if later else None)
    assert r.exit_code == 0 and vms(with_vms) == {"web01", "db01", "dc01"} and with_vms.left, r.output
    assert out.count("Kept VM 'web01': ") == out.count("Kept VM 'db01': ") == 1 and out.count("KEPT: ") == (0 if later else 2)
    report = out.split(IF_NOBODY)[1]
    assert "VM folder Deploy" in report and "2 VM(s) deployed by vmdeploy: db01, web01. " in report  # both are still named
    if not later:
        assert out.count(f"KEPT: {MAY_USE}") == 2


def test_without_a_deploy_permission_on_the_folder_there_is_no_question_about_its_vms(cli, with_vms):
    takes_it_away(with_vms)
    r, out = removal(cli, with_vms)  # the question would fail
    assert r.exit_code == 0 and "3 VM(s) in the account's folder are kept." in out and len(vms(with_vms)) == 3, r.output
    assert f"Permission for {SVC} on Folder root" in out  # the rest of the access is taken away all the same


@pytest.mark.parametrize("change", [takes_it_away, changes_it(propagate=False), changes_it(roleId=-1),
                                    lambda c: cannot_read_the_folder(c)])
def test_the_permission_is_looked_at_last_before_each_deletion(cli, with_vms, monkeypatch, change):
    """After everything else was found as planned for db01, and it was deleted; and before web01 is."""
    from vsphere_vm_deployment import inventory

    real = inventory.vm_properties_of

    def read(conn, vm, paths):
        props = real(conn, vm, paths)
        if vm.name == "web01":
            change(conn)
        return props

    monkeypatch.setattr(inventory, "vm_properties_of", read)
    r, out = cli(with_vms, "remove", "--delete-vms")
    assert vms(with_vms) == {"web01", "dc01"} and "VM db01 (powered off and deleted)" in out, r.output
    assert (f"Kept VM 'web01': the deploy permission of {SVC} on Folder Deploy is not there any more as it was in the plan." in out
            or f"Kept VM 'web01': the permission of {SVC} on Folder Deploy could not be read (Permission denied.)." in out)


def cannot_read_the_folder(conn):
    am = conn.content.authorizationManager
    real, folder = type(am).RetrieveEntityPermissions, find(conn, "Deploy")
    asked = []

    def look(entity, inherited):
        if entity == folder and not asked:
            asked.append(entity)
            raise vim.fault.NoPermission(msg="Permission denied.")
        return real(am, entity, inherited)

    am.RetrieveEntityPermissions = look


def test_only_the_very_account_and_folder_count_right_before_a_deletion(with_vms):
    am, folder = with_vms.content.authorizationManager, new_folder(with_vms)
    mine = access.find_existing(with_vms).permissions
    assert access._not_taken_away(with_vms, folder, SVC, mine) == access._not_taken_away(with_vms, folder, SVC.lower(), mine) == ""
    assert "is not there any more" in access._not_taken_away(with_vms, folder, "VSPHERE\\svc-deploy", mine)  # maybe another domain
    assert "is not there any more" in access._not_taken_away(with_vms, with_vms.lab, SVC, mine)
    [planned] = [p for p in mine if p.entity == folder]  # not planned for this folder, but for another one
    elsewhere = [p for p in mine if p is not planned] + [NS(**{**vars(planned), "entity": with_vms.lab})]
    assert "is not there any more" in access._not_taken_away(with_vms, folder, SVC, elsewhere)
    changes_it(group=True)(with_vms)  # a group of the same name
    assert "is not there any more" in access._not_taken_away(with_vms, folder, SVC, mine)
    am.RetrieveEntityPermissions = lambda **k: None
    assert "could not be read" in access._not_taken_away(with_vms, folder, SVC, mine)


BOB = "VSPHERE.LOCAL\\bob"


def second_account(conn, *, folder=None):
    """Another account with the same roles, with a new folder "Other" of its own or with this one."""
    plan = access.build_vcenter_plan(
        conn, principal="bob@vsphere.local", role_name=ROLE, folder=("/Lab/Other", folder), compute=("Host h1", Entity("h1")),
        datastores=[("ds1", Entity("ds1"))], networks=[("net", Entity("net"))],
        image_datastores=[("library", Entity("library"))], browse_datastores=[("other", Entity("other"))])
    if folder is None:
        plan.new_folder = (conn.lab, "Other")
    access.apply(conn, plan)
    return folder or find(conn, "Other")


def two_accounts(conn):
    """Each has a folder, with a VM of its own in it and one of the other account."""
    other = second_account(conn)
    Vm("bobs", other, notes=notes_of("bobs", BOB))
    Vm("svcs-in-bobs", other)
    Vm("bobs-in-svcs", new_folder(conn), notes=notes_of("bobs-in-svcs", BOB))
    return {"web01", "db01", "dc01", "bobs", "svcs-in-bobs", "bobs-in-svcs"}


@pytest.mark.parametrize("later", [False, True])
@pytest.mark.parametrize(("gone", "deleted"), [
    ((), {"web01", "db01", "bobs"}), (("Deploy",), {"bobs"}), (("Other",), {"web01", "db01"}), (("Deploy", "Other"), set())])
def test_of_two_accounts_each_folder_needs_its_own_accounts_permission(cli, with_vms, gone, deleted, later):
    everyone = two_accounts(with_vms)

    def change(conn):
        for name, who in (("Deploy", SVC), ("Other", BOB)):
            if name in gone:
                del conn.content.authorizationManager.perms[folder_permission(conn, name, who)]

    if not later:
        change(with_vms)
    r, out = removal(cli, with_vms, "--delete-vms", meanwhile=change if later else None)
    assert r.exit_code == 0 and vms(with_vms) == everyone - deleted, r.output
    assert with_vms.content.authorizationManager.perms == {} and role(with_vms, ROLE) is None  # both lose all of their access
    assert all(f"VM folder {x}" in out.split(IF_NOBODY)[1] for x in ("Deploy", "Other"))


def test_of_two_accounts_in_one_folder_only_the_one_with_the_permission_counts(cli, with_vms):
    folder = second_account(with_vms, folder=new_folder(with_vms))  # its label names the first account
    Vm("bobs", folder, notes=notes_of("bobs", BOB))
    takes_it_away(with_vms)
    r, out = removal(cli, with_vms, "--delete-vms")
    assert r.exit_code == 0 and vms(with_vms) == {"web01", "db01", "dc01"} and out.count(f"KEPT: {MAY_USE}") == 2, r.output


@pytest.mark.parametrize("both", [True, False])
def test_vms_in_a_folder_that_was_there_before_go_with_the_accounts_permission_on_it(cli, with_vms, both):
    team = Folder("Team", with_vms.lab)  # it has no label
    second_account(with_vms, folder=team)
    Vm("bobs", Folder("Web", team), notes=notes_of("bobs", BOB))
    Vm("svcs", team)
    if not both:
        del with_vms.content.authorizationManager.perms[folder_permission(with_vms, "Team", BOB)]
    r, out = removal(cli, with_vms, "--delete-vms")
    assert r.exit_code == 0 and vms(with_vms) == {"dc01", "svcs"} | (set() if both else {"bobs"}), r.output
    assert (f"KEPT: {MAY_USE}" in out) == both  # without the permission, nothing leads to that folder


def test_a_label_on_someone_elses_folder_makes_no_vm_go(cli, with_vms):
    """A label can be edited or copied. The account has setup's permission elsewhere, and none on this folder."""
    team = Folder("Team", with_vms.lab)
    team.customValue = [NS(key=v.key, value=v.value) for v in new_folder(with_vms).customValue]
    Vm("moved", team)
    assert {f.name: who for f, who in access.find_existing(with_vms).vm_folders(with_vms)} == {"Deploy": {SVC}, "Team": set()}
    r, _out = removal(cli, with_vms, "--delete-vms")
    assert r.exit_code == 0 and vms(with_vms) == {"moved", "dc01"}, r.output


SHARED = [("Deploy", {"web01", "db01", "dc01"}), ("Databases", {"db01", "dc01"}), ("db01", {"db01", "dc01"})]


@pytest.mark.parametrize("later", [False, True])
@pytest.mark.parametrize(("where", "left"), SHARED)
def test_vms_to_which_someone_else_was_given_access_are_kept(cli, with_vms, where, left, later):
    """Any account's VMs carry the same marker. With a second account in the folder, --delete-vms deleted its VMs too."""
    def share(conn):
        bob_gets(conn, find(conn, where))

    if not later:
        share(with_vms)
    r, out = removal(cli, with_vms, "--delete-vms", meanwhile=share if later else None)
    assert r.exit_code == 0 and vms(with_vms) == left, r.output
    assert "Kept VM 'db01': there are permissions that setup is not known to have set (CORP\\bob on" in out
    assert ("KEPT: there are permissions" in out) != later
    assert role(with_vms, ROLE) is None  # the access is gone all the same


def test_a_second_setup_on_the_same_folder_keeps_its_vms(cli, monkeypatch):
    """Two accounts with a role of their own on one existing folder."""
    conn = make_conn()
    access.apply(conn, vcenter_plan(conn))
    access.apply(conn, access.build_vcenter_plan(
        conn, principal="other@vsphere.local", role_name="team-b", folder=("/Lab", Entity("Lab")),
        compute=("Cluster C1", Entity("C1")), datastores=[("ds1", Entity("ds1"))], networks=[("net", Entity("net"))]))
    lab = Folder("Lab")
    vm = Vm("web01", lab)
    mine = access.find_existing(conn).permissions
    assert "VSPHERE.LOCAL\\other on" in access._in_use_by_others(conn, vm, lab, mine)
    conn.content.authorizationManager.perms.pop((Entity("Lab"), "vsphere.local\\other"))
    assert access._in_use_by_others(conn, vm, lab, mine) == ""


def test_a_vm_that_was_moved_out_of_the_folder_while_the_question_was_open_is_kept(cli, with_vms):
    def move(conn):
        vm = find(conn, "web01")
        vm.parent.childEntity.remove(vm)
        vm.parent = conn.lab
        conn.lab.childEntity.append(vm)

    r, out = removal(cli, with_vms, "--delete-vms", meanwhile=move)
    assert "Kept VM 'web01': it is not in the account's folder any more" in out and vms(with_vms) == {"web01", "dc01"}, r.output


def test_a_vm_of_which_the_permissions_cannot_be_read_is_kept(cli, with_vms):
    am = with_vms.content.authorizationManager
    real = am.RetrieveEntityPermissions
    am.RetrieveEntityPermissions = lambda entity, inherited: None if entity.name == "db01" else real(entity, inherited)
    r, out = removal(cli, with_vms, "--delete-vms")
    assert "Kept VM 'db01': the permissions on Vm db01 could not be read" in out and vms(with_vms) == {"db01", "dc01"}, r.output


def test_a_vm_whose_place_cannot_be_read_is_kept(with_folder):
    class Lost(Entity):
        @property
        def parent(self):
            raise vim.fault.NoPermission(msg="Permission to perform this operation was denied.")

    assert "was denied" in access._in_use_by_others(with_folder, Lost("web01"), new_folder(with_folder), [])


def test_a_vm_in_a_vapp_is_in_the_folder_of_the_vapp(with_folder):
    folder = new_folder(with_folder)
    mine = access.find_existing(with_folder).permissions
    vapp = Entity("shop")
    vapp.parentFolder, vapp.parent = folder, Entity("Resources")  # a vApp's parent is a resource pool
    vm = Vm("web01")
    vm.parentVApp = vapp
    assert access._in_use_by_others(with_folder, vm, folder, mine) == ""
    bob_gets(with_folder, vapp)
    assert "CORP\\bob" in access._in_use_by_others(with_folder, vm, folder, mine)


@pytest.mark.parametrize("names_the_folder", [True, False])
@pytest.mark.parametrize("where", ["inner", "outer"])
def test_every_vapp_around_a_vm_is_looked_at(with_folder, names_the_folder, where):
    """A vApp in a vApp may name the folder of the outermost one: the one in between must not be skipped then."""
    folder = new_folder(with_folder)
    mine = access.find_existing(with_folder).permissions
    vapps = {n: Entity(n) for n in ("outer", "inner")}
    for v in vapps.values():
        v.parentFolder, v.parentVApp, v.parent = folder, None, Entity("Resources")
    vapps["inner"].parentVApp = vapps["outer"]
    if not names_the_folder:
        vapps["inner"].parentFolder = None
    vm = Vm("web01")
    vm.parentVApp = vapps["inner"]
    assert access._in_use_by_others(with_folder, vm, folder, mine) == ""
    bob_gets(with_folder, vapps[where])
    assert "CORP\\bob" in access._in_use_by_others(with_folder, vm, folder, mine)


@pytest.mark.parametrize(("line", "left"), [
    ('Delete the 2 listed with "yes" now (power off + delete), then remove the access', {"dc01"}),
    ("Keep them (remove only the access; later they can only be deleted one by one, with `vmdeploy destroy`)", {"web01", "db01", "dc01"}),
    ("Cancel (nothing is changed)", {"web01", "db01", "dc01"}), (CTRL_C, {"web01", "db01", "dc01"})])
def test_the_question_about_the_vms_says_which_ones_it_means(cli, with_vms, line, left):
    found, there, cancels = access.find_existing(with_vms), vms(with_vms), line in (CTRL_C, "Cancel (nothing is changed)")
    r, out = cli(with_vms, "remove", answers=[("The account's folder still holds 3 VM(s).", line),
                                              *([] if cancels else [("Remove all of this?", "yes")])])
    assert vms(with_vms) == left and (role(with_vms, ROLE) is None) == (not cancels), r.output
    shown = shown_before("The account's folder still holds 3 VM(s).", out)  # all that the answer is about is listed by then
    assert all(f"{p.principal} on {access.entity_label(p.entity)}" in shown for p in found.permissions)
    assert all(name in shown for name in (*found.roles, *there)) and "no, not even by vmdeploy: KEPT" in shown


def test_when_no_vm_may_be_deleted_there_is_no_question_about_them(cli, with_vms):
    bob_gets(with_vms, new_folder(with_vms))
    r, out = removal(cli, with_vms)  # the question would fail
    assert r.exit_code == 0 and "3 VM(s) in the account's folder are kept." in out and len(vms(with_vms)) == 3, r.output


@pytest.mark.parametrize("label", [" for CORP\\svc; role vmdeploy-deployer; ids 101,102", " for CORP\\svc; role vmdeploy-deployer",
                                   " for CORP\\svc"])
def test_the_label_of_every_version_is_written_as_it_was_read(label):
    folder = OnServer(childEntity=[], customValue=[NS(key=9, value=access.LOCAL_USER_MARKER + label)])
    views = OnServer(CreateContainerView=lambda *a: OnServer(view=[folder], Destroy=lambda: None))
    conn = OnServer(is_vcenter=True, content=OnServer(rootFolder=None, viewManager=views, customFieldsManager=OnServer(
        field=[NS(name="vmdeploy", key=9)])))
    [(_folder, _items, owner, role_name, ids)] = access._marked_folders(conn)
    assert access._label(owner, role_name, ids) == access.LOCAL_USER_MARKER + label
