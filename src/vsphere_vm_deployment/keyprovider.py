"""vCenter key providers: list, add, back up and remove a Native Key Provider (needed for a virtual TPM).

The vSphere Client's "Back up" builds its download link from vCenter's own host name. When vCenter was installed
with an IP address as its system name (PNID) and has no proper host name, that link points at "localhost" and
the backup fails (Broadcom KB 312030, KB 404088). Common in small and test installations.

This does the same backup through the documented vSphere Automation API (Broadcom: "Export and Import vSphere
Native Key Provider Configuration"):
  1. POST /api/vcenter/crypto-manager/kms/providers?action=export {provider, password} -> a download URL and a
     one-time token;
  2. POST that URL with "Authorization: Bearer <token>" -> the backup file (.p12).
The download goes to the address vmdeploy is connected to, whatever host name vCenter put in the URL, over the
same trusted (validated or pinned) TLS connection as everything else. An export counts as the backup vCenter
requires. Needs Cryptographer.ManageKeyServers (an administrator).
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import os
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from . import limits
from .errors import AuthError, ConfigError, DeploymentError, TrustError, UserAborted
from .logsetup import register_secret
from .transfer import USER_AGENT

log = logging.getLogger(__name__)

SESSION_PATH = "/api/session"
EXPORT_PATH = "/api/vcenter/crypto-manager/kms/providers?action=export"
PRIVILEGE = "Cryptographer.ManageKeyServers"


PROVIDERS_PATH = "/api/vcenter/crypto-manager/kms/providers"


class NotSent(DeploymentError):
    """The connection for a request could not be made, so the request did not reach the server."""


@dataclass
class ExportState:
    """How far a backup got. From `asked` on vCenter may count it as the backup, whether or not the file ever arrives."""
    asked: bool = False  # the request was sent and not refused; without its answer, what vCenter did is not known
    answered: bool = False  # vCenter answered that it made the backup


KINDS = {"nativeProvider": "Native", "vCenter": "Standard (KMS)", "trustAuthority": "Trusted"}
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")


@dataclass
class Provider:
    name: str
    backed_up: bool | None  # None: vCenter did not say (or not a Native Key Provider)
    default: bool
    kind: str = "Native"
    tpm_required: bool | None = None
    default_of: list[str] = field(default_factory=list)  # clusters or hosts that have it as a default of their own

    @property
    def native(self) -> bool:
        return self.kind == "Native"


def providers(conn) -> list[Provider]:
    """All key providers of the vCenter (SOAP: CryptoManagerKmip.ListKmsClusters)."""
    cm = getattr(conn.content, "cryptoManager", None)
    if cm is None or not hasattr(cm, "ListKmsClusters"):
        return []
    try:
        clusters = cm.ListKmsClusters(includeKmsServers=False) or []
    except Exception as e:  # noqa: BLE001 - NoPermission for accounts without Cryptographer.ManageKeyServers
        raise DeploymentError(f"Could not list the key providers: {getattr(e, 'msg', e)}",
                              hint=f"This needs an administrator (privilege {PRIVILEGE}).") from e
    out = []
    for c in clusters:
        kind = KINDS.get(str(getattr(c, "managementType", "")), str(getattr(c, "managementType", "")) or "unknown")
        out.append(Provider(c.clusterId.id, getattr(c, "hasBackup", None) if kind == "Native" else None,
                            bool(getattr(c, "useAsDefault", False)), kind, getattr(c, "tpmRequired", None),
                            # The API leaves an empty list out: "none" and "not said" look the same here.
                            [_name(e) for e in getattr(c, "useAsEntityDefault", None) or []]))
    return out


def _name(entity) -> str:
    try:
        return entity.name
    except Exception as e:  # noqa: BLE001 - e.g. an object this account may not read
        log.debug("could not read the name of %s: %s", entity, e)
        return str(getattr(entity, "_moId", "?"))


def native_providers(conn) -> list[Provider]:
    return [p for p in providers(conn) if p.native]


def host_tpms(conn) -> list[tuple[str, str | None, bool | None, str]]:
    """(host, its cluster or None, has a TPM 2.0, TPM description) for every ESXi host. A Native Key Provider only
    works on hosts in a cluster; one with "Hosts need a TPM" also needs a TPM 2.0 there."""
    from pyVmomi import vim

    from .crypto import host_tpm

    content = conn.content
    view = content.viewManager.CreateContainerView(content.rootFolder, [vim.HostSystem], True)
    try:
        out = []
        for h in view.view:
            parent = h.parent
            cluster = parent.name if isinstance(parent, vim.ClusterComputeResource) else None
            out.append((h.name, cluster, *host_tpm(h)))
        return sorted(out)
    finally:
        view.Destroy()


def set_default(conn, name: str) -> None:
    """Make `name` vCenter's default key provider (used for new virtual TPMs)."""
    from pyVmomi import vim

    conn.content.cryptoManager.SetDefaultKmsCluster(entity=None, clusterId=vim.encryption.KeyProviderId(id=name))


def vm_keys(conn) -> tuple[dict[str, list[str]], list[str]]:
    """(key provider name -> names of the VMs whose keys (virtual TPM or encryption) come from it, names of the VMs
    whose configuration could not be read, e.g. inaccessible because their storage is down: they may use any key
    provider). One bulk read of every VM; read-only, for showing. Raises DeploymentError when the VMs cannot be read at
    all. `keyprovider remove` looks further (find_use)."""
    from .inventory import vm_properties

    used: dict[str, list[str]] = {}
    unchecked: list[str] = []
    for _vm, props in vm_properties(conn, ["name", "config.template", "config.keyId"]):
        if "config.template" not in props:  # always set in a configuration that could be read
            unchecked.append(props.get("name", "?"))
            continue
        key = props.get("config.keyId")
        if key is not None and getattr(key, "providerId", None) is not None:
            used.setdefault(key.providerId.id, []).append(props.get("name", "?"))
    return {k: sorted(v) for k, v in used.items()}, sorted(unchecked)


@dataclass
class Use:
    """Who uses a key provider, as far as vCenter shows it to this account. An empty one is no proof that nobody does."""
    vms: list[str] = field(default_factory=list)  # VMs with a key from it: their files, a disk, or a snapshot
    unread: list[str] = field(default_factory=list)  # VMs (or their snapshots) that could not be read: they may use it
    unseen: str = ""  # why there may be VMs that were not looked at
    others: list[str] = field(default_factory=list)  # what else uses it, or is set to: hosts, defaults of clusters
    doubts: list[str] = field(default_factory=list)  # what may use it without showing it here

    @property
    def beside_vms(self) -> list[str]:
        return [*self.others, *self.doubts]


def _provider_ids(key, devices) -> set[str | None]:
    """The key providers of a VM's key and of its disks' keys (also of the disks below a snapshot). None: a key that does
    not say whose it is."""
    keys = [key]
    for d in devices or []:
        backing = getattr(d, "backing", None)
        while backing is not None:
            keys.append(getattr(backing, "keyId", None))
            backing = getattr(backing, "parent", None)
    return {getattr(getattr(k, "providerId", None), "id", None) for k in keys if k is not None}


def find_use(conn, name: str) -> Use:
    """Everything vCenter shows that uses key provider `name`, or may. vCenter removes a key provider although VMs need its
    keys, so nothing after this would stop a mistake: what could not be read is reported, never taken for "not in use".

    Not to be found here: VMs that are not in this vCenter's inventory (unregistered, in a backup, a replica or a content
    library), objects this account is denied further down the inventory, and other products that hold keys from it."""
    from pyVmomi import vim

    from . import inventory, privileges
    from .tasks import fault_message

    use, refused, seen, snapshots = Use(), [], set(), {}
    try:
        vms = inventory.collect(conn, vim.VirtualMachine, ["name", "config.template", "config.keyId",
                                                           "config.hardware.device", "snapshot", "runtime.host"],
                                strict=True, refused=refused)
    except Exception as e:  # noqa: BLE001
        raise DeploymentError(f"Could not read the VMs: {fault_message(e)}. Which of them use the key provider is not "
                              "known.") from e
    withheld = {vm._moId for vm, _path in refused}

    def look(label: str, props: dict, snapshot: bool = False) -> None:
        devices = props.get("config.hardware.device")
        ids = _provider_ids(props.get("config.keyId"), devices)
        if name in ids:
            use.vms.append(f"{label} (in a snapshot)" if snapshot else label)
        elif not devices or None in ids:  # every VM has devices: it could not be read, or its key names no provider
            use.unread.append(f"{label} (its snapshots)" if snapshot else label)

    for vm, props in vms:
        label = inventory.display(props.get("name", "?"))
        seen.add(vm._moId)
        look(label, props)
        if vm._moId in withheld or "config.template" not in props:  # always set in a configuration that could be read
            use.unread.append(label)
        snapshots.update((s._moId, (s, label)) for s in inventory.snapshots_in(props.get("snapshot")))
    if snapshots:
        try:
            kept_back: list[tuple[object, str]] = []
            read = inventory.properties_of(conn, vim.vm.Snapshot, [s for s, _label in snapshots.values()],
                                           ["config.keyId", "config.hardware.device"], refused=kept_back)
            for s, _path in kept_back:  # what is left of it does not say that no key is needed
                read.pop(s._moId, None)
        except Exception as e:  # noqa: BLE001 - then all of them count as not read
            log.warning("Could not read the VMs' snapshots: %s", fault_message(e))
            read = {}
        for moid, (_s, label) in snapshots.items():
            look(label, read.get(moid, {}), snapshot=True)
    use.vms = sorted(set(use.vms))
    use.unread = sorted(set(use.unread))
    if (sees := privileges.reads_whole_inventory(conn)) is not True:
        use.unseen = ("this account has no read access at the top of the inventory, so it may not see every VM"
                      if sees is False else "whether this account sees every VM could not be checked")

    try:  # after the VMs: one that is made in between is then on its host's list, and missed above
        left_out: list[tuple[object, str]] = []
        hosts = inventory.collect(conn, vim.HostSystem, ["name", "runtime.cryptoKeyId", "vm"], strict=True, refused=left_out)
        clusters = inventory.collect(conn, vim.ClusterComputeResource, ["name", "configurationEx", "host"], strict=True)
        # also those of a single host: they name a host that is itself not shown
        homes = clusters + inventory.collect(conn, vim.ComputeResource, ["name", "host"], strict=True)
        use.others += [f"it is the default key provider set for {', '.join(k.default_of)}"
                       for k in providers(conn) if k.name == name and k.default_of]
    except Exception as e:  # noqa: BLE001
        log.warning("Could not read the hosts and clusters: %s", fault_message(e))
        use.unseen = use.unseen or "the hosts and clusters, and which VMs the hosts have, could not be read"
        return use
    hidden, unlisted = [], []
    keys_withheld = {h._moId for h, path in left_out if path == "runtime.cryptoKeyId"}
    for obj, props in hosts:
        host = props.get("name", "?")
        ids = _provider_ids(props.get("runtime.cryptoKeyId"), None)
        if name in ids:
            use.others.append(f"ESXi host {host} has its host key from it (for encrypted core dumps)")
        elif None in ids or obj._moId in keys_withheld:
            use.doubts.append(f"which key provider ESXi host {host} has its host key from could not be read")
        if props.get("vm") is None:  # a list that was left out is not an empty one
            unlisted.append(host)
        elif missed := {v._moId for v in props["vm"]} - seen:
            hidden.append(f"{len(missed)} on {host}")
    named = [props.get("runtime.host") for _vm, props in vms] + [h for _c, props in homes for h in props.get("host") or []]
    unnamed = sorted({props.get("name", "?") for _c, props in homes if props.get("host") is None})
    absent = {h._moId for h in named if h is not None} - {h._moId for h, _props in hosts}
    gaps = [use.unseen] if use.unseen else []
    if hidden:
        gaps.append("ESXi hosts have VMs that this account was not shown, or that were just made: "
                    f"{', '.join(hidden[:10])}{' ...' if len(hidden) > 10 else ''}")
    if unlisted:
        gaps.append(f"which VMs these ESXi hosts have could not be read: {', '.join(unlisted[:10])}"
                    f"{' ...' if len(unlisted) > 10 else ''}")
    if unnamed:
        gaps.append(f"which ESXi hosts belong to these clusters or standalone hosts could not be read: {', '.join(unnamed[:10])}"
                    f"{' ...' if len(unnamed) > 10 else ''}")
    if absent:
        gaps.append(f"{len(absent)} ESXi host(s) that the inventory names elsewhere were not shown to this account")
    use.unseen = "; ".join(gaps)
    for _cluster, props in clusters:
        config = props.get("configurationEx")
        vsan = getattr(config, "vsanConfigInfo", None)
        if config is None:
            use.doubts.append(f"the configuration of cluster {props.get('name', '?')} could not be read")
        elif getattr(vsan, "enabled", None) is None:  # also when it says nothing about vSAN at all: that is not "off"
            use.doubts.append(f"whether cluster {props.get('name', '?')} uses vSAN could not be read")
        elif vsan.enabled:
            use.doubts.append(f"cluster {props.get('name', '?')} uses vSAN, and whether its data is encrypted with this key "
                              "provider is not shown here (vSphere Client: the cluster > Configure > vSAN > Services)")
    return use


def refuse_if_used(conn, name: str) -> Use:
    """Stop when a VM uses key provider `name`, or might. Returns what else uses it, or may."""
    use = find_use(conn, name)
    if use.vms:
        raise ConfigError(f"{len(use.vms)} VM(s) use keys from '{name}': {', '.join(use.vms[:10])}"
                          f"{' ...' if len(use.vms) > 10 else ''}. Nothing was removed.",
                          hint="Removing it would leave those VMs unable to start. Delete them, or remove their virtual TPM "
                               "/ encryption (and their snapshots) first.")
    if use.unread:
        raise ConfigError(f"{len(use.unread)} VM(s) could not be checked: {', '.join(use.unread[:10])}"
                          f"{' ...' if len(use.unread) > 10 else ''}. Nothing was removed.",
                          hint="vCenter cannot read their configuration (e.g. their storage is unavailable), so they may use "
                               f"keys from '{name}'. Make them accessible again, or remove them from the inventory, then "
                               "run this again.")
    if use.unseen:
        raise ConfigError(f"Whether a VM uses keys from '{name}' is not known: {use.unseen}. Nothing was removed.",
                          hint="Run this again, with an account that can read the whole vCenter, e.g. an administrator who is "
                               "not denied any part of it.")
    return use


def _request(decision, method: str, path: str, *, headers: dict[str, str] | None = None,
             body: bytes | None = None, timeout: float = 60) -> tuple[int, bytes]:
    """One HTTPS request to the connected server over the trusted (validated or pinned) connection."""
    try:
        conn = decision.connect(timeout, "the key provider request")  # a failing certificate is a TrustError
    except (OSError, http.client.HTTPException) as e:
        raise NotSent(f"The request to {decision.host} failed: {e}") from e
    try:
        hdrs = {"User-Agent": USER_AGENT, "Connection": "close", "Accept": "application/json"}
        hdrs.update(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, limits.read_all(resp, limits.ANSWER)
    except (OSError, http.client.HTTPException, limits.TooLarge) as e:
        raise DeploymentError(f"The request to {decision.host} failed: {e}") from e
    finally:
        conn.close()


def _answer(data: bytes, what: str):
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as e:
        raise DeploymentError(f"vCenter's answer to {what} could not be read.") from e


def _api_message(data: bytes) -> str:
    """The text of a vSphere Automation API error ({"error_type": ..., "messages": [{"default_message": ...}]})."""
    try:
        err = json.loads(data or b"{}")
    except (ValueError, RecursionError):
        return (data or b"").decode("utf-8", "replace")[:200]
    if not isinstance(err, dict):
        return str(err)[:200]
    msgs = "; ".join(m.get("default_message", "") for m in err.get("messages") or [] if isinstance(m, dict))
    return msgs or str(err.get("error_type") or "")


class RestSession:
    """A vSphere Automation API session (POST /api/session with the user's password), logged out on exit."""

    def __init__(self, decision, user: str, password: str):
        self.decision, self.user, self.password = decision, user, password
        self.id: str | None = None

    def __enter__(self) -> str:
        basic = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        register_secret(basic)
        status, data = _request(self.decision, "POST", SESSION_PATH, headers={"Authorization": f"Basic {basic}"})
        if status in (401, 403):
            raise AuthError(f"vCenter's API refused the sign-in for {self.user}: {_api_message(data)}")
        if status >= 300:
            raise DeploymentError(f"Could not open an API session: HTTP {status} {_api_message(data)}")
        sid = _answer(data, "the API sign-in")
        if not isinstance(sid, str) or not sid:
            raise DeploymentError("vCenter's answer to the API sign-in had no session ID.")
        self.id = sid
        register_secret(self.id)
        return self.id

    def __exit__(self, *exc) -> None:
        if self.id:
            try:
                _request(self.decision, "DELETE", SESSION_PATH, headers={"vmware-api-session-id": self.id})
            except Exception as e:  # noqa: BLE001 - the session expires on its own
                log.debug("API session logout failed: %s", e)


def _check(status: int, data: bytes, what: str) -> None:
    if status in (401, 403):
        raise DeploymentError(f"vCenter refused to {what}: {_api_message(data)}",
                              hint=f"This needs an administrator (privilege {PRIVILEGE}).")
    if status >= 300:
        raise DeploymentError(f"vCenter could not {what}: HTTP {status} {_api_message(data)}")


def create(decision, session_id: str, name: str, *, tpm_required: bool = False) -> None:
    """Add a Native Key Provider (vSphere Automation API, Providers.create with a native_spec)."""
    body = {"provider": name, "native_spec": {}, "constraints": {"tpm_required": tpm_required}}
    status, data = _request(decision, "POST", PROVIDERS_PATH, body=json.dumps(body).encode(),
                            headers={"vmware-api-session-id": session_id, "Content-Type": "application/json"})
    _check(status, data, f"add the Native Key Provider '{name}'")


def delete(decision, session_id: str, name: str) -> None:
    """Remove a key provider (vSphere Automation API, Providers.delete)."""
    status, data = _request(decision, "DELETE", f"{PROVIDERS_PATH}/{quote(name, safe='')}",
                            headers={"vmware-api-session-id": session_id})
    _check(status, data, f"remove the key provider '{name}'")


def export(decision, session_id: str, provider: str, password: str | None, state: ExportState | None = None) -> bytes:
    """The backup file of a Native Key Provider. `password` protects the file (recommended). None, and only None,
    asks for an unprotected one: an empty password is a mistake, and vCenter would export without protection. `state`
    follows how far it got: it says after an error or Ctrl+C whether vCenter may have made the backup."""
    state = state or ExportState()
    body: dict[str, str] = {"provider": provider}
    if password is not None:
        if not password:
            raise DeploymentError("The backup password is empty. Nothing was exported.")
        body["password"] = password
    state.asked = True  # before it is sent: an interruption may come at any moment
    try:
        status, data = _request(decision, "POST", EXPORT_PATH, body=json.dumps(body).encode(),
                                headers={"vmware-api-session-id": session_id, "Content-Type": "application/json"})
    except (NotSent, TrustError):
        state.asked = False
        raise
    state.asked = not 300 <= status < 500  # refused; after a server error (5xx) it is not known what was done
    if status in (401, 403):
        raise DeploymentError(f"vCenter refused the backup: {_api_message(data)}",
                              hint=f"This needs an administrator (privilege {PRIVILEGE}).")
    if status >= 300:
        raise DeploymentError(f"vCenter could not back up '{provider}': HTTP {status} {_api_message(data)}")
    state.answered = True
    result = _answer(data, "the backup request")
    location = result.get("location") if isinstance(result, dict) else None
    token = location.get("download_token") if isinstance(location, dict) else None
    token = (token.get("token") if isinstance(token, dict) else token) or ""
    if isinstance(token, str) and token:
        register_secret(token)
    try:
        url = urlsplit(location["url"])
        usable = url.path.startswith("/") and isinstance(token, str)
    except (TypeError, KeyError, ValueError, AttributeError):  # none, or not an address
        usable = False
    if not usable:
        log.debug("unexpected export response keys: %s", list(result) if isinstance(result, dict) else type(result))
        raise DeploymentError("vCenter's answer to the backup request had no usable download location.")
    if url.hostname and url.hostname.lower() != decision.host.lower():
        # The case this command exists for: vCenter named its own download link after "localhost" (or another
        # name this computer may not reach). The file is on the vCenter we are connected to, so ask that.
        log.info("vCenter's download link names %s; downloading from %s instead", url.hostname, decision.host)
    path = url.path + (f"?{url.query}" if url.query else "")
    headers = {"Authorization": f"Bearer {token}"} if token else {"vmware-api-session-id": session_id}
    status, data = _request(decision, "POST", path, headers={**headers, "Accept": "*/*"}, timeout=120)
    if status >= 300:
        raise DeploymentError(f"Downloading the backup failed: HTTP {status} {_api_message(data)}")
    if not data:
        raise DeploymentError("vCenter returned an empty backup file.")
    return data



# ---------------------------------------------------------------------------- interactive flows (CLI and deploy)
def require_manageable(conn) -> None:
    """Key provider changes need vCenter and a password sign-in (for the API session)."""
    if not conn.is_vcenter:
        from .crypto import no_vtpm_on_esxi

        raise ConfigError("Key providers belong to vCenter; this is an ESXi host.", hint=no_vtpm_on_esxi(conn))
    if not conn.rest_credentials:
        raise AuthError("This needs a profile that signs in with a password.",
                        hint="It opens a vCenter API session with the same user and password; federated sign-in "
                             "is not supported for it yet.")


def show_table(provs: list[Provider]) -> None:
    from rich.markup import escape as esc
    from rich.table import Table

    from .ui import console

    t = Table("Key provider", "Type", "Default", "Backed up", "Hosts need a TPM")
    for k in provs:
        backed = {True: "yes", False: "[yellow]NO: vCenter does not use it yet[/]", None: "-"}[k.backed_up]
        tpm = {True: "yes", False: "no", None: "-"}[k.tpm_required]
        t.add_row(esc(k.name), k.kind, "yes" if k.default else "", backed, tpm)
    console.print(t)


BACKUP_PASSWORD = "VMDEPLOY_BACKUP_PASSWORD"


def backup_password(p, no_password: bool, *, ask: bool = True) -> str | None:
    """The password for a backup file; None only when --no-password asked for a file without one. An empty password
    (e.g. a CI secret that is not set) is refused: vCenter would export the keys unprotected without a word.

    ask=False: before a change that the backup follows, stop now for what could only fail later (an empty value, or
    none in a --yes run). A person is asked when the backup is made."""
    from .ui import console, warn

    if no_password:
        return None
    given = os.environ.get(BACKUP_PASSWORD)
    if given is not None:
        if not given.strip():
            raise ConfigError(f"{BACKUP_PASSWORD} is set but empty, so the backup would not be protected. Nothing was "
                              "changed.",
                              hint="Set it to the password for the backup file, or unset it to be asked. For a backup "
                                   "without a password (not recommended), use --no-password.")
        register_secret(given)
        return given
    if not ask and p.interactive:
        return None
    if p.interactive:
        console.print("Choose a password for vCenter to protect the backup file with. Without the file and its password, VMs with a "
                      "virtual TPM cannot be recovered if vCenter is lost.")
    while True:
        password = p.password("Password for the backup file:", field_name=f"{BACKUP_PASSWORD} (or --no-password)")
        if not password.strip():
            warn("An empty password would not protect the file; type one.")
        elif p.password("Repeat it:") != password:
            warn("The passwords do not match; try again.")
        else:
            register_secret(password)
            return password


def _default_target(name: str):
    from datetime import date
    from pathlib import Path

    return Path.cwd() / f"{name}-{date.today().isoformat()}.p12"


def backup_flow(conn, p, name: str, out=None, no_password: bool = False) -> None:
    """Export `name` to a .p12 file (vCenter only uses a Native Key Provider after this)."""
    from pathlib import Path

    from rich.markup import escape as esc

    from .ui import console, warn

    target = Path(out) if out else Path(p.text("Save the backup file to:", default=str(_default_target(name)),
                                              field_name="--out", assume_default=True)).expanduser()
    if target.exists():
        raise ConfigError(f"{target} already exists; nothing was overwritten.", hint="Choose another file with --out.")
    password = backup_password(p, no_password)
    # What was asked of vCenter: the file itself is not checked, so this never says that it is protected.
    protection = ("vCenter was asked to protect it with your password; not checked" if password else
                  "NOT password-protected")
    # The file is created (empty, readable by this user only) before the export: vCenter counts the export as
    # the backup, so if the file could not be written afterwards, the only copy of the backup would be lost.
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise ConfigError(f"Cannot create the folder {target.parent}: {e.strerror or e}. Nothing was exported.",
                          hint="Choose a file in a folder you can write to with --out.") from e
    try:
        fd = _create_private(target)
    except FileExistsError:
        raise ConfigError(f"{target} already exists; nothing was overwritten.",
                          hint="Choose another file with --out.") from None
    except OSError as e:
        raise ConfigError(f"Cannot create {target}: {e.strerror or e}. Nothing was exported.",
                          hint="Choose a file in a folder you can write to with --out.") from e
    data, state = None, ExportState()
    try:
        with os.fdopen(fd, "wb") as f:
            user, pwd = conn.rest_credentials
            with console.status(f"Backing up {esc(name)}..."), RestSession(conn.decision, user, pwd) as sid:
                data = export(conn.decision, sid, name, password, state)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException as e:
        target.unlink(missing_ok=True)  # nothing, or not all of it, was written: no empty or partial file is left
        if data is None and not state.asked:  # not exported: nothing was lost
            raise
        if data is None:
            raise _no_backup_file(conn, name, state, e) from e
        # vCenter already counts this export as the backup: its bytes must not be lost with the file.
        rescued = _rescue_backup(data, name)
        if rescued is None:
            raise DeploymentError(
                f"vCenter exported the backup of {name}, but it could not be written to {target} ({e}). vCenter now "
                "lists the key provider as backed up, although no backup file exists.",
                hint="Make room or choose another folder, then run `vmdeploy keyprovider backup` again, or "
                     "back it up in the vSphere Client: Configure > Security > Key "
                     "Providers > Back up.") from e
        if not isinstance(e, Exception):
            raise  # e.g. Ctrl+C while writing: the backup is safe (logged); stop as asked
        # Not where it was asked for: an error (a script must not take the backup to be at --out), but saved.
        raise DeploymentError(
            f"The backup of {name} could not be written to {target} ({e}). It was saved to {rescued} instead "
            f"({len(data):,} bytes, {protection}), and vCenter counts it as backed up.",
            hint="Move that file to where you keep backups, outside this vCenter"
                 + (", together with its password." if password else ". It has no password: whoever can read it can "
                                                                    "restore the key provider.")) from e
    console.print(f"[green]Saved the backup of {esc(name)} to {esc(str(target))} ({len(data):,} bytes, {protection}).[/]")
    if not password:
        warn("This backup has no password (--no-password): whoever can read the file can restore the key provider and "
             "use its keys. Keep it where only you can read it.")
    else:
        console.print("vmdeploy does not open the file, so it cannot say that the password is needed for it, or that a "
                      "restore works. Try a restore with it (e.g. on a test vCenter) before you depend on it.")
    try:  # the file is saved: not being able to look it up does not change that
        now = next((k for k in native_providers(conn) if k.name == name), None)
    except DeploymentError as e:
        log.debug("could not read the key provider's state: %s", e)
        now = None
    if now and now.backed_up:
        console.print("[green]vCenter now shows it as backed up: it can be used (e.g. for a virtual TPM).[/]")
    else:
        console.print("[yellow]vCenter does not show it as backed up yet. Refresh Configure > Security > Key Providers "
                      "in the vSphere Client in a minute.[/]")
    console.print(f"Keep this file {'and its password ' if password else ''}outside this vCenter (e.g. in your password "
                  "manager). To restore: vSphere Client > Configure > Security > Key Providers > Restore.")


def _no_backup_file(conn, name: str, state: ExportState, e: BaseException) -> DeploymentError:
    """The error for a backup that vCenter was asked for and that did not arrive. vCenter may use the key provider from now
    on, although nobody has the file that VMs with its keys would need after a loss of vCenter."""
    cancelled = isinstance(e, KeyboardInterrupt)
    log.error("The backup of key provider %s was requested, but no file was saved: %s", name,
              "cancelled" if cancelled else e)
    why = "it was cancelled" if cancelled else (getattr(e, "message", None) or str(e) or type(e).__name__).rstrip(".")
    did = "vCenter had already made the backup" if state.answered else "vCenter may have made the backup all the same"
    listed = None
    if not cancelled:  # Ctrl+C: stop now, without another request
        try:
            listed = next((k.backed_up for k in native_providers(conn) if k.name == name), None)
        except Exception as problem:  # noqa: BLE001 - only to say more
            log.debug("could not read the key provider's state: %s", problem)
    now = {True: "It lists the key provider as backed up now, which says nothing about a file",
           False: "It does not list the key provider as backed up now, but that can still change",
           None: "Whether it lists the key provider as backed up now is not known"}[listed]
    quoted = f'"{name}"' if " " in name else name
    return (UserAborted if cancelled else DeploymentError)(
        f"NO backup file of {name} was saved: {why}. {did}. {now}.",
        hint=f"Run `vmdeploy keyprovider backup --provider {quoted}` again until it says that the file was saved. "
             "Until then do not use this key provider for VMs, whatever \"Backed up\" says "
             "in vCenter or in `vmdeploy keyprovider list`. Other way: vSphere Client > Configure > Security > Key Providers "
             "> Back up.")


def _create_private(path) -> int:
    """Create `path` for writing, readable by this user only. An existing file (or a link planted there) is never
    opened: FileExistsError."""
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)


def _rescue_backup(data: bytes, name: str):
    """Save an exported backup that could not be written where asked into vmdeploy's own folder, readable by this
    user only: vCenter already counts the export as the backup, so its only copy must not be lost. Returns the path,
    or None when it cannot be written there either."""
    from datetime import datetime

    from .paths import config_dir

    path = None
    try:
        folder = config_dir() / "keyprovider-backups"
        folder.mkdir(parents=True, exist_ok=True)
        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:60] or "key-provider"
        path = folder / f"{stem}-{datetime.now():%Y%m%d-%H%M%S-%f}.p12"
        fd = _create_private(path)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        log.warning("Key provider backup of %s saved to %s (it could not be written where asked)", name, path)
        return path
    except OSError as e:
        log.warning("Could not save the key provider backup to %s either: %s", path or "vmdeploy's folder", e)
        return None


def refuse_unsaved_default(make_default: bool | None, backup: bool | None) -> None:
    if make_default and backup is False:
        raise ConfigError("A new key provider becomes the default only once its backup file is saved, so --default does not "
                          "go with --no-backup. Nothing was changed.",
                          hint="Leave out --no-backup. Or add it without --default, and later run `vmdeploy keyprovider "
                               "backup` and `vmdeploy keyprovider default`.")


def add_flow(conn, p, *, name: str | None = None, tpm_required: bool = False, make_default: bool | None = None,
             backup: bool | None = None, out=None, no_password: bool = False) -> str:
    """Plan, confirm, add a Native Key Provider, back it up, and only then make it the default. Returns its name.

    When the backup fails, the new key provider stays (it may already be in use, or be backed up again), and the default is
    the one it was: VMs must not get keys from a key provider of which nobody has a backup."""
    from pathlib import Path

    from rich.markup import escape as esc

    from .ui import console

    refuse_unsaved_default(make_default, backup)
    provs = providers(conn)
    if provs:
        show_table(provs)
    taken = {k.name for k in provs}
    new = name or p.text("Name of the new Native Key Provider:", default="vmdeploy-nkp", field_name="--name",
                         assume_default=True,
                         validate=lambda s: ("letters, digits, . _ -" if not NAME_RE.fullmatch(s)
                                             else "that name is taken" if s in taken else True))
    if not NAME_RE.fullmatch(new):
        raise ConfigError(f"'{new}' is not a valid name (letters, digits, '.', '_' and '-').")
    if new in taken:
        raise ConfigError(f"A key provider named '{new}' already exists.",
                          hint="Back it up with `vmdeploy keyprovider backup` if it is not backed up yet.")
    hosts = host_tpms(conn)
    if hosts and not any(cluster for _h, cluster, _t, _d in hosts):
        from .crypto import NEEDS_CLUSTER
        from .ui import warn

        warn("None of this vCenter's hosts is in a cluster, so no VM can use a Native Key Provider until one is. "
             + NEEDS_CLUSTER)
    if backup is not False:  # what would stop the backup later must not leave a key provider without one behind
        backup_password(p, no_password, ask=False)
        target = Path(out) if out else None if p.interactive else _default_target(new)  # None: asked for later
        if target is not None and target.exists():
            raise ConfigError(f"{target} already exists; nothing was overwritten, and nothing was added.",
                              hint="Choose another file with --out.")
    only_if_none = make_default is None  # not asked for: only where vCenter has no default
    make_default = backup is not False and (make_default if make_default is not None else not any(k.default for k in provs))
    console.print("[bold]Plan: nothing has been changed yet[/]")
    console.print(f"  Add Native Key Provider [bold]{esc(new)}[/] "
                  f"({'only hosts with a physical TPM 2.0' if tpm_required else 'usable on every host'})")
    if backup is not False:
        console.print("  Back it up to a file on this computer (vCenter only uses it after a backup), "
                      + ("[yellow]WITHOUT a password (--no-password)[/]" if no_password else "protected with a password"))
    if make_default:
        console.print("  Then make it vCenter's default key provider (new virtual TPMs get their keys from it); not if the "
                      "backup file cannot be saved")
    if not p.confirm("Add it?", default=True, assume=True):
        raise UserAborted("Nothing was changed.")
    user, pwd = conn.rest_credentials
    with console.status(f"Adding {esc(new)}..."), RestSession(conn.decision, user, pwd) as sid:
        create(conn.decision, sid, new, tpm_required=tpm_required)
    console.print(f"[green]Added the Native Key Provider {esc(new)}.[/]")
    if backup is False:
        console.print(f"[yellow]Not backed up yet, and not the default: vCenter does not use it until you run "
                      f"`vmdeploy keyprovider backup --provider {esc(new)}`. Then `vmdeploy keyprovider default --provider "
                      f"{esc(new)}` makes it the default.[/]")
        return new
    try:
        backup_flow(conn, p, new, out, no_password)
    except BaseException as e:
        _say_not_default(conn, new, wanted=make_default,
                         cancelled=isinstance(e, UserAborted) or not isinstance(e, Exception))
        raise
    if make_default:
        _make_default_after_backup(conn, new, only_if_none)
    return new


def _say_not_default(conn, new: str, *, cancelled: bool, wanted: bool) -> None:
    """After a backup that failed: what became of the new key provider, and which one is the default."""
    from .ui import warn

    default = "vmdeploy did not change vCenter's default key provider"
    if not cancelled:  # Ctrl+C: stop now, without another request
        try:
            now = next((k.name for k in providers(conn) if k.default), None)
            default += (f", but vCenter lists {new} as the default now: choose another one with `vmdeploy keyprovider "
                        "default`, or save the backup before a VM uses it" if now == new
                        else f": it is still {now}" if now else ": there is none")
        except Exception as e:  # noqa: BLE001 - only to say more
            log.debug("could not read the default key provider: %s", e)
    log.warning("Key provider %s was added, but its backup was not completed; it was not made the default", new)
    warn(f"The key provider {new} was added and stays in vCenter, because its backup was not completed as asked. {default}."
         + (f" Once its backup file is saved, `vmdeploy keyprovider default --provider {new}` makes it the default."
            if wanted else ""))


def _make_default_after_backup(conn, new: str, only_if_none: bool) -> None:
    from rich.markup import escape as esc

    from .tasks import fault_message
    from .ui import console

    try:
        if only_if_none:  # the questions for the backup may have taken a while
            other = next((k.name for k in providers(conn) if k.default and k.name != new), None)
            if other:
                console.print(f"[yellow]{esc(other)} was made the default key provider in the meantime, so it was kept.[/]")
                return
        set_default(conn, new)
    except Exception as e:  # noqa: BLE001 - vSphere faults, a lost connection
        raise DeploymentError(f"{new} was added and its backup is saved, but it could not be made the default key provider: "
                              f"{getattr(e, 'message', None) or fault_message(e)}",
                              hint=f"Look at `vmdeploy keyprovider list`, then run `vmdeploy keyprovider default --provider "
                                   f"{new}`.") from e
    console.print(f"[green]{esc(new)} is now the default key provider.[/]")


UNSEEN_USE = ("vCenter removes a key provider even while something needs its keys, so nothing but these checks stops a "
              "mistake. They cannot see VMs outside this vCenter's inventory (unregistered, in backups, replicas or content "
              "libraries), objects this account is denied, or other products that use its keys.")


def remove_flow(conn, p, prov: Provider, *, given: bool, accept_other_use: bool = False) -> None:
    """Check, plan, confirm, check again, remove, and look once more. `given`: the name was given as an option."""
    from rich.markup import escape as esc

    from .ui import console, warn

    name = prov.name
    with console.status("Looking for what uses it..."):
        use = refuse_if_used(conn, name)
    with p.section("Plan: nothing has been changed yet"):
        console.print(f"  Remove key provider [bold]{esc(name)}[/]. No VM that this account sees in vCenter uses it.")
        console.print("  Its keys are gone from vCenter afterwards. Only its backup file (.p12), with the password if it has "
                      "one, can restore it." + (" vCenter lists no backup of it." if prov.backed_up is False else "")
                      if prov.native else "  vCenter gets no keys from it afterwards, until it is set up again.")
        if prov.default:
            console.print("  [yellow]It is vCenter's default key provider: new virtual TPMs get no key until another one is "
                          "the default.[/]")
        console.print(f"  {UNSEEN_USE}")
        for line in use.beside_vms:
            warn(f"{'In use' if line in use.others else 'Not known'}: {line}.")
        p.require_consent(f"Removing {name}")
        if use.beside_vms and not accept_other_use and not p.confirm(
                "Remove it all the same? (See the warnings above.)", default=False, assume=False):
            if p.interactive:
                raise UserAborted("Nothing was removed.")
            raise ConfigError(f"'{name}' is used by something other than a VM, or may be: {'; '.join(use.beside_vms)}. Nothing "
                              "was removed.",
                              hint="Check that in the vSphere Client. If it can go all the same, add --accept-other-use.")
        typed = p.text(f"Type the name ({name}) to confirm:", field_name="--provider",
                       # --yes with --provider: the name was given explicitly; interactively it is typed
                       default=name if (given and not p.interactive) else None, assume_default=given)
        if typed != name:
            raise UserAborted("The name did not match. Nothing was removed.")
    user, pwd = conn.rest_credentials
    with console.status(f"Removing {esc(name)}..."), RestSession(conn.decision, user, pwd) as sid:
        # Again: the question may have been open while someone made a VM.
        if new := set(refuse_if_used(conn, name).beside_vms) - set(use.beside_vms):
            raise ConfigError(f"Something changed since the plan: {'; '.join(sorted(new))}. Nothing was removed.",
                              hint="Run the command again to see the new plan.")
        try:
            delete(conn.decision, sid, name)
        except NotSent:
            raise
        except DeploymentError:  # its answer may have been lost, not the removal
            if not _is_gone(conn, name):
                raise
    log.info("Removed the key provider %s", name)
    console.print(f"[green]Removed the key provider {esc(name)}.[/]")
    _look_once_more(conn, name)
    if not any(k.default for k in providers(conn)):
        console.print("[yellow]vCenter has no default key provider now; new virtual TPMs cannot get a key "
                      "until you add one (`vmdeploy keyprovider add`).[/]")


def _is_gone(conn, name: str) -> bool:
    try:
        return name not in {k.name for k in providers(conn)}
    except DeploymentError as e:
        log.debug("could not list the key providers: %s", e)
        return False


def _look_once_more(conn, name: str) -> None:
    """A VM made between the last check and the removal has a key that vCenter no longer has: say so while it still runs."""
    from .ui import warn

    try:
        use = find_use(conn, name)
    except DeploymentError as e:
        warn(f"Whether a VM got a key from {name} at the last moment could not be checked: {e.message}")
        return
    if use.vms:
        raise DeploymentError(f"{name} was removed, but {len(use.vms)} VM(s) have a key from it by now: "
                              f"{', '.join(use.vms[:10])}{' ...' if len(use.vms) > 10 else ''}. They may not start again "
                              "without it.",
                              hint="Restore it from its backup file right away (vSphere Client > Configure > Security > Key "
                                   "Providers > Restore), and do not power these VMs off before that.")
    if use.unread:
        warn(f"Could not be checked after the removal: {', '.join(use.unread[:10])}{' ...' if len(use.unread) > 10 else ''}. "
             f"If one of them has a key from {name}, restore the key provider from its backup file.")
    if use.unseen:
        warn(f"Whether a VM got a key from {name} at the last moment is not known: {use.unseen}.")
