"""ISO copies vmdeploy left in `vmdeploy-iso/` folders: which VMs use them, and deleting the unused ones.

vmdeploy puts an ISO into `<datastore>/vmdeploy-iso/` when it has to be on the VM's datastore (uploaded from this
computer, or copied from another host). The copies are kept on purpose, so the next deployment to that datastore
reuses them. Nothing here deletes anything without the user's explicit choice, nor a copy that a VM may still use: "no
VM uses it" must have been found out, for every VM and its snapshots (Usage.doubt, shared_doubt). What cannot be seen from
here at all stays a limit: VMs of another vCenter Server, or not in the inventory, on shared storage.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from pyVmomi import vim

from . import inventory, isolib, privileges
from .errors import DeploymentError
from .logsetup import FILE_ONLY
from .tasks import fault_message, wait_task

log = logging.getLogger(__name__)
_SPACES = re.compile(r"\]\s*/?")


def norm(path: str) -> str:
    """'[ds]/a/b.iso', '[ds]  a/b.iso' -> '[ds] a/b.iso' (servers differ in format)."""
    return _SPACES.sub("] ", (path or "").strip(), count=1)


def is_copy(path: str) -> bool:
    try:
        return isolib.split(path)[1].startswith(f"{isolib.ISO_FOLDER}/")
    except ValueError:
        return False


class StillNeeded(DeploymentError):
    """An ISO copy is not deleted: a VM uses it, or that could not be ruled out."""


@dataclass
class Usage:
    """Which VMs use which ISO files, as far as it can be seen (iso_usage)."""

    users: dict[str, list[str]] = field(default_factory=dict)  # path as iso_paths gives it -> names of the VMs
    doubt: str = ""  # why an ISO without a user here may be in use all the same ("" when every VM was seen)

    def of(self, full: str) -> list[str]:
        """The VMs that use this file. In case of doubt too many: letter case is ignored, and a drive that names the
        file by its folder on the host ("[] /vmfs/volumes/...") counts on every datastore."""
        want = _key(full)
        inside = "/" + want.partition("] ")[2]
        return [name for path, names in self.users.items() for name in names
                if _key(path) == want or (path.startswith("[]") and _key(path).endswith(inside))]


def _key(path: str) -> str:
    return inventory.display(norm(path)).casefold()


def iso_usage(conn) -> Usage:
    """Every ISO attached to a VM's CD/DVD drive, now or in one of its snapshots (reverting to it would need the file
    again), with the VMs using it, in one bulk read, and one more for the snapshots. Raises DeploymentError when
    the VMs cannot be read: an empty answer would make every copy look unused, and unused copies get deleted. Keyed by
    path only, in every datacenter: a path used in one datacenter counts as used everywhere (never too few)."""
    refused: list[tuple[object, str]] = []
    try:
        vms = inventory.collect(conn, vim.VirtualMachine, ["name", "config.hardware.device", "snapshot"], strict=True,
                                refused=refused)
    except Exception as e:  # noqa: BLE001
        raise DeploymentError(f"Could not read which VMs use the ISO copies ({fault_message(e)}); "
                              "nothing was deleted.", hint="Run the command again.") from e
    usage = Usage()
    unread = []
    snapshots: dict[str, tuple[object, str]] = {}  # snapshot ID -> (the snapshot, its VM's name)
    hidden = {vm._moId for vm, path in refused if path == "snapshot"}
    for vm, props in vms:
        name = inventory.display(props.get("name", "?"))
        devices = props.get("config.hardware.device")
        if not devices:  # every VM has some: its configuration could not be read (e.g. its storage is down)
            unread.append(name)
        elif hidden and vm._moId in hidden:
            unread.append(f"{name} (its snapshots)")
        for path in iso_paths(devices):
            usage.users.setdefault(path, []).append(name)
        snapshots.update((s._moId, (s, name)) for s in inventory.snapshots_in(props.get("snapshot")))
    for name, devices in _snapshot_devices(conn, snapshots):
        if not devices:
            unread.append(f"{name} (its snapshots)")
        for path in iso_paths(devices):
            users = usage.users.setdefault(path, [])
            if name not in users and f"{name} (in a snapshot)" not in users:
                users.append(f"{name} (in a snapshot)")
    unread = list(dict.fromkeys(unread))
    if unread:
        shown = ", ".join(sorted(unread)[:5]) + (f" and {len(unread) - 5} more" if len(unread) > 5 else "")
        usage.doubt = (f"the configuration of {len(unread)} VM(s) could not be read, so they may use it: {shown}. Make "
                       "them accessible again, or remove them from the inventory")
    elif (sees := privileges.reads_whole_inventory(conn)) is not True:
        usage.doubt = ("this account may not see every VM (it has no read access at the top of the inventory)"
                       if sees is False else "whether this account sees every VM could not be checked")
    return usage


def _snapshot_devices(conn, snapshots: dict[str, tuple[object, str]]) -> list[tuple[str, object]]:
    """(VM name, the devices it had) for every snapshot; None for devices that could not be read."""
    if not snapshots:
        return []
    try:
        read = inventory.properties_of(conn, vim.vm.Snapshot, [obj for obj, _name in snapshots.values()],
                                       ["config.hardware.device"])
    except Exception as e:  # noqa: BLE001 - then what the snapshots use is not known: nothing is deleted
        log.warning("Could not read the VMs' snapshots: %s", fault_message(e))
        read = {}
    return [(name, read.get(moid, {}).get("config.hardware.device")) for moid, (_obj, name) in snapshots.items()]


def shared_doubt(conn, inv, full: str, datacenter: str | None = None) -> str:
    """Why other hosts' VMs may use this copy, unseen: signed in to an ESXi host directly, only that host's VMs are
    known, so only a datastore on its own local disks can be judged. "" when there is no such doubt."""
    if conn.is_vcenter:
        return ""
    ds_name = isolib.split(full)[0]
    dcs = isolib.datacenters_with(inv, ds_name, datacenter)
    if len(dcs) == 1 and _on_local_disks(dcs[0].datastores[ds_name].obj):
        return ""
    return (f"other hosts may use datastore {inventory.display(ds_name)} too, and signed in to one host only its own "
            "VMs are seen. Connect to vCenter Server to delete it, or use the ESXi Host Client")


def _on_local_disks(ds_obj) -> bool:
    try:
        return getattr(getattr(ds_obj.info, "vmfs", None), "local", None) is True
    except Exception as e:  # noqa: BLE001 - not known to be local
        log.debug("could not read the datastore's devices: %s", e)
        return False


def delete_unused(conn, inv, full: str, datacenter: str | None = None, usage: Usage | None = None) -> None:
    """Delete a copy that no VM uses. The VMs are read again for it (or `usage` was, just now): the list the user chose
    from may be old. Raises StillNeeded, and deletes nothing, when a VM uses it or that cannot be ruled out."""
    usage = usage or iso_usage(conn)
    if users := usage.of(full):
        raise StillNeeded(f"Kept {full}: used by {', '.join(users)}.")
    if why := usage.doubt or shared_doubt(conn, inv, full, datacenter):
        raise StillNeeded(f"Kept {full}: {why}.")
    delete(conn, inv, full, datacenter)


def iso_paths(devices, *, connected_only: bool = False) -> list[str]:
    """The ISO files attached to these devices' CD/DVD drives (a VM's config.hardware.device), as normalised
    "[datastore] path". The one rule for "a VM uses this ISO": attached, connected or not (`connected_only`: only
    drives connected now, as for the files a running VM keeps locked)."""
    return [norm(dev.backing.fileName) for dev in devices or []
            if isinstance(dev, vim.vm.device.VirtualCdrom)
            and isinstance(getattr(dev, "backing", None), vim.vm.device.VirtualCdrom.IsoBackingInfo)
            and dev.backing.fileName
            and (not connected_only or getattr(getattr(dev, "connectable", None), "connected", False))]


def datacenter_of(obj) -> str | None:
    """The name of the datacenter an inventory object (e.g. a VM) is in; None if it cannot be read."""
    try:
        while obj is not None and not isinstance(obj, vim.Datacenter):
            obj = getattr(obj, "parent", None) or getattr(obj, "parentVApp", None)
        return obj.name if obj is not None else None
    except Exception as e:  # noqa: BLE001
        log.debug("could not find the datacenter: %s", e)
        return None


def copies_attached(devices, dc: str | None) -> list[tuple[str | None, str]]:
    """The vmdeploy ISO copies attached to these CD/DVD devices (a VM's config.hardware.device, read together with
    whatever else is needed), as (datacenter name, path): datastore names are unique only within a datacenter."""
    return [(dc, path) for path in iso_paths(devices) if is_copy(path)]


def copies(inv, skipped: list[str] | None = None) -> list[isolib.DatastoreIso]:
    """All ISO files in vmdeploy-iso/ folders on the datastores this account may browse. Datastores that could
    not be searched are added to `skipped`."""
    found = []
    for dc in inv.datacenters.values():
        found += [i for i in isolib.find_isos(dc, skipped=skipped) if i.path.startswith(f"{isolib.ISO_FOLDER}/")]
    return found


def folder_entries(ds_obj, ds_name: str) -> list[str] | None:
    """What is inside <datastore>/vmdeploy-iso/ (names), or None when there is no such folder."""
    spec = vim.host.DatastoreBrowser.SearchSpec(matchPattern=["*"])
    try:
        res = wait_task(ds_obj.browser.SearchDatastore_Task(datastorePath=f"[{ds_name}] {isolib.ISO_FOLDER}",
                                                            searchSpec=spec), what="datastore search")
    except Exception as e:  # noqa: BLE001 - no folder (FileNotFound) or not browsable
        log.debug("no %s folder on %s: %s", isolib.ISO_FOLDER, ds_name, e)
        return None
    return [f.path for f in (res.file if res else None) or []]


def empty_folders(inv) -> list[tuple[object, str, object]]:
    """(datacenter, datastore name, datastore object) for every vmdeploy-iso/ folder with nothing in it."""
    out = []
    for dc in inv.datacenters.values():
        for ds in dc.datastores.values():
            if ds.usable and folder_entries(ds.obj, ds.name) == []:
                out.append((dc, ds.name, ds.obj))
    return out


def delete_empty_folder(conn, dc, ds_name: str, ds_obj) -> bool:
    """Delete <datastore>/vmdeploy-iso/ only if it is still empty (checked again just before). Only for a user who
    asks for it (`images prune`): a folder is deleted with everything in it, so a copy that another run puts there at
    that very moment would go with it."""
    if folder_entries(ds_obj, ds_name) != []:
        return False
    wait_task(conn.content.fileManager.DeleteDatastoreFile_Task(name=f"[{ds_name}] {isolib.ISO_FOLDER}",
                                                                datacenter=dc.obj), what="Delete empty folder")
    log.info("Deleted the empty folder [%s] %s", ds_name, isolib.ISO_FOLDER, extra=FILE_ONLY)
    return True


def delete(conn, inv, full: str, datacenter: str | None = None) -> None:
    """Delete one ISO copy, whatever is at that path right now: only through delete_unused, for a user who chose it.
    Datastore names are unique only within a datacenter: `datacenter` says which one is meant; without it the
    datastore name must be unique. The vmdeploy-iso/ folder stays, also when this was its last copy."""
    ds_name, _ = isolib.split(full)
    dcs = isolib.datacenters_with(inv, ds_name, datacenter)
    if len(dcs) != 1:
        why = (f"was not found in datacenter {datacenter}" if datacenter is not None else
               "is ambiguous: several datacenters have a datastore of that name" if dcs else "was not found")
        raise DeploymentError(f"Not deleted: {full} {why}.")
    dc = dcs[0]
    wait_task(conn.content.fileManager.DeleteDatastoreFile_Task(name=full, datacenter=dc.obj), what="Delete ISO")
    log.info("Deleted the ISO copy %s (datacenter %s)", full, dc.name, extra=FILE_ONLY)  # destroy, access, prune
