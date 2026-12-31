"""What may delete a VM, and what a failure or Ctrl+C at a bad moment leaves behind: confirmations without a terminal,
which VM a name means, which server a results file belongs to, the order of a replacement, and a VM whose creation
was interrupted.

`Server` is a small in-memory vCenter (or ESXi host): the bulk and single reads the code makes, and a record of what
is deleted. The commands and steps under test are the real ones."""

import contextlib
import json
import threading
import zlib
from itertools import pairwise
from types import SimpleNamespace as NS

import pytest
from printedlist import printed_rows
from pyVmomi import vim, vmodl
from terminal import CTRL_C, CTRL_D, at_a_terminal, shown_before
from typer.testing import CliRunner

from vsphere_vm_deployment import access, batch, connection, deploy, inventory, tasks, ui, vmnotes
from vsphere_vm_deployment.cli import app
from vsphere_vm_deployment.errors import (
    ConfigError,
    DeploymentError,
    MissingInput,
    UserAborted,
    VmDeployError,
)
from vsphere_vm_deployment.images import ResolvedImage
from vsphere_vm_deployment.inventory import GiB
from vsphere_vm_deployment.manifest import BatchSpec, Manifest
from vsphere_vm_deployment.profiles import Profile, ProfileStore

MARK = "[deployed-by: vsphere-vm-deployment]\nversion: test"
HERE, ELSEWHERE = "11111111-2222-3333-4444-555555555555", "99999999-8888-7777-6666-555555555555"
DELETE, POWER_OFF = "VirtualMachine.Inventory.Delete", "VirtualMachine.Interact.PowerOff"
CREATE = "VirtualMachine.Inventory.Create"


def done(result):
    """A vSphere task that has succeeded."""
    return NS(info=NS(state="success", progress=None, result=result, error=None))


def uuid_of(moid: str) -> str:
    return f"50000000-0000-0000-0000-{zlib.crc32(moid.encode()):012}"


class Conn:
    """The parts of connection.Connection the code under test uses."""

    def __init__(self, server):
        self.server, self.managed_by, self.user, self.rest_credentials = server, None, "ops@example.test", None
        self.profile = NS(endpoint="vc.example.test", name="lab", host="vc.example.test", port=443,
                          url_host="vc.example.test")
        self.si = NS(_stub=None, CurrentTime=lambda: None)
        self.is_vcenter = server.kind == "vcenter"
        self.about = NS(instanceUuid=server.uuid if self.is_vcenter else None, apiType="VirtualCenter")
        self.content = NS(
            about=self.about, sessionManager=NS(currentSession=NS(key="session")),
            authorizationManager=NS(privilegeList=server.privileges, HasPrivilegeOnEntities=server.has),
            ovfManager=NS(CreateImportSpec=lambda **k: server.import_spec()),
            fileManager=NS(DeleteDatastoreFile_Task=server.delete_path))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


class Server:
    kind = "vcenter"

    def __init__(self, monkeypatch, uuid=HERE, kind="vcenter"):
        self.uuid, self.kind = uuid, kind
        self.vms: dict[str, tuple] = {}
        self.events: list[str] = []
        self.by_path: list[str] = []
        self.lacking: set[str] = set()
        self.unreadable: Exception | None = None
        self.privileges: list = []  # none listed, as on a simulator, unless a test sets them
        self.import_error: str | None = None
        self.root, self.lab, self.other = NS(_moId="group-v1"), NS(_moId="group-lab"), NS(_moId="group-other")
        self.ds = inventory.DatastoreInfo(name="ds1", obj=NS(_moId="datastore-1"), type="VMFS", capacity=1000 * GiB,
                                          free=500 * GiB, uncommitted=0, accessible=True, maintenance="normal",
                                          hosts={"esx-a"})
        self.dc = inventory.DatacenterInventory(
            name="DC", obj=NS(_moId="datacenter-1"), vm_folder=self.root, datastores={"ds1": self.ds},
            hosts={"esx-a": NS(name="esx-a", moid="host-1", mem_bytes=0, cpu_threads=0)},
            folders={"/": self.root, "/Lab": self.lab, "/Other": self.other})
        self.conn = Conn(self)
        monkeypatch.setattr(inventory, "collect", self.collect)
        monkeypatch.setattr(inventory, "vm_properties_of", self.read)
        monkeypatch.setattr(inventory, "properties_of", self.place)
        monkeypatch.setattr(inventory, "discover", lambda conn, dc=None: inventory.Inventory({"DC": self.dc}, True))
        monkeypatch.setattr(access, "delete_vm", self.delete)
        monkeypatch.setattr(connection, "connect", lambda profile, prompter, trust: self.conn)

    @property
    def deleted(self) -> list[str]:
        return [e.split()[1] for e in self.events if e.startswith("delete ")]

    def add(self, moid: str, name: str, folder=None, notes: str = MARK, uuid: str | None = "", freed: int = 0):
        vm = vim.VirtualMachine(moid)
        self.vms[moid] = (vm, {
            "name": name, "parent": folder or self.lab, "runtime.host": NS(_moId="host-1"), "config.annotation": notes,
            "config.instanceUuid": uuid_of(moid) if uuid == "" else uuid, "runtime.powerState": "poweredOn",
            "storage.perDatastoreUsage": [NS(datastore=self.ds.obj, unshared=freed)]})
        self.dc.vm_names.add(name)
        return vm

    def change(self, moid: str, **props):
        self.vms[moid][1].update({k.replace("__", "."): v for k, v in props.items()})

    def collect(self, conn, kind, paths, root=None, strict=False, refused=None):
        if kind is vim.HostSystem:
            return [(vim.HostSystem("host-1"), {"summary.hardware.uuid": self.uuid} if self.uuid else {})]
        inside = [row for row in self.vms.values()
                  if root in (None, self.root) or getattr(row[1]["parent"], "_moId", None) == root._moId]
        return [(vm, {k: v for k, v in props.items() if k in paths and v is not None}) for vm, props in inside]

    def place(self, conn, kind, objs, paths):
        """Where the plan's resource pool belongs to, and which hosts are there."""
        found = {vim.ResourcePool: {"owner": NS(_moId="domain-c1")}, vim.ComputeResource: {"host": [vim.HostSystem("host-1")]}}
        return {o._moId: found[kind] for o in objs}

    def read(self, conn, vm, paths):
        if self.unreadable:
            raise DeploymentError(f"Could not read the VM: {self.unreadable}")
        if vm._moId not in self.vms:
            raise DeploymentError("Could not read the VM: it may have been deleted or moved meanwhile.")
        return {k: v for k, v in self.vms[vm._moId][1].items() if k in paths and v is not None}

    def delete(self, vm, label=None):
        self.events.append(f"delete {vm._moId}")
        self.vms.pop(vm._moId)

    def delete_path(self, name, datacenter):
        self.by_path.append(name)
        return done(None)

    def has(self, entity, sessionId, privId):
        return [NS(entity=e, privAvailability=[NS(privId=i, isGranted=i not in self.lacking) for i in privId])
                for e in entity]

    def grant_all_but(self, *lacking: str):
        from vsphere_vm_deployment.privileges import required_privileges

        self.privileges += [NS(privId=p, onParent=p == DELETE) for p in
                            sorted({p for ids in required_privileges().values() for p in ids})]
        self.lacking = set(lacking)

    def import_spec(self):
        self.events.append("validate")
        if self.import_error:
            return NS(error=[NS(msg=self.import_error)], warning=[], importSpec=None, fileItem=[])
        return NS(error=[], warning=[], fileItem=[],
                  importSpec=vim.vm.VmImportSpec(configSpec=vim.vm.ConfigSpec(name="web01")))


@pytest.fixture
def server(monkeypatch):
    ProfileStore().save(Profile(name="lab", host="vc.example.test"), make_default=True)
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setattr(deploy.time, "sleep", lambda s: None)
    s = Server(monkeypatch)
    s.add("vm-901", "bystander1", folder=s.other)  # nobody names them, so they stay, whatever a test does
    s.add("vm-902", "bystander2", folder=s.other, notes="someone else's VM")
    yield s
    assert {"vm-901", "vm-902"} <= s.vms.keys(), s.events
    assert s.by_path == []  # a VM is deleted by its ID: another one can have its path by then


def run(*args, stdin="no\n"):
    """A command as a script or a pipe runs it: stdin is not a terminal."""
    return CliRunner().invoke(app, [str(a) for a in args], input=stdin)


def said(result) -> str:
    return " ".join(result.output.split())


# ------------------------------------------------------------------------------------ no terminal is not a "yes"
def results(tmp_path, rows, name="batch-1.json", **doc):
    f = tmp_path / name
    f.write_text(json.dumps({"batch": True, "datacenter": "DC", "finished": "2026-12-24T10:00:00", "vms": rows, **doc}))
    return f


CHANGES = {
    "destroy": ["destroy", "web01"],
    "destroy --batch": ["destroy", "--batch", "RESULTS"],
    "deploy": ["deploy", "--local", "x.ova"],
    "deploy --replace": ["deploy", "--local", "x.ova", "--replace"],
    "deploy --batch": ["deploy", "--batch", "--local", "x.ova"],
    "access setup": ["access", "setup"],
    "access remove": ["access", "remove"],
    "keyprovider add": ["keyprovider", "add"],
    "keyprovider backup": ["keyprovider", "backup"],
    "keyprovider default": ["keyprovider", "default"],
    "keyprovider remove": ["keyprovider", "remove", "--provider", "nkp"],
    "images prune --delete-unused": ["images", "prune", "--delete-unused"],
}
READS = {"list": ["list"], "inventory": ["inventory"], "doctor": ["doctor"], "access audit": ["access", "audit"],
         "keyprovider list": ["keyprovider", "list"], "images prune": ["images", "prune"]}


class SignedIn(VmDeployError):
    exit_code = 77  # the command got as far as signing in


@pytest.fixture
def sign_in_only(server, monkeypatch, tmp_path):
    def connect(*a, **k):
        raise SignedIn("signing in")

    monkeypatch.setattr(connection, "connect", connect)
    monkeypatch.setattr(deploy, "connect", connect)
    f = results(tmp_path, [{"name": "web01", "status": "deployed", "moid": "vm-1"}], vcenter_uuid=HERE)
    return lambda args: [str(f) if a == "RESULTS" else a for a in args]


@pytest.mark.parametrize("args", CHANGES.values(), ids=CHANGES.keys())
def test_a_command_that_changes_something_needs_yes_without_a_terminal(sign_in_only, args):
    """Not even signed in: `echo no | vmdeploy destroy web01` used to delete the VM."""
    r = run(*sign_in_only(args))
    assert r.exit_code == 2, r.output
    assert "there is no terminal to ask in" in said(r) and "add --yes" in said(r)
    assert run(*sign_in_only(args), "--yes").exit_code == 77  # with --yes it goes ahead


@pytest.mark.parametrize("args", READS.values(), ids=READS.keys())
def test_a_command_that_only_reads_works_without_a_terminal(sign_in_only, args):
    assert run(*sign_in_only(args)).exit_code == 77


def test_destroy_deletes_only_what_was_agreed_to(server, monkeypatch):
    server.add("vm-1", "web01")
    assert run("destroy", "web01").exit_code == 2 and server.deleted == []
    with monkeypatch.context() as m:
        for no in ("no", CTRL_C, CTRL_D):
            at_a_terminal(m, ("Permanently delete 'web01'", no))
            assert run("destroy", "web01").exit_code == 130 and server.deleted == []
        at_a_terminal(m, ("Permanently delete 'web01'", "yes"))
        assert run("destroy", "web01").exit_code == 0 and server.deleted == ["vm-1"]
    server.add("vm-2", "web02")
    assert run("destroy", "web02", "--yes").exit_code == 0 and server.deleted == ["vm-1", "vm-2"]


def test_destroy_shows_which_vm_it_is_and_checks_it_again(server, monkeypatch):
    """`destroy NAME` is also the way to delete the VMs of a results file that does not identify them."""
    asked = []

    def answer(self, question, **k):
        asked.append(question)
        server.change("vm-1", config__annotation="adopted by another team")  # while the question was open
        return True

    server.add("vm-1", "web01")
    monkeypatch.setattr(ui.Prompter, "confirm", answer)
    r = run("destroy", "web01", "--datacenter", "DC", "--yes")
    assert "(folder /Lab, host esx-a, ID vm-1) on vc.example.test" in asked[0]
    assert r.exit_code == 1 and server.deleted == [] and "no longer mark it" in said(r)
    assert run("destroy", "web01", "--yes", "--force").exit_code == 0 and server.deleted == ["vm-1"]


def test_a_yes_is_only_assumed_with_yes(monkeypatch):
    monkeypatch.setattr(ui.sys, "stdin", NS(isatty=lambda: False))
    piped, approved = ui.Prompter(interactive=True), ui.Prompter(interactive=False)
    assert approved.confirm("Delete it?", assume=True) is True
    with pytest.raises(MissingInput, match="no terminal"):
        piped.confirm("Delete it?", assume=True)
    assert piped.confirm("Save the password?", assume=False) is False  # a "no" changes nothing: still assumed
    approved.require_consent("Deleting web01")
    with pytest.raises(MissingInput):
        piped.require_consent("Deleting web01")
    for closed in (None, NS(isatty=lambda: (_ for _ in ()).throw(ValueError("closed file")))):
        monkeypatch.setattr(ui.sys, "stdin", closed)  # `<&-`, or closed after the start: no terminal, no crash
        with pytest.raises(MissingInput, match="no terminal"):
            ui.Prompter(interactive=True).confirm("Delete it?", assume=True)


def test_an_existing_profile_is_not_replaced_without_yes(server):
    args = ["profile", "add", "--name", "lab", "--host", "other.example.test", "--auth", "password", "--username", "u",
            "--no-remember"]
    assert run(*args).exit_code == 2 and ProfileStore().get("lab").host == "vc.example.test"
    assert run(*args, "--yes").exit_code == 0 and ProfileStore().get("lab").host == "other.example.test"


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_a_profile_is_replaced_only_after_a_yes(monkeypatch, answer):
    """The question names the server of the saved one. With a no, that one stays as it is, and so does its password."""
    ProfileStore().save(Profile(name="lab", host="vc.example.test", username="ops", remember_secret=True))
    before, forgotten = ProfileStore().get("lab"), []
    monkeypatch.setattr("vsphere_vm_deployment.credentials.delete_secrets", lambda profile: forgotten.append(profile.host) or (["password"], True))
    asked = at_a_terminal(monkeypatch, answer)
    r = run("profile", "add", "--name", "lab", "--host", "other.example.test", "--auth", "password", "--username", "u", "--no-remember")
    assert asked == ["A profile named 'lab' already exists (vc.example.test:443). Replace it? (yes/no, suggested: no)"], r.output
    if answer != "yes":
        assert r.exit_code == 130 and ProfileStore().get("lab") == before and forgotten == [], r.output
    else:
        assert r.exit_code == 0 and ProfileStore().get("lab").host == "other.example.test" and forgotten == ["vc.example.test"], r.output


@pytest.mark.parametrize(("answer", "saved"), [("yes", [True]), ("no", [False]), (None, [False]), (CTRL_C, [])])
def test_a_profile_keeps_a_password_only_after_a_yes(monkeypatch, answer, saved):
    """--yes alone does not say so: that is what --remember is for. When the question is left, there is no profile."""
    monkeypatch.setattr("vsphere_vm_deployment.credentials.keychain_available", lambda: True)
    if answer:
        at_a_terminal(monkeypatch, ("Save the password / client secret in the OS keychain after the first successful sign-in?", answer))
    r = run("profile", "add", "--name", "new", "--host", "vc.example.test", "--auth", "password", "--username", "u", *([] if answer else ["--yes"]))
    assert r.exit_code == (0 if saved else 130) and [p.remember_secret for p in ProfileStore().list()] == saved, r.output


@pytest.mark.parametrize("kind", ["one VM", "a batch"])
def test_the_review_itself_is_not_accepted_without_a_terminal(server, monkeypatch, kind):
    """The last check before anything is built, whoever calls it."""
    dep = single(server) if kind == "one VM" else batch_of(server, monkeypatch, ["web01"])
    assert dep._review_plan() is True  # --yes
    monkeypatch.setattr(ui.sys, "stdin", NS(isatty=lambda: False))
    dep.p = ui.Prompter(interactive=True)
    with pytest.raises(MissingInput, match="no terminal"):
        dep._review_plan()


@pytest.mark.parametrize("kind", ["one VM", "a batch"])
@pytest.mark.parametrize("choice", ["Deploy", "Change my answers", "Cancel", CTRL_C])
def test_at_a_terminal_only_a_deploy_below_the_review_goes_on(server, monkeypatch, capsys, kind, choice):
    """What is built, and which VM is deleted for it, is on the screen when the question comes."""
    server.add("vm-1", "web01")
    at_a_terminal(monkeypatch, *[("Delete the existing VM 'web01'", "yes")] * (kind == "one VM"))
    if kind == "one VM":
        dep, goes = single(server, interactive=True), "existing VM 'web01' will be DELETED first (folder /Lab, host esx-a, ID vm-1)"
        dep._preflight()
    else:
        dep = batch_of(server, monkeypatch, ["web01"], interactive=True)
        goes = "web01: the existing VM 'web01' (folder /Lab, host esx-a, ID vm-1) will be DELETED and re-created"
    also = [("Delete and re-create the 1 existing VM(s) (web01)?", "yes")] * ((kind, choice) == ("a batch", "Deploy"))
    asked, _earlier = at_a_terminal(monkeypatch, choice, *also), capsys.readouterr()
    left = {"Cancel": "nothing was changed", CTRL_C: "Cancelled by user"}.get(choice)
    with pytest.raises(UserAborted, match=left) if left else contextlib.nullcontext():
        assert dep._review_plan() is (choice == "Deploy")
    review = shown_before("What next?", capsys.readouterr().err)
    assert asked[0] == "What next?" and len(asked) == 1 + len(also)
    assert "nothing has been changed yet" in review and "2 vCPU, 2 GB RAM, 20 GB disk" in review and goes in review
    assert server.deleted == []


# ------------------------------------------------------------------------------------ destroy --batch: which server
ROW = {"name": "web01", "status": "deployed", "moid": "vm-1", "host": "esx-old"}


def test_a_batch_of_another_server_is_never_deleted_by_name(server, tmp_path):
    """The same manifest deployed in a lab and in production gives both the same names, both with the marker."""
    server.add("vm-7", "web01")
    f = results(tmp_path, [ROW], vcenter_uuid=ELSEWHERE, profile="production")
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 2 and server.deleted == []
    assert "deployed to another server than vc.example.test" in said(r) and "profile production" in said(r)


def test_one_file_of_another_server_stops_the_whole_command(server, tmp_path):
    """Also when a file of this server lists a VM of the same name: neither hides the other."""
    server.add("vm-1", "web01")
    here = results(tmp_path, [ROW], "here.json", vcenter_uuid=HERE)
    there = results(tmp_path, [ROW], "there.json", vcenter_uuid=ELSEWHERE)
    for files in ((here, there), (there, here)):
        r = run("destroy", "--batch", files[0], "--batch", files[1], "--yes")
        assert r.exit_code == 2 and server.deleted == [] and "there.json" in said(r)


def test_a_file_that_does_not_name_its_server_says_how_to_delete_its_vms(server, tmp_path):
    server.add("vm-1", "web01")
    f = results(tmp_path, [ROW, {"name": "$(touch x)", "status": "deployed"}, {"name": "--force", "status": "deployed"}])
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 2 and server.deleted == []
    assert "never deleted by their names alone" in said(r)
    assert "vmdeploy destroy web01 --datacenter DC" in said(r)
    # the file may have been edited: what is offered for copying never contains shell syntax or an option
    assert "destroy $(" not in said(r) and "destroy --force" not in said(r) and said(r).count("destroy NAME") == 2


def test_a_server_that_cannot_be_identified_deletes_nothing(server, monkeypatch, tmp_path):
    server.add("vm-1", "web01")
    server.conn.about.instanceUuid = None
    r = run("destroy", "--batch", results(tmp_path, [ROW], vcenter_uuid=HERE), "--yes")
    assert r.exit_code == 2 and server.deleted == [] and "Could not read which server" in said(r)


def test_a_batchs_vms_are_deleted_by_id_and_shown_where_they_are_now(server, tmp_path):
    """The list is what the user confirms: each VM with its own place, state and what happens to it."""
    server.dc.hosts["esx-b"] = NS(name="esx-b", moid="host-2", mem_bytes=0, cpu_threads=0)
    server.add("vm-1", "web01-renamed", folder=server.other)
    server.add("vm-2", "web01")  # somebody else's VM took the name
    server.add("vm-3", "web02")
    server.change("vm-3", runtime__host=NS(_moId="host-2"), runtime__powerState="poweredOff")
    server.add("vm-4", "web03", notes="someone else's VM")
    rows = [{**ROW, "instance_uuid": uuid_of("vm-1")}, *({**ROW, "name": f"web0{n}", "moid": f"vm-{n + 1}"} for n in (2, 3, 4))]
    r = run("destroy", "--batch", results(tmp_path, rows, vcenter_uuid=HERE), "--yes")
    assert r.exit_code == 4 and server.deleted == ["vm-1", "vm-3"], r.output
    assert printed_rows(r.output, "VM", "Folder", "Host", "Power", "Action") == [
        ("web01-renamed (was web01)", "/Other", "esx-a", "on", "delete"),
        ("web02", "/Lab", "esx-b", "off", "delete"),
        ("web03", "/Lab", "esx-a", "on", "not deployed by vmdeploy (its Notes have no vmdeploy marker)"),
        ("web04", "-", "esx-old", "", "not found (already deleted)")], r.output  # gone: the host that the file names


@pytest.mark.parametrize("no", ["no", CTRL_C])
def test_a_batchs_vms_are_listed_before_the_question_which_counts_those_that_go(server, monkeypatch, tmp_path, no):
    server.add("vm-1", "web01")
    server.add("vm-2", "web02", notes="someone else's VM")
    rows = [ROW, {**ROW, "name": "web02", "moid": "vm-2"}]
    asked = at_a_terminal(monkeypatch, no)
    r = run("destroy", "--batch", results(tmp_path, rows, vcenter_uuid=HERE))
    assert asked == ["Permanently delete these 1 VM(s) on vc.example.test and their disks? This cannot be undone. (yes/no, "
                     "suggested: no)"]
    assert "On vc.example.test: VM Folder Host Power Action web01 /Lab esx-a on delete web02" in shown_before(asked[0], r.output)
    assert r.exit_code == 130 and server.deleted == []


def test_the_list_of_a_batchs_vms_is_readable_in_80_columns(server, monkeypatch, tmp_path):
    monkeypatch.setenv("COLUMNS", "80")
    server.add("vm-1", "bt-fail-1-renamed", folder=server.root)
    server.add("vm-3", "bt-fail-3", folder=server.root, notes="someone else's VM")
    rows = [{**ROW, "name": "bt-fail-1"}, {**ROW, "name": "bt-fail-3", "moid": "vm-3"}]
    r = run("destroy", "--batch", results(tmp_path, rows, vcenter_uuid=HERE), "--yes")
    assert server.deleted == ["vm-1"] and r.exit_code == 4
    titles, *lines = r.output.partition("Deleted '")[0].splitlines()[1:]
    starts, listed = [titles.index(title) for title in titles.split()], []
    for line in lines:
        cells = [line[a:b].strip() for a, b in pairwise([*starts, None])]
        if cells[2]:  # it has a host: another VM
            listed.append(cells)
        else:  # a cell goes on here. Where it breaks is up to the console: older Windows ones have a column less
            listed[-1] = [f"{above} {cell}".strip() for above, cell in zip(listed[-1], cells, strict=True)]
    assert titles.split() == ["VM", "Folder", "Host", "Power", "Action"] and max(len(x) for x in (titles, *lines)) <= 80, r.output
    assert listed == [["bt-fail-1-renamed (was bt-fail-1)", "/", "esx-a", "on", "delete"],
                      ["bt-fail-3", "/", "esx-a", "on", "not deployed by vmdeploy (its Notes have no vmdeploy marker)"]], r.output


def test_a_vm_the_file_has_no_id_for_is_listed_not_deleted(server, tmp_path):
    """Files of 0.2.0 have no ID for a failed VM that was kept."""
    server.add("vm-1", "web01")
    server.add("vm-2", "web02")
    rows = [ROW, {"name": "web02", "status": "failed", "kept": True}, {"name": "web03", "status": "failed",
                                                                      "cleanup_failed": True}]
    r = run("destroy", "--batch", results(tmp_path, rows, vcenter_uuid=HERE), "--yes")
    assert server.deleted == ["vm-1"] and r.exit_code == 4
    assert "vmdeploy destroy web02 --datacenter DC" in said(r) and "not found (already deleted, or renamed)" in said(r)


def test_an_id_now_held_by_another_vm_is_refused(server, tmp_path):
    server.add("vm-1", "web01")
    row = {**ROW, "instance_uuid": uuid_of("vm-other")}
    r = run("destroy", "--batch", results(tmp_path, [row], vcenter_uuid=HERE), "--yes")
    assert server.deleted == [] and r.exit_code == 4 and "instance UUID is another one" in said(r)


def test_an_esxi_host_is_recognised_by_its_hardware_and_the_vm_by_its_uuid(monkeypatch, server, tmp_path):
    """ESXi has no instance UUID of its own and numbers its VMs itself."""
    esxi = Server(monkeypatch, uuid=HERE, kind="esxi")
    esxi.add("1", "web01")
    known = {"name": "web01", "status": "deployed", "moid": "1", "instance_uuid": uuid_of("1")}
    r = run("destroy", "--batch", results(tmp_path, [known], esxi_uuid=ELSEWHERE), "--yes")
    assert r.exit_code == 2 and esxi.deleted == [] and "another server" in said(r)
    r = run("destroy", "--batch", results(tmp_path, [{**known, "instance_uuid": None}], esxi_uuid=HERE), "--yes")
    assert r.exit_code == 4 and esxi.deleted == [] and "no instance UUID" in said(r)
    r = run("destroy", "--batch", results(tmp_path, [known], esxi_uuid=HERE.upper()), "--yes")
    assert r.exit_code == 0 and esxi.deleted == ["1"]


@pytest.mark.parametrize("what, change, why", [
    ("marker", {"config__annotation": "adopted by another team"}, "no longer mark it"),
    ("name", {"name": "web01-keep"}, "renamed meanwhile"),
    ("folder", {"parent": NS(_moId="group-other")}, "moved to another folder"),
    ("identity", {"config__instanceUuid": None}, "not the same VM any more"),
])
def test_a_vm_changed_while_the_question_was_open_is_kept(server, monkeypatch, tmp_path, what, change, why):
    server.add("vm-1", "web01")
    server.add("vm-2", "web02")

    def answer(self, question, **k):
        server.change("vm-1", **change)  # by a colleague, meanwhile
        return True

    monkeypatch.setattr(ui.Prompter, "confirm", answer)
    rows = [ROW, {**ROW, "name": "web02", "moid": "vm-2"}]
    r = run("destroy", "--batch", results(tmp_path, rows, vcenter_uuid=HERE), "--yes")
    assert server.deleted == ["vm-2"] and r.exit_code == 4 and why in said(r)


def test_a_vm_in_several_files_counts_once_and_two_vms_of_one_name_both_count(tmp_path):
    a = results(tmp_path, [ROW, {"name": "web02", "status": "failed", "kept": True}], "a.json", vcenter_uuid=HERE)
    b = results(tmp_path, [ROW, {"name": "web02", "status": "deployed", "moid": "vm-9"},
                           {"name": "web01", "status": "deployed", "moid": "vm-8"}], "b.json", vcenter_uuid=HERE)
    rows, _dcs = batch.load_batch_vms([a, b])
    assert sorted(r["moid"] for r, _server in rows) == ["vm-1", "vm-8", "vm-9"]


# ------------------------------------------------------------------------------------ which VM is replaced
def single(server, *, fmt="ova", interactive=False, name="web01", folder="/Lab", tmp=None):
    """A single-VM deployment as it is before its pre-flight checks."""
    opts = deploy.DeployOptions(profile=Profile(name="lab", host="vc.example.test"), manifest=Manifest(),
                                interactive=interactive, replace=True)
    dep = deploy.Deployment(opts)
    equip(dep, server, fmt)
    dep.plan = plan_for(server, name, folder)
    return dep


def equip(dep, server, fmt):
    dep.conn, dep.inv = server.conn, inventory.Inventory({"DC": server.dc}, True)
    dep.image = ResolvedImage("url" if fmt == "ova" else "datastore_iso", f"image.{fmt}", fmt, sha256="ab" * 32,
                              datastore="ds1", datastore_path="iso/image.iso")
    dep._check_iso_on_datastore = lambda: None
    dep._check_iso = lambda: None
    if fmt == "ova":
        info = NS(properties=[], networks=[], eulas=[], has_cloud_init_properties=False, disks_for=lambda option: [])
        dep.pkg = NS(info=info, descriptor="<xml/>", total_disk_bytes=lambda: 5 * GiB, manifest_entries=dict,
                     member_size=lambda p: 1, path="image.ova", close=lambda: None)
    dep._power_and_finish = lambda: server.events.append("power on")


def plan_for(server, name="web01", folder="/Lab"):
    created = vim.VirtualMachine("vm-new")

    def create_vm(config, pool, host):
        server.events.append("create")
        server.vms["vm-new"] = (created, {"name": config.name, "parent": server.lab,
                                          "config.annotation": config.annotation,
                                          "config.instanceUuid": uuid_of("vm-new")})
        return NS(info=NS(state="success", progress=None, result=created, error=None), CancelTask=lambda: None)

    target = {"/Lab": server.lab, "/Other": server.other}[folder]
    target.CreateVM_Task = create_vm
    return deploy.Plan(dc=server.dc, name=name, folder_path=folder, folder=target, pool_path="Resources",
                       pool=NS(_moId="resgroup-1"), host=NS(name="esx-a", obj=vim.HostSystem("host-1"), cluster="C"), datastore=server.ds,
                       cpu=2, memory_mb=2048, disk_gb=20, guest_id="ubuntu64Guest", hardware_version="vmx-21",
                       iso_datastore_path="[ds1] iso/image.iso")


def batch_of(server, monkeypatch, names, *, fmt="ova", conflict="replace", interactive=False):
    """A batch with these VMs in /Lab, up to and including its pre-flight checks."""
    opts = deploy.DeployOptions(profile=Profile(name="lab", host="vc.example.test"),
                                manifest=Manifest(batch=BatchSpec(name_conflict=conflict)), interactive=interactive)
    dep = batch.BatchDeployment(opts, batch.BatchOptions())
    equip(dep, server, fmt)
    for check in ("_check_networks", "_check_slot_compat", "_check_host_load"):
        monkeypatch.setattr(batch.BatchDeployment, check, lambda self, *a: None)
    monkeypatch.setattr(batch.BatchDeployment, "_portgroup_vlans", lambda self: {})
    target = batch.Target(label="esx-a", host=NS(name="esx-a", cluster="C", obj=None), cluster=None, pool=None,
                          pool_path="Resources", datastore=server.ds)
    dep.targets = [target]
    dep.plan = plan_for(server)
    for k, name in enumerate(names, 1):
        s = batch.Slot(n=k, i=k, target=target, name=name, pattern_name=name, clash=name in server.dc.vm_names)
        s.plan = plan_for(server, name)
        dep.slots.append(s)
    dep._preflight()
    return dep


def test_only_a_vm_in_the_target_folder_is_replaced(server):
    """vCenter keeps names unique within a folder only: web01 in /Other is another team's VM."""
    server.add("vm-other", "web01", folder=server.other)
    dep = single(server)
    dep._preflight()
    assert dep.plan.replace_vm is None
    assert "folder /Other, host esx-a, ID vm-other" in dep.plan.blockers[0] and "folder /Lab" in dep.plan.blockers[0]
    with pytest.raises(ConfigError, match="Cannot deploy"):
        dep._review_plan()
    assert server.deleted == []


def test_the_vm_in_the_target_folder_is_replaced_whatever_else_has_its_name(server, capsys):
    server.add("vm-1", "web01")
    server.add("vm-other", "web01", folder=server.other)
    dep = single(server)
    dep._preflight()
    assert dep.plan.blockers == [] and dep.plan.replace_vm.moid == "vm-1"
    assert dep._review_plan() is True
    assert "(folder /Lab, host esx-a, ID vm-1)" in " ".join(capsys.readouterr().err.split())  # shown in the review


def test_two_vms_of_one_name_in_the_target_folder_are_ambiguous(server):
    server.add("1", "web01")
    server.add("2", "web01")
    dep = single(server)
    dep._preflight()
    assert dep.plan.replace_vm is None and "which one to replace is not clear" in dep.plan.blockers[0]


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_a_vm_is_replaced_only_after_a_yes(server, monkeypatch, answer):
    server.add("vm-1", "web01")
    asked = at_a_terminal(monkeypatch, answer)
    dep = single(server, interactive=True)
    left = {"no": "nothing was changed", CTRL_C: "Cancelled by user"}.get(answer)
    with pytest.raises(UserAborted, match=left) if left else contextlib.nullcontext():
        dep._preflight()
    assert asked == ["Delete the existing VM 'web01' (folder /Lab, host esx-a, ID vm-1; power off + delete from disk) and "
                     "re-create it? (yes/no, suggested: no)"]
    assert (dep.plan.replace_vm is not None) == (answer == "yes") and server.deleted == []


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_a_batch_replaces_vms_only_after_a_yes(server, monkeypatch, capsys, answer):
    """The review, with the VMs that are there already, is shown before anything is asked; the question counts and names those VMs.
    With a no, only the others are deployed; with Ctrl+C, none is."""
    server.add("vm-1", "web01")
    asked = at_a_terminal(monkeypatch, "Deploy the 2 VM(s)", answer)
    dep = batch_of(server, monkeypatch, ["web01", "web02"], interactive=True)
    with pytest.raises(UserAborted, match="Cancelled by user") if answer is CTRL_C else contextlib.nullcontext():
        assert dep._review_plan() is True
    assert asked == ["What next?", "Delete and re-create the 1 existing VM(s) (web01)? (yes/no, suggested: no)"]
    out = capsys.readouterr().err
    assert "web01: the existing VM 'web01' (folder /Lab, host esx-a, ID vm-1) will be DELETED and re-created" in shown_before(asked[0], out)
    below_the_titles = printed_rows(out.partition(asked[0])[0], "#", "VM", "Host", "Datastore", "Address", "Check")
    assert [row for row in below_the_titles if row[0].isdigit()] == [  # the notes follow, without a number
        ("1", "web01", "esx-a", "ds1", "-", "! warning"), ("2", "web02", "esx-a", "ds1", "-", "ok")], out
    assert answer is CTRL_C or [s.status for s in dep.slots] == ["ready" if answer == "yes" else batch.SKIPPED, "ready"]


@pytest.mark.parametrize("order", [("vm-1", "vm-other"), ("vm-other", "vm-1")])
def test_a_batch_replaces_only_vms_in_its_folder(server, monkeypatch, order):
    """The VM read last used to win when a name was used in several folders."""
    for moid in order:
        server.add(moid, "web01", folder=server.lab if moid == "vm-1" else server.other)
    server.add("vm-2", "web02", folder=server.other)
    server.add("vm-3", "web03", notes="made by hand")
    one, two, three = batch_of(server, monkeypatch, ["web01", "web02", "web03"]).slots
    assert two.plan.replace_vm is None and "only a VM in the same folder is replaced" in two.blockers[0]
    assert one.blockers == [] and one.plan.replace_vm.moid == "vm-1" and "ID vm-1" in one.warnings[0]
    assert three.plan.replace_vm is None and "never replaced" in three.blockers[0]


def test_a_clash_without_replace_names_every_vm_of_that_name(server, monkeypatch):
    server.add("vm-1", "web01")
    server.add("vm-other", "web01", folder=server.other)
    [s] = batch_of(server, monkeypatch, ["web01"], conflict="skip").slots
    assert s.plan.replace_vm is None and "ID vm-1" in s.blockers[0] and "ID vm-other" in s.blockers[0]


# ------------------------------------------------------------------------------------ the order of a replacement
def replacing(server, **kw):
    """A confirmed replacement of web01, about to be built."""
    if "vm-1" not in server.vms:
        server.add("vm-1", "web01")
    dep = single(server, **kw)
    dep._preflight()
    assert dep.plan.blockers == []
    return dep


def run_step(dep, step):
    """One step as Deployment.run takes it, with whatever run does after a failure."""
    dep._run_steps = step
    dep.run()


def test_the_old_vm_is_deleted_after_the_iso_is_in_place_and_before_the_new_one(server):
    dep = replacing(server, fmt="iso")
    dep._stage_iso = lambda: server.events.append("stage")
    dep._build()
    assert server.events == ["stage", "delete vm-1", "create", "power on"]


def test_a_failed_iso_upload_leaves_the_old_vm(server):
    def stage():
        raise DeploymentError("the datastore is full")

    dep = replacing(server, fmt="iso")
    dep._stage_iso = stage
    with pytest.raises(DeploymentError, match="full"):
        dep._build()
    assert server.deleted == []


def test_an_image_vcenter_rejects_leaves_the_old_vm(server, capsys):
    dep = replacing(server)
    server.import_error = "unsupported hardware family"
    with pytest.raises(DeploymentError, match="rejected the image"):
        run_step(dep, dep._build)
    assert server.deleted == [] and "already deleted" not in capsys.readouterr().err


def test_the_old_vm_is_deleted_once_vcenter_accepted_the_image(server):
    dep = replacing(server)
    dep._check_upload_hosts = lambda: server.events.append("hosts")
    dep._import_package = lambda result: server.events.append("import")
    with contextlib.suppress(AttributeError):  # the reconfiguration after the import is not part of this test
        dep._build()
    assert server.events[:4] == ["validate", "hosts", "delete vm-1", "import"]


def test_an_upload_host_that_cannot_be_checked_leaves_the_old_vm(server, capsys):
    """This server says nothing about its hosts' certificates: that was taken for "nothing is wrong with them"."""
    dep = replacing(server)
    with pytest.raises(DeploymentError, match="was not replaced: the ESXi host .* could not be read. It was not touched"):
        run_step(dep, dep._build)
    assert server.deleted == [] and server.events == ["validate"] and "already deleted" not in capsys.readouterr().err


@pytest.mark.parametrize("change, why", [
    ({"config__annotation": ""}, "no longer mark it"), ({"name": "web01-old"}, "renamed"),
    ({"parent": NS(_moId="group-other")}, "another folder"), ({"config__instanceUuid": "other"}, "not the same VM"),
])
def test_the_old_vm_is_checked_again_right_before_it_is_deleted(server, change, why):
    dep = replacing(server, fmt="iso")
    dep._stage_iso = lambda: server.change("vm-1", **change)  # while the ISO was uploaded
    with pytest.raises(DeploymentError, match=why):
        dep._build()
    assert server.events == []  # not deleted, and nothing created


def test_an_old_vm_that_cannot_be_read_again_is_not_deleted(server):
    dep = replacing(server, fmt="iso")
    server.unreadable = RuntimeError("the session is not authenticated")
    with pytest.raises(DeploymentError, match="not authenticated.*not touched"):
        dep._build()
    assert server.events == []


@pytest.mark.parametrize("lacking, blocked", [
    (CREATE, True), (DELETE, True), (POWER_OFF, True), ("Datastore.AllocateSpace", True), ("Network.Assign", False),
    ("VirtualMachine.State.CreateSnapshot", False), ("VirtualMachine.Interact.SetCDMedia", False)])
def test_missing_rights_block_a_replacement_when_they_could_cost_both_vms(server, monkeypatch, lacking, blocked):
    """They are only a warning for a new VM. No network is mapped here, so Network.Assign is not needed; a snapshot
    or CD/DVD media are not needed to create a VM from an OVA."""
    server.grant_all_but(lacking)
    server.add("vm-1", "web01")
    dep = single(server)
    dep._preflight()
    assert bool(dep.plan.blockers) is blocked
    [s] = batch_of(server, monkeypatch, ["web01"]).slots
    assert bool(s.blockers) is blocked
    if blocked:
        assert lacking in dep.plan.blockers[0] and lacking in s.blockers[0]


def test_rights_that_cannot_be_read_block_a_replacement_only(server):
    server.grant_all_but()
    server.conn.content.sessionManager.currentSession = None  # e.g. the session ended meanwhile
    dep = single(server)
    dep._preflight()
    assert dep.plan.blockers == []  # a new VM: as before
    server.add("vm-1", "web01")
    dep = single(server)
    dep._preflight()
    assert "privileges could not be read" in dep.plan.blockers[0]


def test_rights_lost_since_the_review_keep_the_old_vm(server):
    server.grant_all_but()
    dep = replacing(server, fmt="iso")
    dep._stage_iso = lambda: server.lacking.add(CREATE)
    with pytest.raises(DeploymentError, match=CREATE):
        dep._build()
    assert server.events == []


def test_the_new_vm_must_fit_once_the_old_one_is_gone_but_never_beside_it(server, monkeypatch):
    server.ds.free = 1 * GiB  # the new VM takes 5 GB right away
    server.add("vm-1", "web01", freed=2 * GiB)
    dep = single(server)
    dep._preflight()
    assert "ds1 has 1.0 GB free" in dep.plan.blockers[0] and "frees 2.0 GB" in dep.plan.blockers[0]
    [s] = batch_of(server, monkeypatch, ["web01"]).slots
    assert "ds1" in s.blockers[0]

    server.change("vm-1", storage__perDatastoreUsage=None)  # not known: the old VM is kept
    dep = single(server)
    dep._preflight()
    assert "could not be read" in dep.plan.blockers[0]
    [s] = batch_of(server, monkeypatch, ["web01"]).slots
    assert "ds1" in s.blockers[0]

    server.change("vm-1", storage__perDatastoreUsage=[NS(datastore=server.ds.obj, unshared=10 * GiB)])
    dep = single(server)
    dep._preflight()
    assert dep.plan.blockers == []
    [s] = batch_of(server, monkeypatch, ["web01"]).slots
    assert s.blockers == []


def test_an_unknown_key_provider_blocks_a_replacement(server, monkeypatch):
    """The warning promised that nothing is left behind if vCenter cannot create the virtual TPM: nor is the old VM."""
    monkeypatch.setattr(deploy.crypto, "key_provider", lambda conn, host=None: NS(status="unknown", detail="unreadable"))
    dep = single(server)
    dep.plan.vtpm = True
    dep._preflight()
    assert dep.plan.blockers == [] and "nothing is left behind" in dep.plan.warnings[0]
    server.add("vm-1", "web01")
    dep = single(server)
    dep.plan.vtpm = True
    dep._preflight()
    assert "it is not replaced until that is known" in dep.plan.blockers[0]


def test_a_failure_after_the_deletion_says_the_old_vm_is_gone(server, capsys):
    dep = replacing(server, fmt="iso")
    dep._stage_iso = lambda: None

    def refuse(**k):
        raise vim.fault.InsufficientResourcesFault(msg="no resources")

    dep.plan.folder.CreateVM_Task = refuse
    with pytest.raises(vim.fault.InsufficientResourcesFault):
        run_step(dep, dep._build)
    out = " ".join(capsys.readouterr().err.split())
    assert "'web01' (folder /Lab, host esx-a, ID vm-1) was already deleted, with its disks" in out
    assert "could not be found out" not in out  # vCenter refused: there is no new VM to look for


@pytest.mark.parametrize("gone, expect", [(False, "did not finish"), (True, "was already deleted")])
def test_an_interrupted_deletion_says_what_is_known(server, monkeypatch, capsys, gone, expect):
    def interrupted(vm, label=None):
        raise KeyboardInterrupt

    dep = replacing(server, fmt="iso")
    dep._stage_iso = lambda: None
    monkeypatch.setattr(access, "delete_vm", interrupted)
    monkeypatch.setattr(deploy, "_vm_gone", lambda vm: gone)
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._build)
    assert expect in " ".join(capsys.readouterr().err.split()) and "create" not in server.events


# ------------------------------------------------------------------------------------ who deployed a VM, in its Notes
WHO = "VSPHERE.LOCAL\\svc-deploy"


@pytest.fixture
def signed_in(server, monkeypatch):
    """The server says who is signed in, and a new VM's Notes can be changed."""
    server.conn.content.sessionManager.currentSession = NS(key="session", userName=WHO)

    def reconfigure(vm, spec):
        server.events.append("reconfigure")
        if spec.annotation is not None:
            server.change(vm._moId, config__annotation=spec.annotation)
        return NS(info=NS(state="success", progress=None, result=None, error=None))

    monkeypatch.setattr(vim.VirtualMachine, "ReconfigVM_Task", reconfigure)
    return server


def notes_of_the_new_vm(server):
    return server.vms["vm-new"][1]["config.annotation"]


@pytest.mark.parametrize("disks", [[], [(1, None)]])
def test_a_vm_made_from_an_iso_says_who_deployed_it(signed_in, monkeypatch, disks):
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda *a, **k: (vim.vm.ConfigSpec(), ["disk 2"]))
    dep = single(signed_in, fmt="iso")
    dep.plan.extra_disks = disks
    dep._create_iso_vm()
    assert vmnotes.origin(notes_of_the_new_vm(signed_in)) == (WHO, HERE, uuid_of("vm-new"))
    assert vmnotes.is_marked(notes_of_the_new_vm(signed_in)) and signed_in.events.count("reconfigure") == 1 + len(disks)


def test_a_vm_of_a_batch_says_who_deployed_it(signed_in, monkeypatch):
    dep = batch_of(signed_in, monkeypatch, ["web01"], fmt="iso")
    builder(dep, dep.slots[0], monkeypatch).build()
    notes = notes_of_the_new_vm(signed_in)
    assert vmnotes.origin(notes) == (WHO, HERE, uuid_of("vm-new")) and vmnotes.field(notes, "batch") == dep.batch_id


def test_a_vm_made_from_an_ova_says_who_deployed_it(signed_in, monkeypatch):
    """Its Notes are written once more anyway, after the import."""
    asked = []
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda vm, **k: asked.append(k["annotation"]) or (
        vim.vm.ConfigSpec(annotation=k["annotation"]), []))
    monkeypatch.setattr(deploy, "size_import_spec", lambda *a, **k: [])
    dep = single(signed_in)

    def imported(result):
        signed_in.add("vm-new", "web01")
        dep._created(vim.VirtualMachine("vm-new"))

    dep._import_package = imported
    dep._deploy_ova()
    assert [vmnotes.origin(x) for x in asked] == [(WHO, HERE, uuid_of("vm-new"))]
    assert vmnotes.origin(notes_of_the_new_vm(signed_in)) == (WHO, HERE, uuid_of("vm-new"))


@pytest.mark.parametrize("breaks", [
    lambda s, m: setattr(s.conn.content.sessionManager, "currentSession", None),
    lambda s, m: setattr(s.conn.content.sessionManager.currentSession, "userName", ""),
    lambda s, m: m.setattr(inventory, "server_uuid", lambda conn: None),
    lambda s, m: m.setattr(inventory, "vm_properties_of", lambda *a: {}),
    lambda s, m: m.setattr(vim.VirtualMachine, "ReconfigVM_Task", lambda vm, spec: (_ for _ in ()).throw(
        vim.fault.NoPermission(msg="Permission to perform this operation was denied."))),
])
def test_a_deployment_does_not_fail_when_it_cannot_say_who_deployed_the_vm(signed_in, monkeypatch, caplog, breaks):
    """`access remove` keeps such a VM. Part of the three does not go into the Notes: it would say nothing."""
    dep = single(signed_in, fmt="iso")
    breaks(signed_in, monkeypatch)
    with caplog.at_level("WARNING"):
        dep._create_iso_vm()
    notes = notes_of_the_new_vm(signed_in)
    assert dep.created and vmnotes.is_marked(notes) and vmnotes.origin(notes) == ("", "", "")
    assert "The VM's Notes do not say which account deployed it" in caplog.text


def test_ctrl_c_while_the_notes_are_written_is_not_swallowed(signed_in, monkeypatch):
    dep = single(signed_in, fmt="iso")
    dep.p = ui.Prompter(interactive=False)
    monkeypatch.setattr(vim.VirtualMachine, "ReconfigVM_Task", lambda vm, spec: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._create_iso_vm)
    assert signed_in.deleted == ["vm-new"]


# ------------------------------------------------------------------------------------ an interrupted creation
def builder(dep, slot, monkeypatch):
    """Build one VM of a batch as its worker thread does."""
    monkeypatch.setattr(batch, "ensure_session", lambda conn: False)
    monkeypatch.setattr(batch, "clone_session", lambda conn: conn)
    monkeypatch.setattr(batch, "OvfPackage", lambda path: dep.pkg)
    slot.row = batch.RowView(slot, dep.cancel, plain=True)
    b = batch.VmBuilder(dep, slot, lambda: None, threading.Semaphore(1))
    b._power_and_finish = lambda: None
    b._stage_iso = lambda: None
    b.CREATE_SETTLE_S = b.IMPORT_ABORT_WAIT_S = 0.05
    return b


def test_a_finished_task_never_loses_its_result_to_a_cancel():
    def cancelled(fraction):
        raise UserAborted("Stopped (Ctrl+C).")

    done = NS(info=NS(state="success", progress=None, result="vm-9", error=None))
    assert tasks.wait_task(done, on_progress=cancelled) == "vm-9"
    running = NS(info=NS(state="running", progress=10, result=None, error=None))
    with pytest.raises(UserAborted):
        tasks.wait_task(running, on_progress=cancelled)


def test_a_vm_created_while_the_batch_was_cancelled_is_deleted_again(server, monkeypatch):
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    [s] = dep.slots
    real = s.plan.folder.CreateVM_Task

    def create_then_cancel(**k):
        task = real(**k)
        dep.cancel.set()  # Ctrl+C, "Stop them and clean up", as vCenter finishes
        return task

    s.plan.folder.CreateVM_Task = create_then_cancel
    s.plan.extra_disks = [(1, None)]  # the next step notices the cancel
    builder(dep, s, monkeypatch).build()
    assert s.status == batch.FAILED and server.deleted == ["vm-new"] and "vm-new" not in server.vms
    row = dep._row(s)
    assert row["created"] is True and row["moid"] == "vm-new" and not batch.holds_vm(row)


@pytest.mark.parametrize("later, cleaned", [("success", True), ("error", False)])
def test_ctrl_c_while_the_vm_is_created_finds_out_what_became_of_it(server, monkeypatch, capsys, later, cleaned):
    dep = single(server, fmt="iso")
    dep.p = ui.Prompter(interactive=False)
    created = server.add("vm-new", "web01") if cleaned else None
    states = iter(["interrupt", "running", "running"])
    cancelled = []

    class Task:
        @property
        def info(self):
            state = next(states, later)
            if state == "interrupt":
                raise KeyboardInterrupt
            return NS(state=state, progress=None, result=created if state == "success" else None, error=None)

        def CancelTask(self):
            cancelled.append(True)

    dep.plan.folder.CreateVM_Task = lambda **k: Task()
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._create_iso_vm)
    assert cancelled and server.deleted == (["vm-new"] if cleaned else [])
    assert not dep.unconfirmed and "could not be found out" not in capsys.readouterr().err


def test_a_second_ctrl_c_ends_the_search_not_the_clean_up(server, monkeypatch):
    dep = single(server, fmt="iso")
    dep.p = ui.Prompter(interactive=False)
    states = iter(["first", "success"])
    created = server.add("vm-new", "web01")

    class Task:
        @property
        def info(self):
            if next(states, "success") == "first":
                raise KeyboardInterrupt
            return NS(state="success", progress=None, result=created, error=None)

    def second(conn, vm, paths):
        raise KeyboardInterrupt

    dep.plan.folder.CreateVM_Task = lambda **k: Task()
    monkeypatch.setattr(inventory, "vm_properties_of", second)  # while its instance UUID is read
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._create_iso_vm)
    assert server.deleted == ["vm-new"]


def test_a_creation_whose_answer_was_lost_is_found_by_its_notes(server):
    """The request reached vCenter but its answer did not come back: there is no task to ask. A VM of the same name
    with other Notes is somebody else's."""
    dep = single(server, fmt="iso")
    dep.p = ui.Prompter(interactive=False)
    server.add("vm-other", "web01", notes=MARK)

    def lost(config, pool, host):
        server.add("vm-new", config.name, notes=config.annotation)
        raise ConnectionResetError("connection reset")

    dep.plan.folder.CreateVM_Task = lost
    with pytest.raises(ConnectionResetError):
        run_step(dep, dep._create_iso_vm)
    assert server.deleted == ["vm-new"] and dep.vm_id == "vm-new"


def test_a_creation_that_cannot_be_checked_is_reported(server, monkeypatch, capsys):
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    [s] = dep.slots

    def lost(**k):
        monkeypatch.setattr(inventory, "vm_properties", lambda *a, **k: (_ for _ in ()).throw(OSError("still down")))
        raise ConnectionResetError("connection reset")

    s.plan.folder.CreateVM_Task = lost
    builder(dep, s, monkeypatch).build()
    row = dep._row(s)
    assert row["status"] == batch.FAILED and row["unconfirmed"] is True and row["moid"] is None
    assert batch.holds_vm(row)  # destroy --batch lists it
    out = " ".join(capsys.readouterr().err.split())
    assert "Whether 'web01' was created could not be found out" in out and "vmdeploy list" in out


class Lease:
    """An import lease: `states` as they are read one after the other (the last one stays)."""

    def __init__(self, server, *states):
        self.server, self.states, self.aborted, self.error = server, list(states), False, NS(msg="no space")
        self.info = NS(entity=vim.VirtualMachine("vm-new"), deviceUrl=[])

    @property
    def state(self):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        if state == "interrupt":
            raise KeyboardInterrupt
        return state

    def HttpNfcLeaseAbort(self, fault):
        self.aborted = True

    def HttpNfcLeaseProgress(self, n):
        pass

    def HttpNfcLeaseComplete(self):
        pass


def importing(server, lease, dep):
    def import_vapp(spec, folder, host):
        server.events.append("import")
        if lease.states[-1] != "error":
            server.add("vm-new", "web01", notes=spec.configSpec.annotation)
        return lease

    dep.plan.pool.ImportVApp = import_vapp
    dep.IMPORT_ABORT_WAIT_S = dep.CREATE_SETTLE_S = 0.05
    return dep


@pytest.mark.parametrize(("answer", "said"), [("yes", "Removed the partially created VM 'web01'."), ("no", "Left 'web01' in place for troubleshooting."),
                                              *((keys, "Could not remove 'web01' automatically: Cancelled by user. Remove it manually.") for keys in (CTRL_C, CTRL_D))])
@pytest.mark.parametrize(("failure", "question"), [
    (DeploymentError("upload failed"), "The deployment failed after 'web01' was created. Delete the partially created VM?"),
    (KeyboardInterrupt(), "Cancelled. Delete the partially created VM 'web01'?")])
def test_at_a_terminal_a_half_built_vm_is_deleted_only_after_a_yes(server, monkeypatch, capsys, failure, question, answer, said):
    """What became of it is said. When the question is left, it stays."""
    asked = at_a_terminal(monkeypatch, answer)
    dep = single(server, interactive=True)
    dep.vm, dep.created = server.add("vm-new", "web01"), True
    dep._cleanup_after_failure(failure)
    assert asked == [f"{question} (yes/no, suggested: yes)"] and server.deleted == (["vm-new"] if answer == "yes" else [])
    assert said in " ".join(capsys.readouterr().err.split())


@pytest.mark.parametrize("states", [("initializing", "interrupt", "initializing", "ready"), ("interrupt", "ready")])
def test_ctrl_c_while_an_import_is_set_up_gives_it_up_and_checks_its_vm_is_gone(server, states):
    lease = Lease(server, *states)
    dep = importing(server, lease, single(server))
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._deploy_ova)
    assert lease.aborted and server.deleted == ["vm-new"]  # this server does not remove it by itself: vmdeploy does
    assert dep.vm_id == "vm-new"


def test_a_failure_before_the_first_byte_is_uploaded_gives_the_import_up(server):
    """Between the lease and the upload nothing gave the import up: the half-made VM stayed until it timed out."""
    lease = Lease(server, "ready")
    dep = importing(server, lease, single(server))
    dep._upload_disks = lambda lease, items: (_ for _ in ()).throw(KeyError("disk1.vmdk"))
    with pytest.raises(KeyError):
        run_step(dep, dep._deploy_ova)
    assert lease.aborted
    assert server.deleted == ["vm-new"]


def test_an_import_vcenter_refuses_is_not_given_up_twice(server, capsys):
    lease = Lease(server, "initializing", "error")
    dep = importing(server, lease, single(server))
    with pytest.raises(DeploymentError, match="no space"):
        run_step(dep, dep._deploy_ova)
    assert not lease.aborted and server.deleted == [] and not dep.unconfirmed
    assert "could not be found out" not in capsys.readouterr().err


def test_an_import_that_is_complete_is_deleted_like_any_other_vm(server, monkeypatch):
    lease = Lease(server, "ready")
    dep = importing(server, lease, single(server))
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda *a, **k: (_ for _ in ()).throw(vmodl.fault.SystemError()))
    with pytest.raises(vmodl.fault.SystemError):
        run_step(dep, dep._deploy_ova)
    assert not lease.aborted and server.deleted == ["vm-new"]


FOLDER, IN_CLIENT = "[ds1] web01_1", "in the vSphere Client (datastore Files tab)."
THERE = f"but its folder {FOLDER} is still on the datastore. Check that no VM uses it, then delete it {IN_CLIENT}"
DELETED, ALL_BUT_FOLDER = "(partial VM deleted)", (f"(partial VM deleted, but NOT its folder {FOLDER}: check that no VM uses it, then delete it in the "
                                                   "vSphere Client)")


class Leftovers:
    """What an import that broke off leaves on the server: its VM, and its folder on ds1. `looks` (is the VM there?), `vm` (to delete it) and `searches`
    (for the folder): what becomes of each such call, one after the other (the last one stays): "done", "refused", "gone" (refused, as the server has just
    removed the VM) or "interrupt" (Ctrl+C). Time passes only where the program waits (`waited`, in seconds)."""

    def __init__(self, server, looks=("done",), vm=("done",), searches=("done",)):
        self.server, self.folder, self.asked, self.waited = server, True, [], 0
        self.answers = {"look": list(looks), "vm": list(vm), "search": list(searches)}

    def ask(self, what):
        answers = self.answers[what]
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        self.asked.append(what)
        if answer == "gone":
            self.server.vms.pop("vm-new")
        if answer == "interrupt":
            raise KeyboardInterrupt
        if answer != "done":
            raise DeploymentError("refused")

    def sleep(self, seconds):
        self.waited += seconds

    def gone(self, vm):
        self.ask("look")
        return vm._moId not in self.server.vms

    def delete_vm(self, vm, label=None):
        self.ask("vm")
        self.server.delete(vm, label)
        self.folder = False

    def SearchDatastore_Task(self, datastorePath, searchSpec):
        self.ask("search")
        found = ["WEB01_1", *(["web01_1"] if self.folder else [])]  # the first is another VM's: a search need not tell capital letters from small ones
        return done(NS(file=[NS(path=f) for f in found] if (datastorePath, searchSpec.matchPattern) == ("[ds1]", ["web01_1"]) else []))


def breaking_off(server, monkeypatch, dep, *, states=("ready",), removes=True, leaves=True, path=FOLDER, sleep=None, **answers):
    """An import whose upload breaks off. When it is given up, the server `removes` its VM, but `leaves` its folder, as vCenter does."""
    left, lease = Leftovers(server, **answers), Lease(server, *states)

    def abort(fault):
        if removes:
            server.vms.pop("vm-new")
            left.folder = leaves

    lease.HttpNfcLeaseAbort = abort
    server.ds.obj.browser = left
    made = NS(_moId="vm-new", config=NS(files=NS(vmPathName=path and f"{path}/web01.vmx")))
    monkeypatch.setattr(deploy, "_as_vm", lambda entity: made)
    monkeypatch.setattr(deploy, "_vm_gone", left.gone)
    monkeypatch.setattr(deploy, "time", NS(monotonic=lambda: left.waited, sleep=sleep or left.sleep))
    monkeypatch.setattr(access, "delete_vm", left.delete_vm)
    dep = importing(server, lease, dep)
    del dep.IMPORT_ABORT_WAIT_S  # as long as it really is
    dep._upload_disks = lambda lease, items: (_ for _ in ()).throw(DeploymentError("connection reset by the host"))
    return dep, left


@pytest.mark.parametrize(("how", "said", "result", "folder"), [
    ({"leaves": False}, "Nothing is left behind.", DELETED, None),
    ({"removes": False, "vm": ["gone"]}, THERE, ALL_BUT_FOLDER, "left"),
    ({"removes": False}, "Removed the partially created VM 'web01'.", DELETED, None),
    ({"removes": False, "vm": ["refused", "done"]}, "Could not remove 'web01' automatically: Could not delete partially created VM 'web01': refused. Remove it "
                                                    f"with `vmdeploy destroy web01`. If it is gone, look for its folder {FOLDER} {IN_CLIENT}",
     "(the partial VM could NOT be deleted: it is still there)", "unknown")],
    ids=["by the server", "by the server at the last moment", "by vmdeploy", "by nobody"])
def test_an_import_that_breaks_off_is_removed_with_keep_failed_too_or_said_to_be_there(server, monkeypatch, capsys, how, said, result, folder):
    """Its disks are not complete, so it is not kept on purpose: the import is given up, and the server has a minute to remove its VM, before vmdeploy tries
    to. When neither does, the run says so, and the results file has the VM, so that `destroy --batch` finds it. A VM that the server removes just when
    vmdeploy is about to is not said to be there."""
    dep, stays = batch_of(server, monkeypatch, ["web01"]), "refused" in how.get("vm", ())
    dep.keep_failed, dep.server_id = True, HERE
    [s] = dep.slots
    monkeypatch.setenv("COLUMNS", "300")
    b, left = breaking_off(server, monkeypatch, builder(dep, s, monkeypatch), **how)
    b.build()
    file = batch.Path(dep._finish()["results_file"])
    out = " ".join(capsys.readouterr().err.split())
    [row] = batch.results.read(file)["vms"]
    assert ("vm-new" in server.vms, left.folder, left.waited) == (stays, folder is not None, 60 if "removes" in how else 0)
    assert server.deleted == (["vm-new"] if how == {"removes": False} else [])
    assert said in out and f"web01 esx-a failed {result}" in out and "in place for troubleshooting" not in out
    assert (row["status"], row["moid"], row["created"], row["kept"]) == (batch.FAILED, "vm-new", True, False)
    assert (row["cleanup_failed"], batch.holds_vm(row), row["recovery"]) == (stays, stays, "failed" if folder else "recoverable")
    assert row["datastore_folder"] == (folder and {"path": FOLDER, "outcome": folder})
    if stays:
        r = run("destroy", "--batch", file, "--yes")
        assert r.exit_code == 0 and server.deleted == ["vm-new"] and not left.folder, r.output


@pytest.mark.parametrize(("how", "outcome"), [
    ({"leaves": False}, None), ({}, "left"), ({"searches": ["refused"]}, "unknown"),
    *(({"path": path}, "unknown") for path in (None, "[ds1]", "[ds1] web01_1/deeper", "web01_1"))])
def test_the_folder_of_an_import_that_broke_off_is_named_and_left_alone(server, monkeypatch, capsys, how, outcome):
    """The server removes the VM of an import that is given up, but leaves its folder, with what was uploaded so far. That folder could only be deleted by
    its path, and another VM can have that path by then: the one that is seen need not be the import's any more. So somebody deletes it who has looked whose
    it is. "Nothing is left behind" is said only when the folder was looked for and is not there. Otherwise the run, the summary and the results file name
    it, and a retry does not count as enough."""
    dep, path = batch_of(server, monkeypatch, ["web01"]), how.get("path", FOLDER)
    [s] = dep.slots
    monkeypatch.setenv("COLUMNS", "300")
    b, left = breaking_off(server, monkeypatch, builder(dep, s, monkeypatch), **how)
    b.build()
    file = batch.Path(dep._finish()["results_file"])
    out, folder = " ".join(capsys.readouterr().err.split()), path or "on ds1"
    [row] = batch.results.read(file)["vms"]
    assert (left.folder, left.waited, "vm-new" in server.vms) == (how.get("leaves", True), 0, False)
    assert left.asked == (["look", "search"] if path == FOLDER else ["look"])
    said, result, retry = {
        None: ("Nothing is left behind.", DELETED, None),
        "left": (THERE, ALL_BUT_FOLDER, "Not undone by a retry: web01. A VM or its folder is"),
        "unknown": (f"but whether its folder {folder} is still there could not be found out. Look for it {IN_CLIENT}",
                    f"(partial VM deleted; its folder {folder} may still be there: look for it in the vSphere Client)",
                    "Not known what is on the server now: web01."),
    }[outcome]
    assert said in out and f"web01 esx-a failed {result}" in out and ("Nothing is left behind." in out) == (outcome is None)
    assert retry in out if retry else "Not undone by a retry" not in out and "Not known what is on the server" not in out
    assert row["datastore_folder"] == (outcome and {"path": path, "outcome": outcome})
    assert (row["status"], row["cleanup_failed"], batch.holds_vm(row)) == (batch.FAILED, False, False)
    assert row["recovery"] == {None: "recoverable", "left": "failed", "unknown": "unresolved"}[outcome]


def test_the_folder_of_an_import_that_was_interrupted_while_it_was_set_up_is_named_too(server, monkeypatch, capsys):
    """Its lease says only afterwards which VM it makes."""
    dep, left = breaking_off(server, monkeypatch, single(server), states=("initializing", "interrupt", "ready"))
    with pytest.raises(KeyboardInterrupt):
        run_step(dep, dep._deploy_ova)
    assert THERE in " ".join(capsys.readouterr().err.split()) and left.folder and "vm-new" not in server.vms


STILL = f"Remove it with `vmdeploy destroy web01`. If it is gone, look for its folder {FOLDER} {IN_CLIENT}"


@pytest.mark.parametrize(("how", "said"), [
    ({"removes": False}, "Whether vCenter removed the partially created VM 'web01' could not be found out. Look for it with `vmdeploy list` (folder /Lab) and "
                         f"delete it with `vmdeploy destroy`. If it is gone, look for its folder {FOLDER} {IN_CLIENT}"),
    ({"removes": False, "sleep": None, "vm": ["interrupt"]}, f"Could not remove 'web01' automatically: interrupted. {STILL}"),
    ({"removes": False, "sleep": None, "vm": ["refused"], "looks": ["done"] * 30 + ["interrupt"]},
     f"Could not remove 'web01' automatically: Could not delete partially created VM 'web01': refused. {STILL}"),
    ({"searches": ["interrupt"]}, f"whether its folder {FOLDER} is still there could not be found out. Look for it {IN_CLIENT}")])
def test_ctrl_c_while_an_import_that_broke_off_is_cleaned_up_says_what_may_be_left(server, monkeypatch, capsys, how, said):
    """It comes while the run waits for the server, deletes the VM or looks for it again, or looks for the folder. The failure that began it is still the one
    that is reported."""
    dep, left = breaking_off(server, monkeypatch, single(server), **{"sleep": lambda s: (_ for _ in ()).throw(KeyboardInterrupt), **how})
    with pytest.raises(DeploymentError, match="connection reset by the host"):
        run_step(dep, dep._deploy_ova)
    out = " ".join(capsys.readouterr().err.split())
    assert said in out and "Nothing is left behind" not in out and left.folder and server.deleted == []
    assert dep.cleanup_failed == ("vm-new" in server.vms)


@pytest.mark.parametrize("held", [False, True], ids=["deleted", "held by the host"])
def test_the_upload_of_a_batchs_iso_that_breaks_off_is_in_the_summary_and_the_results_file(server, monkeypatch, tmp_path, capsys, held):
    """It is uploaded once for all VMs, so none is built, and nothing else that was on the server is touched. What was uploaded is deleted. When that is refused
    for a minute, it stays, and is named."""
    server.add("vm-1", "web01")
    dep, uploads = batch_of(server, monkeypatch, ["web01", "web02"], fmt="iso"), []
    iso = tmp_path / "win.iso"
    iso.write_bytes(b"0123456789")
    dep.image = ResolvedImage("local", "win.iso", "iso", path=iso, sha256="ab" * 32)
    server.conn.decision, server.conn.session_cookie, server.conn.content.rootFolder = None, "", server.root
    server.conn.content.fileManager.MakeDirectory = lambda **k: None

    def upload(decision, method, path, f, *a, **k):
        uploads.append(path.partition("?")[0].removeprefix("/folder/"))
        there[uploads[0].rpartition("/")[2]] = len(f.read(4))
        raise DeploymentError("Upload to vc.example.test was interrupted: connection reset")

    def delete(name, datacenter):
        assert (name, datacenter) == (f"[ds1] {uploads[0]}", server.dc.obj)
        tries.append(name)
        if held:
            raise vim.fault.CannotDeleteFile()
        there.clear()
        return done(None)

    there, tries, clock = {}, [], NS(now=0)
    clock.monotonic, clock.sleep = lambda: clock.now, lambda s: setattr(clock, "now", clock.now + s)
    server.conn.content.fileManager.DeleteDatastoreFile_Task = delete
    monkeypatch.setattr(deploy, "time", clock)
    monkeypatch.setattr(deploy, "upload_stream", upload)
    monkeypatch.setattr(deploy, "_inventory_path", lambda obj, root: "DC")
    monkeypatch.setattr(deploy.isolib, "list_folder", lambda ds_obj, ds, folder: dict(there))
    monkeypatch.setenv("COLUMNS", "500")
    dep._stage_iso = lambda: dep._upload_iso(reuse=False)
    dep.build_t0 = 0.0
    dep._start_results()
    dep._stage_isos(dep.slots)
    dep._execute()
    capsys.readouterr()
    saved = batch.results.read(dep._finish()["results_file"])
    [name] = uploads
    why = "Upload to vc.example.test was interrupted: connection reset" + (
        f". What was uploaded is left at [ds1] {name}: delete it with `vmdeploy images prune`" if held else "")
    assert (len(tries), clock.now, bool(there)) == ((13, 60, True) if held else (1, 0, False))
    assert [(r["status"], r["step"], r["error"], r["created"], r["moid"], r["recovery"]) for r in saved["vms"]] == [
        (batch.FAILED, "Place the ISO", why, False, None, "recoverable")] * 2
    assert capsys.readouterr().err.count(why) == 2 and server.events == [] and "vm-1" in server.vms


def where_called(*names, of=None):
    """(file, outermost function, "" outside of one) of every place in the program that uses these names: as something's attribute, or, with `of`, as a
    function of that module, also when the function or the module has another name there."""
    import ast
    from pathlib import Path

    found = []
    for path in sorted(Path(deploy.__file__).parent.glob("*.py")):
        nodes = list(ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
        functions = [n for n in nodes if isinstance(n, ast.FunctionDef)]
        module = {of, *(n.asname for i in nodes if isinstance(i, ast.Import | ast.ImportFrom) for n in i.names if n.name.rpartition(".")[2] == of)}
        used = [n for n in nodes if isinstance(n, ast.Attribute) and n.attr in names
                and (of is None or getattr(n.value, "id", None) in module or getattr(n.value, "attr", None) == of)]
        if of and path.stem == of:
            used += [n for n in nodes if isinstance(n, ast.Name) and n.id in names]
        used += [n for i in nodes if isinstance(i, ast.ImportFrom) and i.module and i.module.rpartition(".")[2] == of for n in i.names if n.name in names]
        found += [(path.name, min(((f.lineno, f.name) for f in functions if f.lineno <= n.lineno <= f.end_lineno), default=(0, ""))[1]) for n in used]
    return sorted(found)


def test_only_these_delete_by_a_path():
    """vSphere then deletes whatever has that path at that moment, a folder with everything in it, and nothing says whose it is. So a VM is deleted by its
    ID, and by a path go only the temporary file of a failed ISO upload, an ISO copy that the user chose, and an empty folder for ISO copies when the user
    asks for it."""
    assert where_called("DeleteDatastoreFile_Task", "DeleteFile", "DeleteDirectory", "DeleteVirtualDisk_Task") == [
        ("deploy.py", "_clean_up_upload"), ("isocopies.py", "delete"), ("isocopies.py", "delete_empty_folder")]
    assert where_called("_clean_up_upload") == [("deploy.py", "_upload_iso")]
    assert where_called("delete", of="isocopies") == [("isocopies.py", "delete_unused")]
    assert where_called("delete_unused", of="isocopies") == [("cli.py", "_offer_iso_cleanup"), ("cli.py", "images_prune")]
    assert where_called("delete_empty_folder", of="isocopies") == [("cli.py", "images_prune")]


def test_only_these_write_to_a_path():
    """An upload replaces a file of its name. So an ISO goes to a random name, and gets its own by a move, which like a copy never replaces a file (`force`
    is never set). The disks of a VM go to the addresses that the server gave for its import, and one that has to grow is a disk of the new VM."""
    import ast
    import inspect

    assert where_called("CopyDatastoreFile_Task", "MoveDatastoreFile_Task", "CopyVirtualDisk_Task", "MoveVirtualDisk_Task", "CreateVirtualDisk_Task",
                        "ExtendVirtualDisk_Task", "MakeDirectory", "CreateDirectory") == [
        ("deploy.py", "_extend_disk_file"), ("deploy.py", "_upload_iso"), ("isolib.py", "ensure_copied"), ("isolib.py", "ensure_copied"), ("isolib.py", "place_upload")]
    assert where_called("putrequest") == [("transfer.py", "upload_stream")] and where_called("upload_stream", of="transfer") == [("deploy.py", "")]
    nodes = list(ast.walk(ast.parse(inspect.getsource(deploy))))
    uploads = [n for n in nodes if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "upload_stream"]
    assert [ast.unparse(n.args[2]) for n in uploads] == ["datastore_url_path(dc_path, ds.name, own)", "path"]
    forced = [k.value.value for n in ast.walk(ast.parse(inspect.getsource(deploy.isolib))) if isinstance(n, ast.Call) for k in n.keywords if k.arg == "force"]
    assert forced == [False, False]


@pytest.mark.parametrize("keep", [True, False])
def test_a_vm_that_its_import_did_not_name_yet_is_treated_like_any_half_built_one(server, monkeypatch, keep):
    """The build is stopped while the import is still being set up, and its lease never says which VM it makes. The VM is found by its Notes: it is
    kept with --keep-failed, and deleted without."""
    dep, lease = batch_of(server, monkeypatch, ["web01"]), Lease(server, "initializing", "interrupt", "initializing")
    dep.keep_failed, lease.info = keep, None
    [s] = dep.slots
    importing(server, lease, builder(dep, s, monkeypatch)).build()
    row = dep._row(s)
    assert lease.aborted and server.deleted == ([] if keep else ["vm-new"])
    assert (row["status"], row["moid"], row["kept"], batch.holds_vm(row)) == (batch.FAILED, "vm-new", keep, keep)


def test_an_imported_vm_carries_the_marker_from_the_start(server):
    """It used to get its Notes only after the upload: a VM left by a killed run was not recognised as vmdeploy's."""
    dep = importing(server, Lease(server, "ready"), single(server))
    dep._upload_disks = lambda lease, items: (_ for _ in ()).throw(SystemExit)
    with pytest.raises(SystemExit):
        dep._deploy_ova()
    assert server.vms["vm-new"][1]["config.annotation"].startswith("[deployed-by: vsphere-vm-deployment]")


def test_a_batch_cancelled_before_the_deletion_keeps_the_old_vm(server, monkeypatch):
    server.add("vm-1", "web01")
    dep = batch_of(server, monkeypatch, ["web01"])
    [s] = dep.slots
    b = builder(dep, s, monkeypatch)
    dep.cancel.set()
    b.build()
    assert server.deleted == [] and s.status == batch.FAILED and dep._row(s)["replaced"] is None


FINISH, STOP = "Let them finish", "Stop them and clean up"
BUILT, REMOVED = "{0}: deployed (192.0.2.10)", "{0}: Removed the partially created VM '{0}'."
LEFT, BUSY = "{0}: Left '{0}' in place for troubleshooting.", "Could not delete partially created VM '{0}': the VM is busy. Remove it manually."


@pytest.mark.parametrize(("times", "answers", "case", "said", "result"), [
    (1, [FINISH], "", BUILT, None), (2, [FINISH], "", REMOVED, "(partial VM deleted)"), (1, [STOP], "", REMOVED, "(partial VM deleted)"),
    (1, [CTRL_C], "", REMOVED, "(partial VM deleted)"), (1, [CTRL_D], "", REMOVED, "(partial VM deleted)"),
    (1, [], "--yes", REMOVED, "(partial VM deleted)"), (1, [CTRL_D], "--keep-failed", LEFT, "(VM kept)"),
    (1, [CTRL_D], "busy", BUSY, "(the partial VM could NOT be deleted: it is still there)")])
def test_what_becomes_of_each_vm_of_a_batch_after_ctrl_c(signed_in, monkeypatch, capsys, times, answers, case, said, result):
    """Ctrl+C comes (once or twice) while one VM is complete and waits for its address, another is half-built and the third waits for its
    turn. From the first save of the results file to the summary the run is the real one: the loop, the workers, the clean-up. Only the
    half-built VM is ever deleted, and it stays with --keep-failed, or when the server refuses. The file that the run leaves says which VMs
    are still there: `destroy --batch` finds these with it, and no others."""
    server, complete, half_built, answered = signed_in, threading.Event(), threading.Event(), threading.Event()
    asked = at_a_terminal(monkeypatch, *(("Ctrl+C: no new VMs will be started. The VMs being built now:", answer) for answer in answers))
    dep = batch_of(server, monkeypatch, ["web01", "web02", "web03"], fmt="iso", interactive=case != "--yes")
    dep.n_vms = dep.n_per_host = 1  # the second starts when the first only waits for its address
    dep.keep_failed = case == "--keep-failed"
    made, presses, real_wait = [], [], batch.wait  # `made`: which of the VMs that wait gets the free place is not fixed

    def wait(pending, **k):
        if len(presses) < times:
            presses.append(complete.wait(30) and half_built.wait(30))
            raise KeyboardInterrupt
        answered.set()
        return real_wait(pending, **k)

    def create(config, pool, host):
        made.append(config.name)
        vm = server.add(f"vm-{config.name}", config.name, notes=config.annotation)
        if len(made) == 2:
            half_built.set()
            assert answered.wait(30)
        return NS(info=NS(state="success", progress=None, result=vm, error=None))

    def poll(self, vm, timeout):
        if self.plan.name == made[0]:
            complete.set()
            assert answered.wait(30)
        self.view.update("ip")  # as it does each time it looks: this is where a build notices that it is stopped
        return "192.0.2.10"

    server.lab.CreateVM_Task = create
    for s in dep.slots:
        s.plan.power_on, s.plan.wait_for_ip, s.plan.extra_disks = False, True, [(1, None)]
    monkeypatch.setattr(dep, "_prepare", lambda: None)  # signing in, planning and the review are over
    monkeypatch.setattr(dep, "_plan_and_review", lambda inv: None)
    monkeypatch.setattr(batch, "wait", wait)
    monkeypatch.setattr(batch, "ensure_session", lambda *a: False)
    monkeypatch.setattr(batch, "clone_session", lambda conn: conn)
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda *a, **k: (vim.vm.ConfigSpec(), ["disk 2"]))
    for name, does in {"_stage_iso": lambda self: None, "_poll_ip": poll, "_current_ipv4": staticmethod(lambda vm: "192.0.2.10"),
                       "_console_url": lambda self, vm: None}.items():
        monkeypatch.setattr(deploy.Deployment, name, does)
    with monkeypatch.context() as m:
        if case == "busy":
            m.setattr(access, "delete_vm", lambda vm, label=None: (_ for _ in ()).throw(RuntimeError("the VM is busy")))
        file = batch.Path(dep.run()["results_file"])
    assert presses == [True] * times and len(asked) == len(answers) and len(made) == 2
    first, second = made
    [third] = {"web01", "web02", "web03"} - {*made}
    out, stopped = " ".join(capsys.readouterr().err.split()), result is not None
    assert said.format(second) in out and (f"'{first}' was fully created before the failure, so it has been kept." in out) == stopped
    assert (f"{first} esx-a deployed, problem (VM kept)" in out) == stopped and (f"{second} esx-a failed {result}" in out) == stopped
    left = {first} if said == REMOVED else {first, second}
    assert {props["name"] for vm, props in server.vms.values()} == {"bystander1", "bystander2"} | left
    assert server.deleted == ([f"vm-{second}"] if said == REMOVED else [])

    saved = batch.results.read(file)
    rows = {r["name"]: r for r in saved["vms"]}
    assert batch.results.finished(saved) and saved["exit_code"] == 4
    assert {name: r["status"] for name, r in rows.items()} == {
        first: batch.PROBLEM if stopped else batch.DEPLOYED, second: batch.FAILED if stopped else batch.DEPLOYED, third: batch.NOT_STARTED}
    assert {name: r["moid"] for name, r in rows.items()} == {first: f"vm-{first}", second: f"vm-{second}", third: None}
    assert {name for name, r in rows.items() if batch.holds_vm(r)} == left
    assert (rows[second]["kept"], rows[second]["cleanup_failed"]) == (case == "--keep-failed", case == "busy")
    r = run("destroy", "--batch", file, "--yes")
    assert r.exit_code == 0 and {props["name"] for vm, props in server.vms.values()} == {"bystander1", "bystander2"}, r.output


# ------------------------------------------------------------------------------------ what the results file says
def test_a_batch_records_what_it_deleted_and_the_ids_of_what_it_left(server, monkeypatch, capsys):
    """A failed VM that is kept had no ID in the results file, and nothing said the VM it replaced was gone."""
    server.add("vm-1", "web01")
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    dep.keep_failed = True
    [s] = dep.slots
    b = builder(dep, s, monkeypatch)
    s.plan.extra_disks = [(1, None)]
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda *a, **k: (_ for _ in ()).throw(DeploymentError("refused")))
    b.build()
    row = dep._row(s)
    assert (row["status"], row["kept"], row["moid"]) == (batch.FAILED, True, "vm-new")
    assert row["instance_uuid"] == uuid_of("vm-new")
    assert row["replaced"] == {"moid": "vm-1", "outcome": "deleted"} and server.events == ["delete vm-1", "create"]
    batch.print_summary({"vms": [row], "exit_code": 1, "totals": {"deployed": 0, "problem": 0, "failed": 1, "skipped": 0,
                                                                  "not-started": 0}}, 1.0, None, None)
    out = " ".join(capsys.readouterr().err.split())
    assert "the existing VM it replaces WAS DELETED" in out


@pytest.mark.parametrize("fail_at, status", [(None, "deployed"), ("ip", "problem")])
def test_a_deployed_vm_has_its_ids_whatever_happens_later(server, monkeypatch, fail_at, status):
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    [s] = dep.slots
    b = builder(dep, s, monkeypatch)

    def finish():
        b.vm_ready = True
        if fail_at:
            raise DeploymentError("Power on failed: no compatible host")
        b.summary = {"moid": "vm-new"}

    b._power_and_finish = finish
    b.build()
    row = dep._row(s)
    assert (row["status"], row["moid"]) == (status, "vm-new")
    assert row["instance_uuid"] == uuid_of("vm-new")


def test_a_partial_vm_that_cannot_be_deleted_can_be_deleted_from_the_results_file(server, monkeypatch, tmp_path):
    """End to end: the row a failed clean-up writes is what `destroy --batch` needs."""
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    [s] = dep.slots
    s.plan.extra_disks = [(1, None)]
    monkeypatch.setattr(deploy, "reconfigure_spec", lambda *a, **k: (_ for _ in ()).throw(DeploymentError("refused")))
    with monkeypatch.context() as m:
        m.setattr(access, "delete_vm", lambda vm, label=None: (_ for _ in ()).throw(RuntimeError("the VM is busy")))
        builder(dep, s, monkeypatch).build()
    row = dep._row(s)
    assert row["cleanup_failed"] is True and row["moid"] == "vm-new"
    server.change("vm-new", **{"runtime.host": NS(_moId="host-1")})
    r = run("destroy", "--batch", results(tmp_path, [row], vcenter_uuid=HERE, batch_id=dep.batch_id), "--yes")
    assert r.exit_code == 0 and server.deleted == ["vm-new"]


@pytest.mark.parametrize("kind, key", [("vcenter", "vcenter_uuid"), ("esxi", "esxi_uuid")])
def test_the_results_file_names_the_server(server, monkeypatch, kind, key):
    srv = Server(monkeypatch, kind=kind)
    dep = batch_of(srv, monkeypatch, [])
    dep.server_id = inventory.server_uuid(srv.conn)
    saved = {}
    monkeypatch.setattr(batch, "save_results", lambda doc, stem: saved.update(doc))
    monkeypatch.setattr(batch, "print_summary", lambda *a: None)
    dep._finish()
    assert saved[key] == HERE
