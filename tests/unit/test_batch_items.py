"""Settings that were taken without a word and then not applied, a retry that is not what was confirmed, and which
session each VM of a batch is built over."""

import contextlib
import hashlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
import yaml
from pydantic import ValidationError
from pyVmomi import vim
from terminal import CTRL_C, CTRL_D, at_a_terminal
from test_deletion_safety import batch_of, builder, plan_for, results, run, said, server  # noqa: F401 - the fixture
from test_review_fixes import _networks_fake

from vsphere_vm_deployment import batch, batchplan, connection, deploy, inventory, isocopies, isolib, ui
from vsphere_vm_deployment import cloudinit as ci
from vsphere_vm_deployment.cli import _retry_settings
from vsphere_vm_deployment.errors import ConfigError, DeploymentError, MissingInput, UserAborted
from vsphere_vm_deployment.images import ResolvedImage
from vsphere_vm_deployment.manifest import BatchAddresses, BatchSpec, GuestNetwork, GuestSpec
from vsphere_vm_deployment.ovf import OvfProperty
from vsphere_vm_deployment.results import other_computer

GiB = 2**30


# ------------------------------------------------------------------------------------------ addresses and DNS
def test_an_address_without_static_mode_is_refused_not_ignored():
    """The VM came up with an address from DHCP instead of the one in the manifest."""
    for given in ({"address": "192.0.2.50/24"}, {"gateway": "192.0.2.1"}, {"mode": "dhcp", "address": "192.0.2.50/24"}):
        with pytest.raises(ValidationError, match="only used with mode: static"):
            GuestNetwork(**given)
    assert GuestNetwork(dns=["192.0.2.53"]).mode == "dhcp"
    assert GuestNetwork(mode="static", address="192.0.2.50/24").address == "192.0.2.50/24"


def shared_plan(server, **guest):  # noqa: F811
    plan = plan_for(server)
    plan.guest = GuestSpec(username="ops", ssh_authorized_keys=["ssh-ed25519 AAAA test"], **guest)
    return plan


def slot_guest(server, monkeypatch, addresses, **guest):  # noqa: F811
    dep = batch_of(server, monkeypatch, ["web01"], conflict="skip")
    dep.assignment, dep.addresses = [(0, 1)], addresses
    return dep._slot_plan(shared_plan(server, **guest), dep.slots[0]).guest


@pytest.mark.parametrize("identifier", ["mac", "image"])
def test_the_dns_servers_of_a_batch_with_dhcp_reach_the_guest(server, monkeypatch, identifier):  # noqa: F811
    """They were accepted and never written."""
    import base64

    guest = slot_guest(server, monkeypatch, BatchAddresses(dns=["192.0.2.53"], search=["example.test"]),
                       dhcp_identifier=identifier)
    want = {"addresses": ["192.0.2.53"], "search": ["example.test"]}
    guestinfo = yaml.safe_load(ci.render_metadata("web01", guest))["network"]["ethernets"]["primary"]
    ovf = yaml.safe_load(base64.b64decode(ci.ovf_network_config(guest, None)))["network"]["ethernets"]["primary"]
    for eth in (guestinfo, ovf):
        assert eth["dhcp4"] is True and eth["nameservers"] == want
        assert eth.get("dhcp-identifier") == ("mac" if identifier == "mac" else None)


def test_dhcp_without_settings_still_leaves_the_image_alone(server, monkeypatch):  # noqa: F811
    guest = slot_guest(server, monkeypatch, BatchAddresses(), dhcp_identifier="image")
    assert guest.network is None and not ci.writes_dhcp(guest) and ci.ovf_network_config(guest, None) is None
    assert "network" not in yaml.safe_load(ci.render_metadata("web01", guest))


def test_dns_servers_that_nothing_applies_are_refused(server, monkeypatch):  # noqa: F811
    dep = batch_of(server, monkeypatch, ["web01"], conflict="skip")
    dep.b = BatchSpec(addresses=BatchAddresses(dns=["192.0.2.53"]))
    with pytest.raises(ConfigError, match="nothing applies addresses"):
        dep._ask_per_vm(NS(guest=None, ovf_properties={}))
    with pytest.raises(ConfigError, match="dns and search with mode: dhcp"):
        dep._ask_per_vm(NS(guest=None, ovf_properties={"ip": "{address}"}))


# ------------------------------------------------------------------------------------------ OVF properties, networks
def test_a_targets_own_ovf_properties_are_checked_and_converted_like_the_shared_ones(server, monkeypatch):  # noqa: F811
    dep = batch_of(server, monkeypatch, ["web01"], conflict="skip")
    dep.pkg.info.properties = [
        OvfProperty(key=k, type=t, default="", label=k, description="", user_configurable=True, password=False)
        for k, t in (("ssh", "boolean"), ("role", "string"))]
    dep.assignment, dep.addresses = [(0, 1)], None
    dep.targets[0].ovf, dep.targets[0].entry = {"ssh": "true", "role": "{name}"}, 0
    dep._check_target_properties()
    plan = dep._slot_plan(plan_for(server), dep.slots[0])
    assert plan.ovf_properties == {"ssh": "True", "role": "web01"}  # vCenter rejects "true"
    dep.targets[0].ovf["rolle"] = "db"
    with pytest.raises(ConfigError, match=r"batch.targets\[0\].ovf.properties has keys the image does not define: rolle"):
        dep._check_target_properties()


def test_two_entries_for_one_image_network_are_refused():
    """The first was dropped without a word."""
    fake, plan, _ = _networks_fake(["Mgmt", "Data"], [{"ovf_network": "Mgmt", "portgroup": "pg-mgmt"},
                                                      {"ovf_network": "Mgmt", "portgroup": "pg-data"}])
    with pytest.raises(ConfigError, match="'Mgmt' is used by several entries"):
        deploy.Deployment._ask_networks(fake, plan)


@pytest.fixture
def package(tmp_path, monkeypatch):
    """An .ovf on a datastore, whose .mf was read in an earlier run too."""
    (tmp_path / "app.ovf").write_text("<Envelope><VirtualSystem/></Envelope>", encoding="utf-8")
    (tmp_path / "app.mf").write_text("SHA256(app.ovf)= " + "0" * 64, encoding="utf-8")
    p = NS(names={"app.ovf": 1, "app.mf": 1}, read=[], refused=None)

    def read(full, progress, *, dest=None, expected_sha=None):
        p.read.append(full)
        if p.refused and full.endswith(p.refused):
            raise DeploymentError(f"Reading {full} failed: HTTP 500")
        return dest

    def listed(ds, ds_name, folder):
        if p.names is None:
            raise isolib.FolderListError("Could not list [ds1] app: no permission")
        return p.names

    monkeypatch.setattr(isolib, "list_folder", listed)
    fake = NS(_datastore_cache=lambda full: tmp_path, _read_datastore_file=read,
              _datacenter_of=lambda name: NS(obj=NS(datastore=[NS(name="ds1")])))
    p.fetch = lambda: deploy.Deployment._read_datastore_ovf(fake, "[ds1] app/app.ovf", None)
    return p


def test_a_manifest_file_the_datastore_package_no_longer_has_is_not_used(package, tmp_path):
    """The .mf read earlier stayed in the cache and was checked against the package of now."""
    assert package.fetch() == tmp_path / "app.ovf" and (tmp_path / "app.mf").exists()
    assert package.read == ["[ds1] app/app.ovf", "[ds1] app/app.mf"]
    package.names = {"app.ovf": 1}
    assert package.fetch() == tmp_path / "app.ovf" and not (tmp_path / "app.mf").exists()


def test_a_manifest_file_that_cannot_be_read_is_not_a_package_without_one(package):
    """An error of the server, or an account that may not read it, made it "Package has no .mf manifest"."""
    package.refused = ".mf"
    with pytest.raises(DeploymentError, match="HTTP 500"):
        package.fetch()
    for names, why in ((None, "Could not list"), ({}, "is not known"), ({"other.ovf": 1}, "is not known")):
        package.names = names
        with pytest.raises(DeploymentError, match=why):
            package.fetch()


# ------------------------------------------------------------------------------------------ the list of hosts
def test_the_list_of_hosts_shows_why_one_cannot_be_ticked(monkeypatch):
    """One in maintenance mode or not connected is greyed out, and so is a cluster that has no other. "Every usable host" leaves
    them out, and a host that is ticked twice is used once."""
    def host(name, cluster=None, state="connected", maintenance=False):
        return inventory.HostInfo(name, None, name, cluster, state, maintenance, cpu_cores=8, cpu_threads=16, cpu_mhz_total=0,
                                  cpu_usage_mhz=0, mem_bytes=64 * GiB, mem_usage_mb=0, allocated_vcpus=0, allocated_mem_mb=0)

    hosts = [host("esx-a", "Prod"), host("esx-b", "Prod", maintenance=True), host("esx-c", "Old", "notResponding"),
             host("esx-d", state="disconnected"), host("esx-e")]
    pools = {name: NS(_moId=f"pool-{name}") for name in ("Prod", "Old", "esx-d", "esx-e")}
    clusters = {name: inventory.ClusterInfo(name, None, True, False, [h.name for h in hosts if h.cluster == name], pools[name])
                for name in ("Prod", "Old")}
    dc = inventory.DatacenterInventory("DC", None, None, hosts={h.name: h for h in hosts}, clusters=clusters, resource_pools=pools,
                                       standalone_pools={h.name: pools[h.name] for h in hosts if not h.cluster})
    at_a_terminal(monkeypatch, ("Deploy to:", ["Cluster Prod: every usable host (1)", "esx-a ", "esx-e "]),
                  ("Deploy to:", ["Cluster Prod: let DRS place the VMs (1 usable host(s))"]))
    shown, checklist = {}, ui.questionary.checkbox
    monkeypatch.setattr(ui.questionary, "checkbox", lambda question, choices, **k: (
        shown.update({c.title.split("  ")[0]: c.disabled for c in choices}), checklist(question, choices, **k))[1])
    dep = object.__new__(batch.BatchDeployment)
    dep.p, dep.m = ui.Prompter(interactive=True), NS(placement=NS(resource_pool=None))
    assert [(t.label, t.pool) for t in dep._pick_targets(dc)] == [("esx-a", pools["Prod"]), ("esx-e", pools["esx-e"])]
    assert [(t.label, t.pool) for t in dep._pick_targets(dc)] == [("Prod (DRS)", pools["Prod"])]
    assert shown == {
        "Cluster Old: let DRS place the VMs (0 usable host(s))": "no usable host", "Cluster Old: every usable host (0)": "no usable host",
        "Cluster Prod: let DRS place the VMs (1 usable host(s))": None, "Cluster Prod: every usable host (1)": None,
        "esx-a": None, "esx-b": "maintenance mode", "esx-c": "notResponding", "esx-d": "disconnected", "esx-e": None}


def test_a_list_in_which_nothing_can_be_ticked_is_not_shown(monkeypatch, capsys):
    """Neither when the pattern typed first leaves only greyed-out lines nor when there are no others."""
    hosts = [(f"esx-{n:02}", n, "maintenance mode" if n < 10 else None) for n in range(20)]
    asked = at_a_terminal(monkeypatch, ("Hosts: 20 to choose from", "esx-0*"), ("Hosts: 20 to choose from", "esx-1*"), ("Hosts:", ["esx-17"]))
    p = ui.Prompter(interactive=True)
    assert p.checkbox("Hosts:", hosts) == [17] and len(asked) == 3
    assert "Nothing that can be picked matches 'esx-0*'" in capsys.readouterr().err
    with pytest.raises(MissingInput, match="No valid options"):
        p.checkbox("Hosts:", hosts[:10])


# ------------------------------------------------------------------------------------------ space
def test_an_iso_that_several_vms_share_takes_its_space_once(server, monkeypatch, tmp_path):  # noqa: F811
    iso = tmp_path / "x.iso"
    with open(iso, "wb") as f:
        f.truncate(6 * GiB)  # a file with a size, not with content
    dep = batch_of(server, monkeypatch, ["web01", "web02", "web03"], fmt="iso")
    dep.image = ResolvedImage("local", "x.iso", "iso", path=iso, sha256="ab" * 32)
    server.ds.free = 10 * GiB
    for s in dep.slots:
        s.blockers = []
    dep._check_space()
    assert [s.blockers for s in dep.slots] == [[], [], []]
    server.ds.free = 5 * GiB  # not even one copy
    dep._check_space()
    assert all("needs" in s.blockers[0] for s in dep.slots)


def test_shared_space_is_counted_once_per_datastore_and_only_when_used():
    uses = [batchplan.SpaceUse(k, ds, 4, 4, shared=3) for k, ds in ((1, "a"), (2, "a"), (3, "b"), (4, "a"))]
    refused, warnings = batchplan.fit_datastores(uses, {"a": 11, "b": 6}, str)
    assert set(refused) == {3, 4} and "this VM needs 7" in refused[3] and "this VM needs 4" in refused[4]
    assert warnings == {}


# ------------------------------------------------------------------------------------------ Ctrl+C after a failure
def interruptible(monkeypatch, answer):
    dep = object.__new__(batch.BatchDeployment)
    dep.stop_new, dep.cancel, dep.interrupted = threading.Event(), threading.Event(), False
    dep.slots = [NS(row=NS(state="running"))]
    asked = at_a_terminal(monkeypatch, ("Ctrl+C: no new VMs will be started.", answer))
    dep.p = ui.Prompter(interactive=True)
    return dep, NS(paused=contextlib.nullcontext), asked


def test_the_first_ctrl_c_after_a_failure_still_asks(monkeypatch):
    """With on_failure: stop, no new VMs were started after a failure. That counted as a first Ctrl+C, so the real first
    one stopped and deleted the VMs being built."""
    dep, board, asked = interruptible(monkeypatch, "Let them finish")
    dep.stop_new.set()  # a VM failed
    dep._interrupted(board)
    assert len(asked) == 1 and not dep.cancel.is_set()
    dep._interrupted(board)
    assert len(asked) == 1 and dep.cancel.is_set()
    for stops in ("Stop them and clean up", CTRL_C, CTRL_D):  # the second Ctrl+C may come while this question is open, or the terminal is gone
        dep, board, asked = interruptible(monkeypatch, stops)
        dep._interrupted(board)
        assert len(asked) == 1 and dep.cancel.is_set()


# ------------------------------------------------------------------------------------------ one name, several VMs
@pytest.mark.parametrize("dcs, hint", [(["DC1", "DC2"], "Pass --datacenter"), (["DC1", "DC1"], "Rename the one you mean")])
def test_what_to_do_about_a_name_that_several_vms_have(monkeypatch, dcs, hint):
    """`--datacenter` was suggested even when both are in the same one."""
    monkeypatch.setattr(inventory, "vm_properties", lambda *a, **k: [(NS(dc=d), {"name": "web01"}) for d in dcs])
    monkeypatch.setattr(isocopies, "datacenter_of", lambda vm: vm.dc)
    with pytest.raises(ConfigError, match="2 VMs are named 'web01'") as e:
        inventory.find_vm(None, "web01")
    assert hint in e.value.hint and "DC1" in e.value.message


# ------------------------------------------------------------------------------------------ a retry
def rows(*hosts, status="failed"):
    return [{"n": n, "name": f"web0{n}", "pattern_name": f"web0{n}", "host": h, "status": status}
            for n, h in enumerate(hosts, 1)]


def total_retry(tmp_path, hosts, now=("esx-a", "esx-b"), **doc):
    dep = object.__new__(batch.BatchDeployment)
    dep.b = BatchSpec()
    dep.retry_runs = [(tmp_path / "x.json", {"vms": rows(*hosts), **doc})]
    dep.targets = [batch.Target(label=h, host=NS(name=h), cluster=None, pool=None, pool_path="/") for h in now]
    dep.assignment = [(0, k) for k in range(1, len(hosts) + 1)]  # by the free memory of now: all on esx-a
    return dep


def test_a_retried_vm_of_a_total_batch_goes_where_the_first_run_put_it(tmp_path):
    """Spread by the hosts' free memory at that moment, a retry moved VMs to other hosts, and renamed those with the
    host in their name: web-esx-b-1 was then "not in this batch any more"."""
    dep = total_retry(tmp_path, ["esx-a", "esx-b", "esx-b"])
    assert dep._planned_assignment() == [(0, 1), (1, 1), (1, 2)]
    dep.assignment.append((0, 4))  # one VM more than then
    assert dep._planned_assignment() is None
    assert total_retry(tmp_path, ["esx-a", "esx-old"])._planned_assignment() is None


def test_the_first_runs_hosts_come_from_the_whole_chain_of_retries(tmp_path):
    dep = total_retry(tmp_path, ["esx-a", "esx-b", "esx-b"])
    first = dep.retry_runs[0]
    dep.retry_runs = [(tmp_path / "y.json", {"vms": [first[1]["vms"][2]]}), first]  # the 2nd run retried one VM
    assert dep._planned_assignment() == [(0, 1), (1, 1), (1, 2)]


@pytest.mark.parametrize("interactive", [True, False])
def test_vms_to_retry_that_are_not_in_the_batch_are_not_left_out_unseen(server, monkeypatch, interactive):  # noqa: F811
    dep = batch_of(server, monkeypatch, ["web01"], conflict="skip")
    dep.b, dep.assignment, dep.addresses = BatchSpec(names=["web01"]), [(0, 1)], None
    dep.retry, dep.p.interactive = {"web01", "web02"}, interactive
    if interactive:
        dep._make_slots(plan_for(server), None)
        assert any("Not in this batch any more" in w and "web02" in w for w in dep.batch_warnings)
    else:
        with pytest.raises(ConfigError, match="Not in this batch any more .*web02. Nothing was changed"):
            dep._make_slots(plan_for(server), None)


MANIFEST = "batch: {name: 'web-{n}'}\n"


@pytest.fixture
def reached(monkeypatch):
    """The options a batch would start with."""
    got = []

    class Stop:
        def __init__(self, opts, bopts):
            got.append(bopts)

        def run(self):
            raise UserAborted("reached the batch")

    monkeypatch.setattr(batch, "BatchDeployment", Stop)
    return got


def test_an_unattended_retry_never_uses_a_manifest_that_changed_since(server, reached, tmp_path):  # noqa: F811
    """What `--yes` confirms is the run of then. The manifest it names may say anything by now."""
    man = tmp_path / "web.yaml"
    man.write_text(MANIFEST, encoding="utf-8")
    sha = hashlib.sha256(man.read_bytes()).hexdigest()  # of the file, not of the text: Windows writes other line ends
    row = [{"name": "web-1", "status": "failed"}]
    f = results(tmp_path, row, manifest=str(man), manifest_sha256=sha)
    assert "reached the batch" in said(run("deploy", "--retry-failed", f, "--yes"))
    assert reached[-1].manifest_sha256 == sha
    man.write_text(MANIFEST.replace("web", "db"), encoding="utf-8")
    r = run("deploy", "--retry-failed", f, "--yes")
    assert r.exit_code == 2 and "was changed since" in said(r) and "-f" in said(r) and len(reached) == 1
    assert "reached the batch" in said(run("deploy", "--retry-failed", f, "--yes", "-f", man))  # said so: used
    old = results(tmp_path, row, "batch-2.json", manifest=str(man))  # a file that does not say what it was
    assert "may have been changed since" in said(run("deploy", "--retry-failed", old, "--yes"))
    assert len(reached) == 2


@pytest.mark.parametrize("named, by, elsewhere", [
    (r"\\files.example.test\share\web.yaml", r"C:\logs\batch-1.json", r"\\files.example.test\share"),
    ("//files.example.test/share/web.yaml", r"C:\logs\batch-1.json", r"\\files.example.test\share"),
    (r"\\?\UNC\files.example.test\share\web.yaml", r"C:\logs\batch-1.json", r"\\?\UNC\files.example.test\share"),
    (r"\\FILES.example.test\Share\web.yaml", r"\\files.example.test\share\logs\batch-1.json", None),
    (r"C:\web.yaml", r"C:\logs\batch-1.json", None), (r"D:\web.yaml", r"\\files.example.test\share\b.json", None)])
def test_a_path_that_leads_to_another_computer_is_recognised(named, by, elsewhere):
    assert other_computer(named, by, windows=True) == elsewhere
    assert other_computer(named, by, windows=False) is None  # not a network path there


@pytest.mark.parametrize("field", ["manifest", "source"])
def test_a_file_on_another_computer_is_not_opened_because_a_results_file_names_it(tmp_path, monkeypatch, field):
    """Looking whether it exists already signs a Windows computer in there."""
    from vsphere_vm_deployment import results as res

    path = r"\\files.example.test\share\x"
    f = results(tmp_path, [], **{field: path if field == "manifest" else {"kind": "local", "value": path}})
    monkeypatch.setattr(res.other_computer, "__defaults__", (True,))
    looked = []
    real = Path.is_file
    monkeypatch.setattr(Path, "is_file", lambda self: looked.append(str(self)) or real(self))
    with pytest.raises(ConfigError, match="on another computer .*It was not opened") as e:
        _retry_settings(f)
    assert not [p for p in looked if "files.example.test" in p]
    assert f"{'-f' if field == 'manifest' else '--local'} {path}" in e.value.hint
    assert _retry_settings(f, manifest_given=True, image_given=True)["manifest_sha256"] is None


# ------------------------------------------------------------------------------------------ whose session is it?
class Stub:
    """Counts the calls made over it, like pyVmomi's connection of one session."""

    def __init__(self, name):
        self.name, self.calls = name, []

    def InvokeMethod(self, mo, info, args):  # noqa: N802 - pyVmomi's name
        self.calls.append((mo._moId, info.name))
        raise DeploymentError(f"refused over {self.name}")


def inventory_over(stub):
    pool, folder = vim.ResourcePool("resgroup-1", stub), vim.Folder("group-v3", stub, "guid")
    ds = inventory.DatastoreInfo(name="ds1", obj=vim.Datastore("datastore-1", stub), type="VMFS", capacity=9, free=9,
                                 uncommitted=0, accessible=True, maintenance="normal", hosts={"esx-a"})
    dc = inventory.DatacenterInventory(name="DC", obj=vim.Datacenter("datacenter-1", stub), vm_folder=folder,
                                       datastores={"ds1": ds}, resource_pools={"C": pool}, folders={"/": folder})
    return dc, ds, pool, folder


def test_everything_in_a_plan_is_bound_to_the_new_session():
    """A builder signs in with a session of its own, but the folder, pool and datastore it used were those read by the
    shared one: its VMs were imported over that session, by several threads at once."""
    shared, own = Stub("shared"), Stub("own")
    dc, ds, pool, folder = inventory_over(shared)
    old = inventory.ExistingVM(obj=vim.VirtualMachine("vm-1", shared), name="web01", folder="/", folder_id=None, host="h",
                               marked=True, uuid=None)
    net = inventory.NetworkInfo(name="pg", obj=vim.Network("network-1", shared), kind="standard")
    guest = GuestSpec(hostname="web01")
    plan = deploy.Plan(dc=dc, folder=folder, pool=pool, datastore=ds, networks=[(None, net, "vmxnet3")], replace_vm=old,
                       guest=guest, iso_rejected={"[ds1] x.iso"})
    inv = inventory.Inventory({"DC": dc}, True)
    inv2, new = connection.bound_to(NS(si=NS(_stub=own)), (inv, plan))
    objects = [new.dc.obj, new.dc.vm_folder, new.folder, new.pool, new.datastore.obj, new.networks[0][1].obj,
               new.replace_vm.obj, new.dc.resource_pools["C"], inv2.datacenters["DC"].datastores["ds1"].obj]
    assert all(o._stub is own for o in objects)
    assert new.folder == folder and new.folder._serverGuid == "guid"  # the same object on the server
    assert inv2.datacenters["DC"] is new.dc and new.dc.datastores["ds1"] is new.datastore  # one copy of each
    assert new.guest is guest and new.iso_rejected == plan.iso_rejected and new.dc.vm_folder is new.folder
    assert plan.folder._stub is shared and plan.datastore.obj._stub is shared  # the shared plan is as it was
    with pytest.raises(DeploymentError, match="refused over own"):
        new.folder.CreateVM_Task(config=vim.vm.ConfigSpec(), pool=new.pool)
    assert own.calls == [("group-v3", "CreateVm")] and shared.calls == []


@pytest.mark.parametrize("fmt", ["iso", "ova"])
def test_a_builder_makes_every_call_over_its_own_session(server, monkeypatch, fmt):  # noqa: F811
    shared, own = Stub("shared"), Stub("own")
    dep = batch_of(server, monkeypatch, ["web01"], fmt=fmt, conflict="skip")
    [s] = dep.slots
    dc, ds, pool, folder = inventory_over(shared)
    dep.inv = inventory.Inventory({"DC": dc}, True)
    s.plan.dc, s.plan.datastore, s.plan.pool, s.plan.folder = dc, ds, pool, folder
    b = builder(dep, s, monkeypatch)
    clone = NS(**{**vars(server.conn), "si": NS(_stub=own), "close": lambda: None})
    monkeypatch.setattr(batch, "clone_session", lambda conn: clone)
    monkeypatch.setattr(batch.VmBuilder, "_validate_import", lambda self: NS(importSpec=vim.vm.VmImportSpec(
        configSpec=vim.vm.ConfigSpec(name="web01")), fileItem=[]), raising=False)
    monkeypatch.setattr(isolib, "wait_task", lambda *a, **k: None)
    b.build()
    assert b.plan is not s.plan and b.inv is not dep.inv
    assert shared.calls == [] and own.calls, s.error


def test_a_vm_that_waits_for_its_upload_signs_in_only_when_it_is_its_turn(server, monkeypatch):  # noqa: F811
    """A session that is not used for half an hour is ended by the server; the wait for an upload can be longer."""
    dep = batch_of(server, monkeypatch, ["web01"], conflict="skip")
    order = []
    b = builder(dep, dep.slots[0], monkeypatch)
    monkeypatch.setattr(batch, "clone_session", lambda conn: order.append("sign in") or conn)
    b._uploads = NS(acquire=lambda timeout: order.append("slot") or True, release=lambda: None)
    b._deploy_ova = lambda: order.append("deploy")
    b.build()
    assert order[:3] == ["slot", "sign in", "deploy"]


def test_the_shared_session_is_kept_while_vms_are_built(monkeypatch):
    """It is not used by the builders any more, and a federated sign-in cannot be renewed once the server ended it."""
    alive = threading.Event()

    class Builder:
        def __init__(self, parent, slot, release, uploads):
            self.slot = slot

        def build(self):
            self.slot.status = batch.DEPLOYED if alive.wait(5) else batch.FAILED

    monkeypatch.setattr(batch, "VmBuilder", Builder)
    monkeypatch.setattr(batch, "KEEP_ALIVE_S", 0)
    dep = object.__new__(batch.BatchDeployment)
    target = batch.Target(label="esx-a", host=NS(name="esx-a"), cluster=None, pool=None, pool_path="/")
    dep.slots = [batch.Slot(n=1, i=1, target=target, name="web01")]
    dep.plan, dep.n_vms, dep.n_per_host, dep.n_uploads = NS(dc=NS(hosts={})), 1, 1, 1
    dep.stop_new, dep.cancel, dep.stop_on_failure = threading.Event(), threading.Event(), False
    dep.clone_lock, dep.save_progress, dep.file = threading.Lock(), lambda: None, batch.ResultsFile("batch-1")
    dep.conn = NS(si=NS(CurrentTime=alive.set), profile=NS(endpoint="vc.example.test"))
    dep._execute()
    assert dep.slots[0].status == batch.DEPLOYED

    def ended():
        raise vim.fault.NotAuthenticated()

    connection.keep_alive(NS(si=NS(CurrentTime=ended), profile=NS(endpoint="vc.example.test")))  # never fails


# ------------------------------------------------------------------------------------------ images commands
def test_the_images_commands_end_like_every_other_command(monkeypatch, tmp_path):
    """A problem with the cache folder was a Python traceback."""
    from vsphere_vm_deployment import images, paths

    r = run("images", "clear-cache")
    assert r.exit_code == 0 and "Removed 0 cached image(s)" in said(r)
    f = paths.cache_dir() / "urls" / "x.iso"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"x")
    (f.parent / "x.iso.meta.json").write_text(json.dumps({"sha256": 5, "url": None}), encoding="utf-8")
    assert run("images", "list").exit_code == 0
    monkeypatch.setattr(images.shutil, "rmtree", lambda *a, **k: None)  # in use, or not ours to delete
    r = run("images", "clear-cache")
    assert r.exit_code == 2 and "Could not delete x.iso" in said(r) and "Removed 0" in said(r)

    def broken():
        raise ConfigError("Cannot use that cache folder.")

    monkeypatch.setattr(images, "cache_dir", broken)
    for command in ("list", "clear-cache"):
        r = run("images", command)
        assert r.exit_code == 2 and "Cannot use that cache folder." in said(r) and "Traceback" not in r.output
