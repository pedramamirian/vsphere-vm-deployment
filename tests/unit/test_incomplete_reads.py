"""What a pre-flight check makes of an answer it did not get. A failed or partial read is never "nothing there": no
address is given out of a range on it, and everything that was not checked is said to be so.

`Vcenter` answers the bulk reads (PropertyCollector) the real code makes, and can refuse all or part of them."""

from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim
from test_batch import retried
from test_deletion_safety import Server, batch_of, single

from vsphere_vm_deployment import audit, batch, cli, deploy, inventory, keyprovider, netcheck
from vsphere_vm_deployment.errors import DeploymentError
from vsphere_vm_deployment.manifest import BatchAddresses

NO_SESSION = vim.fault.NotAuthenticated(msg="The session is not authenticated.")


class Vcenter:
    def __init__(self):
        self.failing: dict[type, Exception] = {}
        self.rows: dict[type, list[tuple]] = {vim.HostSystem: [], vim.VirtualMachine: []}
        view = vim.view.ContainerView("view-1", NS(InvokeMethod=lambda mo, info, args: None))
        self.content = NS(rootFolder=vim.Folder("group-d1"), propertyCollector=NS(RetrievePropertiesEx=self.read),
                          viewManager=NS(CreateContainerView=lambda root, types, recursive: view))
        self.host("esx-a", "192.0.2.10")
        self.rows[vim.Folder] = [NS(obj=self.content.rootFolder, propSet=[NS(name="customValue", val=[])], missingSet=[])]

    def host(self, name, address=None):
        vnic = [NS(device="vmk0", portgroup="Management", spec=NS(ip=NS(ipAddress=address, subnetMask="255.255.255.0")))]
        self.add(vim.HostSystem, name, {"config.network.vnic": vnic if address else None})

    def vm(self, name, address=None, *, state="poweredOn", refused=()):
        nic = NS(network="VM-LAN", ipAddress=[address], ipConfig=None)
        self.add(vim.VirtualMachine, name, {"guest.net": [nic] if address else None, "runtime.powerState": state,
                                            "runtime.host": NS(_moId="esx-a")}, refused)

    def add(self, kind, name, props, refused=()):
        given = {k: v for k, v in {"name": name, **props}.items() if v is not None and k not in refused}
        self.rows[kind].append(NS(obj=kind(name), propSet=[NS(name=k, val=v) for k, v in given.items()],
                                  missingSet=[NS(path=k, fault=vim.fault.NoPermission()) for k in refused]))

    def read(self, specSet, options):  # noqa: N803 - the vSphere API's names
        kind = specSet[0].propSet[0].type
        if kind in self.failing:
            raise self.failing[kind]
        return NS(objects=self.rows.get(kind, []), token=None)


@pytest.fixture
def vcenter():
    return Vcenter()


def fail(*a, **k):
    raise NO_SESSION


# ------------------------------------------------------------------------------------------ addresses in use
@pytest.mark.parametrize("kind", [vim.HostSystem, vim.VirtualMachine])
def test_addresses_that_cannot_be_read_are_not_an_empty_list(vcenter, kind):
    vcenter.vm("web01", "192.0.2.41")
    assert [u.ip for u in netcheck.ip_uses(vcenter)] == ["192.0.2.10", "192.0.2.41"]
    vcenter.failing[kind] = NO_SESSION
    with pytest.raises(DeploymentError, match="could not be read"):
        netcheck.ip_uses(vcenter)


def test_what_the_server_withholds_is_named(vcenter):
    vcenter.vm("web01", "192.0.2.41")
    vcenter.vm("no-tools")  # running without VMware Tools: it reports nothing, and nothing was refused
    vcenter.vm("off", state="poweredOff", refused=("guest.net",))  # it uses no address now
    unread = []
    assert len(netcheck.ip_uses(vcenter, unread)) == 2 and unread == [] and netcheck.unread_note(unread) is None
    vcenter.vm("private", refused=("guest.net",))
    vcenter.vm("hidden", refused=("runtime.powerState",))
    vcenter.host("esx-b")
    assert len(netcheck.ip_uses(vcenter, unread)) == 2
    assert unread == ["ESXi host 'esx-b'", "VM 'private'", "VM 'hidden'"]
    assert netcheck.unread_note(unread + ["VM 'x'"]) == (
        "the server did not give the addresses of ESXi host 'esx-b', VM 'private', VM 'hidden' and 1 more")


def pool(conn, *docs, gone=None, names=("web-01", "web-02")):
    slots = [batch.Slot(n=k, i=k, target=NS(), name=n, pattern_name=n) for k, n in enumerate(names, 1)]
    dep = NS(addresses=BatchAddresses(mode="static", range="192.0.2.41-192.0.2.49", prefix=24), conn=conn,
             name_conflict="stop", _ip_uses=None, half_built={}, **retried(*docs, gone=gone))
    batch.BatchDeployment._give_pool_addresses(dep, slots, NS(notes=[]))
    return slots


@pytest.mark.parametrize("problem", ["no answer", "no hosts", "one VM withheld", "one host withheld"])
def test_no_address_is_given_out_when_one_in_use_could_be_among_them(vcenter, problem):
    """A session that had ended read as "no address is in use", and the batch took addresses of running VMs."""
    vcenter.vm("web01", "192.0.2.41")
    assert [s.address for s in pool(vcenter)] == ["192.0.2.42/24", "192.0.2.43/24"]
    if problem == "no answer":
        vcenter.failing[vim.VirtualMachine] = NO_SESSION
    elif problem == "no hosts":
        vcenter.failing[vim.HostSystem] = NO_SESSION
    elif problem == "one VM withheld":
        vcenter.vm("private", refused=("guest.net",))
    else:
        vcenter.host("esx-b")
    slots = pool(vcenter)
    assert [s.address for s in slots] == [None, None]
    assert all("one in use could be among them" in s.address_problem and "as a list" not in s.address_problem for s in slots)


def test_a_batch_without_its_addresses_deploys_nothing(monkeypatch):
    server = Server(monkeypatch)
    dep = batch_of(server, monkeypatch, ["web-01", "web-02"])
    assert [s.blockers for s in dep.slots] == [[], []]
    dep.addresses = BatchAddresses(mode="static", range="192.0.2.41-192.0.2.49", prefix=24)
    monkeypatch.setattr(inventory, "collect", lambda *a, strict=False, **k: fail() if strict else [])
    dep._give_pool_addresses(dep.slots, dep.plan)
    dep._preflight()
    assert all("no address was taken" in s.blockers[0] for s in dep.slots)


def test_a_retry_without_an_earlier_results_file_gives_out_no_new_address(vcenter):
    """That file says which addresses the earlier runs' VMs have, also those that are powered off."""
    doc = {"vms": [{"name": "web-01", "pattern_name": "web-01", "status": "failed", "address": "192.0.2.45/24"}]}
    planned, new = pool(vcenter, doc, gone="gone.json")
    assert planned.address == "192.0.2.45/24"  # this VM's own, from the file that was read
    assert new.address is None and "gone.json" in new.address_problem
    first = {"vms": [{"name": "db", "status": "deployed", "address": "192.0.2.41/24"}]}
    assert [s.address for s in pool(vcenter, doc, first)] == ["192.0.2.45/24", "192.0.2.42/24"]


def static(conn, address="192.0.2.41/24"):
    """The single-VM check of a static address the user gave: (blockers, warnings, notes)."""
    notes = []
    plan = NS(guest=NS(network=NS(mode="static", address=address)), networks=[("net", NS(name="VM-LAN"), None)],
              replace_vm=None, blockers=[], warnings=[])
    deploy.Deployment._check_static_ip(NS(plan=plan, conn=conn, view=NS(note=lambda step, text, **k: notes.append(text))))
    return plan.blockers, plan.warnings, notes


def test_an_address_that_was_not_checked_is_not_used(vcenter):
    """The user typed it, but nobody knows whether it is free: it was used with a warning, also with --yes."""
    vcenter.vm("web01", "192.0.2.42")
    blockers, warnings, notes = static(vcenter)
    assert (blockers, warnings) == ([], []) and "no conflict among 2" in notes[0]
    vcenter.vm("private", refused=("guest.net",))
    blockers, warnings, notes = static(vcenter)
    assert warnings == [] and "192.0.2.41 was not checked, so it is not used" in blockers[0] and "'private'" in blockers[0]
    assert not any("no conflict" in n for n in notes)
    blockers, _warnings, _notes = static(vcenter, "192.0.2.42/24")  # what is known is still said
    assert "already used by VM 'web01'" in blockers[0] and "was not checked" in blockers[1]
    vcenter.failing[vim.VirtualMachine] = NO_SESSION
    blockers, warnings, notes = static(vcenter)
    assert "not authenticated" in blockers[0] and warnings == [] and not any("no conflict" in n for n in notes)


def test_what_the_server_cannot_know_is_not_a_failed_check(vcenter):
    """A powered-off VM and one without VMware Tools report no address: a limit of the check that is stated, not a reason
    to refuse every static address."""
    vcenter.vm("off", "192.0.2.41", state="poweredOff")
    vcenter.vm("no-tools")
    blockers, warnings, notes = static(vcenter)
    assert (blockers, warnings) == ([], []) and "devices without VMware Tools are not visible" in notes[0]


def test_dhcp_needs_no_address_check(vcenter):
    vcenter.failing[vim.VirtualMachine] = vcenter.failing[vim.HostSystem] = NO_SESSION
    plan = NS(guest=NS(network=NS(mode="dhcp", address=None)), networks=[("net", NS(name="VM-LAN"), None)],
              replace_vm=None, blockers=[], warnings=[])
    deploy.Deployment._check_static_ip(NS(plan=plan, conn=vcenter, view=None))
    assert plan.blockers == plan.warnings == []


@pytest.mark.parametrize("listed", [True, False])
def test_a_batch_uses_no_listed_address_that_was_not_checked(monkeypatch, listed):
    dep = batch_of(Server(monkeypatch), monkeypatch, ["web-01", "web-02"])
    for s, address in zip(dep.slots, ("192.0.2.41/24", None), strict=True):
        s.address = address if listed else None
    monkeypatch.setattr(inventory, "collect", lambda *a, strict=False, **k: fail() if strict else [])
    dep._preflight()
    assert [bool(s.blockers) for s in dep.slots] == [listed, False]  # the VM on DHCP is not affected
    assert not listed or "192.0.2.41 was not checked, so it is not used" in dep.slots[0].blockers[0]


# ------------------------------------------------------------------------------------------ privileges
def test_privileges_that_cannot_be_read_are_said_not_to_be_checked(monkeypatch, capsys):
    server = Server(monkeypatch)
    dep = single(server)
    dep._preflight()  # a server without any privileges (a simulator): there is nothing to check
    assert dep.plan.warnings == [] and "Privilege check not available" in capsys.readouterr().err
    assert not any("could not be read" in w for w in batch_of(server, monkeypatch, ["web-01"]).batch_warnings)

    server.grant_all_but()
    server.conn.content.authorizationManager.HasPrivilegeOnEntities = fail
    dep = single(server)
    dep._preflight()
    assert [w for w in dep.plan.warnings if "privileges could not be read" in w] and dep.plan.blockers == []
    dep = batch_of(server, monkeypatch, ["web-01", "web-02"])
    assert len([w for w in dep.batch_warnings if "privileges could not be read" in w]) == 1


def test_setup_says_when_the_rights_to_create_a_folder_could_not_be_read(monkeypatch, capsys):
    server = Server(monkeypatch)
    server.conn.content.rootFolder = server.root
    cli._check_folder_admin(server.conn, server.lab)
    assert capsys.readouterr().err == ""
    server.grant_all_but()
    server.conn.content.authorizationManager.HasPrivilegeOnEntities = fail
    cli._check_folder_admin(server.conn, server.lab)
    assert "could not be read" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------ the rest of the checks
def test_host_load_that_cannot_be_read_is_unknown_not_zero(vcenter, monkeypatch):
    host = NS(_moId="esx-a", name="esx-a", network=[], datastore=[])
    known = inventory._host_info(host, None, inventory._vm_allocation(vcenter))
    vcenter.failing[vim.VirtualMachine] = NO_SESSION
    unknown = inventory._host_info(host, None, inventory._vm_allocation(vcenter))
    assert "0 vCPU allocated" in known.label() and "unknown vCPU allocated" in unknown.label()

    def warnings(ref):
        dep = NS(slots=[NS(blockers=[], target=NS(host=ref), plan=NS(memory_mb=1024, cpu=1))], batch_warnings=[])
        batch.BatchDeployment._check_host_load(dep, NS(hosts={"esx-a": ref}))
        return dep.batch_warnings

    assert warnings(known) == [] and "overcommitment was not checked" in warnings(unknown)[0]


@pytest.mark.parametrize("answer", ["none", "one host"])
def test_port_groups_that_cannot_be_read_are_said_not_to_be_compared(monkeypatch, answer):
    group = NS(spec=NS(name="VM-LAN", vlanId=10))
    rows = [(None, {"name": "esx-a", "config.network.portgroup": [group]}), (None, {"name": "esx-b"})]
    monkeypatch.setattr(batch, "collect", lambda *a, strict=False, **k: rows if answer == "one host" else
                        fail() if strict else [])
    targets = [NS(host=NS(name=n), hosts=lambda dc, n=n: {n}) for n in ("esx-a", "esx-b")]
    dep = NS(conn=None, targets=targets, plan=NS(dc=None), batch_warnings=[],
             slots=[NS(plan=NS(networks=[("net", NS(kind="standard"), None)]))])
    vlans = batch.BatchDeployment._portgroup_vlans(dep)
    assert vlans == ({"esx-a": {"VM-LAN": 10}} if answer == "one host" else {})
    assert "esx-b could not be read" in dep.batch_warnings[0]
    rows[1][1]["config.network.portgroup"] = [group]
    if answer == "one host":  # both answered
        dep.batch_warnings.clear()
        batch.BatchDeployment._portgroup_vlans(dep)
        assert dep.batch_warnings == []


def test_port_group_security_that_cannot_be_read_is_said_not_to_be_checked(monkeypatch):
    monkeypatch.setattr(deploy, "_rejected_security", fail)
    plan = NS(networks=[("net", NS(name="VM-LAN"), None)], dc=NS(hosts={}), host_names=set(), warnings=[])
    deploy.Deployment._check_portgroup_security(NS(plan=plan, appliance=NS(vendor="EVE-NG")))
    assert len(plan.warnings) == 1 and "VM-LAN" in plan.warnings[0] and "could not be read" in plan.warnings[0]


def test_the_access_audit_never_reports_a_failed_read_as_nothing_left(vcenter):
    field = NS(name="vmdeploy", key=7)
    vcenter.content.authorizationManager = NS(roleList=[], RetrieveAllPermissions=lambda: [])
    vcenter.content.customFieldsManager = NS(field=[field])
    vcenter.content.sessionManager = NS(sessionList=[])
    vcenter.is_vcenter, vcenter.profile = True, NS(endpoint="vc.example.test")

    def unchecked():
        return {s.title for s in audit.run(vcenter) if "Could not check" in (s.note or "")}

    before = unchecked()
    for kind in (vim.Folder, vim.VirtualMachine, vim.ManagedEntity, vim.Datastore):
        vcenter.failing[kind] = NO_SESSION
    assert len(unchecked() - before) == 4, (before, unchecked())


@pytest.mark.parametrize("kind", [deploy.Deployment, batch.BatchDeployment])
def test_the_session_is_checked_before_the_questions_and_the_checks(monkeypatch, kind):
    """After a long download the server had ended the idle session, and the checks read nothing."""
    steps = []
    monkeypatch.setattr(deploy, "ensure_session", lambda conn, p: steps.append("session") and False)
    server = Server(monkeypatch)
    dep = single(server) if kind is deploy.Deployment else batch_of(server, monkeypatch, ["web-01"])
    plan = dep.plan
    dep._configure = lambda inv: steps.append("configure") or plan
    dep._preflight = lambda: steps.append("preflight")
    dep._review_plan = lambda: steps.append("review") or True
    dep._check_retry_image = lambda: None
    dep._plan_and_review(None)
    assert steps == ["session", "configure", "session", "preflight", "review"]


def test_an_audit_without_a_full_list_of_permissions_does_not_say_there_are_none(vcenter):
    def permissions(listed, granted=True):
        vcenter.content.authorizationManager = NS(
            roleList=[], RetrieveAllPermissions=lambda: listed, privilegeList=[NS(privId="System.Read")],
            HasPrivilegeOnEntities=lambda entity, sessionId, privId: [
                NS(privAvailability=[NS(privId=i, isGranted=granted) for i in privId])])
        vcenter.content.sessionManager = NS(currentSession=NS(key="session"))
        return next(s for s in audit.run(vcenter) if s.title.startswith("Permissions"))

    assert permissions([]).clean
    assert "Could not check: The server gave no list" in permissions(None).note and not permissions(None).clean
    assert "There may be more" in permissions([], granted=False).note and not permissions([], granted=False).clean


# ------------------------------------------------------------------------------------------ who uses a key provider
@pytest.mark.parametrize("kind, refused, said", [
    (vim.HostSystem, "vm", "which VMs these ESXi hosts have could not be read: esx1"),
    (vim.HostSystem, "runtime.cryptoKeyId", "ESXi host esx1 has its host key from could not be read"),
    (vim.ClusterComputeResource, "host", "which ESXi hosts belong to these clusters or standalone hosts could not be read: C1"),
    (vim.ClusterComputeResource, "configurationEx", "the configuration of cluster C1 could not be read"),
    (vim.ComputeResource, "host", "which ESXi hosts belong to these clusters or standalone hosts could not be read: C1"),
    (vim.VirtualMachine, "config.keyId", "web01"), (vim.VirtualMachine, "snapshot", "web01"),
    (vim.VirtualMachine, "runtime.host", "web01"), (vim.vm.Snapshot, "config.keyId", "web01 (its snapshots)"),
    (vim.vm.Snapshot, "config.hardware.device", "web01 (its snapshots)")])
def test_whatever_the_server_withholds_about_key_use_is_reported(vcenter, monkeypatch, kind, refused, said):
    """With the real reads, one property at a time: none of them may end up as "does not use it"."""
    from vsphere_vm_deployment import privileges

    monkeypatch.setattr(privileges, "reads_whole_inventory", lambda conn: True)
    monkeypatch.setattr(keyprovider, "providers", lambda conn: [])
    snapshot, disk = vim.vm.Snapshot("snapshot-1"), NS(backing=NS(keyId=None, parent=None))

    def found(refused_of=None):
        host, vm = vim.HostSystem("esx1"), vim.VirtualMachine("web01")
        vcenter.rows = {k: [] for k in (vim.HostSystem, vim.VirtualMachine, vim.ClusterComputeResource, vim.ComputeResource,
                                        vim.vm.Snapshot)}
        for k, name, props in (
                (vim.HostSystem, "esx1", {"vm": [vm]}),
                (vim.ClusterComputeResource, "C1", {"host": [host], "configurationEx": NS(vsanConfigInfo=NS(enabled=False))}),
                (vim.ComputeResource, "C1", {"host": [host]}),
                (vim.VirtualMachine, "web01", {
                    "config.template": False, "config.hardware.device": [disk], "runtime.host": host,
                    "snapshot": NS(rootSnapshotList=[NS(snapshot=snapshot, childSnapshotList=[])])}),
                (vim.vm.Snapshot, "snapshot-1", {"config.hardware.device": [disk]})):
            vcenter.add(k, name, props, (refused,) if k is refused_of else ())
        use = keyprovider.find_use(vcenter, "NKP")
        return use.unseen, [*use.vms, *use.unread, *use.doubts, *use.others]

    assert found() == ("", [])
    unseen, rest = found(kind)
    assert said in unseen or any(said in r for r in rest)
