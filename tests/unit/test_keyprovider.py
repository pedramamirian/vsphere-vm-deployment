"""`vmdeploy keyprovider backup`: the vSphere Automation API calls, with the HTTPS layer replaced."""

import contextlib
import json
import os
from types import SimpleNamespace

import pytest
from terminal import CTRL_C, CTRL_D, at_a_terminal, shown_before

from vsphere_vm_deployment import keyprovider as kp
from vsphere_vm_deployment.errors import AuthError, ConfigError, DeploymentError

DECISION = SimpleNamespace(host="192.0.2.5", port=443)


class FakeVcenter:
    """Answers like vCenter 8.0 whose own host name is "localhost" (the case the command exists for)."""

    def __init__(self, export_status=200, login_status=200):
        self.calls = []
        self.export_status, self.login_status = export_status, login_status

    def __call__(self, decision, method, path, *, headers=None, body=None, timeout=60):
        self.calls.append((method, path, dict(headers or {}), body))
        if path == kp.SESSION_PATH and method == "POST":
            if self.login_status != 200:
                return self.login_status, json.dumps({"error_type": "UNAUTHENTICATED", "messages": [
                    {"default_message": "Authentication required."}]}).encode()
            return 201, json.dumps("session-123").encode()
        if path == kp.SESSION_PATH and method == "DELETE":
            return 204, b""
        if path == kp.EXPORT_PATH:
            if self.export_status != 200:
                return self.export_status, json.dumps({"error_type": "UNAUTHORIZED", "messages": [
                    {"default_message": "Permission denied."}]}).encode()
            return 200, json.dumps({"type": "LOCATION", "location": {
                "url": "https://localhost/cryptomanager/kms/abc123?x=1",
                "download_token": {"token": "tok-456", "expiry": "2026-11-11T10:00:00Z"}}}).encode()
        if path == "/cryptomanager/kms/abc123?x=1":
            return 200, b"PKCS12-BYTES"
        return 404, b""


def test_backup_downloads_from_the_connected_vcenter_not_localhost(monkeypatch):
    fake = FakeVcenter()
    secrets = []
    monkeypatch.setattr(kp, "_request", fake)
    monkeypatch.setattr(kp, "register_secret", secrets.append)
    with kp.RestSession(DECISION, "administrator@vsphere.local", "pw") as sid:
        data = kp.export(DECISION, sid, "NKP-01", "backup-pw")
    assert data == b"PKCS12-BYTES"
    login, export, download, logout = fake.calls
    assert login[2]["Authorization"].startswith("Basic ")
    assert json.loads(export[3]) == {"provider": "NKP-01", "password": "backup-pw"}
    assert export[2]["vmware-api-session-id"] == "session-123"
    # the link named "localhost": only its path is used, on the connection to 192.0.2.5
    assert download[:2] == ("POST", "/cryptomanager/kms/abc123?x=1")
    assert download[2]["Authorization"] == "Bearer tok-456"
    assert logout[:2] == ("DELETE", kp.SESSION_PATH)
    assert {"session-123", "tok-456"} <= set(secrets)  # never logged


def test_backup_without_a_password_sends_none(monkeypatch):
    fake = FakeVcenter()
    monkeypatch.setattr(kp, "_request", fake)
    kp.export(DECISION, "session-123", "NKP", None)
    assert json.loads(fake.calls[0][3]) == {"provider": "NKP"}


def test_refused_backup_names_the_privilege(monkeypatch):
    monkeypatch.setattr(kp, "_request", FakeVcenter(export_status=403))
    with pytest.raises(DeploymentError) as e:
        kp.export(DECISION, "session-123", "NKP", "pw")
    assert "Permission denied" in str(e.value) and kp.PRIVILEGE in e.value.hint


def test_rejected_api_sign_in(monkeypatch):
    monkeypatch.setattr(kp, "_request", FakeVcenter(login_status=401))
    with pytest.raises(AuthError, match="Authentication required"), kp.RestSession(DECISION, "u", "p"):
        pass


def test_native_providers_and_doctor_see_a_provider_that_is_not_backed_up():
    from vsphere_vm_deployment.crypto import key_provider

    nkp = SimpleNamespace(clusterId=SimpleNamespace(id="NKP-01"), managementType="nativeProvider",
                          hasBackup=False, useAsDefault=True)
    kmip = SimpleNamespace(clusterId=SimpleNamespace(id="KMS"), managementType="vCenter", hasBackup=None,
                           useAsDefault=False)
    cm = SimpleNamespace(ListKmsClusters=lambda **kw: [nkp, kmip],
                         GetDefaultKmsCluster=lambda **kw: SimpleNamespace(id="NKP-01"))
    conn = SimpleNamespace(is_vcenter=True, content=SimpleNamespace(cryptoManager=cm))
    nkp.tpmRequired, kmip.tpmRequired = False, None
    assert kp.native_providers(conn) == [kp.Provider("NKP-01", False, True, "Native", False)]
    assert [p.kind for p in kp.providers(conn)] == ["Native", "Standard (KMS)"]
    assert kp.providers(conn)[1].backed_up is None  # backup state only applies to Native Key Providers
    kpv = key_provider(conn)
    assert not kpv.available and "keyprovider backup" in kpv.detail
    nkp.hasBackup = True
    assert key_provider(conn).available


def test_create_and_delete_native_key_provider(monkeypatch):
    calls = []

    def fake(decision, method, path, *, headers=None, body=None, timeout=60):
        calls.append((method, path, json.loads(body) if body else None, headers))
        return 204, b""

    monkeypatch.setattr(kp, "_request", fake)
    kp.create(DECISION, "sid", "NKP-01")
    kp.delete(DECISION, "sid", "NKP Home/Lab")
    (m1, p1, b1, h1), (m2, p2, _b2, h2) = calls
    assert (m1, p1) == ("POST", kp.PROVIDERS_PATH)
    assert b1 == {"provider": "NKP-01", "native_spec": {}, "constraints": {"tpm_required": False}}
    assert h1["vmware-api-session-id"] == "sid" and h2["vmware-api-session-id"] == "sid"
    assert (m2, p2) == ("DELETE", kp.PROVIDERS_PATH + "/NKP%20Home%2FLab")  # the name is URL-encoded


def test_create_reports_vcenters_reason(monkeypatch):
    monkeypatch.setattr(kp, "_request", lambda *a, **k: (400, json.dumps({"error_type": "ALREADY_EXISTS", "messages": [
        {"default_message": "Provider already exists."}]}).encode()))
    with pytest.raises(DeploymentError, match="Provider already exists"):
        kp.create(DECISION, "sid", "NKP")


def test_vms_using_a_key_provider(monkeypatch):
    from pyVmomi import vim

    from vsphere_vm_deployment import inventory

    def vm(name, provider, readable=True):
        props = {"name": name}  # an unencrypted VM's config.keyId is unset: the bulk read leaves it out
        if readable:  # an inaccessible VM (its storage is down) has no configuration at all
            props["config.template"] = False
        if provider:
            props["config.keyId"] = vim.encryption.CryptoKeyId(
                keyId="k", providerId=vim.encryption.KeyProviderId(id=provider))
        return None, props

    reads = []
    monkeypatch.setattr(inventory, "vm_properties", lambda conn, paths, root=None: (reads.append(paths), [
        vm("win11", "NKP"), vm("plain", None), vm("other", "KMS"), vm("win11b", "NKP"),
        vm("on-a-lost-datastore", None, readable=False)])[1])
    assert kp.vm_keys(SimpleNamespace()) == ({"NKP": ["win11", "win11b"], "KMS": ["other"]}, ["on-a-lost-datastore"])
    assert reads == [["name", "config.template", "config.keyId"]]  # one bulk read, never VM by VM


def test_key_provider_users_that_cannot_be_read_are_an_error_never_none(monkeypatch):
    """`keyprovider remove` refuses while VMs use the provider: an unreadable inventory must not read as "none"."""
    from vsphere_vm_deployment import inventory

    def fail(conn, paths, root=None):
        raise DeploymentError("Could not read the VMs: session expired")

    monkeypatch.setattr(inventory, "vm_properties", fail)
    with pytest.raises(DeploymentError, match="Could not read the VMs"):
        kp.vm_keys(SimpleNamespace())
    monkeypatch.setattr(inventory, "collect", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("session expired")))
    with pytest.raises(DeploymentError, match="Could not read the VMs: session expired"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def _win11_deployment(monkeypatch, provs, answers, rest=True, interactive=True, host=None, dc=None):
    """A Deployment stand-in for `_key_provider_for_windows_11`, with the user's answers scripted (see at_a_terminal)."""
    from vsphere_vm_deployment import crypto
    from vsphere_vm_deployment import deploy as d
    from vsphere_vm_deployment.ui import Prompter

    done, state = [], {"usable": False}
    monkeypatch.setattr(kp, "providers", lambda conn: provs)
    monkeypatch.setattr(kp, "show_table", lambda provs: None)
    monkeypatch.setattr(kp, "backup_flow", lambda conn, p, name, *a, **k: (done.append(("backup", name)),
                                                                          state.update(usable=True)))
    monkeypatch.setattr(kp, "add_flow", lambda conn, p, **k: (done.append(("add",)), state.update(usable=True)))
    monkeypatch.setattr(kp, "set_default", lambda conn, name: done.append(("default", name)))
    monkeypatch.setattr(crypto, "key_provider", lambda conn, host=None: crypto.KeyProvider(
        "yes" if state["usable"] else "no", "default key provider 'X'" if state["usable"] else "not usable"))
    at_a_terminal(monkeypatch, *answers)
    conn = SimpleNamespace(is_vcenter=True, rest_credentials=("u", "p") if rest else None,
                           profile=SimpleNamespace(name="vCenter"))
    fake = SimpleNamespace(conn=conn, p=Prompter(interactive=interactive))
    plan = SimpleNamespace(key_provider=crypto.KeyProvider("no", "not usable"), host=host, cluster=None, dc=dc,
                           guest_id="windows11_64Guest")
    return (lambda: d.Deployment._key_provider_for_windows_11(fake, plan)), done, plan


def test_windows_11_offers_to_back_up_the_existing_native_key_provider(monkeypatch):
    provs = [kp.Provider("NKP-01", False, True)]
    run, done, plan = _win11_deployment(monkeypatch, provs, ["Back up NKP-01 now"])
    run()
    assert done == [("backup", "NKP-01")] and plan.key_provider.available


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_windows_11_makes_a_key_provider_the_default_only_after_a_yes(monkeypatch, capsys, answer):
    """A question of its own, also after a backup when there is no default yet. Why one is needed stands above the menu."""
    from vsphere_vm_deployment.errors import PreflightError, UserAborted

    run, done, _ = _win11_deployment(monkeypatch, [kp.Provider("NKP-01", False, False)], [
        "Back up NKP-01 now", ("Make NKP-01 vCenter's default key provider? (needed for new virtual TPMs)", answer)])
    with pytest.raises(UserAborted, match="Cancelled by user") if answer is CTRL_C else contextlib.nullcontext():
        run()
    assert done == [("backup", "NKP-01"), ("default", "NKP-01")][:2 if answer == "yes" else 1]
    assert "only give it one with a usable key provider: not usable." in shown_before("What would you like to do?", capsys.readouterr().err)
    run, done, _ = _win11_deployment(monkeypatch, [kp.Provider("NKP-01", True, False)], [
        "Make NKP-01 vCenter's default", ("Make NKP-01 vCenter's default key provider?", answer)])
    with pytest.raises(PreflightError if answer == "yes" else UserAborted):  # the stand-in for the change leaves it unusable
        run()
    assert done == ([("default", "NKP-01")] if answer == "yes" else [])


def test_windows_11_offers_to_add_one_and_cancel_changes_nothing(monkeypatch):
    from vsphere_vm_deployment.errors import PreflightError, UserAborted

    run, done, _ = _win11_deployment(monkeypatch, [], ["Add a Native Key Provider now"])
    run()
    assert done == [("add",)]
    run, done, _ = _win11_deployment(monkeypatch, [], ["Cancel the deployment"])
    with pytest.raises(UserAborted) as e:
        run()
    assert done == [] and "vmdeploy keyprovider add -p vCenter" in e.value.hint
    # --yes (or a federated sign-in): no offer, a stop with the command to run
    run, done, _ = _win11_deployment(monkeypatch, [kp.Provider("NKP", False, True)], [], interactive=False)
    with pytest.raises(PreflightError) as e:
        run()
    assert done == [] and "vmdeploy keyprovider backup -p vCenter --provider NKP" in e.value.hint


def test_windows_11_on_a_host_outside_a_cluster_is_told_about_the_cluster_not_offered_a_provider(monkeypatch):
    """A Native Key Provider would not help a host outside a cluster: explain it and stop; vmdeploy never creates a
    cluster or moves the host."""
    from vsphere_vm_deployment.errors import PreflightError

    h11 = SimpleNamespace(name="192.0.2.11", cluster=None, usable=True, obj=None)
    h20 = SimpleNamespace(name="192.0.2.20", cluster="Lab", usable=True, obj=None)
    dc = SimpleNamespace(hosts={h.name: h for h in (h11, h20)})
    for provs in ([], [kp.Provider("NKP", False, True)], [kp.Provider("NKP", True, False)]):
        run, done, _ = _win11_deployment(monkeypatch, provs, [], host=h11, dc=dc)
        with pytest.raises(PreflightError) as e:
            run()
        hint = " ".join(e.value.hint.split())
        assert done == [] and "192.0.2.11 is not in a cluster" in str(e.value)
        assert "KB 369538" in hint and "Choose a host that is in a cluster (192.0.2.20)" in hint
        assert "does not change your clusters" in hint
    # An External KMS (Standard Key Provider) is not refused: Broadcom's product docs do not state a cluster rule.
    run, done, _ = _win11_deployment(monkeypatch, [kp.Provider("KMS", None, False, kind="Standard (KMS)")], [
        "Make KMS vCenter's default", ("Make KMS vCenter's default key provider?", "yes")], host=h11, dc=dc)
    with pytest.raises(PreflightError, match="still has no usable"):  # the fake default changes nothing
        run()
    assert done == [("default", "KMS")]  # offered, not stopped by the cluster rule


def test_a_host_reached_directly_names_the_supported_route():
    from vsphere_vm_deployment import crypto

    assert "KB 414781" in crypto.no_vtpm_on_esxi(SimpleNamespace(managed_by=None))
    managed = crypto.no_vtpm_on_esxi(SimpleNamespace(managed_by="192.0.2.5"))
    assert "managed by vCenter 192.0.2.5" in managed and "profile for the vCenter" in managed


def test_host_tpm_state():
    from vsphere_vm_deployment.crypto import host_tpm

    def host(supported, version, att=None):
        return SimpleNamespace(capability=SimpleNamespace(tpmSupported=supported, tpmVersion=version),
                               summary=SimpleNamespace(tpmAttestation=SimpleNamespace(status=att) if att else None))

    assert host_tpm(host(True, "2.0", "accepted")) == (True, "TPM 2.0, attestation accepted")
    assert host_tpm(host(False, None)) == (False, "no TPM 2.0")
    assert host_tpm(host(True, "1.2")) == (False, "no TPM 2.0 (TPM 1.2)")
    assert host_tpm(SimpleNamespace(capability=None)) == (None, "unknown")


def test_tpm_required_key_provider_blocks_a_host_without_a_tpm(monkeypatch):
    from vsphere_vm_deployment import crypto
    from vsphere_vm_deployment import deploy as d

    tpm = {"h10": (False, "no TPM 2.0"), "h12": (True, "TPM 2.0"), "h13": (False, "no TPM 2.0")}
    monkeypatch.setattr(crypto, "host_tpm", lambda obj: tpm[obj])
    hosts = {n: SimpleNamespace(name=n, obj=n, usable=True) for n in tpm}
    kpv = crypto.KeyProvider("yes", "default key provider 'NKP'", "NKP", True)

    def run(host=None, cluster=None):
        plan = SimpleNamespace(host=hosts.get(host), cluster=cluster, blockers=[], warnings=[],
                               dc=SimpleNamespace(hosts=hosts))
        notes = []
        d.Deployment._check_host_tpm(SimpleNamespace(plan=plan, view=SimpleNamespace(
            note=lambda *a, **k: notes.append(a[1]))), kpv)
        return plan, notes

    plan, _ = run("h10")
    assert plan.blockers and "host h10 has none" in plan.blockers[0] and "(h12)" in plan.blockers[0]
    plan, notes = run("h12")
    assert not plan.blockers and not plan.warnings and "h12: TPM 2.0" in notes[0]
    plan, _ = run(cluster=SimpleNamespace(hosts=["h10", "h12"]))  # DRS: may land without a TPM
    assert not plan.blockers and "DRS may place the VM" in plan.warnings[0]
    plan, _ = run(cluster=SimpleNamespace(hosts=["h10", "h13"]))
    assert "no host in the cluster has one" in plan.blockers[0]


def test_fault_message_prefers_vcenters_explanation_over_a_summary_placeholder():
    from vsphere_vm_deployment.tasks import fault_message

    real = ("Key provider NKP-01 is not compatible with the host 192.0.2.11. Reason: The host does not "
            "support Native Key Provider because it is not in a cluster.")
    err = SimpleNamespace(msg="RuntimeFault.summary", faultMessage=[SimpleNamespace(message=real)])
    assert fault_message(err) == real
    assert fault_message(SimpleNamespace(msg="Disk full", faultMessage=[])) == "Disk full"


class _VcenterConnection:
    is_vcenter = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _keyprovider_cli(monkeypatch, provs, keys):
    """`vmdeploy keyprovider ...` with the connection and vCenter's answers replaced (at_a_terminal answers questions);
    returns the run and what was deleted."""
    from typer.testing import CliRunner

    from vsphere_vm_deployment import cli
    from vsphere_vm_deployment.ui import Prompter

    deleted = []
    monkeypatch.setattr(cli, "_connect", lambda profile, yes, *a: (_VcenterConnection(), Prompter(interactive=not yes)))
    monkeypatch.setattr(kp, "require_manageable", lambda conn: None)
    monkeypatch.setattr(kp, "providers", lambda conn: provs)
    monkeypatch.setattr(kp, "show_table", lambda provs: None)
    monkeypatch.setattr(kp, "host_tpms", lambda conn: [])
    monkeypatch.setattr(kp, "vm_keys", keys)
    monkeypatch.setattr(kp, "find_use", lambda conn, name: keys(conn))
    monkeypatch.setattr(kp, "delete", lambda *a: deleted.append(a))
    monkeypatch.setattr(kp, "RestSession", lambda *a: contextlib.nullcontext("sid"))
    monkeypatch.setattr(_VcenterConnection, "rest_credentials", ("u", "p"), raising=False)
    monkeypatch.setattr(_VcenterConnection, "decision", DECISION, raising=False)
    monkeypatch.setenv("COLUMNS", "300")
    return (lambda *args: CliRunner().invoke(cli.app, ["keyprovider", *args])), deleted


def test_a_key_provider_is_not_removed_while_some_vms_cannot_be_checked(monkeypatch):
    """Code review: an encrypted VM whose storage is down has no readable configuration; it counted as "not using
    the key provider", which was then removed, leaving the VM unable to get its keys once its storage is back."""
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)],
                                    lambda conn: kp.Use(unread=["vmdeploy-test-on-a-lost-datastore"]))
    r = run("remove", "--provider", "NKP", "--yes")
    out = " ".join(r.output.split())
    assert r.exit_code != 0 and deleted == []
    assert "1 VM(s) could not be checked: vmdeploy-test-on-a-lost-datastore. Nothing was removed." in out


def test_keyprovider_list_still_shows_the_providers_when_the_vms_cannot_be_read(monkeypatch):
    def fail(conn):
        raise DeploymentError("Could not read the VMs: session expired")

    run, _deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", False, True)], fail)
    r = run("list", "--yes")
    out = " ".join(r.output.split())
    assert r.exit_code == 0, r.output
    assert "Could not read the VMs: session expired Which VMs use each key provider is not shown." in out
    assert "Back up a Native Key Provider" in out  # the rest of the advice is still given


# ------------------------------------------------------------------------------ the password of a backup file
@pytest.fixture
def vcenter(monkeypatch, tmp_path):
    """`vmdeploy keyprovider add/backup` against an in-memory vCenter: `exports` is what each export asked for,
    `added` the key providers created."""
    from vsphere_vm_deployment import cli
    from vsphere_vm_deployment.ui import Prompter

    fake, state = FakeVcenter(), SimpleNamespace(exports=[], added=[], out=tmp_path / "nkp.p12", interactive=False)

    def request(decision, method, path, **kw):
        if path == kp.EXPORT_PATH:
            state.exports.append(json.loads(kw["body"]))
        if path == kp.PROVIDERS_PATH:
            state.added.append(json.loads(kw["body"])["provider"])
            return 204, b""
        return fake(decision, method, path, **kw)

    conn = _VcenterConnection()
    conn.decision, conn.rest_credentials = DECISION, ("administrator@vsphere.local", "pw")
    monkeypatch.setattr(cli, "_connect", lambda *a: (conn, Prompter(interactive=state.interactive)))
    monkeypatch.setattr(kp, "_request", request)
    monkeypatch.setattr(kp, "require_manageable", lambda conn: None)
    monkeypatch.setattr(kp, "providers", lambda conn: [kp.Provider("NKP", False, True)])
    monkeypatch.setattr(kp, "native_providers", kp.providers)
    monkeypatch.setattr(kp, "host_tpms", lambda conn: [])
    monkeypatch.setattr(kp, "set_default", lambda conn, name: None)
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.delenv("VMDEPLOY_BACKUP_PASSWORD", raising=False)
    return state


def _keyprovider(vcenter, command, *args):
    from typer.testing import CliRunner

    from vsphere_vm_deployment.cli import app

    which = ["--name", "NKP-2"] if command == "add" else ["--provider", "NKP"]
    r = CliRunner().invoke(app, ["keyprovider", command, *which, "--out", str(vcenter.out), "--yes", *args])
    return r, " ".join(r.output.split())


@pytest.mark.parametrize("command", ["backup", "add"])
@pytest.mark.parametrize("value", ["", "   "])
def test_an_empty_backup_password_exports_nothing(vcenter, monkeypatch, command, value):
    """An empty VMDEPLOY_BACKUP_PASSWORD (e.g. a CI secret that is not set) counted as given: the keys were exported
    without protection, and nothing said so. `add` stops before it creates a key provider it could not back up."""
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", value)
    r, out = _keyprovider(vcenter, command)
    assert vcenter.exports == [] and vcenter.added == [] and not vcenter.out.exists()
    assert r.exit_code == 2 and "VMDEPLOY_BACKUP_PASSWORD is set but empty" in out and "--no-password" in out


@pytest.mark.parametrize("command", ["backup", "add"])
def test_a_missing_backup_password_changes_nothing_with_yes(vcenter, command):
    r, out = _keyprovider(vcenter, command)
    assert r.exit_code != 0 and "VMDEPLOY_BACKUP_PASSWORD" in out
    assert vcenter.exports == [] and vcenter.added == [] and not vcenter.out.exists()


def test_a_protected_backup_says_so_and_never_shows_the_password(vcenter, monkeypatch):
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 0 and vcenter.exports == [{"provider": "NKP", "password": "synthetic-backup-pw"}]
    # what was asked for, never that the file is protected: nobody looked
    assert "vCenter was asked to protect it with your password; not checked" in out and "password-protected" not in out
    assert "Try a restore with it" in out
    assert "Keep this file and its password" in out and "synthetic-backup-pw" not in out
    assert vcenter.out.read_bytes() == b"PKCS12-BYTES"


@pytest.mark.parametrize("command", ["backup", "add"])
def test_a_backup_without_a_password_is_only_made_when_asked_for_and_says_so(vcenter, monkeypatch, command):
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "")  # --no-password is explicit: the variable is not looked at
    r, out = _keyprovider(vcenter, command, "--no-password")
    assert r.exit_code == 0 and [e.get("password") for e in vcenter.exports] == [None]
    assert "NOT password-protected" in out and "whoever can read the file can restore the key provider" in out
    assert "and its password" not in out
    if command == "add":
        assert vcenter.added == ["NKP-2"] and "WITHOUT a password" in out


def test_an_empty_password_is_asked_for_again(vcenter, monkeypatch):
    vcenter.interactive = True
    first, again = "Password for the backup file:", "Repeat it:"
    at_a_terminal(monkeypatch, (first, "  "), (first, "synthetic-1"), (again, "typo"), (first, "synthetic-2"), (again, "synthetic-2"))
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 0, r.output
    assert vcenter.exports == [{"provider": "NKP", "password": "synthetic-2"}]
    assert "An empty password would not protect the file" in out and "do not match" in out


def test_at_a_terminal_the_backup_is_of_the_key_provider_and_in_the_file_that_the_person_names(vcenter, monkeypatch, tmp_path):
    """No yes or no comes after these questions, and vCenter uses a key provider once it has been backed up."""
    from typer.testing import CliRunner

    from vsphere_vm_deployment.cli import app

    monkeypatch.setattr(kp, "native_providers", lambda conn: [kp.Provider("NKP", False, False), kp.Provider("NKP-2", False, False)])
    monkeypatch.chdir(tmp_path)  # the suggested file is in the current folder
    vcenter.interactive, target = True, tmp_path / "safe" / "keys.p12"
    at_a_terminal(monkeypatch, ("Key provider to back up:", "NKP-2"), ("Save the backup file to:", str(target)),
                  ("Password for the backup file:", "synthetic-1"), ("Repeat it:", "synthetic-1"))
    r = CliRunner().invoke(app, ["keyprovider", "backup"])
    assert r.exit_code == 0 and vcenter.exports == [{"provider": "NKP-2", "password": "synthetic-1"}], r.output
    assert target.read_bytes() == b"PKCS12-BYTES" and list(tmp_path.rglob("*.p12")) == [target]


def test_an_empty_password_never_reaches_vcenter(monkeypatch):
    fake = FakeVcenter()
    monkeypatch.setattr(kp, "_request", fake)
    with pytest.raises(DeploymentError, match="empty"):
        kp.export(DECISION, "session-123", "NKP", "")
    assert fake.calls == []


@pytest.mark.parametrize(("args", "said"), [((), "asked to protect it with your password; not checked"),
                                            (("--no-password",), "NOT password-protected")])
def test_a_backup_saved_elsewhere_says_whether_it_is_protected(vcenter, monkeypatch, args, said):
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")

    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    monkeypatch.setattr(kp, "_rescue_backup", lambda data, name: "/rescued/NKP.p12")
    r, out = _keyprovider(vcenter, "backup", *args)
    assert r.exit_code != 0 and "/rescued/NKP.p12" in out and said in out
    assert ("It has no password" in out) == bool(args)


# ------------------------------------------------------------------------------ a backup that was asked for but did not arrive
def _break(monkeypatch, vcenter, *, at, answer):
    """From now on vCenter's answer to that request (the export, or the download of the file) is this one; "no connection":
    the request is not sent."""
    inner = kp._request

    def request(decision, method, path, **kw):
        got = inner(decision, method, path, **kw)
        if (path == kp.EXPORT_PATH) if at == "export" else path.startswith("/cryptomanager"):
            if answer == "no connection":
                raise kp.NotSent("The request failed: no route to host")
            if isinstance(answer, BaseException):
                raise answer
            return answer
        return got

    monkeypatch.setattr(kp, "_request", request)
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")


BROKEN = {
    "not JSON": ("export", (200, b"<html>")), "no location": ("export", (200, b"{}")), "a list": ("export", (200, b"[]")),
    "a location that is text": ("export", (200, b'{"location": "x"}')),
    "an address that is none": ("export", (200, b'{"location": {"url": "https://["}}')),
    "an address without a path": ("export", (200, b'{"location": {"url": "https://vc"}}')),
    "a token that is none": ("export", (200, b'{"location": {"url": "https://vc/x", "download_token": {"token": 5}}}')),
    "download HTTP 500": ("download", (500, b"")), "download refused": ("download", (403, b"")),
    "download empty": ("download", (200, b"")), "download cut off": ("download", DeploymentError("The request failed: reset")),
    "download not possible": ("download", "no connection"),
}


@pytest.mark.parametrize("command", ["backup", "add"])
@pytest.mark.parametrize("at, answer", BROKEN.values(), ids=BROKEN.keys())
def test_a_backup_that_vcenter_made_but_that_did_not_arrive_is_never_not_exported(vcenter, monkeypatch, command, at, answer):
    """vCenter counts the export as the backup, so it may use the key provider from then on, and nobody has the file. It ended
    as "HTTP 500" or an unexpected error, without a word about that."""
    _break(monkeypatch, vcenter, at=at, answer=answer)
    r, out = _keyprovider(vcenter, command)
    name = "NKP-2" if command == "add" else "NKP"
    assert r.exit_code == 1 and len(vcenter.exports) == 1 and not vcenter.out.exists(), r.output
    assert f"NO backup file of {name} was saved" in out and "vCenter had already made the backup" in out
    assert f"Run `vmdeploy keyprovider backup --provider {name}` again" in out and "Unexpected error" not in out
    assert "synthetic-backup-pw" not in out and "tok-456" not in out


@pytest.mark.parametrize(("answer", "said"), [((500, b""), True), (DeploymentError("The request failed: timed out"), True),
                                              ((403, b""), False), ((404, b""), False), ("no connection", False)])
def test_what_is_said_after_an_export_request_that_failed(vcenter, monkeypatch, answer, said):
    """Refused, or never sent: nothing was exported. Without an answer, or after an error in vCenter: that is not known."""
    _break(monkeypatch, vcenter, at="export", answer=answer)
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 1 and not vcenter.out.exists()
    assert ("vCenter may have made the backup all the same" in out) == said == ("NO backup file" in out)
    assert "had already made" not in out


@pytest.mark.parametrize(("listed", "said"), [(True, "It lists the key provider as backed up now, which says nothing about"),
                                              (False, "It does not list the key provider as backed up now"),
                                              (None, "is not known"), (DeploymentError("session expired"), "is not known")])
def test_what_vcenter_lists_after_a_lost_backup_is_looked_up_not_assumed(vcenter, monkeypatch, listed, said):
    _break(monkeypatch, vcenter, at="download", answer=(500, b""))

    def natives(conn):
        if isinstance(listed, Exception) and vcenter.exports:
            raise listed
        return [kp.Provider("NKP", listed if vcenter.exports else False, True)]

    monkeypatch.setattr(kp, "native_providers", natives)
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 1 and said in out and "Downloading the backup failed: HTTP 500" in out


@pytest.mark.parametrize("at", ["export", "download"])
def test_ctrl_c_during_a_backup_says_what_vcenter_may_have_done(vcenter, monkeypatch, at):
    _break(monkeypatch, vcenter, at=at, answer=KeyboardInterrupt())
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 130 and not vcenter.out.exists() and "it was cancelled" in out
    assert ("had already made" if at == "download" else "may have made") in out
    assert "keyprovider backup --provider NKP` again" in out


def test_after_a_lost_backup_the_next_one_saves_the_file(vcenter, monkeypatch):
    with monkeypatch.context() as m:
        _break(m, vcenter, at="download", answer=(500, b""))
        assert _keyprovider(vcenter, "backup")[0].exit_code == 1
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 0 and vcenter.out.read_bytes() == b"PKCS12-BYTES" and len(vcenter.exports) == 2


def test_a_request_that_did_not_connect_was_not_sent():
    def connect(timeout, action):
        raise OSError("no route to host")

    with pytest.raises(kp.NotSent, match="no route to host"):
        kp._request(SimpleNamespace(host="192.0.2.5", connect=connect), "POST", kp.EXPORT_PATH)
    closed = []
    conn = SimpleNamespace(request=lambda *a, **k: None, close=lambda: closed.append(1),
                           getresponse=lambda: (_ for _ in ()).throw(OSError("reset")))
    with pytest.raises(DeploymentError, match="reset") as e:
        kp._request(SimpleNamespace(host="192.0.2.5", connect=lambda *a: conn), "POST", kp.EXPORT_PATH)
    assert not isinstance(e.value, kp.NotSent) and closed == [1]


@pytest.mark.parametrize("sent", [b"<html>", b"null", b"{}", b'""'])
def test_an_api_sign_in_without_a_session_id_stops_before_the_export(vcenter, monkeypatch, sent):
    inner = kp._request
    monkeypatch.setattr(kp, "_request", lambda d, method, path, **kw: (201, sent) if (path, method) == (
        kp.SESSION_PATH, "POST") else inner(d, method, path, **kw))
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")
    r, out = _keyprovider(vcenter, "backup")
    assert r.exit_code == 1 and vcenter.exports == [] and "the API sign-in" in out and "NO backup file" not in out


# ------------------------------------------------------------------------------ removing one while someone makes a VM
@pytest.mark.parametrize("then", [kp.Use(vms=["made-meanwhile"]), kp.Use(unread=["unreadable-meanwhile"]),
                                  kp.Use(unseen="rights were taken away meanwhile"), kp.Use(others=["host meanwhile"])])
def test_a_key_provider_is_checked_again_right_before_it_is_removed(monkeypatch, then):
    """The question may be open for long; a VM made in that time would be left without its keys."""
    answers = iter([kp.Use(), then])
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)], lambda conn: next(answers))
    r = run("remove", "--provider", "NKP", "--yes", "--accept-other-use")  # accepted was what the plan showed
    out = " ".join(r.output.split())
    assert r.exit_code == 2 and deleted == [] and "meanwhile" in out and "Nothing was removed" in out
    monkeypatch.setattr(kp, "find_use", lambda conn, name: kp.Use())
    assert run("remove", "--provider", "NKP", "--yes").exit_code == 0 and len(deleted) == 1


OTHER = [kp.Use(others=["ESXi host esx1 has its host key from it"]), kp.Use(doubts=["cluster C1 uses vSAN"])]


@pytest.mark.parametrize("use", OTHER, ids=["a host uses it", "vSAN may use it"])
def test_use_beside_vms_has_to_be_accepted(monkeypatch, use):
    """vCenter removes a key provider in use without a word, so what is seen or not known is not left to it."""
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)], lambda conn: use)
    r = run("remove", "--provider", "NKP", "--yes")
    out = " ".join(r.output.split())
    assert r.exit_code == 2 and deleted == [] and use.beside_vms[0] in out and "--accept-other-use" in out
    r = run("remove", "--provider", "NKP", "--yes", "--accept-other-use")
    assert r.exit_code == 0 and len(deleted) == 1, r.output
    for used in (kp.Use(vms=["win11"]), kp.Use(unread=["lost"]), kp.Use(unseen="it may not see every VM")):
        monkeypatch.setattr(kp, "find_use", lambda conn, name, used=used: used)
        assert run("remove", "--provider", "NKP", "--yes", "--accept-other-use").exit_code == 2  # never for a VM
    assert len(deleted) == 1


@pytest.mark.parametrize("answers, code", [(["no"], 130), ([CTRL_C], 130), (["yes", "wrong"], 130), (["yes", CTRL_C], 130),
                                           (["yes", "NKP"], 0)])
def test_at_a_terminal_other_use_is_a_question_of_its_own(monkeypatch, answers, code):
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)], lambda conn: OTHER[0])
    asked = at_a_terminal(monkeypatch, *answers)
    r = run("remove", "--provider", "NKP")
    assert r.exit_code == code and len(deleted) == (code == 0), r.output
    assert asked == ["Remove it all the same? (See the warnings above.) (yes/no, suggested: no)",
                     "Type the name (NKP) to confirm:"][:len(answers)]
    plan = shown_before(asked[0], r.output)
    assert "Remove key provider NKP. No VM that this account sees" in plan
    assert "In use: ESXi host esx1 has its host key from it." in plan


def test_the_plan_says_what_the_checks_cannot_see(monkeypatch):
    run, _deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", False, True)], lambda conn: kp.Use())
    out = " ".join(run("remove", "--provider", "NKP", "--yes").output.split())
    for text in ("vCenter removes a key provider even while something needs its keys", "unregistered, in backups, replicas",
                 "objects this account is denied", "vCenter lists no backup of it", "It is vCenter's default key provider"):
        assert text in out


@pytest.mark.parametrize("listed, error, code", [(False, DeploymentError("The request failed: reset"), 0),
                                                 (True, DeploymentError("The request failed: reset"), 1),
                                                 (False, kp.NotSent("no route to host"), 1)])
def test_a_removal_whose_answer_was_lost_is_looked_up(monkeypatch, listed, error, code):
    provs = [kp.Provider("NKP", True, False), kp.Provider("NKP-2", True, True)]
    run, _deleted = _keyprovider_cli(monkeypatch, provs, lambda conn: kp.Use())

    def delete(*a):
        if not listed:
            monkeypatch.setattr(kp, "providers", lambda conn: provs[1:])
        raise error

    monkeypatch.setattr(kp, "delete", delete)
    r = run("remove", "--provider", "NKP", "--yes")
    assert r.exit_code == code and ("Removed the key provider NKP" in r.output) == (code == 0), r.output


@pytest.mark.parametrize("after, code, said", [
    (kp.Use(vms=["last-moment"]), 1, "NKP was removed, but 1 VM(s) have a key from it by now: last-moment"),
    (kp.Use(unread=["half-made"]), 0, "Could not be checked after the removal: half-made"),
    (kp.Use(unseen="hosts have VMs"), 0, "at the last moment is not known: hosts have VMs."),
    (DeploymentError("session expired"), 0, "could not be checked: session expired")])
def test_a_vm_made_at_the_last_moment_is_found_after_the_removal(monkeypatch, after, code, said):
    """Between the last check and the removal there is a moment nothing covers, and vCenter does not refuse."""
    answers = iter([kp.Use(), kp.Use(), after])

    def use(conn):
        if isinstance(now := next(answers), Exception):
            raise now
        return now

    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)], use)
    r = run("remove", "--provider", "NKP", "--yes")
    out = " ".join(r.output.split())
    assert r.exit_code == code and len(deleted) == 1 and said in out
    assert ("Restore it from its backup file right away" in out) == bool(code)


# ------------------------------------------------------------------------------ who uses a key provider
def _key(provider):
    from pyVmomi import vim

    return vim.encryption.CryptoKeyId(keyId="k", providerId=vim.encryption.KeyProviderId(id=provider) if provider else None)


def _disk(key=None, parent=None):
    return SimpleNamespace(backing=SimpleNamespace(keyId=key, parent=parent and parent.backing))


NIC = SimpleNamespace()  # every VM has some device


@pytest.fixture
def lab(monkeypatch):
    """An inventory of plain rows: VMs, hosts, clusters and snapshots, as the bulk reads give them."""
    from pyVmomi import vim

    from vsphere_vm_deployment import inventory, privileges

    s = SimpleNamespace(vms=[], hosts=[], clusters=[], homes=[], snapshots={}, refused=[], withheld=[], kept_back=[], sees=True, provs=[kp.Provider("NKP", True, True)])

    def vm(name, key=None, devices=(NIC,), snapshots=(), **missing):
        moid = f"vm-{len(s.vms)}"
        props = {"name": name, "config.template": False, "config.keyId": key, "config.hardware.device": list(devices)}
        if snapshots:
            nodes = []
            for n, snap in enumerate(snapshots):
                s.snapshots[f"{moid}-s{n}"] = snap
                nodes.append(SimpleNamespace(snapshot=SimpleNamespace(_moId=f"{moid}-s{n}"), childSnapshotList=nodes[-1:]))
            props["snapshot"] = SimpleNamespace(rootSnapshotList=nodes[-1:])
        s.vms.append((SimpleNamespace(_moId=moid), {k: v for k, v in props.items() if v is not None and k not in missing}))
        return s.vms[-1]

    def collect(conn, kind, paths, *, strict=False, refused=None, **k):
        assert strict  # a failed read must never look like "none"
        rows = {vim.VirtualMachine: s.vms, vim.HostSystem: s.hosts, vim.ClusterComputeResource: s.clusters,
                vim.ComputeResource: s.homes}[kind]
        if isinstance(rows, Exception):
            raise rows
        if refused is not None:
            refused += s.withheld if kind is vim.HostSystem else s.refused
        return rows

    def properties_of(conn, kind, objs, paths, *, refused):
        if isinstance(s.snapshots, Exception):
            raise s.snapshots
        refused += s.kept_back
        return {o._moId: s.snapshots[o._moId] for o in objs}

    def host(name, vms=(), key=None, **missing):
        props = {"name": name, "runtime.cryptoKeyId": key, "vm": list(vms)}
        s.hosts.append((SimpleNamespace(_moId=f"host-{name}"), {k: v for k, v in props.items()
                                                                if v is not None and k not in missing}))
        return s.hosts[-1]

    s.vm, s.host = vm, host
    monkeypatch.setattr(inventory, "collect", collect)
    monkeypatch.setattr(inventory, "properties_of", properties_of)
    monkeypatch.setattr(privileges, "reads_whole_inventory", lambda conn: s.sees)
    monkeypatch.setattr(kp, "providers", lambda conn: s.provs)
    return s


NO_VSAN = SimpleNamespace(vsanConfigInfo=SimpleNamespace(enabled=False))


def _snap(key=None, devices=(NIC,)):
    return {"config.keyId": key, "config.hardware.device": list(devices)}


def test_every_place_where_a_vm_shows_the_key_provider_counts(lab):
    """Only the key of the VM's own files was looked at. A disk may have its key elsewhere, a snapshot may still need one."""
    lab.vm("home", _key("NKP"))
    lab.vm("disk", _key("KMS"), [NIC, _disk(_key("NKP"))])
    lab.vm("below-a-snapshot", _key("KMS"), [_disk(_key("KMS"), parent=_disk(_key("KMS"), parent=_disk(_key("NKP"))))])
    lab.vm("snapshot", None, snapshots=[_snap(), _snap(_key("NKP"))])
    lab.vm("snapshot-disk", None, snapshots=[_snap(None, [_disk(_key("NKP"))]), _snap()])
    lab.vm("other", _key("KMS"), [_disk(_key("KMS"))])
    lab.vm("plain")
    use = kp.find_use(SimpleNamespace(), "NKP")
    assert use.vms == ["below-a-snapshot", "disk", "home", "snapshot (in a snapshot)", "snapshot-disk (in a snapshot)"]
    assert use.unread == use.beside_vms == [] and use.unseen == ""
    with pytest.raises(ConfigError, match="5 VM.s. use keys from 'NKP'"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def test_what_cannot_be_read_is_never_not_in_use(lab):
    lab.vm("no-configuration", **{"config.template": 1, "config.hardware.device": 1})
    lab.vm("key-of-nobody", _key(None))
    lab.vm("no-devices", devices=())
    withheld = lab.vm("withheld")
    lab.refused.append((withheld[0], "snapshot"))
    lab.vm("snapshot", snapshots=[_snap(devices=())])
    lab.vm("plain")
    use = kp.find_use(SimpleNamespace(), "NKP")
    assert use.vms == [] and use.unread == ["key-of-nobody", "no-configuration", "no-devices", "snapshot (its snapshots)", "withheld"]
    lab.vms[:], lab.refused[:] = [lab.vms[-1]], []
    lab.vm("snapshot", snapshots=[_snap()])
    assert kp.find_use(SimpleNamespace(), "NKP").unread == []
    lab.snapshots = RuntimeError("timed out")
    with pytest.raises(ConfigError, match=r"1 VM\(s\) could not be checked: snapshot \(its snapshots\)"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


@pytest.mark.parametrize("sees, said", [(False, "may not see every VM"), (None, "could not be checked")])
def test_an_account_that_may_not_see_every_vm_removes_nothing(lab, sees, said):
    lab.vm("plain")
    lab.sees = sees
    with pytest.raises(ConfigError, match=f"is not known: .*{said}.*Nothing was removed"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def test_a_vm_that_only_its_host_lists_may_use_the_key_provider(lab):
    """Accepting that a host or a cluster uses it must not cover a VM the account was not shown."""
    seen, _props = lab.vm("plain")
    hidden = [SimpleNamespace(_moId="vm-hidden")]
    lab.host("esx1", [seen, *hidden])
    lab.host("esx2", [seen])
    use = kp.find_use(SimpleNamespace(), "NKP")
    assert use.unseen.endswith("just made: 1 on esx1") and use.beside_vms == []
    with pytest.raises(ConfigError, match="is not known: ESXi hosts have VMs .*Nothing was removed"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")
    lab.hosts = RuntimeError("no permission")
    with pytest.raises(ConfigError, match="is not known: the hosts and clusters.* could not be read.*Nothing was removed"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def test_a_host_whose_vms_were_left_out_may_have_some(lab):
    """A property the server withholds is left out of its answer. That was read as a host without VMs, so the only trace of a
    VM this account is not shown was lost, and the key provider it needs could be removed."""
    seen, _props = lab.vm("plain")
    lab.host("esx1", [seen])
    lab.host("empty")  # says that it has none
    assert kp.refuse_if_used(SimpleNamespace(), "NKP").unseen == ""
    withheld, _props = lab.host("esx2", vm=1)
    with pytest.raises(ConfigError, match="is not known: which VMs these ESXi hosts have could not be read: esx2. Nothing was"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")
    lab.withheld.append((withheld, "vm"))
    lab.host("esx3", [seen, SimpleNamespace(_moId="vm-hidden")])
    use = kp.find_use(SimpleNamespace(), "NKP")  # one gap does not hide another
    assert "just made: 1 on esx3; which VMs" in use.unseen and use.beside_vms == []


def test_a_cluster_whose_hosts_were_left_out_may_have_some(lab):
    """The same with a cluster: without its list, a host that is not shown, with VMs that are not shown, left no trace."""
    esx1, _props = lab.host("esx1")
    cluster = {"name": "C1", "host": [esx1], "configurationEx": NO_VSAN}
    lab.clusters = [(None, cluster), (None, {"name": "empty", "host": [], "configurationEx": NO_VSAN})]
    assert kp.refuse_if_used(SimpleNamespace(), "NKP").unseen == ""
    del cluster["host"]
    with pytest.raises(ConfigError, match="is not known: which ESXi hosts belong to these clusters or standalone hosts could not be read: C1. Noth"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")
    cluster["host"], lab.homes = [esx1], [(None, {"name": "esx7.example.test"})]  # a host in no cluster has a place of its own
    with pytest.raises(ConfigError, match="could not be read: esx7.example.test. Noth"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def test_a_snapshot_whose_key_is_withheld_was_not_read(lab):
    """Its devices alone do not say that it needs no key."""
    lab.vm("plain", snapshots=[_snap()])
    assert kp.refuse_if_used(SimpleNamespace(), "NKP").unread == []
    lab.kept_back = [(SimpleNamespace(_moId=next(iter(lab.snapshots))), "config.keyId")]
    with pytest.raises(ConfigError, match=r"could not be checked: plain \(its snapshots\)"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


@pytest.mark.parametrize("named_by", ["a VM", "a cluster", "a single host's own place"])
def test_a_host_that_is_not_shown_may_have_vms(lab, named_by):
    esx1, _props = lab.host("esx1")
    hidden = SimpleNamespace(_moId="host-hidden")
    _vm, props = lab.vm("plain")
    props["runtime.host"] = esx1
    lab.clusters = [(None, {"name": "C1", "host": [esx1], "configurationEx": NO_VSAN})]
    assert kp.refuse_if_used(SimpleNamespace(), "NKP").unseen == ""
    if named_by == "a VM":
        props["runtime.host"] = hidden
    elif named_by == "a single host's own place":
        lab.homes = [(None, {"name": "esx9", "host": [hidden]})]
    else:
        lab.clusters[0][1]["host"].append(hidden)
    with pytest.raises(ConfigError, match=r"is not known: 1 ESXi host\(s\) that the inventory names elsewhere were not shown"):
        kp.refuse_if_used(SimpleNamespace(), "NKP")


def test_unknown_vm_use_stops_the_command_whatever_is_accepted(lab, monkeypatch):
    find_use = kp.find_use
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", True, True)], None)
    monkeypatch.setattr(kp, "find_use", find_use)
    lab.vm("plain")
    lab.host("esx1", vm=1)
    r = run("remove", "--provider", "NKP", "--yes", "--accept-other-use")
    out = " ".join(r.output.split())
    assert r.exit_code == 2 and deleted == [] and "could not be read: esx1. Nothing was removed" in out
    lab.hosts[0][1]["vm"] = []
    assert run("remove", "--provider", "NKP", "--yes").exit_code == 0 and len(deleted) == 1


def test_a_host_key_that_is_not_shown_is_a_doubt(lab):
    withheld, _props = lab.host("esx1")
    lab.host("esx2", key=_key(None))
    lab.host("esx3")  # has none
    lab.withheld.append((withheld, "runtime.cryptoKeyId"))
    assert kp.find_use(SimpleNamespace(), "NKP").doubts == [
        f"which key provider ESXi host {h} has its host key from could not be read" for h in ("esx1", "esx2")]


def test_what_else_uses_a_key_provider_or_may(lab):
    vsan = SimpleNamespace(vsanConfigInfo=SimpleNamespace(enabled=True))
    seen, _props = lab.vm("plain")
    lab.host("esx1", [seen], _key("NKP"))
    lab.host("esx2", [seen], _key("KMS"))
    lab.host("esx3")
    unset = SimpleNamespace(vsanConfigInfo=SimpleNamespace(enabled=None))
    lab.clusters = [(None, {"name": "C1", "host": [], "configurationEx": vsan}), (None, {"name": "C3", "host": []}),
                    (None, {"name": "C4", "host": [], "configurationEx": unset}),
                    (None, {"name": "C5", "host": [], "configurationEx": SimpleNamespace(vsanConfigInfo=None)}),
                    (None, {"name": "C2", "host": [], "configurationEx": NO_VSAN})]
    lab.provs = [kp.Provider("NKP", True, True, default_of=["C2"]), kp.Provider("KMS", None, False, default_of=["C1"])]
    use = kp.refuse_if_used(SimpleNamespace(), "NKP")
    assert [o.split(" (")[0] for o in use.others] == ["it is the default key provider set for C2",
                                                      "ESXi host esx1 has its host key from it"]
    assert [d.split(", and")[0] for d in use.doubts] == ["cluster C1 uses vSAN",
                                                         "the configuration of cluster C3 could not be read",
                                                         "whether cluster C4 uses vSAN could not be read",
                                                         "whether cluster C5 uses vSAN could not be read"]


def test_the_defaults_of_clusters_are_read_with_the_key_providers():
    from pyVmomi import vim

    cluster = vim.ClusterComputeResource("domain-c1")
    info = SimpleNamespace(clusterId=SimpleNamespace(id="NKP"), managementType="nativeProvider", hasBackup=True,
                           useAsDefault=False, tpmRequired=False, useAsEntityDefault=[cluster, SimpleNamespace(name="C2")])
    conn = SimpleNamespace(content=SimpleNamespace(cryptoManager=SimpleNamespace(ListKmsClusters=lambda **k: [info])))
    assert kp.providers(conn)[0].default_of == ["domain-c1", "C2"]  # one that cannot be read keeps its ID


# ------------------------------------------------------------------------------ the default only after a saved backup
@pytest.fixture
def defaults(vcenter, monkeypatch):
    """What becomes vCenter's default key provider, and whether the backup file was there by then."""
    s = SimpleNamespace(now="OLD", set=[])

    def set_default(conn, name):
        s.set.append((name, vcenter.out.exists() and vcenter.out.read_bytes()))
        s.now = name

    monkeypatch.setattr(kp, "set_default", set_default)
    monkeypatch.setattr(kp, "providers", lambda conn: [kp.Provider(n, n == "OLD", n == s.now)
                                                       for n in ("OLD", *vcenter.added)])
    monkeypatch.setenv("VMDEPLOY_BACKUP_PASSWORD", "synthetic-backup-pw")
    return s


def test_a_new_key_provider_becomes_the_default_after_its_backup_is_saved(vcenter, defaults):
    """It was made the default first: with the backup then failing, new VMs got keys that nobody had a backup of."""
    r, out = _keyprovider(vcenter, "add", "--default")
    assert r.exit_code == 0 and defaults.set == [("NKP-2", b"PKCS12-BYTES")], r.output
    assert out.index("Saved the backup of NKP-2") < out.index("NKP-2 is now the default key provider")
    assert out.index("Back it up to a file") < out.index("Then make it vCenter's default")


@pytest.mark.parametrize("before", ["OLD", None])
@pytest.mark.parametrize("at, answer", [*BROKEN.values(), ("export", (403, b"")), ("export", "no connection"),
                                        ("export", (500, b"")), ("download", KeyboardInterrupt()), ("export", KeyboardInterrupt())])
def test_after_a_failed_backup_the_default_and_the_new_key_provider_stay(vcenter, defaults, monkeypatch, at, answer, before):
    defaults.now = before
    _break(monkeypatch, vcenter, at=at, answer=answer)
    requests, inner = [], kp._request
    monkeypatch.setattr(kp, "_request", lambda d, method, path, **k: (requests.append((method, path)), inner(
        d, method, path, **k))[1])
    listed, provs = [], kp.providers
    monkeypatch.setattr(kp, "providers", lambda conn: (listed.append(1), provs(conn))[1])
    r, out = _keyprovider(vcenter, "add", "--default")
    cancelled = isinstance(answer, KeyboardInterrupt)
    assert r.exit_code == (130 if cancelled else 1) and defaults.set == [] and defaults.now == before
    assert vcenter.added == ["NKP-2"] and not any(m == "DELETE" and "providers" in path for m, path in requests)
    assert "The key provider NKP-2 was added and stays in vCenter" in out and "is now the default" not in out
    assert "`vmdeploy keyprovider default --provider NKP-2` makes it the default" in out
    assert ("did not change vCenter's default key provider." if cancelled else
            f"did not change vCenter's default key provider: {'it is still OLD' if before else 'there is none'}.") in out
    assert not cancelled or len(listed) == 1  # after Ctrl+C nothing more is asked of vCenter


@pytest.mark.parametrize("keys", [CTRL_C, CTRL_D])
@pytest.mark.parametrize(("command", "left_at"), [*(("backup", n) for n in range(4)), *(("add", n) for n in range(5))])
def test_a_backup_is_not_made_when_one_of_its_questions_is_left(vcenter, defaults, monkeypatch, tmp_path, command, left_at, keys):
    """Nothing is exported, and there is no file. A key provider that was added by then stays, is not the default, and that is said.
    Ctrl+D ended the command with "Unexpected error", as if it were a bug."""
    from typer.testing import CliRunner

    from vsphere_vm_deployment.cli import app

    monkeypatch.delenv("VMDEPLOY_BACKUP_PASSWORD")
    monkeypatch.setattr(kp, "native_providers", lambda conn: [kp.Provider("NKP", False, True), kp.Provider("NKP-1", False, False)])
    vcenter.interactive, defaults.now = True, None
    first = [("Key provider to back up:", "NKP-1")] if command == "backup" else [("Name of the new Native Key Provider:", "NKP-2"), ("Add it?", "yes")]
    questions = [*first, ("Save the backup file to:", str(vcenter.out)), ("Password for the backup file:", "synthetic-1"), ("Repeat it:", "synthetic-1")]
    at_a_terminal(monkeypatch, *questions[:left_at], (questions[left_at][0], keys))
    r = CliRunner().invoke(app, ["keyprovider", command])
    assert r.exit_code == 130 and vcenter.exports == [] and defaults.set == [] and list(tmp_path.rglob("*.p12")) == [], r.output
    assert "Cancelled by user." in r.output and "Unexpected error" not in r.output
    added = command == "add" and left_at > 1
    assert vcenter.added == (["NKP-2"] if added else [])
    assert ("The key provider NKP-2 was added and stays in vCenter, because its backup was not completed as asked. "
            "vmdeploy did not change vCenter's default key provider." in " ".join(r.output.split())) == added


def test_a_backup_saved_elsewhere_does_not_change_the_default(vcenter, defaults, monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    monkeypatch.setattr(kp, "_rescue_backup", lambda data, name: "/rescued/NKP-2.p12")
    r, out = _keyprovider(vcenter, "add", "--default")
    assert r.exit_code == 1 and "/rescued/NKP-2.p12" in out and defaults.set == [] and "stays in vCenter" in out


def test_a_default_that_vcenter_chose_itself_is_not_called_unchanged(vcenter, defaults, monkeypatch):
    _break(monkeypatch, vcenter, at="download", answer=(500, b""))
    defaults.now = "NKP-2"  # as soon as it is there
    r, out = _keyprovider(vcenter, "add")
    assert r.exit_code == 1 and defaults.set == [] and "but vCenter lists NKP-2 as the default now" in out


def test_without_a_backup_a_new_key_provider_is_not_the_default(vcenter, defaults, monkeypatch):
    from vsphere_vm_deployment import cli

    defaults.now = None
    r, out = _keyprovider(vcenter, "add", "--no-backup")
    assert r.exit_code == 0 and vcenter.added == ["NKP-2"] and defaults.set == [] and "not the default" in out
    monkeypatch.setattr(cli, "_connect", lambda *a: pytest.fail("signed in"))
    r, out = _keyprovider(vcenter, "add", "--no-backup", "--default")
    assert r.exit_code == 2 and "only once its backup file is saved" in out and vcenter.added == ["NKP-2"]


def test_a_default_chosen_during_the_backup_is_kept_unless_the_new_one_was_asked_for(vcenter, defaults, monkeypatch):
    defaults.now = None
    export = kp.export

    def meanwhile(*a, **k):
        defaults.now = "OLD"
        return export(*a, **k)

    monkeypatch.setattr(kp, "export", meanwhile)
    r, out = _keyprovider(vcenter, "add")
    assert r.exit_code == 0 and defaults.set == [] and "OLD was made the default key provider in the meantime" in out
    vcenter.out.unlink()
    vcenter.added.clear()
    defaults.now = None
    r, _out = _keyprovider(vcenter, "add", "--default")
    assert r.exit_code == 0 and [n for n, _ in defaults.set] == ["NKP-2"]


def test_a_default_that_cannot_be_set_says_that_the_backup_is_saved(vcenter, defaults, monkeypatch):
    monkeypatch.setattr(kp, "set_default", lambda conn, name: (_ for _ in ()).throw(RuntimeError("connection lost")))
    r, out = _keyprovider(vcenter, "add", "--default")
    assert r.exit_code == 1 and vcenter.out.exists()
    assert "its backup is saved, but it could not be made the default key provider: connection lost" in out


def test_a_backup_file_that_is_there_already_stops_before_anything_is_added(vcenter, defaults, monkeypatch, tmp_path):
    vcenter.out.write_bytes(b"earlier")
    r, out = _keyprovider(vcenter, "add")
    assert r.exit_code == 2 and vcenter.added == [] and vcenter.out.read_bytes() == b"earlier" and "nothing was added" in out
    monkeypatch.chdir(tmp_path)
    kp._default_target("NKP-2").write_bytes(b"earlier")
    from typer.testing import CliRunner

    from vsphere_vm_deployment.cli import app

    assert CliRunner().invoke(app, ["keyprovider", "add", "--name", "NKP-2", "--yes"]).exit_code == 2 and vcenter.added == []


def test_a_state_that_cannot_be_read_after_the_backup_does_not_undo_it(vcenter, defaults, monkeypatch):
    monkeypatch.setattr(kp, "native_providers", lambda conn: (_ for _ in ()).throw(DeploymentError("session expired")))
    r, _out = _keyprovider(vcenter, "add", "--default")
    assert r.exit_code == 0 and [n for n, _ in defaults.set] == ["NKP-2"]


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_a_key_provider_is_added_only_after_a_yes(vcenter, defaults, monkeypatch, answer):
    from typer.testing import CliRunner

    from vsphere_vm_deployment.cli import app

    vcenter.interactive, defaults.now = True, None
    asked = at_a_terminal(monkeypatch, answer)
    r = CliRunner().invoke(app, ["keyprovider", "add", "--name", "NKP-2", "--out", str(vcenter.out)])
    assert asked == ["Add it? (yes/no, suggested: yes)"] and r.exit_code == (0 if answer == "yes" else 130), r.output
    plan = shown_before(asked[0], r.output)
    assert all(text in plan for text in ("nothing has been changed yet", "Add Native Key Provider NKP-2 (usable on every host)",
                                         "Back it up to a file on this computer", "protected with a password",
                                         "Then make it vCenter's default key provider"))
    assert (vcenter.added, len(vcenter.exports), len(defaults.set)) == ((["NKP-2"], 1, 1) if answer == "yes" else ([], 0, 0))


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_the_default_is_changed_only_after_a_yes(monkeypatch, answer):
    """That is all: the one before stays, with the keys of the VMs that got theirs from it."""
    run, deleted = _keyprovider_cli(monkeypatch, [kp.Provider("OLD", True, True), kp.Provider("NKP", True, False)], lambda conn: kp.Use())
    asked, done = at_a_terminal(monkeypatch, answer), []
    monkeypatch.setattr(kp, "set_default", lambda conn, name: done.append(name))
    r = run("default", "--provider", "NKP")
    assert asked == ["Make NKP vCenter's default key provider? (yes/no, suggested: yes)"], r.output
    assert (r.exit_code, done, deleted) == ((0, ["NKP"], []) if answer == "yes" else (130, [], []))


def test_a_key_provider_without_a_backup_is_not_made_the_default(monkeypatch):
    run, _deleted = _keyprovider_cli(monkeypatch, [kp.Provider("NKP", False, False), kp.Provider("OK", True, False),
                                                   kp.Provider("KMS", None, False, "Standard (KMS)")], lambda conn: kp.Use())
    done = []
    monkeypatch.setattr(kp, "set_default", lambda conn, name: done.append(name))
    r = run("default", "--provider", "NKP", "--yes")
    assert r.exit_code == 2 and done == [] and "is not backed up yet" in " ".join(r.output.split())
    assert run("default", "--provider", "OK", "--yes").exit_code == run("default", "--provider", "KMS", "--yes").exit_code == 0
    assert done == ["OK", "KMS"]
