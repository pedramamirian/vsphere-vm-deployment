"""What a saved vCenter root CA counts for, how a remembered certificate is replaced, and what --trust-fingerprint demands.
The certificates are real and really validated (chain, host name), on connections in memory (faketls)."""

import io
import json
import zipfile
from types import SimpleNamespace as NS

import pytest
from faketls import Authority, Servers, answer
from terminal import AskedToTrust
from typer.testing import CliRunner

from vsphere_vm_deployment import deploy, inventory, transfer, trust
from vsphere_vm_deployment.cli import app
from vsphere_vm_deployment.errors import ConfigError, DeploymentError, TrustError, UserAborted
from vsphere_vm_deployment.trust import (
    MAX_CA_FILE,
    CertInfo,
    TrustManager,
    TrustStore,
    download_vcenter_ca,
    extract_ca_pems,
)
from vsphere_vm_deployment.ui import Prompter

VC, ESX, OTHER = "vcsa.example.test", "esx01.example.test", "other.example.test"


def info(issued):
    from cryptography.hazmat.primitives import serialization

    return CertInfo.from_der(issued[0].public_bytes(serialization.Encoding.DER))


def bundle(*authorities):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i, a in enumerate(authorities):
            zf.writestr(f"certs/lin/{i}.0", a.pem)
    return buf.getvalue()


@pytest.fixture
def lab(monkeypatch, tmp_path):
    """A vCenter and its ESXi host with certificates of the vCenter's own CA, and another server that has one too."""
    folder = tmp_path / "tls"
    folder.mkdir()
    s = Servers(monkeypatch, folder)
    s.ca = Authority()
    for host in (VC, ESX, OTHER):
        s.present(host, s.ca.issue(host))
    s.answers[VC, 443] = answer(bundle(s.ca))
    return s


@pytest.fixture
def store(lab):
    """The vCenter's root CA was saved from it, the way `trust add --vcenter-ca` does."""
    store = TrustStore()
    assert TrustManager(store=store, prompter=AskedToTrust("Trust for this session")).trust_vcenter_ca(VC) == 1
    return store


def manager(store, prompter=None, **kwargs):
    return TrustManager(store=store, prompter=prompter or Prompter(False), **kwargs)


# ------------------------------------------------------------------------------------------ what the CA counts for
def test_the_root_ca_counts_for_its_vcenter_also_after_a_renewal(lab, store):
    first = manager(store).decision(VC)
    assert first.mode == "validated" and first.describe() == f"validated, OS trust store + root CA saved from {VC}:443"
    lab.present(VC, lab.ca.issue(VC))
    renewed = manager(store).decision(VC)
    assert renewed.mode == "validated" and renewed.cert.sha256 != first.cert.sha256
    with pytest.raises(TrustError):  # the same CA, but for another name: the name still counts
        lab.present(VC, lab.ca.issue(OTHER))
        manager(store).decision(VC)


@pytest.mark.parametrize("host, port", [(OTHER, 443), (ESX, 443), (VC, 8443)])
def test_a_server_with_a_certificate_of_that_ca_is_not_trusted_for_it(lab, store, host, port):
    """It was: one saved CA vouched for every server. A host the user signs in to directly is trusted on its own, also when
    it is one of the vCenter's: nobody who knows that is there to say so."""
    lab.present(host, lab.ca.issue(host), port)
    with pytest.raises(TrustError, match="is not trusted") as e:
        manager(store).decision(host, port)
    assert f"The root CA saved from {VC}:443 counts only for that vCenter and the ESXi hosts it manages" in e.value.hint
    asked = AskedToTrust("Cancel")
    with pytest.raises(UserAborted):
        manager(store, asked).decision(host, port)
    assert "once" in asked.offered and "always" in asked.offered


def test_a_ca_saved_by_an_earlier_version_is_narrowed_to_its_vcenter(lab, store):
    """Its entries have the same form, and always named the vCenter: nothing has to be done again, and the file is not
    changed by reading it."""
    old = {"pins": {}, "cas": {f"{VC.upper()}:443": {"pems": [lab.ca.pem], "added": "2026-01-01T00:00:00+00:00"},
                               "somewhere": {"pems": [lab.ca.pem], "added": "2026-01-01T00:00:00+00:00"}}}
    store.path.write_text(json.dumps(old), encoding="utf-8")
    assert manager(store).decision(VC).mode == "validated"
    with pytest.raises(TrustError):
        manager(store).decision(OTHER)
    assert json.loads(store.path.read_text(encoding="utf-8")) == old
    shown = " ".join(CliRunner().invoke(app, ["trust", "list"], env={"COLUMNS": "240"}).output.split())
    assert "this vCenter and the ESXi hosts it manages" in shown and "it does not say which vCenter" in shown


# ------------------------------------------------------------------------------------------ upload hosts
def vouch(store, host=ESX, *, thumbprint=None, vcenter=f"{VC}:443", listed=(ESX,), prompter=None):
    return manager(store, prompter).vouch(host, 443, thumbprint, vcenter=vcenter, manages=lambda h: h in listed)


def test_an_upload_host_needs_vcenters_word_not_only_its_ca(lab, store):
    assert vouch(store).describe() == f"validated, OS trust store + root CA saved from {VC}:443"
    for not_enough in ({"listed": ()},  # vCenter does not have that host
                       {"vcenter": None},  # signed in to an ESXi host: it vouches for no other
                       {"vcenter": f"{OTHER}:443"},  # another vCenter's CA
                       {"host": OTHER}):
        with pytest.raises(TrustError, match="is not trusted"):
            vouch(store, **not_enough)


def test_vcenters_thumbprint_names_the_exact_certificate(lab, store):
    """It is checked before the CA, and a CA does not settle a difference: a certificate of the same CA, but not the one
    vCenter knows the host by, was accepted without a word."""
    lab.present(ESX, right := lab.ca.issue(ESX))
    assert vouch(store, thumbprint=CertInfo.pretty(info(right).sha1)).scope == "thumbprint reported by vCenter"
    lab.present(ESX, lab.ca.issue(ESX))
    with pytest.raises(TrustError, match="vCenter reports another certificate for this host"):
        vouch(store, thumbprint=info(right).sha1)


@pytest.fixture
def system_ca(lab, monkeypatch):
    """This computer trusts the CA that signed the servers' certificates, e.g. a company CA."""
    real = trust._validating_context
    monkeypatch.setattr(trust, "_validating_context", lambda cadata=None: real(lab.ca.pem))


def sha1(lab, host=ESX):
    return info((lab.certs[host, 443], None)).sha1


@pytest.mark.parametrize("accepted_by", ["system", "pin", "earlier in the run", "session", "nothing"])
def test_a_thumbprint_vcenter_reports_must_match_whatever_else_accepts_the_host(lab, request, accepted_by):
    """A certificate that the system trusts, or that this run had already accepted, was used for the upload without a look at
    the thumbprint; where nothing accepted it, the user could go on in spite of the difference."""
    store, asked = TrustStore(), AskedToTrust(*["Trust for this session"] * (accepted_by == "session"))
    if accepted_by == "system":
        request.getfixturevalue("system_ca")
    if accepted_by == "pin":
        store.add_pin(f"{ESX}:443", info((lab.certs[ESX, 443], None)))
    tm = manager(store, asked)
    if accepted_by == "earlier in the run":
        assert tm.vouch(ESX, 443, sha1(lab)).scope == "thumbprint reported by vCenter"
    if accepted_by == "session":
        assert tm.vouch(ESX, 443, None).scope == "this session only"
    asked.offered = []
    for other in (sha1(lab, OTHER), "00" * 32, "not a thumbprint", ":", " "):
        with pytest.raises(TrustError, match="vCenter reports another certificate for this host than the one it presents"):
            tm.vouch(ESX, 443, other)
    assert asked.offered == [] and lab.requests == []  # nobody is asked, nothing is sent
    d = tm.vouch(ESX, 443, CertInfo.pretty(sha1(lab)))  # the right one, on the next lease
    assert d.reported == sha1(lab) and d.mode == ("validated" if accepted_by == "system" else "pinned")
    d.connect(5, "the upload").close()
    assert tm.vouch(ESX, 443, info((lab.certs[ESX, 443], None)).sha256).cert.sha1 == sha1(lab)  # SHA-256 is one too


def test_each_lease_of_a_run_is_compared_with_its_own_thumbprint(lab, system_ca):
    tm = manager(TrustStore())
    before = tm.vouch(ESX, 443, old := sha1(lab))
    lab.present(ESX, lab.ca.issue(ESX))  # renewed while a long batch runs, and vCenter knows it
    after = tm.vouch(ESX, 443, sha1(lab))
    after.connect(5, "the upload").close()
    assert (before.reported, after.reported) == (old, sha1(lab)) and after.mode == "validated"
    with pytest.raises(TrustError, match="vCenter reports another certificate"):
        tm.vouch(ESX, 443, old)
    assert tm.vouch(ESX, 443, None).reported == ""  # none reported: nothing of an earlier lease is left over


def test_the_upload_itself_must_reach_the_reported_certificate(lab, system_ca):
    """A validated connection takes any certificate a CA vouches for: the one compared before may not be the one met."""
    d = manager(TrustStore()).vouch(ESX, 443, sha1(lab))
    lab.answers[ESX, 443] = answer()
    assert transfer.upload_stream(d, "POST", "/nfc/1/disk.vmdk", io.BytesIO(b"disk"), 4) == 200
    lab.present(ESX, lab.ca.issue(ESX))
    lab.requests.clear()
    with pytest.raises(TrustError, match="vCenter reports another certificate for this host.*Nothing was sent"):
        transfer.upload_stream(d, "POST", "/nfc/1/disk.vmdk", io.BytesIO(b"disk"), 4)
    assert lab.requests == []


@pytest.mark.parametrize("connected_to", ["vcenter", "esxi", "esxi, another host"])
def test_which_thumbprints_an_upload_is_held_to(monkeypatch, connected_to):
    """Every one a lease has. An ESXi host signed in to directly is accepted as at the sign-in, but its lease must fit too."""
    given = []
    monkeypatch.setattr(deploy, "upload_stream", lambda *a, **k: None)
    view = NS(steps={"upload_disks": NS(weight=1)}, start=lambda *a: None, update=lambda *a, **k: None,
              begin_transfer=lambda *a: (lambda n: None), done=lambda *a, **k: None)
    pkg = NS(manifest_entries=dict, member_size=lambda path: 1, open_member=lambda path: io.BytesIO(b"x"))
    url = "https://*/nfc/1/a.vmdk" if connected_to == "esxi" else f"https://{ESX}/nfc/1/a.vmdk"
    lease = NS(info=NS(deviceUrl=[NS(importKey=k, url=url, sslThumbprint=t) for k, t in (("k1", "aa"), ("k2", "bb"))]),
               HttpNfcLeaseProgress=lambda n: None, HttpNfcLeaseComplete=lambda: None)
    fake = NS(view=view, conn=NS(session_cookie="c", is_vcenter=connected_to == "vcenter"), pkg=pkg,
              o=NS(profile=NS(host=VC, port=443)),
              trust=NS(vouch=lambda host, port, thumbprint, **k: given.append((host, thumbprint, k["reporter"], k["vcenter"]))))
    deploy.Deployment._upload_disks(fake, lease, [NS(deviceId=k, path=f"{k}.vmdk", create=False) for k in ("k1", "k2")])
    host = VC if connected_to == "esxi" else ESX
    by = ("vCenter", f"{VC}:443") if connected_to == "vcenter" else ("the ESXi host you are signed in to", None)
    assert given == [(host, "aa", *by), (host, "bb", *by)]


@pytest.mark.parametrize("accepted_by", ["system", "pin", "question", "fingerprint"])
def test_a_directly_signed_in_esxi_host_is_accepted_as_at_the_sign_in_if_its_lease_fits(lab, request, accepted_by):
    """Nobody else vouches for it, and nobody has to. What its lease says must still be the certificate it presents."""
    store, asked, more = TrustStore(), AskedToTrust(*["Trust for this session"] * (accepted_by == "question")), {}
    if accepted_by == "system":
        request.getfixturevalue("system_ca")
    if accepted_by == "pin":
        store.add_pin(f"{ESX}:443", info((lab.certs[ESX, 443], None)))
    if accepted_by == "fingerprint":
        more["assume_fingerprints"] = [info((lab.certs[ESX, 443], None)).sha256]
    tm = manager(store, asked, **more)
    signed_in = tm.decision(ESX)
    asked.offered = []
    for reported in (None, "", sha1(lab)):  # with none, the sign-in counts alone
        d = tm.vouch(ESX, 443, reported, reporter="the ESXi host you are signed in to")
        assert (d.mode, d.scope, d.cert, d.reported) == (signed_in.mode, signed_in.scope, signed_in.cert, reported or "")
        d.connect(5, "the upload").close()
    with pytest.raises(TrustError, match="the ESXi host you are signed in to reports another certificate for this host") as e:
        tm.vouch(ESX, 443, sha1(lab, OTHER), reporter="the ESXi host you are signed in to")
    assert "restart the host's management agents" in e.value.hint and "vCenter" not in e.value.message + e.value.hint
    d = tm.vouch(ESX, 443, sha1(lab), reporter="the ESXi host you are signed in to")
    lab.present(ESX, lab.ca.issue(ESX))  # another one on the upload's own connection
    lab.requests.clear()
    with pytest.raises(TrustError):
        d.connect(5, "the upload")
    assert asked.offered == [] and lab.requests == []


def test_a_host_name_the_certificate_does_not_list_is_not_settled_by_the_ca(lab, store):
    lab.present(ESX, lab.ca.issue(OTHER))
    with pytest.raises(TrustError, match="Hostname mismatch"):
        vouch(store)


def test_a_remembered_upload_host_must_keep_its_certificate(lab, store):
    """Also when vCenter reports the new one, or its CA signed it: the user chose this certificate for this host."""
    lab.present(ESX, old := lab.ca.issue(ESX))
    store.add_pin(f"{ESX}:443", info(old))
    assert vouch(store).scope == "remembered"
    lab.present(ESX, new := lab.ca.issue(ESX))
    for thumbprint in (None, info(new).sha1):
        with pytest.raises(TrustError, match="has CHANGED since you chose to remember it"):
            vouch(store, thumbprint=thumbprint)
    tm = manager(store)  # and it is known before anything is changed, from what vCenter says
    assert tm.outdated(ESX, 443, info(new).sha1) and not tm.outdated(ESX, 443, CertInfo.pretty(info(old).sha1))
    assert not tm.outdated(ESX, 443, None) and not tm.outdated(OTHER, 443, info(new).sha1)


def test_which_hosts_vcenter_lists(monkeypatch):
    nic = NS(spec=NS(ip=NS(ipAddress="192.0.2.21", ipV6Config=NS(ipV6Address=[NS(ipAddress="2001:db8::21")]))))
    rows = [(object(), {"name": ESX, "config.network.vnic": [nic]}), (object(), {"name": "esx02.example.test"})]
    monkeypatch.setattr(inventory, "collect", lambda *a, **k: rows)
    listed = [h for h in (ESX.upper(), "192.0.2.21", "2001:DB8::21", "esx02.example.test", OTHER, "192.0.2.22")
              if inventory.lists_host(None, h)]
    assert listed == [ESX.upper(), "192.0.2.21", "2001:DB8::21", "esx02.example.test"]

    def fail(*a, **k):
        assert k["strict"]
        raise RuntimeError("no permission")

    monkeypatch.setattr(inventory, "collect", fail)
    assert not inventory.lists_host(None, ESX)  # not known is not "yes"


def test_a_host_whose_remembered_certificate_is_outdated_stops_the_plan(monkeypatch):
    """The upload would stop there, after a VM to be replaced was deleted for it."""
    rows = [(object(), {"name": n, "summary.config.sslThumbprint": t}) for n, t in ((ESX, "new"), ("esx02", "same"))]
    monkeypatch.setattr(inventory, "collect", lambda *a, **k: rows)
    trust = NS(store=NS(entries=lambda: {"pins": {"x": 1}}), outdated=lambda n, port, t: t == "new")
    fake = NS(image=NS(is_iso=False), conn=NS(is_vcenter=True), trust=trust, plan=NS(host_names={ESX, "esx02"}))
    assert list(found := deploy.Deployment._outdated_certificates(fake)) == [ESX]
    assert f"vmdeploy trust add {ESX}" in found[ESX]
    fake.plan.host_names = {"esx02"}
    assert deploy.Deployment._outdated_certificates(fake) == {}
    fake.plan.host_names, fake.image.is_iso = {ESX}, True  # an ISO goes to a datastore through vCenter
    assert deploy.Deployment._outdated_certificates(fake) == {}


@pytest.fixture
def replacing(lab, monkeypatch):
    """A confirmed replacement whose image is accepted: what is left is the look at the hosts, then the deletion."""
    # members: the hosts, by now, of the cluster or standalone host (home) that the plan's resource pool belongs to
    s = NS(order=[], rows=[], read=None, members=[], home=NS(_moId="domain-1"))

    def host(name=ESX, reported=None, state="connected", maintenance=False):
        props = {"name": name, "summary.config.sslThumbprint": reported, "runtime.connectionState": state,
                 "runtime.inMaintenanceMode": maintenance}
        s.rows.append((obj := NS(_moId=f"host-{len(s.rows)}"), {k: v for k, v in props.items() if v is not None}))
        s.members.append(obj)
        return obj

    def collect(conn, kind, paths, *, strict=False, **k):
        assert strict  # a read that failed must not look like "no such host"
        if s.read:
            raise s.read
        return s.rows

    def properties_of(conn, kind, objs, paths):
        if kind is deploy.vim.ResourcePool:
            assert (objs, paths) == ([s.dep.plan.pool], ["owner"])
            return {s.dep.plan.pool._moId: {"owner": s.home} if s.home else {}}
        assert (kind, objs, paths) == (deploy.vim.ComputeResource, [s.home], ["host"])
        if isinstance(s.members, Exception):
            raise s.members
        return {s.home._moId: {} if s.members is None else {"host": s.members}}

    monkeypatch.setattr(inventory, "collect", collect)
    monkeypatch.setattr(inventory, "properties_of", properties_of)
    monkeypatch.setattr(inventory, "changed_since_read", lambda conn, old: s.order.append("the VM"))
    monkeypatch.setattr(deploy, "privilege_targets", lambda plan: [])
    monkeypatch.setattr(deploy, "check_privileges", lambda *a: {})
    monkeypatch.setattr(deploy, "replace_problems", lambda *a, **k: [])
    dep = s.dep = deploy.Deployment.__new__(deploy.Deployment)
    dep.conn, dep.trust, dep.image, dep.replaced = NS(is_vcenter=True), manager(TrustStore()), NS(is_iso=False), None
    dep.view, dep.o = NS(start=lambda *a: None, update=lambda *a: None), NS(profile=NS(host=VC, port=443))
    # the first host above is the one chosen in the plan, unless DRS chooses (host=None)
    dep.plan = NS(name="web01", host=NS(name=ESX, obj=NS(_moId="host-0")), cluster=None, pool=NS(_moId="resgroup-1"),
                  pool_path=ESX, replace_vm=NS(obj="vm", where="folder /Lab"))
    s.cluster = NS(name="Lab", hosts=[ESX])  # hosts: what the plan knows
    dep._destroy = lambda vm, what: s.order.append("deleted")
    s.host = host
    return s


def drs(s):
    s.dep.plan.host, s.dep.plan.cluster = None, s.cluster


def unreachable(s, lab):
    s.host(reported=sha1(lab))
    del lab.contexts[ESX, 443]


def expired(s, lab):
    lab.present(ESX, lab.ca.issue(ESX, ended=True))
    s.host(reported=sha1(lab))


def another_remembered(s, lab):
    s.dep.trust.store.add_pin(f"{ESX}:443", info(lab.ca.issue(ESX)))
    s.host(reported=sha1(lab))


NOT_TO_BE_UPLOADED_TO = {
    "the hosts cannot be read": (lambda s, lab: setattr(s, "read", RuntimeError("session lost")), "could not be read: .*session lost"),
    "the host is not among them": (lambda s, lab: s.members.append(s.dep.plan.host.obj), f"{ESX} was not found, or could not be read"),
    "another host has its name": (lambda s, lab: (s.host(reported=sha1(lab)), s.host(ESX, sha1(lab))),
                                  f"more than one ESXi host {ESX}, so which of them"),
    "another host has its name in other letters": (lambda s, lab: (s.host(ESX.upper(), sha1(lab)), s.host(ESX, sha1(lab))),
                                                   f"more than one ESXi host {ESX.upper()}, so which of them"),
    "no thumbprint": (lambda s, lab: s.host(), "vCenter reports no certificate thumbprint for"),
    "it does not answer": (unreachable, f"Could not open a TLS connection to {ESX}:443"),
    "another certificate": (lambda s, lab: s.host(reported=sha1(lab, OTHER)), "vCenter reports another certificate for this host"),
    "the reported one, but out of date": (expired, "expired"),
    "another one is remembered": (another_remembered, "has CHANGED since you chose to remember it"),
    "not connected": (lambda s, lab: s.host(reported=sha1(lab), state="notResponding"), "no ESXi host .* is connected"),
    "in maintenance mode": (lambda s, lab: s.host(reported=sha1(lab), maintenance=True), "is connected and out of maintenance"),
    "its connection is not known": (lambda s, lab: s.host(reported=sha1(lab), state=None), f"{ESX} can take a VM now is not known"),
    "its maintenance mode is not known": (lambda s, lab: s.host(reported=sha1(lab), maintenance=None), "its state could not be read"),
}


@pytest.mark.parametrize("arrange, why", NOT_TO_BE_UPLOADED_TO.values(), ids=NOT_TO_BE_UPLOADED_TO.keys())
def test_a_vm_is_not_deleted_for_an_upload_that_may_be_refused(lab, replacing, arrange, why):
    """The old VM is gone for good once the upload stops. Most of these were taken for "no mismatch", and it was deleted."""
    arrange(replacing, lab)
    with pytest.raises(DeploymentError, match=f"was not replaced: .*{why}") as e:
        replacing.dep._replace_existing()
    assert "deleted" not in replacing.order and replacing.dep.replaced is None and lab.requests == []
    assert "It was not touched, and no new VM was created" in e.value.message and "without --replace" in e.value.hint


@pytest.mark.parametrize("trusted", [False, True])
def test_a_vm_is_replaced_once_its_host_passed_what_the_upload_does(lab, replacing, request, trusted):
    if trusted:
        request.getfixturevalue("system_ca")
    replacing.host(reported=sha1(lab))
    check = replacing.dep.trust.check_upload
    replacing.dep.trust.check_upload = lambda *a, **k: replacing.order.append("the host") or check(*a, **k)
    replacing.dep._replace_existing()
    assert replacing.order == ["the host", "the VM", "deleted"]  # connecting may take a while: the VM is looked at last
    assert replacing.dep.replaced == "deleted" and lab.requests == []


def test_with_drs_every_connected_host_of_the_cluster_has_to_pass(lab, replacing):
    """vCenter chooses the host only once the old VM is gone."""
    drs(replacing)
    replacing.host(reported=sha1(lab))
    replacing.host(OTHER)
    with pytest.raises(DeploymentError, match=f"uploaded to the ESXi host {OTHER}") as e:
        replacing.dep._replace_existing()
    assert ESX not in e.value.message and "deleted" not in replacing.order
    other = replacing.rows[1][1]
    del other["runtime.connectionState"]  # it may get the VM
    with pytest.raises(DeploymentError, match=f"{OTHER} can take a VM now is not known"):
        replacing.dep._replace_existing()
    assert "deleted" not in replacing.order
    for gets_no_vm in ({"runtime.connectionState": "disconnected"}, {"runtime.inMaintenanceMode": True}):
        other.update({"runtime.connectionState": "connected", "runtime.inMaintenanceMode": False} | gets_no_vm)
        replacing.order.clear()
        replacing.dep.replaced = None
        replacing.dep._replace_existing()
        assert replacing.order[-1] == "deleted"


def test_the_hosts_that_are_in_the_cluster_by_now_count_not_the_plans(lab, replacing):
    """The plan may be hours old. A host that was added since was not tried, but vCenter could choose it."""
    drs(replacing)
    esx = replacing.host(reported=sha1(lab))
    added = replacing.host(OTHER)  # reports no thumbprint
    assert replacing.cluster.hosts == [ESX]
    with pytest.raises(DeploymentError, match=f"uploaded to the ESXi host {OTHER}"):
        replacing.dep._replace_existing()
    hidden = NS(_moId="host-hidden")
    for by_now, why in (([esx, hidden], "host-hidden of the cluster Lab was not found, or could not be read"),
                        ([], "no ESXi host that may get the new VM"),
                        (None, "which ESXi hosts belong to the cluster Lab now could not be read"),
                        (RuntimeError("cluster is gone"), "belong to the cluster Lab now could not be read: .*cluster is gone")):
        replacing.members = by_now
        with pytest.raises(DeploymentError, match=why) as e:
            replacing.dep._replace_existing()
        assert "without --replace" in e.value.hint
    assert "deleted" not in replacing.order and replacing.dep.replaced is None
    replacing.members, replacing.cluster.hosts = [esx], [ESX, OTHER]  # one that left the cluster gets no VM
    replacing.dep._replace_existing()
    assert replacing.order[-1] == "deleted" and added not in replacing.members


def test_a_chosen_host_that_left_its_cluster_stops_the_replacement(lab, replacing):
    """The new VM goes to a resource pool of that cluster: vCenter would refuse the host, with the old VM gone."""
    esx, other = replacing.host(reported=sha1(lab)), replacing.host(OTHER)  # OTHER is not asked: it cannot get the VM
    replacing.dep.plan.cluster, replacing.members = replacing.cluster, [other]
    with pytest.raises(DeploymentError, match=f"{ESX} does not belong to the cluster Lab any more") as e:
        replacing.dep._replace_existing()
    assert "deleted" not in replacing.order and "Run the deployment again" in e.value.hint
    replacing.members = [esx, other]
    replacing.dep._replace_existing()
    assert replacing.order[-1] == "deleted"


@pytest.mark.parametrize("iso", [False, True])
def test_a_standalone_host_that_was_moved_stops_the_replacement(lab, replacing, iso):
    """E.g. into a cluster since the plan. The new VM would go to a resource pool the host has nothing to do with any more. For
    an ISO nothing is sent to the host, but the VM is created there all the same."""
    esx = replacing.host(reported=sha1(lab))
    replacing.dep.image.is_iso = iso
    for members, home, why in (([], NS(_moId="domain-1"), f"{ESX} does not belong to the resource pool in the plan any more"),
                               ([esx], None, "which ESXi hosts belong to the resource pool in the plan now could not be read"),
                               (None, NS(_moId="domain-1"), "now could not be read"),
                               (RuntimeError("it is gone"), NS(_moId="domain-1"), "now could not be read: .*it is gone")):
        replacing.members, replacing.home = members, home
        with pytest.raises(DeploymentError, match=f"was not replaced: .*{why}"):
            replacing.dep._replace_existing()
    assert replacing.order == [] and replacing.dep.replaced is None
    replacing.members, pool, replacing.dep.plan.pool = [esx], replacing.dep.plan.pool, None
    with pytest.raises(DeploymentError, match="now could not be read"):
        replacing.dep._replace_existing()
    replacing.dep.plan.pool = pool
    replacing.dep._replace_existing()
    assert replacing.order[-1] == "deleted"


def test_a_host_is_told_by_its_id_not_by_its_name(lab, replacing):
    """Another object with the name of the chosen host, which is gone: its thumbprint is not the chosen host's."""
    replacing.host(reported=sha1(lab))
    replacing.dep.plan.host.obj._moId = "host-removed"
    replacing.members.append(replacing.dep.plan.host.obj)
    with pytest.raises(DeploymentError, match=f"{ESX} was not found, or could not be read"):
        replacing.dep._replace_existing()
    assert "deleted" not in replacing.order


def test_hosts_that_do_not_answer_are_not_all_waited_for(lab, replacing):
    names = [f"esx{n}.example.test" for n in range(10, 20)]
    drs(replacing)
    for n in names:
        replacing.host(n, "aa")
    with pytest.raises(DeploymentError) as e:
        replacing.dep._replace_existing()
    assert [n for n in names if f"ESXi host {n} " in e.value.message] == names[:3]


def test_an_iso_needs_no_upload_to_a_host(lab, replacing):
    replacing.dep.image.is_iso, replacing.read = True, RuntimeError("not asked")
    replacing.members.append(replacing.dep.plan.host.obj)
    replacing.dep._replace_existing()
    assert replacing.order == ["the VM", "deleted"]
    drs(replacing)  # vCenter chooses, and no host has to answer: which ones there are does not matter
    replacing.dep.replaced, replacing.members = None, RuntimeError("not asked")
    replacing.dep._replace_existing()
    assert replacing.order[-1] == "deleted"


def test_a_vm_on_an_esxi_host_signed_in_to_directly_is_replaced_when_the_host_is_consistent(lab, replacing):
    """It is asked at the address signed in to, not by its own name. The sign-in's decision counts, as for the upload."""
    dep = replacing.dep
    dep.conn, dep.plan.host.name = NS(is_vcenter=False), "esxi01"
    dep.o.profile.host, dep.trust = ESX, manager(TrustStore(), AskedToTrust("Trust for this session"))
    dep.trust.decision(ESX)
    lab.requests.clear()
    replacing.host("esxi01", sha1(lab, OTHER))
    reported = replacing.rows[0][1]
    for wrong, why in ((sha1(lab, OTHER), "the ESXi host you are signed in to reports another certificate"),
                       (None, "the ESXi host you are signed in to reports no certificate thumbprint")):
        reported["summary.config.sslThumbprint"] = wrong
        with pytest.raises(DeploymentError, match=why):
            dep._replace_existing()
    assert "deleted" not in replacing.order and dep.replaced is None
    reported["summary.config.sslThumbprint"] = sha1(lab)
    dep._replace_existing()
    assert replacing.order[-1] == "deleted" and lab.requests == []


def test_the_look_before_an_upload_never_asks(lab):
    """Between the plan and the deletion there is nobody to ask, and a yes there would not be for the upload's own host."""
    asked = AskedToTrust()
    tm = manager(TrustStore(), asked)
    for reported in (None, "", sha1(lab, OTHER)):
        with pytest.raises(TrustError):
            tm.check_upload(ESX, 443, reported)
    tm.check_upload(ESX, 443, sha1(lab))
    assert asked.offered == [] and lab.requests == []


@pytest.mark.parametrize("trusted", [False, True])
def test_a_host_accepted_earlier_in_the_run_is_connected_to_again(lab, request, trusted):
    """For another VM of the batch, say. Its certificate was replaced since, and vCenter still reports the one that was
    accepted: what was decided then says nothing about what an upload meets now."""
    if trusted:
        request.getfixturevalue("system_ca")
    tm, reported = manager(TrustStore()), sha1(lab)
    tm.check_upload(ESX, 443, reported)
    lab.present(ESX, lab.ca.issue(ESX))
    with pytest.raises(TrustError):
        tm.check_upload(ESX, 443, reported)
    del lab.contexts[ESX, 443]
    with pytest.raises(TrustError, match="Could not open a TLS connection"):
        tm.check_upload(ESX, 443, reported)
    assert lab.requests == []


# ------------------------------------------------------------------------------------------ replacing a remembered one
def test_adding_a_ca_leaves_the_remembered_certificate_in_charge(lab):
    store = TrustStore()
    lab.present(VC, old := lab.ca.issue(VC))
    store.add_pin(f"{VC}:443", info(old))
    assert manager(store).trust_vcenter_ca(VC) == 1  # over the remembered certificate: no question
    assert manager(store).decision(VC).scope == "remembered"
    lab.present(VC, lab.ca.issue(VC))
    with pytest.raises(TrustError, match="has CHANGED"):
        manager(store).decision(VC)
    with pytest.raises(TrustError, match="has CHANGED"):  # nor can the CA be saved again past it
        manager(store).trust_vcenter_ca(VC)
    assert store.pin(VC + ":443")["sha256"] == info(old).sha256


def test_a_rotation_with_the_new_fingerprint(lab, capsys):
    store, run = TrustStore(), CliRunner()
    lab.present(VC, old := lab.ca.issue(VC))
    r = run.invoke(app, ["trust", "add", VC, "--trust-fingerprint", CertInfo.pretty(info(old).sha256)])
    assert r.exit_code == 0 and "pinned, remembered" in r.output and store.pin(f"{VC}:443")["sha256"] == info(old).sha256
    lab.present(VC, new := lab.ca.issue(VC))
    r = run.invoke(app, ["trust", "add", VC, "--trust-fingerprint", info(old).sha256])  # not the one it presents now
    assert r.exit_code == 1 and store.pin(f"{VC}:443")["sha256"] == info(old).sha256
    d = manager(store, assume_fingerprints=[info(new).sha256]).decision(VC)  # for one run: nothing saved changes
    assert d.scope == "--trust-fingerprint" and store.pin(f"{VC}:443")["sha256"] == info(old).sha256
    assert "It stays remembered" in " ".join(capsys.readouterr().err.split())
    r = run.invoke(app, ["trust", "add", VC, "--trust-fingerprint", info(new).sha256])
    assert r.exit_code == 0 and manager(store).decision(VC).cert.sha256 == info(new).sha256
    r = run.invoke(app, ["trust", "remove", f"{VC}:443"])
    assert "Removed: certificate." in r.output and store.pin(f"{VC}:443") is None


def test_a_ca_can_be_saved_with_a_verified_fingerprint_and_no_question(lab):
    r = CliRunner().invoke(app, ["trust", "add", VC, "--vcenter-ca", "--trust-fingerprint", "00" * 32])
    assert r.exit_code == 1 and TrustStore().ca_for(f"{VC}:443") is None
    assert not [q for *_a, q in lab.requests if b"download.zip" in q]  # not even asked
    fp = info((lab.certs[VC, 443], None)).sha256
    r = CliRunner().invoke(app, ["trust", "add", VC, "--vcenter-ca", "--trust-fingerprint", fp])
    assert r.exit_code == 0 and TrustStore().ca_for(f"{VC}:443") and TrustStore().pin(f"{VC}:443") is None, r.output


# ------------------------------------------------------------------------------------------ --trust-fingerprint
@pytest.mark.parametrize("given", ["", "  ", "abc", "00" * 20, "00" * 31, "00" * 33, "zz" * 32, "00" * 32 + "\n00"])
def test_a_malformed_fingerprint_stops_before_any_connection(lab, monkeypatch, given):
    """It could only end as "another certificate"; an empty one would have looked like a check that was made."""
    with pytest.raises(ConfigError, match="is not a SHA-256 certificate fingerprint. Nothing was sent") as e:
        manager(TrustStore(), assume_fingerprints=["11" * 32, given])
    assert ("SHA-1" in e.value.hint) == (given == "00" * 20)
    from vsphere_vm_deployment.profiles import Profile, ProfileStore

    ProfileStore().save(Profile(name="lab", host=VC, username="user"))
    monkeypatch.setenv("VMDEPLOY_PASSWORD", "never-sent")
    r = CliRunner().invoke(app, ["doctor", "--yes", "--trust-fingerprint", given])
    assert r.exit_code == 2 and lab.requests == []


def test_another_certificate_than_the_one_given_stops_before_the_sign_in(lab, store, monkeypatch):
    from vsphere_vm_deployment import connection
    from vsphere_vm_deployment.profiles import Profile, ProfileStore

    ProfileStore().save(Profile(name="lab", host=VC, username="user"))
    monkeypatch.setenv("VMDEPLOY_PASSWORD", "never-sent")
    monkeypatch.setattr(connection, "_raw_connect", lambda *a, **k: pytest.fail("signed in"))
    before = len(lab.requests)
    r = CliRunner().invoke(app, ["doctor", "--yes", "--trust-fingerprint", "11" * 32])  # though the CA is saved
    assert r.exit_code == 1 and "does not present the certificate given" in " ".join(r.output.split())
    assert len(lab.requests) == before


# ------------------------------------------------------------------------------------------ the downloaded bundle
def test_only_ca_certificates_of_a_sensible_bundle_are_taken(lab):
    from cryptography.hazmat.primitives import serialization

    leaf = lab.certs[VC, 443].public_bytes(serialization.Encoding.PEM)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("certs/lin/a.0", lab.ca.pem)
        zf.writestr("certs/lin/b.0", leaf)  # it would be a trust anchor of its own
    assert extract_ca_pems(buf.getvalue()) == [lab.ca.pem]
    decision = TrustManager(store=TrustStore(), prompter=AskedToTrust("Trust for this session")).decision(VC)
    with zipfile.ZipFile(buf := io.BytesIO(), "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("certs/lin/a.0", b"0" * (MAX_CA_FILE + 1))
    for sent in (b"not a zip", buf.getvalue()[:-30], buf.getvalue()):
        lab.answers[VC, 443] = answer(sent)
        with pytest.raises(TrustError, match="did not send a readable CA bundle"):
            download_vcenter_ca(decision)
    lab.answers[VC, 443] = answer(b"0" * (4 * 2**20 + 1))
    with pytest.raises(TrustError, match="more than a CA bundle can hold"):
        download_vcenter_ca(decision)


@pytest.mark.parametrize("text", ["{", "[]", '{"pins": []}', '{"pins": {"vc:443": {}}}', '{"cas": {"vc:443": {"pems": 1}}}',
                                  '{"pins": {"vc:443": {"sha256": "ab"}}}'])
def test_a_damaged_trust_file_stops_instead_of_forgetting_pins(lab, text):
    store = TrustStore()
    store.path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="trusted_hosts.json is damaged") as e:
        manager(store, AskedToTrust()).decision(VC)
    assert "no certificate was trusted" in e.value.hint and store.path.read_text(encoding="utf-8") == text
    for command in (["trust", "list"], ["trust", "remove", "vc:443"]):
        r = CliRunner().invoke(app, command)
        assert r.exit_code == 2 and "is damaged" in " ".join(r.output.split()) and "bug" not in r.output
