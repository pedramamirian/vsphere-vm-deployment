"""Input of any size or kind: what is read into memory at once, and which files are taken as they are."""

import hashlib
import io
import logging
import os
import stat
import tarfile
from types import SimpleNamespace as NS

import pytest
from faketls import Authority, Servers
from ovabuilder import build_ova
from test_packages import repack

from vsphere_vm_deployment import batch, images, keyprovider, limits, logfiles, logsetup, paths, transfer
from vsphere_vm_deployment import deploy as d
from vsphere_vm_deployment.errors import ChecksumMismatch, ConfigError, DeploymentError, ImageError
from vsphere_vm_deployment.manifest import load_manifest
from vsphere_vm_deployment.ovf import OvfPackage
from vsphere_vm_deployment.trust import CertInfo, TrustDecision

posix = pytest.mark.skipif(os.name == "nt", reason="Windows has no such files or permission bits")


@pytest.fixture
def small(monkeypatch):
    """Every limit is 1 KB, so that a test does not have to make files of many MB."""
    for name in ("ANSWER", "IMAGE_INDEX", "DESCRIPTOR", "TEXT"):
        monkeypatch.setattr(limits, name, 1024)


# ------------------------------------------------------------------------------------------ files
def test_a_descriptor_or_manifest_far_too_large_is_refused(small, tmp_path):
    ova = build_ova(tmp_path / "ok.ova")
    for suffix in (".ovf", ".mf"):
        def grow(files, suffix=suffix):
            for n in files:
                files[n] = b" " * 2000 if n.endswith(suffix) else files[n][:100] if n.endswith((".ovf", ".mf")) else files[n]
        with pytest.raises(ImageError, match=f"{suffix} cannot be read: it is larger than") as e:
            OvfPackage(repack(ova, tmp_path / f"big{suffix}.ova", grow))
        assert "Download the package again" in e.value.hint
    (tmp_path / "x.ovf").write_bytes(b" " * 2000)
    with pytest.raises(ImageError, match="x.ovf cannot be read: it is larger than"):
        OvfPackage(tmp_path / "x.ovf")


def test_a_descriptor_that_is_not_text_is_a_bad_image_not_a_bug(tmp_path):
    def spoil(files):
        for n in files:
            if n.endswith(".ovf"):
                files[n] = b"\xff\xfe\x00bad"
    with pytest.raises(ImageError, match="is not UTF-8 text"):
        OvfPackage(repack(build_ova(tmp_path / "ok.ova"), tmp_path / "bad.ova", spoil))


def test_a_manifest_that_is_not_one_is_a_configuration_error(small, tmp_path):
    for name, content in (("large.yaml", b"# " + b"x" * 2000), ("utf16.yaml", "vm: {name: a}".encode("utf-16")),
                          ("deep.yaml", b"a: " + b"[" * 900), ("date.yaml", b"vm: {name: 2026-99-99}")):
        (tmp_path / name).write_bytes(content)
        with pytest.raises(ConfigError):
            load_manifest(tmp_path / name)
    with pytest.raises(ConfigError, match="Could not read the manifest"):
        load_manifest(tmp_path)


@posix
@pytest.mark.parametrize("read", [
    lambda p: load_manifest(p), lambda p: d.read_key_file(p), lambda p: limits.read_file(p, 10)])
def test_a_pipe_or_device_is_never_read(tmp_path, read):
    """A pipe would wait for ever, and /dev/zero never ends."""
    os.mkfifo(tmp_path / "pipe")
    for path in (tmp_path / "pipe", paths.Path("/dev/zero")):
        with pytest.raises((ConfigError, OSError), match="not a regular file"):
            read(path)


def test_a_results_file_far_too_large_is_only_listed(monkeypatch):
    f = paths.log_dir() / "batch-20260101-000000.json"
    f.write_text('{"vms": []}' + " " * 100, encoding="utf-8")
    assert logfiles.read_batch(f).readable
    monkeypatch.setattr(logfiles.results, "MAX_BYTES", 50)
    assert not logfiles.read_batch(f).readable


# ------------------------------------------------------------------------------------------ answers
@pytest.fixture
def vcenter(monkeypatch, tmp_path):
    folder = tmp_path / "tls"
    folder.mkdir()
    servers, ca = Servers(monkeypatch, folder), Authority()
    servers.present("vc.example.test", issued := ca.issue("vc.example.test"))
    from cryptography.hazmat.primitives import serialization

    cert = CertInfo.from_der(issued[0].public_bytes(serialization.Encoding.DER))
    return servers, TrustDecision("vc.example.test", 443, "pinned", cert)


def test_an_answer_that_is_too_long_or_cut_off_is_an_error(small, vcenter):
    """A key provider's backup that ended early would have been saved as if it were whole."""
    servers, decision = vcenter
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
    servers.answers["vc.example.test", 443] = head % 4 + b"good"
    assert keyprovider._request(decision, "GET", "/x") == (200, b"good")
    servers.answers["vc.example.test", 443] = head % 900 + b"cut off"
    with pytest.raises(DeploymentError, match="failed: IncompleteRead"):
        keyprovider._request(decision, "GET", "/x")
    servers.answers["vc.example.test", 443] = head % 2000 + b"x" * 2000
    with pytest.raises(DeploymentError, match="larger than"):
        keyprovider._request(decision, "GET", "/x")


def test_an_image_index_that_is_too_long_is_an_error(small, web):
    web.serve("https://images.example.test/index.json", b'{"a": "' + b"x" * 2000 + b'"}')
    with pytest.raises(ImageError, match="larger than"):
        transfer.http_get_json("https://images.example.test/index.json")


# ------------------------------------------------------------------------------------------ downloads at the same time
def test_two_runs_that_download_the_same_file_do_not_share_it_half_written(web, tmp_path):
    """Both wrote into one <name>.part. The run that finished first renamed it while the other had just emptied it, and
    went on with a file full of holes and the SHA-256 of what it had received."""
    url, body, dest = "https://images.example.test/win.iso", b"0123456789", tmp_path / "win.iso"
    web.serve(url, body)
    seen = {}

    def other_run_starts(what, total):  # after this run's request, before its first byte is written
        def advance(n):
            if not seen:
                seen["first"] = None
                second = transfer.download(url, dest, expected_sha256=None, progress_factory=lambda *a: lambda n: None)
                seen["first"] = (second.sha256, dest.read_bytes())
        return advance

    mine = transfer.download(url, dest, expected_sha256=None, progress_factory=other_run_starts)
    assert seen["first"] == (hashlib.sha256(body).hexdigest(), body)
    assert mine.sha256 == seen["first"][0] and dest.read_bytes() == body
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == ["win.iso"]


def test_an_interrupted_download_leaves_nothing_and_old_leftovers_go(web, tmp_path):
    url, dest = "https://images.example.test/win.iso", tmp_path / "win.iso"
    web.serve(url, b"0123456789")
    old, recent = tmp_path / "win.iso.part", tmp_path / "win.iso.abc.part"
    for f in (old, recent):
        f.write_bytes(b"x")
    os.utime(old, (1, 1))

    def cancelled(what, total):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        transfer.download(url, dest, expected_sha256=None, progress_factory=cancelled)
    assert {p.name for p in tmp_path.iterdir() if p.is_file()} == {recent.name}  # another run may be writing that one


def test_a_file_that_changed_after_its_check_is_not_deployed(monkeypatch, tmp_path):
    """The upload sent whatever the file held by then: another run may replace a cached image, or a copy may still be
    going on. What was sent is compared with what was checked."""
    from vsphere_vm_deployment import isolib

    iso = tmp_path / "x.iso"
    iso.write_bytes(b"checked")
    left, placed = [], []

    def upload(decision, method, path, f, size, *, digest, **k):
        digest.update(f.read())

    monkeypatch.setattr(isolib, "list_folder", lambda *a: {})
    monkeypatch.setattr(isolib, "place_upload", lambda *a: placed.append(a) or "[ds] vmdeploy-iso/x.iso")
    monkeypatch.setattr(d, "upload_stream", upload)
    view = NS(steps={"upload_iso": NS(weight=1)}, start=lambda *a: None, begin_transfer=lambda *a: None, done=lambda *a: None)
    fake = NS(plan=NS(datastore=NS(name="ds", obj=None), dc=NS(obj=None), iso_datastore_path=None), view=view,
              conn=NS(content=NS(fileManager=NS(MakeDirectory=lambda **k: None)), is_vcenter=False, decision=None,
                      session_cookie=""),
              image=NS(path=iso, sha256=hashlib.sha256(b"checked").hexdigest().upper()), _fresh_sha={},
              _clean_up_upload=lambda failure, full, read: left.append(full))
    d.Deployment._upload_iso(fake, reuse=False)
    assert len(placed) == 1 and not left
    iso.write_bytes(b"another")
    with pytest.raises(ChecksumMismatch, match="was changed after its SHA-256 was checked"):
        d.Deployment._upload_iso(fake, reuse=False)
    assert len(placed) == 1 and len(left) == 1


# ------------------------------------------------------------------------------------------ logs and results files
@posix
def test_logs_and_results_files_are_private_and_never_an_existing_file(tmp_path, monkeypatch):
    folder, elsewhere = paths.log_dir(), tmp_path / "elsewhere"
    elsewhere.write_text("mine", encoding="utf-8")
    monkeypatch.setattr(logsetup, "datetime", NS(now=lambda: NS(strftime=lambda f: "20260101-000000")))
    (folder / "vmdeploy-20260101-000000.log").symlink_to(elsewhere)  # a folder that others can write to
    (folder / "batch-20260101-000000.json").symlink_to(elsewhere)
    old = os.umask(0)
    try:
        log = logsetup.setup_logging()
        logging.getLogger("x").warning("hello")
        results = batch.save_results({"vms": []}, "batch-20260101-000000")
        batch._replace_file(results, "{}")
        images._write_meta(tmp_path / "x.iso", sha256="0")
    finally:
        os.umask(old)
        for h in logging.getLogger().handlers:
            h.close()
        logging.getLogger().handlers.clear()
    assert (log.name, results.name) == ("vmdeploy-20260101-000000-2.log", "batch-20260101-000000-2.json")
    assert "hello" in log.read_text(encoding="utf-8") and elsewhere.read_text(encoding="utf-8") == "mine"
    assert {stat.S_IMODE(f.stat().st_mode) for f in (log, results, tmp_path / "x.iso.meta.json")} == {0o600}


def test_an_ssh_key_file_that_cannot_be_one_is_a_clear_error(small, tmp_path):
    (tmp_path / "key.pub").write_bytes(b"x" * 2000)
    with pytest.raises(ConfigError, match="Could not read the SSH public key .*larger than"):
        d.read_key_file(tmp_path / "key.pub")


def test_a_package_can_have_any_number_of_bytes(tmp_path):
    """Only what is read whole is limited: disks are streamed."""
    ova = build_ova(tmp_path / "ok.ova")
    with tarfile.open(ova) as t:
        assert OvfPackage(ova).verify_manifest() == len([m for m in t.getmembers() if not m.name.endswith(".mf")])
    assert limits.read_all(io.BytesIO(b"abc"), 3) == b"abc"
