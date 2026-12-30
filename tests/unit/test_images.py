import hashlib

import pytest
from typer.testing import CliRunner

from vsphere_vm_deployment import images
from vsphere_vm_deployment.cli import app
from vsphere_vm_deployment.errors import ChecksumMismatch, ConfigError, ImageError
from vsphere_vm_deployment.images import (
    Preset,
    detect_format,
    load_presets,
    parse_datastore_path,
    resolve,
    resolve_ubuntu_simplestreams,
)
from vsphere_vm_deployment.ui import Prompter


def product(release, version, title, serial, supported=True, ova=True):
    items = {"disk1.img": {"ftype": "disk1.img", "path": f"server/{release}/{serial}/x.img", "sha256": "a" * 64}}
    if ova:
        items["ova"] = {"ftype": "ova", "path": f"releases/{release}/release-{serial}/ubuntu-{version}-server-cloudimg-amd64.ova",
                        "sha256": hashlib.sha256(f"{release}{serial}".encode()).hexdigest(), "size": 1}
    return {"arch": "amd64", "release": release, "version": version, "release_title": title, "supported": supported,
            "versions": {serial: {"items": items}}}


INDEX = {"products": {
    "com.ubuntu.cloud:server:22.04:amd64": product("jammy", "22.04", "22.04 LTS", "20260101"),
    "com.ubuntu.cloud:server:24.04:amd64": product("noble", "24.04", "24.04 LTS", "20261001"),
    "com.ubuntu.cloud:server:25.10:amd64": product("questing", "25.10", "25.10", "20261005"),
    "com.ubuntu.cloud:server:20.04:amd64": product("focal", "20.04", "20.04 LTS", "20250101", supported=False),
}}


def test_presets_load():
    presets = load_presets()
    assert {"ubuntu-lts", "ubuntu-24.04", "ubuntu-22.04"} <= set(presets)
    assert presets["ubuntu-lts"].provisioning == "cloud-init"


def test_simplestreams_picks_newest_supported_lts():
    url, sha, label = resolve_ubuntu_simplestreams(Preset("ubuntu-lts", "", "ubuntu-simplestreams", channel="lts"), INDEX)
    assert url == "https://cloud-images.ubuntu.com/releases/noble/release-20261001/ubuntu-24.04-server-cloudimg-amd64.ova"
    assert sha == hashlib.sha256(b"noble20261001").hexdigest()
    assert "24.04 LTS" in label


def test_simplestreams_specific_release():
    url, _, _ = resolve_ubuntu_simplestreams(Preset("u22", "", "ubuntu-simplestreams", release="jammy"), INDEX)
    assert "/jammy/" in url


def test_simplestreams_no_ova():
    idx = {"products": {"p": product("noble", "24.04", "24.04 LTS", "1", ova=False)}}
    with pytest.raises(ImageError):
        resolve_ubuntu_simplestreams(Preset("x", "", "ubuntu-simplestreams", channel="lts"), idx)


@pytest.mark.parametrize("name,fmt", [("a.ova", "ova"), ("b.OVF", "ovf"), ("https://x/y/z.iso?sig=1", "iso")])
def test_detect_format(name, fmt):
    assert detect_format(name) == fmt


def test_detect_format_rejects_unknown():
    with pytest.raises(ImageError):
        detect_format("disk.vmdk")


def test_datastore_path():
    assert parse_datastore_path("[datastore 1] iso/ubuntu.iso") == ("datastore 1", "iso/ubuntu.iso")
    with pytest.raises(ConfigError):
        parse_datastore_path("iso/ubuntu.iso")


def test_local_image_checksum(isolated_dirs):
    img = isolated_dirs / "images" / "small.iso"
    img.write_bytes(b"hello")
    good = hashlib.sha256(b"hello").hexdigest()
    noop = lambda desc, total: (lambda n: None)  # noqa: E731
    r = resolve("local", "small.iso", sha256=good, prompter=Prompter(False), progress_factory=noop)
    assert r.format == "iso" and r.sha256 == good and "matches" in r.integrity
    with pytest.raises(ChecksumMismatch):
        resolve("local", "small.iso", sha256="0" * 64, prompter=Prompter(False), progress_factory=noop)


def test_local_missing(isolated_dirs):
    with pytest.raises(ConfigError, match="not found"):
        resolve("local", "nope.ova", sha256=None, prompter=Prompter(False), progress_factory=lambda d, t: (lambda n: None))


# ------------------------------------------------------------------- the SHA-256 the user gives, for a preset
NEWEST = b"noble20261001"  # the bytes whose SHA-256 INDEX publishes for the newest LTS
PUBLISHED = hashlib.sha256(NEWEST).hexdigest()
OTHER = hashlib.sha256(b"an earlier build").hexdigest()


@pytest.fixture
def publisher(monkeypatch, web):
    """Canonical's metadata and download site; `served` is what a download gives, `downloads` counts them."""
    url = "https://cloud-images.ubuntu.com/releases/noble/release-20261001/ubuntu-24.04-server-cloudimg-amd64.ova"

    class Site(dict):
        def __setitem__(self, key, value):
            super().__setitem__(key, value)
            web.serve(url, value)

        def __getitem__(self, key):
            return web.urls if key == "downloads" else super().__getitem__(key)

    site = Site()
    site["served"] = NEWEST
    monkeypatch.setattr(images, "http_get_json", lambda *a, **k: INDEX)
    monkeypatch.setenv("COLUMNS", "200")
    return site


def preset(sha256=None):
    return resolve("preset", "ubuntu-lts", sha256=sha256, prompter=None,
                   progress_factory=lambda what, total: (lambda n: None))


def test_a_presets_build_must_have_the_sha256_the_user_gave(publisher):
    """It was ignored without a word: the newest build was deployed whatever build had been asked for."""
    with pytest.raises(ChecksumMismatch) as e:
        preset(OTHER)
    assert OTHER in e.value.message and PUBLISHED in e.value.message and "24.04 LTS" in e.value.message
    assert "--url" in e.value.hint and publisher["downloads"] == []
    assert preset().path.read_bytes() == NEWEST  # in the cache now: the answer stays the same
    with pytest.raises(ChecksumMismatch):
        preset(OTHER)
    pasted = ":".join(PUBLISHED[i:i + 2] for i in range(0, 64, 2)).upper()
    img = preset(pasted)
    assert img.sha256 == PUBLISHED and "Canonical's published value and the value you supplied" in img.integrity
    assert "you supplied" not in preset().integrity and len(publisher["downloads"]) == 1


def test_the_users_sha256_never_replaces_the_publishers(publisher):
    publisher["served"] = b"not what Canonical published"
    with pytest.raises(ChecksumMismatch):  # the user vouches for the file that is served; Canonical does not
        preset(hashlib.sha256(publisher["served"]).hexdigest())
    assert publisher["downloads"] == []
    with pytest.raises(ChecksumMismatch):  # both agree on the build, and the download is something else
        preset(PUBLISHED)
    assert not [f for f in (images.cache_dir() / "presets").rglob("*.ova*")]


@pytest.mark.parametrize("given", [OTHER, "", "   ", "abc123"])
def test_images_pull_stops_at_a_sha256_it_cannot_confirm(publisher, given):
    r = CliRunner().invoke(app, ["images", "pull", "--preset", "ubuntu-lts", "--sha256", given])
    assert r.exit_code != 0 and "Ready" not in r.output and publisher["downloads"] == []


def test_an_empty_sha256_is_refused_before_the_deployment_starts(publisher):
    r = CliRunner().invoke(app, ["deploy", "--preset", "ubuntu-lts", "--sha256", "", "--yes"])
    assert r.exit_code == 2 and "--sha256 is empty" in " ".join(r.output.split())
    assert publisher["downloads"] == []


def test_a_retry_with_a_preset_says_how_to_get_the_first_runs_build():
    from types import SimpleNamespace as NS

    from vsphere_vm_deployment.batch import BatchDeployment

    retry = NS(retry_doc={"image": "Ubuntu build 1", "image_sha256": "a" * 64}, batch_warnings=[],
               image=NS(sha256="b" * 64, display="Ubuntu build 2", source_kind="preset"), p=NS(interactive=False))
    with pytest.raises(ConfigError) as e:
        BatchDeployment._check_retry_image(retry)
    assert "with --url or --local" in e.value.hint and "a" * 64 in e.value.hint


@pytest.mark.parametrize("index", [
    ["products"], {"products": ["x"]}, {"products": {"a": "x"}}, {"products": None},
    {"products": {"a": {"arch": "amd64", "release": "noble", "release_title": "24.04 LTS", "versions": {"1": []}}}},
])
def test_image_metadata_of_another_form_is_named(index):
    """It ended as "a bug in vmdeploy"."""
    with pytest.raises(ImageError, match="has a form that vmdeploy cannot read"):
        resolve_ubuntu_simplestreams(Preset("x", "", "ubuntu-simplestreams", release="noble"), index)
