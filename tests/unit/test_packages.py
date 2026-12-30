"""What an OVA/OVF's integrity checks cover, and what they do not: said before the review, never implied."""

import hashlib
import io
import tarfile
from types import SimpleNamespace as NS

import pytest
from ovabuilder import build_ova, build_ovf_folder

from vsphere_vm_deployment import deploy as d
from vsphere_vm_deployment.errors import ImageError
from vsphere_vm_deployment.images import resolve


def repack(src, dest, change):
    """`src` again with its files changed: change({name: bytes})."""
    with tarfile.open(src) as t:
        files = {m.name: t.extractfile(m).read() for m in t.getmembers()}
    change(files)
    with tarfile.open(dest, "w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return dest


def keep_lines(*parts):
    """The .mf with only the lines that name one of `parts`."""
    def change(files):
        mf = next(n for n in files if n.endswith(".mf"))
        lines = files[mf].decode().splitlines(keepends=True)
        files[mf] = "".join(x for x in lines if any(p in x for p in parts)).encode()
    return change


def drop(suffix):
    def change(files):
        for name in [n for n in files if n.endswith(suffix)]:
            del files[name]
    return change


def inspect(path, sha256=None):
    """The inspection step for a local image: (its notes, the warnings repeated at the review)."""
    notes = []
    view = NS(note=lambda step, text, **k: notes.append(text), start=lambda *a, **k: None, done=lambda *a, **k: None,
              update=lambda *a, **k: None, begin_transfer=lambda *a: (lambda n: None), end_transfer=lambda: None)
    dep = d.Deployment.__new__(d.Deployment)
    dep.view, dep.m = view, NS(ovf=NS(deployment_option=None))
    dep.image = resolve("local", str(path), sha256=sha256, prompter=None, progress_factory=lambda x, t: (lambda n: None))
    dep._inspect_package()
    dep.pkg.close()
    return notes, getattr(dep.image, "warnings", [])


def test_files_the_manifest_does_not_list_are_named_before_the_review(tmp_path):
    """Only the number of verified files was shown; an unlisted disk was reported while it was being uploaded, an
    unlisted descriptor never."""
    ova = build_ova(tmp_path / "full.ova")
    notes, warnings = inspect(ova)
    assert "Package manifest: 2 file(s) verified" in notes and warnings == []
    notes, warnings = inspect(repack(ova, tmp_path / "a.ova", keep_lines(".ovf")))
    assert "Package manifest: 1 file(s) verified" in notes
    assert warnings and "Not integrity-checked: test-ubuntu-disk1.vmdk" in warnings[0] and warnings[0] in notes
    _notes, warnings = inspect(repack(ova, tmp_path / "b.ova", keep_lines(".vmdk")))
    assert "Not integrity-checked: test-ubuntu.ovf" in warnings[0]


def test_a_manifest_without_a_usable_checksum_is_not_taken_for_a_missing_one(tmp_path):
    def other_algorithm(files):
        mf = next(n for n in files if n.endswith(".mf"))
        files[mf] = files[mf].replace(b"SHA256", b"BLAKE3")

    ova = repack(build_ova(tmp_path / "full.ova"), tmp_path / "x.ova", other_algorithm)
    notes, warnings = inspect(ova)
    assert "no checksum that vmdeploy can read" in warnings[0] and "disk1.vmdk" in warnings[0]
    assert not any("verified" in n for n in notes)


def test_no_manifest_at_all_and_a_checked_sha256_of_the_whole_ova(tmp_path):
    ova = repack(build_ova(tmp_path / "full.ova"), tmp_path / "x.ova", drop(".mf"))
    notes, warnings = inspect(ova)
    assert any("no .mf manifest" in n for n in notes) and warnings == []
    notes, warnings = inspect(ova, sha256=hashlib.sha256(ova.read_bytes()).hexdigest())
    assert "The image's SHA-256 covers every file in the package" in notes and warnings == []
    assert not any("could not be integrity-checked" in n for n in notes)


def test_a_sha256_for_an_ovf_is_never_presented_as_covering_its_disks(tmp_path):
    """--sha256 for an .ovf is that of the descriptor: its disks are other files."""
    ovf = build_ovf_folder(tmp_path / "pkg")
    sha = hashlib.sha256(ovf.read_bytes()).hexdigest()
    img = resolve("local", str(ovf), sha256=sha, prompter=None, progress_factory=lambda x, t: (lambda n: None))
    assert "descriptor (.ovf) only" in img.integrity
    assert inspect(ovf, sha)[1] == []  # its manifest lists the disk as well
    ovf.with_suffix(".mf").unlink()
    _notes, warnings = inspect(ovf, sha)
    assert "disk1.vmdk" in warnings[0] and ".ovf" not in warnings[0] and "no .mf manifest" in warnings[0]


@pytest.mark.parametrize("kind", ["ova", "ovf"])
def test_a_missing_disk_is_found_before_anything_is_created(tmp_path, kind):
    if kind == "ova":
        path = repack(build_ova(tmp_path / "full.ova"), tmp_path / "x.ova", drop((".vmdk", ".mf")))
    else:
        path = build_ovf_folder(tmp_path / "pkg")
        path.with_suffix(".mf").unlink()
        next(path.parent.glob("*.vmdk")).unlink()
    with pytest.raises(ImageError, match="disk1.vmdk', which is missing from"):
        inspect(path)


def test_a_file_listed_by_name_only_counts_when_no_other_has_that_name(tmp_path):
    from vsphere_vm_deployment.ovf import OvfPackage

    pkg = OvfPackage(build_ova(tmp_path / "a.ova"))
    pkg.info.files[:] = ["disks/a.vmdk"]
    pkg.manifest_text = f"SHA256(a.vmdk)= {'0' * 64}\nSHA256({pkg.descriptor_name})= {'0' * 64}\n"
    assert pkg.unlisted() == []
    pkg.info.files[:] = ["one/a.vmdk", "two/a.vmdk"]
    assert pkg.unlisted() == ["one/a.vmdk", "two/a.vmdk"]
    pkg.close()


def test_the_review_repeats_what_was_not_checked(monkeypatch):
    """For one VM and for a batch: the notes of the inspection have scrolled away by then."""
    from vsphere_vm_deployment import batch

    said = []
    image = NS(warnings=["Not integrity-checked: disk2.vmdk."])
    fake = NS(plan=NS(warnings=["other"], extra_disks=[], name="web01", dc=NS(vm_names=set()), vtpm=False),
              view=NS(note=lambda step, text, **k: said.append(text)), conn=None, pkg=None, image=image)
    monkeypatch.setattr(d, "privilege_targets", lambda plan: (_ for _ in ()).throw(KeyError("far enough")))
    fake.o = NS(replace=False)
    with pytest.raises(KeyError):
        d.Deployment._preflight(fake)
    assert fake.plan.warnings == [*image.warnings, "other"] and said[0] == image.warnings[0]
    many = NS(plan=NS(warnings=[], dc=None), conn=NS(is_vcenter=True), image=image, batch_warnings=[], n_vms=1,
              n_uploads=1, n_per_host=1, targets=[])
    monkeypatch.setattr(batch, "check_parallel", lambda *a, **k: (_ for _ in ()).throw(KeyError("far enough")))
    with pytest.raises(KeyError):
        batch.BatchDeployment._preflight(many)
    assert many.batch_warnings == image.warnings
