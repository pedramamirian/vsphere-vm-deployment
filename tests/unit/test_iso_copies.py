"""ISO copies are deleted only when it is known that no VM uses them. "Nothing said it is used" is not that: a VM's
configuration may be unreadable, an account may not see every VM, and one ESXi host does not know the others' VMs."""

import contextlib
import io
import re
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim
from terminal import CTRL_C, at_a_terminal, shown_before

from vsphere_vm_deployment import batch, cli, deploy, inventory, isocopies, isolib, privileges, ui
from vsphere_vm_deployment.errors import ChecksumMismatch, DeploymentError, UserAborted

COPY = "[ds1] vmdeploy-iso/win.iso"


def cdrom(path):
    backing = vim.vm.device.VirtualCdrom.IsoBackingInfo(fileName=path)
    return [vim.vm.device.VirtualCdrom(key=3000, backing=backing)]


@pytest.fixture
def server(monkeypatch):
    """A server's VMs as a bulk read returns them, and what is deleted on it."""
    disk = [vim.vm.device.VirtualDisk(key=2000)]
    env = NS(vms=[{"name": "web01", "config.hardware.device": disk}], deleted=[], reads=0, out=io.StringIO(),
             sees_all=True, local=True)

    env.snapshots, env.refused = {}, []  # a snapshot's ID -> the devices the VM had; refused reads

    def collect(conn, kind, paths, strict=False, root=None, refused=None):
        assert strict
        env.reads += 1
        rows = [(NS(_moId=f"vm-{k}"), dict(props)) for k, props in enumerate(env.vms)]
        if refused is not None:
            refused += [(vm, path) for vm, props in rows for name, path in env.refused if props["name"] == name]
        return rows

    def properties_of(conn, kind, objs, paths):
        assert kind is vim.vm.Snapshot and paths == ["config.hardware.device"]
        if env.snapshots is None:
            raise vim.fault.NoPermission()
        return {o._moId: {"config.hardware.device": env.snapshots[o._moId]} for o in objs if o._moId in env.snapshots}

    monkeypatch.setattr(inventory, "properties_of", properties_of)

    monkeypatch.setattr(inventory, "collect", collect)
    monkeypatch.setattr(privileges, "none_exposed", lambda conn: False)
    monkeypatch.setattr(isocopies, "wait_task", lambda task, **k: None)  # a search finds nothing: the folder is empty
    console = ui.SafeConsole(file=env.out, width=600, force_terminal=False)
    monkeypatch.setattr(ui, "console", console)
    monkeypatch.setattr(cli, "console", console)

    def has(entity, sessionId, privId):  # noqa: N803 - the vSphere parameter names
        if env.sees_all is None:
            raise RuntimeError("not now")
        return [NS(privAvailability=[NS(privId=p, isGranted=env.sees_all) for p in privId])]

    datastore = NS(obj=NS(info=NS(vmfs=NS(local=True)), browser=NS(SearchDatastore_Task=lambda **k: None)), usable=True)
    env.datastore = datastore
    env.dc = NS(name="DC", obj="dc", datastores={"ds1": datastore})
    env.inv = NS(datacenters={"DC": env.dc})
    monkeypatch.setattr(inventory, "discover", lambda conn: env.inv)
    monkeypatch.setattr(isolib, "find_isos", lambda dc, skipped=None: [
        isolib.DatastoreIso("ds1", "vmdeploy-iso/win.iso", 10, {"esx1"}, 1, "DC")])
    monkeypatch.setattr(isocopies, "empty_folders", lambda inv: [])
    env.conn = NS(is_vcenter=True, content=NS(
        rootFolder="root", sessionManager=NS(currentSession=NS(key="k")),
        authorizationManager=NS(HasPrivilegeOnEntities=has),
        fileManager=NS(DeleteDatastoreFile_Task=lambda name, datacenter: env.deleted.append(name))))
    env.conn.__dict__.update(__enter__=None)

    class Conn(NS):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

    env.conn = Conn(**{k: v for k, v in env.conn.__dict__.items() if not k.startswith("__")})
    env.p = NS(interactive=False, record=lambda *a: None, confirm=lambda *a, **k: True)
    monkeypatch.setattr(cli, "_connect", lambda *a, **k: (env.conn, env.p))
    env.shown = lambda: " ".join(env.out.getvalue().split())
    return env


def after_destroy(server, delete_iso=True):
    cli._offer_iso_cleanup(server.conn, server.p, [("DC", COPY)], delete_iso)


def prune(server):
    cli.images_prune(yes=True, delete_unused=True)


def test_an_unused_copy_is_deleted_after_destroy_and_by_prune(server):
    after_destroy(server)
    prune(server)
    assert server.deleted == [COPY, COPY]


@pytest.mark.parametrize("attached", [
    COPY, "[ds1]vmdeploy-iso/win.iso", "[DS1] vmdeploy-iso/WIN.iso", "[] /vmfs/volumes/64c0-ab/vmdeploy-iso/win.iso"])
def test_a_copy_in_use_is_kept_however_its_path_is_written(server, attached):
    server.vms.append({"name": "win01", "config.hardware.device": cdrom(attached)})
    after_destroy(server)
    prune(server)
    assert server.deleted == [] and "win01" in server.shown()


@pytest.mark.parametrize("unreadable", [{}, {"config.hardware.device": None}, {"config.hardware.device": []}])
def test_a_vm_whose_configuration_cannot_be_read_keeps_every_copy(server, unreadable):
    """It counted as a VM that uses no ISO: a copy it may need was deleted."""
    server.vms.append({"name": "lost [1]", **unreadable})
    after_destroy(server)
    assert server.deleted == [] and "configuration of 1 VM(s) could not be read" in server.shown()
    with pytest.raises(cli.typer.Exit) as e:
        prune(server)
    assert e.value.exit_code == 1 and server.deleted == []
    assert "not found out" in server.shown() and "lost [1]" in server.shown() and "Nothing was deleted" in server.shown()


@pytest.mark.parametrize("sees_all", [False, None])
def test_an_account_that_may_not_see_every_vm_deletes_nothing(server, sees_all):
    server.sees_all = sees_all
    after_destroy(server)
    with pytest.raises(cli.typer.Exit):
        prune(server)
    assert server.deleted == [] and "see" in server.shown()


@pytest.mark.parametrize("info", [NS(vmfs=NS(local=False)), NS(vmfs=NS(local=None)), NS(nas=NS()), None])
def test_one_hosts_vms_do_not_decide_about_a_datastore_that_others_may_use(server, info):
    server.conn.is_vcenter = False
    server.datastore.obj.info = info
    after_destroy(server)
    with pytest.raises(cli.typer.Exit):
        prune(server)
    assert server.deleted == [] and "other hosts may use datastore ds1 too" in server.shown()
    server.datastore.obj.info = NS(vmfs=NS(local=True))  # its own disks: no other host has them
    after_destroy(server)
    assert server.deleted == [COPY]


def test_use_is_looked_up_again_right_before_the_deletion(server):
    """The question may have waited for an hour, in which the copy was attached to a new VM."""
    def confirm(*a, **k):
        server.vms.append({"name": "late", "config.hardware.device": cdrom(COPY)})
        return True

    server.p.confirm = confirm
    after_destroy(server, delete_iso=None)
    assert server.deleted == [] and "used by late" in server.shown()
    server.vms.pop()
    prune(server)
    assert server.deleted == [] and server.shown().count("used by late") == 2


@pytest.fixture
def emptied(server, monkeypatch):
    """Two unused copies, one that a VM uses and an empty folder for prune. Returns the datastores of the folders that are deleted."""
    done = []
    server.vms.append({"name": "db01", "config.hardware.device": cdrom("[ds1] vmdeploy-iso/used.iso")})
    monkeypatch.setattr(isolib, "find_isos", lambda dc, skipped=None: [
        isolib.DatastoreIso("ds1", f"vmdeploy-iso/{name}.iso", 10, {"esx1"}, 1, "DC") for name in ("old", "used", "win")])
    monkeypatch.setattr(isocopies, "empty_folders", lambda inv: [(server.dc, "ds2", "ds")])
    monkeypatch.setattr(isocopies, "delete_empty_folder", lambda conn, dc, name, obj: done.append(name) or True)
    return done


FOLDERS, WHICH, HOW_MANY = "Delete the empty folder(s)?", "Which unused copies should be deleted?", "Delete 1 ISO copy(ies)?"


@pytest.mark.parametrize("answers", [[(FOLDERS, CTRL_C)], [(FOLDERS, "no"), (WHICH, CTRL_C)], [(FOLDERS, "no"), (WHICH, [COPY]), (HOW_MANY, CTRL_C)]])
def test_prune_deletes_nothing_when_one_of_its_questions_is_left(server, emptied, monkeypatch, answers):
    at_a_terminal(monkeypatch, *answers)
    server.p = ui.Prompter(interactive=True)
    with pytest.raises(cli.typer.Exit) as e:
        cli.images_prune(yes=False, delete_unused=False)
    assert e.value.exit_code == 130 and server.deleted == [] and emptied == []


@pytest.mark.parametrize("agreed", [True, False])
def test_at_a_terminal_prune_deletes_only_what_was_chosen_and_agreed_to(server, emptied, monkeypatch, agreed):
    """What there is, is listed before each question. The one about copies counts those that were chosen."""
    answer = "yes" if agreed else "no"
    at_a_terminal(monkeypatch, (FOLDERS, answer), (WHICH, [COPY]), (HOW_MANY, answer))
    server.p = ui.Prompter(interactive=True)
    cli.images_prune(yes=False, delete_unused=False)
    assert "Empty vmdeploy-iso/ folder(s): [ds2] vmdeploy-iso" in shown_before(FOLDERS, server.shown())
    # with its titles: most consoles draw them between heavy lines, older Windows ones between the same lines as the rest
    listed = [[cell.strip() for cell in line[1:-1].replace("┃", "│").split("│")]
              for line in server.out.getvalue().partition(WHICH)[0].splitlines() if line[:1] in ("│", "┃")]
    assert listed == [["Where", "ISO copy", "Size", "Used by"], ["esx1", "[ds1] vmdeploy-iso/old.iso", "10 bytes", "no VM"],
                      ["esx1", "[ds1] vmdeploy-iso/used.iso", "10 bytes", "db01"], ["esx1", COPY, "10 bytes", "no VM"]]
    assert server.deleted == ([COPY] if agreed else []) and ("ds2" in emptied) == agreed


def test_prune_says_so_when_the_use_becomes_unknown_before_the_deletion(server):
    server.p.confirm = lambda *a, **k: server.vms.append({"name": "lost"}) or True
    with pytest.raises(cli.typer.Exit) as e:
        prune(server)
    assert e.value.exit_code == 1 and server.deleted == [] and "Nothing was deleted: the configuration" in server.shown()


def test_only_listing_never_fails_and_keep_says_nothing_about_doubts(server):
    server.vms.append({"name": "lost"})
    cli.images_prune(yes=True, delete_unused=False)
    assert "not found out" in server.shown() and "Nothing to delete" in server.shown()
    before = server.out.getvalue()
    after_destroy(server, delete_iso=False)
    assert server.out.getvalue() == before and server.deleted == []


def test_the_vms_that_cannot_be_read_at_all_still_stop_everything(server, monkeypatch):
    monkeypatch.setattr(inventory, "collect", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("expired")))
    after_destroy(server)
    assert "nothing was deleted" in server.shown() and server.deleted == []
    with pytest.raises(DeploymentError):
        isocopies.delete_unused(server.conn, server.inv, COPY, "DC")


# ------------------------------------------------------------------------------------------ an ISO upload that breaks off
def uploading(server, monkeypatch, tmp_path, ends=None, then=None, held=0, meanwhile=None):
    """A deployment that uploads win.iso, 10 bytes, to ds1. `ends`: what the upload raises, after 6 of them. `then`: what is in the folder after that, given the
    name of the upload, or what a look at it raises. The host holds the file for the first `held` tries to delete it, and `meanwhile(run)` happens at the wait
    after each. `run.asked` is what it asked the server, `run.files` what is in the folder, `run.waited` how long it waited."""
    run = NS(files={"win-2.iso": 5}, asked=[], held=held, waited=0, dep=deploy.Deployment.__new__(deploy.Deployment))
    local = tmp_path / "win.iso"
    local.write_bytes(b"0123456789")

    def list_folder(ds_obj, ds, folder):
        assert (ds_obj, ds, folder) == (server.datastore.obj, "ds1", "vmdeploy-iso")
        run.asked.append("look")
        if isinstance(run.files, BaseException):
            raise run.files
        return dict(run.files)

    def upload(decision, method, path, f, size, *, digest, **k):
        run.name = path.partition("?")[0].rpartition("/")[2]
        run.asked.append(f"{method} {path.partition('?')[0].removesuffix(run.name)}")
        part = f.read(6 if ends else size)
        digest.update(part)
        run.files[run.name] = len(part)
        run.files = then(run.name) if callable(then) else then or run.files
        if ends:
            raise ends

    def delete(name, datacenter):
        assert (name, datacenter) == (f"[ds1] vmdeploy-iso/{run.name}", server.dc.obj)  # never another path
        run.asked.append("delete")
        if run.held:
            run.held -= 1
            return NS(info=NS(state="error", progress=None, error=vim.fault.CannotDeleteFile(msg=f"Cannot delete file {name}")))
        server.deleted.append(name)
        run.files.pop(run.name)
        return NS(info=NS(state="success", progress=None, result=None))

    def sleep(seconds):
        run.waited += seconds
        if meanwhile:
            meanwhile(run)

    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(isolib, "list_folder", list_folder)
    monkeypatch.setattr(deploy, "upload_stream", upload)
    monkeypatch.setattr(deploy, "time", NS(monotonic=lambda: run.waited, sleep=sleep))
    server.conn.content.fileManager.MakeDirectory, server.conn.content.fileManager.DeleteDatastoreFile_Task = lambda **k: None, delete
    server.conn.__dict__.update(is_vcenter=False, decision=None, session_cookie="")
    server.datastore.name = "ds1"
    run.dep.conn, run.dep.inv, run.dep.image, run.dep._fresh_sha = server.conn, server.inv, NS(path=local, sha256=None), {}
    run.dep.plan = NS(dc=server.dc, datastore=server.datastore, iso_datastore_path=None)
    run.dep.view = NS(steps={"upload_iso": NS(weight=1)}, start=lambda *a: None, begin_transfer=lambda *a: None, done=lambda *a: None)
    return run


DELETED = "Deleted the failed upload [ds1] vmdeploy-iso/{}."
LEFT = "What was uploaded is left at [ds1] vmdeploy-iso/{}: delete it with `vmdeploy images prune`"
NOT_OURS = "The file at [ds1] vmdeploy-iso/{} does not fit what was uploaded, so it was not deleted: find out whose it is"
NOT_KNOWN = "Whether an unfinished upload is left at [ds1] vmdeploy-iso/{} could not be found out"
UNLISTED = isolib.FolderListError("Could not list [ds1] vmdeploy-iso: no connection")


@pytest.mark.parametrize("ends", [DeploymentError("Upload to esx1 failed: HTTP 507", hint="The datastore is full."), DeploymentError("It broke off."),
                                  KeyboardInterrupt(), OSError("the file cannot be read")], ids=["refused", "broke off", "Ctrl+C", "a bug"])
@pytest.mark.parametrize(("then", "said"), [(None, DELETED), (lambda name: {}, ""), (lambda name: {"win.iso": 10}, ""), (lambda name: {name: 10}, NOT_OURS),
                                            (UNLISTED, NOT_KNOWN), (KeyboardInterrupt(), NOT_KNOWN)],
                         ids=["there", "gone", "another file", "more than was sent", "not listed", "Ctrl+C again"])
def test_an_iso_upload_that_breaks_off_is_deleted_or_named(server, monkeypatch, tmp_path, capsys, ends, then, said):
    """Only the file at its temporary name goes, and only after a look at it: a server deletes whatever has that path by then. One that has more than was sent
    is another deployment's. What is left, or may be, an error says itself, so a batch's summary and results file have it, too; Ctrl+C has no message, so then
    it is on the screen."""
    before = getattr(ends, "message", ""), getattr(ends, "hint", None)
    run = uploading(server, monkeypatch, tmp_path, ends, then)
    try:
        with pytest.raises(type(ends)) as e:
            run.dep._upload_iso(reuse=False)
        gone, said, shown = said == DELETED, said.format(run.name), " ".join(capsys.readouterr().err.split())
        assert e.value is ends and run.asked == ["look", "PUT /folder/vmdeploy-iso/", "look"] + ["delete"] * gone and run.waited == 0
        assert server.deleted == [f"[ds1] vmdeploy-iso/{run.name}"] * gone and server.reads == 0  # no VM has anything to do with it
        assert run.files == (then(run.name) if callable(then) else then or {"win-2.iso": 5})
        if before[0]:
            assert ends.message == str(ends) == (f"{before[0].removesuffix('.')}. {said}" if said and not gone else before[0]) and ends.hint == before[1]
            assert shown == (said if gone else "")
        else:
            assert shown == (f"{said.removesuffix('.')}." if said else "")
    finally:  # the error is one object for all these cases
        if before[0]:
            ends.message, ends.args = before[0], (before[0],)


def becomes(size):
    """The file at the temporary name has this size from now on; None: it is gone."""
    return lambda run: run.files.pop(run.name, None) if size is None else run.files.update({run.name: size})


def raises(error):
    return lambda run: (_ for _ in ()).throw(error)


@pytest.mark.parametrize(("held", "meanwhile", "tries", "waited", "said", "there"), [
    (2, None, 3, 10, DELETED, None), (99, None, 13, 60, LEFT, 6), (1, becomes(None), 1, 5, "", None), (1, becomes(5), 1, 5, NOT_OURS, 5),
    (1, becomes(7), 1, 5, NOT_OURS, 7), (1, lambda run: setattr(run, "files", UNLISTED), 1, 5, NOT_KNOWN, "?"), (99, raises(KeyboardInterrupt), 1, 5, LEFT, 6)],
    ids=["let go after 10 s", "never let go", "gone meanwhile", "smaller than before", "more than was sent", "not listed any more", "Ctrl+C at the wait"])
def test_a_failed_upload_that_the_host_still_holds_is_tried_again_for_a_minute(server, monkeypatch, tmp_path, capsys, held, meanwhile, tries, waited, said, there):
    """There is a look before each try. It ends for good as soon as the file is gone, is not the one that was seen before, or cannot be looked for."""
    run = uploading(server, monkeypatch, tmp_path, KeyboardInterrupt(), held=held, meanwhile=meanwhile)
    with pytest.raises(KeyboardInterrupt):
        run.dep._upload_iso(reuse=False)
    looks = tries + (said not in (DELETED, LEFT))
    assert (run.asked.count("delete"), run.asked[2:].count("look"), run.waited) == (tries, looks, waited)
    assert " ".join(capsys.readouterr().err.split()) == (f"{said.format(run.name).removesuffix('.')}." if said else "")
    assert server.deleted == [f"[ds1] vmdeploy-iso/{run.name}"] * (said == DELETED)
    assert there == "?" or run.files == {"win-2.iso": 5, **({run.name: there} if there else {})}


def test_the_rest_of_a_failed_upload_that_the_host_writes_late_does_not_keep_it(server, monkeypatch, tmp_path):
    """At the first look it can have less than was sent. That it grows up to that is no sign of another file."""
    run = uploading(server, monkeypatch, tmp_path, KeyboardInterrupt(), then=lambda name: {name: 2}, held=1, meanwhile=becomes(6))
    with pytest.raises(KeyboardInterrupt):
        run.dep._upload_iso(reuse=False)
    assert server.deleted == [f"[ds1] vmdeploy-iso/{run.name}"] and run.files == {}


def test_ctrl_c_while_a_failed_upload_is_deleted_says_that_it_may_be_left(server, monkeypatch, tmp_path, capsys):
    """The server may have deleted it or not. The failure that began it is still the one that is reported."""
    run = uploading(server, monkeypatch, tmp_path, DeploymentError("It broke off."))
    server.conn.content.fileManager.DeleteDatastoreFile_Task = lambda **k: (_ for _ in ()).throw(KeyboardInterrupt)
    with pytest.raises(DeploymentError) as e:
        run.dep._upload_iso(reuse=False)
    assert e.value.message == f"It broke off. {NOT_KNOWN.format(run.name)}" and capsys.readouterr().err == ""


def test_an_upload_of_a_file_that_was_changed_meanwhile_is_deleted_too(server, monkeypatch, tmp_path):
    """It is complete, but not the image that was checked, so it gets no other name and no VM uses it."""
    run = uploading(server, monkeypatch, tmp_path)
    run.dep.image.sha256 = "ab" * 32
    with pytest.raises(ChecksumMismatch, match=r"so what was uploaded is not the image of this plan\.$") as e:
        run.dep._upload_iso(reuse=False)
    assert "No VM was created" in e.value.hint and run.asked[1:] == ["PUT /folder/vmdeploy-iso/", "look", "delete"]
    assert run.files == {"win-2.iso": 5} and run.dep.plan.iso_datastore_path is None


@pytest.mark.parametrize("moved", ["never", "by then", "just before the deletion"])
def test_ctrl_c_while_an_upload_gets_its_name_never_deletes_the_finished_iso(server, monkeypatch, tmp_path, capsys, moved):
    """The server may still move it, or have moved it already: under its own name it is complete, and stays."""
    def move(**k):
        if moved == "by then":
            run.files["win.iso"] = run.files.pop(run.name)
        raise KeyboardInterrupt

    def delete(name, datacenter):
        run.files["win.iso"] = run.files.pop(run.name)
        raise vim.fault.FileNotFound()

    run = uploading(server, monkeypatch, tmp_path)
    server.conn.content.fileManager.MoveDatastoreFile_Task = move
    if moved == "just before the deletion":
        server.conn.content.fileManager.DeleteDatastoreFile_Task = delete
    with pytest.raises(KeyboardInterrupt):
        run.dep._upload_iso(reuse=False)
    assert " ".join(capsys.readouterr().err.split()) == (DELETED.format(run.name) if moved == "never" else "")
    assert run.files == {"win-2.iso": 5, **({} if moved == "never" else {"win.iso": 10})} and run.dep.plan.iso_datastore_path is None


def test_an_upload_never_takes_the_name_of_a_file_that_is_there(server, monkeypatch, tmp_path):
    """An upload replaces a file of its name, and that one would be another deployment's."""
    drawn, theirs = [], f"win{isolib.UPLOADING}{'aa' * 16}.iso"
    monkeypatch.setattr(isolib.secrets, "token_hex", lambda n: drawn.append(n) or ("aa" if len(drawn) < 3 else "bb") * n)
    run = uploading(server, monkeypatch, tmp_path)
    run.files[theirs] = 7
    server.conn.content.fileManager.MoveDatastoreFile_Task = lambda **k: NS(info=NS(state="success", progress=None, result=None, error=None))
    run.dep._upload_iso(reuse=False)
    assert run.name == theirs.replace("aa", "bb") and run.files[theirs] == 7 and drawn == [16] * 3
    assert run.dep.plan.iso_datastore_path == COPY


@pytest.mark.parametrize(("stem", "start"), [("win", "win"), ("x" * 64, "x" * 64), ("x" * 300, "x" * 64), ("é" * 100, "é" * 32), ("x" + "é" * 100, "x" + "é" * 31),
                                             ("a\udcffb", "ab")], ids=["short", "just fits", "long", "two bytes each", "cut within one", "not text"])
def test_an_upload_has_a_name_that_nobody_else_has(stem, start):
    """The random part must not make a long name too long for the datastore, so the rest is cut to 64 bytes, never within a character."""
    names = [isolib.upload_name(stem, {}) for _ in range(20)]
    assert len(set(names)) == 20 and all(re.fullmatch(re.escape(start + isolib.UPLOADING) + r"[0-9a-f]{32}\.iso", n) for n in names)
    assert all(isolib.is_upload(f"vmdeploy-iso/{n}") and not isolib.is_vmdeploy_copy(f"{stem}.iso", f"vmdeploy-iso/{n}") for n in names)


UPLOAD = "vmdeploy-iso/win.vmdeploy-upload-0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d.iso"


def test_what_an_upload_left_is_not_offered_as_an_image_but_prune_deletes_it(server, monkeypatch, capsys):
    """It may be incomplete, and it may be one that another deployment is uploading right now, which `images prune` says before it asks. A datastore can
    give another path for the folder, and earlier versions gave 8 digits."""
    def at(path):
        return isolib.DatastoreIso("ds1", path, 10, {"esx1"}, 1, "DC")

    offered = []
    paths = ["vmdeploy-iso/win.iso", UPLOAD, UPLOAD.replace("vmdeploy-iso", "52f0-id"), "vmdeploy-iso/win.vmdeploy-upload-0a1b2c3d.iso", "iso/on.vmdeploy-upload-s.iso"]
    monkeypatch.setattr(isolib, "find_images", lambda dc, skipped=None: [at(p) for p in paths])
    dep = NS(inv=server.inv, p=NS(select=lambda question, choices, **k: offered.extend(c[1] for c in choices) or offered[0]))
    assert deploy.Deployment._pick_datastore_iso(dep) == COPY
    assert offered == [("DC", COPY), ("DC", "[ds1] iso/on.vmdeploy-upload-s.iso"), "__type__"]
    prune(server)
    assert "being uploaded right now" not in server.shown() and server.deleted == [COPY]
    server.deleted.clear()
    monkeypatch.setattr(isolib, "find_isos", lambda dc, skipped=None: [at(UPLOAD)])
    prune(server)
    assert "that ISO is being uploaded right now, its upload broke off, or it could not be given its own name. Keep it while somebody deploys an ISO to that datastore" in server.shown()
    [row] = [[cell.strip() for cell in line.split("│")] for line in server.out.getvalue().splitlines() if UPLOAD in line and "│" in line]
    assert row == ["", "esx1", f"[ds1] {UPLOAD}", "10 bytes", "no VM", ""]
    assert server.deleted == [f"[ds1] {UPLOAD}"]


# ------------------------------------------------------------------------------------------ an ISO copy that fails
MAY_BE = f" {COPY} may be the unfinished copy: delete it with `vmdeploy images prune` if no other deployment is using it"
UNKNOWN = f" Whether an unfinished copy is left at {COPY} could not be found out"


@pytest.mark.parametrize("fails", ["the task", "a call while it runs"])
@pytest.mark.parametrize(("there", "said"), [({"win.iso": 40}, MAY_BE), ({"win.iso": 100}, MAY_BE), ({"win-2.iso": 40}, ""), (None, UNKNOWN)])
def test_a_file_at_the_place_of_a_copy_that_failed_is_named_and_left_alone(server, monkeypatch, fails, there, said):
    """It can be what vCenter has written, or another deployment's: the name is free again once vCenter has removed its part, and stays so if it wrote
    none. A file of another size used to be deleted, and a complete one, too, when the size of the ISO could not be read."""
    listings = [{}, there]  # before the copy the name is free

    def list_folder(ds_obj, ds, folder):
        if (now := listings.pop(0)) is None:
            raise isolib.FolderListError("Could not list [ds1] vmdeploy-iso: no connection")
        return now

    def wait(task, **k):
        assert task == "copy"
        fault = vim.fault.NoDiskSpace(msg="The datastore is full.")
        if fails != "the task":
            raise fault
        failure = DeploymentError(f"Copy ISO failed: {fault.msg}")
        failure.fault = fault
        raise failure

    monkeypatch.setattr(isolib, "list_folder", list_folder)
    monkeypatch.setattr(isolib, "_size", lambda conn, dc, full: 100)
    monkeypatch.setattr(isolib, "wait_task", wait)
    fm = server.conn.content.fileManager
    fm.MakeDirectory, fm.CopyDatastoreFile_Task = lambda **k: None, lambda **k: "copy"
    with pytest.raises(DeploymentError) as e:
        isolib.ensure_copied(server.conn, "dc", "[nfs] win.iso", None, COPY)
    assert e.value.message == str(e.value) == "Copy ISO failed: The datastore is full." + said
    assert isinstance(e.value.fault, vim.fault.NoDiskSpace) and server.deleted == [] == listings


FAILED = DeploymentError("Copy ISO failed: The datastore is full." + MAY_BE)


def test_what_may_be_left_of_a_copy_is_said_before_the_iso_goes_through_this_computer(monkeypatch, capsys):
    dep, done = not_copied(monkeypatch)
    dep._copy_matches, dep._copy_through_pc_after = None, lambda e: deploy.Deployment._copy_through_pc_after(dep, e)
    monkeypatch.setattr(isolib, "ensure_copied", lambda *a, **k: (_ for _ in ()).throw(FAILED))
    deploy.Deployment._stage_iso(dep)
    said = " ".join(capsys.readouterr().err.split())
    assert f"vCenter could not copy the ISO: {FAILED.message}. The ISO is attached to" in said and done == READ_AND_UPLOADED


def test_in_a_batch_a_copy_that_fails_fails_only_the_vms_that_needed_it(server, monkeypatch):
    """It is tried once for each datastore, and each of these VMs gets the reason, with what may be left of the copy."""
    asked = []

    def copy(conn, dc, source, ds_obj, target, **k):
        asked.append((source, target))
        if ds_obj == "ds2":
            raise FAILED
        return target, "copied by vCenter, host to host"

    def slot(n, host, ds):
        return batch.Slot(n=n, i=n, target=NS(hosts=lambda dc: {host}, datastore=NS(name=ds, display_name=ds, obj=ds)), plan=NS(dc=dc, iso_datastore_path=None))

    dc = NS(obj="dc", datastores={"ds1": NS(hosts={"esx1"})})
    slots = [slot(1, "esx1", "ds1"), slot(2, "esx2", "ds2"), slot(3, "esx3", "ds3"), slot(4, "esx2", "ds2")]
    monkeypatch.setattr(isolib, "ensure_copied", copy)
    dep = object.__new__(batch.BatchDeployment)
    dep.conn, dep.view, dep.plan, dep.p = server.conn, None, None, NS(view=None)
    dep._stage_iso = lambda: setattr(dep.plan, "iso_datastore_path", COPY)
    dep._stage_isos(slots)
    assert asked == [(COPY, "[ds2] vmdeploy-iso/win.iso"), (COPY, "[ds3] vmdeploy-iso/win.iso")]
    assert [(s.status, s.step, s.error) for s in slots] == [("ready", None, None), ("failed", "Copy the ISO", FAILED.message)] * 2
    assert [s.plan.iso_datastore_path for s in slots] == [COPY, None, "[ds3] vmdeploy-iso/win.iso", None]


def test_the_folder_stays_when_its_last_copy_is_deleted(server):
    """It is empty, too, when another run has just made it and is about to put its own copy there."""
    after_destroy(server)
    prune(server)
    isocopies.delete(server.conn, server.inv, COPY, "DC")
    assert isocopies.folder_entries(server.datastore.obj, "ds1") == [] and server.deleted == [COPY] * 3


@pytest.mark.parametrize("inside", [[], ["new.iso"], None])
def test_a_folder_that_is_empty_no_longer_or_cannot_be_looked_into_is_not_deleted(server, monkeypatch, inside):
    """It is looked into again after the question about it, which may have waited for an hour."""
    monkeypatch.setattr(isocopies, "folder_entries", lambda ds_obj, ds_name: inside)
    assert isocopies.delete_empty_folder(server.conn, server.dc, "ds1", server.datastore.obj) == (inside == [])
    assert server.deleted == (["[ds1] vmdeploy-iso"] if inside == [] else [])


def test_a_server_without_privileges_is_not_asked_about_them(server, monkeypatch):
    server.sees_all = None
    monkeypatch.setattr(privileges, "none_exposed", lambda conn: True)  # a simulator
    assert isocopies.iso_usage(server.conn).doubt == ""


def snapshots(*ids):
    """A VM's snapshots, each one taken after the other."""
    tree = []
    for moid in reversed(ids):
        tree = [NS(snapshot=vim.vm.Snapshot(moid), childSnapshotList=tree)]
    return NS(rootSnapshotList=tree)


def test_a_copy_that_only_a_snapshot_refers_to_is_kept(server):
    """The drive is empty now; reverting to the snapshot would attach the ISO again, and it was gone."""
    server.vms[0]["snapshot"] = snapshots("snapshot-1", "snapshot-2")
    server.snapshots = {"snapshot-1": cdrom("[ds1] iso/other.iso"), "snapshot-2": cdrom(COPY)}
    after_destroy(server)
    prune(server)
    assert server.deleted == [] and "web01 (in a snapshot)" in server.shown()
    server.snapshots["snapshot-2"] = cdrom("[ds1] iso/other.iso")
    after_destroy(server)
    assert server.deleted == [COPY]


@pytest.mark.parametrize("what", ["read fails", "one is missing", "not shown"])
def test_snapshots_that_cannot_be_read_keep_every_copy(server, what):
    server.vms[0]["snapshot"] = snapshots("snapshot-1", "snapshot-2")
    server.snapshots = {"snapshot-1": cdrom("[ds1] iso/other.iso")}
    if what == "read fails":
        server.snapshots = None
    elif what == "not shown":  # the server does not even say whether there are any
        del server.vms[0]["snapshot"]
        server.refused = [("web01", "snapshot")]
    after_destroy(server)
    with pytest.raises(cli.typer.Exit):
        prune(server)
    assert server.deleted == [] and "web01 (its snapshots)" in server.shown()


def test_the_properties_of_known_objects_are_read_page_by_page():
    asked = []

    def page(k, token):
        return NS(objects=[NS(obj=NS(_moId=f"snapshot-{k}"), propSet=[NS(name="config", val=k)])], token=token)

    pc = NS(RetrievePropertiesEx=lambda specSet, options: asked.append(specSet[0]) or page(1, "more"),
            ContinueRetrievePropertiesEx=lambda token: asked.append(token) or page(2, None))
    objs = [vim.vm.Snapshot("snapshot-1"), vim.vm.Snapshot("snapshot-2")]
    got = inventory.properties_of(NS(content=NS(propertyCollector=pc)), vim.vm.Snapshot, objs, ["config"])
    assert got == {"snapshot-1": {"config": 1}, "snapshot-2": {"config": 2}} and asked[1] == "more"
    assert [o.obj._moId for o in asked[0].objectSet] == ["snapshot-1", "snapshot-2"]


# ------------------------------------------------------------------------------------------ an ISO that vCenter could not copy
def not_copied(monkeypatch, *, allowed=None, interactive=False):
    """A deployment that needs an ISO of another datastore, and what is read and written for it. A running VM may hold it."""
    monkeypatch.setattr(isolib, "_size", lambda conn, dc, path: 5 * 2**30)
    done = []
    dep = NS(plan=NS(iso_copy_from="[lib] iso/win.iso", iso_datastore_path=COPY, iso_copy_via_pc=False, dc=NS(obj="dc"),
                     datastore=NS(name="ds1", obj=None), iso_found_on_datastore=False),
             view=NS(note=lambda step, text, **k: ui.console.print(text, markup=False), start=lambda *a: None, begin_transfer=lambda *a: None),
             conn=None, m=NS(image=NS(fallback_via_pc=allowed)), image=NS(path=None, sha256=None), p=ui.Prompter(interactive=interactive),
             _running_vms_using=lambda path: ["db01"], _reuse_uploaded_iso_named=lambda path: False,
             _read_datastore_file=lambda path, *a, **k: done.append(f"read {path}") or "win.iso",
             _upload_iso=lambda path, **k: done.append(f"uploaded {path}"))
    return dep, done


READ_AND_UPLOADED = ["read [lib] iso/win.iso", "uploaded win.iso"]


@pytest.mark.parametrize("answer", ["yes", "no", CTRL_C])
def test_at_a_terminal_an_iso_goes_through_this_computer_only_after_a_yes(monkeypatch, capsys, answer):
    """Why vCenter could not copy it is said before the question. Without a yes, nothing is read and nothing is written."""
    asked = at_a_terminal(monkeypatch, answer)
    dep, done = not_copied(monkeypatch, interactive=True)
    stops = {"no": (DeploymentError, "The file is locked"), CTRL_C: (UserAborted, "Cancelled by user")}.get(answer)
    with pytest.raises(stops[0], match=stops[1]) if stops else contextlib.nullcontext() as e:
        deploy.Deployment._copy_through_pc_after(dep, DeploymentError("The file is locked"))
    assert asked == ["Read the ISO (5.0 GB) through this computer and upload it to ds1 instead? (slower; the result is the same) "
                     "(yes/no, suggested: yes)"]
    said = shown_before(asked[0], capsys.readouterr().err)
    assert "vCenter could not copy the ISO: The file is locked. The ISO is attached to the running VM(s) db01, whose host may hold it locked" in said
    assert (done, dep.plan.iso_copy_via_pc) == ((READ_AND_UPLOADED, True) if answer == "yes" else ([], False))
    assert answer != "no" or "No VM was created." in e.value.hint


@pytest.mark.parametrize(("allowed", "goes"), [(None, True), (True, True), (False, False)])
def test_with_yes_the_manifest_can_keep_an_iso_off_this_computer(monkeypatch, allowed, goes):
    dep, done = not_copied(monkeypatch, allowed=allowed)
    with contextlib.nullcontext() if goes else pytest.raises(DeploymentError, match="The file is locked"):
        deploy.Deployment._copy_through_pc_after(dep, DeploymentError("The file is locked"))
    assert done == (READ_AND_UPLOADED if goes else [])
