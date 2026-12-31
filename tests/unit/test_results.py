"""A batch's results file decides what is deleted and deployed later. Reading one: damaged, edited, somebody else's,
naming other files. Writing one: what it says while the batch runs, and when the batch is killed at any moment."""

import contextlib
import copy
import json
import os
import threading
from types import SimpleNamespace as NS

import pytest
from terminal import CTRL_C, at_a_terminal, shown_before
from test_deletion_safety import (
    ELSEWHERE,
    HERE,
    MARK,
    ROW,
    Server,
    batch_of,
    builder,
    results,
    run,
    said,
    uuid_of,
)

from vsphere_vm_deployment import batch, deploy, logfiles, paths, ui, vmnotes
from vsphere_vm_deployment import results as resultsfile
from vsphere_vm_deployment.errors import ConfigError, DeploymentError, UserAborted
from vsphere_vm_deployment.manifest import BatchSpec, Manifest
from vsphere_vm_deployment.profiles import Profile, ProfileStore

ONE, TWO = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"
FAILED = {"name": "web02", "status": "failed"}


@pytest.fixture
def server(monkeypatch):
    ProfileStore().save(Profile(name="lab", host="vc.example.test"), make_default=True)
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(deploy.time, "sleep", lambda s: None)
    return Server(monkeypatch)


def of_batch(batch_id):
    return MARK + f"\nbatch: {batch_id}"


# ------------------------------------------------------------------------------------------ what is read
DAMAGED = {
    "not json": "{", "empty": "", "a list": "[]", "no list of VMs": '{"batch": true}', "nested": "[" * 200_000,
    "not marked as a batch": {"batch": "yes"}, "VMs is an object": {"vms": {"web01": ROW}},
    "a VM is a string": {"vms": ["web01"]}, "no name": {"vms": [{**ROW, "name": None}]},
    "a name with a line break": {"vms": [{**ROW, "name": "web01\nweb02"}]},
    "a name that reads backwards": {"vms": [{**ROW, "name": "web\u202e10"}]}, "no status": {"vms": [{"name": "web01"}]},
    "an unknown status": {"vms": [{**ROW, "status": "ok"}]}, "an ID that is a list": {"vms": [{**ROW, "moid": ["vm-1"]}]},
    "an ID with a path": {"vms": [{**ROW, "moid": "../vm-1"}]}, "the same ID twice": {"vms": [ROW, {**ROW, "name": "x"}]},
    "an instance UUID that is none": {"vms": [{**ROW, "instance_uuid": "any"}]}, "kept: \"no\"": {"vms": [{**ROW, "kept": "no"}]},
    "an address that is none": {"vms": [{**ROW, "address": "somewhere"}]}, "a server that is none": {"vcenter_uuid": "*"},
    "two servers": {"esxi_uuid": ELSEWHERE}, "a batch ID that is none": {"batch_id": 5}, "retry_of is a list": {"retry_of": []},
    "options": {"options": {"parallel": -1}}, "image kind": {"source": {"kind": "file", "value": "x"}},
    "image checksum": {"image_sha256": "abc"}, "a date that is none": {"finished": "yesterday"},
}


@pytest.mark.parametrize("command", [["destroy", "--batch"], ["deploy", "--retry-failed"]], ids=["destroy", "retry"])
@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED.keys())
def test_a_damaged_or_edited_file_is_refused_as_a_whole(server, monkeypatch, tmp_path, command, content):
    """`destroy` read what it understood of such a file, or crashed on it, after signing in."""
    server.add("vm-1", "web01")
    f = tmp_path / "batch.json"
    if isinstance(content, dict):
        content = json.dumps({"batch": True, "datacenter": "DC", "vcenter_uuid": HERE, "vms": [ROW, FAILED], **content})
    f.write_text(content)
    r = run(*command, f, "--yes")
    assert r.exit_code == 2 and server.events == [] and isinstance(r.exception, SystemExit), r.output
    assert "batch.json" in said(r) and ("cannot be used" in said(r) or "Could not read" in said(r)
                                        or "is not a batch results file" in said(r)), r.output


def test_unusual_but_real_names_are_accepted(tmp_path):
    """A folder or datacenter may have a no-break space, or a character newer than this Python: the batch's own file
    was refused then."""
    names = {"datacenter": "Site\u00a0A", "manifest": "/home/me/lab \U0001fae9/web.yaml", "profile": "名前"}
    f = results(tmp_path, [ROW], **names)
    assert {k: resultsfile.read(f)[k] for k in names} == names


def test_what_a_file_holds_is_not_repeated_in_the_refusal(tmp_path):
    f = results(tmp_path, [{**ROW, "moid": "[red]\x1b[2J"}])
    with pytest.raises(ConfigError) as e:
        resultsfile.read(f)
    assert "entry 1 of its VMs has no valid moid" in e.value.message and "\x1b" not in e.value.message


def test_only_a_file_is_read(tmp_path):
    with pytest.raises(ConfigError, match="no such file"):
        resultsfile.read(tmp_path)
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe.json")
        with pytest.raises(ConfigError, match="no such file"):  # and does not wait for someone to write to it
            resultsfile.read(tmp_path / "pipe.json")


# ------------------------------------------------------------------------------------------ the runs it retried
def test_the_runs_a_retry_names_are_followed_back_to_the_first(server, tmp_path):
    server.add("vm-1", "web01", notes=of_batch(ONE))
    server.add("vm-2", "web02", notes=of_batch(TWO))
    results(tmp_path, [ROW, FAILED], "first.json", vcenter_uuid=HERE, batch_id=ONE)
    second = results(tmp_path, [{**ROW, "name": "web02", "moid": "vm-2"}], "second.json", vcenter_uuid=HERE, batch_id=TWO,
                     retry_of="C:\\Users\\ops\\Logs\\first.json", retry_of_id=ONE)  # another computer's path: its name counts
    r = run("destroy", "--batch", second, "--yes")
    assert r.exit_code == 0 and server.deleted == ["vm-1", "vm-2"], r.output


def _chain(tmp_path, first="first.json", rows=None, **doc):
    """A retry's file that names `first`, which lists a VM of its own."""
    folder = tmp_path / "logs"
    folder.mkdir(exist_ok=True)
    return folder, results(folder, rows or [{**ROW, "name": "web02", "moid": "vm-2"}], "second.json", vcenter_uuid=HERE,
                           **{"retry_of": first, **doc})


@pytest.mark.parametrize("where", ["absolute", "relative", "link"])
def test_a_file_outside_its_folder_is_never_followed(server, tmp_path, where):
    """An edited file could name any file on the computer or a share, and have its VMs deleted too."""
    server.add("vm-1", "web01")
    server.add("vm-2", "web02")
    outside = results(tmp_path, [ROW], "first.json", vcenter_uuid=HERE)
    folder, second = _chain(tmp_path, {"absolute": str(outside), "relative": "../first.json", "link": "link.json"}[where])
    if where == "link":
        (folder / "link.json").symlink_to(outside)
    r = run("destroy", "--batch", second, "--yes")
    assert r.exit_code == 0 and server.deleted == ["vm-2"], r.output
    assert "which is not in its folder or the log folder" in said(r)
    r = run("destroy", "--batch", outside, "--batch", second, "--yes")  # given by the user: fine
    assert server.deleted == ["vm-2", "vm-1"]


@pytest.mark.parametrize("command", [["destroy", "--batch"], ["deploy", "--local", "x.ova", "--retry-failed"]])
@pytest.mark.parametrize("problem", ["itself", "a loop", "another server", "another batch", "damaged"])
def test_runs_that_do_not_belong_together_are_refused(server, tmp_path, command, problem):
    server.add("vm-1", "web01")
    server.add("vm-2", "web02")
    folder, second = _chain(tmp_path, "second.json" if problem == "itself" else "first.json",
                            rows=[{**ROW, "name": "web02", "moid": "vm-2"}, FAILED],
                            retry_of_id=ONE if problem == "another batch" else None)
    results(folder, [ROW] if problem != "damaged" else ["web01"], "first.json",
            vcenter_uuid=ELSEWHERE if problem == "another server" else HERE,
            retry_of="second.json" if problem == "a loop" else None)
    r = run(*command, second, "--yes")
    assert r.exit_code == 2 and server.events == [] and "cannot be used" in said(r), r.output


# ------------------------------------------------------------------------------------------ is it that batch's VM?
@pytest.mark.parametrize("notes, batch_id, deleted", [
    (of_batch(ONE), ONE, True), (MARK, None, True),  # the second: a file and a VM of 0.2.0
    (of_batch(TWO), ONE, False), (MARK, ONE, False), (of_batch(ONE), None, False),
    ("batch: " + ONE + "\n\n" + of_batch(TWO), ONE, False)])  # the user's own notes are not vmdeploy's
def test_a_vm_is_deleted_only_when_its_notes_name_the_files_batch(server, tmp_path, notes, batch_id, deleted):
    """The file says vm-1 is its own; the marker alone is on every VM vmdeploy ever deployed."""
    server.add("vm-1", "web01", notes=notes)
    r = run("destroy", "--batch", results(tmp_path, [ROW], vcenter_uuid=HERE, batch_id=batch_id), "--yes")
    assert server.deleted == (["vm-1"] if deleted else []) and r.exit_code == (0 if deleted else 4), r.output
    assert deleted or "not known to be this batch's" in said(r) and "vmdeploy destroy web01 --datacenter DC" in said(r)


def test_two_batches_cannot_claim_the_same_vm(server, tmp_path):
    server.add("vm-1", "web01", notes=of_batch(ONE))
    a = results(tmp_path, [ROW], "a.json", vcenter_uuid=HERE, batch_id=ONE)
    b = results(tmp_path, [ROW], "b.json", vcenter_uuid=HERE, batch_id=TWO)
    r = run("destroy", "--batch", a, "--batch", b, "--yes")
    assert r.exit_code == 2 and server.deleted == [] and "both list the VM vm-1" in said(r)


def test_a_batchs_vms_carry_its_id(server, monkeypatch):
    dep = batch_of(server, monkeypatch, ["web01"], fmt="iso")
    builder(dep, dep.slots[0], monkeypatch).build()
    notes = server.vms["vm-new"][1]["config.annotation"]
    assert vmnotes.is_marked(notes) and vmnotes.field(notes, "batch") == dep.batch_id
    assert "batch:" not in vmnotes.build("", "x.ova", None)  # a VM deployed on its own


# ------------------------------------------------------------------------------------------ a retry's server
def retry(server, tmp_path, *, rows=(FAILED,), conflict="skip", **doc):
    f = results(tmp_path, [{**ROW, "moid": "vm-9"}, *rows], "batch-20261224-100000.json", batch_id=ONE, **doc)
    opts = deploy.DeployOptions(profile=Profile(name="lab", host="vc.example.test"), interactive=False,
                                manifest=Manifest(batch=BatchSpec(name_conflict=conflict)))
    dep = batch.BatchDeployment(opts, batch.BatchOptions(retry_file=f))
    dep.conn = server.conn
    return dep


def test_a_retry_goes_to_the_server_of_the_run_it_retries(server, tmp_path):
    retry(server, tmp_path, vcenter_uuid=HERE)._check_server()
    for interactive in (True, False):
        dep = retry(server, tmp_path, vcenter_uuid=ELSEWHERE)
        dep.p.interactive = interactive
        with pytest.raises(ConfigError, match=r"deployed to another server than vc.example.test. Nothing was changed"):
            dep._check_server()


def test_a_retry_whose_server_is_not_known_is_not_guessed(server, tmp_path):
    with pytest.raises(ConfigError, match="does not say which server"):
        retry(server, tmp_path)._check_server()
    asked = retry(server, tmp_path)  # a file of 0.2.0: the review says so
    asked.p.interactive = True  # pytest has no terminal
    asked._check_server()
    assert "Make sure that it is this one" in asked.retry_notes[0]
    server.conn.about.instanceUuid = None
    with pytest.raises(ConfigError, match="could not be read"):
        retry(server, tmp_path, vcenter_uuid=HERE)._check_server()


def test_the_review_of_a_retry_says_what_changed_since(server, tmp_path):
    dep = retry(server, tmp_path, vcenter_uuid=HERE, manifest_sha256="ab" * 32, datacenter="Old")
    dep.plan, dep.manifest_sha256 = NS(dc=server.dc), "cd" * 32
    dep._note_retry_differences()
    assert "The manifest is not the one that run used" in dep.batch_warnings[0] and "Old" in dep.batch_warnings[1]
    dep.batch_warnings, dep.manifest_sha256, dep.retry_doc["datacenter"] = [], "ab" * 32, "DC"
    dep._note_retry_differences()
    assert dep.batch_warnings == []
    dep.retry_doc.update(manifest="/x/web.yaml", manifest_sha256=None)
    dep._note_retry_differences()
    assert "is not known" in dep.batch_warnings[0]


# ------------------------------------------------------------------------------------------ a batch without an end
def unfinished(tmp_path, rows, **doc):
    return results(tmp_path, rows, vcenter_uuid=HERE, finished=None, saved="2026-12-24T10:00:00", **doc)


def test_the_vms_of_a_batch_that_may_still_run_are_not_deleted_unasked(server, monkeypatch, tmp_path):
    server.add("vm-1", "web01")
    f = unfinished(tmp_path, [{**ROW, "status": "building"}, {"name": "web02", "status": "building"}])
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 2 and server.deleted == [] and "is still running" in said(r) and "being built: web01, web02" in said(r)
    for no in ("no", CTRL_C):
        at_a_terminal(monkeypatch, ("Has that run ended", no))
        r = run("destroy", "--batch", f)
        assert r.exit_code == 130 and server.deleted == []
        assert "being built: web01, web02" in shown_before("Has that run ended, and do you want to go on?", r.output)
    at_a_terminal(monkeypatch, ("Has that run ended", "yes"), ("Permanently delete these 1 VM(s)", "yes"))
    r = run("destroy", "--batch", f)  # the VM that was being built is found by its ID; the other has none
    assert server.deleted == ["vm-1"], r.output


def test_a_retry_of_a_batch_that_may_still_run_is_not_started_unasked(server, monkeypatch, tmp_path):
    dep = retry(server, tmp_path, finished=None, vcenter_uuid=HERE)
    monkeypatch.setattr(batch.BatchDeployment, "_prepare", lambda self: pytest.fail("signed in"))
    with pytest.raises(ConfigError, match="did not finish, or is still running"):
        dep.run()


def _without_an_end(f, how):
    doc = json.loads(f.read_text(encoding="utf-8"))
    doc.pop("finished")
    f.write_text(json.dumps(doc if how == "left out" else {**doc, "finished": None}), encoding="utf-8")
    return f


@pytest.mark.parametrize("how", ["left out", "null"])
def test_a_file_that_does_not_say_when_its_batch_ended_is_not_taken_for_finished(server, monkeypatch, tmp_path, how):
    """One without the entry counted as finished, as if 0.2.0 had written such files. It always noted the end, and earlier
    versions had no batches: such a file was changed, and `--yes` went on to delete and to deploy from it."""
    server.add("vm-1", "web01")
    f = _without_an_end(results(tmp_path, [ROW], vcenter_uuid=HERE), how)
    assert not resultsfile.finished(resultsfile.read(f)) and not logfiles.read_batch(f).finished
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 2 and server.events == [] and "is still running" in said(r), r.output
    assert ("it may have been changed" in said(r)) == (how == "left out")
    at_a_terminal(monkeypatch, ("Has that run ended", "no"))
    assert run("destroy", "--batch", f).exit_code == 130 and server.deleted == []

    dep = retry(server, tmp_path, vcenter_uuid=HERE)
    _without_an_end(dep.bo.retry_file, how)
    dep = batch.BatchDeployment(dep.o, batch.BatchOptions(retry_file=dep.bo.retry_file))
    monkeypatch.setattr(batch.BatchDeployment, "_prepare", lambda self: pytest.fail("signed in"))
    with pytest.raises(ConfigError, match="did not finish, or is still running"):
        dep.run()


def test_a_file_with_an_end_is_used_without_that_question(server, tmp_path):
    server.add("vm-1", "web01")
    f = results(tmp_path, [ROW], vcenter_uuid=HERE)
    assert resultsfile.finished(resultsfile.read(f)) and logfiles.read_batch(f).finished
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 0 and server.deleted == ["vm-1"], r.output


@pytest.mark.parametrize("conflict", ["skip", "next-free"])
def test_a_vm_that_was_being_built_is_never_built_a_second_time_beside_the_first(server, tmp_path, conflict):
    """What became of it is not known: as next-free, a retry would have made web02-3 beside a half-built web02-2."""
    rows = [{"name": "web02-2", "pattern_name": "web02", "status": "building"}, {"name": "web03", "status": "building"}]
    dep = retry(server, tmp_path, rows=rows, conflict=conflict, vcenter_uuid=HERE, finished=None)
    assert dep.retry == {"web02", "web03"}
    server.add("vm-5", "web02", folder=server.other)
    server.add("vm-6", "web02-2")
    dep.assignment = [(0, k) for k in (1, 2, 3)]
    target = batch.Target(label="esx-a", host=NS(name="esx-a", cluster="C", obj=None), cluster=None, pool=None,
                          pool_path="Resources", datastore=server.ds)
    dep.targets, dep.addresses, dep.hostname_pattern = [target], None, None
    dep.b.names = ["web01", "web02", "web03"]
    plan = deploy.Plan(dc=server.dc, folder=server.lab, folder_path="/Lab")
    two, three = dep._make_slots(plan, None)
    assert (two.name, two.clash, three.name, three.clash) == ("web02-2", True, "web03", False)
    dep._check_name(two, {"web02-2": [NS(where="folder /Lab, host esx-a, ID vm-6")]})
    assert "was building it when it stopped" in two.blockers[0] and "destroy --batch" in two.blockers[0]


# ------------------------------------------------------------------------------------------ writing it
def on_disk(dep):
    return json.loads(dep.file.path.read_text(encoding="utf-8"))


def started(server, monkeypatch, names, **kw):
    dep = batch_of(server, monkeypatch, names, fmt="iso", **kw)
    dep.server_id = HERE
    dep._start_results()
    return dep


def test_the_file_is_there_before_the_first_change_and_follows_the_batch(server, monkeypatch):
    dep = started(server, monkeypatch, ["web01", "web02"])
    first = on_disk(dep)
    assert server.events == [] and first["finished"] is None and first["vcenter_uuid"] == HERE
    assert [r["status"] for r in first["vms"]] == ["not-started", "not-started"] and first["exit_code"] is None
    seen = {}

    def finish(self):
        seen.update(copy.deepcopy(on_disk(dep)))

    monkeypatch.setattr(batch, "ensure_session", lambda conn: False)
    monkeypatch.setattr(batch, "clone_session", lambda conn: conn)
    monkeypatch.setattr(batch.VmBuilder, "_stage_iso", lambda self: None)
    monkeypatch.setattr(batch.VmBuilder, "_power_and_finish", finish)
    one = dep.slots[0]
    one.row = batch.RowView(one, dep.cancel, plain=True)
    dep._build_one(one, threading.Semaphore(1), threading.Semaphore(1), threading.Semaphore(1))
    row = seen["vms"][0]  # as it was after the VM was made and before the end of its build
    assert (row["status"], row["moid"], row["instance_uuid"]) == ("building", "vm-new", uuid_of("vm-new"))
    assert batch.holds_vm(row) and on_disk(dep)["vms"][0]["status"] == "deployed"
    path = dep.file.path
    dep.slots[1].status = batch.NOT_STARTED
    doc = dep._finish()
    assert doc["results_file"] == str(path) and on_disk(dep)["finished"] and on_disk(dep)["exit_code"] == 4
    assert sorted(f.name for f in path.parent.glob("*batch*")) == [path.name]  # one file, and no temporary one


def test_a_killed_batch_can_be_deleted_from_what_it_saved(server, monkeypatch, tmp_path):
    """The file was only written at the end: a crash, a reboot or a closed window left no record of any VM."""
    dep = started(server, monkeypatch, ["web01", "web02"])
    one = dep.slots[0]
    one.status = batch.BUILDING
    b = builder(dep, one, monkeypatch)
    monkeypatch.setattr(b, "_power_and_finish", lambda: None)
    b._created(server.add("vm-7", "web01", notes=b._annotation()))  # and then the computer is switched off
    server.events.clear()
    at_a_terminal(monkeypatch, ("Has that run ended", "yes"), ("Permanently delete these 1 VM(s)", "yes"))
    r = run("destroy", "--batch", dep.file.path)
    assert r.exit_code == 0 and server.deleted == ["vm-7"], r.output


def test_the_vm_that_is_replaced_is_on_record_before_it_is_deleted(server, monkeypatch):
    server.add("vm-1", "web01")
    dep = started(server, monkeypatch, ["web01"])
    seen = []
    real = server.delete
    monkeypatch.setattr(batch.Deployment, "_destroy", lambda self, vm, what: (
        seen.append(on_disk(dep)["vms"][0]["replaced"]), real(vm)))
    builder(dep, dep.slots[0], monkeypatch).build()
    assert seen == [{"moid": "vm-1", "outcome": "unfinished"}]
    dep.save_progress()
    assert on_disk(dep)["vms"][0]["replaced"]["outcome"] == "deleted"


def test_an_error_between_the_builds_leaves_what_is_known(server, monkeypatch):
    dep = batch_of(server, monkeypatch, ["web01"])
    monkeypatch.setattr(dep, "_prepare", lambda: None)
    monkeypatch.setattr(dep, "_plan_and_review", lambda inv: None)
    monkeypatch.setattr(batch, "ensure_session", lambda conn, p=None: False)

    def execute():
        dep.slots[0].status, dep.slots[0].vm_id = batch.DEPLOYED, "vm-3"
        raise MemoryError

    monkeypatch.setattr(dep, "_execute", execute)
    with pytest.raises(MemoryError):
        dep.run()
    doc = on_disk(dep)
    assert doc["finished"] is None and doc["vms"][0]["moid"] == "vm-3"


@pytest.mark.parametrize("moment", ["write", "replace"])
def test_a_save_that_fails_leaves_the_earlier_file_whole(monkeypatch, tmp_path, moment):
    monkeypatch.setattr(batch, "log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(batch, "default_log_dir", lambda: tmp_path / "standard")
    monkeypatch.setattr(batch.time, "sleep", lambda s: None)
    f = batch.ResultsFile("batch-20261224-100000")
    path = f.write(lambda: {"n": 1})
    with monkeypatch.context() as m:
        def fail(*a, **k):
            raise OSError(28, "No space left on device")

        m.setattr(batch.os, "fsync" if moment == "write" else "replace", fail)
        assert f.write(lambda: {"n": 2}) is None
        assert json.loads(path.read_text()) == {"n": 1} and os.listdir(path.parent) == [path.name]
        assert f.write(lambda: pytest.fail("not tried again right away")) is None
    f._again = 0
    assert f.write(lambda: {"n": 3}) == path and json.loads(path.read_text()) == {"n": 3}
    with monkeypatch.context() as m:
        m.setattr(batch.os, "replace", fail)
        last = f.write(lambda: {"n": 4}, last=True)  # the end of the batch is saved somewhere
    assert last == tmp_path / "logs" / "batch-20261224-100000-2.json" and json.loads(last.read_text()) == {"n": 4}


def test_a_full_disk_leaves_no_half_a_file(monkeypatch, tmp_path):
    monkeypatch.setattr(batch, "log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(batch, "default_log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(batch.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    assert batch.save_results({"n": 1}, "batch-20261224-100000") is None and os.listdir(tmp_path / "logs") == []


def test_a_batch_that_cannot_save_says_so_before_it_starts(server, monkeypatch, capsys):
    dep = batch_of(server, monkeypatch, ["web01"])
    monkeypatch.setattr(batch, "save_results", lambda doc, stem: None)
    dep._start_results()
    assert "The results file cannot be written now" in capsys.readouterr().err


@pytest.mark.parametrize("held", [False, True])
def test_saving_from_several_builds_at_once_keeps_the_file_whole(server, monkeypatch, caplog, held):
    """Whoever reads the file meanwhile finds all VMs in it. Windows does not replace a file that is open: there, a save that meets a
    reader is left out, and so are those of the next 30 seconds (PAUSE_S). The end of the batch is saved all the same: in a new file
    if the first one is still open (`held`)."""
    names = [f"web{k:02}" for k in range(20)]
    dep, problems, done = started(server, monkeypatch, names), [], threading.Event()
    first = dep.file.path

    def read():
        for left in reversed(range(1000)):
            try:
                assert [r["name"] for r in resultsfile.read(first)["vms"]] == names
            except (AssertionError, ConfigError) as e:
                if left and os.name == "nt" and isinstance(e.__context__, PermissionError):
                    continue  # it is being replaced: for that moment, Windows lets nobody open it
                problems.append(e)
            return

    def watch():
        while not (done.is_set() or problems):
            read()

    def build(s):
        for status in (batch.BUILDING, batch.DEPLOYED):
            s.status = status
            dep.save_progress()
            read()

    threads = [threading.Thread(target=build, args=(s,)) for s in dep.slots]
    watcher = threading.Thread(target=watch, daemon=True)
    [t.start() for t in (watcher, *threads)]
    [t.join() for t in threads]
    done.set()
    watcher.join()
    left_out = "could not save the results file" in caplog.text
    assert problems == [] and (not left_out or os.name == "nt")
    assert left_out or {r["status"] for r in on_disk(dep)["vms"]} == {"deployed"}

    with first.open("rb") if held else contextlib.nullcontext(), monkeypatch.context() as m:
        if held and os.name != "nt":  # Windows refuses it by itself
            m.setattr(batch.os, "replace", lambda *a: (_ for _ in ()).throw(PermissionError(13, "Access is denied")))
        doc = dep._finish()
    last = first.with_name(f"{first.stem}-2.json") if held else first
    end = resultsfile.read(last)
    assert {**end, "results_file": str(last)} == json.loads(json.dumps(doc)) and resultsfile.finished(end)
    assert [(r["name"], r["status"]) for r in end["vms"]] == [(name, "deployed") for name in names]
    assert resultsfile.finished(resultsfile.read(first)) == (not held)  # whole too, but without the end if that is in a new file


def test_what_a_batch_writes_is_what_the_reader_accepts(server, monkeypatch, tmp_path):
    """The reader is strict: it must take every file this version writes."""
    dep = started(server, monkeypatch, ["web01", "web02", "web03"])
    one, two, three = dep.slots
    one.status, one.vm_id, one.vm_uuid, one.address = batch.PROBLEM, "vm-3", uuid_of("vm-3"), "192.0.2.41/24"
    two.status, two.error, two.hint, two.step = batch.FAILED, "line one\nline two", "a hint", "Upload disks"
    three.status = batch.SKIPPED
    path = dep._finish()["results_file"]
    doc = resultsfile.read(path)
    assert resultsfile.finished(doc) and doc["batch_id"] == dep.batch_id
    follow = batch.BatchDeployment(dep.o, batch.BatchOptions(retry_file=path))
    follow.conn, follow.image, follow.plan = server.conn, dep.image, dep.plan
    again = resultsfile.read(follow._finish()["results_file"])
    assert again["retry_of_id"] == dep.batch_id
    runs, gone = resultsfile.with_earlier(follow.file.path)
    assert [d["batch_id"] for _f, d in runs] == [follow.batch_id, dep.batch_id] and gone is None


def test_the_command_to_delete_both_runs_names_a_file_kept_elsewhere(server, monkeypatch, tmp_path, capsys):
    f = results(tmp_path, [ROW, FAILED], "mine.json", vcenter_uuid=HERE)
    dep = batch_of(server, monkeypatch, ["web02"])
    dep.retry_runs = [(f, resultsfile.read(f))]
    dep.retry_doc = dep.retry_runs[0][1]
    dep.slots[0].status, dep.slots[0].vm_id = batch.DEPLOYED, "vm-3"
    dep._finish()
    assert f"vmdeploy destroy --batch {f} --batch batch-" in " ".join(capsys.readouterr().err.split())


# ------------------------------------------------------------------------------------------ `latest` and `logs`
def test_latest_is_the_newest_batch_and_only_a_batch(tmp_path, monkeypatch):
    monkeypatch.setattr(logfiles, "log_dir", lambda: tmp_path)
    for name in ("batch-20261224-100000.json", "batch-20261224-100000-2.json", "batch-20261224-100000-10.json",
                 "batch-20261223-235959.json", "batch-zz.json", "batch-20261224-100000 copy.json"):
        (tmp_path / name).write_text("{}")
    assert [f.name for f in logfiles.batch_files()] == [
        "batch-20261224-100000-10.json", "batch-20261224-100000-2.json", "batch-20261224-100000.json",
        "batch-20261223-235959.json"]
    here = tmp_path / "here"
    here.mkdir()
    monkeypatch.chdir(here)
    (here / "latest").write_text("{}")  # `latest` was this file, if there was one
    assert logfiles.results_file(paths.Path("latest")).name == "batch-20261224-100000-10.json"


def test_logs_says_which_batch_has_no_end(monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    results(paths.log_dir(), [ROW], "batch-20261224-100000.json", finished=None,
            totals={"deployed": 1, "problem": 0})
    r = run("logs")
    assert r.exit_code == 0 and "1 of 1 (running, or stopped before its end)" in said(r)


def test_a_question_that_is_cancelled_changes_nothing(monkeypatch, tmp_path):
    p = ui.Prompter(interactive=False)
    p.interactive = True
    monkeypatch.setattr(p, "confirm", lambda *a, **k: False)
    with pytest.raises(UserAborted):
        batch.confirm_ended(p, tmp_path / "x.json", {"finished": None, "vms": []})
    batch.confirm_ended(p, tmp_path / "x.json", {"finished": "2026-12-24T10:00:00", "vms": []})  # not asked


def test_a_build_that_ends_without_a_result_is_not_called_not_started(server, monkeypatch):
    dep = started(server, monkeypatch, ["web01", "web02"])
    for s in dep.slots:
        s.status = batch.BUILDING
    dep.slots[0].vm_id = "vm-3"
    rows = dep._finish()["vms"]
    assert [(r["status"], r["kept"], r["unconfirmed"]) for r in rows] == [("failed", True, False), ("failed", False, True)]


def test_a_failing_build_is_saved_like_any_other(server, monkeypatch):
    dep = started(server, monkeypatch, ["web01"])
    s = dep.slots[0]
    b = builder(dep, s, monkeypatch)
    monkeypatch.setattr(b, "_deploy_iso", lambda: (_ for _ in ()).throw(DeploymentError("no space")))
    b.build()
    dep.save_progress()
    assert on_disk(dep)["vms"][0]["status"] == "failed" and on_disk(dep)["vms"][0]["error"] == "no space"


@pytest.mark.parametrize("row, expected", [
    ({"status": "deployed"}, "completed"),
    ({"status": "deployed", "replaced": {"outcome": "deleted"}}, "completed"),
    ({"status": "failed", "created": True}, "recoverable"), ({"status": "skipped"}, "recoverable"),
    ({"status": "not-started"}, "recoverable"),
    ({"status": "problem"}, "failed"), ({"status": "failed", "kept": True}, "failed"),
    ({"status": "failed", "cleanup_failed": True}, "failed"),
    ({"status": "failed", "replaced": {"outcome": "deleted"}}, "failed"),  # the old VM is gone for good
    ({"status": "failed", "created": True, "datastore_folder": {"outcome": "left"}}, "failed"),  # what was uploaded so far is there
    ({"status": "failed", "created": True, "datastore_folder": {"outcome": "unknown"}}, "unresolved"),
    ({"status": "failed", "created": True, "datastore_folder": {"outcome": "another word"}}, "unresolved"),
    ({"status": "failed", "cleanup_failed": True, "datastore_folder": {"outcome": "unknown"}}, "failed"),  # its VM is there
    ({"status": "failed", "replaced": {"outcome": "unfinished"}}, "unresolved"),
    ({"status": "failed", "unconfirmed": True}, "unresolved"), ({"status": "building"}, "unresolved")])
def test_what_each_result_leaves_behind(row, expected):
    from vsphere_vm_deployment.batchplan import recovery

    assert recovery(row) == expected


def test_the_summary_tells_what_a_retry_undoes_from_what_somebody_has_to_look_at(server, monkeypatch, capsys):
    dep = started(server, monkeypatch, ["web01", "web02", "web03", "web04"])
    for s in dep.slots:
        s.status, s.error = batch.FAILED, "it broke"
    dep.slots[0].cleanup_failed, dep.slots[1].unconfirmed, dep.slots[3].status = True, True, batch.SKIPPED
    doc = dep._finish()
    assert [r["recovery"] for r in on_disk(dep)["vms"]] == ["failed", "unresolved", "recoverable", "recoverable"]
    text = " ".join(capsys.readouterr().err.split())
    assert "Not undone by a retry: web01." in text and "cannot bring back a deleted VM" in text
    assert "Not known what is on the server now: web02." in text and doc["exit_code"] == 1


@pytest.mark.parametrize("left", ["unconfirmed", "cleanup_failed"])
def test_a_retry_never_builds_a_second_vm_beside_one_that_run_may_have_left(server, monkeypatch, tmp_path, left):
    """name_conflict: next-free made web02-2 next to the half-built web02 that could not be deleted."""
    dep = retry(server, tmp_path, conflict="next-free", vcenter_uuid=HERE, rows=[
        {"name": "web02", "pattern_name": "web02", "status": "failed", left: True}, FAILED])
    assert dep.half_built == {"web02": "web02"}


def test_a_results_file_that_is_not_there_is_named(tmp_path):
    for f in (tmp_path / "batch-1.json", tmp_path):  # a folder is no results file either
        with pytest.raises(ConfigError, match="there is no such file"):
            resultsfile.with_earlier(f)
