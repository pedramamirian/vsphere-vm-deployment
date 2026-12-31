"""A batch's results file decides what is deleted and deployed later. Reading one: damaged, edited, somebody else's,
naming other files. Writing one: what it says while the batch runs, and when the batch is killed at any moment."""

import contextlib
import copy
import json
import os
import threading
from pathlib import Path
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
    equip,
    plan_for,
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

ONE, TWO, THREE, FOUR = (f"aaaaaaaa-0000-4000-8000-00000000000{k}" for k in (1, 2, 3, 4))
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
    "left is one name": {"vms": [{**ROW, "left": "web02"}]}, "left has a line break": {"vms": [{**ROW, "left": ["web02\nweb03"]}]},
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


def test_a_batch_without_an_end_is_not_said_to_have_nothing_to_delete(server, monkeypatch, tmp_path):
    """Its file can be older than its VMs. With one that listed none, `destroy --batch --yes` said "nothing to delete" and ended
    with 0, without a word about the missing end."""
    server.add("vm-1", "web01", notes=of_batch(ONE))
    f = unfinished(tmp_path, [{"name": "web01", "status": "not-started"}], batch_id=ONE)
    r = run("destroy", "--batch", f, "--yes")
    assert r.exit_code == 2 and "did not finish" in said(r) and "look at `vmdeploy list`" in said(r)
    assert "nothing to delete" not in said(r)
    at_a_terminal(monkeypatch, ("Has that run ended", "no"))
    assert run("destroy", "--batch", f).exit_code == 130
    at_a_terminal(monkeypatch, ("Has that run ended", "yes"))
    r = run("destroy", "--batch", f)
    assert r.exit_code == 0 and "look at `vmdeploy list`" in " ".join(shown_before("Has that run ended", r.output).split())
    assert "lists no deployed VMs: nothing was deleted" in said(r) and server.events == []
    r = run("destroy", "--batch", results(tmp_path, [{"name": "web01", "status": "not-started"}], vcenter_uuid=HERE), "--yes")
    assert r.exit_code == 0 and "nothing was deleted" in said(r) and "vmdeploy list" not in said(r)  # one with an end: all is known


@pytest.mark.parametrize("listed", ["one VM", "one that is gone", "none"])
@pytest.mark.parametrize("ended", [False, True])
def test_a_finished_retry_does_not_hide_that_the_run_before_did_not_finish(server, tmp_path, ended, listed):
    """The retry asked whether that run is over, not whether its file has all of its VMs. `destroy --batch --yes` with the retry's
    file deletes what the files list, as before, but does not end as if nothing could be left."""
    if listed == "one VM":
        server.add("vm-1", "web01", notes=of_batch(ONE))
    server.add("vm-2", "web02", notes=of_batch(ONE))  # the first run's file does not know it
    rows = [{**ROW, "status": "not-started", "moid": None} if listed == "none" else ROW,
            {"name": "web02", "status": "not-started"}]
    first = results(tmp_path, rows, "first.json", vcenter_uuid=HERE, batch_id=ONE, **({} if ended else {"finished": None}))
    second = results(tmp_path, [{"name": "web02", "status": "skipped"}], "second.json", vcenter_uuid=HERE, batch_id=TWO,
                     retry_of="first.json", retry_of_id=ONE)
    r = run("destroy", "--batch", second, "--yes")
    assert r.exit_code == (0 if ended else 4) and server.deleted == (["vm-1"] if listed == "one VM" else []), r.output
    assert (f"{first.name}: this batch did not finish" in said(r) and "look at `vmdeploy list`" in said(r)) == (not ended)
    if listed == "one that is gone":
        assert ("Nothing to delete." if ended else "Nothing to delete among the VMs that are listed.") in said(r)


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


def earlier_runs(tmp_path, runs, missing=()):
    """The results file of the last of these runs, each a retry of the one before: (batch ID, does it have an end, what its file says
    of web02: the status, or the row, or None). The files of the `missing` ones (0 is the first) are not there any more."""
    files = []
    for k, (batch_id, ended, row) in enumerate(runs):
        files.append(results(
            tmp_path, [{**ROW, "moid": f"vm-9{k}"},
                       *([{"name": "web02", **({"status": row} if isinstance(row, str) else row)}] if row else [])],
            f"batch-20261224-10000{k}.json", vcenter_uuid=HERE, batch_id=batch_id, started=f"2026-12-24T10:00:0{k}",
            finished=f"2026-12-24T10:00:0{k}" if ended else None,
            # 0.2.0 wrote no batch IDs, and the file of the run before with its folder
            **({"retry_of": files[-1].name if batch_id else f"C:\\Logs\\{files[-1].name}", "retry_of_id": runs[k - 1][0]} if k else {})))
    for k in missing:
        files[k].unlink()
    return files[-1]


def checked_retry(server, monkeypatch, f, conflict, answers=(), problem=None):
    """A retry of the run in this results file, up to and including the pre-flight checks, and its web02. With `answers`, a person is
    there. `problem`: what is wrong with its host."""
    asked = at_a_terminal(monkeypatch, *answers) if answers else []
    opts = deploy.DeployOptions(profile=Profile(name="lab", host="vc.example.test"), interactive=bool(answers),
                                manifest=Manifest(batch=BatchSpec(name_conflict=conflict)))
    dep = batch.BatchDeployment(opts, batch.BatchOptions(retry_file=f))
    equip(dep, server, "iso")
    for check in ("_check_networks", "_check_slot_compat", "_check_host_load"):
        monkeypatch.setattr(dep, check, lambda *a: None)
    monkeypatch.setattr(dep, "_portgroup_vlans", dict)
    dep.plan, dep.b.names, dep.assignment = plan_for(server), ["web01", "web02"], [(0, 1), (0, 2)]
    dep.targets = [batch.Target(label="esx-a", host=dep.plan.host, cluster=None, pool=dep.plan.pool, pool_path="Resources",
                                datastore=server.ds, problem=problem)]
    dep.addresses = dep.hostname_pattern = None
    dep.server_id, dep.slots = HERE, dep._make_slots(dep.plan, None)
    dep._preflight()
    return dep, dep.slots[-1], asked


FIRST, SECOND, THIRD = (ONE, False, "not-started"), (TWO, True, "skipped"), (THREE, True, "skipped")
KILLED = {  # the runs before the retry, and which of their files are missing
    "the file does not know it": ([FIRST], ()), "it was being built": ([(ONE, False, "building")], ()),
    "two runs ago": ([FIRST, SECOND], ()), "being built two runs ago": ([(ONE, False, "building"), SECOND], ()),
    "three runs ago": ([FIRST, SECOND, THIRD], ()), "its file lacks the VM": ([(ONE, False, None), SECOND], ()),
    "its file is missing": ([FIRST, SECOND], (0,)),
    "the file after its own is missing": ([FIRST, SECOND, THIRD], (1,)), "both files are missing": ([FIRST, SECOND, THIRD], (0, 1)),
}


@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
@pytest.mark.parametrize("runs, missing", KILLED.values(), ids=KILLED)
def test_a_vm_that_a_killed_run_made_is_kept_unless_a_person_agrees(server, monkeypatch, tmp_path, runs, missing, conflict):
    """That run's file can be older than the VM, which can be complete and in use. `next-free` built a second one beside it. `replace`
    deleted it without a word that such a run had made it; in the second retry, with --yes, without a question. A retry that ran to
    its end settles nothing: it left that VM alone. Nor does a file that is missing."""
    server.add("vm-2", "web02", notes=of_batch(ONE))
    dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, runs, missing), conflict)
    assert s.replace_vm is None and s.plan.replace_vm is None and "(folder /Lab, host esx-a, ID vm-2)" in s.blockers[0], s.blockers
    assert len(s.blockers) == 1
    if conflict == "replace":
        by = "an earlier run may have made 'web02'" if missing else "an earlier run, which did not finish, made 'web02'"
        assert by in s.blockers[0] and "it may be complete" in s.blockers[0] and "delete it first" in s.blockers[0]
        assert (f"the results file {dep.retry_gone}, which would say so, is missing" in s.blockers[0]) == bool(missing)
        assert s.warnings == []  # not that it "will be DELETED"


@pytest.mark.parametrize("answer", ["yes", "no"])
@pytest.mark.parametrize("runs, missing", KILLED.values(), ids=KILLED)
def test_a_person_is_told_that_the_vm_may_be_complete_before_it_is_replaced(
        server, monkeypatch, tmp_path, capsys, runs, missing, answer):
    server.add("vm-2", "web02", notes=of_batch(ONE))
    question = "Delete and re-create the 1 existing VM(s) (web02)?"
    dep, s, asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, runs, missing), "replace",
                                  ("Deploy the 1 VM(s)", (question, answer)))
    with pytest.raises(UserAborted) if answer == "no" else contextlib.nullcontext():
        dep._review_plan()
    assert asked[1].startswith(question) and (s.status == "ready") == (answer == "yes") and server.deleted == []
    shown = " ".join(shown_before(question, capsys.readouterr().err).split())
    assert "will be DELETED and re-created" in shown and "it may be complete" in shown
    assert ("an earlier run may have made 'web02'" if missing else "an earlier run, which did not finish, made 'web02'") in shown
    outcomes = [("unresolved", s.status, None), ("failed", batch.FAILED, "deleted"), ("completed", batch.DEPLOYED, "deleted")]
    for recovery, s.status, s.replaced in outcomes[:1 if answer == "no" else 3]:  # it is there until it is really replaced
        assert dep._row(s)["recovery"] == recovery


@pytest.mark.parametrize("person", [True, False], ids=["a person", "--yes"])
@pytest.mark.parametrize("web02", [None, of_batch(FOUR), of_batch(TWO)], ids=["the name is free", "another batch's", "a killed run's too"])
@pytest.mark.parametrize("known, said", [
    ({"status": "building"}, "it may be complete"), ({"status": "failed", "unconfirmed": True}, "was never confirmed"),
    ({"status": "failed", "cleanup_failed": True}, "could not finish or delete it")], ids=["killed", "never confirmed", "not deleted"])
def test_nobody_gets_a_second_vm_beside_one_that_has_another_name(server, monkeypatch, tmp_path, capsys, known, said, web02, person):
    """An earlier run called its VM web02-2, and this retry replaces: it would delete web02 and make it again. A person was told of web02-2,
    but asked about web02 only. After a yes, the new file said "completed", and nothing about web02-2 any more."""
    server.add("vm-2", "web02-2", notes=of_batch(ONE))
    if web02:
        server.add("vm-1", "web02", notes=web02)
    first, left = (ONE, known["status"] == "failed", {"name": "web02-2", "pattern_name": "web02", **known}), ["web02-2"]
    f = earlier_runs(tmp_path, [first, (TWO, False, "building")] if web02 == of_batch(TWO) else [first])
    left += ["web02"] if web02 == of_batch(TWO) else []
    dep, s, _asked = checked_retry(server, monkeypatch, f, "replace", ("Cancel",) if person else ())
    assert (s.left, s.replace_vm, s.plan.replace_vm, s.warnings) == (left, None, None, [])
    with pytest.raises(UserAborted if person else ConfigError):  # there is nothing to deploy, and no question about web02
        dep._review_plan()
    shown = " ".join(capsys.readouterr().err.split())
    assert "'web02-2' (folder /Lab, host esx-a, ID vm-2)" in shown and said in shown and "will be DELETED" not in shown
    assert ("made 'web02' (folder /Lab, host esx-a, ID vm-1): it may be complete" in shown) == (len(left) == 2)
    dep._skip([s])
    row = dep._row(s)
    assert (row["pattern_name"], row["left"], row["recovery"]) == ("web02", left, "unresolved")


def test_a_retry_that_replaces_looks_at_the_vm_it_would_delete_when_a_file_is_missing(server, monkeypatch, tmp_path):
    """Whatever names the runs that are known gave their VMs."""
    server.add("vm-1", "web02", notes=of_batch(THREE))
    row = {"name": "web02-2", "pattern_name": "web02", "status": "failed"}
    f = earlier_runs(tmp_path, [(ONE, False, row), (TWO, True, row)], missing=(0,))
    _dep, s, _asked = checked_retry(server, monkeypatch, f, "replace")
    assert s.replace_vm is None and "may have made 'web02' (folder /Lab, host esx-a, ID vm-1)" in s.blockers[0]


@pytest.mark.parametrize("conflict, name, blocked, replaced", [
    ("skip", "web02", True, False), ("next-free", "web02-2", False, False), ("replace", "web02", False, True)])
@pytest.mark.parametrize("runs, missing, notes", [
    ([FIRST], (), of_batch(TWO)), ([FIRST, SECOND], (), of_batch(THREE)), ([(ONE, True, "not-started")], (), of_batch(ONE)),
    ([(ONE, True, "failed"), (TWO, True, "failed")], (), of_batch(ONE)), ([FIRST, SECOND], (0,), MARK)],
    ids=["another batch made it", "another one, two runs", "the run has an end", "both runs have an end", "not made by a batch"])
def test_every_other_vm_of_that_name_is_treated_as_before(
        server, monkeypatch, tmp_path, runs, missing, notes, conflict, name, blocked, replaced):
    server.add("vm-2", "web02", notes=notes)
    dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, runs, missing), conflict)
    assert (s.name, bool(s.blockers), s.replace_vm is not None) == (name, blocked, replaced)
    assert "earlier run" not in str(s.warnings + s.blockers) and s.left == [] and dep._row(s)["recovery"] == "recoverable"


@pytest.mark.parametrize("missing", [(), (0,)], ids=["all files are there", "the first file is missing"])
def test_a_vm_that_was_there_before_the_batch_does_not_stop_a_retry_that_builds_beside_it(server, monkeypatch, tmp_path, missing):
    """The run before gave its VM another name, because it knew that this one is somebody else's."""
    server.add("vm-1", "web02", notes=of_batch(THREE))
    row = {"name": "web02-2", "pattern_name": "web02", "status": "failed"}
    f = earlier_runs(tmp_path, [(ONE, False, {**row, "status": "not-started"}), (TWO, True, row)], missing)
    _dep, s, _asked = checked_retry(server, monkeypatch, f, "next-free")
    assert (s.name, s.blockers) == ("web02-2", [])


UNVERIFIABLE = {  # what is wrong with the runs before: (the files' changes, the first run's and the second's)
    "the second names no file": ({}, {"retry_of": None}), "the second names no batch": ({"batch_id": THREE}, {"retry_of_id": None}),
    "the second has no end and no ID": ({"finished": "2026-12-24T10:00:00", "batch_id": None},
                                        {"finished": None, "batch_id": None, "retry_of_id": None})}


@pytest.mark.parametrize("conflict", ["next-free", "replace"])
@pytest.mark.parametrize("changes", UNVERIFIABLE.values(), ids=UNVERIFIABLE)
def test_runs_that_cannot_be_told_from_the_files_are_not_taken_for_settled(server, monkeypatch, tmp_path, changes, conflict):
    server.add("vm-2", "web02", notes=of_batch(ONE))
    second = earlier_runs(tmp_path, [FIRST, SECOND])
    for f, change in zip((tmp_path / "batch-20261224-100000.json", second), changes, strict=True):
        f.write_text(json.dumps({**json.loads(f.read_text(encoding="utf-8")), **change}), encoding="utf-8")
    _dep, s, _asked = checked_retry(server, monkeypatch, second, conflict)
    assert s.replace_vm is None and s.name == ("web02" if conflict == "replace" else "web02-2") and s.left == ["web02"]
    assert "an earlier run may have made 'web02'" in s.blockers[0] and "do not show every run before this one" in s.blockers[0]


@pytest.mark.parametrize("runs, missing, kept", [
    ([FIRST], (), True), ([FIRST, SECOND], (0,), True), ([(ONE, True, "failed")], (), False)],
    ids=["a run has no end", "a file is missing", "all is known"])
def test_a_vm_that_cannot_be_read_may_be_an_earlier_runs(server, monkeypatch, tmp_path, runs, missing, kept):
    """Its Notes say which run made it, but its datastore is offline, for example."""
    server.add("vm-2", "web02", notes=None, uuid=None)
    _dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, runs, missing), "next-free")
    assert (s.left, bool(s.blockers)) == ((["web02"], True) if kept else ([], False))
    assert not kept or "it may be complete: it cannot be read" in s.blockers[0]


@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
@pytest.mark.parametrize("known", ["cleanup_failed", "unconfirmed"])
@pytest.mark.parametrize("later", [[], [SECOND], [SECOND, THIRD]], ids=["the run before", "two runs ago", "three runs ago"])
def test_a_vm_that_a_run_could_not_delete_or_lost_track_of_gets_no_second_one_beside_it(
        server, monkeypatch, tmp_path, later, known, conflict):
    """The first retry left it alone, and with that it was forgotten: the second one built web02-2. One that is known to be incomplete
    is replaced by `replace`, as the user asked. One whose creation was never confirmed is not, with --yes: nobody has looked at it."""
    server.add("vm-2", "web02", notes=of_batch(ONE))
    f = earlier_runs(tmp_path, [(ONE, True, {"status": "failed", known: True}), *later])
    dep, s, _asked = checked_retry(server, monkeypatch, f, conflict)
    dep._skip([s] if s.blockers else [])
    replaced = conflict == "replace" and known == "cleanup_failed"
    assert (s.name, bool(s.blockers), s.replace_vm is not None, s.plan.replace_vm is not None) == ("web02", not replaced, replaced, replaced)
    assert (dep._row(s)["left"], dep._row(s)["recovery"]) == (([], "recoverable") if replaced else (["web02"], "unresolved"))
    if conflict == "replace" and not replaced:
        assert "interrupted while it created 'web02' (folder /Lab, host esx-a, ID vm-2): what became of that VM was never confirmed" in s.error


def test_a_vm_that_a_run_could_not_delete_is_only_settled_when_it_is_the_one_that_is_replaced(server, monkeypatch, tmp_path):
    """Somebody moved it to another folder. In its old one, another batch's VM has the name now."""
    server.add("vm-2", "web02", notes=of_batch(ONE), folder=server.other)
    server.add("vm-1", "web02", notes=of_batch(FOUR))
    dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, [(ONE, True, {"status": "failed", "cleanup_failed": True})]), "replace")
    assert (s.replace_vm, s.plan.replace_vm, s.left) == (None, None, ["web02"])
    assert "ID vm-2), and could not finish or delete it" in s.blockers[0] and dep._row(s)["recovery"] == "unresolved"


@pytest.mark.parametrize("answer", ["yes", "no"])
@pytest.mark.parametrize("later", [[], [SECOND]], ids=["the run before", "two runs ago"])
def test_a_person_is_told_that_a_creation_was_never_confirmed_before_that_vm_is_replaced(
        server, monkeypatch, tmp_path, capsys, later, answer):
    """The question came without a word about it, and with --yes there was no question."""
    server.add("vm-2", "web02", notes=of_batch(ONE))
    f, question = earlier_runs(tmp_path, [(ONE, True, {"status": "failed", "unconfirmed": True}), *later]), "Delete and re-create the 1 existing VM(s) (web02)?"
    dep, s, asked = checked_retry(server, monkeypatch, f, "replace", ("Deploy the 1 VM(s)", (question, answer)))
    with pytest.raises(UserAborted) if answer == "no" else contextlib.nullcontext():
        dep._review_plan()
    assert asked[1].startswith(question) and (s.status == "ready") == (answer == "yes") and server.deleted == []
    shown = " ".join(shown_before(question, capsys.readouterr().err).split())
    assert "will be DELETED and re-created" in shown
    assert "interrupted while it created 'web02' (folder /Lab, host esx-a, ID vm-2): what became of that VM was never confirmed" in shown


@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
@pytest.mark.parametrize("killed", ["a run and its retry", "two retries of one run"])
def test_two_vms_that_were_left_under_two_names_are_both_remembered(server, monkeypatch, capsys, killed, conflict):
    """Two runs were killed, each with a VM for web02: web02 itself, and web02-2. The next retry named only one of them, and somebody
    deleted that one, as it said. When the files of the two runs were gone, the retry after it built another VM beside the other
    one, or deleted that with --yes, without a question."""
    server.add("vm-1", "web02", notes=of_batch(ONE))
    server.add("vm-2", "web02-2", notes=of_batch(TWO))
    zero = results(paths.log_dir(), [FAILED], "batch-20261224-100000.json", vcenter_uuid=HERE, batch_id=THREE)
    runs, siblings = [(zero, THREE)], killed == "two retries of one run"
    for batch_id, name in ((ONE, "web02"), (TWO, "web02-2")):
        of = runs[0 if siblings else -1]
        runs.append((results(paths.log_dir(), [{"name": name, "pattern_name": "web02", "status": "building"}], f"batch-20261224-10000{len(runs)}.json",
                             vcenter_uuid=HERE, batch_id=batch_id, finished=None, retry_of=of[0].name, retry_of_id=of[1]), batch_id))
    dep, s, _asked = checked_retry(server, monkeypatch, zero if siblings else runs[-1][0], conflict)
    assert s.replace_vm is None and s.plan.replace_vm is None
    dep._skip([s])
    doc = dep._finish()
    row = doc["vms"][0]
    assert (row["pattern_name"], row["left"], row["recovery"]) == ("web02", ["web02-2", "web02"], "unresolved")
    assert all(f"'{name}' (folder /Lab, host esx-a, ID {moid})" in row["error"] for name, moid in (("web02", "vm-1"), ("web02-2", "vm-2")))
    assert "Not known what is on the server now: web02-2, web02." in " ".join(capsys.readouterr().err.split())
    for f, _batch_id in runs[1:]:
        f.unlink()
    server.vms.pop("vm-2")  # somebody looked at it
    server.dc.vm_names.discard("web02-2")
    _dep, s, _asked = checked_retry(server, monkeypatch, Path(doc["results_file"]), conflict)
    assert (s.left, s.replace_vm, s.plan.replace_vm) == (["web02"], None, None) and "(folder /Lab, host esx-a, ID vm-1)" in s.blockers[0]
    assert conflict == "skip" or "an earlier run may have made 'web02'" in s.blockers[0]


def test_a_vm_that_a_person_agreed_to_replace_stays_noted_until_it_is_replaced(server, monkeypatch, capsys):
    """The batch was stopped before it came to that VM. Its file called it not started, and the next retry deleted it with --yes, without a
    question, once the file of the killed run was gone."""
    server.add("vm-2", "web02", notes=of_batch(TWO))
    earlier_runs(paths.log_dir(), [FIRST_ENDED, (TWO, False, "building")])
    dep, s, _asked = checked_retry(server, monkeypatch, paths.log_dir() / "batch-20261224-100000.json", "replace",
                                   ("Deploy the 1 VM(s)", ("Delete and re-create the 1 existing VM(s) (web02)?", "yes")))
    dep._review_plan()
    s.status = batch.NOT_STARTED
    doc = dep._finish()
    assert [doc["vms"][0][k] for k in ("status", "left", "recovery")] == ["not-started", ["web02"], "unresolved"]
    assert "Not known what is on the server now: web02." in " ".join(capsys.readouterr().err.split())
    (paths.log_dir() / "batch-20261224-100001.json").unlink()
    _dep, s, _asked = checked_retry(server, monkeypatch, Path(doc["results_file"]), "replace")
    assert s.replace_vm is None and "an earlier run may have made 'web02'" in s.blockers[0]


@pytest.mark.parametrize("missing", [False, True], ids=["all files are there", "the first file is missing"])
@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
def test_what_a_killed_run_left_open_stays_open_in_every_later_retry(server, monkeypatch, capsys, conflict, missing):
    """Each retry here runs to its end and writes its own file. That file said that web02 only has to be run again, and the next retry
    knew no more than that."""
    killed = started(server, monkeypatch, ["web01", "web02"])
    server.add("vm-2", "web02", notes=of_batch(killed.batch_id))  # made after the last save
    f, batches = killed.file.path, {killed.batch_id}
    for generation in range(4):
        dep, web02, _asked = checked_retry(server, monkeypatch, f, conflict)
        assert web02.blockers and web02.replace_vm is None and dep.slots[0].blockers == [], generation
        dep.file = batch.ResultsFile(f"batch-20261224-20000{generation}")  # each run starts at a time of its own
        dep._skip([web02])
        dep.slots[0].status, dep.slots[0].error = batch.FAILED, "the upload broke off"  # so there is something to retry
        doc = dep._finish()
        assert (doc["vms"][1]["name"], doc["vms"][1]["status"], doc["vms"][1]["recovery"]) == ("web02", "skipped", "unresolved")
        assert "Not known what is on the server now: web02." in " ".join(capsys.readouterr().err.split())
        if missing and generation == 0:
            f.unlink()
        f = Path(doc["results_file"])
        batches.add(resultsfile.read(f)["batch_id"])
    assert len(batches) == 5 and server.deleted == [] and "vm-2" in server.vms


@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
def test_a_later_retry_looks_for_that_vm_by_the_name_it_has(server, monkeypatch, tmp_path, conflict):
    """`next-free` called it web02-2, because web02 is somebody else's. Each retry notes that name in its own file, also when it
    leaves the VM out for another reason: once the first file is missing, nothing else leads to it."""
    server.add("vm-1", "web02", notes=of_batch(THREE))
    server.add("vm-2", "web02-2", notes=of_batch(ONE))
    f = first = earlier_runs(tmp_path, [(ONE, False, {"name": "web02-2", "pattern_name": "web02", "status": "not-started"})])
    for problem in (None, "esx-a is in maintenance mode", None):
        dep, s, _asked = checked_retry(server, monkeypatch, f, conflict, problem=problem)
        assert s.replace_vm is None and (problem or "'web02-2' (folder /Lab, host esx-a, ID vm-2)") in " ".join(s.blockers)
        dep._skip(dep.slots)
        doc = dep._finish()
        assert [(r["name"], r["pattern_name"], r["recovery"]) for r in doc["vms"]] == [("web02-2", "web02", "unresolved")]
        first.unlink(missing_ok=True)
        f = Path(doc["results_file"])


FIRST_ENDED = (ONE, True, "failed")
AGAIN = {  # the runs so far, which one's file is given again, and which one was killed after it had made web02
    "it was being built": ([FIRST_ENDED, (TWO, False, "building")], 0, TWO), "its file does not know it": (
        [FIRST_ENDED, (TWO, False, "not-started")], 0, TWO), "its file says deployed": ([FIRST_ENDED, (TWO, False, "deployed")], 0, TWO),
    "its file says problem": ([FIRST_ENDED, (TWO, False, "problem")], 0, TWO), "its file lacks it": ([FIRST_ENDED, (TWO, False, None)], 0, TWO),
    "a retry of a retry": ([FIRST_ENDED, (TWO, True, "failed"), (THREE, False, "building")], 0, THREE),
    "the file of a retry": ([FIRST_ENDED, (TWO, True, "failed"), (THREE, False, "building")], 1, THREE),
    "a retry after it has an end": ([FIRST_ENDED, (TWO, False, "building"), (THREE, True, "skipped")], 0, TWO),
    "the first run was made with 0.2.0": ([(None, True, "failed"), (TWO, False, "building")], 0, TWO)}


@pytest.mark.parametrize("conflict", ["skip", "next-free", "replace"])
@pytest.mark.parametrize("runs, given, killed", AGAIN.values(), ids=AGAIN)
def test_the_same_command_after_a_killed_retry_leaves_its_vm_alone(server, monkeypatch, runs, given, killed, conflict):
    """It names the file of the run before, which does not know the VMs of the retry that was killed: `next-free` built others beside
    them, and `replace` deleted them, with --yes without a question. That retry's file is in the log folder."""
    server.add("vm-2", "web02", notes=of_batch(killed))
    earlier_runs(paths.log_dir(), runs)
    f = paths.log_dir() / f"batch-20261224-10000{given}.json"
    f.write_text(f.read_text(encoding="utf-8").replace('"deployed"', '"failed"'), encoding="utf-8")  # web01, so it is retried too
    dep, s, _asked = checked_retry(server, monkeypatch, f, conflict)
    assert s.replace_vm is None and s.left == ["web02"] and "(folder /Lab, host esx-a, ID vm-2)" in s.blockers[0]
    assert conflict == "skip" or "an earlier run, which did not finish, made 'web02'" in s.blockers[0]
    assert dep._row(s)["recovery"] == "unresolved"
    assert [(x.name, x.blockers, x.left) for x in dep.slots[:-1]] == [("web01", [], [])]  # and that one is built


def test_a_person_can_replace_the_vm_of_a_killed_retry_and_is_told(server, monkeypatch):
    server.add("vm-2", "web02", notes=of_batch(TWO))
    earlier_runs(paths.log_dir(), AGAIN["its file says deployed"][0])
    question = "Delete and re-create the 1 existing VM(s) (web02)?"
    dep, s, _asked = checked_retry(server, monkeypatch, paths.log_dir() / "batch-20261224-100000.json", "replace",
                                   ("Deploy the 1 VM(s)", (question, "no")))
    assert s.replace_vm is not None and "made 'web02' (folder /Lab, host esx-a, ID vm-2): it may be complete" in s.warnings[-1]
    with pytest.raises(UserAborted):
        dep._review_plan()


@pytest.mark.parametrize("given", [0, 2], ids=["the first file again", "the last retry's"])
def test_a_retry_that_says_unresolved_is_believed_when_the_killed_ones_file_is_gone(server, monkeypatch, given):
    """The first retry was killed, the second one was given the first run's file again, and left that VM alone. Nothing but its file
    says so now."""
    server.add("vm-2", "web02", notes=of_batch(TWO))
    first = earlier_runs(paths.log_dir(), [FIRST_ENDED])
    results(paths.log_dir(), [{"name": "web02", "status": "skipped", "recovery": "unresolved"}], "batch-20261224-100002.json",
            vcenter_uuid=HERE, batch_id=THREE, retry_of=first.name, retry_of_id=ONE)
    for conflict in ("next-free", "replace"):
        _dep, s, _asked = checked_retry(server, monkeypatch, paths.log_dir() / f"batch-20261224-10000{given}.json", conflict)
        assert s.replace_vm is None and "an earlier run may have made 'web02'" in s.blockers[0], conflict
        assert "do not show every run before this one" in s.blockers[0]


def test_a_vm_that_was_left_alone_says_nothing_about_the_others(server, monkeypatch):
    """web02 is the killed retry's. web01 is another batch's, and this one replaces it, as the user asked: the killed retry had it on
    its list too, but did not make it."""
    server.add("vm-1", "web01", notes=of_batch(FOUR))
    server.add("vm-2", "web02", notes=of_batch(TWO))
    first = {"retry_of": "batch-20261224-100000.json", "retry_of_id": ONE}
    for k, (web01, web02, doc) in enumerate([
            ("failed", {"status": "failed"}, {"batch_id": ONE}), ("not-started", {"status": "building"}, {"batch_id": TWO, "finished": None, **first}),
            ("failed", {"status": "skipped", "recovery": "unresolved"}, {"batch_id": THREE, **first})]):
        f = results(paths.log_dir(), [{"name": "web01", "status": web01}, {"name": "web02", **web02}], f"batch-20261224-10000{k}.json",
                    vcenter_uuid=HERE, **doc)
    dep, web02, _asked = checked_retry(server, monkeypatch, f, "replace")
    assert (web02.replace_vm, web02.left) == (None, ["web02"]) and dep.slots[0].replace_vm is not None
    assert (dep.slots[0].blockers, dep.slots[0].left) == ([], [])


UUID = uuid_of("vm-2")
OLDER = {  # the runs, of which the last one deployed web02 (ID vm-2), whose file is given instead of its own, and what web02's Notes say now
    "the run before": ([FIRST_ENDED, (TWO, True, {"status": "deployed", "moid": "vm-2", "instance_uuid": UUID})], 0, of_batch(TWO)),
    "deployed with a problem": ([FIRST_ENDED, (TWO, True, {"status": "problem", "moid": "vm-2", "instance_uuid": UUID})], 0, of_batch(TWO)),
    "its Notes were changed": ([FIRST_ENDED, (TWO, True, {"status": "deployed", "moid": "vm-2", "instance_uuid": UUID})], 0, MARK),
    "it was called web02-2 then": ([FIRST_ENDED, (TWO, True, {"name": "web02-2", "pattern_name": "web02", "status": "deployed", "moid": "vm-2",
                                                              "instance_uuid": UUID})], 0, MARK),
    "it had another ID then": ([FIRST_ENDED, (TWO, True, {"status": "deployed", "moid": "vm-8", "instance_uuid": UUID})], 0, of_batch(TWO)),
    "the first of three runs": ([FIRST_ENDED, (TWO, True, "failed"), (THREE, True, "deployed")], 0, of_batch(THREE)),
    "the second of three runs": ([FIRST_ENDED, (TWO, True, "failed"), (THREE, True, "deployed")], 1, of_batch(THREE)),
    "a run that was killed": ([(ONE, False, "not-started"), (TWO, True, "deployed")], 0, of_batch(TWO)),
    "all runs were made with 0.2.0": ([(None, True, "failed"), (None, True, "failed"), (None, True, {"status": "deployed", "moid": "vm-2"})], 0, MARK)}


def older_file(name):
    runs, given, notes = OLDER[name]
    earlier_runs(paths.log_dir(), runs)
    return paths.log_dir() / f"batch-20261224-10000{given}.json", paths.log_dir() / f"batch-20261224-10000{len(runs) - 1}.json", notes


@pytest.mark.parametrize("name", OLDER)
def test_an_older_file_does_not_delete_what_another_retry_has_deployed(server, monkeypatch, name):
    """In that file, web02 failed. `--replace --yes` deleted what the last retry had deployed since, without a question."""
    f, last, notes = older_file(name)
    server.add("vm-2", "web02", notes=notes)
    dep, s, _asked = checked_retry(server, monkeypatch, f, "replace")
    assert (s.replace_vm, s.plan.replace_vm, s.left, s.warnings) == (None, None, ["web02"], [])
    assert f"another retry of this batch ({last.name}) has deployed 'web02' (folder /Lab, host esx-a, ID vm-2). Retry with that" in s.blockers[0]
    dep._skip([s])
    row = dep._row(s)
    assert (row["left"], row["recovery"]) == (["web02"], "recoverable")  # what it is, is known


def test_what_another_retry_has_deployed_stays_noted_when_its_file_is_gone(server, monkeypatch, capsys):
    f, last, notes = older_file("the run before")
    server.add("vm-2", "web02", notes=notes)
    dep, s, _asked = checked_retry(server, monkeypatch, f, "replace")
    dep._skip([s])
    doc = dep._finish()
    assert "Not known what is on the server" not in capsys.readouterr().err
    last.unlink()
    _dep, s, _asked = checked_retry(server, monkeypatch, Path(doc["results_file"]), "replace")
    assert s.replace_vm is None and "an earlier run may have made 'web02'" in s.blockers[0]


@pytest.mark.parametrize("answer", ["yes", "no"])
def test_a_person_can_replace_what_another_retry_has_deployed_and_is_told(server, monkeypatch, capsys, answer):
    f, last, notes = older_file("the run before")
    server.add("vm-2", "web02", notes=notes)
    question = "Delete and re-create the 1 existing VM(s) (web02)?"
    dep, s, _asked = checked_retry(server, monkeypatch, f, "replace", ("Deploy the 1 VM(s)", (question, answer)))
    with pytest.raises(UserAborted) if answer == "no" else contextlib.nullcontext():
        dep._review_plan()
    assert (s.replace_vm is not None, s.status == "ready") == (True, answer == "yes") and server.deleted == []
    shown = " ".join(shown_before(question, capsys.readouterr().err).split())
    assert "will be DELETED and re-created" in shown and f"another retry of this batch ({last.name}) has deployed 'web02'" in shown


@pytest.mark.parametrize("person", [True, False], ids=["a person", "--yes"])
@pytest.mark.parametrize("name", ["web02-2", "web02"], ids=["it has another name", "it was deleted since"])
def test_an_older_file_replaces_no_other_vm_either_for_one_that_another_retry_has_deployed(server, monkeypatch, capsys, name, person):
    """web02 is another batch's. `--replace --yes` deleted it, to build a VM that the last retry had already deployed."""
    server.add("vm-2", "web02", notes=of_batch(FOUR))
    earlier_runs(paths.log_dir(), [FIRST_ENDED, (TWO, True, {"name": name, "pattern_name": "web02", "status": "deployed", "moid": "vm-7",
                                                             "instance_uuid": uuid_of("vm-7")})])
    question = "Delete and re-create the 1 existing VM(s) (web02)?"
    dep, s, _asked = checked_retry(server, monkeypatch, paths.log_dir() / "batch-20261224-100000.json", "replace",
                                   ("Deploy the 1 VM(s)", (question, "yes")) if person else ())
    known = f"another retry of this batch (batch-20261224-100001.json) has deployed '{name}' (ID vm-7)"
    if person:
        assert dep._review_plan() is True and s.replace_vm is not None
        assert known in " ".join(shown_before(question, capsys.readouterr().err).split())
        s.status, s.replaced = batch.FAILED, "unfinished"  # Ctrl+C while the server deleted web02
        dep._finish()
        assert "Not known what is on the server now: web02" in capsys.readouterr().err
        return
    assert (s.replace_vm, s.plan.replace_vm, s.left) == (None, None, [name]) and known in s.blockers[0]
    dep._skip([s])  # and the retry after this one, with its file, does not either
    _dep, s, _asked = checked_retry(server, monkeypatch, Path(dep._finish()["results_file"]), "replace")
    assert (s.replace_vm, s.left) == (None, [name]) and known in s.blockers[0]


@pytest.mark.parametrize("deployed, now, last, replaced", [
    ({"moid": "vm-2", "instance_uuid": uuid_of("vm-7")}, THREE, {"status": "failed", "kept": True, "moid": "vm-2"}, True),
    ({"moid": "vm-7", "instance_uuid": uuid_of("vm-7")}, FOUR, {"status": "skipped"}, False),
    ({"moid": "vm-2", "instance_uuid": uuid_of("vm-2")}, TWO, {"status": "failed", "name": "web02-2", "pattern_name": "web02"}, False)],
    ids=["it was tried again, and failed", "it was not tried again", "the one that was deployed is still there"])
def test_a_file_that_knows_of_a_later_try_is_not_out_of_date(server, monkeypatch, deployed, now, last, replaced):
    """The first retry deployed web02. Somebody deleted it, or did not, and gave the first run's file again. This is the file of that
    second retry. If it failed at web02 later, the VM that it kept is replaced as usual, also when that has the first one's ID (on ESXi)."""
    server.add("vm-2", "web02", notes=of_batch(now))
    earlier_runs(paths.log_dir(), [FIRST_ENDED, (TWO, True, {"status": "deployed", **deployed})])
    f = results(paths.log_dir(), [{"name": "web02", **last}], "batch-20261224-100002.json", vcenter_uuid=HERE, batch_id=THREE,
                started="2026-12-24T10:00:02", retry_of="batch-20261224-100000.json", retry_of_id=ONE)
    dep, s, _asked = checked_retry(server, monkeypatch, f, "replace")
    assert (s.replace_vm is not None, s.plan.replace_vm is not None, s.blockers == []) == (replaced, replaced, replaced)
    assert replaced or "another retry of this batch (batch-20261224-100001.json) has deployed 'web02'" in s.blockers[0]
    if replaced:
        assert dep._review_plan() is True and s.status == "ready"


def test_of_two_retries_at_the_same_time_the_one_that_deployed_it_counts(server, monkeypatch):
    """It began earlier and ended later than the one that failed at web02 and kept it. This is the file of that one."""
    server.add("vm-2", "web02", notes=of_batch(THREE))
    of_first = {"vcenter_uuid": HERE, "retry_of": earlier_runs(paths.log_dir(), [FIRST_ENDED]).name, "retry_of_id": ONE}
    results(paths.log_dir(), [{"name": "web02-2", "pattern_name": "web02", "status": "deployed", "moid": "vm-7"}], "batch-20261224-100001.json",
            batch_id=TWO, started="2026-12-24T10:00:01", finished="2026-12-24T10:09:00", **of_first)
    f = results(paths.log_dir(), [{"name": "web02", "status": "failed", "kept": True, "moid": "vm-2"}], "batch-20261224-100002.json",
                batch_id=THREE, started="2026-12-24T10:00:02", finished="2026-12-24T10:05:00", **of_first)
    _dep, s, _asked = checked_retry(server, monkeypatch, f, "replace")
    assert s.replace_vm is None and "another retry of this batch (batch-20261224-100001.json) has deployed 'web02-2' (ID vm-7)" in s.blockers[0]


def test_next_free_builds_another_vm_beside_one_that_another_retry_has_deployed(server, monkeypatch):
    """As beside any other VM of that name: nothing is deleted."""
    f, _last, notes = older_file("the run before")
    server.add("vm-2", "web02", notes=notes)
    dep, s, _asked = checked_retry(server, monkeypatch, f, "next-free")
    assert (s.name, s.replace_vm, s.blockers, s.left, dep._row(s)["left"]) == ("web02-2", None, [], [], [])


@pytest.mark.parametrize("notes, first, other", [
    (of_batch(FOUR), {}, None), (MARK, {}, None), (of_batch(ONE), {"kept": True, "moid": "vm-2"}, None),
    (of_batch(ONE), {"cleanup_failed": True, "moid": "vm-2"}, None), (of_batch(TWO), {}, {"status": "failed", "kept": True, "moid": "vm-2"})],
    ids=["another batch's", "deployed on its own", "it failed and was kept", "it failed and could not be deleted", "it failed in another retry"])
def test_yes_still_replaces_a_vm_about_which_nothing_is_open(server, monkeypatch, notes, first, other):
    server.add("vm-2", "web02", notes=notes)
    earlier_runs(paths.log_dir(), [(ONE, True, {"status": "failed", **first}), *([(TWO, True, other)] if other else [])])
    dep, s, _asked = checked_retry(server, monkeypatch, paths.log_dir() / "batch-20261224-100000.json", "replace")
    assert dep._review_plan() is True and s.status == "ready" and (s.left, s.blockers) == ([], [])
    builder(dep, s, monkeypatch).build()
    assert server.deleted == ["vm-2"]


@pytest.mark.parametrize("conflict, name, replaced", [("next-free", "web02-2", False), ("replace", "web02", True)])
@pytest.mark.parametrize("other", [
    {}, {"retry_of_id": THREE}, {"retry_of_id": ONE, "vcenter_uuid": "*"}, {"retry_of_id": ONE, "name": "batch-20261221-100000.json"},
    {"retry_of_id": ONE, "offline": True}],
    ids=["another batch", "a retry of another batch", "a damaged file", "a file from days before", "no log folder"])
def test_what_else_is_in_the_log_folder_changes_nothing(server, monkeypatch, tmp_path, other, conflict, name, replaced):
    server.add("vm-2", "web02", notes=of_batch(TWO))
    other = dict(other)
    file, offline = other.pop("name", "batch-20261224-110000.json"), other.pop("offline", False)
    results(paths.log_dir(), [{"name": "web02", "status": "deployed"}], file, **{"vcenter_uuid": HERE, "batch_id": TWO, "finished": None, **other})
    if offline:
        monkeypatch.setattr(logfiles, "log_dir", lambda: (_ for _ in ()).throw(OSError("the share is offline")))
    _dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, [FIRST_ENDED]), conflict)
    assert (s.name, s.replace_vm is not None, s.blockers, s.left) == (name, replaced, [], [])


@pytest.mark.parametrize("missing", [(), (0,)], ids=["all files are there", "the first file is missing"])
def test_the_notes_of_all_vms_are_read_only_when_a_killed_run_can_have_made_one(server, monkeypatch, tmp_path, missing):
    monkeypatch.setattr(batch, "existing_vms", lambda *a: pytest.fail("there is no VM of that name"))
    _dep, s, _asked = checked_retry(server, monkeypatch, earlier_runs(tmp_path, [FIRST, SECOND], missing), "skip")
    assert (s.name, s.blockers) == ("web02", [])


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


@pytest.mark.parametrize("refused", [0, 4])  # so often, as Windows does while somebody reads the file
def test_the_vm_that_is_replaced_is_on_record_before_it_is_deleted(server, monkeypatch, refused):
    server.add("vm-1", "web01")
    dep = started(server, monkeypatch, ["web01"])
    seen, refusals, replace = [], [PermissionError(13, "Access is denied")] * refused, os.replace
    monkeypatch.setattr(batch.os, "replace", lambda *a: (_ for _ in ()).throw(refusals.pop()) if refusals else replace(*a))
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


def test_a_save_that_waits_for_its_turn_writes_what_is_true_then(server, monkeypatch):
    """Every build saves, and so does the batch itself: a state from before the wait would replace a newer one."""
    dep, asked = started(server, monkeypatch, ["web01"]), threading.Event()
    now, saver = dep._results, threading.Thread(target=dep.save_progress)
    monkeypatch.setattr(dep, "_results", lambda *a: (asked.set(), now(*a))[1])
    with dep.file.lock:
        saver.start()
        assert not asked.wait(0.2)
        dep.slots[0].status = batch.BUILDING
    saver.join()
    assert asked.is_set() and on_disk(dep)["vms"][0]["status"] == "building"


@pytest.fixture
def saves(monkeypatch, tmp_path):
    """A results file with a first content, on a clock set by hand. `made`: the new file of each try to replace it, `slept`: the
    waits between the tries. `why`: the error of the first `times` tries with each new file."""
    s = NS(now=1000.0, slept=[], made=[], why=None, times=99, replace=os.replace)

    def replace(new, old):
        s.made.append(new)
        if s.why and s.made.count(new) <= s.times:
            raise s.why
        return s.replace(new, old)

    monkeypatch.setattr(batch, "log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(batch.time, "monotonic", lambda: s.now)
    monkeypatch.setattr(batch.time, "sleep", lambda seconds: s.slept.append(seconds))
    monkeypatch.setattr(batch.os, "replace", replace)
    s.file = batch.ResultsFile("batch-20261224-100000")
    s.path = s.file.write(lambda: {"n": 1})
    return s


def test_a_refused_save_is_tried_again_soon_and_a_limited_number_of_times(saves, caplog):
    """Windows refuses at once, and only while somebody has the file open. A pause of 30 seconds left out all that happened."""
    f, saves.why = saves.file, PermissionError(13, "Access is denied")
    for later, tries, waits in ((0, 5, True), (0.1, 1, False), (f.REFUSED_S - 0.05, 5, True), (0.1, 1, False)):
        saves.now += later  # what happens before the batch makes up for it is tried once: builds do not wait one after the other
        saves.made, saves.slept = [], []
        assert f.write(lambda: {"n": 2}) is None and len(saves.made) == tries and (0 < sum(saves.slept) < 1) == waits
        assert 0 < f.make_up_at - saves.now <= f.REFUSED_S <= 5
    assert caplog.text.count("could not save the results file") == 1  # said once, not at every try
    assert json.loads(saves.path.read_text()) == {"n": 1} and os.listdir(saves.path.parent) == [saves.path.name]
    saves.why = None
    assert f.write(lambda: {"n": 3}) == saves.path and json.loads(saves.path.read_text()) == {"n": 3} and f.make_up_at == 0


def test_a_save_waits_for_a_virus_scanner_that_opens_every_new_file(saves):
    """Windows refuses it then too. One that made another new file for each try would never get through."""
    saves.why, saves.times = PermissionError(13, "Access is denied"), 2
    assert saves.file.write(lambda: {"n": 2}) == saves.path and len(saves.made) == 3 and len(set(saves.made)) == 1
    assert json.loads(saves.path.read_text()) == {"n": 2} and saves.file.make_up_at == 0


def test_a_save_that_fails_otherwise_is_not_tried_again_before_the_pause_is_over(saves):
    """A share that does not answer can take long at each try, and all builds wait for that: as before."""
    f, saves.why = saves.file, OSError(28, "No space left on device")
    for n in (1, 2):
        assert f.write(lambda: {"n": 2}) is None and len(saves.made) == n and saves.slept == [] and f.make_up_at == 0
        saves.now += f.PAUSE_S - 0.1
        assert f.write(lambda: pytest.fail("not tried again right away")) is None
        saves.now += 0.2


def test_a_refused_save_is_made_up_for_while_nothing_else_happens(server, monkeypatch):
    """The next one came only when another VM started, existed or ended, which can take many minutes. Here somebody reads the file
    at the moment the only VM is made: once they are done, the file has the VM, long before the build ends."""
    dep, replace, reader, seen = started(server, monkeypatch, ["web01"]), os.replace, [], {}
    monkeypatch.setattr(batch.ResultsFile, "REFUSED_S", 0.01)
    if os.name != "nt":  # Windows refuses it by itself
        monkeypatch.setattr(batch.os, "replace", lambda *a: (
            (_ for _ in ()).throw(PermissionError(13, "Access is denied")) if reader and not reader[0].closed else replace(*a)))

    class Builder:
        def __init__(self, parent, slot, release, uploads):
            self.slot = slot

        def build(self):
            self.slot.vm_id, self.slot.vm_uuid = "vm-7", uuid_of("vm-7")
            reader.append(dep.file.path.open("rb"))
            with reader[0]:
                dep.save_progress()
                assert dep.file.make_up_at and on_disk(dep)["vms"][0]["moid"] is None
            for _ in range(1000):
                if not dep.file.make_up_at:
                    break
                threading.Event().wait(0.01)
            seen.update(on_disk(dep)["vms"][0])
            self.slot.status = batch.DEPLOYED

    monkeypatch.setattr(batch, "VmBuilder", Builder)
    dep._execute()
    assert (seen["status"], seen["moid"]) == ("building", "vm-7") and on_disk(dep)["vms"][0]["status"] == "deployed"


class OneBuild:
    """Stands in for the build of a batch's only VM, on a clock set by hand: the VM exists after a moment, and another program opens
    the results file then, for `held` seconds. The build lasts until the file is right again, or for `lasts` seconds."""

    def __init__(self, dep, monkeypatch, held, lasts):
        self.dep, self.now, self.held, self.lasts, self.free, self.right = dep, 1000.0, held, lasts, 0.0, None
        self.waits, self.tries, self.made, self.over = [], [], threading.Event(), threading.Event()
        replace, save, wait, build = os.replace, dep.save_progress, batch.wait, self

        def refused(new, old):
            self.tries.append(self.over.is_set())
            if self.now < self.free:
                raise PermissionError(13, "Access is denied")
            replace(new, old)

        def timed():
            before = self.now
            save()
            self.waits.append(self.now - before)

        def passes(pending, timeout, return_when):
            assert self.made.wait(10)
            if self.right is None and on_disk(dep)["vms"][0]["moid"]:
                self.right = self.now
            if self.right is None and self.now < self.free - self.held + self.lasts:
                self.now += timeout
                return set(), pending
            self.over.set()
            return wait(pending, return_when=return_when)

        class Builder:
            def __init__(self, parent, slot, release, uploads):
                self.slot = slot

            def build(self):
                self.slot.vm_id, self.slot.vm_uuid = "vm-7", uuid_of("vm-7")
                build.free = build.now + build.held
                dep.save_progress()
                build.made.set()
                assert build.over.wait(10)
                self.slot.status = batch.DEPLOYED

        monkeypatch.setattr(batch.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(batch.time, "sleep", lambda seconds: setattr(self, "now", self.now + seconds))
        monkeypatch.setattr(batch.os, "replace", refused)
        monkeypatch.setattr(batch, "keep_alive", lambda conn: None)
        monkeypatch.setattr(dep, "save_progress", timed)
        monkeypatch.setattr(batch, "wait", passes)
        monkeypatch.setattr(batch, "VmBuilder", Builder)
        dep._execute()


@pytest.mark.parametrize("held", [0.5, 3, 10, 60])
def test_the_file_is_right_again_soon_after_another_program_lets_go(server, monkeypatch, held):
    """What the tries are laid out for, on a disk that takes no time: within 3 seconds, and no save holds up a build for more than
    one. That is a target, not a promise: a slow disk, a busy computer or a share can add to it."""
    b = OneBuild(started(server, monkeypatch, ["web01"]), monkeypatch, held, lasts=held + 30)
    assert b.right is not None and b.right - b.free <= 3 and max(b.waits) <= 1, (b.right, b.free, b.waits)


def test_a_batch_whose_last_vm_has_ended_does_not_go_on_saving(server, monkeypatch):
    """Its end is saved next, by itself. The file is still open here, so that a save is due."""
    dep = started(server, monkeypatch, ["web01"])
    b = OneBuild(dep, monkeypatch, held=1000, lasts=20)
    assert dep.file.make_up_at and b.right is None and b.tries.count(False) > 5
    assert b.tries.count(True) <= 5  # those of the build itself, as it ends
    b.now, before = b.now + 100, len(b.tries)  # long due
    monkeypatch.setattr(batch, "wait", lambda pending, **kw: (pending, set()))
    dep.slots[0].status = "ready"
    monkeypatch.setattr(dep, "_build_one", lambda *a: None)
    dep._execute()
    assert len(b.tries) == before


@pytest.mark.parametrize("held", [False, True])
def test_nothing_is_saved_after_the_end_of_the_batch(server, monkeypatch, held):
    """A save that was still due, or a late one, would take the end out of the file again: as if the batch had not finished. `held`:
    the first file is still open, and the end is in a new one."""
    dep, replace = started(server, monkeypatch, ["web01"]), os.replace
    first = dep.file.path
    dep.slots[0].status, dep.slots[0].vm_id, dep.file.make_up_at = batch.DEPLOYED, "vm-3", 1.0
    with monkeypatch.context() as m:
        if held:
            m.setattr(batch.os, "replace", lambda new, old: (_ for _ in ()).throw(PermissionError(13, "Access is denied")))
        last = Path(dep._finish()["results_file"])
    assert (last == first) == (not held) and resultsfile.finished(resultsfile.read(last)) and batch.os.replace is replace
    before = {f.name: f.read_bytes() for f in first.parent.iterdir()}
    dep.slots[0].status = batch.BUILDING
    assert dep.save_progress() is None and {f.name: f.read_bytes() for f in first.parent.iterdir()} == before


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
    reader at every try is left out, and made up for once nobody reads. The end of the batch is saved all the same: in a new file if
    the first one is still open (`held`)."""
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
    for _ in range(100):  # the batch's main loop does this every few seconds (another program may look at the file here too)
        if dep.file.make_up_at:
            dep.save_progress()
    assert {r["status"] for r in on_disk(dep)["vms"]} == {"deployed"} and not dep.file.make_up_at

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
    """Nor incomplete, when its VM is known: how far it came is not. `--replace --yes` deleted it in the next retry."""
    dep = started(server, monkeypatch, ["web01", "web02"])
    for s in dep.slots:
        s.status = batch.BUILDING
    dep.slots[1].vm_id = "vm-2"
    doc = dep._finish()
    assert [(r["status"], r["kept"], r["unconfirmed"], r["recovery"]) for r in doc["vms"]] == [
        ("failed", False, True, "unresolved"), ("failed", True, True, "unresolved")]
    server.add("vm-2", "web02", notes=of_batch(dep.batch_id))
    _dep, s, _asked = checked_retry(server, monkeypatch, Path(doc["results_file"]), "replace")
    assert (s.replace_vm, s.left) == (None, ["web02"]) and "what became of that VM was never confirmed" in s.blockers[0]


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
