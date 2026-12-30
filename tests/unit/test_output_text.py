"""Names and messages from servers are shown as the text they are: never as formatting, never as terminal commands, and
never as an error of their own (which would hide the failure being reported)."""

import io
from types import SimpleNamespace as NS

import pytest
from rich.table import Table

from vsphere_vm_deployment import batch, cli, ui
from vsphere_vm_deployment import deploy as d
from vsphere_vm_deployment.errors import DeploymentError

NAME = "web [/x] [red]01"
FAULT = "Cannot delete file [datastore1] web01/web01.vmdk [/]"


@pytest.fixture
def screen(monkeypatch):
    buf = io.StringIO()
    console = ui.SafeConsole(file=buf, force_terminal=False, width=600, emoji=False, highlight=False)
    for module in (ui, cli, d, batch):
        monkeypatch.setattr(module, "console", console)
    return buf


def failed(monkeypatch, *, interactive=False, keep=False, ready=False, aborted=False):
    """A deployment that failed after its VM was created, and whose clean-up fails with FAULT."""
    dep = d.Deployment.__new__(d.Deployment)
    dep.plan, dep.conn, dep.vm = NS(name=NAME, folder_path="/a [b]"), object(), object()
    dep.aborted_vm, dep.vm_dir = (object() if aborted else None), "[datastore1] web01"
    dep.created, dep.vm_ready, dep.keep_partial, dep.cleanup_failed = True, ready, keep, False
    dep.p = NS(interactive=interactive)
    dep._destroy = lambda vm, what: (_ for _ in ()).throw(DeploymentError(FAULT))
    monkeypatch.setattr(dep, "IMPORT_ABORT_WAIT_S", 0, raising=False)
    return dep


@pytest.mark.parametrize("aborted", [False, True])
def test_a_failed_clean_up_is_reported_with_its_reason_as_it_was_given(monkeypatch, screen, aborted):
    """"[datastore1]" vanished from the reason, and "[/]" in it raised a formatting error in the middle of the
    clean-up."""
    dep = failed(monkeypatch, aborted=aborted)
    dep._cleanup_after_failure(RuntimeError("the first failure"))
    assert dep.cleanup_failed and f"Could not remove '{NAME}' automatically: {FAULT}" in screen.getvalue()


@pytest.mark.parametrize("how", ["ready", "keep"])
def test_a_vm_that_is_kept_is_named_as_it_is_called(monkeypatch, screen, how):
    failed(monkeypatch, **{how: True})._cleanup_after_failure(RuntimeError("x"))
    assert f"'{NAME}'" in screen.getvalue()


def test_ctrl_c_during_the_clean_up_is_said_so(monkeypatch, screen):
    dep = failed(monkeypatch)
    dep._destroy = lambda vm, what: (_ for _ in ()).throw(KeyboardInterrupt())
    dep._cleanup_after_failure(RuntimeError("x"))
    assert "automatically: interrupted. Remove it manually" in screen.getvalue()


def test_a_batch_shows_the_same_text_on_the_vms_row(monkeypatch, screen):
    said = []
    run = batch.VmBuilder.__new__(batch.VmBuilder)
    run.view = NS(note_line=said.append)
    run.plan = NS(name=NAME, folder_path="/a")
    run.conn, run.vm, run.created, run.vm_ready, run.keep_partial = object(), object(), True, False, False
    run.aborted_vm, run.p = None, NS(interactive=False)
    run._destroy = lambda vm, what: (_ for _ in ()).throw(DeploymentError(FAULT))
    run._cleanup_after_failure(RuntimeError("x"))
    assert said == [f"Could not remove '{NAME}' automatically: {FAULT}. Remove it manually."]
    run._say("broken [/] markup")  # should one be missed: shown, never raised
    with run._status("broken [/] markup"):
        pass
    assert said[1:] == ["broken [/] markup"] * 2


def test_the_console_never_raises_on_text_with_broken_markup(screen):
    table = Table("[bold]Column", title="a [/b] title")
    table.add_row("cell [/x]")
    for shown in ("text [/x]", table):
        ui.console.print(shown)
    ui.console.rule("rule [/x]")
    with ui.console.status("status [/x]"):
        pass
    for text in ("text [/x]", "cell [/x]", "rule [/x]"):
        assert text in screen.getvalue()
    ui.console.print("[bold]still[/] formatted")
    assert "still formatted" in screen.getvalue()


def test_terminal_commands_in_a_name_are_shown_not_carried_out(monkeypatch):
    """A VM's name, its Notes or an error can hold any character: ESC ] or ESC [ would move the cursor, hide a line or
    set the window's title."""
    evil = "vm\x1b[2J\x1b]0;title\x07\x9b1A\x7f\rend"
    buf = io.StringIO()
    console = ui.SafeConsole(file=buf, force_terminal=True, width=300, emoji=False, highlight=False)
    monkeypatch.setattr(ui, "console", console)
    table = Table("Name")
    table.add_row(cli.esc(evil))
    ui.error(evil, evil)
    ui.warn(evil)
    console.print(evil, markup=False)
    console.print(table)
    out = buf.getvalue()
    assert "\x1b[2J" not in out and "\x1b]0" not in out and "\x9b" not in out and "\x07" not in out
    assert out.count("vm\u241b[2J\u241b]0;title") == 5 and "\x1b[" in out  # the console's own colours still work


def test_text_that_reads_backwards_or_cannot_be_written_is_shown_as_such(screen):
    """After U+202E "web\u202egnitset" reads "webtesting" on screen, and half a character cannot be encoded at all."""
    ui.error("web\u202egnitset \u2066x\u2069 half \ud83d", "\u202a")
    ui.console.print("שלום ünï 名前", markup=False)  # ordinary text in any script stays as it is
    text = screen.getvalue()
    assert "web\ufffdgnitset \ufffdx\ufffd half \ufffd" in text and "שלום ünï 名前" in text
    assert not any(c in text for c in "\u202a\u202e\u2066\u2069\ud83d")


def test_a_new_line_and_a_tab_keep_their_meaning(screen):
    ui.console.print("one\ntwo\tthree", markup=False)
    assert screen.getvalue().splitlines()[0] == "one" and "two" in screen.getvalue().splitlines()[1]


def test_names_in_the_commands_output_are_escaped(monkeypatch, screen):
    from vsphere_vm_deployment.profiles import Profile, ProfileStore
    from vsphere_vm_deployment.trust import TrustStore

    ProfileStore().save(Profile(name="lab", host="vc.example.test"))
    cli.profile_default("lab")
    assert "Default profile: lab" in screen.getvalue()
    monkeypatch.setattr(TrustStore, "entries", lambda self: {
        "pins": {}, "cas": {"[red]vc[/x]:443": {"pems": ["x"], "added": "2026-10-01T00:00:00+00:00"}}})
    cli.trust_list()
    assert "[red]vc[/x]:443" in screen.getvalue()


def test_every_name_put_into_a_line_with_markup_is_escaped():
    """Rich reads "[datastore1]" as a style and drops it. The names, paths and messages of a deployment's clean-up, and
    whatever else is put into a line with markup, go through escape (or into a Text)."""
    import ast
    from pathlib import Path

    # what is formatted by vmdeploy itself, or a fixed word
    own = {"esc", "escape", "shown", "len", "human_size", "duration", "int", "round", "_why", "covers"}
    sinks = {"_say", "_status", "status", "rule", "from_markup"}
    found = []
    for path in sorted(Path(d.__file__).parent.glob("*.py")):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(call, ast.Call) or getattr(call.func, "attr", getattr(call.func, "id", "")) not in sinks:
                continue
            for value in (v for a in call.args for v in ast.walk(a) if isinstance(v, ast.FormattedValue)):
                inner = value.value
                name = getattr(getattr(inner, "func", None), "id", None) or getattr(inner, "id", None)
                inside = any(isinstance(c, ast.Call) and getattr(c.func, "id", "") in own and value in ast.walk(c)
                             for a in call.args for c in ast.walk(a))
                if name not in own | {"i", "n", "k", "who"} and not inside:
                    found.append(f"{path.name}:{value.lineno}: {ast.unparse(inner)}")
    assert found == []
