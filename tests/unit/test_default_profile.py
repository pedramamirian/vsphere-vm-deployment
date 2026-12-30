"""The default profile decides which server a command without --profile goes to: it changes only when it is chosen."""

import pytest
from typer.testing import CliRunner

from vsphere_vm_deployment import cli, ui
from vsphere_vm_deployment.errors import ConfigError
from vsphere_vm_deployment.profiles import Profile, ProfileStore


@pytest.fixture
def store(monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setitem(cli._state, "profile", None)
    s = ProfileStore()
    for name in ("lab", "prod", "test"):
        s.save(Profile(name=name, host=f"vc-{name}.example.test"))
    assert s.default_name() == "lab"  # the first one
    return s


def prompter(interactive=True, answer=None, asked=None):
    p = ui.Prompter(interactive)
    p.interactive = interactive
    p.select = lambda question, choices, **k: (asked.append((question, choices, k)) or answer)
    return p


def run(*args):
    result = CliRunner().invoke(cli.app, list(args))
    return result.exit_code, " ".join(result.output.split())


def test_removing_the_default_profile_never_makes_another_one_the_default(store):
    """The next profile in the file took its place without a word: the next command went to another server."""
    code, out = run("profile", "remove", "lab")
    assert code == 0 and store.default_name() is None
    assert "There is no default profile now" in out and "prod, test" in out


def test_removing_another_profile_changes_nothing_else(store, monkeypatch):
    forgotten = []
    monkeypatch.setattr(cli.credentials, "delete_secrets", lambda profile: forgotten.append(profile.name) or (["password"], True))
    code, out = run("profile", "remove", "prod")
    assert code == 0 and store.default_name() == "lab" and "default" not in out
    assert [p.name for p in store.list()] == ["lab", "test"] and forgotten == ["prod"]
    assert run("forget-secret", "test") == (0, "Removed: password") and forgotten == ["prod", "test"]


def test_without_a_default_a_run_that_cannot_ask_stops_and_names_the_profiles(store):
    store.remove("lab")
    with pytest.raises(ConfigError, match="no default connection profile") as e:
        cli._resolve_profile(None, prompter(interactive=False), None)
    assert "prod, test" in e.value.hint and "--profile" in e.value.hint
    assert cli._resolve_profile("prod", prompter(interactive=False), None).name == "prod"


def test_without_a_default_a_person_chooses_even_from_one_and_nothing_is_saved(store):
    """A new profile was offered instead ("No connection profile yet"), and one profile is still a choice of server."""
    asked = []
    store.remove("lab")
    store.remove("prod")
    assert cli._resolve_profile(None, prompter(answer="test", asked=asked), None).host == "vc-test.example.test"
    (_question, choices, how), = asked
    assert choices == [("test  (vc-test.example.test)", "test")] and how["auto_single"] is False
    assert store.default_name() is None


def test_a_profile_added_later_is_not_the_default_unless_it_is_the_only_one(store):
    store.remove("lab")
    code, out = run("profile", "add", "--name", "new", "--host", "vc-new.example.test", "--username", "a@example.test",
                    "--no-remember", "--yes")
    assert code == 0 and store.default_name() is None and "There is no default profile now" in out
    store.save(Profile(name="chosen", host="vc-chosen.example.test"), make_default=True)
    assert store.default_name() == "chosen"
    for name in ("chosen", "new", "prod", "test"):
        store.remove(name)
    store.save(Profile(name="only", host="vc-only.example.test"))
    assert store.default_name() == "only"


def test_the_last_profile_goes_without_advice_about_a_default(store):
    for name in ("prod", "test"):
        store.remove(name)
    code, out = run("profile", "remove", "lab")
    assert code == 0 and "default" not in out and store.default_name() is None


def test_a_profile_this_version_cannot_read_is_still_named(store):
    text = store.path.read_text(encoding="utf-8").replace("vc-prod.example.test", "vc-prod.example.test\n    x: 1")
    store.path.write_text(text, encoding="utf-8")
    assert store.servers()["prod"] == "vc-prod.example.test"
