"""Secrets stay out of everything a run shows or saves, not only its log. Every secret here is made up."""

import io
import json
from types import SimpleNamespace as NS

import pytest

from vsphere_vm_deployment import cli, logsetup, ui
from vsphere_vm_deployment.errors import AuthError, ConfigError, DeploymentError, ImageError
from vsphere_vm_deployment.logsetup import register_secret, register_url_secrets, scrub
from vsphere_vm_deployment.ui import SafeConsole

PASSWORD = "Synth&tic pass/word"


@pytest.fixture
def screen(monkeypatch):
    buf = io.StringIO()
    console = SafeConsole(file=buf, force_terminal=False, width=400, emoji=False, highlight=False)
    monkeypatch.setattr(ui, "console", console)
    monkeypatch.setattr(cli, "console", console)
    return buf


@pytest.mark.parametrize("said", [
    PASSWORD, "Synth%26tic%20pass%2Fword", "Synth%26tic+pass%2Fword", "Synth&amp;tic pass/word"])
def test_a_known_secret_is_hidden_in_every_way_it_is_written(screen, said):
    register_secret(PASSWORD)
    late = DeploymentError("refused.")
    late.add(f"It said {said}")
    assert late.message == str(late) == "refused. It said ***"
    for text in (DeploymentError(f"refused: {said}").message, str(DeploymentError(f"refused: {said}")),
                 AuthError("x", hint=f"it said {said}.").hint, scrub(f"<{said}>")):
        assert said not in text and "***" in text
    ui.error(f"refused {said}", f"hint {said}")
    ui.warn(f"warned {said}")
    assert said not in screen.getvalue() and screen.getvalue().count("***") == 3


@pytest.mark.parametrize("text", [
    "https://admin:synthetic-pw@files.example.test/a.ova", "HTTPS://admin:a@synthetic-pw@files.example.test/a.ova",
    "https://files.example.test/a.ova?X-Sig=synthetic-pw&b=1",
    "Authorization: Bearer synthetic-pw", '{"client_secret": "synthetic-pw", "scope": "x"}',
    "{'password': 'synthetic-pw'}", "grant=x&client_secret=synthetic-pw&y=1", "vmware_soap_session=synthetic-pw;",
    "-----BEGIN PRIVATE KEY-----\nsynthetic-pw\n-----END PRIVATE KEY-----",
    '<saml2:Assertion ID="1">synthetic-pw</saml2:Assertion>', '{"access_token":"a\\"synthetic-pw"}'])
def test_what_only_a_secret_looks_like_is_hidden_too(text):
    assert "synthetic-pw" not in scrub(text) and "synthetic-pw" not in ImageError(text).message


@pytest.mark.parametrize("text", [
    "guest.password: Input should be a valid string", "Missing privileges on datastore: Datastore.FileManagement",
    "No password available for profile 'lab' in non-interactive mode.", "token: expected a text",
    "https://vc.example.test/ui/app/vm;nav=h/urn:vmomi:VirtualMachine:vm-1:0", "[datastore1] web01/web01.vmdk",
    "Set the VMDEPLOY_ACCESS_TOKEN environment variable, or run without --yes.",
    "SHA-256 of a.iso does not match\n  expected aa\n  got      bb"])
def test_messages_without_a_secret_are_shown_as_they_are(text):
    assert scrub(text) == text


def test_a_password_in_an_image_url_is_not_shown_when_the_url_does_not_work(monkeypatch, web, screen):
    """Python's own error quotes the part after ':', which no pattern recognises: "nonnumeric port: 'pw@host'"."""
    import http.client

    url = "https://admin:synthetic-pw@files.example.test/a.ova?sig=synthetic-sig"
    web.pages[url] = {"raises": http.client.InvalidURL("nonnumeric port: 'synthetic-pw@files.example.test'"),
                      "body": b"", "code": 200, "headers": {}}
    from vsphere_vm_deployment.images import resolve

    with pytest.raises(cli.typer.Exit):
        cli._run(lambda: resolve("url", url, sha256=None, prompter=None, progress_factory=lambda d, t: (lambda n: None)))
    assert "Download failed" in screen.getvalue() and "files.example.test" in screen.getvalue()
    assert "synthetic-pw" not in screen.getvalue() and "synthetic-sig" not in screen.getvalue()
    for bad in ("https://admin:synthetic-pw@files.example.test/a.zip?sig=synthetic-sig",
                "https://admin:synthetic-pw@[files.example.test/a.ova", "ftp://admin:synthetic-pw@files.example.test/a.ova"):
        with pytest.raises((ConfigError, ImageError)) as e:
            resolve("url", bad, sha256=None, prompter=None, progress_factory=None)
        assert "synthetic" not in f"{e.value.message}{e.value.hint}"


def test_an_unexpected_error_does_not_show_a_known_secret(screen):
    register_secret("synthetic-pw")

    def body():
        raise RuntimeError("login('svc', 'synthetic-pw') failed for client_secret=other-synthetic")

    with pytest.raises(cli.typer.Exit):
        cli._run(body)
    assert "Unexpected error" in screen.getvalue()
    assert "synthetic-pw" not in screen.getvalue() and "other-synthetic" not in screen.getvalue()


def test_a_providers_answer_is_shown_by_its_reason_only(web):
    from vsphere_vm_deployment.auth import idp_token

    url = "https://idp.example.test/token"
    for body, shown in ((json.dumps({"error": "invalid_grant", "error_description": "AADSTS50076: MFA needed",
                                     "echo": "synthetic-secret-1"}), "invalid_grant: AADSTS50076: MFA needed"),
                        ("<html>synthetic-secret-1</html>", None), ('["synthetic-secret-1"]', None)):
        web.serve(url, body.encode(), code=400)
        with pytest.raises(AuthError) as e:
            idp_token(url, "client", grant="client_credentials", client_secret="synthetic-secret-1")
        assert "synthetic-secret-1" not in f"{e.value.message}{e.value.hint}"
        assert shown is None or shown in e.value.hint


def test_the_id_token_is_typed_unseen_and_may_be_left_out(monkeypatch):
    """The access token's prompt hid what was pasted; the ID token's showed it."""
    from vsphere_vm_deployment import connection
    from vsphere_vm_deployment.profiles import AuthMethod, Profile

    asked = []

    def prompt(kind, answer):
        def make(question, **k):
            asked.append((kind, question))
            assert k["validate"](answer) is True
            return NS(unsafe_ask=lambda: answer)
        return make

    given = {"access": "synthetic-access", "id": ""}
    monkeypatch.setattr(ui.questionary, "password",
                        lambda q, **k: prompt("hidden", given["access" if "access token" in q else "id"])(q, **k))
    monkeypatch.setattr(ui.questionary, "text", lambda q, **k: pytest.fail(f"shown while typed: {q}"))
    got = []
    monkeypatch.setattr(connection, "exchange_for_saml", lambda decision, access, idt: got.append((access, idt)) or "<x/>")
    monkeypatch.setattr(connection, "_raw_connect", lambda *a, **k: "session")
    p = ui.Prompter(True)
    p.interactive = True
    profile = Profile(name="sso", host="vc.example.test", auth=AuthMethod.OAUTH_TOKEN)
    connection._federated_login(profile, p, None)
    given["id"] = "synthetic-id-token"
    connection._federated_login(profile, p, None)
    assert got == [("synthetic-access", None), ("synthetic-access", "synthetic-id-token")]
    assert [k for k, _ in asked] == ["hidden"] * 4 and "synthetic-id-token" in logsetup._runtime_secrets


def test_errors_and_warnings_in_a_results_file_hold_no_secret(monkeypatch):
    from vsphere_vm_deployment import batch

    register_secret("synthetic-pw")
    slot = NS(n=1, name="web-synthetic-pw-01", pattern_name="web", target=NS(where="esx1", datastore=None), address=None,
              hostname=None, status=batch.FAILED, step="x", error="said synthetic-pw", hint="try synthetic-pw", kept=False, created=False,
              cleanup_failed=False, unconfirmed=False, folder_left=None, vm_id=None, vm_uuid=None, replaced=None, replace_vm=None, left=None,
              result={"warnings": ["and synthetic-pw"]}, warnings=["also synthetic-pw"])
    row = batch.BatchDeployment._row(None, slot)
    assert row["error"] == "said ***" and row["hint"] == "try ***" and row["warnings"] == ["also ***", "and ***"]
    assert row["name"] == "web-synthetic-pw-01"  # what a later `destroy --batch` looks for is never changed


def test_notes_and_failures_in_the_step_view_hold_no_secret(caplog):
    register_secret("synthetic-pw")
    view = ui.DeploymentView("t", [("a", "A", 1.0)], enabled=False)
    view.note("a", "warned synthetic-pw")
    view.fail("a", "failed synthetic-pw")
    assert view.steps["a"].notes == [("yellow", "warned ***")] and view.steps["a"].detail == "failed ***"


def test_short_values_and_no_values_are_not_registered():
    for value in (None, "", "abc"):
        register_secret(value)
    register_url_secrets(None)
    register_url_secrets("https://[broken")
    assert scrub("abc https://files.example.test/a") == "abc https://files.example.test/a"
