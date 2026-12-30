"""Federated sign-in: a password or client secret is saved only after the whole sign-in has succeeded, for exactly the
server and account it was used for, and a saved one is never deleted because a provider said no. Every credential here
is made up, and the identity provider and vCenter are functions in this file."""

import io
from types import SimpleNamespace as NS

import pytest
from pyVmomi import vim

from vsphere_vm_deployment import connection, credentials, ui
from vsphere_vm_deployment.errors import AuthError, VmDeployError
from vsphere_vm_deployment.profiles import OAuthSettings, Profile

TOKEN_URL = "https://idp.example.test/token"
KINDS = {"oauth-client-credentials": "client_secret", "oauth-password": "password"}


@pytest.fixture(params=sorted(KINDS))
def sso(request, monkeypatch, web):
    """A federated profile, an OS keychain in memory, and what the provider and vCenter answer."""
    import json

    import keyring

    saved = {}
    monkeypatch.setattr(keyring, "get_password", lambda service, key: saved.get(key))
    monkeypatch.setattr(keyring, "set_password", lambda service, key, value: saved.__setitem__(key, value))
    monkeypatch.setattr(keyring, "delete_password", lambda service, key: saved.pop(key))
    profile = Profile(name="sso", host="vc.example.test", auth=request.param, remember_secret=True,
                      username="svc@example.test" if request.param == "oauth-password" else None,
                      oauth=OAuthSettings(token_url=TOKEN_URL, client_id="vmdeploy"))
    kind = KINDS[request.param]
    env = NS(profile=profile, saved=saved, key=credentials.entry_name(profile, kind), typed=[], asked=0, valid="synth-good",
             refusal=(400, {"error": "invalid_grant"}), saml_error=None, connect_error=None, out=io.StringIO(), sent=[])
    monkeypatch.setattr(ui, "console", ui.SafeConsole(file=env.out, width=500, force_terminal=False))

    def answer(opener, request, data=None, timeout=None):
        from urllib.parse import parse_qs

        env.sent.append(parse_qs(request.data.decode())[kind][0])
        if env.sent[-1] == env.valid:
            web.serve(TOKEN_URL, b'{"access_token": "synth-access"}')
        else:
            web.serve(TOKEN_URL, json.dumps(env.refusal[1]).encode(), code=env.refusal[0])
        return type(web).open(web, opener, request, data, timeout)

    web.open = answer

    def step(error):
        if error:
            raise error
        return "done"

    monkeypatch.setattr(connection, "exchange_for_saml", lambda *a: step(env.saml_error))
    monkeypatch.setattr(connection, "_raw_connect", lambda *a, **k: step(env.connect_error))

    def sign_in(interactive=True):
        def password(question, **k):
            env.asked += 1
            return env.typed.pop(0)

        p = ui.Prompter(interactive)
        p.interactive, p.password = interactive, password
        return connection._federated_login(profile, p, NS(endpoint="vc.example.test:443"))

    env.sign_in = sign_in
    return env


def test_a_new_secret_is_saved_once_everything_has_accepted_it(sso):
    sso.typed = ["synth-good"]
    sso.sign_in()
    assert sso.saved == {sso.key: "synth-good"} and sso.asked == 1
    sso.sign_in(interactive=False)
    assert sso.sent == ["synth-good", "synth-good"] and sso.asked == 1


@pytest.mark.parametrize("fails", ["the provider", "the token exchange", "vCenter", "the connection"])
def test_nothing_is_saved_when_any_step_fails(sso, fails):
    """It was saved as soon as the provider had accepted it: also when vCenter then refused the account."""
    sso.typed = ["synth-bad" if fails == "the provider" else "synth-good"]
    if fails == "the token exchange":
        sso.saml_error = AuthError("vCenter refused the token exchange (HTTP 401).")
    elif fails == "vCenter":
        sso.connect_error = vim.fault.InvalidLogin(msg="Cannot complete login")
    elif fails == "the connection":
        sso.connect_error = vim.fault.HostConnectFault(msg="connection refused")
    with pytest.raises(VmDeployError) as e:
        sso.sign_in()
    assert sso.saved == {}
    if fails == "the connection":  # it said that vCenter had rejected the token
        assert "Could not connect to vc.example.test:443" in e.value.message


@pytest.mark.parametrize("refusal", [(400, {"error": "invalid_grant", "error_description": "MFA is required"}),
                                     (401, {"error": "invalid_client"}), (400, {"error": "invalid_scope"}),
                                     (429, {"error": "slow_down"}), (503, {}), (500, {"error": "invalid_grant"})])
def test_a_saved_secret_is_kept_whatever_the_provider_answers(sso, refusal):
    sso.saved[sso.key] = "synth-saved"
    sso.refusal = refusal
    with pytest.raises(AuthError) as e:
        sso.sign_in(interactive=False)
    assert sso.saved == {sso.key: "synth-saved"} and sso.sent == ["synth-saved"]
    about_it = refusal[0] in (400, 401) and refusal[1]["error"] in ("invalid_grant", "invalid_client")
    assert ("vmdeploy forget-secret sso" in e.value.hint) is about_it
    assert ("has not been deleted" in e.value.message) is about_it


def test_a_refusal_whose_text_is_cut_off_is_still_a_refusal(sso, monkeypatch):
    import http.client
    import urllib.error

    from vsphere_vm_deployment import auth

    sso.saved[sso.key] = "synth-saved"

    def refuse(*a, **k):
        error = urllib.error.HTTPError(TOKEN_URL, 401, "Unauthorized", {}, io.BytesIO())
        error.read = lambda n=-1: (_ for _ in ()).throw(http.client.IncompleteRead(b"{"))
        raise error

    monkeypatch.setattr(auth, "open_url", refuse)
    with pytest.raises(AuthError, match="HTTP 401"):
        sso.sign_in(interactive=False)
    assert sso.saved == {sso.key: "synth-saved"}


def test_a_changed_secret_is_asked_for_and_replaces_the_saved_one_after_success(sso):
    sso.saved[sso.key] = "synth-old"
    sso.typed = ["synth-good"]
    sso.sign_in()
    assert sso.sent == ["synth-old", "synth-good"] and sso.saved == {sso.key: "synth-good"} and sso.asked == 1
    shown = " ".join(sso.out.getvalue().split())
    assert "saved in the OS keychain was used" in shown and "synth-" not in shown


def test_a_second_wrong_answer_or_a_later_failure_leaves_the_saved_secret_alone(sso):
    sso.saved[sso.key] = "synth-old"
    sso.typed = ["synth-wrong"]
    with pytest.raises(AuthError):
        sso.sign_in()
    assert sso.saved == {sso.key: "synth-old"} and sso.asked == 1
    sso.typed, sso.connect_error = ["synth-good"], vim.fault.InvalidLogin(msg="no permission")
    with pytest.raises(AuthError, match="vCenter rejected the SAML token"):
        sso.sign_in()
    assert sso.saved == {sso.key: "synth-old"}


def test_a_transient_failure_does_not_ask_for_another_secret(sso):
    sso.saved[sso.key] = "synth-old"
    sso.refusal = (503, {})
    with pytest.raises(AuthError):
        sso.sign_in()
    assert sso.asked == 0 and sso.saved == {sso.key: "synth-old"}


def test_a_secret_is_not_used_for_another_target(sso):
    sso.saved[sso.key] = "synth-good"
    sso.profile.oauth.client_id = "another-client"
    with pytest.raises(AuthError, match="No (password|client secret) available"):
        sso.sign_in(interactive=False)
    assert sso.sent == []
