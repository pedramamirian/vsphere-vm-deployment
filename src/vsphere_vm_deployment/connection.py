"""Connecting to vCenter Server / ESXi: certificate trust, sign-in, licence check and guaranteed logout."""

from __future__ import annotations

import copy
import dataclasses
import enum
import logging
import os
import ssl
import threading
from dataclasses import dataclass, field

from pyVim import connect as pyvim_connect
from pyVmomi import vim, vmodl
from pyVmomi.VmomiSupport import ManagedObject

from . import credentials
from .auth import exchange_for_saml, idp_token
from .errors import AuthError, CredentialsRejected, LicenseRestricted, VmDeployError
from .logsetup import register_secret
from .profiles import AUTH_DESCRIPTIONS, AuthMethod, Profile
from .trust import TrustDecision, TrustManager, certificate_failure
from .ui import Prompter, warn

log = logging.getLogger(__name__)

TESTED_MAJOR_VERSIONS = (8, 9)


@dataclass
class Connection:
    si: vim.ServiceInstance
    profile: Profile
    decision: TrustDecision
    trust: TrustManager
    user: str = ""
    warnings: list[str] = field(default_factory=list)
    managed_by: str | None = None  # direct ESXi connection to a host that vCenter (this address) manages
    # (user, password) of a password sign-in, kept in memory only (already registered as a secret, so never
    # logged) for the few vCenter features that exist only in the REST API (e.g. `keyprovider backup`).
    rest_credentials: tuple[str, str] | None = field(default=None, repr=False, compare=False)
    _content: vim.ServiceInstanceContent | None = field(default=None, init=False, repr=False, compare=False)

    @property
    def content(self) -> vim.ServiceInstanceContent:
        """The ServiceContent, read once: it does not change during a session, and every read is a round trip."""
        if self._content is None:
            self._content = self.si.RetrieveContent()
        return self._content

    @property
    def about(self) -> vim.AboutInfo:
        return self.content.about

    @property
    def is_vcenter(self) -> bool:
        return self.about.apiType == "VirtualCenter"

    @property
    def product(self) -> str:
        return f"{self.about.fullName}"

    @property
    def session_cookie(self) -> str:
        """vmware_soap_session cookie value, needed for datastore HTTP access and NFC uploads."""
        cookie = self.si._stub.cookie  # noqa: SLF001 - pyVmomi exposes no public accessor
        return cookie.split(";", 1)[0] if cookie else ""

    def close(self) -> None:
        """Always log out, so sessions do not pile up on vCenter."""
        try:
            pyvim_connect.Disconnect(self.si)
            log.info("Logged out of %s", self.profile.endpoint)
        except Exception as e:  # noqa: BLE001
            log.debug("Logout failed (session may already be gone): %s", e)

    def __enter__(self) -> Connection:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ---------------------------------------------------------------------------------------------- helpers
def _supported_version(host: str, port: int, ssl_context: ssl.SSLContext) -> str:
    """Negotiate the vim25 API version (/sdk/vimServiceVersions.xml) over the same verified or pinned connection
    as the sign-in: TLS validation is never switched off, not even for this public metadata."""
    # A private function of pyVmomi (its SmartConnect calls it the same way), so a later version may not have it.
    find = getattr(pyvim_connect, "__FindSupportedVersion", None)
    if find is None:
        raise VmDeployError("The installed pyVmomi is a version that vmdeploy does not work with yet: it has no function "
                            "that vmdeploy needs to ask the server for its API version.",
                            hint="You were not signed in. Install an earlier pyVmomi, 9.0 or later, and report this.")
    version = find("https", host, port, "/sdk", pyvim_connect.GetServiceVersions("vim25"), ssl_context,
                   None, 80, None)
    if version is None:
        raise VmDeployError(f"{host}:{port} does not look like a vCenter Server or ESXi host (no vim25 API).")
    return version


def _raw_connect(profile: Profile, decision: TrustDecision, *, user: str | None = None, pwd: str | None = None,
                 saml: str | None = None) -> vim.ServiceInstance:
    kwargs: dict = {"host": profile.host, "port": profile.port}
    if saml:
        kwargs.update(token=saml, tokenType=pyvim_connect.TOKEN_TYPE_SAML)
    else:
        kwargs.update(user=user, pwd=pwd)
    # Always a verifying context. For pinned hosts it trusts only the accepted certificate (trust.pinned_context).
    # pyVmomi's own serverPemCert fallback is deliberately NOT used: it switches the shared SSL context to
    # CERT_NONE after the first connection, so later pooled connections would no longer be checked.
    kwargs["sslContext"] = decision.ssl_context()
    try:
        kwargs["version"] = _supported_version(profile.host, profile.port, kwargs["sslContext"])
        return pyvim_connect.Connect(**kwargs)
    except (ssl.SSLCertVerificationError, vim.fault.HostConnectFault) as e:
        # e.g. renewed or intercepted since it was trusted: a trust error, never "a bug" or "could not connect".
        # pyVmomi's sign-in wraps the certificate failure in a HostConnectFault.
        if (failed := certificate_failure(e)) is None:
            raise
        raise decision.refused(failed, "sign-in") from e


def clone_session(conn: Connection) -> Connection:
    """A second, independent session for the same signed-in user (pyVmomi connections are not safe to share between
    threads; a batch builds each VM over its own). vSphere's clone ticket makes it without a password, so it works
    for password and federated sign-in alike, and it goes through the same pinned certificate. Close it like any
    connection (it logs out)."""
    from pyVmomi import SoapStubAdapter

    ticket = conn.content.sessionManager.AcquireCloneTicket()
    register_secret(ticket)  # a one-time, short-lived ticket: still never logged
    stub = SoapStubAdapter(host=conn.profile.host, port=conn.profile.port, path="/sdk",
                           version=conn.si._stub.version,  # noqa: SLF001 - the API version already negotiated
                           sslContext=conn.decision.ssl_context())
    si = vim.ServiceInstance("ServiceInstance", stub)
    try:
        si.RetrieveContent().sessionManager.CloneSession(cloneTicket=ticket)
    except (ssl.SSLCertVerificationError, vim.fault.HostConnectFault) as e:
        if (failed := certificate_failure(e)) is None:
            raise
        raise conn.decision.refused(failed, "sign-in") from e
    return Connection(si=si, profile=conn.profile, decision=conn.decision, trust=conn.trust, user=conn.user,
                      managed_by=conn.managed_by)


def bound_to(conn: Connection, value, _made: dict | None = None):
    """A copy of `value` (a plan, an inventory, or lists and such of them) whose server objects make their calls over
    `conn`. An object keeps the session it was read with: without this, a builder with a session of its own would still
    create its VM, and own the VM's import, over the session all builders share."""
    if value is None or isinstance(value, str | int | float | set | frozenset | enum.Enum):  # sets hold names only
        return value
    made = {} if _made is None else _made
    if id(value) in made:  # one copy of each, so what was the same object still is
        return made[id(value)][0]

    def keep(new):
        made[id(value)] = (new, value)  # with the original: its id is not used again while this lasts
        return new

    if isinstance(value, ManagedObject):
        return keep(type(value)(value._moId, conn.si._stub, value._serverGuid))  # noqa: SLF001
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        new = keep(copy.copy(value))
        for f in dataclasses.fields(value):
            object.__setattr__(new, f.name, bound_to(conn, getattr(value, f.name), made))
        return new
    if type(value) is dict:
        new = keep({})
        new.update((k, bound_to(conn, v, made)) for k, v in value.items())
        return new
    if type(value) is list:
        new = keep([])
        new.extend(bound_to(conn, v, made) for v in value)
        return new
    if type(value) is tuple:
        return keep(tuple(bound_to(conn, v, made) for v in value))
    return value


def keep_alive(conn: Connection) -> None:
    """A call that changes nothing, so that the server does not end the session as idle. Never fails."""
    try:
        conn.si.CurrentTime()
    except Exception as e:  # noqa: BLE001 - whoever needs the session next finds out (ensure_session)
        log.debug("could not keep the session with %s alive: %s", conn.profile.endpoint, e)


_session_lock = threading.Lock()


def ensure_session(conn: Connection, prompter: Prompter | None = None) -> bool:
    """Sign in again when vCenter or ESXi has ended the session: it does after it has been idle for a while (30
    minutes by default), e.g. during a long download or while a review waits for an answer. Returns True when it signed
    in again. It signs in
    over the same connection, so the objects already read (hosts, datastores, folders) keep working.

    With an interactive prompter (a person just confirmed a review), the password is asked again: whoever is at
    the keyboard must know it, so a terminal left open cannot deploy on its own. Without one (a `--yes` run, or
    between the VMs of a batch already confirmed) the password given at the start is used (held in memory only).
    A federated sign-in cannot be renewed over the same connection: AuthError then. Safe to call from several
    threads."""
    with _session_lock:
        try:
            if conn.content.sessionManager.currentSession is not None:
                return False
        except vim.fault.NotAuthenticated:
            pass
        expired = f"The session with {conn.profile.endpoint} expired (it was idle too long)"
        if not conn.rest_credentials:
            raise AuthError(f"{expired}, and a federated sign-in cannot be renewed here.",
                            hint="Run the command again, and answer within the server's idle timeout (30 minutes "
                                 "by default).")
        user, pwd = conn.rest_credentials
        if prompter is not None and prompter.interactive:
            _sign_in_again(conn, prompter, user)
            return True
        try:
            conn.content.sessionManager.Login(userName=user, password=pwd)
        except vim.fault.InvalidLogin:
            raise AuthError(f"{expired}, and signing in again as {user} failed (was the password changed?).",
                            hint="Run the command again.") from None
        log.info("The session had expired; signed in again as %s", user)
        return True


def _sign_in_again(conn: Connection, prompter: Prompter, user: str, attempts: int = 3) -> None:
    """Ask for the password again (never the one kept from the start), over the same connection."""
    with prompter.section("Sign in again"):
        warn(f"The session with {conn.profile.endpoint} ended in the meantime (vCenter and ESXi end idle sessions). "
             "Nothing has been changed. Type the password to go ahead, or press Ctrl+C to cancel.")
        for attempt in range(1, attempts + 1):
            pwd = prompter.password(f"Password for {user}:")
            register_secret(pwd)
            try:
                conn.content.sessionManager.Login(userName=user, password=pwd)
            except vim.fault.InvalidLogin:
                if attempt < attempts:
                    warn("Incorrect password, try again.")
                    continue
                raise AuthError(f"Signing in again as {user} failed. Nothing was changed.",
                                hint="Run the command again.") from None
            conn.rest_credentials = (user, pwd)
            prompter.record("Signed in again as", user)
            log.info("The session had expired; signed in again as %s (password typed again)", user)
            return


ENV_SECRETS = {"password": "VMDEPLOY_PASSWORD", "client_secret": "VMDEPLOY_CLIENT_SECRET"}


def uses_keychain(profile: Profile, kind: str) -> bool:
    """Is this secret saved in / read from the OS keychain? A saved secret belongs to one account: a password only
    when the profile names the username. Otherwise one person's saved password would be sent for whichever
    username is typed next (and deleted when that sign-in fails)."""
    return profile.remember_secret and (kind != "password" or bool(profile.username))


def _get_secret(profile: Profile, prompter: Prompter, kind: str, question: str) -> tuple[str, str]:
    """Return (secret, source) with source "env", "keychain" or "prompt".
    Order: environment variable (automation/CI), OS keychain, interactive prompt."""
    env = os.environ.get(ENV_SECRETS.get(kind, ""))
    if env:
        return env, "env"
    if uses_keychain(profile, kind):
        stored = credentials.get_secret(profile, kind)  # saved for exactly this server and account, or None
        if stored:
            return stored, "keychain"
    if not prompter.interactive:
        raise AuthError(f"No {kind.replace('_', ' ')} available for profile '{profile.name}' in non-interactive mode.",
                        hint=f"Run once interactively with the keychain enabled (and a username in the profile), "
                             f"or set {ENV_SECRETS.get(kind)} in the environment of the automation job.")
    return prompter.password(question, field_name=""), "prompt"


def _maybe_store(profile: Profile, prompter: Prompter, kind: str, value: str, source: str) -> None:
    if source != "prompt" or not uses_keychain(profile, kind):
        return
    if credentials.set_secret(profile, value, kind):
        prompter.record("Keychain", f"{kind} saved to the OS keychain for profile '{profile.name}'")


def connect(profile: Profile, prompter: Prompter, trust: TrustManager, *, max_attempts: int = 3) -> Connection:
    decision = trust.decision(profile.host, profile.port)
    rest_credentials = None
    if profile.auth == AuthMethod.PASSWORD:
        si, user, pwd = _password_login(profile, prompter, decision, max_attempts)
        rest_credentials = (user, pwd)
    else:
        si, user = _federated_login(profile, prompter, decision)
    conn = Connection(si=si, profile=profile, decision=decision, trust=trust, user=user,
                      rest_credentials=rest_credentials)
    try:
        check_environment(conn)
    except Exception:
        conn.close()
        raise
    return conn


def _password_login(profile: Profile, prompter: Prompter, decision: TrustDecision,
                    max_attempts: int) -> tuple[vim.ServiceInstance, str, str]:
    with prompter.section(f"Sign in to {profile.endpoint}"):
        prompter.record("Method", AUTH_DESCRIPTIONS[profile.auth])
        user = profile.username or prompter.text("Username (e.g. administrator@vsphere.local, user@domain, root):",
                                                 field_name="profile.username")
        for attempt in range(1, max_attempts + 1):
            pwd, source = _get_secret(profile, prompter, "password", f"Password for {user}:")
            register_secret(pwd)
            try:
                si = _raw_connect(profile, decision, user=user, pwd=pwd)
            except vim.fault.InvalidLogin:
                if source == "keychain":
                    if credentials.delete_secret(profile, "password") is None:  # could not be changed or checked
                        warn("The password saved in the keychain was rejected. It could not be removed from the "
                             f"keychain (is it locked?); run `vmdeploy forget-secret {profile.name}` later.")
                    else:
                        warn("The password saved in the keychain was rejected and has been removed.")
                elif source == "prompt" and attempt < max_attempts and prompter.interactive:
                    warn("Incorrect username or password, try again.")
                    continue
                raise AuthError(f"Sign-in failed for {user}.",
                                hint="For Active Directory accounts use user@domain (UPN). Federated (SSO) "
                                     "identity sources need an oauth-* sign-in method on the profile.") from None
            except vim.fault.HostConnectFault as e:
                raise AuthError(f"Could not connect to {profile.endpoint}: {e.msg}") from e
            _maybe_store(profile, prompter, "password", pwd, source)
            prompter.record("Signed in as", user)
            return si, user, pwd
    raise AuthError("Sign-in failed.")  # pragma: no cover


def _federated_login(profile: Profile, prompter: Prompter,
                     decision: TrustDecision) -> tuple[vim.ServiceInstance, str]:
    with prompter.section(f"Federated sign in to {profile.endpoint}"):
        prompter.record("Method", AUTH_DESCRIPTIONS[profile.auth])
        if profile.auth == AuthMethod.OAUTH_TOKEN:
            access = os.environ.get("VMDEPLOY_ACCESS_TOKEN") or \
                prompter.password("Paste the access token from your identity provider:",
                                  field_name="VMDEPLOY_ACCESS_TOKEN")
            id_tok = os.environ.get("VMDEPLOY_ID_TOKEN") or prompter.text(
                "Paste the ID token (optional, press Enter to skip):", default="", assume_default=True,
                secret=True) or None
            register_secret(access)
            register_secret(id_tok)
            user = "(token)"
            used = None
        else:
            if not profile.oauth:
                raise AuthError(f"Profile '{profile.name}' uses {profile.auth.value} but has no OAuth settings.",
                                hint="Re-create it with `vmdeploy profile add` and choose federated sign-in.")
            if profile.auth == AuthMethod.OAUTH_CLIENT_CREDENTIALS:
                user = profile.oauth.client_id
            else:
                user = profile.username or prompter.text("Username (UPN, e.g. user@contoso.com):",
                                                         field_name="profile.username")
            access, id_tok, used = _identity_provider_login(profile, prompter, user)
        saml = exchange_for_saml(decision, access, id_tok)
        try:
            si = _raw_connect(profile, decision, saml=saml)
        except vim.fault.HostConnectFault as e:  # no answer to the sign-in: it says nothing about the token
            raise AuthError(f"Could not connect to {profile.endpoint}: {e.msg}") from e
        except vmodl.MethodFault as e:  # e.g. InvalidLogin
            raise AuthError(f"vCenter rejected the SAML token: {getattr(e, 'msg', None) or type(e).__name__}") from e
        if used:  # only now: the identity provider and vCenter have both accepted the sign-in
            _maybe_store(profile, prompter, *used)
        prompter.record("Signed in as", user)
        return si, user


def _identity_provider_login(profile: Profile, prompter: Prompter,
                             user: str) -> tuple[str, str | None, tuple[str, str, str]]:
    """(access token, ID token or None, (kind, secret, source) as _maybe_store takes them) from the profile's identity
    provider.

    A saved secret that the provider rejects is kept: providers give the same answer for other reasons too (MFA, a
    locked account, a policy), and deleting a valid one cannot be undone. A person is asked for a new one, which
    replaces the saved one once the whole sign-in has succeeded; an unattended run stops and says what to do."""
    oauth = profile.oauth
    if profile.auth == AuthMethod.OAUTH_CLIENT_CREDENTIALS:
        kind, what, question = "client_secret", "client secret", "OAuth client secret:"
    else:
        kind, what, question = "password", "password", f"Password for {user}:"

    def request(secret: str) -> tuple[str, str | None]:
        register_secret(secret)
        if kind == "client_secret":
            return idp_token(oauth.token_url, oauth.client_id, grant="client_credentials", scope=oauth.scope,
                             client_secret=secret)
        return idp_token(oauth.token_url, oauth.client_id, grant="password", scope=oauth.scope, username=user,
                         password=secret)

    secret, source = _get_secret(profile, prompter, kind, question)
    try:
        access, id_tok = request(secret)
    except CredentialsRejected as e:
        if source != "keychain":
            raise
        if not prompter.interactive:
            raise AuthError(f"{e.message} The {what} saved in the OS keychain for profile '{profile.name}' was used; "
                            "it has not been deleted.",
                            hint=f"If the {what} has changed, sign in once without --yes to enter the new one, or "
                                 f"delete the saved one with `vmdeploy forget-secret {profile.name}`. {e.hint}") from e
        warn(f"{e.message} The {what} saved in the OS keychain was used. {e.hint} Enter the {what} to try again; it "
             "replaces the saved one after a successful sign-in, and until then nothing is deleted.")
        secret, source = prompter.password(question), "prompt"
        access, id_tok = request(secret)
    return access, id_tok, (kind, secret, source)


# ---------------------------------------------------------------------------------------------- checks
def is_free_hypervisor_license(licenses) -> bool:
    """The free 'vSphere Hypervisor' edition makes the API read-only for every write operation
    (William Lam, 'The Dreaded fault.RestrictedVersion.summary Error'). Detected by edition name."""
    for lic in licenses or []:
        name = (getattr(lic, "name", "") or "").lower()
        key = (getattr(lic, "editionKey", "") or "").lower()
        if "hypervisor" in name or key == "esxbasic":
            return True
    return False


def check_environment(conn: Connection) -> None:
    about = conn.about
    major = int((about.version or "0").split(".")[0] or 0)
    if major not in TESTED_MAJOR_VERSIONS:
        msg = f"{about.fullName} is not a version this tool supports (supported: vSphere 8.x and 9.x)."
        conn.warnings.append(msg)
        warn(msg)
    if not conn.is_vcenter:
        lm = conn.content.licenseManager
        if lm and is_free_hypervisor_license(lm.licenses):
            raise LicenseRestricted(
                f"{conn.profile.host} is licensed with the free vSphere Hypervisor edition.",
                hint="With that licence the vSphere API is read-only, so VMs cannot be created through it. "
                     "A paid licence, a VMUG Advantage licence, or the 60-day evaluation mode is required.",
            )
        host = _first_host(conn)
        mgmt_ip = getattr(getattr(host, "summary", None), "managementServerIp", None) if host else None
        if mgmt_ip:
            conn.managed_by = mgmt_ip
            msg = (f"This ESXi host is managed by vCenter Server {mgmt_ip}. Deploying directly to the host works, "
                   "but connecting to vCenter instead keeps vCenter's inventory and DRS in charge.")
            conn.warnings.append(msg)
            warn(msg)


def _first_host(conn: Connection):
    view = conn.content.viewManager.CreateContainerView(conn.content.rootFolder, [vim.HostSystem], True)
    try:
        return view.view[0] if view.view else None
    finally:
        view.Destroy()


def license_fault_to_error(e: Exception) -> Exception:
    if isinstance(e, vim.fault.RestrictedVersion):
        return LicenseRestricted("The host refused a write operation because of its licence (RestrictedVersion).",
                                 hint="The free vSphere Hypervisor licence makes the API read-only.")
    return e
