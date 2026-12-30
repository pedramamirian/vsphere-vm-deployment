"""TLS certificate trust: validate normally, otherwise let the user trust once / trust always / decline.

Order of checks for the server the tool signs in to (vCenter, or a standalone ESXi host):

1. --trust-fingerprint names the certificate(s) it may present: another one is refused, also when a CA vouches for it.
2. The exact certificate was pinned earlier ("trust always"), or during this run ("trust once"). -> connect, and verify
   on every connection that the server still presents that exact certificate. A *changed* certificate is refused, like
   SSH's "REMOTE HOST IDENTIFICATION HAS CHANGED": no CA replaces the pin. `vmdeploy trust add` replaces it.
3. The certificate validates (chain and host name) against the OS trust store, or against the root CA that the user
   chose to trust from this very vCenter (downloaded from https://<vcenter>/certs/download.zip). -> connect normally.
4. Otherwise the user is shown the certificate, read without any check, and asked.

An ESXi host that receives disk uploads during an OVA import (vouch): the thumbprint that vCenter reports for it over the
signed-in session must match, on every upload connection, whatever else accepts the certificate. A remembered certificate must
match as well. When vCenter reports no thumbprint: the pin; the OS trust store; vCenter's own saved root CA, if vCenter lists
that host in its inventory; otherwise the question. An ESXi host signed in to directly is trusted as at the sign-in, with no
other server's word for it; a thumbprint it reports for itself must still be that of the certificate it presents.

A saved vCenter root CA counts for that vCenter, and for the hosts it is asked about in that way, and for nothing else: a
certificate it has signed does not make a server one of them. That is this tool's rule, not one of vSphere's.

Certificate validation is never switched off globally.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import logging
import re
import socket
import ssl
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID, NameOID

from . import localstate
from .errors import ConfigError, TrustError, UserAborted
from .paths import config_dir

log = logging.getLogger(__name__)

_SPACES = re.compile(r" {2,}")
MAX_CA_ZIP, MAX_CA_FILE, MAX_CA_FILES = 4 * 2**20, 256 * 1024, 1000  # what vCenter's CA bundle may be, at most
TRUST_ONCE = "once"
TRUST_ALWAYS = "always"
TRUST_CA = "vcenter-ca"
DECLINE = "decline"


# ------------------------------------------------------------------------------------------ certificate info
@dataclass
class CertInfo:
    der: bytes
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    sans: list[str]
    sha256: str  # lower-case hex, no separators
    sha1: str
    subject_dn: str = ""  # full distinguished name, RFC 4514
    issuer_dn: str = ""

    @property
    def pem(self) -> str:
        return ssl.DER_cert_to_PEM_cert(self.der)

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    @property
    def expired(self) -> bool:
        return self.not_after < datetime.now(UTC)

    def validity_problem(self) -> str | None:
        """Why TLS will refuse this certificate whatever the user decides (dates are checked even for a pinned
        certificate), or None."""
        now = datetime.now(UTC)
        if self.not_after < now:
            return f"expired on {self.not_after:%Y-%m-%d}"
        if self.not_before > now:
            return f"is not valid before {self.not_before:%Y-%m-%d %H:%M} UTC"
        return None

    def matches(self, thumbprint: str) -> bool:
        """Is it the certificate with this (normalized) SHA-1 or SHA-256 thumbprint?"""
        return thumbprint in (self.sha1, self.sha256)

    @staticmethod
    def pretty(hexdigest: str) -> str:
        return ":".join(hexdigest[i:i + 2] for i in range(0, len(hexdigest), 2)).upper()

    @classmethod
    def from_der(cls, der: bytes) -> CertInfo:
        cert = x509.load_der_x509_certificate(der)

        def name(n: x509.Name) -> str:
            cn = n.get_attributes_for_oid(NameOID.COMMON_NAME)
            return cn[0].value if cn else n.rfc4514_string()

        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            sans = [str(v) for v in san.get_values_for_type(x509.DNSName)] + \
                   [str(v) for v in san.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            sans = []
        return cls(
            der=der,
            subject=name(cert.subject),
            issuer=name(cert.issuer),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            sans=sans,
            sha256=hashlib.sha256(der).hexdigest(),
            sha1=hashlib.sha1(der, usedforsecurity=False).hexdigest(),
            subject_dn=cert.subject.rfc4514_string(),
            issuer_dn=cert.issuer.rfc4514_string(),
        )

    @classmethod
    def from_pem(cls, pem: str) -> CertInfo:
        return cls.from_der(ssl.PEM_cert_to_DER_cert(pem))


def normalize_fingerprint(fp: str) -> str:
    return fp.replace(":", "").replace(" ", "").lower()


def check_fingerprint(fp: str) -> str:
    """A SHA-256 fingerprint given by the user, as compared. Anything else is refused before any connection: it could
    only end as "another certificate", and an empty one (e.g. a script's unset variable) must not mean "no check"."""
    sha = normalize_fingerprint(fp)
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ConfigError("--trust-fingerprint is not a SHA-256 certificate fingerprint. Nothing was sent.",
                          hint="A SHA-256 fingerprint has 64 hexadecimal digits (':' between them is fine)."
                               + (" This one has 40, so it is a SHA-1 thumbprint: look for the SHA-256 one."
                                  if re.fullmatch(r"[0-9a-f]{40}", sha) else ""))
    return sha


# ------------------------------------------------------------------------------------------ network helpers
def fetch_peer_cert(host: str, port: int = 443, timeout: float = 15.0) -> bytes:
    """Return the server's leaf certificate (DER) without validating it. Used only to *show* it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only read the certificate here; nothing sensitive is sent
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    except OSError as e:
        raise TrustError(f"Could not open a TLS connection to {host}:{port}: {e}",
                         hint="Check the hostname/IP, port, DNS and firewall.") from e
    if not der:
        raise TrustError(f"{host}:{port} did not present a certificate.")
    return der


def _validating_context(cadata: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if cadata:
        ctx.load_verify_locations(cadata=cadata)
    return ctx


def validates(host: str, port: int, cadata: str | None = None, timeout: float = 15.0, *,
              os_store: bool = True) -> tuple[bool, str]:
    """Does the certificate chain + hostname validate (against the OS store, plus optional extra CAs)? With
    os_store=False, against `cadata` alone."""
    ctx = _validating_context(cadata) if os_store else ssl.create_default_context(cadata=cadata)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host):
            return True, "valid"
    except ssl.SSLCertVerificationError as e:
        return False, e.verify_message or str(e)
    except ssl.SSLError as e:
        return False, str(e)
    except OSError as e:
        raise TrustError(f"Could not connect to {host}:{port}: {e}") from e


def validated_peer_cert(host: str, port: int, cadata: str | None = None, timeout: float = 15.0) -> bytes:
    """The server's certificate (DER), read over a connection that validates it like validates() (chain and
    hostname). A validated decision records this one: a certificate read without checks (fetch_peer_cert) could
    come from anyone on the network path."""
    ctx = _validating_context(cadata)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    except ssl.SSLError as e:  # it validated a moment ago: the certificate on the way changed
        raise TrustError(f"The certificate of {host}:{port} validated on one connection but not on the next ({e}); "
                         "refusing to continue.",
                         hint="Check for a proxy or device that intercepts TLS on the way to this server, then try "
                              "again.") from e
    except OSError as e:  # timeouts, resets, DNS: a network problem, not a certificate one
        raise TrustError(f"Could not connect to {host}:{port}: {e}") from e
    if not der:
        raise TrustError(f"{host}:{port} did not present a certificate.")
    return der


def pinned_context(pem: str) -> ssl.SSLContext:
    """TLS context whose only trust anchor is one specific certificate.

    * VERIFY_X509_PARTIAL_CHAIN lets OpenSSL accept a trusted *leaf* (e.g. an ESXi certificate issued by an
      untrusted VMCA) as the anchor, so the chain does not need to be complete.
    * VERIFY_X509_STRICT is cleared because some ESXi/VMCA certificates lack extensions strict mode demands.
    * Hostname checking is off because the user explicitly accepted this certificate for this endpoint
      (commonly reached by IP). Any other certificate fails the handshake.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=pem)
    flags = ctx.verify_flags | getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    ctx.verify_flags = flags
    return ctx


def _pinned_handshake(host: str, port: int, pem: str, timeout: float, *,
                      check_hostname: bool = False) -> BaseException | None:
    """One TLS handshake whose only trust anchor is `pem`: None if it succeeded, otherwise the error."""
    try:
        ctx = pinned_context(pem)
        ctx.check_hostname = check_hostname
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host):
            return None
    except (ssl.SSLError, OSError) as e:
        return e


def pinned_handshake_ok(host: str, port: int, pem: str, timeout: float = 15.0) -> bool:
    return _pinned_handshake(host, port, pem, timeout) is None


_NAME_MISMATCH = (62, 64)  # OpenSSL's X509_V_ERR_HOSTNAME_MISMATCH and X509_V_ERR_IP_ADDRESS_MISMATCH


def lists_name(host: str, port: int, cert: CertInfo, timeout: float = 10.0) -> bool | None:
    """Does this certificate list `host`, by OpenSSL's own rules (wildcards, IP addresses)? Checked on a handshake
    whose only trust anchor is this certificate, so the name is the only thing that can fail. None when that cannot
    be told (e.g. the server presented another certificate, or could not be reached)."""
    error = _pinned_handshake(host, port, cert.pem, timeout, check_hostname=True)
    if error is None:
        return True
    return False if getattr(error, "verify_code", None) in _NAME_MISMATCH else None


def other_name_advice(what: str = "server") -> str:
    """What to do about a certificate that does not list the name used. The names it lists are the server's own
    choice (an interception lists the interceptor's): never advice to use them without knowing they are this one."""
    return (f"If you know one of the names or addresses it lists to be this {what}, use that one instead (in the "
            "connection profile too: `vmdeploy profile add`). If you do not, be careful: this may not be the server "
            "you meant.")


def visible(text: object) -> str:
    r"""Text taken from a certificate (or anything else a server chose), safe to show: control characters
    (newline, ESC, ...), invisible Unicode formatting characters (e.g. right-to-left overrides) and unusual
    spaces are shown as \x.. / \u.... codes instead of acting on the terminal, and runs of spaces are shown as
    one (padding could otherwise push text to the start of a wrapped line)."""
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return _SPACES.sub(" ", "".join(out))


def shown(text: object) -> str:
    r"""Server-supplied text for a Rich markup string: visible() plus markup escaping. Security review: an
    unescaped Subject Alternative Name such as `x"]\nSHA-256 fingerprint: <the real server's>[conceal black]`
    could add a fake fingerprint line to the trust prompt and hide the real one."""
    from rich.markup import escape

    return escape(visible(text))


def cert_detail_lines(cert: CertInfo, reason: str = "") -> list[tuple[str, bool]]:
    """(Rich markup line, chosen by the server?) in the fixed layout shown at the trust prompt. Every certificate
    field goes through shown(), so it is displayed as text, never as markup or terminal control codes."""
    lines = [
        (f'Subject: "{shown(cert.subject_dn or cert.subject)}"', True),
        (f'Issuer: "{shown(cert.issuer_dn or cert.issuer)}"' + ("  (self-signed)" if cert.self_signed else ""), True),
        ("Names/IPs: [" + ", ".join(f'"{shown(n)}"' for n in cert.sans) + "]", True),
        (f"Valid from: {cert.not_before.isoformat()}", False),
        (f"Expires: {cert.not_after.isoformat()}" + ("  [red](EXPIRED)[/]" if cert.expired else ""), False),
        (f"SHA-256 fingerprint: {CertInfo.pretty(cert.sha256)}", False),
    ]
    if reason:
        lines.append((f"[dim]Validation result: {shown(reason)}[/]", True))
    return lines


def cert_details(cert: CertInfo, reason: str = "") -> str:
    return "\n".join(text for text, _ in cert_detail_lines(cert, reason))


def print_cert_details(console, cert: CertInfo, reason: str = "") -> None:
    """Each line the server chose (subject, issuer, names) is printed on exactly one terminal line, cut with "..."
    if too long: it can never wrap so that its own text starts a line that looks like the real fingerprint."""
    for text, from_server in cert_detail_lines(cert, reason):
        console.print(text, markup=True, highlight=False, emoji=False, no_wrap=from_server,
                      overflow="ellipsis" if from_server else "fold")


# ------------------------------------------------------------------------------------------ persistent store
def host_key(host: str) -> str:
    """A host name or address as vmdeploy stores and compares it: lower case, because host names are
    case-insensitive (DNS), so VCSA.example.com and vcsa.example.com are one server. An IPv6 zone (fe80::1%eth0)
    is a network interface name and keeps its letters."""
    address, pct, zone = host.partition("%")
    return address.lower() + pct + zone


def endpoint_key(endpoint: str) -> str:
    """host:port as trust entries (and the account history) are keyed, the host as host_key: one server has one
    saved certificate, not a second trust prompt. Without a port, all of it is the host."""
    text = endpoint.strip()
    host, colon, port = text.rpartition(":")
    if not colon or not port.isdigit():  # "vcsa.example.com", "[fd00::ab]", "fe80::1%eth0"
        return host_key(text)
    return host_key(host) + colon + port


def certificate_failure(e: BaseException | None) -> ssl.SSLCertVerificationError | None:
    """The failed certificate check behind an error: the error itself, or the one it was raised from or while
    handling (pyVmomi's sign-in wraps it in a HostConnectFault). None when a certificate check is not the cause."""
    seen: set[int] = set()
    while e is not None and id(e) not in seen:
        if isinstance(e, ssl.SSLCertVerificationError):
            return e
        seen.add(id(e))
        e = e.__cause__ or e.__context__
    return None


def _added(entry) -> str:
    """When a trust entry was saved (ISO 8601 UTC, so the text sorts by time); "" if unknown."""
    return str(entry.get("added") or "") if isinstance(entry, dict) else ""


_STORE_HINT = ("Nothing was sent, and no certificate was trusted. Restore the file from a backup, or delete it: remembered "
               "certificates and saved root CAs are then forgotten, and you are asked about each server again.")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


def _is_pin(entry) -> bool:
    return isinstance(entry, dict) and isinstance(entry.get("sha256"), str) and bool(_FINGERPRINT.fullmatch(entry["sha256"]))


def _is_ca(entry) -> bool:
    pems = entry.get("pems") if isinstance(entry, dict) else None
    return isinstance(pems, list) and bool(pems) and all(isinstance(p, str) for p in pems)


def has_port(key: str) -> bool:
    return re.fullmatch(r".+:\d+", key) is not None


class TrustStore:
    """trusted_hosts.json: pinned leaf certificates and trusted vCenter root CAs, keyed by endpoint_key. A CA's key is the
    vCenter it was downloaded from, and the only server it counts for (ca_for)."""

    def __init__(self, path: Path | None = None):
        self.path = path or (config_dir() / "trusted_hosts.json")

    def _load(self) -> dict:
        """The saved trust. A damaged file or entry stops here: skipping it would forget a pin, and with it the reason to
        refuse a changed certificate."""
        data = localstate.read_json(self.path, _STORE_HINT) or {}
        for kind, valid in (("pins", _is_pin), ("cas", _is_ca)):
            saved = {} if data.get(kind) is None else data[kind]
            if not isinstance(saved, dict) or not all(valid(v) for v in saved.values()):
                raise localstate.damaged(self.path, f'an entry under "{kind}" is not what vmdeploy writes', _STORE_HINT)
            merged: dict = {}  # entries saved before keys were lower case are found too; of two that differ
            for k, v in saved.items():  # only in letter case, the newest is kept (the next save drops the other)
                key = endpoint_key(k)
                if key not in merged or _added(v) >= _added(merged[key]):
                    merged[key] = v
            data[kind] = merged
        return data

    def _save(self, data: dict) -> None:
        localstate.write(self.path, json.dumps(data, indent=2))

    def pin(self, endpoint: str) -> dict | None:
        return self._load()["pins"].get(endpoint_key(endpoint))

    def add_pin(self, endpoint: str, cert: CertInfo) -> None:
        with localstate.changing(self.path):
            data = self._load()
            data["pins"][endpoint_key(endpoint)] = {
                "sha256": cert.sha256,
                "subject": cert.subject,
                "not_after": cert.not_after.isoformat(),
                "pem": cert.pem,
                "added": datetime.now(UTC).isoformat(timespec="seconds"),
            }
            self._save(data)

    def remove(self, endpoint_or_ca: str) -> list[str]:
        """Forget a pin and a saved CA bundle: what was forgotten ("certificate", "root CA"). An IPv6 endpoint may be
        given as `profile list` shows it ([fd00::10]:443); entries are stored as host:port."""
        keys = {endpoint_key(endpoint_or_ca)}
        if m := re.fullmatch(r"\[([^\]]+)\]:(\d+)", endpoint_or_ca.strip()):
            keys.add(endpoint_key(f"{m.group(1)}:{m.group(2)}"))
        with localstate.changing(self.path):
            data = self._load()
            removed = [what for kind, what in (("pins", "certificate"), ("cas", "root CA"))
                       if [data[kind].pop(key) for key in keys if key in data[kind]]]
            if removed:
                self._save(data)
        return removed

    def add_cas(self, source: str, pems: list[str]) -> None:
        with localstate.changing(self.path):
            data = self._load()
            data["cas"][endpoint_key(source)] = {"pems": pems, "added": datetime.now(UTC).isoformat(timespec="seconds")}
            self._save(data)

    def ca_for(self, endpoint: str) -> str | None:
        """The root CAs saved from this vCenter. CAs of another server are never among them, also those saved by
        vmdeploy 0.2.0 or earlier, which used every saved CA for every server."""
        entry = self._load()["cas"].get(endpoint_key(endpoint))
        return "\n".join(entry["pems"]) if entry else None

    def other_cas(self, endpoint: str) -> list[str]:
        """The other vCenters whose root CAs are saved: to say why they do not count for this server."""
        return sorted(k for k in self._load()["cas"] if k != endpoint_key(endpoint))

    def entries(self) -> dict:
        return self._load()


# ------------------------------------------------------------------------------------------ decisions
def _validated_scope(cadata: str | None, vcenter: str = "") -> str:
    """What a validated chain was checked against (no extra network round-trip to tell the two apart)."""
    return f"OS trust store + root CA saved from {vcenter}" if cadata else "OS trust store"


@dataclass
class TrustDecision:
    host: str
    port: int
    mode: str  # "validated" | "pinned"
    cert: CertInfo
    cadata: str | None = None
    scope: str = ""  # how the trust was established, shown by `doctor`, e.g. "this session only"
    reported: str = ""  # the thumbprint reported for this host: every connection must present that certificate too
    reporter: str = "vCenter"  # who reports it

    def describe(self) -> str:
        return f"{self.mode}, {self.scope}" if self.scope else self.mode

    @property
    def endpoint(self) -> str:
        """host:port, with an IPv6 address in brackets."""
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    def refused(self, e: ssl.SSLCertVerificationError, action: str) -> TrustError:
        """The error for a certificate that failed this decision's check (renewed or intercepted since it was
        trusted, expired, issued for another name): a TrustError with the reason, never a network error that a
        caller could retry or take for an interrupted transfer. The one wording for every connection; raise it
        `from e`."""
        reason = getattr(e, "verify_message", None) or getattr(e, "reason", None) or str(e)
        # Not `trust remove`: with the old pin kept, the next connection says that the certificate CHANGED and
        # shows the fingerprint that was trusted (security review).
        hint = ("Run the command again to see the certificate the server presents now (vmdeploy says that it CHANGED "
                "if you had saved the old one). Trust it only if you expected a change, e.g. a renewal."
                if self.mode == "pinned" else
                "Check the server's certificate: renewed, expired, or issued for another name?")
        return TrustError(f"{self.endpoint} presented a certificate that is not the trusted one ({reason}); "
                          f"{action} stopped.", hint=hint)

    def ssl_context(self) -> ssl.SSLContext:
        """A verifying TLS context. For pinned hosts the *only* trust anchor is the exact certificate the user
        accepted, so every handshake on every connection (including pooled / reconnected ones) is checked
        against it by OpenSSL itself; `check_peer()` is an additional exact-match check on raw connections."""
        if self.mode == "validated":
            return _validating_context(self.cadata)
        return pinned_context(self.cert.pem)

    def check_peer(self, der: bytes | None) -> None:
        """Is this the pinned certificate, and the reported one? A validated connection may present any certificate
        a CA vouches for, so the reported one is compared here too, not only when the decision was made."""
        if self.mode == "pinned" and (not der or hashlib.sha256(der).hexdigest() != self.cert.sha256):
            raise TrustError(f"The certificate presented by {self.host}:{self.port} changed during the session; "
                             "refusing to continue.")
        if self.reported and not (der and (cert := CertInfo.from_der(der)).matches(self.reported)):
            raise not_the_reported_one(self.endpoint, self.reported, cert if der else None, self.reporter)

    def connect(self, timeout: float, action: str) -> http.client.HTTPSConnection:
        """An HTTPS connection to this server over ssl_context(), its certificate checked again by check_peer()
        before anything is sent. A certificate that does not validate is a TrustError ("... `action` stopped"),
        never a network error that a caller could take for an interrupted transfer, retry or work around. Every raw
        HTTPS request vmdeploy makes goes through here (pyVmomi's own connection is given ssl_context())."""
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.ssl_context())
        try:
            conn.connect()
            self.check_peer(conn.sock.getpeercert(binary_form=True))
        except ssl.SSLCertVerificationError as e:
            conn.close()
            raise self.refused(e, action) from e
        except BaseException:
            conn.close()
            raise
        return conn


class TrustManager:
    """Per-run trust decisions, backed by the persistent TrustStore."""

    def __init__(self, store: TrustStore | None = None, prompter=None, assume_fingerprints: list[str] | None = None):
        self.store = store or TrustStore()
        self.prompter = prompter
        self._session: dict[str, TrustDecision] = {}
        self._assume = {check_fingerprint(f) for f in (assume_fingerprints or [])}

    def decision(self, host: str, port: int = 443, *, is_vcenter_candidate: bool = True,
                 remember: bool = True) -> TrustDecision:
        """How to trust host:port: --trust-fingerprint, a saved pin, validated, or the user's answer. `remember`:
        whether "Trust and remember" is offered."""
        endpoint = f"{host}:{port}"
        if (known := self._session.get(endpoint_key(endpoint))) is not None:
            return known

        pinned = self.store.pin(endpoint)
        if self._assume or pinned:
            cert = CertInfo.from_der(fetch_peer_cert(host, port))  # compared with these before anything is sent
            if self._assume:
                return self._remember(self._given_for_the_run(host, port, cert, pinned))
            return self._remember(self._pinned(host, port, cert, pinned))

        cadata = self.store.ca_for(endpoint)
        ok, reason = validates(host, port, cadata)
        if ok:
            # Recorded from a connection validated the same way, never from an unchecked one: `trust add
            # --vcenter-ca` downloads the CA bundle over this decision (security review).
            cert = CertInfo.from_der(validated_peer_cert(host, port, cadata))
            log.info("Certificate for %s validated (%s)", endpoint, cert.subject)
            return self._remember(TrustDecision(host, port, "validated", cert, cadata,
                                                scope=_validated_scope(cadata, endpoint)))
        cert = CertInfo.from_der(fetch_peer_cert(host, port))
        return self._ask(host, port, cert, reason, offer_ca=is_vcenter_candidate, remember=remember)

    def _given_for_the_run(self, host: str, port: int, cert: CertInfo, pinned: dict | None) -> TrustDecision:
        """--trust-fingerprint is what this server must present, not one more way to trust it."""
        endpoint = f"{host}:{port}"
        if cert.sha256 not in self._assume:
            raise TrustError(f"{endpoint} does not present the certificate given with --trust-fingerprint. "
                             "Nothing was sent.",
                             hint=f"Its fingerprint is {CertInfo.pretty(cert.sha256)}. If the certificate was "
                                  "renewed, verify the new fingerprint out-of-band before you use it. Without "
                                  "--trust-fingerprint, the certificate is checked as usual.")
        log.info("Certificate for %s matches a fingerprint passed with --trust-fingerprint", endpoint)
        _refuse_out_of_date(endpoint, cert)
        if pinned and pinned["sha256"] != cert.sha256:
            from .ui import warn

            warn(f"The certificate remembered for {endpoint} is another one. It stays remembered: --trust-fingerprint "
                 f"counts for this run only. `vmdeploy trust add {host} --port {port} --trust-fingerprint ...` replaces it.")
        return TrustDecision(host, port, "pinned", cert, scope="--trust-fingerprint")

    def _pinned(self, host: str, port: int, cert: CertInfo, pinned: dict) -> TrustDecision:
        """The remembered certificate, or a refusal. A CA that signed the new one, or anybody else's word for it, does not
        settle a change: the pin is the more specific choice, and only the user replaces it (enroll)."""
        endpoint = f"{host}:{port}"
        if pinned["sha256"] != cert.sha256:
            raise TrustError(f"The certificate of {endpoint} has CHANGED since you chose to remember it. Nothing was "
                             f"sent. (Remembered: {CertInfo.pretty(pinned['sha256'])}. Presented now, not verified: "
                             f"{CertInfo.pretty(cert.sha256)}.)",
                             hint="This is expected after a renewal, but it can also mean the connection is being "
                                  "intercepted. Compare the new fingerprint with the server's own (vSphere Client or "
                                  f"console). If it is right, run `vmdeploy trust add {host} --port {port}`: it shows both "
                                  "and asks before it replaces the remembered one.")
        log.info("Certificate for %s matches the pinned certificate", endpoint)
        _refuse_out_of_date(endpoint, cert)
        return TrustDecision(host, port, "pinned", cert, scope="remembered")

    def enroll(self, host: str, port: int = 443) -> TrustDecision:
        """`vmdeploy trust add`: trust a server ahead of time, and the only way a remembered certificate is replaced: by the
        user's answer after seeing both, or with --trust-fingerprint, which must match and is then remembered."""
        endpoint = f"{host}:{port}"
        pinned = self.store.pin(endpoint)
        if not self._assume and pinned is None:
            return self.decision(host, port)
        cert = CertInfo.from_der(fetch_peer_cert(host, port))
        if self._assume:
            self._given_for_the_run(host, port, cert, None)  # refused here when it is another one
            self.store.add_pin(endpoint, cert)
            log.info("Certificate for %s remembered%s", endpoint,
                     f" (it replaces {CertInfo.pretty(pinned['sha256'])})" if pinned else "")
            return self._remember(TrustDecision(host, port, "pinned", cert, scope="remembered"))
        if pinned["sha256"] == cert.sha256:
            return self._remember(self._pinned(host, port, cert, pinned))
        _ok, reason = validates(host, port, self.store.ca_for(endpoint))  # only shown: it does not replace the pin
        return self._ask(host, port, cert, reason, changed_from=pinned)

    def vouch(self, host: str, port: int, thumbprint: str | None, *, vcenter: str | None = None,
              manages: Callable[[str], bool] | None = None, reporter: str = "vCenter") -> TrustDecision:
        """Trust the ESXi host an upload goes to, on the word of the server already signed in to: it named the host, and
        reports the thumbprint of its certificate. A reported thumbprint must match, also for a host that was accepted
        before in this run, is remembered, or has a certificate this computer trusts: nobody is asked about another one.
        `vcenter`: that server's host:port when it is a vCenter. Its own saved root CA counts for the host only when it
        reports no thumbprint, and only if `manages` finds the host in its inventory: having the same issuer does not make
        a server one of its hosts. `reporter`: who reports the thumbprint, for the messages. Signed in to an ESXi host
        directly, the decision of the sign-in counts, and the host's own word only as a check that it is consistent."""
        reported = (normalize_fingerprint(thumbprint) or thumbprint) if thumbprint else ""  # ":" is no match, not "none"
        d = self._session.get(endpoint_key(f"{host}:{port}"))
        if d is None:
            d = self._remember(self._upload_host(host, port, reported, vcenter, manages, reporter))
        elif reported and d.mode == "validated" and not d.cert.matches(reported):  # renewed during a long run?
            d = self._remember(replace(d, cert=CertInfo.from_der(validated_peer_cert(host, port, d.cadata))))
        if not reported:
            return d
        if not d.cert.matches(reported):
            raise not_the_reported_one(d.endpoint, reported, d.cert, reporter)
        log.info("ESXi host %s certificate matches the thumbprint reported by %s (%s)", d.endpoint, reporter, d.describe())
        return replace(d, reported=reported, reporter=reporter)

    def _upload_host(self, host: str, port: int, reported: str, vcenter: str | None,
                     manages: Callable[[str], bool] | None, reporter: str) -> TrustDecision:
        """What accepts the certificate of an upload host that this run has not connected to yet."""
        endpoint = f"{host}:{port}"
        if pinned := self.store.pin(endpoint):
            return self._pinned(host, port, CertInfo.from_der(fetch_peer_cert(host, port)), pinned)
        ok, reason = validates(host, port)
        if ok:
            cert = CertInfo.from_der(validated_peer_cert(host, port))
            return TrustDecision(host, port, "validated", cert, scope=_validated_scope(None))
        if reported:
            cert = CertInfo.from_der(fetch_peer_cert(host, port))
            _refuse_out_of_date(endpoint, cert)
            if not cert.matches(reported):
                raise not_the_reported_one(endpoint, reported, cert, reporter)
            return TrustDecision(host, port, "pinned", cert, scope=f"thumbprint reported by {reporter}")
        cadata = self.store.ca_for(vcenter) if vcenter else None
        if cadata and manages is not None and manages(host):
            ok, ca_reason = validates(host, port, cadata)
            if ok:
                cert = CertInfo.from_der(validated_peer_cert(host, port, cadata))
                log.info("ESXi host %s: listed by %s, certificate validated with its root CA", endpoint, vcenter)
                return TrustDecision(host, port, "validated", cert, cadata, scope=_validated_scope(cadata, vcenter))
            reason = ca_reason
        return self._ask(host, port, CertInfo.from_der(fetch_peer_cert(host, port)), reason)

    def outdated(self, host: str, port: int, thumbprint: str | None) -> bool:
        """Is the certificate remembered for this host another one than the server signed in to reports for it? An upload
        there would be refused (vouch): to be said before anything is changed."""
        pinned = self.store.pin(f"{host}:{port}") if thumbprint else None
        if not pinned:
            return False
        try:
            return not CertInfo.from_pem(pinned["pem"]).matches(normalize_fingerprint(thumbprint))
        except (KeyError, TypeError, ValueError):  # the upload itself compares the SHA-256
            return False

    def check_upload(self, host: str, port: int, thumbprint: str | None, *, reporter: str = "vCenter") -> None:
        """Make the connection an upload to this ESXi host makes, and send nothing over it. Raises TrustError for whatever
        would stop the upload, and also when that cannot be found out: the host does not answer, or no thumbprint is
        reported for it (the upload's lease may still name one, which would then be compared). Nobody is asked."""
        if not thumbprint:
            raise TrustError(f"{reporter} reports no certificate thumbprint for {host}, so the certificate it presents could "
                             "not be compared")
        fetch_peer_cert(host, port, timeout=5)  # one that does not answer is known soon
        try:
            self.vouch(host, port, thumbprint, reporter=reporter).connect(15, "the upload").close()
        except OSError as e:
            raise TrustError(f"Could not open a TLS connection to {host}:{port}: {e}") from e

    def _remember(self, d: TrustDecision) -> TrustDecision:
        self._session[endpoint_key(f"{d.host}:{d.port}")] = d
        return d

    def _ask(self, host: str, port: int, cert: CertInfo, reason: str, *, changed_from: dict | None = None,
             offer_ca: bool = False, remember: bool = True) -> TrustDecision:
        """Show the certificate and ask. `changed_from`: the remembered one it would replace (only `trust add` asks
        that; every other command refuses a changed certificate)."""
        from .ui import console

        endpoint = f"{host}:{port}"
        p = self.prompter
        if problem := cert.validity_problem():
            # TLS refuses it whatever the user chooses: say so, instead of offering a trust that cannot work.
            if p is not None and p.interactive:
                with p.section(f"Certificate check: {endpoint}"):
                    print_cert_details(console, cert, reason)
            _refuse_out_of_date(endpoint, cert, problem)
        # A name mismatch: no CA can make a certificate valid for a name it does not list, so trusting vCenter's root
        # CA cannot help. OpenSSL reports it once the chain reaches a CA this computer trusts (it checks the name
        # before the signatures, so a forged certificate can look the same: nothing here says the server is genuine).
        name_only = "Hostname mismatch" in reason or "IP address mismatch" in reason
        # Only for a connection the user chose by name (not an ESXi host at the address vCenter reports).
        other_name = f"The certificate does not list {host}. {other_name_advice()}" if name_only and offer_ca else None
        others = [] if changed_from or name_only else self.store.other_cas(endpoint)
        other_ca = (f"The root CA saved from {', '.join(others)} counts only for that vCenter and the ESXi hosts it "
                    "manages, not for this server.") if others else None
        if p is None or not p.interactive:
            advice = [x for x in (other_name, other_ca) if x]
            if changed_from:
                advice.append("Run this command in a terminal to be asked, or give the new certificate's fingerprint, "
                              "verified out-of-band, with --trust-fingerprint.")
            else:
                advice.append(f"Run `vmdeploy trust add {host} --port {port}` interactively once, or pass "
                              f"--trust-fingerprint {CertInfo.pretty(cert.sha256)} after verifying it out-of-band.")
            raise TrustError(f"The certificate presented by {endpoint} is not trusted ({reason}).", hint=" ".join(advice))
        with p.section(f"Certificate check: {endpoint}"):
            if changed_from:
                console.print(
                    "[bold red]WARNING: the certificate for this server has CHANGED since you chose to remember it.[/]\n"
                    "This is expected after a certificate renewal, but it can also mean the connection is being "
                    "intercepted.\n"
                    f"Remembered SHA-256 fingerprint: {CertInfo.pretty(changed_from['sha256'])}\n"
                    "The certificate it presents now:")
            else:
                console.print("This server certificate is not yet trusted.")
            print_cert_details(console, cert, reason)
            # Not offered for a changed certificate (the user must look at that change, not trust a whole CA), for a
            # name mismatch (see above), nor by a standalone ESXi host, which has no CA bundle to download.
            root_ca = offer_ca and not changed_from and not name_only and publishes_ca_bundle(host, port, cert)
            if root_ca and lists_name(host, port, cert) is False:
                # e.g. its VMCA is not trusted yet, so the reason names the chain; the name does not match either
                root_ca = False
                other_name = f"The certificate does not list {host}. {other_name_advice()}"
            for line in (other_name, other_ca):
                if line:
                    console.print(line, markup=False)
            console.print("[yellow]This is what the server presented, not a verified identity. Compare the fingerprint "
                          "with a trusted administrative view (vSphere Client or the server's console).[/]")
            if changed_from:
                options = [("Replace the remembered certificate with this one", TRUST_ALWAYS)]
            else:
                options = [("Trust for this session", TRUST_ONCE)]
                if remember:
                    options.append(("Trust and remember", TRUST_ALWAYS))
            if root_ca:
                options.append(("Trust this vCenter's root CA (for this vCenter, also after a renewal, and its ESXi hosts)",
                                TRUST_CA))
            options.append(("Cancel", DECLINE))
            answer = p.numbered("Certificate trust choice:", options, default=DECLINE)

        log.info("Trust prompt for %s: user chose %r for certificate %s (SHA-256 %s)", endpoint, answer,
                 cert.subject, CertInfo.pretty(cert.sha256))
        if answer == DECLINE:
            raise UserAborted(f"Connection to {endpoint} cancelled: the certificate was not trusted. Nothing was sent."
                              + (" The remembered certificate was kept." if changed_from else ""))
        if answer == TRUST_CA:
            decision = self._adopt_vcenter_ca(host, port, cert)
            console.print(f"vCenter's root CA trusted and remembered ({shown(decision.scope)}). It counts for this vCenter, "
                          "also after a certificate renewal, and for ESXi hosts this vCenter sends uploads to. For any "
                          "other server you are asked.")
            return self._remember(decision)
        if answer == TRUST_ALWAYS:
            self.store.add_pin(endpoint, cert)
            console.print("Certificate trusted and remembered. Future connections to this server will be accepted "
                          "without asking while it presents this exact certificate.")
            return self._remember(TrustDecision(host, port, "pinned", cert, scope="remembered"))
        console.print("Certificate trusted for this session only. Saved trust was not changed.")
        return self._remember(TrustDecision(host, port, "pinned", cert, scope="this session only"))

    def _save_vcenter_ca(self, decision: TrustDecision) -> list[str]:
        """Download vCenter's root CA bundle over `decision`'s own connection rules: a validated server's chain and
        hostname are checked again, a pinned one must present the certificate that was remembered or that the user
        accepted. A certificate read without checks is never the anchor of this download (security review). The
        bundle is saved only if it validates the server's certificate on its own (chain and hostname, normal TLS
        rules; not with the help of the OS trust store). Otherwise nothing is saved, so a CA that does not apply
        to this server never ends up in the trust store that every connection is checked against."""
        host, port = decision.host, decision.port
        endpoint = f"{host}:{port}"
        pems = download_vcenter_ca(decision)
        if not pems:
            raise TrustError(f"{endpoint} did not provide any root CA certificates at /certs/download.zip. "
                             "Nothing was saved.",
                             hint="Check that this is a vCenter Server, or choose 'Trust and remember' instead.")
        ok, reason = validates(host, port, "\n".join(pems), os_store=False)
        if not ok:
            raise TrustError(f"vCenter's root CA does not validate the certificate of {endpoint} ({reason}). "
                             "Nothing was saved.",
                             hint="Choose 'Trust and remember' to pin this exact certificate instead. If you connect "
                                  "by IP, check that the IP is in the certificate's Names/IPs.")
        self.store.add_cas(endpoint, pems)
        log.info("Saved %d vCenter root CA certificate(s) from %s: %s", len(pems), endpoint,
                 ", ".join(CertInfo.from_pem(p).subject for p in pems))
        return pems

    def _adopt_vcenter_ca(self, host: str, port: int, cert: CertInfo) -> TrustDecision:
        pems = self._save_vcenter_ca(TrustDecision(host, port, "pinned", cert))  # the certificate the user accepted
        return TrustDecision(host, port, "validated", cert, self.store.ca_for(f"{host}:{port}"),
                             scope=f"vCenter root CA from {host}:{port}, {len(pems)} certificate(s)")

    def trust_vcenter_ca(self, host: str, port: int = 443) -> int:
        """`vmdeploy trust add --vcenter-ca`: trust vCenter's root CA bundle for this vCenter (and its ESXi hosts, see
        vouch), after the server's own certificate is trusted for this session (asked like at first use, never
        remembered: a pin saved before a CA step that then failed stayed behind, though the message said nothing was
        saved). A certificate remembered earlier must still match, and stays remembered. Refused before any question when
        the certificate does not list `host`: no CA can make it valid for that name."""
        if not validates(host, port, self.store.ca_for(f"{host}:{port}"))[0]:  # one that validates lists the name
            cert = CertInfo.from_der(fetch_peer_cert(host, port))
            if lists_name(host, port, cert) is False:
                names = ", ".join(visible(n) for n in cert.sans[:5]) + (", ..." if len(cert.sans) > 5 else "")
                raise TrustError(f"The certificate of {host}:{port} does not list {host}"
                                 + (f" (it lists {names})" if names else "") + ", so no root CA can make it valid "
                                 "for that name. Nothing was changed.", hint=other_name_advice("vCenter"))
        decision = self.decision(host, port, is_vcenter_candidate=False, remember=False)
        return len(self._save_vcenter_ca(decision))


def not_the_reported_one(endpoint: str, reported: str, cert: CertInfo | None, reporter: str = "vCenter") -> TrustError:
    """The refusal of an upload host whose certificate is not the one that is reported for it."""
    managed = reporter == "vCenter"
    now = CertInfo.pretty(cert.sha256 if len(reported) == 64 else cert.sha1) if cert else "none"
    return TrustError(f"The upload to {endpoint} was stopped: {reporter} reports another certificate for this host than the one "
                      f"it presents. Nothing was sent to it. (Reported thumbprint: {CertInfo.pretty(reported)}. Presented "
                      f"now, not verified: {now}.)",
                      hint="This is so even when a CA or your computer trusts the certificate, and there is no option to go "
                           "on anyway. Either the host's certificate was replaced and "
                           + ("vCenter still has the old one" if managed else "not all of its services use the new one yet")
                           + ", or the connection to the host is being intercepted. Compare the presented one with the "
                             "host's own on its console. If it is right, "
                           + ("reconnect the host in the vSphere Client so that vCenter takes over the new one"
                              if managed else "restart the host's management agents, or the host")
                           + ", then run this again.")


def _refuse_out_of_date(endpoint: str, cert: CertInfo, problem: str | None = None) -> None:
    problem = problem or cert.validity_problem()
    if problem:
        raise TrustError(f"The certificate of {endpoint} {problem}. TLS refuses a certificate outside its validity "
                         "dates, even a trusted one, so this server cannot be used until it is renewed.",
                         hint="Renew the server's certificate (in the vSphere Client: the host's Configure > "
                              "Certificate; for vCenter: Administration > Certificate Management), or check this "
                              "computer's date and time. Then connect again.")


def download_vcenter_ca(decision: TrustDecision) -> list[str]:
    """Fetch vCenter's trusted root CA bundle over the decision's connection: validated (chain and hostname), or
    pinned to the certificate that was remembered or that the user accepted. Documented in Broadcom KB 330833
    (https://<vcenter>/certs/download.zip)."""

    conn = decision.connect(30, "the CA bundle download")  # a failing certificate is a TrustError, not an SSL error
    try:
        conn.request("GET", "/certs/download.zip")
        resp = conn.getresponse()
        if resp.status != 200:
            log.warning("/certs/download.zip returned HTTP %s", resp.status)
            return []
        blob = resp.read(MAX_CA_ZIP + 1)
    finally:
        conn.close()
    if len(blob) > MAX_CA_ZIP:
        raise TrustError(f"{decision.endpoint} sent more than a CA bundle can hold. Nothing was saved.")
    try:
        return extract_ca_pems(blob)
    except (zipfile.BadZipFile, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error) as e:
        raise TrustError(f"{decision.endpoint} did not send a readable CA bundle ({e}). Nothing was saved.") from e


def publishes_ca_bundle(host: str, port: int, cert: CertInfo) -> bool:
    """Does this server publish vCenter's CA bundle? Decides whether "Trust this vCenter's root CA" is offered.

    The trust prompt comes before sign-in, so the server type (vCenter or standalone ESXi) is not known yet.
    ESXi has no /certs/download.zip. The request is anonymous and uses a TLS connection pinned to the exact
    certificate being shown, so nothing is sent to any other server; the body is not read.
    """
    decision = TrustDecision(host, port, "pinned", cert)
    conn = None
    try:
        conn = decision.connect(10, "the CA bundle check")
        conn.request("GET", "/certs/download.zip")
        return conn.getresponse().status == 200
    except (OSError, http.client.HTTPException, TrustError) as e:
        log.debug("CA bundle probe on %s:%s failed: %s", host, port, e)
        return False
    finally:
        if conn is not None:
            conn.close()


def _is_ca_certificate(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:  # an old root without it; TLS decides
        return cert.subject == cert.issuer


def extract_ca_pems(zip_bytes: bytes) -> list[str]:
    """The CA certificates in the zip: certs/lin/*.0 (PEM), certs/win/*.crt, next to *.r0 / *.crl revocation lists. A
    bundle has a few small files; one that unpacks to much more than that is refused."""
    pems: list[str] = []
    seen: set[str] = set()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_CA_FILES:
            raise ValueError(f"it has {len(infos)} files")
        for info in infos:
            base = info.filename.rsplit("/", 1)[-1]
            if not (base.endswith(".crt") or (base.rsplit(".", 1)[-1].isdigit())):
                continue
            with zf.open(info) as f:
                raw = f.read(MAX_CA_FILE + 1)
            if len(raw) > MAX_CA_FILE:
                raise ValueError(f"{visible(base)} is far too large for a certificate")
            try:
                cert = x509.load_pem_x509_certificate(raw)
            except ValueError:
                try:
                    cert = x509.load_der_x509_certificate(raw)
                except ValueError:
                    continue
            if not _is_ca_certificate(cert):
                continue
            pem = cert.public_bytes(serialization.Encoding.PEM).decode()
            fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            if fp not in seen:
                seen.add(fp)
                pems.append(pem)
    return pems
