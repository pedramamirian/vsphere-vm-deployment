"""Byte-level transfers with progress callbacks and integrity checks.

* Downloads (internet -> local cache) use the OS trust store and honour HTTPS_PROXY / HTTP_PROXY.
  The SHA-256 is computed while downloading; the file only gets its final name once it matches.
  A server may redirect a download, but never from HTTPS to an unencrypted address (open_url).
* Uploads (local -> vCenter datastore / ESXi NFC endpoint) go over a connection whose certificate was
  validated or pinned by trust.py, and the peer certificate is re-checked on every connection.
"""

from __future__ import annotations

import contextlib
import glob
import hashlib
import http.client
import json
import logging
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from . import __version__, limits
from .errors import ChecksumMismatch, ConfigError, DeploymentError, ImageError, InsecureRedirect
from .logsetup import safe_url
from .trust import TrustDecision

log = logging.getLogger(__name__)
CHUNK = 1024 * 1024
USER_AGENT = f"vsphere-vm-deployment/{__version__}"

ProgressFactory = Callable[[str, int | None], Callable[[int], None]]


def sha256_file(path: Path, progress: Callable[[int], None] | None = None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
            if progress:
                progress(len(chunk))
    return h.hexdigest()


def norm_sha256(value: str | None) -> str:
    """A SHA-256 as typed or pasted (any case, ':' separators like a certificate fingerprint, spaces around it) in
    the one canonical form that every comparison uses."""
    return (value or "").strip().lower().replace(":", "")


def check_sha256(value: str | None, what: str = "--sha256") -> str | None:
    """A SHA-256 given by the user (--sha256 or image.sha256), in canonical form; None when none was given. Anything
    that is not 64 hex characters is refused before any file is read or downloaded, instead of ending as a
    mismatch afterwards. So is an empty value (e.g. a script's unset variable): a check was asked for, and going on
    without one would hide that."""
    if value is None:
        return None
    if not value.strip():
        raise ConfigError(f"{what} is empty, so the image could not be checked.",
                          hint="Give the image's SHA-256, or leave it out to deploy without checking against one.")
    sha = norm_sha256(value)
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ConfigError(f"{what} must be a SHA-256: 64 hexadecimal characters (':' separators are allowed).",
                          hint="Copy the value again from where the image is published.")
    return sha


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to where the request may go. HTTPS never leads to an address without it: what was
    encrypted and from a checked server would arrive, or be sent, in clear text. With `follow` off no redirect is
    followed at all (a request that carries credentials)."""

    def __init__(self, follow: bool = True):
        self.follow = follow

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = (urllib.parse.urlsplit(u).scheme.lower() for u in (req.full_url, newurl))
        to = f"{safe_url(req.full_url)} redirects to {safe_url(newurl)}"
        if not self.follow:
            raise InsecureRedirect(f"{to}. Credentials are not sent on to another address.",
                                   hint="Use the address it redirects to, if it is the right one.")
        if new not in ("http", "https") or (old == "https" and new != "https"):
            raise InsecureRedirect(f"{to}, which is not HTTPS. Not followed: the connection would no longer be "
                                   "encrypted, nor the server checked.",
                                   hint="Look for another https:// address of the file, or download it yourself, "
                                        "check its SHA-256 and use --local.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_url(request: urllib.request.Request, *, timeout: float, context: ssl.SSLContext | None = None,
             follow_redirects: bool = True):
    """urllib's urlopen (OS trust store, proxies from the environment) with _SafeRedirects."""
    handlers: list = [_SafeRedirects(follow_redirects)]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def http_get_json(url: str, timeout: float = 30) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with open_url(req, timeout=timeout) as resp:
            return json.loads(limits.read_all(resp, limits.IMAGE_INDEX).decode())
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        raise ImageError(f"Could not fetch {safe_url(url)}: {getattr(e, 'reason', None) or e}") from e
    except ValueError as e:  # not JSON (or not text): e.g. a proxy's sign-in page
        raise ImageError(f"{safe_url(url)} did not answer with the expected data: {e}") from e


def _check_complete(received: int, expected: int | None) -> None:
    """http.client returns b'' (not an error) when a connection closes before Content-Length bytes arrived, so a
    dropped download or datastore read would otherwise look complete. Raised as http.client.IncompleteRead, which
    the callers already report as an interrupted transfer (and the partial file is discarded)."""
    if expected is not None and received != expected:
        raise http.client.IncompleteRead(b"", expected - received)


@dataclass(frozen=True)
class Version:
    """Which version of a file a server says it gave, to ask later whether it has changed: its ETag, or else its date
    together with the path it was at (a date alone would not tell one file from another that is older)."""

    etag: str | None = None
    last_modified: str | None = None
    path: str | None = None

    def __bool__(self) -> bool:
        return bool(self.etag or self.last_modified)

    def conditions(self) -> dict[str, str]:
        out = {"If-None-Match": self.etag} if self.etag else {"If-Modified-Since": self.last_modified}
        return {k: v for k, v in out.items() if v}

    def saved(self) -> dict[str, str | None]:
        return {"etag": self.etag, "last_modified": self.last_modified, "path": self.path}

    @classmethod
    def of(cls, meta: dict) -> Version:
        """From a cached file's record; anything in it that cannot be sent as a header is ignored."""
        return cls(*(_plain_value(meta.get(k)) for k in ("etag", "last_modified", "path")))


@dataclass(frozen=True)
class Downloaded:
    sha256: str
    url: str  # where the file finally came from, after any redirect
    version: Version = Version()


class NotAnswered(ImageError):
    """The server could not be asked, or gave an error instead of the file: nothing was received."""


def _plain_value(value: object) -> str | None:
    """A text that can be sent in a request header as it is, or None."""
    return value if isinstance(value, str) and 0 < len(value) <= 1024 and value.isascii() and value.isprintable() \
        else None


def _path(url: str) -> str | None:
    return _plain_value(urllib.parse.urlsplit(url).path)


PART_ABANDONED_S = 24 * 3600


@contextlib.contextmanager
def part_file(dest: Path) -> Iterator[Path]:
    """A new, empty file next to `dest` to receive it, for this run alone, deleted unless it was moved to its place. Two
    runs that fetched the same file wrote into one: the first to finish used it, with its SHA-256 as received, while the
    other was still writing over it. Parts that a killed run left behind are deleted once they are a day old."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    for old in dest.parent.glob(glob.escape(dest.name) + ".*part"):
        with contextlib.suppress(OSError):
            if time.time() - old.stat().st_mtime > PART_ABANDONED_S:
                old.unlink()
    part = dest.with_name(f"{dest.name}.{secrets.token_hex(4)}.part")
    open(part, "xb").close()  # images are no secret: readable as the folder's other files are (a shared cache)
    try:
        yield part
    finally:
        with contextlib.suppress(OSError):
            part.unlink(missing_ok=True)


def download(url: str, dest: Path, *, expected_sha256: str | None, progress_factory: ProgressFactory,
             timeout: float = 60, unless: Version | None = None) -> Downloaded | None:
    """Download `url` to `dest`. Raises ChecksumMismatch if `expected_sha256` differs.

    `unless`: the version already here. None is returned, and nothing downloaded, when the server says it still has
    that one. NotAnswered is raised only before anything of the file was received."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(unless.conditions() if unless else {})})
    h = hashlib.sha256()
    hint = "Check your internet connection, proxy settings (HTTPS_PROXY) and the URL, then run the command again."
    try:
        resp = open_url(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 304 and unless:
            if unless.etag or _path(e.geturl() or url) == unless.path:
                return None
            # The URL leads to another file now, and "not changed since that date" says nothing about which one.
            return download(url, dest, expected_sha256=expected_sha256, progress_factory=progress_factory,
                            timeout=timeout)
        raise NotAnswered(f"Download failed: HTTP {e.code} for {safe_url(url)}") from e
    except (OSError, http.client.HTTPException) as e:  # URLError is an OSError
        raise NotAnswered(f"Download failed for {safe_url(url)}: {getattr(e, 'reason', None) or e}", hint=hint) from e
    with part_file(dest) as part:
        try:
            with resp:
                etag = _plain_value(resp.headers.get("ETag"))
                if unless and etag and etag == unless.etag and not etag.startswith("W/"):
                    return None  # a server that ignores If-None-Match, but names the same bytes
                total = resp.headers.get("Content-Length")
                expected = int(total) if total and total.isdigit() else None
                advance = progress_factory(f"Downloading {dest.name}", expected)
                got = 0
                with open(part, "wb") as out:
                    while chunk := resp.read(CHUNK):
                        out.write(chunk)
                        h.update(chunk)
                        got += len(chunk)
                        advance(len(chunk))
                _check_complete(got, expected)
                final = resp.geturl()
        except (OSError, http.client.HTTPException) as e:
            raise ImageError(f"Download failed for {safe_url(url)}: {getattr(e, 'reason', None) or e}",
                             hint=hint) from e
        digest = h.hexdigest()
        if expected_sha256 and digest != norm_sha256(expected_sha256):
            raise ChecksumMismatch(f"SHA-256 of the downloaded file does not match the expected value.\n"
                                   f"  expected {norm_sha256(expected_sha256)}\n  got      {digest}",
                                   hint="The download was corrupted or the file was changed at the source. "
                                        "The partial file has been deleted; try again.")
        part.replace(dest)
    return Downloaded(digest, final, Version(etag, _plain_value(resp.headers.get("Last-Modified")), _path(final)))


def upload_stream(decision: TrustDecision, method: str, path_and_query: str, stream: BinaryIO, size: int, *,
                  headers: dict[str, str] | None = None, progress: Callable[[int], None] | None = None,
                  timeout: float = 120, digest: hashlib._Hash | None = None) -> int:
    """Stream `size` bytes from `stream` to https://host:port/path. Returns the HTTP status.
    If `digest` is given, every byte sent is fed into it so the caller can confirm what was uploaded."""
    conn = None
    try:
        conn = decision.connect(timeout, "the upload")
        conn.putrequest(method, path_and_query, skip_accept_encoding=True)
        hdrs = {"Content-Length": str(size), "User-Agent": USER_AGENT, "Connection": "close"}
        hdrs.update(headers or {})
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        sent = 0
        while sent < size:
            chunk = stream.read(min(CHUNK, size - sent))
            if not chunk:
                raise DeploymentError(f"Source ended after {sent} of {size} bytes during upload.")
            conn.send(chunk)
            if digest is not None:
                digest.update(chunk)
            sent += len(chunk)
            if progress:
                progress(len(chunk))
        resp = conn.getresponse()
        body = resp.read(2048)
        if resp.status >= 300:
            raise DeploymentError(f"Upload to {decision.host} failed: HTTP {resp.status} {resp.reason}",
                                  hint=body.decode(errors="replace")[:300] or None)
        return resp.status
    except (OSError, http.client.HTTPException) as e:
        raise DeploymentError(f"Upload to {decision.host} was interrupted: {e}") from e
    finally:
        if conn is not None:
            conn.close()


def read_stream(decision: TrustDecision, path_and_query: str, sink: Callable[[bytes], None], *,
                headers: dict[str, str] | None = None, progress_factory: ProgressFactory | None = None,
                description: str = "Reading", timeout: float = 120) -> int:
    """GET https://host:port/path over the trusted (pinned/validated) connection, feeding every chunk to `sink`.
    Used to read files from datastores. Returns the number of bytes read."""
    conn = None
    try:
        conn = decision.connect(timeout, "reading")
        hdrs = {"User-Agent": USER_AGENT, "Connection": "close"}
        hdrs.update(headers or {})
        conn.request("GET", path_and_query, headers=hdrs)
        resp = conn.getresponse()
        if resp.status >= 300:
            raise DeploymentError(f"Reading from {decision.host} failed: HTTP {resp.status} {resp.reason}")
        total = resp.getheader("Content-Length")
        expected = int(total) if total and total.isdigit() else None
        advance = progress_factory(description, expected) if progress_factory else (lambda n: None)
        read = 0
        while chunk := resp.read(CHUNK):
            sink(chunk)
            read += len(chunk)
            advance(len(chunk))
        _check_complete(read, expected)
        return read
    except (OSError, http.client.HTTPException) as e:
        raise DeploymentError(f"Reading from {decision.host} was interrupted: {e}") from e
    finally:
        if conn is not None:
            conn.close()


def read_range(decision: TrustDecision, path_and_query: str, offset: int, length: int, *,
               headers: dict[str, str] | None = None, timeout: float = 60) -> bytes | None:
    """Read `length` bytes at `offset` with an HTTP Range request. None when the server does not honour ranges
    (the body is then not read, so a whole multi-GB file is never pulled by accident) or the read fails; a
    certificate that does not validate raises TrustError, as for every other read."""
    conn = None
    try:
        conn = decision.connect(timeout, "reading")
        hdrs = {"User-Agent": USER_AGENT, "Connection": "close", "Range": f"bytes={offset}-{offset + length - 1}"}
        hdrs.update(headers or {})
        conn.request("GET", path_and_query, headers=hdrs)
        resp = conn.getresponse()
        if resp.status != 206:  # e.g. 200 (ranges not honoured), 401/403 (no access to that datastore), 404
            log.info("Ranged read of %s refused: HTTP %s %s", path_and_query.split("?", 1)[0], resp.status,
                     resp.reason)
            return None
        return resp.read(length)
    except (OSError, http.client.HTTPException) as e:  # a certificate failure is a TrustError, not caught here
        log.info("Ranged read of %s failed: %s", path_and_query.split("?", 1)[0], e)
        return None
    finally:
        if conn is not None:
            conn.close()


def datastore_url_path(datacenter: str, datastore: str, path: str) -> str:
    """vSphere datastore HTTP access: /folder/<path>?dcPath=<datacenter>&dsName=<datastore>
    (vSphere Web Services SDK Programming Guide, 'HTTP Access to vSphere Server Files')."""
    q = urllib.parse.urlencode({"dcPath": datacenter, "dsName": datastore})
    return f"/folder/{urllib.parse.quote(path)}?{q}"
