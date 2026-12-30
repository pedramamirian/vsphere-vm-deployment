"""Logging with secret redaction, and the same care for text shown or saved elsewhere.

Every run writes a log file (path printed at the end) so users can attach it to a GitHub issue.
Passwords, tokens, session cookies, cloud-init user-data and private keys are scrubbed before
anything is written, both to the file and to the console in verbose mode (redact).

Errors, hints and warnings also reach the screen, a batch's results file and --json. They quote servers, URLs and
libraries, so they go through scrub(): every secret this run knows, and the forms only a secret has.
"""

from __future__ import annotations

import contextlib
import errno
import html
import json
import logging
import re
import threading
import urllib.parse
from datetime import datetime
from pathlib import Path

from .paths import fallback_log_dir, log_dir

_NAMES = (r"(password|passwd|pwd|secret|token|client_secret|access_token|id_token|refresh_token|subject_token|"
          r"actor_token|client_assertion|user-data|userdata)")
# Forms that only a secret has, wherever they appear.
_SECRET_FORMS = [
    (re.compile(r"(?i)(authorization:\s*)(\S+\s+)?\S+"), r"\1***"),
    (re.compile(r"(?i)(vmware_soap_session=)[^;\s]+"), r"\1***"),
    (re.compile(r"(?i)(vmware-api-session-id:\s*)\S+"), r"\1***"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "***PRIVATE KEY***"),
    (re.compile(r"<saml2?:Assertion.*?</saml2?:Assertion>", re.S), "***SAML***"),
]
_PATTERNS = [
    # key=value / "key": "value" style secrets
    (re.compile(_NAMES + r"(['\"]?\s*[=:]\s*['\"]?)([^'\"\s,}&]+)", re.I), r"\1\2***"),
    *_SECRET_FORMS,
]
# The same for text a person reads: only `name=value` and `"name": "value"`, because "password: it is too short" is a
# sentence that must stay readable.
_TEXT_PATTERNS = [
    (re.compile(r"\b" + _NAMES + r"=([^\s&,;'\")}]+)", re.I), r"\1=***"),
    (re.compile(r"(['\"])" + _NAMES + r"\1(\s*:\s*)(['\"]).*?(?<!\\)\4", re.I | re.S), r"\1\2\1\3\4***\4"),
    *_SECRET_FORMS,
]

# Exact secret values registered at runtime (e.g. the password the user typed) are also scrubbed.
_runtime_secrets: set[str] = set()

_URL_USERINFO = re.compile(r"((?:https?|ftp)://)[^/\s?#]+@", re.I)  # up to the last @: a password may hold one
_URL_QUERY = re.compile(r"((?:https?|ftp)://[^\s?#]+)\?[^\s#]*", re.I)


def safe_url(url: str) -> str:
    """URL without user:password@ and without the query string (pre-signed URLs carry tokens there)."""
    if not url:
        return url
    return _URL_QUERY.sub(r"\1?***", _URL_USERINFO.sub(r"\1***@", url))


def register_secret(value: str | None) -> None:
    """From now on `value` is replaced by *** in the log, errors and warnings; also as it is written in a URL, in
    JSON or in XML."""
    if value and len(value) >= 4:
        _runtime_secrets.update({value, urllib.parse.quote(value, safe=""), urllib.parse.quote(value),
                                 urllib.parse.quote_plus(value), json.dumps(value)[1:-1],
                                 json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value),
                                 html.escape(value, quote=False)})


def register_url_secrets(url: str | None) -> None:
    """The password and the query string (e.g. a pre-signed token) of a URL the user gave: an error from a library may
    quote a part of the URL that safe_url() cannot recognise on its own."""
    try:
        parts = urllib.parse.urlsplit(url or "")
    except ValueError:  # not a URL: refused by whoever uses it
        return
    userinfo, _, host = parts.netloc.rpartition("@")
    _user, _, password = userinfo.partition(":")
    for secret in (password, urllib.parse.unquote(password), parts.query):
        register_secret(secret)
    if password:
        register_secret(f"{password}@{host}")


def _without_known(text: str) -> str:
    for secret in sorted(_runtime_secrets, key=len, reverse=True):
        text = text.replace(secret, "***")
    return text


def redact(text: str) -> str:
    """For the log: on the safe side, anything that looks like `password: value` goes."""
    text = _without_known(text)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return safe_url(text)


def scrub(text: str) -> str:
    """For an error, hint or warning that is shown on screen or saved in a results file: without any secret this run
    knows, and without the forms only a secret has, but otherwise as it was written."""
    text = _without_known(str(text))
    for pattern, repl in _TEXT_PATTERNS:
        text = pattern.sub(repl, text)
    return safe_url(text)


_context = threading.local()


def set_log_label(label: str | None) -> None:
    """Prefix this thread's log lines with `label` (a batch names the VM each line is about), or stop (None)."""
    _context.label = label


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001 - never let logging crash the tool
            msg = str(record.msg)
        label = getattr(_context, "label", None)
        if label and not getattr(record, "vmdeploy_labelled", False):  # each handler filters the same record
            msg = f"[{label}] {msg}"
            record.vmdeploy_labelled = True
        record.msg = redact(msg)
        record.args = ()
        return True


class RedactingFormatter(logging.Formatter):
    """Also scrubs tracebacks, which logging formats after filters have run."""

    def formatException(self, ei) -> str:  # noqa: N802 - logging API
        return redact(super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:  # noqa: N802 - logging API
        return redact(super().formatStack(stack_info))

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


_log_file: Path | None = None


# Pass as `extra=` for lines that only belong in the log file (the console already showed the message).
FILE_ONLY = {"file_only": True}


class _NotFileOnly(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not getattr(record, "file_only", False)


def _new_log(folder: Path, stamp: str) -> Path:
    """A new, empty log file that only this user can read. Not one that is there already: another run's of the same
    second, or, in a folder others can write to, a link of theirs to somewhere else."""
    from . import localstate

    for k in range(1, 100):
        path = folder / f"vmdeploy-{stamp}{f'-{k}' if k > 1 else ''}.log"
        with contextlib.suppress(FileExistsError):
            localstate.create(path).close()
            return path
    raise FileExistsError(errno.EEXIST, "too many logs of the same second", str(folder))


def setup_logging(verbose: int = 0) -> Path:
    """Configure the root logger. Returns the path of this run's log file."""
    global _log_file
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG)

    folder = log_dir()
    try:
        _log_file = _new_log(folder, stamp)
    except OSError as e:  # a chosen folder that exists but cannot be written to: the run still gets a log
        _log_file = _new_log(fallback_log_dir(f"Cannot write to the log folder {folder} ({e.strerror or e}); using the "
                                              "default folder this time."), stamp)
    fh = logging.FileHandler(_log_file, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(RedactingFormatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    fh.addFilter(RedactingFilter())
    root.addHandler(fh)

    if verbose:
        from rich.logging import RichHandler

        from .ui import console

        ch = RichHandler(console=console, show_path=False, markup=False, rich_tracebacks=False)
        ch.setLevel(logging.DEBUG if verbose > 1 else logging.INFO)
        ch.setFormatter(RedactingFormatter("%(message)s"))  # tracebacks too
        ch.addFilter(RedactingFilter())
        ch.addFilter(_NotFileOnly())
        root.addHandler(ch)

    # pyVmomi and urllib3 are chatty at DEBUG; keep them at WARNING unless -vv.
    for noisy in ("urllib3", "pyVmomi", "pyVim"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbose > 1 else logging.WARNING)
    return _log_file


def current_log_file() -> Path | None:
    return _log_file
