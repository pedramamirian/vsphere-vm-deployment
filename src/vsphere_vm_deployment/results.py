"""Reading a batch's results file. It decides what `destroy --batch` deletes and what `deploy --retry-failed` deploys,
it can be old, damaged, edited or somebody else's, and it names other files. So every reader goes through read(): a
file is taken as a whole or refused, before signing in. What it says is still only a claim about VMs: batch.py checks
each one against the server (its ID, instance UUID, and the batch its Notes name).

batch.py writes these files (ResultsFile there)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Callable
from datetime import datetime
from itertools import pairwise
from pathlib import Path, PureWindowsPath

from . import limits
from .batchplan import BUILDING, DEPLOYED, FAILED, NOT_STARTED, PROBLEM, SKIPPED
from .errors import ConfigError
from .paths import log_dir
from .ui import one_line

MAX_BYTES = 64 * limits.MiB  # a batch of thousands of VMs writes a few MB
STATUSES = frozenset({DEPLOYED, PROBLEM, FAILED, SKIPPED, NOT_STARTED, BUILDING})
IMAGE_KINDS = frozenset({"local", "url", "preset", "datastore"})

_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_VM_ID = re.compile(r"[A-Za-z0-9][\w.-]{0,79}", re.ASCII)
_FILE_NAME = re.compile(r"\w[\w .()+@-]*\.json", re.IGNORECASE)
_CONSOLE_URN = re.compile(r"urn:vmomi:VirtualMachine:[^:/]+:([0-9a-fA-F-]{36})")


# ------------------------------------------------------------------------------------------------ what a value may be
def _text(v: object) -> bool:
    return isinstance(v, str)


def _line(v: object) -> bool:
    """A name or path: one line, without control characters (they could hide what a list shows)."""
    return isinstance(v, str) and bool(v.strip()) and one_line(v)


def _matches(pattern: re.Pattern) -> Callable[[object], bool]:
    return lambda v: isinstance(v, str) and pattern.fullmatch(v) is not None


def _flag(v: object) -> bool:
    return isinstance(v, bool)


def _count(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 100_000


def _time(v: object) -> bool:
    try:
        return isinstance(v, str) and datetime.fromisoformat(v) is not None
    except ValueError:
        return False


def _address(v: object) -> bool:
    try:
        return isinstance(v, str) and ipaddress.ip_interface(v.strip()) is not None
    except ValueError:
        return False


def _replaced(v: object) -> bool:
    return isinstance(v, dict) and v.get("outcome") in ("deleted", "unfinished")


# Each field when it is there and not null. Others are ignored: they are only shown, or a later version's.
_FILE: dict[str, Callable[[object], bool]] = {
    "version": _line, "started": _time, "finished": _time, "saved": _time, "datacenter": lambda v: v == "" or _line(v),
    "vcenter_uuid": _matches(_UUID), "esxi_uuid": _matches(_UUID), "batch_id": _matches(_UUID),
    "retry_of": _line, "retry_of_id": _matches(_UUID), "manifest": _line, "manifest_sha256": _matches(_SHA256),
    "profile": _line, "image": _text, "image_sha256": _matches(_SHA256), "source": lambda v: isinstance(v, dict),
    "options": lambda v: isinstance(v, dict), "answers": lambda v: isinstance(v, dict),
}
_VM: dict[str, Callable[[object], bool]] = {
    "name": _line, "pattern_name": _line, "status": lambda v: isinstance(v, str) and v in STATUSES,
    "host": _text, "datastore": _text, "address": _address, "moid": _matches(_VM_ID), "instance_uuid": _matches(_UUID),
    "kept": _flag, "created": _flag, "cleanup_failed": _flag, "unconfirmed": _flag, "replaced": _replaced,
    "left": lambda v: isinstance(v, list) and all(map(_line, v)),
    "step": _text, "error": _text, "hint": _text, "console_url": _text,
}
_SOURCE: dict[str, Callable[[object], bool]] = {
    "kind": lambda v: isinstance(v, str) and v in IMAGE_KINDS, "value": _text, "sha256": _matches(_SHA256),
    "redacted": _flag,
}
_OPTIONS: dict[str, Callable[[object], bool]] = {
    "parallel": _count, "parallel_uploads": _count, "per_host": _count, "stop_on_failure": _flag, "keep_failed": _flag,
}


def _bad_fields(got: dict, known: dict[str, Callable[[object], bool]]) -> list[str]:
    return [k for k, ok in known.items() if got.get(k) is not None and not ok(got[k])]


def _problem(doc: dict) -> str | None:
    """What is wrong with a results file's content, or None. Names the field, never its value (it may be anything)."""
    if bad := _bad_fields(doc, _FILE):
        return f"its {bad[0]} is not valid"
    if doc.get("vcenter_uuid") and doc.get("esxi_uuid"):
        return "it names two servers"
    for part, known in (("source", _SOURCE), ("options", _OPTIONS)):
        if bad := _bad_fields(doc.get(part) or {}, known):
            return f"its {part}.{bad[0]} is not valid"
    if doc.get("source") and not doc["source"].get("kind"):
        return "its source.kind is missing"
    ids: set[str] = set()
    for k, r in enumerate(doc["vms"], 1):
        if not isinstance(r, dict):
            return f"entry {k} of its VMs is not valid"
        missing = [f for f in ("name", "status") if r.get(f) is None]
        if missing or (bad := _bad_fields(r, _VM)):
            return f"entry {k} of its VMs has no valid {(missing or bad)[0]}"
        if r.get("moid"):
            if r["moid"] in ids:
                return f"two of its VMs have the ID {r['moid']}"
            ids.add(r["moid"])
    return None


# ------------------------------------------------------------------------------------------------ files
def read(f: Path) -> dict:
    """A results file's content, checked. ConfigError when it cannot be read, or is anything else."""
    f = Path(f)
    try:
        if not f.is_file():  # not a device or a pipe
            raise ConfigError(f"Could not read {f}: there is no such file.")
        if f.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{f} is too large to be a batch results file.")
        doc = json.loads(limits.read_file(f, MAX_BYTES).decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise ConfigError(f"Could not read {f}: {e or 'nested too deeply'}") from None
    if not isinstance(doc, dict) or doc.get("batch") is not True or not isinstance(doc.get("vms"), list):
        raise ConfigError(f"{f} is not a batch results file.",
                          hint="Use the batch-<date>-<time>.json file a batch printed.")
    if why := _problem(doc):
        raise ConfigError(f"{f} cannot be used: {why}. It is damaged, was edited, or is from another version.",
                          hint="Nothing was changed. Use an intact copy, or handle its VMs one by one (`vmdeploy list` "
                               "shows them).")
    return doc


def other_computer(named: str, by: Path, windows: bool = os.name == "nt") -> str | None:
    """The computer (or device) that a path in a results file leads to, on Windows, unless the file itself is in the
    same share; None for this computer's own. Only looking whether such a file exists already connects and signs in to
    that computer, and a results file may have been written, or changed, by somebody else."""
    if not windows:
        return None
    share = PureWindowsPath(named).drive
    if not share.startswith("\\\\") or share.lower() == PureWindowsPath(by).drive.lower():
        return None
    return share


def server_of(doc: dict, row: dict | None = None) -> str | None:
    """The server a file's VM IDs belong to (inventory.server_uuid). Files written before it was recorded have it in a
    VM's console link."""
    urn = _CONSOLE_URN.search((row or {}).get("console_url") or "")
    server = doc.get("vcenter_uuid") or doc.get("esxi_uuid") or (urn.group(1) if urn else None)
    return server.lower() if server else None


def finished(doc: dict) -> bool:
    """Does the file say when its batch ended? If not, the batch is still running, was stopped before its end (the file is
    saved while it runs), or the file was changed: every version that writes these files, from 0.2.0 on, notes the end."""
    return _time(doc.get("finished"))


def _earlier_file(named: str, by: Path) -> Path | None:
    """The file of the run that `by` retried. Only the file name counts, looked up beside `by` and in the log folder:
    a path in a file may be another computer's, or anywhere. Nor does a link lead out of these folders."""
    name = re.split(r"[\\/]", named)[-1]
    if not _FILE_NAME.fullmatch(name):
        return None
    folders = [by.absolute().parent]
    try:
        folders.append(log_dir())
    except OSError:  # a share that is offline
        pass
    for folder in folders:
        f = folder / name
        try:
            if f.is_file() and f.resolve().parent == folder.resolve():
                return f
        except OSError:
            continue
    return None


def with_earlier(f: Path) -> tuple[list[tuple[Path, dict]], str | None]:
    """A results file and the runs it retried (`retry_of`, back to the first), newest first, and the name of one that is
    not there any more (it ends the chain). ConfigError when they do not belong together: a loop, another server, or
    not the run that was retried."""
    runs = [(Path(f), read(f))]
    seen = {str(Path(f).resolve()).lower()}
    while named := runs[-1][1].get("retry_of"):
        by, doc = runs[-1]
        prev = _earlier_file(named, by)
        if prev is None:
            return runs, re.split(r"[\\/]", named)[-1]
        why = None
        key = str(prev.resolve()).lower()
        if key in seen:
            raise ConfigError(f"{by.name} cannot be used: it names {prev.name} as the run it retried, which leads back "
                              "to itself. It was edited.", hint="Nothing was changed.")
        seen.add(key)
        first = read(prev)
        if server_of(doc) and server_of(first) and server_of(doc) != server_of(first):
            why = "was deployed to another server"
        elif doc.get("retry_of_id") and doc["retry_of_id"] != first.get("batch_id"):
            why = "is another batch than the one it retried"
        if why:
            raise ConfigError(f"{by.name} cannot be used: {prev.name}, which it names as the run it retried, {why}.",
                              hint="Nothing was changed. If that file was replaced, move it away: only the VMs of "
                                   f"{by.name} itself are used then.")
        runs.append((prev, first))
    return runs, None


NOT_ALL_RUNS = "the results files do not show every run before this one"


def unknown_run(runs: list[tuple[Path, dict]], gone: str | None) -> str | None:
    """Why there can be an earlier run that is not among these (both as with_earlier returns them), or None: they lead back
    to the first. Such a run can have made VMs of this batch too."""
    docs = [doc for _f, doc in runs]
    if gone:
        return f"the results file {gone}, which would say so, is missing"
    if (docs[-1].get("retry_of_id") or any(doc.get("retry_of_id") != prev.get("batch_id") for doc, prev in pairwise(docs))
            or any(not finished(doc) and not doc.get("batch_id") for doc in docs)):
        return NOT_ALL_RUNS
    return None
