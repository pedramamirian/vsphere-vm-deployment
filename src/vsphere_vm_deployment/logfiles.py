"""Finding logs and batch results files again: `latest`, a bare file name, and the `vmdeploy logs` listing."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from . import limits, results
from .errors import ConfigError
from .paths import log_dir

LATEST = "latest"
_STAMP = re.compile(r"(\d{8}-\d{6})")
_BATCH_FILE = re.compile(r"batch-(\d{8}-\d{6})(?:-(\d+))?\.json")


def batch_files() -> list[Path]:
    """The batch results files in the log folder, newest first, by the time in their names (-2 is a later one of the same
    second). Files with other names, such as a copy, are not among them: `latest` must not pick one."""
    found = [(m.group(1), int(m.group(2) or 1), f) for f in log_dir().glob("batch-*.json")
             if (m := _BATCH_FILE.fullmatch(f.name))]
    return [f for _stamp, _k, f in sorted(found, key=lambda x: x[:2], reverse=True)]


def log_files() -> list[Path]:
    return sorted(log_dir().glob("vmdeploy-*.log"), key=lambda f: f.name, reverse=True)


def results_file(value: Path) -> Path:
    """A results file given on the command line: `latest` (the newest in the log folder), a file name alone
    (looked up in the log folder when it is not in the current one), or a path."""
    text = str(value)
    if text.lower() == LATEST:  # also when a file of that name is here (that one is ./latest)
        files = batch_files()
        if not files:
            raise ConfigError(f"There are no batch results files in {log_dir()}.",
                              hint="`vmdeploy logs` shows the log folder; give the results file's full path if it "
                                   "is somewhere else.")
        return files[0]
    if value.exists():
        return value
    if value.name == text:  # no folder given: the name a summary or `vmdeploy logs` printed
        candidate = log_dir() / text
        if candidate.exists():
            return candidate
    return value


def stamp_of(f: Path) -> datetime | None:
    m = _STAMP.search(f.name)
    try:
        return datetime.strptime(m.group(1), "%Y%m%d-%H%M%S") if m else None
    except ValueError:
        return None


def later_retries(runs: list[tuple[Path, dict]]) -> list[tuple[Path, dict]]:
    """The retries in the log folder that these runs (results.with_earlier) do not lead back to: of one of them, and of such a
    retry, oldest first. The usual case: the same command is given again, with the file of the run before, after a retry
    that was killed, or that deployed some of its VMs."""
    try:
        files = batch_files()
    except OSError:  # a share that is offline
        return []
    first, found = stamp_of(runs[-1][0]), []
    known = {doc.get("batch_id") or f.name for f, doc in runs}  # 0.2.0 wrote no IDs, only the file's name with its folder
    family = set(known)
    for f in reversed(files):  # the oldest first: a retry comes after the run that it retried
        if first and (stamp_of(f) or first) < first - timedelta(days=1):  # a day: the clocks of two computers differ
            continue
        try:
            doc = results.read(f)
        except ConfigError:  # damaged: `vmdeploy logs` says so
            continue
        of = doc.get("retry_of_id") or re.split(r"[\\/]", doc.get("retry_of") or "")[-1]
        own = doc.get("batch_id") or f.name
        if of in family and own not in known:
            family.add(own)
            found.append((f, doc))
    return found


@dataclass
class BatchRun:
    path: Path
    started: datetime | None
    datacenter: str = ""
    image: str = ""
    total: int = 0
    deployed: int = 0  # including the ones deployed with a problem
    problems: int = 0
    readable: bool = True
    finished: bool = True


def read_batch(f: Path) -> BatchRun:
    try:
        doc = json.loads(limits.read_file(f, results.MAX_BYTES))
        vms = doc["vms"]
        totals = doc.get("totals") or {}
        started = datetime.fromisoformat(doc["started"]) if doc.get("started") else stamp_of(f)
        return BatchRun(f, started, str(doc.get("datacenter") or ""), str(doc.get("image") or ""), len(vms),
                        int(totals.get("deployed", 0)) + int(totals.get("problem", 0)), int(totals.get("problem", 0)),
                        finished=results.finished(doc))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return BatchRun(f, stamp_of(f), readable=False)


def inside_git_repository(folder: Path) -> Path | None:
    """The Git working tree that contains this folder, if any."""
    for p in (folder, *folder.parents):
        if (p / ".git").exists():
            return p
    return None
