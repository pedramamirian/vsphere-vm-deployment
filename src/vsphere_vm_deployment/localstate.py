"""The small files vmdeploy keeps for itself: profiles, trusted certificates, settings and the account history.

Only this user can read them, a file is replaced in one step (a crash leaves the old one or the new one, never half of
one), and two runs that change the same file take turns, so neither loses the other's change. A file that is damaged is
refused with its name: guessing what it said could drop a remembered certificate without a word."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import IO

from . import limits
from .errors import ConfigError

log = logging.getLogger(__name__)
MAX_BYTES = 16 * limits.MiB  # they hold a few KB; anything this large is not one of them
LOCK_NAME = ".vmdeploy.lock"
LOCK_WAIT_S = 10.0

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None


def write(path: Path, text: str) -> None:
    """Replace `path` with `text` in one step, readable by this user only."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)  # 0600, and a name of its own
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def create(path: Path) -> IO[str]:
    """A new file for text, readable by this user only. FileExistsError when anything, also a link, has that name."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8")


def read_text(path: Path, hint: str) -> str | None:
    """The file's text, or None when there is none. ConfigError (with `hint`) when it cannot be one of ours."""
    try:
        return limits.read_file(path, MAX_BYTES).decode("utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError:
        raise damaged(path, "it is not UTF-8 text", hint) from None
    except limits.TooLarge as e:
        raise damaged(path, str(e), hint) from None


def read_json(path: Path, hint: str) -> dict | None:
    text = read_text(path, hint)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise damaged(path, f"it is not valid JSON ({e})", hint) from None
    if not isinstance(data, dict):
        raise damaged(path, "it does not hold what vmdeploy writes there", hint)
    return data


def damaged(path: Path, why: str, hint: str) -> ConfigError:
    return ConfigError(f"{path} is damaged: {why}.", hint=hint)


@contextlib.contextmanager
def changing(path: Path) -> Iterator[None]:
    """Hold while reading, changing and writing `path`: another run (or thread) waits for its turn. Not to be nested
    for files in the same folder."""
    try:
        fd = os.open(path.parent / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        log.debug("no lock in %s (%s)", path.parent, e)  # the write itself then says what is wrong with the folder
        yield
        return
    try:
        locked = _lock(fd, path)
        try:
            yield
        finally:
            if locked:
                _unlock(fd)
    finally:
        os.close(fd)


def _lock(fd: int, path: Path) -> bool:
    deadline = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError as e:
            if not isinstance(e, BlockingIOError | PermissionError):  # a file system without locks: go on without
                log.debug("cannot lock %s: %s", path.parent, e)
                return False
            if time.monotonic() >= deadline:
                raise ConfigError(f"Another vmdeploy run is changing {path}. Nothing was saved.",
                                  hint="Wait until it has finished, then run the command again.") from None
        time.sleep(0.05)


def _unlock(fd: int) -> None:
    with contextlib.suppress(OSError):
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
