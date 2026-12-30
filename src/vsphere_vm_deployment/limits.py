"""How much of a file or a server's answer is read into memory at once. What vmdeploy reads whole (descriptors, manifests,
JSON answers) is small; something far larger is not what it is taken for, or is meant to use up the memory."""

from __future__ import annotations

import http.client
import os
import stat
from pathlib import Path
from typing import BinaryIO

MiB = 2**20
ANSWER = 16 * MiB  # a JSON answer of vCenter or an identity provider, a key provider's backup
IMAGE_INDEX = 128 * MiB  # Canonical's list of its images: a few MB today, and growing
DESCRIPTOR = 16 * MiB  # an .ovf descriptor or an .mf; licence texts are in it
TEXT = 4 * MiB  # a file the user writes: a deployment manifest, a public key


class TooLarge(ValueError):
    """More than such a file or answer can have. A ValueError, like any other content that is not as expected."""

    def __init__(self, limit: int):
        super().__init__(f"it is larger than {limit // MiB} MB")


def read_all(stream: BinaryIO, limit: int) -> bytes:
    """All of a stream, or of an HTTP response: one that ends before its announced length raises IncompleteRead, as
    reading it without a limit does."""
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise TooLarge(limit)
    if isinstance(stream, http.client.HTTPResponse) and stream.length:
        raise http.client.IncompleteRead(data, stream.length)
    return data


def read_file(path: Path, limit: int) -> bytes:
    """A regular file's content. Anything else (a device, a pipe) could have no end, or wait for ever."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        return read_all(f, limit)
