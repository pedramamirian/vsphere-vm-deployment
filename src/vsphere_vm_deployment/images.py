"""Image sources: --local, --url, --preset and --datastore-iso.

Every image that ends up on the host has passed an integrity check:
* presets: SHA-256 published in the vendor's image metadata (fetched over HTTPS), and the --sha256 you supply as well;
* URLs: the --sha256 you supply, otherwise the computed hash is shown and remembered so a later
  download of the same URL that changes is flagged. A copy downloaded earlier is used again without a checksum only
  after asking the server whether the file has changed; when that cannot be found out, it is said;
* local files: optional --sha256, otherwise the computed hash is shown;
* OVA/OVF: every file listed in the package's .mf manifest is verified before upload, and files it does not list are
  named. For an .ovf, a SHA-256 is that of the descriptor alone.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import NamedTuple

import yaml

from . import limits, localstate
from .errors import ChecksumMismatch, ConfigError, ImageError
from .logsetup import register_url_secrets, safe_url
from .paths import cache_dir, images_dir
from .transfer import (
    NotAnswered,
    ProgressFactory,
    Version,
    check_sha256,
    download,
    http_get_json,
    norm_sha256,
    sha256_file,
)

log = logging.getLogger(__name__)

IMAGE_SUFFIXES = (".ova", ".ovf", ".iso")
SIMPLESTREAMS_URL = "https://cloud-images.ubuntu.com/releases/streams/v1/com.ubuntu.cloud:released:download.json"
SIMPLESTREAMS_ROOT = "https://cloud-images.ubuntu.com/"
DATASTORE_PATH_RE = re.compile(r"^\[(?P<ds>[^\]]+)\]\s*(?P<path>.+)$")


@dataclass
class Preset:
    name: str
    description: str
    resolver: str
    provisioning: str | None = None
    guest_os: str | None = None
    channel: str | None = None
    release: str | None = None
    arch: str = "amd64"


@dataclass
class ResolvedImage:
    source_kind: str  # local | url | preset | datastore_iso
    display: str
    format: str  # ova | ovf | iso
    path: Path | None = None
    sha256: str | None = None
    integrity: str = ""  # human-readable description of what was verified
    verified: bool = False  # its SHA-256 is the one the publisher or the user gave (for an .ovf: the descriptor's)
    warnings: list[str] = field(default_factory=list)  # said again at the review
    provisioning: str | None = None
    guest_os: str | None = None
    datastore: str | None = None  # for datastore_iso
    datastore_path: str | None = None

    @property
    def is_iso(self) -> bool:
        return self.format == "iso"


def load_presets() -> dict[str, Preset]:
    raw = yaml.safe_load(resources.files("vsphere_vm_deployment.data").joinpath("presets.yaml").read_text(encoding="utf-8"))
    return {name: Preset(name=name, **spec) for name, spec in (raw or {}).items()}


def detect_format(name: str) -> str:
    suffix = Path(urllib.parse.urlparse(name).path).suffix.lower()
    if suffix not in IMAGE_SUFFIXES:
        raise ImageError(f"Cannot tell the image type of '{name}'.",
                         hint="Images must end in .ova, .ovf or .iso.")
    return suffix[1:]


def list_local_images() -> list[Path]:
    d = images_dir()
    if not d.exists():
        return []
    return sorted(p for p in d.iterdir() if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES)


def parse_datastore_path(value: str) -> tuple[str, str]:
    m = DATASTORE_PATH_RE.match(value.strip())
    if not m:
        raise ConfigError(f"'{value}' is not a datastore path.", hint='Use the form "[datastore1] iso/ubuntu.iso".')
    return m.group("ds"), m.group("path").strip()


# ------------------------------------------------------------------------------------------ file names
_UNSAFE_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                     *(f"LPT{i}" for i in range(1, 10))}


def safe_filename(url_path: str, fallback: str = "download") -> str:
    """A local file name for a URL path that is valid on Windows, macOS and Linux alike.

    URLs may contain characters Windows forbids in file names (`:` would even create a hidden NTFS
    alternate data stream), percent-encoding, names Windows reserves (CON, NUL, ...) and trailing dots or
    spaces, which Windows silently strips. The file extension is preserved so the image format is still detected.
    """
    name = urllib.parse.unquote(url_path.rstrip("/").rsplit("/", 1)[-1])
    name = _UNSAFE_CHARS.sub("_", name).rstrip(". ")
    if not name:
        return fallback
    if name.split(".", 1)[0].upper() in _WINDOWS_RESERVED:
        name = "_" + name
    return name[:200]


# ------------------------------------------------------------------------------------------ cache metadata
def _meta_path(file: Path) -> Path:
    return file.with_name(file.name + ".meta.json")


def _read_meta(file: Path) -> dict:
    """What was recorded about a cached file; {} when nothing usable was (the file then counts as unknown)."""
    mp = _meta_path(file)
    try:
        meta = json.loads(limits.read_file(mp, limits.TEXT)) if mp.exists() else {}
    except (OSError, ValueError) as e:
        log.warning("Ignoring %s: %s", mp, e)
        return {}
    return meta if isinstance(meta, dict) else {}


def _write_meta(file: Path, **data) -> None:
    data["recorded"] = datetime.now(UTC).isoformat(timespec="seconds")
    localstate.write(_meta_path(file), json.dumps(data, indent=2))


# The only folders vmdeploy writes in the cache. VMDEPLOY_CACHE_DIR may point at a folder that also holds the
# user's own files (e.g. a big drive), so listing and clearing never look outside these.
CACHE_SUBDIRS = ("presets", "urls", "datastore")


def _cache_files() -> list[Path]:
    root = cache_dir()
    return sorted(p for sub in CACHE_SUBDIRS for p in (root / sub).rglob("*") if p.is_file())


def cache_entries() -> list[tuple[Path, dict]]:
    return [(p, _read_meta(p)) for p in _cache_files() if p.suffix.lower() in IMAGE_SUFFIXES]


def clear_cache() -> tuple[int, int]:
    """Delete vmdeploy's cached images (downloads and files read from datastores), and nothing else in the cache
    folder. Returns (images removed, bytes freed)."""
    root = cache_dir()
    n = len(cache_entries())
    size = sum(p.stat().st_size for p in _cache_files())
    for sub in CACHE_SUBDIRS:
        shutil.rmtree(root / sub, ignore_errors=True)
    # What is really gone: a file that is in use (Windows), or may not be deleted, is still there.
    return n - len(cache_entries()), size - sum(p.stat().st_size for p in _cache_files())


_norm_sha = norm_sha256  # one canonical form for every SHA-256 comparison (the name other modules import)


# ------------------------------------------------------------------------------------------ resolvers
def resolve_ubuntu_simplestreams(preset: Preset, index: dict | None = None) -> tuple[str, str, str]:
    """Return (download URL, sha256, label) for the newest matching Ubuntu cloud OVA."""
    index = index or http_get_json(SIMPLESTREAMS_URL)
    try:
        return _newest_ova(preset, index)
    except (AttributeError, KeyError, TypeError, ValueError) as e:  # another structure than it has had so far
        raise ImageError("Canonical's image metadata has a form that vmdeploy cannot read.",
                         hint="Give the image yourself: a URL or a file, with --sha256.") from e


def _newest_ova(preset: Preset, index: dict) -> tuple[str, str, str]:
    products = index.get("products", {})
    candidates = []
    for key, prod in products.items():
        if prod.get("arch") != preset.arch:
            continue
        if preset.release and prod.get("release") != preset.release:
            continue
        if preset.channel == "lts" and "LTS" not in (prod.get("release_title") or ""):
            continue
        if prod.get("supported") is False:
            continue
        versions = prod.get("versions", {})
        for vkey in sorted(versions, reverse=True):
            ova = next((it for it in versions[vkey].get("items", {}).values() if it.get("ftype") == "ova"), None)
            if ova and ova.get("sha256") and ova.get("path"):
                candidates.append((_version_tuple(prod.get("version", "0")), vkey, key, prod, ova))
                break
    if not candidates:
        raise ImageError(f"No Ubuntu OVA image found for preset '{preset.name}' in Canonical's image metadata.")
    candidates.sort(key=lambda c: (c[0], c[1]))
    _v, serial, _key, prod, ova = candidates[-1]
    url = urllib.parse.urljoin(SIMPLESTREAMS_ROOT, ova["path"])
    label = f"Ubuntu {prod.get('release_title', prod.get('version'))} ({prod.get('release')}) build {serial}"
    return url, ova["sha256"], label


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)) or (0,)


# ------------------------------------------------------------------------------------------ main entry
def resolve(kind: str, value: str | None, *, sha256: str | None, prompter, progress_factory: ProgressFactory,
            hash_progress_factory: ProgressFactory | None = None, known_sha256: str | None = None,
            refresh: bool = False, same_as: str | None = None) -> ResolvedImage:
    """`sha256`: what the user says the image must have, whatever its source (a datastore ISO is checked by the
    caller, which can read it). `known_sha256`: for a local file hashed moments ago in this run (a datastore OVA read
    into the cache), so a large file is not read a second time for its SHA-256. `refresh`: download again, whatever
    is in the cache. `same_as`: the SHA-256 of the file an earlier run deployed, for a run that repeats it: a copy of a
    URL's file that still has it is used, even if the server has a newer one by now. It is not a check of the image."""
    hash_progress_factory = hash_progress_factory or progress_factory
    sha256 = check_sha256(sha256)
    if kind in ("datastore", "datastore_iso"):
        ds, path = parse_datastore_path(value or "")
        if not path.lower().endswith(".iso"):
            raise ConfigError("A datastore image must be an .iso, .ova or .ovf file.")
        return ResolvedImage("datastore_iso", f"[{ds}] {path}", "iso", datastore=ds, datastore_path=path,
                             integrity="already on the datastore (not re-verified)")

    if kind == "preset":
        presets = load_presets()
        if value not in presets:
            raise ConfigError(f"Unknown preset '{value}'.", hint=f"Available presets: {', '.join(presets)}")
        preset = presets[value]
        if preset.resolver != "ubuntu-simplestreams":
            raise ConfigError(f"Preset '{value}' uses unknown resolver '{preset.resolver}'.")
        url, expected, label = resolve_ubuntu_simplestreams(preset)
        if sha256 and sha256 != _norm_sha(expected):  # known before the download: the file must have the published one
            raise ChecksumMismatch(f"The SHA-256 you supplied is not that of preset '{value}', which is now {label}.\n"
                                   f"  expected  {sha256}\n  published {_norm_sha(expected)}",
                                   hint="Nothing was downloaded. A preset always gives the newest build. For an earlier "
                                        "one, give its download link with --url, or its file with --local, and the "
                                        "same SHA-256.")
        dest = cache_dir() / "presets" / preset.name / safe_filename(urllib.parse.urlparse(url).path)
        got = _cached_or_download(url, dest, expected, progress_factory, hash_progress_factory, refresh=refresh)
        also = " and the value you supplied" if sha256 else ""
        return ResolvedImage("preset", label, detect_format(dest.name), path=dest, sha256=got.sha256, verified=True,
                             integrity=f"SHA-256 matches Canonical's published value{also} ({got.how})",
                             provisioning=preset.provisioning, guest_os=preset.guest_os)

    if kind == "url":
        if not value:
            raise ConfigError("--url needs a value.")
        register_url_secrets(value)  # a password or token in it: never shown, whoever quotes a part of the URL
        try:
            parsed = urllib.parse.urlparse(value)
        except ValueError as e:  # e.g. an IPv6 address without its brackets
            raise ConfigError(f"{value} is not a valid URL: {e}.") from e
        if parsed.scheme not in ("https", "http"):
            raise ConfigError("Only http(s) URLs are supported.")
        fmt = detect_format(value)
        if fmt == "ovf":
            raise ConfigError("Downloading a bare .ovf is not supported (it references other files).",
                              hint="Use the .ova version of the image, or download the files and use --local.")
        url_hash = hashlib.sha256(value.encode()).hexdigest()[:16]
        dest = cache_dir() / "urls" / url_hash / safe_filename(parsed.path)
        got = _cached_or_download(value, dest, sha256, progress_factory, hash_progress_factory, refresh=refresh,
                                  same_as=norm_sha256(same_as))
        if sha256:
            integrity = f"SHA-256 matches the value you supplied ({got.how})"
        else:
            integrity = f"no checksum supplied; computed SHA-256 {got.sha256} ({got.how})"
        if parsed.scheme == "http":
            integrity += "; downloaded over plain HTTP"
        return ResolvedImage("url", safe_url(value) if parsed.query or "@" in parsed.netloc else value, fmt,
                             path=dest, sha256=got.sha256, integrity=integrity, verified=bool(sha256),
                             warnings=[got.warning] if got.warning else [])

    # local
    path: Path
    if value:
        candidate = Path(value).expanduser()
        path = candidate if candidate.exists() else images_dir() / value
        if not path.exists():
            raise ConfigError(f"Image '{value}' not found (looked in the current folder and {images_dir()}).",
                              hint="Put the file in the images/ folder or pass a full path.")
    else:
        local = list_local_images()
        if not local:
            raise ConfigError(f"No images found in {images_dir()}.",
                              hint="Copy an .ova/.ovf/.iso there, or use --url / --preset.")
        with prompter.section("Choose a local image"):
            path = prompter.select("Which image?", [(f"{p.name}  ({p.stat().st_size / 2**30:.2f} GB)", p)
                                                    for p in local], field_name="image.local")
    fmt = detect_format(path.name)
    size = path.stat().st_size
    sha = known_sha256 or sha256_file(path, hash_progress_factory(f"Checking {path.name} (SHA-256)", size))
    if sha256 and sha != _norm_sha(sha256):
        raise ChecksumMismatch(f"SHA-256 of {path.name} does not match the value you supplied.\n"
                               f"  expected {_norm_sha(sha256)}\n  got      {sha}")
    of = "SHA-256 of the descriptor (.ovf) only" if fmt == "ovf" else "SHA-256"
    integrity = f"{of} matches the value you supplied" if sha256 else f"computed {of} {sha}"
    return ResolvedImage("local", str(path), fmt, path=path, sha256=sha, integrity=integrity, verified=bool(sha256))


class Fetched(NamedTuple):
    sha256: str
    how: str  # where the file came from, and whether a copy from the cache was compared with the server's file
    warning: str = ""  # what the user should know before deploying it


def _cached_or_download(url: str, dest: Path, expected: str | None, progress_factory: ProgressFactory,
                        hash_progress_factory: ProgressFactory, *, refresh: bool = False,
                        same_as: str = "") -> Fetched:
    """The file of `url` in the cache, downloaded when needed.

    With `expected`, the SHA-256 decides: a cached copy that has it is the right file, whatever the server has now.
    Without it, a copy says nothing about the file the server has today. So the server is asked (with the ETag or
    date it gave at the download), and only sends the file again if it has changed."""
    meta = _read_meta(dest) if dest.exists() else {}
    before = norm_sha256(str(meta.get("sha256") or ""))
    unless, copy = None, None
    if dest.exists() and not refresh:
        sha = sha256_file(dest, hash_progress_factory(f"Already downloaded: re-checking {dest.name} (no download)",
                                                      dest.stat().st_size))
        if expected:
            if sha == _norm_sha(expected):
                return Fetched(sha, "cached copy re-verified")
            log.warning("Cached %s does not match expected checksum; downloading again", dest)
        elif sha != before:
            log.warning("Cached %s is no longer the file that was downloaded; downloading again", dest)
        elif sha == same_as:
            return Fetched(sha, "the copy that the earlier run deployed")
        else:
            unless, copy = Version.of(meta), sha
    when = str(meta.get("recorded") or "")[:10] or "an unknown date"

    def unchecked(why: str) -> Fetched:
        log.warning("The cached copy of %s could not be compared with the server's file: %s", safe_url(url), why)
        return Fetched(copy, f"cached copy of {when}, NOT compared with the server's file: {why}",
                       f"The image is the copy downloaded on {when}: whether {_host(url)} has a newer file could not be "
                       f"checked ({why}). `vmdeploy images pull --url ... --refresh` downloads it again.")

    if copy and not unless:
        return unchecked("the server gave no version to compare when it was downloaded")
    try:
        got = download(url, dest, expected_sha256=expected, progress_factory=progress_factory, unless=unless)
    except NotAnswered as e:
        if not copy:
            raise
        return unchecked(e.message)
    if got is None:
        return Fetched(copy, f"cached copy of {when}, which the server says has not changed")
    _write_meta(dest, url=safe_url(url), sha256=got.sha256, **got.version.saved())
    how = "downloaded" if _host(got.url) == _host(url) else f"downloaded from {_host(got.url)}, where the URL leads"
    if before and before != got.sha256 and not expected:
        return Fetched(got.sha256, f"{how}; DIFFERENT from the previous download of this URL!",
                       f"The image is not the file that this URL gave on {when} (SHA-256 {before[:12]}…, now "
                       f"{got.sha256[:12]}…). Make sure that the change is expected, e.g. a new release.")
    return Fetched(got.sha256, how)


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or safe_url(url)
