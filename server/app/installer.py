"""The installer the console hands to a tenant's staff ("パソコンを追加する").

The operator drops the signed release into SHEEPDOG_INSTALLER_DIR; nothing else is
configured. Two forms are known:

    sheepdog-setup-<version>.exe   one signed file; opening it is the whole installation
                                   (scripts/sign-release.ps1 -Setup)
    sheepdog-<version>.zip         the same files in a folder, with setup.cmd
                                   (scripts/make-release.ps1 -RequireSigned)

Only these exact names are offered, so a pre-signing build (named ...-unsigned) or a copy
that carries somebody's registration code in its name (...-<code>.exe, see personal_name)
can never be handed out by leaving it in the folder. The highest version wins; of one
version, the exe.
"""
import hashlib
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from .config import settings

log = logging.getLogger("sheepdog.installer")

_NAMES = (
    ("exe", re.compile(r"^sheepdog-setup-(\d+(?:\.\d+){1,3})\.exe$"), b"MZ", "application/octet-stream"),
    ("zip", re.compile(r"^sheepdog-(\d+(?:\.\d+){1,3})\.zip$"), b"PK", "application/zip"),
)
_MAX_BYTES = 64 * 1024 * 1024      # a release is about 1 MB; anything huge is a mistake
_hash_cache: dict[tuple, str] = {}


@dataclass(frozen=True)
class Installer:
    path: Path
    name: str
    version: str
    size: int
    sha256: str
    kind: str = "zip"              # "exe" (one file) or "zip" (a folder with setup.cmd)
    media_type: str = "application/zip"

    @property
    def one_file(self) -> bool:
        return self.kind == "exe"

    def personal_name(self, code: str) -> str:
        """The name under which a setup link hands out the exe: the same bytes for everybody
        (the signature covers them), the person's registration code only in the name.
        sheepdog-setup.exe reads it from there (src/setupstub.c)."""
        return f"sheepdog-setup-{self.version}-{code}.exe"

    @property
    def size_text(self) -> str:
        if self.size >= 1024 * 1024:
            return f"{self.size / (1024 * 1024):.1f} MB"
        return f"{max(1, round(self.size / 1024))} KB"


def _sha256(path: Path, size: int, mtime_ns: int) -> str:
    key = (str(path), size, mtime_ns)
    hit = _hash_cache.get(key)
    if hit:
        return hit
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    _hash_cache.clear()            # one installer at a time; do not keep old ones
    _hash_cache[key] = h.hexdigest()
    return _hash_cache[key]


def current() -> Installer | None:
    """The installer to offer now, or None (folder not set, empty, or unreadable)."""
    root = settings.installer_dir
    if not root:
        return None
    found = []
    try:
        for p in Path(root).iterdir():
            for rank, (kind, pattern, magic, media) in enumerate(_NAMES):
                m = pattern.match(p.name)
                if m:
                    version = tuple(int(n) for n in m.group(1).split("."))
                    found.append((version, -rank, p, kind, m.group(1), magic, media))
    except OSError:
        return None
    # highest version first, the exe before the zip; a symlink or a folder with a matching
    # name is not an installer, and neither is a file that does not start like its kind
    found.sort(key=lambda t: t[:2], reverse=True)
    for _, _, p, kind, version, magic, media in found:
        try:
            if p.is_symlink() or not p.is_file():
                continue
            st = p.stat()
            if not 0 < st.st_size <= _MAX_BYTES:
                log.warning("installer %s skipped: %d bytes", p.name, st.st_size)
                continue
            with p.open("rb") as f:
                if f.read(2) != magic:
                    log.warning("installer %s skipped: not a %s file", p.name, kind)
                    continue
            digest = _sha256(p, st.st_size, st.st_mtime_ns)
        except OSError as e:       # typically: not readable by the app's user (wants chmod 644)
            log.warning("installer %s skipped: %s", p.name, e)
            continue
        return Installer(p, p.name, version, st.st_size, digest, kind, media)
    return None
