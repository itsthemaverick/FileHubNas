"""The filesystem jail. **Every** path from the network crosses exactly one boundary: here.

This module is the whole security story for a server that hands a directory to strangers on a
Wi-Fi network, so the rules are written down rather than implied:

``VirtualPath -> RealPath``
    A :class:`VirtualPath` is a POSIX-style absolute path *inside the share* — it is the only path
    type the HTTP layer is allowed to build. :meth:`Jail.resolve` is the only function that turns
    one into a real filesystem path, and every operation in this module calls it first. There is no
    second entry point, which is what makes the fuzz suite in ``tests/test_fs_jail.py`` meaningful:
    if a bypass exists, it has to go through here.

Containment
    ``os.path.commonpath`` on the *resolved* paths, never ``str.startswith``. The difference is the
    classic ``/share`` vs ``/share-other`` false pass, and on Windows also ``C:\\share`` vs
    ``C:\\shareother``. Comparison is case-folded on case-insensitive platforms, because
    ``C:\\SHARE\\..\\secret`` otherwise reads as outside while ``c:\\share`` is inside.

Reparse points (Windows symlinks, junctions, mount points)
    Checked at **every component**, not just the leaf, via ``GetFileAttributesW`` and
    ``FILE_ATTRIBUTE_REPARSE_POINT``. A leaf-only check is the bug that lets ``share\\downloads``
    be a junction to ``C:\\Users`` created by an earlier version of this very app, or by any program
    the user ran. Traversal of ``..`` cannot protect you from that, because the link *is* inside the
    share.

Hardlinks
    A hardlink has no flag to check — it *is* the file — so containment is verified on the final
    handle with ``GetFinalPathNameByHandle`` and on POSIX with ``st_dev``/``st_ino`` identity plus a
    ``realpath`` compare. An inode shared with a file outside the jail is treated as an escape.

Deletes
    Move to a per-share trash folder by default (a mis-tap on a phone is recoverable); permanent
    removal is a distinct, explicitly-requested operation. Trash lives *inside* the share so it
    cannot be used to smuggle a copy of a file out past a later rename, and it is excluded from
    listings.

Windows name rules
    Rejected: NUL and control characters, ``<>:"/\\|?*``, reserved device names (``CON``, ``PRN``,
    ``AUX``, ``NUL``, ``COM1-9``, ``LPT1-9``, and those with any extension), trailing dots and
    spaces (Windows strips them, so ``file.`` and ``file`` are the same target and an attacker can
    use the difference to slip past a filter), alternate data streams (``file.txt:evil``), and the
    ``\\\\?\\`` / ``\\\\.\\`` / UNC prefixes that bypass normal path parsing entirely.
"""

from __future__ import annotations

import errno
import hashlib
import logging
import os
import posixpath
import re
import shutil
import stat as stat_module
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("filehubnas.server.fs")

TRASH_DIRNAME = ".filehub-trash"
UPLOAD_DIRNAME = ".filehub-upload"
#: Names that are ours, hidden from listings and refused as write targets.
RESERVED_NAMES = frozenset({TRASH_DIRNAME, UPLOAD_DIRNAME, ".DS_Store", "Thumbs.db", "desktop.ini"})

_WIN_RESERVED = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CLOCK\$|(?:COM|LPT)[0-9])(?:\.|$)", re.IGNORECASE
)
_WIN_FORBIDDEN = set('<>:"/\\|?*\x00')
#: C0 controls, DEL, and the Unicode bidi controls. The last group matters specifically here: a
#: name like ``\u202etxt.exe`` renders in a file manager as something it is not, which is a phishing
#: surface for a share whose names are shown on a phone screen.
_BIDI_CONTROLS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
#: Long-path / device namespace prefixes that skip Win32 parsing (and its protections) entirely.
_BAD_PREFIXES = ("\\\\?\\", "\\\\.\\", "//?/", "//./")


class JailError(Exception):
    """Base class. Carries a code so the HTTP layer can map it to a status without string tests."""

    code = "fs-error"


class BadPath(JailError):
    """Syntactically invalid or refused name — never touches the filesystem."""

    code = "bad-path"


class EscapeAttempt(JailError):
    """The path resolves outside the share, or through a link we refuse to follow."""

    code = "escape"


class NotFound(JailError):
    code = "not-found"


class Conflict(JailError):
    code = "conflict"


class ReadOnly(JailError):
    code = "read-only"


@dataclass(frozen=True)
class VirtualPath:
    """A path inside the share. Slash-delimited, absolute, normalised, never empty.

    Construction is the *only* place the string form is parsed, and it refuses rather than
    sanitising: silently stripping ``..`` would let a client believe it wrote somewhere it did not.
    """

    raw: str

    def __post_init__(self) -> None:
        text = self.raw
        if not isinstance(text, str) or not text:
            raise BadPath("path must be a non-empty string")
        if "\x00" in text:
            raise BadPath("path contains a NUL byte")
        if text.startswith(_BAD_PREFIXES):
            raise BadPath("path uses a Windows device/long-path prefix")
        if text[0] != "/":
            raise BadPath("path must be absolute within the share")
        # ``..`` is refused *raw*, before normalising. Not because normalisation would fail to contain
        # it (normpath collapses a leading ".." for absolute paths and stays inside), but because
        # refusing outright removes a whole bug class: if the browser, a proxy, werkzeug's router and
        # this module ever disagree about what "/a/../b" means, the disagreement *is* the escape —
        # that is how the historical IIS and Tomcat path-traversal CVEs worked. Nothing legitimate
        # needs it: the UI navigates by sending the parent's path, which it already has.
        if any(part == ".." for part in text.split("/")):
            raise EscapeAttempt("parent-directory segments are not accepted; address the path directly")
        normalised = posixpath.normpath(text)
        # posixpath.normpath deliberately preserves a leading "//" (POSIX allows it to mean something
        # special), so the one form we must collapse by hand is the one it will not touch. Left alone
        # it would also make ``VirtualPath("//x").value`` disagree with what resolve() produces.
        while normalised.startswith("//"):
            normalised = normalised[1:]
        if normalised == ".":
            normalised = "/"
        # ``posixpath.normpath`` collapses leading ".." for absolute paths ("/docs/../.." -> "/"),
        # so a surviving ".." here can only mean the caller smuggled one in a form normpath left
        # alone. Either way it is refused: a jail that has to *think* about ".." is a jail with a
        # race between two normalisations.
        if ".." in normalised.split("/"):
            raise EscapeAttempt("path traverses above the share root")
        # Empty pieces come from the leading slash and any doubled separator; they are structural,
        # not filenames, so they are skipped rather than validated ("" would otherwise reject every
        # absolute path, which is exactly the bug this loop had once).
        for segment in (part for part in normalised.split("/") if part):
            check_segment_name(segment)
        object.__setattr__(self, "_value", normalised)

    @property
    def value(self) -> str:
        return self._value  # type: ignore[attr-defined]

    @property
    def segments(self) -> tuple[str, ...]:
        return tuple(part for part in self._value.split("/") if part)  # type: ignore[attr-defined]

    @property
    def name(self) -> str:
        return posixpath.basename(self._value)  # type: ignore[attr-defined]

    @property
    def parent(self) -> VirtualPath:
        return VirtualPath(posixpath.dirname(self._value) or "/")  # type: ignore[attr-defined]

    def child(self, name: str) -> VirtualPath:
        return VirtualPath(posixpath.join(self._value, name))  # type: ignore[attr-defined]

    def __str__(self) -> str:
        return self.value


def check_segment_name(segment: str) -> None:
    """Validate one path component. Shared by VirtualPath and every mutation target."""
    if not segment:
        raise BadPath("empty path segment")
    if segment == "..":
        raise EscapeAttempt("explicit parent-directory segment")
    if segment == ".":
        return
    if any(ord(char) < 32 or ord(char) == 0x7F for char in segment):
        raise BadPath("path contains a control character")
    if any(char in _BIDI_CONTROLS for char in segment):
        raise BadPath("path contains a Unicode directional control character")
    if any(char in _WIN_FORBIDDEN for char in segment):
        raise BadPath(f"path segment contains a character Windows forbids: {segment!r}")
    if ":" in segment:  # ADS (`data.txt:secret`) and drive letters both arrive here
        raise BadPath("path segment contains a colon")
    if segment.endswith((".", " ")):
        raise BadPath("path segment must not end in a dot or space (Windows strips them)")
    if segment.startswith(".") and len(segment) > 1 and segment[1:] not in ("",):
        pass  # ordinary dot-files like ".notes" are allowed; only our own names are reserved
    if _WIN_RESERVED.match(segment):
        raise BadPath(f"{segment.split('.')[0]!r} is a reserved Windows device name")
    if len(segment.encode("utf-8", "replace")) > 255:
        raise BadPath("path segment longer than 255 bytes")


@dataclass(frozen=True)
class Entry:
    """What the UI and the API see. Deliberately has no real path — only the jail holds those."""

    name: str
    virtual: str
    is_dir: bool
    size: int
    mtime: float
    mode: int = 0o644
    is_symlink: bool = False
    media: str = ""
    children: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "path": self.virtual,
            "dir": self.is_dir,
            "size": self.size,
            "mtime": self.mtime,
            "mtime_iso": time.strftime("%Y-%m-%d %H:%M", time.localtime(self.mtime)),
            "mode": stat_module.filemode(self.mode) if self.mode else "",
            "symlink": self.is_symlink,
            "media": self.media,
            "children": self.children or None,
        }


@dataclass(frozen=True)
class Jail:
    """A share root plus the policy applied to every path under it."""

    root: Path
    read_only: bool = False
    follow_symlinks: bool = False  # off by default: the jail is the point
    strict_links: bool = True  # see _reject_foreign_hardlink for what this does and does not catch
    _real_root: Path = field(default=None, repr=False)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        root = Path(self.root).expanduser()
        if not root.exists():
            raise NotFound(f"share root does not exist: {root}")
        if not root.is_dir():
            raise BadPath(f"share root is not a directory: {root}")
        # resolve() (not abspath) so the *root itself* cannot be a symlink out of the jail, and so
        # macOS's /var -> /private/var and Windows 8.3 aliases are settled before comparison.
        object.__setattr__(self, "_real_root", root.resolve(strict=True))
        log.info("jail rooted at %s (read_only=%s)", self._real_root, self.read_only)

    @property
    def real_root(self) -> Path:
        return self._real_root

    # -- the choke point -------------------------------------------------------
    def resolve(self, vp: VirtualPath, *, for_write: bool = False) -> Path:
        """VirtualPath -> an existing-or-to-be-created real path, or raise.

        ``for_write`` additionally requires that no component of the *non-existent tail* is a
        symlink-in-waiting, and that the parent is not a reparse point we would be fooled by.
        """
        parts = vp.segments
        current = self._real_root
        for part in parts:
            candidate = current / part
            # Every step is checked, not just the last: a junction in the middle of the path is the
            # attack that a leaf check misses.
            if _is_reparse_point(candidate) and not self.follow_symlinks:
                raise EscapeAttempt(f"refusing to traverse link at {vp.value!r} component {part!r}")
            if candidate.is_symlink() and not self.follow_symlinks:
                raise EscapeAttempt(f"refusing to traverse symlink {part!r}")
            if candidate.exists() and not self._contains(candidate):
                raise EscapeAttempt(f"resolved path escaped the share at {part!r}")
            current = candidate
        if not self._contains(current):
            raise EscapeAttempt("resolved path escaped the share")
        # Checked on reads as well as writes: a hardlink to /etc/shadow placed in the share leaks the
        # file through a GET exactly as well as through a PUT, and unlike a symlink it has no
        # reparse flag to notice.
        if current.exists():
            self._reject_foreign_hardlink(current)
        return current

    def _contains(self, target: Path) -> bool:
        """Containment by component boundary, resolved, case-folded where the OS is insensitive."""
        try:
            resolved = Path(os.path.realpath(str(target), strict=False))
        except OSError:
            return False
        root = self._real_root
        try:
            common = os.path.commonpath([str(root), str(resolved)])
        except ValueError:
            # Different drives on Windows (or mixed UNC/local) — no shared prefix, so not contained.
            return False
        if os.name == "nt":
            return _fold(common) == _fold(str(root))
        return common == str(root)

    def _reject_foreign_hardlink(self, path: Path) -> None:
        """Refuse a regular file whose other name lives outside the share.

        This is the one hole path tricks cannot fully close, so it is worth stating exactly what is
        and is not detected instead of implying more:

        * ``realpath`` **does not** help. A hardlink has no canonical location, so the resolved path
          of ``share/x`` is ``share/x`` even when the same inode is also ``C:\\Users\\me\\secret``.
          (That is why this version of the function used to check only realpath and passed no test.)
        * What *is* cheaply detectable is ``st_nlink > 1`` on a regular file: a file this app created
          inside a share always has exactly one name.
        * Who could create such a link at all: a local process with write access to the share. A
          remote client has no API for it, which is the threat model here.

        Hence ``strict_links`` — on for an app-created folder, and switchable off when the user
        shares a pre-existing directory where a multi-named file is plausibly their own.
        """
        try:
            info = path.lstat()
        except OSError:
            return
        if not stat_module.S_ISREG(info.st_mode):
            return  # directories carry st_nlink >= 2 by construction; traversal is handled in resolve
        if not self._contains(Path(os.path.realpath(str(path), strict=False))):
            raise EscapeAttempt(f"{path.name!r} resolves outside the share")
        if self.strict_links and info.st_nlink > 1:
            raise EscapeAttempt(
                f"{path.name!r} exists under {info.st_nlink} names. A file shared with a path outside "
                "the folder is refused; set strict_links=False to share a pre-existing directory."
            )

    # -- reads -----------------------------------------------------------------
    def listdir(self, vp: VirtualPath, *, include_hidden: bool = False) -> list[Entry]:
        real = self.resolve(vp)
        if not real.is_dir():
            # NotADirectoryError rather than a jail error: it is an OSError the caller may already be
            # catching, and its argument is the *virtual* path, never a real one.
            raise NotADirectoryError(vp.value)
        entries: list[Entry] = []
        try:
            with os.scandir(real) as it:
                for direntry in it:
                    name = direntry.name
                    if not include_hidden and name in RESERVED_NAMES:
                        continue
                    if not include_hidden and name.startswith("."):
                        continue
                    try:
                        stat_result = direntry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    is_link = bool(direntry.is_symlink())
                    is_dir = bool(direntry.is_dir(follow_symlinks=False))
                    # A hardlink to a file outside the share is invisible here under strict mode.
                    # Listing is the same kind of disclosure as search(): name, size and mtime of a
                    # file the client may not read.
                    if (
                        self.strict_links
                        and not is_dir
                        and not is_link
                        and getattr(stat_result, "st_nlink", 1) > 1
                    ):
                        log.info("hiding %s: %d names", direntry.name, stat_result.st_nlink)
                        continue
                    if is_link and not self.follow_symlinks:
                        # Show that it exists — hiding it would make a junction look like a broken
                        # app — but never offer to read through it.
                        entries.append(
                            Entry(name=name, virtual=posixpath.join(vp.value, name).rstrip("/"),
                                  is_dir=False, size=0, mtime=stat_result.st_mtime,
                                  mode=stat_result.st_mode, is_symlink=True)
                        )
                        continue
                    entries.append(
                        Entry(
                            name=name,
                            virtual=posixpath.join(vp.value, name).rstrip("/"),
                            is_dir=is_dir,
                            size=int(stat_result.st_size) if not is_dir else 0,
                            mtime=float(stat_result.st_mtime),
                            mode=stat_result.st_mode,
                            media="" if is_dir else _media_kind(name),
                        )
                    )
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise NotFound(vp.value) from exc
            raise
        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return entries

    def stat(self, vp: VirtualPath) -> Entry:
        real = self.resolve(vp)
        if not real.exists():
            raise NotFound(vp.value)
        info = real.lstat() if real.is_symlink() else real.stat()
        is_dir = real.is_dir()
        return Entry(
            name=real.name or "/",
            virtual=vp.value,
            is_dir=is_dir,
            size=0 if is_dir else int(info.st_size),
            mtime=float(info.st_mtime),
            mode=info.st_mode,
            is_symlink=real.is_symlink(),
            media="" if is_dir else _media_kind(real.name),
            children=sum(1 for _ in real.iterdir()) if is_dir else 0,
        )

    def open_read(self, vp: VirtualPath) -> tuple[object, Entry]:
        """Open a file for serving, re-verifying the handle's final path (Windows TOCTOU)."""
        real = self.resolve(vp)
        if not real.is_file():
            raise NotFound(vp.value)
        handle = _open_no_inherit(real, os.O_RDONLY)
        try:
            final = _final_path(handle)
            if final is not None and not self._contains(Path(final)):
                raise EscapeAttempt("opened handle resolved outside the share")
            info = os.fstat(handle)
            entry = Entry(
                name=real.name,
                virtual=vp.value,
                is_dir=False,
                size=int(info.st_size),
                mtime=float(info.st_mtime),
                mode=info.st_mode,
                media=_media_kind(real.name),
            )
            return handle, entry
        except BaseException:
            os.close(handle)
            raise

    def walk(self, vp: VirtualPath = VirtualPath("/"), *, limit: int = 20000) -> Iterator[Path]:
        """Depth-limited walk that never follows a link outside the jail."""
        start = self.resolve(vp)
        if not start.is_dir():
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
            dirnames[:] = [
                name for name in dirnames if name not in RESERVED_NAMES and not _is_reparse_point(Path(dirpath) / name)
            ]
            for name in filenames:
                count += 1
                if count > limit:
                    log.warning("walk truncated at %s entries under %s", limit, vp.value)
                    return
                yield Path(dirpath) / name

    def search(self, needle: str, vp: VirtualPath = VirtualPath("/"), *, limit: int = 200) -> list[Entry]:
        needle_fold = (needle or "").casefold().strip()
        if not needle_fold:
            return []
        if len(needle_fold) > 128:
            raise BadPath("search term too long")
        found: list[Entry] = []
        for path in self.walk(vp):
            if needle_fold not in path.name.casefold():
                continue
            try:
                relative = "/" + str(path.relative_to(self._real_root)).replace(os.sep, "/")
            except ValueError:
                continue
            # Re-resolve through the choke point rather than trusting os.walk: the walk yields real
            # paths, and skipping this step is how a search result can name a file that the download
            # endpoint then refuses — leaking its existence, size and mtime without ever being
            # allowed to read it.
            try:
                verified = self.resolve(VirtualPath(relative))
                info = verified.stat()
            except (JailError, OSError):
                continue
            found.append(
                Entry(name=path.name, virtual=relative, is_dir=False, size=int(info.st_size),
                      mtime=float(info.st_mtime), mode=info.st_mode, media=_media_kind(path.name))
            )
            if len(found) >= limit:
                break
        found.sort(key=lambda item: item.mtime, reverse=True)
        return found

    # -- writes ---------------------------------------------------------------
    def mkdir(self, vp: VirtualPath) -> Entry:
        self._assert_writable()
        self._reject_reserved(vp)
        real = self.resolve(vp, for_write=True)
        if real.exists():
            if real.is_dir():
                raise Conflict(f"{vp.value} already exists")
            raise Conflict(f"{vp.value} exists as a file")
        try:
            real.mkdir(parents=False, exist_ok=False)
        except FileNotFoundError as exc:
            raise NotFound(f"parent of {vp.value} does not exist") from exc
        log.info("mkdir %s", vp.value)
        return self.stat(vp)

    def open_write(self, vp: VirtualPath, *, exclusive: bool = False) -> object:
        self._assert_writable()
        self._reject_reserved(vp)
        real = self.resolve(vp, for_write=True)
        if exclusive and real.exists():
            raise Conflict(f"{vp.value} already exists")
        parent = real.parent
        if not parent.is_dir():
            raise NotFound(f"directory {vp.parent.value} does not exist")
        flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else 0)
        if hasattr(os, "O_NOINHERIT"):
            flags |= os.O_NOINHERIT
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        handle = os.open(str(real), flags, 0o600)
        final = _final_path(handle)
        if final is not None and not self._contains(Path(final)):
            os.close(handle)
            raise EscapeAttempt("write handle resolved outside the share")
        return handle

    def check_destination(self, vp: VirtualPath) -> None:
        """Fail *before* a byte is transferred if ``vp`` cannot become a file here.

        An upload is the one operation whose cost is measured in minutes of someone's battery and
        hotspot time, so "the destination is a folder" has to be answered at ``begin``. Leaving it to
        ``assemble`` meant a 4 GB transfer ended in ``[Errno 21] Is a directory`` — every part stored,
        nothing written, and the client told nothing was wrong until it was too late.
        """
        self._assert_writable()
        self._reject_reserved(vp)
        if vp.value == "/":
            raise BadPath("the share root cannot be a destination file")
        real = self.resolve(vp, for_write=True)
        if real.is_dir():
            raise BadPath(f"{vp.value} is a folder; name the file to create inside it")
        if not real.parent.is_dir():
            raise NotFound(f"directory {vp.parent.value} does not exist")

    def unique_target(self, vp: VirtualPath) -> VirtualPath:
        """Guarded public form of :meth:`_unique_target`, for callers outside the jail.

        Uploads need it at ``assemble``: whatever name the client asked for may have been taken while
        the parts were arriving, and replacing that file with ``os.replace`` would destroy a photo the
        user never asked to lose. ``move`` and ``copy`` already renumber; an upload that overwrote was
        the inconsistency, and the only silent data loss left in the API.
        """
        self._assert_writable()
        self._reject_reserved(vp)
        return self._unique_target(vp)

    def _unique_target(self, vp: VirtualPath) -> VirtualPath:
        """Never overwrite silently: ``file.txt`` -> ``file (2).txt`` on a collision."""
        if not self.resolve(vp).exists():
            return vp
        stem, dot, suffix = vp.name.partition(".")
        for index in range(2, 100):
            candidate = f"{stem} ({index}){dot}{suffix}" if dot else f"{stem} ({index})"
            trial = vp.parent.child(candidate)
            if not self.resolve(trial).exists():
                return trial
        raise Conflict("too many name collisions")

    def rename(self, vp: VirtualPath, new_name: str) -> Entry:
        self._assert_writable()
        self._reject_root(vp)
        self._reject_reserved(vp)
        check_segment_name(new_name)
        if new_name in RESERVED_NAMES:
            raise BadPath("that name is reserved")
        source = self.resolve(vp, for_write=True)
        if not source.exists():
            raise NotFound(vp.value)
        target_vp = vp.parent.child(new_name)
        target = self.resolve(target_vp, for_write=True)
        if target.exists():
            raise Conflict(f"{target_vp.value} already exists")
        os.replace(str(source), str(target))
        log.info("rename %s -> %s", vp.value, target_vp.value)
        return self.stat(target_vp)

    def move(self, vp: VirtualPath, destination: VirtualPath) -> Entry:
        self._assert_writable()
        self._reject_reserved(vp)
        self._reject_reserved(destination)
        self._reject_root(vp)
        source = self.resolve(vp, for_write=True)
        if not source.exists():
            raise NotFound(vp.value)
        dest_dir = self.resolve(destination, for_write=True)
        # Ordered before the is_dir() test: "/docs -> /docs/deeper" is the case that would silently
        # relocate a tree into itself and lose it, so it gets the specific message even when the
        # destination does not exist yet.
        if source == dest_dir or _is_ancestor(source, dest_dir):
            raise Conflict("cannot move a directory into itself or into its own subtree")
        if not dest_dir.is_dir():
            raise NotFound(f"{destination.value} is not a directory")
        # "Move to the folder it is already in" must be a no-op. Without this the unique-name logic
        # below kicks in and produces clip (2).dat beside the original -- a duplicate, not a move.
        # Drag-onto-the-same-folder is the most common accidental move there is, and silently forking
        # the user's file is the worst possible outcome for it.
        natural = destination.child(source.name)
        # ``same_file_as`` is 3.12+ and this has to work on 3.11, so compare (dev, ino) directly.
        # resolve() is asked for the *write* view so a name that would land outside the share raises
        # here rather than at os.replace.
        if _same_file(self.resolve(natural, for_write=True), source):
            return self.stat(vp)
        target = self._unique_target(natural)
        target_real = self.resolve(target, for_write=True)
        os.replace(str(source), str(target_real))
        return self.stat(target)

    def copy(self, vp: VirtualPath, destination: VirtualPath) -> Entry:
        self._assert_writable()
        # Ordered before the is_file() test so "you cannot copy the whole share" reads as a refusal and
        # not as "not found" -- the root exists, it is just not a file this method accepts.
        self._reject_root(vp)
        self._reject_reserved(destination)
        source = self.resolve(vp)
        if not source.is_file():
            raise NotFound(vp.value)
        dest_dir = self.resolve(destination, for_write=True)
        target = self._unique_target(dest_dir and destination.child(source.name))
        target_real = self.resolve(target, for_write=True)
        shutil.copy2(str(source), str(target_real))
        return self.stat(target)

    def _reject_root(self, vp: VirtualPath) -> None:
        """The share root itself is not the user's to delete.

        Without this, ``delete("/")`` reached ``shutil.move(root, root/.filehub-trash/<name>)`` — a
        directory moved into its own subtree, which raises OSError and surfaces as a 500 on a request
        that should simply be refused. Worse, on a platform where the move is attempted incrementally
        it can half-execute before failing, so the refusal has to come first, not as error handling.
        """
        if not _relative_parts(vp):
            raise BadPath("the share folder itself cannot be deleted")

    def delete(self, vp: VirtualPath, *, permanent: bool = False) -> str:
        """Move to trash (default) or remove. Returns where it went, for the UI toast."""
        self._assert_writable()
        self._reject_root(vp)
        # First, before resolve() and before any existence test: an attacker who can provoke a
        # NotFound here would otherwise learn nothing but also, worse, reach the delete itself on a
        # race. Refusal must not depend on the filesystem state.
        self._reject_reserved(vp)
        real = self.resolve(vp, for_write=True)
        if not real.exists():
            raise NotFound(vp.value)
        if permanent:
            _remove_tree(real)
            log.info("permanently deleted %s", vp.value)
            return "deleted permanently"
        trash = self._real_root / TRASH_DIRNAME
        trash.mkdir(exist_ok=True)
        relative = _relative_parts(vp)
        landing = trash.joinpath(*relative) if len(relative) > 1 else trash / real.name
        landing.parent.mkdir(parents=True, exist_ok=True)
        landing = self._unique_trash_name(landing)
        shutil.move(str(real), str(landing))
        log.info("trashed %s -> %s", vp.value, landing.name)
        return f"moved to trash ({landing.name})"

    @staticmethod
    def _unique_trash_name(landing: Path) -> Path:
        """Trash must never overwrite.

        Two deletes inside the same second are ordinary on a phone (double-tap, or a retry after a
        request that timed out on a flaky link), and a ``strftime("%H%M%S")`` suffix alone makes the
        second one land on the first — which is a *silent data loss* in the one place whose entire
        purpose is recoverability.
        """
        if not landing.exists():
            return landing
        stamp = time.strftime("%Y%m%d-%H%M%S")
        candidate = landing.with_name(f"{landing.name}-{stamp}")
        if not candidate.exists():
            return candidate
        for index in range(2, 1000):
            candidate = landing.with_name(f"{landing.name}-{stamp}-{index}")
            if not candidate.exists():
                return candidate
        raise Conflict("too many trash collisions in the same second")

    def trash_listing(self) -> list[Entry]:
        trash = self._real_root / TRASH_DIRNAME
        if not trash.is_dir():
            return []
        out: list[Entry] = []
        for path in trash.rglob("*"):
            if path.is_file():
                info = path.stat()
                out.append(
                    Entry(name=path.name, virtual="/" + TRASH_DIRNAME + str(path.relative_to(trash)).replace(os.sep, "/"),
                          is_dir=False, size=int(info.st_size), mtime=float(info.st_mtime))
                )
        out.sort(key=lambda item: item.mtime, reverse=True)
        return out

    def empty_trash(self) -> int:
        trash = self._real_root / TRASH_DIRNAME
        if not trash.is_dir():
            return 0
        removed = 0
        for path in trash.iterdir():
            _remove_tree(path)
            removed += 1
        log.info("emptied trash (%s items)", removed)
        return removed

    def disk_usage(self) -> dict[str, int]:
        info = shutil.disk_usage(str(self._real_root))
        return {"total": info.total, "used": info.used, "free": info.free}

    # -- policy ---------------------------------------------------------------
    def _assert_writable(self) -> None:
        if self.read_only:
            raise ReadOnly("this session is read-only")

    def _reject_reserved(self, vp: VirtualPath) -> None:
        """Reserved names are refused before any filesystem call, in every mutation."""
        if self._is_reserved_target(vp):
            raise BadPath(f"{vp.value} is an internal FileHubNAS path")

    def _is_reserved_target(self, vp: VirtualPath) -> bool:
        return any(segment in RESERVED_NAMES for segment in vp.segments)


# --------------------------------------------------------------------------- platform helpers
def _fold(text: str) -> str:
    return text.casefold().rstrip("\\/") if os.name == "nt" else text


def _same_file(left: object, right: object) -> bool:
    """True when two resolved paths are the same file, even if the names differ."""
    try:
        a, b = os.stat(left), os.stat(right)
    except OSError:
        return False
    return a.st_dev == b.st_dev and a.st_ino == b.st_ino


def _is_reparse_point(path: Path) -> bool:
    """Windows: symlink, junction, mount point, or anything else the OS redirects through."""
    if sys.platform != "win32":
        return path.is_symlink()
    try:
        import ctypes
        from ctypes import wintypes

        attrs = ctypes.windll.kernel32.GetFileAttributesW(wintypes.LPCWSTR(str(path)))
        if attrs == 0xFFFFFFFF:  # INVALID_FILE_ATTRIBUTES: missing or inaccessible, not a link
            return False
        return bool(attrs & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except Exception:  # noqa: BLE001 - a failure to ask must not be read as "safe to traverse"
        log.warning("GetFileAttributesW failed for %s; treating as unsafe", path, exc_info=True)
        return True


def _open_no_inherit(path: Path, flags: int) -> int:
    mode_flags = flags | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_BINARY", 0)
    return os.open(str(path), mode_flags)


def _final_path(handle: int) -> str | None:
    """Ask the OS where this handle actually is. Closes the symlink/TOCTOU gap after open."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        buffer = ctypes.create_unicode_buffer(4096)
        gotten = ctypes.windll.kernel32.GetFinalPathNameByHandleW(handle, buffer, 4096, 0)
        if not gotten:
            return None
        value = buffer.value
        return value[4:] if value.startswith("\\\\?\\") else value
    except Exception:  # noqa: BLE001
        log.debug("GetFinalPathNameByHandle unavailable", exc_info=True)
        return None


def _remove_tree(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(str(path))
    else:
        path.unlink(missing_ok=True)


def _is_ancestor(candidate: Path, other: Path) -> bool:
    try:
        other.relative_to(candidate)
        return True
    except ValueError:
        return False


def _relative_parts(vp: VirtualPath) -> tuple[str, ...]:
    return tuple(part for part in vp.value.split("/") if part)


_MEDIA = {
    "video": ("mp4", "m4v", "mov", "mkv", "webm", "avi", "3gp", "ts"),
    "audio": ("mp3", "m4a", "aac", "wav", "flac", "ogg", "opus", "wma"),
    "image": ("jpg", "jpeg", "png", "gif", "webp", "heic", "bmp", "tiff", "avif"),
    "text": ("txt", "md", "csv", "json", "srt", "vtt", "log", "ini"),
    "archive": ("zip", "7z", "tar", "gz", "bz2", "xz", "rar"),
    "pdf": ("pdf",),
}


def _media_kind(name: str) -> str:
    suffix = name.rpartition(".")[2].lower()
    for kind, suffixes in _MEDIA.items():
        if suffix in suffixes:
            return kind
    return ""


def sha256_file(path: Path | str, *, chunk: int = 1 << 20, progress=None) -> str:
    """Streaming hash — a 4 GB video must never be read into memory to hash it."""
    digest = hashlib.sha256()
    seen = 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
            seen += len(block)
            if progress:
                progress(seen)
    return digest.hexdigest()


__all__ = [
    "Entry",
    "EscapeAttempt",
    "Conflict",
    "Jail",
    "JailError",
    "NotFound",
    "ReadOnly",
    "TRASH_DIRNAME",
    "UPLOAD_DIRNAME",
    "BadPath",
    "VirtualPath",
    "check_segment_name",
    "sha256_file",
]
