"""HTTP Range handling for downloads.

Three reasons this is not optional on a phone over a hotspot:

* **Video scrubbing.** Safari and Chrome both issue ``Range`` requests to seek. Answer 200 with the
  whole file and the player downloads the entire film to move the slider one second.
* **Resume.** A 4 GB download interrupted at 3.9 GB is only recoverable if the client can ask for the
  tail.
* **Probe safety.** Browsers send ``Range: bytes=0-1`` (and sometimes ``0-0``) to *test* whether a URL
  is seekable before committing to playback. A server that 416s on that looks broken.

Also here: the ``ETag``/``Last-Modified`` pair, because ``If-None-Match`` is what stops a phone
re-downloading a file it already has when the user reopens the folder.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import dataclass
from email.utils import formatdate, parsedate_to_datetime

log = logging.getLogger("filehubnas.server.ranges")

# Matched against the spec with "bytes=" already removed, so the pattern must NOT re-require the
# prefix: doing so made every Range header fall through to a whole-file 200, which silently breaks
# video scrubbing and resumed downloads with no error anywhere.
_SINGLE = re.compile(r"^(\d*)-(\d*)$")
_MULTI_PREFIX = re.compile(r"^bytes=", re.IGNORECASE)


@dataclass(frozen=True)
class ByteRange:
    start: int
    end: int  # inclusive, per RFC 9110

    @property
    def length(self) -> int:
        return self.end - self.start + 1


class RangeError(ValueError):
    """The header was syntactically fine but unsatisfiable for this file.

    ``total`` carries the file size so the route can build the mandatory
    ``Content-Range: bytes */<size>`` for a 416 without re-statting.
    """

    def __init__(self, message: str, total: int | None = None) -> None:
        super().__init__(message)
        self.total = total


def parse(header: str | None, size: int) -> ByteRange | None:
    """Return the requested range, or ``None`` when the request is a plain 200.

    A *malformed* header is also ``None``: per RFC 9110 an unsatisfiable-or-unparseable Range must not
    make a file undownloadable, and a browser that sends something odd should get the whole file rather
    than an error page.
    """
    if not header or size <= 0:
        return None
    if not _MULTI_PREFIX.match(header.strip()):
        return None
    spec = header.strip()[len("bytes=") :]
    if "," in spec:
        # Multipart/byteranges responses are not worth the complexity for one player and one browser
        # per user; serving the first range is what both actually ask for.
        log.debug("multi-range request %r served as its first range", header)
        spec = spec.split(",", 1)[0].strip()
    match = _SINGLE.match(spec)
    if not match:
        return None
    first, last = match.group(1), match.group(2)
    if not first and not last:
        return None
    if not first:  # bytes=-500  -> last 500 bytes
        tail = int(last)
        if tail <= 0:
            return None
        start = max(0, size - tail)
        return ByteRange(start, size - 1)
    start = int(first)
    if start >= size:
        raise RangeError(f"start {start} is beyond the end of a {size}-byte file", total=size)
    end = int(last) if last else size - 1
    if end < start:
        raise RangeError(f"range end {end} precedes start {start}", total=size)
    return ByteRange(start, min(end, size - 1))


def content_range_header(rng: ByteRange | None, size: int) -> str:
    if rng is None:
        return ""
    return f"bytes {rng.start}-{rng.end}/{size}"


def etag(stat_result, *, weak: bool = False) -> str:
    """Strong validator from (size, mtime, inode).

    Not the file's content hash: computing SHA-256 of a 4 GB video to answer a GET would be a
    performance disaster, and (size, mtime, inode) is stable for a file nobody is editing — which, on
    a share this app created, is the case. It changes when the file is replaced by an upload, because
    ``os.replace`` gives a new inode.
    """
    raw = f"{stat_result.st_size}-{int(stat_result.st_mtime)}-{stat_result.st_ino}".encode()
    digest = hashlib.sha256(raw).hexdigest()[:24]
    return f'W/"{digest}"' if weak else f'"{digest}"'


def last_modified_header(mtime: float) -> str:
    return formatdate(timeval=mtime, usegmt=True)


def not_modified(request_headers, *, stat_result, digest: str) -> bool:
    """Evaluate If-None-Match, then If-Modified-Since (a validator wins over a date, per RFC 9110)."""
    inm = (request_headers.get("If-None-Match") or "").strip()
    if inm:
        for candidate in (part.strip() for part in inm.split(",")):
            if candidate == "*" or _normalise_etag(candidate) == _normalise_etag(digest):
                return True
        return False
    ims = (request_headers.get("If-Modified-Since") or "").strip()
    if ims:
        try:
            since = parsedate_to_datetime(ims).timestamp()
        except (TypeError, ValueError, OverflowError):
            return False
        # HTTP dates have one-second resolution: compare floored, or a file modified in the same
        # second as the cached copy is wrongly judged fresh and re-served.
        return int(stat_result.st_mtime) <= int(since)
    return False


def _normalise_etag(value: str) -> str:
    value = value.strip()
    if value.startswith("W/"):
        value = value[2:]
    return value.strip('"')


def stream_window(handle, rng: ByteRange | None, chunk: int = 1 << 20):
    """Yield the requested window from an open file handle, 1 MiB at a time.

    Never ``read()`` the whole file: the point of this app is 4 GB videos on a laptop that is also
    running a hotspot and a GUI.
    """
    start = rng.start if rng else 0
    remaining = rng.length if rng else None
    handle.seek(start)
    while remaining is None or remaining > 0:
        want = chunk if remaining is None else min(chunk, remaining)
        block = handle.read(want)
        if not block:
            break
        if remaining is not None:
            remaining -= len(block)
        yield block


def now_http() -> str:
    return formatdate(timeval=time.time(), usegmt=True)


__all__ = [
    "ByteRange",
    "RangeError",
    "content_range_header",
    "etag",
    "last_modified_header",
    "not_modified",
    "now_http",
    "parse",
    "stream_window",
]
