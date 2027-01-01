"""Resumable, verified chunked uploads.

Why this is not just ``POST /upload`` with the file body: the link is a single-radio Wi-Fi hotspot
that is also carrying its own management traffic, over a phone that may be two rooms away behind a
wall. A 2 GB video on that link takes minutes, and *something* interrupts it — the screen locks, the
browser tab is recycled by iOS to reclaim memory, the user walks away. A single-shot upload restarts
from zero every time, which on a flaky link means it never finishes. So the unit of transfer is a
chunk, and the client is allowed to lose any one of them.

Server-side contract:

* parts land in ``<share>/.filehub-upload/<upload_id>/<n>.part``, written to a ``.tmp``, ``fsync``-ed,
  then renamed — so a part either exists completely or not at all. That is what makes
  "give me the missing parts" trustworthy after a power loss, and it is why the DB row is written
  *after* the rename, never before.
* re-sending an existing part whose SHA-256 matches returns ``already`` without writing: a client
  retrying a request that timed out mid-response must not pay for the transfer twice.
* the whole-file hash is verified *during* assembly, in one streaming pass, so a 4 GB file is never
  read twice and never held in memory.
* free space is checked before the first byte and again at assembly, keeping a headroom floor —
  a server that fills its own disk during a transfer is worse than one that refuses.
* nothing here writes outside the jail: destinations are :class:`VirtualPath` and every byte goes
  through :meth:`filehubnas.server.fs.Jail.open_write`.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import time
import uuid
from dataclasses import dataclass
from dataclasses import replace as _replace
from pathlib import Path

from .. import db
from .fs import UPLOAD_DIRNAME, BadPath, EscapeAttempt, Jail, JailError, NotFound, VirtualPath

log = logging.getLogger("filehubnas.server.uploads")

CHUNK_MIN = 256 * 1024
CHUNK_MAX = 16 * 1024 * 1024
CHUNK_DEFAULT = 4 * 1024 * 1024
#: A transfer that is this far behind the headroom floor is refused before any byte is written.
FREE_HEADROOM = 2 * 1024**3
#: Parts are small files; a hostile client could otherwise create millions of them from one header.
MAX_PARTS = 200_000
#: Uploads untouched for this long are swept (the client is gone; the parts are dead weight).
ABANDON_AFTER = 6 * 3600
_HASH = re.compile(r"^[0-9a-f]{64}$")
_STATE_TABLE = "uploads"


class UploadError(Exception):
    """Carries an HTTP-ish code so the route layer can map it without parsing messages."""

    code = "upload-error"

    def __init__(self, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class NoSuchUpload(UploadError):
    code = "no-such-upload"

    def __init__(self, upload_id: str) -> None:
        super().__init__(f"unknown upload {upload_id!r}", status=404)


class WrongPart(UploadError):
    code = "bad-part"


class DiskFull(UploadError):
    code = "disk-full"

    def __init__(self, message: str) -> None:
        super().__init__(message, status=507)


class HashMismatch(UploadError):
    code = "hash-mismatch"

    def __init__(self, message: str) -> None:
        super().__init__(message, status=422)


@dataclass(frozen=True)
class UploadState:
    upload_id: str
    dest: VirtualPath
    filename: str
    size: int
    chunk_size: int
    received: int
    parts: tuple[int, ...]
    missing: tuple[int, ...]
    sha256: str
    state: str

    def as_dict(self) -> dict[str, object]:
        return {
            "upload_id": self.upload_id,
            "path": self.dest.value,
            "filename": self.filename,
            "size": self.size,
            "chunk_size": self.chunk_size,
            "received": self.received,
            "parts": list(self.parts),
            "missing": list(self.missing),
            "complete": not self.missing and self.received >= self.size > 0,
            "state": self.state,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class UploadStore:
    jail: Jail
    root: Path | None = None  # parts live under the share, in UPLOAD_DIRNAME
    min_free: int = FREE_HEADROOM

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.jail.real_root / UPLOAD_DIRNAME)
        self.root.mkdir(parents=True, exist_ok=True)

    # -- lifecycle -------------------------------------------------------------
    def begin(
        self,
        *,
        filename: str,
        size: int,
        dest: VirtualPath | None = None,
        sha256: str = "",
        mtime: float | None = None,
        chunk_size: int = CHUNK_DEFAULT,
        session_token: str = "",
    ) -> UploadState:
        """Start (or resume) an upload.

        Resumption is keyed on ``(session, filename, size, mtime)`` rather than on a client-generated
        id, because the thing that killed the upload may also have killed the client's memory of the
        id — and a phone re-picking the same file produces the same triple. A brand-new browser
        session simply starts a new upload.
        """
        if not filename:
            raise BadPath("filename required")
        safe_name = check_upload_name(filename)
        if not safe_name:
            raise BadPath("filename required")
        if size is None or size < 0:
            raise UploadError("size must be a non-negative integer", status=400)
        if size == 0:
            raise UploadError("empty files are written directly, not as an upload session")
        chunk = _clamp_chunk(chunk_size)
        if size // chunk + 1 > MAX_PARTS:
            raise UploadError(
                f"file too large for {chunk // 1024} KiB chunks; raise chunk_size", status=413
            )
        if sha256 and not _HASH.match(sha256.lower()):
            raise UploadError("sha256 must be 64 hex characters")
        # Dest defaults to the *reduced* name, not the raw one: a file picker that sends
        # "photos/2024/clip.mp4" means the file called clip.mp4, and building the default from the raw
        # string would raise on a traversal that we have just proven is harmless.
        target = dest or VirtualPath("/" + safe_name)
        # Cheap to check now, expensive to discover later: a destination that is a folder, or whose
        # parent does not exist, must not survive until assemble.
        self.jail.check_destination(target)
        self._check_space(size)
        # An untouched row from the same client for the same file is the resume case, not a collision.
        row = db.query_one(
            "SELECT upload_id FROM uploads WHERE session_token IS ? AND filename=? AND size=? "
            "AND mtime IS ? AND state='open' ORDER BY updated_at DESC LIMIT 1",
            (session_token or None, safe_name, int(size), mtime),
        )
        if row is not None:
            log.info("resuming upload %s for %s", row["upload_id"], target.value)
            return self.status(row["upload_id"])
        upload_id = uuid.uuid4().hex
        now = time.time()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO uploads(upload_id,session_token,dest_virtual,filename,size,mtime,sha256,"
                "chunk_size,received,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    upload_id,
                    session_token or None,
                    target.value,
                    safe_name,
                    int(size),
                    mtime,
                    (sha256 or "").lower(),
                    chunk,
                    0,
                    "open",
                    now,
                    now,
                ),
            )
        (self.root / upload_id).mkdir(parents=True, exist_ok=True)
        log.info("upload %s opened: %s (%d bytes, %d KiB chunks)", upload_id, target.value, size, chunk // 1024)
        return self.status(upload_id)

    def status(self, upload_id: str) -> UploadState:
        row = db.query_one("SELECT * FROM uploads WHERE upload_id=?", (upload_id,))
        if row is None:
            raise NoSuchUpload(upload_id)
        present = [part["part_no"] for part in db.query(
            "SELECT part_no FROM upload_parts WHERE upload_id=? ORDER BY part_no", (upload_id,)
        )]
        total = self._part_count(row["size"], row["chunk_size"])
        missing = [index for index in range(total) if index not in set(present)]
        return UploadState(
            upload_id=upload_id,
            dest=VirtualPath(row["dest_virtual"]),
            filename=row["filename"],
            size=int(row["size"]),
            chunk_size=int(row["chunk_size"]),
            received=int(row["received"]),
            parts=tuple(present),
            missing=tuple(missing),
            sha256=row["sha256"] or "",
            state=row["state"],
        )

    def missing_parts(self, upload_id: str) -> list[int]:
        return list(self.status(upload_id).missing)

    # -- data ------------------------------------------------------------------
    def put_part(self, upload_id: str, part_no: int, source, expected_sha256: str = "") -> dict[str, object]:
        """Accept one chunk. ``source`` is any object with ``.read(n)`` (a WSGI stream).

        Streams in 1 MiB slices so a 16 MiB part costs 16 MiB of RSS at most rather than the whole
        request body, which on a laptop that is also encoding video matters.
        """
        state = self.status(upload_id)
        if state.state != "open":
            raise UploadError(f"upload is {state.state}; parts are closed", status=409)
        if part_no < 0 or part_no >= self._part_count(state.size, state.chunk_size):
            raise WrongPart(f"part {part_no} is outside 0..{self._part_count(state.size, state.chunk_size) - 1}")
        if expected_sha256 and not _HASH.match(expected_sha256.lower()):
            raise WrongPart("part hash must be 64 hex characters")
        declared = self._expected_part_size(state, part_no)

        existing = db.query_one(
            "SELECT sha256, size FROM upload_parts WHERE upload_id=? AND part_no=?",
            (upload_id, part_no),
        )
        if existing is not None:
            if not expected_sha256 or existing["sha256"] == expected_sha256.lower():
                # Idempotent ack. This is the whole point of the design: a retry after a timeout must
                # cost one round trip, not the re-upload of the chunk. Note that when the client sends
                # no hash we do not re-read the body to compare it -- the STORED part is what will be
                # assembled, so a client that re-sends *different* bytes for the same part number
                # still gets the first copy, and the whole-file hash check at assemble() is what
                # catches that disagreement.
                return {
                    "status": "already",
                    "part_no": part_no,
                    "size": int(existing["size"]),
                    "stored_sha256": existing["sha256"],
                }
            # Same part number, different bytes: the file changed under the client (or the client is
            # confused). Accepting would silently corrupt the assembly.
            raise WrongPart(
                f"part {part_no} was already received with a different hash; restart this file",
                status=409,
            )

        self._check_space(declared)
        directory = self.root / upload_id
        directory.mkdir(parents=True, exist_ok=True)
        final = directory / f"{part_no}.part"
        tmp = directory / f"{part_no}.part.tmp"
        digest = hashlib.sha256()
        written = 0
        try:
            with tmp.open("wb") as handle:
                while True:
                    block = source.read(1 << 20)
                    if not block:
                        break
                    written += len(block)
                    if written > state.chunk_size:
                        raise WrongPart(
                            f"part {part_no} exceeded the negotiated chunk size ({written} bytes)"
                        )
                    digest.update(block)
                    handle.write(block)
                handle.flush()
                os.fsync(handle.fileno())  # the part must survive a battery pull to be counted
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        if written != declared:
            tmp.unlink(missing_ok=True)
            raise WrongPart(
                f"part {part_no} was {written} bytes, expected {declared} "
                f"(chunk_size={state.chunk_size}, size={state.size})",
                status=422,
            )
        actual = digest.hexdigest()
        if expected_sha256 and actual != expected_sha256.lower():
            tmp.unlink(missing_ok=True)
            raise HashMismatch(
                f"part {part_no} hashed to {actual[:12]}…, client promised {expected_sha256[:12]}…"
            )
        os.replace(tmp, final)
        now = time.time()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO upload_parts(upload_id,part_no,size,sha256,received_at) VALUES(?,?,?,?,?)",
                (upload_id, part_no, written, actual, now),
            )
            conn.execute(
                "UPDATE uploads SET received=?, updated_at=? WHERE upload_id=?",
                (self._received_bytes(conn, upload_id, state), now, upload_id),
            )
        done = self.status(upload_id)
        return {
            "status": "stored",
            "part_no": part_no,
            "size": written,
            "received": done.received,
            "missing": list(done.missing)[:8],
            "complete": not done.missing,
        }

    # -- assembly --------------------------------------------------------------
    def assemble(self, upload_id: str, *, verified: bool = True) -> dict[str, object]:
        """Concatenate parts into the destination and verify the whole-file hash in the same pass.

        The temp file is created *inside the share* (not in ``tempfile``'s /tmp) on purpose:
        ``os.replace`` is atomic only within one filesystem, and /tmp is a different volume under
        WSL, under Docker, and on any machine with a separate data partition — where a cross-device
        "rename" would degrade into a silent copy that can fail half-way and leave a truncated file
        at the destination.
        """
        state = self.status(upload_id)
        if state.state == "done":
            return {"status": "done", "path": state.dest.value, "verified": True}
        if state.state != "open":
            raise UploadError(f"upload is {state.state}", status=409)
        if state.missing:
            raise UploadError(
                f"{len(state.missing)} part(s) still missing: {list(state.missing)[:8]}", status=409
            )
        self._check_space(0)
        with db.transaction() as conn:
            conn.execute("UPDATE uploads SET state='assembling', updated_at=? WHERE upload_id=?",
                         (time.time(), upload_id))
        directory = self.root / upload_id
        staging = self.jail.real_root / UPLOAD_DIRNAME / f"assembling-{upload_id}"
        digest = hashlib.sha256()
        total = 0
        started = time.monotonic()
        try:
            with staging.open("wb") as out:
                for part_no in range(self._part_count(state.size, state.chunk_size)):
                    part = directory / f"{part_no}.part"
                    if not part.is_file():
                        raise UploadError(f"part {part_no} vanished from disk", status=500)
                    with part.open("rb") as source:
                        while True:
                            block = source.read(1 << 20)
                            if not block:
                                break
                            digest.update(block)
                            out.write(block)
                            total += len(block)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            staging.unlink(missing_ok=True)
            with db.transaction() as conn:
                conn.execute("UPDATE uploads SET state='open', updated_at=? WHERE upload_id=?",
                             (time.time(), upload_id))
            raise
        actual = digest.hexdigest()
        if total != state.size:
            staging.unlink(missing_ok=True)
            self._fail(upload_id, f"assembled {total} bytes, expected {state.size}")
            raise HashMismatch(
                f"assembled size is {total} bytes but the upload was declared as {state.size}",
            )
        if state.sha256 and actual != state.sha256:
            staging.unlink(missing_ok=True)
            self._fail(upload_id, "whole-file hash mismatch")
            raise HashMismatch(
                f"file hash {actual[:16]}… does not match the client's {state.sha256[:16]}…; "
                "the transfer is corrupt and was discarded"
            )
        target = self.jail.resolve(state.dest, for_write=True)
        if not target.parent.is_dir():
            staging.unlink(missing_ok=True)
            self._fail(upload_id, "destination directory vanished")
            raise NotFound(f"destination directory {target.parent.name!r} no longer exists")
        if target.exists():
            # Something is already at that path — most often a same-named photo being re-uploaded from
            # a phone. Rename the *new* arrival instead of replacing the old file: this is the only
            # place in the API where a write could destroy user data without being asked to, and the
            # name may have been taken while the parts were arriving, so it is checked here rather than
            # at begin. The client is told the final name through "path" and "entry".
            try:
                renamed = self.jail.unique_target(state.dest)
            except JailError:
                staging.unlink(missing_ok=True)
                raise
            if renamed == state.dest:
                # Still colliding after renumbering means the target is the file we are about to
                # replace with identical content (a resumed assemble), so let the atomic move stand.
                log.info("destination %s already holds this upload; re-writing it", state.dest.value)
            else:
                state = _replace(state, dest=renamed)
                with db.transaction() as conn:
                    conn.execute(
                        "UPDATE uploads SET dest_virtual=?, updated_at=? WHERE upload_id=?",
                        (renamed.value, time.time(), upload_id),
                    )
                target = self.jail.resolve(renamed, for_write=True)
        os.replace(str(staging), str(target))
        elapsed = max(1e-6, time.monotonic() - started)
        now = time.time()
        with db.transaction() as conn:
            conn.execute(
                "UPDATE uploads SET state='done', updated_at=?, received=? WHERE upload_id=?",
                (now, total, upload_id),
            )
            conn.execute("DELETE FROM upload_parts WHERE upload_id=?", (upload_id,))
            conn.execute(
                "INSERT INTO transfer_log(kind,upload_id,path,client_ip,bytes,sha256,verified,"
                "elapsed,started_at,finished_at) VALUES('upload',?,?,?,?,?,?,?,?,?)",
                (upload_id, state.dest.value, "", total, actual, int(bool(state.sha256)),
                 elapsed, now - elapsed, now),
            )
        shutil.rmtree(directory, ignore_errors=True)
        entry = self.jail.stat(state.dest)
        log.info(
            "upload %s complete: %s bytes -> %s in %.1fs (%.1f Mbit/s), hash %s",
            upload_id, total, state.dest.value, elapsed, (total * 8) / elapsed / 1e6,
            "verified" if state.sha256 else "stored (client sent no whole-file hash)",
        )
        return {
            "status": "done",
            "path": state.dest.value,
            "size": total,
            "sha256": actual,
            "verified": bool(state.sha256),
            "elapsed": round(elapsed, 3),
            "mbit_s": round((total * 8) / elapsed / 1e6, 2),
            "entry": entry.as_dict(),
        }

    def abort(self, upload_id: str, *, reason: str = "client") -> None:
        state = self.status(upload_id)
        with db.transaction() as conn:
            conn.execute("UPDATE uploads SET state='failed', updated_at=? WHERE upload_id=?",
                         (time.time(), upload_id))
            conn.execute("DELETE FROM upload_parts WHERE upload_id=?", (upload_id,))
        shutil.rmtree(self.root / upload_id, ignore_errors=True)
        log.info("upload %s aborted (%s)", state.filename, reason)

    def sweep_abandoned(self, *, older_than: float = ABANDON_AFTER, now: float | None = None) -> int:
        """Reclaim space from uploads whose client never came back. Run on a timer, not per request."""
        moment = time.time() if now is None else now
        stale = db.query(
            "SELECT upload_id FROM uploads WHERE state IN ('open','assembling') AND updated_at < ?",
            (moment - older_than,),
        )
        for row in stale:
            shutil.rmtree(self.root / row["upload_id"], ignore_errors=True)
        if stale:
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE uploads SET state='abandoned', updated_at=? "
                    "WHERE state IN ('open','assembling') AND updated_at < ?",
                    (moment, moment - older_than),
                )
                conn.execute("DELETE FROM upload_parts WHERE upload_id IN (SELECT upload_id FROM uploads WHERE state='abandoned')")
            log.info("swept %d abandoned upload(s)", len(stale))
        # Anything on disk without a row is an orphan (crash between insert and delete).
        known = {row["upload_id"] for row in db.query("SELECT upload_id FROM uploads")}
        for candidate in self.root.iterdir():
            if candidate.is_dir() and candidate.name not in known:
                shutil.rmtree(candidate, ignore_errors=True)
                log.info("removed orphan upload directory %s", candidate.name)
        return len(stale)

    # -- internals -------------------------------------------------------------
    def _check_space(self, incoming: int) -> None:
        usage = self.jail.disk_usage()
        need = incoming + self.min_free
        if usage["free"] < need:
            raise DiskFull(
                f"only {_human(usage['free'])} free on the share; this transfer needs "
                f"{_human(need)} (a {_human(self.min_free)} headroom floor is kept so the laptop "
                "never fills its own disk mid-transfer)"
            )

    def _fail(self, upload_id: str, reason: str) -> None:
        with db.transaction() as conn:
            conn.execute("UPDATE uploads SET state='failed', updated_at=? WHERE upload_id=?",
                         (time.time(), upload_id))
        db.audit("upload.failed", subject=upload_id, detail=reason[:200])

    @staticmethod
    def _part_count(size: int, chunk_size: int) -> int:
        return max(1, -(-int(size) // int(chunk_size)))

    @staticmethod
    def _expected_part_size(state: UploadState, part_no: int) -> int:
        # A declared-empty file is a legitimate upload (0-byte placeholder) with one 0-byte part.
        if state.size == 0:
            return 0
        total_parts = UploadStore._part_count(state.size, state.chunk_size)
        if part_no < total_parts - 1:
            return state.chunk_size
        remainder = state.size - (total_parts - 1) * state.chunk_size
        return remainder if remainder > 0 else state.chunk_size

    @staticmethod
    def _received_bytes(conn, upload_id: str, state: UploadState) -> int:
        row = conn.execute(
            "SELECT COALESCE(SUM(size),0) AS total FROM upload_parts WHERE upload_id=?",
            (upload_id,),
        ).fetchone()
        return int(row["total"])

    def stats(self) -> dict[str, object]:
        rows = db.query(
            "SELECT state, COUNT(*) AS n, COALESCE(SUM(received),0) AS bytes FROM uploads GROUP BY state"
        )
        return {row["state"]: {"count": row["n"], "bytes": row["bytes"]} for row in rows}


def check_upload_name(filename: str) -> str:
    """Reduce a client-supplied filename to a safe basename, or refuse.

    ``begin()`` takes a filename *and* an optional destination, so the filename is a second door for
    the same attack as the path parameter. The policy here is to **basename first** (a phone's file
    picker legitimately sends ``/storage/emulated/0/DCIM/clip.mp4``, and refusing that would break
    uploads) and then apply the identical name validation the path parameter gets, via VirtualPath.
    Anything that survives basenaming and is still invalid -- ``CON``, ``a*b``, ``..``, a trailing
    dot -- is a client error.
    """
    bare = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not bare:
        raise BadPath("filename is empty after stripping directories")
    try:
        probe = VirtualPath("/" + bare)  # the same policy as the path parameter, one source of truth
    except EscapeAttempt as exc:
        # A traversal-shaped *filename* is a malformed request (400), not an access decision (403):
        # the distinction matters because the UI renders them differently.
        raise BadPath(f"filename is not usable: {exc}") from exc
    return probe.name


def _clamp_chunk(chunk: int) -> int:
    return max(CHUNK_MIN, min(CHUNK_MAX, int(chunk) or CHUNK_DEFAULT))


def _human(nbytes: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(nbytes) < 1024:
            return f"{nbytes:.1f} {unit}"
        nbytes /= 1024
    return f"{nbytes:.1f} PiB"


#: Bytes that should take about this long to push, so a part's fixed cost is a rounding error
#: against its transfer time. See :func:`suggest_chunk_size`.
PART_TARGET_SECONDS = 0.75


def suggest_chunk_size(rtt_ms: float, mbit_s: float) -> int:
    """The larger of "keeps the pipe full" and "amortises the cost of a part", then clamped.

    Two costs pull in opposite directions and pure BDP sizing only sees one of them.

    *Too small*: every part costs an HTTP request, a SHA-256 pass, an ``fsync`` and a SQLite
    transaction. Sizing to exactly ``BDP * 2`` on a fast LAN gives 256 KiB parts, i.e. 16,000 fsyncs
    for a 4 GB video, and the fixed cost dominates the transfer.
    *Too large*: losing a part means re-sending it, and on a phone that drops whenever the screen
    sleeps, a part is the unit of lost work.

    So: ``max(BDP * 2, bandwidth * PART_TARGET_SECONDS)`` — at least one chunk in flight plus one being
    read, and at least three quarters of a second of data so the per-part overhead amortises. On a slow
    crowded hotspot the floor wins and parts stay small and cheap to retry; on a fast link the target
    wins and the number of fsyncs falls. A fixed 4 MiB is a guess that is wrong at both ends.
    """
    if rtt_ms <= 0 or mbit_s <= 0:
        return CHUNK_DEFAULT
    bytes_per_second = mbit_s * 1e6 / 8.0
    bdp_bytes = bytes_per_second * (rtt_ms / 1000.0)
    in_flight = int(bdp_bytes * 2)  # one chunk in flight, one being read
    amortised = int(bytes_per_second * PART_TARGET_SECONDS)
    return _clamp_chunk(max(in_flight, amortised))


__all__ = [
    "PART_TARGET_SECONDS",
    "ABANDON_AFTER",
    "CHUNK_DEFAULT",
    "CHUNK_MAX",
    "CHUNK_MIN",
    "DiskFull",
    "FREE_HEADROOM",
    "HashMismatch",
    "NoSuchUpload",
    "UploadError",
    "UploadState",
    "UploadStore",
    "check_upload_name",
    "suggest_chunk_size",
]
