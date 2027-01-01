"""Resumable uploads and range downloads. Tier [S].

The acceptance criterion is "a 2 GB video arrives intact, or the app says it did not" — so these tests
are mostly about what happens when a transfer is interrupted, reordered, lied to, or run out of disk.
"""

from __future__ import annotations

import hashlib
import io
import shutil
import time

import pytest

from filehubnas import db
from filehubnas.server import ranges
from filehubnas.server.fs import BadPath, Jail, NotFound, VirtualPath
from filehubnas.server.uploads import (
    CHUNK_MAX,
    CHUNK_MIN,
    DiskFull,
    HashMismatch,
    UploadError,
    UploadStore,
    WrongPart,
    check_upload_name,
    suggest_chunk_size,
)


@pytest.fixture(autouse=True)
def _db(tmp_path, monkeypatch):
    db.reset_for_tests(tmp_path / "db.sqlite3")
    yield
    db.close()


@pytest.fixture
def share(tmp_path):
    root = tmp_path / "share"
    (root / "docs").mkdir(parents=True)
    return root


@pytest.fixture
def jail(share):
    return Jail(share, strict_links=False)


@pytest.fixture
def store(jail):
    return UploadStore(jail)


def send(store: UploadStore, upload_id: str, payload: bytes, chunk: int | None = None) -> list[dict]:
    """Split ``payload`` on the *negotiated* chunk boundary.

    The server clamps chunk_size at begin() (a client cannot ask for 8-byte chunks), so tests must
    slice where the server expects or they are testing a size error rather than the transfer.
    """
    state = store.status(upload_id)
    size = chunk or state.chunk_size
    acks = []
    for index in range(0, max(1, len(payload)), size):
        block = payload[index : index + size]
        acks.append(
            store.put_part(upload_id, index // size, io.BytesIO(block),
                           hashlib.sha256(block).hexdigest())
        )
    return acks


class TestBegin:
    def test_basic_open_records_the_negotiated_chunk_size(self, store):
        state = store.begin(filename="clip.mp4", size=10 * 1024 * 1024, chunk_size=4 * 1024 * 1024)
        assert state.size == 10 * 1024 * 1024
        assert state.chunk_size == 4 * 1024 * 1024
        assert state.missing == (0, 1, 2)
        assert state.state == "open"

    def test_same_client_same_file_resumes_instead_of_duplicating(self, store):
        first = store.begin(filename="clip.mp4", size=100, mtime=1700.0, session_token="tok")
        store.put_part(first.upload_id, 0, io.BytesIO(b"x" * 100))
        again = store.begin(filename="clip.mp4", size=100, mtime=1700.0, session_token="tok")
        assert again.upload_id == first.upload_id
        assert again.parts == (0,) and again.missing == ()

    def test_a_different_file_does_not_steal_the_resume(self, store):
        first = store.begin(filename="a.mp4", size=100, mtime=1700.0, session_token="tok")
        second = store.begin(filename="b.mp4", size=100, mtime=1700.0, session_token="tok")
        assert first.upload_id != second.upload_id

    def test_rejects_zero_length_and_bogus_hashes(self, store):
        with pytest.raises(UploadError):
            store.begin(filename="empty", size=0)
        with pytest.raises(UploadError):
            store.begin(filename="x", size=10, sha256="not-a-hash")
        with pytest.raises(UploadError):
            store.begin(filename="x", size=-1)

    def test_chunk_size_is_clamped_into_the_negotiated_band(self, store, monkeypatch):
        monkeypatch.setattr(UploadStore, "_check_space", lambda self, incoming: None)
        assert store.begin(filename="x", size=1000, chunk_size=1).chunk_size >= 256 * 1024
        assert store.begin(filename="y", size=10**12, chunk_size=10**9).chunk_size <= 16 * 1024 * 1024

    def test_too_many_parts_is_refused(self, store, monkeypatch):
        monkeypatch.setattr(UploadStore, "_check_space", lambda self, incoming: None)
        with pytest.raises(UploadError, match="too large"):
            store.begin(filename="y", size=10**12, chunk_size=256 * 1024)

    def test_free_space_floor_refuses_before_writing_anything(self, store, monkeypatch):
        monkeypatch.setattr(Jail, "disk_usage", lambda self: {"total": 10**10, "used": 10**10, "free": 1000})
        with pytest.raises(DiskFull):
            store.begin(filename="big.bin", size=10**6)
        assert store.stats() == {}

    def test_a_path_in_the_filename_field_is_reduced_not_followed(self, store):
        """The filename is a second door for the same attack; it must land inside the share."""
        for probe in ("../../outside.txt", "/storage/emulated/0/DCIM/clip.mp4"):
            state = store.begin(filename=probe, size=10)
            assert state.dest.value == "/" + state.filename
            assert state.dest.value.count("/") == 1, state.dest.value

    def test_a_filename_that_is_invalid_after_basening_is_refused(self, store):
        for bad in ("CON", "a*b", "..", "x.", ""):
            with pytest.raises((BadPath, UploadError)):
                store.begin(filename=bad, size=10)


class TestPutPart:
    def test_parts_land_on_disk_with_the_right_sizes(self, store, share, monkeypatch):
        monkeypatch.setattr("filehubnas.server.uploads.CHUNK_MIN", 4)
        state = store.begin(filename="clip.bin", size=10, chunk_size=4)
        acks = send(store, state.upload_id, b"0123456789")
        assert [ack["status"] for ack in acks] == ["stored", "stored", "stored"]
        directory = share / ".filehub-upload" / state.upload_id
        assert sorted(path.name for path in directory.iterdir()) == ["0.part", "1.part", "2.part"]
        assert (directory / "2.part").read_bytes() == b"89"

    def test_only_the_final_part_may_be_short(self, store, monkeypatch):
        monkeypatch.setattr("filehubnas.server.uploads.CHUNK_MIN", 4)
        state = store.begin(filename="clip.bin", size=10, chunk_size=4)
        assert state.chunk_size == 4 and state.missing == (0, 1, 2)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123"))
        with pytest.raises(WrongPart, match="expected 4"):
            store.put_part(state.upload_id, 1, io.BytesIO(b"45"))
        store.put_part(state.upload_id, 1, io.BytesIO(b"4567"))
        store.put_part(state.upload_id, 2, io.BytesIO(b"89"))  # the remainder: allowed
        with pytest.raises(WrongPart):
            store.put_part(state.upload_id, 3, io.BytesIO(b"0"))

    def test_resending_a_part_is_an_ack_not_a_second_transfer(self, store):
        state = store.begin(filename="clip.bin", size=10)
        block = b"0123456789"
        digest = hashlib.sha256(block).hexdigest()
        first = store.put_part(state.upload_id, 0, io.BytesIO(block), digest)
        calls = []
        original = io.BytesIO.read

        class Counting(io.BytesIO):
            def read(self, n=-1):
                calls.append(n)
                return original(self, n)

        second = store.put_part(state.upload_id, 0, Counting(block), digest)
        assert second["status"] == "already"
        assert calls == [], "an already-stored part must not read the request body again"
        assert first["status"] == "stored"

    def test_resending_different_bytes_for_the_same_part_is_refused(self, store):
        """A hashless re-send is acked (that is the resume path); a *contradicting* hash is not.

        The stored part wins in both cases, and the whole-file hash at assemble() is what turns a
        silent disagreement into a loud failure -- which is why the ack reports stored_sha256.
        """
        state = store.begin(filename="clip.bin", size=10)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123456789"),
                       hashlib.sha256(b"0123456789").hexdigest())
        ack = store.put_part(state.upload_id, 0, io.BytesIO(b"ignored"))
        assert ack["status"] == "already" and ack["stored_sha256"] == hashlib.sha256(b"0123456789").hexdigest()
        with pytest.raises(WrongPart, match="different hash"):
            store.put_part(state.upload_id, 0, io.BytesIO(b"xxxxxxxxxx"),
                           hashlib.sha256(b"xxxxxxxxxx").hexdigest())

    def test_part_hash_mismatch_is_rejected_and_nothing_is_recorded(self, store):
        state = store.begin(filename="clip.bin", size=4)
        with pytest.raises(HashMismatch):
            store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"), "0" * 64)
        assert store.status(state.upload_id).missing == (0,)
        assert not (store.root / state.upload_id / "0.part").exists()

    def test_part_number_out_of_range(self, store):
        state = store.begin(filename="clip.bin", size=4)
        for bad in (-1, 5):
            with pytest.raises(WrongPart):
                store.put_part(state.upload_id, bad, io.BytesIO(b"abcd"))

    def test_oversized_part_is_refused_without_filling_the_disk(self, store):
        state = store.begin(filename="clip.bin", size=4, chunk_size=256 * 1024)
        with pytest.raises(WrongPart, match="exceeded"):
            store.put_part(state.upload_id, 0, io.BytesIO(b"z" * (300 * 1024)))
        assert not (store.root / state.upload_id / "0.part.tmp").exists()

    def test_interrupted_part_leaves_no_tmp_file(self, store):
        state = store.begin(filename="clip.bin", size=8)

        class Exploding(io.BytesIO):
            def read(self, n=-1):
                raise OSError("wifi died")

        with pytest.raises(OSError):
            store.put_part(state.upload_id, 0, Exploding(b"payload"))
        leftovers = list((store.root / state.upload_id).glob("*.tmp"))
        assert leftovers == []
        assert store.status(state.upload_id).missing == (0,)

    def test_parts_cannot_be_added_after_assembly(self, store):
        state = store.begin(filename="clip.bin", size=4)
        store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))
        store.assemble(state.upload_id)
        with pytest.raises(UploadError, match="closed"):
            store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))


class TestAssemble:
    def test_happy_path_verifies_and_places_the_file(self, store, share):
        payload = bytes(range(256)) * 40
        digest = hashlib.sha256(payload).hexdigest()
        state = store.begin(filename="blob.bin", size=len(payload), sha256=digest,
                            dest=VirtualPath("/docs/blob.bin"))
        send(store, state.upload_id, payload)
        result = store.assemble(state.upload_id)
        assert result["verified"] is True and result["status"] == "done"
        assert (share / "docs" / "blob.bin").read_bytes() == payload
        assert (share / "blob.bin").exists() is False
        assert result["sha256"] == digest
        assert result["mbit_s"] > 0
        # parts are gone, the row is closed, and the destination has exactly one name
        assert not (share / ".filehub-upload" / state.upload_id).exists()
        assert store.status(state.upload_id).state == "done"

    def test_missing_parts_refuse_assembly(self, store):
        state = store.begin(filename="clip.bin", size=4 * 1024 * 1024 + 7)
        assert len(state.missing) == 2  # 4 MiB chunk + 7-byte remainder
        store.put_part(state.upload_id, 0, io.BytesIO(b"a" * state.chunk_size))
        with pytest.raises(UploadError, match="missing"):
            store.assemble(state.upload_id)
        # still resumable afterwards, not poisoned
        assert store.status(state.upload_id).state == "open"
        assert store.missing_parts(state.upload_id) == [1]

    def test_whole_file_hash_mismatch_discards_the_result(self, store, share):
        payload = b"hello world, this is the payload"
        state = store.begin(filename="clip.bin", size=len(payload),
                            sha256="f" * 64)
        send(store, state.upload_id, payload, 256 * 1024)
        with pytest.raises(HashMismatch, match="corrupt"):
            store.assemble(state.upload_id)
        assert not (share / "clip.bin").exists()
        assert store.status(state.upload_id).state == "failed"

    def test_declared_size_lie_is_caught_even_without_a_hash(self, store, share):
        """A client that over-declares its size must not get a silently short file.

        The hash is optional; the size is not, so this check exists independently of it.
        """
        state = store.begin(filename="clip.bin", size=999)
        store.put_part(state.upload_id, 0, io.BytesIO(b"x" * 999))
        with pytest.raises(HashMismatch, match="assembled size"):
            _assemble_short(store, state)
        assert not (share / "clip.bin").exists()

    def test_assemble_never_leaves_the_staging_file_behind(self, store, share):
        state = store.begin(filename="clip.bin", size=10, sha256="a" * 64)
        send(store, state.upload_id, b"0123456789", 256 * 1024)
        with pytest.raises(HashMismatch):
            store.assemble(state.upload_id)
        staging = list((share / ".filehub-upload").glob("assembling-*"))
        assert staging == []

    def test_idempotent_second_assemble(self, store):
        state = store.begin(filename="clip.bin", size=4)
        store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))
        assert store.assemble(state.upload_id)["status"] == "done"
        assert store.assemble(state.upload_id)["status"] == "done"

    def test_transfer_is_logged_for_the_speed_graph(self, store):
        state = store.begin(filename="clip.bin", size=4)
        store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))
        store.assemble(state.upload_id)
        rows = db.query("SELECT * FROM transfer_log")
        assert len(rows) == 1
        assert rows[0]["kind"] == "upload" and rows[0]["bytes"] == 4

    def test_unknown_upload_id_is_404_shaped(self, store):
        with pytest.raises(UploadError) as info:
            store.status("deadbeef")
        assert info.value.status == 404


def _assemble_short(store, state):
    """Truncate a part on disk to simulate the file having changed under the client."""
    part = store.root / state.upload_id / "0.part"
    part.write_bytes(b"short")
    return store.assemble(state.upload_id)


class TestAbortAndSweep:
    def test_abort_removes_parts_and_frees_the_id(self, store, share):
        state = store.begin(filename="clip.bin", size=10)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123456789"))
        store.abort(state.upload_id)
        assert not (share / ".filehub-upload" / state.upload_id).exists()
        assert store.status(state.upload_id).state == "failed"

    def test_sweep_reclaims_stale_uploads_and_orphans(self, store, share):
        state = store.begin(filename="clip.bin", size=10)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123456789"))
        (share / ".filehub-upload" / "orphan-dir").mkdir()
        swept = store.sweep_abandoned(older_than=0, now=time.time() + 1)
        assert swept == 1
        assert not (share / ".filehub-upload" / state.upload_id).exists()
        assert not (share / ".filehub-upload" / "orphan-dir").exists()
        assert store.status(state.upload_id).state == "abandoned"

    def test_fresh_uploads_survive_a_sweep(self, store):
        state = store.begin(filename="clip.bin", size=10)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123456789"))
        assert store.sweep_abandoned(older_than=3600) == 0
        assert store.status(state.upload_id).state == "open"


class TestChunkSizing:
    def test_slow_far_link_gets_small_chunks_and_fast_near_link_gets_large(self):
        far = suggest_chunk_size(rtt_ms=120.0, mbit_s=8.0)     # two rooms away, crowded band
        near = suggest_chunk_size(rtt_ms=30.0, mbit_s=300.0)   # same room, 5 GHz
        assert far < near, (far, near)
        assert 256 * 1024 <= far <= 16 * 1024 * 1024

    def test_it_tracks_bandwidth_rather_than_collapsing_to_the_floor(self):
        """The BDP-only formula returned CHUNK_MIN (256 KiB) for 4 of 6 realistic hotspots, so the
        'adaptive' chunk size was a constant and a 4 GB video meant 16,000 fsyncs on a fast link."""
        slow = suggest_chunk_size(rtt_ms=200.0, mbit_s=2.0)     # far room, crowded band
        mid = suggest_chunk_size(rtt_ms=60.0, mbit_s=25.0)      # ordinary 2.4 GHz hotspot
        fast = suggest_chunk_size(rtt_ms=10.0, mbit_s=80.0)     # 5 GHz, same room
        assert slow < mid < fast, (slow, mid, fast)
        assert slow == CHUNK_MIN, "a slow link should sit on the floor: retries must stay cheap"

    def test_a_fast_link_reaches_the_ceiling_instead_of_the_floor(self):
        assert suggest_chunk_size(rtt_ms=4.0, mbit_s=250.0) == CHUNK_MAX

    def test_part_count_stays_sane_for_a_4_gb_video_on_the_slowest_link(self):
        """Parts are not free: each one is an fsync plus a SQLite write. This is the number that
        motivated the target-seconds term."""
        chunk = suggest_chunk_size(rtt_ms=120.0, mbit_s=8.0)
        parts = -(-4 * 1024**3 // chunk)
        assert parts < 10_000, parts

    def test_monotonic_in_both_inputs_over_the_useful_range(self):
        rtt_sizes = [suggest_chunk_size(rtt_ms=rtt, mbit_s=30.0) for rtt in (5, 20, 60, 150)]
        assert rtt_sizes == sorted(rtt_sizes), rtt_sizes
        rate_sizes = [suggest_chunk_size(rtt_ms=40.0, mbit_s=rate) for rate in (2, 10, 40, 150)]
        assert rate_sizes == sorted(rate_sizes), rate_sizes

    def test_nonsense_measurements_fall_back_to_the_default(self):
        assert suggest_chunk_size(0, 0) == 4 * 1024 * 1024
        assert suggest_chunk_size(-5, 100) == 4 * 1024 * 1024


class TestUploadNamePolicy:
    @pytest.mark.parametrize("bad", ["CON", "a*b", "..", "trail.", "x:y", "", "  ", "/"])
    def test_invalid_names_are_rejected(self, bad):
        with pytest.raises(BadPath):
            check_upload_name(bad)

    @pytest.mark.parametrize("pathish", ["../../outside.txt", "/etc/passwd"])
    def test_directories_are_reduced_not_refused(self, pathish):
        """A phone's file picker sends a full path; refusing it would break uploads outright."""
        assert check_upload_name(pathish) in {"outside.txt", "passwd"}

    @pytest.mark.parametrize("good", ["clip.mp4", "a (2).jpg", "réflections.txt", "no-extension"])
    def test_accepted(self, good):
        assert check_upload_name(good) == good

    def test_directories_are_stripped_to_a_basename(self):
        assert check_upload_name("photos/2024/clip.mp4") == "clip.mp4"


class TestRanges:
    SIZE = 1000

    def test_absent_or_malformed_range_serves_the_whole_file(self):
        assert ranges.parse(None, self.SIZE) is None
        assert ranges.parse("", self.SIZE) is None
        assert ranges.parse("bytes=abc", self.SIZE) is None
        assert ranges.parse("items=0-1", self.SIZE) is None
        assert ranges.parse("bytes=-", self.SIZE) is None

    def test_open_ended_suffix(self):
        rng = ranges.parse("bytes=900-", self.SIZE)
        assert (rng.start, rng.end, rng.length) == (900, 999, 100)

    def test_clamp_past_end(self):
        rng = ranges.parse("bytes=990-5000", self.SIZE)
        assert (rng.start, rng.end) == (990, 999)

    def test_tail_syntax(self):
        assert ranges.parse("bytes=-500", self.SIZE).start == 500
        assert ranges.parse("bytes=-5000", self.SIZE).start == 0

    def test_probe_request_is_satisfiable(self):
        """Browsers ask for 1-2 bytes to test seekability; 416 here breaks the player."""
        rng = ranges.parse("bytes=0-1", self.SIZE)
        assert rng.length == 2
        assert ranges.content_range_header(rng, self.SIZE) == "bytes 0-1/1000"

    def test_start_beyond_end_is_a_416_not_a_200(self):
        with pytest.raises(ranges.RangeError):
            ranges.parse("bytes=2000-", self.SIZE)

    def test_reversed_range_raises(self):
        with pytest.raises(ranges.RangeError):
            ranges.parse("bytes=500-100", self.SIZE)

    def test_multi_range_falls_back_to_the_first(self):
        rng = ranges.parse("bytes=0-99, 200-299", self.SIZE)
        assert (rng.start, rng.end) == (0, 99)

    def test_zero_length_file_never_ranges(self):
        assert ranges.parse("bytes=0-10", 0) is None

    def test_stream_window_respects_bounds(self, tmp_path):
        blob = tmp_path / "f.bin"
        blob.write_bytes(bytes(range(256)) * 4)
        rng = ranges.ByteRange(300, 399)
        with blob.open("rb") as handle:
            data = b"".join(ranges.stream_window(handle, rng, chunk=7))
        assert len(data) == 100 and data[0] == (300 % 256)

    def test_stream_window_whole_file(self, tmp_path):
        blob = tmp_path / "f.bin"
        blob.write_bytes(b"abcdefghij")
        with blob.open("rb") as handle:
            assert b"".join(ranges.stream_window(handle, None)) == b"abcdefghij"


class TestValidators:
    class Stat:
        st_size, st_mtime, st_ino = 100, 1700000000.0, 42

    def test_etag_is_stable_and_changes_with_the_file(self):
        first = ranges.etag(self.Stat())
        assert first == ranges.etag(self.Stat())
        changed = type("S", (), {"st_size": 101, "st_mtime": 1700000000.0, "st_ino": 42})()
        assert first != ranges.etag(changed)

    def test_if_none_match_hit_and_miss(self):
        digest = ranges.etag(self.Stat())
        assert ranges.not_modified({"If-None-Match": digest}, stat_result=self.Stat(), digest=digest)
        assert not ranges.not_modified({"If-None-Match": '"other"'}, stat_result=self.Stat(), digest=digest)
        assert ranges.not_modified({"If-None-Match": "*"}, stat_result=self.Stat(), digest=digest)

    def test_weak_and_strong_etags_compare_equal(self):
        digest = ranges.etag(self.Stat())
        weak = "W/" + digest
        assert ranges.not_modified({"If-None-Match": weak}, stat_result=self.Stat(), digest=digest)

    def test_if_modified_since(self):
        # If-Modified-Since at/after the file's mtime => the client's copy is current => 304.
        same = ranges.last_modified_header(self.Stat.st_mtime)
        assert ranges.not_modified({"If-Modified-Since": same}, stat_result=self.Stat(), digest="x")
        older = ranges.last_modified_header(self.Stat.st_mtime - 100)
        assert not ranges.not_modified({"If-Modified-Since": older}, stat_result=self.Stat(), digest="x")

    def test_garbage_date_is_ignored_not_fatal(self):
        assert not ranges.not_modified({"If-Modified-Since": "yesterday"}, stat_result=self.Stat(), digest="x")

    def test_etag_wins_over_if_modified_since(self):
        headers = {
            "If-None-Match": '"definitely-not-it"',
            "If-Modified-Since": ranges.last_modified_header(self.Stat.st_mtime),
        }
        assert not ranges.not_modified(headers, stat_result=self.Stat(), digest=ranges.etag(self.Stat()))


class TestJailIntegration:
    def test_upload_destination_cannot_be_forced_out_of_the_share(self, store):
        state = store.begin(filename="x.bin", size=4, dest=VirtualPath("/docs/x.bin"))
        store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))
        assert store.assemble(state.upload_id)["path"] == "/docs/x.bin"

    def test_assemble_does_not_create_a_directory_that_vanished_mid_transfer(self, store, share):
        """Auto-creating the destination would let a stale client resurrect folders the user deleted.

        The folder has to exist at ``begin`` — that is now refused earlier — and then be removed by
        the user while the parts are arriving, which is the race this still has to survive.
        """
        (share / "gone").mkdir()
        state = store.begin(filename="x.bin", size=4, dest=VirtualPath("/gone/x.bin"))
        store.put_part(state.upload_id, 0, io.BytesIO(b"abcd"))
        shutil.rmtree(share / "gone")
        with pytest.raises(NotFound):
            store.assemble(state.upload_id)
        assert not (share / "gone").exists()
        assert store.status(state.upload_id).state == "failed"

    def test_begin_refuses_a_folder_that_does_not_exist(self, store, share):
        """Discovered at ``begin``, not after every part has been transferred."""
        with pytest.raises(NotFound):
            store.begin(filename="x.bin", size=4, dest=VirtualPath("/absent/x.bin"))
        assert not (share / "absent").exists()

    def test_begin_refuses_a_destination_that_is_a_folder(self, store, share):
        """The exact call a client makes when it assumes ``dest`` is a directory, as /api/move's is.

        Before this it was accepted, transferred, and then died with ``[Errno 21] Is a directory`` at
        assemble — after the whole file had been moved across the hotspot.
        """
        (share / "docs" / "keep.txt").write_text("precious")
        with pytest.raises(BadPath):
            store.begin(filename="x.bin", size=4, dest=VirtualPath("/docs"))
        assert (share / "docs" / "keep.txt").read_text() == "precious"
        assert not (share / "docs" / "x.bin").exists()

    def test_a_renamed_destination_is_recorded(self, store, share):
        """Renumbering happens at assemble, so the row the client reads back must name the real file."""
        (share / "same.txt").write_bytes(b"the file that was already there")
        blob = b"abcd"
        state = store.begin(filename="same.txt", size=len(blob), dest=VirtualPath("/same.txt"))
        store.put_part(state.upload_id, 0, io.BytesIO(blob))
        result = store.assemble(state.upload_id)
        assert result["path"] == "/same (2).txt"
        assert store.status(state.upload_id).dest.value == "/same (2).txt"

    def test_an_upload_never_replaces_a_file_the_user_already_has(self, store, share):
        """A phone re-picking IMG_0042.jpg is the normal case, not an attack.

        ``os.replace`` onto an existing path destroyed the laptop's copy with nothing left in the
        trash, which contradicts the rule every other mutating route follows: delete means move to
        trash, and nothing disappears because someone else happened to use the same name.
        """
        original = b"ONLY COPY OF GRANDMAS LETTER"
        (share / "letter.txt").write_bytes(original)
        blob = b"new"
        state = store.begin(
            filename="letter.txt", size=len(blob),
            sha256=hashlib.sha256(blob).hexdigest(),
        )
        store.put_part(state.upload_id, 0, io.BytesIO(blob))
        result = store.assemble(state.upload_id)
        assert (share / "letter.txt").read_bytes() == original, "the existing file was overwritten"
        assert result["path"] == "/letter (2).txt"
        assert (share / "letter (2).txt").read_bytes() == blob
        assert result["verified"] is True

    def test_a_resumed_upload_lands_on_the_name_it_was_granted(self, store, share):
        """Renumbering must be decided once, or a resume could destroy the file that took the slot."""
        blob = b"abcdef"
        first = store.begin(filename="photo.jpg", size=len(blob),
                            sha256=hashlib.sha256(blob).hexdigest())
        store.put_part(first.upload_id, 0, io.BytesIO(blob))
        assert store.assemble(first.upload_id)["path"] == "/photo.jpg"
        (share / "photo.jpg").write_bytes(b"someone else put this here")
        again = store.begin(filename="photo.jpg", size=len(blob))
        store.put_part(again.upload_id, 0, io.BytesIO(blob))
        result = store.assemble(again.upload_id)
        assert result["path"] == "/photo (2).jpg"
        assert (share / "photo.jpg").read_bytes() == b"someone else put this here"

    def test_upload_dir_is_hidden_from_listings(self, store, jail):
        state = store.begin(filename="clip.bin", size=10)
        store.put_part(state.upload_id, 0, io.BytesIO(b"0123456789"))
        names = [entry.name for entry in jail.listdir(VirtualPath("/"))]
        assert ".filehub-upload" not in names
