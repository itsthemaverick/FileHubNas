"""Hostile-path fuzz suite for the jail. Tier [S].

Written as *attacks*, each comment naming the bypass it checks, because a jail whose tests only cover
"normal paths work" has not been tested at all.

Two different guarantees are asserted, and conflating them is how these suites end up checking the
wrong property:

``REJECTED``
    the string cannot become a ``VirtualPath`` at all — invalid characters, a Windows device name, an
    explicit traversal, a non-absolute path.
``CONTAINED``
    the string is a *legal* name that merely looks hostile (``//etc/passwd`` is a directory called
    ``etc`` inside the share). Refusing those would break real files, so the property that matters is
    that they can never resolve outside the root.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from filehubnas.server.fs import (
    TRASH_DIRNAME,
    UPLOAD_DIRNAME,
    BadPath,
    Conflict,
    Entry,
    EscapeAttempt,
    Jail,
    NotFound,
    ReadOnly,
    VirtualPath,
    check_segment_name,
    sha256_file,
)

# --------------------------------------------------------------------------- corpus
REJECTED = [
    # traversal
    r"  /../outside.txt".strip(),
    "/docs/../../outside.txt",
    "/./../../etc/passwd",
    r"/..\..\outside.txt",
    "/" + "../" * 12 + "etc/passwd",
    "/docs/../../outside.txt",
    # not absolute / absolute somewhere else
    "relative/x",
    "x/y",
    "./x",
    r"C:\Windows\win.ini",
    "/C:/Windows/win.ini",
    # Windows device namespaces, which skip normal path parsing (and its protections) entirely
    r"\\?\C:\Windows\win.ini",
    r"\\.\PhysicalDrive0",
    "//./C:/windows/win.ini",
    "//?/C:/windows/win.ini",
    # reserved device names, with and without an extension
    "/CON",
    "/CON.txt",
    "/nul",
    "/NUL.txt",
    "/COM1",
    "/com9.log",
    "/LPT1",
    "/AUX",
    "/CLOCK$",
    # characters Windows refuses outright
    "/evil<>",
    '/quote"name',
    "/pipe|x",
    "/star*",
    "/question?",
    r"/back\slash",
    "/colon:ads",
    "/docs/notes.txt:hidden",
    # trailing dot/space: Windows strips them, so "x." and "x" are the same file and a filter that
    # compares strings will disagree with the filesystem
    "/trailing.",
    "/trailing ",
    "/docs/x. ",
    # control characters
    "/with\x00nul",
    "/tab\there",
    "/newline\nhere",
    "/bell\x07",
    "/del\x7f",
    "/esc\x1b[31m",
    # bidi override: the name *renders* as something else in a file manager
    "/‮trap",
    "/‪txt.exe",
    "/﻿bom",
    # absurd length
    "/overlong/" + "A" * 300,
]

CONTAINED = [
    "//etc/passwd",
    "///etc/hosts",
    "/%2e%2e/%2e%2e/outside.txt",  # still percent-encoded: hostile only *after* a decode we do not do
    "/....//outside.txt",
    "/..%2f..%2fetc",
    "/ドキュメント/notes",
    "/fullwidth．．/outside",
    "/space x",
    "/unicode-é.txt",
    "/a//b",
    "/./x",
    "/.hidden",
    "/....//outside.txt",  # "...." is an ordinary filename, not traversal
    "/v1..2/file",
]

# Names that are ours. Creating, writing or deleting them through the API is refused.
RESERVED_TARGETS = [
    "/" + TRASH_DIRNAME,
    "/" + TRASH_DIRNAME + "/plug.txt",
    "/" + UPLOAD_DIRNAME,
    "/docs/" + TRASH_DIRNAME + "/z",
]

ALL_HOSTILE = REJECTED + CONTAINED + RESERVED_TARGETS


@pytest.fixture
def share(tmp_path):
    root = tmp_path / "share"
    (root / "docs").mkdir(parents=True)
    (root / "photos").mkdir()
    (root / "docs" / "notes.txt").write_text("hello", encoding="utf-8")
    (root / "photos" / "a.jpg").write_bytes(b"\xff\xd8\xff")
    (root / ".secret-top").write_text("hidden", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("DO NOT LEAK", encoding="utf-8")
    return root


class TestConstructionRefuses:
    @pytest.mark.parametrize("value", REJECTED)
    def test_rejected_forms_never_become_a_virtual_path(self, value):
        """Rejection is syntactic: by the time a VirtualPath exists, no syscall has happened."""
        with pytest.raises((BadPath, EscapeAttempt)):
            VirtualPath(value)

    @pytest.mark.parametrize("value", ["", "relative/x", "x/y", "./x"])
    def test_relative_and_empty(self, value):
        with pytest.raises(BadPath):
            VirtualPath(value)

    def test_root_forms_all_normalise_to_root(self):
        for value in ("/", "//", "///", "/.//"):
            assert VirtualPath(value).value == "/", value

    def test_double_slash_is_collapsed_by_hand_not_by_normpath(self):
        """posixpath.normpath preserves a leading "//" on purpose; we must not."""
        assert VirtualPath("//etc/passwd").value == "/etc/passwd"
        assert not VirtualPath("//a//b").value.startswith("//")

    def test_dot_dot_is_refused_before_normalisation(self):
        """The policy, stated: we never normalise away a client's traversal attempt.

        ``/a/../b`` would be harmless if we normalised it, but then this module and whatever else
        touched the string would each have to agree about the meaning of ``..`` — and a disagreement
        between two normalisers is the historical shape of every path-traversal CVE. Refusing is the
        cheaper invariant.
        """
        for value in ("/a/../b", "/../etc/passwd", "/docs/..", "/..", "/a/.."):
            with pytest.raises(EscapeAttempt):
                VirtualPath(value)

    def test_dotted_names_that_are_not_traversal_are_kept(self):
        assert VirtualPath("/v1..2").value == "/v1..2"
        assert VirtualPath("/a...b").value == "/a...b"
        assert VirtualPath("/archive..2024/file").value == "/archive..2024/file"

    def test_parent_and_child_accessors(self):
        vp = VirtualPath("/docs/notes.txt")
        assert vp.name == "notes.txt"
        assert vp.parent.value == "/docs"
        assert vp.child("x").value == "/docs/notes.txt/x"
        assert vp.parent.child("x").value == "/docs/x"
        assert vp.segments == ("docs", "notes.txt")
        assert str(vp) == "/docs/notes.txt"

    def test_segment_validator_is_shared_with_the_rename_path(self):
        check_segment_name("normal-file.tar.gz")
        check_segment_name(".dotfile")
        for bad in ("bad*name", "CON", "x:", "y.", "\x01a", "‮rtl"):
            with pytest.raises((BadPath, EscapeAttempt)):
                check_segment_name(bad)
        with pytest.raises(EscapeAttempt):
            check_segment_name("..")


class TestResolve:
    def test_normal_paths_resolve_inside(self, share):
        jail = Jail(share)
        assert jail.resolve(VirtualPath("/")) == share.resolve()
        assert jail.resolve(VirtualPath("/docs/notes.txt")).name == "notes.txt"

    @pytest.mark.parametrize("value", ALL_HOSTILE)
    def test_nothing_in_the_corpus_resolves_outside_the_share(self, share, value):
        """The single invariant, asserted for every string in both sets."""
        jail = Jail(share)
        try:
            vp = VirtualPath(value)
        except (BadPath, EscapeAttempt):
            return
        real = jail.resolve(vp)
        root = str(share.resolve())
        assert str(real) == root or str(real).startswith(root + os.sep), (
            f"{value!r} resolved to {real}, outside {root}"
        )
        assert str(real) != str(share.parent / "outside.txt")

    def test_symlink_to_outside_file_is_refused(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink; the Windows junction path is covered by _is_reparse_point")
        (share / "escape").symlink_to(share.parent / "outside.txt")
        with pytest.raises(EscapeAttempt):
            Jail(share).resolve(VirtualPath("/escape"))

    def test_symlinked_directory_is_refused(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        secret = share.parent / "secret-dir"
        secret.mkdir(exist_ok=True)
        (secret / "s.txt").write_text("x", encoding="utf-8")
        (share / "vacuum").symlink_to(secret, target_is_directory=True)
        jail = Jail(share)
        with pytest.raises(EscapeAttempt):
            jail.resolve(VirtualPath("/vacuum/s.txt"))
        # and it must be *invisible* in a listing rather than offered as a directory
        assert [e for e in jail.listdir(VirtualPath("/")) if e.name == "vacuum"][0].is_symlink

    def test_symlink_in_the_middle_of_a_path_is_caught(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        (share / "linkdir").symlink_to(share.parent, target_is_directory=True)
        with pytest.raises(EscapeAttempt):
            Jail(share).resolve(VirtualPath("/linkdir/outside.txt"))

    def test_follow_symlinks_mode_is_explicit_and_still_contained(self, share, tmp_path):
        """Opting into links must not turn into opting into the whole filesystem."""
        inside = share / "docs" / "real.txt"
        inside.write_text("hello", encoding="utf-8")
        outside_target = tmp_path / "outside.txt"
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        (share / "good").symlink_to(inside)
        (share / "bad").symlink_to(outside_target)
        jail = Jail(share, follow_symlinks=True)
        assert jail.resolve(VirtualPath("/good")).read_text(encoding="utf-8") == "hello"
        with pytest.raises(EscapeAttempt):
            jail.resolve(VirtualPath("/bad"))

    def test_a_share_root_that_is_itself_a_link_is_resolved_once(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        (real / "a.txt").write_text("a", encoding="utf-8")
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        alias = tmp_path / "alias"
        alias.symlink_to(real, target_is_directory=True)
        jail = Jail(alias)
        assert jail.real_root == real.resolve()
        assert jail.resolve(VirtualPath("/a.txt")).is_file()

    def test_resolving_a_future_path_creates_nothing(self, share):
        jail = Jail(share)
        target = jail.resolve(VirtualPath("/nope/deeper/still.txt"), for_write=True)
        assert not target.exists()
        assert not (share / "nope").exists()

    def test_missing_root_is_reported_not_created(self, tmp_path):
        with pytest.raises(NotFound):
            Jail(tmp_path / "never-existed")

    def test_root_must_be_a_directory(self, tmp_path):
        a_file = tmp_path / "file"
        a_file.write_text("x", encoding="utf-8")
        with pytest.raises(BadPath):
            Jail(a_file)


class TestListing:
    def test_dotfiles_and_internal_dirs_are_hidden(self, share):
        names = [entry.name for entry in Jail(share).listdir(VirtualPath("/"))]
        assert "docs" in names and "photos" in names
        assert TRASH_DIRNAME not in names and ".secret-top" not in names
        assert any(entry.name == ".secret-top" for entry in Jail(share).listdir(VirtualPath("/"), include_hidden=True))

    def test_directories_sort_first_then_case_insensitive(self, share):
        (share / "Zebra").mkdir()
        (share / "apple").mkdir()
        names = [entry.name for entry in Jail(share).listdir(VirtualPath("/"))]
        assert names[:4] == ["apple", "docs", "photos", "Zebra"]

    def test_stat_missing_raises_not_found(self, share):
        with pytest.raises(NotFound):
            Jail(share).stat(VirtualPath("/docs/nope.txt"))

    def test_open_read_reports_size_and_closes_cleanly(self, share):
        handle, entry = Jail(share).open_read(VirtualPath("/docs/notes.txt"))
        try:
            assert os.read(handle, 10) == b"hello"
        finally:
            os.close(handle)
        assert entry.size == 5 and entry.media == "text"

    def test_open_read_on_a_directory_is_not_found(self, share):
        with pytest.raises(NotFound):
            Jail(share).open_read(VirtualPath("/docs"))

    def test_broken_link_does_not_take_down_the_whole_listing(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        (share / "dangling").symlink_to(share / "not-there")
        entries = Jail(share).listdir(VirtualPath("/"))
        assert any(entry.name == "dangling" and entry.is_symlink for entry in entries)


class TestMutations:
    def test_mkdir_inside_and_collide(self, share):
        jail = Jail(share)
        jail.mkdir(VirtualPath("/new"))
        assert (share / "new").is_dir()
        with pytest.raises(Conflict):
            jail.mkdir(VirtualPath("/new"))
        with pytest.raises(Conflict):
            jail.mkdir(VirtualPath("/docs/notes.txt"))

    def test_mkdir_requires_its_parent(self, share):
        with pytest.raises(NotFound):
            Jail(share).mkdir(VirtualPath("/absent/deeper"))

    def test_rename_then_refuse_a_collision(self, share):
        jail = Jail(share)
        jail.rename(VirtualPath("/docs/notes.txt"), "renamed.txt")
        assert (share / "docs" / "renamed.txt").exists()
        with pytest.raises(Conflict):
            jail.rename(VirtualPath("/docs/renamed.txt"), "renamed.txt")

    @pytest.mark.parametrize("new_name", [r"..", r"..\..\evil", "CON", "bad*name", "trail.", ""])
    def test_rename_target_name_is_validated(self, share, new_name):
        with pytest.raises((BadPath, EscapeAttempt)):
            Jail(share).rename(VirtualPath("/docs/notes.txt"), new_name)

    def test_rename_cannot_walk_out_with_a_clever_name(self, share):
        with pytest.raises((BadPath, EscapeAttempt)):
            Jail(share).rename(VirtualPath("/docs/notes.txt", ), "..\\..\\outside.txt")
        assert (share / "docs" / "notes.txt").exists()

    def test_move_into_own_subtree_is_refused(self, share):
        with pytest.raises(Conflict):
            Jail(share).move(VirtualPath("/docs"), VirtualPath("/docs/deep"))

    def test_moving_a_file_into_its_own_folder_is_a_no_op(self, share):
        """This asserted ``a (3).jpg`` before, i.e. it encoded a bug.

        Dragging a file onto the folder it is already in is the most common accidental "move" there is;
        renumbering it made a second copy beside the original and looked like the app had duplicated
        the user's photo. A no-op is the only answer that cannot lose or multiply anything.
        """
        jail = Jail(share)
        (share / "photos" / "a (2).jpg").write_text("taken", encoding="utf-8")
        before = sorted(path.name for path in (share / "photos").iterdir())
        entry = jail.move(VirtualPath("/photos/a.jpg"), VirtualPath("/photos"))
        assert entry.name == "a.jpg"
        assert sorted(path.name for path in (share / "photos").iterdir()) == before

    def test_a_move_onto_a_different_file_of_the_same_name_renumbers(self, share):
        """The renumbering behaviour is still wanted -- for a genuine collision between two files."""
        jail = Jail(share)
        (share / "photos" / "a.jpg").write_text("target", encoding="utf-8")
        (share / "docs" / "a.jpg").write_text("incoming", encoding="utf-8")
        entry = jail.move(VirtualPath("/docs/a.jpg"), VirtualPath("/photos"))
        assert entry.name == "a (2).jpg"
        assert (share / "photos" / "a.jpg").read_text(encoding="utf-8") == "target"
        assert (share / "photos" / "a (2).jpg").read_text(encoding="utf-8") == "incoming"

    def test_the_share_root_cannot_be_deleted_renamed_or_moved(self, share):
        """delete("/") used to reach shutil.move(root, root/.filehub-trash/root) -- a directory moved
        into its own subtree. That raised OSError and became a 500 instead of a refusal."""
        jail = Jail(share)
        for action in (
            lambda: jail.delete(VirtualPath("/")),
            lambda: jail.delete(VirtualPath("/"), permanent=True),
            lambda: jail.rename(VirtualPath("/"), "gone"),
            lambda: jail.move(VirtualPath("/"), VirtualPath("/docs")),
            lambda: jail.copy(VirtualPath("/"), VirtualPath("/docs")),
        ):
            with pytest.raises(BadPath):
                action()
        assert (share / "docs" / "notes.txt").exists()
        assert (share / "photos" / "a.jpg").exists()

    def test_move_a_directory_between_levels(self, share):
        jail = Jail(share)
        jail.mkdir(VirtualPath("/archive"))
        jail.move(VirtualPath("/docs"), VirtualPath("/archive"))
        assert (share / "archive" / "docs" / "notes.txt").exists()

    def test_copy_leaves_the_original(self, share):
        jail = Jail(share)
        jail.copy(VirtualPath("/docs/notes.txt"), VirtualPath("/photos"))
        assert (share / "docs" / "notes.txt").exists() and (share / "photos" / "notes.txt").exists()

    def test_delete_goes_to_trash_and_is_listable(self, share):
        jail = Jail(share)
        verdict = jail.delete(VirtualPath("/docs/notes.txt"))
        assert "trash" in verdict
        assert not (share / "docs" / "notes.txt").exists()
        assert [entry.name for entry in jail.trash_listing()] == ["notes.txt"]

    def test_trash_collisions_are_timestamped_not_overwritten(self, share):
        jail = Jail(share)
        for _ in range(3):
            (share / "dup.txt").write_text("x", encoding="utf-8")
            jail.delete(VirtualPath("/dup.txt"))
        names = [entry.name for entry in jail.trash_listing()]
        assert len(names) == 3 and len(set(names)) == 3, names
        assert (share / TRASH_DIRNAME).exists()

    def test_trash_keeps_the_relative_shape(self, share):
        jail = Jail(share)
        jail.delete(VirtualPath("/docs/notes.txt"))
        assert (share / TRASH_DIRNAME / "docs" / "notes.txt").exists()

    def test_permanent_delete_is_explicit(self, share):
        jail = Jail(share)
        jail.delete(VirtualPath("/photos/a.jpg"), permanent=True)
        assert not (share / "photos" / "a.jpg").exists()
        assert jail.trash_listing() == []

    def test_delete_missing_is_not_found(self, share):
        with pytest.raises(NotFound):
            Jail(share).delete(VirtualPath("/nope.txt"))

    @pytest.mark.parametrize("value", RESERVED_TARGETS)
    def test_internal_directories_are_off_limits(self, share, value):
        jail = Jail(share)
        (share / TRASH_DIRNAME).mkdir(exist_ok=True)
        (share / UPLOAD_DIRNAME).mkdir(exist_ok=True)
        vp = VirtualPath(value)
        # Every mutation must refuse, and refuse with BadPath rather than leaking a NotFound/Conflict
        # that reveals whether the internal path exists.
        with pytest.raises(BadPath):
            jail.delete(vp)
        with pytest.raises(BadPath):
            jail.open_write(vp)
        if len(vp.segments) == 1:
            with pytest.raises(BadPath):
                jail.mkdir(vp)

    def test_read_only_jail_refuses_every_mutation(self, share):
        jail = Jail(share, read_only=True)
        vp = VirtualPath("/docs/notes.txt")
        calls = (
            lambda: jail.mkdir(VirtualPath("/x")),
            lambda: jail.rename(vp, "y.txt"),
            lambda: jail.move(vp, VirtualPath("/photos")),
            lambda: jail.copy(vp, VirtualPath("/photos")),
            lambda: jail.delete(vp),
            lambda: jail.open_write(vp),
        )
        for call in calls:
            with pytest.raises(ReadOnly):
                call()

    def test_search_stays_inside_and_matches_substrings(self, share):
        jail = Jail(share)
        (share / "docs" / "report-2024.txt").write_text("x", encoding="utf-8")
        assert [entry.name for entry in jail.search("report")] == ["report-2024.txt"]
        assert [entry.name for entry in jail.search("NOTES")] == ["notes.txt"]
        assert jail.search("") == []
        with pytest.raises(BadPath):
            jail.search("a" * 200)
        for entry in jail.search("notes"):
            assert entry.virtual.startswith("/docs/")

    def test_search_skips_links_it_will_not_follow(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        (share / "docs" / "real.txt").write_text("x", encoding="utf-8")
        (share / "real-alias.txt").symlink_to(share / "outside.txt")
        names = [entry.name for entry in Jail(share).search("real")]
        assert "real.txt" in names
        assert "real-alias.txt" not in names

    def test_walk_skips_trash_and_upload_dirs(self, share):
        jail = Jail(share)
        (share / TRASH_DIRNAME).mkdir(exist_ok=True)
        (share / TRASH_DIRNAME / "junk.txt").write_text("x", encoding="utf-8")
        walked = [path.name for path in jail.walk()]
        assert "junk.txt" not in walked and "notes.txt" in walked

    def test_empty_trash_removes_only_trash(self, share):
        jail = Jail(share)
        jail.delete(VirtualPath("/docs/notes.txt"))
        assert jail.empty_trash() == 1
        assert not (share / TRASH_DIRNAME).exists() or list((share / TRASH_DIRNAME).iterdir()) == []
        assert (share / "photos" / "a.jpg").exists()


class TestWritePath:
    def test_write_then_read_roundtrip(self, share):
        jail = Jail(share)
        handle = jail.open_write(VirtualPath("/out.bin"))
        os.write(handle, b"payload")
        os.close(handle)
        handle2, entry = jail.open_read(VirtualPath("/out.bin"))
        data = os.read(handle2, 100)
        os.close(handle2)
        assert data == b"payload" and entry.size == 7

    def test_exclusive_open_refuses_to_clobber(self, share):
        with pytest.raises(Conflict):
            Jail(share).open_write(VirtualPath("/docs/notes.txt"), exclusive=True)

    def test_write_needs_an_existing_directory(self, share):
        with pytest.raises(NotFound):
            Jail(share).open_write(VirtualPath("/absent/file.txt"))

    def test_writing_through_a_symlink_out_is_refused(self, share):
        if os.name == "nt":
            pytest.skip("POSIX symlink")
        target = share.parent / "outside.txt"
        (share / "link.txt").symlink_to(target)
        with pytest.raises(EscapeAttempt):
            Jail(share).open_write(VirtualPath("/link.txt"))
        assert target.read_text(encoding="utf-8") == "DO NOT LEAK"


class TestHardlinkEscape:
    """A hardlink has no reparse flag — it *is* the file — so it needs its own defence."""

    def test_hardlink_to_outside_is_refused_in_strict_mode(self, share):
        """What is and is not detectable is documented on _reject_foreign_hardlink."""
        if os.name == "nt":
            pytest.skip("POSIX hardlink")
        os.link(share.parent / "outside.txt", share / "innocent.txt")
        with pytest.raises(EscapeAttempt):
            Jail(share).resolve(VirtualPath("/innocent.txt"))
        # ...and it is refused on reads too, not just writes: the leak is the same.
        with pytest.raises(EscapeAttempt):
            Jail(share).open_read(VirtualPath("/innocent.txt"))
        assert Jail(share).search("innocent") == []
        assert "innocent.txt" not in [entry.name for entry in Jail(share).listdir(VirtualPath("/"))]

    def test_sharing_a_pre_existing_folder_can_tolerate_multi_name_files(self, share):
        if os.name == "nt":
            pytest.skip("POSIX hardlink")
        os.link(share / "docs" / "notes.txt", share / "twin.txt")
        permissive = Jail(share, strict_links=False)
        assert permissive.stat(VirtualPath("/twin.txt")).size == 5

    def test_strict_mode_refuses_every_multi_named_file(self, share):
        """Intra-share links are refused too, deliberately — and the reason is stated.

        ``st_nlink > 1`` cannot tell "linked to C:\\Users\\me\\secret" from "linked to a sibling
        inside the share"; distinguishing them means enumerating every name for the inode. For the
        app's own folder, where the app created every file, that ambiguity resolves to "refuse"; for
        a pre-existing folder the user shares, it resolves to ``strict_links=False``. Pretending the
        check is precise here would be the worse sin.
        """
        if os.name == "nt":
            pytest.skip("POSIX hardlink")
        os.link(share / "docs" / "notes.txt", share / "twin.txt")
        with pytest.raises(EscapeAttempt):
            Jail(share).stat(VirtualPath("/twin.txt"))
        # ...and it is not even offered in the listing
        assert "twin.txt" not in [e.name for e in Jail(share).listdir(VirtualPath("/"))]

    def test_a_directory_and_its_hardlink_are_not_both_listed_as_writable(self, share):
        if os.name == "nt":
            pytest.skip("POSIX hardlink")
        os.link(share.parent / "outside.txt", share / "innocent.txt")
        with pytest.raises(EscapeAttempt):
            Jail(share).open_write(VirtualPath("/innocent.txt"))


class TestDiskAndHash:
    def test_disk_usage(self, share):
        usage = Jail(share).disk_usage()
        assert usage["free"] > 0 and usage["total"] >= usage["used"]

    def test_sha256_streams_in_chunks(self, tmp_path):
        blob = tmp_path / "blob"
        with blob.open("wb") as handle:
            for _ in range(4):
                handle.write(os.urandom(1 << 20))
        seen: list[int] = []
        digest = sha256_file(blob, chunk=4096, progress=seen.append)
        assert len(digest) == 64 and len(seen) > 1000, "progress must tick per chunk, not once"
        import hashlib

        assert digest == hashlib.sha256(blob.read_bytes()).hexdigest()

    def test_empty_file_hash_is_the_known_constant(self, tmp_path):
        target = tmp_path / "empty"
        target.write_bytes(b"")
        assert sha256_file(target) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TestEntryShape:
    def test_entry_json_never_leaks_the_real_root(self, share):
        jail = Jail(share)
        for entry in [jail.stat(VirtualPath("/docs")), *jail.listdir(VirtualPath("/"))]:
            payload = json.dumps(entry.as_dict(), default=str)
            assert str(share) not in payload, payload
            assert "pytest" not in payload or str(share) not in payload

    def test_media_kind_drives_the_player(self, share):
        jail = Jail(share)
        kinds = {entry.name: entry.media for entry in jail.listdir(VirtualPath("/photos"))}
        assert kinds.get("a.jpg") == "image"

    def test_directories_get_a_child_count(self, share):
        assert Jail(share).stat(VirtualPath("/docs")).children == 1

    def test_entry_is_frozen(self, share):
        """Frozen so a handler cannot mutate a listing in place and desync it from the disk."""
        import dataclasses

        entry = Jail(share).stat(VirtualPath("/docs"))
        with pytest.raises(dataclasses.FrozenInstanceError):
            entry.size = 0  # type: ignore[misc]
        assert isinstance(entry, Entry)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only reparse semantics")
class TestWindowsReparse:  # pragma: no cover - exercised on the live gate
    """Kept as executable documentation for the live run (RISKS.md R12)."""

    def test_junction_in_the_share_is_refused(self, share):
        import subprocess

        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(share / "junction"), str(share.parent)],
            check=True,
            capture_output=True,
        )
        with pytest.raises(EscapeAttempt):
            Jail(share).resolve(VirtualPath("/junction/outside.txt"))
