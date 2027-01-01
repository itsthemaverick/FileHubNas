"""PIN hashing, throttling and CSRF in isolation.

These are the pieces the HTTP layer trusts, so they get tested at the unit level too: a bug in
``hash_pin`` is invisible from the outside if every test happens to seed with the same profile.
"""

from __future__ import annotations

import time

import pytest

from filehubnas import db
from filehubnas.security import csrf, ratelimit
from filehubnas.security.pin import (
    CI,
    STRONG,
    TEST,
    hash_pin,
    needs_rehash,
    normalise,
    strength_report,
    verify_pin,
)


class TestPinHashing:
    def test_the_production_profile_actually_runs(self):
        """Regression: ``hashlib.scrypt`` defaults maxmem to 32 MiB and STRONG needs exactly 32 MiB,
        so the default raised on the first-run PIN screen on every real machine. Smaller test
        profiles hid it completely.
        """
        encoded = hash_pin("482913750641", profile=STRONG)
        assert encoded.startswith(f"scrypt${STRONG[0]}${STRONG[1]}${STRONG[2]}$")
        assert verify_pin("482913750641", encoded)

    def test_a_hash_carries_its_own_parameters(self):
        parts = hash_pin("123456", profile=CI).split("$")
        assert parts[0] == "scrypt" and (int(parts[1]), int(parts[2]), int(parts[3])) == CI

    def test_the_same_pin_hashes_differently_each_time(self):
        a, b = hash_pin("123456", profile=CI), hash_pin("123456", profile=CI)
        assert a != b, "no salt means a rainbow table over settings.json"

    def test_a_stored_hash_below_the_floor_is_refused_not_downgraded(self):
        """A settings file that did not come from a release build must not quietly work."""
        weak = hash_pin("123456", profile=TEST)
        assert verify_pin("123456", weak) is False
        assert verify_pin("123456", weak, allow_weak=True) is True

    @pytest.mark.parametrize(
        "garbage",
        ["", "not-a-hash", "scrypt$1$2$3$a$b", "md5$aaaa$bbbb", "scrypt$nan$8$1$a$b",
         "scrypt$16384$8$1$!!$$", "scrypt$0$0$0$c$3g"],
    )
    def test_malformed_storage_means_no_access_and_no_exception(self, garbage):
        assert verify_pin("123456", garbage) is False

    def test_an_empty_pin_is_never_accepted(self):
        assert verify_pin("", hash_pin("123456", profile=CI)) is False
        with pytest.raises(ValueError):
            hash_pin("", profile=CI)
        with pytest.raises(ValueError):
            hash_pin("   --  ", profile=CI)

    def test_separators_and_stray_spaces_are_normalised_away(self):
        """Autofill adds spaces; refusing them spends the attacker's allowance on the owner."""
        encoded = hash_pin("123456789012", profile=CI)
        for variant in ("123456789012", "123 456 789 012", "123-456-789-012", " 123456789012 "):
            assert verify_pin(variant, encoded), variant
        assert normalise("12a3\u00a04") == "1234"

    def test_a_long_pin_and_a_non_ascii_pin_do_not_crash(self):
        encoded = hash_pin("9" * 4096, profile=CI)
        assert verify_pin("9" * 4096, encoded)
        assert not verify_pin("é" * 50, hash_pin("123456", profile=CI))

    def test_needs_rehash_only_asks_for_the_upgrade_when_below_production(self):
        assert needs_rehash(hash_pin("123456", profile=CI)) is True
        assert needs_rehash(hash_pin("123456", profile=STRONG)) is False
        assert needs_rehash("") is True

    def test_strength_report_says_what_a_user_can_act_on(self):
        report = strength_report(hash_pin("123456", profile=CI))
        assert report["algorithm"] == "scrypt" and report["needs_rehash"] is True
        assert not strength_report("")["ok"]


class TestRateLimit:
    def test_the_backoff_sequence_is_the_documented_one(self):
        waits = []
        for _ in range(9):
            waits.append(ratelimit.record_failure("10.0.0.5", "")["retry_after"])
        assert waits[:6] == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0]
        assert waits[-1] >= ratelimit.COOLDOWN_SECONDS * 0.5

    def test_check_blocks_until_the_delay_elapses(self):
        ratelimit.record_failure("10.0.0.6", "")
        allowed, state = ratelimit.check("10.0.0.6", "")
        assert allowed is False and state["retry_after"] > 0
        # an expired window lets the next attempt through
        db.execute("UPDATE login_attempts SET locked_until=?", (time.time() - 1,))
        assert ratelimit.check("10.0.0.6", "")[0] is True

    def test_the_ip_bucket_blocks_even_before_the_identifier_is_considered(self):
        """Separate buckets, but the IP one wins: with two roles and one shared AP, an identifier-only
        limit would let an attacker alternate PINs and never hit a wall."""
        ratelimit.record_failure("10.0.0.7", "readonly:pixel")
        assert ratelimit.check("10.0.0.7", "readwrite:ipad")[0] is False, "same IP, still blocked"
        # a different IP is not blocked by the IP bucket, but the identifier bucket follows the label
        assert ratelimit.check("10.0.0.8", "readwrite:ipad")[0] is True
        assert ratelimit.check("10.0.0.8", "readonly:pixel")[0] is False

    def test_an_identifier_that_looks_like_a_secret_is_stored_hashed(self):
        """The old version returned the identifier verbatim, so a caller that passed the PIN would
        have written every guess into the table the GUI renders."""
        ratelimit.record_failure("10.0.0.13", "482913750641")
        buckets = [row["bucket"] for row in db.query("SELECT bucket FROM login_attempts")]
        assert not any("482913750641" in b for b in buckets), buckets
        # and two different guesses still get two different buckets, so counting stays meaningful
        ratelimit.record_failure("10.0.0.14", "111122223333")
        pin_buckets = {row["bucket"] for row in db.query(
            "SELECT bucket FROM login_attempts WHERE bucket LIKE 'pin:%'")}
        assert len(pin_buckets) >= 2, pin_buckets

    def test_the_pin_is_never_used_as_a_bucket_key(self):
        """The identifier is a role/device label. Storing the guess means the table becomes the
        very thing an attacker is enumerating, and a leak of login_attempts would hand it back."""
        ratelimit.record_failure("10.0.0.9", "123456")
        ratelimit.record_failure("10.0.0.9", "readwrite:phone")
        buckets = sorted(row["bucket"] for row in db.query("SELECT bucket FROM login_attempts"))
        assert any(b.startswith("ip:") for b in buckets)
        assert not any("123456" in b for b in buckets), buckets

    def test_success_clears_the_identifier_but_keeps_the_ip_history(self):
        """Intentional asymmetry: a good login from an IP that has been failing is still worth
        remembering, while the account that just proved it knows its PIN should not be punished."""
        ratelimit.record_failure("10.0.0.10", "readonly:pixel")
        ratelimit.record_success("10.0.0.10", "readonly:pixel")
        pin_bucket = db.query_one(
            "SELECT attempts FROM login_attempts WHERE bucket LIKE 'pin:%'"
        )
        assert pin_bucket["attempts"] == 0
        ip_bucket = db.query_one("SELECT attempts FROM login_attempts WHERE bucket LIKE 'ip:%'")
        assert ip_bucket["attempts"] == 1

    def test_prune_drops_only_expired_windows(self):
        ratelimit.record_failure("10.0.0.11", "")
        assert ratelimit.prune(now=time.time() + ratelimit.WINDOW_SECONDS * 2) >= 1
        assert ratelimit.status("10.0.0.11", "")["attempts"] == 0

    def test_a_clock_jump_backwards_does_not_lock_someone_out_forever(self):
        ratelimit.record_failure("10.0.0.12", "", now=1_800_000_000.0)
        assert ratelimit.check("10.0.0.12", "")[1]["retry_after"] >= 0
        assert "retry_after" in ratelimit.status("10.0.0.12", "", now=1_799_999_990.0)

    def test_human_retry_after_reads_like_a_sentence(self):
        assert ratelimit.human_retry_after(0) == ""
        assert "45 seconds" in ratelimit.human_retry_after(45)
        assert "1 minute" in ratelimit.human_retry_after(90)
        assert "15 minutes" in ratelimit.human_retry_after(900)


class TestCsrf:
    def test_a_issued_token_validates_once_and_dies_with_the_session(self):
        issued = csrf.issue(role="readwrite", client_ip="10.0.0.2", device_name="pixel")
        assert csrf.validate_token(issued["session"], issued["csrf"])
        csrf.revoke(issued["session"])
        assert csrf.validate_token(issued["session"], issued["csrf"]) is False

    def test_a_forged_or_empty_token_never_validates(self):
        issued = csrf.issue(role="readonly")
        assert csrf.validate_token(issued["session"], "x" * 32) is False
        assert csrf.validate_token("", issued["csrf"]) is False
        assert csrf.validate_token("no-such-session", issued["csrf"]) is False

    def test_an_unknown_role_cannot_be_issued(self):
        # A typo here would mint sessions with a role nothing checks for.
        with pytest.raises(ValueError):
            csrf.issue(role="admin")

    def test_revocation_keeps_the_row_for_the_audit_trail(self):
        issued = csrf.issue(role="readonly", device_name="ipad")
        csrf.revoke(issued["session"])
        row = db.query_one("SELECT revoked_at FROM sessions WHERE token=?", (issued["session"],))
        assert row is not None and row["revoked_at"] is not None

    def test_purge_stale_removes_only_old_sessions(self):
        issued = csrf.issue(role="readonly")
        assert csrf.purge_stale(max_age_seconds=3600) == 0
        db.execute("UPDATE sessions SET last_seen=?", (time.time() - 7200,))
        assert csrf.purge_stale(max_age_seconds=3600) >= 1
        assert csrf.validate_token(issued["session"], issued["csrf"]) is False

    @pytest.mark.parametrize(
        "origin",
        ["http://192.168.137.1:8765", "http://localhost:8765", "http://127.0.0.1:8765"],
    )
    def test_own_origins_are_allowed(self, origin):
        assert csrf.origin_allowed(origin, {"192.168.137.1"}, port=8765) is True

    @pytest.mark.parametrize(
        "origin",
        ["http://evil.example", "http://192.168.137.1.evil.example", "http://192.168.137.2:8765",
         "null", "http://192.168.137.1:8766", "http://user@192.168.137.1", "file://x",
         "http://@192.168.137.1", "http://192.168.137.1:abc", "http://192.168.137.1:"],
    )
    def test_every_other_origin_is_refused(self, origin):
        # The third case is the one a naive endswith() check passes; the last three are the port, which
        # used to be ignored entirely.
        assert csrf.origin_allowed(origin, {"192.168.137.1"}, port=8765) is False

    def test_an_absent_origin_is_allowed_and_a_missing_host_is_not(self):
        """Origin is only sent by browsers on CORS-relevant requests, so "" means "curl or the GUI's
        own health probe" — refusing it would break the desktop app talking to itself. The Host header
        is where the strict check lives, and it has no such carve-out."""
        assert csrf.origin_allowed("", {"192.168.137.1"}) is True
        assert csrf.host_allowed("", {"192.168.137.1"}) is False

    def test_a_trusted_suffix_matches_only_at_a_dot_boundary(self):
        """For a reverse proxy or tunnel, where the browser's Host is not the address we bind.

        The boundary is the entire security property: a substring test would let an attacker register
        ``evil-e2b.app`` and walk past the check while it looked enabled.
        """
        allowed = ("8471-abc.e2b.app", "e2b.app", "deep.sub.e2b.app")
        refused = ("evil-e2b.app", "e2b.app.attacker.com", "attacker.com", "1e2b.app", "")
        for host in allowed:
            assert csrf.host_allowed(host, {"192.168.137.1"}, port=443, trusted_suffixes=(".e2b.app",)), host
        for host in refused:
            assert not csrf.host_allowed(
                host, {"192.168.137.1"}, port=443, trusted_suffixes=(".e2b.app",)
            ), host

    def test_a_trusted_suffix_does_not_disable_the_port_check(self):
        assert csrf.host_allowed("8471-abc.e2b.app", set(), port=443, trusted_suffixes=(".e2b.app",))
        assert not csrf.host_allowed("8471-abc.e2b.app:9999", set(), port=443, trusted_suffixes=(".e2b.app",))

    def test_the_default_is_still_exact_membership(self):
        # No suffixes passed == the pre-existing behaviour, unchanged.
        assert not csrf.host_allowed("8471-abc.e2b.app", {"192.168.137.1"}, port=8471)
        assert not csrf.origin_allowed("https://8471-abc.e2b.app", {"192.168.137.1"}, port=443)

    @pytest.mark.parametrize(
        "host", ["192.168.137.1", "192.168.137.1:8765", "localhost", "localhost:8765",
                 "[::1]:8765", "127.0.0.1:8765"],
    )
    def test_plausible_hosts_are_allowed(self, host):
        assert csrf.host_allowed(host, {"192.168.137.1", "::1"}, port=8765) is True

    @pytest.mark.parametrize(
        "host",
        ["attacker.example", "192.168.137.1.evil.example", "evil.192.168.137.1",
         "192.168.137.2", "", "192.168.137.1:9999"],
    )
    def test_a_rebound_host_is_refused(self, host):
        assert csrf.host_allowed(host, {"192.168.137.1"}, port=8765) is False
