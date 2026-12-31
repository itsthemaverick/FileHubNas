"""First-run secret generation and settings persistence (Phase 1 slice)."""

from __future__ import annotations

import json

import pytest

from filehubnas import config as settings_module
from filehubnas.appinfo import DEFAULT_PORT
from filehubnas.hotspot.contracts import Config


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("FILEHUBNAS_DATA_DIR", str(tmp_path))
    settings_module.reset_for_tests(tmp_path / "settings.json")
    return tmp_path


class TestSecrets:
    def test_passphrase_is_long_unambiguous_and_random(self):
        values = {settings_module.generate_passphrase() for _ in range(200)}
        assert len(values) == 200, "passphrase collision — secrets.randbelow is not optional here"
        sample = settings_module.generate_passphrase()
        assert len(sample) == settings_module.PASSPHRASE_LENGTH >= 8
        for forbidden in "IO01":
            assert forbidden not in sample, "ambiguous characters make users mistype the key"
        assert sample.isalnum()

    def test_pins_are_numeric_and_the_right_length(self):
        for _ in range(50):
            pin = settings_module.generate_pin()
            assert len(pin) == settings_module.PIN_LENGTH and pin.isdigit()

    def test_first_run_persists_hashes_and_shows_plaintext_once(self):
        """Phase 2 replaced the placeholder contract with a stronger one.

        Phase 1 stored "" and refused to hash anything, because a premature plain or single-round
        PIN would have been worse than none. Now the PINs *are* persisted -- but only as scrypt
        hashes, and the plaintext is returned exactly once, on the run that generated it.
        """
        created = settings_module.ensure_first_run_secrets()
        assert created["passphrase"] and created["pin_readonly"] and created["pin_readwrite"]
        assert created["pin_readwrite"] != created["pin_readonly"]
        raw = settings_module.load()._path.read_text(encoding="utf-8")
        stored = json.loads(raw)
        assert stored["hotspot.passphrase"] == created["passphrase"]
        for role in ("readonly", "readwrite"):
            stored_hash = stored[f"security.pin_{role}_hash"]
            assert stored_hash.startswith("scrypt$"), stored_hash
            assert int(stored_hash.split("$")[1]) >= 1 << 14, "hash must be at or above the floor"
            assert created[f"pin_{role}"] not in raw, "the plaintext PIN must never reach the file"

    def test_a_second_run_does_not_change_the_users_pin(self):
        """Re-issuing on every call meant a restart locked the owner out of their own share while
        the QR code already handed to a guest kept working."""
        first = settings_module.ensure_first_run_secrets()
        second = settings_module.ensure_first_run_secrets()
        assert "pin_readonly" not in second, "PINs must not be regenerated once hashed"
        assert second["passphrase"] == first["passphrase"]
        from filehubnas.security.pin import verify_pin

        hashes = settings_module.pin_hashes()
        assert verify_pin(first["pin_readonly"], hashes["pin_readonly_hash"])
        assert verify_pin(first["pin_readwrite"], hashes["pin_readwrite_hash"])

    def test_pin_hashes_are_keyed_the_way_the_login_caller_reads_them(self):
        settings_module.ensure_first_run_secrets()
        assert set(settings_module.pin_hashes()) == {
            "pin_readonly_hash",
            "pin_readwrite_hash",
        }

    def test_reset_pins_replaces_the_old_ones(self):
        before = settings_module.ensure_first_run_secrets()
        issued = settings_module.reset_pins()
        from filehubnas.security.pin import verify_pin

        hashes = settings_module.pin_hashes()
        assert verify_pin(issued["pin_readonly"], hashes["pin_readonly_hash"])
        assert not verify_pin(before["pin_readonly"], hashes["pin_readonly_hash"])

    def test_second_run_keeps_the_key_so_qr_codes_stay_valid(self):
        first = settings_module.ensure_first_run_secrets()
        second = settings_module.ensure_first_run_secrets()
        assert second["passphrase"] == first["passphrase"], (
            "regenerating the key would invalidate every QR already handed to a guest"
        )

    def test_default_ssid_is_qr_safe(self):
        ssid = settings_module.default_ssid()
        assert ssid.startswith("FileHubNAS") and len(ssid) <= 32
        Config(ssid=ssid, passphrase="ABCDEFGHJKLMNP")  # must validate


class TestPersistence:
    def test_unknown_keys_do_not_crash_a_load(self, isolated):
        target = isolated / "settings.json"
        target.write_text(json.dumps({"schema": 1, "brand.new.key": 1, "server.port": 9000}))
        settings = settings_module.reset_for_tests(target)
        assert settings["server.port"] == 9000
        assert "brand.new.key" not in settings

    def test_corrupt_file_is_preserved_and_defaults_win(self, isolated):
        target = isolated / "settings.json"
        target.write_text("{not json at all")
        settings = settings_module.reset_for_tests(target)
        assert settings["server.port"] == DEFAULT_PORT, "defaults must win over garbage"
        assert target.with_suffix(".corrupt.json").exists()

    def test_newer_schema_is_refused_not_destroyed(self, isolated):
        target = isolated / "settings.json"
        target.write_text(json.dumps({"schema": 99, "share.root": "D:\\KeepMe"}))
        settings = settings_module.reset_for_tests(target)
        assert settings["share.root"] == ""
        assert target.read_text().count("KeepMe") == 1, "the user's file must still be on disk"

    def test_save_is_atomic_and_readable(self):
        settings = settings_module.load()
        settings["share.root"] = "D:\\SharedWithPhone"
        settings.save()
        assert settings_module.reset_for_tests(settings._path)["share.root"] == "D:\\SharedWithPhone"
        assert not settings._path.with_suffix(".json.tmp").exists()

    def test_as_dict_redacts_secrets_for_the_diagnostics_page(self):
        settings_module.ensure_first_run_secrets()
        payload = settings_module.load().as_dict(redact=True)
        assert payload["hotspot.passphrase"] == "***"
        assert "ABCDEFGH" not in json.dumps(payload)

    def test_hotspot_config_roundtrip(self):
        settings_module.ensure_first_run_secrets()
        config = settings_module.hotspot_config_from_settings()
        assert isinstance(config, Config) and len(config.passphrase) >= 8
