"""The Phase 1 deliverable itself: QR payload/rendering, and the PoC script's exit contracts.

The script is what a user runs on their laptop, so it is covered here too — a broken
``--simulated``/``--doctor`` path means the phase cannot be validated on Windows either.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from filehubnas.hotspot.contracts import BackendId, Dhcp, Lease
from filehubnas.qr import payload as qr

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "phase1_hotspot_poc.py"


@pytest.fixture
def lease():
    return Lease(
        backend=BackendId.TETHERING,
        ssid="FileHubNAS",
        passphrase="ABCDEFGHJKLMNP",
        ipv4="192.168.137.1",
        prefix_len=24,
        dhcp=Dhcp.PROVIDED,
        adapter_name="Local Area Connection* 9",
        detected_via="test",
    )


class TestWifiPayload:
    def test_shape_matches_the_android_ios_spec(self, lease):
        assert qr.wifi_payload(lease) == "WIFI:T:WPA;S:FileHubNAS;P:ABCDEFGHJKLMNP;H:false;;"

    def test_wpa3_maps_to_its_own_token(self, lease):
        import dataclasses

        assert "T:WPA3SAE" in qr.wifi_payload(dataclasses.replace(lease, security="WPA3SAE"))

    def test_delimiters_in_a_password_survive(self, lease):
        import dataclasses

        backslash = "\\"  # one literal backslash
        tricky = dataclasses.replace(lease, ssid='My;N:et"x', passphrase="p,a;s:w")
        text = qr.wifi_payload(tricky)
        assert f"S:My{backslash};N{backslash}:et{backslash}\"x;" in text
        # an unescaped ';' would end the SSID field early and silently produce a broken join
        assert text.count(";;") == 1
        assert f"P:p{backslash},a{backslash};s{backslash}:w" in text

    def test_hidden_flag_follows_the_lease(self, lease):
        import dataclasses

        assert "H:true" in qr.wifi_payload(dataclasses.replace(lease, hidden=True))

    def test_url_uses_the_detected_host(self, lease):
        assert qr.url_payload(lease, 8471) == "http://192.168.137.1:8471/"
        assert qr.url_payload(lease, 8471, scheme="https") == "https://192.168.137.1:8471/"

    def test_as_text_gives_the_fallback_for_a_broken_camera(self, lease):
        values = qr.as_text(lease, 8471)
        assert values["ssid"] == "FileHubNAS"
        assert values["passphrase"] == "ABCDEFGHJKLMNP"
        assert values["host"] == "192.168.137.1"

    def test_a_lease_without_an_address_yields_no_url(self, lease):
        import dataclasses

        assert qr.as_text(dataclasses.replace(lease, ipv4=None), 8471)["url"] == ""


class TestRendering:
    def test_ascii_code_is_square_and_non_empty(self, lease):
        art = qr.render_ascii(qr.wifi_payload(lease))
        lines = [line for line in art.splitlines() if line]
        assert len(lines) > 10
        assert len({len(line) for line in lines}) == 1

    def test_png_is_written_for_both_codes(self, lease, tmp_path):
        paths = qr.render_pair(lease, 8471, directory=tmp_path)
        assert paths["wifi"].exists() and paths["url"].exists()
        assert paths["wifi"].read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    def test_pair_skips_the_url_code_until_an_address_exists(self, lease, tmp_path):
        import dataclasses

        paths = qr.render_pair(
            dataclasses.replace(lease, ipv4=None), 8471, directory=tmp_path
        )
        assert "url" not in paths


def run_script(*args: str, timeout: int = 240) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(ROOT),
        check=False,
    )


class TestProofOfConceptScript:
    """Tier S/R: the script must work where there is no radio, and be honest about it."""

    def test_doctor_reports_and_exits_nonzero_when_nothing_can_start(self):
        result = run_script("--doctor")
        assert result.returncode == 3, result.stdout[-1500:] + result.stderr[-800:]
        assert "Backend verdicts" in result.stdout
        assert "Wi-Fi adapters" in result.stdout

    def test_simulated_scenarios_all_match_their_expectations(self):
        result = run_script("--simulated")
        assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-800:]
        assert "mismatches          : 0" in result.stdout
        for scenario in ("healthy", "radio-off", "no-profile", "incapable", "wfd-only", "wfd-no-admin"):
            assert f"scenario: {scenario}" in result.stdout

    def test_simulated_prints_an_actual_address_and_qr(self):
        out = run_script("--simulated", "--scenario", "healthy").stdout
        assert "192.168.137.1" in out
        assert "WIFI:T:WPA" in out
        assert "http://192.168.137.1:" in out

    def test_backends_mode_drives_the_production_classes(self):
        result = run_script("--backends")
        assert result.returncode == 0, result.stdout[-2500:] + result.stderr[-1500:]
        assert "FAIL" not in result.stdout
        assert result.stdout.count("PASS") == 8

    def test_live_mode_refuses_on_a_machine_with_no_radio(self):
        if sys.platform == "win32":  # pragma: no cover
            pytest.skip("Windows box: live mode is the point of the script there")
        result = run_script("--live")
        assert result.returncode == 4
        assert "not Windows" in result.stdout

    def test_unknown_scenario_is_a_clean_error(self):
        result = run_script("--simulated", "--scenario", "nonsense")
        assert result.returncode == 4
        assert "healthy" in result.stdout

    def test_json_diagnosis_is_machine_readable(self):
        result = run_script("--doctor", "--json")
        blob = result.stdout.split("{", 1)
        assert len(blob) == 2, result.stdout[-500:]
        payload = json.loads("{" + blob[1])
        assert {"backends", "build", "wifi_adapters", "recommended"} <= set(payload)
        assert len(payload["backends"]) == 4


def test_script_is_importable_without_side_effects():
    """No hotspot work may happen at import time — the GUI imports this path in tests."""
    probe = (
        "import importlib.util;"
        f"spec=importlib.util.spec_from_file_location('poc',r'{SCRIPT}');"
        "m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);print('clean')"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0 and "clean" in result.stdout, result.stderr[-500:]
