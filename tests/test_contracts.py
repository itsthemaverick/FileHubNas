"""Contracts: the invariants every backend and the UI depend on."""

from __future__ import annotations

import pytest

from filehubnas.hotspot import contracts as c


class TestSsidAndPassphrase:
    def test_ssid_is_sanitised_to_printable_ascii(self):
        # quotes are stripped: the value later goes into a netsh argv element
        assert c.sanitize_ssid('  File"Hub;NAS  ') == "FileHub;NAS"
        assert c.sanitize_ssid("🔥share🔥") == "share"
        assert c.sanitize_ssid("") == "FileHubNAS"
        assert len(c.sanitize_ssid("A" * 90)) == 32

    def test_short_passphrase_is_rejected_not_truncated(self):
        # A 7-char WPA2 key silently becomes a hotspot that no phone will join.
        with pytest.raises(ValueError, match="at least 8"):
            c.Config(ssid="X", passphrase="short7c")

    def test_non_ascii_passphrase_is_rejected(self):
        with pytest.raises(ValueError, match="plain ASCII"):
            c.Config(ssid="X", passphrase="contraseña-ðŸ”‘-1234567")

    def test_passphrase_over_63_bytes_is_rejected(self):
        with pytest.raises(ValueError, match="63 bytes"):
            c.Config(ssid="X", passphrase="A" * 64)

    def test_channel_and_capacity_bounds(self):
        with pytest.raises(ValueError):
            c.Config(ssid="X", passphrase="abcdefgh", channel=200)
        with pytest.raises(ValueError):
            c.Config(ssid="X", passphrase="abcdefgh", max_connections=0)
        with pytest.raises(ValueError):
            c.Config(ssid="X", passphrase="abcdefgh", static_ipv4="not-an-ip")


class TestLease:
    def lease(self, **overrides):
        payload = {
            "backend": c.BackendId.TETHERING,
            "ssid": "FileHubNAS",
            "passphrase": "ABCDEFGHJKLMNP",
            "ipv4": "192.168.137.1",
            "prefix_len": 24,
            "dhcp": c.Dhcp.PROVIDED,
        }
        payload.update(overrides)
        return c.Lease(**payload)

    def test_url_uses_the_detected_address(self):
        assert self.lease().url(8471) == "http://192.168.137.1:8471/"
        # /16 matters for the link-local WFD design: a phone APIPAs somewhere inside the whole
        # 169.254.0.0/16 range, so our ARP/neighbour scan must cover all of it, not a /24.
        assert str(self.lease(ipv4="169.254.137.1", prefix_len=16).subnet) == "169.254.0.0/16"

    def test_url_without_an_address_is_a_hard_error(self):
        with pytest.raises(RuntimeError):
            self.lease(ipv4=None).url(8471)

    def test_wifi_qr_payload_shape(self):
        payload = self.lease().wifi_qr_payload()
        assert payload.startswith("WIFI:T:WPA2PSK;")
        assert "S:FileHubNAS;" in payload
        assert "P:ABCDEFGHJKLMNP;" in payload
        assert payload.endswith(";;")
        # hidden=false: phones must be able to *see* the network
        assert "H:false" in payload

    def test_wifi_qr_escapes_delimiters(self):
        lease = self.lease(ssid='my;net:name', passphrase='p,a:s;w')
        payload = lease.wifi_qr_payload()
        assert "S:my\\;net\\:name;" in payload
        assert "P:p\\,a\\:s\\;w" in payload

    def test_masked_passphrase_hides_the_middle(self):
        cfg = c.Config(ssid="X", passphrase="ABCDEFGHJKLMNP")
        assert cfg.masked_passphrase.startswith("AB") and cfg.masked_passphrase.endswith("NP")
        assert "*" in cfg.masked_passphrase


class TestHelpers:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("a4-5e-60-11-22-33", "A4:5E:60:11:22:33"),
            ("A45E60112233", "A4:5E:60:11:22:33"),
            (b"\xa4\x5e\x60\x11\x22\x33", "A4:5E:60:11:22:33"),
            ("", ""),
            ("garbage", "GARBAGE"),
        ],
    )
    def test_normalise_mac(self, raw, expected):
        assert c.normalise_mac(raw) == expected

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("192.168.137.1", True),
            ("169.254.1.1", True),
            ("10.0.0.1", True),
            ("8.8.8.8", False),
            ("127.0.0.1", False),
            (None, False),
            ("nonsense", False),
        ],
    )
    def test_is_private_ipv4(self, value, expected):
        assert c.is_private_ipv4(value) is expected

    def test_enum_name_survives_every_projection_shape(self):
        import enum

        class PyWinRtLike:
            name = "RADIO_UNAVAILABLE"
            value = 4

        class Inty(enum.IntEnum):
            RADIO_UNAVAILABLE = 4

        assert c.enum_name(PyWinRtLike(), "x") == "RADIO_UNAVAILABLE"
        assert c.enum_name(Inty.RADIO_UNAVAILABLE, "x") == "RADIO_UNAVAILABLE"
        assert c.enum_name(4, "x") == "4"  # bare int must not silently become ""
        assert c.enum_name(None, "fallback") == "fallback"

    def test_error_text_is_gui_ready(self):
        error = c.HotspotError(
            c.ErrorKind.DEVICE_NOT_CAPABLE,
            "This adapter cannot host an access point.",
            backend=c.BackendId.TETHERING,
            hint="Try a USB Wi-Fi dongle.",
            manual_steps=c.MANUAL_HOTSPOT_STEPS[:2],
        )
        text = error.user_text()
        assert "→ Try a USB Wi-Fi dongle." in text
        assert "1. Open Settings, then Network & internet" in text
        assert error.as_dict()["kind"] == "device-not-capable"

    def test_manual_steps_are_actionable(self):
        # The requirement is explicit: "show a clear error with manual hotspot steps".
        assert len(c.MANUAL_HOTSPOT_STEPS) >= 4
        joined = " ".join(c.MANUAL_HOTSPOT_STEPS).lower()
        for needle in ("mobile hotspot", "network password", "edit"):
            assert needle in joined
        assert c.describe(c.ErrorKind.RADIO_OFF) != ""

    def test_dhcp_semantics(self):
        assert c.Dhcp.STATIC_REQUIRED.needs_client_instructions
        assert not c.Dhcp.PROVIDED.needs_client_instructions
        # link-local is the "no phone-side settings" case that makes Wi-Fi Direct usable
        assert c.Dhcp.AUTO_LINK_LOCAL.is_join_and_go
        assert c.Dhcp.PROVIDED.is_join_and_go
        assert not c.Dhcp.STATIC_REQUIRED.is_join_and_go
