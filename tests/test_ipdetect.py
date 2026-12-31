"""Runtime serving-address detection — the "do not hardcode it" requirement.

These run against *recorded* ``ipconfig /all`` dumps (tier R) plus injected adapter tables,
which is the whole point: the scoring logic that will run on the user's laptop is exercised here,
including the cases where the obvious pick is wrong.
"""

from __future__ import annotations

import pytest

from filehubnas.hotspot import adapterinfo as ai
from filehubnas.hotspot import ipdetect as ipd
from filehubnas.hotspot.adapterinfo import AF_INET, AdapterInfo, InterfaceAddress
from filehubnas.hotspot.contracts import Dhcp


def make(name, *, index=1, ipv4=None, prefix=24, gateway=None, dns=(), dhcp=False,
         oper_up=True, description="", mac="") -> AdapterInfo:
    addresses = (
        [InterfaceAddress(AF_INET, ipv4, prefix, ipv4.startswith("169.254."))] if ipv4 else []
    )
    return AdapterInfo(
        index=index,
        name=f"\\Device\\NPF_{index}",
        friendly_name=name,
        description=description or name,
        mac=mac,
        oper_up=oper_up,
        dhcp_enabled=dhcp,
        gateway=gateway,
        dns=tuple(dns),
        addresses=addresses,
        source="test",
    )


class TestRecordedDumps:
    def test_tethering_dump_picks_the_hotspot_not_the_station(self, recorded_ipconfig):
        adapters = recorded_ipconfig("ipconfig_tethering_offline.txt")
        assert adapters, "parser found no adapters"
        names = sorted(a.friendly_name for a in adapters)
        assert "Local Area Connection* 12" in names
        assert "Wi-Fi" in names and "Ethernet" in names
        assert "Mobile Hotspot" in names  # the "Wireless LAN adapter" class prefix is stripped

        best, ranked = ipd.detect(
            ipd.Hints(since=0.0, preferred_prefixes=ipd.TETHERING_HINT_PREFIXES),
            adapters=adapters,
            verify=False,
        )
        assert names  # sanity: adapters parsed
        assert best is not None, [d.as_dict() for d in ranked]
        assert best.ipv4 == "192.168.137.1", best.as_dict()
        assert best.adapter.friendly_name == "Local Area Connection* 12"
        assert best.score > 0
        # the Wi-Fi station (10.140.3.27) and Ethernet (192.168.1.50) must rank below it
        assert all(d.ipv4 not in ("10.140.3.27", "192.168.1.50") or d.score < best.score for d in ranked)

    def test_wfd_link_local_dump_finds_the_self_configured_address(self, recorded_ipconfig):
        adapters = recorded_ipconfig("ipconfig_wfd_linklocal.txt")
        best, ranked = ipd.detect(
            ipd.Hints(
                since=0.0,
                configured_ip="169.254.137.1",
                name_patterns=("wi-fi direct", "local area connection"),
                require_up=True,
            ),
            adapters=adapters,
            verify=False,
        )
        assert best is not None, [d.as_dict() for d in ranked]
        assert best.ipv4 == "169.254.137.1"
        assert best.adapter.friendly_name == "Local Area Connection* 4"
        assert "configured-by-us" in best.via

    def test_hyper_v_default_switch_is_not_mistaken_for_the_hotspot(self, recorded_ipconfig):
        adapters = recorded_ipconfig("ipconfig_wfd_linklocal.txt")
        ranked = ipd.rank(adapters, ipd.Hints(since=0.0), upstream_index=None)
        assert [d.ipv4 for d in ranked][0] != "172.25.160.1"

    def test_ipconfig_parser_reads_prefix_mac_and_dhcp(self, recorded_ipconfig):
        adapters = recorded_ipconfig("ipconfig_tethering_offline.txt")
        station = next(a for a in adapters if a.friendly_name == "Wi-Fi")
        assert station.ipv4 == "10.140.3.27"
        assert station.ipv4_prefix == 23  # 255.255.254.0
        assert station.mac == "3C:7C:3F:33:44:55"
        assert station.dhcp_enabled is True
        assert station.gateway == "10.140.2.1"


class TestScoring:
    def test_interface_with_a_default_route_is_penalised(self):
        ap = make("Local Area Connection* 9", index=9, ipv4="192.168.137.1", dhcp=True)
        station = make("Wi-Fi", index=4, ipv4="192.168.137.55", gateway="192.168.137.1")
        assert ap.score_as_hotspot() > station.score_as_hotspot()
        ranked = ipd.rank([station, ap], ipd.Hints(since=0.0), upstream_index=4)
        assert ranked[0].adapter.index == 9

    def test_default_route_interface_is_excluded_even_when_it_has_a_private_ip(self):
        station = make("Wi-Fi", index=4, ipv4="192.168.1.50", gateway="192.168.1.1", dns=("1.1.1.1",))
        ranked = ipd.rank([station], ipd.Hints(since=0.0), upstream_index=4)
        assert ranked == [] or ranked[0].score < 0

    def test_down_interface_never_wins(self):
        down = make("Local Area Connection* 3", index=3, ipv4="192.168.137.1", oper_up=False)
        assert ipd.rank([down], ipd.Hints(since=0.0, require_up=True)) == []

    def test_public_addresses_are_never_candidates(self):
        weird = make("Local Area Connection* 7", index=7, ipv4="8.8.4.4")
        assert ipd.rank([weird], ipd.Hints(since=0.0)) == []

    def test_backend_mac_match_beats_a_name_guess(self):
        guessed = make("Local Area Connection* 5", index=5, ipv4="192.168.137.1")
        real = make("Ethernet 3", index=6, ipv4="192.168.42.1", mac="02:00:00:AA:BB:CC")
        ranked = ipd.rank(
            [guessed, real], ipd.Hints(since=0.0, adapter_mac="02-00-00-AA-BB-CC"), None
        )
        assert ranked[0].adapter.index == 6
        assert "mac-match-from-backend" in ranked[0].via

    def test_exclude_indices_is_honoured(self):
        a = make("Local Area Connection* 2", index=2, ipv4="192.168.137.1")
        b = make("Local Area Connection* 3", index=3, ipv4="192.168.137.2")
        ranked = ipd.rank([a, b], ipd.Hints(since=0.0, exclude_indices=(2,)), None)
        assert [d.ipv4 for d in ranked] == ["192.168.137.2"]

    def test_tie_break_is_deterministic(self):
        adapters = [
            make("Local Area Connection* 9", index=9, ipv4="192.168.137.9"),
            make("Local Area Connection* 2", index=2, ipv4="192.168.137.2"),
        ]
        first = [d.ipv4 for d in ipd.rank(adapters, ipd.Hints(), None)]
        second = [d.ipv4 for d in ipd.rank(list(reversed(adapters)), ipd.Hints(), None)]
        assert first == second


class TestVerification:
    def test_bindable_roundtrip(self):
        assert ipd.verify_bindable("127.0.0.1") is None
        assert ipd.verify_bindable("240.0.0.1") is not None  # not ours to bind

    def test_detect_with_retry_gives_up_instead_of_hanging(self, monkeypatch):
        monkeypatch.setattr(ipd, "detect", lambda *a, **k: (None, []))
        assert ipd.detect_with_retry(ipd.Hints(), timeout=0.4, interval=0.1) is None

    def test_provider_injection_drives_the_whole_pipeline(self):
        ai.set_provider(
            lambda: [make("Microsoft Wi-Fi Direct Virtual Adapter", index=11, ipv4="169.254.9.9", prefix=16)]
        )
        best, _ = ipd.detect(ipd.Hints(since=0.0), verify=False)
        assert best.ipv4 == "169.254.9.9"
        ai.set_provider(None)


class TestClientInstructions:
    def test_static_range_matches_the_detected_subnet(self):
        detection = ipd.Detection("192.168.137.1", 24, make("x"), 10, "test")
        steps = ipd.client_static_instructions(detection)
        assert len(steps) == 2
        joined = " ".join(steps)
        assert "Android" in joined and "iPhone" in joined
        assert "192.168.137.1" in joined  # router/gateway is the detected host
        assert "255.255.255.0" in joined
        # the suggested client address must be inside the subnet and not collide with us
        client_ip = steps[0].split("Static. IP ")[1].split(",")[0].strip()
        assert client_ip.startswith("192.168.137.") and client_ip != "192.168.137.1"

    def test_link_local_subnet_uses_the_wide_mask(self):
        detection = ipd.Detection("169.254.137.1", 16, make("x"), 10, "test")
        joined = " ".join(ipd.client_static_instructions(detection))
        assert "255.255.0.0" in joined

    def test_dhcp_provided_needs_no_instructions(self):
        assert Dhcp.PROVIDED.needs_client_instructions is False
        assert Dhcp.AUTO_LINK_LOCAL.needs_client_instructions is False


class TestWatcher:
    def test_change_callback_fires_once_per_address(self, monkeypatch):
        seen = []
        current = [ipd.Detection("192.168.137.1", 24, make("a"), 5, "x")]
        monkeypatch.setattr(
            ipd, "detect", lambda hints, port=None, verify=True: (current[0], [current[0]])
        )
        watcher = ipd.Watcher(ipd.Hints(), interval=0.01, on_change=lambda new, old: seen.append((new.ipv4, getattr(old, "ipv4", None))))
        watcher.poll_once()
        watcher.poll_once()  # same address -> no second event
        assert seen == [("192.168.137.1", None)]
        current[0] = ipd.Detection("169.254.5.5", 16, make("b"), 5, "x")
        watcher.poll_once()
        assert seen[-1] == ("169.254.5.5", "192.168.137.1")

    def test_a_raising_callback_does_not_kill_the_thread(self, monkeypatch):
        def boom(new, old):
            raise RuntimeError("gui exploded")

        monkeypatch.setattr(
            ipd, "detect", lambda hints, port=None, verify=True: (ipd.Detection("192.168.137.1", 24, make("a"), 5, "x"), [])
        )
        watcher = ipd.Watcher(ipd.Hints(), interval=0.01, on_change=boom)
        watcher.start()
        thread = watcher._thread
        import time

        time.sleep(0.1)
        assert thread.is_alive(), "the watcher thread must survive a failing callback"
        watcher.stop()
        assert not thread.is_alive()


class TestAdapterHelpers:
    @pytest.mark.parametrize(
        "mask,prefix",
        [("255.255.255.0", 24), ("255.255.0.0", 16), ("255.255.254.0", 23), ("255.255.255.240", 28)],
    )
    def test_mask_to_prefix(self, mask, prefix):
        assert ai.ip_mask_to_prefix(mask) == prefix

    def test_non_contiguous_mask_rejected(self):
        with pytest.raises(ValueError):
            ai.ip_mask_to_prefix("255.0.255.0")

    def test_arp_table_parsing_filters_multicast(self, runner):
        from fakes.commandrunner import ARPA

        runner.add("arp -a", stdout=ARPA)
        rows = ai.neighbours_for("192.168.137.0/24")
        assert ("192.168.137.50", "A4:5E:60:11:22:33") in rows
        assert ("192.168.137.51", "F0:18:98:44:55:66") in rows
        assert not any(ip == "224.0.0.251" for ip, _ in rows)
