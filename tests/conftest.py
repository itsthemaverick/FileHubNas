"""Test harness.

Two things happen here that matter more than the fixtures:

1. **The fake ``winrt`` package is put on ``sys.path``** when the real projection is absent, so
   the production hotspot code imports the same module names on Linux that it imports on Windows.
   Without this, Phase 1 logic would be untestable here and would rot.
2. **Every test starts from a known environment**: reset scenario state, a clean adapter provider,
   and a scripted command runner. No test may touch ``subprocess`` or ``netsh`` for real.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
Fakes = TESTS_DIR / "fakes"

for candidate in (str(ROOT / "src"), str(TESTS_DIR), str(Fakes)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from filehubnas.hotspot import winrt_imports  # noqa: E402
from filehubnas.net import subprocessutil  # noqa: E402

# Only shadow the real thing: on a Windows CI box with PyWinRT installed we must not hide it.
if not winrt_imports.winrt_available():
    winrt_imports.set_namespace(None)

from fakes import scenario  # noqa: E402
from fakes.commandrunner import Script, default_script  # noqa: E402


@pytest.fixture(autouse=True)
def app_data(tmp_path, monkeypatch):
    """Isolate the database and settings directory.

    Without this, any test that touches :mod:`filehubnas.db` opens a connection against the real
    ``%LOCALAPPDATA%/FileHubNAS/filehub.db`` of whoever runs the suite — which both pollutes the
    developer's machine and makes tests order-dependent through a shared sessions table.
    """
    from filehubnas import db

    monkeypatch.setenv("FILEHUBNAS_DATA_DIR", str(tmp_path / "appdata"))
    db.reset_for_tests()
    yield
    db.reset_for_tests()


@pytest.fixture(autouse=True)
def _clean_environment():
    """Global-state hygiene: these modules keep process-wide singletons on purpose."""
    from filehubnas.hotspot import adapterinfo

    scenario.SCENARIO.reset()
    adapterinfo.set_provider(None)
    subprocessutil.set_runner(None)
    winrt_imports.set_namespace(None)
    yield
    adapterinfo.set_provider(None)
    subprocessutil.set_runner(None)
    winrt_imports.set_namespace(None)


@pytest.fixture
def world():
    return scenario.SCENARIO


@pytest.fixture
def fake_winrt(_clean_environment):
    """Install the fake projection into the import seam and hand back the scenario."""
    from fakes import winrt_builder

    winrt_builder.install()
    return scenario.SCENARIO


@pytest.fixture
def runner():
    script: Script = default_script()
    subprocessutil.set_runner(script)
    return script


@pytest.fixture
def windows_env(fake_winrt, runner, monkeypatch):
    """Fake WinRT + fake adapter table + fake command runner: a whole Windows in one fixture.

    This is the fixture that makes Phase 1 meaningful off Windows. The fake API mutates
    ``world.adapters``, :mod:`filehubnas.hotspot.ipdetect` reads it back through the production
    provider seam, and ``netsh`` calls are recorded rather than executed — so the configure →
    re-detect loop is genuinely exercised, and nothing here can touch the developer's machine.
    """
    from fakes.commandrunner import netsh_sets_static_ip
    from filehubnas.hotspot import adapterinfo as ai
    from filehubnas.hotspot.adapterinfo import AF_INET, AdapterInfo, InterfaceAddress

    monkeypatch.setattr(subprocessutil, "is_elevated", lambda: scenario.SCENARIO.elevated)
    netsh_sets_static_ip(runner, scenario.SCENARIO)

    def provider() -> list[AdapterInfo]:
        out: list[AdapterInfo] = []
        for raw in fake_winrt.snapshot():
            ipv4 = raw.get("ipv4")
            out.append(
                AdapterInfo(
                    index=raw["index"],
                    name=raw.get("name", ""),
                    friendly_name=raw["friendly_name"],
                    description=raw.get("description", ""),
                    mac=raw.get("mac", ""),
                    oper_up=raw.get("oper_up", True),
                    dhcp_enabled=raw.get("dhcp_enabled", False),
                    gateway=raw.get("gateway"),
                    dns=tuple(raw.get("dns") or ()),
                    addresses=(
                        [
                            InterfaceAddress(
                                AF_INET, ipv4, raw.get("prefix", 24), ipv4.startswith("169.254.")
                            )
                        ]
                        if ipv4
                        else []
                    ),
                    if_type=raw.get("if_type", 71),
                    source="fake-windows",
                )
            )
        return out

    ai.set_provider(provider)
    yield fake_winrt
    ai.set_provider(None)


@pytest.fixture
def fixtures_dir() -> Path:
    return TESTS_DIR / "fixtures"


@pytest.fixture
def recorded_ipconfig(fixtures_dir):
    def load(name: str):
        from filehubnas.hotspot.adapterinfo import parse_ipconfig

        return parse_ipconfig((fixtures_dir / name).read_text(encoding="utf-8"))

    return load


@pytest.fixture
def share(tmp_path):
    """A populated share root mirroring a folder that has been used for a week.

    Subfolders, a dot-file, a spaced unicode name, and a sibling file deliberately *outside* the
    jail so that a containment assertion can name what must not be reachable.
    """
    root = tmp_path / "share"
    (root / "docs").mkdir(parents=True)
    (root / "photos" / "2024").mkdir(parents=True)
    (root / "docs" / "a.txt").write_text("alpha contents\n", encoding="utf-8")
    (root / "docs" / "b.bin").write_bytes(bytes(range(256)) * 40)
    (root / "photos" / "holiday.jpg").write_bytes(b"\xff\xd8jpeg\xff\xd9")
    (root / "photos" / "2024" / "one more.png").write_bytes(b"\x89png")
    (root / ".hidden").write_text("secret", encoding="utf-8")
    (root / "vid.mp4").write_bytes(b"0123456789" * 100)
    (root.parent / "outside.txt").write_text("not in the jail", encoding="utf-8")

    return root
