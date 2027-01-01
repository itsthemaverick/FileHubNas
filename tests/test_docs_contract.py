"""The README and the install guide are user-facing code paths, so they are tested like one.

Docs rot silently and the failure lands on a stranger. Concretely, in this repo a README line told
non-Windows users to run ``--headless``, which cannot serve there (no radio → exit 2), and a live-gate
section named a port the app never listens on. Both were written from memory, and nothing in the suite
looked at them. These tests assert the docs against the code that is the source of truth: the argument
parser, the printer, and the files on disk.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from filehubnas import appinfo, cli

ROOT = Path(cli.__file__).resolve().parents[2]
README = ROOT / "README.md"
INSTALL = ROOT / "docs" / "INSTALL.md"

#: Documents a reader follows with a terminal open — every one of them is checked against the code,
#: because a stale command in a gate record is exactly as misleading as a stale command in the README.
USER_DOCS = [README, INSTALL, ROOT / "docs" / "PHASE1_RESULTS.md", ROOT / "docs" / "PHASE2_RESULTS.md"]


def cli_flags() -> set[str]:
    """Every option the console script actually accepts, read off the parser."""
    return {option for action in cli.build_parser()._actions for option in action.option_strings}


def script_flags() -> set[str]:
    """Flags belonging to the helper scripts, so they can be mentioned without a false alarm."""
    found: set[str] = set()
    for script in (ROOT / "scripts").glob("*.py"):
        found.update(re.findall(r'add_argument\(\s*"(--[\w-]+)"', script.read_text(encoding="utf-8")))
    return found


class TestCommandExamplesAreRunnable:
    """``--flag`` written in a doc must be a flag the program has."""

    @pytest.mark.parametrize("doc", USER_DOCS, ids=lambda p: p.name)
    def test_documented_cli_invocations_use_real_flags(self, doc):
        known = cli_flags()
        # A line that runs the console script, not one that merely names it in prose.
        invocations = re.findall(
            r"(?:^|\s)(?:filehubnas|python3? -m filehubnas(?:\.cli)?)(.+)$", doc.read_text(), re.M
        )
        assert invocations, f"{doc.name} should show at least one command"
        for tail in invocations:
            for flag in re.findall(r"--[\w][\w-]*", tail):
                assert flag in known, f"{doc.name} tells the reader to pass {flag}, which does not exist"

    @pytest.mark.parametrize("doc", USER_DOCS, ids=lambda p: p.name)
    def test_every_backticked_flag_exists_somewhere(self, doc):
        """Inline mentions too: ``add --allow-lan`` in a paragraph is an instruction as much as a shell block."""
        allowed = cli_flags() | script_flags() | {
            # Flags that belong to tools the docs also show, not to us.
            "--no-index", "--find-links", "--only-binary", "--platform", "--python-version",
            "--implementation", "--break-system-packages", "--local", "--user", "--upgrade",
            "--strict-markers", "--tb", "--add-data", "--live", "--json", "--verbose", "--quiet",
            "--noconsole", "--no-windowed",
        }
        offenders = sorted({
            flag
            for flag in re.findall(r"`(--[\w][\w-]*)`", doc.read_text())
            if flag not in allowed
        })
        assert not offenders, f"undocumented-or-renamed flags in {doc.name}: {offenders}"


class TestPortsAreTheRealOnes:
    """The old bug: docs pointing a reader's browser at a port no code binds.

    Test-harness ports (the smoke script picks its own) are allowed only when the sentence says so;
    any URL a reader is told to open must use the default port or one they were shown typing.
    """

    @pytest.mark.parametrize("doc", USER_DOCS, ids=lambda p: p.name)
    def test_no_localhost_url_advertises_a_strange_port(self, doc):
        text = doc.read_text()
        for port in re.findall(r"https?://(?:localhost|127\.0\.0\.1|<[^>]+>):(\d+)", text):
            assert int(port) == appinfo.DEFAULT_PORT, (
                f"{doc.name} tells a reader to open port {port}; appinfo.DEFAULT_PORT is "
                f"{appinfo.DEFAULT_PORT}"
            )

    def test_default_port_is_stated_once(self):
        assert f":{appinfo.DEFAULT_PORT}" in INSTALL.read_text()

    def test_docs_do_not_claim_the_firewall_command_works(self):
        """run_firewall is a Phase 4 stub that returns 5; a guide promising rules would be worse than none."""
        assert cli.main(["--install-firewall", "--port", str(appinfo.DEFAULT_PORT)]) == 5
        text = INSTALL.read_text()
        assert "exits 5" in text or "does not yet" in text


class TestScreenshotsTellTheTruth:
    """An illustration that reads like a capture is a false claim about software that exists."""

    def images(self):
        text = README.read_text()
        return re.findall(r'<img src="([^"]+)" alt="([^"]*)"', text)

    def test_every_referenced_image_exists_and_is_a_png(self):
        refs = re.findall(r"!\[[^\]]*\]\(([^)]+)\)|<img src=\"([^\"]+)\"", README.read_text())
        paths = [a or b for a, b in refs]
        assert paths, "README references images; if that changes, delete this test deliberately"
        for rel in paths:
            path = ROOT / rel
            assert path.is_file(), f"broken image link in README: {rel}"
            assert path.suffix == ".png", rel
            assert path.stat().st_size > 5_000, f"{rel} is suspiciously small — a placeholder left behind?"

    def test_the_readme_says_plainly_that_they_are_not_screenshots(self):
        text = README.read_text()
        assert re.search(r"illustration", text, re.I)
        assert re.search(r"(not|never)[^.]{0,60}screenshot", text, re.I), (
            "if these ever become real captures, change the wording and this test together"
        )

    def test_folder_is_named_after_what_it_holds(self):
        """docs/screenshots/ is a slight lie until a capture lands there; the generator's own header owns up."""
        header = (ROOT / "scripts" / "render_ui_mocks.py").read_text().split('"""')[1]
        assert "not" in header.lower() and "screenshot" in header.lower()

    def test_the_alternatives_the_guide_offers_are_the_real_ones(self):
        text = INSTALL.read_text()
        for needle in ("--serve-only", "--allow-lan", "--reset-pins"):
            assert needle in text, f"{needle} is the answer to a question the guide must answer"


class TestDocumentedOutputMatchesWhatTheCodePrints:
    """The first-run block in INSTALL.md was pasted from a real run; it has to stay that way."""

    def test_serve_only_prints_the_documented_lines(self, tmp_path, monkeypatch, capsys):
        from filehubnas import config as settings

        class Stub:
            def close(self):
                pass

            def join(self, timeout=None):
                pass

        monkeypatch.setattr(cli, "_start_server", lambda args, lease, *, bind="0.0.0.0": (Stub(), Stub()))
        monkeypatch.setattr("time.sleep", lambda *_: None)
        settings.reset_for_tests(tmp_path / "settings.json")
        folder = tmp_path / "share"
        folder.mkdir()
        cli.main(["--serve-only", "--folder", str(folder), "--run-seconds", "0.01"])
        printed = capsys.readouterr().out

        text = INSTALL.read_text()
        for line in printed.splitlines():
            if "PIN (shown once" in line:
                # The digits differ per run; the sentence around them must not.
                assert "PIN (shown once, not stored)" in line
                assert "PIN (shown once, not stored)" in text
            elif line.strip().startswith("http://"):
                normalised = re.sub(r":\d+/", f":{appinfo.DEFAULT_PORT}/", line)
                assert normalised in text, (
                    f"the app prints {normalised!r}, which INSTALL.md does not show"
                )
        assert "bind 127.0.0.1" in text, "the loopback default is the thing a reader must not guess"
