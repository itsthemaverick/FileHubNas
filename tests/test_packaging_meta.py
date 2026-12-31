"""The source tree is not what the user installs.

Everything here checks a property that holds when importing from ``src/`` and silently fails in the
wheel or the frozen build: a folder that stops being a package, an asset that was never declared as
package data. The Phase 2 live check caught both by accident while building a wheel; these tests mean
they cannot come back.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

#: Directories under src/ that hold data rather than modules, plus build droppings.
NON_PACKAGES = {"static", "templates", "fixtures", "__pycache__"}


def _is_data_dir(path: Path) -> bool:
    return path.name in NON_PACKAGES or path.name.endswith(".egg-info")


def _package_dirs() -> list[Path]:
    return sorted(
        path
        for path in SRC.rglob("*")
        if path.is_dir() and not _is_data_dir(path) and "__pycache__" not in path.parts
    )


class TestPackageDiscovery:
    def test_every_directory_under_src_is_a_real_package(self):
        """``find_packages()`` skips a folder with no ``__init__.py``.

        ``filehubnas/security`` was missing exactly that: the suite passed because tests import from a
        source tree, and the wheel would have shipped without pin.py, csrf.py or ratelimit.py — the
        login path would have crashed on first run on the user's machine.
        """
        missing = [
            str(path.relative_to(SRC)) for path in _package_dirs() if not (path / "__init__.py").exists()
        ]
        assert not missing, f"add an __init__.py (these vanish from the wheel): {missing}"

    def test_discovery_is_explicit_and_namespaces_are_off(self):
        find = PYPROJECT["tool"]["setuptools"]["packages"]["find"]
        assert find["where"] == ["src"]
        assert find.get("namespaces") is False, (
            "leaving namespaces implicit makes discovery depend on the setuptools version"
        )

    def test_setuptools_actually_finds_every_package(self):
        settle = pytest.importorskip("setuptools")
        found = set(settle.find_packages(str(SRC)))
        expected = {"filehubnas"} | {".".join(path.relative_to(SRC).parts) for path in _package_dirs()}
        assert expected <= found, f"not packaged: {sorted(expected - found)}"


class TestWebAssetsArePackaged:
    def test_package_data_covers_templates_and_static(self):
        """An HTML file that is not package data is a 500 on the login page after install."""
        data = PYPROJECT["tool"]["setuptools"].get("package-data", {})
        globs = " ".join(" ".join(patterns) for patterns in data.values())
        for pattern in ("templates/*.html", "static/*.css", "static/*.js"):
            assert pattern in globs, pattern

    def test_every_asset_suffix_the_app_ships_is_declared(self):
        from filehubnas.server import app as app_module

        base = Path(app_module.__file__).parent
        suffixes = {
            path.suffix
            for folder in ("templates", "static")
            for path in (base / folder).iterdir()
            if path.is_file()
        }
        declared = {
            suffix
            for patterns in PYPROJECT["tool"]["setuptools"]["package-data"].values()
            for suffix in patterns
        }
        undeclared = {suffix for suffix in suffixes if f"*{suffix}" not in " ".join(declared)}
        assert not undeclared, f"add these globs: {sorted(undeclared)}"

    def test_the_asset_directories_are_not_empty(self):
        from filehubnas.server import app as app_module

        base = Path(app_module.__file__).parent
        for name in ("templates/base.html", "templates/login.html", "templates/index.html",
                     "static/app.css", "static/app.js"):
            assert (base / name).exists(), name


class TestEntryPoints:
    def test_the_console_script_points_at_a_real_function(self):
        target = PYPROJECT["project"]["scripts"]["filehubnas"]
        module_name, _, attribute = target.partition(":")
        module = __import__(module_name, fromlist=["__name__"])
        assert callable(getattr(module, attribute, None)), target

    def test_requirements_files_exist_for_the_documented_install_paths(self):
        for name in ("requirements.txt", "requirements-dev.txt"):
            assert (ROOT / name).exists(), name

    def test_flask_and_waitress_are_runtime_deps_not_dev(self):
        """The server needs both at run time; listing them under dev builds a wheel that cannot serve."""
        dependencies = " ".join(PYPROJECT["project"]["dependencies"]).lower()
        for dependency in ("flask", "waitress"):
            assert dependency in dependencies, dependency


def test_importing_the_server_package_does_not_import_flask():
    """``filehubnas.server`` is imported by the CLI's diagnostics; pulling Flask in at that point would
    make --doctor depend on the web stack being installed."""
    import subprocess

    code = "import sys; sys.path.insert(0,'src'); import filehubnas.server; print('flask' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"
