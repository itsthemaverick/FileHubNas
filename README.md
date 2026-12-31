# FileHubNAS

Share a folder from a Windows 10/11 laptop over **its own Wi-Fi hotspot**, so an Android phone and
an iPhone can join by QR code, log in, and move multi-GB files — **with no internet connection
anywhere in the path**.

Think "NAS you can put in a backpack": the laptop is the server, the access point and the storage.

```
  iPhone ─┐                        ┌──────────────────────────────┐
          │  join by QR, log in    │  FileHubNas.exe (PyQt5 GUI)  │
  Android ┼──── with a PIN  ───────┤   ├ hotspot backend (WinRT)  │
          │                        │   ├ Flask + waitress :8471   │
  (no AP) │                        │   └ SQLite: sessions, uploads│
  ────────┘                        └──────────────┬───────────────┘
                                                  │  the chosen folder
                                                  ▼
                                          D:\SharedWithPhone
```

- **Architecture** → [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Risks and mitigations** → [`RISKS.md`](RISKS.md)
- **Phase plan and gates** → [`PLAN.md`](PLAN.md)
- **Phase 1 status + the checklist to run on Windows** → [`docs/PHASE1_RESULTS.md`](docs/PHASE1_RESULTS.md)

## Status

| Phase | Scope | Automated gate | Live gate (needs the laptop) |
|---|---|---|---|
| 1 | Hotspot: 4 backends, runtime IP detection, capability diagnosis, QR | ✅ 228 tests, ruff clean | ⏳ awaiting `--live` run |
| 2 | Flask/waitress: browse, resumable chunked upload, Range streaming, PIN auth, roles | ✅ 368 tests + 91 live-socket checks, ruff clean | ⏳ awaiting phone run |
| 3 | PyQt5 GUI, tray, two QR codes, clients, speed, logs | not started | — |
| 4 | PyInstaller one-folder + Inno Setup 7 installer | not started | — |
| 5 | Optional SMB share, HTTPS with a local CA | not started | — |

## Try Phase 1 right now

Works on Windows, and on Linux/macOS for the simulated tiers (no radio, no admin):

```bash
git clone https://github.com/itsthemaverick/FileHubNas && cd FileHubNas
python -m venv .venv && .venv/Scripts/activate        # or source .venv/bin/activate
pip install -r requirements.txt

python scripts/phase1_hotspot_poc.py --doctor         # what can this machine do?
python scripts/phase1_hotspot_poc.py --simulated      # 6 failure scenarios, no radio needed
python scripts/phase1_hotspot_poc.py --backends       # production classes vs scripted Windows
python scripts/phase1_hotspot_poc.py --live --serve   # really start it (Windows)
```

`--live` prints the detected serving address, the reason that interface won, and both QR codes in
the terminal and as PNGs. It always stops what it started, including on Ctrl-C.

## Try Phase 2 right now

Phase 2 is the HTTP server: jail, resumable uploads, byte-range streaming, PIN auth. It needs no radio
and no admin rights, so the whole thing runs on Linux and macOS too.

```bash
python scripts/phase2_server_smoke.py                      # 91 checks over a real socket, throwaway folder
python -m filehubnas.cli --headless --folder <path> --run-seconds 600
```

The second command prints the share URL on the detected hotspot address; on a non-Windows box use
`--folder` plus `http://localhost:<port>/` to drive the browser UI. The first run prints both PINs once
— `settings.json` stores only scrypt hashes, so a lost PIN is recovered by regenerating, never read back.

## Layout

```
src/filehubnas/
├── hotspot/      four backends behind one protocol + runtime IP detection + diagnosis   [P1]
├── net/          command runner (argv-only, OEM codepages), elevation, firewall        [P1+]
├── qr/           WIFI: and URL payloads, ASCII + PNG rendering                          [P1]
├── server/       Flask app, jailed filesystem, resumable uploads, Range streaming       [P2]
├── security/     PIN hashing (scrypt), rate limiting, CSRF, DPAPI-backed secrets        [P2]
├── gui/          PyQt5 window, tray, workers, QR cards, client table, speed graph       [P3]
├── smb/  tls/    optional Phase 5 features
├── config.py  db.py  paths.py  logging_setup.py  appinfo.py  cli.py
packaging/        PyInstaller spec, build.ps1, Inno Setup 7 script                       [P4]
scripts/          phase 1 proof of concept and dev tools
tests/            198 tests + a fake winrt projection + recorded ipconfig/netsh output
docs/             per-phase gate records
```

## Design notes worth knowing up front

- **Four hotspot backends, not one.** `NetworkOperatorTetheringManager` is the only turnkey path
  (the OS runs DHCP) but needs a saved connection profile and a willing driver; Wi-Fi Direct legacy
  mode works fully offline but ships no DHCP — so the default policy pins `169.254.137.1/16` and
  phones APIPA into the same /16, which needs no phone-side settings at all. `netsh` hosted network
  is tried because it costs one cheap probe, and a manual mode reads back whatever hotspot the user
  turned on in Settings so the QR codes still work on hardware that refuses every API.
- **Nothing about the address is hardcoded.** It is detected by scoring live interfaces (MAC/index
  reported by the backend, interface that appeared after start, AP-name pattern, no default route)
  and verified by binding. If it moves, the QR is regenerated.
- **The GUI never blocks.** WinRT calls, `netsh`, disk stats and server lifecycle run on worker
  threads; the state machine is Qt-free and testable.
- **Files are never deleted by the installer.** The shared folder is user-chosen and stored as
  data, never under `{app}`.

## Development

```bash
pip install -r requirements-dev.txt
pytest              # 198 tests; runs on Linux/macOS with no radio and no admin rights
ruff check src tests scripts
mypy src            # optional
```

Tests never touch a real radio, firewall or `netsh`: `tests/fakes/` provides a fake `winrt`
projection (same module paths, same enums, same failure modes) and a scripted command runner, and
`tests/fixtures/` holds recorded Windows output. Live-only tests are marked `@pytest.mark.live` and
are deselected by default.

## Requirements

Windows 10 1809+ or Windows 11, a Wi-Fi adapter with AP/SoftAP or Wi-Fi Direct support, Python
3.11+ to run from source (the installer bundles the runtime). Desktop PCs need a Wi-Fi card or
dongle — see [`RISKS.md`](RISKS.md) R1.
