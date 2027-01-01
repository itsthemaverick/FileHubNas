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

## What the phone sees

<img src="docs/screenshots/01-sign-in.png" alt="Sign-in screen: a PIN field and a device name field on a dark phone-sized page, with a blue Sign in button" width="248"> <img src="docs/screenshots/02-files.png" alt="File listing: breadcrumbs, folders first, file sizes as 4.6 MB and 85.9 KB, an Upload and a Sign out button in the header" width="248"> <img src="docs/screenshots/03-upload-resume.png" alt="Upload queue card at 62 percent, stating that only the missing parts will be re-sent" width="248">

**These three are illustrations, not screenshots** — no browser exists in the container that builds
this repo, so inventing a "capture" would be a lie about the interface. They are drawn by
`python scripts/render_ui_mocks.py`, which reads the palette out of the shipped `server/static/app.css`
and the labels out of the templates, so they drift with the real UI instead of with my imagination.
(That is how they caught a bug, too: at 390 px the header pushed *Sign out* off-screen, so the way to
end a read-write session was unreachable on the only class of device this app exists for.
`test_the_header_cannot_lose_a_button_to_a_narrow_viewport` now keeps it fixed.) For a real capture,
run `filehubnas --serve-only --folder <path> --allow-lan`, open it on a phone, and take a screenshot.

- **Install it** → [`docs/INSTALL.md`](docs/INSTALL.md)
- **Architecture** → [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Risks and mitigations** → [`RISKS.md`](RISKS.md)
- **Phase plan and gates** → [`PLAN.md`](PLAN.md)
- **Phase 1 status + the checklist to run on Windows** → [`docs/PHASE1_RESULTS.md`](docs/PHASE1_RESULTS.md)

## Status

| Phase | Scope | Automated gate | Live gate (needs the laptop) |
|---|---|---|---|
| 1 | Hotspot: 4 backends, runtime IP detection, capability diagnosis, QR | ✅ 228 hotspot tests, ruff clean | ⏳ awaiting `--live` run |
| 2 | Flask/waitress: browse, resumable chunked upload, Range streaming, PIN auth, roles | ✅ 647 tests, ruff clean, 105 live-socket checks | ⏳ awaiting phone run |
| 3 | PyQt5 GUI, tray, two QR codes, clients, speed, logs | not started | — |
| 4 | PyInstaller one-folder + Inno Setup 7 installer | not started | — |
| 5 | Optional SMB share, HTTPS with a local CA | not started | — |

## Try Phase 1 right now

Works on Windows, and on Linux/macOS for the simulated tiers (no radio, no admin). For a proper
install — venv, the Windows extras, an offline machine — see [`docs/INSTALL.md`](docs/INSTALL.md).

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
pip install -e .                                          # or: see docs/INSTALL.md
python scripts/phase2_server_smoke.py                     # 105 checks over a real socket, throwaway folder
filehubnas --serve-only --folder <path>                   # the UI, on http://localhost:8471/
```

`--serve-only` is the non-Windows entry point: it binds **127.0.0.1** and shares a folder without
touching a radio, because "no hotspot" also means "no idea who else can reach this port". Add
`--allow-lan` to bind 0.0.0.0 so a phone on the same network can get in. `--headless` is the Windows
path — it starts the hotspot and prints the serving address plus both QR codes, and it exits 2 on a
machine with no access-point radio rather than pretending to serve.

The first run prints both PINs once — `settings.json` stores only scrypt hashes, so a lost PIN is
recovered with `filehubnas --reset-pins` (which revokes every signed-in device), never read back.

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
tests/            647 tests + a fake winrt projection + recorded ipconfig/netsh output
docs/             install guide, per-phase gate records, UI illustrations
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
pip install -e ".[dev]"
pytest              # 647 passed, 1 skipped; needs no radio, no admin, no internet
ruff check src tests scripts
mypy src            # optional
python scripts/render_ui_mocks.py --check   # README illustrations still track app.css + templates
```

Tests never touch a real radio, firewall or `netsh`: `tests/fakes/` provides a fake `winrt`
projection (same module paths, same enums, same failure modes) and a scripted command runner, and
`tests/fixtures/` holds recorded Windows output. Live-only tests are marked `@pytest.mark.live` and
are deselected by default.

## Requirements

Windows 10 1809+ or Windows 11, a Wi-Fi adapter with AP/SoftAP or Wi-Fi Direct support, Python
3.11+ to run from source (the installer bundles the runtime). Desktop PCs need a Wi-Fi card or
dongle — see [`RISKS.md`](RISKS.md) R1.
