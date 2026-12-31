# FileHubNAS — Architecture

**Goal.** An installable Windows 10/11 desktop app that publishes a chosen folder over a
Wi-Fi hotspot the laptop itself creates, so an Android phone and an iPhone can join by QR
code, log in, and move multi-GB files to/from the laptop **with no internet at all**.

The "offline" requirement is the thing that shapes everything: no CDN assets, no cloud auth,
no OS DHCP dependency we cannot verify, no telemetry. The only network traffic is between the
laptop's hotspot interface and the two clients attached to it.

---

## 1. Process and thread model

```
FileHubNas.exe (one process, PyInstaller one-folder)
│
├── Main thread ............. PyQt5 GUI (QApplication event loop)
│
├── QThreadPool (GUI workers)
│    ├── HotspotWorker ...... starts/stops hotspot, polls state, refreshes QR/clients
│    ├── DiskWorker ......... free-space poller (1 Hz), drive enumeration
│    └── LogWorker ........... tail of the rotating log file
│
├── Orchestrator thread (pure python, no Qt)
│    └── owns the HotspotBackend, the server handle and the firewall rule;
│        enforces the invariant "server is listening on a hotspot IP that is UP"
│
├── waitress-serve thread
│    └── Flask app (browse/upload/download/search/rename/delete/mkdir/login)
│
└── asyncio-free; WinRT calls are made with .get() on worker threads only
```

**Hard rule: the GUI never blocks.** Every WinRT call, `netsh` invocation, disk stat, and
server start/stop runs off the main thread and reports back through Qt signals. The
orchestrator is a plain `threading.Thread` with a `queue.Queue` of commands, so the whole
lifecycle logic is testable without Qt (`tests/test_orchestrator.py`).

**Shutdown order** (also the uninstall order): stop accepting new transfers → drain with a
timeout → shut down waitress → stop hotspot → remove firewall rule if it was app-scoped and
transient. A crash must not leave a hotspot running, so the hotspot backend is a context
manager and the orchestrator owns it in a `finally`.

---

## 2. Hotspot subsystem (Phase 1)

Windows gives us no single "open an access point" API that works on every laptop, so we ship
four backends, tried in order, each behind one protocol:

```python
class HotspotBackend(Protocol):
    id: str
    def probe(self) -> Capability: ...            # cheap, read-only, no side effects
    def start(self, cfg: HotspotConfig) -> HotspotLease: ...
    def stop(self) -> None: ...
    def state(self) -> HotspotState: ...
    def clients(self) -> list[HotspotClient]: ...
```

| # | Backend | API | Needs internet? | Gives DHCP? | Client list? |
|---|---------|-----|-----------------|-------------|--------------|
| 1 | `tethering` | `NetworkOperatorTetheringManager` | Needs a *connection profile* (not necessarily live internet) | Yes — host is `192.168.137.1` by convention | Yes, `GetTetheringClientsAsync` |
| 2 | `hostednetwork` | `netsh wlan set hostednetwork` | No | No (relies on ICS) | `netsh wlan show hostednetwork` |
| 3 | `wifidirect` | `WiFiDirectAdvertisementPublisher`, **legacy mode** | No | **No** → we set a static link address | Limited |
| 4 | `manual` | user flips the OS switch; we only *observe* | No | Yes | Detect via ARP |

Why all four. (1) is the only path that is genuinely turnkey for a phone: the OS runs WPA2 +
DHCP + a gateway the phone already knows how to use. It fails on desktop Wi-Fi cards, on adapters whose driver
disables SoftAP, and when the user has no connection profile at all. (2) is dead on modern
drivers but costs one cheap `netsh` call to find out and still works on some. (3) is the
offline workhorse: `WiFiDirectAdvertisementPublisher` with `IsLegacyModeEnabled = True` makes
the NIC advertise an ordinary WPA2-PSK infrastructure SSID that iOS and Android will join
normally — the catch is nobody hands out IP addresses, so backend 3 also installs a static
address on the Wi-Fi Direct virtual adapter and the GUI shows the exact phone-side settings.
(4) exists because some drivers simply refuse; then the app reads back whatever hotspot the
user turned on in Settings, recovers its real SSID/passphrase from
`netsh wlan show profile … key=clear` (elevated), and generates the QR from that. The app is
still useful in manual mode.

**Nothing about the address is hardcoded.** `ipdetect.py` resolves the serving IP at runtime:

1. Enumerate interfaces with `GetAdaptersAddresses` (ctypes, no deps), capturing LUID,
   index, friendly name, IPv4/prefix, gateway, DHCP-enabled flag, and operstatus.
2. Score candidates: name match against an AP pattern
   (`Microsoft Wi-Fi Direct Virtual Adapter`, `Local Area Connection*`, `Mobile Hotspot`,
   `Wireless Access Point`, `Bluetooth Network Connection`), then "private range", then
   "no default gateway" (an AP is not a route to the world), then "came up after Start()".
3. Subtract the adapter that `GetBestRoute2`/`GetBestInterface` picks for an off-subnet
   probe address — that one is upstream, not the hotspot.
4. Confirm: bind a socket to `ip:0` and connect-test the advertised port. Publish
   `HotspotLease(ip, port, prefix, mac, source)`.
5. Re-validate on a timer and on `NetIoAdapterConnectivityChangedEvent`; if the IP moves
   (driver renumbering is real), the orchestrator rebinds waitress, regenerates the QR and
   logs the reason.

The URL in the QR is therefore always the detected address, and the QR is regenerated — not
patched — whenever any of SSID, passphrase, IP, or port change.

**Capability detection before we try anything:** `TetheringCapability`, adapter
`PhysicalMethod`/`IEEE80211` support, `netsh wlan show drivers` → *"Hosted network supported:
Yes/No"*, radio state via `WiFiAdapter`, and whether the process is elevated. The result is a
human-readable diagnosis plus the exact Settings path (`ms-settings:network-mobilehotspot`)
and steps, rendered in the GUI and the `--doctor` CLI.

---

## 3. Server subsystem (Phase 2)

Flask + Waitress. Waitress because it is pure Python, survives PyInstaller, streams ranges
without the whole file in memory, and has no fork/threading surprises on Windows.

```
/browser ........ templated mobile-first UI (no CDN, everything in static/)
/api/session ... POST /login (PIN), GET /me (role, quotas)
/api/fs ........ ls, stat, search, mkdir, rename, move, delete (trash-based)
/blob/<path> ... GET download + streaming (Accept-Ranges, 206, probe-safe)
/upload ........ resumable chunked upload (see below)
/api/clients ... live client list, throughput, disk free
```

**Filesystem jail.** Every path crosses one boundary, `VirtualPath → RealPath`, in
`server/fs.py`. Rules: reject NUL/control chars and Windows-unsafe names; normalise through
`os.path.realpath` with `strict=False`; require the resolved path to be inside
`os.path.realpath(root)` using a component-boundary compare (`os.path.commonpath`), never a
string `startswith`; refuse any reparse point (symlink, junction, mount point) at *every*
component on Windows via `GetFileAttributesW` + `FILE_ATTRIBUTE_REPARSE_POINT`, not just the
leaf; open with `O_NOINHERIT` and verify the handle's final path with
`GetFinalPathNameByHandle` before writing. Hardlinks pointing outside the share are treated as
escapes. Deletes go to a per-share trash folder by default so a mis-tap is recoverable.

**Resumable uploads.** Client-side: `file.slice()` into 4 MiB chunks (size auto-tuned from
measured RTT/bandwidth), each chunk `PUT /upload/<upload_id>/part/<n>` with a content hash.
Server-side: an `uploads` table keyed by `(session, filename, size, mtime)`; parts land in
`<share>/.filehub-upload/<upload_id>/<n>.part`, `fsync`-ed, then assembled into a temp file in
the same volume as the destination and moved with `os.replace`. Re-requesting an existing part
returns 200 immediately — so a flaky Wi-Fi link costs one chunk, not the file. We also honour
`PATCH`-style "give me the missing parts" so a killed browser resumes. Quota check before the
first byte is written; free-space guard keeps ≥2 GiB headroom.

**Multi-GB integrity.** "Transfer a file intact" is the acceptance test, so hashing is not
optional: SHA-256 of the source is computed on the phone with `crypto.subtle` in a streaming,
chunk-by-chunk fashion (never loading the whole file), verified per-part and once more on the
assembled file. iOS Safari caps `crypto.subtle.digest` on very large buffers, hence the
incremental scheme. Server logs `bytes, sha256, elapsed, mean Mbit/s` and the UI shows
✓ verified. Downloads advertise length/ETag/Last-Modified and honour `Range` so a resumed
download and a video scrub behave.

**Throughput decisions that actually matter for "GBs depending on Wi-Fi strength":**
`SO_SNDBUF`/`SO_RCVBUF` raised to 1 MiB, 1 MiB `sendfile`-style copies through
`os.write`/`os.sendfile` where available, `tcp-nodelay` off for bulk, `throttle.py` to let the
user cap speed so the hotspot NIC (which is doing double duty for management frames) does not
starve, chunked uploads kept ≤ RTT×bandwidth so buffers don't overfill, and waitress
`recv_bytes`/`outbuf_overflow` tuned up. Single-radio Wi-Fi is half-duplex: the app never runs
an upload and a bulk download simultaneously without telling the user the aggregate will drop.

**Auth & roles.** First run generates a Wi-Fi passphrase (WPA2 needs ≥8, we use 20 chars,
Crockford base32 alphabet so it is typeable and scannable) and a 6-digit login PIN, plus a
per-role token. PINs are stored with `hashlib.scrypt` (n=2^15, r=8, p=1) — no network, so a
slow KDF is free. Roles: `readonly` (browse/download/search) and `readwrite` (all of it plus
mutations). The role is bound to the PIN, and optionally to a per-device cookie so a phone
stays signed in across the transfer. Failed logins are rate-limited per IP **and** per
session with an exponential backoff (1s, 2s, 4s … 30s, then a 15-minute cool-down) recorded in
SQLite so a restart doesn't reset an attacker's counter. `readwrite` gets a separate, longer
PIN to make "oops, gave the guest write access" less likely.

**CSRF.** Double-submit: an unguessable `fh_session` cookie plus a required
`X-FileHub-Token` header whose value came from the same login response, `SameSite=Strict`,
`Path=/`. Mutating endpoints reject anything without the header, and `Origin`/`Referer` are
checked against the detected host:port. Because the whole app is one origin and never renders
user HTML, this plus autoescaping plus `Content-Security-Policy: default-src 'self'` closes
the practical holes. No third-party origin ever sees the token.

**Firewall.** `netsh advfirewall firewall add rule name="FileHubNAS-<port>" dir=in action=allow
protocol=tcp localport=<port> remoteip=<hotspot_subnet>,169.254.0.0/16 profile=any`.
App-scoped, single TCP port, destination-restricted to the hotspot subnet only — never
`0.0.0.0/0`, never `program=` with a wildcard. The rule is created at first start (elevated,
one time, via a scheduled-task-once trick or a UAC prompt) and its presence is verified at
every start; `--uninstall-firewall` removes exactly the rules we created (matched by name),
never `netsh … delete rule name=all`.

---

## 4. Web UI (Phase 2/3)

Mobile-first, ~14 KB of CSS and ~40 KB of JS, zero external requests, works on iOS Safari 15+
and Android Chrome 100+. Tabs: Files · Upload · Transfers · Settings. Drag-drop on desktop,
`<input type=file>` on mobile, resumable uploader with per-file progress and pause/resume,
media player for streamed video/audio (proves Range works), long-press selection, breadcrumb
nav, client-side search with server fallback, dark mode, and a "connection helper" screen
that shows the static-IP settings when backend 3 is in use. Fonts are system stacks only —
bundling a webfont costs a megabyte for no benefit on a link this slow.

## 5. QR (Phase 3)

`WIFI:T:WPA;S:<ssid>;P:<pass>;H:false;;` and `http://<detected-ip>:<port>/`.
Rendered by `qrcode` + Pillow to PNG in the app data dir, displayed as two cards with a
tap-to-copy fallback and the SSID/PIN printed as text (QR scanning fails under bad light).
`H:false` matters: a hotspot with no internet must not be marked hidden, and we must not set
`cert=` — Android would refuse the config.

## 6. GUI (Phase 3)

Single window + tray. Start/Stop with a state machine that mirrors the orchestrator, folder
picker with a free-space readout and a "this folder is on the system drive" warning, the two
QR cards, a connected-clients table (name, IP, MAC, TX/RX, role), a live speed graph, log
viewer with level filter and "Reveal log file", and a Diagnostics dialog that is the printed
page you send me when something fails. Tray icon with Start/Stop/Open/Quit; closing to tray is
the default so a long transfer survives window-close. All notifications via `QSystemTrayIcon`.

## 7. Persistence

One SQLite file in `%LOCALAPPDATA%\FileHubNas\filehub.db`, WAL mode, `busy_timeout=5000`,
accessed through one module with short-lived connections per thread (sqlite3 objects are not
shareable across threads). Tables: `settings`, `sessions`, `login_attempts`, `uploads`,
`transfer_log`, `audit_log`. Secrets (PIN hash, Wi-Fi passphrase) live in the DB protected by
DPAPI (`CryptProtectData`, per-user) with a file-keyring fallback for non-Windows dev boxes.
The *shared folder* is never inside the app data dir, and uninstall never touches it.

## 8. Packaging (Phase 4)

PyInstaller **one-folder** (`dist/FileHubNas/FileHubNas.exe` + `_internal/`): faster startup
than one-file, no temp-dir extraction, no AV false-positive on self-extracting archives, and
collect-all for `winrt`, `qrcode`, plus `--add-data` for templates/static. Hidden-imports for
the backend registry (backends are looked up by string, so PyInstaller cannot see them).
Inno Setup 7: `PrivilegesRequired=admin` only for the firewall-rule task and per-machine
install, `PrivilegesRequiredOverridesAllowed=dialog` so a standard user can do a per-user
install and be prompted once for the firewall; `[Run]` a `FileHubNas.exe --install-firewall`
step; `[UninsRun]` `--uninstall-firewall`; `[Delete]` only app files; explicit
`Components:` for "Firewall rule (requires admin)" so it can be unticked; `CloseApplications`
to stop a running server cleanly; uninstall keeps `%LOCALAPPDATA%\FileHubNas` only if the user
opts out of "remove settings", never the shared folder.

## 9. Optional (Phase 5)

- **SMB**: publish the folder over the hotspot interface using `net share` bound to the LAN
  (with `RegisterWithActiveDirectory=no`), Windows File Sharing feature check, guest-off, and
  the same subnet-restricted firewall rules. SMB on a hotspot is finicky; treat it as an
  explicit opt-in with its own doctor page.
- **HTTPS**: self-signed CA generated on first run, phone installs the CA profile from a QR
  deep-link. Only worth it if the phone must send the PIN over a link it already trusts; the
  PIN is otherwise the only secret on the wire. Ship as an experimental toggle.

---

## 10. Folder structure

```
FileHubNas/
├── ARCHITECTURE.md · RISKS.md · PLAN.md · README.md
├── requirements.txt              # runtime (winrt-* are Windows-only markers)
├── requirements-dev.txt          # pytest, ruff, mypy
├── pyproject.toml                # tool config, package metadata
├── src/filehubnas/
│   ├── __init__.py  appinfo.py  paths.py  config.py  db.py  logging_setup.py
│   ├── cli.py                   # --doctor / --headless / --install-firewall
│   ├── hotspot/
│   │   ├── contracts.py         # enums, dataclasses, HotspotBackend protocol
│   │   ├── registry.py          # ordered backends + selection policy
│   │   ├── tethering.py         # NetworkOperatorTetheringManager
│   │   ├── hostednetwork.py     # netsh wlan hostednetwork
│   │   ├── wifidirect.py        # WiFiDirectAdvertisementPublisher (legacy)
│   │   ├── manual.py            # observe an OS-created hotspot
│   │   ├── ipdetect.py          # GetAdaptersAddresses / route probes
│   │   ├── adapterinfo.py       # ctypes iphlpapi + kernel32 helpers
│   │   ├── capabilities.py      # probe → Diagnosis
│   │   ├── manager.py           # HotspotManager: retry, lease, watchdog
│   │   ├── winrt_imports.py     # single import seam, lazily resolved
│   │   └── fake.py              # simulated backend for dev/tests/non-Windows
│   ├── net/
│   │   ├── firewall.py  ports.py  subprocessutil.py  runas.py
│   ├── security/
│   │   ├── secrets.py  pin.py  vault.py  ratelimit.py  csrf.py
│   ├── server/
│   │   ├── create_app.py  auth.py  fs.py  streaming.py  uploads.py
│   │   ├── api.py  roles.py  search.py  mime.py  clients.py
│   │   ├── templates/*.html  static/{app.css,app.js,vendor/}
│   ├── transfers/  monitor.py  throttle.py  history.py
│   ├── clients/    discovery.py
│   ├── qr/         payload.py  render.py
│   ├── gui/        app.py  main_window.py  tray.py  workers.py  models.py
│   │               widgets/{qr_card.py,clients_table.py,speed_graph.py,log_view.py,
│   │                        diagnostics_dialog.py,folder_picker.py}
│   ├── smb/        share.py                 # Phase 5
│   └── tls/        certgen.py               # Phase 5
├── packaging/
│   ├── filehubnas.spec          # PyInstaller
│   ├── build.ps1                # venv → pyinstaller → sanity launch
│   ├── installer/FileHubNas.iss # Inno Setup 7
│   ├── installer/license.txt
│   └── icons/filehubnas.{ico,png}
├── scripts/
│   ├── phase1_hotspot_poc.py    # ← Phase 1 deliverable, runs on Windows *and* Linux
│   └── make_icons.py
├── tests/
│   ├── conftest.py
│   ├── fakes/                   # fake `winrt` package + fake netsh
│   ├── test_hotspot_*.py  test_ipdetect.py  test_capabilities.py
│   ├── test_registry.py   test_manager.py   test_poc_smoke.py
└── docs/PHASE1_RESULTS.md
```

`src/` layout so `import filehubnas` always resolves the real tree, never a stale
`site-packages` copy, and so PyInstaller's spec can point at one path.

---

## 11. How this gets tested without a laptop in the loop

The `winrt_imports.py` seam means every WinRT symbol enters through one function that a test
can shadow. `tests/fakes/` ships a small fake `winrt` package that models
`NetworkOperatorTetheringManager`, `WiFiDirectAdvertisementPublisher`, and
`ConnectionProfile` with the same enum names, async-shape and failure modes
(`RADIO_UNAVAILABLE`, `NO_SUPPORTED_NETWORK_CONNECTION`, `ALREADY_STARTED`), and a fake
`netsh` that replays recorded output. So the state machine, backend selection, IP scoring and
error translation are covered on Linux in CI. Then `scripts/phase1_hotspot_poc.py --live` is
the manual gate on real hardware, and `--doctor` prints the same report for bug reports.
Every check has a tier: **simulated** (automated, here), **recorded** (replayed `netsh`/
`ipconfig` output), **live** (needs a Windows laptop + a phone). The plan tracks which tier
each acceptance criterion is currently satisfied by, so nothing gets quietly marked done.
