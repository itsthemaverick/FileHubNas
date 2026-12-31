# FileHubNAS — Risks and mitigations

Ranked by "how likely is this to be the reason the acceptance test fails".

## R1 — No universal "make an access point" API on Windows  ← highest
`NetworkOperatorTetheringManager` needs an existing `ConnectionProfile`, and on a laptop with
Wi-Fi off and no saved profile there often isn't one; it can also return
`NO_SUPPORTED_NETWORK_CONNECTION` / `DEVICE_NOT_CAPABLE` / `DISABLED_BY_OPERATOR` depending on
driver and OEM SKU. `netsh wlan set hostednetwork` is unsupported on most Win10/11 drivers.
`WiFiDirectAdvertisementPublisher` usually works but ships no DHCP.
**Mitigation:** four backends with ordered fallback and a `manual` observe-only mode that
still produces a working QR; a probe that explains *which* gate failed; never claim success
from "no exception".
**Residual:** some hardware (desktop PCIe cards, Realtek/Broadcom drivers with SoftAP
stripped) cannot do it at all. Then the fallback is USB tethering from the phone or an
Ethernet/adb path, and the app says so plainly instead of spinning.

## R2 — WinRT tethering from an unpackaged app
The API is reachable from a normal Win32 process on current builds, but it touches
`wifiControl`-ish territory and behaviour has changed between Windows 10 1809 → 11 23H2;
some builds demand a package identity or an app manifest declaring capabilities.
**Mitigation:** embed a manifest (`requireAdministrator=false`, `dpiAware`), add
`windows.appmanifest` capability entries, test on ≥3 builds, and make backend 3 (Wi-Fi Direct,
which needs no capability) the default fallback so the app works when 1 is blocked.
**Residual:** possible per-machine-only install for full tethering.

## R3 — Legacy Wi-Fi Direct gives the phone no IP address
Autonomous group owner with `IsLegacyModeEnabled=True` advertises a real WPA2 SSID that iOS and
Android join happily, then the phone sits on 169.254.x.x with no gateway and the URL is
unreachable. Users blame the app.
**Mitigation:** backend 3 sets an explicit static IPv4/24 on the virtual adapter, probes that
it is actually reachable, and the GUI/web page shows exact phone instructions (Android:
Network → Static, IP `192.168.137.20`, gateway = host; iOS: (i) → Configure IP → Manual).
Optionally offer `netsh`-free ICS enablement when an upstream exists.
**Residual:** the SSID in legacy mode is derived from the machine name on many drivers, so the
QR can mismatch reality unless we read it back. Mitigation: read the SSID from the WFD
advertisement/device name and verify against `netsh wlan show interfaces` on the virtual
adapter; rename-on-demand (`wmic computerystem where …`) is available but off by default
because it is machine-wide.

## R4 — Multi-GB transfer over a single-radio hotspot
The laptop's Wi-Fi does AP duty *and* all data, half-duplex. Expect 5–25 MByte/s best case;
802.11n 2.4 GHz with interference can be under 2 MByte/s. A 4 GB video is 3–7 minutes optimistic,
30+ minutes realistic, and a mid-transfer driver reset kills a naive upload.
**Mitigation:** resumable chunked uploads, per-part hashing, `Range` downloads, generous socket
buffers, keepalive + no server-side request timeout on blob routes, "stay on this page" screen
with a wake-lock request, a speed cap control, and explicit warning if the user starts both
directions at once. **Acceptance test must state a byte count and hash, not "it felt fast".**

## R5 — Path traversal / symlink escape
Classic failure: `..%2f`, absolute paths, Unicode normalisation tricks, and — on Windows
specifically — junctions and drive-mount points that `realpath` happily follows.
**Mitigation:** single choke-point `VirtualPath→RealPath`, component-wise reparse-point
rejection, `commonpath` containment (not `startswith`), handle-level
`GetFinalPathNameByHandle` verification after open, hardlink escape treated as deny, and a
fuzz test with ~60 hostile paths (including `C:`, `\\?\`, `….`, `CON`, trailing dots/spaces,
and mixed separators) in `tests/test_fs_jail.py`.

## R6 — CSRF / PIN brute force on an open WPA2 network
Anyone within radio range who knows the passphrase gets to the login page; 6-digit PINs are
10^6, and a laptop left on a desk in a shared office is an invitation.
**Mitigation:** per-IP + per-session rate limiting with exponential backoff and cool-down
persisted in SQLite, PIN attempts capped globally with a "reset requires the app's own
Diagnostics button" lockout, role-bound PINs (read/write separate), CSRF double-submit,
`SameSite=Strict`, CSP `default-src 'self'`, no PIN in any URL, and an optional
"require PIN only for writes" trade-off the user can flip the other way.
**Residual:** no TLS on the LAN means the PIN travels in cleartext on a network whose key the
user just handed round by QR. Phase 5 HTTPS-with-local-CA addresses this; document it loudly.

## R7 — Firewall rule too broad
`netsh … remoteip=any` or a `program=` wildcard opens the laptop to every LAN it ever joins.
**Mitigation:** rule is `localport=<single port> remoteip=<detected hotspot subnet only>`,
created once with a name we own (`FileHubNAS-in-<port>`), verified on every start, removed by
exact name on uninstall, and never bulk-deleted. Non-admin starts fall back to a single
documented UAC prompt (or a per-user rule if the machine allows it).

## R8 — Hotspot IP changes under us
Drivers renumber, the OS prefers the upstream adapter, Wi-Fi Direct virtual adapters get
recreated with new indices, and APIPA gives a different address every boot.
**Mitigation:** detection is event-driven *and* polled; the orchestrator re-validates the lease
and rebinds/re-QRs on change; nothing in config stores an IP (only a last-seen value for
diagnostics). Tests use recorded adapter dumps where the "obvious" pick is wrong.

## R9 — PyInstaller + winrt + PyQt5 packaging
`winrt-*` uses compiled extensions plus generated Python modules that PyInstaller misses;
`qrcode` needs Pillow plugins; Flask templates/static must be in `_MEIPASS`; the tray icon
needs a real `.ico`; one-file builds trip AV heuristics and start 4–8 s slower.
**Mitigation:** one-folder, `collect_all` for `winrt`, `PyQt5`, `qrcode`; explicit
`hiddenimports` for the backend registry; `--noconsole`; a `build.ps1` that runs the frozen exe
with `--doctor --smoke` as the release gate; and a `sys._MEIPASS` path helper exercised in a
CI job that runs the source tree the same way.

## R10 — Installer and uninstall hygiene
Admin-at-every-launch is the #1 UX complaint for tools like this; a leftover firewall rule or
a deleted user folder is worse than no installer.
**Mitigation:** Inno 7 with `PrivilegesRequired=lowest` + `PrivilegesRequiredOverridesAllowed
=dialog`; elevation only for the firewall component and per-machine mode; `CloseApplications`;
uninstall removes app files and rules, keeps `%LOCALAPPDATA%\FileHubNas` behind a checkbox
(default off), and by construction cannot reference the shared folder (which is user-chosen
and stored as data, never under `{app}`).

## R11 — Concurrency and SQLite
WAL + one connection per thread + `busy_timeout`, no ORM, no long transactions while hashing.
Upload assembly never holds a DB lock.

## R12 — Regulatory / power
5 GHz DFS channels and TX power are driver- and country-code-controlled; the app must not try
to force a channel. We expose "channel: auto / user-picked from the OS-advertised list" only,
and never claim a band we could not verify. (Also: an AP the user did not mean to leave on is
a real problem — hence "auto-stop when idle", tray countdown, and stop-on-exit.)

## R13 — This sandbox is Linux
The build/test loop here can only cover the simulated and recorded tiers; no Windows, no Wi-Fi
radio, no iPhone. Everything marked **live** in `PLAN.md` needs the user's hardware, and
`scripts/phase1_hotspot_poc.py` is deliberately written so running it on their laptop *is* the
Phase 1 test report.
**Mitigation:** no phase advances past its automated gate; each phase ships a checklist the
user runs on Windows and pastes back.

## R14 — Scope creep vs. "done when"
The done-when is two phones and one big file. Every optional thing (SMB, HTTPS, mDNS,
thumbnails, multi-share, zip-on-the-fly, upload-by-URL) is explicitly Phase 5+ and must not
block the acceptance path.
