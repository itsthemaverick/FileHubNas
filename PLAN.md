# FileHubNAS — Phase plan and gates

Every phase has an **automated gate** (must pass here, in CI, on Linux) and a **live gate**
(must pass on a Windows 10/11 laptop with a real radio). A phase is not "done" until both are
recorded in `docs/PHASE<N>_RESULTS.md`. Tiers: `[S]` simulated (fake winrt), `[R]` recorded
(replayed real command output), `[L]` live (needs hardware).

## Phase 1 — Hotspot proof of concept
> **Automated gate: PASSED** — 233 tests, ruff clean, `--simulated`/`--backends` both green
> (commits `addba12`, `809f24d`). Evidence: `docs/PHASE1_RESULTS.md`.
> **Live gate: PENDING** — needs the Windows laptop + Android + iPhone; the checklist to run is in
> `docs/PHASE1_RESULTS.md`. Do not start Phase 2's `[L]` work until Phase 1's is recorded.

The `[S]`/`[R]`/`[L]` tags below mark **how each item is verified**, not whether it is finished.
- [S] `hotspot/contracts.py`: enums, dataclasses, `HotspotBackend` protocol, error taxonomy
- [S] `tethering.py`: `NetworkOperatorTetheringManager` — capability probe, config write,
      start/stop, progress + failure status → message translation, client list
- [S] `wifidirect.py`: `WiFiDirectAdvertisementPublisher` legacy mode — advertisement options,
      status_changed handling, autonomous group formation, teardown
- [S] `hostednetwork.py`: `netsh wlan set hostednetwork` fallback
- [S] `manual.py`: observe an OS-created hotspot, recover SSID + passphrase
- [S] `adapterinfo.py`: ctypes `GetAdaptersAddresses` / `GetBestInterface` / `GetIpNetTable`
- [S] `ipdetect.py`: runtime serving-IP detection, scoring, re-validation
- [S] `capabilities.py`: adapter support matrix + `Diagnosis` with manual steps
- [S] `registry.py` + `manager.py`: ordered selection, retry, lease, watchdog, idempotent stop
- [S] `fake.py` + `tests/fakes/winrt`: everything above exercisable offline
- [S] `scripts/phase1_hotspot_poc.py`: one command, works on Windows and off it
- [R] tests against recorded `ipconfig` / `netsh wlan show drivers` / adapter dumps
- [L] **Gate:** laptop advertises an SSID; Android + iPhone join; `arp -a` shows both; the PoC
      prints the detected serving IP with no hardcoding; kill-switch and auto-stop work

## Phase 2 — Server, auth, file operations
> `[S]`/`[R]` tier PASSED 2026-12-31: 647 tests, ruff clean, 105 checks over a real socket, and the
> built wheel installs and serves. Record + live-gate steps: `docs/PHASE2_RESULTS.md`.
> Do not start Phase 3's `[L]` work until Phase 1's and Phase 2's live gates are recorded.
- [S] `server/fs.py` jail + traversal/reparse fuzz suite
- [S] `db.py` — WAL, one connection per thread, schema v1, forward-only migration
- [S] browse · upload · download · rename · move · delete→trash · mkdir · search
- [S] resumable chunked uploads with per-part SHA-256 + assembly
- [S] `Range`/`206` downloads, media streaming, ETag/Last-Modified
- [S] PIN auth, `scrypt`, roles, rate limiting, cool-down, CSRF, security headers
- [S] mobile-first UI with all assets in `static/` (asserted: zero external URLs in templates/static)
- [S] waitress under TLS-off, port selection, `--headless` CLI
- [S] packaging guards — every `src` dir is a real package, web assets declared as package data
- [L] **Gate:** phone joins hotspot → logs in → uploads 2 GB video (hash matches) → downloads it
      back → rename/delete/mkdir work; airplane-mode laptop the whole time

## Phase 3 — GUI and QR
- [S] main window, state machine mirroring orchestrator, tray, notifications
- [S] two QR codes (Wi-Fi join + server URL) regenerated on any change
- [S] connected clients, live speed graph, free disk space, log viewer, Diagnostics dialog
- [S] all work off the UI thread; offscreen-Qt smoke test (instantiate + drive signals)
- [L] **Gate:** cold start → click Start → both QRs scannable by Android and iPhone → first
      upload begins without leaving the GUI; window close keeps a transfer alive

## Phase 4 — Installer
- [S] PyInstaller one-folder spec, `collect_all`, hidden imports, `--smoke` gate on frozen exe
- [S] Inno Setup 7 script: shortcuts, firewall component, UAC dialog, clean uninstall
- [S] `build.ps1` producing `dist/FileHubNas/` + `Output/FileHubNAS-Setup-x.y.exe`
- [L] **Gate:** install on a clean Win11 VM as a standard user → app runs → uninstall leaves the
      shared folder and (by default) settings intact, no orphan firewall rule

## Phase 5 — Optional
- [ ] SMB share restricted to the hotspot subnet (opt-in, own doctor page)
- [ ] HTTPS with a locally generated CA + QR-guided profile install
- [ ] mDNS hostname (`filehubnas.local`), thumbnails, multi-share, bandwidth cap presets

## Standing acceptance test (run at every phase boundary)
1. Laptop: Wi-Fi radio on, **airplane mode / ethernet unplugged**, no internet.
2. Start hotspot from the GUI; scan the Wi-Fi QR with an Android phone and an iPhone.
3. Both obtain an address; scan the URL QR; log in with the PIN.
4. Android uploads a file as large as comfortably fits (`dd`-made 4 GB `bigfile.bin`,
   SHA-256 printed on the phone first). Kill the app mid-upload, reopen, resume, complete.
5. iPhone downloads the same file back to Files; compare SHA-256.
6. `pytest` green, `--doctor` green, no orphaned hotspot or firewall rule after quit.
