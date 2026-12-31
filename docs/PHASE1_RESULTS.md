# Phase 1 results — hotspot subsystem

**Status: automated gate PASSED (233 tests in ~9s, Linux). Live gate PENDING — needs your laptop.**

```
python3 -m pytest tests/ -q                 # 233 passed in ~9s
python3 -m ruff check src tests scripts     # All checks passed!
python3 -m filehubnas.cli --smoke           # exit 0: imports/QR/secrets all work
python3 scripts/phase1_hotspot_poc.py --doctor      # capability report (rc 3 here = no radio)
python3 scripts/phase1_hotspot_poc.py --simulated   # 6 scripted scenarios, 0 mismatches
python3 scripts/phase1_hotspot_poc.py --backends    # 8 cases through the production classes
```

## What was built

| File | Purpose |
|---|---|
| `hotspot/contracts.py` | enums, `Config`/`Lease`/`Capability`/`Status`, `HotspotError` with `hint` + `manual_steps`, `HotspotBackend` protocol |
| `hotspot/winrt_imports.py` | the single WinRT seam: 1.x/2.x/3.x module names, `api()`, `run_async()` blocking bridge, `enum_label()` |
| `hotspot/adapterinfo.py` | ctypes `GetAdaptersAddresses` with a layout self-check, `ipconfig /all` parser, iproute2 provider, ARP table reader |
| `hotspot/ipdetect.py` | scored runtime address detection, bind verification, `Watcher` for renumbering, phone-side static-IP text |
| `hotspot/tethering.py` | backend 1 — `NetworkOperatorTetheringManager` |
| `hotspot/wifidirect.py` | backend 2 — `WiFiDirectAdvertisementPublisher` legacy mode |
| `hotspot/hostednetwork.py` | backend 3 — `netsh wlan` hosted network |
| `hotspot/manual.py` | backend 4 — observe the OS hotspot, read SSID + key back |
| `hotspot/capabilities.py` | support matrix → `Diagnosis.as_text()` / `.as_dict()` |
| `hotspot/registry.py` | ordered selection policy (join-and-go beats "supported") |
| `hotspot/manager.py` | fallback loop, verification, events, watchdog, guaranteed teardown |
| `hotspot/fake.py` | simulated radio environment for the offline tier |
| `net/subprocessutil.py` | argv-only command runner, OEM codepage decoding, `is_elevated` |
| `qr/payload.py` | `WIFI:` + URL payloads, ASCII + PNG rendering |
| `config.py` | persisted preferences + first-run passphrase/PIN generation (PINs never stored) |
| `cli.py` | `--doctor/--json/--smoke/--headless --run-seconds`, stable exit codes 0/2/3/4/5 |
| `logging_setup.py` | rotating file log + ring buffer for the GUI + a console handler that survives a closed stderr |
| `scripts/phase1_hotspot_poc.py` | the one command you run on the laptop |
| `tests/fakes/winrt/` | a fake projection mirroring the real API shape and failure modes |

## Verification tiers and what each proves

**[S] Simulated — 233 automated tests, all green here.** Not mocks of the code under test: the fake
`winrt` package sits at the same import path, so `TetheringBackend` runs its real state machine,
its error translation and the real `ipdetect` scoring against it. Coverage highlights:

- every `TetheringCapability` and every `NetworkOperatorTetheringOperationStatus` value maps to a
  distinct `ErrorKind` with a hint and manual steps (7 parametrised cases)
- `ALREADY_STARTED` adopts a foreign hotspot and **stop() must not tear it down**
- SSID/passphrase are written *before* start, and Windows' read-back wins if the driver ignored us
- hung WinRT call → retryable `TIMEOUT` + cleanup stop attempted
- legacy-mode flag rejected by the driver → `DRIVER_UNSUPPORTED`, publisher released
- no address after `start()` → `DEGRADED`, never a false `RUNNING`
- manager: skip-if-unsupported, fall-through, crash isolation, most-actionable-error selection,
  teardown sweep of backends we lost track of, idempotent stop, context-manager guarantee
- events: a raising GUI listener cannot break the hotspot
- QR: delimiter escaping, `H:false`, both codes regenerated per lease

**[R] Recorded — real Windows output replayed.** `tests/fixtures/ipconfig_*.txt` are verbatim-shaped
`ipconfig /all` dumps; the tests assert the hotspot interface beats the station interface, that
Hyper-V's default switch is not chosen, and that the `vEthernet`/Bluetooth/loopback noise is scored
correctly. `fakes/commandrunner.py` replays `netsh wlan show drivers`, `show hostednetwork`,
`show profile key=clear` and `arp -a`.

**[L] Live — the gate below. Cannot be run in this environment (RISKS.md R13).**

## Bugs found while building Phase 1

These were caught by the tests/linter rather than by a user, which is the argument for the tiers:

1. `"Not started"` contains the substring `"started"` — the hosted-network backend would have
   adopted a dead network and never issued `set hostednetwork`. Now an equality-shaped check.
2. `127.0.0.1` satisfies `IPv4Address.is_private`, so a naive filter would have bound the server to
   loopback and printed a QR nobody can open. Loopback/multicast/unspecified are now excluded.
3. `ipconfig /all` pads labels with dot-runs (`IPv4 Address. . . . :`); the fallback parser matched
   nothing until keys were normalised, and headings carry an adapter class (`Wireless LAN adapter
   Wi-Fi`) that had to be stripped to be interchangeable with iphlpapi.
4. A tethering probe treated "no Wi-Fi Direct adapter" as "radio off", which would tell a user with
   a driver-blocked card to go turn their radio on. Now those two diagnoses stay separate.
5. WinRT status values arrive as enum members, `IntEnum` members or bare ints depending on
   projection; `enum_label()` resolves all three so an error never degrades to "status 4".
6. A global find-replace had made the registry key reader return the SSID as the password — found
   by `ruff F821`, which is why the lint pass is part of the gate rather than optional.
7. `logging.StreamHandler(sys.stderr)` freezes the stream: once the harness (or a `--noconsole`
   build) closes or replaces it, every later record prints "--- Logging error ---". Now a
   `ConsoleHandler` that looks `sys.stderr` up per record and drops writes that fail.
8. `ManualBackend.observe()` polled for 2.5s on a read-only look at an existing hotspot, taxing
   every manager test. It now takes a single pass, and waits only in `start()` **and only when
   Windows has actually advertised an SSID** — waiting for a switch nobody flipped is pure latency.
   Suite time: 82s → 9s.
9. `detect_with_retry(timeout=0)` silently meant "wait 0.5s" because of a `max()` floor; the floor
   is gone and `0` now means one pass, which is what the read-only callers need.
10. `get_default_async()` answering `None` was being read as "radio off". A missing Wi-Fi Direct
    *capability* is a different diagnosis from a missing radio, and the two now stay separate —
    otherwise a driver-blocked card gets told to go check its airplane mode.

## Design decision worth flagging

Wi-Fi Direct legacy mode gives the phone **no address**. Rather than only documenting that, the
default addressing policy puts a fixed **169.254.137.1/16** on the virtual adapter: a phone that
fails DHCP self-assigns inside the same /16, so ARP and TCP work with *no* phone-side settings.
This is why the requirement "detect the hotspot IP at runtime, do not hardcode it" is load-bearing —
that address is chosen and verified per start, and the QR is built from whatever was detected.
`Addressing.STATIC` (192.168.137.1/24 + on-screen instructions) remains available as a fallback for
phones that refuse link-local.

---

## Live gate — run this on the Windows 10/11 laptop

Copy the whole transcript back to me; `--doctor` output is what makes the next fix precise.

### A. Baseline (no admin needed)
```bat
cd C:\path\to\FileHubNas
py -3.11 -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
python scripts\phase1_hotspot_poc.py --doctor
```
- [ ] `Wi-Fi adapters` lists your card (not `NONE FOUND`)
- [ ] `Radio on` = yes
- [ ] `Tethering capability` recorded (`enabled` / `device-not-capable` / …)
- [ ] `Hosted network` yes/no noted — both are fine, it decides the fallback chain
- [ ] `Recommended backend` names at least one method

### B. Start a real hotspot
```bat
python scripts\phase1_hotspot_poc.py --live --serve --hold 120
```
- [ ] It prints `HOTSPOT UP` with a **detected IP** and the `detected via` reason
- [ ] The `candidate interfaces considered` table shows why the winner won
- [ ] Settings → Mobile hotspot shows the SSID Windows actually used (must match the printed SSID)
- [ ] Two ASCII QR codes appear; `build\qr\wifi.png` and `url.png` exist
- [ ] `ipconfig /all` shows a new `Local Area Connection*` / Wi-Fi Direct adapter with that IP
- [ ] Ctrl-C exits and the hotspot disappears (no orphaned AP)

### C. Android phone (12+)
- [ ] Camera scans the Wi-Fi QR → *Connect to* `FileHubNAS-…` → joins without typing
- [ ] Phone gets an address (`Wi-Fi → network details → IP address`), screenshot it
- [ ] Browser opens the URL QR → JSON with `"ok": true` and `"server_ip"` matching the laptop
- [ ] Laptop prints `+ request from 192.168.x.x` (or `169.254.x.x` in the Wi-Fi Direct path)
- [ ] Airplane mode **on the laptop's station adapter**, internet still working on the phone's SIM
      → the transfer above must still succeed (proves it is genuinely offline)

### D. iPhone (15+/iOS 17)
- [ ] Camera scans the Wi-Fi QR → *Join* prompt appears
- [ ] Safari opens the URL QR → same JSON
- [ ] Note the address class: if it is `169.254.x.x`, that is the link-local policy working —
      record it, because it decides whether Phase 2 needs the static-IP helper screen

### E. Throughput and size probe (the "GBs" part of the acceptance test)
```bat
fsutil file createnew build\4gb.bin 4294967296
```
- [ ] Record link layer from `netsh wlan show interfaces` (radio type, channel, receive/transmit rate)
- [ ] In a later phase this file moves over the link; for Phase 1, measure raw reachability only:
      `curl -o NUL http://<detected-ip>:8471/` from the phone and note the time
- [ ] Note distance/signal: one room, one wall, two walls — throughput expectations depend on it

### F. Adversarial / regression checks
- [ ] With the hotspot up, run `--live` a second time: it must adopt, not error, and the first
      process must keep working
- [ ] Turn the Windows hotspot on **before** running `--live`: backend 1 should adopt it and
      `stop()` must leave it running (the app does not own it)
- [ ] Run as a standard user (no admin) on a machine with no profile: expect Wi-Fi Direct degraded
      with instructions, not a stack trace
- [ ] Toggle airplane mode while it is running: `--live` must report `radio-off` with the manual steps

## What still cannot be verified from here

| Item | Why | How it gets closed |
|---|---|---|
| Real driver behaviour | no radio in this sandbox | gate B/C/D on your laptop |
| iOS/Android QR join prompts | no device | gate C/D |
| `GetAdaptersAddresses` struct layout on your build | code self-checks and falls back to `ipconfig`, but only Windows proves it | `--doctor` output; if it warns "struct layout unexpected", paste it |
| Tethering from an unpackaged app (R2) | possible capability gate | gate B; if it fails, we add an app manifest with `wifiControl` |
| Actual multi-GB throughput | no link | Phase 2 acceptance test |

## Next

Phase 1's live gate is the only thing outstanding. Two useful replies from you:

1. the **`--doctor` transcript**, which tells me which backend your hardware will take and whether
   Phase 2 must build the static-IP helper screen; and
2. the **`--live --serve` transcript** plus what the phones showed.

With those, Phase 2 (Flask + waitress + auth + resumable uploads + the mobile UI) starts against a
known-good link instead of an assumed one.
