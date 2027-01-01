# Phase 2 results — server, auth, file operations

Recorded 2026-12-31. Scope: everything between "a folder exists" and "a phone can browse, upload,
download, rename, move and delete it over the hotspot", plus the access control in front of it.

## What was built

| Module | Responsibility | Why it is split this way |
| --- | --- | --- |
| `db.py` | WAL SQLite, one connection per thread, `transaction()` helper, schema v1 + forward-only migration | The resumable-upload journal and the login throttle both have to survive a crash or a restart, so they need a real database rather than settings.json |
| `security/pin.py` | scrypt hashing, self-describing hash format, verification with a parameter floor | Offline brute force against a copied `settings.json` is the realistic attack on a 6–12 digit PIN |
| `security/ratelimit.py` | per-IP **and** per-identifier backoff, persisted | A restart must not reset a brute-forcer's counter |
| `security/csrf.py` | session issue/revoke, double-submit token, `Origin` + `Host` checks | The `Host` check is the DNS-rebinding defence; a token alone does not stop it |
| `server/fs.py` | `VirtualPath` → real path choke point, `Jail`, trash-not-delete | One function decides whether a path is inside the share, so no route can forget to ask |
| `server/uploads.py` | resumable chunked upload, part hashes, assembly + verification | Re-uploading a 2 GB video because part 400 failed is the thing that would make the app unusable |
| `server/ranges.py` | `Range`/`206`, ETag, `If-None-Match`/`If-Modified-Since` | Video playback in a phone browser cannot start without byte ranges |
| `server/security.py` | request-level identity, gate ordering, security headers | So the policy is testable without a Flask test client, and every route applies the same order |
| `server/app.py` | Flask routes + waitress launcher | Blob streaming and auth are the only places where route shape matters |
| `server/templates`, `server/static` | mobile-first browser fallback UI | The phone is the client that reliably exists; the desktop GUI is Phase 3 |

## Verification tiers

Same convention as Phase 1: `[S]` simulated (runs anywhere, in CI), `[R]` recorded output,
`[L]` live hardware. The tags say **how** something is proven, not whether it is done.

```
python3 -m pytest tests/ -q          # 647 passed, 1 skipped
python3 -m ruff check src tests scripts
python3 scripts/phase2_server_smoke.py   # 105 checks over a real socket
```

| Result | Value |
| --- | --- |
| Unit/integration suite | 647 passed, 1 skipped, ~31 s — 389 Phase 2 + 259 Phase 1-era (12 cover
  `--serve-only` / PIN / port-conflict, 19 check this document and the README against code) |
| Lint | ruff clean over `src`, `tests`, `scripts` |
| Live-socket smoke | 105 checks, 0 failures |
| `--smoke` | rc 0 |
| Wheel build | installs and serves; templates + static assets present |
| `[L]` gate | **pending** — needs the laptop + phone |
| Docs contract | `tests/test_docs_contract.py` — commands, flags, ports and the README images are
  checked against the parser and the printer, not against memory |

### Why a second tier exists when the suite already passes

Flask's test client runs the app in-process, which means it cannot prove that waitress accepts our
configuration, that a `Range` response survives a real HTTP stack, or that a multi-part upload works
over an actual connection. The live script also caught three bugs the test client masked — listed
below as items 8–10 — so the two tiers are not redundant. The socket tier has since caught three more
that the test client hides: a port already in use (item 21), a sign-in gate that behaved differently
once cookies were real (item 24), and the destination checks in item 26.

## Bugs found while building Phase 2

Ordered by what they would have cost in the field. Each one had a test written against it after the
fix, and the test is what keeps it dead.

1. **`Range` never worked at all.** `ranges._SINGLE` still required the `bytes=` prefix that the line
   above had already stripped, so every range header parsed to `None` and every request served the
   whole file as a 200. Video scrubbing, seek-ahead and resumed downloads would all have been broken
   with **no error anywhere** — the failure mode is "playback is janky and nobody can tell you why".
2. **A read-only PIN could delete files.** `gate()` verified the CSRF token, the `Origin` and the
   `Host`, and never checked the role. Worse, the whole app ran against one writable `Jail`, so the
   role check was the *only* thing between a guest and `delete`. Fixed twice over: every mutating
   route checks the role, and the read path is handed a `read_only=True` jail so a route that forgets
   the check physically cannot write.
3. **The entire file listing was unauthenticated.** `/api/fs`, `/api/stat`, `/api/search`,
   `/api/trash` and `/api/clients` did not require a session. Anyone joined to the hotspot could read
   the folder tree — the jail stopped escapes outside the share and nothing stopped strangers inside
   it. Caught by a logout test. Fixed with one `before_request` gate over an **allow-list** of public
   endpoints, so a route added in Phase 3 is private by default.
4. **`hash_pin(profile=STRONG)` raised on every real machine.** `hashlib.scrypt` defaults `maxmem` to
   OpenSSL's 32 MiB and the production profile (n=2¹⁵, r=8) needs 128·N·r = 32 MiB exactly, so first-run
   PIN creation would have crashed with `[digital envelope routines] memory limit exceeded`. No test
   caught it because every test hashed with a smaller profile — which is why the fix came with a
   `CI` profile that sits *at* the verification floor instead of a bypass flag.
5. **`filehubnas.security` was not in the wheel.** `find_packages()` skips a directory with no
   `__init__.py`; the suite passed because tests import from a source tree. The installed app would
   have crashed at login. `namespaces = false` is now explicit so this fails the build rather than
   shipping quietly.
6. **Templates and static assets were not in the wheel either** — no `[tool.setuptools.package-data]`
   section existed, so the installed app died on the first `render_template()`. Verified by installing
   the built wheel and serving from it rather than from `src/`.
7. **`move()` into the folder a file is already in created a duplicate.** The unique-name logic fired
   and produced `clip (2).dat` beside the original. Drag-onto-the-same-folder is the most common
   accidental move, so this was silently forking the user's files. Now a no-op, decided by
   `(st_dev, st_ino)`; the genuine collision case still renumbers.
8. **`delete("/")` was a 500.** It reached `shutil.move(root, root/.filehub-trash/<root>)` — a
   directory moved into its own subtree. Root delete/rename/move/copy are now refused before any
   filesystem work; a refusal must not depend on the state of the tree.
9. **`Origin` comparison ignored the port**, so `http://192.168.137.1:8766` was treated as this app,
   and **`Host` port enforcement was dead code** behind two `return True` paths.
10. **`login_attempts` bucket keys could contain the PIN.** `_pin_bucket` *documented* "never stores
    the secret" and returned the identifier verbatim. One caller passing the guess — exactly what a
    login route under pressure does — would have written every attempted PIN into the table the GUI
    renders. Now the label is separate and everything else is digested.
11. **Non-dict JSON bodies crashed every mutating route** (`[]`, `"docs"`, `null` → `AttributeError`
    → 500). One `body()` helper now rejects a non-object as a 400.
12. **A missing `path` defaulted to the share root**, so a truncated `{"path": ""}` arriving at
    `/api/delete` meant "delete everything". An absent path is now a client error.
13. **A 416 had no `Content-Range`** (`RangeError` carried no size, and the in-route handler was
    returning a tuple that could not take headers), so a client resuming a file that had shrunk could
    not learn the real size.
14. **`deny()` returned either a `Response` or a tuple**, which made it impossible for a handler to add
    a header to its own error, and returned HTML-ish text for API paths based on a mimetypes guess.
15. **Descriptor lifetime in the download route.** The first version `os.dup()`'d the fd and closed the
    original in an error path, leaking one descriptor per aborted download. A phone backgrounding the
    browser mid-transfer is the normal case, so this exhausts the process and the share stops being
    readable. Now one fd, owned by the file object, closed by the generator's `finally`.
16. **The transfer-log `INSERT` had 9 placeholders for 10 columns**, so every *successful* multi-GB
    upload threw on completion.
17. **Trash used a second-resolution timestamp** — two deletes in the same second (double-tap, or a
    retry after a timeout on a flaky link) overwrote each other: silent data loss in the one place
    whose purpose is recoverability.
18. **A `TEST`-profile hash verified as False through the login path**, because `verify_and_throttle`
    calls `verify_pin()` without `allow_weak`. Resolved by deleting the ambiguity rather than threading
    a bypass flag: `CI` sits at the floor, `TEST` stays below it and is used only by the test that
    asserts a weak stored hash is refused.
19. **`_reject_reserved()` ran after the existence/parent checks**, so a probe against
    `/.filehub-upload` reported `NotFound` where it should report refusal — and the refusal was then
    reachable only by accident.
20. **The browser header lost *Sign out* off-screen at 390 px.** `.bar` was one unwrapped flex line
    holding the title, the role badge and two buttons; on the phone-sized viewport this app exists for,
    the only control that ends a read-write session was unreachable. Found by rendering the header at
    its real width for the README (`.bar` now wraps, buttons may shrink, and the *badge* is what
    disappears under 25rem). Locked by
    `test_the_header_cannot_lose_a_button_to_a_narrow_viewport`, which fails if `flex-wrap: wrap` goes.
21. **A second instance printed a raw traceback.** `waitress.create_server()` binds eagerly, so
    `OSError: [Errno 98] Address already in use` escaped from `_start_server` and the run died with a
    stack trace naming nothing useful — the likely cause being autostart plus a manual launch. It now
    reports the address it could not bind and returns 5, and `--headless` tears the hotspot down
    instead of advertising an SSID that leads to no service (three tests, using a socket that really
    holds the port rather than a mocked `OSError`).
22. **The README told Linux and macOS users to run `--headless`, which cannot work there.** `--headless`
    drives the hotspot state machine and exits 2 with no radio, so the documented "try it now" command
    failed on two of three platforms. `--serve-only` exists for that job and defaults to 127.0.0.1,
    because with no hotspot the app has no idea who else can reach the port.
23. **Docs quoted ports the app never binds** (8765/8791, the test harness's own choices) in steps a
    reader follows with a browser. Corrected to `appinfo.DEFAULT_PORT` = 8471 everywhere a URL is
    shown, and `tests/test_docs_contract.py` now fails if a documented `localhost` URL uses anything
    else, if a doc names a flag the parser does not have, or if the printed first-run output drifts
    from the block in [`INSTALL.md`](INSTALL.md).
24. **`/api/login` checked nothing at all.** It is the one mutating route with no session, so there is
    no CSRF token to validate — and it was simply exempt. The throttle buckets by client IP, so a page
    open in the victim's own browser could POST guesses from their address and put *them* into the
    15-minute cool-down on their own share: lock-out without ever reading a file. It now refuses a
    cross-origin, cross-site (`Sec-Fetch-Site`) or foreign-`Referer` sign-in **before** `login()` runs,
    so a refused attempt costs the real user nothing, and it answers the same way whether the PIN was
    right (no oracle). Clients that send no browser headers — curl, the smoke script, the desktop app —
    still sign in, or the live gate would break for a policy no browser triggers.
25. **A same-named upload destroyed the file already there.** `assemble` finished with
    `os.replace(staging, target)`, which silently replaces: re-picking `IMG_0042.jpg` from a phone — the
    ordinary case, not an attack — deleted the laptop's copy with nothing in the trash, in an app whose
    rule everywhere else is that delete means move-to-trash. It is the only silent data-loss path left in
    the API. Collisions now renumber (`IMG_0042 (2).jpg`), decided at assemble — the only moment the
    answer is trustworthy, since the name can be taken while parts arrive — and the renamed destination
    is written back to the upload row so a later resume, or a restart mid-transfer, reports the same
    path. The row update says `dest_virtual`: the column name, guessed as `dest`, was a `sqlite3.
    OperationalError` caught only by the new test.
26. **A bad `dest` was discovered after the whole file had been transferred**, and the phone UI never
    sent one at all. `begin` accepted `dest: "/docs"` (a folder) and `assemble` died with
    `[Errno 21] Is a directory` — minutes of hotspot, battery and patience spent to learn the client
    meant something else; a destination folder that did not exist became a *file* with slashes in the
    name. `begin` now refuses both before accepting a byte (`check_destination`), and `app.js` sends
    `dest` for the folder being browsed, which fixes "upload from inside photos/2026 and it lands at the
    share root, so the folder I am looking at stays empty". Renumbering is announced on the queue card
    ("saved as …"), because silence reads as a successful overwrite. `/api/move` still takes `dest` as a
    directory and `/api/upload/begin` takes it as the final path — that inconsistency is documented
    rather than renamed, because the wire contract for uploads is already in the database.
27. **`ensure_first_run_secrets()` re-issued the PINs on every call.** Every restart changed the user's
    PIN while the QR code already handed to a guest kept working. PINs are now hashed once at first run
    and never regenerated implicitly; `reset_pins()` is explicit and revokes live sessions.

## Design decisions worth flagging

- **Two jails over one folder.** The role check and the filesystem capability are independent layers.
  The route variable is named `rw`, so "this handler writes" is visible at the call site rather than
  implied by a helper's return value.
- **One jail-exception → status table**, not a `try/except` in each route. The mapping *is* the policy
  (an `EscapeAttempt` must never become a 500 with a path in it) and policies belong in one place. It
  also means `NotADirectoryError` and friends are translated, so an `OSError` message — which contains
  a real path — cannot reach a client.
- **The verification floor is not configurable and has no bypass.** A build that ever shipped a lighter
  hash converges on `STRONG` at the next successful sign-in (`_upgrade_hash`), so a weak hash is
  self-healing instead of a permanent downgrade or a support ticket.
- **Upload resumption is keyed on `(session, filename, size, mtime)`, not on a client-generated id.**
  A phone that loses the tab loses the id. Re-beginning the same file returns the existing session and
  the list of parts still missing; an *assembled* upload does not shadow a new one.
- **Assembly verifies the declared size and the whole-file hash before `os.replace`**, and stages inside
  the same share, because `os.replace` is only atomic within one filesystem.
- **`suggest_chunk_size` returns `max(BDP × 2, bandwidth × 0.75 s)`, clamped.** The original
  BDP-only formula gave 256 KiB — the floor — for four of six realistic hotspot measurements, so the
  "adaptive" chunk size was a constant and a 4 GB video on a 250 Mbit link meant 16,000 `fsync` calls.
  A part has a fixed cost beyond wire time (HTTP request, SHA-256 pass, fsync, SQLite write) that pure
  BDP sizing cannot see; the target-seconds term is what pays it back. Result: 256 KiB at 2 Mbit,
  732 KiB at 8 Mbit, 4.8 MiB at 54 Mbit, 16 MiB on a fast LAN — still small enough that a lost part is
  cheap to resend on the slow end where phone sleeps actually happen.
- **No `X-Frame-Options`-only defence.** CSP carries `frame-ancestors 'none'` too, because the QR
  screen is the thing worth clickjacking.
- **The UI is a real browser fallback, not a stub**, and is asserted to have zero external URLs —
  the whole premise is working with the internet connection off, so one CDN reference would render a
  broken shell on exactly the machine the app is meant to rescue.

## Live gate — run this on the Windows 10/11 laptop

The `[S]`/`[R]` tier is green; nothing below is proven until it runs on the hardware.

```
pip install ".[windows]"          # see docs/INSTALL.md; the extra is the WinRT projections
filehubnas --headless --folder C:\Users\<you>\FileHubNAS --run-seconds 600
```

Steps 3–9 below can also be run without any radio, on Linux or macOS, with
`filehubnas --serve-only --folder <path> --allow-lan` and a phone on the same Wi-Fi — which proves the
auth, jail, upload-resume and `Range` behaviour on real hardware, and proves nothing about the hotspot.

First run prints both PINs once; `settings.json` stores only scrypt hashes. Then, from the phone:

1. Join the hotspot via the QR code (or the printed SSID/passphrase).
2. Open `http://<detected IPv4>:8471/` — no port forwarding, no DNS, no cloud. Use `--port`
   and match it here if you changed it; the app prints the URL with the address it actually
   detected, so read it from the terminal rather than typing this one.
3. Sign in with the **read-only** PIN. Confirm you can list and download, and that upload is refused.
4. Sign in with the **read-write** PIN. Confirm mkdir / upload / rename / move / delete→trash.
5. Upload a ≥2 GB video. Mid-upload, put the phone to sleep for 30 s, then wake it. **It must resume
   from the last part, not restart.** Compare the whole-file SHA-256 afterwards.
6. Play a large MP4 in the phone browser and scrub to the middle. It must seek, not stall — that is
   `Range` working on the real stack.
7. Reveal the deleted file in `.filehub-trash` inside the share, and confirm nothing was ever removed
   permanently.
8. Turn the laptop's Wi-Fi off and on, and confirm the address the app prints follows the new lease
   instead of the cached one (R11).
9. Kill the process mid-`assemble`, restart, and confirm no partial file is visible at the destination.

Then the adversarial pass, which is quick with a browser and a `curl`:

```
curl -H "Host: evil.example"      http://<ipv4>:8471/api/fs?path=/     # expect 421
curl -b "fh_session=<stolen>"      http://<ipv4>:8471/api/fs?path=/     # expect 401 (cookie is HttpOnly, so this is really "after a revoke")
curl -X POST -H "Origin: http://evil.example" -H "X-FileHub-Token: <token>" \
     -b "fh_session=<session>"     http://<ipv4>:8471/api/delete        # expect 403
curl "http://<ipv4>:8471/blob/../../Windows/win.ini"                    # expect 400/403/404, never the file
```

**The README images are generated illustrations, not captures.** There is no browser in this
container (no Chromium, and the download hosts are unreachable), so nothing here can take a real
screenshot of the UI. `scripts/render_ui_mocks.py` instead reads the palette from the shipped
`app.css` and the labels from the templates, and each image is captioned as an illustration; the guide
tells a user how to produce real captures. It is honest because it has to be — those renderings are
what exposed bug 20.

## What still cannot be verified from here

- **Anything about the Windows filesystem.** Reparse points, junctions, ADS, drive-letter vs UNC
  prefixes, one-drive symlink semantics, and NTFS's stripping of trailing dots and spaces on the
  *actual* syscall path. The jail's Windows-specific branches are written and unit-tested through
  fakes; the OS is the only real judge. `strict_links=True` on an app-created folder refuses **any**
  regular file with `st_nlink > 1`, including links inside the share, because `st_nlink` cannot say
  which name is the escape and `realpath` cannot detect a hardlink at all — there is no canonical
  location for a hardlinked file. What bounds that trade-off is that remote clients have no API to
  create links.
- **TLS (Phase 4).** Everything here is HTTP-on-LAN; the PIN crosses the air in the clear until TLS is
  on, which is why the hotspot key is the outer layer and the PIN hash floor is not negotiable.
- **SMB (Phase 4).** Deliberately untouched: it is a second, much larger attack surface and the browser
  path already covers the phone.
- **Real throughput.** A 2 GB resume over the laptop's actual radio with its actual driver, next to a
  real AP with real interference. The chunk-size logic is a formula; the formula's inputs are guesses
  until measured.

## Next

Phase 3 — PyQt GUI, QR rendering to screen and file, tray/idle-stop. Before Phase 4 hardcodes it in the
PyInstaller spec and the Inno Setup script, one open question for the user: the repository folder is
`FileHubNas` while the product name is `FileHubNAS`. Renaming is cheap now and annoying later.
