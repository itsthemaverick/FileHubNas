# Installing FileHubNAS

Three ways in, depending on what you need:

| I want to… | Go to |
|---|---|
| run it on the Windows laptop that will share files | [Install on Windows](#install-on-windows) |
| look at the code / send a patch / develop on Linux or macOS | [Install from a clone](#install-from-a-clone) |
| install it on a laptop that has **no internet at all** | [Offline install](#offline-install) |

There is no installer yet. The `.exe` and the Inno Setup package are Phase 4 (see
[`PLAN.md`](../PLAN.md)); until then everything below installs from source with `pip`, which is the
same code the installer will later bundle.

Everything here was run and checked on this repository at the commit you are reading. Where a step
cannot work on your OS, the section says so instead of assuming.

---

## Requirements

- **Python 3.11 or newer** — pinned by `requires-python` in `pyproject.toml`, and the code uses
  3.11-only syntax. Check with `python3 --version` / `py -3.11 --version`.
- **To actually share over a hotspot: Windows 10 1809+ or Windows 11** with a Wi-Fi adapter that can
  be an access point. This is a hard requirement of the *feature*, not of the install — the server
  runs fine without a radio ([`--serve-only`](#first-run)).
- **A desktop PC needs a Wi-Fi card or a USB dongle.** Most do not. This is the single most common
  reason Phase 1's backends refuse to start — see [`RISKS.md`](../RISKS.md) R1, and `--doctor` will
  tell you.

Runtime dependencies: Flask, waitress, qrcode, Pillow. PyQt5 is also listed because Phase 3's GUI
needs it; on a headless box it is dead weight but harmless, and it is a hard dependency of
`pip install .` today.

```
Flask >= 3.0        waitress >= 3.0      qrcode >= 7.4
Pillow >= 10.2      PyQt5 >= 5.15.9      winrt-* (Windows only, optional extra)
```

---

## Install on Windows

Use a **venv**, not the system Python: the app writes to its own data directory, but you want to be
able to delete it without wondering what else shared that interpreter.

Open PowerShell (ordinary user — no elevation needed to install):

```powershell
git clone https://github.com/itsthemaverick/FileHubNas
cd FileHubNas

py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1

pip install ".[windows]"
```

`[windows]` pulls the PyWinRT projections for the tethering / Wi-Fi Direct APIs. **Do not skip it**
if you want the hotspot; without it `--doctor` reports no usable backend and `--headless` exits 2.
Plain `pip install .` is the right choice if you only want the HTTP server (`--serve-only`).

If PowerShell blocks the activation script:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Verify, then run:

```powershell
filehubnas --version     # FileHubNAS 0.1.0
filehubnas --smoke       # JSON self-test; exit code 0 means every component imported and worked
filehubnas --doctor      # which hotspot method this machine supports, and why
filehubnas --headless --folder D:\SharedWithPhone
```

`--headless` starts the hotspot, prints both PINs **once**, and prints the URL. To stop it, Ctrl-C —
it always stops the radio it started, including on an unhandled error
([`docs/PHASE1_RESULTS.md`](PHASE1_RESULTS.md)).

### The firewall, which `pip install` cannot do for you

The laptop is now a server, and Windows blocks inbound connections by default. `--install-firewall`
is Phase 4 and **currently exits 5 without touching anything** — it exists so that the exit code is
already part of the contract. Until then, add the rule yourself, once, from an **elevated** prompt:

```powershell
netsh advfirewall firewall add rule name="FileHubNAS-in-8471" dir=in action=allow `
    protocol=TCP localport=8471 profile=any
```

Remove it when you are done with:

```powershell
netsh advfirewall firewall delete rule name="FileHubNAS-in-8471"
```

Use the same number you passed to `--port` (default 8471). Without this rule the phones join the
hotspot and the browser spins: association is Wi-Fi, and the connection is TCP, and only one of
those is Windows' problem to solve.

---

## Install from a clone

What you want if you are reading or changing the code. Linux and macOS are fully supported for
everything except the radio, and the test suite is designed to run there.

```bash
git clone https://github.com/itsthemaverick/FileHubNas
cd FileHubNas
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate

pip install -e ".[dev]"          # -e so src/ is live; [dev] = pytest, ruff, mypy
pytest                           # 605 passed, 1 skipped (the skipped one needs a real radio)
ruff check src tests scripts
```

`-e` is an **editable** install: the console script points at your working tree, so edits take
effect on the next run. Without `-e`, or without any install, you can still run it straight from the
checkout:

```bash
PYTHONPATH=src python3 -m filehubnas.cli --serve-only --folder ~/public-demo
```

Nothing in the tests needs admin rights, a Wi-Fi radio, an internet connection, or a phone.

---

## Offline install

The premise of this app is a laptop with no internet. That is not the premise of `pip`, so pre-
download the wheels on a connected machine and carry them over on the same USB stick you would use
for the files.

On a machine **with** internet — note `--platform` and `--python-version`, which let a Linux box
fetch Windows wheels (verified: `pip download` with these flags selects
`*-cp311-cp311-win_amd64.whl`):

```bash
git clone https://github.com/itsthemaverick/FileHubNas
pip download -d fh-wheels FileHubNas/ --only-binary=:all: \
    --platform win_amd64 --python-version 3.11 --implementation cp
```

On the offline laptop:

```powershell
pip install --no-index --find-links F:\fh-wheels F:\FileHubNas
```

`pip download` resolves the whole dependency graph from the project metadata, so Flask, waitress,
qrcode, Pillow and PyQt5 all arrive in `fh-wheels`. Skip PyQt5 on a machine that will only ever run
`--serve-only` by downloading the requirements instead of the project:

```bash
pip download -d fh-wheels --only-binary=:all: --platform win_amd64 --python-version 3.11 `
    "Flask>=3.0" "waitress>=3.0" "qrcode>=7.4" "Pillow>=10.2"
```

---

## First run

```bash
filehubnas --serve-only --folder ~/FileHubNAS-demo
```

```
readonly PIN (shown once, not stored): 364275
readwrite PIN (shown once, not stored): 208041
FileHubNAS serving /home/you/FileHubNAS-demo
  http://localhost:8471/   (bind 127.0.0.1, add --allow-lan to reach it from other devices)
```

Four things in that output are deliberate and worth knowing before you are surprised by them:

**The PINs appear exactly once, ever.** `settings.json` stores only scrypt hashes, so there is no
"show me my PIN" — not in the CLI, not in the GUI, not in the database. Write them down, or run
`filehubnas --reset-pins` when they are lost. That command issues new ones **and revokes every
signed-in device**, because a session whose secret nobody remembers is a session nobody can account
for.

**`--serve-only` binds 127.0.0.1.** It has no hotspot behind it, so the app has no idea who else can
reach this port — a hotel network, a cafe. `--allow-lan` binds 0.0.0.0 when you do want other
devices, and `--bind <address>` picks a specific interface. `--headless` is the opposite case and
binds 0.0.0.0 by design: if a phone cannot reach it, it has nothing to do.

**The folder must already exist.** `--serve-only` on a missing folder exits 5 rather than creating
one: silently making an empty shared directory is how you end up publishing a path you never meant
to pick. `--folder` is remembered in settings, so you pass it once.

**Nothing here has TLS.** The PIN crosses your own Wi-Fi as text inside an HTTP request. On your
hotspot that is the whole design; on a LAN you do not own, treat `--allow-lan` as what it is. HTTPS
is Phase 5.

### From the phone

Same Wi-Fi (or the hotspot) as the laptop, then browse to the URL. On Windows `--headless` prints the
serving address and renders QR codes for both the network and the URL. On other systems, find the
address yourself:

```bash
filehubnas --serve-only --folder ~/demo --allow-lan --port 8471
ip addr       # Linux — look for the address on the interface your phone is joined to
ipconfig      # Windows
```

Then open `http://<that address>:8471/` and enter the **read-only** PIN to look, or the
**read-write** PIN to upload, rename and move to trash. The role is decided by which PIN you typed
and enforced in the filesystem jail, not just in the route table.

Uploads resume: kill the phone's Wi-Fi mid-transfer, come back, and the same upload continues from
the parts the server already has. That is the point of Phase 2 and it is covered by the live gate in
[`docs/PHASE2_RESULTS.md`](PHASE2_RESULTS.md).

Two rules about where uploads go, because both look like a bug when you meet them for the first time:

**A file is never replaced.** If `/photos/IMG_0421.jpg` already exists and you upload another
`IMG_0421.jpg`, the new one becomes `IMG_0421 (2).jpg` and the queue card says so. Nothing in this app
overwrites a file you did not delete first; if you want the old copy gone, delete it (it goes to
`.filehub-trash`, not to nothing) and upload again.

**Files land in the folder you are looking at.** Uploading from inside `photos/2026` puts the file
there. `/api/upload/begin` takes `dest` as the *complete* path of the new file — including the file
name — and refuses a `dest` that names a folder, or a folder that does not exist, at the moment the
upload starts rather than after the last byte has crossed the hotspot.

---

## Where your data goes

| On Windows | On Linux/macOS | What it is |
|---|---|---|
| `%LOCALAPPDATA%\FileHubNAS\settings.json` | `~/.local/share/filehubnas/settings.json` | SSID, hotspot passphrase, **scrypt** PIN hashes, share folder |
| `%LOCALAPPDATA%\FileHubNAS\filehub.db` | `~/.local/share/filehubnas/filehub.db` | sessions, resumable uploads, rate-limit windows, audit |
| `%LOCALAPPDATA%\FileHubNAS\logs\` | `~/.local/share/filehubnas/logs\` | rotating logs |
| your `--folder` | your `--folder` | the files themselves; default `~/FileHubNAS`, created on demand |

Set `FILEHUBNAS_DATA_DIR` to move the first three somewhere else — useful for a second instance on
one machine, which is exactly the case where you also need a second `--port`.

The hotspot passphrase is stored in cleartext because it has to be: it goes into a QR code. The PINs
are not, and never will be.

---

## Uninstall

```powershell
deactivate
pip uninstall filehubnas
Remove-Item -Recurse $env:LOCALAPPDATA\FileHubNAS      # settings + database, if you want them gone
```

Then remove the firewall rule as shown above.

**Your shared files are never touched.** They live in the folder you chose, not under any directory
the app owns — the same promise the Phase 4 installer makes about upgrade and uninstall paths.

---

## If it does not work

| Symptom | What is actually happening |
|---|---|
| `--headless` exits 2, "no backend available" | No radio, no driver support, or you installed without `[windows]`. Run `--doctor`: it reports each method and the reason it refused. |
| `--doctor` exits 3 on Linux/macOS | Expected. Exit 3 means "nothing on this machine can host an access point", not "broken". |
| `cannot listen on 127.0.0.1:8471` | A second instance (autostart plus a manual run). Stop it or use `--port`. |
| `share folder does not exist` | `--serve-only` refuses to invent a share. Create it or fix `--folder`. |
| Phone joins the Wi-Fi but the page never loads | The firewall rule (above), or you opened `localhost` on the phone — that is the phone talking to itself. Use the laptop's address. |
| `421 Misdirected Request` in a browser | The `Host` header is not an address the app recognises — DNS rebinding defence. Behind a reverse proxy or tunnel, add `--trust-host-suffix <suffix>` (matched only at a dot boundary, so `evil-e2b.app` does not unlock `e2b.app`). |
| "wrong PIN" after a few typos | Real: backoff is 1 s, 2 s, 4 s, 8 s, 16 s, 30 s, and after 8 consecutive failures a 15-minute cooldown. The window resets after 30 minutes of quiet. `--reset-pins` if the PIN itself is gone. |
| UI looks fine, uploads fail with 403 | You signed in with the **read-only** PIN. That is the intended answer, not a bug — sign in again with the read-write PIN. |
| `pip install` fails on `winrt-*` | You are not on Windows. Use `pip install .` without the extra. |

Anything not in that table: run `filehubnas --smoke`, and read the last lines of the log file above.
If the smoke self-test passes but the real thing still fails, that is a bug worth an issue.
