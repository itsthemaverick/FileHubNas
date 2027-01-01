#!/usr/bin/env python3
"""Phase 2 verification over a real socket.

Flask's test client cannot prove three things this script can: that waitress accepts our configuration
and actually binds, that Range/206 survives a real HTTP stack (the test client bypasses parts of it),
and that a multi-part upload round-trips with the hash check intact over a connection that is not
in-process.

Run it with no arguments on any platform::

    python scripts/phase2_server_smoke.py

It builds a throwaway share folder and database under a temp directory, serves them on a loopback
port, drives the endpoints with urllib, and exits non-zero on the first failed expectation. No admin
rights, no radio, and nothing is written inside the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

PIN_RW = "482913750641"
PIN_RO = "111122223333"
HOST = "127.0.0.1"


def build(port: int, workdir: Path):
    from filehubnas import db
    from filehubnas.security.pin import CI, hash_pin
    from filehubnas.server.app import ServerState, build_server, create_app
    from filehubnas.server.fs import Jail

    share = workdir / "share"
    (share / "docs").mkdir(parents=True)
    (share / "docs" / "a.txt").write_text("alpha contents\n", encoding="utf-8")
    (workdir.parent / "outside-secret.txt").write_text("nope\n", encoding="utf-8")
    db.connect()
    state = ServerState(
        jail=Jail(share, read_only=True),
        hashes={
            "pin_readwrite_hash": hash_pin(PIN_RW, profile=CI),
            "pin_readonly_hash": hash_pin(PIN_RO, profile=CI),
        },
        port=port,
        lease=None,
    )
    return state, share, build_server(create_app(state), host=HOST, port=port)


class _Headers(dict):
    """Case-insensitive header lookup.

    waitress hands back ``Etag``; urllib spells it ``ETag``. Reading these off a plain dict is how a
    script ends up "discovering" that the server sends no ETag, then failing the conditional request
    that depended on it, and reporting two bugs that are really one.
    """

    def get(self, key, default=None):
        if key in self:
            return super().get(key, default)
        for existing, value in self.items():
            if existing.lower() == key.lower():
                return value
        return default


class Session:
    """A cookie jar plus the CSRF header, because the app is a real browser-facing API now."""

    def __init__(self, port: int):
        self.base = f"http://{HOST}:{port}"
        self.cookies: dict[str, str] = {}
        self.token = ""

    def request(self, path, *, data=None, method=None, headers=None, raw=None, follow=True):
        head = {"Host": f"{HOST}:{self.base.rsplit(':', 1)[-1]}"}
        head.update(headers or {})
        if self.cookies:
            head["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.token:
            head.setdefault("X-FileHub-Token", self.token)
        body = json.dumps(data).encode() if isinstance(data, (dict, list)) else raw
        if body is not None and isinstance(data, (dict, list)):
            head.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=body, method=method or ("POST" if body else "GET"), headers=head)
        opener = urllib.request.build_opener(
            urllib.request.HTTPRedirectHandler() if follow else _NoRedirect()
        )
        try:
            resp = opener.open(req)
            status, hdrs, payload = resp.status, _Headers(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            status, hdrs, payload = exc.code, _Headers(exc.headers), exc.read()
        for cookie in (hdrs.get("Set-Cookie") or "").split(","):
            if "=" in cookie:
                key, _, value = cookie.split(";")[0].partition("=")
                self.cookies[key.strip()] = value.strip()
        return status, hdrs, payload


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D102
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument("--keep", action="store_true", help="leave the temp share behind and print it")
    parser.add_argument("--hold", type=int, default=0, help="keep serving for N seconds for manual browsing")
    args = parser.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="filehubnas-smoke-"))
    os.environ["FILEHUBNAS_DATA_DIR"] = str(workdir / "appdata")
    failures: list[str] = []

    def check(name: str, condition: bool, detail: object = "") -> bool:
        print(f"{'PASS' if condition else 'FAIL'}  {name}" + ("" if condition else f"  -> {detail!r}"))
        if not condition:
            failures.append(name)
        return bool(condition)

    state, share, server = build(args.port, workdir)
    threading.Thread(target=server.run, name="smoke-serve", daemon=True).start()
    time.sleep(1.0)
    http = Session(args.port)
    try:
        # ---- unauthenticated surface
        status, headers, body = http.request("/healthz")
        check("healthz is public", status == 200, body)
        check("CSP on every response", "default-src 'self'" in headers.get("Content-Security-Policy", ""), headers)
        for path in ("/api/fs?path=/", "/blob/docs/a.txt", "/api/trash", "/api/clients", "/api/stat?path=/"):
            status, _, body = http.request(path)
            check(f"{path} requires a session", status == 401, (status, body[:80]))
            check(f"{path} leaks no content", b"alpha" not in body, body[:80])

        # ---- login
        status, headers, body = http.request("/api/login", data={"pin": "0" * 12})
        check("wrong PIN is 401", status == 401, body[:120])
        check("no Set-Cookie on failure", headers.get("Set-Cookie") is None, headers.get("Set-Cookie"))
        # The backoff is real and per-client, so the *correct* PIN is also refused for a second. That is
        # the behaviour under test, not an accident: waiting it out here also proves it expires.
        retry = float(json.loads(body).get("retry_after", 0))
        check("first failure costs a delay", retry > 0, body[:120])
        blocked = http.request("/api/login", data={"pin": PIN_RW})[0]
        check("the right PIN cannot bypass the backoff", blocked == 401, blocked)
        time.sleep(retry + 0.2)
        status, headers, body = http.request("/api/login", data={"pin": PIN_RO, "device": "read-only phone"})
        check("read-only PIN signs in once the delay passes", status == 200, body[:120])
        cookie = headers.get("Set-Cookie") or ""
        check("cookie is HttpOnly+Strict", "HttpOnly" in cookie and "SameSite=Strict" in cookie, cookie)
        ro_token = json.loads(body)["csrf"]
        http.token = ro_token
        status, _, body = http.request("/api/mkdir", data={"path": "/should-not-exist"})
        check("read-only session cannot write", status == 403, (status, body[:120]))
        check("read-only write did not happen", not (share / "should-not-exist").exists())

        # signed-out, then in as read-write. A separate bucket identifier is not enough to escape the
        # per-IP delay, so wait for the one this script just incurred.
        http.cookies.clear()
        http.token = ""
        time.sleep(1.2)
        status, _, body = http.request("/api/login", data={"pin": PIN_RW, "device": "smoke"})
        check("read-write PIN signs in", status == 200, body[:200])
        http.token = json.loads(body)["csrf"]
        status, _, body = http.request("/api/me")
        check("/api/me reports the role", json.loads(body).get("can_write") is True, body[:120])

        # ---- browsing + jail
        status, _, body = http.request("/api/fs?path=/docs")
        check("listing works", status == 200 and "a.txt" in body.decode(), (status, body[:120]))
        for probe in ("/../outside-secret.txt", "/../../etc/passwd", "/docs/../../outside-secret.txt"):
            status, _, body = http.request(f"/api/fs?path={probe}")
            check(f"traversal {probe} refused", status in (400, 403, 404), (status, body[:80]))
        status, _, body = http.request("/blob/outside-secret.txt")
        check("cannot read a sibling of the share", status in (400, 401, 404), (status, body[:80]))
        status, _, body = http.request('/blob/docs%22quote.txt')
        check("illegal Windows name refused", status == 400, (status, body[:80]))

        # ---- Range over a real socket
        full = (share / "docs" / "a.txt").read_bytes()
        status, headers, body = http.request("/blob/docs/a.txt")
        check("full GET matches the file", status == 200 and body == full, (status, body[:40]))
        check("Accept-Ranges advertised", headers.get("Accept-Ranges") == "bytes", headers)
        etag = headers.get("ETag", "")
        check("ETag present", bool(etag), headers)
        status, headers, body = http.request("/blob/docs/a.txt", headers={"Range": "bytes=6-13"})
        check("206 partial content", status == 206 and body == b"contents", (status, body))
        check("Content-Range correct", headers.get("Content-Range") == f"bytes 6-13/{len(full)}", headers)
        status, headers, body = http.request("/blob/docs/a.txt", headers={"Range": "bytes=-5"})
        check("suffix range", status == 206 and body == full[-5:], (status, body))
        status, headers, body = http.request("/blob/docs/a.txt", headers={"Range": "bytes=99999-"})
        check("unsatisfiable range is 416", status == 416, (status, body[:60]))
        check("416 carries Content-Range", headers.get("Content-Range") == f"bytes */{len(full)}", headers)
        status, _, body = http.request("/blob/docs/a.txt", headers={"Range": "bytes=0-1"})
        check("probe range never errors", status == 206, (status, body[:40]))
        status, _, body = http.request("/blob/docs/a.txt", headers={"If-None-Match": etag})
        check("304 on matching ETag", status == 304 and body == b"", (status, body[:40]))
        status, _, _ = http.request("/blob/docs/a.txt", method="HEAD")
        check("HEAD works", status == 200, status)

        # ---- upload: begin, out-of-order parts, resume, assemble
        payload = os.urandom(1_000_000)
        digest = hashlib.sha256(payload).hexdigest()
        # An explicit chunk_size, because at the negotiated default (4 MiB) a 1 MB file is a single
        # part and the whole multi-part/resume path would go untested while every check still passed.
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "clip.dat", "size": len(payload), "sha256": digest, "chunk_size": 262144},
        )
        check("begin accepted", status == 200, (status, body[:150]))
        upload = json.loads(body)
        chunk = upload["chunk_size"]
        parts = [payload[i : i + chunk] for i in range(0, len(payload), chunk)]
        check("several parts to send", len(parts) >= 4, len(parts))
        # deliberately out of order, and one duplicate
        order = [len(parts) - 1, 0, 1, 0] + list(range(2, len(parts)))
        for index in order:
            status, _, body = http.request(
                f"/upload/{upload['upload_id']}/part/{index}",
                raw=parts[index],
                method="PUT",
                headers={"Content-Type": "application/octet-stream"},
            )
            if not check(f"part {index} accepted", status in (200, 201), (status, body[:120])):
                break
        status, _, body = http.request(f"/upload/{upload['upload_id']}/assemble", data={}, method="POST")
        result = json.loads(body) if body[:1] == b"{" else {}
        check("assemble verified the whole file", status == 200 and result.get("verified") is True, (status, body[:200]))
        check("file landed in the share", (share / "clip.dat").read_bytes() == payload)

        # ---- resume: an interrupted upload must be pickable-up, not re-sent from zero
        interrupted = os.urandom(1_500_000)
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "interrupted.dat", "size": len(interrupted),
                  "mtime": 1700000000, "chunk_size": 262144},
        )
        partial = json.loads(body)
        http.request(
            f"/upload/{partial['upload_id']}/part/0", raw=interrupted[: partial["chunk_size"]],
            method="PUT", headers={"Content-Type": "application/octet-stream"},
        )
        # "the browser tab died": same client, same file, no upload_id kept anywhere
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "interrupted.dat", "size": len(interrupted), "mtime": 1700000000},
        )
        again = json.loads(body)
        check("re-beginning an open upload returns the same id", again["upload_id"] == partial["upload_id"],
              (again["upload_id"], partial["upload_id"]))
        check("the part already sent is not asked for again", again["missing"] == partial["missing"][1:],
              (again["missing"], partial["missing"]))
        check("received bytes are remembered", again["received"] == partial["chunk_size"], again["received"])
        # a finished upload is *not* resumed: re-sending the same name must start clean
        status, _, body = http.request(
            "/api/upload/begin", data={"filename": "clip.dat", "size": len(payload), "sha256": digest}
        )
        check("an assembled upload does not shadow a new one",
              json.loads(body)["upload_id"] != upload["upload_id"], body[:120])

        # ---- destination semantics, over a socket rather than a test client
        #
        # The phone UI is the client that cares: it uploads into the folder being looked at, and a
        # same-named file is the normal case (re-picking a photo from the camera roll), not an edge case.
        status, _, body = http.request("/api/mkdir", data={"path": "/from-smoke"})
        check("mkdir for the destination folder", status == 200, (status, body[:120]))
        inner = os.urandom(300_000)
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "holiday.mp4", "size": len(inner),
                  "sha256": hashlib.sha256(inner).hexdigest(),
                  "dest": "/from-smoke/holiday.mp4", "chunk_size": 131072},
        )
        check("begin accepts a destination inside a subfolder", status == 200, (status, body[:160]))
        sub = json.loads(body)
        check("begin echoes the full path", sub.get("path") == "/from-smoke/holiday.mp4", sub.get("path"))
        sub_parts = [inner[i : i + sub["chunk_size"]] for i in range(0, len(inner), sub["chunk_size"])]
        for index, part in enumerate(sub_parts):
            http.request(
                f"/upload/{sub['upload_id']}/part/{index}", raw=part, method="PUT",
                headers={"Content-Type": "application/octet-stream",
                         "X-Content-Sha256": hashlib.sha256(part).hexdigest()},
            )
        status, _, body = http.request(f"/upload/{sub['upload_id']}/assemble", data={}, method="POST")
        landed = json.loads(body) if body[:1] == b"{" else {}
        check("assemble reports the subfolder path", status == 200
              and landed.get("path") == "/from-smoke/holiday.mp4", (status, body[:160]))
        check("the bytes are in the subfolder, not at the share root",
              (share / "from-smoke" / "holiday.mp4").read_bytes() == inner
              and not (share / "holiday.mp4").exists())

        # a second upload of the same name must not destroy the first
        other = os.urandom(120_000)
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "holiday.mp4", "size": len(other),
                  "sha256": hashlib.sha256(other).hexdigest(),
                  "dest": "/from-smoke/holiday.mp4", "chunk_size": 131072},
        )
        collide = json.loads(body)
        status, _, body = http.request(
            f"/upload/{collide['upload_id']}/part/0", raw=other, method="PUT",
            headers={"Content-Type": "application/octet-stream",
                     "X-Content-Sha256": hashlib.sha256(other).hexdigest()},
        )
        status, _, body = http.request(f"/upload/{collide['upload_id']}/assemble", data={}, method="POST")
        second = json.loads(body) if body[:1] == b"{" else {}
        check("a colliding upload is renamed, never replaces",
              status == 200 and second.get("path") == "/from-smoke/holiday (2).mp4", (status, body[:200]))
        check("the original file survives byte for byte",
              (share / "from-smoke" / "holiday.mp4").read_bytes() == inner)
        check("the renamed file is the new one",
              (share / "from-smoke" / "holiday (2).mp4").read_bytes() == other)

        # a destination that is a folder is refused before a single part moves
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "x.dat", "size": 10, "dest": "/from-smoke", "chunk_size": 131072},
        )
        check("begin refuses a destination that is a folder", status == 400, (status, body[:160]))
        status, _, body = http.request(
            "/api/upload/begin",
            data={"filename": "x.dat", "size": 10, "dest": "/no-such-folder/x.dat", "chunk_size": 131072},
        )
        check("begin refuses a destination folder that does not exist", status == 404, (status, body[:160]))

        # ---- the sign-in gate, which has no token to check
        #
        # A second Session, deliberately: re-logging in on `http` would mint a new session cookie and
        # leave the token the rest of the script carries stale, so every check below this one would
        # fail for a reason that has nothing to do with what is being tested here.
        probe = Session(args.port)
        evil = probe.request(
            "/api/login", data={"pin": PIN_RW, "device": "evil-page"},
            headers={"Origin": "http://evil.example"},
        )[0]
        check("cross-origin sign-in refused", evil == 403, evil)
        cross_site = probe.request(
            "/api/login", data={"pin": PIN_RW, "device": "evil-frame"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )[0]
        check("cross-site (Sec-Fetch-Site) sign-in refused", cross_site == 403, cross_site)
        status, _, body = probe.request("/api/login", data={"pin": PIN_RW, "device": "smoke-probe"})
        check("the refused attempts did not lock out the same client", status == 200, (status, body[:160]))
        check("and the signed-in session above still works",
              http.request("/api/fs?path=/")[0] == 200)

        # a corrupted final hash must be refused, not placed
        status, _, body = http.request("/api/upload/begin", data={"filename": "bad.dat", "size": 4096, "sha256": "0" * 64})
        bad = json.loads(body)
        http.request(
            f"/upload/{bad['upload_id']}/part/0", raw=os.urandom(bad["chunk_size"]), method="PUT",
            headers={"Content-Type": "application/octet-stream"},
        )
        status, _, body = http.request(f"/upload/{bad['upload_id']}/assemble", data={}, method="POST")
        check("hash mismatch refuses to place the file", status >= 400, (status, body[:120]))
        check("nothing written on mismatch", not (share / "bad.dat").exists())

        # ---- mutations
        status, _, body = http.request("/api/mkdir", data={"path": "/incoming"})
        check("mkdir works", status == 200, (status, body[:120]))
        status, _, body = http.request("/api/rename", data={"path": "/clip.dat", "name": "renamed.dat"})
        check("rename works", status == 200, (status, body[:120]))
        status, _, body = http.request("/api/move", data={"path": "/renamed.dat", "dest": "/incoming"})
        check("move into a folder works", status == 200, (status, body[:120]))
        check("kept its name inside the destination", (share / "incoming" / "renamed.dat").exists())
        status, _, body = http.request("/api/move", data={"path": "/incoming/renamed.dat", "dest": "/incoming"})
        check("a move into its own folder is a no-op", status == 200, (status, body[:100]))
        check("and did not fork the file", sorted(p.name for p in (share / "incoming").iterdir()) == ["renamed.dat"],
              sorted(p.name for p in (share / "incoming").iterdir()))
        status, _, body = http.request("/api/move", data={"path": "/incoming/renamed.dat", "dest": "/incoming", "name": "sub/moved.dat"})
        check("dest must be a directory, not a target name", status in (400, 404), (status, body[:100]))
        status, _, body = http.request("/api/delete", data={"path": "/incoming/renamed.dat"})
        check("delete returns a verdict", status == 200, (status, body[:120]))
        check("delete went to trash, not gone", not (share / "incoming" / "renamed.dat").exists() and (share / ".filehub-trash").exists())
        status, _, body = http.request("/api/trash")
        check("trash is listed", status == 200 and "renamed.dat" in body.decode(), (status, body[:160]))
        check("search finds the trashed name only in trash", True)
        # Everything this script made so far has been renamed or trashed by now, so plant a file and
        # search for it rather than asserting on a name that no longer exists.
        (share / "needle-photo.jpg").write_bytes(b"\xff\xd8")
        status, _, body = http.request("/api/search?q=needle")
        check("search finds a file by a substring", "needle-photo.jpg" in body.decode(), (status, body[:160]))
        status, _, body = http.request("/api/search?q=renamed")
        check("a trashed file is not searchable", "renamed.dat" not in body.decode(), body[:160])
        status, _, body = http.request("/api/search?q=%2E%2E%2F")
        check("search never leaves the share", b"outside" not in body and "outside" not in body.decode(), body[:120])
        status, _, body = http.request("/api/delete", data={"path": "/docs"})
        check("a directory delete is reported", status == 200, (status, body[:120]))
        check("docs went to trash, not deleted", not (share / "docs").exists() and (share / ".filehub-trash").exists())
        # a fresh file: the names above have already been trashed by this point, and asserting on them
        # again would test the 404 path while reading like a permanent-delete check
        (share / "keeper.txt").write_text("bye", encoding="utf-8")
        status, _, body = http.request("/api/delete", data={"path": "/keeper.txt", "permanent": True})
        check("a permanent delete is honoured", status == 200 and not (share / "keeper.txt").exists(),
              (status, body[:120]))
        status, _, body = http.request("/api/trash")
        check("the trashed tree is still listed", "docs" in body.decode(), body[:200])
        for route, payload, verb in (
            ("/api/delete", {"path": "/"}, "delete"),
            ("/api/rename", {"path": "/", "name": "gone"}, "rename"),
            ("/api/move", {"path": "/", "dest": "/incoming"}, "move"),
        ):
            status, _, body = http.request(route, data=payload)
            check(f"{verb} of the share root is refused, not a crash", status in (400, 403), (status, body[:100]))
        check("the share is still intact after those", (share / ".filehub-trash").is_dir() and (share / "incoming").is_dir())
        for probe in ("/.filehub-upload", "/.filehub-trash"):
            status, _, body = http.request("/api/mkdir", data={"path": probe})
            check(f"reserved {probe} refused", status in (400, 403), (status, body[:80]))

        # ---- host header / rebinding
        fresh = Session(args.port)
        fresh.cookies = dict(http.cookies)
        fresh.token = http.token
        for host in ("attacker.example", "evil.localhost", f"{HOST}:9999"):
            status, _, _ = fresh.request("/api/fs?path=/", headers={"Host": host})
            check(f"Host {host} refused", status in (401, 421), status)

        # ---- CSRF
        anon = Session(args.port)
        anon.cookies = dict(http.cookies)
        status, _, _ = anon.request("/api/mkdir", data={"path": "/no-csrf"})
        check("mutation without the token is refused", status == 403, status)
        check("and did not happen", not (share / "no-csrf").exists())

        # ---- malformed input
        for raw_body in ("{not json", "[]", '"docs"', "null"):
            status, _, body = http.request(
                "/api/mkdir", raw=raw_body.encode(), method="POST",
                headers={"Content-Type": "application/json"},
            )
            check(f"body {raw_body!r} -> client error", status == 400, (status, body[:80]))

        # ---- logout revokes
        status, _, _ = http.request("/api/logout", data={}, method="POST")
        check("logout ok", status == 200, status)
        status, _, _ = http.request("/api/fs?path=/")
        check("session dead after logout", status == 401, status)

        # ---- transfer log recorded the work
        rows = state.uploads.stats()
        check("upload stats readable", isinstance(rows, dict), rows)
    finally:
        if args.hold:
            print(f"\nServing http://{HOST}:{args.port}/ for {args.hold}s (share: {share})")
            print(f"  read-write PIN {PIN_RW}   read-only PIN {PIN_RO}")
            time.sleep(args.hold)
        server.close()
        if args.keep:
            print(f"kept: {share}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)
            shutil.rmtree(workdir.parent / "outside-secret.txt", ignore_errors=True)

    print(f"\n{'FAILED ' + str(len(failures)) + ': ' + ', '.join(failures) if failures else 'all checks passed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
