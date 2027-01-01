"""The Flask application: routes, auth glue, and the waitress launcher.

Two constraints shaped this file:

* **No server-side sessions in Flask's sense.** Flask's ``session`` needs a signed cookie and a
  secret; we already have a database-backed session row, so ``fh_session`` carries an opaque token we
  look up. That also means a restart does not sign anybody out mid-transfer, and revoking a device is
  one UPDATE rather than waiting for a cookie to expire.
* **Blob routes never time out and never buffer.** A 4 GB download is a long-lived connection on a
  link that may be slow; anything that reads the file into memory or sets a server-wide timeout breaks
  the main feature. So ``send``/``upload`` routes stream and the waitress ``channel_timeout`` is raised
  well past a chunk's transfer time.

The app factory takes an :class:`~filehubnas.hotspot.manager.HotspotManager` and a share root rather
than reading globals, so the whole HTTP surface is testable with Flask's test client on Linux, with no
radio and no admin rights.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import logging
import mimetypes
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import db
from ..appinfo import APP_NAME, DEFAULT_PORT
from ..hotspot.contracts import Lease
from ..security import csrf
from . import security as sec
from .fs import BadPath, Conflict, EscapeAttempt, Jail, NotFound, ReadOnly, VirtualPath
from .ranges import (
    ByteRange,
    RangeError,
    last_modified_header,
    not_modified,
    stream_window,
)
from .ranges import etag as make_etag
from .ranges import parse as parse_range
from .uploads import (
    CHUNK_DEFAULT,
    UploadError,
    UploadStore,
)

log = logging.getLogger("filehubnas.server.app")

JSON = "application/json"


class ServerState:
    """Everything a request needs that is not a constant. One instance per process."""

    def __init__(
        self,
        *,
        jail: Jail,
        hashes: dict[str, str] | None = None,
        port: int = DEFAULT_PORT,
        lease: Lease | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
        trusted_host_suffixes: tuple[str, ...] = (),
    ) -> None:
        # TWO jails over one folder. The read path must be handed a read_only Jail, so that "the
        # read-only PIN cannot delete files" is enforced by the filesystem layer and not only by the
        # role check in each route — a route added in Phase 3 that forgets the check still cannot write.
        # ``dataclasses.replace`` reuses every resolved field and flips only the flag, since Jail is
        # frozen and holds the realpath + device/volume identity resolved at construction.
        self.jail = jail
        self.read_only = bool(jail.read_only)
        self.writable = dataclasses.replace(jail, read_only=False)
        self.read_only_writes = dataclasses.replace(jail, read_only=True)
        self.uploads = UploadStore(self.writable)
        self.hashes = hashes or {}
        self.port = int(port)
        self.lease = lease
        self.on_event = on_event
        self.started = time.time()
        # Only for a deployment where the browser's Host is genuinely not the address we bind — a
        # reverse proxy or a tunnel. Empty by default, because the Host check *is* the DNS-rebinding
        # defence and widening it is a security decision, not a configuration detail.
        self.trusted_host_suffixes = tuple(trusted_host_suffixes)

    @property
    def expected_hosts(self) -> set[str]:
        """Where we believe we are reachable. Rebuilt from the lease, never a constant (R11)."""
        hosts = {"localhost", "127.0.0.1"}
        if self.lease and self.lease.ipv4:
            hosts.add(self.lease.ipv4)
        return hosts

    def emit(self, kind: str, payload: dict[str, Any]) -> None:
        if self.on_event:
            try:
                self.on_event(kind, payload)
            except Exception:  # noqa: BLE001 - the GUI's callback must not break a transfer
                log.warning("event callback failed for %s", kind, exc_info=True)


def create_app(state: ServerState):
    """Build the Flask app. Imported lazily so ``filehubnas.server`` works without Flask installed."""
    from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.config["MAX_CONTENT_LENGTH"] = None  # enforced per-route: a chunk is bounded, a download is not
    app.config["SECRET_KEY"] = os.urandom(32).hex()  # flashing messages only; auth uses the DB
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.config["TEMPLATES_AUTO_RELOAD"] = False
    app.json.sort_keys = False

    store = state.uploads
    # Two names, and the difference is visible at every call site: ``jail`` can only read, ``rw`` can
    # write. A route that mutates is the one that says ``rw.``, so picking the wrong authority is a
    # reading mistake rather than a silent privilege escalation.
    jail = state.read_only_writes
    rw = state.writable

    # -- helpers ---------------------------------------------------------------
    def principal() -> sec.Principal | None:
        return sec.identify(request.cookies.get(csrf.SESSION_COOKIE))

    def vp(raw: str | None) -> VirtualPath:
        """A missing path is a client error, not the share root.

        Defaulting an absent ``path`` to ``/`` would make a malformed body act on the whole share —
        ``{"path": ""}`` arriving at /api/delete must never become "delete everything".
        """
        if raw is None:
            raise BadPath("a path is required")
        if not str(raw).startswith("/"):
            raise BadPath("path must be absolute within the share")
        return VirtualPath(raw)

    def deny(status: int, message: str, **extra) -> Response:
        """Always a Response, never a tuple, so a caller can still set headers on the result.

        JSON for the API and for anything asking for it, plain text otherwise: an HTML error page from
        a browser fallback would invite reflection bugs we do not need.
        """
        wants_json = (
            request.path.startswith(("/api/", "/upload/"))
            or "/blob/" in request.path
            or "json" in (request.accept_mimetypes.best or "")
        )
        if wants_json:
            response = jsonify({"error": message, "ok": False, **extra})
            response.status_code = status
            return response
        return Response(message, status=status, mimetype="text/plain")

    def body() -> dict:
        """The JSON body as a mapping, or a 400.

        ``get_json(silent=True)`` hands back whatever valid JSON arrived — a list, a string, a number —
        and every route below calls ``.get`` on it, so a body of ``[]`` produced an AttributeError and a
        500. A malformed request is the client's problem and must be answered as one.
        """
        payload = request.get_json(silent=True)
        if payload is None:
            payload = request.form.to_dict() if request.form else {}
        if not isinstance(payload, dict):
            raise BadPath("expected a JSON object")
        return payload

    def gate(who: sec.Principal | None = None) -> tuple[sec.Principal | None, Response | None]:
        """Verify session, token, host and origin for a state-changing request.

        Deliberately does **not** check the role: the role decides *which jail* the route uses, and
        that is visible at the call site as ``state.writable`` rather than buried in a helper. A route
        that forgets ``gate`` still cannot write with a read-only session, because it would be holding
        the read-only jail.
        """""
        who = who if who is not None else principal()
        ok, why = sec.mutation_allowed(
            method=request.method,
            principal=who,
            supplied_token=request.headers.get(csrf.TOKEN_HEADER),
            origin=request.headers.get("Origin"),
            host=request.headers.get("Host"),
            expected_hosts=state.expected_hosts,
            port=state.port,
            trusted_suffixes=state.trusted_host_suffixes,
        )
        return who, (None if ok else deny(403 if who else 401, why))

    # -- security headers on everything ---------------------------------------
    @app.after_request
    def _protect(response: Response) -> Response:
        for key, value in sec.security_headers().items():
            response.headers[key] = value
        # Blob responses are private to one hotspot; "no-store" would defeat the browser's own
        # resume/seek caching, which is the thing Range requests exist to exploit.
        if request.path.startswith("/blob/"):
            response.headers["Cache-Control"] = "private, max-age=0"
        return response

    #: Endpoints reachable without a session. Matched on ``request.endpoint`` (the view function name),
    #: not on the URL: comparing paths would silently miss a route whose path and name differ, and the
    #: failure mode of a stale allow-list is "authenticated by accident" — the good direction, but only
    #: because everything *not* listed is private.
    PUBLIC = frozenset({"static", "healthz", "login_page", "api_login"})

    @app.before_request
    def _host_guard() -> Response | None:
        """Reject a Host we are not, before routing — the DNS-rebinding gate.

        Applied to every request including ``/static``: a stylesheet is a perfectly good thing to
        deliver to a victim page once the host is wrong, and the check costs nothing.
        """
        if not csrf.host_allowed(
            request.headers.get("Host", ""),
            state.expected_hosts,
            port=state.port,
            trusted_suffixes=state.trusted_host_suffixes,
        ):
            return deny(421, "This request was addressed to a host this server is not.")
        return None

    @app.before_request
    def _auth_guard() -> Response | None:
        """One gate for the whole app, because "forgot to check the session" is the worst bug this
        server can have: it would publish the user's photo folder to everyone on the hotspot.

        ``/api/fs`` was in exactly that state until a logout test caught it.
        """
        if request.endpoint in PUBLIC or request.path in PUBLIC:
            return None
        if request.method == "OPTIONS":
            return None
        if principal() is None:
            if request.path.startswith(("/api/", "/upload/", "/blob/")):
                return deny(401, "Sign in first.")
            return redirect(url_for("login_page", next=request.path))
        return None

    # -- session ---------------------------------------------------------------
    @app.get("/")
    def home():
        who = principal()
        if who is None:
            return redirect(url_for("login_page"))
        return render_template("index.html", role=who.role, app=APP_NAME, port=state.port)

    @app.get("/login")
    def login_page():
        return render_template("login.html", app=APP_NAME)

    @app.post("/api/login")
    def api_login():
        # Checked before anything else, so a refused guess cannot spend the real user's allowance.
        allowed, reason = sec.login_allowed(
            origin=request.headers.get("Origin"),
            referer=request.headers.get("Referer"),
            sec_fetch_site=request.headers.get("Sec-Fetch-Site"),
            expected_hosts=state.expected_hosts,
            port=state.port,
            trusted_suffixes=state.trusted_host_suffixes,
        )
        if not allowed:
            return jsonify({"ok": False, "message": reason}), 403
        # body(), not get_json(): a body of `[1,2]` is valid JSON, and `.get` on a list is a 500.
        payload = body()
        # A non-string PIN is a malformed request, not a wrong guess. Coercing it (`str(123456)`) would
        # mean a client could spend this IP's allowance with garbage — the same lock-out of the real
        # user that the origin gate above exists to prevent.
        pin = payload.get("pin", "")
        device = payload.get("device", "")
        if not isinstance(pin, str) or not isinstance(device, str):
            raise BadPath("pin and device must be strings")
        device = device[:80]
        who, message, extra = sec.login(
            pin,
            hashes=state.hashes,
            client_ip=request.remote_addr or "",
            user_agent=request.headers.get("User-Agent", ""),
            device_name=device,
        )
        if who is None:
            return jsonify({"ok": False, "message": message, **extra}), 401
        response = jsonify(
            {
                "ok": True,
                "role": who.role,
                "csrf": extra.get("csrf", ""),
                "message": message,
                "instructions": list(state.lease.client_instructions) if state.lease else [],
            }
        )
        cookie = sec.session_cookie(csrf.SESSION_COOKIE, who.token)
        response.set_cookie(**cookie)
        return response

    @app.post("/api/logout")
    def api_logout():
        who, blocked = gate()
        if blocked:
            return blocked
        sec.logout(who)
        response = jsonify({"ok": True})
        response.delete_cookie(csrf.SESSION_COOKIE, path="/")
        return response

    @app.get("/api/me")
    def api_me():
        who = principal()
        if who is None:
            return jsonify({"ok": False, "message": "Not signed in."}), 401
        usage = jail.disk_usage()
        return jsonify(
            {
                "ok": True,
                "role": who.role,
                "can_write": who.can_write,
                "device": who.device_name,
                "disk": usage,
                "hotspot": {
                    "ssid": state.lease.ssid if state.lease else "",
                    "ipv4": state.lease.ipv4 if state.lease else "",
                    "backend": state.lease.backend.value if state.lease else "",
                    "dhcp": state.lease.dhcp.value if state.lease else "",
                    "needs_static": bool(state.lease and state.lease.dhcp.needs_client_instructions),
                },
            }
        )

    # -- filesystem ------------------------------------------------------------
    @app.get("/api/fs")
    def api_list():
        target = vp(request.args.get("path", "/"))
        entries = [entry.as_dict() for entry in jail.listdir(target)]  # read-only jail by construction
        here = jail.stat(target).as_dict()
        return jsonify({"ok": True, "path": target.value, "entries": entries, "here": here})

    @app.get("/api/stat")
    def api_stat():
        return jsonify({"ok": True, "entry": jail.stat(vp(request.args.get("path", "/"))).as_dict()})

    @app.get("/api/search")
    def api_search():
        needle = request.args.get("q", "")[:128]
        found = [entry.as_dict() for entry in jail.search(needle, vp(request.args.get("path", "/")))]
        return jsonify({"ok": True, "query": needle, "entries": found})

    @app.post("/api/mkdir")
    def api_mkdir():
        who, blocked = gate()
        if blocked:
            return blocked
        if not who.can_write:
            return deny(403, sec.require_write(who))
        payload = body()
        entry = rw.mkdir(vp(str(payload.get("path", ""))))
        return jsonify({"ok": True, "entry": entry.as_dict()})

    @app.post("/api/rename")
    def api_rename():
        who, blocked = gate()
        if blocked:
            return blocked
        if not who.can_write:
            return deny(403, sec.require_write(who))
        payload = body()
        entry = rw.rename(vp(str(payload.get("path", ""))), str(payload.get("name", "")))
        return jsonify({"ok": True, "entry": entry.as_dict()})

    @app.post("/api/move")
    def api_move():
        who, blocked = gate()
        if blocked:
            return blocked
        if not who.can_write:
            return deny(403, sec.require_write(who))
        payload = body()
        # ``dest`` is a *directory*, like ``mv file dir/``. Renaming while moving is a second field
        # rather than "if dest has a dot, treat it as a filename": guessing between the two silently
        # relocates a file into an unexpected place the first time a folder is named "v1.2".
        dest = vp(str(payload.get("dest", "/")))
        name = str(payload.get("name", ""))
        entry = rw.move(vp(str(payload.get("path", ""))), dest)
        if name:
            entry = rw.rename(dest.child(name), name)
        return jsonify({"ok": True, "entry": entry.as_dict()})

    @app.post("/api/delete")
    def api_delete():
        who, blocked = gate()
        if blocked:
            return blocked
        if not who.can_write:
            return deny(403, sec.require_write(who))
        payload = body()
        verdict = rw.delete(
            vp(str(payload.get("path", ""))), permanent=bool(payload.get("permanent"))
        )
        state.emit("delete", {"path": payload.get("path"), "verdict": verdict})
        return jsonify({"ok": True, "message": verdict})

    @app.get("/api/trash")
    def api_trash():
        who = principal()
        if who is None:
            return deny(401, "Sign in first.")
        return jsonify({"ok": True, "entries": [entry.as_dict() for entry in jail.trash_listing()]})

    # -- blobs -----------------------------------------------------------------
    @app.route("/blob/<path:relpath>", methods=["GET", "HEAD"])
    def download(relpath: str):
        """Stream a file: Range/206, ETag, Last-Modified, 304.

        The descriptor comes from the jail, and every path below it is closed exactly once — including
        the client-disconnects-mid-body path, which is the common case on a phone.
        """
        who = principal()
        if who is None:
            return deny(401, "Sign in first.")
        target = VirtualPath("/" + relpath)
        try:
            handle, entry = jail.open_read(target)
        except (BadPath, EscapeAttempt, NotFound) as exc:
            # open_read raised, so there is no descriptor to close; re-raising for the central handler
            # would lose the distinction between "bad name" and "gone", so translate here.
            status = 404 if isinstance(exc, NotFound) else 400
            return deny(status, "Not found." if status == 404 else "That path is not usable.")
        opened = False
        try:
            info = os.fstat(handle)
            digest = make_etag(info)
            headers = {
                "Accept-Ranges": "bytes",
                "ETag": digest,
                "Last-Modified": last_modified_header(entry.mtime),
                "Cache-Control": "private, max-age=0",
                "Content-Disposition": _disposition(entry.name),
            }
            if not_modified(request.headers, stat_result=info, digest=digest):
                return Response(status=304, headers=headers)
            try:
                rng = parse_range(request.headers.get("Range"), entry.size)
            except RangeError as exc:
                # RFC 7233 requires Content-Range on a 416 so the client can learn the real size;
                # without it a resumming client cannot recover from a file that shrank underneath it.
                response = deny(416, "That byte range is outside the file.")
                response.headers["Content-Range"] = f"bytes */{exc.total or entry.size}"
                return response
            mime = mimetypes.guess_type(entry.name)[0] or "application/octet-stream"
            reader = os.fdopen(handle, "rb", closefd=True)
            opened = True
            if rng is None:
                headers["Content-Length"] = str(entry.size)
                return Response(_stream(reader, None), status=200, headers=headers, mimetype=mime)
            headers["Content-Range"] = f"bytes {rng.start}-{rng.end}/{entry.size}"
            headers["Content-Length"] = str(rng.length)
            return Response(_stream(reader, rng), status=206, headers=headers, mimetype=mime)
        finally:
            if not opened:
                with contextlib.suppress(OSError):
                    os.close(handle)

    # -- uploads ---------------------------------------------------------------
    @app.post("/api/upload/begin")
    def upload_begin():
        who, blocked = gate()
        if blocked:
            return blocked
        if not who.can_write:
            return deny(403, sec.require_write(who))
        payload = body()
        # A non-numeric size/filename from a hand-rolled client is a 400, not a 500.
        try:
            size = int(payload.get("size", 0) or 0)
            chunk = int(payload.get("chunk_size", CHUNK_DEFAULT))
        except (TypeError, ValueError):
            return deny(400, "size and chunk_size must be numbers.")
        state_out = store.begin(
            filename=str(payload.get("filename", "")),
            size=size,
            dest=vp(str(payload["dest"])) if payload.get("dest") else None,
            sha256=str(payload.get("sha256", "")),
            mtime=float(payload["mtime"]) if payload.get("mtime") else None,
            chunk_size=chunk,
            session_token=who.token if who else "",
        )
        return jsonify({"ok": True, **state_out.as_dict()})

    @app.get("/api/upload/<upload_id>")
    def upload_status(upload_id: str):
        who = principal()
        if who is None:
            return deny(401, "Sign in first.")
        return jsonify({"ok": True, **store.status(upload_id).as_dict()})


    @app.put("/upload/<upload_id>/part/<int:part_no>")
    def upload_part(upload_id: str, part_no: int):
        who, blocked = gate()
        if blocked:
            return blocked
        try:
            ack = store.put_part(
                upload_id, part_no, request.stream, request.headers.get("X-Content-Sha256", "")
            )
        except OSError as exc:
            log.error("part write failed: %s", exc, exc_info=True)
            return deny(507, f"Could not write that chunk: {exc.strerror or exc}")
        state.emit("part", {"upload_id": upload_id, "part_no": part_no, "status": ack["status"]})
        response = jsonify({"ok": True, **ack})
        response.status_code = 200 if ack["status"] == "already" else 201
        return response

    @app.post("/upload/<upload_id>/assemble")
    def upload_assemble(upload_id: str):
        who, blocked = gate()
        if blocked:
            return blocked
        result = store.assemble(upload_id)
        state.emit("assembled", {"upload_id": upload_id, "path": result.get("path")})
        return jsonify({"ok": True, **result})

    @app.delete("/upload/<upload_id>")
    def upload_abort(upload_id: str):
        who, blocked = gate()
        if blocked:
            return blocked
        store.abort(upload_id)
        return jsonify({"ok": True})

    # -- status ----------------------------------------------------------------
    @app.get("/api/clients")
    def api_clients():
        who = principal()
        if who is None:
            return deny(401, "Sign in first.")
        rows = db.query(
            "SELECT kind, path, bytes, elapsed, started_at FROM transfer_log "
            "ORDER BY started_at DESC LIMIT 50"
        )
        return jsonify(
            {
                "ok": True,
                "uptime": round(time.time() - state.started, 1),
                "transfers": [dict(row) for row in rows],
                "uploads": store.stats(),
                "lease": {
                    "ipv4": state.lease.ipv4 if state.lease else None,
                    "backend": state.lease.backend.value if state.lease else None,
                },
            }
        )

    @app.get("/healthz")
    def healthz():
        """Used by the GUI to decide whether the server thread is actually serving. Unauthenticated
        by design: it reveals nothing but liveness, and a phone can use it to test the link."""
        return jsonify({"ok": True, "app": APP_NAME, "port": state.port})

    # -- errors ----------------------------------------------------------------
    # One translation table rather than a try/except in every route: the mapping of a jail error to a
    # status code *is* the security policy (an EscapeAttempt must never look like a 500 with a path in
    # it), and policies belong in exactly one place.
    @app.errorhandler(BadPath)
    def _bad_path(error):
        return deny(400, str(error) or "That name is not allowed.")

    @app.errorhandler(EscapeAttempt)
    def _escape(error):
        log.warning("blocked path escape attempt on %s from %s", request.path, request.remote_addr)
        return deny(403, "That path is outside the share.")

    @app.errorhandler(NotFound)
    def _not_found(error):
        return deny(404, "Not found.")

    @app.errorhandler(ReadOnly)
    def _read_only(error):
        return deny(403, "This device is signed in read-only.")

    @app.errorhandler(Conflict)
    def _conflict(error):
        return deny(409, str(error))

    @app.errorhandler(OSError)
    def _os_error(error):
        # An OSError's message contains a real filesystem path, which must never reach a client. Logged,
        # translated to a status, and answered with a fixed sentence.
        log.warning("filesystem error on %s: %s", request.path, error)
        if isinstance(error, FileNotFoundError):
            return deny(404, "Not found.")
        if isinstance(error, (NotADirectoryError, IsADirectoryError)):
            return deny(400, "That path is not the kind of thing you asked for.")
        if error.errno in (errno.ENOSPC, errno.EROFS):
            return deny(507, "The disk is full or write-protected.")
        return deny(500, "The server could not read that.")

    @app.errorhandler(UploadError)
    def _upload_error(error):
        return deny(error.status, str(error))

    @app.errorhandler(RangeError)
    def _range_error(error):
        response = deny(416, "That byte range is outside the file.")
        response.headers["Content-Range"] = f"bytes */{getattr(error, 'total', '*') or '*'}"
        return response

    @app.errorhandler(404)
    def _404(_error):
        if request.path.startswith(("/api/", "/blob/", "/upload/")):
            return jsonify({"ok": False, "error": "Not found."}), 404
        return render_template("login.html", app=APP_NAME), 404

    @app.errorhandler(413)
    def _413(_error):
        return jsonify({"ok": False, "error": "That chunk is too large for this transfer."}), 413

    @app.errorhandler(Exception)
    def _boom(error):
        from werkzeug.exceptions import HTTPException

        if isinstance(error, HTTPException):
            # 404/405/413 are routing outcomes, not crashes: pass them through untouched, or every
            # not-found in the app turns into a 500 and the logs fill with nothing.
            return error
        log.exception("unhandled error on %s", request.path)
        # Never echo the exception: it can contain a real path, and paths do not leave the jail.
        return jsonify({"ok": False, "error": "The server hit an unexpected problem."}), 500

    return app


# --------------------------------------------------------------------------- helpers
def _stream(reader, rng: ByteRange | None):
    """Yield the window and always close the file, including when the client disconnects mid-body.

    A phone that backgrounds the browser during a 2 GB download drops the connection without reading
    the rest; without this, every such abort leaks a handle until waitress's own limit is reached and
    the whole share stops being readable.
    """
    try:
        yield from stream_window(reader, rng)
    finally:
        with contextlib.suppress(OSError, ValueError):
            reader.close()


def _disposition(name: str) -> str:
    from urllib.parse import quote

    safe = name.replace('"', "")
    return f"inline; filename=\"{safe}\"; filename*=UTF-8''{quote(safe)}"


WAITRESS_KWARGS: dict[str, object] = {
    # A chunk upload on a weak link can sit mid-body for tens of seconds; waitress's default 120 s
    # channel timeout would kill exactly the request this app exists to serve.
    "channel_timeout": 600,
    "recv_bytes": 65536,
    # send_bytes was dropped: waitress 3.x deprecates it and ignores the value, so keeping it here
    # would advertise a tuning knob that does nothing.
    # A stalled phone must not make us buffer a whole 4 GB file in the outgoing queue.
    "outbuf_overflow": 4 * 1024 * 1024,
    "connection_limit": 200,
    "cleanup_interval": 60,
    "asyncore_use_poll": True,
}


def build_server(app, *, host: str = "0.0.0.0", port: int = DEFAULT_PORT, threads: int = 8):
    """Create the waitress server without running it.

    Split from :func:`serve` because the CLI owns the shutdown: ``waitress.serve()`` blocks and offers
    no way to stop it, and the hotspot can vanish while we are inside that call.
    """
    from waitress import create_server

    # 0.0.0.0, not the hotspot address: the address is discovered at runtime and changes when the
    # adapter renumbers, and binding to one interface would break loopback on the PC itself (R13).
    return create_server(app, listen=f"{host}:{port}", threads=threads, **WAITRESS_KWARGS)


def serve(app, *, host: str = "0.0.0.0", port: int = DEFAULT_PORT, threads: int = 8) -> None:
    """Run under waitress, blocking. Use :func:`build_server` when something must stop it."""
    log.info("serving on http://%s:%s (%d worker threads)", host, port, threads)
    build_server(app, host=host, port=port, threads=threads).run()


__all__ = ["ServerState", "create_app", "serve"]
