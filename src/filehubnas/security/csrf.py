"""CSRF and origin defence for a single-origin app.

The threat is specific: a page on the phone's *other* network (or a malicious app with a WebView)
makes a request to ``http://169.254.137.1:8471/upload`` while the user is signed in. Cookies would be
sent by some browsers on that navigation, so the defence is that a cross-origin page cannot read the
token from the login response and therefore cannot put it in a header.

Design notes:

* **Double-submit** — the session cookie is ``HttpOnly`` (so the page cannot read the *session*),
  while the CSRF token is handed to the page once in the login JSON and must come back in
  ``X-FileHub-Token``. Comparing the two proves the requester is our JavaScript.
* **Same-origin check on ``Origin``/``Referer``** where present, against the detected host:port. The
  detected address changes between boots, so the expected origin is built per request from the
  request's own ``Host`` header rather than from a constant — and a request whose ``Host`` is neither
  the detected IP nor localhost is rejected outright (DNS-rebinding style probing).
* **Safe methods are exempt** — GET/HEAD only read; making them require a token would break the
  download link a user pastes into a chat.
* Mutating requests without the token get 403 with an actionable message, never a silent accept.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import time

from .. import db
from .pin import ROLES

log = logging.getLogger("filehubnas.security.csrf")

SESSION_COOKIE = "fh_session"
TOKEN_HEADER = "X-FileHub-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def new_token(length: int = 32) -> str:
    """URL-safe, unguessable. ``secrets`` again, not ``random``."""
    return secrets.token_urlsafe(length)


def issue(*, role: str, client_ip: str = "", user_agent: str = "", device_name: str = "") -> dict[str, str]:
    """Create a session row and its paired CSRF token.

    The token is stored *with* the session rather than derived from it: revoking a device must not
    be possible by guessing that a token is a pure function of a cookie an attacker can plant.
    """
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    token = new_token()
    session = new_token(24)
    now = time.time()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO sessions(token,role,csrf_token,created_at,last_seen,client_ip,user_agent,"
            "device_name) VALUES(?,?,?,?,?,?,?,?)",
            (session, role, token, now, now, client_ip, user_agent[:200], device_name[:80]),
        )
    return {"session": session, "csrf": token, "role": role}


def validate_token(session: str, supplied: str) -> bool:
    """Constant-time compare against the stored token. No session → no match."""
    if not session or not supplied:
        return False
    row = db.query_one(
        "SELECT csrf_token FROM sessions WHERE token=? AND revoked_at IS NULL", (session,)
    )
    if row is None or not row["csrf_token"]:
        return False
    return hmac.compare_digest(str(row["csrf_token"]), str(supplied)[:128])


def _host_of(value: str) -> str:
    """``http://169.254.137.1:8471/x`` → ``169.254.137.1``; ``[::1]:8471`` → ``::1``."""
    _, _, rest = value.partition("://") if "://" in value else ("", "", value)
    authority = rest.split("/", 1)[0]
    if authority.startswith("["):  # IPv6 literal
        return authority.partition("]")[0][1:]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


def _host_matches(host: str, expected_hosts: set[str], trusted_suffixes: tuple[str, ...]) -> bool:
    """Exact membership, or a suffix that starts at a dot boundary.

    The boundary is the whole point: ``"e2b.app" in "evil-e2b.app"`` is True, so a substring test would
    hand the rebinding defence straight back to anyone who could register a domain name.
    """
    if host in expected_hosts or host in LOCAL_HOSTS:
        return True
    for suffix in trusted_suffixes:
        cleaned = suffix.lstrip(".").lower()
        if cleaned and (host == cleaned or host.endswith("." + cleaned)):
            return True
    return False


def origin_allowed(
    origin: str,
    expected_hosts: set[str],
    *,
    port: int | None = None,
    trusted_suffixes: tuple[str, ...] = (),
) -> bool:
    """True when ``origin``'s host (and port, when given) is one we are actually listening on.

    ``expected_hosts`` comes from the hotspot's *detected* address, not a constant, because the
    address moves; an attacker page on the same LAN cannot put our IP in its ``Origin``.

    The port matters as well as the host: an origin of ``http://192.168.137.1:8766`` is *not* this
    app, and accepting it would let any other service on the PC's hotspot address mint a
    same-looking origin.
    """
    if not origin:
        return True  # non-browser client (curl, the GUI's own health probe); header checks still apply
    scheme = origin.split("://", 1)[0]
    if scheme not in ("http", "https"):
        return False
    host = _host_of(origin)
    if not host or "@" in origin or ":" in host:
        return False  # userinfo or an unparsed IPv6/host:port remnant is not a bare hostname
    if port is not None:
        _, _, stated = origin.rpartition(":")
        if "/" in stated:
            pass  # no port in the origin at all: default for the scheme, so not ours to compare
        elif not stated.isdigit() or int(stated) != port:
            return False
    return _host_matches(host, expected_hosts, trusted_suffixes)


def host_allowed(
    host_header: str,
    expected_hosts: set[str],
    *,
    port: int | None = None,
    trusted_suffixes: tuple[str, ...] = (),
) -> bool:
    """Reject a request whose ``Host`` names a machine we are not — the DNS-rebinding guard.

    Without this, malware on the phone can resolve ``evil.example`` to ``169.254.137.1`` and the
    browser will happily send same-origin requests to us with a ``Origin: http://evil.example`` that
    the token check *would* pass, because the token is attached to the session, not the hostname.
    """
    if not host_header:
        return False
    # The port is checked *first*: a `return True` for an allowed hostname earlier would make this
    # check unreachable, and `Host: 192.168.137.1:9999` would be accepted for a server on 8471.
    if port is not None and ":" in host_header:
        _, _, stated = host_header.rpartition(":")
        if stated.isdigit() and int(stated) != port:
            return False
    return _host_matches(_host_of(host_header), expected_hosts, trusted_suffixes)


def revoke(session: str) -> None:
    """Mark revoked rather than delete, so the audit trail can still name the device."""
    with db.transaction() as conn:
        conn.execute(
            "UPDATE sessions SET revoked_at=?, csrf_token='' WHERE token=?", (time.time(), session)
        )


def purge_stale(max_age_seconds: float = 12 * 3600) -> int:
    """Signed-in devices from a previous hotspot session are useless; drop them at startup."""
    import time

    cutoff = time.time() - max_age_seconds
    stale = [row["token"] for row in db.query(
        "SELECT token FROM sessions WHERE last_seen < ? OR revoked_at IS NOT NULL", (cutoff,)
    )]
    if not stale:
        return 0
    with db.transaction() as conn:
        placeholders = ",".join("?" * len(stale))
        conn.execute(f"DELETE FROM sessions WHERE token IN ({placeholders})", tuple(stale))
    log.info("cleared %s stale session(s) from a previous run", len(stale))
    return len(stale)


__all__ = [
    "SAFE_METHODS",
    "SESSION_COOKIE",
    "TOKEN_HEADER",
    "host_allowed",
    "issue",
    "new_token",
    "origin_allowed",
    "purge_stale",
    "revoke",
    "validate_token",
]
