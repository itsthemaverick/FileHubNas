"""Request-level security: identity, CSRF, headers, limits.

Kept out of ``app.py`` so the policy can be unit-tested without a Flask test client, and because the
same checks have to apply to a route whether it is added today or in Phase 3.

The threat model is a phone on an open-ish WPA2 hotspot where the *user* is not the only person who
can reach the port: anything else joined to the AP can. Hence every mutating route needs a session,
a token and a matching origin, and every response carries a CSP that allows nothing external — which
also protects the user from a file they downloaded being able to call back.
"""

from __future__ import annotations

import contextlib
import logging
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from .. import db
from ..security import csrf, ratelimit
from ..security.pin import ROLES, verify_pin

log = logging.getLogger("filehubnas.server.security")

MAX_BODY_BYTES = 32 * 1024 * 1024  # one chunk plus slack; the upload route enforces the chunk cap
CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "media-src 'self' blob:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@dataclass(frozen=True)
class Principal:
    """Who is asking. ``role`` is the only thing that gates a route; ``token`` is internal."""

    role: str
    token: str
    client_ip: str = ""
    device_name: str = ""

    @property
    def can_write(self) -> bool:
        return self.role == "readwrite"


ANONYMOUS = Principal(role="anonymous", token="")


def login(
    pin: str,
    *,
    hashes: dict[str, str],
    client_ip: str = "",
    user_agent: str = "",
    device_name: str = "",
    now: float | None = None,
) -> tuple[Principal | None, str, dict[str, object]]:
    """Return ``(principal, message, extra)``.

    Never reveals *which* role the PIN matched or whether it was wrong vs throttled: an attacker
    probing the AP learns nothing more than "that attempt failed", and the retry delay is what the
    backoff already tells them.

    ``hashes`` is supplied rather than read from settings so the caller decides where secrets come
    from (DPAPI-backed store in Phase 2, plain settings during development) and this function stays
    testable without touching the filesystem.
    """
    if not pin:
        return None, "Enter your PIN.", {}
    allowed, state = ratelimit.check(client_ip, "")
    if not allowed:
        wait = float(state.get("retry_after", 0.0))
        return None, ratelimit.human_retry_after(wait) or "Too many attempts.", {"retry_after": wait}
    matched: str | None = None
    for role in ROLES:
        stored = hashes.get(f"pin_{role}_hash") or ""
        if stored and verify_pin(pin, stored):
            matched = role
            break
    if matched is None:
        # One bucket per client, not per role: with two PINs, per-role buckets would double the
        # guesses available before any lockout bites.
        new_state = ratelimit.record_failure(client_ip, "", now=now)
        wait = float(new_state.get("retry_after", 0.0))
        db.audit("login.failed", subject="pin", client_ip=client_ip)
        message = "That PIN is not right."
        if wait:
            message += " " + ratelimit.human_retry_after(wait)
        return None, message, {"retry_after": wait, "attempts": new_state.get("attempts", 0)}
    _upgrade_hash(matched, pin, hashes)
    issued = csrf.issue(role=matched, client_ip=client_ip, user_agent=user_agent,
                        device_name=device_name)
    db.audit("login.ok", subject=matched, client_ip=client_ip, detail=device_name[:60])
    log.info("signed in role=%s from %s as %r", matched, client_ip or "?", device_name or "unknown")
    return (
        Principal(role=matched, token=issued["session"], client_ip=client_ip, device_name=device_name),
        "Welcome.",
        {"csrf": issued["csrf"], "role": matched},
    )


def _upgrade_hash(role: str, pin: str, hashes: dict[str, str]) -> None:
    """Rehash with the production profile the moment a login proves the PIN is known.

    This is what makes a weaker-but-legal stored hash self-healing instead of a permanent downgrade:
    nobody has to remember to "re-save the PIN", and a build that ever shipped a lighter profile
    converges on STRONG on the next successful sign-in. Skipped when the hash is already STRONG, so
    the normal login path pays one scrypt, not two.
    """
    from .. import config as settings
    from ..security.pin import STRONG, hash_pin, needs_rehash

    key = f"pin_{role}_hash"
    stored = hashes.get(key) or ""
    if not stored or not needs_rehash(stored):
        return
    fresh = hash_pin(pin, profile=STRONG)
    hashes[key] = fresh  # so a second login in this process does not rehash again
    try:
        settings.load()[f"security.{key}"] = fresh
        settings.load().save()
        log.info("upgraded the %s PIN hash to the production scrypt profile", role)
    except OSError:
        log.warning("could not persist the upgraded %s PIN hash", role, exc_info=True)


def identify(cookie_value: str | None) -> Principal | None:
    """Resolve a session cookie to a principal. Expired/revoked → None, silently."""
    if not cookie_value:
        return None
    row = db.query_one(
        "SELECT role, revoked_at FROM sessions WHERE token=?", (cookie_value[:128],)
    )
    if row is None or row["revoked_at"] is not None:
        return None
    # Touch is bookkeeping for the "signed-in devices" list; a locked database must not turn a
    # successful page load into a 500.
    with contextlib.suppress(Exception):
        db.execute("UPDATE sessions SET last_seen=? WHERE token=?", (time.time(), cookie_value[:128]))
    return Principal(role=row["role"], token=cookie_value[:128])


def logout(principal: Principal | None) -> None:
    if principal and principal.token:
        csrf.revoke(principal.token)
        db.audit("logout", subject=principal.role, client_ip=principal.client_ip)


def require_write(principal: Principal | None) -> str | None:
    """``None`` when allowed, otherwise the message to show. Two lines, one concept."""
    if principal is None:
        return "Sign in first."
    if not principal.can_write:
        return "This device is signed in read-only; the write PIN is needed to change files."
    return None


def _origin_from(url: str) -> str:
    """``scheme://host[:port]`` of an absolute URL, so a Referer can be judged like an Origin.

    Returns "" on anything unparseable rather than raising: a garbage header is a refused request, not
    a 500, and the caller treats "" as "no evidence" the same way it treats a missing Origin.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def login_allowed(
    *,
    origin: str | None,
    referer: str | None = None,
    sec_fetch_site: str | None,
    expected_hosts: set[str],
    port: int | None = None,
    trusted_suffixes: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Gate the sign-in form itself, before a single PIN is compared.

    ``/api/login`` is the only mutating route with no session, so there is no CSRF token to validate —
    and it was left completely unguarded, which is not harmless: the throttle buckets by client IP, and
    a page on the hotspot can POST guesses from the *victim's own* browser. Eight guesses and the
    legitimate user is in a 15-minute cool-down on their own share. Refusing the request before
    :func:`login` runs costs nothing and stops the budget being spent at all.

    Three headers, any of which can be absent:

    * ``Origin`` — a browser sends it on same-origin POST in Chrome and Edge, and in Firefox for
      secure contexts; a non-browser client (curl, the smoke script, the desktop app's health probe)
      sends none. Absent means "not a web page", so :func:`csrf.origin_allowed` already returns True
      for it and a wrong one returns False.
    * ``Sec-Fetch-Site`` — the header that survives a form submission where ``Origin`` may not. Only
      ``cross-site`` is refused; ``none``/``same-origin``/``same-site`` and a missing header (older
      browsers, non-browser clients) pass. Refusing on absence would break the scripted gate for no
      security gain.
    """
    # A Referer stands in when Origin is absent: some browsers leave Origin off exactly where a
    # same-page navigation would, and an attacker page is not one of those.
    probe = origin or _origin_from(referer or "")
    if not csrf.origin_allowed(probe or "", expected_hosts, port=port,
                               trusted_suffixes=trusted_suffixes):
        log.warning("rejected a cross-origin sign-in attempt from Origin=%r Referer=%r", origin, referer)
        return False, "This sign-in came from another page."
    site = (sec_fetch_site or "").strip().lower()
    if site == "cross-site":
        log.warning("rejected a cross-site sign-in attempt (Sec-Fetch-Site: %s)", site)
        return False, "This sign-in came from another page."
    return True, ""


def mutation_allowed(
    *,
    method: str,
    principal: Principal | None,
    supplied_token: str | None,
    origin: str | None,
    host: str | None,
    expected_hosts: set[str],
    port: int | None = None,
    trusted_suffixes: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """The full gate for a state-changing request. Ordered cheapest and most specific first."""
    if method.upper() in csrf.SAFE_METHODS:
        return True, ""
    if principal is None:
        return False, "Sign in first."
    if not supplied_token or not csrf.validate_token(principal.token, supplied_token):
        return False, "This request is missing its security token; reload the page and try again."
    if not csrf.host_allowed(host or "", expected_hosts, port=port,
                           trusted_suffixes=trusted_suffixes):
        log.warning("rejected request with unexpected Host=%r from a signed-in session", host)
        return False, "This request was addressed to a host this server is not."
    if not csrf.origin_allowed(origin or "", expected_hosts, port=port,
                             trusted_suffixes=trusted_suffixes):
        log.warning("rejected cross-origin %s from %s", method, principal.client_ip)
        return False, "This request came from another page; reload and try again."
    return True, ""


def security_headers(*, nonce: str = "") -> dict[str, str]:
    """Applied to every response, including errors — a 403 page is still a page.

    ``frame-ancestors 'none'`` plus ``X-Frame-Options`` stop the QR screen being clickjacked from
    another app on the phone; ``nosniff`` stops a downloaded .txt being executed as script by an
    optimistic browser; the referrer policy keeps the URL (which contains no secret, but reveals the
    hotspot address) off any page the user might navigate to next.
    """
    return {
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cache-Control": "no-store",
    }


def session_cookie(name: str, value: str, *, max_age: int = 12 * 3600) -> dict[str, object]:
    """Cookie attributes in one place so a route cannot forget ``HttpOnly``.

    ``SameSite=Strict`` is the correct setting here and not merely defensive: the app is one origin,
    there is no reason for a cross-site navigation to carry the session at all.
    """
    return {
        "key": name,
        "value": value,
        "max_age": max_age,
        "httponly": True,
        "samesite": "Strict",
        "path": "/",
    }


__all__ = [
    "ANONYMOUS",
    "CSP",
    "MAX_BODY_BYTES",
    "Principal",
    "identify",
    "login",
    "logout",
    "login_allowed",
    "mutation_allowed",
    "require_write",
    "security_headers",
    "session_cookie",
]
