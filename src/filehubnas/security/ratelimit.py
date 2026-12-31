"""Login throttling: exponential backoff per IP *and* per identifier, persisted in SQLite.

Why both buckets: the hotspot hands out addresses from one /24, so an attacker on the phone next to
you may share a NAT-ish IP with the real user — per-IP alone either lets them bypass it by
re-joining for a new lease or locks the owner out. Per-identifier alone lets one client spray
across the subnet. Intersecting the two is the cheap way to make "guess 2x10^6 PINs" take longer
than the battery.

The counters live in SQLite, not memory, on purpose: restarting the app (or crashing it, which the
hotspot watchdog may do) must not reset a brute-forcer's progress. The backoff is *cumulative*
across restarts within the window.
"""

from __future__ import annotations

import hashlib
import logging
import time

from .. import db
from . import pin as pin_module

log = logging.getLogger("filehubnas.security.ratelimit")

#: 1s, 2s, 4s, 8s, 16s, 30s, 30s … then the cool-down engages.
BACKOFF_STEPS: tuple[float, ...] = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)
#: Consecutive failures before the long cool-down replaces per-attempt backoff.
COOLDOWN_AFTER = 8
COOLDOWN_SECONDS = 900.0
#: A failure window this old is treated as fresh, so yesterday's typos do not punish today's login.
WINDOW_SECONDS = 1800.0

IP_PREFIX_LEN = 32  # a whole IPv4 address; do not bucket by /24 (see module docstring)


def _ip_bucket(client_ip: str) -> str:
    return f"ip:{(client_ip or 'unknown')[:64]}"


def _pin_bucket(identifier: str, role_hint: str = "") -> str:
    """A bucket name that can never contain the secret, structurally rather than by convention.

    The docstring used to just *claim* this and rely on every caller passing a role or device label.
    One caller handing in the guess — which is exactly what a login route under pressure does — would
    have written every attempted PIN into ``login_attempts``, turning the rate limiter into a list of
    what the attacker tried and leaking it to whatever renders that table. So the free text is a label
    only, and everything else goes through a one-way digest: distinct identifiers still get distinct
    buckets, and nothing reversible or readable is stored.
    """
    label = (role_hint or "").strip().replace(" ", "_")[:32]
    if not identifier:
        return f"pin:{label or 'unknown'}"
    if label and identifier == label:
        # "readonly" as an identifier is a role, not a secret: keep it legible.
        return f"pin:{label}"
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:16]
    return f"pin:{label}:{digest}" if label else f"pin:h{digest}"


def status(client_ip: str = "", identifier: str = "", *, now: float | None = None) -> dict[str, float | int]:
    """Current throttle state for a would-be login. Pure read — never mutates."""
    moment = time.time() if now is None else now
    rows = [
        db.query_one("SELECT * FROM login_attempts WHERE bucket=?", (bucket,))
        for bucket in (bucket for bucket in (_ip_bucket(client_ip), _pin_bucket(identifier)) if bucket)
    ]
    wait = 0.0
    attempts = 0
    for row in rows:
        if row is None:
            continue
        if moment - row["last_at"] > WINDOW_SECONDS:
            continue  # stale window: expired rather than blocking
        remaining = max(0.0, row["locked_until"] - moment)
        if remaining > wait:
            wait = remaining
        attempts = max(attempts, row["attempts"])
    return {"retry_after": round(wait, 2), "attempts": attempts, "locked": wait > 0}


def check(client_ip: str = "", identifier: str = "") -> tuple[bool, dict[str, float | int]]:
    allowed = status(client_ip, identifier)
    return (not allowed["locked"]), allowed


def record_failure(client_ip: str = "", identifier: str = "", *, now: float | None = None) -> dict[str, float]:
    """Register a bad PIN and return the new state (including how long to wait)."""
    moment = time.time() if now is None else now
    state: dict[str, float] = {"retry_after": 0.0, "attempts": 0}
    for bucket in filter(None, (_ip_bucket(client_ip), _pin_bucket(identifier))):
        with db.transaction() as conn:
            row = conn.execute("SELECT * FROM login_attempts WHERE bucket=?", (bucket,)).fetchone()
            if row is None or moment - row["last_at"] > WINDOW_SECONDS:
                attempts, first_at = 1, moment
            else:
                attempts, first_at = row["attempts"] + 1, row["first_at"]
            delay = _delay_for(attempts)
            locked_until = moment + delay if delay else 0.0
            conn.execute(
                "INSERT INTO login_attempts(bucket,attempts,first_at,last_at,locked_until) "
                "VALUES(?,?,?,?,?) ON CONFLICT(bucket) DO UPDATE SET "
                "attempts=excluded.attempts, first_at=excluded.first_at, "
                "last_at=excluded.last_at, locked_until=excluded.locked_until",
                (bucket, attempts, first_at, moment, locked_until),
            )
        state["retry_after"] = max(state["retry_after"], delay)
        state["attempts"] = max(state["attempts"], attempts)
    if state["retry_after"] >= COOLDOWN_SECONDS / 2:
        log.warning(
            "login cool-down engaged for ip=%s (%s attempts) — possible PIN guessing on the AP",
            client_ip or "?",
            state["attempts"],
        )
        db.audit("login.cooldown", subject=identifier or "pin", client_ip=client_ip,
                 detail=f"attempts={state['attempts']}")
    return state


def record_success(client_ip: str = "", identifier: str = "", *, now: float | None = None) -> None:
    """Clear the counters on a good login.

    Only the *per-identifier* bucket is cleared: a successful login from an IP that has been failing
    is itself suspicious (a shared-AP neighbour who happened to guess right), so the IP's history is
    kept as context for the audit trail.
    """
    moment = time.time() if now is None else now
    with db.transaction() as conn:
        conn.execute(
            "UPDATE login_attempts SET attempts=0, locked_until=0, last_at=? WHERE bucket=?",
            (moment, _pin_bucket(identifier)),
        )


def _delay_for(attempts: int) -> float:
    """Attempts are 1-based: the first failure already costs a second."""
    if attempts <= 0:
        return 0.0
    if attempts > COOLDOWN_AFTER:
        return COOLDOWN_SECONDS
    return BACKOFF_STEPS[min(attempts, len(BACKOFF_STEPS)) - 1]


def human_retry_after(seconds: float) -> str:
    if seconds <= 0:
        return ""
    if seconds < 60:
        return f"Try again in {seconds:.0f} seconds."
    minutes = int(seconds // 60)
    return f"Too many attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}."


def prune(*, now: float | None = None) -> int:
    """Drop long-expired buckets. Called from the GUI's idle timer, not per request."""
    moment = time.time() if now is None else now
    return db.execute(
        "DELETE FROM login_attempts WHERE locked_until < ? AND last_at < ?",
        (moment, moment - COOLDOWN_SECONDS),
    )


def verify_and_throttle(
    provided_pin: str, stored_hash: str, *, client_ip: str = "", identifier: str = ""
) -> tuple[bool, dict[str, float | int]]:
    """The single entry point the login route calls: throttle check → constant-time verify → record.

    Returns ``(ok, state)``. ``state`` carries ``retry_after`` so the caller can render
    :func:`human_retry_after` instead of a bare "wrong PIN", which is what stops a user with sticky
    fingers from concluding the app is broken.
    """
    allowed, current = check(client_ip, identifier)
    if not allowed:
        log.info("login refused by throttle for ip=%s (retry in %.0fs)", client_ip or "?",
                 current["retry_after"])
        return False, current
    ok = pin_module.verify_pin(provided_pin, stored_hash)
    if ok:
        record_success(client_ip, identifier)
    else:
        state = record_failure(client_ip, identifier)
        current = {**current, **state, "locked": state["retry_after"] > 0}
    return ok, current


__all__ = [
    "BACKOFF_STEPS",
    "COOLDOWN_AFTER",
    "COOLDOWN_SECONDS",
    "check",
    "human_retry_after",
    "prune",
    "record_failure",
    "record_success",
    "status",
    "verify_and_throttle",
]
