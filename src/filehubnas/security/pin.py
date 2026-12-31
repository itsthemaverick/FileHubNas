"""PIN hashing and role binding.

There is no network on this machine by design, so an offline attacker has the SQLite file and the
alphabet — a 6-digit PIN has ~2x10^6 possibilities, which a GPU would exhaust instantly against a
fast hash. The defence is a deliberately slow KDF plus the rate limiter, and the KDF has to be slow
*on purpose*: ``hashlib.scrypt`` with n=2^15 uses 32 MiB and ~100 ms per guess, which turns a
year-guess job into a century-guess job for free, because nobody is logging in a thousand times a
second.

The encoded form records its own parameters (``scrypt$N$r$p$salt$hash``) so a future parameter bump
verifies old hashes correctly instead of locking everyone out. That is also why :func:`verify_pin`
refuses to accept a hash whose parameters are below the production floor — a test profile must be
requested explicitly, never stumbled into by shipping a settings file that was written by a debug
build.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets

log = logging.getLogger("filehubnas.security.pin")

ROLES = ("readonly", "readwrite")
PIN_LENGTH = 6

#: Production parameters. 32 MiB, ~100 ms. Deliberately not configurable by callers.
STRONG = (1 << 15, 8, 1)
#: Deliberately *below* the verification floor: used by tests that assert a weak stored hash is
#: refused, and by nothing that expects ``verify_pin`` to succeed.
TEST = (1 << 12, 8, 1)
#: The fastest profile that ``verify_pin`` accepts without a bypass flag, i.e. exactly at the floor.
#: Use this to seed test fixtures — it keeps the suite honest (a weak hash is rejected because it is
#: weak, not because the test turned the check off) at ~10x the cost of STRONG rather than 1000x.
CI = (1 << 14, 8, 1)

# Anything below this in a *stored* hash means the file did not come from a release build, so we
# refuse rather than silently trade the user's offline-brute-force resistance for compatibility.
_MIN_N = CI[0]
KEY_LEN = 32
SALT_LEN = 16

ALGORITHM = "scrypt"


def generate_pin(length: int = PIN_LENGTH) -> str:
    """Numeric PIN from ``secrets``. Returned once, never stored — see ``config.ensure_first_run_secrets``."""
    if length < 4:
        raise ValueError("a PIN shorter than 4 digits is not an access control")
    return "".join(secrets.choice("0123456789") for _ in range(length))


def normalise(pin: str) -> str:
    """Strip separators a user may type (``123 456``, ``123-456``) and whitespace.

    Phones autofill passwords with trailing spaces, and iOS keypads can emit a non-breaking space;
    rejecting those silently looks like "wrong PIN" and burns the attacker's allowance instead of
    the real user's.
    """
    return "".join(ch for ch in (pin or "") if ch.isdigit())


def hash_pin(pin: str, *, profile: tuple[int, int, int] = STRONG) -> str:
    """Salted scrypt digest, self-describing. Empty input is refused rather than hashed."""
    secret = normalise(pin)
    if not secret:
        raise ValueError("cannot hash an empty PIN")
    n, r, p = profile
    salt = secrets.token_bytes(SALT_LEN)
    digest = _scrypt(secret, salt, n, r, p)
    return "$".join(
        (
            ALGORITHM,
            str(n),
            str(r),
            str(p),
            _b64(salt),
            _b64(digest),
        )
    )


def _scrypt(secret: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """scrypt with an explicit memory ceiling.

    ``hashlib.scrypt`` defaults ``maxmem`` to OpenSSL's 32 MiB, and the production profile
    (n=2**15, r=8) needs 128·N·r = 32 MiB *exactly* — so the default raises
    ``[digital envelope routines] memory limit exceeded``. Left unfixed this crashes the first-run
    PIN screen on every real machine, and the failure only shows up with the production profile, i.e.
    never in a suite that hashes with a smaller one.
    """
    need = 128 * n * r * p + (1 << 20)  # working set plus allocator slack
    return hashlib.scrypt(
        secret.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=KEY_LEN, maxmem=need
    )


def verify_pin(pin: str, encoded: str, *, allow_weak: bool = False) -> bool:
    """Constant-time check against a stored hash. Never raises on malformed input.

    Returning ``False`` for a corrupt/missing hash is deliberate: a garbage field must mean "no
    access", not "exception page that a developer turns into a permissive fallback".
    """
    if not encoded or not isinstance(encoded, str):
        return False
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != ALGORITHM:
        log.warning("stored PIN hash is not in %s format; refusing it", ALGORITHM)
        return False
    try:
        _, n, r, p, salt, digest = parts
        params = (int(n), int(r), int(p))
        raw_salt = _unb64(salt)
        raw_digest = _unb64(digest)
    except (ValueError, TypeError) as exc:
        log.warning("malformed PIN hash: %s", exc)
        return False
    if params[0] < _MIN_N and not allow_weak:
        # A release build never writes this. If it appears, the file came from a debug run or was
        # edited, and silently accepting it would hide the fact.
        log.error(
            "PIN hash uses n=%s which is below the production floor; refusing. "
            "Re-issue the PIN (Settings → Regenerate).",
            params[0],
        )
        return False
    secret = normalise(pin)
    if not secret:
        return False
    try:
        n, r, p = params
        # Same explicit ceiling as _scrypt: a stored STRONG hash must be verifiable, and hashlib's
        # default maxmem is exactly the amount this profile needs.
        candidate = hashlib.scrypt(
            secret.encode("utf-8"), salt=raw_salt, n=n, r=r, p=p,
            dklen=len(raw_digest), maxmem=128 * n * r * p + (1 << 20),
        )
    except (ValueError, MemoryError, OverflowError) as exc:
        log.error("scrypt failed for stored parameters %s: %s", params, exc)
        return False
    return hmac.compare_digest(candidate, raw_digest)


def needs_rehash(encoded: str) -> bool:
    """True when a verified login should re-store the hash with current parameters."""
    parts = (encoded or "").split("$")
    if len(parts) != 6 or parts[0] != ALGORITHM:
        return True
    return tuple(int(part) for part in parts[1:4]) != STRONG


def strength_report(encoded: str) -> dict[str, object]:
    """For the Diagnostics page: is this hash as strong as we think it is?"""
    parts = (encoded or "").split("$")
    if len(parts) != 6 or parts[0] != ALGORITHM:
        return {"algorithm": parts[0] if parts else "none", "ok": False, "reason": "unrecognised format"}
    n, r, p = (int(part) for part in parts[1:4])
    ok = n >= _MIN_N
    return {
        "algorithm": ALGORITHM,
        "n": n,
        "r": r,
        "p": p,
        "memory_mib": max(1, (n * r * 128) // (1024 * 1024)),
        "ok": ok,
        # distinct from `ok`: a hash can be acceptable but still lighter than what this build would
        # produce, which is what drives the silent upgrade on next successful login.
        "needs_rehash": (n, r, p) != STRONG,
        "reason": "" if ok else f"n={n} is below the {_MIN_N} floor",
    }


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


__all__ = [
    "CI",
    "ALGORITHM",
    "PIN_LENGTH",
    "ROLES",
    "STRONG",
    "TEST",
    "generate_pin",
    "hash_pin",
    "needs_rehash",
    "normalise",
    "strength_report",
    "verify_pin",
]
