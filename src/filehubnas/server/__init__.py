"""HTTP server: the filesystem jail, resumable uploads, range streaming, the Flask app.

Importing this package must not import Flask — the jail and the upload store are used by the CLI and
the GUI's diagnostics without a web stack being present.
"""

from __future__ import annotations

from .fs import (
    BadPath,
    Conflict,
    Entry,
    EscapeAttempt,
    Jail,
    JailError,
    NotFound,
    ReadOnly,
    VirtualPath,
    sha256_file,
)

__all__ = [
    "BadPath",
    "Conflict",
    "Entry",
    "EscapeAttempt",
    "Jail",
    "JailError",
    "NotFound",
    "ReadOnly",
    "VirtualPath",
    "sha256_file",
]
