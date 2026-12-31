"""HTTP server: the filesystem jail, resumable uploads, range streaming, the Flask app.

Importing this package must not import Flask — the jail and the upload store are used by the CLI and
the GUI's diagnostics without a web stack being present.
"""

from __future__ import annotations

from . import ranges, uploads  # noqa: F401  (re-exported for callers; neither pulls in Flask)
from .fs import (
    RESERVED_NAMES,
    TRASH_DIRNAME,
    UPLOAD_DIRNAME,
    BadPath,
    Conflict,
    Entry,
    EscapeAttempt,
    Jail,
    JailError,
    NotFound,
    ReadOnly,
    VirtualPath,
    check_segment_name,
    sha256_file,
)

__all__ = [
    "RESERVED_NAMES",
    "TRASH_DIRNAME",
    "UPLOAD_DIRNAME",
    "BadPath",
    "Conflict",
    "Entry",
    "EscapeAttempt",
    "Jail",
    "JailError",
    "NotFound",
    "ReadOnly",
    "VirtualPath",
    "check_segment_name",
    "ranges",
    "sha256_file",
    "uploads",
]
