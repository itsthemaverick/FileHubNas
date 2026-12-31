"""QR payload construction and rendering (Phase 1 subset: Wi-Fi join + server URL).

Two codes, always shown together, because they solve different problems:

* the ``WIFI:`` code makes joining painless (iOS 11+ and Android both offer it directly);
* the URL code is what actually opens the app once joined.

Both are **regenerated** whenever any input changes — SSID, key, address, port — never patched.
That matters because Windows changes the hotspot SSID/password when the user edits it in Settings,
and the driver changes the address between boots.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..hotspot.contracts import Lease
from ..paths import qr_dir

log = logging.getLogger("filehubnas.qr")

_ESCAPABLE = '\\;,:"'


def escape(value: str) -> str:
    """MECARD-style escaping. A password containing ``;`` must not truncate the config."""
    out = []
    for char in value or "":
        out.append("\\" + char if char in _ESCAPABLE else char)
    return "".join(out)


def wifi_payload(lease: Lease) -> str:
    """``WIFI:T:WPA;S:ssid;P:pass;H:false;;``

    ``T:`` uses the short form Android's parser expects (``WPA`` for WPA2-PSK). ``H:`` is false:
    a hidden network would not appear in the phone's list, which defeats the purpose.
    """
    security = (lease.security or "WPA2PSK").upper()
    token = "WPA" if "WPA2" in security or security == "WPAPSK" else security
    parts = [f"T:{token}", f"S:{escape(lease.ssid)}", f"P:{escape(lease.passphrase)}"]
    parts.append("H:true" if lease.hidden else "H:false")
    return "WIFI:" + ";".join(parts) + ";;"


def url_payload(lease: Lease, port: int, *, scheme: str = "http") -> str:
    return lease.url(port, scheme=scheme)


def as_text(lease: Lease, port: int, *, scheme: str = "http") -> dict[str, str]:
    """Everything the GUI prints beside the codes, so a broken camera is not a blocker."""
    return {
        "wifi": wifi_payload(lease),
        "url": url_payload(lease, port, scheme=scheme) if lease.ipv4 else "",
        "ssid": lease.ssid,
        "passphrase": lease.passphrase,
        "host": lease.ipv4 or "",
        "port": str(port),
    }


def render_ascii(text: str, *, border: int = 1) -> str:
    """Terminal rendering, for the CLI and for copy-pasted bug reports."""
    import qrcode

    code = qrcode.QRCode(border=border, box_size=1, error_correction=qrcode.constants.ERROR_CORRECT_M)
    code.add_data(text)
    code.make(fit=True)
    matrix = code.get_matrix() if hasattr(code, "get_matrix") else code.modules
    width = code.modules_count
    pad = "  " * border
    row_width = (width + 2 * border) * 2
    rows: list[str] = [" " * row_width] * border
    for index in range(width):
        row = (
            matrix[index]
            if isinstance(matrix[0], (list, tuple))
            else matrix[index * width : (index + 1) * width]
        )
        cells = "".join("██" if cell else "  " for cell in row[:width])
        rows.append(pad + cells + pad)
    rows += [" " * row_width] * border
    return "\n".join(rows)


def render_png(text: str, dest: Path | str, *, box_size: int = 10, border: int = 4) -> Path:
    """Write a PNG for the GUI to load. Returns the path written."""
    import qrcode
    from qrcode.image.pil import PilImage

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    code = qrcode.QRCode(
        box_size=box_size, border=border, error_correction=qrcode.constants.ERROR_CORRECT_M
    )
    code.add_data(text)
    code.make(fit=True)
    # qrcode>=7.4 wants the factory class; the "pil" string shortcut is only accepted by make().
    image = code.make_image(image_factory=PilImage)
    image.save(dest)
    log.debug("wrote QR png %s (%d chars encoded)", dest, len(text))
    return dest


def render_pair(lease: Lease, port: int, *, directory: Path | None = None, scheme: str = "http"):
    """Write both codes for a lease. Returns ``{"wifi": Path, "url": Path}``."""
    directory = Path(directory) if directory else qr_dir()
    outputs: dict[str, Path] = {"wifi": render_png(wifi_payload(lease), directory / "wifi.png")}
    if lease.ipv4:
        outputs["url"] = render_png(url_payload(lease, port, scheme=scheme), directory / "url.png")
    return outputs
