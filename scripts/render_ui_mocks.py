#!/usr/bin/env python3
"""Render the browser UI as labelled illustrations, from the shipped CSS.

**These are not screenshots.** No browser exists in the environment that builds this repo (the sandbox
has no Chromium and cannot install one), and a README needs something visual. So instead of drawing an invented design, this reads the real palette out of ``server/static/app.css`` and the real labels out
of ``server/templates/*.html``, and draws those. If you change the accent colour or rename a button, the
illustrations change with it, which is the useful property.

Every image carries a visible "illustration" caption for exactly that reason: a mock that travels out
of the README should not be able to pass for a capture.

For a real capture, run the app and screenshot it::

    filehubnas --serve-only --folder <path> --allow-lan
    # open http://<this machine>:8471/ on the phone, then take a phone screenshot

Usage::

    python scripts/render_ui_mocks.py            # writes docs/screenshots/*.png
    python scripts/render_ui_mocks.py --check    # fail if the palette/labels no longer match
"""

from __future__ import annotations

import argparse
import math
import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "filehubnas" / "server"
CSS = SRC / "static" / "app.css"
TEMPLATES = SRC / "templates"
OUT = ROOT / "docs" / "screenshots"

SCALE = 2
PHONE_W, PHONE_H = 390, 800


def palette() -> dict[str, str]:
    """The ``:root`` custom properties from the stylesheet that actually ships."""
    text = CSS.read_text(encoding="utf-8")
    block = re.search(r":root\s*\{(.*?)\}", text, re.S)
    if not block:
        raise SystemExit("app.css has no :root block; the illustrations would be fiction")
    found = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{3,8})", block.group(1)))
    for required in ("bg", "panel", "line", "fg", "dim", "accent", "bad", "good"):
        if required not in found:
            raise SystemExit(f"--{required} missing from app.css")
    return found


def labels() -> dict[str, str]:
    """Headline/label text taken from the templates rather than retyped here."""
    login = (TEMPLATES / "login.html").read_text(encoding="utf-8")
    index = (TEMPLATES / "index.html").read_text(encoding="utf-8")

    def first(pattern: str, text: str, default: str = "") -> str:
        match = re.search(pattern, text, re.S)
        return re.sub(r"\s+", " ", match.group(1)).strip() if match else default

    return {
        "title": first(r"<h1>\{\{\s*(\w+)\s*\}\}", login, "FileHubNAS").replace("app", "FileHubNAS"),
        "subtitle": first(r'<p class="sub">(.*?)</p>', login),
        "pin_field": first(r'<label for="pin">(.*?)</label>', login),
        "device_field": first(r'<label for="device">(.*?)<', login),
        "device_hint": first(r'<span class="hint">(.*?)</span>', login),
        "sign_in": first(r"<button type=\"submit\">(.*?)</button>", login),
        "upload": first(r'<button id="pick"[^>]*>(.*?)</button>', index),
        "sign_out": first(r'<button id="out"[^>]*>(.*?)</button>', index),
    }


def fonts() -> dict[str, ImageFont.FreeTypeFont]:
    base = "/usr/share/fonts/truetype/dejavu/"
    chosen = {
        "regular": "DejaVuSans.ttf",
        "bold": "DejaVuSans-Bold.ttf",
        "mono": "DejaVuSansMono.ttf",
    }
    out: dict[str, ImageFont.FreeTypeFont] = {}
    for key, filename in chosen.items():
        path = Path(base) / filename
        if not path.exists():  # a dev box with a different font set still gets a legible image
            path = Path(base) / "DejaVuSans.ttf"
        out[key] = ImageFont.truetype(str(path), 15 * SCALE)
    out["small"] = ImageFont.truetype(str(Path(base) / "DejaVuSans.ttf"), 12 * SCALE)
    out["big"] = ImageFont.truetype(str(Path(base) / "DejaVuSans-Bold.ttf"), 24 * SCALE)
    out["h2"] = ImageFont.truetype(str(Path(base) / "DejaVuSans-Bold.ttf"), 18 * SCALE)
    return out


class Screen:
    """A phone-shaped canvas: status bar, body, and an honest caption underneath."""

    def __init__(self, colors: dict[str, str], text: dict[str, ImageFont.FreeTypeFont], name: str):
        self.c = colors
        self.f = text
        self.name = name
        self.w = PHONE_W * SCALE
        self.h = (PHONE_H + 52) * SCALE
        self.img = Image.new("RGB", (self.w, self.h), self._rgb("bg"))
        self.d = ImageDraw.Draw(self.img)
        self.top = 0

    def _rgb(self, key: str) -> tuple[int, int, int]:
        raw = self.c[key].lstrip("#")
        if len(raw) == 3:
            raw = "".join(ch * 2 for ch in raw)
        return tuple(int(raw[i : i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]

    def panel(self, box, key="panel", radius=12):
        self.d.rounded_rectangle(
            [coord * SCALE for coord in box], radius=radius * SCALE, fill=self._rgb(key)
        )

    def bar(self, box, key, radius=10):
        self.d.rounded_rectangle(
            [coord * SCALE for coord in box], radius=radius * SCALE, fill=self._rgb(key)
        )

    def text(self, xy, value, font="regular", key="fg", anchor=None):
        self.d.text(
            (xy[0] * SCALE, xy[1] * SCALE),
            value,
            font=self.f[font],
            fill=self._rgb(key),
            anchor=anchor,
        )

    def status_bar(self, carrier="FileHubNAS 4F2K"):
        """Signal/SSID on the left, battery on the right: what a phone draws above the page."""
        self.text((18, 16), carrier, "small", "dim")
        self.text((300, 16), "19:42", "small", "dim")
        self.bar((348, 17, 372, 27), "dim", radius=3)
        self.bar((374, 20, 377, 24), "dim", radius=1)
        self.top = 40

    def caption(self):
        self.text((18, PHONE_H + 18), "Illustration — rendered from app.css, not a capture",
                  "small", "dim")

    def save(self):
        OUT.mkdir(parents=True, exist_ok=True)
        path = OUT / f"{self.name}.png"
        self.img.save(path, optimize=True)
        return path


def human(bytes_: int) -> str:
    """Mirror app.js's ``human()`` exactly, including the log base -- or the mock shows 4707.0 KB
    where the app shows 4.6 MB and the illustration lies about the product."""
    if not bytes_:
        return ""
    units = ["B", "KB", "MB", "GB", "TB"]
    power = min(math.floor(math.log(bytes_) / math.log(1024)), len(units) - 1)
    return f"{bytes_ / 1024**power:.{0 if power == 0 else 1}f} {units[power]}"


def mock_login(colors, text, labels_) -> Path:
    s = Screen(colors, text, "01-sign-in")
    s.status_bar()
    y = 150
    s.text((18, y), "FileHubNAS", "big")
    s.text((18, y + 40), labels_["subtitle"] or "Share files over this PC's mobile hotspot.", "regular", "dim")
    y += 100
    s.text((18, y), labels_["pin_field"].upper(), "small", "dim")
    s.panel((18, y + 22, PHONE_W - 18, y + 68), "panel")
    s.d.rounded_rectangle(
        [18 * SCALE, (y + 22) * SCALE, (PHONE_W - 18) * SCALE, (y + 68) * SCALE],
        radius=11 * SCALE, outline=s._rgb("accent"), width=2 * SCALE,
    )
    # ``generate_pin()`` is PIN_LENGTH digits long; the field's maxlength is larger because
    # normalise() accepts separators ("123 456"). Draw the real length.
    from filehubnas.security.pin import PIN_LENGTH

    s.text((34, y + 36), "•" * PIN_LENGTH, "regular", "fg")
    y += 100
    s.text((18, y), labels_["device_field"].upper(), "small", "dim")
    if labels_["device_hint"]:
        s.d.text((18 * SCALE, (y + 2) * SCALE), labels_["device_hint"], font=text["small"],
                 fill=s._rgb("dim"), anchor="ra")
    s.panel((18, y + 22, PHONE_W - 18, y + 68), "panel")
    s.text((34, y + 36), "Pixel 8", "regular", "fg")
    y += 104
    s.bar((18, y, PHONE_W - 18, y + 46), "accent")
    s.text((PHONE_W / 2, y + 14), labels_["sign_in"] or "Sign in", "bold", "bg", anchor="ma")
    # Nothing is drawn below the button. The real page has only an empty status element there until a
    # login attempt answers, and inventing reassuring copy would be precisely the thing that makes an
    # illustration untrustworthy. Explanatory prose belongs in the caption, outside the phone frame.
    s.caption()
    return s.save()


def mock_listing(colors, text, labels_, rows) -> Path:
    s = Screen(colors, text, "02-files")
    s.status_bar()
    # header bar
    s.d.line([(0, 39 * SCALE), (s.w, 39 * SCALE)], fill=s._rgb("line"), width=SCALE)
    # Drawn to match the CSS as shipped: below 25rem the role pill is display:none, so the two buttons
    # fit inside 390 px instead of overflowing.
    s.text((18, 54), "FileHubNAS", "bold")
    s.bar((240, 50, 316, 76), "panel", radius=9)
    s.d.rounded_rectangle([240 * SCALE, 50 * SCALE, 316 * SCALE, 76 * SCALE], radius=9 * SCALE,
                          outline=s._rgb("line"), width=SCALE)
    s.text((278, 56), labels_["upload"], "small", "fg", anchor="ma")
    s.bar((322, 50, 386, 76), "panel", radius=9)
    s.d.rounded_rectangle([322 * SCALE, 50 * SCALE, 386 * SCALE, 76 * SCALE], radius=9 * SCALE,
                          outline=s._rgb("line"), width=SCALE)
    s.text((354, 56), labels_["sign_out"], "small", "dim", anchor="ma")
    # breadcrumbs
    s.d.line([(0, 88 * SCALE), (s.w, 88 * SCALE)], fill=s._rgb("line"), width=SCALE)
    s.text((18, 98), "Share", "small", "accent")
    s.text((60, 98), "/  photos  /  2026", "small", "dim")
    y = 128
    for name, size, is_dir in rows:
        glyph = "▸" if is_dir else ("▶" if name.endswith((".mp4", ".mov")) else "▤")
        s.text((18, y + 6), glyph, "regular", "accent" if is_dir else "dim")
        s.text((40, y + 6), name, "regular", "fg")
        s.text((PHONE_W - 18, y + 8), "" if is_dir else human(size), "small", "dim", anchor="ra")
        s.d.line([(18 * SCALE, (y + 34) * SCALE), ((PHONE_W - 18) * SCALE, (y + 34) * SCALE)],
                 fill=s._rgb("line"), width=SCALE)
        y += 44
    s.text((18, y + 14), "18 items · 6.4 GB free", "small", "dim")
    s.caption()
    return s.save()


def mock_upload(colors, text, labels_) -> Path:
    s = Screen(colors, text, "03-upload-resume")
    s.status_bar()
    s.d.line([(0, 39 * SCALE), (s.w, 39 * SCALE)], fill=s._rgb("line"), width=SCALE)
    s.text((18, 54), "FileHubNAS", "bold")
    s.bar((240, 50, 316, 76), "panel", radius=9)
    s.d.rounded_rectangle([240 * SCALE, 50 * SCALE, 316 * SCALE, 76 * SCALE], radius=9 * SCALE,
                          outline=s._rgb("line"), width=SCALE)
    s.text((278, 56), labels_["upload"], "small", "fg", anchor="ma")
    s.bar((322, 50, 386, 76), "panel", radius=9)
    s.d.rounded_rectangle([322 * SCALE, 50 * SCALE, 386 * SCALE, 76 * SCALE], radius=9 * SCALE,
                          outline=s._rgb("line"), width=SCALE)
    s.text((354, 56), labels_["sign_out"], "small", "dim", anchor="ma")
    s.text((18, 98), "Share", "small", "accent")
    s.text((60, 98), "/  videos", "small", "dim")
    # holiday-4k.mp4 is deliberately NOT in this list: assembly puts the file in place only after the
    # whole-file hash matches, so an upload in progress must not appear in the folder.
    rows = [("clip-01.mp4", 240 * 1024**2, False), ("bday-2025.mp4", 1_904_000_000, False)]
    y = 128
    for name, size, _ in rows:
        s.text((18, y + 6), "▶", "regular", "dim")
        s.text((40, y + 6), name, "regular", "fg")
        s.text((PHONE_W - 18, y + 8), human(size), "small", "dim", anchor="ra")
        s.d.line([(18 * SCALE, (y + 34) * SCALE), ((PHONE_W - 18) * SCALE, (y + 34) * SCALE)],
                 fill=s._rgb("line"), width=SCALE)
        y += 44
    # the queue card: linear-gradient(to right, accent 22% var(--p), panel var(--p))
    qy = y + 30
    s.text((18, qy - 22), "QUEUE", "small", "dim")
    progress = 0.62
    track = (18, qy, PHONE_W - 18, qy + 44)
    s.panel(track, "panel", radius=9)
    fill_w = 18 + (PHONE_W - 36) * progress
    s.d.rounded_rectangle([18 * SCALE, qy * SCALE, fill_w * SCALE, (qy + 44) * SCALE],
                          radius=9 * SCALE, fill=tuple(min(255, int(ch * 0.22 + s._rgb("panel")[i] * 0.78))
                                                       for i, ch in enumerate(s._rgb("accent"))))
    s.text((32, qy + 12), "holiday-4k.mp4 — 2.5 GB of 4.0 GB", "small", "fg")
    s.text((PHONE_W - 32, qy + 12), "62%", "small", "accent", anchor="ra")
    ny = qy + 62
    s.panel((18, ny, PHONE_W - 18, ny + 44), "panel", radius=9)
    s.text((32, ny + 12), "reconnecting… part 612 of 986 will be re-sent", "small", "dim")
    s.text((18, ny + 76), "Wi-Fi dropped once at 0.62. Only the missing parts", "small", "dim")
    s.text((18, ny + 98), "were re-sent; the file stays out of the folder until the", "small", "dim")
    s.text((18, ny + 120), "whole-file SHA-256 matches.", "small", "dim")
    s.caption()
    return s.save()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the mocks still track the source")
    args = parser.parse_args()

    colors, text, lab = palette(), fonts(), labels()
    if args.check:
        # Cheap drift detection: the mocks must keep deriving from the real files.
        problems = []
        for key in ("bg", "panel", "line", "fg", "dim", "accent"):
            if not re.search(rf"--{key}:", CSS.read_text(encoding="utf-8")):
                problems.append(f"--{key} no longer in app.css")
        for needle in ("Sign in", "Upload"):
            if needle not in (TEMPLATES / "login.html").read_text() + (TEMPLATES / "index.html").read_text():
                problems.append(f"{needle!r} no longer in the templates")
        if problems:
            print("drift detected:\n  " + "\n  ".join(problems))
            return 1
        print("mocks still track app.css and the templates")
        return 0

    rows = [
        ("2026", 0, True),
        ("portraits", 0, True),
        ("IMG-0041.jpg", 4_820_000, False),
        ("IMG-0042.jpg", 5_140_000, False),
        ("screenshot 2026-01-04.png", 1_204_000, False),
        ("récifs.mp4", 148_000_000, False),
        ("walk-with-mom.mov", 812_000_000, False),
        ("receipt.pdf", 88_000, False),
    ]
    written = [
        mock_login(colors, text, lab),
        mock_listing(colors, text, lab, rows),
        mock_upload(colors, text, lab),
    ]
    for path in written:
        print(f"wrote {path.relative_to(ROOT)}  ({path.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
