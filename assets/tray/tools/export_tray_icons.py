#!/usr/bin/env python3
"""Render Switchboard system tray PNG assets from the hand-written SVG masters.

Usage (from repository root):
    python assets/tray/tools/export_tray_icons.py

Requirements:
    Python 3.10+ with Pillow (`PIL`) and NumPy (`numpy`).

This script parses the SVG masters in `assets/tray/svg/` directly and rasterizes
`<rect>` (with exact signed-distance stroke/fill and `rx` rounding) and `<polygon>`
primitives using 16x16 analytical supersampling, then exports:
  - Windows dark & light taskbar PNGs: 16, 20, 24, 32, 48 px
  - macOS menu bar template PNGs (pure black + alpha): 22 px (`Template`) and 44 px (`Template@2x`)
  - Linux dark & light panel PNGs: 22, 24 px
"""

from __future__ import annotations

import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
from PIL import Image

TRAY_DIR = Path(__file__).resolve().parent.parent
SVG_DIR = TRAY_DIR / "svg"

STATES = ("idle", "connected", "sending", "receiving", "attention")

# Exact palette (RGB tuples, 0..255)
COLOR_DARK_FG = (242, 242, 242)   # #F2F2F2 near-white glyph for dark taskbar/panel
COLOR_LIGHT_FG = (28, 28, 30)     # #1C1C1E near-black glyph for light taskbar/panel
COLOR_MAC_TEMPLATE = (0, 0, 0)    # #000000 pure black for macOS template images
COLOR_ACCENT = (245, 138, 20)     # #F58A14 Switchboard orange seam rgb(245,138,20)

SUPERSAMPLE = 16


def parse_color(value: str | None, fg: Tuple[int, int, int], monochrome: bool) -> Tuple[int, int, int] | None:
    """Resolve an SVG color attribute against the target theme."""
    if not value or value.strip().lower() == "none":
        return None
    v = value.strip()
    if monochrome:
        return fg
    if v.lower() == "currentcolor":
        return fg
    if v.startswith("#") and len(v) == 7:
        return (int(v[1:3], 16), int(v[3:5], 16), int(v[5:7], 16))
    raise ValueError(f"Unsupported SVG color value: {value!r}")


def parse_points(points_str: str) -> List[Tuple[float, float]]:
    nums = [float(tok) for tok in re.findall(r"[-+]?\d*\.?\d+", points_str)]
    if len(nums) < 6 or len(nums) % 2 != 0:
        raise ValueError(f"Invalid polygon points: {points_str!r}")
    return [(nums[i], nums[i + 1]) for i in range(0, len(nums), 2)]


def rect_sdf(px: np.ndarray, py: np.ndarray, x: float, y: float, w: float, h: float, r: float) -> np.ndarray:
    """Exact signed distance field for an axis-aligned rounded rectangle."""
    hx = w * 0.5
    hy = h * 0.5
    cx = x + hx
    cy = y + hy
    r = max(0.0, min(r, hx, hy))
    qx = np.abs(px - cx) - (hx - r)
    qy = np.abs(py - cy) - (hy - r)
    outside = np.hypot(np.maximum(qx, 0.0), np.maximum(qy, 0.0))
    inside = np.minimum(np.maximum(qx, qy), 0.0)
    return outside + inside - r


def polygon_mask(px: np.ndarray, py: np.ndarray, pts: List[Tuple[float, float]]) -> np.ndarray:
    """Exact even-odd point-in-polygon mask for subpixel coordinates."""
    inside = np.zeros((py.shape[0], px.shape[1]), dtype=bool)
    n = len(pts)
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        cond = (y1 > py) != (y2 > py)
        # Avoid division by zero on horizontal edges
        dy = y2 - y1
        if dy == 0.0:
            continue
        x_intersect = x1 + (py - y1) * (x2 - x1) / dy
        inside ^= cond & (px < x_intersect)
    return inside


def rasterize_svg(
    svg_path: Path,
    size: int,
    fg: Tuple[int, int, int],
    *,
    monochrome: bool = False,
    inset_px: int = 0,
    supersample: int = SUPERSAMPLE,
) -> Image.Image:
    """Rasterize a 16x16 SVG master into a crisp RGBA Pillow Image."""
    tree = ET.parse(svg_path)
    root = tree.getroot()

    viewbox = root.attrib.get("viewBox", "0 0 16 16").split()
    vb_x, vb_y, vb_w, vb_h = (float(v) for v in viewbox)

    ss = size * supersample
    pad = inset_px * supersample
    avail = ss - 2 * pad
    if avail <= 0:
        raise ValueError(f"inset_px={inset_px} too large for size={size}")

    # Subpixel sample centers mapped into SVG user coordinates
    coords = (np.arange(ss, dtype=np.float64) + 0.5 - pad) * (vb_w / avail) + vb_x
    coords_y = (np.arange(ss, dtype=np.float64) + 0.5 - pad) * (vb_h / avail) + vb_y
    px = coords[np.newaxis, :]   # shape (1, ss)
    py = coords_y[:, np.newaxis] # shape (ss, 1)

    # Accumulate straight RGBA on subpixel grid (all shapes are opaque, so simple painter's overwrite)
    canvas = np.zeros((ss, ss, 4), dtype=np.float32)

    for elem in root:
        tag = elem.tag.split("}")[-1]
        if tag == "rect":
            x = float(elem.attrib.get("x", "0"))
            y = float(elem.attrib.get("y", "0"))
            w = float(elem.attrib["width"])
            h = float(elem.attrib["height"])
            r = float(elem.attrib.get("rx", elem.attrib.get("ry", "0")))

            fill_col = parse_color(elem.attrib.get("fill", "black"), fg, monochrome)
            stroke_col = parse_color(elem.attrib.get("stroke"), fg, monochrome)
            stroke_w = float(elem.attrib.get("stroke-width", "1"))

            sdf = rect_sdf(px, py, x, y, w, h, r)
            if fill_col is not None:
                mask = sdf <= 0.0
                canvas[mask, 0] = fill_col[0] / 255.0
                canvas[mask, 1] = fill_col[1] / 255.0
                canvas[mask, 2] = fill_col[2] / 255.0
                canvas[mask, 3] = 1.0
            if stroke_col is not None and stroke_w > 0.0:
                mask = np.abs(sdf) <= (stroke_w * 0.5)
                canvas[mask, 0] = stroke_col[0] / 255.0
                canvas[mask, 1] = stroke_col[1] / 255.0
                canvas[mask, 2] = stroke_col[2] / 255.0
                canvas[mask, 3] = 1.0

        elif tag == "polygon":
            pts = parse_points(elem.attrib["points"])
            fill_col = parse_color(elem.attrib.get("fill", "black"), fg, monochrome)
            if fill_col is not None:
                mask = polygon_mask(px, py, pts)
                canvas[mask, 0] = fill_col[0] / 255.0
                canvas[mask, 1] = fill_col[1] / 255.0
                canvas[mask, 2] = fill_col[2] / 255.0
                canvas[mask, 3] = 1.0

        elif tag in ("title", "desc", "metadata"):
            continue
        else:
            raise ValueError(f"Unsupported SVG element <{tag}> in {svg_path}")

    # Convert to premultiplied alpha, box-filter down by `supersample`, then un-premultiply
    premul = np.empty_like(canvas)
    premul[..., :3] = canvas[..., :3] * canvas[..., 3:4]
    premul[..., 3] = canvas[..., 3]

    reshaped = premul.reshape(size, supersample, size, supersample, 4)
    down = reshaped.mean(axis=(1, 3))

    out = np.zeros((size, size, 4), dtype=np.uint8)
    alpha = down[..., 3]
    nz = alpha > 1e-6
    rgb = np.zeros((size, size, 3), dtype=np.float32)
    rgb[nz] = np.clip(down[nz, :3] / alpha[nz, np.newaxis], 0.0, 1.0)

    if monochrome and fg == (0, 0, 0):
        # Guarantee strictly zero RGB across every pixel for macOS template images
        rgb[...] = 0.0

    out[..., :3] = np.rint(rgb * 255.0).astype(np.uint8)
    out[..., 3] = np.rint(np.clip(alpha, 0.0, 1.0) * 255.0).astype(np.uint8)
    return Image.fromarray(out, mode="RGBA")


def save_png(img: Image.Image, dest: Path, *, verify_mac_template: bool = False) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if verify_mac_template:
        arr = np.asarray(img)
        if not np.all(arr[..., :3] == 0):
            raise AssertionError(f"macOS template image {dest} contains non-black RGB pixels!")
        if not np.any(arr[..., 3] > 0):
            raise AssertionError(f"macOS template image {dest} is completely empty!")
    img.save(dest, format="PNG", optimize=True)


def main() -> int:
    written: List[Path] = []

    for state in STATES:
        svg_path = SVG_DIR / f"{state}.svg"
        if not svg_path.is_file():
            print(f"Missing SVG master: {svg_path}", file=sys.stderr)
            return 1

        # 1. Windows tray: 16, 20, 24, 32, 48 px (dark and light taskbar)
        for size in (16, 20, 24, 32, 48):
            for variant, fg in (("dark", COLOR_DARK_FG), ("light", COLOR_LIGHT_FG)):
                img = rasterize_svg(svg_path, size, fg, monochrome=False, inset_px=0)
                dest = TRAY_DIR / "windows" / variant / f"{state}-{size}.png"
                save_png(img, dest)
                written.append(dest)

        # 2. macOS menu bar template images: 22 px (@1x) and 44 px (@2x), pure black + alpha
        for size, inset, suffix in ((22, 1, "Template.png"), (44, 2, "Template@2x.png")):
            img = rasterize_svg(svg_path, size, COLOR_MAC_TEMPLATE, monochrome=True, inset_px=inset)
            dest = TRAY_DIR / "macos" / f"{state}{suffix}"
            save_png(img, dest, verify_mac_template=True)
            written.append(dest)

        # 3. Linux panel icons: 22 and 24 px (dark and light panel)
        for size, inset in ((22, 1), (24, 1)):
            for variant, fg in (("dark", COLOR_DARK_FG), ("light", COLOR_LIGHT_FG)):
                img = rasterize_svg(svg_path, size, fg, monochrome=False, inset_px=inset)
                dest = TRAY_DIR / "linux" / variant / f"{state}-{size}.png"
                save_png(img, dest)
                written.append(dest)

    print(f"Exported {len(written)} PNG files into {TRAY_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
