# Switchboard Tray Icons

Native-style geometric tray and menu bar icons for Switchboard, authored on a 16-unit pixel grid (`viewBox="0 0 16 16"`) with whole/half-pixel aligned 1-unit strokes and a 2-unit central seam so every straight edge lands cleanly on pixel boundaries at 16 px.

## Concept

Two side-by-side display rectangles represent **this machine** (left) and the **peer** (right), with the shared vertical edge — the **seam** — as the focal element. Connection state and input direction are expressed through geometry alone (separation vs. joining, seam height, directional arrow, and broken `!` seam), so every state remains unambiguous in pure monochrome on macOS.

## States

| State | Meaning | Monochrome shape | Accent (Windows / Linux) |
| --- | --- | --- | --- |
| `idle` | Not connected | Two separated hollow displays with a 2-unit open gap (no seam) | None (monochrome) |
| `connected` | Paired, input local | Two displays joined into one frame with a flush 2-unit vertical seam | None (monochrome) |
| `sending` | This machine controls the peer | Joined frame, seam extended 2 units above and below, right-pointing 45° arrow (`▶`) in the right (peer) display | Active seam in `rgb(245, 138, 20)` (`#F58A14`) |
| `receiving` | Peer controls this machine | Joined frame, seam extended 2 units above and below, left-pointing 45° arrow (`◀`) in the left (local) display | Active seam in `rgb(245, 138, 20)` (`#F58A14`) |
| `attention` | Disconnected/error or needs permission | Two separated hollow displays with a vertical exclamation mark (`!`) occupying the central seam | Exclamation seam in `rgb(245, 138, 20)` (`#F58A14`) |

## Platform Files

- **Master SVGs** (`svg/<state>.svg`): hand-written 16×16 sources using `currentColor` for the glyph and `#F58A14` for the active/attention seam.
- **Windows tray** (`windows/dark/<state>-<size>.png`, `windows/light/<state>-<size>.png`):
  - Sizes: `16`, `20`, `24`, `32`, `48` px (100%–300% DPI).
  - `dark/` uses near-white (`#F2F2F2`) for dark taskbars; `light/` uses near-black (`#1C1C1E`) for light taskbars. Active seam in `sending`, `receiving`, and `attention` uses `#F58A14`.
- **macOS menu bar** (`macos/<state>Template.png`, `macos/<state>Template@2x.png`):
  - Sizes: `22` px (`@1x`, 1 px inset) and `44` px (`@2x`, 2 px inset) to match menu bar optical sizing.
  - Pure black (`#000000`) + alpha only, named with the `Template` / `Template@2x` suffix so AppKit (`NSImage`) treats them as template images and tints them automatically for light/dark menu bars.
- **Linux panel** (`linux/dark/<state>-<size>.png`, `linux/light/<state>-<size>.png`):
  - Sizes: `22` and `24` px (1 px margin for panel spacing).
  - `dark/` uses `#F2F2F2`; `light/` uses `#1C1C1E`; active seam uses `#F58A14`.

## Regenerating PNGs

The PNGs are rendered directly from `svg/*.svg` using Python 3 with Pillow and NumPy (16×16 analytical supersampling, no external native SVG renderer required):

```bash
python assets/tray/tools/export_tray_icons.py
```
