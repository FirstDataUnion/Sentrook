"""Rebuild the Sentrook logo variants from the master mark.

sentrook-mark.svg and sentrook-wordmark.svg (the name in Poppins SemiBold, as
outlines) are the sources. Everything else in this folder is written by this script:

    python3 brand/build.py

Writes the fixed-colour marks, one tile SVG per entry in TILES, a 512 px PNG of
each tile, and the store banner (SVG and 1200x600 PNG). PNGs need Inkscape or
rsvg-convert; without either, only the SVGs are rebuilt. To add a colour option,
add a line to TILES and rerun.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MASTER = HERE / "sentrook-mark.svg"
WORDMARK = HERE / "sentrook-wordmark.svg"
TILE_DIR = HERE / "tiles"

# name: (tile background, mark colour). Colours are the FIDU site palette.
TILES = {
    "purple-white": ("#3e1964", "#ffffff"),
    "purple-lavender": ("#3e1964", "#eddcff"),
    "lavender-purple": ("#eddcff", "#3e1964"),
    "plum-white": ("#2b1440", "#ffffff"),
    "green-white": ("#2e6417", "#ffffff"),
    "black-white": ("#14161a", "#ffffff"),
}
PRIMARY = "purple-white"

SIZE = 512
MARK_SCALE = 0.72  # mark size inside the tile; the rest is padding
CORNER_RADIUS = 96
PNG_SIZE = 512

# The store banner. Stores show it at 2:1. The Hermes store page fades out its left side and bottom, so the
# logo and name sit right of centre and a little high.
BANNER_SIZE = (1200, 600)
BANNER_BACKGROUND, BANNER_INK, BANNER_BACKDROP = "#3e1964", "#ffffff", "#eddcff"

INKSCAPE_APP = Path("/Applications/Inkscape.app/Contents/MacOS/inkscape")


def path_data(source: Path) -> str:
    match = re.search(r' d="([^"]+)"', source.read_text())
    if not match:
        sys.exit(f"no path data in {source}")
    return match.group(1)


def svg(body: str) -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}">{body}</svg>\n'


def tile_svg(d: str, background: str, ink: str) -> str:
    offset = SIZE / 2 * (1 - MARK_SCALE)
    transform = f"matrix({MARK_SCALE} 0 0 {MARK_SCALE} {offset:g} {offset:g})"
    return svg(
        f'<rect width="{SIZE}" height="{SIZE}" rx="{CORNER_RADIUS}" fill="{background}"/>'
        f'<path fill="{ink}" transform="{transform}" d="{d}"/>'
    )


def banner_svg(mark: str, wordmark: str) -> str:
    width, height = BANNER_SIZE
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">'
        f'<rect width="{width}" height="{height}" fill="{BANNER_BACKGROUND}"/>'
        f'<path fill="{BANNER_BACKDROP}" fill-opacity=".07" transform="translate(520.0 -190.0) scale(1.9141)" d="{mark}"/>'
        f'<path fill="{BANNER_INK}" transform="translate(235.3 165.0) scale(0.4492)" d="{mark}"/>'
        f'<path fill="{BANNER_INK}" transform="translate(499.3 323.9)" d="{wordmark}"/>'
        "</svg>\n"
    )


def png_renderer(width: int, height: int) -> list[str] | None:
    inkscape = shutil.which("inkscape") or (str(INKSCAPE_APP) if INKSCAPE_APP.exists() else None)
    if inkscape:
        return [
            inkscape,
            "--export-type=png",
            "-w",
            str(width),
            "-h",
            str(height),
            "--export-filename",
        ]
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        return [rsvg, "-w", str(width), "-h", str(height), "-o"]
    return None


def render_png(renderer: list[str], source: Path, target: Path) -> None:
    subprocess.run([*renderer, str(target), str(source)], check=True, capture_output=True)


def main() -> None:
    d = path_data(MASTER)
    written: list[Path] = []

    for name, colour in (("black", "#000000"), ("white", "#ffffff")):
        target = HERE / f"sentrook-mark-{name}.svg"
        target.write_text(svg(f'<path fill="{colour}" d="{d}"/>'))
        written.append(target)

    TILE_DIR.mkdir(exist_ok=True)
    tiles: dict[str, Path] = {}
    for name, (background, ink) in TILES.items():
        target = TILE_DIR / f"sentrook-tile-{name}.svg"
        target.write_text(tile_svg(d, background, ink))
        tiles[name] = target
        written.append(target)

    primary = HERE / "sentrook-tile.svg"
    primary.write_text(tiles[PRIMARY].read_text())
    written.append(primary)

    banner = HERE / "sentrook-banner.svg"
    banner.write_text(banner_svg(d, path_data(WORDMARK)))
    written.append(banner)

    renderer = png_renderer(PNG_SIZE, PNG_SIZE)
    if renderer is None:
        print("no Inkscape or rsvg-convert found: PNGs not rebuilt", file=sys.stderr)
    else:
        for name, source in tiles.items():
            target = TILE_DIR / f"sentrook-icon-{name}-{PNG_SIZE}.png"
            render_png(renderer, source, target)
            written.append(target)
        target = HERE / f"sentrook-icon-{PNG_SIZE}.png"
        render_png(renderer, primary, target)
        written.append(target)
        target = HERE / "sentrook-banner.png"
        render_png(png_renderer(*BANNER_SIZE), banner, target)
        written.append(target)

    for path in written:
        print(path.relative_to(HERE))


if __name__ == "__main__":
    main()
