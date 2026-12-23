# Sentrook logo

| File | Use |
|---|---|
| `sentrook-mark.svg` | Master. One path on a 512 square, `fill="currentColor"`, so it takes the text colour of the page it sits in. Inline it where the page theme can change (the plugin dashboards). |
| `sentrook-mark-black.svg`, `sentrook-mark-white.svg` | The mark in a fixed colour, for places that ignore `currentColor` (an `<img>` tag, GitHub Markdown). |
| `sentrook-tile.svg`, `sentrook-icon-512.png` | The store icon: white mark on FIDU purple `#3e1964`, rounded square. The PNG is what plugin stores take. |
| `sentrook-wordmark.svg` | The name in Poppins SemiBold, as outlines. Source for the banner. |
| `sentrook-banner.svg`, `sentrook-banner.png` | The store banner, 1200x600: logo and name on FIDU purple. The Hermes catalog entry shows the PNG (`image` in `integrations/hermes/release/catalog-entry.yaml`). |
| `tiles/` | Other colour options for the tile, each as SVG and 512 px PNG. |

The name and logo are trademarks of First International Data Union Ltd. The repository's MIT License does not
cover these files; [TRADEMARKS.md](../TRADEMARKS.md) says how they may be used.

Only `sentrook-mark.svg` and `sentrook-wordmark.svg` are edited by hand. Everything else comes from them:

```bash
python3 brand/build.py
```

The PNGs need Inkscape or `rsvg-convert`. To add a colour option, add a line to `TILES` in `build.py` and rerun.

The mark keeps its shape down to about 32 px. At 20 to 24 px the shield outline and the gaps between the feathers
blur, leaving the outline of the wings and the crossed tips.
