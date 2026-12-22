# KEYflower Brand & Design System (`HERBARIUM // CNSA-2.0`)

KEYflower's visual identity pairs the restraint of a **scientific botanical monograph** with the precision of a **cryptographic hardware instrument**. Every page is built to communicate verifiable engineering rigor without SaaS gloss, neon gradients, or external font CDNs.

## 1. Visual Thesis & Positioning

- **Tone:** Calm, empirical, exacting, transparent about boundaries. Never hyperbolic.
- **Metaphor discipline:** Botanical forms (specimens, lineages, gardens, wilting) illustrate real cryptographic state transitions; the underlying primitives (`AES-256-GCM`, `HKDF-SHA384`, `ML-KEM-1024`, `ML-DSA-87`, `PBKDF2-HMAC-SHA384`) are always named plainly.
- **Offline operational policy:** All styling, iconography, typography, pollination transports (`setup/pair.html`), progress bars, cryptoperiod meters, and topology SVGs (`garden.html`, `bouquet.html`) work 100% offline with zero external CDNs. Optional decorative ASCII flower animations in `site/flowers/` load PixiJS from jsDelivr when online and are not required for offline operation.
- **House style:** Zero em dashes across all user-facing copy on `site/`. Use colons, parentheses, or short sentences instead.

## 2. Color System (Archival Obsidian & Botanical Mineral)

Avoid flat `#000000` voids and generic gray SaaS cards. Use calibrated mineral-obsidian layers with subtle botanical warmth and strict `1px` hairlines.

| Token | Value | Role |
|---|---|---|
| `--bg` | `#070a08` | Primary archival darkroom canvas |
| `--bg-elev` | `#0b100d` | Secondary structural band / inset plate |
| `--surface` | `#101612` | Primary specimen plate / card surface |
| `--surface-2` | `#151d18` | Elevated control surface / interactive hover |
| `--surface-3` | `#1b251f` | Active / pressed control surface |
| `--hairline` | `rgba(216, 226, 214, 0.12)` | Default `1px` structural rule |
| `--hairline-strong` | `rgba(216, 226, 214, 0.24)` | Active frame, table headers, callout rule |
| `--ink` | `#eef0ea` | Display headlines, high-contrast primary labels |
| `--ink-body` | `#c7cec4` | Long-form editorial prose |
| `--ink-muted` | `#8c978a` | Specimen metadata, captions, secondary chrome |
| `--ink-faint` | `#626d61` | Coordinate ticks, index stamps, hairline labels |
| `--gold` | `#e7be4d` | Pollen brass: brand accent, primary actions, identity/keys |
| `--leaf` | `#7ed684` | Chlorophyll phosphor: growth, fresh cryptoperiod, verified match |
| `--warn` | `#e09346` | Autumn ochre: aging/wilting cryptoperiod warning |
| `--bad` | `#d96352` | Cinnabar: expired key, mismatch, revoked peer, destructive action |

## 3. Typography Triad (Editorial Monograph + Instrument Telemetry)

Never set long-form reading paragraphs in raw monospace. Separate editorial reading from machine telemetry cleanly:

- **Display / Editorial Serif (`--font-display`):** `"Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", Georgia, serif`
  - Used for page titles, hero marks, and major section headings with tight tracking (`-0.015em`) and authoritative hierarchy.
- **Editorial Body / UI Sans (`--font-sans`):** `system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
  - Used for prose, tables, explanations, and UI labels (`15.5px` / `1.65` line height) for effortless scannability.
- **Cryptographic Monospace (`--font-mono`):** `"JetBrains Mono", "IBM Plex Mono", "SF Mono", Menlo, Consolas, ui-monospace, monospace`
  - Reserved strictly for CLI commands, hashes, SHA-384 fingerprints, specimen stamps (`FIG. 01`, `SPEC // CNSA-2.0`), epoch counters, and topology node metrics.

## 4. Emblem, Framing & Architectural Diagrams

- **Botanical-Lattice Crest (`favicon.svg` + inline SVG):** A six-petal botanical rosette inscribed inside a hexagonal post-quantum lattice frame with a central vertical key axis. Rendered in `1.25px` vector strokes in `--gold` and `--leaf`.
- **Specimen Framing:** Key cards and schematics use crisp `2px`–`6px` architectural corners (not puffy `16px` consumer-app bubbles), hairline coordinate rails, and monospaced figure stamps (`FIG. 01 // ...`, `SPECIMEN // L6-L7`).
- **Topology Map Standards (`site/setup/garden.html`):**
  - Every node circle MUST be generously sized (`r >= 44` in a spacious `720x440` viewBox, scaling smoothly with node count) so the plot name, role kicker, and `eN · pct%` telemetry sit strictly inside the circle with clear radial margin.
  - Connecting edges terminate cleanly at the outer node perimeter (`r + 4`) so lines never cross through or collide with circle text.
  - Ring topologies arrange nodes in canonical sorted order matching `topologyEdges()` so perimeter links never form a crossed bowtie.
  - Each node displays a calibrated circular cryptoperiod health arc around its rim plus an inner hairline reticle.

## 5. Shared Surface Files

- `site/brand.css`: Shared design tokens, typography triad, unified masthead navigation, architectural grid/specimen framing, buttons, code blocks, tooltips, and footer colophon.
- `site/tooltips.js`: Zero-dependency progressive-enhancement helper for `.term[data-tip]` glossary tooltips (viewport-edge clamping, top-flip under sticky nav, and touch tap-to-open/dismiss; CSS `:hover`/`:focus` still works with zero JS).
- `site/favicon.svg`: Vector botanical-lattice brand mark.
- `site/index.html`, `site/bouquet.html`, `site/setup/garden.html`, `site/setup/pair.html`: All four pages load `brand.css` and share one cohesive masthead and visual grammar.
- `site/llms.txt` and `site/SKILL.md`: Machine-readable agent discovery and skill instructions deployed alongside the HTML surfaces at `https://keyf1ower.netlify.app/`.
