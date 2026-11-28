# Design System — API Mystifier™

<!-- impeccable:design-schema 1 -->

## Visual World

**Swiss Industrial Specification & Equipment Catalog** — deadpan 1999 enterprise mainframe specification authority expressed through cool architectural steel-enamel grounds, crisp hairline ink rules, matte anthracite steel instrument bays for live wire captures and studio hardware plates, Signal Vermilion primary actions, and Prussian Cobalt post-quantum bands.

## Color System

| Role | Token | Value | Contrast / Notes |
| --- | --- | --- | --- |
| Page Ground | `--bg` | `#EEF0F4` | Cool Swiss architectural enamel |
| Alternate Band | `--bg-alt` | `#E3E7EF` | Recessed technical ledger band |
| Elevated Paper | `--surface` | `#F9FAFC` | Cards, forms, navigation |
| Instrument Bay | `--bay` | `#11141B` | Live terminals, wire dumps, studio hardware frames |
| Bay Header | `--bay-header` | `#181C26` | Console toolbars and tabs |
| Primary Ink | `--ink` | `#111318` | 16.5:1 on `--bg` |
| Body Ink | `--ink-body` | `#2D323E` | 10.6:1 on `--bg` |
| Muted Ink | `--ink-muted` | `#4B5262` | 6.8:1 on `--bg` |
| Hairline Border | `--border` | `#C5CCD8` | Subtle internal rules |
| Structural Border | `--border-strong` | `#1A1D24` | Primary architectural framing |
| Primary Action / Fault | `--vermilion` | `#C81E1E` | `#FFFFFF` text (5.85:1); hover `#A41616` |
| Quantum / Verified Band | `--cobalt` | `#123B7A` | `#FFFFFF` text (10.4:1); soft tint `#E6EEF9` |
| Status OK (Light / Bay) | `--emerald` / `--emerald-bay` | `#0D6B4F` / `#34D399` | Live gateway & confirmation states |
| Calibration Brass | `--brass` / `--brass-bay` | `#8A5200` / `#FBBF24` | Warnings, APL script input, spec codes |

## Typography

- **Display & Headings:** `Archivo` (700, 800, 900) — tight display tracking (`-0.025em` to `-0.03em`), `text-wrap: balance`, zero gradient text, zero kickers/eyebrows above headings.
- **Body & UI:** `Source Sans 3` (400, 600, 700) — `16px` base, `1.6` line height, `58–68ch` reading measure.
- **Code, Telemetry, SKUs & Prices:** `JetBrains Mono` (400, 600, 700) — `font-variant-numeric: tabular-nums`, minimum `12px–13.5px`.

## Layout, Elevation & Components

- **Single elevation declaration:** Crisp `1.5px solid var(--border-strong)` architectural framing with sharp `2px–6px` radii; zero blurred ghost shadows and zero colored glow halos.
- **Zero AI-slop devices:** No auto-scrolling marquees, no pulsing status dots, no decorative CSS grid/stripe backgrounds, no gradient text, no emoji icons (consistent `2px`-stroke inline SVGs with `aria-hidden="true"`).
- **Marketplace Composition (`/marketplace.html`):** Full-width 2-column flagship showcase plate (`Q-TAPE-3329™`) over a symmetrical 2×2 grid for the remaining 4 appliances, followed by a sticky Requisition Manifest paired with Form 88-B (`kyosti.herrala@gmail.com`).
- **Blog Composition (`/blog.html`):** `1360px` container, category tabs + live search with recovery chips, full-width Featured Lead Dispatch with code bay, 3-column article grid, and keyboard-accessible reader modal.
- **Browser Surfaces:** Custom `::selection` (Cobalt), `caret-color` (Vermilion), themed scrollbar, `2px` Cobalt `:focus-visible` outline, and `prefers-reduced-motion` support.

## Responsive Breakpoints

- `<= 1120px`: Desktop nav switches to horizontal pill `.mobile-subnav`; 3-col grids step to 2-col; flagship & lead banners stack cleanly.
- `<= 920px`: Split heroes, playgrounds, 2-col specification ledger, and order checkout stack to single column; sticky cart releases to static flow.
- `<= 680px`: Single-column cards/forms, compact top specification bar (`SPEC` code + live status), full-width search inputs, fluid buttons.
