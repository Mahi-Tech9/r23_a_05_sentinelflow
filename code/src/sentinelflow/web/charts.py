"""Dependency-free inline SVG charts (work offline and under a strict CSP)."""

from __future__ import annotations

from html import escape

from markupsafe import Markup


def bars(labels: list[str], series: list[tuple[str, list[float]]], height: int = 220, width: int = 640) -> Markup:
    """Grouped bar chart. series = [(name, values)], colours via CSS classes c0, c1, c2."""
    n = len(labels)
    if n == 0:
        return Markup("")
    left, bottom, top = 36, 28, 12
    ph = height - bottom - top
    vmax = max([v for _, vals in series for v in vals] + [1])
    step = (width - left - 8) / n
    gw = step * 0.7
    bw = gw / max(1, len(series))
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-label="bar chart">']
    for frac in (0, 0.5, 1):
        y = top + ph - ph * frac
        out.append(f'<line class="grid" x1="{left}" x2="{width - 4}" y1="{y:.1f}" y2="{y:.1f}"/>')
        out.append(f'<text class="axis" x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{vmax * frac:.0f}</text>')
    for i, lab in enumerate(labels):
        x0 = left + i * step + (step - gw) / 2
        for j, (_name, vals) in enumerate(series):
            h = ph * (vals[i] / vmax)
            out.append(f'<rect class="c{j}" x="{x0 + j * bw:.1f}" y="{top + ph - h:.1f}" width="{bw - 1:.1f}" height="{h:.1f}" rx="2"><title>{escape(lab)} {escape(_name)}: {vals[i]:.0f}</title></rect>')
        if n <= 16 or i % 2 == 0:
            out.append(f'<text class="axis" x="{left + i * step + step / 2:.1f}" y="{height - 8}" text-anchor="middle">{escape(lab)}</text>')
    out.append("</svg>")
    return Markup("".join(out))


def hbars(rows: list[tuple[str, float, str]], width: int = 560, unit: str = "") -> Markup:
    """Horizontal bars. rows = [(label, value, css_class)]."""
    if not rows:
        return Markup("")
    vmax = max([v for _, v, _ in rows] + [0.0001])
    rh, left = 30, 150
    h = rh * len(rows) + 6
    out = [f'<svg class="chart" viewBox="0 0 {width} {h}" role="img" aria-label="bar chart">']
    for i, (lab, v, cls) in enumerate(rows):
        y = 4 + i * rh
        w = (width - left - 70) * (v / vmax)
        out.append(f'<text class="axis" x="{left - 8}" y="{y + 17}" text-anchor="end">{escape(lab)}</text>')
        out.append(f'<rect class="{cls}" x="{left}" y="{y + 4}" width="{max(w, 1):.1f}" height="16" rx="3"/>')
        out.append(f'<text class="axis" x="{left + w + 6:.1f}" y="{y + 17}">{v:g}{unit}</text>')
    out.append("</svg>")
    return Markup("".join(out))


def donut(parts: list[tuple[str, float, str]], size: int = 160) -> Markup:
    """parts = [(label, value, css_class)] drawn as stroke segments of a circle."""
    total = sum(v for _, v, _ in parts)
    r, c = 56, 2 * 3.14159265 * 56
    out = [f'<svg class="donut" viewBox="0 0 160 160" width="{size}" height="{size}" role="img" aria-label="distribution">']
    out.append('<circle class="donut-bg" cx="80" cy="80" r="56" fill="none" stroke-width="22"/>')
    if total > 0:
        off = 0.0
        for lab, v, cls in parts:
            if v <= 0:
                continue
            seg = c * v / total
            out.append(f'<circle class="{cls}" cx="80" cy="80" r="{r}" fill="none" stroke-width="22" stroke-dasharray="{seg:.2f} {c - seg:.2f}" stroke-dashoffset="{-off:.2f}" transform="rotate(-90 80 80)"><title>{escape(lab)}: {v:g}</title></circle>')
            off += seg
    out.append(f'<text class="donut-n" x="80" y="86" text-anchor="middle">{total:g}</text></svg>')
    return Markup("".join(out))
