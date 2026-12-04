"""Inline SVG chart generators for sigma-rule-generator reports."""

from __future__ import annotations

import math


def summary_cards_svg(rules_created: int, fields_extracted: int, attack_mappings: int) -> str:
    """Summary cards for generation results."""
    items = [
        ("Rules Created", rules_created, "#00ff88"),
        ("Fields Extracted", fields_extracted, "#3498db"),
        ("ATT&CK Mappings", attack_mappings, "#f1c40f"),
    ]
    cards = []
    x = 0
    for label, count, color in items:
        cards.append(
            f'<g transform="translate({x}, 0)">'
            f'<rect width="130" height="60" rx="6" fill="#161b22" stroke="#30363d" stroke-width="1"/>'
            f'<text x="65" y="28" text-anchor="middle" font-family="monospace" font-size="22" font-weight="bold" fill="{color}">{count}</text>'
            f'<text x="65" y="48" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#8b949e">{label}</text>'
            f'</g>'
        )
        x += 140
    return f'<svg width="{x}" height="64" xmlns="http://www.w3.org/2000/svg">{"".join(cards)}</svg>'


def category_pie_svg(categories: dict[str, int]) -> str:
    """Pie chart showing event category distribution."""
    total = sum(categories.values())
    if total == 0:
        return ""

    colors = ["#00ff88", "#3498db", "#f1c40f", "#e74c3c", "#9b59b6", "#e67e22"]
    cx, cy, r = 65, 65, 55
    w = 280

    lines = [f'<svg width="{w}" height="140" xmlns="http://www.w3.org/2000/svg">']

    items = sorted(categories.items(), key=lambda x: -x[1])
    offset = -0.25

    if len(items) == 1:
        lines.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{colors[0]}"/>')
    else:
        for i, (name, count) in enumerate(items):
            pct = count / total
            color = colors[i % len(colors)]
            a1 = 2 * math.pi * offset
            a2 = 2 * math.pi * (offset + pct)
            x1, y1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
            x2, y2 = cx + r * math.cos(a2), cy + r * math.sin(a2)
            large = 1 if pct > 0.5 else 0
            lines.append(f'<path d="M {cx} {cy} L {x1:.1f} {y1:.1f} A {r} {r} 0 {large} 1 {x2:.1f} {y2:.1f} Z" fill="{color}"/>')
            offset += pct

    legend_x = 140
    ly = 20
    for i, (name, count) in enumerate(items[:6]):
        color = colors[i % len(colors)]
        lines.append(f'<rect x="{legend_x}" y="{ly}" width="10" height="10" rx="2" fill="{color}"/>')
        lines.append(f'<text x="{legend_x + 16}" y="{ly + 9}" font-family="sans-serif" font-size="11" fill="#c8e6c9">{name} ({count})</text>')
        ly += 20

    lines.append("</svg>")
    return "\n".join(lines)


def validation_results_svg(passed: int, failed: int) -> str:
    """Pass/fail indicator bar."""
    total = passed + failed
    if total == 0:
        return ""

    w = 300
    bar_h = 28
    pass_w = max(2, int((passed / total) * (w - 20)))
    fail_w = max(2, int((failed / total) * (w - 20))) if failed else 0

    lines = [f'<svg width="{w}" height="60" xmlns="http://www.w3.org/2000/svg">']
    lines.append(f'<text x="0" y="14" font-family="sans-serif" font-size="12" fill="#8b949e">Validation</text>')
    y = 22
    x = 0
    if passed:
        lines.append(f'<rect x="{x}" y="{y}" width="{pass_w}" height="{bar_h}" rx="4" fill="#00ff88" opacity="0.85"/>')
        if pass_w > 30:
            lines.append(f'<text x="{x + pass_w // 2}" y="{y + bar_h // 2 + 5}" text-anchor="middle" font-family="monospace" font-size="12" fill="#0a0f0a">{passed} pass</text>')
        x += pass_w + 2
    if failed:
        lines.append(f'<rect x="{x}" y="{y}" width="{fail_w}" height="{bar_h}" rx="4" fill="#e74c3c" opacity="0.85"/>')
        if fail_w > 30:
            lines.append(f'<text x="{x + fail_w // 2}" y="{y + bar_h // 2 + 5}" text-anchor="middle" font-family="monospace" font-size="12" fill="#fff">{failed} fail</text>')

    lines.append("</svg>")
    return "\n".join(lines)
