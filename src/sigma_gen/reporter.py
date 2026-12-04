"""HTML report generation for sigma-rule-generator batch runs."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sigma_gen.charts import category_pie_svg, quality_gauges_row_svg, summary_cards_svg, validation_results_svg


def generate_batch_report(
    results: list[dict],
    output_dir: str | Path,
) -> str:
    """Generate an HTML report for a batch generation run.

    Each item in results should have:
        - filename: str
        - events: int
        - category: str
        - generated: bool
        - validated: bool
        - attack_tags: list[str]
        - error: str | None
    """
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    total = len(results)
    generated = sum(1 for r in results if r.get("generated"))
    validated = sum(1 for r in results if r.get("validated"))
    failed_val = generated - validated

    categories: dict[str, int] = {}
    total_fields = 0
    total_attack = 0
    quality_scores: list[dict] = []
    for r in results:
        cat = r.get("category", "unknown")
        categories[cat] = categories.get(cat, 0) + 1
        total_fields += r.get("fields", 0)
        total_attack += len(r.get("attack_tags", []))
        q = r.get("quality")
        if q:
            quality_scores.append(q)

    avg_quality = {}
    if quality_scores:
        for key in ("overall", "completeness", "specificity", "coverage"):
            avg_quality[key] = int(sum(q[key] for q in quality_scores) / len(quality_scores))

    cards = summary_cards_svg(generated, total_fields, total_attack)
    pie = category_pie_svg(categories)
    val_bar = validation_results_svg(validated, failed_val)
    quality_gauges = quality_gauges_row_svg(avg_quality) if avg_quality else ""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    rows = []
    for r in results:
        status = "OK" if r.get("generated") else "SKIP"
        status_color = "#00ff88" if status == "OK" else "#8b949e"
        val_badge = ""
        if r.get("generated"):
            if r.get("validated"):
                val_badge = '<span style="color:#00ff88;">PASS</span>'
            else:
                val_badge = '<span style="color:#e74c3c;">FAIL</span>'
        tags = ", ".join(r.get("attack_tags", [])) or "-"
        err = r.get("error", "") or ""
        q = r.get("quality")
        grade_cell = ""
        if q:
            g = q.get("grade", "-")
            gc = "#00ff88" if g in ("A", "B") else "#f1c40f" if g == "C" else "#e74c3c"
            grade_cell = f'<td style="color:{gc};font-weight:bold">{g} ({q["overall"]})</td>'
        else:
            grade_cell = '<td>-</td>'
        rows.append(
            f'<tr><td>{_esc(r.get("filename", ""))}</td>'
            f'<td style="color:{status_color}">{status}</td>'
            f'<td>{r.get("events", 0)}</td>'
            f'<td>{_esc(r.get("category", ""))}</td>'
            f'<td>{val_badge}</td>'
            f'{grade_cell}'
            f'<td>{_esc(tags)}</td>'
            f'<td style="color:#e74c3c">{_esc(err)}</td></tr>'
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sigma Rule Generation Report</title>
<style>
:root {{ --bg: #0d1117; --bg2: #161b22; --fg: #e6edf3; --dim: #8b949e; --border: #30363d; --green: #00ff88; }}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: var(--bg); color: var(--fg); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 2rem; max-width: 1100px; margin: 0 auto; }}
h1 {{ color: var(--green); margin-bottom: 0.5rem; }}
h2 {{ color: var(--fg); margin: 2rem 0 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
.meta {{ color: var(--dim); margin-bottom: 2rem; }}
table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
th, td {{ padding: 0.5rem 0.75rem; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.9rem; }}
th {{ background: var(--bg2); color: var(--dim); font-size: 0.8rem; text-transform: uppercase; }}
tr:hover {{ background: var(--bg2); }}
</style>
</head>
<body>
<h1>Sigma Rule Generation Report</h1>
<p class="meta">Generated {now} -- {total} files processed, {generated} rules created</p>

<div style="margin:1.5rem 0;">{cards}</div>

<div style="display:flex;gap:2rem;flex-wrap:wrap;margin:1.5rem 0;align-items:flex-start;">
<div>{pie}</div>
<div>{val_bar}</div>
</div>

{"<h2>Average Quality Scores</h2><div style='margin:1rem 0'>" + quality_gauges + "</div>" if quality_gauges else ""}

<h2>Results</h2>
<table>
<thead><tr><th>File</th><th>Status</th><th>Events</th><th>Category</th><th>Valid</th><th>Quality</th><th>ATT&CK</th><th>Error</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</body>
</html>"""

    report_path = output / "generation-report.html"
    report_path.write_text(html, encoding="utf-8")
    return str(report_path)


def _esc(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
