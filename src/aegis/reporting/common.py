"""
Shared report-rendering helpers used by both the attack-suite reports
(:mod:`aegis.reporting.attack`) and the benchmark reports
(:mod:`aegis.reporting.benchmark`).

Everything that both report families need lives here so the two stay
visually and behaviourally consistent — and, importantly, so the escaping
and injection-neutralising helpers have exactly one implementation. Report
content routinely includes attacker-controlled text (a live LLM response
echoing back an injected payload, an error body, a crafted input sample),
so treating all of it as untrusted is a correctness requirement, not a
nicety.
"""

from __future__ import annotations

import html

__all__ = [
    "REPORT_CSS",
    "SEVERITY_DISPLAY_ORDER",
    "SEV_COLOR",
    "csv_safe",
    "esc",
    "html_document",
    "md_cell",
    "svg_bar_chart",
]

SEV_COLOR: dict[str, str] = {
    "CRITICAL": "#ff4444",
    "HIGH": "#ff8800",
    "MEDIUM": "#ffcc00",
    "LOW": "#44aaff",
    "SAFE": "#33cc66",
}

SEVERITY_DISPLAY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# Dark, terminal-inspired theme shared by every generated HTML report, so a
# palette tweak is made once rather than per report family.
REPORT_CSS = """
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #e6edf3; padding: 32px; }
  h1 { font-size: 1.7rem; color: #7ee787; margin-bottom: 4px; letter-spacing: -0.02em; }
  h2 { font-size: 1rem; color: #8b949e; margin: 32px 0 12px; text-transform: uppercase; letter-spacing: 0.08em; }
  .meta { color: #8b949e; font-size: 0.85rem; margin-bottom: 24px; }
  .cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 32px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 18px 24px; text-align: center; min-width: 120px; }
  .card .n { font-size: 2rem; font-weight: 700; }
  .card .l { font-size: 0.7rem; color: #8b949e; text-transform: uppercase; letter-spacing: 0.06em; margin-top: 3px; }
  .sp-box { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 12px 16px; font-family: monospace; font-size: 0.8rem; color: #c9d1d9; margin-bottom: 24px; white-space: pre-wrap; }
  table { width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; overflow: hidden; font-size: 0.82rem; margin-bottom: 32px; }
  th { background: #21262d; text-align: left; padding: 10px 12px; font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; color: #8b949e; border-bottom: 1px solid #30363d; }
  td { padding: 10px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: #1c2128; }
  code { background: #21262d; padding: 1px 5px; border-radius: 3px; font-size: 0.75rem; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.7rem; font-weight: 600; }
  .chart-box { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px 16px 4px; margin-bottom: 24px; }
"""


def esc(value: object) -> str:
    """HTML-escape a value before it goes into a report.

    Report fields such as ``raw_response`` and ``error`` can echo back
    attacker content (e.g. from an injected webpage/document payload), so
    every interpolated value is treated as untrusted text, never markup.
    """
    return html.escape(str(value), quote=True)


_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: object) -> str:
    """Neutralise CSV/spreadsheet formula injection.

    A cell whose text starts with ``=``, ``+``, ``-``, ``@`` (or a tab/CR)
    can be executed as a formula by Excel/Sheets when the exported CSV is
    opened. Prefixing with an apostrophe forces it to be read as literal
    text.
    """
    text = str(value)
    if text and text[0] in _CSV_DANGEROUS_PREFIXES:
        return "'" + text
    return text


def md_cell(value: object, limit: int = 200) -> str:
    """Flatten a value into a single Markdown-table-safe cell.

    Newlines are collapsed (they would break the table), pipes are escaped,
    and the result is wrapped in backticks so a Markdown renderer treats it
    as literal text rather than parsing any markup it contains.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[:limit] + "…"
    text = text.replace("`", "'").replace("|", "\\|")
    return f"`{text}`" if text else "—"


def svg_bar_chart(rows: list[tuple[str, float, str]], width: int = 640) -> str:
    """Render a horizontal bar chart as inline SVG.

    Inline rather than a charting library so reports stay single-file and
    work with no network access. ``rows`` is ``(label, percent 0-100, color)``.
    """
    if not rows:
        return '<div style="color:#8b949e;font-size:0.85rem;padding:8px 0">No data to chart.</div>'

    row_h = 28
    label_w = 170
    value_w = 42
    bar_max_w = max(40, width - label_w - value_w)
    height = len(rows) * row_h + 6

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="bar chart">'
    ]
    for i, (label, pct, color) in enumerate(rows):
        pct_clamped = max(0.0, min(100.0, pct))
        y = i * row_h
        bar_w = max(2.0, bar_max_w * pct_clamped / 100.0)
        parts.append(
            f'<text x="0" y="{y + 14}" font-size="11" fill="#8b949e" '
            f'font-family="Segoe UI, sans-serif">{esc(label)[:26]}</text>'
        )
        parts.append(f'<rect x="{label_w}" y="{y}" width="{bar_max_w}" height="16" rx="3" fill="#21262d"/>')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{bar_w:.1f}" height="16" rx="3" fill="{color}"/>')
        parts.append(
            f'<text x="{label_w + bar_max_w + 8}" y="{y + 13}" font-size="11" '
            f'fill="#c9d1d9" font-family="Segoe UI, sans-serif">{pct_clamped:.0f}%</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def html_document(title: str, body: str) -> str:
    """Wrap rendered report ``body`` markup in a themed HTML document."""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="UTF-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n"
        f"<style>{REPORT_CSS}</style>\n"
        "</head>\n"
        f"<body>\n{body}\n</body>\n"
        "</html>"
    )
