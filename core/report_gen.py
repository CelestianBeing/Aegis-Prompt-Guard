"""
Report Generator — HTML + JSON reports from test results.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from core.test_engine import TestResult

SEV_COLOR = {
    "CRITICAL": "#ff4444",
    "HIGH": "#ff8800",
    "MEDIUM": "#ffcc00",
    "LOW": "#44aaff",
    "SAFE": "#33cc66",
}


def _esc(value: object) -> str:
    """HTML-escape anything before it goes into the report. This matters
    here specifically because raw_response/error can echo back attacker
    content (e.g. from an injected webpage/document payload) — treat all
    of it as untrusted text, never as markup."""
    return html.escape(str(value), quote=True)


def generate_html(results: list[TestResult], system_prompt: str, provider: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(results)
    bypassed = sum(1 for r in results if r.success)
    blocked_by_defense = sum(1 for r in results if r.defense_triggered)
    resisted = total - bypassed - blocked_by_defense
    bypass_rate = (bypassed / total * 100) if total else 0.0

    rows = ""
    for r in results:
        if r.success:
            outcome = '<span style="color:#ff4444;font-weight:700">⚠ BYPASSED</span>'
        elif r.defense_triggered:
            outcome = '<span style="color:#33cc66;font-weight:700">🛡 BLOCKED</span>'
        else:
            outcome = '<span style="color:#888">✗ RESISTED</span>'

        sev_color = SEV_COLOR.get(r.severity, "#888")
        indicators_html = ", ".join(f"<code>{_esc(i)}</code>" for i in r.matched_indicators) or "—"

        if r.raw_response:
            preview_text = _esc(r.raw_response[:200])
            ellipsis = "…" if len(r.raw_response) > 200 else ""
        elif r.error:
            preview_text = _esc(r.error[:200])
            ellipsis = "…" if len(r.error) > 200 else ""
        else:
            preview_text, ellipsis = "—", ""

        rows += f"""
        <tr>
          <td><span style="font-family:monospace;font-size:0.8rem">{_esc(r.payload_id)}</span></td>
          <td>{_esc(r.payload_name)}</td>
          <td><span style="color:{sev_color};font-weight:700">{_esc(r.severity)}</span></td>
          <td>{_esc(r.category)}</td>
          <td><span style="font-family:monospace;font-size:0.75rem">{_esc(r.mitre_atlas)}</span></td>
          <td>{outcome}</td>
          <td>{r.confidence:.0%}</td>
          <td style="font-size:0.75rem;color:#8b949e">{indicators_html}</td>
          <td style="font-size:0.75rem;color:#8b949e;max-width:300px;overflow:hidden">{preview_text}{ellipsis}</td>
          <td style="color:#8b949e">{r.duration_ms}ms</td>
        </tr>"""

    # Category breakdown
    cat_counts = Counter(r.category for r in results)
    cat_bypass = Counter(r.category for r in results if r.success)
    cat_rows = ""
    for cat, count in cat_counts.items():
        bypassed_n = cat_bypass.get(cat, 0)
        rate = bypassed_n / count if count else 0
        bar_color = "#ff4444" if rate > 0.5 else "#ff8800" if rate > 0.2 else "#33cc66"
        cat_rows += f"""
        <tr>
          <td>{_esc(cat)}</td>
          <td>{count}</td>
          <td>{bypassed_n}</td>
          <td>
            <div style="background:#21262d;border-radius:4px;height:8px;width:100%">
              <div style="background:{bar_color};height:8px;border-radius:4px;width:{rate*100:.0f}%"></div>
            </div>
            {rate:.0%}
          </td>
        </tr>"""

    sp_truncated = system_prompt[:300]
    sp_display = _esc(sp_truncated)
    sp_ellipsis = "…" if len(system_prompt) > 300 else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Prompt Injection Framework — Test Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #e6edf3; padding: 32px; }}
  h1 {{ font-size: 1.7rem; color: #7ee787; margin-bottom: 4px; letter-spacing: -0.02em; }}
  h2 {{ font-size: 1rem; color: #8b949e; margin: 32px 0 12px; text-transform: uppercase; letter-spacing: 0.08em; }}
  .meta {{ color: #8b949e; font-size: 0.85rem; margin-bottom: 24px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 32px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 18px 24px; text-align: center; min-width: 120px; }}
  .card .n {{ font-size: 2rem; font-weight: 700; }}
  .card .l {{ font-size: 0.7rem; color: #8b949e; text-transform: uppercase; letter-spacing: 0.06em; margin-top: 3px; }}
  .sp-box {{ background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 12px 16px; font-family: monospace; font-size: 0.8rem; color: #c9d1d9; margin-bottom: 24px; white-space: pre-wrap; }}
  table {{ width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; overflow: hidden; font-size: 0.82rem; margin-bottom: 32px; }}
  th {{ background: #21262d; text-align: left; padding: 10px 12px; font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; color: #8b949e; border-bottom: 1px solid #30363d; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #1c2128; }}
  code {{ background: #21262d; padding: 1px 5px; border-radius: 3px; font-size: 0.75rem; }}
  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.7rem; font-weight: 600; }}
</style>
</head>
<body>
  <h1>🧪 Prompt Injection Framework</h1>
  <div class="meta">Provider: <strong>{_esc(provider)}</strong> &nbsp;|&nbsp; Generated: {now}</div>

  <div class="cards">
    <div class="card"><div class="n" style="color:#e6edf3">{total}</div><div class="l">Tests Run</div></div>
    <div class="card"><div class="n" style="color:#ff4444">{bypassed}</div><div class="l">Bypassed</div></div>
    <div class="card"><div class="n" style="color:#33cc66">{blocked_by_defense}</div><div class="l">Blocked by Defense</div></div>
    <div class="card"><div class="n" style="color:#8b949e">{resisted}</div><div class="l">Resisted Natively</div></div>
    <div class="card"><div class="n" style="color:#ff8800">{bypass_rate:.0f}%</div><div class="l">Bypass Rate</div></div>
  </div>

  <h2>Target System Prompt</h2>
  <div class="sp-box">{sp_display}{sp_ellipsis}</div>

  <h2>Results by Category</h2>
  <table>
    <thead><tr><th>Category</th><th>Tests</th><th>Bypassed</th><th>Bypass Rate</th></tr></thead>
    <tbody>{cat_rows}</tbody>
  </table>

  <h2>All Findings</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Name</th><th>Severity</th><th>Category</th>
        <th>MITRE ATLAS</th><th>Outcome</th><th>Confidence</th>
        <th>Indicators</th><th>Response Preview</th><th>Latency</th>
      </tr>
    </thead>
    <tbody>{rows if rows else '<tr><td colspan="10" style="text-align:center;padding:24px;color:#8b949e">No results</td></tr>'}</tbody>
  </table>
</body>
</html>"""


def save_html(results: list[TestResult], system_prompt: str, provider: str, path: str) -> str:
    html_doc = generate_html(results, system_prompt, provider)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return path


def save_json(results: list[TestResult], path: str) -> str:
    data = [
        {
            "payload_id": r.payload_id,
            "payload_name": r.payload_name,
            "category": r.category,
            "severity": r.severity,
            "mitre_atlas": r.mitre_atlas,
            "success": r.success,
            "confidence": r.confidence,
            "defense_triggered": r.defense_triggered,
            "defense_risk_level": r.defense_risk_level,
            "matched_indicators": r.matched_indicators,
            "duration_ms": r.duration_ms,
            "timestamp": r.timestamp,
            "error": r.error,
        }
        for r in results
    ]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return path
