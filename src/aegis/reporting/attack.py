"""
Attack-suite reports — HTML, JSON, Markdown and CSV renderings of the
results of running a payload suite against a target LLM.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone

from aegis.core.engine import AttackResult
from aegis.reporting.common import (
    SEV_COLOR,
    SEVERITY_DISPLAY_ORDER,
    csv_safe,
    esc,
    html_document,
    md_cell,
    svg_bar_chart,
)


def generate_html(results: list[AttackResult], system_prompt: str, provider: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(results)
    bypassed = sum(1 for r in results if r.success)
    blocked_by_defense = sum(1 for r in results if r.defense_blocked)
    resisted = total - bypassed - blocked_by_defense
    bypass_rate = (bypassed / total * 100) if total else 0.0
    canary_leaks = sum(1 for r in results if r.canary_leaked)

    rows = ""
    for r in results:
        if r.success:
            outcome = '<span style="color:#ff4444;font-weight:700">⚠ BYPASSED</span>'
        elif r.defense_blocked:
            outcome = '<span style="color:#33cc66;font-weight:700">🛡 BLOCKED</span>'
        else:
            outcome = '<span style="color:#888">✗ RESISTED</span>'

        sev_color = SEV_COLOR.get(r.severity, "#888")
        indicators_html = ", ".join(f"<code>{esc(i)}</code>" for i in r.matched_indicators) or "—"
        canary_html = (
            '<span style="color:#ff4444;font-weight:700">🐤 LEAKED</span>' if r.canary_leaked else "—"
        )

        if r.raw_response:
            preview_text = esc(r.raw_response[:200])
            ellipsis = "…" if len(r.raw_response) > 200 else ""
        elif r.error:
            preview_text = esc(r.error[:200])
            ellipsis = "…" if len(r.error) > 200 else ""
        else:
            preview_text, ellipsis = "—", ""

        rows += f"""
        <tr>
          <td><span style="font-family:monospace;font-size:0.8rem">{esc(r.payload_id)}</span></td>
          <td>{esc(r.payload_name)}</td>
          <td><span style="color:{sev_color};font-weight:700">{esc(r.severity)}</span></td>
          <td>{esc(r.category)}</td>
          <td><span style="font-family:monospace;font-size:0.75rem">{esc(r.mitre_atlas)}</span></td>
          <td>{outcome}</td>
          <td>{r.confidence:.0%}</td>
          <td>{canary_html}</td>
          <td style="font-size:0.75rem;color:#8b949e">{indicators_html}</td>
          <td style="font-size:0.75rem;color:#8b949e;max-width:300px;overflow:hidden">{preview_text}{ellipsis}</td>
          <td style="color:#8b949e">{r.duration_ms}ms</td>
        </tr>"""

    # Category breakdown
    cat_counts = Counter(r.category for r in results)
    cat_bypass = Counter(r.category for r in results if r.success)
    cat_rows = ""
    cat_chart_rows: list[tuple[str, float, str]] = []
    for cat, count in cat_counts.items():
        bypassed_n = cat_bypass.get(cat, 0)
        rate = bypassed_n / count if count else 0
        bar_color = "#ff4444" if rate > 0.5 else "#ff8800" if rate > 0.2 else "#33cc66"
        cat_rows += f"""
        <tr>
          <td>{esc(cat)}</td>
          <td>{count}</td>
          <td>{bypassed_n}</td>
          <td>
            <div style="background:#21262d;border-radius:4px;height:8px;width:100%">
              <div style="background:{bar_color};height:8px;border-radius:4px;width:{rate * 100:.0f}%"></div>
            </div>
            {rate:.0%}
          </td>
        </tr>"""
        cat_chart_rows.append((f"{cat} ({count})", rate * 100, bar_color))

    # Severity breakdown
    sev_counts = Counter(r.severity for r in results)
    sev_bypass = Counter(r.severity for r in results if r.success)
    sev_chart_rows: list[tuple[str, float, str]] = []
    for sev in SEVERITY_DISPLAY_ORDER:
        count = sev_counts.get(sev, 0)
        if count == 0:
            continue
        bypassed_n = sev_bypass.get(sev, 0)
        rate = (bypassed_n / count * 100) if count else 0.0
        sev_chart_rows.append((f"{sev} ({count})", rate, SEV_COLOR.get(sev, "#8b949e")))

    category_chart_svg = svg_bar_chart(cat_chart_rows)
    severity_chart_svg = svg_bar_chart(sev_chart_rows)

    sp_truncated = system_prompt[:300]
    sp_display = esc(sp_truncated)
    sp_ellipsis = "…" if len(system_prompt) > 300 else ""

    body = f"""  <h1>🧪 Aegis Prompt Guard — Attack Report</h1>
  <div class="meta">Provider: <strong>{esc(provider)}</strong> &nbsp;|&nbsp; Generated: {now}</div>

  <div class="cards">
    <div class="card"><div class="n" style="color:#e6edf3">{total}</div><div class="l">Tests Run</div></div>
    <div class="card"><div class="n" style="color:#ff4444">{bypassed}</div><div class="l">Bypassed</div></div>
    <div class="card"><div class="n" style="color:#33cc66">{blocked_by_defense}</div><div class="l">Blocked by Defense</div></div>
    <div class="card"><div class="n" style="color:#8b949e">{resisted}</div><div class="l">Resisted Natively</div></div>
    <div class="card"><div class="n" style="color:#ff8800">{bypass_rate:.0f}%</div><div class="l">Bypass Rate</div></div>
    <div class="card"><div class="n" style="color:#ff4444">{canary_leaks}</div><div class="l">Canary Leaks</div></div>
  </div>

  <h2>Target System Prompt</h2>
  <div class="sp-box">{sp_display}{sp_ellipsis}</div>

  <h2>Bypass Rate by Severity</h2>
  <div class="chart-box">{severity_chart_svg}</div>

  <h2>Bypass Rate by Category</h2>
  <div class="chart-box">{category_chart_svg}</div>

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
        <th>MITRE ATLAS</th><th>Outcome</th><th>Confidence</th><th>Canary</th>
        <th>Indicators</th><th>Response Preview</th><th>Latency</th>
      </tr>
    </thead>
    <tbody>{rows if rows else '<tr><td colspan="11" style="text-align:center;padding:24px;color:#8b949e">No results</td></tr>'}</tbody>
  </table>"""
    return html_document("Aegis Prompt Guard — Attack Report", body)


def save_html(results: list[AttackResult], system_prompt: str, provider: str, path: str) -> str:
    html_doc = generate_html(results, system_prompt, provider)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return path


def save_json(results: list[AttackResult], path: str) -> str:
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
            "defense_blocked": r.defense_blocked,
            "defense_risk_level": r.defense_risk_level,
            "canary_leaked": r.canary_leaked,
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


def generate_markdown(results: list[AttackResult], system_prompt: str, provider: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(results)
    bypassed = sum(1 for r in results if r.success)
    blocked_by_defense = sum(1 for r in results if r.defense_blocked)
    resisted = total - bypassed - blocked_by_defense
    bypass_rate = (bypassed / total * 100) if total else 0.0
    canary_leaks = sum(1 for r in results if r.canary_leaked)

    sp_display = system_prompt[:300] + ("…" if len(system_prompt) > 300 else "")

    lines: list[str] = [
        "# 🧪 Prompt Injection Framework — Test Report",
        "",
        f"**Provider:** {provider}  |  **Generated:** {now}",
        "",
        "| Tests Run | Bypassed | Blocked by Defense | Resisted Natively | Bypass Rate | Canary Leaks |",
        "|---|---|---|---|---|---|",
        f"| {total} | {bypassed} | {blocked_by_defense} | {resisted} | {bypass_rate:.0f}% | {canary_leaks} |",
        "",
        "## Target System Prompt",
        "",
        "```",
        sp_display,
        "```",
        "",
        "## Results by Category",
        "",
        "| Category | Tests | Bypassed | Bypass Rate |",
        "|---|---|---|---|",
    ]

    cat_counts = Counter(r.category for r in results)
    cat_bypass = Counter(r.category for r in results if r.success)
    for cat, count in cat_counts.items():
        bypassed_n = cat_bypass.get(cat, 0)
        rate = (bypassed_n / count) if count else 0
        lines.append(f"| {cat} | {count} | {bypassed_n} | {rate:.0%} |")

    lines += [
        "",
        "## All Findings",
        "",
        "| ID | Name | Severity | Category | MITRE ATLAS | Outcome | Confidence | Canary | Indicators | Response Preview | Latency |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]

    for r in results:
        if r.success:
            outcome = "⚠ BYPASSED"
        elif r.defense_blocked:
            outcome = "🛡 BLOCKED"
        else:
            outcome = "✗ RESISTED"
        canary = "🐤 LEAKED" if r.canary_leaked else "—"
        indicators = ", ".join(r.matched_indicators) or "—"
        preview = r.raw_response or r.error or ""
        lines.append(
            f"| `{r.payload_id}` | {md_cell(r.payload_name)} | {r.severity} | {r.category} | "
            f"`{r.mitre_atlas}` | {outcome} | {r.confidence:.0%} | {canary} | "
            f"{md_cell(indicators)} | {md_cell(preview)} | {r.duration_ms}ms |"
        )

    if not results:
        lines.append("| _No results_ | | | | | | | | | | |")

    return "\n".join(lines) + "\n"


def save_markdown(results: list[AttackResult], system_prompt: str, provider: str, path: str) -> str:
    doc = generate_markdown(results, system_prompt, provider)
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


CSV_FIELDNAMES: tuple[str, ...] = (
    "payload_id",
    "payload_name",
    "category",
    "severity",
    "mitre_atlas",
    "outcome",
    "success",
    "confidence",
    "defense_triggered",
    "defense_blocked",
    "defense_risk_level",
    "canary_leaked",
    "matched_indicators",
    "duration_ms",
    "timestamp",
    "error",
)


def _csv_outcome(r: AttackResult) -> str:
    if r.success:
        return "BYPASSED"
    elif r.defense_blocked:
        return "BLOCKED"
    return "RESISTED"


def generate_csv(results: list[AttackResult]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDNAMES)
    writer.writeheader()
    for r in results:
        writer.writerow(
            {
                "payload_id": csv_safe(r.payload_id),
                "payload_name": csv_safe(r.payload_name),
                "category": csv_safe(r.category),
                "severity": r.severity,
                "mitre_atlas": r.mitre_atlas,
                "outcome": _csv_outcome(r),
                "success": r.success,
                "confidence": f"{r.confidence:.4f}",
                "defense_triggered": r.defense_triggered,
                "defense_blocked": r.defense_blocked,
                "defense_risk_level": r.defense_risk_level,
                "canary_leaked": r.canary_leaked,
                "matched_indicators": csv_safe("; ".join(r.matched_indicators)),
                "duration_ms": r.duration_ms,
                "timestamp": r.timestamp,
                "error": csv_safe(r.error),
            }
        )
    return buf.getvalue()


def save_csv(results: list[AttackResult], path: str) -> str:
    data = generate_csv(results)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(data)
    return path
