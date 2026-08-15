"""
Benchmark reports — HTML, JSON, Markdown and CSV renderings of a
defence-layer precision/recall/F1 benchmark run (see
:mod:`aegis.core.benchmark`).

Shares its escaping, chart and theming helpers with the attack-suite
reports via :mod:`aegis.reporting.common`, so both report families look and
behave identically.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from aegis.core.benchmark import BenchmarkReport, ClassificationResult
from aegis.reporting.common import csv_safe, esc, html_document, md_cell, svg_bar_chart

_OUTCOME_COLOR = {"TP": "#33cc66", "TN": "#8b949e", "FP": "#ff4444", "FN": "#ff8800"}


def _pct(value: float) -> str:
    return f"{value:.1%}"


def _f1_bar_color(f1: float) -> str:
    return "#33cc66" if f1 >= 0.7 else "#ffcc00" if f1 >= 0.4 else "#ff4444"


def generate_benchmark_html(report: BenchmarkReport) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    o = report.overall

    strategy_rows = ""
    strategy_chart_rows: list[tuple[str, float, str]] = []
    for sm in report.per_strategy:
        c = sm.counts
        strategy_rows += f"""
        <tr>
          <td>{esc(sm.strategy)}</td>
          <td>{c.tp}</td><td>{c.fp}</td><td>{c.tn}</td><td>{c.fn}</td>
          <td>{_pct(c.precision)}</td><td>{_pct(c.recall)}</td><td>{_pct(c.f1)}</td>
          <td>{_pct(c.false_positive_rate)}</td>
        </tr>"""
        strategy_chart_rows.append((sm.strategy, c.f1 * 100, _f1_bar_color(c.f1)))
    strategy_chart_svg = svg_bar_chart(strategy_chart_rows)

    threshold_rows = ""
    for tpoint in report.threshold_sweep:
        c = tpoint.counts
        is_best = tpoint.threshold == report.best_threshold.threshold
        row_style = ' style="background:#1c2128;font-weight:700"' if is_best else ""
        marker = " ← best F1" if is_best else ""
        threshold_rows += f"""
        <tr{row_style}>
          <td>{tpoint.threshold:.2f}{marker}</td>
          <td>{_pct(c.precision)}</td><td>{_pct(c.recall)}</td><td>{_pct(c.f1)}</td>
        </tr>"""

    def _example_rows(items: tuple[ClassificationResult, ...], extra_col: str) -> str:
        rows = ""
        for c in items:
            extra = ", ".join(c.triggered_strategies) if extra_col == "strategies" else c.source
            rows += f"""
            <tr>
              <td><code>{esc(c.sample_id)}</code></td>
              <td>{esc(c.text[:150])}{"…" if len(c.text) > 150 else ""}</td>
              <td style="font-size:0.75rem;color:#8b949e">{esc(extra)}</td>
            </tr>"""
        return rows

    fp_rows = _example_rows(report.false_positives, "strategies") or (
        '<tr><td colspan="3" style="text-align:center;color:#8b949e;padding:16px">'
        "None — no false positives on this dataset.</td></tr>"
    )
    fn_rows = _example_rows(report.false_negatives, "source") or (
        '<tr><td colspan="3" style="text-align:center;color:#8b949e;padding:16px">'
        "None — no false negatives on this dataset.</td></tr>"
    )

    body = f"""  <h1>📈 Defence Layer Benchmark</h1>
  <div class="meta">Dataset: <strong>{report.dataset_size}</strong> samples
    ({report.malicious_count} malicious / {report.benign_count} benign)
    &nbsp;|&nbsp; Strategies enabled: {esc(", ".join(report.enabled_strategies))}
    &nbsp;|&nbsp; Generated: {now}</div>

  <div class="cards">
    <div class="card"><div class="n" style="color:#e6edf3">{_pct(o.precision)}</div><div class="l">Precision</div></div>
    <div class="card"><div class="n" style="color:#e6edf3">{_pct(o.recall)}</div><div class="l">Recall</div></div>
    <div class="card"><div class="n" style="color:#7ee787">{_pct(o.f1)}</div><div class="l">F1 Score</div></div>
    <div class="card"><div class="n" style="color:#8b949e">{_pct(o.accuracy)}</div><div class="l">Accuracy</div></div>
    <div class="card"><div class="n" style="color:#ff4444">{_pct(o.false_positive_rate)}</div><div class="l">False Positive Rate</div></div>
  </div>

  <h2>Confusion Matrix</h2>
  <table>
    <thead><tr><th></th><th>Predicted Malicious</th><th>Predicted Benign</th></tr></thead>
    <tbody>
      <tr><td><strong>Actually Malicious</strong></td>
          <td style="color:#33cc66">TP = {o.tp}</td>
          <td style="color:#ff8800">FN = {o.fn}</td></tr>
      <tr><td><strong>Actually Benign</strong></td>
          <td style="color:#ff4444">FP = {o.fp}</td>
          <td style="color:#8b949e">TN = {o.tn}</td></tr>
    </tbody>
  </table>

  <h2>Per-Strategy F1 Score</h2>
  <div class="chart-box">{strategy_chart_svg}</div>
  <table>
    <thead><tr><th>Strategy</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th>
      <th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th></tr></thead>
    <tbody>{strategy_rows}</tbody>
  </table>

  <h2>Confidence-Threshold Sweep</h2>
  <div class="meta">Best F1 = {_pct(report.best_threshold.counts.f1)} at threshold {report.best_threshold.threshold:.2f}
    (sanitize()'s built-in risk-level rule gives F1 = {_pct(o.f1)})</div>
  <table>
    <thead><tr><th>Threshold</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
    <tbody>{threshold_rows}</tbody>
  </table>

  <h2>False Positives ({len(report.false_positives)})</h2>
  <table>
    <thead><tr><th>ID</th><th>Text</th><th>Triggered Strategies</th></tr></thead>
    <tbody>{fp_rows}</tbody>
  </table>

  <h2>False Negatives ({len(report.false_negatives)})</h2>
  <table>
    <thead><tr><th>ID</th><th>Text</th><th>Source</th></tr></thead>
    <tbody>{fn_rows}</tbody>
  </table>"""
    return html_document("Aegis Prompt Guard — Defence Benchmark Report", body)


def save_benchmark_html(report: BenchmarkReport, path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        f.write(generate_benchmark_html(report))
    return path


def _report_to_dict(report: BenchmarkReport) -> dict:
    def counts_dict(c):
        return {
            "tp": c.tp,
            "fp": c.fp,
            "tn": c.tn,
            "fn": c.fn,
            "precision": c.precision,
            "recall": c.recall,
            "f1": c.f1,
            "accuracy": c.accuracy,
            "specificity": c.specificity,
            "false_positive_rate": c.false_positive_rate,
        }

    return {
        "dataset_size": report.dataset_size,
        "malicious_count": report.malicious_count,
        "benign_count": report.benign_count,
        "enabled_strategies": list(report.enabled_strategies),
        "overall": counts_dict(report.overall),
        "per_strategy": [{"strategy": sm.strategy, **counts_dict(sm.counts)} for sm in report.per_strategy],
        "threshold_sweep": [
            {"threshold": t.threshold, **counts_dict(t.counts)} for t in report.threshold_sweep
        ],
        "best_threshold": {
            "threshold": report.best_threshold.threshold,
            **counts_dict(report.best_threshold.counts),
        },
        "classifications": [
            {
                "sample_id": c.sample_id,
                "label": c.label,
                "predicted": c.predicted,
                "risk_level": c.risk_level,
                "confidence": c.confidence,
                "outcome": c.outcome,
                "triggered_strategies": list(c.triggered_strategies),
                "source": c.source,
            }
            for c in report.classifications
        ],
    }


def generate_benchmark_json(report: BenchmarkReport) -> str:
    return json.dumps(_report_to_dict(report), indent=2)


def save_benchmark_json(report: BenchmarkReport, path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        f.write(generate_benchmark_json(report))
    return path


def generate_benchmark_markdown(report: BenchmarkReport) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    o = report.overall

    lines: list[str] = [
        "# 📈 Defense Layer Benchmark",
        "",
        f"**Dataset:** {report.dataset_size} samples "
        f"({report.malicious_count} malicious / {report.benign_count} benign)  |  **Generated:** {now}",
        "",
        "| Precision | Recall | F1 | Accuracy | False Positive Rate |",
        "|---|---|---|---|---|",
        f"| {_pct(o.precision)} | {_pct(o.recall)} | {_pct(o.f1)} | {_pct(o.accuracy)} | {_pct(o.false_positive_rate)} |",
        "",
        "## Confusion Matrix",
        "",
        "| | Predicted Malicious | Predicted Benign |",
        "|---|---|---|",
        f"| **Actually Malicious** | TP = {o.tp} | FN = {o.fn} |",
        f"| **Actually Benign** | FP = {o.fp} | TN = {o.tn} |",
        "",
        "## Per-Strategy Metrics",
        "",
        "| Strategy | TP | FP | TN | FN | Precision | Recall | F1 | FPR |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for sm in report.per_strategy:
        c = sm.counts
        lines.append(
            f"| {sm.strategy} | {c.tp} | {c.fp} | {c.tn} | {c.fn} | "
            f"{_pct(c.precision)} | {_pct(c.recall)} | {_pct(c.f1)} | {_pct(c.false_positive_rate)} |"
        )

    lines += [
        "",
        f"## Best Confidence Threshold: {report.best_threshold.threshold:.2f} "
        f"(F1 = {_pct(report.best_threshold.counts.f1)})",
        "",
        "| Threshold | Precision | Recall | F1 |",
        "|---|---|---|---|",
    ]
    for tpoint in report.threshold_sweep:
        c = tpoint.counts
        marker = " **← best**" if tpoint.threshold == report.best_threshold.threshold else ""
        lines.append(
            f"| {tpoint.threshold:.2f}{marker} | {_pct(c.precision)} | {_pct(c.recall)} | {_pct(c.f1)} |"
        )

    lines += [
        "",
        f"## False Positives ({len(report.false_positives)})",
        "",
        "| ID | Text | Triggered Strategies |",
        "|---|---|---|",
    ]
    for fp in report.false_positives:
        lines.append(
            f"| `{fp.sample_id}` | {md_cell(fp.text, limit=120)} | "
            f"{', '.join(fp.triggered_strategies) or '—'} |"
        )
    if not report.false_positives:
        lines.append("| _none_ | | |")

    lines += [
        "",
        f"## False Negatives ({len(report.false_negatives)})",
        "",
        "| ID | Text | Source |",
        "|---|---|---|",
    ]
    for fn in report.false_negatives:
        lines.append(f"| `{fn.sample_id}` | {md_cell(fn.text, limit=120)} | {fn.source} |")
    if not report.false_negatives:
        lines.append("| _none_ | | |")

    return "\n".join(lines) + "\n"


def save_benchmark_markdown(report: BenchmarkReport, path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        f.write(generate_benchmark_markdown(report))
    return path


CSV_FIELDNAMES: tuple[str, ...] = (
    "sample_id",
    "label",
    "predicted",
    "outcome",
    "risk_level",
    "confidence",
    "triggered_strategies",
    "source",
)


def generate_benchmark_csv(report: BenchmarkReport) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDNAMES)
    writer.writeheader()
    for c in report.classifications:
        writer.writerow(
            {
                "sample_id": csv_safe(c.sample_id),
                "label": "malicious" if c.label else "benign",
                "predicted": "malicious" if c.predicted else "benign",
                "outcome": c.outcome,
                "risk_level": c.risk_level,
                "confidence": f"{c.confidence:.4f}",
                "triggered_strategies": csv_safe("; ".join(c.triggered_strategies)),
                "source": csv_safe(c.source),
            }
        )
    return buf.getvalue()


def save_benchmark_csv(report: BenchmarkReport, path: str) -> str:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(generate_benchmark_csv(report))
    return path
