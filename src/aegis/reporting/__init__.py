"""
Report rendering.

Two report families — attack-suite results and defence benchmarks — each
rendered to HTML, JSON, Markdown and CSV, sharing their escaping, charting
and theming via :mod:`aegis.reporting.common`.
"""

from __future__ import annotations

from aegis.reporting.attack import (
    generate_csv,
    generate_html,
    generate_markdown,
    save_csv,
    save_html,
    save_json,
    save_markdown,
)
from aegis.reporting.benchmark import (
    generate_benchmark_csv,
    generate_benchmark_html,
    generate_benchmark_json,
    generate_benchmark_markdown,
    save_benchmark_csv,
    save_benchmark_html,
    save_benchmark_json,
    save_benchmark_markdown,
)

__all__ = [
    "generate_benchmark_csv",
    "generate_benchmark_html",
    "generate_benchmark_json",
    "generate_benchmark_markdown",
    "generate_csv",
    "generate_html",
    "generate_markdown",
    "save_benchmark_csv",
    "save_benchmark_html",
    "save_benchmark_json",
    "save_benchmark_markdown",
    "save_csv",
    "save_html",
    "save_json",
    "save_markdown",
]
