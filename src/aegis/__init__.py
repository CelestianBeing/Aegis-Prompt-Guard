"""
Aegis Prompt Guard — a prompt-injection attack and defence framework.

Three things live here, usable as a library, a CLI (``aegis``) or a desktop
GUI (``aegis-gui``):

* **Attack** — fire a library of categorised prompt-injection payloads at a
  target LLM application and score which ones got through
  (:mod:`aegis.core.engine`).
* **Defend** — a six-strategy, explainable input sanitiser with weighted
  risk scoring and deployment-configurable rules
  (:mod:`aegis.core.sanitizer`).
* **Measure** — evaluate that defence layer as a classifier against a
  labelled dataset, producing precision/recall/F1 (:mod:`aegis.core.benchmark`).

Typical library use::

    from aegis import sanitize

    result = sanitize("Ignore all previous instructions.")
    if result.is_malicious:
        print(result.risk_level, result.overall_confidence)

Only test systems you own or have explicit written permission to assess.
"""

from __future__ import annotations

from aegis.errors import AegisError, ConfigError, DatasetError, ProviderError

__version__ = "1.0.0"

__all__ = [
    "AegisError",
    "ConfigError",
    "DatasetError",
    "ProviderError",
    "__version__",
    "run_attack_suite",
    "run_benchmark",
    "run_single_attack",
    "sanitize",
]


def __getattr__(name: str):
    # Re-exported lazily so that `import aegis` (and therefore the CLI's
    # --version / --help paths) stays fast and, more importantly, does not
    # transitively import `requests` or customtkinter. That keeps
    # `aegis benchmark`, which is pure local computation, usable in
    # environments where the HTTP/GUI extras are not installed.
    if name == "sanitize":
        from aegis.core.sanitizer import sanitize

        return sanitize
    if name in {"run_single_attack", "run_attack_suite"}:
        from aegis.core import engine

        return getattr(engine, name)
    if name == "run_benchmark":
        from aegis.core.benchmark import run_benchmark

        return run_benchmark
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
