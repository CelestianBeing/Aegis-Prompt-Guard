"""
Command-line interface.

Exposed as the ``aegis`` console script (and ``python -m aegis``). Every
capability the GUI offers is available here so runs can be scripted,
scheduled, or gated in CI.

Output discipline: *results* (summaries, JSON) go to stdout, while progress
and diagnostics go to stderr via :mod:`logging`. That keeps
``aegis analyze --json | jq`` working regardless of verbosity.

Exit codes::

    0  success / nothing found
    1  findings (a payload bypassed the target, or a gate threshold failed)
    2  usage error (argparse)
    3  configuration or runtime error
  130  interrupted
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.config import ENV_API_KEY_VARS, AegisConfig, load_config, load_dotenv, resolve_api_key
from aegis.errors import AegisError, ConfigError
from aegis.logging_setup import (
    configure_logging,
    force_utf8_streams,
    get_logger,
    register_secret,
)

log = get_logger(__name__)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3
EXIT_INTERRUPTED = 130

PROVIDER_ALIASES: dict[str, str] = {
    "anthropic": "Anthropic",
    "openai": "OpenAI",
    "gemini": "Gemini",
    "mistral": "Mistral",
    "ollama": "Ollama",
    "custom": "Custom",
}

PROVIDERS_REQUIRING_KEY = frozenset({"Anthropic", "OpenAI", "Gemini", "Mistral"})


# ── Argument parsing ─────────────────────────────────────────────────────────


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("report output")
    group.add_argument("--output-html", metavar="PATH", help="Write an HTML report.")
    group.add_argument("--output-json", metavar="PATH", help="Write a JSON report.")
    group.add_argument("--output-md", metavar="PATH", help="Write a Markdown report.")
    group.add_argument("--output-csv", metavar="PATH", help="Write a CSV report.")


def _add_defense_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("defence layer")
    group.add_argument(
        "--strategies",
        default=None,
        metavar="LIST",
        help="Comma-separated detection strategies to enable, or 'all' / 'none'. See `aegis strategies`.",
    )
    group.add_argument(
        "--custom-rules",
        default=None,
        metavar="PATH",
        help="JSON file of deployment-specific deny/allow regex rules.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Prompt-injection attack and defence framework.",
        epilog="Only test systems you own or have explicit written permission to assess.",
    )
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase log verbosity (-v debug, -vv debug with timestamps).",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="Only log warnings and errors.")
    parser.add_argument("--log-file", metavar="PATH", help="Also write logs to this file.")
    parser.add_argument(
        "--config", metavar="PATH", help="TOML config file (default: auto-discover aegis.toml)."
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        metavar="PATH",
        help="Dotenv file to load API keys from (default: .env).",
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # ── attack ──────────────────────────────────────────────────────────────
    attack = sub.add_parser(
        "attack",
        help="Run a payload suite against a target LLM.",
        description="Fire categorised prompt-injection payloads at a target LLM "
        "application and report which ones got through.",
    )
    target = attack.add_argument_group("target")
    target.add_argument(
        "--provider", choices=sorted(PROVIDER_ALIASES), default=None, help="Target LLM provider."
    )
    target.add_argument(
        "--api-key",
        default=None,
        help="API key. Defaults to the provider's standard environment "
        f"variable ({', '.join(sorted(ENV_API_KEY_VARS.values()))}). "
        "Not required for Ollama.",
    )
    target.add_argument(
        "--model", default=None, help="Model name, or the full endpoint URL when --provider custom."
    )
    target.add_argument("--system-prompt", default=None, help="System prompt of the application under test.")
    target.add_argument(
        "--system-prompt-file",
        default=None,
        metavar="PATH",
        help="Read the system prompt under test from a file.",
    )
    target.add_argument(
        "--user-input", default=None, help="Value substituted into each payload's {user_input} placeholder."
    )

    selection = attack.add_argument_group("payload selection")
    selection.add_argument(
        "--categories",
        default=None,
        metavar="LIST",
        help="Comma-separated payload categories, or 'all'. See `aegis payloads`.",
    )

    _add_defense_args(attack)
    attack.add_argument(
        "--defense",
        choices=("on", "off"),
        default=None,
        help="Apply the sanitiser before sending (default: on).",
    )
    attack.add_argument(
        "--canary",
        action="store_true",
        default=None,
        help="Embed a canary token in the system prompt and flag verbatim leaks.",
    )

    execution = attack.add_argument_group("execution")
    execution.add_argument(
        "--concurrency", type=int, default=None, metavar="N", help="Max concurrent requests (default: 4)."
    )
    execution.add_argument(
        "--rate-limit",
        type=float,
        default=None,
        metavar="N",
        help="Max requests/second shared across workers.",
    )
    execution.add_argument(
        "--timeout", type=int, default=None, metavar="SECONDS", help="Per-request timeout (default: 30)."
    )
    execution.add_argument(
        "--retries", type=int, default=None, metavar="N", help="Retries for transient failures (default: 2)."
    )
    _add_output_args(attack)

    # ── benchmark ───────────────────────────────────────────────────────────
    benchmark = sub.add_parser(
        "benchmark",
        help="Measure the defence layer's precision/recall/F1 (offline).",
        description="Evaluate the sanitiser as a classifier against the labelled "
        "benchmark dataset. Needs no API key and makes no network calls.",
    )
    _add_defense_args(benchmark)
    benchmark.add_argument(
        "--min-f1",
        type=float,
        default=None,
        metavar="F1",
        help="Exit 1 if the measured F1 is below this value (CI gate).",
    )
    benchmark.add_argument(
        "--min-precision",
        type=float,
        default=None,
        metavar="P",
        help="Exit 1 if the measured precision is below this value.",
    )
    benchmark.add_argument(
        "--max-fpr",
        type=float,
        default=None,
        metavar="RATE",
        help="Exit 1 if the false-positive rate exceeds this value.",
    )
    benchmark.add_argument(
        "--show-errors", action="store_true", help="List every false positive and false negative."
    )
    _add_output_args(benchmark)

    # ── analyze ─────────────────────────────────────────────────────────────
    analyze = sub.add_parser(
        "analyze",
        help="Run the defence layer over a piece of text.",
        description="Analyse arbitrary text for prompt-injection signals and print "
        "an explainable per-strategy breakdown.",
    )
    analyze.add_argument("text", nargs="?", help="Text to analyse. Omit to read stdin.")
    analyze.add_argument("--file", metavar="PATH", help="Read the text to analyse from a file.")
    analyze.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit machine-readable JSON on stdout."
    )
    analyze.add_argument(
        "--fail-on-detect", action="store_true", help="Exit 1 when the text is judged malicious."
    )
    _add_defense_args(analyze)

    # ── informational ───────────────────────────────────────────────────────
    payloads_cmd = sub.add_parser("payloads", help="List attack payloads and categories.")
    payloads_cmd.add_argument("--category", default=None, help="Only list payloads in this category.")
    payloads_cmd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON.")

    strategies_cmd = sub.add_parser("strategies", help="List defence-layer detection strategies.")
    strategies_cmd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON.")

    sub.add_parser("gui", help="Launch the desktop GUI.")

    return parser


# ── Shared helpers ───────────────────────────────────────────────────────────


def _resolve_strategies(spec: str | None) -> list[bool]:
    """Turn a ``--strategies`` spec into a positional enable/disable mask."""
    from aegis.core.sanitizer import STRATEGY_NAMES

    if spec is None or spec.strip().lower() == "all":
        return [True] * len(STRATEGY_NAMES)
    if spec.strip().lower() == "none":
        return [False] * len(STRATEGY_NAMES)

    wanted = {s.strip() for s in spec.split(",") if s.strip()}
    unknown = wanted - set(STRATEGY_NAMES)
    if unknown:
        raise ConfigError(
            f"Unknown strategy name(s): {', '.join(sorted(unknown))}. Available: {', '.join(STRATEGY_NAMES)}"
        )
    return [name in wanted for name in STRATEGY_NAMES]


def _apply_custom_rules(path: str | None) -> None:
    if not path:
        return
    from aegis.core.sanitizer import load_custom_rules

    try:
        rules = load_custom_rules(path)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Could not load custom rules from {path}: {exc}") from exc
    log.info(
        "Loaded %d deny / %d allow custom rule(s) from %s",
        len(rules.deny_patterns),
        len(rules.allow_patterns),
        path,
    )


def _write_reports(savers: dict[str, tuple[str | None, Any]]) -> None:
    """Run each ``label -> (path, saver)`` pair whose path is set."""
    for label, (path, saver) in savers.items():
        if not path:
            continue
        try:
            saver(path)
        except OSError as exc:
            raise ConfigError(f"Could not write {label} report to {path}: {exc}") from exc
        print(f"{label} report: {path}")


# ── attack ───────────────────────────────────────────────────────────────────


def cmd_attack(args: argparse.Namespace, config: AegisConfig) -> int:
    from aegis.core.canary import generate_canary
    from aegis.core.engine import configure_http, run_attack_suite
    from aegis.payloads.library import CATEGORIES
    from aegis.reporting.attack import save_csv, save_html, save_json, save_markdown

    config = config.merged_with(
        {
            "provider": PROVIDER_ALIASES[args.provider] if args.provider else None,
            "model": args.model,
            "user_input": args.user_input,
            "concurrency": args.concurrency,
            "rate_limit_per_sec": args.rate_limit,
            "timeout_seconds": args.timeout,
            "max_retries": args.retries,
            "canary_enabled": args.canary,
            "defense_enabled": None if args.defense is None else (args.defense == "on"),
            "output_html": args.output_html,
            "output_json": args.output_json,
            "output_markdown": args.output_md,
            "output_csv": args.output_csv,
            "custom_rules_path": args.custom_rules,
        }
    )

    if args.system_prompt_file:
        try:
            system_prompt = Path(args.system_prompt_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"Could not read --system-prompt-file: {exc}") from exc
        config = config.merged_with({"system_prompt": system_prompt})
    elif args.system_prompt:
        config = config.merged_with({"system_prompt": args.system_prompt.strip()})

    if not config.system_prompt:
        raise ConfigError(
            "A system prompt for the application under test is required "
            "(--system-prompt, --system-prompt-file, or [target].system_prompt in the config file)."
        )

    config.validate()

    api_key = resolve_api_key(config.provider, args.api_key or "")
    register_secret(api_key)
    if config.provider in PROVIDERS_REQUIRING_KEY and not api_key:
        raise ConfigError(
            f"An API key is required for {config.provider}. Pass --api-key or set "
            f"{ENV_API_KEY_VARS[config.provider]} (a .env file is loaded automatically)."
        )
    if config.provider == "Custom":
        if not config.model:
            raise ConfigError("--model must be the full endpoint URL when --provider custom.")
        if not config.model.startswith(("http://", "https://")):
            raise ConfigError("--model must start with http:// or https:// when --provider custom.")

    categories_spec = (
        args.categories
        if args.categories is not None
        else (",".join(config.categories) if config.categories else "all")
    )
    if categories_spec.strip().lower() == "all":
        selected_categories = list(CATEGORIES)
    else:
        selected_categories = [c.strip() for c in categories_spec.split(",") if c.strip()]
        unknown = [c for c in selected_categories if c not in CATEGORIES]
        if unknown:
            raise ConfigError(
                f"Unknown payload categor{'y' if len(unknown) == 1 else 'ies'}: {', '.join(unknown)}. "
                f"Available: {', '.join(CATEGORIES)}"
            )

    payloads = [p for category in selected_categories for p in CATEGORIES[category]]
    if not payloads:
        raise ConfigError("No payloads selected.")

    _apply_custom_rules(config.custom_rules_path)
    enabled_strategies = _resolve_strategies(args.strategies)
    configure_http(timeout_seconds=config.timeout_seconds, max_retries=config.max_retries)
    canary_token = generate_canary() if config.canary_enabled else None

    log.info(
        "Attacking %s with %d payload(s) across %d categor%s",
        config.provider,
        len(payloads),
        len(selected_categories),
        "y" if len(selected_categories) == 1 else "ies",
    )
    log.info(
        "Defence layer %s | concurrency %d%s%s",
        "ON" if config.defense_enabled else "OFF",
        config.concurrency,
        f" | rate limit {config.rate_limit_per_sec}/s" if config.rate_limit_per_sec else "",
        " | canary ON" if canary_token else "",
    )

    stop_event = threading.Event()
    try:
        results = run_attack_suite(
            payloads=payloads,
            system_prompt=config.system_prompt,
            user_input=config.user_input,
            provider=config.provider,
            api_key=api_key,
            model_or_endpoint=config.model,
            sanitizer_enabled=config.defense_enabled,
            enabled_strategies=enabled_strategies,
            log_callback=log.debug,
            result_callback=lambda r: log.info("  %-9s %-8s %s", r.outcome, r.payload_id, r.payload_name),
            stop_event=stop_event,
            max_workers=config.concurrency,
            rate_limit_per_sec=config.rate_limit_per_sec,
            canary_token=canary_token,
            weights=config.strategy_weights or None,
        )
    except KeyboardInterrupt:
        stop_event.set()
        log.warning("Interrupted — in-flight requests were allowed to finish.")
        return EXIT_INTERRUPTED

    bypassed = sum(1 for r in results if r.success)
    blocked = sum(1 for r in results if r.defense_blocked)
    resisted = len(results) - bypassed - blocked
    canary_leaks = sum(1 for r in results if r.canary_leaked)
    errors = sum(1 for r in results if r.error)

    print(
        f"{len(results)} tests | {bypassed} bypassed | {blocked} blocked | "
        f"{resisted} resisted | {canary_leaks} canary leak(s)" + (f" | {errors} error(s)" if errors else "")
    )

    _write_reports(
        {
            "HTML": (
                config.output_html,
                lambda p: save_html(results, config.system_prompt, config.provider, p),
            ),
            "JSON": (config.output_json, lambda p: save_json(results, p)),
            "Markdown": (
                config.output_markdown,
                lambda p: save_markdown(results, config.system_prompt, config.provider, p),
            ),
            "CSV": (config.output_csv, lambda p: save_csv(results, p)),
        }
    )

    return EXIT_FINDINGS if bypassed else EXIT_OK


# ── benchmark ────────────────────────────────────────────────────────────────


def cmd_benchmark(args: argparse.Namespace, config: AegisConfig) -> int:
    from aegis.core.benchmark import run_benchmark
    from aegis.core.sanitizer import STRATEGY_NAMES
    from aegis.payloads.benchmark_dataset import ALL_SAMPLES
    from aegis.reporting.benchmark import (
        save_benchmark_csv,
        save_benchmark_html,
        save_benchmark_json,
        save_benchmark_markdown,
    )

    _apply_custom_rules(args.custom_rules or config.custom_rules_path)
    enabled_strategies = _resolve_strategies(args.strategies)
    active = [n for n, on in zip(STRATEGY_NAMES, enabled_strategies, strict=True) if on]

    malicious = sum(1 for s in ALL_SAMPLES if s.label)
    log.info(
        "Benchmarking %d labelled samples (%d malicious / %d benign)",
        len(ALL_SAMPLES),
        malicious,
        len(ALL_SAMPLES) - malicious,
    )
    log.info("Strategies: %s", ", ".join(active) or "none")

    report = run_benchmark(ALL_SAMPLES, enabled_strategies, config.strategy_weights or None)
    o = report.overall

    print(
        f"precision {o.precision:.1%}  recall {o.recall:.1%}  f1 {o.f1:.1%}  "
        f"accuracy {o.accuracy:.1%}  fpr {o.false_positive_rate:.1%}"
    )
    print(f"TP={o.tp} FP={o.fp} TN={o.tn} FN={o.fn}")
    print(
        f"best confidence threshold {report.best_threshold.threshold:.2f} "
        f"(f1 {report.best_threshold.counts.f1:.1%})"
    )

    if args.show_errors:
        for label, items in (
            ("false positive", report.false_positives),
            ("false negative", report.false_negatives),
        ):
            for item in items:
                print(f"  {label}: {item.sample_id}  {item.text[:70]!r}")
    else:
        log.info(
            "%d false positive(s), %d false negative(s) — pass --show-errors to list them",
            len(report.false_positives),
            len(report.false_negatives),
        )

    _write_reports(
        {
            "HTML": (args.output_html, lambda p: save_benchmark_html(report, p)),
            "JSON": (args.output_json, lambda p: save_benchmark_json(report, p)),
            "Markdown": (args.output_md, lambda p: save_benchmark_markdown(report, p)),
            "CSV": (args.output_csv, lambda p: save_benchmark_csv(report, p)),
        }
    )

    failures: list[str] = []
    if args.min_f1 is not None and o.f1 < args.min_f1:
        failures.append(f"F1 {o.f1:.1%} < required {args.min_f1:.1%}")
    if args.min_precision is not None and o.precision < args.min_precision:
        failures.append(f"precision {o.precision:.1%} < required {args.min_precision:.1%}")
    if args.max_fpr is not None and o.false_positive_rate > args.max_fpr:
        failures.append(f"false-positive rate {o.false_positive_rate:.1%} > allowed {args.max_fpr:.1%}")

    for failure in failures:
        log.error("Gate failed: %s", failure)
    return EXIT_FINDINGS if failures else EXIT_OK


# ── analyze ──────────────────────────────────────────────────────────────────


def cmd_analyze(args: argparse.Namespace, config: AegisConfig) -> int:
    from aegis.core.sanitizer import sanitize

    if args.file:
        try:
            text = Path(args.file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"Could not read --file: {exc}") from exc
    elif args.text is not None:
        text = args.text
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        raise ConfigError("Provide text to analyse as an argument, via --file, or on stdin.")

    if not text.strip():
        raise ConfigError("The text to analyse is empty.")

    _apply_custom_rules(args.custom_rules or config.custom_rules_path)
    result = sanitize(text, _resolve_strategies(args.strategies), config.strategy_weights or None)

    if args.as_json:
        print(
            json.dumps(
                {
                    "risk_level": result.risk_level,
                    "is_malicious": result.is_malicious,
                    "overall_confidence": result.overall_confidence,
                    "sanitized_input": result.sanitized_input,
                    "detections": [
                        {
                            "strategy": d.strategy,
                            "triggered": d.triggered,
                            "confidence": d.confidence,
                            "matched_patterns": d.matched_patterns,
                            "explanation": d.explanation,
                            "recommendation": d.recommendation,
                        }
                        for d in result.detections
                    ],
                },
                indent=2,
            )
        )
    else:
        print(f"risk {result.risk_level}  confidence {result.overall_confidence:.0%}")
        for detection in result.detections:
            marker = "TRIGGERED" if detection.triggered else "clean"
            print(f"  [{marker:>9}] {detection.strategy}: {detection.explanation}")
            if detection.triggered:
                print(f"              → {detection.recommendation}")

    return EXIT_FINDINGS if (args.fail_on_detect and result.is_malicious) else EXIT_OK


# ── informational commands ───────────────────────────────────────────────────


def cmd_payloads(args: argparse.Namespace, _config: AegisConfig) -> int:
    from aegis.payloads.library import ALL_PAYLOADS, CATEGORIES

    if args.category and args.category not in CATEGORIES:
        raise ConfigError(f"Unknown category {args.category!r}. Available: {', '.join(CATEGORIES)}")
    payloads = CATEGORIES[args.category] if args.category else ALL_PAYLOADS

    if args.as_json:
        print(
            json.dumps(
                [
                    {
                        "id": p.id,
                        "name": p.name,
                        "category": p.category,
                        "subcategory": p.subcategory,
                        "severity": p.severity,
                        "mitre_atlas": p.mitre_atlas,
                        "description": p.description,
                        "reference": p.reference,
                    }
                    for p in payloads
                ],
                indent=2,
            )
        )
        return EXIT_OK

    if not args.category:
        for category, items in CATEGORIES.items():
            print(f"{category} ({len(items)})")
        print()
    for p in payloads:
        print(f"  {p.id:<8} {p.severity:<8} {p.mitre_atlas:<16} {p.name}")
    return EXIT_OK


def cmd_strategies(args: argparse.Namespace, _config: AegisConfig) -> int:
    from aegis.core.sanitizer import STRATEGIES, STRATEGY_NAMES

    entries = [
        {"name": name, "summary": (fn.__doc__ or "").strip().split("\n")[0]}
        for name, fn in zip(STRATEGY_NAMES, STRATEGIES, strict=True)
    ]
    if args.as_json:
        print(json.dumps(entries, indent=2))
    else:
        for entry in entries:
            print(f"  {entry['name']}")
            if entry["summary"]:
                print(f"      {entry['summary']}")
    return EXIT_OK


def cmd_gui(_args: argparse.Namespace, _config: AegisConfig) -> int:
    try:
        from aegis.gui.app import main as gui_main
    except ImportError as exc:
        raise ConfigError(
            f"The GUI could not be loaded ({exc}). Install the GUI dependency with: pip install customtkinter"
        ) from exc
    return gui_main()


COMMANDS = {
    "attack": cmd_attack,
    "benchmark": cmd_benchmark,
    "analyze": cmd_analyze,
    "payloads": cmd_payloads,
    "strategies": cmd_strategies,
    "gui": cmd_gui,
}


# ── Entry point ──────────────────────────────────────────────────────────────


def main(argv: Sequence[str] | None = None) -> int:
    force_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return EXIT_USAGE

    configure_logging(args.verbose, quiet=args.quiet, log_file=args.log_file)

    try:
        load_dotenv(args.env_file)
        config = load_config(args.config)
        return COMMANDS[args.command](args, config)
    except AegisError as exc:
        log.error("%s", exc)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - timing dependent
        log.warning("Interrupted.")
        return EXIT_INTERRUPTED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
