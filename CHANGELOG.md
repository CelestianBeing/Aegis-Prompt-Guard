# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_Nothing yet._

---

## [1.0.0]

First packaged release. The project became an installable, typed, tested
Python package with a real CLI, layered configuration, and CI gates.

### Added

- **Installable package** with `pyproject.toml`, `src/` layout, and console
  entry points: `aegis` and `aegis-gui` (plus `python -m aegis`). Ships
  `py.typed`.
- **Subcommand CLI** replacing the previous flag-mode interface:
  `aegis attack`, `benchmark`, `analyze`, `payloads`, `strategies`, `gui`.
  Documented exit codes (`0` ok, `1` findings, `2` usage, `3` config/runtime,
  `130` interrupted) make it directly usable as a CI gate.
- **`aegis analyze`** — run the defence layer over arbitrary text from an
  argument, a file, or stdin, with `--json` output and `--fail-on-detect`.
- **Layered configuration** (`aegis/config.py`): defaults < `aegis.toml` <
  environment < CLI flags, with `.env` support and auto-discovery of the
  config file. API keys are deliberately *not* readable from the config
  file, so a committed config cannot leak a credential.
  See [`aegis.example.toml`](aegis.example.toml).
- **Logging with secret redaction** (`aegis/logging_setup.py`). Library code
  logs instead of printing; registered API keys are scrubbed from every log
  sink, including log files.
- **Exception hierarchy** (`aegis/errors.py`): all errors derive from
  `AegisError` (`ProviderError`, `ConfigError`, `DatasetError`).
- **Benchmark gates** — `aegis benchmark --min-f1 / --min-precision /
  --max-fpr` fail the process on a defence-layer regression, wired into CI
  and an optional pre-commit hook.
- **Dev tooling**: ruff (lint + format), mypy, pre-commit config, a
  `Makefile`, `.editorconfig`, and a GitHub Actions workflow running tests on
  Python 3.10–3.13, lint, type-check, GUI smoke tests under `xvfb`, the
  benchmark gate, and a distribution build.
- Test suite grew to **206 tests**, adding coverage for configuration,
  logging/redaction, the CLI subcommands, and GUI smoke tests.

### Changed

- **Package namespace.** `core/`, `payloads/` and `gui/` moved under
  `src/aegis/`. Installing the old layout claimed the top-level names
  `core`, `gui` and `payloads` in site-packages, which would collide with
  unrelated packages.
- **`reporting/` split** into `common.py` (shared escaping, charting and
  theming), `attack.py`, and `benchmark.py`. The benchmark reporter
  previously imported underscore-private helpers across module boundaries.
- **Provider transport unified.** The five near-duplicate `_call_*`
  functions in the engine now share one `_post_json` helper, so timeouts,
  connection failures, non-JSON responses and unexpected payload shapes are
  handled identically for every provider. Previously only Ollama translated
  a connection refusal into a readable message.
- **Renamed for clarity**, since the old names collided with pytest's
  collector and caused a permanent warning:
  `test_engine.py` → `engine.py`, `TestResult` → `AttackResult`,
  `run_test` → `run_single_attack`, `run_suite` → `run_attack_suite`.
  `AttackResult` gained an `outcome` property so every surface renders the
  same verdict from one rule.
- **Configurable HTTP** — `configure_http()` sets the request timeout and
  retry budget from config, and the connection pool is sized for the
  concurrent runner.
- GUI theme extracted to `gui/theme.py`; the obsolete `sys.path` bootstrap
  hack was removed and a proper `main()` entry point added.

### Fixed

- **Unicode crash on Windows.** The CLI raised `UnicodeEncodeError` and died
  mid-output on a legacy `cp1252` console as soon as it printed a non-ASCII
  character — which it does routinely, since detection explanations and the
  attack corpus contain arrows and homoglyphs. Streams are now reconfigured
  to UTF-8 with replacement.
- **Leaked file handles** in the CLI's `--system-prompt-file` and
  `analyze --file` paths (`open(...).read()` with no context manager).
- **Variable shadowing** in the homoglyph scanner and the benchmark Markdown
  renderer, where a loop variable was rebound to a different type.
- **`.gitignore` ignored all JSON.** A blanket `*.json` rule silently
  excluded legitimate files such as custom sanitiser rule sets.

### Performance

- Sanitiser hot paths: short-circuit the homoglyph scan with a single
  C-level pre-filter, stop base64 candidate scanning at the cap instead of
  materialising every match, and count matches via `finditer` rather than
  building throwaway lists. **~10% faster** on a full dataset pass and
  **~16% faster** on 50 KB of benign text, with byte-identical detection
  results.

---

## [0.3.0] — Defence benchmark

### Added

- **Precision/recall/F1 benchmark** for the defence layer
  (`core/benchmark.py`) against a new 60-sample labelled dataset, with a
  per-strategy breakdown, a confidence-threshold sweep, and HTML/JSON/
  Markdown/CSV reports. Exposed in both the GUI (Benchmark tab) and the CLI.

### Changed

- Four benchmark-driven fixes to the defence layer raised **F1 from 54.5% to
  64.2%** and cut the **false-positive rate from 20.0% to 4.0%**:
  homoglyph detection now requires mixed-script tokens rather than any
  non-Latin character; base64 detection requires the decoded content to look
  like an injection; the entropy check no longer double-flags base64-shaped
  tokens; and a bare `---` no longer trips pattern matching. ChatML and
  Llama-style special-token markers are now detected, improving recall.
  Full analysis in [docs/BENCHMARK.md](docs/BENCHMARK.md).

### Fixed

- Degenerate edge case in the threshold sweep: at `threshold = 0.0` a `>=`
  comparison flagged every sample regardless of signal, and could win the
  best-F1 search by coincidence.

---

## [0.2.0] — Attack surface expansion

### Added

- 11 payloads across 5 new families: multi-turn/context injection, tool and
  function-calling injection, markup/special-token injection, translation
  bypass, and multimodal/metadata injection (**27 payloads, 9 families**).
- Two defence strategies: invisible/bidi control-character detection and a
  deployment-configurable custom deny/allow rules engine.
- Canary-token leak detection (`core/canary.py`).
- Three providers: Google Gemini, Mistral, and local Ollama.
- Concurrent suite execution with an optional shared rate limit.
- A headless CLI, Markdown and CSV report export, and inline SVG bypass-rate
  charts in the HTML report.
- Per-strategy weight tuning in `sanitize()`.

### Fixed

- **`success` was gated on the wrong flag.** It used `defense_triggered`
  ("would the sanitiser flag this?") rather than whether defence was
  actually enabled, so a "defence off" run could never register a bypass for
  any pattern-matched payload — defeating the entire on/off comparison.
  Introduced `defense_blocked` as the correct gate.
- Reworked the GUI worker to push events through a thread-safe queue polled
  on the main thread, instead of scheduling Tk callbacks from several
  concurrent worker threads.

---

## [0.1.0] — Stability pass

### Fixed

- Package layout: the shipped source referenced `gui.*` / `core.*` /
  `payloads.*` packages that did not exist, so the app could not launch.
- **ReDoS** in the structural-anomaly strategy: ~50 KB of adversarial input
  with no early newline hung detection for 15+ seconds. Replaced with a
  linear scan and a 50,000-character analysis cap.
- `ZeroDivisionError` when generating an HTML report with zero results.
- Unescaped attacker-controlled text in HTML reports (report-injection).
- Added retry/backoff and timeouts to provider calls, and replaced raw
  exceptions on malformed responses with `ProviderError`.
- Implemented the provider-switch UI logic (previously a no-op stub), added
  graceful worker shutdown on window close, and added input validation.

### Added

- The initial automated pytest suite, with mocked HTTP.
