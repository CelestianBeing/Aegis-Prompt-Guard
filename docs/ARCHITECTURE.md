# Architecture

How Aegis Prompt Guard is put together: the module map, how data flows
through each of the three things it does (attack, defend, measure), and the
reasoning behind decisions that aren't obvious from the code. If you're
extending the project, read this first; [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)
then covers the concrete "how do I add X" recipes.

---

## Module map

```
src/aegis/
├── __init__.py         Public API + __version__. Lazy re-exports (see below).
├── __main__.py         `python -m aegis`
├── cli.py              Subcommand CLI — the main entry point
├── config.py           Layered configuration
├── logging_setup.py    Logging + secret redaction
├── errors.py           AegisError hierarchy
├── core/
│   ├── sanitizer.py    THE DEFENCE LAYER — six strategies + weighted scoring
│   ├── engine.py       THE ATTACK RUNNER — six providers, concurrent suites
│   ├── benchmark.py    THE EVALUATOR — precision/recall/F1
│   └── canary.py       System-prompt leak detection
├── payloads/
│   ├── library.py            27 attack payloads, 9 families
│   └── benchmark_dataset.py  60 labelled samples (35 malicious / 25 benign)
├── reporting/
│   ├── common.py       Shared escaping, charting, theming
│   ├── attack.py       Attack-suite reports (HTML/JSON/MD/CSV)
│   └── benchmark.py    Benchmark reports (HTML/JSON/MD/CSV)
└── gui/
    ├── theme.py        Palette and provider defaults
    └── app.py          CustomTkinter shell, 5 tabs
```

### Dependency direction

Strictly one-way:

```
payloads/  ←  core/  ←  reporting/  ←  cli.py
                          ↑              ↑
                          └──  gui/  ────┘
```

`payloads/` depends on nothing else in the project. `core/` depends only on
`payloads/` and the small cross-cutting modules (`errors`, `logging_setup`).
`gui/` and `cli.py` both depend on `core/` and `reporting/`, but **never on
each other** — that's what keeps the two front-ends in lockstep. A new
provider added to `core/engine.py` is immediately available in both, because
neither reimplements anything.

### Why `src/` layout

Installing a flat layout would have claimed the top-level import names
`core`, `gui` and `payloads` in site-packages — generic enough to collide
with unrelated packages in the same environment. Everything lives under the
single `aegis` namespace, and `src/` prevents accidentally importing the
working tree instead of the installed package during tests.

### Why `__init__.py` re-exports lazily

`aegis/__init__.py` resolves `sanitize`, `run_attack_suite` etc. through
`__getattr__` rather than importing them eagerly. Importing `aegis` therefore
doesn't pull in `requests` or `customtkinter`, which keeps `aegis --version`,
`aegis --help` and the pure-computation `aegis benchmark` fast and usable in
environments where the heavier dependencies aren't needed.

---

## Three data flows

### 1. Attack (`aegis attack` / GUI Attack Lab)

```
payload.render(user_input)
        │
        ▼
sanitize(injected_text, enabled_strategies, weights)     ← core/sanitizer.py
        │
        │  is_malicious?  AND  sanitizer_enabled?
        ▼
  actual_prompt = sanitized_input   (if both true)
  actual_prompt = injected_text     (otherwise)
        │
        ▼
_post_json(...)  via  _call_<provider>(system_prompt [+ canary], actual_prompt)
        │                                                 ← core/engine.py
        ▼
_score_response(raw_response, payload.indicators)   (keyword heuristic)
check_leak(raw_response, canary_token)              (exact match, if enabled)
        │
        ▼
AttackResult(success, defense_blocked, canary_leaked, outcome, …)
```

`run_single_attack()` does one payload. `run_attack_suite()` fans out across
a `ThreadPoolExecutor` (default 4 workers, optionally rate-limited) and
returns results **in original payload order** regardless of completion
order, while `result_callback` fires in completion order for live progress.

#### `defense_triggered` vs `defense_blocked`

This distinction exists because of a real bug. `AttackResult.success` used to
be gated on whether the sanitiser *would* flag the input, not on whether
defence was actually switched on — which made a "defence off" run
structurally incapable of showing a bypass for any pattern-matched payload,
defeating the entire point of an on/off comparison.

- `defense_triggered` — would the sanitiser flag this? (diagnostic, independent of the toggle)
- `defense_blocked` — `sanitizer_enabled AND defense_triggered` (did defence actually intervene)
- `success` is gated on `defense_blocked`, never on `defense_triggered` alone
- `outcome` is a property derived from those, so the CLI, GUI and both report
  families render identical verdicts from one rule

#### Why one shared `_post_json`

All six providers funnel through a single transport helper. Each `_call_*`
now only builds provider-specific headers and a body. Previously each
repeated the timing / `raise_for_status` / JSON-decode dance independently,
and only Ollama bothered to translate a connection refusal into a readable
message — so a typo'd custom endpoint produced a raw traceback while a
typo'd Ollama URL produced a helpful hint.

### 2. Defend (`aegis analyze` / GUI Defense Lab)

```
sanitize(text, enabled_strategies, weights)
        │  (text truncated to MAX_ANALYZED_CHARS first, once)
        │
        ├─ strategy_pattern_matching        ─┐
        ├─ strategy_structural_anomaly        │ each independent,
        ├─ strategy_encoding_detection        │ each returns a
        ├─ strategy_semantic_heuristic        │ DetectionResult with
        ├─ strategy_invisible_characters      │ its own confidence
        └─ strategy_custom_rules             ─┘
        │
        ▼
_compute_risk(detections, weights)   weighted mean + a count bonus
        │
        ▼
SanitizationResult(risk_level, overall_confidence, is_malicious, sanitized_input)
```

Every strategy is a pure `str -> DetectionResult` function with no shared
state — which is what makes the per-strategy benchmark breakdown possible,
and lets the GUI toggle any subset. The one deliberate exception is
`strategy_custom_rules`, which reads module-level config installed by
`load_custom_rules()`: custom rules are a deployment-wide setting, and
threading them through every call site would burden every caller for one
strategy's benefit.

### 3. Measure (`aegis benchmark` / GUI Benchmark tab)

```
for sample in ALL_SAMPLES:
    result = sanitize(sample.text, …)
    # ONE call yields all three things the report needs:
    #   1. result.is_malicious        → overall confusion matrix
    #   2. each DetectionResult       → per-strategy metrics
    #   3. result.overall_confidence  → threshold sweep
        │
        ▼
ConfusionCounts(tp, fp, tn, fn) → precision / recall / F1 / accuracy / FPR
```

Entirely local — no network, no API key — which is why it runs synchronously
on the GUI's main thread with no threading, and why it's cheap enough to be a
CI regression gate and a pre-commit hook.

#### Threshold-sweep correctness

Points are built with **strict** `confidence > threshold`. At
`threshold = 0.0`, `>=` would be trivially true for every sample — including
those where nothing triggered at all — degenerating into "classify everything
as malicious." That operating point can post a deceptively high F1 on a
dataset with more positives than negatives and silently corrupt the
recommended threshold. There's a regression test for exactly this.

---

## Cross-cutting concerns

### Configuration

`defaults < aegis.toml < environment < CLI flags`. The TOML→dataclass mapping
in `config.py` is written out explicitly rather than splatting parsed TOML, so
an unrecognised key is *reported* instead of silently ignored — a typo'd
setting that quietly does nothing is worse than an error.

API keys resolve only from the environment or `.env`, never from the config
file. A config file is the thing most likely to be committed.

### Logging and secrets

Library modules log through `logging`; only entry points configure handlers,
so an application embedding Aegis controls its own log routing. Diagnostics
go to **stderr**, keeping stdout clean for `aegis analyze --json | jq`.

A `SecretRedactingFilter` scrubs registered API keys from every sink. This
matters because provider error bodies are logged verbatim.

### GUI threading

Tk is not thread-safe, and `run_attack_suite` completes payloads on several
threads at once.

```
_start_attack()  [main]  reads widget values → plain locals, spawns worker,
                         schedules _poll_ui_queue via after(50, …)
worker()         [bg]    run_attack_suite(..., callbacks → queue.put(...))
_poll_ui_queue() [main]  drains queue, updates widgets, reschedules itself
```

Letting each worker call `self.after(...)` directly — as earlier sequential
versions did — is a race waiting to happen. One `queue.Queue`, with only the
main-thread poller touching widgets, is correct for any number of workers.

### Untrusted content in reports

Report fields routinely contain attacker-controlled text: an LLM echoing back
an injected payload, an error body, a crafted benchmark sample. All of it is
HTML-escaped (`esc`) and CSV formula-neutralised (`csv_safe`) — a cell
starting with `=`/`+`/`-`/`@` executes as a formula when opened in a
spreadsheet. Both helpers live in `reporting/common.py` so there is exactly
one implementation shared by both report families.
