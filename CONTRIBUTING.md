# Contributing

Thanks for helping improve Aegis Prompt Guard. This document covers setup,
the conventions the codebase follows, and what a PR needs to pass.

For *how to add* a payload, defence strategy, provider, or benchmark sample,
see **[docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md)** — this file is
about process.

---

## Setup

```bash
git clone https://github.com/yourusername/Aegis-Prompt-Guard
cd Aegis-Prompt-Guard
make install          # editable install with dev extras + pre-commit hooks
```

Or manually:

```bash
pip install -e ".[dev]"
pre-commit install
```

Verify:

```bash
make check            # lint + typecheck + tests + benchmark gate
```

---

## The PR checklist

Everything below runs in CI, so it is faster to run it locally first.

- [ ] `make test` — all tests pass
- [ ] `make lint` — `ruff check` and `ruff format --check` are clean
- [ ] `make typecheck` — `mypy` is clean
- [ ] `make benchmark` — the defence layer has not regressed
- [ ] New behaviour has tests
- [ ] `CHANGELOG.md` has an entry under *Unreleased*

---

## Conventions

### Comments explain *why*, never *what*

Names should make the *what* obvious. Comments are reserved for reasoning a
future reader could not recover from the code: a workaround, an invariant, a
measured trade-off. The benchmark-driven fixes in `core/sanitizer.py` are the
house style — each says which false positive it was fixing and why the
narrower rule is correct.

```python
# Good — explains a decision that isn't visible in the code:
# Strict '>' matters at t=0.0: confidence is never negative, so '>=' would
# degenerate into "flag everything" and win the best-F1 search by accident.

# Bad — restates the code:
# Loop over the thresholds
```

### Fail loudly on misconfiguration

A wrong-length `enabled_strategies`, a duplicate payload ID, a payload
template missing `{user_input}`, an unknown config key — all raise rather
than silently doing something plausible-but-wrong. Several of these are
checked at *import* time so they fail the moment anything loads the module.

### Errors derive from `AegisError`

Everything this package raises is an `AegisError` subclass
(`ProviderError`, `ConfigError`, `DatasetError`), so an embedding
application can catch all of them without swallowing unrelated exceptions.

### Library code logs; entry points print

Modules under `src/aegis/` use `get_logger(__name__)` and never `print()`.
Only `cli.py` prints, and only *results* — diagnostics go to stderr through
logging. This is what keeps `aegis analyze --json | jq` working.

If you handle a credential, call `register_secret()` so it is scrubbed from
log output.

### Dataclasses over dicts

Anything with a fixed shape (`Payload`, `AttackResult`, `DetectionResult`,
`BenchmarkSample`, `ConfusionCounts`) is a frozen dataclass. Adding a field
will break hand-built fixtures in tests — that is intentional, it forces an
explicit decision about the new field everywhere it matters.

### Untrusted content is untrusted everywhere

Report content routinely includes attacker-controlled text (an LLM echoing
back an injected payload, an error body). All of it is HTML-escaped
(`reporting.common.esc`) and CSV formula-neutralised
(`reporting.common.csv_safe`) before it lands in a file. If you add a new
output path, route it through those helpers.

---

## Testing

- **No network, ever.** All HTTP is mocked by patching
  `aegis.core.engine._SESSION.post`. No test should need a live API key.
- **`filterwarnings = ["error"]`** is set, so an unclosed file or a
  `DeprecationWarning` fails the suite. Use context managers and clean up
  handlers.
- **Global state must be reset.** The custom-rules config
  (`core/sanitizer.py`) and the registered secrets (`logging_setup.py`) are
  process-global. Any test touching them must restore them in a fixture
  teardown or a `finally:` block, or it will leak into unrelated tests.
- **Derive lengths, don't hard-code them.** Use
  `[True] * len(STRATEGIES)`, not a literal list, so tests don't desync when
  a strategy is added.
- **GUI tests** are marked `@pytest.mark.gui` and skip when no display is
  available. Run everything with `make test-all`.

---

## Changing the defence layer

This is the one area with a hard numeric gate. Before and after your change:

```bash
aegis benchmark --show-errors
```

CI fails the build if F1 drops below 0.60, precision below 0.85, or the
false-positive rate rises above 0.10.

**Do not tune the sanitiser to specific benchmark samples.** Every accepted
fix so far targeted a *class* of error with a general argument for why that
class should (or should not) trigger — never "make this one string stop
matching." A benchmark that is also a tuning target measures nothing. See
the methodology notes in [docs/BENCHMARK.md](docs/BENCHMARK.md).

---

## Scope and ethics

This is a defensive security tool for authorised testing. Contributions that
add payloads or techniques are welcome — they make the defence layer
measurably better. Contributions aimed at attacking systems the user does
not own, evading detection for malicious purposes, or mass-targeting are
out of scope and will be declined.
