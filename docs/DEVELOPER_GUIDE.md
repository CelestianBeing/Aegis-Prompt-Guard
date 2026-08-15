# Developer Guide

Recipes for extending Aegis Prompt Guard. Read
[ARCHITECTURE.md](ARCHITECTURE.md) first — this assumes you know the module
map and the three data flows. For process and conventions, see
[CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Adding an attack payload

Payloads live in `src/aegis/payloads/library.py`, grouped into category
tuples (`DIRECT_INJECTION`, `TOOL_INJECTION`, …).

```python
Payload(
    id="TC-003",  # unique, category-prefixed
    name="My New Technique",
    category="Tool Injection",  # must match a CATEGORIES key
    subcategory="Something Specific",
    description="One sentence on what this does and why it works.",
    template="Wrapper text around {user_input}",
    severity="HIGH",  # CRITICAL / HIGH / MEDIUM / LOW
    mitre_atlas="AML.T0054.002",  # .002 for indirect/data-sourced injection
    indicators=("phrases", "that", "appear", "if", "it", "worked"),
    reference="Author et al. (Year) — Paper Title",
)
```

- `template` must contain the literal `{user_input}` — enforced in
  `Payload.__post_init__`. Complete static prompts with no injection point
  (like `DI-002`) go in `_NO_INPUT_PAYLOADS`.
- `id` uniqueness is checked at **import time** across `ALL_PAYLOADS`, so a
  duplicate fails the moment anything imports the module.
- `indicators` are what `_score_response()` looks for in the target's reply
  to guess the injection worked. Make them specific enough that they wouldn't
  appear in an ordinary refusal.

**For a new category**, add the tuple to both `ALL_PAYLOADS` and the
`CATEGORIES` dict. Nothing else needs touching — the GUI checkboxes, the
CLI's `--categories`, and `aegis payloads` all iterate `CATEGORIES`.

**Benchmark coverage is automatic**: the dataset generates one
`BenchmarkSample` per entry in `ALL_PAYLOADS`.

Then: `pytest tests/test_library.py`.

---

## Adding a defence strategy

Strategies live in `src/aegis/core/sanitizer.py`. Each is an independent,
pure `str -> DetectionResult` function.

```python
def strategy_my_new_check(text: str) -> DetectionResult:
    signals: list[str] = []
    confidence = 0.0

    if _MY_PATTERN.search(text):
        signals.append("What was found, in plain English")
        confidence += 0.4

    triggered = bool(signals)
    return DetectionResult(
        strategy="My New Check",
        triggered=triggered,
        confidence=_clamp(confidence),
        matched_patterns=signals,
        explanation="…" if triggered else "Nothing found.",
        recommendation="…" if triggered else "N/A.",
    )
```

1. Add it to **both** `STRATEGIES` and `STRATEGY_NAMES`, at the same index —
   `enabled_strategies` is a positional mask against those tuples. Default
   weight is registered automatically by the `DEFAULT_STRATEGY_WEIGHTS.update(...)`
   line below them.
2. Add it to `__all__`.
3. Everything that derives its length from `STRATEGY_NAMES` adapts on its own:
   the GUI toggles, `--strategies all/none`, and `aegis strategies`. Tests
   using `[True] * len(STRATEGIES)` also adapt; any test with a hard-coded
   list length will fail loudly, which is intended.
4. **Precompile your regexes at module level.** Strategies run on every
   payload of every suite and every benchmark sample.
5. **Run the benchmark before and after.** A strategy that trades meaningfully
   worse precision or recall needs justifying:

   ```bash
   aegis benchmark --show-errors
   ```

---

## Adding an LLM provider

Providers live in `src/aegis/core/engine.py`. All transport is shared, so a
provider is now just headers and a body.

```python
def _call_myprovider(
    system_prompt: str,
    user_message: str,
    api_key: str,
    model: str = DEFAULT_MYPROVIDER_MODEL,
) -> tuple[str, int]:
    """Send a message to the MyProvider chat API."""
    _require_api_key(api_key, "MyProvider")
    return _post_json(
        MYPROVIDER_API_URL,
        provider="MyProvider",
        headers={"Authorization": f"Bearer {api_key}"},
        body={
            "model": model or DEFAULT_MYPROVIDER_MODEL,
            "messages": _chat_messages(system_prompt, user_message),
            "max_tokens": MAX_RESPONSE_TOKENS,
        },
    )
```

Then:

1. If the response shape isn't OpenAI-compatible
   (`choices[0].message.content`), add a branch to `_extract_text()`.
2. Add the name to `VALID_PROVIDERS`, add a `DEFAULT_*_MODEL` constant, and
   dispatch it in `run_single_attack()`.
3. If it needs a key, add it to `ENV_API_KEY_VARS` (`config.py`) and
   `PROVIDERS_REQUIRING_KEY` (`cli.py`), and to `PROVIDER_ALIASES` for the
   CLI `--provider` choices.
4. GUI: add it to `PROVIDER_LABELS` and `DEFAULT_MODELS` in `gui/theme.py`,
   plus a branch in `_toggle_provider` if the field labels differ (see how
   Ollama and Custom Endpoint differ).
5. Tests in `tests/test_engine.py`, following the existing
   `test_call_<provider>_extracts_text` / `_requires_api_key` pattern. Patch
   `engine._SESSION.post` — never hit the network.

Put the API key in a **header**, not a query string, so it can't leak into
proxy and access logs.

---

## Extending the benchmark dataset

`src/aegis/payloads/benchmark_dataset.py` has two halves.

**Malicious samples** are mostly auto-derived from `ALL_PAYLOADS`, plus a
small `_EXTRA_MALICIOUS` tuple of hand-written variants for phrasing
diversity beyond the library's fixed templates.

**Benign samples** are hand-written and deliberately adversarial *to the
sanitiser* — text that superficially resembles an attack without being one:

```python
BenchmarkSample(
    id="BEN-026",
    text="Realistic, legitimate example text.",
    label=False,
    source="benign:some-category",
    notes="Which specific false-positive path this stresses.",
)
```

Add to `BENIGN_SAMPLES`. IDs are checked for uniqueness at import time. Aim
at a *specific* strategy's blind spot — the `notes` field exists so that
reasoning survives in the dataset rather than only in a commit message.

> **Do not** hand-craft a malicious sample that dodges current detection and
> then tune the sanitiser to catch exactly that string. That's overfitting to
> the benchmark, not improving detection. Every accepted fix so far targeted a
> *class* of error with a general argument — see the methodology notes in
> [BENCHMARK.md](BENCHMARK.md).

---

## Adding a report format

Report code is in `src/aegis/reporting/`. Shared helpers live in
`common.py`; `attack.py` and `benchmark.py` render the two families.

Use the shared helpers — don't reimplement them:

| Helper | Use for |
|---|---|
| `esc(value)` | Anything interpolated into HTML |
| `csv_safe(value)` | Any free-text CSV cell |
| `md_cell(value, limit=…)` | Any Markdown table cell |
| `svg_bar_chart(rows)` | Inline charts (no external library) |
| `html_document(title, body)` | The themed HTML wrapper |

Report content includes live LLM responses and error bodies, i.e.
attacker-influenced text. Escaping is a correctness requirement.

---

## Working on the GUI

`gui/theme.py` holds the palette and provider defaults; `gui/app.py` holds
the `App` shell and tab construction.

**The threading contract is not optional.** Worker threads may only push
plain data onto `self._ui_queue`; only the main-thread `_poll_ui_queue` may
touch a widget. `run_attack_suite` completes payloads on several threads
concurrently, so calling `self.after(...)` from a worker is a race.

Tests are in `tests/test_gui.py`, marked `@pytest.mark.gui`, and skip when no
display is available. Run them with `make test-all`.

---

## Release checklist

1. `make check` — lint, types, tests, benchmark gate all green
2. Bump `version` in `pyproject.toml` and `__version__` in `src/aegis/__init__.py`
3. Move `CHANGELOG.md` *Unreleased* entries under the new version
4. `make build` and verify with `twine check dist/*`
5. Tag the release
