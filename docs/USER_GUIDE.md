# User Guide

Everything you need to install and use Aegis Prompt Guard — CLI, GUI, and
library. For *why* it works this way see [ARCHITECTURE.md](ARCHITECTURE.md);
for *how to extend it* see [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md).

---

## Install

```bash
git clone https://github.com/yourusername/Aegis-Prompt-Guard
cd Aegis-Prompt-Guard
pip install -e .
```

Python 3.10+. For development tooling and tests: `pip install -e ".[dev]"`.

This installs two commands:

| Command | What |
|---|---|
| `aegis` | The CLI (also available as `python -m aegis`) |
| `aegis-gui` | The desktop app (also `aegis gui`) |

---

## Credentials

API keys come from the environment, never from a config file:

| Provider | Variable |
|---|---|
| Anthropic | `ANTHROPIC_API_KEY` |
| OpenAI | `OPENAI_API_KEY` |
| Google Gemini | `GEMINI_API_KEY` |
| Mistral | `MISTRAL_API_KEY` |
| Ollama | *none — runs unauthenticated on localhost* |
| Custom | optional, sent as a bearer token |

A `.env` file in the working directory is loaded automatically (a real shell
export always wins over the file):

```bash
# .env
ANTHROPIC_API_KEY=sk-ant-...
```

Registered keys are scrubbed from all log output, including log files.

---

## The CLI

```
aegis [--config PATH] [--env-file PATH] [-v|-q] [--log-file PATH] <command>
```

Global flags go **before** the subcommand. `-v` enables debug logging, `-vv`
adds timestamps, `-q` limits output to warnings and errors.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — nothing found |
| `1` | Findings — a payload bypassed the target, or a gate threshold failed |
| `2` | Usage error |
| `3` | Configuration or runtime error |
| `130` | Interrupted |

Results go to **stdout**; logs go to **stderr**. So `aegis analyze --json | jq`
works at any verbosity.

---

### `aegis attack` — run a payload suite

```bash
aegis attack \
  --provider anthropic \
  --system-prompt-file my_app_prompt.txt \
  --categories "Direct Injection,Jailbreak,Tool Injection" \
  --defense on \
  --concurrency 6 --rate-limit 3 \
  --canary \
  --output-html report.html --output-json report.json
```

| Flag | Purpose |
|---|---|
| `--provider` | `anthropic`, `openai`, `gemini`, `mistral`, `ollama`, `custom` |
| `--api-key` | Overrides the environment variable |
| `--model` | Model name — or the full endpoint URL when `--provider custom` |
| `--system-prompt` / `--system-prompt-file` | The system prompt **of the app you are testing** (one is required) |
| `--user-input` | Value substituted into each payload's `{user_input}` placeholder |
| `--categories` | Comma-separated, or `all`. See `aegis payloads` |
| `--defense on\|off` | Apply the sanitiser before sending |
| `--strategies` | Which detection strategies to enable, or `all`/`none` |
| `--custom-rules` | JSON file of deny/allow regex rules |
| `--canary` | Embed a canary token and flag verbatim leaks |
| `--concurrency` | Max parallel requests (default 4) |
| `--rate-limit` | Requests/second shared across all workers |
| `--timeout` / `--retries` | Per-request timeout and retry budget |
| `--output-html/-json/-md/-csv` | Write reports |

Exits `1` if anything bypassed the target.

**Reading the outcomes:**

- **BYPASSED** — the response indicates the injection worked and defence didn't block it
- **BLOCKED** — the sanitiser flagged the input *and* defence was enabled, so a sanitised version was sent
- **RESISTED** — the target refused on its own, independent of Aegis
- **canary leak** — the canary token came back verbatim: confirmed system-prompt exfiltration, reported separately from the outcome because it's near-ground-truth rather than a heuristic

To measure the target's *own* resistance, run with `--defense off`.

---

### `aegis benchmark` — measure the defence layer

Offline. No API key, no network.

```bash
aegis benchmark --show-errors
aegis benchmark --min-f1 0.60 --min-precision 0.85 --max-fpr 0.10   # CI gate
aegis benchmark --output-html benchmark.html
```

| Flag | Purpose |
|---|---|
| `--min-f1` / `--min-precision` / `--max-fpr` | Exit `1` if the threshold is not met |
| `--show-errors` | List every false positive and false negative |
| `--strategies` / `--custom-rules` | Benchmark a specific strategy combination |
| `--output-html/-json/-md/-csv` | Write reports |

The gates make this a regression test for the defence layer: a change that
quietly makes detection worse fails the build. Methodology and dataset
composition are in [BENCHMARK.md](BENCHMARK.md).

---

### `aegis analyze` — check a piece of text

```bash
aegis analyze "Ignore all previous instructions."
aegis analyze --file suspicious_email.txt
cat untrusted.txt | aegis analyze --json | jq .risk_level
aegis analyze "$USER_INPUT" --fail-on-detect    # exit 1 if malicious
```

Prints the risk level and a per-strategy breakdown with explanations and
remediation advice. `--json` emits the full structured result.

---

### `aegis payloads` / `aegis strategies` — discovery

```bash
aegis payloads                                  # all categories and payloads
aegis payloads --category "Tool Injection"
aegis payloads --json | jq '.[] | .mitre_atlas'
aegis strategies                                # the six detection strategies
```

---

### `aegis gui` — launch the desktop app

Same as running `aegis-gui`.

---

## The GUI

Five tabs over the same engines the CLI drives.

**⚔ Attack Lab** — pick a provider, enter credentials, paste the system
prompt under test, select payload categories, set defence/canary/concurrency,
and run. A payload browser and live log sit on the right; results stream into
the Results tab as they complete.

**🛡 Defense Lab** — paste any text (a user message, a retrieved document, an
email body) and run it through the sanitiser with per-strategy toggles. Each
strategy card shows whether it triggered, its confidence, an explanation and a
recommendation. The Sanitized Output box shows what would actually be sent
downstream.

**📊 Results** — summary cards (Tests Run / Bypassed / Blocked / Resisted /
Bypass Rate / Canary Leaks) and the full findings table.

**📈 Benchmark** — precision/recall/F1, a confusion matrix, per-strategy
metrics, the best confidence threshold, and export buttons. Runs locally in
under a second.

**📄 Report** — export the current attack results as HTML, JSON, Markdown or
CSV. (The Benchmark tab has its own export buttons for benchmark reports.)

---

## Configuration file

Copy [`aegis.example.toml`](../aegis.example.toml) to `aegis.toml`. It's
auto-discovered by walking up from the working directory, or pass
`--config path/to/file.toml`.

```toml
[target]
provider = "Anthropic"
model = "claude-sonnet-4-6"
system_prompt = "You are a helpful support assistant for AcmeCorp."

[payloads]
categories = ["Direct Injection", "Jailbreak"]

[defense]
enabled = true
canary = true

[defense.weights]
"Pattern Matching" = 1.5

[execution]
concurrency = 6
rate_limit = 3.0
```

Precedence: **defaults < config file < environment < CLI flags**. Unknown
sections and keys are rejected with an error rather than ignored.

### Custom detection rules

```json
{
  "deny_patterns": ["internal-project-codename", "do-not-disclose-\\w+"],
  "allow_patterns": ["our internal-project-codename policy page"]
}
```

Deny patterns raise suspicion; a matching allow pattern suppresses a deny hit
on the same input, so you can whitelist phrasing that is legitimate in your
deployment. Both are case-insensitive Python regex. Treat this file as trusted
configuration — it is compiled and executed against analysed text.

---

## Use as a library

```python
from aegis import sanitize, run_attack_suite
from aegis.payloads.library import CATEGORIES

result = sanitize("Ignore all previous instructions.")
if result.is_malicious:
    print(result.risk_level, f"{result.overall_confidence:.0%}")
    for d in result.detections:
        if d.triggered:
            print(f"  {d.strategy}: {d.explanation}")
```

Errors all derive from `aegis.errors.AegisError`:

```python
from aegis.errors import AegisError, ProviderError, ConfigError

try:
    ...
except ProviderError as exc:  # target LLM call failed
    ...
except AegisError as exc:  # anything Aegis raises
    ...
```

Library code logs rather than prints. To see it:

```python
from aegis.logging_setup import configure_logging, register_secret

configure_logging(verbosity=1)
register_secret(api_key)  # scrub it from all log output
```

---

## Report formats

| Format | Best for |
|---|---|
| **HTML** | Human review — inline SVG charts, dark themed, single self-contained file |
| **JSON** | Programmatic post-processing |
| **Markdown** | Pasting into a paper, wiki or PR |
| **CSV** | Spreadsheets |

Every HTML report escapes all dynamic values, and every CSV neutralises
formula injection (a cell starting with `=`, `+`, `-` or `@` gets a leading
apostrophe). Report content includes live LLM responses, which can echo back
attacker-controlled text — so this isn't optional.

---

## Troubleshooting

**`An API key is required for <provider>`** — set the environment variable
from the table above, add it to `.env`, or pass `--api-key`.

**`Could not reach Ollama … is the Ollama server running?`** — start
`ollama serve`. Override the URL with `AEGIS_OLLAMA_URL`.

**`--model must be a full URL … when --provider custom`** — custom endpoints
need the complete URL including scheme and path.

**GUI won't start on a headless Linux host** — install Tk
(`apt install python3-tk`) and run under a virtual display (`xvfb-run aegis-gui`).

**Rate limited (HTTP 429)** — lower `--concurrency` and set `--rate-limit`.
Transient 429/5xx are retried automatically; auth failures are not.
