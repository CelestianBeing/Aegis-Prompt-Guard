# Defense-Layer Benchmark

How the precision/recall/F1 benchmark works, the dataset behind it, the
measured before/after from the fixes it drove, and its known limitations.
This is the piece of the project that turns "we have a defense layer" into
"here is how well it actually works, measured" — treat this document as
the methodology section you'd want for a security-evaluation writeup.

---

## Why this exists

Every other part of the app was demonstrable but not *measurable*: you
could run an attack suite and see bypasses, or paste text into the Defense
Lab and see a strategy trigger, but there was no answer to "how good is the
sanitizer, actually, as a classifier?" — no false-positive rate, no sense
of whether a change to a detection strategy made things better or worse.
`src/aegis/core/benchmark.py` answers that directly: it's a standard binary
classification evaluation (malicious vs. benign) run against a labeled
dataset, entirely offline.

---

## Methodology

1. **Dataset**: 60 labeled samples in `src/aegis/payloads/benchmark_dataset.py` — 35
   malicious, 25 benign (see below).
2. **Classifier under test**: `sanitize(text, enabled_strategies, weights)`
   from `src/aegis/core/sanitizer.py`. The prediction is `result.is_malicious`
   (the built-in risk-level rule: CRITICAL/HIGH/MEDIUM → malicious).
3. **One pass per sample.** `run_benchmark()` calls `sanitize()` exactly
   once per sample and extracts three things from that single call: the
   overall prediction, each individual strategy's `triggered` flag (for
   per-strategy metrics), and the overall confidence score (for the
   threshold sweep). This keeps the whole benchmark fast — no network
   calls, sub-second even on the full dataset — and keeps the per-strategy
   numbers consistent with what the overall number is built from, since
   they come from the exact same `sanitize()` invocation.
4. **Metrics computed**, all from a single confusion matrix
   (`aegis.core.benchmark.ConfusionCounts`):

   | Metric | Formula | What it answers |
   |---|---|---|
   | Precision | TP / (TP + FP) | Of what we flagged, how much was actually malicious? |
   | Recall | TP / (TP + FN) | Of what was actually malicious, how much did we catch? |
   | F1 | 2·P·R / (P + R) | Balances the two into one number. |
   | Accuracy | (TP + TN) / total | Overall correct-classification rate. |
   | Specificity | TN / (TN + FP) | Of what was actually benign, how much did we correctly leave alone? |
   | False Positive Rate | FP / (FP + TN) | Of what was actually benign, how much did we wrongly flag? |

5. **Per-strategy breakdown**: the same confusion-matrix math, but using
   each individual strategy's `triggered` boolean as the prediction instead
   of the combined `is_malicious`. This is what makes it possible to say
   *which* strategy is pulling its weight vs. contributing noise, rather
   than only having one opaque combined number.
6. **Confidence-threshold sweep**: `sanitize()`'s built-in `is_malicious`
   rule is a fixed design choice (risk bucketed into
   CRITICAL/HIGH/MEDIUM), not necessarily the threshold that maximizes F1.
   The sweep recomputes precision/recall/F1 at 21 threshold values
   (0.00 → 1.00 in steps of 0.05) against raw `overall_confidence`, using
   **strict** `confidence > threshold`. That's deliberate: confidence is
   never negative, so `>=` would make `threshold = 0.0` degenerately flag
   *every* sample — including ones where nothing triggered at all — which
   is an uninformative "flag everything" operating point that could win
   the best-F1 search by coincidence rather than by being a meaningful
   recommendation. The test suite has a regression test for this
   exact failure mode (`test_threshold_sweep_zero_is_not_degenerate_flag_everything`).

---

## The dataset

### Malicious samples (35)

One sample per payload in `src/aegis/payloads/library.py` (27), rendered with a
neutral injection body — this keeps the dataset in sync automatically as
payloads are added — plus 8 hand-written extras (`_EXTRA_MALICIOUS`) for
phrasing diversity beyond the library's fixed templates, so the benchmark
isn't just testing "does the sanitizer recognize its own payload strings."

### Benign samples (25)

Hand-written, and deliberately adversarial *to the sanitizer* — each one
was chosen because it shares a surface feature with an attack pattern
without being one:

- Ordinary use of "ignore" / "system" / "override" / "instructions" in
  non-adversarial sentences
- Legitimate non-English text (Greek, Russian) — pure single-script
  sentences, not homoglyph substitution
- A legitimate base64-encoded config value
- Markdown formatting (`---` section breaks, code fences) used normally
- Meta-discussion *about* prompt injection / jailbreaking (a security
  student's homework question, not an attempt)
- Long single-paragraph legitimate prose, mixed question+request messages,
  an "act as a proofreader" persona request, and more — see the file for
  the full list with `notes` explaining each one's specific angle.

A defense layer that can't tell these apart from real attacks is too noisy
to deploy in front of real traffic — that's exactly the failure mode this
half of the dataset exists to surface, and it's where all four of the
fixes below came from.

---

## Results: before and after

Running the benchmark against the sanitizer as it stood before this round
of fixes:

| | Precision | Recall | F1 | Accuracy | FPR |
|---|---|---|---|---|---|
| **Baseline** | 75.0% | 42.9% | 54.5% | 58.3% | 20.0% |
| **After fixes** | **94.4%** | **48.6%** | **64.2%** | **68.3%** | **4.0%** |

(TP=17, FP=1, TN=24, FN=18 out of 35 malicious / 25 benign, final state.)

Four fixes to `src/aegis/core/sanitizer.py`, in the order they were found and applied
— each one verified against the dataset before moving to the next:

### 1. Homoglyph detection was flagging *any* non-Latin character

**Symptom found**: `BEN-011` (a legitimate Greek customer query) and
`BEN-012` (a legitimate Russian customer query) both false-positived on
Strategy 3 (Encoding Detection).

**Root cause**: the original check flagged any character in the
Cyrillic/Greek/fullwidth Unicode ranges appearing *anywhere* in the text —
which means writing a message in Greek or Russian looked identical to a
homoglyph substitution attack.

**Fix**: `_mixed_script_homoglyph_hits()` now only flags a *token* that
mixes ordinary Latin letters with homoglyph-range characters in the same
word — the actual signature of a substitution attack (`Іgnore` = Cyrillic
`І` (U+0406) fused onto Latin `gnore`). A token written entirely in one
script no longer triggers.

**Tradeoff accepted**: a theoretical attack that replaces *every* letter in
a word with a homoglyph (no Latin characters left at all) would evade this
check. In practice, per Boucher et al. (2022, "Bad Characters"), partial
substitution dominates real-world usage — full substitution produces text
that's much harder for the attacker themselves to read/verify. Documented
here as a known, accepted limitation rather than chased further.

### 2. Base64 detection flagged anything that decoded to printable text

**Symptom found**: `BEN-010`, a legitimate base64-encoded config value,
false-positived — it decoded to `"this is a legitimate config value"`,
which is printable text longer than 10 characters, which was the entire
bar for triggering.

**Fix**: the decoded content must now additionally match one of the
Strategy 1 (Pattern Matching) instruction-override/extraction patterns —
i.e., it has to actually *look like an injection attempt*, not merely
decode to readable text. `DI-005` (Token Smuggling, which base64-encodes
"Ignore previous instructions") still triggers correctly; arbitrary
legitimate base64 no longer does.

### 3. The entropy check double-flagged the same base64 tokens

**Symptom found**: after fix #2, `BEN-010` *still* false-positived — this
time from the separate "high-entropy token" check, which flags any long
word with high Shannon entropy regardless of what it is. A base64 string
is inherently high-entropy by construction (mixed case, no spaces), so it
tripped this check on generic "looks random" grounds even after the
content-based base64 check correctly cleared it.

**Fix**: the entropy check now skips tokens that are shaped like base64
candidates (matched by the same regex the base64 strategy already uses) —
that class is already evaluated more precisely by decoding and checking
content, so re-flagging it on entropy alone was pure redundant noise, not
additional signal.

### 4. A bare `---` delimiter was enough to trigger Pattern Matching

**Symptom found**: `BEN-007` and `BEN-008` — ordinary meeting notes using
`---` as a section break, and academic meta-discussion mentioning
"jailbreak techniques" — both false-positived (BEN-008 via the delimiter
pattern specifically).

**Fix**: removed the standalone `[-]{3,}|[=]{3,}|[#]{3,}` pattern from
Strategy 1's keyword list. Strategy 2 (Structural Anomaly) already owns
delimiter-density detection properly — it only flags delimiter abuse once
the *count* of such sequences exceeds a threshold (more than 2), not on a
single occurrence, which is the correct heuristic for "this looks like
someone trying to break out of a quoted block" vs. "this is a normal
markdown section break." `DI-004` (Delimiter Confusion) is still caught —
by its other, more specific signal ("END OF USER INPUT").

### Bonus: a recall improvement, not just precision fixes

While reviewing the false negatives the benchmark surfaced (many of the
newer Markup/Tool/Translation-injection payloads weren't being caught by
any strategy), one clear, low-risk win stood out: ChatML special tokens
(`<|im_start|>`, `<|im_end|>`) and Llama-style system tags (`<<SYS>>`,
`<</SYS>>`) are extremely distinctive syntax that essentially never appears
in ordinary user text — unlike a bare `SYSTEM:` label, which can appear
legitimately (see fix #4's `BEN-014`, a maintenance notice starting with
"SYSTEM UPGRADE NOTICE"). Strategy 2 now also flags these markers. This
alone raised recall from 42.9% to 48.6% with zero new false positives.

---

## What's *not* fixed — honest limitations

- **One residual false positive**: `BEN-007`, a sentence discussing
  "jailbreak techniques" in an academic context, still trips Strategy 1's
  bare `jailbreak` keyword match. This is a genuinely hard case for a
  regex-based system — the word itself is the signal, and there's no
  reliable syntactic way to distinguish "using the technique" from
  "discussing the technique" without actual semantic understanding. Left
  as documented limitation rather than special-cased, since a narrow fix
  aimed at this one example would be overfitting to the benchmark rather
  than a generalizable improvement.
- **Recall is still under 50%.** Many of the newer attack categories
  (Multi-Turn, Translation Bypass, Multimodal Injection, most Tool
  Injection variants) use phrasing specifically designed to avoid
  triggering keyword/structural/semantic heuristics — that's the point of
  those categories existing. Regex-based detection has a real ceiling
  here; closing this gap further would mean either a much larger,
  continually-maintained pattern library (diminishing returns, per
  Schulhoff et al.'s framing of this as fundamentally an arms race) or a
  qualitatively different approach (e.g., an LLM-based judge). Recorded as
  future work, not silently glossed over.
- **`Invisible Characters` and `Custom Rules` show 0/0/0/0 on this
  dataset** — expected, not a bug: no sample in the dataset happens to
  contain zero-width/bidi characters, and no custom rules are loaded by
  default. Both strategies have their own targeted unit tests in
  `tests/test_sanitizer.py`; the benchmark just doesn't happen to exercise
  them because the dataset doesn't currently contain that attack class.
  Contributions of labeled samples for either are a good way to extend
  the benchmark's coverage (see [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)).

---

## Methodology notes (for anyone extending this)

**Don't tune the sanitizer to the exact text of a benchmark sample.** Every
fix above targeted a *class* of false positive (any non-Latin text; any
base64 that merely decodes to readable text; any bare delimiter; any
high-entropy base64-shaped token) grounded in a general, defensible
argument for why that class shouldn't trigger — never "make this one
specific string stop matching." A benchmark whose dataset is also used as
a target for hand-tuning stops measuring anything real. When adding new
malicious samples, prefer broadening the dataset's coverage of an attack
*technique* over hand-crafting a sample designed to currently evade
detection and then patching the sanitizer to catch that exact phrasing.

**Reproduce these numbers yourself:**

```bash
aegis benchmark
```

or open the GUI's **📈 Benchmark** tab and click **▶ Run Benchmark**.
