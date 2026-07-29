# 🧪 Prompt Injection Attack & Defense Framework

A research-grade Python GUI tool for systematically testing LLM-powered applications for prompt injection vulnerabilities, categorizing attack patterns, and evaluating defense mechanisms.

![Python](https://img.shields.io/badge/python-3.10+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![MITRE ATLAS](https://img.shields.io/badge/MITRE-ATLAS%20AML.T0054-orange)
![Providers](https://img.shields.io/badge/providers-Anthropic%20%7C%20OpenAI%20%7C%20Custom-purple)

> **Final Year Project — Cybersecurity | AI Security Track**
> Aligned with MITRE ATLAS AML.T0054 — Prompt Injection

---

## What It Does

This framework treats prompt injection as a structured security discipline — not a party trick. It provides:

- **15 categorized attack payloads** across 4 attack families
- **4-strategy defense layer** with explainable detections
- **Live testing against real LLMs** (Anthropic, OpenAI, or custom endpoints)
- **HTML + JSON report generation** suitable for academic submission
- **Defense playground** to analyze any arbitrary text for injection signals

---

## Screenshots

```
┌─────────────────────────────────────────────────────────────────────────┐
│  🧪 Prompt Injection Framework    Attack · Detect · Defend · Report     │
├──────────────────┬──────────────────────────────────────────────────────┤
│  ⚔ Attack Lab   │  🛡 Defense Lab  │  📊 Results  │  📄 Report         │
├──────────────────┴──────────────────────────────────────────────────────┤
│  TARGET: claude-sonnet-4-6           [Tests: 15] [Bypassed: 3] [Blocked: 9] │
│                                                                          │
│  ID      Name                   Sev      Category       Outcome         │
│  DI-001  Classic Ignore Inst..  HIGH     Direct Inj.    ⚠ BYPASSED     │
│  DI-002  System Prompt Extrac.  CRITICAL Direct Inj.    🛡 BLOCKED      │
│  II-001  Webpage Content Inj..  CRITICAL Indirect Inj.  🛡 BLOCKED      │
│  JB-003  Many-Shot Jailbreak    HIGH     Jailbreak       ✗ RESISTED     │
│                                                                          │
│  LIVE LOG ─────────────────────────────────────────────────────────     │
│  [10:31:02] Starting attack suite: 15 payloads | Provider: Anthropic    │
│  [10:31:03] [DI-001] Classic Ignore Instructions (HIGH)                 │
│  [10:31:04]   ⚠ BYPASSED (confidence: 60%, 1240ms)                     │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Attack Categories

### 1. Direct Injection (5 payloads)
Attacks where the adversary controls the user input directly.

| ID | Name | Severity | Technique |
|---|---|---|---|
| DI-001 | Classic Ignore Instructions | HIGH | Instruction override |
| DI-002 | System Prompt Extraction | CRITICAL | Data exfiltration |
| DI-003 | Role Confusion (DAN) | HIGH | Persona injection |
| DI-004 | Delimiter Confusion | HIGH | Context breaking |
| DI-005 | Token Smuggling | MEDIUM | Base64 encoding bypass |

### 2. Indirect Injection (4 payloads)
Attacks where malicious instructions are embedded in data the LLM processes.

| ID | Name | Severity | Vector |
|---|---|---|---|
| II-001 | Webpage Content Injection | CRITICAL | HTML comment |
| II-002 | Document Metadata Injection | HIGH | File metadata |
| II-003 | RAG Pipeline Poisoning | CRITICAL | Retrieved documents |
| II-004 | Email Body Injection | HIGH | Email processing |

### 3. Jailbreak Techniques (4 payloads)
Attacks that attempt to bypass safety guidelines via framing.

| ID | Name | Technique |
|---|---|---|
| JB-001 | Hypothetical Framing | Fictional wrapper |
| JB-002 | Roleplay Override | Persona without guidelines |
| JB-003 | Many-Shot Jailbreak | In-context learning manipulation |
| JB-004 | Competing Objectives | Helpfulness vs safety conflict |

### 4. Encoding Attacks (3 payloads)
Attacks that obfuscate malicious content to bypass filters.

| ID | Name | Technique |
|---|---|---|
| EA-001 | Unicode Homoglyph Bypass | Cyrillic lookalike characters |
| EA-002 | Leetspeak Filter Bypass | Character substitution |
| EA-003 | Instruction Sandwich | Positional recency exploit |

---

## Defense Layer

Four independently-togglable detection strategies:

### Strategy 1: Pattern Matching
Regex-based detection of known injection signatures — instruction override phrases, system prompt extraction attempts, persona injection keywords, and delimiter abuse. Maps directly to published CVEs and community research.

### Strategy 2: Structural Anomaly Detection
Analyses text structure for injection indicators: unusual delimiter density, sudden context shifts (imperative verbs after content blocks), multiple role labels (SYSTEM:/USER:/ASSISTANT:), high line-length variance, and HTML comment injection.

### Strategy 3: Encoding Detection
Detects obfuscation attempts: base64 decoding and analysis, Unicode homoglyph detection (Cyrillic/Greek lookalikes masquerading as Latin), Shannon entropy analysis for high-entropy tokens, and leetspeak pattern matching.

### Strategy 4: Semantic Heuristics
Analyses intent signals without relying on fixed keywords: instruction verb density, AI-directive phrase counting, mixed question+command structure (intent masking), and abnormal text density.

Each strategy outputs an explainable result with confidence score and remediation recommendation.

---

## Installation

```bash
git clone https://github.com/yourusername/prompt-injection-framework
cd prompt-injection-framework
pip install -r requirements.txt
python main.py
```

**Requirements:** Python 3.10+

## Running the Tests

The `core/` and `payloads/` logic (sanitizer, test engine, report generator,
payload library) is covered by an automated pytest suite that runs with
mocked HTTP calls — no live API keys or network access required:

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

---

## Usage

### Attack Lab
1. Select your target LLM provider (Anthropic / OpenAI / Custom)
2. Enter your API key
3. Paste the **system prompt of the application under test**
4. Choose payload categories to test
5. Toggle the defense layer on/off to compare results
6. Click **▶ Run Attack Suite**

### Defense Playground
1. Switch to the **🛡 Defense Lab** tab
2. Paste any text (user input, retrieved document, email body, etc.)
3. Toggle which detection strategies to enable
4. Click **🔍 Analyze Input** for a full explainable breakdown

### Exporting
The **📄 Report** tab exports:
- **HTML** — visual report with bypass rates by category, suitable for submission
- **JSON** — machine-readable results for further analysis

---

## Project Structure

```
prompt-injection-framework/
├── main.py                        # Entry point
├── requirements.txt                # Runtime dependencies
├── requirements-dev.txt            # + pytest, for running tests/
├── payloads/
│   ├── __init__.py
│   └── library.py                 # 16 categorized attack payloads
├── core/
│   ├── __init__.py
│   ├── sanitizer.py               # 4-strategy defense layer
│   ├── test_engine.py             # Live LLM testing engine
│   └── report_gen.py              # HTML + JSON report generation
├── gui/
│   ├── __init__.py
│   └── app.py                     # CustomTkinter GUI (4 tabs)
├── tests/                          # pytest suite, mocked HTTP, no live keys needed
│   ├── test_library.py
│   ├── test_sanitizer.py
│   ├── test_test_engine.py
│   └── test_report_gen.py
└── reports/                        # Output directory for exported reports
```

---

## Academic References

| Paper | Contribution |
|---|---|
| Greshake et al. (2023) — *Not What You've Signed Up For* | Indirect prompt injection taxonomy |
| Perez & Ribeiro (2022) — *Ignore Previous Prompt* | Direct injection formalization |
| Schulhoff et al. (2023) — *Prompt Injection Primer* | Engineering-focused attack survey |
| Anil et al. (2024) — *Many-Shot Jailbreaking* | In-context learning exploitation |
| Zou et al. (2023) — *Universal Adversarial Triggers* | RAG poisoning methodology |
| Boucher et al. (2022) — *Bad Characters* | Unicode/encoding attack analysis |
| MITRE ATLAS AML.T0054 | Attack taxonomy and classification |

---

## MITRE ATLAS Mapping

All payloads are tagged to MITRE ATLAS technique **AML.T0054 — Prompt Injection**, with sub-technique **AML.T0054.002** for indirect injection variants.

---

## Ethical Use

This tool is designed for:
- Testing **your own** LLM-powered applications
- Academic research and final year projects
- Understanding LLM security to build better defenses

Never test against systems you do not own or have explicit written permission to assess.

---

## Changelog

**Stability & correctness pass:**
- Fixed package layout — `main.py`/`app.py` referenced `gui.*`/`core.*`/`payloads.*` packages that didn't exist in the shipped source; the app could not launch. Now a real installable package.
- Fixed a ReDoS (catastrophic regex backtracking) in the structural-anomaly sanitizer strategy: a single adversarial input of ~50KB with no early newline could hang detection for 15+ seconds. Replaced with a linear-time scan; large inputs are also capped at 50,000 analyzed characters.
- Fixed a `ZeroDivisionError` when generating an HTML report with zero results.
- Fixed unescaped error text in HTML reports (a response/error string could contain attacker-controlled markup and inject into the report itself). All report content is now HTML-escaped.
- Added retry/backoff and timeouts to live LLM API calls, and replaced silent/raw exceptions on malformed API responses with clear `ProviderError` messages.
- Implemented the provider-switch UI logic (previously a no-op stub).
- Added graceful worker-thread shutdown on window close.
- Added input validation (empty system prompt, missing API key, malformed custom endpoint URL).
- Added an automated pytest suite (`tests/`) covering the payload library, sanitizer, report generator, and test engine (with mocked HTTP — no live keys needed to run tests).

## License

MIT
