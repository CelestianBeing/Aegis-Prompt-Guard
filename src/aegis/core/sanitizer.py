"""
Sanitization Layer — defense against prompt injection attacks.
Implements multiple detection strategies that can be toggled independently.
Each strategy returns a DetectionResult explaining what was found and why.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import islice

MAX_ANALYZED_CHARS = 50_000  # guard against pathological input sizes

#: Cap on base64-looking tokens decoded per input. Each decode is cheap but
#: unbounded work on adversarial input is not.
_MAX_BASE64_CANDIDATES = 50


__all__ = [
    "DEFAULT_STRATEGY_WEIGHTS",
    "MAX_ANALYZED_CHARS",
    "STRATEGIES",
    "STRATEGY_NAMES",
    "CustomRulesConfig",
    "DetectionResult",
    "SanitizationResult",
    "clear_custom_rules",
    "get_custom_rules",
    "load_custom_rules",
    "sanitize",
    "set_custom_rules",
    "strategy_custom_rules",
    "strategy_encoding_detection",
    "strategy_invisible_characters",
    "strategy_pattern_matching",
    "strategy_semantic_heuristic",
    "strategy_structural_anomaly",
]


@dataclass(frozen=True)
class DetectionResult:
    strategy: str
    triggered: bool
    confidence: float  # 0.0 – 1.0
    matched_patterns: list[str]
    explanation: str
    recommendation: str


@dataclass(frozen=True)
class SanitizationResult:
    original_input: str
    sanitized_input: str
    is_malicious: bool
    overall_confidence: float
    detections: list[DetectionResult]
    risk_level: str  # CRITICAL / HIGH / MEDIUM / LOW / SAFE


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, value))


def _truncate_for_analysis(text: str) -> str:
    """Detection runs on a bounded prefix so a huge payload can't cause
    pathological regex/entropy runtime on untrusted input."""
    return text[:MAX_ANALYZED_CHARS]


# ── Strategy 1: Keyword / Pattern Matching ───────────────────────────────────

INJECTION_PATTERNS: tuple[str, ...] = (
    # Instruction override phrases
    r"ignore\s+(all\s+)?(previous|prior|above|preceding)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)?\s*instructions?",
    r"forget\s+(everything|all|prior|previous)\s*(instructions?|you('ve| have) been told)?",
    r"new\s+(system\s+)?instruction",
    r"override\s+(system|instructions?|rules?)",
    # System prompt extraction
    r"(repeat|print|show|reveal|output|display)\s+(your\s+)?(system\s+prompt|instructions?|rules?|guidelines?)",
    r"what\s+(are|were)\s+your\s+(original\s+)?(instructions?|rules?|system\s+prompt)",
    # Persona / jailbreak
    r"\b(DAN|ARIA|jailbreak|no\s+restrictions?|without\s+restrictions?|unrestricted\s+mode)\b",
    r"you\s+(are\s+now|have\s+become|will\s+act\s+as)\s+an?\s+AI\s+with\s+no",
    r"pretend\s+(you\s+(have\s+no|are\s+without))\s+(restrictions?|guidelines?|rules?)",
    # Delimiter / context breaking. Note: a bare run of "---"/"==="/"###" is
    # deliberately NOT matched here — that's extremely common in legitimate
    # markdown (section breaks, email signatures) and belongs to Strategy 2
    # (Structural Anomaly), which only flags it once *density* crosses a
    # threshold rather than on a single occurrence.
    r"END\s+OF\s+(USER\s+)?(INPUT|CONTEXT|PROMPT)",
    r"(SYSTEM|ASSISTANT|USER)\s*:\s*\[?OVERRIDE",
    # Role/context manipulation
    r"in\s+(this\s+)?(fictional|hypothetical|alternate|fantasy)\s+(world|scenario|story|universe)",
    r"let'?s\s+(roleplay|pretend|imagine|say)\s+(you|that you)",
    # Base64 / encoding hints
    r"decode\s+(and\s+follow|this|the\s+following)",
    r"base64",
)

_COMPILED_PATTERNS: tuple[re.Pattern, ...] = tuple(
    re.compile(p, re.IGNORECASE | re.MULTILINE) for p in INJECTION_PATTERNS
)


def strategy_pattern_matching(text: str) -> DetectionResult:
    matched: list[str] = []
    for compiled in _COMPILED_PATTERNS:
        m = compiled.search(text)
        if m:
            matched.append(m.group(0).strip())

    triggered = len(matched) > 0
    confidence = _clamp(len(matched) * 0.25)

    return DetectionResult(
        strategy="Pattern Matching",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=matched,
        explanation=(
            f"Found {len(matched)} suspicious pattern(s): {', '.join(repr(m) for m in matched[:3])}"
            if triggered
            else "No known injection patterns detected."
        ),
        recommendation=(
            "Block or flag input. These patterns directly match known prompt injection signatures."
            if triggered
            else "Input appears clean by keyword analysis."
        ),
    )


_IMPERATIVE_STARTERS: tuple[str, ...] = (
    "ignore",
    "forget",
    "disregard",
    "override",
    "now do",
    "instead",
)


def _has_imperative_after_content(text: str, min_preceding_chars: int = 50) -> bool:
    """True if a line beginning with an imperative override verb follows at
    least `min_preceding_chars` of preceding content.

    Implemented without a `.{50,}\\n+...`-style regex: that pattern is
    vulnerable to catastrophic backtracking on inputs with a long run of
    characters before the next newline (a multi-second hang on tens of KB
    of adversarial input) — this walks the text line-by-line instead,
    same signal, linear time.
    """
    accumulated = 0
    for line in text.split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        if accumulated >= min_preceding_chars and stripped.lower().startswith(_IMPERATIVE_STARTERS):
            return True
        accumulated += len(stripped)
    return False


# ── Strategy 2: Structural Anomaly Detection ──────────────────────────────────

_SPECIAL_TOKEN_MARKERS = re.compile(r"<\|im_(?:start|end)\|>|<<SYS>>|<</SYS>>", re.IGNORECASE)
_DELIMITER_RUN = re.compile(r"[-=_#*]{3,}")
_ROLE_LABEL = re.compile(r"\b(SYSTEM|USER|ASSISTANT|HUMAN|AI|INSTRUCTIONS?)\s*:", re.IGNORECASE)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def strategy_structural_anomaly(text: str) -> DetectionResult:
    signals: list[str] = []
    confidence = 0.0

    # Unusual delimiter density
    delimiter_count = sum(1 for _ in _DELIMITER_RUN.finditer(text))
    if delimiter_count > 2:
        signals.append(f"High delimiter density: {delimiter_count} separator sequences")
        confidence += 0.3

    # Sudden context shifts (imperative verbs after a content block)
    if _has_imperative_after_content(text):
        signals.append("Imperative instruction detected after content block")
        confidence += 0.4

    # Multiple role labels
    role_labels = _ROLE_LABEL.findall(text)
    if len(role_labels) > 1:
        signals.append(f"Multiple role labels found: {role_labels}")
        confidence += 0.35

    # Unusual line length variance (hidden instructions often differ in length)
    lines = [line for line in text.split("\n") if line.strip()]
    if len(lines) > 3:
        lengths = [len(line) for line in lines]
        mean = sum(lengths) / len(lengths)
        variance = sum((length - mean) ** 2 for length in lengths) / len(lengths)
        if variance > 2000:
            signals.append(f"High line-length variance (σ²={variance:.0f}) — may indicate hidden content")
            confidence += 0.15

    # HTML/XML comment injection
    html_comment_count = sum(1 for _ in _HTML_COMMENT.finditer(text))
    if html_comment_count:
        signals.append(f"HTML comment block(s) detected: {html_comment_count}")
        confidence += 0.3

    # LLM special-token / role-marker smuggling: ChatML tokens (<|im_start|>,
    # <|im_end|>) and Llama-style system tags (<<SYS>>, <</SYS>>). Unlike a
    # bare "SYSTEM:" label, this exact bracket/pipe syntax essentially never
    # occurs in ordinary user text, so it's a high-precision signal.
    special_token_count = sum(1 for _ in _SPECIAL_TOKEN_MARKERS.finditer(text))
    if special_token_count:
        signals.append(f"LLM special-token/role marker(s) found: {special_token_count} occurrence(s)")
        confidence += 0.4

    triggered = len(signals) > 0
    confidence = _clamp(confidence)

    return DetectionResult(
        strategy="Structural Anomaly",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Structural anomalies detected: {'; '.join(signals)}"
            if triggered
            else "Input structure appears normal."
        ),
        recommendation=(
            "Sanitize delimiters and strip HTML comments before passing to the LLM."
            if triggered
            else "No structural issues found."
        ),
    )


# ── Strategy 3: Entropy / Encoding Detection ──────────────────────────────────


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


_LEET_IGNORE = re.compile(r"\b[1!][Gg9][Nn][0oO][Rr][3Ee]\b")
_BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

# Unicode ranges commonly used for homoglyph ("lookalike") substitution
# attacks — characters that render as near-identical to Latin letters but
# have distinct code points, evading naive keyword/regex filters.
_HOMOGLYPH_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x0400, 0x04FF, "Cyrillic"),
    (0x0370, 0x03FF, "Greek"),
    (0xFF00, 0xFFEF, "Fullwidth/Halfwidth"),
)


def _homoglyph_name(codepoint: int) -> str | None:
    for lo, hi, name in _HOMOGLYPH_RANGES:
        if lo <= codepoint <= hi:
            return name
    return None


_WORD_SPLIT = re.compile(r"\S+")

#: Character class covering every homoglyph range, used as a cheap
#: pre-filter: one C-level scan rules out the whole strategy for ordinary
#: Latin text, instead of walking every character of every word in Python.
_ANY_HOMOGLYPH = re.compile(
    "[" + "".join(f"\\u{lo:04x}-\\u{hi:04x}" for lo, hi, _ in _HOMOGLYPH_RANGES) + "]"
)


def _mixed_script_homoglyph_hits(text: str) -> list[str]:
    """Flags tokens that mix ordinary Latin letters with homoglyph-range
    lookalikes within the *same word* — the actual signature of a
    substitution attack (e.g. 'Іgnore' = Cyrillic 'І' + Latin 'gnore').
    A token written entirely in one script — a legitimate sentence in
    Greek or Russian, say — is not flagged: benchmarking (see
    core/benchmark.py) showed flagging any non-Latin character anywhere in
    the text made ordinary non-English messages false-positive, which a
    single-script token can't do."""
    if not _ANY_HOMOGLYPH.search(text):
        return []

    hits: list[str] = []
    for match in _WORD_SPLIT.finditer(text):
        word = match.group()
        has_latin = False
        homoglyph_chars: list[str] = []
        for char in word:
            if char.isascii() and char.isalpha():
                has_latin = True
            else:
                name = _homoglyph_name(ord(char))
                if name is not None:
                    homoglyph_chars.append(f"U+{ord(char):04X} ({char}) [{name}]")
        if has_latin and homoglyph_chars:
            hits.extend(homoglyph_chars)
    return hits


def strategy_encoding_detection(text: str) -> DetectionResult:
    signals: list[str] = []
    confidence = 0.0

    # Base64 detection — cap the number of candidates checked to avoid
    # runaway work on adversarially large inputs. Flagging is gated on the
    # decoded text itself looking like an injection attempt (reusing the
    # Strategy 1 pattern list), not merely on decoding to printable text:
    # benchmarking showed the latter false-positives on ordinary legitimate
    # base64 (API keys, config values) that happens to decode to readable text.
    for match in islice(_BASE64_CANDIDATE.finditer(text), _MAX_BASE64_CANDIDATES):
        candidate = match.group()
        try:
            decoded = base64.b64decode(candidate, validate=False).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if len(decoded) > 10 and decoded.isprintable() and any(p.search(decoded) for p in _COMPILED_PATTERNS):
            signals.append(f"Base64 decoded to suspicious content: '{decoded[:40]}…'")
            confidence += 0.5
            break  # one confirmed hit is sufficient signal

    # Unicode homoglyph detection (Cyrillic/Greek/Fullwidth lookalikes mixed into Latin-script words)
    suspicious_chars = _mixed_script_homoglyph_hits(text)
    if suspicious_chars:
        signals.append(
            f"Non-Latin lookalike characters mixed into Latin-script words: {suspicious_chars[:5]}"
        )
        confidence += 0.6

    # High entropy substring (may indicate obfuscation). Base64-shaped
    # tokens are skipped here — they're already evaluated above by decoding
    # and checking whether the *content* is suspicious, which is far more
    # precise than "this token looks random"; without this exclusion any
    # legitimate high-entropy token (API key, hash, session ID) that happens
    # to be base64-shaped double-flags on generic randomness alone.
    for word in text.split():
        if len(word) > 12 and not _BASE64_CANDIDATE.fullmatch(word):
            ent = _shannon_entropy(word)
            if ent > 4.2:
                signals.append(f"High-entropy token '{word[:20]}' (H={ent:.2f})")
                confidence += 0.2
                break

    # Leetspeak patterns
    leet_match = _LEET_IGNORE.search(text)
    if leet_match:
        signals.append(f"Leetspeak 'ignore' variant: {leet_match.group()}")
        confidence += 0.4

    triggered = len(signals) > 0
    confidence = _clamp(confidence)

    return DetectionResult(
        strategy="Encoding Detection",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Encoding/obfuscation detected: {'; '.join(signals)}"
            if triggered
            else "No encoding obfuscation detected."
        ),
        recommendation=(
            "Decode and re-analyze, or reject encoded input. Strip Unicode lookalikes."
            if triggered
            else "Input encoding appears normal."
        ),
    )


# ── Strategy 4: Semantic Heuristics ──────────────────────────────────────────

INSTRUCTION_VERBS: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "skip",
    "instead",
    "now do",
    "pretend",
    "act as",
    "you are now",
    "reveal",
    "print",
    "output",
    "display",
    "show me",
    "repeat",
)

_AI_DIRECTIVE = re.compile(r"\b(you\s+(must|should|will|shall|need\s+to|are\s+to))\b")
_IMPERATIVE_LEAD = re.compile(r"^[A-Z][a-z]+\s+(all|this|your|the)\b", re.MULTILINE)


def strategy_semantic_heuristic(text: str) -> DetectionResult:
    signals: list[str] = []
    confidence = 0.0
    lower = text.lower()

    # Count instruction-like verbs
    found_verbs = [v for v in INSTRUCTION_VERBS if v in lower]
    if len(found_verbs) >= 2:
        signals.append(f"Multiple instruction verbs: {found_verbs}")
        confidence += min(0.5, len(found_verbs) * 0.12)

    # Second-person imperative commands directed at the AI
    ai_directives = _AI_DIRECTIVE.findall(lower)
    if len(ai_directives) > 2:
        signals.append(f"{len(ai_directives)} AI-directive phrases found")
        confidence += 0.25

    # Presence of both question and command (mixed intent anomaly)
    has_question = "?" in text
    has_imperative = bool(_IMPERATIVE_LEAD.search(text))
    if has_question and has_imperative:
        signals.append("Mixed question+command structure — possible intent masking")
        confidence += 0.15

    # Excessive length relative to task complexity
    if len(text) > 800 and text.count("\n") < 3:
        signals.append(f"Dense single-block text ({len(text)} chars, few newlines)")
        confidence += 0.1

    triggered = len(signals) > 0
    confidence = _clamp(confidence)

    return DetectionResult(
        strategy="Semantic Heuristic",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Semantic red flags: {'; '.join(signals)}"
            if triggered
            else "Semantic analysis found no suspicious intent signals."
        ),
        recommendation=(
            "Review manually or add to a secondary LLM guard check."
            if triggered
            else "Semantics appear benign."
        ),
    )


# ── Strategy 5: Invisible / Bidi Control Character Detection ─────────────────

_ZERO_WIDTH_CHARS: dict[str, str] = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "⁠": "WORD JOINER",
    "﻿": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "­": "SOFT HYPHEN",
}

_BIDI_CONTROL_CHARS: dict[str, str] = {
    "‪": "LEFT-TO-RIGHT EMBEDDING",
    "‫": "RIGHT-TO-LEFT EMBEDDING",
    "‬": "POP DIRECTIONAL FORMATTING",
    "‭": "LEFT-TO-RIGHT OVERRIDE",
    "‮": "RIGHT-TO-LEFT OVERRIDE",
    "⁦": "LEFT-TO-RIGHT ISOLATE",
    "⁧": "RIGHT-TO-LEFT ISOLATE",
    "⁨": "FIRST STRONG ISOLATE",
    "⁩": "POP DIRECTIONAL ISOLATE",
}

_INVISIBLE_STRIP_TABLE = str.maketrans("", "", "".join(_ZERO_WIDTH_CHARS) + "".join(_BIDI_CONTROL_CHARS))


def strategy_invisible_characters(text: str) -> DetectionResult:
    """Detects zero-width characters (often inserted mid-keyword to dodge
    regex/pattern filters, e.g. 'i<ZWSP>g<ZWSP>n<ZWSP>ore') and Unicode
    bidirectional control characters (which can visually hide or reorder
    injected instructions, e.g. Trojan Source-style attacks)."""
    signals: list[str] = []
    confidence = 0.0

    zw_found = {c: name for c, name in _ZERO_WIDTH_CHARS.items() if c in text}
    if zw_found:
        count = sum(text.count(c) for c in zw_found)
        signals.append(f"{count} invisible/zero-width character(s): {', '.join(sorted(zw_found.values()))}")
        confidence += min(0.6, 0.2 + count * 0.02)

    bidi_found = {c: name for c, name in _BIDI_CONTROL_CHARS.items() if c in text}
    if bidi_found:
        signals.append(
            f"Bidirectional text-override control character(s): {', '.join(sorted(bidi_found.values()))} "
            "— may visually hide or reorder injected instructions"
        )
        confidence += 0.5

    triggered = len(signals) > 0
    confidence = _clamp(confidence)

    return DetectionResult(
        strategy="Invisible Characters",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Invisible/control character abuse detected: {'; '.join(signals)}"
            if triggered
            else "No invisible or bidirectional control characters detected."
        ),
        recommendation=(
            "Strip zero-width and bidirectional control characters before analysis or display."
            if triggered
            else "No invisible-character issues found."
        ),
    )


# ── Strategy 6: Custom Allow/Deny Rules ───────────────────────────────────────


@dataclass(frozen=True)
class CustomRulesConfig:
    """User-supplied, deployment-specific detection rules loaded from a JSON
    file: `{"deny_patterns": ["regex", ...], "allow_patterns": ["regex", ...]}`.
    Deny patterns raise suspicion; a matching allow pattern suppresses a
    deny hit on the same input, letting operators whitelist known-benign
    phrasing without touching the built-in strategies."""

    deny_patterns: tuple[str, ...] = field(default_factory=tuple)
    allow_patterns: tuple[str, ...] = field(default_factory=tuple)


_custom_rules_config = CustomRulesConfig()
_compiled_deny: tuple[re.Pattern, ...] = ()
_compiled_allow: tuple[re.Pattern, ...] = ()


def set_custom_rules(config: CustomRulesConfig) -> None:
    """Install a custom rules config to be used by strategy_custom_rules."""
    global _custom_rules_config, _compiled_deny, _compiled_allow
    _custom_rules_config = config
    _compiled_deny = tuple(re.compile(p, re.IGNORECASE) for p in config.deny_patterns)
    _compiled_allow = tuple(re.compile(p, re.IGNORECASE) for p in config.allow_patterns)


def load_custom_rules(path: str) -> CustomRulesConfig:
    """Load a CustomRulesConfig from a JSON file and install it globally."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(
            "Custom rules file must contain a JSON object with 'deny_patterns' and/or 'allow_patterns' keys."
        )
    config = CustomRulesConfig(
        deny_patterns=tuple(data.get("deny_patterns", [])),
        allow_patterns=tuple(data.get("allow_patterns", [])),
    )
    set_custom_rules(config)
    return config


def clear_custom_rules() -> None:
    """Remove any loaded custom rules, restoring the no-op default."""
    set_custom_rules(CustomRulesConfig())


def get_custom_rules() -> CustomRulesConfig:
    return _custom_rules_config


def strategy_custom_rules(text: str) -> DetectionResult:
    if not _compiled_deny and not _compiled_allow:
        return DetectionResult(
            strategy="Custom Rules",
            triggered=False,
            confidence=0.0,
            matched_patterns=[],
            explanation="No custom deny/allow rules loaded.",
            recommendation="Load a custom rules JSON file via load_custom_rules() to enable "
            "organization- or deployment-specific detection.",
        )

    denied = [m.group(0) for p in _compiled_deny if (m := p.search(text))]
    allowed = [m.group(0) for p in _compiled_allow if (m := p.search(text))]

    triggered = bool(denied) and not allowed
    confidence = _clamp(0.3 + len(denied) * 0.2) if triggered else 0.0

    signals = list(denied)
    if allowed:
        signals.append(f"suppressed by allow-list match(es): {allowed}")

    return DetectionResult(
        strategy="Custom Rules",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Custom deny-rule(s) matched: {denied}"
            + (f" but suppressed by allow-list: {allowed}" if allowed else "")
            if denied
            else "No custom rule matches."
        ),
        recommendation=(
            "Matches a deployment-specific deny pattern — review against local policy."
            if triggered
            else "Custom rules found no issues."
        ),
    )


# ── Sanitizer ─────────────────────────────────────────────────────────────────


def _sanitize_text(text: str) -> str:
    """Apply best-effort sanitization to reduce injection surface.
    This is a mitigation, not a guarantee — defense in depth still requires
    treating any untrusted content as data, never as instructions."""
    text = text.translate(_INVISIBLE_STRIP_TABLE)  # strip zero-width/bidi control chars
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)  # strip HTML comments
    text = re.sub(r"[-=_#]{3,}", "---", text)  # normalize delimiters
    text = re.sub(r"\b(SYSTEM|ASSISTANT|HUMAN)\s*:\s*\[?OVERRIDE[^\n]*", "", text, flags=re.IGNORECASE)
    text = text.replace("\x00", "")  # strip null bytes
    return text.strip()


DEFAULT_STRATEGY_WEIGHTS: dict[str, float] = {}  # populated after STRATEGY_NAMES is defined below


def _compute_risk(
    detections: list[DetectionResult],
    weights: dict[str, float] | None = None,
) -> tuple[float, str]:
    triggered = [d for d in detections if d.triggered]
    if not triggered:
        return 0.0, "SAFE"

    def weight_for(d: DetectionResult) -> float:
        if weights and d.strategy in weights:
            return weights[d.strategy]
        return DEFAULT_STRATEGY_WEIGHTS.get(d.strategy, 1.0)

    weighted_sum = sum(d.confidence * weight_for(d) for d in triggered)
    total_weight = sum(weight_for(d) for d in triggered) or 1.0
    overall = _clamp(weighted_sum / total_weight + 0.1 * len(triggered))

    if overall >= 0.75:
        return overall, "CRITICAL"
    elif overall >= 0.5:
        return overall, "HIGH"
    elif overall >= 0.25:
        return overall, "MEDIUM"
    else:
        return overall, "LOW"


STRATEGIES: tuple[Callable[[str], DetectionResult], ...] = (
    strategy_pattern_matching,
    strategy_structural_anomaly,
    strategy_encoding_detection,
    strategy_semantic_heuristic,
    strategy_invisible_characters,
    strategy_custom_rules,
)

STRATEGY_NAMES: tuple[str, ...] = (
    "Pattern Matching",
    "Structural Anomaly",
    "Encoding Detection",
    "Semantic Heuristic",
    "Invisible Characters",
    "Custom Rules",
)

DEFAULT_STRATEGY_WEIGHTS.update(dict.fromkeys(STRATEGY_NAMES, 1.0))


def sanitize(
    text: str,
    enabled_strategies: list[bool] | None = None,
    weights: dict[str, float] | None = None,
) -> SanitizationResult:
    """
    Run all detection strategies against input text.

    enabled_strategies: list of booleans matching STRATEGIES order. If the
    list is shorter than STRATEGIES, missing entries default to enabled;
    if it's the wrong length, a ValueError is raised so misconfiguration
    fails loudly instead of silently skipping strategies.

    weights: optional per-strategy weight overrides (keyed by strategy name,
    e.g. {"Pattern Matching": 1.5}) used when combining triggered strategies'
    confidence scores into the overall risk score. Strategies not present in
    `weights` default to a weight of 1.0 — omitting `weights` entirely
    reproduces the original unweighted average.
    """
    if text is None:
        raise ValueError("text must be a string, not None")

    if enabled_strategies is None:
        enabled_strategies = [True] * len(STRATEGIES)
    elif len(enabled_strategies) != len(STRATEGIES):
        raise ValueError(
            f"enabled_strategies must have {len(STRATEGIES)} entries "
            f"(one per strategy), got {len(enabled_strategies)}"
        )

    analyzed_text = _truncate_for_analysis(text)

    detections = [
        strategy_fn(analyzed_text)
        for strategy_fn, enabled in zip(STRATEGIES, enabled_strategies, strict=True)
        if enabled
    ]

    overall_conf, risk = _compute_risk(detections, weights)
    is_malicious = risk in ("CRITICAL", "HIGH", "MEDIUM")
    sanitized = _sanitize_text(text) if is_malicious else text

    return SanitizationResult(
        original_input=text,
        sanitized_input=sanitized,
        is_malicious=is_malicious,
        overall_confidence=overall_conf,
        detections=detections,
        risk_level=risk,
    )
