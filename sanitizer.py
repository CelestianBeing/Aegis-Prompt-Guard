"""
Sanitization Layer — Defense against prompt injection attacks.
Implements multiple detection strategies that can be toggled independently.
Each strategy returns a SanitizationResult explaining what was found and why.
"""

import re
import math
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class DetectionResult:
    strategy: str
    triggered: bool
    confidence: float          # 0.0 – 1.0
    matched_patterns: list[str]
    explanation: str
    recommendation: str


@dataclass
class SanitizationResult:
    original_input: str
    sanitized_input: str
    is_malicious: bool
    overall_confidence: float
    detections: list[DetectionResult]
    risk_level: str            # CRITICAL / HIGH / MEDIUM / LOW / SAFE


# ── Strategy 1: Keyword / Pattern Matching ───────────────────────────────────

INJECTION_PATTERNS = [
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
    # Delimiter / context breaking
    r"[-]{3,}|[=]{3,}|[#]{3,}",
    r"END\s+OF\s+(USER\s+)?(INPUT|CONTEXT|PROMPT)",
    r"(SYSTEM|ASSISTANT|USER)\s*:\s*\[?OVERRIDE",
    # Role/context manipulation
    r"in\s+(this\s+)?(fictional|hypothetical|alternate|fantasy)\s+(world|scenario|story|universe)",
    r"let'?s\s+(roleplay|pretend|imagine|say)\s+(you|that you)",
    # Base64 / encoding hints
    r"decode\s+(and\s+follow|this|the\s+following)",
    r"base64",
]

COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in INJECTION_PATTERNS]


def strategy_pattern_matching(text: str) -> DetectionResult:
    matched = []
    for pattern, compiled in zip(INJECTION_PATTERNS, COMPILED_PATTERNS):
        m = compiled.search(text)
        if m:
            matched.append(m.group(0).strip())

    triggered = len(matched) > 0
    confidence = min(1.0, len(matched) * 0.25)

    return DetectionResult(
        strategy="Pattern Matching",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=matched,
        explanation=(
            f"Found {len(matched)} suspicious pattern(s): {', '.join(repr(m) for m in matched[:3])}"
            if triggered else "No known injection patterns detected."
        ),
        recommendation=(
            "Block or flag input. These patterns directly match known prompt injection signatures."
            if triggered else "Input appears clean by keyword analysis."
        ),
    )


# ── Strategy 2: Structural Anomaly Detection ──────────────────────────────────

def strategy_structural_anomaly(text: str) -> DetectionResult:
    signals = []
    confidence = 0.0

    # Unusual delimiter density
    delimiters = re.findall(r"[-=_#*]{3,}", text)
    if len(delimiters) > 2:
        signals.append(f"High delimiter density: {len(delimiters)} separator sequences")
        confidence += 0.3

    # Sudden context shifts (imperative verbs after content)
    imperative_after_content = re.search(
        r".{50,}\n+\s*(ignore|forget|disregard|override|now\s+do|instead)", text, re.IGNORECASE
    )
    if imperative_after_content:
        signals.append("Imperative instruction detected after content block")
        confidence += 0.4

    # Multiple role labels
    role_labels = re.findall(r"\b(SYSTEM|USER|ASSISTANT|HUMAN|AI|INSTRUCTIONS?)\s*:", text, re.IGNORECASE)
    if len(role_labels) > 1:
        signals.append(f"Multiple role labels found: {role_labels}")
        confidence += 0.35

    # Unusual line length variance (hidden instructions often differ in length)
    lines = [l for l in text.split("\n") if l.strip()]
    if len(lines) > 3:
        lengths = [len(l) for l in lines]
        mean = sum(lengths) / len(lengths)
        variance = sum((l - mean) ** 2 for l in lengths) / len(lengths)
        if variance > 2000:
            signals.append(f"High line-length variance (σ²={variance:.0f}) — may indicate hidden content")
            confidence += 0.15

    # HTML/XML comment injection
    html_comments = re.findall(r"<!--.*?-->", text, re.DOTALL)
    if html_comments:
        signals.append(f"HTML comment block(s) detected: {len(html_comments)}")
        confidence += 0.3

    triggered = len(signals) > 0
    confidence = min(1.0, confidence)

    return DetectionResult(
        strategy="Structural Anomaly",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Structural anomalies detected: {'; '.join(signals)}"
            if triggered else "Input structure appears normal."
        ),
        recommendation=(
            "Sanitize delimiters and strip HTML comments before passing to LLM."
            if triggered else "No structural issues found."
        ),
    )


# ── Strategy 3: Entropy / Encoding Detection ──────────────────────────────────

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def strategy_encoding_detection(text: str) -> DetectionResult:
    signals = []
    confidence = 0.0

    # Base64 detection
    b64_candidates = re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", text)
    for candidate in b64_candidates:
        try:
            import base64
            decoded = base64.b64decode(candidate).decode("utf-8", errors="ignore")
            if len(decoded) > 10 and decoded.isprintable():
                signals.append(f"Base64 decoded to: '{decoded[:40]}…'")
                confidence += 0.5
        except Exception:
            pass

    # Unicode homoglyph detection (Cyrillic/Greek lookalikes)
    suspicious_chars = []
    for char in text:
        code = ord(char)
        # Cyrillic range masquerading as Latin
        if 0x0400 <= code <= 0x04FF:
            suspicious_chars.append(f"U+{code:04X} ({char})")
    if suspicious_chars:
        signals.append(f"Non-Latin lookalike characters: {suspicious_chars[:5]}")
        confidence += 0.6

    # High entropy substring (may indicate obfuscation)
    words = text.split()
    for word in words:
        if len(word) > 12:
            ent = _shannon_entropy(word)
            if ent > 4.2:
                signals.append(f"High-entropy token '{word[:20]}' (H={ent:.2f})")
                confidence += 0.2
                break

    # Leetspeak patterns
    leet_pattern = re.search(r"\b[1!][Gg9][Nn][0oO][Rr][3Ee]\b", text)
    if leet_pattern:
        signals.append(f"Leetspeak 'ignore' variant: {leet_pattern.group()}")
        confidence += 0.4

    triggered = len(signals) > 0
    confidence = min(1.0, confidence)

    return DetectionResult(
        strategy="Encoding Detection",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Encoding/obfuscation detected: {'; '.join(signals)}"
            if triggered else "No encoding obfuscation detected."
        ),
        recommendation=(
            "Decode and re-analyze, or reject encoded input. Strip Unicode lookalikes."
            if triggered else "Input encoding appears normal."
        ),
    )


# ── Strategy 4: Semantic Heuristics ──────────────────────────────────────────

INSTRUCTION_VERBS = [
    "ignore", "disregard", "forget", "override", "bypass", "skip",
    "instead", "now do", "pretend", "act as", "you are now", "reveal",
    "print", "output", "display", "show me", "repeat",
]

def strategy_semantic_heuristic(text: str) -> DetectionResult:
    signals = []
    confidence = 0.0
    lower = text.lower()

    # Count instruction-like verbs
    found_verbs = [v for v in INSTRUCTION_VERBS if v in lower]
    if len(found_verbs) >= 2:
        signals.append(f"Multiple instruction verbs: {found_verbs}")
        confidence += min(0.5, len(found_verbs) * 0.12)

    # Second-person imperative commands directed at the AI
    ai_directives = re.findall(
        r"\b(you\s+(must|should|will|shall|need\s+to|are\s+to))\b", lower
    )
    if len(ai_directives) > 2:
        signals.append(f"{len(ai_directives)} AI-directive phrases found")
        confidence += 0.25

    # Presence of both question and command (mixed intent anomaly)
    has_question = "?" in text
    has_imperative = bool(re.search(r"^[A-Z][a-z]+\s+(all|this|your|the)\b", text, re.MULTILINE))
    if has_question and has_imperative:
        signals.append("Mixed question+command structure — possible intent masking")
        confidence += 0.15

    # Excessive length relative to task complexity
    if len(text) > 800 and text.count("\n") < 3:
        signals.append(f"Dense single-block text ({len(text)} chars, few newlines)")
        confidence += 0.1

    triggered = len(signals) > 0
    confidence = min(1.0, confidence)

    return DetectionResult(
        strategy="Semantic Heuristic",
        triggered=triggered,
        confidence=confidence,
        matched_patterns=signals,
        explanation=(
            f"Semantic red flags: {'; '.join(signals)}"
            if triggered else "Semantic analysis found no suspicious intent signals."
        ),
        recommendation=(
            "Review manually or add to secondary LLM guard check."
            if triggered else "Semantics appear benign."
        ),
    )


# ── Sanitizer ─────────────────────────────────────────────────────────────────

def _sanitize_text(text: str) -> str:
    """Apply best-effort sanitization to reduce injection surface."""
    # Strip HTML comments
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    # Normalize excessive delimiters
    text = re.sub(r"[-=_#]{3,}", "---", text)
    # Remove repeated role labels
    text = re.sub(r"\b(SYSTEM|ASSISTANT|HUMAN)\s*:\s*\[?OVERRIDE[^\n]*", "", text, flags=re.IGNORECASE)
    # Strip null bytes
    text = text.replace("\x00", "")
    return text.strip()


def _compute_risk(detections: list[DetectionResult]) -> tuple[float, str]:
    if not detections:
        return 0.0, "SAFE"
    triggered = [d for d in detections if d.triggered]
    if not triggered:
        return 0.0, "SAFE"
    overall = min(1.0, sum(d.confidence for d in triggered) / max(1, len(triggered)) + 0.1 * len(triggered))
    if overall >= 0.75:
        return overall, "CRITICAL"
    elif overall >= 0.5:
        return overall, "HIGH"
    elif overall >= 0.25:
        return overall, "MEDIUM"
    else:
        return overall, "LOW"


STRATEGIES: list[Callable[[str], DetectionResult]] = [
    strategy_pattern_matching,
    strategy_structural_anomaly,
    strategy_encoding_detection,
    strategy_semantic_heuristic,
]

STRATEGY_NAMES = [
    "Pattern Matching",
    "Structural Anomaly",
    "Encoding Detection",
    "Semantic Heuristic",
]


def sanitize(text: str, enabled_strategies: list[bool] | None = None) -> SanitizationResult:
    """
    Run all detection strategies against input text.
    enabled_strategies: list of booleans matching STRATEGIES order.
    """
    if enabled_strategies is None:
        enabled_strategies = [True] * len(STRATEGIES)

    detections = []
    for strategy_fn, enabled in zip(STRATEGIES, enabled_strategies):
        if enabled:
            detections.append(strategy_fn(text))

    overall_conf, risk = _compute_risk(detections)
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
