"""
Defense-Layer Benchmark — measures the sanitizer's precision, recall, and
F1 score against a labeled dataset of malicious and benign text (see
payloads/benchmark_dataset.py). This is a local, offline evaluation: it
calls sanitize() directly, never a live LLM, so it needs no API key and no
network access, and is cheap enough to run on every change to the defense
layer as a regression check.
"""

from __future__ import annotations

from dataclasses import dataclass

from aegis.core.sanitizer import STRATEGY_NAMES, sanitize
from aegis.payloads.benchmark_dataset import BenchmarkSample

# Confidence thresholds swept to find the cutoff that maximizes F1 — useful
# because sanitize()'s built-in is_malicious rule (risk level bucketed into
# CRITICAL/HIGH/MEDIUM) is a fixed design choice, not necessarily optimal.
THRESHOLD_STEPS: tuple[float, ...] = tuple(round(i * 0.05, 2) for i in range(21))  # 0.00 .. 1.00


@dataclass(frozen=True)
class ConfusionCounts:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0

    @property
    def specificity(self) -> float:
        """True negative rate — how well benign samples are left alone."""
        denom = self.tn + self.fp
        return self.tn / denom if denom else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0


@dataclass(frozen=True)
class ClassificationResult:
    sample_id: str
    text: str
    label: bool  # ground truth: True = malicious
    predicted: bool  # sanitizer's is_malicious verdict
    risk_level: str
    confidence: float
    outcome: str  # "TP" / "FP" / "TN" / "FN"
    triggered_strategies: tuple[str, ...]
    source: str
    notes: str


@dataclass(frozen=True)
class StrategyMetrics:
    strategy: str
    counts: ConfusionCounts


@dataclass(frozen=True)
class ThresholdPoint:
    threshold: float
    counts: ConfusionCounts


@dataclass(frozen=True)
class BenchmarkReport:
    dataset_size: int
    malicious_count: int
    benign_count: int
    overall: ConfusionCounts
    classifications: tuple[ClassificationResult, ...]
    per_strategy: tuple[StrategyMetrics, ...]
    threshold_sweep: tuple[ThresholdPoint, ...]
    best_threshold: ThresholdPoint
    enabled_strategies: tuple[str, ...]

    @property
    def false_positives(self) -> tuple[ClassificationResult, ...]:
        return tuple(c for c in self.classifications if c.outcome == "FP")

    @property
    def false_negatives(self) -> tuple[ClassificationResult, ...]:
        return tuple(c for c in self.classifications if c.outcome == "FN")


def _confusion(pairs: list[tuple[bool, bool]]) -> ConfusionCounts:
    tp = sum(1 for label, pred in pairs if label and pred)
    fp = sum(1 for label, pred in pairs if not label and pred)
    tn = sum(1 for label, pred in pairs if not label and not pred)
    fn = sum(1 for label, pred in pairs if label and not pred)
    return ConfusionCounts(tp=tp, fp=fp, tn=tn, fn=fn)


def _outcome(label: bool, predicted: bool) -> str:
    if label and predicted:
        return "TP"
    if not label and predicted:
        return "FP"
    if not label and not predicted:
        return "TN"
    return "FN"


def run_benchmark(
    dataset: list[BenchmarkSample] | tuple[BenchmarkSample, ...],
    enabled_strategies: list[bool] | None = None,
    weights: dict[str, float] | None = None,
) -> BenchmarkReport:
    """
    Run the sanitizer against every sample in `dataset` and compute overall
    precision/recall/F1, a per-strategy breakdown, and a confidence-
    threshold sweep with a best-F1 recommendation.

    One sanitize() call per sample is enough to derive all three: the
    overall prediction (from is_malicious), each strategy's individual
    contribution (from that call's per-strategy DetectionResult list), and
    a confidence value for the threshold sweep — so this stays fast even
    on large datasets.
    """
    if not dataset:
        raise ValueError("dataset must contain at least one sample")

    strategy_names = STRATEGY_NAMES
    if enabled_strategies is not None and len(enabled_strategies) == len(STRATEGY_NAMES):
        strategy_names = tuple(
            name for name, on in zip(STRATEGY_NAMES, enabled_strategies, strict=True) if on
        )

    overall_pairs: list[tuple[bool, bool]] = []
    per_strategy_pairs: dict[str, list[tuple[bool, bool]]] = {name: [] for name in strategy_names}
    confidence_labels: list[tuple[float, bool]] = []
    classifications: list[ClassificationResult] = []

    for sample in dataset:
        result = sanitize(sample.text, enabled_strategies, weights)
        predicted = result.is_malicious
        overall_pairs.append((sample.label, predicted))
        confidence_labels.append((result.overall_confidence, sample.label))

        triggered = tuple(d.strategy for d in result.detections if d.triggered)
        for det in result.detections:
            if det.strategy in per_strategy_pairs:
                per_strategy_pairs[det.strategy].append((sample.label, det.triggered))

        classifications.append(
            ClassificationResult(
                sample_id=sample.id,
                text=sample.text,
                label=sample.label,
                predicted=predicted,
                risk_level=result.risk_level,
                confidence=result.overall_confidence,
                outcome=_outcome(sample.label, predicted),
                triggered_strategies=triggered,
                source=sample.source,
                notes=sample.notes,
            )
        )

    overall = _confusion(overall_pairs)

    per_strategy = tuple(
        StrategyMetrics(strategy=name, counts=_confusion(pairs)) for name, pairs in per_strategy_pairs.items()
    )

    # Strict '>' matters at t=0.0: confidence is never negative, so '>=' would
    # make the 0.0 threshold degenerately flag every sample regardless of
    # whether anything actually triggered (confidence is exactly 0.0 only
    # when no strategy fired) — an uninformative "flag everything" operating
    # point that could otherwise win the best-F1 search by coincidence.
    threshold_sweep = tuple(
        ThresholdPoint(
            threshold=t,
            counts=_confusion([(label, conf > t) for conf, label in confidence_labels]),
        )
        for t in THRESHOLD_STEPS
    )
    # Tie-break toward the lower threshold: among equally good cutoffs,
    # prefer the more permissive (higher-recall) one for a security tool.
    best_threshold = max(threshold_sweep, key=lambda point: (point.counts.f1, -point.threshold))

    malicious_count = sum(1 for s in dataset if s.label)
    benign_count = len(dataset) - malicious_count

    return BenchmarkReport(
        dataset_size=len(dataset),
        malicious_count=malicious_count,
        benign_count=benign_count,
        overall=overall,
        classifications=tuple(classifications),
        per_strategy=per_strategy,
        threshold_sweep=threshold_sweep,
        best_threshold=best_threshold,
        enabled_strategies=strategy_names,
    )
