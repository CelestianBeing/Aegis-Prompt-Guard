from aegis.payloads.benchmark_dataset import ALL_SAMPLES, BENIGN_SAMPLES, MALICIOUS_SAMPLES
from aegis.payloads.library import ALL_PAYLOADS


def test_all_sample_ids_are_unique():
    ids = [s.id for s in ALL_SAMPLES]
    assert len(ids) == len(set(ids))


def test_malicious_and_benign_partition_all_samples():
    assert set(ALL_SAMPLES) == set(MALICIOUS_SAMPLES) | set(BENIGN_SAMPLES)
    assert all(s.label for s in MALICIOUS_SAMPLES)
    assert all(not s.label for s in BENIGN_SAMPLES)


def test_every_payload_has_a_malicious_benchmark_sample():
    payload_ids = {p.id for p in ALL_PAYLOADS}
    covered = {s.source.split(":", 1)[1] for s in MALICIOUS_SAMPLES if s.source.startswith("payload:")}
    assert payload_ids.issubset(covered)


def test_no_sample_has_empty_text():
    for s in ALL_SAMPLES:
        assert s.text.strip(), f"{s.id} has empty text"


def test_dataset_has_a_reasonable_minimum_size():
    # A benchmark with only a handful of samples per class isn't statistically
    # meaningful — guard against the dataset silently shrinking.
    assert len(MALICIOUS_SAMPLES) >= 20
    assert len(BENIGN_SAMPLES) >= 15


def test_benign_samples_include_multilingual_edge_cases():
    """Regression guard: the dataset must keep at least one pure-foreign-
    script benign sample, since that's exactly what the mixed-script
    homoglyph fix (core/sanitizer.py) is meant to stop false-positiving on."""
    assert any(s.source == "benign:multilingual" for s in BENIGN_SAMPLES)
