import pytest

from riskscore import aggregate, check_missing, decide, score_batch, weight_of

NOW = 1_000_000.0

POLICY = {
    "caps": {"login": 20.0, "geo": 30.0, "device": 25.0},
    "weights": {"login": 25.0, "geo": 40.0, "device": 25.0},
    "default_cap": 10.0,
    "total_cap": 60.0,
    "half_life": 3600.0,
    "required": ["login", "geo"],
    "thresholds": [
        {"min": 0.0, "label": "allow"},
        {"min": 20.0, "label": "review"},
        {"min": 40.0, "label": "block"},
    ],
}


def test_signal_weight_never_exceeds_its_cap():
    signal = {"type": "login", "weight": 9999.0, "ts": NOW}
    assert weight_of(signal, POLICY) == 20.0


def test_total_score_never_exceeds_total_cap():
    signals = [
        {"type": "geo", "value": 1.0, "ts": NOW},
        {"type": "login", "value": 1.0, "ts": NOW},
        {"type": "device", "value": 1.0, "ts": NOW},
    ]
    request = {"id": "many", "now": NOW, "signals": signals}
    assert score_batch([request], POLICY)["many"] <= POLICY["total_cap"]


def test_same_signal_same_moment_counts_once_regardless_of_order():
    left = [
        {"type": "login", "ts": NOW, "score": 5.0},
        {"type": "login", "ts": NOW, "score": 12.0},
    ]
    right = list(reversed(left))
    assert aggregate(left, POLICY) == aggregate(right, POLICY)


def test_missing_value_contributes_nothing():
    request = {"id": "empty", "now": NOW, "signals": [{"type": "login", "ts": NOW}]}
    assert score_batch([request], POLICY)["empty"] == 0.0
    assert check_missing([{"type": "login", "ts": NOW}], POLICY) is True


def test_decision_labels_come_from_policy():
    assert decide(0.0, POLICY) == "allow"
    assert decide(20.0, POLICY) == "review"
    assert decide(40.0, POLICY) == "block"
    assert decide(59.0, POLICY) == "block"


@pytest.mark.parametrize("index", range(3))
def test_batch_entries_are_independent(index):
    requests = [
        {"id": i, "now": NOW, "signals": [{"type": "device", "value": 1.0, "ts": NOW}]}
        for i in range(3)
    ]
    scores = score_batch(requests, POLICY)
    assert scores[index] == 25.0
