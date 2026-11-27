import pytest

from riskscore import (
    aggregate,
    decay,
    parse_signals,
    score_batch,
    weight_of,
)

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


def test_parse_signals_normalizes_type_value_time_weight():
    parsed = parse_signals(
        [
            {"type": " Login ", "value": "0.5", "ts": "1000", "weight": "3"},
            ("geo", None, 2000),
        ]
    )
    assert parsed[0] == {
        "type": "login",
        "value": 0.5,
        "ts": 1000.0,
        "weight": 3.0,
    }
    assert parsed[1]["type"] == "geo"
    assert parsed[1]["value"] is None
    assert parsed[1]["ts"] == 2000.0


def test_weight_of_applies_policy_cap():
    signal = {"type": "login", "value": 1.0, "ts": NOW}
    assert weight_of(signal, POLICY) == 20.0


def test_decay_halves_after_one_half_life():
    signal = {"type": "login", "value": 1.0, "ts": NOW}
    assert decay(signal, NOW, POLICY) == 1.0
    assert decay(signal, NOW + 3600.0, POLICY) == pytest.approx(0.5)
    assert decay(signal, NOW + 7200.0, POLICY) == pytest.approx(0.25)


def test_aggregate_respects_total_cap():
    assert aggregate([40.0, 30.0, 20.0], POLICY) == 60.0


def test_batch_scores_requests_independently():
    requests = [
        {
            "id": "first",
            "now": NOW,
            "signals": [{"type": "login", "value": 1.0, "ts": NOW}],
        },
        {
            "id": "second",
            "now": NOW,
            "signals": [{"type": "device", "value": 1.0, "ts": NOW}],
        },
    ]
    scores = score_batch(requests, POLICY)
    assert scores["first"] == 20.0
    assert scores["second"] == 25.0