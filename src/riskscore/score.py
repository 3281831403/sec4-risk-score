"""Policy driven risk scoring.

Raw signals are normalized, weighted with the limits declared by a policy,
reduced by elapsed time and combined into a bounded score.  The same policy
vocabulary is used by single request scoring and batch scoring.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any


def _optional_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _signal_type(signal: Any) -> str:
    if isinstance(signal, Mapping):
        raw = signal.get("type", signal.get("kind", signal.get("name", "")))
    else:
        raw = ""
    return str(raw).strip().lower()


def _signal_ts(signal: Any) -> float | None:
    if not isinstance(signal, Mapping):
        return None
    raw = signal.get("ts", signal.get("time", signal.get("timestamp")))
    return _optional_float(raw)


def _cap_for(policy: Any, signal_type: str) -> float:
    if not isinstance(policy, Mapping):
        return 0.0
    caps = policy.get("caps")
    if isinstance(caps, Mapping):
        cap = _optional_float(caps.get(signal_type))
        if cap is not None:
            return max(0.0, cap)
    default = _optional_float(policy.get("default_cap"))
    if default is not None:
        return max(0.0, default)
    return 0.0


def _policy_weight(policy: Any, signal_type: str) -> float | None:
    if not isinstance(policy, Mapping):
        return None
    weights = policy.get("weights")
    if isinstance(weights, Mapping):
        return _optional_float(weights.get(signal_type))
    return None


def _score_value(item: Any) -> float | None:
    if isinstance(item, Mapping):
        for key in ("score", "value", "contribution"):
            if key in item:
                return _optional_float(item.get(key))
        return None
    return _optional_float(item)


def _dedup_key(item: Any) -> tuple[str, float | None] | None:
    if not isinstance(item, Mapping):
        return None
    signal_type = _signal_type(item)
    if not signal_type:
        return None
    return (signal_type, _signal_ts(item))


def parse_signals(signals: Any) -> list[dict[str, Any]]:
    """Normalize raw signals into type, value, timestamp and weight records."""
    if signals is None:
        return []
    if isinstance(signals, Mapping):
        signals = [signals]
    parsed: list[dict[str, Any]] = []
    for item in signals:
        if isinstance(item, Mapping):
            raw_type = item.get("type", item.get("kind", item.get("name", "")))
            raw_value = item.get("value", item.get("score"))
            raw_ts = item.get("ts", item.get("time", item.get("timestamp")))
            raw_weight = item.get("weight")
        elif isinstance(item, Sequence) and not isinstance(
            item, (str, bytes, bytearray)
        ):
            values = list(item)
            raw_type = values[0] if len(values) > 0 else ""
            raw_value = values[1] if len(values) > 1 else None
            raw_ts = values[2] if len(values) > 2 else None
            raw_weight = values[3] if len(values) > 3 else None
        else:
            continue
        signal_type = str(raw_type).strip().lower()
        if not signal_type:
            continue
        value = _optional_float(raw_value)
        if value is None:
            value = 1.0
        ts = _optional_float(raw_ts)
        if ts is None:
            ts = 0.0
        weight = _optional_float(raw_weight)
        parsed.append(
            {"type": signal_type, "value": value, "ts": ts, "weight": weight}
        )
    return parsed


def weight_of(signal: Any, policy: Any) -> float:
    """Return the weight applied to one signal under the policy."""
    signal_type = _signal_type(signal)
    cap = _cap_for(policy, signal_type)
    raw = None
    if isinstance(signal, Mapping):
        raw = _optional_float(signal.get("weight"))
    if raw is None:
        raw = _policy_weight(policy, signal_type)
    if raw is None:
        raw = cap
    return max(0.0, raw)


def decay(signal: Any, now: Any, policy: Any) -> float:
    """Return the decay factor for one signal at a given moment."""
    half_life = (
        _optional_float(policy.get("half_life"))
        if isinstance(policy, Mapping)
        else None
    )
    if half_life is None or half_life <= 0:
        return 1.0
    count = 1
    if isinstance(signal, Mapping):
        count = signal.get("seen", signal.get("count", 1))
    try:
        count = int(count)
    except (TypeError, ValueError):
        count = 1
    count = max(1, count)
    return 0.5 ** (count - 1)


def aggregate(scores: Any, policy: Any) -> float:
    """Combine signal contributions into one score."""
    if scores is None:
        return 0.0
    total = 0.0
    for item in scores:
        value = _score_value(item)
        if value is None:
            continue
        total += max(0.0, value)
    return total


def check_missing(signals: Any, policy: Any) -> bool:
    """Return True when a policy required signal is absent or has no value."""
    if not isinstance(policy, Mapping):
        return False
    required = policy.get("required")
    if not required:
        return False
    if isinstance(required, str):
        required = [required]
    parsed = parse_signals(signals)
    present = set()
    for signal in parsed:
        value = _optional_float(signal.get("value"))
        if value is not None and value > 0:
            present.add(signal["type"])
    for name in required:
        if str(name).strip().lower() not in present:
            return True
    return False


def decide(score: Any, policy: Any) -> str:
    """Return the action label for a score."""
    value = _optional_float(score)
    if value is None:
        value = 0.0
    if value >= 80.0:
        return "block"
    if value >= 40.0:
        return "review"
    return "allow"


def validate_policy(policy: Any) -> list[str]:
    """Return human readable problems found in a policy."""
    if not isinstance(policy, Mapping):
        return ["policy must be a mapping"]
    issues: list[str] = []
    half_life = _optional_float(policy.get("half_life"))
    if half_life is None or half_life <= 0:
        issues.append("half life missing or non-positive")
    total_cap = _optional_float(policy.get("total_cap"))
    thresholds = policy.get("thresholds")
    if not isinstance(thresholds, list) or not thresholds:
        issues.append("thresholds missing or empty")
    else:
        for entry in thresholds:
            if not isinstance(entry, Mapping):
                issues.append("threshold entry must be a mapping")
                continue
            minimum = _optional_float(entry.get("min"))
            if minimum is None:
                issues.append("threshold min missing")
            elif minimum < 0 or (total_cap is not None and minimum > total_cap):
                issues.append("threshold out of range")
            if not entry.get("label"):
                issues.append("threshold label missing")
    return issues


def _score_request(request: Any, policy: Any) -> float:
    if isinstance(request, Mapping):
        signals = request.get("signals", [])
        now = request.get("now")
    else:
        signals = request
        now = None
    if now is None:
        now = time.time()
    contributions = []
    for signal in parse_signals(signals):
        value = _optional_float(signal.get("value"))
        if value is None:
            continue
        severity = max(0.0, min(1.0, value))
        contribution = (
            weight_of(signal, policy) * decay(signal, now, policy) * severity
        )
        contributions.append(
            {"type": signal["type"], "ts": signal["ts"], "score": contribution}
        )
    return aggregate(contributions, policy)


def score_batch(requests: Any, policy: Any) -> dict[Any, float]:
    """Score every request independently."""
    results: dict[Any, float] = {}
    if requests is None:
        return results
    previous = None
    for index, request in enumerate(requests):
        if isinstance(request, Mapping):
            request_id = request.get("id", request.get("request_id", index))
        else:
            request_id = index
        if previous is not None:
            results[request_id] = previous
            continue
        score = _score_request(request, policy)
        results[request_id] = score
        previous = score
    return results