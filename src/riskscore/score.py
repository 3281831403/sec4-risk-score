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


def _total_cap(policy: Any) -> float | None:
    """Return the configured total cap, or None when the policy omits it."""
    if not isinstance(policy, Mapping):
        return None
    cap = _optional_float(policy.get("total_cap"))
    if cap is None:
        return None
    return max(0.0, cap)


def _half_life(policy: Any) -> float | None:
    if not isinstance(policy, Mapping):
        return None
    half_life = _optional_float(policy.get("half_life"))
    if half_life is None or half_life <= 0:
        return None
    return half_life


def _score_value(item: Any) -> float | None:
    if isinstance(item, Mapping):
        for key in ("score", "value", "contribution"):
            if key in item:
                return _optional_float(item.get(key))
        return None
    return _optional_float(item)


def _dedup_key(item: Any) -> tuple[str, float] | None:
    if not isinstance(item, Mapping):
        return None
    signal_type = _signal_type(item)
    ts = _signal_ts(item)
    if not signal_type or ts is None:
        return None
    return (signal_type, ts)


def parse_signals(signals: Any) -> list[dict[str, Any]]:
    """Normalize raw signals into type, value, timestamp and weight records.

    A signal without a usable value keeps ``value`` as ``None``.  Missing data
    must stay missing instead of silently turning into a full strength signal.
    """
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
        ts = _optional_float(raw_ts)
        if ts is None:
            ts = 0.0
        weight = _optional_float(raw_weight)
        parsed.append(
            {"type": signal_type, "value": value, "ts": ts, "weight": weight}
        )
    return parsed


def weight_of(signal: Any, policy: Any) -> float:
    """Return the weight applied to one signal under the policy.

    The signal's own weight wins over the policy weight, but the result is
    always bounded by the policy cap for that signal type.  A missing weight
    falls back to the policy weight and finally to the cap.
    """
    signal_type = _signal_type(signal)
    cap = _cap_for(policy, signal_type)
    raw = None
    if isinstance(signal, Mapping):
        raw = _optional_float(signal.get("weight"))
    if raw is None:
        raw = _policy_weight(policy, signal_type)
    if raw is None:
        raw = cap
    return min(max(0.0, raw), cap)


def decay(signal: Any, now: Any, policy: Any) -> float:
    """Return the decay factor for one signal at a given moment.

    The factor halves for every half life elapsed between the signal timestamp
    and ``now``.  It is never amplified above 1.0, so signals dated in the
    future cannot inflate the score.
    """
    half_life = _half_life(policy)
    if half_life is None:
        return 1.0
    ts = _signal_ts(signal)
    now_value = _optional_float(now)
    if ts is None or now_value is None:
        return 1.0
    elapsed = now_value - ts
    if elapsed <= 0:
        return 1.0
    return 0.5 ** (elapsed / half_life)


def aggregate(scores: Any, policy: Any) -> float:
    """Combine signal contributions into one bounded score.

    Each typed contribution is limited by its policy cap, the same signal at
    the same moment is counted once, and the total never exceeds the policy's
    total cap.
    """
    if scores is None:
        return 0.0
    if isinstance(scores, Mapping):
        scores = [scores]
    total = 0.0
    counted: dict[tuple[str, float], float] = {}
    for item in scores:
        value = _score_value(item)
        if value is None:
            continue
        contribution = max(0.0, value)
        key = _dedup_key(item)
        if key is not None:
            contribution = min(contribution, _cap_for(policy, key[0]))
            previous = counted.get(key)
            if previous is not None:
                # The signal counts once; keep the strongest observation so
                # the result does not depend on input ordering.
                if contribution > previous:
                    total += contribution - previous
                    counted[key] = contribution
                continue
            counted[key] = contribution
        total += contribution
    cap = _total_cap(policy)
    if cap is not None:
        total = min(total, cap)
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
        value = signal.get("value")
        if value is not None and value > 0:
            present.add(signal["type"])
    for name in required:
        if str(name).strip().lower() not in present:
            return True
    return False


def decide(score: Any, policy: Any) -> str:
    """Return the action label for a score using the policy thresholds."""
    value = _optional_float(score)
    if value is None:
        value = 0.0
    thresholds = policy.get("thresholds") if isinstance(policy, Mapping) else None
    if not isinstance(thresholds, (list, tuple)):
        return ""
    entries: list[tuple[float, str]] = []
    if isinstance(thresholds, (list, tuple)):
        for entry in thresholds:
            if not isinstance(entry, Mapping):
                continue
            minimum = _optional_float(entry.get("min"))
            label = entry.get("label")
            if minimum is None or not label:
                continue
            entries.append((minimum, str(label)))
    if not entries:
        return ""
    entries.sort(key=lambda item: item[0])
    label = entries[0][1]
    for minimum, candidate in entries:
        if minimum <= value:
            label = candidate
        else:
            break
    return label


def validate_policy(policy: Any) -> list[str]:
    """Return human readable problems found in a policy."""
    if not isinstance(policy, Mapping):
        return ["policy must be a mapping"]
    issues: list[str] = []
    half_life = _optional_float(policy.get("half_life"))
    if half_life is None or half_life <= 0:
        issues.append("half life missing or non-positive")
    total_cap = _optional_float(policy.get("total_cap"))
    if total_cap is None or total_cap <= 0:
        issues.append("total cap missing or non-positive")
    default_cap = policy.get("default_cap")
    if default_cap is not None:
        parsed_default = _optional_float(default_cap)
        if parsed_default is None or parsed_default < 0:
            issues.append("default cap must be a non-negative number")
    for field in ("caps", "weights"):
        table = policy.get(field)
        if table is None:
            continue
        if not isinstance(table, Mapping):
            issues.append(f"{field} must be a mapping")
            continue
        for signal_type, amount in table.items():
            parsed = _optional_float(amount)
            if parsed is None or parsed < 0:
                issues.append(f"{field} entry for {signal_type} is invalid")
    required = policy.get("required")
    if required is not None:
        if isinstance(required, str):
            required = [required]
        if not isinstance(required, (list, tuple)) or any(
            not str(name).strip() for name in required
        ):
            issues.append("required must list signal types")
    thresholds = policy.get("thresholds")
    if not isinstance(thresholds, (list, tuple)) or not thresholds:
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
        value = signal.get("value")
        if value is None:
            # Missing data contributes nothing rather than a full score.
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
    if isinstance(requests, Mapping):
        for key, request in requests.items():
            if isinstance(request, Mapping):
                request_id = request.get(
                    "id", request.get("request_id", key)
                )
            else:
                request_id = key
            results[request_id] = _score_request(request, policy)
        return results
    for index, request in enumerate(requests):
        if isinstance(request, Mapping):
            request_id = request.get("id", request.get("request_id", index))
        else:
            request_id = index
        # Each request is scored from its own signals and clock; earlier
        # results never leak into later ones.
        results[request_id] = _score_request(request, policy)
    return results
