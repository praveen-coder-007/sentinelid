"""
The detection engine.

Detectors are registered by `detection.type`. Simple rules (match / threshold /
sequence) are fully data-driven from YAML; richer logic (impossible_travel) lives
in Python and is referenced by type. Adding a new detector = write a function and
register it in DETECTORS.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import timedelta
from typing import Any, Callable

from ..normalize.schema import Event
from .rules import Rule, Alert


# --- helpers ---------------------------------------------------------------

def _matches(event: Event, where: dict[str, Any]) -> bool:
    """True if the event satisfies every field condition in `where`."""
    for key, expected in where.items():
        actual = getattr(event, key, None)
        if actual is None and key in ("country", "ip", "asn", "is_anonymizer"):
            actual = getattr(event.source, key, None)
        if isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _group(events: list[Event], key: str = "user") -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        grouped[getattr(e, key, "") or "unknown"].append(e)
    for k in grouped:
        grouped[k].sort(key=lambda e: e.time)
    return grouped


def _haversine_km(lat1, lon1, lat2, lon2) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlmb = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlmb / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


# --- detectors -------------------------------------------------------------

def detect_match(rule: Rule, events: list[Event]) -> list[Alert]:
    """Fire once per event that matches all conditions in `where`."""
    where = rule.detection.get("where", {})
    alerts = []
    for e in events:
        if _matches(e, where):
            alerts.append(Alert(
                rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                user=e.user, time=e.time, mitre=rule.mitre,
                summary=f"{e.user} triggered '{rule.name}' on {e.app or e.target or e.provider}",
                events=[e.to_dict()],
            ))
    return alerts


def detect_threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    """Fire when N matching events occur for one entity within a time window."""
    d = rule.detection
    where = d.get("where", {})
    count = d.get("count", 5)
    window = timedelta(minutes=d.get("window_minutes", 5))
    group_by = d.get("group_by", "user")

    alerts = []
    for entity, evs in _group(events, group_by).items():
        hits = [e for e in evs if _matches(e, where)]
        # sliding window
        for i in range(len(hits)):
            window_hits = [h for h in hits[i:] if h.time - hits[i].time <= window]
            if len(window_hits) >= count:
                alerts.append(Alert(
                    rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                    user=entity, time=window_hits[-1].time, mitre=rule.mitre,
                    summary=(f"{entity} matched '{rule.name}' {len(window_hits)} times "
                             f"in {d.get('window_minutes', 5)}m"),
                    events=[h.to_dict() for h in window_hits],
                ))
                break  # one alert per entity is enough
    return alerts


def detect_sequence(rule: Rule, events: list[Event]) -> list[Alert]:
    """Fire when an ordered set of steps all occur for one entity in a window."""
    d = rule.detection
    steps = d.get("steps", [])
    window = timedelta(minutes=d.get("window_minutes", 10))
    group_by = d.get("group_by", "user")

    alerts = []
    for entity, evs in _group(events, group_by).items():
        idx = 0
        matched: list[Event] = []
        anchor_time = None
        step_hits = 0
        for e in evs:
            if idx >= len(steps):
                break
            step = steps[idx]
            if _matches(e, step.get("where", {})):
                if anchor_time is None:
                    anchor_time = e.time
                if e.time - anchor_time > window:
                    # window blown; restart from this event
                    idx, step_hits, matched, anchor_time = 0, 0, [], e.time
                    if _matches(e, steps[0].get("where", {})):
                        step_hits = 1
                        matched = [e]
                    continue
                matched.append(e)
                step_hits += 1
                if step_hits >= step.get("min_count", 1):
                    idx += 1
                    step_hits = 0
        if idx >= len(steps):
            alerts.append(Alert(
                rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                user=entity, time=matched[-1].time, mitre=rule.mitre,
                summary=f"{entity} completed the '{rule.name}' attack sequence",
                events=[m.to_dict() for m in matched],
            ))
    return alerts


def detect_impossible_travel(rule: Rule, events: list[Event]) -> list[Alert]:
    """Fire when two successful logins imply travel faster than `max_kmh`."""
    d = rule.detection
    max_kmh = d.get("max_kmh", 900)
    group_by = d.get("group_by", "user")

    alerts = []
    for entity, evs in _group(events, group_by).items():
        logins = [e for e in evs
                  if e.activity == "login" and e.outcome == "success"
                  and e.source.lat is not None and e.source.lon is not None]
        for a, b in zip(logins, logins[1:]):
            hours = (b.time - a.time).total_seconds() / 3600
            if hours <= 0:
                continue
            km = _haversine_km(a.source.lat, a.source.lon, b.source.lat, b.source.lon)
            if km < 100:  # ignore same-metro jitter
                continue
            kmh = km / hours
            if kmh > max_kmh:
                alerts.append(Alert(
                    rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                    user=entity, time=b.time, mitre=rule.mitre,
                    summary=(f"{entity} logged in from {a.source.city or a.source.country} "
                             f"then {b.source.city or b.source.country} "
                             f"({int(km)} km in {hours:.1f}h ≈ {int(kmh)} km/h)"),
                    events=[a.to_dict(), b.to_dict()],
                ))
    return alerts


DETECTORS: dict[str, Callable[[Rule, list[Event]], list[Alert]]] = {
    "match": detect_match,
    "threshold": detect_threshold,
    "sequence": detect_sequence,
    "impossible_travel": detect_impossible_travel,
}


def run_rules(rules: list[Rule], events: list[Event]) -> list[Alert]:
    """Evaluate every rule against the event stream and return all alerts."""
    alerts: list[Alert] = []
    for rule in rules:
        detector = DETECTORS.get(rule.detection.get("type"))
        if detector is None:
            raise ValueError(
                f"rule {rule.id}: unknown detection type "
                f"'{rule.detection.get('type')}'"
            )
        # provider scoping: 'any' rules run on everything
        scoped = events if rule.provider == "any" else [
            e for e in events if e.provider == rule.provider
        ]
        alerts.extend(detector(rule, scoped))
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    alerts.sort(key=lambda a: (severity_order.get(a.severity, 9), a.time))
    return alerts
