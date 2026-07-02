"""Tests: normalization correctness + each detector fires on the sample data."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.collectors.okta_collector import load_file
from src.normalize.normalizer import normalize
from src.engine.rules import load_rules
from src.engine.engine import run_rules

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "data", "sample_okta_logs.json")
RULES = os.path.join(os.path.dirname(__file__), "..", "detections")


def _events():
    return [normalize("okta", r) for r in load_file(SAMPLE)]


def test_normalizer_maps_core_fields():
    e = normalize("okta", {
        "published": "2026-06-20T09:00:00Z",
        "eventType": "user.session.start",
        "outcome": {"result": "SUCCESS"},
        "actor": {"alternateId": "x@acme.io", "displayName": "X"},
        "client": {"ipAddress": "198.51.100.1",
                   "geographicalContext": {"country": "US", "city": "Austin",
                                           "geolocation": {"lat": 30.2, "lon": -97.7}}},
        "securityContext": {"asNumber": 1234, "isProxy": False},
    })
    assert e.activity == "login"
    assert e.outcome == "success"
    assert e.user == "x@acme.io"
    assert e.source.country == "US"
    assert e.source.lat == 30.2


def test_each_rule_fires():
    alerts = run_rules(load_rules(RULES), _events())
    fired = {a.rule_id for a in alerts}
    for rid in ["IDP-001", "IDP-002", "IDP-003", "IDP-004",
                "IDP-005", "IDP-006", "IDP-007", "IDP-008"]:
        assert rid in fired, f"{rid} did not fire"


def test_alerts_sorted_by_severity():
    alerts = run_rules(load_rules(RULES), _events())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    sev = [order[a.severity] for a in alerts]
    assert sev == sorted(sev)


def test_impossible_travel_velocity():
    alerts = run_rules(load_rules(RULES), _events())
    it = [a for a in alerts if a.rule_id == "IDP-001"]
    assert it and "km/h" in it[0].summary


if __name__ == "__main__":
    test_normalizer_maps_core_fields()
    test_each_rule_fires()
    test_alerts_sorted_by_severity()
    test_impossible_travel_velocity()
    print("all tests passed")
