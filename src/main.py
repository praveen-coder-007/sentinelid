"""
SentinelID pipeline runner.

    python -m src.main --logs data/sample_okta_logs.json --provider okta

Pipeline: collect -> normalize -> detect -> enrich -> alert.
"""
from __future__ import annotations

import argparse
import json

from .collectors.okta_collector import load_file, OktaCollector
from .normalize.normalizer import normalize
from .engine.rules import load_rules
from .engine.engine import run_rules
from .enrich.ai_triage import enrich_all
from .alerting.slack import to_console, to_slack


def run(provider: str, logs_path: str | None, rules_dir: str,
        live: bool, slack: bool, as_json: bool) -> None:
    # 1. collect
    if live:
        raw = list(OktaCollector().fetch())
    else:
        raw = load_file(logs_path)

    # 2. normalize
    events = [normalize(provider, r) for r in raw]

    # 3. detect
    rules = load_rules(rules_dir)
    alerts = run_rules(rules, events)

    # 4. enrich
    enrich_all(alerts)

    # 5. alert
    if as_json:
        print(json.dumps([a.to_dict() for a in alerts], indent=2, default=str))
    else:
        print(f"\nLoaded {len(events)} events, {len(rules)} rules -> "
              f"{len(alerts)} alerts")
        to_console(alerts)
    if slack:
        sent = to_slack(alerts)
        print(f"\nposted {sent} alerts to Slack")


def main() -> None:
    p = argparse.ArgumentParser(description="SentinelID identity threat detection")
    p.add_argument("--logs", default="data/sample_okta_logs.json",
                   help="path to a JSON log dump (ignored with --live)")
    p.add_argument("--provider", default="okta", choices=["okta"])
    p.add_argument("--rules", default="detections", help="rules directory")
    p.add_argument("--live", action="store_true", help="pull live from the provider API")
    p.add_argument("--slack", action="store_true", help="also post alerts to Slack")
    p.add_argument("--json", action="store_true", help="emit alerts as JSON")
    args = p.parse_args()
    run(args.provider, args.logs, args.rules, args.live, args.slack, args.json)


if __name__ == "__main__":
    main()
