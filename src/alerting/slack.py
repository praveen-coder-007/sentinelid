"""
Alert sinks deliver fired alerts somewhere a human will see them.

Console is always available. Slack posts via an incoming webhook if SLACK_WEBHOOK
is set. Adding PagerDuty / email / Jira is the same shape: a function that takes
a list of Alert and ships it.
"""
from __future__ import annotations

import json
import os

from ..engine.rules import Alert

_EMOJI = {
    "critical": "🟥", "high": "🟧", "medium": "🟨",
    "low": "🟦", "informational": "⬜",
}


def to_console(alerts: list[Alert]) -> None:
    for a in alerts:
        print(f"\n{_EMOJI.get(a.severity, '•')} [{a.severity.upper()}] "
              f"{a.rule_id} — {a.rule_name}")
        print(f"   user: {a.user}   time: {a.time.isoformat()}")
        print(f"   {a.summary}")
        if a.triage:
            for line in a.triage.splitlines():
                print(f"   | {line}")


def to_slack(alerts: list[Alert], webhook: str | None = None) -> int:
    """Post alerts to a Slack incoming webhook. Returns count sent."""
    webhook = webhook or os.environ.get("SLACK_WEBHOOK")
    if not webhook:
        return 0
    import requests

    sent = 0
    for a in alerts:
        blocks = [
            {"type": "header",
             "text": {"type": "plain_text",
                      "text": f"{_EMOJI.get(a.severity, '•')} {a.rule_name}"}},
            {"type": "section",
             "fields": [
                 {"type": "mrkdwn", "text": f"*Severity:*\n{a.severity}"},
                 {"type": "mrkdwn", "text": f"*User:*\n{a.user}"},
                 {"type": "mrkdwn", "text": f"*Rule:*\n{a.rule_id}"},
                 {"type": "mrkdwn", "text": f"*MITRE:*\n{a.mitre.get('technique', 'n/a')}"},
             ]},
            {"type": "section", "text": {"type": "mrkdwn", "text": a.triage or a.summary}},
        ]
        resp = requests.post(webhook, data=json.dumps({"blocks": blocks}),
                             headers={"Content-Type": "application/json"}, timeout=15)
        if resp.ok:
            sent += 1
    return sent
