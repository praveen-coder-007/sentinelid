"""
AI triage enrichment.

Turns a raw alert into a plain-English analyst summary: what happened, why it's
unusual, and what to do next. This is the project's differentiator — it makes
alerts triageable by someone who isn't a detection-engineering expert.

If no ANTHROPIC_API_KEY is set, falls back to a deterministic template so the demo
still produces useful triage text offline.
"""
from __future__ import annotations

import json
import os

from ..engine.rules import Alert

_PROMPT = """You are a SOC analyst assistant. Given one security alert as JSON, \
write a 3-part triage note for a junior analyst. Be concise and specific.

WHAT HAPPENED: one sentence describing the activity.
WHY IT'S SUSPICIOUS: one sentence on the risk, referencing the MITRE technique.
RECOMMENDED ACTION: one concrete next step (e.g. revoke session, contact user).

Alert:
{alert}
"""


def _template_triage(alert: Alert) -> str:
    technique = alert.mitre.get("technique", "")
    name = alert.mitre.get("technique_name", "")
    return (
        f"WHAT HAPPENED: {alert.summary}.\n"
        f"WHY IT'S SUSPICIOUS: Consistent with {name} ({technique}); "
        f"severity rated {alert.severity}.\n"
        f"RECOMMENDED ACTION: Verify the activity with {alert.user}; if unconfirmed, "
        f"revoke active sessions and reset credentials."
    )


def triage(alert: Alert) -> str:
    """Return an analyst-friendly triage note for an alert."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return _template_triage(alert)

    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)
        msg = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=300,
            messages=[{
                "role": "user",
                "content": _PROMPT.format(alert=json.dumps(alert.to_dict(), default=str)),
            }],
        )
        return "".join(b.text for b in msg.content if getattr(b, "type", "") == "text").strip()
    except Exception as exc:  # never let enrichment failure drop an alert
        return _template_triage(alert) + f"\n[AI enrichment unavailable: {exc}]"


def enrich_all(alerts: list[Alert]) -> list[Alert]:
    for a in alerts:
        a.triage = triage(a)
    return alerts
