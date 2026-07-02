"""
Normalizers convert raw provider logs into the canonical Event schema.

Only the Okta normalizer is implemented end-to-end here as the reference. Adding
Entra ID / Google Workspace / GitHub is the same pattern: map provider event
types onto canonical ACTIVITIES and pull actor / source fields into place.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from .schema import Event, Actor, Source


# Okta eventType -> canonical activity
_OKTA_ACTIVITY_MAP = {
    "user.session.start": "login",
    "user.authentication.auth_via_mfa": "mfa_challenge",
    "user.mfa.factor.update": "mfa_challenge",
    "app.oauth2.as.consent.grant": "oauth_grant",
    "application.user_membership.add": "oauth_grant",
    "user.account.privilege.grant": "role_assignment",
    "group.user_membership.add": "role_assignment",
    "policy.lifecycle.update": "policy_change",
    "user.account.unlock": "account_change",
    "user.lifecycle.activate": "account_change",
    "user.lifecycle.reactivate": "account_change",
}

_OKTA_OUTCOME_MAP = {
    "SUCCESS": "success",
    "ALLOW": "success",
    "FAILURE": "failure",
    "DENY": "denied",
    "CHALLENGE": "denied",  # MFA push denied by user
}


def _parse_time(value: str) -> datetime:
    # Okta publishes RFC3339 with trailing Z
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def normalize_okta(raw: dict[str, Any]) -> Event:
    """Map one Okta System Log record to a canonical Event."""
    event_type = raw.get("eventType", "")
    activity = _OKTA_ACTIVITY_MAP.get(event_type, "other")

    outcome_result = (raw.get("outcome") or {}).get("result", "")
    outcome = _OKTA_OUTCOME_MAP.get(outcome_result, "unknown")

    actor_raw = raw.get("actor") or {}
    actor = Actor(
        user=actor_raw.get("displayName", ""),
        email=actor_raw.get("alternateId", ""),
        is_service_account=actor_raw.get("type", "") == "PublicClientApp",
    )

    client = raw.get("client") or {}
    geo = client.get("geographicalContext") or {}
    geoloc = geo.get("geolocation") or {}
    sec = raw.get("securityContext") or {}
    source = Source(
        ip=client.get("ipAddress", ""),
        country=geo.get("country", ""),
        city=geo.get("city", ""),
        lat=geoloc.get("lat"),
        lon=geoloc.get("lon"),
        asn=sec.get("asNumber"),
        is_anonymizer=sec.get("isProxy", False),
    )

    targets = raw.get("target") or []
    target_name = targets[0].get("displayName", "") if targets else ""
    app = ""
    for t in targets:
        if t.get("type") in ("AppInstance", "AppUser"):
            app = t.get("displayName", "")
            break

    return Event(
        time=_parse_time(raw.get("published", "1970-01-01T00:00:00Z")),
        activity=activity,
        outcome=outcome,
        actor=actor,
        source=source,
        app=app,
        target=target_name,
        provider="okta",
        raw=raw,
    )


NORMALIZERS = {
    "okta": normalize_okta,
}


def normalize(provider: str, raw: dict[str, Any]) -> Event:
    fn = NORMALIZERS.get(provider)
    if fn is None:
        raise ValueError(f"no normalizer registered for provider '{provider}'")
    return fn(raw)
