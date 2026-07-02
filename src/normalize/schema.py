"""
Normalized event schema for SentinelID.

Loosely modeled on the OCSF (Open Cybersecurity Schema Framework) Authentication
and IAM categories. Every collector maps its raw provider format into this single
shape so the detection engine never has to care which IdP a log came from.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Optional


# Canonical activities the engine reasons about. Each collector maps its
# provider-specific event types onto one of these.
ACTIVITIES = {
    "login",            # interactive sign-in attempt
    "mfa_challenge",    # an MFA factor was challenged / answered
    "oauth_grant",      # an OAuth/OIDC consent or token grant
    "role_assignment",  # a privileged role / group was granted
    "policy_change",    # security policy (MFA, password) modified
    "account_change",   # account enabled/disabled/unlocked
    "data_access",      # file / object access (Workspace, Drive, etc.)
    "other",
}

# Canonical outcomes.
OUTCOMES = {"success", "failure", "denied", "unknown"}


@dataclass
class Actor:
    user: str = ""           # stable username / id
    email: str = ""          # alternate id / email
    is_service_account: bool = False


@dataclass
class Source:
    ip: str = ""
    country: str = ""        # ISO country name or code
    city: str = ""
    lat: Optional[float] = None
    lon: Optional[float] = None
    asn: Optional[int] = None
    is_anonymizer: bool = False  # Tor / known VPN / proxy


@dataclass
class Event:
    """A single normalized identity event."""
    time: datetime
    activity: str                 # one of ACTIVITIES
    outcome: str                  # one of OUTCOMES
    actor: Actor = field(default_factory=Actor)
    source: Source = field(default_factory=Source)
    app: str = ""                 # target application, if any
    target: str = ""              # target object (role granted, file, etc.)
    provider: str = ""            # okta | entra | gworkspace | github
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["time"] = self.time.isoformat()
        return d

    # convenience accessors used by detection rules
    @property
    def user(self) -> str:
        return self.actor.email or self.actor.user
