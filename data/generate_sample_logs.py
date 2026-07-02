"""
Generates a synthetic Okta System Log dataset that triggers each detection,
mixed with benign noise. Run: python data/generate_sample_logs.py

Synthetic only — no real users, IPs are documentation/reserved ranges.
"""
import json
import random
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 6, 20, 9, 0, tzinfo=timezone.utc)
random.seed(7)

CITIES = {
    "New York":   ("US", 40.71, -74.01),
    "Singapore":  ("SG", 1.35, 103.82),
    "London":     ("GB", 51.51, -0.13),
    "Austin":     ("US", 30.27, -97.74),
    "Frankfurt":  ("DE", 50.11, 8.68),
}

events = []


def ev(minutes, etype, result, email, name, city="Austin",
       app=None, target=None, proxy=False, actor_type="User"):
    country, lat, lon = CITIES[city]
    e = {
        "uuid": f"id-{len(events):04d}",
        "published": (BASE + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z"),
        "eventType": etype,
        "outcome": {"result": result},
        "actor": {"alternateId": email, "displayName": name, "type": actor_type},
        "client": {
            "ipAddress": f"198.51.100.{random.randint(1, 254)}",
            "geographicalContext": {
                "country": country, "city": city,
                "geolocation": {"lat": lat, "lon": lon},
            },
        },
        "securityContext": {"asNumber": random.randint(1000, 60000), "isProxy": proxy},
        "target": [],
    }
    if app:
        e["target"].append({"type": "AppInstance", "displayName": app})
    if target:
        e["target"].append({"type": "Role", "displayName": target})
    events.append(e)


# --- benign baseline noise ---
for i in range(15):
    ev(i * 2, "user.session.start", "SUCCESS",
       "jordan@acme.io", "Jordan Lee", city="Austin")

# IDP-001 Impossible travel: New York -> Singapore in 30 min
ev(40, "user.session.start", "SUCCESS", "alice@acme.io", "Alice Ng", city="New York")
ev(70, "user.session.start", "SUCCESS", "alice@acme.io", "Alice Ng", city="Singapore")

# IDP-002 MFA fatigue: 4 denied pushes then 1 accepted
for i in range(4):
    ev(50 + i, "user.authentication.auth_via_mfa", "DENY", "bob@acme.io", "Bob Ray")
ev(55, "user.authentication.auth_via_mfa", "SUCCESS", "bob@acme.io", "Bob Ray")

# IDP-003 Password spray: 10 failed logins in a few minutes
for i in range(10):
    ev(60 + i * 0.3, "user.session.start", "FAILURE", "carol@acme.io", "Carol Sims")

# IDP-004 OAuth grant to unverified app
ev(80, "app.oauth2.as.consent.grant", "SUCCESS", "dave@acme.io", "Dave Cole",
   app="Unverified Mail Client")

# IDP-005 Privileged role assignment
ev(85, "user.account.privilege.grant", "SUCCESS", "eve@acme.io", "Eve Park",
   target="Super Administrator")

# IDP-006 Login from anonymizer
ev(90, "user.session.start", "SUCCESS", "frank@acme.io", "Frank Ito",
   city="Frankfurt", proxy=True)

# IDP-007 MFA policy weakened
ev(95, "policy.lifecycle.update", "SUCCESS", "admin@acme.io", "Site Admin")

# IDP-008 Dormant account reactivated
ev(100, "user.lifecycle.reactivate", "SUCCESS", "ghost@acme.io", "Old Account")

events.sort(key=lambda e: e["published"])

with open("data/sample_okta_logs.json", "w") as fh:
    json.dump(events, fh, indent=2)

print(f"wrote {len(events)} events to data/sample_okta_logs.json")
