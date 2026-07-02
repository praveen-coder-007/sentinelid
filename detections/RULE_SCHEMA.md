# Detection Rule Schema

Every detection is a single YAML file in `detections/`. Rules are **data, not code** —
analysts add coverage by writing YAML, not by touching the engine.

## Anatomy of a rule

```yaml
id: IDP-001                      # stable unique id (IDP-### convention)
name: Impossible Travel          # human-readable name
severity: high                   # informational | low | medium | high | critical
status: production               # production | experimental | disabled
provider: any                    # any | okta | entra | gworkspace | github
description: >
  Two successful logins from locations that are physically impossible to travel
  between in the elapsed time, implying credential theft or session hijacking.
mitre:                           # ATT&CK mapping — shows up in every alert
  tactic: TA0001 Initial Access
  technique: T1078
  technique_name: Valid Accounts
references:
  - https://attack.mitre.org/techniques/T1078/
detection:
  type: impossible_travel        # selects the detector (see below)
  group_by: user
  max_kmh: 900
```

## Detector types

| `type`             | What it does                                                        | Key params |
|--------------------|---------------------------------------------------------------------|------------|
| `match`            | Fires once per event satisfying all `where` conditions.             | `where` |
| `threshold`        | Fires when ≥ `count` matching events hit one entity within a window.| `where`, `count`, `window_minutes`, `group_by` |
| `sequence`         | Fires when ordered `steps` all occur for one entity within a window.| `steps`, `window_minutes`, `group_by` |
| `impossible_travel`| Geo/time velocity check across successful logins.                   | `max_kmh`, `group_by` |

### `where` conditions

`where` is a map of `field: value`. A list value means "any of". Fields are read
from the normalized event (`activity`, `outcome`, `app`, `target`, `provider`) and
from its `source` (`country`, `ip`, `asn`, `is_anonymizer`).

```yaml
where:
  activity: login
  outcome: [failure, denied]     # matches either
  is_anonymizer: true
```

### `sequence` steps

```yaml
detection:
  type: sequence
  group_by: user
  window_minutes: 10
  steps:
    - where: {activity: mfa_challenge, outcome: denied}
      min_count: 3               # at least 3 denied pushes…
    - where: {activity: mfa_challenge, outcome: success}
      min_count: 1               # …then one accepted
```

## Adding a new detector type

1. Write `detect_<type>(rule, events) -> list[Alert]` in `src/engine/engine.py`.
2. Register it in the `DETECTORS` map.
3. Document the params here.

Keep field-level matching in YAML; only reach for Python when the logic needs
math, ordering, or external context.
