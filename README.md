# 🛡️ SentinelID

**Identity-centric threat detection.** SentinelID ingests identity-provider logs
(Okta, Entra ID, Google Workspace, GitHub), runs **detection-as-code** rules mapped
to MITRE ATT&CK, and produces prioritized, AI-triaged alerts — the high-signal
identity coverage a general-purpose SIEM tends to handle poorly.

> Most SIEMs treat identity as just another log source. Identity is now the #1
> attack surface (phishing, MFA fatigue, OAuth consent abuse, session hijacking),
> so SentinelID is built **around** identity instead of bolting it on.

![Architecture](docs/architecture.svg)

---

## Why this exists

Account takeover rarely trips a malware or network rule — it shows up in identity
logs as impossible travel, push-bombing, a sketchy OAuth grant, or a quietly
weakened MFA policy. SentinelID focuses narrowly on those signals and makes each
alert triageable by a non-expert.

## Quickstart

```bash
git clone <your-repo-url> && cd sentinelid
pip install -r requirements.txt          # core only needs PyYAML

# run the full pipeline on the bundled synthetic dataset
python -m src.main --logs data/sample_okta_logs.json --provider okta

# launch the triage dashboard
python -m streamlit run src/dashboard.py
```

No Okta tenant required — the demo runs entirely on synthetic logs that trigger
every detection. To pull live data, set `OKTA_DOMAIN` and `OKTA_TOKEN` and add
`--live`.

Optional environment variables:

| Variable            | Enables                                  |
|---------------------|------------------------------------------|
| `ANTHROPIC_API_KEY` | LLM-written triage notes (falls back to a template otherwise) |
| `OKTA_DOMAIN` / `OKTA_TOKEN` | live Okta System Log collection |
| `SLACK_WEBHOOK`     | posting alerts to Slack (`--slack`)      |

## How it works

`collect → normalize → detect → enrich → alert`

1. **Collect** — Python clients pull raw logs from each provider's API (or load a
   JSON dump).
2. **Normalize** — every source is mapped into one OCSF-inspired schema, so rules
   are written once and run against any provider.
3. **Detect** — the engine evaluates YAML rules. Simple logic (field match,
   thresholds, sequences) is fully data-driven; richer logic like impossible
   travel lives in Python and is referenced by type.
4. **Enrich** — each alert gets a plain-English triage note: what happened, why
   it's suspicious (with the MITRE technique), and the recommended action.
5. **Alert** — console, Slack, or the Streamlit dashboard.

## Detection library

Coverage is **data, not code** — add a detection by writing a YAML file
(see [`detections/RULE_SCHEMA.md`](detections/RULE_SCHEMA.md)).

| ID      | Detection                      | Type               | MITRE ATT&CK | Severity |
|---------|--------------------------------|--------------------|--------------|----------|
| IDP-001 | Impossible Travel              | impossible_travel  | T1078        | High     |
| IDP-002 | MFA Fatigue / Push Bombing     | sequence           | T1621        | High     |
| IDP-003 | Password Spray / Brute Force   | threshold          | T1110        | Medium   |
| IDP-004 | OAuth Grant to Unverified App  | match              | T1098        | High     |
| IDP-005 | Privileged Role Assignment     | match              | T1078.004    | High     |
| IDP-006 | Login from Anonymizing Service | match              | T1078        | Medium   |
| IDP-007 | MFA / Security Policy Weakened | match              | T1556        | Critical |
| IDP-008 | Dormant Account Reactivated    | match              | T1098        | Medium   |

## Project structure

```
sentinelid/
├── detections/            # YAML detection-as-code rules + schema doc
├── src/
│   ├── collectors/        # provider API clients (Okta reference impl)
│   ├── normalize/         # OCSF-inspired schema + normalizers
│   ├── engine/            # rule loader + pluggable detectors
│   ├── enrich/            # AI triage enrichment
│   ├── alerting/          # console / Slack sinks
│   ├── dashboard.py       # Streamlit triage UI
│   └── main.py            # pipeline CLI
├── data/                  # synthetic sample logs + generator
├── docs/                  # architecture diagram
└── tests/                 # normalizer + per-detector tests
```

## Add a detection in 60 seconds

```yaml
# detections/IDP-009-new-country-admin.yaml
id: IDP-009
name: Admin Login from New Country
severity: high
description: A privileged account signed in from a country it has never used.
mitre: {tactic: TA0001 Initial Access, technique: T1078, technique_name: Valid Accounts}
detection:
  type: match
  where: {activity: login, outcome: success, is_anonymizer: true}
```

Drop the file in `detections/` and re-run — no engine changes needed.

## Tests

```bash
python tests/test_engine.py     # or: pytest -q
```

## Roadmap

- Entra ID, Google Workspace, and GitHub normalizers (engine + schema already support them)
- Stateful baselining (per-user "never seen this country/ASN/app before")
- Alert deduplication and case grouping
- Detection unit-test harness (sample event → expected alert) per rule

## What this project demonstrates

Detection engineering, identity/IAM security (Okta, Entra, OAuth/OIDC, MFA),
MITRE ATT&CK mapping, a normalized schema layer (OCSF), pluggable Python
architecture, API integration, LLM-assisted SecOps tooling, and tested code.

---

*Synthetic data only. IPs use documentation/reserved ranges; no real users.*
