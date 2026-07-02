"""Loads detection rules from YAML and defines the Alert produced when one fires."""
from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any

import yaml


@dataclass
class Rule:
    id: str
    name: str
    severity: str                  # informational | low | medium | high | critical
    description: str
    detection: dict[str, Any]      # type + params, see detections/RULE_SCHEMA.md
    mitre: dict[str, str] = field(default_factory=dict)
    status: str = "production"     # production | experimental | disabled
    provider: str = "any"
    references: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Rule":
        return cls(
            id=d["id"],
            name=d["name"],
            severity=d.get("severity", "medium"),
            description=d.get("description", ""),
            detection=d["detection"],
            mitre=d.get("mitre", {}),
            status=d.get("status", "production"),
            provider=d.get("provider", "any"),
            references=d.get("references", []),
        )


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    user: str
    time: datetime
    summary: str
    mitre: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    triage: str = ""               # filled in later by the AI enrichment step

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["time"] = self.time.isoformat()
        return d


def load_rules(directory: str) -> list[Rule]:
    """Load and validate every *.yaml rule in a directory (disabled rules skipped)."""
    rules: list[Rule] = []
    for path in sorted(glob.glob(os.path.join(directory, "*.yaml"))):
        with open(path) as fh:
            data = yaml.safe_load(fh)
        if not data:
            continue
        rule = Rule.from_dict(data)
        if rule.status == "disabled":
            continue
        rules.append(rule)
    return rules
