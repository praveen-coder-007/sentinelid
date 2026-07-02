"""
Collectors pull raw logs from an identity provider.

Two modes:
  * load_file(path)            — read a saved JSON dump (used for the demo)
  * OktaCollector(...).fetch() — pull live from the Okta System Log API

The live client is real but optional; the demo runs entirely off sample data so
reviewers can try the project without an Okta tenant.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Iterator


def load_file(path: str) -> list[dict[str, Any]]:
    """Load a saved JSON array of raw provider events."""
    with open(path) as fh:
        return json.load(fh)


class OktaCollector:
    """
    Minimal Okta System Log API client.

    Usage:
        c = OktaCollector(domain="acme.okta.com", token=os.environ["OKTA_TOKEN"])
        for event in c.fetch(since="2026-06-20T00:00:00Z"):
            ...

    Requires the `requests` package and a read-only API token. Never hard-code the
    token — read it from the environment.
    """

    def __init__(self, domain: str | None = None, token: str | None = None):
        self.domain = domain or os.environ.get("OKTA_DOMAIN", "")
        self.token = token or os.environ.get("OKTA_TOKEN", "")

    def fetch(self, since: str | None = None, limit: int = 1000) -> Iterator[dict[str, Any]]:
        import requests  # imported lazily so the demo has no hard dependency

        if not self.domain or not self.token:
            raise RuntimeError("set OKTA_DOMAIN and OKTA_TOKEN to use the live collector")

        since = since or datetime.now(timezone.utc).date().isoformat() + "T00:00:00Z"
        url = f"https://{self.domain}/api/v1/logs"
        headers = {"Authorization": f"SSWS {self.token}", "Accept": "application/json"}
        params = {"since": since, "limit": limit}

        # Okta paginates via RFC5988 Link headers
        while url:
            resp = requests.get(url, headers=headers, params=params, timeout=30)
            resp.raise_for_status()
            for record in resp.json():
                yield record
            url = resp.links.get("next", {}).get("url")
            params = None  # next URL already carries query params
