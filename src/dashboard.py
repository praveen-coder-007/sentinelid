"""
SentinelID triage dashboard.

    python -m streamlit run src/dashboard.py

Loads the sample (or live) pipeline and presents alerts the way an analyst would
work them: sorted by severity, filterable, each with MITRE mapping and AI triage.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st

from src.collectors.okta_collector import load_file
from src.normalize.normalizer import normalize
from src.engine.rules import load_rules
from src.engine.engine import run_rules
from src.enrich.ai_triage import enrich_all

SEV_COLOR = {
    "critical": "#b3001b", "high": "#d4621a", "medium": "#c9a227",
    "low": "#2c6e8f", "informational": "#6b7280",
}

st.set_page_config(page_title="SentinelID", page_icon="🛡️", layout="wide")


@st.cache_data(show_spinner=False)
def load_alerts(logs_path: str):
    raw = load_file(logs_path)
    events = [normalize("okta", r) for r in raw]
    rules = load_rules("detections")
    alerts = run_rules(rules, events)
    enrich_all(alerts)
    return [a.to_dict() for a in alerts], len(events), len(rules)


st.markdown("## 🛡️ SentinelID")
st.caption("Identity threat detection — Okta / Entra / Workspace logs → "
           "detection-as-code → triaged alerts")

logs_path = st.sidebar.text_input("Log source (JSON)", "data/sample_okta_logs.json")
alerts, n_events, n_rules = load_alerts(logs_path)

# headline metrics
c1, c2, c3, c4 = st.columns(4)
c1.metric("Events analyzed", n_events)
c2.metric("Detections loaded", n_rules)
c3.metric("Alerts raised", len(alerts))
c4.metric("Critical / High",
          sum(1 for a in alerts if a["severity"] in ("critical", "high")))

# filter
levels = ["critical", "high", "medium", "low", "informational"]
chosen = st.sidebar.multiselect("Severity filter", levels, default=levels)
visible = [a for a in alerts if a["severity"] in chosen]

st.divider()

for a in visible:
    color = SEV_COLOR.get(a["severity"], "#6b7280")
    with st.container(border=True):
        head = st.columns([0.16, 0.84])
        head[0].markdown(
            f"<span style='background:{color};color:white;padding:3px 10px;"
            f"border-radius:6px;font-size:0.8rem;font-weight:600'>"
            f"{a['severity'].upper()}</span>", unsafe_allow_html=True)
        head[1].markdown(f"**{a['rule_id']} — {a['rule_name']}**")
        meta = st.columns(3)
        meta[0].markdown(f"👤 `{a['user']}`")
        meta[1].markdown(f"🕒 {a['time']}")
        meta[2].markdown(f"🎯 {a['mitre'].get('technique', 'n/a')} "
                         f"{a['mitre'].get('technique_name', '')}")
        st.markdown(a["summary"])
        if a.get("triage"):
            with st.expander("Triage note"):
                st.text(a["triage"])

if not visible:
    st.info("No alerts match the current filter.")
