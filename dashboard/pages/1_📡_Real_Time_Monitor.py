"""
📡 Real-Time Security Monitor — Live event feed and status.
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dashboard.components import (
    inject_css, kpi_card, section_header, chart_layout,
    timeline_chart, donut_chart, bar_chart, COLORS, SEVERITY_COLORS, CATEGORY_COLORS
)
from dashboard.mock_data import generate_mock_events, generate_kpi_data

st.set_page_config(page_title="Real-Time Monitor", page_icon="📡", layout="wide")
inject_css()

# ── Data ─────────────────────────────────────────────────────────
@st.cache_data(ttl=300)
def load_data():
    return generate_mock_events(2000, 30)

df = load_data()
kpis = generate_kpi_data(df)

# ── Header ───────────────────────────────────────────────────────
st.markdown("""
<div style="text-align: center; padding: 20px 0 10px 0;">
    <h1 style="font-size: 2.2rem; background: linear-gradient(135deg, #00D4FF, #4A9EFF, #8B5CF6);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 5px;">
    📡 Real-Time Security Monitor</h1>
    <p style="color: #94A3B8; font-size: 0.9rem;">Live event feed • Threat detection • Incident tracking</p>
</div>
""", unsafe_allow_html=True)

# ── KPI Row ──────────────────────────────────────────────────────
cols = st.columns(5)
with cols[0]:
    kpi_card(f"{kpis['total_events']:,}", "Total Events", "30 days", "up", "📊")
with cols[1]:
    kpi_card(f"{kpis['events_24h']:,}", "Events (24h)", f"{kpis['events_prev_24h']:,} prev", "up", "⏱️")
with cols[2]:
    kpi_card(f"{kpis['critical_events']:,}", "Critical Events", None, None, "🔴")
with cols[3]:
    kpi_card(f"{kpis['blocked_pct']}%", "Blocked Rate", None, None, "🛡️")
with cols[4]:
    kpi_card(f"{kpis['avg_risk']}", "Avg Risk Score", None, None, "⚠️")

st.markdown("<br>", unsafe_allow_html=True)

# ── Event Timeline ───────────────────────────────────────────────
section_header("Event Timeline", "📈")

# Aggregate by hour and severity
df["hour"] = df["event_timestamp"].dt.floor("H")
timeline_data = df.groupby(["hour", "severity_name"]).size().reset_index(name="count")

fig_timeline = px.area(
    timeline_data, x="hour", y="count", color="severity_name",
    color_discrete_map=SEVERITY_COLORS,
    category_orders={"severity_name": ["Critical", "High", "Medium", "Low", "Info"]},
)
fig_timeline.update_traces(line_width=2)
chart_layout(fig_timeline, "Events Over Time by Severity", height=350)
st.plotly_chart(fig_timeline, use_container_width=True)

# ── Two-Column Charts ────────────────────────────────────────────
col1, col2 = st.columns(2)

with col1:
    section_header("Threat Categories", "🎯")
    cat_data = df["threat_category"].value_counts().reset_index()
    cat_data.columns = ["category", "count"]
    fig_cat = donut_chart(cat_data, "category", "count", "")
    st.plotly_chart(fig_cat, use_container_width=True)

with col2:
    section_header("Severity Distribution", "📊")
    sev_data = df["severity_name"].value_counts().reset_index()
    sev_data.columns = ["severity", "count"]
    sev_colors = [SEVERITY_COLORS.get(s, "#666") for s in sev_data["severity"]]
    fig_sev = donut_chart(sev_data, "severity", "count", "", sev_colors)
    st.plotly_chart(fig_sev, use_container_width=True)

# ── Top Threats Table ────────────────────────────────────────────
section_header("Top Threat Sources", "🏴‍☠️")

top_sources = (
    df.groupby("source_ip")
    .agg(
        event_count=("event_id", "count"),
        avg_risk=("risk_score", "mean"),
        max_risk=("risk_score", "max"),
        top_threat=("threat_name", lambda x: x.value_counts().index[0]),
    )
    .sort_values("event_count", ascending=False)
    .head(10)
    .reset_index()
)
top_sources["avg_risk"] = top_sources["avg_risk"].round(1)
top_sources["max_risk"] = top_sources["max_risk"].round(1)

st.dataframe(
    top_sources,
    use_container_width=True,
    hide_index=True,
    column_config={
        "source_ip": st.column_config.TextColumn("Source IP", width="medium"),
        "event_count": st.column_config.NumberColumn("Events", format="%d"),
        "avg_risk": st.column_config.ProgressColumn("Avg Risk", min_value=0, max_value=100),
        "max_risk": st.column_config.ProgressColumn("Max Risk", min_value=0, max_value=100),
        "top_threat": st.column_config.TextColumn("Top Threat"),
    }
)

# ── Live Event Feed ──────────────────────────────────────────────
section_header("Recent Events (Simulated Feed)", "📜")

recent = df.sort_values("event_timestamp", ascending=False).head(20)
display_cols = ["event_timestamp", "source_ip", "dest_ip", "threat_name",
                "severity_name", "risk_score", "event_action", "username"]

st.dataframe(
    recent[display_cols],
    use_container_width=True,
    hide_index=True,
    column_config={
        "event_timestamp": st.column_config.DatetimeColumn("Timestamp", format="YYYY-MM-DD HH:mm:ss"),
        "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100),
        "severity_name": st.column_config.TextColumn("Severity"),
    }
)
