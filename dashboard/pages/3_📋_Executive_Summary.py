"""
📋 Executive Summary — High-level security posture for leadership.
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
    gauge_chart, donut_chart, COLORS, SEVERITY_COLORS, CATEGORY_COLORS
)
from dashboard.mock_data import generate_mock_events, generate_kpi_data

st.set_page_config(page_title="Executive Summary", page_icon="📋", layout="wide")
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
    <h1 style="font-size: 2.2rem; background: linear-gradient(135deg, #00E676, #00D4FF, #4A9EFF);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
    📋 Executive Security Summary</h1>
    <p style="color: #94A3B8; font-size: 0.9rem;">Security posture overview • Risk assessment • Compliance status</p>
</div>
""", unsafe_allow_html=True)

# ── Security Score Gauges ────────────────────────────────────────
section_header("Security Posture Score", "🏆")

gcol1, gcol2, gcol3, gcol4 = st.columns(4)

# Compute simulated scores
overall_score = max(0, 100 - (kpis["critical_events"] * 2 + kpis["high_events"] * 0.5))
block_rate = kpis["blocked_pct"]
response_score = min(95, 100 - kpis["avg_risk"] + 30)
compliance_score = 87

with gcol1:
    fig = gauge_chart(round(overall_score), "Overall Security")
    st.plotly_chart(fig, use_container_width=True)
with gcol2:
    fig = gauge_chart(block_rate, "Block Rate %")
    st.plotly_chart(fig, use_container_width=True)
with gcol3:
    fig = gauge_chart(round(response_score), "Response Score")
    st.plotly_chart(fig, use_container_width=True)
with gcol4:
    fig = gauge_chart(compliance_score, "Compliance")
    st.plotly_chart(fig, use_container_width=True)

# ── Weekly Trend ─────────────────────────────────────────────────
section_header("30-Day Event Trend", "📈")

df["event_date"] = df["event_timestamp"].dt.date
daily_trend = (
    df.groupby(["event_date", "severity_name"])
    .size().reset_index(name="count")
)

fig_trend = px.area(
    daily_trend, x="event_date", y="count", color="severity_name",
    color_discrete_map=SEVERITY_COLORS,
    category_orders={"severity_name": ["Critical", "High", "Medium", "Low", "Info"]},
)
fig_trend.update_traces(line_width=2)
chart_layout(fig_trend, "", height=350)
st.plotly_chart(fig_trend, use_container_width=True)

# ── Two-Column Summary ───────────────────────────────────────────
col1, col2 = st.columns(2)

with col1:
    section_header("Top Risks", "⚠️")

    top_risks = (
        df[df["severity_name"].isin(["Critical", "High"])]
        .groupby("threat_name")
        .agg(count=("event_id", "count"), avg_risk=("risk_score", "mean"))
        .sort_values("avg_risk", ascending=False)
        .head(5)
        .reset_index()
    )

    for idx, row in top_risks.iterrows():
        risk_color = "#FF4444" if row["avg_risk"] >= 85 else "#FF8C00"
        st.markdown(f"""
        <div style="display: flex; justify-content: space-between; align-items: center;
                    padding: 12px; margin: 6px 0; background: {COLORS['bg_card']};
                    border-radius: 10px; border-left: 4px solid {risk_color};">
            <div>
                <div style="color: {COLORS['text_primary']}; font-weight: 600; font-size: 0.9rem;">
                    {row['threat_name']}
                </div>
                <div style="color: {COLORS['text_secondary']}; font-size: 0.8rem;">
                    {int(row['count'])} events
                </div>
            </div>
            <div style="background: {risk_color}; color: white; padding: 4px 12px;
                        border-radius: 20px; font-weight: 700; font-size: 0.85rem;">
                {row['avg_risk']:.0f}
            </div>
        </div>
        """, unsafe_allow_html=True)

with col2:
    section_header("Action Items", "📝")

    actions = [
        {"priority": "Critical", "action": "Patch vulnerable SSH endpoints", "status": "🔴 Open", "deadline": "Immediate"},
        {"priority": "Critical", "action": "Block known C2 server IPs at perimeter", "status": "🟢 Done", "deadline": "Completed"},
        {"priority": "High", "action": "Enable MFA for all admin accounts", "status": "🟡 In Progress", "deadline": "This week"},
        {"priority": "High", "action": "Review firewall rule exceptions", "status": "🔴 Open", "deadline": "Next sprint"},
        {"priority": "Medium", "action": "Update IDS signatures", "status": "🟡 In Progress", "deadline": "Next sprint"},
    ]

    for item in actions:
        color = "#FF4444" if item["priority"] == "Critical" else "#FF8C00" if item["priority"] == "High" else "#FFD700"
        st.markdown(f"""
        <div style="padding: 12px; margin: 6px 0; background: {COLORS['bg_card']};
                    border-radius: 10px; border-left: 4px solid {color};">
            <div style="display: flex; justify-content: space-between;">
                <div style="color: {COLORS['text_primary']}; font-weight: 600; font-size: 0.9rem;">
                    {item['action']}
                </div>
                <span style="font-size: 0.75rem;">{item['status']}</span>
            </div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.8rem; margin-top: 4px;">
                Priority: {item['priority']} • Deadline: {item['deadline']}
            </div>
        </div>
        """, unsafe_allow_html=True)

# ── Monthly Summary Stats ────────────────────────────────────────
section_header("Monthly Summary", "📊")

scol1, scol2, scol3, scol4 = st.columns(4)
with scol1:
    kpi_card(f"{kpis['unique_sources']}", "Unique Sources", None, None, "🌐")
with scol2:
    kpi_card(f"{kpis['unique_threats']}", "Threat Types", None, None, "🎯")
with scol3:
    kpi_card(kpis["top_threat"][:20], "Top Threat", None, None, "🏴‍")
with scol4:
    mttr = round(df[df["severity_name"] == "Critical"]["duration_ms"].mean() / 60000, 1)
    kpi_card(f"{mttr} min", "Avg Response Time", None, None, "⏱️")
