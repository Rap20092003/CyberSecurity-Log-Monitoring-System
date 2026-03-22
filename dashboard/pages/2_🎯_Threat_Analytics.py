"""
🎯 Threat Analytics — Deep-dive threat analysis and MITRE ATT&CK mapping.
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
    bar_chart, heatmap_chart, COLORS, SEVERITY_COLORS, CATEGORY_COLORS
)
from dashboard.mock_data import generate_mock_events

st.set_page_config(page_title="Threat Analytics", page_icon="🎯", layout="wide")
inject_css()

# ── Data ─────────────────────────────────────────────────────────
@st.cache_data(ttl=300)
def load_data():
    return generate_mock_events(2000, 30)

df = load_data()

# ── Header ───────────────────────────────────────────────────────
st.markdown("""
<div style="text-align: center; padding: 20px 0 10px 0;">
    <h1 style="font-size: 2.2rem; background: linear-gradient(135deg, #FF4444, #FF8C00, #FFD700);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
    🎯 Threat Analytics</h1>
    <p style="color: #94A3B8; font-size: 0.9rem;">Deep threat intelligence • MITRE ATT&CK • Attack patterns</p>
</div>
""", unsafe_allow_html=True)

# ── Filters ──────────────────────────────────────────────────────
with st.expander("🔍 Filters", expanded=False):
    fcol1, fcol2, fcol3 = st.columns(3)
    with fcol1:
        selected_categories = st.multiselect(
            "Threat Categories",
            df["threat_category"].unique(),
            default=df["threat_category"].unique()
        )
    with fcol2:
        selected_severities = st.multiselect(
            "Severity Levels",
            ["Critical", "High", "Medium", "Low", "Info"],
            default=["Critical", "High", "Medium"]
        )
    with fcol3:
        date_range = st.slider(
            "Days Back",
            min_value=1, max_value=30, value=14
        )

# Apply filters
mask = (
    df["threat_category"].isin(selected_categories) &
    df["severity_name"].isin(selected_severities) &
    (df["event_timestamp"] >= datetime.now() - timedelta(days=date_range))
)
filtered_df = df[mask]

st.markdown(f"<p style='color: #94A3B8; text-align: right;'>Showing {len(filtered_df):,} of {len(df):,} events</p>",
            unsafe_allow_html=True)

# ── Top Threats Bar Chart ────────────────────────────────────────
section_header("Top 10 Threats by Frequency", "📊")

top_threats = (
    filtered_df.groupby(["threat_name", "threat_category"])
    .agg(count=("event_id", "count"), avg_risk=("risk_score", "mean"))
    .sort_values("count", ascending=True)
    .tail(10)
    .reset_index()
)

fig_threats = px.bar(
    top_threats, y="threat_name", x="count",
    color="threat_category", orientation="h",
    color_discrete_sequence=CATEGORY_COLORS,
    hover_data={"avg_risk": ":.1f"},
)
fig_threats.update_traces(marker_line_width=0, opacity=0.9)
chart_layout(fig_threats, "", height=400)
st.plotly_chart(fig_threats, use_container_width=True)

# ── MITRE ATT&CK Heatmap ────────────────────────────────────────
section_header("MITRE ATT&CK Tactic Heatmap", "🗺️")

col1, col2 = st.columns([3, 1])

with col1:
    # Create heatmap data: tactic × day of week
    filtered_df["day_of_week"] = filtered_df["event_timestamp"].dt.day_name()
    mitre_heatmap = (
        filtered_df.groupby(["mitre_tactic_name", "day_of_week"])
        .size().reset_index(name="count")
    )

    day_order = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    pivot = mitre_heatmap.pivot_table(
        values="count", index="mitre_tactic_name", columns="day_of_week",
        aggfunc="sum", fill_value=0
    )
    # Reorder columns
    ordered_cols = [d for d in day_order if d in pivot.columns]
    pivot = pivot[ordered_cols]

    fig_heatmap = go.Figure(data=go.Heatmap(
        z=pivot.values,
        x=[d[:3] for d in ordered_cols],
        y=pivot.index.tolist(),
        colorscale=[[0, "#0E1117"], [0.3, "#1A3A5C"], [0.6, "#4A9EFF"], [1, "#FF4444"]],
        hovertemplate="<b>%{y}</b><br>%{x}: %{z} events<extra></extra>",
    ))
    chart_layout(fig_heatmap, "", height=450)
    st.plotly_chart(fig_heatmap, use_container_width=True)

with col2:
    st.markdown("<br>", unsafe_allow_html=True)
    # Tactic summary
    tactic_summary = (
        filtered_df.groupby("mitre_tactic_name")
        .agg(count=("event_id", "count"), avg_risk=("risk_score", "mean"))
        .sort_values("count", ascending=False)
        .reset_index()
    )
    for _, row in tactic_summary.iterrows():
        risk_color = "#FF4444" if row["avg_risk"] >= 70 else "#FFD700" if row["avg_risk"] >= 50 else "#00CED1"
        st.markdown(f"""
        <div style="padding: 8px; margin: 4px 0; background: {COLORS['bg_card']};
                    border-radius: 8px; border-left: 3px solid {risk_color};">
            <div style="font-size: 0.8rem; color: {COLORS['text_primary']};">{row['mitre_tactic_name']}</div>
            <div style="font-size: 0.7rem; color: {COLORS['text_secondary']};">
                {int(row['count'])} events • Risk: {row['avg_risk']:.0f}
            </div>
        </div>
        """, unsafe_allow_html=True)

# ── Attack Timeline & Patterns ───────────────────────────────────
section_header("Attack Pattern Analysis", "📈")

col1, col2 = st.columns(2)

with col1:
    # Hourly attack distribution
    filtered_df["hour_of_day"] = filtered_df["event_timestamp"].dt.hour
    hourly_attacks = (
        filtered_df.groupby("hour_of_day").size().reset_index(name="count")
    )

    fig_hourly = go.Figure()
    fig_hourly.add_trace(go.Bar(
        x=hourly_attacks["hour_of_day"],
        y=hourly_attacks["count"],
        marker=dict(
            color=hourly_attacks["count"],
            colorscale=[[0, "#1A3A5C"], [0.5, "#4A9EFF"], [1, "#FF4444"]],
        ),
        hovertemplate="Hour %{x}:00<br>Events: %{y}<extra></extra>",
    ))
    chart_layout(fig_hourly, "Attack Distribution by Hour", 350)
    st.plotly_chart(fig_hourly, use_container_width=True)

with col2:
    # Protocol distribution
    proto_data = filtered_df["protocol"].value_counts().head(8).reset_index()
    proto_data.columns = ["protocol", "count"]

    fig_proto = px.treemap(
        proto_data, path=["protocol"], values="count",
        color="count",
        color_continuous_scale=[[0, "#1A3A5C"], [0.5, "#4A9EFF"], [1, "#00D4FF"]],
    )
    fig_proto.update_traces(
        textfont=dict(size=14, color="white"),
        hovertemplate="<b>%{label}</b><br>Events: %{value}<extra></extra>",
    )
    chart_layout(fig_proto, "Traffic by Protocol", 350)
    st.plotly_chart(fig_proto, use_container_width=True)

# ── Risk Score Distribution ──────────────────────────────────────
section_header("Risk Score Distribution", "⚠️")

fig_risk = go.Figure()
fig_risk.add_trace(go.Histogram(
    x=filtered_df["risk_score"],
    nbinsx=50,
    marker=dict(
        color=filtered_df["risk_score"],
        colorscale=[[0, "#00E676"], [0.5, "#FFD700"], [1, "#FF4444"]],
    ),
    hovertemplate="Risk: %{x:.0f}<br>Count: %{y}<extra></extra>",
))
fig_risk.add_vline(x=70, line_dash="dash", line_color="#FF8C00",
                   annotation_text="High (70)")
fig_risk.add_vline(x=85, line_dash="dash", line_color="#FF4444",
                   annotation_text="Critical (85)")
chart_layout(fig_risk, "", height=300)
st.plotly_chart(fig_risk, use_container_width=True)
