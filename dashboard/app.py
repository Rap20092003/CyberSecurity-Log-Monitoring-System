"""
🛡️ Cybersecurity Log Monitoring System — Streamlit Dashboard
Main entry point for the multi-page Streamlit application.
"""

import streamlit as st
import pandas as pd
from datetime import datetime

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard.components import inject_css, kpi_card, section_header, COLORS
from dashboard.mock_data import generate_mock_events, generate_kpi_data

# ── Page Config ──────────────────────────────────────────────────
st.set_page_config(
    page_title="SecOps Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_css()

# ── Sidebar ──────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style="text-align: center; padding: 20px 0;">
        <div style="font-size: 3rem;">🛡️</div>
        <h2 style="background: linear-gradient(135deg, #00D4FF, #4A9EFF);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
            font-size: 1.4rem; margin: 10px 0 5px 0;">
            SecOps Monitor
        </h2>
        <p style="color: #94A3B8; font-size: 0.75rem;">v2.0 — Cybersecurity Analytics</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")
    st.markdown(f"""
    <div style="padding: 10px; background: {COLORS['bg_card']}; border-radius: 10px;">
        <div style="color: #00E676; font-size: 0.8rem;">● System Online</div>
        <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem; margin-top: 4px;">
            Last update: {datetime.now().strftime('%H:%M:%S')}
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")
    st.markdown("""
    <div style="color: #94A3B8; font-size: 0.75rem;">
    <b>Navigation</b><br>
    📡 Real-Time Monitor<br>
    🎯 Threat Analytics<br>
    📋 Executive Summary
    </div>
    """, unsafe_allow_html=True)

# ── Main Content ─────────────────────────────────────────────────
st.markdown("""
<div style="text-align: center; padding: 40px 0 20px 0;">
    <h1 style="font-size: 2.8rem; background: linear-gradient(135deg, #00D4FF, #4A9EFF, #8B5CF6);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 10px;">
    🛡️ Cybersecurity Log Monitoring System</h1>
    <p style="color: #94A3B8; font-size: 1.1rem; max-width: 600px; margin: 0 auto;">
    Enterprise-grade security analytics platform with real-time monitoring,
    threat detection, and compliance reporting.
    </p>
</div>
""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ── Quick Stats ──────────────────────────────────────────────────
@st.cache_data(ttl=300)
def load_data():
    return generate_mock_events(2000, 30)

df = load_data()
kpis = generate_kpi_data(df)

cols = st.columns(4)
with cols[0]:
    kpi_card(f"{kpis['total_events']:,}", "Total Events (30d)", None, None, "📊")
with cols[1]:
    kpi_card(f"{kpis['critical_events']:,}", "Critical Alerts", None, None, "🔴")
with cols[2]:
    kpi_card(f"{kpis['blocked_pct']}%", "Blocked Rate", None, None, "🛡️")
with cols[3]:
    kpi_card(f"{kpis['unique_threats']}", "Threat Types", None, None, "🎯")

st.markdown("<br>", unsafe_allow_html=True)

# ── Feature Cards ────────────────────────────────────────────────
section_header("Platform Capabilities", "⚡")
st.markdown("<br>", unsafe_allow_html=True)

features = [
    ("📡", "Real-Time Monitoring", "Live event feed with severity classification and automated alerting."),
    ("🎯", "Threat Analytics", "MITRE ATT&CK mapping, attack pattern analysis, and risk scoring."),
    ("📋", "Executive Reports", "Security posture dashboards, compliance status, and action tracking."),
    ("🔄", "ETL Pipeline", "Multi-format log ingestion from syslog, JSON, CSV, and Windows Event XML."),
    ("⚡", "Spark Processing", "Batch analytics and real-time streaming with anomaly detection."),
    ("🔒", "Security Controls", "RBAC, data masking, row-level security, and audit logging."),
]

for i in range(0, len(features), 3):
    fcols = st.columns(3)
    for j, col in enumerate(fcols):
        if i + j < len(features):
            icon, title, desc = features[i + j]
            with col:
                st.markdown(f"""
                <div style="background: linear-gradient(145deg, {COLORS['bg_card']}, {COLORS['bg_hover']});
                            border: 1px solid {COLORS['border']}; border-radius: 16px;
                            padding: 24px; text-align: center; min-height: 180px;
                            transition: all 0.3s ease;">
                    <div style="font-size: 2.5rem; margin-bottom: 12px;">{icon}</div>
                    <div style="color: {COLORS['text_primary']}; font-weight: 700;
                                font-size: 1.1rem; margin-bottom: 8px;">{title}</div>
                    <div style="color: {COLORS['text_secondary']}; font-size: 0.85rem;
                                line-height: 1.5;">{desc}</div>
                </div>
                """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ── Architecture Summary ─────────────────────────────────────────
section_header("System Architecture", "🏗️")

st.markdown(f"""
<div style="background: {COLORS['bg_card']}; border-radius: 16px; padding: 24px;
            border: 1px solid {COLORS['border']};">
    <div style="display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; text-align: center;">
        <div style="padding: 16px; background: rgba(0, 212, 255, 0.1); border-radius: 12px;
                    border: 1px solid rgba(0, 212, 255, 0.3);">
            <div style="font-size: 1.5rem;">📥</div>
            <div style="color: #00D4FF; font-weight: 600; font-size: 0.85rem;">Ingestion</div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem;">Kafka • Syslog</div>
        </div>
        <div style="padding: 16px; background: rgba(139, 92, 246, 0.1); border-radius: 12px;
                    border: 1px solid rgba(139, 92, 246, 0.3);">
            <div style="font-size: 1.5rem;">🔄</div>
            <div style="color: #8B5CF6; font-weight: 600; font-size: 0.85rem;">Processing</div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem;">Spark • ETL</div>
        </div>
        <div style="padding: 16px; background: rgba(74, 158, 255, 0.1); border-radius: 12px;
                    border: 1px solid rgba(74, 158, 255, 0.3);">
            <div style="font-size: 1.5rem;">🏛️</div>
            <div style="color: #4A9EFF; font-weight: 600; font-size: 0.85rem;">Warehouse</div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem;">PostgreSQL • Snowflake</div>
        </div>
        <div style="padding: 16px; background: rgba(0, 230, 118, 0.1); border-radius: 12px;
                    border: 1px solid rgba(0, 230, 118, 0.3);">
            <div style="font-size: 1.5rem;">📊</div>
            <div style="color: #00E676; font-weight: 600; font-size: 0.85rem;">Analytics</div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem;">Streamlit • Plotly</div>
        </div>
        <div style="padding: 16px; background: rgba(255, 68, 68, 0.1); border-radius: 12px;
                    border: 1px solid rgba(255, 68, 68, 0.3);">
            <div style="font-size: 1.5rem;">🔒</div>
            <div style="color: #FF4444; font-weight: 600; font-size: 0.85rem;">Security</div>
            <div style="color: {COLORS['text_secondary']}; font-size: 0.7rem;">RBAC • Masking</div>
        </div>
    </div>
</div>
""", unsafe_allow_html=True)

# ── Footer ───────────────────────────────────────────────────────
st.markdown(f"""
<div style="text-align: center; padding: 30px 0 10px 0; color: {COLORS['text_secondary']}; font-size: 0.75rem;">
    SecOps Dashboard v2.0 • Built with Streamlit & Plotly • © 2026
</div>
""", unsafe_allow_html=True)
