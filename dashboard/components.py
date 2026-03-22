"""
Reusable Streamlit UI Components — Premium cybersecurity dashboard widgets.
"""

import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import pandas as pd


# ── Color Palette ────────────────────────────────────────────────
COLORS = {
    "bg_dark": "#0E1117",
    "bg_card": "#1A1F2E",
    "bg_hover": "#252B3B",
    "accent_cyan": "#00D4FF",
    "accent_blue": "#4A9EFF",
    "accent_purple": "#8B5CF6",
    "accent_green": "#00E676",
    "accent_red": "#FF4444",
    "accent_orange": "#FF8C00",
    "accent_yellow": "#FFD700",
    "text_primary": "#FAFAFA",
    "text_secondary": "#94A3B8",
    "border": "#2D3748",
}

SEVERITY_COLORS = {
    "Critical": "#FF4444",
    "High": "#FF8C00",
    "Medium": "#FFD700",
    "Low": "#00CED1",
    "Info": "#6C757D",
}

CATEGORY_COLORS = [
    "#00D4FF", "#FF4444", "#00E676", "#FFD700", "#8B5CF6",
    "#FF8C00", "#4A9EFF", "#FF69B4", "#00BFA5", "#E040FB",
]


def inject_css():
    """Inject custom CSS for premium look and feel."""
    st.markdown("""
    <style>
    /* ── Global ──────────────────────────────────────────── */
    .stApp {
        background: linear-gradient(135deg, #0E1117 0%, #1A1F2E 100%);
    }

    /* ── KPI Cards ───────────────────────────────────────── */
    .kpi-card {
        background: linear-gradient(145deg, #1A1F2E 0%, #252B3B 100%);
        border: 1px solid #2D3748;
        border-radius: 16px;
        padding: 24px;
        text-align: center;
        transition: all 0.3s ease;
        box-shadow: 0 4px 15px rgba(0, 0, 0, 0.3);
    }
    .kpi-card:hover {
        transform: translateY(-4px);
        box-shadow: 0 8px 25px rgba(0, 212, 255, 0.15);
        border-color: #00D4FF;
    }
    .kpi-value {
        font-size: 2.5rem;
        font-weight: 800;
        background: linear-gradient(135deg, #00D4FF, #4A9EFF);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        line-height: 1.2;
    }
    .kpi-label {
        color: #94A3B8;
        font-size: 0.85rem;
        text-transform: uppercase;
        letter-spacing: 1.5px;
        margin-top: 8px;
    }
    .kpi-delta {
        font-size: 0.8rem;
        margin-top: 4px;
    }
    .kpi-delta.up { color: #FF4444; }
    .kpi-delta.down { color: #00E676; }

    /* ── Section Headers ─────────────────────────────────── */
    .section-header {
        font-size: 1.3rem;
        font-weight: 700;
        color: #FAFAFA;
        border-left: 4px solid #00D4FF;
        padding-left: 12px;
        margin: 24px 0 16px 0;
    }

    /* ── Status Badge ────────────────────────────────────── */
    .badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.5px;
    }
    .badge-critical { background: #FF4444; color: white; }
    .badge-high { background: #FF8C00; color: white; }
    .badge-medium { background: #FFD700; color: #1A1F2E; }
    .badge-low { background: #00CED1; color: #1A1F2E; }

    /* ── Hide Streamlit branding ─────────────────────────── */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}
    </style>
    """, unsafe_allow_html=True)


def kpi_card(value, label, delta=None, delta_direction="up", icon="📊"):
    """Render a premium KPI card."""
    delta_html = ""
    if delta is not None:
        cls = "up" if delta_direction == "up" else "down"
        arrow = "↑" if delta_direction == "up" else "↓"
        delta_html = f'<div class="kpi-delta {cls}">{arrow} {delta}</div>'

    st.markdown(f"""
    <div class="kpi-card">
        <div style="font-size: 1.5rem; margin-bottom: 8px;">{icon}</div>
        <div class="kpi-value">{value}</div>
        <div class="kpi-label">{label}</div>
        {delta_html}
    </div>
    """, unsafe_allow_html=True)


def section_header(title, icon=""):
    """Render a styled section header."""
    st.markdown(f'<div class="section-header">{icon} {title}</div>',
                unsafe_allow_html=True)


# ── Chart Templates ──────────────────────────────────────────────

def chart_layout(fig, title="", height=400):
    """Apply consistent dark theme layout to Plotly figures."""
    fig.update_layout(
        title=dict(text=title, font=dict(size=16, color=COLORS["text_primary"])),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=COLORS["text_secondary"], size=12),
        height=height,
        margin=dict(l=40, r=20, t=50, b=40),
        legend=dict(
            bgcolor="rgba(26, 31, 46, 0.8)",
            bordercolor=COLORS["border"],
            font=dict(color=COLORS["text_primary"]),
        ),
        xaxis=dict(
            gridcolor="rgba(45, 55, 72, 0.3)",
            zerolinecolor=COLORS["border"],
        ),
        yaxis=dict(
            gridcolor="rgba(45, 55, 72, 0.3)",
            zerolinecolor=COLORS["border"],
        ),
    )
    return fig


def timeline_chart(df: pd.DataFrame, time_col: str, value_col: str,
                   color_col: str = None, title: str = "Event Timeline"):
    """Create a time-series area chart."""
    if color_col:
        fig = px.area(df, x=time_col, y=value_col, color=color_col,
                      color_discrete_sequence=CATEGORY_COLORS)
    else:
        fig = px.area(df, x=time_col, y=value_col,
                      color_discrete_sequence=[COLORS["accent_cyan"]])

    fig.update_traces(line_width=2, fillcolor="rgba(0, 212, 255, 0.1)")
    return chart_layout(fig, title)


def donut_chart(df: pd.DataFrame, names_col: str, values_col: str,
                title: str = "", colors=None):
    """Create a donut chart."""
    fig = go.Figure(data=[go.Pie(
        labels=df[names_col],
        values=df[values_col],
        hole=0.55,
        marker=dict(colors=colors or CATEGORY_COLORS),
        textinfo="label+percent",
        textfont=dict(size=11, color="white"),
        hovertemplate="<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>",
    )])
    return chart_layout(fig, title, height=350)


def bar_chart(df: pd.DataFrame, x_col: str, y_col: str,
              color_col: str = None, title: str = "", horizontal: bool = False):
    """Create a styled bar chart."""
    if horizontal:
        fig = px.bar(df, y=x_col, x=y_col, color=color_col,
                     orientation="h", color_discrete_sequence=CATEGORY_COLORS)
    else:
        fig = px.bar(df, x=x_col, y=y_col, color=color_col,
                     color_discrete_sequence=CATEGORY_COLORS)

    fig.update_traces(marker_line_width=0, opacity=0.9)
    return chart_layout(fig, title)


def heatmap_chart(df: pd.DataFrame, x_col: str, y_col: str, z_col: str,
                  title: str = ""):
    """Create a heatmap chart."""
    pivot = df.pivot_table(values=z_col, index=y_col, columns=x_col, aggfunc="sum")
    fig = go.Figure(data=go.Heatmap(
        z=pivot.values,
        x=pivot.columns.tolist(),
        y=pivot.index.tolist(),
        colorscale=[[0, "#0E1117"], [0.5, "#4A9EFF"], [1, "#FF4444"]],
        hovertemplate="<b>%{y}</b> × %{x}<br>Events: %{z}<extra></extra>",
    ))
    return chart_layout(fig, title, height=450)


def gauge_chart(value: float, title: str = "", max_val: float = 100):
    """Create a circular gauge chart."""
    color = "#00E676" if value < 50 else "#FFD700" if value < 80 else "#FF4444"
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=value,
        title=dict(text=title, font=dict(size=14, color=COLORS["text_primary"])),
        number=dict(font=dict(size=28, color=color)),
        gauge=dict(
            axis=dict(range=[0, max_val], tickcolor=COLORS["text_secondary"]),
            bar=dict(color=color),
            bgcolor=COLORS["bg_card"],
            borderwidth=2,
            bordercolor=COLORS["border"],
            steps=[
                {"range": [0, max_val * 0.5], "color": "rgba(0, 230, 118, 0.1)"},
                {"range": [max_val * 0.5, max_val * 0.8], "color": "rgba(255, 215, 0, 0.1)"},
                {"range": [max_val * 0.8, max_val], "color": "rgba(255, 68, 68, 0.1)"},
            ],
        ),
    ))
    return chart_layout(fig, height=250)
