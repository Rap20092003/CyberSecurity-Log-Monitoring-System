"""
Mock Data Generator — Realistic security event data for dashboard demos.
"""

import random
from datetime import datetime, timedelta
import pandas as pd
import numpy as np


def generate_mock_events(n: int = 2000, days_back: int = 30) -> pd.DataFrame:
    """Generate n synthetic security events over the past days_back days."""
    np.random.seed(42)
    random.seed(42)

    threat_profiles = [
        {"name": "Brute Force SSH",          "category": "Intrusion",      "risk_base": 75,  "weight": 25},
        {"name": "SQL Injection Attempt",    "category": "Intrusion",      "risk_base": 85,  "weight": 12},
        {"name": "DDoS Attack",              "category": "DDoS",           "risk_base": 90,  "weight": 8},
        {"name": "Malware C2 Communication", "category": "Malware",        "risk_base": 88,  "weight": 10},
        {"name": "Ransomware Deployment",    "category": "Malware",        "risk_base": 95,  "weight": 5},
        {"name": "Phishing Email",           "category": "Phishing",       "risk_base": 80,  "weight": 15},
        {"name": "Port Scan Detected",       "category": "Reconnaissance", "risk_base": 35,  "weight": 20},
        {"name": "Lateral Movement via RDP", "category": "Intrusion",      "risk_base": 72,  "weight": 8},
        {"name": "Data Exfiltration",        "category": "Exfiltration",   "risk_base": 92,  "weight": 4},
        {"name": "Privilege Escalation",     "category": "Intrusion",      "risk_base": 82,  "weight": 7},
        {"name": "DNS Tunneling",            "category": "Exfiltration",   "risk_base": 78,  "weight": 5},
        {"name": "PowerShell Execution",     "category": "Execution",      "risk_base": 60,  "weight": 10},
        {"name": "Unauthorized VPN Access",  "category": "Intrusion",      "risk_base": 65,  "weight": 6},
        {"name": "Firewall Rule Disabled",   "category": "Defense Evasion","risk_base": 55,  "weight": 3},
    ]

    severities = [
        {"name": "Critical", "code": 5, "color": "#FF4444"},
        {"name": "High",     "code": 4, "color": "#FF8C00"},
        {"name": "Medium",   "code": 3, "color": "#FFD700"},
        {"name": "Low",      "code": 2, "color": "#00CED1"},
        {"name": "Info",     "code": 1, "color": "#6C757D"},
    ]

    source_ips = [
        "185.220.101.1", "45.33.32.156", "103.224.182.1", "23.128.248.1",
        "91.219.237.5", "198.51.100.42", "104.18.32.7", "172.67.188.1",
        "10.0.4.50", "10.0.4.51", "10.0.4.52", "10.0.3.100",
        "192.168.1.100", "192.168.1.101", "10.0.6.1",
    ]

    dest_ips = [
        "10.0.1.1", "10.0.3.100", "10.0.3.101", "10.0.5.1",
        "10.0.6.1", "10.0.7.1", "10.0.10.50",
    ]

    usernames = [
        "admin", "root", "dev.patel", "dev.kim", "analyst.taylor",
        "hr.williams", "ops.johnson", "sa", "", "svc_etl", "svc_backup",
    ]

    source_types = ["firewall", "ids", "endpoint", "cloud", "email", "database"]
    actions = ["blocked", "detected", "allowed", "quarantined"]
    outcomes = ["failure", "success", "unknown"]
    protocols = ["TCP", "UDP", "HTTP", "HTTPS", "SSH", "RDP", "DNS", "SMTP"]

    mitre_tactics = [
        ("TA0001", "Initial Access"),
        ("TA0002", "Execution"),
        ("TA0003", "Persistence"),
        ("TA0004", "Privilege Escalation"),
        ("TA0005", "Defense Evasion"),
        ("TA0006", "Credential Access"),
        ("TA0007", "Discovery"),
        ("TA0008", "Lateral Movement"),
        ("TA0009", "Collection"),
        ("TA0010", "Exfiltration"),
        ("TA0011", "Command and Control"),
        ("TA0040", "Impact"),
    ]

    # Generate timestamps with realistic patterns (more events during work hours)
    now = datetime.now()
    start = now - timedelta(days=days_back)
    records = []

    weights = [t["weight"] for t in threat_profiles]
    total_weight = sum(weights)
    probs = [w / total_weight for w in weights]

    for i in range(n):
        # Time distribution: more events during business hours
        ts = start + timedelta(seconds=random.randint(0, days_back * 86400))
        hour = ts.hour
        # Increase event density during 8am-6pm
        if 8 <= hour <= 18:
            if random.random() < 0.3:
                ts = ts.replace(hour=random.randint(8, 18))

        # Select threat profile
        threat = random.choices(threat_profiles, weights=weights, k=1)[0]

        # Risk score with noise
        risk = threat["risk_base"] + random.gauss(0, 8)
        risk = max(0, min(100, risk))

        # Severity from risk
        if risk >= 85:
            sev = severities[0]   # Critical
        elif risk >= 70:
            sev = severities[1]   # High
        elif risk >= 50:
            sev = severities[2]   # Medium
        elif risk >= 30:
            sev = severities[3]   # Low
        else:
            sev = severities[4]   # Info

        # MITRE mapping
        tactic = random.choice(mitre_tactics)

        records.append({
            "event_id": i + 1,
            "event_timestamp": ts,
            "source_ip": random.choice(source_ips),
            "dest_ip": random.choice(dest_ips),
            "dest_port": random.choice([22, 80, 443, 3389, 5432, 8080, 25, 53, 4444]),
            "protocol": random.choice(protocols),
            "source_type": random.choice(source_types),
            "threat_name": threat["name"],
            "threat_category": threat["category"],
            "severity_name": sev["name"],
            "severity_code": sev["code"],
            "severity_color": sev["color"],
            "risk_score": round(risk, 2),
            "event_action": random.choice(actions),
            "event_outcome": random.choice(outcomes),
            "username": random.choice(usernames),
            "bytes_in": random.randint(64, 500000),
            "bytes_out": random.randint(0, 100000),
            "duration_ms": random.randint(10, 120000),
            "mitre_tactic_id": tactic[0],
            "mitre_tactic_name": tactic[1],
        })

    df = pd.DataFrame(records)
    df["event_timestamp"] = pd.to_datetime(df["event_timestamp"])
    df = df.sort_values("event_timestamp").reset_index(drop=True)
    return df


def generate_kpi_data(df: pd.DataFrame) -> dict:
    """Compute dashboard KPIs from event data."""
    now = datetime.now()
    last_24h = df[df["event_timestamp"] >= now - timedelta(hours=24)]
    prev_24h = df[
        (df["event_timestamp"] >= now - timedelta(hours=48)) &
        (df["event_timestamp"] < now - timedelta(hours=24))
    ]

    return {
        "total_events": len(df),
        "events_24h": len(last_24h),
        "events_prev_24h": len(prev_24h),
        "critical_events": len(df[df["severity_name"] == "Critical"]),
        "high_events": len(df[df["severity_name"] == "High"]),
        "blocked_pct": round(len(df[df["event_action"] == "blocked"]) / max(len(df), 1) * 100, 1),
        "avg_risk": round(df["risk_score"].mean(), 1),
        "unique_sources": df["source_ip"].nunique(),
        "unique_threats": df["threat_name"].nunique(),
        "top_threat": df["threat_name"].value_counts().index[0] if len(df) > 0 else "N/A",
    }
