"""
ETL Transform Layer — Normalization, enrichment, and deduplication.

Transforms raw parsed log records into a canonical schema
ready for warehouse loading.
"""

import hashlib
import json
import logging
import re
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

# ── Threat keyword classifier ────────────────────────────────────
THREAT_KEYWORDS = {
    "brute force":      {"category": "Intrusion",     "threat_name": "Brute Force SSH",          "risk_base": 75},
    "failed password":  {"category": "Intrusion",     "threat_name": "Brute Force SSH",          "risk_base": 70},
    "phishing":         {"category": "Phishing",      "threat_name": "Phishing Email",           "risk_base": 80},
    "malware":          {"category": "Malware",       "threat_name": "Malware Detected",         "risk_base": 85},
    "ransomware":       {"category": "Malware",       "threat_name": "Ransomware Deployment",    "risk_base": 95},
    "sql injection":    {"category": "Intrusion",     "threat_name": "SQL Injection Attempt",    "risk_base": 85},
    "ddos":             {"category": "DDoS",          "threat_name": "DDoS Attack",              "risk_base": 90},
    "lateral movement": {"category": "Intrusion",     "threat_name": "Lateral Movement via RDP", "risk_base": 70},
    "c2":               {"category": "Malware",       "threat_name": "Malware C2 Communication", "risk_base": 85},
    "exfiltration":     {"category": "Exfiltration",  "threat_name": "Data Exfiltration",        "risk_base": 90},
    "port scan":        {"category": "Reconnaissance","threat_name": "Port Scan Detected",       "risk_base": 40},
    "privilege escalat":{"category": "Intrusion",     "threat_name": "Privilege Escalation",     "risk_base": 80},
    "powershell":       {"category": "Execution",     "threat_name": "PowerShell Execution",     "risk_base": 60},
    "unauthorized":     {"category": "Intrusion",     "threat_name": "Unauthorized Access",      "risk_base": 65},
    "firewall":         {"category": "Defense Evasion","threat_name": "Firewall Rule Disabled",   "risk_base": 50},
}

# ── Severity classifier ──────────────────────────────────────────
SEVERITY_MAP = {
    range(0, 30):   "Info",
    range(30, 50):  "Low",
    range(50, 70):  "Medium",
    range(70, 85):  "High",
    range(85, 101): "Critical",
}

# ── IP extraction regex ──────────────────────────────────────────
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def classify_severity(risk_score: float) -> str:
    """Map a risk score (0-100) to a severity level."""
    score = int(risk_score)
    for score_range, label in SEVERITY_MAP.items():
        if score in score_range:
            return label
    return "Info"


def classify_threat(message: str) -> dict:
    """Classify threat based on keyword matching in message text."""
    message_lower = (message or "").lower()
    for keyword, info in THREAT_KEYWORDS.items():
        if keyword in message_lower:
            return info.copy()
    return {"category": "Unknown", "threat_name": "Unclassified Event", "risk_base": 20}


def extract_ips(text: str) -> list[str]:
    """Extract all IPv4 addresses from a text string."""
    return IP_PATTERN.findall(text or "")


def generate_dedup_key(record: dict) -> str:
    """Generate a hash key for deduplication based on core fields."""
    key_fields = [
        record.get("source_ip", ""),
        record.get("dest_ip", ""),
        record.get("threat_category", ""),
        record.get("event_minute", ""),
    ]
    key_str = "|".join(str(f) for f in key_fields)
    return hashlib.md5(key_str.encode()).hexdigest()


def normalize_timestamp(raw_ts: str | None) -> datetime | None:
    """Attempt to parse various timestamp formats into datetime."""
    if raw_ts is None:
        return None
    if isinstance(raw_ts, datetime):
        return raw_ts

    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",      # ISO 8601 with microseconds
        "%Y-%m-%dT%H:%M:%SZ",          # ISO 8601
        "%Y-%m-%dT%H:%M:%S%z",         # ISO 8601 with timezone
        "%Y-%m-%d %H:%M:%S",           # Standard datetime
        "%b %d %H:%M:%S",              # Syslog (RFC 3164)
        "%Y/%m/%d %H:%M:%S",           # Slash format
        "%d/%b/%Y:%H:%M:%S %z",        # Apache access log
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(raw_ts.strip(), fmt)
            # Syslog format doesn't include year
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt
        except (ValueError, TypeError):
            continue

    logger.warning("Could not parse timestamp: %s", raw_ts)
    return datetime.now()


def enrich_geo(ip: str) -> dict:
    """
    Stub for GeoIP enrichment.
    In production, use MaxMind GeoIP2 database.
    """
    # Simulated GeoIP lookup
    private_ranges = ["10.", "172.16.", "192.168.", "127."]
    if any(ip.startswith(prefix) for prefix in private_ranges):
        return {"geo_country": "Internal", "geo_city": "Private Network", "is_external": False}
    return {"geo_country": "Unknown", "geo_city": "Unknown", "is_external": True}


def enrich_threat_intel(indicator: str) -> dict:
    """
    Stub for threat intelligence enrichment.
    In production, query STIX/TAXII feeds, VirusTotal, AbuseIPDB.
    """
    return {"threat_intel_match": False, "threat_intel_source": None}


def transform_record(raw: dict) -> dict:
    """Transform a single raw log record into canonical format."""
    # Extract message and metadata
    message = raw.get("message", raw.get("msg", ""))
    raw_log = raw.get("raw_log", json.dumps(raw))

    # Classify threat
    threat_info = classify_threat(message)

    # Extract IPs
    ips = extract_ips(raw_log)
    source_ip = raw.get("source_ip", raw.get("hostname", ips[0] if ips else "0.0.0.0"))
    dest_ip = raw.get("dest_ip", ips[1] if len(ips) > 1 else "0.0.0.0")

    # Normalize timestamp
    ts_raw = raw.get("timestamp", raw.get("event_time", raw.get("@timestamp")))
    event_ts = normalize_timestamp(ts_raw)

    # Compute risk score
    risk_score = float(raw.get("risk_score", threat_info.get("risk_base", 20)))

    # Build canonical record
    canonical = {
        "event_timestamp": event_ts,
        "event_minute": event_ts.strftime("%Y-%m-%d %H:%M") if event_ts else None,
        "source_ip": source_ip,
        "source_hostname": raw.get("hostname", raw.get("computer", "")),
        "source_type": raw.get("source_type", "unknown"),
        "dest_ip": dest_ip,
        "dest_port": raw.get("dest_port", raw.get("port")),
        "protocol": raw.get("protocol", "TCP"),
        "threat_name": threat_info["threat_name"],
        "threat_category": threat_info["category"],
        "severity_level": classify_severity(risk_score),
        "risk_score": round(risk_score, 2),
        "event_type": raw.get("event_type", "log"),
        "event_action": raw.get("action", raw.get("event_action", "detected")),
        "event_outcome": raw.get("outcome", raw.get("event_outcome", "unknown")),
        "username": raw.get("username", raw.get("user", "")),
        "bytes_in": int(raw.get("bytes_in", 0)),
        "bytes_out": int(raw.get("bytes_out", 0)),
        "packet_count": int(raw.get("packets", 0)),
        "duration_ms": int(raw.get("duration_ms", raw.get("duration", 0))),
        "raw_log": raw_log,
        "parsed_payload": json.dumps({
            k: v for k, v in raw.items()
            if k not in ("raw_log", "source_file", "line_number")
        }),
        "source_file": raw.get("source_file", ""),
        "format": raw.get("format", "unknown"),
    }

    # GeoIP enrichment
    geo = enrich_geo(dest_ip)
    canonical.update(geo)

    # Deduplication key
    canonical["dedup_key"] = generate_dedup_key(canonical)

    return canonical


def transform_batch(records: list[dict]) -> list[dict]:
    """Transform a batch of raw records, removing duplicates."""
    seen_keys = set()
    results = []

    for raw in records:
        try:
            transformed = transform_record(raw)
            dedup_key = transformed["dedup_key"]

            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                results.append(transformed)
            else:
                logger.debug("Duplicate filtered: %s", dedup_key)
        except Exception as e:
            logger.error("Transform error: %s — record: %s", e, str(raw)[:200])

    logger.info("Transformed %d → %d records (%d duplicates removed)",
                len(records), len(results), len(records) - len(results))
    return results
