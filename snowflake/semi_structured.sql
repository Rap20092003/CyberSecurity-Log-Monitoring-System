-- ============================================================
-- Cybersecurity Log Monitoring System
-- SNOWFLAKE SEMI-STRUCTURED DATA — VARIANT, FLATTEN, PARSE_JSON
-- ============================================================

USE DATABASE SECURITY_DW;

-- ============================================================
-- 1. PARSE_JSON — Ingest raw JSON payloads into VARIANT
-- ============================================================
USE SCHEMA RAW_LOGS;

-- Insert a raw JSON log into the landing table
INSERT INTO raw_security_events (source_system, log_format, raw_payload, raw_text)
SELECT
    'firewall',
    'json',
    PARSE_JSON('{
        "timestamp": "2026-02-23T10:15:01Z",
        "source": {"ip": "185.220.101.1", "port": 44321, "geo": {"country": "Russia", "city": "Moscow"}},
        "destination": {"ip": "10.0.1.1", "port": 22, "service": "ssh"},
        "threat": {
            "category": "brute_force",
            "mitre": {"tactic": "TA0006", "technique": "T1110", "subtechnique": "T1110.001"},
            "signatures": ["SIG-0042", "SIG-0099"],
            "indicators": [
                {"type": "ip", "value": "185.220.101.1", "confidence": 95},
                {"type": "hash", "value": "abc123def456", "confidence": 80}
            ]
        },
        "metadata": {"sensor": "fw-primary-01", "rule_id": "FW-RULE-2024-001"}
    }'),
    'Raw syslog entry for brute force detection';


-- ============================================================
-- 2. QUERYING VARIANT DATA — Dot notation and bracket notation
-- ============================================================
USE SCHEMA RAW_LOGS;

-- Access nested fields with dot notation
SELECT
    event_id,
    raw_payload:timestamp::TIMESTAMP_NTZ          AS event_time,
    raw_payload:source.ip::VARCHAR                 AS source_ip,
    raw_payload:source.port::INT                   AS source_port,
    raw_payload:source.geo.country::VARCHAR        AS source_country,
    raw_payload:destination.ip::VARCHAR            AS dest_ip,
    raw_payload:destination.port::INT              AS dest_port,
    raw_payload:destination.service::VARCHAR       AS dest_service,
    raw_payload:threat.category::VARCHAR           AS threat_category,
    raw_payload:threat.mitre.tactic::VARCHAR       AS mitre_tactic,
    raw_payload:threat.mitre.technique::VARCHAR    AS mitre_technique,
    raw_payload:metadata.sensor::VARCHAR           AS sensor_name
FROM raw_security_events
WHERE raw_payload:threat.category::VARCHAR = 'brute_force';


-- ============================================================
-- 3. FLATTEN — Explode arrays into rows
-- ============================================================

-- Flatten threat signatures (simple array)
SELECT
    e.event_id,
    e.raw_payload:source.ip::VARCHAR AS source_ip,
    sig.VALUE::VARCHAR               AS signature
FROM raw_security_events e,
LATERAL FLATTEN(input => e.raw_payload:threat.signatures) sig;

-- Flatten threat indicators (array of objects)
SELECT
    e.event_id,
    e.raw_payload:source.ip::VARCHAR       AS source_ip,
    ioc.VALUE:type::VARCHAR                AS indicator_type,
    ioc.VALUE:value::VARCHAR               AS indicator_value,
    ioc.VALUE:confidence::INT              AS confidence
FROM raw_security_events e,
LATERAL FLATTEN(input => e.raw_payload:threat.indicators) ioc
WHERE ioc.VALUE:confidence::INT >= 80;


-- ============================================================
-- 4. NESTED FLATTEN — Multi-level array explosion
-- ============================================================

-- Example: Logs containing multiple events with multiple tags
INSERT INTO raw_security_events (source_system, log_format, raw_payload)
SELECT 'batch_ingest', 'json', PARSE_JSON('{
    "batch_id": "BATCH-2026-001",
    "events": [
        {
            "id": "evt-001",
            "timestamp": "2026-02-23T10:00:00Z",
            "threat": "malware",
            "tags": ["critical", "apt", "nation-state"],
            "affected_systems": ["srv-web-01", "srv-db-01"]
        },
        {
            "id": "evt-002",
            "timestamp": "2026-02-23T10:05:00Z",
            "threat": "phishing",
            "tags": ["high", "email"],
            "affected_systems": ["ws-hr-001"]
        }
    ]
}');

-- Flatten events, then flatten tags within each event
SELECT
    e.raw_payload:batch_id::VARCHAR        AS batch_id,
    evt.VALUE:id::VARCHAR                  AS event_id,
    evt.VALUE:timestamp::TIMESTAMP_NTZ     AS event_time,
    evt.VALUE:threat::VARCHAR              AS threat_type,
    tag.VALUE::VARCHAR                     AS tag,
    sys.VALUE::VARCHAR                     AS affected_system
FROM raw_security_events e,
LATERAL FLATTEN(input => e.raw_payload:events) evt,
LATERAL FLATTEN(input => evt.VALUE:tags) tag,
LATERAL FLATTEN(input => evt.VALUE:affected_systems) sys
WHERE e.source_system = 'batch_ingest';


-- ============================================================
-- 5. OBJECT_CONSTRUCT — Build VARIANT from relational data
-- ============================================================
USE SCHEMA CURATED;

-- Construct enrichment VARIANT from multiple sources
SELECT
    f.event_id,
    OBJECT_CONSTRUCT(
        'geo', OBJECT_CONSTRUCT(
            'source_country', 'Russia',
            'source_city', 'Moscow',
            'dest_country', 'United States',
            'is_high_risk', TRUE
        ),
        'threat_intel', OBJECT_CONSTRUCT(
            'is_known_ioc', TRUE,
            'feed_source', 'AbuseIPDB',
            'threat_score', 95,
            'last_seen', CURRENT_TIMESTAMP()
        ),
        'mitre', OBJECT_CONSTRUCT(
            'tactic', 'Credential Access',
            'technique', 'Brute Force',
            'technique_id', 'T1110'
        )
    ) AS enrichment_data
FROM fact_security_events f
LIMIT 5;


-- ============================================================
-- 6. ARRAY FUNCTIONS — Working with array columns
-- ============================================================
USE SCHEMA CURATED;

-- Query threats with multiple CVEs
SELECT
    threat_id,
    threat_name,
    ARRAY_SIZE(cve_ids)          AS cve_count,
    ARRAY_TO_STRING(cve_ids, ', ') AS cve_list
FROM dim_threat
WHERE ARRAY_SIZE(cve_ids) > 1;

-- Check if a specific CVE exists in the array
SELECT *
FROM dim_threat
WHERE ARRAY_CONTAINS('CVE-2024-1234'::VARIANT, cve_ids);


-- ============================================================
-- 7. CURATED VIEW — Flatten for analytics
-- ============================================================
CREATE OR REPLACE VIEW ANALYTICS.v_enriched_events AS
SELECT
    f.event_id,
    f.event_timestamp,
    f.event_type,
    f.risk_score,
    f.parsed_payload:source.ip::VARCHAR           AS source_ip,
    f.parsed_payload:destination.ip::VARCHAR      AS dest_ip,
    f.parsed_payload:destination.port::INT        AS dest_port,
    f.enrichment_data:geo.source_country::VARCHAR AS source_country,
    f.enrichment_data:geo.is_high_risk::BOOLEAN   AS is_high_risk_geo,
    f.enrichment_data:threat_intel.is_known_ioc::BOOLEAN AS is_known_ioc,
    f.enrichment_data:mitre.tactic::VARCHAR       AS mitre_tactic,
    f.enrichment_data:mitre.technique::VARCHAR    AS mitre_technique,
    t.threat_name,
    t.threat_category
FROM fact_security_events f
LEFT JOIN dim_threat t ON f.threat_id = t.threat_id;
