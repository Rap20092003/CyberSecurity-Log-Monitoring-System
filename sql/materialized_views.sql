-- ============================================================
-- Cybersecurity Log Monitoring System
-- MATERIALIZED VIEWS — Pre-aggregated Dashboard KPIs
-- ============================================================

-- ============================================================
-- 1. Hourly event summary for real-time dashboard
-- ============================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_event_summary AS
SELECT
    DATE_TRUNC('hour', f.event_timestamp)    AS event_hour,
    sev.severity_level,
    sev.severity_code,
    sev.color_hex,
    f.event_type,
    COUNT(*)                                  AS event_count,
    COUNT(DISTINCT f.source_id)               AS distinct_sources,
    COUNT(DISTINCT f.destination_id)           AS distinct_targets,
    AVG(f.risk_score)                         AS avg_risk_score,
    MAX(f.risk_score)                         AS max_risk_score,
    SUM(f.bytes_in + f.bytes_out)             AS total_bytes
FROM fact_security_events f
JOIN dim_severity sev ON f.severity_id = sev.severity_id
WHERE f.event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY DATE_TRUNC('hour', f.event_timestamp),
         sev.severity_level, sev.severity_code, sev.color_hex, f.event_type
WITH DATA;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_hourly_pk
    ON mv_hourly_event_summary (event_hour, severity_level, event_type);

-- ============================================================
-- 2. Daily threat category breakdown
-- ============================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_daily_threat_summary AS
SELECT
    DATE_TRUNC('day', f.event_timestamp)::DATE AS event_date,
    t.threat_category,
    t.threat_name,
    t.mitre_tactic_name,
    sev.severity_level,
    COUNT(*)                                   AS event_count,
    COUNT(DISTINCT f.source_id)                AS unique_sources,
    AVG(f.risk_score)                          AS avg_risk,
    SUM(CASE WHEN f.event_action = 'blocked' THEN 1 ELSE 0 END) AS blocked_count,
    SUM(CASE WHEN f.event_action = 'allowed' THEN 1 ELSE 0 END) AS allowed_count
FROM fact_security_events f
JOIN dim_threat t   ON f.threat_id = t.threat_id
JOIN dim_severity sev ON f.severity_id = sev.severity_id
WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
GROUP BY DATE_TRUNC('day', f.event_timestamp)::DATE,
         t.threat_category, t.threat_name, t.mitre_tactic_name, sev.severity_level
WITH DATA;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_daily_threat_pk
    ON mv_daily_threat_summary (event_date, threat_category, threat_name, severity_level);

-- ============================================================
-- 3. Top sources and destinations (attack surface)
-- ============================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_attack_surface AS
SELECT
    s.source_ip,
    s.hostname     AS source_host,
    s.source_type,
    d.dest_ip,
    d.dest_hostname,
    d.service_name,
    d.is_external,
    COUNT(*)                    AS connection_count,
    COUNT(DISTINCT t.threat_id) AS distinct_threats,
    MAX(sev.severity_code)      AS max_severity,
    AVG(f.risk_score)           AS avg_risk
FROM fact_security_events f
JOIN dim_source s      ON f.source_id = s.source_id
JOIN dim_destination d ON f.destination_id = d.destination_id
JOIN dim_threat t      ON f.threat_id = t.threat_id
JOIN dim_severity sev  ON f.severity_id = sev.severity_id
WHERE f.event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY s.source_ip, s.hostname, s.source_type,
         d.dest_ip, d.dest_hostname, d.service_name, d.is_external
WITH DATA;

-- ============================================================
-- 4. MITRE ATT&CK heatmap data
-- ============================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_mitre_heatmap AS
SELECT
    at.tactic_name,
    at.tactic_id,
    at.technique_name,
    at.mitre_technique_id,
    at.detection_difficulty,
    COUNT(*)                    AS event_count,
    COUNT(DISTINCT f.source_id) AS unique_sources,
    AVG(f.risk_score)           AS avg_risk_score
FROM fact_security_events f
JOIN dim_threat t              ON f.threat_id = t.threat_id
JOIN dim_attack_technique at   ON t.technique_id = at.technique_id
WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
GROUP BY at.tactic_name, at.tactic_id, at.technique_name,
         at.mitre_technique_id, at.detection_difficulty
WITH DATA;

-- ============================================================
-- 5. SLA compliance tracking
-- ============================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_sla_compliance AS
SELECT
    sev.severity_level,
    sev.sla_response_minutes,
    sev.sla_resolution_hours,
    COUNT(*) AS total_events,
    AVG(f.duration_ms / 60000.0) AS avg_response_minutes,
    SUM(CASE
        WHEN f.duration_ms / 60000.0 <= sev.sla_response_minutes THEN 1
        ELSE 0
    END) AS within_sla,
    ROUND(
        SUM(CASE WHEN f.duration_ms / 60000.0 <= sev.sla_response_minutes THEN 1 ELSE 0 END)::DECIMAL
        / NULLIF(COUNT(*), 0) * 100, 2
    ) AS sla_compliance_pct
FROM fact_security_events f
JOIN dim_severity sev ON f.severity_id = sev.severity_id
WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
GROUP BY sev.severity_level, sev.sla_response_minutes, sev.sla_resolution_hours
WITH DATA;

-- ============================================================
-- REFRESH SCHEDULE (call via pg_cron or Airflow)
-- ============================================================

-- Concurrent refresh (non-blocking) — requires unique index
-- REFRESH MATERIALIZED VIEW CONCURRENTLY mv_hourly_event_summary;
-- REFRESH MATERIALIZED VIEW CONCURRENTLY mv_daily_threat_summary;
-- REFRESH MATERIALIZED VIEW mv_attack_surface;
-- REFRESH MATERIALIZED VIEW mv_mitre_heatmap;
-- REFRESH MATERIALIZED VIEW mv_sla_compliance;
