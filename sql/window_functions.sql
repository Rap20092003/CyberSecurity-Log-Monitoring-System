-- ============================================================
-- Cybersecurity Log Monitoring System
-- WINDOW FUNCTIONS — Anomaly Detection & Trend Analysis
-- ============================================================

-- ============================================================
-- 1. LAG/LEAD: Detect rapid-fire login attempts
-- Flags sessions where successive failed logins occur within
-- 5 seconds (brute-force signature).
-- ============================================================
SELECT
    f.event_id,
    u.username,
    s.source_ip,
    f.event_timestamp,
    f.event_outcome,
    LAG(f.event_timestamp)  OVER w AS prev_attempt_time,
    LEAD(f.event_timestamp) OVER w AS next_attempt_time,
    EXTRACT(EPOCH FROM f.event_timestamp
        - LAG(f.event_timestamp) OVER w) AS seconds_since_prev,
    CASE
        WHEN EXTRACT(EPOCH FROM f.event_timestamp
            - LAG(f.event_timestamp) OVER w) < 5
        THEN 'BRUTE_FORCE_SUSPECTED'
        ELSE 'NORMAL'
    END AS rapid_fire_flag,
    COUNT(*) OVER (
        PARTITION BY u.username, s.source_ip
        ORDER BY f.event_timestamp
        RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
    ) AS attempts_last_5min
FROM fact_security_events f
JOIN dim_user u   ON f.user_id = u.user_id
JOIN dim_source s ON f.source_id = s.source_id
JOIN dim_threat t ON f.threat_id = t.threat_id
WHERE t.threat_category IN ('Intrusion', 'Credential Access')
  AND f.event_outcome = 'failure'
  AND f.event_timestamp >= NOW() - INTERVAL '24 hours'
WINDOW w AS (PARTITION BY u.username, s.source_ip ORDER BY f.event_timestamp)
ORDER BY u.username, f.event_timestamp;


-- ============================================================
-- 2. DENSE_RANK: Top-N most attacked hosts
-- Ranks hosts by event count across severity tiers.
-- ============================================================
SELECT
    d.dest_ip,
    d.dest_hostname,
    sev.severity_level,
    COUNT(*) AS attack_count,
    DENSE_RANK() OVER (
        ORDER BY COUNT(*) DESC
    ) AS overall_rank,
    DENSE_RANK() OVER (
        PARTITION BY sev.severity_level
        ORDER BY COUNT(*) DESC
    ) AS rank_within_severity,
    ROUND(
        COUNT(*)::DECIMAL / SUM(COUNT(*)) OVER () * 100, 2
    ) AS pct_of_total
FROM fact_security_events f
JOIN dim_destination d ON f.destination_id = d.destination_id
JOIN dim_severity sev  ON f.severity_id = sev.severity_id
WHERE f.event_timestamp >= NOW() - INTERVAL '7 days'
GROUP BY d.dest_ip, d.dest_hostname, sev.severity_level
ORDER BY attack_count DESC
LIMIT 50;


-- ============================================================
-- 3. Moving average: 7-day rolling severity per source
-- Detects gradual escalation in threat activity from a source.
-- ============================================================
WITH daily_severity AS (
    SELECT
        s.source_id,
        s.hostname,
        DATE_TRUNC('day', f.event_timestamp)::DATE AS event_date,
        AVG(sev.severity_code) AS avg_severity,
        COUNT(*) AS daily_event_count,
        MAX(sev.severity_code) AS max_severity
    FROM fact_security_events f
    JOIN dim_source s   ON f.source_id = s.source_id
    JOIN dim_severity sev ON f.severity_id = sev.severity_id
    WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
    GROUP BY s.source_id, s.hostname, DATE_TRUNC('day', f.event_timestamp)::DATE
)
SELECT
    source_id,
    hostname,
    event_date,
    ROUND(avg_severity, 2) AS daily_avg_severity,
    daily_event_count,
    ROUND(AVG(avg_severity) OVER (
        PARTITION BY source_id
        ORDER BY event_date
        ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
    ), 2) AS rolling_7day_avg_severity,
    ROUND(AVG(daily_event_count) OVER (
        PARTITION BY source_id
        ORDER BY event_date
        ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
    ), 0) AS rolling_7day_avg_count,
    CASE
        WHEN avg_severity > AVG(avg_severity) OVER (
            PARTITION BY source_id
            ORDER BY event_date
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ) * 1.5
        THEN '⚠ ESCALATION'
        ELSE 'NORMAL'
    END AS trend_flag
FROM daily_severity
ORDER BY source_id, event_date;


-- ============================================================
-- 4. Cumulative event counts per threat category
-- Shows how threats accumulate over time with percentiles.
-- ============================================================
SELECT
    t.threat_category,
    DATE_TRUNC('day', f.event_timestamp)::DATE AS event_date,
    COUNT(*) AS daily_count,
    SUM(COUNT(*)) OVER (
        PARTITION BY t.threat_category
        ORDER BY DATE_TRUNC('day', f.event_timestamp)::DATE
    ) AS cumulative_count,
    PERCENT_RANK() OVER (
        PARTITION BY t.threat_category
        ORDER BY COUNT(*)
    ) AS percentile_rank,
    NTILE(4) OVER (
        PARTITION BY t.threat_category
        ORDER BY COUNT(*)
    ) AS quartile
FROM fact_security_events f
JOIN dim_threat t ON f.threat_id = t.threat_id
WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
GROUP BY t.threat_category, DATE_TRUNC('day', f.event_timestamp)::DATE
ORDER BY t.threat_category, event_date;


-- ============================================================
-- 5. Session gap analysis: Detect unusual activity gaps
-- Identifies abnormal quiet periods that may indicate
-- evasion or system compromise.
-- ============================================================
WITH event_gaps AS (
    SELECT
        s.hostname,
        f.event_timestamp,
        LAG(f.event_timestamp) OVER (
            PARTITION BY s.source_id
            ORDER BY f.event_timestamp
        ) AS prev_event_time,
        EXTRACT(EPOCH FROM f.event_timestamp - LAG(f.event_timestamp) OVER (
            PARTITION BY s.source_id
            ORDER BY f.event_timestamp
        )) / 60.0 AS gap_minutes
    FROM fact_security_events f
    JOIN dim_source s ON f.source_id = s.source_id
    WHERE s.is_critical = TRUE
      AND f.event_timestamp >= NOW() - INTERVAL '7 days'
),
gap_stats AS (
    SELECT
        hostname,
        AVG(gap_minutes) AS avg_gap,
        STDDEV(gap_minutes) AS stddev_gap
    FROM event_gaps
    WHERE gap_minutes IS NOT NULL
    GROUP BY hostname
)
SELECT
    eg.hostname,
    eg.event_timestamp,
    ROUND(eg.gap_minutes, 2) AS gap_minutes,
    ROUND(gs.avg_gap, 2)     AS avg_gap_minutes,
    CASE
        WHEN eg.gap_minutes > gs.avg_gap + 3 * gs.stddev_gap
        THEN '🔴 ANOMALOUS GAP'
        WHEN eg.gap_minutes > gs.avg_gap + 2 * gs.stddev_gap
        THEN '🟡 UNUSUAL GAP'
        ELSE '🟢 NORMAL'
    END AS gap_assessment
FROM event_gaps eg
JOIN gap_stats gs ON eg.hostname = gs.hostname
WHERE eg.gap_minutes IS NOT NULL
ORDER BY eg.gap_minutes DESC
LIMIT 100;
