-- ============================================================
-- Cybersecurity Log Monitoring System
-- COMMON TABLE EXPRESSIONS (CTEs) — Advanced Query Patterns
-- ============================================================

-- ============================================================
-- 1. RECURSIVE CTE: Trace lateral movement chains
-- Follows attacker path from an initial compromised host
-- through successive lateral movements.
-- ============================================================
WITH RECURSIVE lateral_movement_chain AS (
    -- Base case: initial compromise event
    SELECT
        f.event_id,
        s.source_ip         AS attack_origin,
        d.dest_ip           AS target_host,
        t.threat_name,
        f.event_timestamp,
        1                   AS hop_number,
        ARRAY[s.source_ip::TEXT] AS path
    FROM fact_security_events f
    JOIN dim_source s      ON f.source_id = s.source_id
    JOIN dim_destination d ON f.destination_id = d.destination_id
    JOIN dim_threat t      ON f.threat_id = t.threat_id
    WHERE t.threat_category = 'Intrusion'
      AND t.threat_subcategory = 'Lateral Movement'
      AND f.event_timestamp >= NOW() - INTERVAL '7 days'

    UNION ALL

    -- Recursive step: follow the chain where previous target becomes new source
    SELECT
        f.event_id,
        lmc.attack_origin,
        d.dest_ip           AS target_host,
        t.threat_name,
        f.event_timestamp,
        lmc.hop_number + 1,
        lmc.path || s.source_ip::TEXT
    FROM fact_security_events f
    JOIN dim_source s      ON f.source_id = s.source_id
    JOIN dim_destination d ON f.destination_id = d.destination_id
    JOIN dim_threat t      ON f.threat_id = t.threat_id
    JOIN lateral_movement_chain lmc
        ON s.source_ip::TEXT = lmc.target_host::TEXT
        AND f.event_timestamp > lmc.event_timestamp
        AND f.event_timestamp < lmc.event_timestamp + INTERVAL '2 hours'
    WHERE lmc.hop_number < 10  -- prevent infinite recursion
      AND NOT s.source_ip::TEXT = ANY(lmc.path)  -- prevent cycles
)
SELECT
    attack_origin,
    target_host,
    hop_number,
    threat_name,
    event_timestamp,
    path
FROM lateral_movement_chain
ORDER BY attack_origin, hop_number;


-- ============================================================
-- 2. MULTI-LEVEL CTE: Threat correlation across multiple sources
-- Identifies coordinated attacks by correlating events from
-- different sources within a time window.
-- ============================================================
WITH
-- Step 1: Get high-severity events from the last 24 hours
recent_high_severity AS (
    SELECT
        f.event_id,
        f.event_timestamp,
        s.source_ip,
        s.hostname AS source_host,
        d.dest_ip,
        d.dest_hostname,
        t.threat_name,
        t.threat_category,
        t.mitre_tactic_name,
        sev.severity_level,
        f.risk_score
    FROM fact_security_events f
    JOIN dim_source s      ON f.source_id = s.source_id
    JOIN dim_destination d ON f.destination_id = d.destination_id
    JOIN dim_threat t      ON f.threat_id = t.threat_id
    JOIN dim_severity sev  ON f.severity_id = sev.severity_id
    WHERE sev.severity_code >= 4  -- High and Critical
      AND f.event_timestamp >= NOW() - INTERVAL '24 hours'
),

-- Step 2: Identify targets hit by multiple distinct threat types
multi_vector_targets AS (
    SELECT
        dest_ip,
        dest_hostname,
        COUNT(DISTINCT threat_category) AS distinct_threat_types,
        COUNT(DISTINCT source_ip)       AS distinct_sources,
        COUNT(*)                        AS total_events,
        AVG(risk_score)                 AS avg_risk_score,
        MIN(event_timestamp)            AS first_event,
        MAX(event_timestamp)            AS last_event,
        ARRAY_AGG(DISTINCT threat_category) AS threat_categories,
        ARRAY_AGG(DISTINCT mitre_tactic_name) AS mitre_tactics
    FROM recent_high_severity
    GROUP BY dest_ip, dest_hostname
    HAVING COUNT(DISTINCT threat_category) >= 2
),

-- Step 3: Classify the correlation severity
correlated_attacks AS (
    SELECT
        *,
        CASE
            WHEN distinct_threat_types >= 4 THEN 'CRITICAL — Multi-Vector Attack'
            WHEN distinct_threat_types >= 3 THEN 'HIGH — Coordinated Campaign'
            WHEN distinct_threat_types >= 2 THEN 'MEDIUM — Potential Correlation'
        END AS correlation_assessment,
        last_event - first_event AS attack_duration
    FROM multi_vector_targets
)
SELECT * FROM correlated_attacks
ORDER BY distinct_threat_types DESC, avg_risk_score DESC;


-- ============================================================
-- 3. CTE: Deduplication with ROW_NUMBER
-- Removes duplicate log entries keeping only the first occurrence.
-- ============================================================
WITH ranked_events AS (
    SELECT
        f.*,
        ROW_NUMBER() OVER (
            PARTITION BY
                f.source_id,
                f.destination_id,
                f.threat_id,
                DATE_TRUNC('minute', f.event_timestamp)
            ORDER BY f.event_timestamp ASC
        ) AS rn
    FROM fact_security_events f
    WHERE f.event_timestamp >= NOW() - INTERVAL '24 hours'
)
SELECT *
FROM ranked_events
WHERE rn = 1
ORDER BY event_timestamp DESC;


-- ============================================================
-- 4. CTE: Top-N threats per category with running totals
-- ============================================================
WITH threat_counts AS (
    SELECT
        t.threat_category,
        t.threat_name,
        COUNT(*) AS event_count,
        AVG(f.risk_score) AS avg_risk
    FROM fact_security_events f
    JOIN dim_threat t ON f.threat_id = t.threat_id
    WHERE f.event_timestamp >= NOW() - INTERVAL '30 days'
    GROUP BY t.threat_category, t.threat_name
),
ranked_threats AS (
    SELECT
        *,
        ROW_NUMBER() OVER (
            PARTITION BY threat_category
            ORDER BY event_count DESC
        ) AS category_rank,
        SUM(event_count) OVER (
            PARTITION BY threat_category
            ORDER BY event_count DESC
        ) AS running_total
    FROM threat_counts
)
SELECT
    threat_category,
    threat_name,
    event_count,
    ROUND(avg_risk, 2) AS avg_risk,
    category_rank,
    running_total
FROM ranked_threats
WHERE category_rank <= 5
ORDER BY threat_category, category_rank;
