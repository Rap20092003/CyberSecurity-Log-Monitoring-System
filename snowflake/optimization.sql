-- ============================================================
-- Cybersecurity Log Monitoring System
-- SNOWFLAKE OPTIMIZATION — Clustering, caching, search, scaling
-- ============================================================

USE DATABASE SECURITY_DW;

-- ============================================================
-- 1. CLUSTERING KEYS — Optimize micro-partition pruning
-- ============================================================
USE SCHEMA CURATED;

-- Cluster by frequently filtered columns
ALTER TABLE fact_security_events
    CLUSTER BY (event_timestamp::DATE, severity_id);

-- Monitor clustering efficiency
SELECT SYSTEM$CLUSTERING_INFORMATION('fact_security_events');
SELECT SYSTEM$CLUSTERING_DEPTH('fact_security_events');

-- Re-cluster if depth exceeds threshold
-- ALTER TABLE fact_security_events RECLUSTER;

-- ============================================================
-- 2. SEARCH OPTIMIZATION SERVICE
-- ============================================================

-- Enable search optimization for point lookups
ALTER TABLE fact_security_events ADD SEARCH OPTIMIZATION;

-- Optimize for specific columns
ALTER TABLE fact_security_events ADD SEARCH OPTIMIZATION
    ON EQUALITY(event_type, event_action);

-- Optimize for VARIANT field searches
ALTER TABLE fact_security_events ADD SEARCH OPTIMIZATION
    ON EQUALITY(parsed_payload);

-- Check search optimization status
-- DESCRIBE SEARCH OPTIMIZATION ON fact_security_events;

-- ============================================================
-- 3. RESULT SET CACHING
-- ============================================================

-- Enable result caching (default: ON)
ALTER SESSION SET USE_CACHED_RESULT = TRUE;

-- Cached results are reused when:
-- 1. Same query text
-- 2. Same role/warehouse
-- 3. Underlying data hasn't changed
-- 4. Within 24-hour cache window

-- Example: This repeated query will hit cache
SELECT
    DATE_TRUNC('hour', event_timestamp) AS event_hour,
    COUNT(*) AS event_count,
    AVG(risk_score) AS avg_risk
FROM fact_security_events
WHERE event_timestamp >= DATEADD('day', -7, CURRENT_TIMESTAMP())
GROUP BY 1
ORDER BY 1;

-- ============================================================
-- 4. MATERIALIZED VIEWS (Snowflake Enterprise feature)
-- ============================================================

-- Auto-maintained materialized view for dashboard
CREATE OR REPLACE MATERIALIZED VIEW ANALYTICS.mv_severity_daily AS
SELECT
    event_timestamp::DATE AS event_date,
    severity_id,
    COUNT(*) AS event_count,
    AVG(risk_score) AS avg_risk,
    SUM(bytes_in) AS total_bytes
FROM CURATED.fact_security_events
GROUP BY 1, 2;

-- ============================================================
-- 5. WAREHOUSE SCALING STRATEGIES
-- ============================================================

-- Multi-cluster warehouse for concurrent queries
ALTER WAREHOUSE SECURITY_WH SET
    MIN_CLUSTER_COUNT = 1
    MAX_CLUSTER_COUNT = 4
    SCALING_POLICY = 'STANDARD';

-- Query acceleration for ad-hoc analytics
ALTER WAREHOUSE SECURITY_WH SET
    ENABLE_QUERY_ACCELERATION = TRUE
    QUERY_ACCELERATION_MAX_SCALE_FACTOR = 8;

-- Resource monitors to control costs
CREATE OR REPLACE RESOURCE MONITOR security_monitor
    WITH CREDIT_QUOTA = 100
    FREQUENCY = MONTHLY
    START_TIMESTAMP = IMMEDIATELY
    TRIGGERS
        ON 75 PERCENT DO NOTIFY
        ON 90 PERCENT DO NOTIFY
        ON 100 PERCENT DO SUSPEND;

ALTER WAREHOUSE SECURITY_WH SET RESOURCE_MONITOR = security_monitor;

-- ============================================================
-- 6. QUERY PROFILING
-- ============================================================

-- Use EXPLAIN to understand query planning
EXPLAIN
SELECT f.*, t.threat_name, t.mitre_tactic_name
FROM CURATED.fact_security_events f
JOIN CURATED.dim_threat t ON f.threat_id = t.threat_id
WHERE f.event_timestamp >= DATEADD('day', -1, CURRENT_TIMESTAMP())
  AND f.severity_id = 5;

-- Query history for performance monitoring
SELECT
    query_id,
    query_text,
    total_elapsed_time / 1000 AS elapsed_seconds,
    bytes_scanned / (1024*1024*1024) AS gb_scanned,
    partitions_scanned,
    partitions_total,
    ROUND(partitions_scanned / NULLIF(partitions_total, 0) * 100, 2)
        AS partition_scan_pct
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE warehouse_name = 'SECURITY_WH'
  AND start_time >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
ORDER BY total_elapsed_time DESC
LIMIT 20;
