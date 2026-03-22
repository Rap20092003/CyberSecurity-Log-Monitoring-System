-- ============================================================
-- Cybersecurity Log Monitoring System
-- SNOWFLAKE TIME TRAVEL — Point-in-time queries and recovery
-- ============================================================

USE DATABASE SECURITY_DW;
USE SCHEMA CURATED;

-- ============================================================
-- 1. QUERY DATA AT A SPECIFIC POINT IN TIME
-- ============================================================

-- Query events as they existed 1 hour ago
SELECT COUNT(*) AS event_count_1hr_ago
FROM fact_security_events
AT (OFFSET => -3600);

-- Query events at an exact timestamp
SELECT *
FROM fact_security_events
AT (TIMESTAMP => '2026-02-23 10:00:00'::TIMESTAMP_NTZ)
WHERE event_type = 'alert'
ORDER BY event_timestamp DESC
LIMIT 100;

-- ============================================================
-- 2. QUERY DATA BEFORE A SPECIFIC STATEMENT
-- Useful for recovering from accidental updates/deletes.
-- ============================================================

-- First, get the query ID of a problematic statement
-- (from QUERY_HISTORY or INFORMATION_SCHEMA)
-- SELECT query_id FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
-- WHERE query_text ILIKE '%UPDATE fact_security_events%'
-- ORDER BY start_time DESC LIMIT 1;

-- Then query data as it was BEFORE that statement executed
-- SELECT * FROM fact_security_events
-- BEFORE (STATEMENT => '<query_id_here>');

-- ============================================================
-- 3. COMPARE CURRENT DATA WITH HISTORICAL DATA
-- Detect unauthorized data modifications.
-- ============================================================

-- Find events that were modified in the last hour
SELECT
    current_data.event_id,
    current_data.risk_score       AS current_risk,
    historical.risk_score         AS previous_risk,
    current_data.is_false_positive AS current_fp,
    historical.is_false_positive  AS previous_fp
FROM fact_security_events AS current_data
JOIN fact_security_events AT (OFFSET => -3600) AS historical
    ON current_data.event_id = historical.event_id
WHERE current_data.risk_score != historical.risk_score
   OR current_data.is_false_positive != historical.is_false_positive;

-- Count of events added in the last 24 hours
SELECT
    (SELECT COUNT(*) FROM fact_security_events) -
    (SELECT COUNT(*) FROM fact_security_events AT (OFFSET => -86400))
    AS new_events_24h;

-- ============================================================
-- 4. RESTORE ACCIDENTALLY DELETED DATA
-- ============================================================

-- Scenario: Someone accidentally deleted critical events
-- Step 1: Create a backup table from the historical version
CREATE OR REPLACE TABLE fact_events_recovery AS
SELECT * FROM fact_security_events
BEFORE (STATEMENT => '<accidental_delete_query_id>');

-- Step 2: Re-insert the deleted rows
-- INSERT INTO fact_security_events
-- SELECT * FROM fact_events_recovery
-- WHERE event_id NOT IN (SELECT event_id FROM fact_security_events);

-- ============================================================
-- 5. UNDROP — Recover dropped objects
-- ============================================================

-- Recover a dropped table
-- DROP TABLE fact_security_events;       -- Oops!
-- UNDROP TABLE fact_security_events;     -- Recovery!

-- Recover a dropped schema
-- DROP SCHEMA ANALYTICS;                 -- Oops!
-- UNDROP SCHEMA ANALYTICS;               -- Recovery!

-- Recover a dropped database
-- DROP DATABASE SECURITY_DW;             -- Catastrophe!
-- UNDROP DATABASE SECURITY_DW;           -- Saved!

-- ============================================================
-- 6. CLONE WITH TIME TRAVEL
-- Create a point-in-time copy for analysis or testing.
-- ============================================================

-- Clone the fact table as it existed yesterday
CREATE OR REPLACE TABLE fact_events_yesterday_clone
    CLONE fact_security_events
    AT (OFFSET => -86400);

-- Clone for incident forensics
CREATE OR REPLACE TABLE incident_forensics_20260223
    CLONE fact_security_events
    AT (TIMESTAMP => '2026-02-23 11:00:00'::TIMESTAMP_NTZ);

-- ============================================================
-- 7. DATA RETENTION SETTINGS
-- ============================================================

-- Extend retention for critical tables (up to 90 days on Enterprise)
ALTER TABLE fact_security_events SET DATA_RETENTION_TIME_IN_DAYS = 90;
ALTER TABLE dim_threat SET DATA_RETENTION_TIME_IN_DAYS = 90;

-- Shorter retention for staging/raw tables
ALTER TABLE RAW_LOGS.raw_security_events SET DATA_RETENTION_TIME_IN_DAYS = 14;
