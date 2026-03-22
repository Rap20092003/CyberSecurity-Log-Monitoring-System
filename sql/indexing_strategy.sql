-- ============================================================
-- Cybersecurity Log Monitoring System
-- INDEXING STRATEGY — Performance Optimization
-- ============================================================

-- ============================================================
-- B-TREE INDEXES: For equality and range lookups
-- ============================================================

-- Primary timestamp index (most common filter)
CREATE INDEX IF NOT EXISTS idx_fact_event_ts_desc
    ON fact_security_events (event_timestamp DESC);

-- Composite index for time-range + severity queries (dashboard)
CREATE INDEX IF NOT EXISTS idx_fact_ts_severity
    ON fact_security_events (event_timestamp DESC, severity_id);

-- Composite for source correlation queries
CREATE INDEX IF NOT EXISTS idx_fact_source_ts
    ON fact_security_events (source_id, event_timestamp DESC);

-- Composite for user activity analysis
CREATE INDEX IF NOT EXISTS idx_fact_user_ts_outcome
    ON fact_security_events (user_id, event_timestamp DESC, event_outcome);

-- Composite for threat hunting
CREATE INDEX IF NOT EXISTS idx_fact_threat_ts
    ON fact_security_events (threat_id, event_timestamp DESC);

-- Destination-based lookups for target analysis
CREATE INDEX IF NOT EXISTS idx_fact_dest_ts
    ON fact_security_events (destination_id, event_timestamp DESC);

-- Event type filtering
CREATE INDEX IF NOT EXISTS idx_fact_event_type
    ON fact_security_events (event_type);

-- ETL batch tracking
CREATE INDEX IF NOT EXISTS idx_fact_batch
    ON fact_security_events (etl_batch_id);

-- ============================================================
-- GIN INDEXES: For JSONB semi-structured payload queries
-- ============================================================

-- Full JSONB index for ad-hoc payload queries
CREATE INDEX IF NOT EXISTS idx_fact_payload_gin
    ON fact_security_events USING GIN (parsed_payload);

-- Specific JSON path index for protocol filtering
CREATE INDEX IF NOT EXISTS idx_fact_payload_protocol
    ON fact_security_events USING GIN ((parsed_payload -> 'protocol'));

-- Specific JSON path index for geo source country
CREATE INDEX IF NOT EXISTS idx_fact_payload_geo
    ON fact_security_events USING GIN ((parsed_payload -> 'geo_src_country'));

-- ============================================================
-- PARTIAL INDEXES: For frequent filtered queries
-- ============================================================

-- Only critical/high severity events (reduces index size ~60%)
CREATE INDEX IF NOT EXISTS idx_fact_high_severity
    ON fact_security_events (event_timestamp DESC)
    WHERE severity_id >= 4;

-- Only non-false-positive events
CREATE INDEX IF NOT EXISTS idx_fact_real_events
    ON fact_security_events (event_timestamp DESC, threat_id)
    WHERE is_false_positive = FALSE;

-- Active alerts only
CREATE INDEX IF NOT EXISTS idx_fact_alerts
    ON fact_security_events (event_timestamp DESC, source_id, severity_id)
    WHERE event_type = 'alert';

-- Failed authentication events (brute-force detection)
CREATE INDEX IF NOT EXISTS idx_fact_failed_auth
    ON fact_security_events (user_id, event_timestamp DESC)
    WHERE event_outcome = 'failure';

-- ============================================================
-- DIMENSION TABLE INDEXES
-- ============================================================

-- Source lookups by IP (frequent in correlation)
CREATE INDEX IF NOT EXISTS idx_source_ip
    ON dim_source (source_ip);

CREATE INDEX IF NOT EXISTS idx_source_hostname
    ON dim_source (hostname);

-- User lookups
CREATE INDEX IF NOT EXISTS idx_user_username
    ON dim_user (username);

CREATE INDEX IF NOT EXISTS idx_user_department
    ON dim_user (department);

-- Threat lookups by MITRE technique
CREATE INDEX IF NOT EXISTS idx_threat_mitre
    ON dim_threat (mitre_technique_id);

CREATE INDEX IF NOT EXISTS idx_threat_category
    ON dim_threat (threat_category);

-- Destination IP lookups
CREATE INDEX IF NOT EXISTS idx_dest_ip
    ON dim_destination (dest_ip);

-- Time dimension lookups
CREATE INDEX IF NOT EXISTS idx_time_date
    ON dim_time (date_value);

CREATE INDEX IF NOT EXISTS idx_time_year_month
    ON dim_time (year, month);

-- ============================================================
-- COVERING INDEXES: Include columns to avoid table lookups
-- ============================================================

-- Dashboard KPI query covering index
CREATE INDEX IF NOT EXISTS idx_fact_dashboard_covering
    ON fact_security_events (event_timestamp DESC, severity_id)
    INCLUDE (event_type, event_action, risk_score, source_id);

-- ============================================================
-- INDEX MAINTENANCE
-- ============================================================

-- Analyze tables to update statistics (run after bulk loads)
-- ANALYZE fact_security_events;
-- ANALYZE dim_source;
-- ANALYZE dim_threat;
-- ANALYZE dim_user;

-- Reindex if needed (during maintenance window)
-- REINDEX TABLE CONCURRENTLY fact_security_events;
