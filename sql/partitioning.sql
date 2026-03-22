-- ============================================================
-- Cybersecurity Log Monitoring System
-- TABLE PARTITIONING — Scalable Event Storage
-- ============================================================

-- ============================================================
-- 1. RANGE PARTITIONING BY MONTH on event_timestamp
-- Enables efficient pruning of time-range queries and
-- simplified data lifecycle management (drop old partitions).
-- ============================================================

-- Create the partitioned fact table
CREATE TABLE IF NOT EXISTS fact_security_events_partitioned (
    event_id            BIGSERIAL,
    event_uuid          UUID NOT NULL DEFAULT gen_random_uuid(),
    time_id             INT,
    source_id           INT,
    threat_id           INT,
    severity_id         INT,
    user_id             INT,
    destination_id      INT,
    event_timestamp     TIMESTAMP NOT NULL,
    event_type          VARCHAR(50) NOT NULL,
    event_action        VARCHAR(50),
    event_outcome       VARCHAR(30),
    bytes_in            BIGINT DEFAULT 0,
    bytes_out           BIGINT DEFAULT 0,
    packet_count        INT DEFAULT 0,
    duration_ms         INT DEFAULT 0,
    attempt_count       INT DEFAULT 1,
    risk_score          DECIMAL(5,2),
    raw_log             TEXT,
    parsed_payload      JSONB,
    ingestion_timestamp TIMESTAMP DEFAULT NOW(),
    etl_batch_id        VARCHAR(50),
    data_source_file    VARCHAR(500),
    is_false_positive   BOOLEAN DEFAULT FALSE,
    created_at          TIMESTAMP DEFAULT NOW(),

    PRIMARY KEY (event_id, event_timestamp)
) PARTITION BY RANGE (event_timestamp);

-- Monthly partitions for the current year
CREATE TABLE IF NOT EXISTS fact_events_2026_01 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_02 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-02-01') TO ('2026-03-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_03 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-03-01') TO ('2026-04-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_04 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-04-01') TO ('2026-05-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_05 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-05-01') TO ('2026-06-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_06 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-06-01') TO ('2026-07-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_07 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-07-01') TO ('2026-08-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_08 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-08-01') TO ('2026-09-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_09 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-09-01') TO ('2026-10-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_10 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-10-01') TO ('2026-11-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_11 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE IF NOT EXISTS fact_events_2026_12 PARTITION OF fact_security_events_partitioned
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

-- Default partition for out-of-range data
CREATE TABLE IF NOT EXISTS fact_events_default PARTITION OF fact_security_events_partitioned
    DEFAULT;

-- Indexes on partitioned table (automatically created on each partition)
CREATE INDEX IF NOT EXISTS idx_part_event_ts
    ON fact_security_events_partitioned (event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_part_severity
    ON fact_security_events_partitioned (severity_id, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_part_source
    ON fact_security_events_partitioned (source_id, event_timestamp DESC);


-- ============================================================
-- 2. LIST PARTITIONING BY SEVERITY
-- Separate storage for each severity level.
-- ============================================================

CREATE TABLE IF NOT EXISTS fact_events_by_severity (
    event_id            BIGSERIAL,
    event_timestamp     TIMESTAMP NOT NULL,
    severity_level      VARCHAR(20) NOT NULL,
    source_id           INT,
    threat_id           INT,
    user_id             INT,
    destination_id      INT,
    event_type          VARCHAR(50),
    event_action        VARCHAR(50),
    risk_score          DECIMAL(5,2),
    parsed_payload      JSONB,

    PRIMARY KEY (event_id, severity_level)
) PARTITION BY LIST (severity_level);

CREATE TABLE IF NOT EXISTS fact_events_critical PARTITION OF fact_events_by_severity
    FOR VALUES IN ('Critical');
CREATE TABLE IF NOT EXISTS fact_events_high PARTITION OF fact_events_by_severity
    FOR VALUES IN ('High');
CREATE TABLE IF NOT EXISTS fact_events_medium PARTITION OF fact_events_by_severity
    FOR VALUES IN ('Medium');
CREATE TABLE IF NOT EXISTS fact_events_low PARTITION OF fact_events_by_severity
    FOR VALUES IN ('Low');
CREATE TABLE IF NOT EXISTS fact_events_info PARTITION OF fact_events_by_severity
    FOR VALUES IN ('Info');


-- ============================================================
-- 3. PARTITION MAINTENANCE PROCEDURES
-- ============================================================

-- Procedure to create next month's partition automatically
CREATE OR REPLACE FUNCTION create_monthly_partition(
    p_year INT,
    p_month INT
) RETURNS VOID AS $$
DECLARE
    partition_name TEXT;
    start_date DATE;
    end_date DATE;
BEGIN
    partition_name := FORMAT('fact_events_%s_%s',
        p_year, LPAD(p_month::TEXT, 2, '0'));
    start_date := MAKE_DATE(p_year, p_month, 1);
    end_date := start_date + INTERVAL '1 month';

    EXECUTE FORMAT(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF fact_security_events_partitioned
         FOR VALUES FROM (%L) TO (%L)',
        partition_name, start_date, end_date
    );

    RAISE NOTICE 'Created partition: % (% to %)', partition_name, start_date, end_date;
END;
$$ LANGUAGE plpgsql;

-- Procedure to detach and archive old partitions
CREATE OR REPLACE FUNCTION archive_old_partition(
    p_year INT,
    p_month INT
) RETURNS VOID AS $$
DECLARE
    partition_name TEXT;
BEGIN
    partition_name := FORMAT('fact_events_%s_%s',
        p_year, LPAD(p_month::TEXT, 2, '0'));

    EXECUTE FORMAT(
        'ALTER TABLE fact_security_events_partitioned DETACH PARTITION %I',
        partition_name
    );

    RAISE NOTICE 'Detached partition: % — ready for archival', partition_name;
END;
$$ LANGUAGE plpgsql;

-- ============================================================
-- 4. VERIFY PARTITION SETUP
-- ============================================================
SELECT
    inhrelid::regclass AS partition_name,
    pg_get_expr(c.relpartbound, c.oid) AS partition_range,
    pg_size_pretty(pg_relation_size(inhrelid)) AS size
FROM pg_inherits
JOIN pg_class c ON c.oid = inhrelid
WHERE inhparent = 'fact_security_events_partitioned'::regclass
ORDER BY partition_name;
