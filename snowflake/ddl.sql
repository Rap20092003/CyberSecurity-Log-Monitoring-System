-- ============================================================
-- Cybersecurity Log Monitoring System
-- SNOWFLAKE DDL — Cloud-optimized schema with clustering,
-- VARIANT columns, and data retention settings.
-- ============================================================

-- ============================================================
-- DATABASE & WAREHOUSE SETUP
-- ============================================================
CREATE DATABASE IF NOT EXISTS SECURITY_DW
    DATA_RETENTION_TIME_IN_DAYS = 90
    COMMENT = 'Cybersecurity log monitoring data warehouse';

USE DATABASE SECURITY_DW;

CREATE SCHEMA IF NOT EXISTS RAW_LOGS
    COMMENT = 'Landing zone for raw ingested logs';
CREATE SCHEMA IF NOT EXISTS CURATED
    COMMENT = 'Transformed and enriched security events';
CREATE SCHEMA IF NOT EXISTS ANALYTICS
    COMMENT = 'Aggregated views and analytics tables';

-- Warehouse sizing
CREATE WAREHOUSE IF NOT EXISTS SECURITY_WH
    WAREHOUSE_SIZE = 'MEDIUM'
    AUTO_SUSPEND = 300           -- 5 minutes
    AUTO_RESUME = TRUE
    MIN_CLUSTER_COUNT = 1
    MAX_CLUSTER_COUNT = 3
    SCALING_POLICY = 'STANDARD'
    COMMENT = 'Primary warehouse for security analytics';

CREATE WAREHOUSE IF NOT EXISTS ETL_WH
    WAREHOUSE_SIZE = 'LARGE'
    AUTO_SUSPEND = 120
    AUTO_RESUME = TRUE
    COMMENT = 'Dedicated warehouse for ETL workloads';

-- ============================================================
-- RAW LOGS — Semi-structured landing tables
-- ============================================================
USE SCHEMA RAW_LOGS;

CREATE OR REPLACE TABLE raw_security_events (
    event_id        NUMBER AUTOINCREMENT PRIMARY KEY,
    ingestion_time  TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    source_system   VARCHAR(100),
    log_format      VARCHAR(30),           -- syslog, json, csv, xml
    raw_payload     VARIANT,               -- Semi-structured JSON
    raw_text        VARCHAR(16777216),      -- Original raw log text
    file_name       VARCHAR(500),
    batch_id        VARCHAR(50),
    processed       BOOLEAN DEFAULT FALSE
)
DATA_RETENTION_TIME_IN_DAYS = 30
CLUSTER BY (ingestion_time::DATE, source_system)
COMMENT = 'Raw log landing zone with VARIANT storage';

-- Stage for file ingestion
CREATE OR REPLACE STAGE security_log_stage
    FILE_FORMAT = (TYPE = 'JSON' STRIP_OUTER_ARRAY = TRUE);

-- ============================================================
-- CURATED — Star schema with Snowflake optimizations
-- ============================================================
USE SCHEMA CURATED;

CREATE OR REPLACE TABLE fact_security_events (
    event_id            NUMBER AUTOINCREMENT,
    event_uuid          VARCHAR(36) DEFAULT UUID_STRING(),
    time_id             NUMBER,
    source_id           NUMBER,
    threat_id           NUMBER,
    severity_id         NUMBER,
    user_id             NUMBER,
    destination_id      NUMBER,
    event_timestamp     TIMESTAMP_NTZ NOT NULL,
    event_type          VARCHAR(50),
    event_action        VARCHAR(50),
    event_outcome       VARCHAR(30),
    bytes_in            NUMBER(18,0) DEFAULT 0,
    bytes_out           NUMBER(18,0) DEFAULT 0,
    packet_count        NUMBER DEFAULT 0,
    duration_ms         NUMBER DEFAULT 0,
    attempt_count       NUMBER DEFAULT 1,
    risk_score          NUMBER(5,2),
    raw_log_ref         NUMBER,            -- FK to raw_logs.event_id
    parsed_payload      VARIANT,           -- Snowflake VARIANT for nested data
    enrichment_data     VARIANT,           -- GeoIP, threat intel enrichment
    ingestion_timestamp TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    etl_batch_id        VARCHAR(50),
    is_false_positive   BOOLEAN DEFAULT FALSE,

    CONSTRAINT pk_fact_events PRIMARY KEY (event_id)
)
DATA_RETENTION_TIME_IN_DAYS = 90
CLUSTER BY (event_timestamp::DATE, severity_id)
COMMENT = 'Optimized fact table with VARIANT columns and date clustering';

-- Dimension tables with clustering
CREATE OR REPLACE TABLE dim_source (
    source_id       NUMBER AUTOINCREMENT PRIMARY KEY,
    source_ip       VARCHAR(45),
    hostname        VARCHAR(255),
    source_type     VARCHAR(50),
    vendor_name     VARCHAR(100),
    os_info         VARIANT,           -- Nested OS details as VARIANT
    geo_info        VARIANT,           -- Nested geo data as VARIANT
    is_critical     BOOLEAN DEFAULT FALSE,
    metadata        VARIANT            -- Flexible metadata
)
CLUSTER BY (source_type)
COMMENT = 'Source dimension with VARIANT for flexible nested data';

CREATE OR REPLACE TABLE dim_threat (
    threat_id           NUMBER AUTOINCREMENT PRIMARY KEY,
    threat_name         VARCHAR(200),
    threat_category     VARCHAR(100),
    mitre_mapping       VARIANT,       -- Full MITRE ATT&CK mapping as JSON
    cve_ids             ARRAY,         -- Array of CVE identifiers
    risk_score          NUMBER(3,0),
    is_known_apt        BOOLEAN DEFAULT FALSE,
    ioc_data            VARIANT        -- Indicators of Compromise
)
COMMENT = 'Threat dimension with VARIANT for MITRE mapping and IOCs';

-- ============================================================
-- ANALYTICS — Pre-computed aggregations
-- ============================================================
USE SCHEMA ANALYTICS;

CREATE OR REPLACE TABLE hourly_threat_summary (
    summary_id      NUMBER AUTOINCREMENT PRIMARY KEY,
    event_hour      TIMESTAMP_NTZ,
    threat_category VARCHAR(100),
    severity_level  VARCHAR(20),
    event_count     NUMBER,
    avg_risk_score  NUMBER(5,2),
    unique_sources  NUMBER,
    blocked_count   NUMBER,
    computed_at     TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP()
)
CLUSTER BY (event_hour::DATE)
COMMENT = 'Hourly aggregation for dashboard performance';

-- ============================================================
-- FILE FORMAT DEFINITIONS
-- ============================================================
CREATE OR REPLACE FILE FORMAT json_log_format
    TYPE = 'JSON'
    STRIP_OUTER_ARRAY = TRUE
    IGNORE_UTF8_ERRORS = TRUE
    COMMENT = 'JSON format for structured log ingestion';

CREATE OR REPLACE FILE FORMAT csv_log_format
    TYPE = 'CSV'
    FIELD_DELIMITER = ','
    SKIP_HEADER = 1
    FIELD_OPTIONALLY_ENCLOSED_BY = '"'
    NULL_IF = ('', 'NULL', 'null')
    COMMENT = 'CSV format for log export ingestion';
