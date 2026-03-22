-- ============================================================
-- Cybersecurity Log Monitoring System
-- STAR SCHEMA — Data Warehouse Design
-- ============================================================
-- This schema is optimized for analytical queries on security
-- events. The central fact table is surrounded by denormalized
-- dimension tables for fast joins.
-- ============================================================

-- ===================== DIMENSION TABLES =====================

-- DIM_TIME: Date/time hierarchy for temporal analysis
CREATE TABLE IF NOT EXISTS dim_time (
    time_id          SERIAL PRIMARY KEY,
    full_timestamp   TIMESTAMP NOT NULL,
    date_value       DATE NOT NULL,
    year             INT NOT NULL,
    quarter          INT NOT NULL,
    month            INT NOT NULL,
    month_name       VARCHAR(20) NOT NULL,
    week_of_year     INT NOT NULL,
    day_of_month     INT NOT NULL,
    day_of_week      INT NOT NULL,
    day_name         VARCHAR(15) NOT NULL,
    hour             INT NOT NULL,
    minute           INT NOT NULL,
    is_weekend       BOOLEAN NOT NULL DEFAULT FALSE,
    is_business_hour BOOLEAN NOT NULL DEFAULT FALSE,  -- 09:00-17:00
    shift            VARCHAR(10) NOT NULL DEFAULT 'day'  -- day/evening/night
);

-- DIM_SOURCE: Log source systems (firewalls, IDS, endpoints)
CREATE TABLE IF NOT EXISTS dim_source (
    source_id       SERIAL PRIMARY KEY,
    source_ip       INET NOT NULL,
    hostname        VARCHAR(255),
    mac_address     MACADDR,
    os_type         VARCHAR(50),       -- Windows, Linux, macOS, Network
    os_version      VARCHAR(100),
    source_type     VARCHAR(50) NOT NULL,  -- firewall, ids, endpoint, server, cloud
    vendor          VARCHAR(100),
    location        VARCHAR(100),
    datacenter      VARCHAR(50),
    is_critical     BOOLEAN DEFAULT FALSE,
    first_seen      TIMESTAMP DEFAULT NOW(),
    last_seen       TIMESTAMP DEFAULT NOW()
);

-- DIM_THREAT: Threat classification and MITRE ATT&CK mapping
CREATE TABLE IF NOT EXISTS dim_threat (
    threat_id           SERIAL PRIMARY KEY,
    threat_name         VARCHAR(200) NOT NULL,
    threat_category     VARCHAR(100) NOT NULL,  -- Malware, Intrusion, DDoS, Phishing, etc.
    threat_subcategory  VARCHAR(100),
    mitre_tactic_id     VARCHAR(20),            -- e.g., TA0001
    mitre_tactic_name   VARCHAR(100),           -- e.g., Initial Access
    mitre_technique_id  VARCHAR(20),            -- e.g., T1566
    mitre_technique     VARCHAR(200),           -- e.g., Phishing
    cve_id              VARCHAR(30),            -- CVE identifier if applicable
    risk_score          INT CHECK (risk_score BETWEEN 0 AND 100),
    is_known_apt        BOOLEAN DEFAULT FALSE,
    first_detected      TIMESTAMP DEFAULT NOW()
);

-- DIM_SEVERITY: Severity levels and SLA targets
CREATE TABLE IF NOT EXISTS dim_severity (
    severity_id     SERIAL PRIMARY KEY,
    severity_level  VARCHAR(20) NOT NULL UNIQUE,  -- Critical, High, Medium, Low, Info
    severity_code   INT NOT NULL UNIQUE,           -- 5, 4, 3, 2, 1
    color_hex       VARCHAR(7),                    -- for dashboard rendering
    sla_response_minutes    INT,                   -- target response time
    sla_resolution_hours    INT,                   -- target resolution time
    escalation_required     BOOLEAN DEFAULT FALSE,
    description     TEXT
);

-- DIM_USER: User/identity involved in the event
CREATE TABLE IF NOT EXISTS dim_user (
    user_id         SERIAL PRIMARY KEY,
    username        VARCHAR(100) NOT NULL,
    email           VARCHAR(255),
    full_name       VARCHAR(200),
    department      VARCHAR(100),
    role            VARCHAR(100),           -- admin, developer, analyst, service_account
    privilege_level VARCHAR(20),            -- standard, elevated, privileged
    is_active       BOOLEAN DEFAULT TRUE,
    is_service_account BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMP DEFAULT NOW(),
    last_login      TIMESTAMP
);

-- DIM_DESTINATION: Network destination info
CREATE TABLE IF NOT EXISTS dim_destination (
    destination_id   SERIAL PRIMARY KEY,
    dest_ip          INET,
    dest_hostname    VARCHAR(255),
    dest_port        INT,
    protocol         VARCHAR(20),           -- TCP, UDP, ICMP, HTTP, HTTPS
    service_name     VARCHAR(100),          -- ssh, http, dns, smtp
    is_external      BOOLEAN DEFAULT FALSE,
    geo_country      VARCHAR(100),
    geo_city         VARCHAR(100),
    geo_latitude     DECIMAL(9,6),
    geo_longitude    DECIMAL(9,6)
);

-- ===================== FACT TABLE =====================

-- FACT_SECURITY_EVENTS: Central fact table for all security events
CREATE TABLE IF NOT EXISTS fact_security_events (
    event_id            BIGSERIAL PRIMARY KEY,
    event_uuid          UUID NOT NULL DEFAULT gen_random_uuid(),

    -- Dimension foreign keys
    time_id             INT REFERENCES dim_time(time_id),
    source_id           INT REFERENCES dim_source(source_id),
    threat_id           INT REFERENCES dim_threat(threat_id),
    severity_id         INT REFERENCES dim_severity(severity_id),
    user_id             INT REFERENCES dim_user(user_id),
    destination_id      INT REFERENCES dim_destination(destination_id),

    -- Event details
    event_timestamp     TIMESTAMP NOT NULL DEFAULT NOW(),
    event_type          VARCHAR(50) NOT NULL,     -- alert, incident, log, anomaly
    event_action        VARCHAR(50),              -- blocked, allowed, detected, quarantined
    event_outcome       VARCHAR(30),              -- success, failure, unknown

    -- Measures / metrics
    bytes_in            BIGINT DEFAULT 0,
    bytes_out           BIGINT DEFAULT 0,
    packet_count        INT DEFAULT 0,
    duration_ms         INT DEFAULT 0,
    attempt_count       INT DEFAULT 1,
    risk_score          DECIMAL(5,2),

    -- Raw data
    raw_log             TEXT,
    parsed_payload      JSONB,                     -- semi-structured payload

    -- Metadata
    ingestion_timestamp TIMESTAMP DEFAULT NOW(),
    etl_batch_id        VARCHAR(50),
    data_source_file    VARCHAR(500),
    is_false_positive   BOOLEAN DEFAULT FALSE,
    analyst_notes       TEXT,

    -- Indexing support
    created_at          TIMESTAMP DEFAULT NOW()
);

-- ===================== INDEXES =====================

CREATE INDEX IF NOT EXISTS idx_fact_event_timestamp ON fact_security_events(event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_fact_source_id ON fact_security_events(source_id);
CREATE INDEX IF NOT EXISTS idx_fact_threat_id ON fact_security_events(threat_id);
CREATE INDEX IF NOT EXISTS idx_fact_severity_id ON fact_security_events(severity_id);
CREATE INDEX IF NOT EXISTS idx_fact_user_id ON fact_security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_fact_event_type ON fact_security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_fact_parsed_payload ON fact_security_events USING GIN (parsed_payload);
CREATE INDEX IF NOT EXISTS idx_fact_composite_ts_sev ON fact_security_events(event_timestamp DESC, severity_id);

COMMENT ON TABLE fact_security_events IS 'Central fact table for the cybersecurity log monitoring star schema';
COMMENT ON TABLE dim_time IS 'Time dimension with date hierarchy for temporal aggregations';
COMMENT ON TABLE dim_source IS 'Source system dimension: firewalls, IDS, endpoints, servers';
COMMENT ON TABLE dim_threat IS 'Threat classification with MITRE ATT&CK mapping';
COMMENT ON TABLE dim_severity IS 'Severity levels with SLA targets';
COMMENT ON TABLE dim_user IS 'User/identity dimension for access tracking';
COMMENT ON TABLE dim_destination IS 'Network destination details with geo-location';
