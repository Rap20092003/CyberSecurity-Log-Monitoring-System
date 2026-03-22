-- ============================================================
-- Cybersecurity Log Monitoring System
-- SNOWFLAKE SCHEMA — Normalized Dimension Extensions
-- ============================================================
-- Extends the star schema by normalizing selected dimensions
-- into sub-dimensions for reduced redundancy and better
-- maintainability at the cost of additional joins.
-- ============================================================

-- ===================== NORMALIZED SUB-DIMENSIONS =====================

-- GEO_LOCATION: Normalized from dim_source and dim_destination
CREATE TABLE IF NOT EXISTS dim_geo_location (
    geo_id          SERIAL PRIMARY KEY,
    country_code    CHAR(2) NOT NULL,         -- ISO 3166-1 alpha-2
    country_name    VARCHAR(100) NOT NULL,
    region          VARCHAR(100),
    city            VARCHAR(100),
    latitude        DECIMAL(9,6),
    longitude       DECIMAL(9,6),
    timezone        VARCHAR(50),
    is_high_risk    BOOLEAN DEFAULT FALSE      -- sanctioned / high-threat region
);

-- OS_DETAILS: Normalized from dim_source
CREATE TABLE IF NOT EXISTS dim_os_details (
    os_id           SERIAL PRIMARY KEY,
    os_family       VARCHAR(30) NOT NULL,      -- Windows, Linux, macOS, Network OS
    os_name         VARCHAR(100) NOT NULL,
    os_version      VARCHAR(50),
    os_build        VARCHAR(50),
    architecture    VARCHAR(20),               -- x86, x64, ARM
    is_eol          BOOLEAN DEFAULT FALSE,     -- end-of-life flag
    eol_date        DATE,
    patch_level     VARCHAR(50)
);

-- ATTACK_TECHNIQUE: Normalized MITRE ATT&CK hierarchy from dim_threat
CREATE TABLE IF NOT EXISTS dim_attack_technique (
    technique_id        SERIAL PRIMARY KEY,
    mitre_technique_id  VARCHAR(20) NOT NULL UNIQUE,  -- T1566, T1059, etc.
    technique_name      VARCHAR(200) NOT NULL,
    tactic_id           VARCHAR(20) NOT NULL,          -- TA0001, TA0002, etc.
    tactic_name         VARCHAR(100) NOT NULL,
    is_subtechnique     BOOLEAN DEFAULT FALSE,
    parent_technique_id VARCHAR(20),
    platform            VARCHAR(100),                  -- Windows, Linux, Cloud
    data_sources        TEXT[],                        -- log sources that detect this
    detection_difficulty VARCHAR(20),                  -- Easy, Moderate, Hard
    description         TEXT
);

-- DEPARTMENT: Normalized from dim_user
CREATE TABLE IF NOT EXISTS dim_department (
    department_id       SERIAL PRIMARY KEY,
    department_name     VARCHAR(100) NOT NULL UNIQUE,
    division            VARCHAR(100),
    cost_center         VARCHAR(50),
    head_name           VARCHAR(200),
    classification      VARCHAR(30),          -- Public, Internal, Confidential, Restricted
    security_clearance  VARCHAR(30),          -- None, Basic, Enhanced, Top Secret
    employee_count      INT
);

-- VENDOR: Normalized from dim_source
CREATE TABLE IF NOT EXISTS dim_vendor (
    vendor_id       SERIAL PRIMARY KEY,
    vendor_name     VARCHAR(100) NOT NULL UNIQUE,
    product_name    VARCHAR(200),
    product_version VARCHAR(50),
    vendor_type     VARCHAR(50),               -- Security, Network, Cloud, Endpoint
    support_tier    VARCHAR(20),               -- Premium, Standard, Community
    contract_expiry DATE
);

-- ===================== ALTER EXISTING DIMENSIONS =====================
-- Add foreign keys to existing star-schema dimensions to create
-- the snowflake relationships.

-- dim_source → dim_geo_location, dim_os_details, dim_vendor
ALTER TABLE dim_source
    ADD COLUMN IF NOT EXISTS geo_id    INT REFERENCES dim_geo_location(geo_id),
    ADD COLUMN IF NOT EXISTS os_id     INT REFERENCES dim_os_details(os_id),
    ADD COLUMN IF NOT EXISTS vendor_id INT REFERENCES dim_vendor(vendor_id);

-- dim_threat → dim_attack_technique
ALTER TABLE dim_threat
    ADD COLUMN IF NOT EXISTS technique_id INT REFERENCES dim_attack_technique(technique_id);

-- dim_user → dim_department
ALTER TABLE dim_user
    ADD COLUMN IF NOT EXISTS department_id INT REFERENCES dim_department(department_id);

-- dim_destination → dim_geo_location
ALTER TABLE dim_destination
    ADD COLUMN IF NOT EXISTS geo_id INT REFERENCES dim_geo_location(geo_id);

-- ===================== USEFUL VIEWS =====================

-- Denormalized view joining source with its sub-dimensions
CREATE OR REPLACE VIEW v_source_enriched AS
SELECT
    s.source_id,
    s.source_ip,
    s.hostname,
    s.source_type,
    s.is_critical,
    o.os_family,
    o.os_name,
    o.os_version,
    o.is_eol,
    v.vendor_name,
    v.product_name,
    g.country_name,
    g.city,
    g.is_high_risk
FROM dim_source s
LEFT JOIN dim_os_details o ON s.os_id = o.os_id
LEFT JOIN dim_vendor v ON s.vendor_id = v.vendor_id
LEFT JOIN dim_geo_location g ON s.geo_id = g.geo_id;

-- Denormalized view joining threat with MITRE ATT&CK details
CREATE OR REPLACE VIEW v_threat_enriched AS
SELECT
    t.threat_id,
    t.threat_name,
    t.threat_category,
    t.cve_id,
    t.risk_score,
    t.is_known_apt,
    a.mitre_technique_id,
    a.technique_name,
    a.tactic_id,
    a.tactic_name,
    a.detection_difficulty,
    a.platform
FROM dim_threat t
LEFT JOIN dim_attack_technique a ON t.technique_id = a.technique_id;

COMMENT ON TABLE dim_geo_location IS 'Normalized geographic location dimension';
COMMENT ON TABLE dim_os_details IS 'Normalized operating system details dimension';
COMMENT ON TABLE dim_attack_technique IS 'MITRE ATT&CK technique taxonomy';
COMMENT ON TABLE dim_department IS 'Organizational department hierarchy';
COMMENT ON TABLE dim_vendor IS 'Security product vendor information';
