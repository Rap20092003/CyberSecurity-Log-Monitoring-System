-- ============================================================
-- Cybersecurity Log Monitoring System
-- DATA MASKING — Dynamic masking for sensitive fields
-- ============================================================

-- ============================================================
-- 1. MASKING FUNCTIONS
-- ============================================================

-- Mask IP addresses: 192.168.1.100 → 192.168.xxx.xxx
CREATE OR REPLACE FUNCTION mask_ip_address(ip TEXT)
RETURNS TEXT AS $$
BEGIN
    IF ip IS NULL OR ip = '' THEN
        RETURN ip;
    END IF;
    RETURN regexp_replace(ip, '(\d+)\.(\d+)\.\d+\.\d+', '\1.\2.xxx.xxx');
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Full IP masking: 192.168.1.100 → xxx.xxx.xxx.xxx
CREATE OR REPLACE FUNCTION mask_ip_full(ip TEXT)
RETURNS TEXT AS $$
BEGIN
    RETURN 'xxx.xxx.xxx.xxx';
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Mask usernames: admin.smith → a*****.s****
CREATE OR REPLACE FUNCTION mask_username(uname TEXT)
RETURNS TEXT AS $$
BEGIN
    IF uname IS NULL OR uname = '' THEN
        RETURN uname;
    END IF;
    RETURN regexp_replace(uname, '([a-zA-Z])[a-zA-Z]+', '\1*****', 'g');
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Mask email: user@example.com → u***@e*****.com
CREATE OR REPLACE FUNCTION mask_email(email TEXT)
RETURNS TEXT AS $$
DECLARE
    local_part TEXT;
    domain_part TEXT;
BEGIN
    IF email IS NULL OR position('@' IN email) = 0 THEN
        RETURN email;
    END IF;
    local_part := split_part(email, '@', 1);
    domain_part := split_part(email, '@', 2);
    RETURN left(local_part, 1) || '***@' || left(domain_part, 1) || '*****.' || split_part(domain_part, '.', 2);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Mask raw log (redact IP and user data)
CREATE OR REPLACE FUNCTION mask_raw_log(log_text TEXT)
RETURNS TEXT AS $$
BEGIN
    IF log_text IS NULL THEN
        RETURN log_text;
    END IF;
    -- Mask IPv4 addresses
    log_text := regexp_replace(log_text, '\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 'x.x.x.x', 'g');
    -- Mask usernames after common keywords
    log_text := regexp_replace(log_text, '(user[= ]+)(\S+)', '\1[REDACTED]', 'gi');
    -- Mask passwords in logs (should never appear, but safety)
    log_text := regexp_replace(log_text, '(password[= ]+)(\S+)', '\1[REDACTED]', 'gi');
    RETURN log_text;
END;
$$ LANGUAGE plpgsql IMMUTABLE;


-- ============================================================
-- 2. MASKED VIEWS PER ROLE
-- ============================================================

-- View for SOC Viewers — IPs and usernames masked
CREATE OR REPLACE VIEW v_events_masked_viewer AS
SELECT
    f.event_id,
    f.event_timestamp,
    f.event_type,
    f.event_action,
    f.event_outcome,
    mask_ip_address(s.source_ip::TEXT)    AS source_ip,
    s.source_type,
    t.threat_name,
    t.threat_category,
    sev.severity_level,
    f.risk_score,
    mask_username(u.username)       AS username,
    f.bytes_in,
    f.bytes_out,
    f.duration_ms,
    mask_raw_log(f.raw_log)         AS raw_log
FROM fact_security_events f
LEFT JOIN dim_source s ON f.source_id = s.source_id
LEFT JOIN dim_threat t ON f.threat_id = t.threat_id
LEFT JOIN dim_severity sev ON f.severity_id = sev.severity_id
LEFT JOIN dim_user u ON f.user_id = u.user_id;

-- View for SOC Analysts — Partial masking, full threat data
CREATE OR REPLACE VIEW v_events_masked_analyst AS
SELECT
    f.event_id,
    f.event_timestamp,
    f.event_type,
    f.event_action,
    f.event_outcome,
    s.source_ip,                    -- Full IP for analysts
    s.hostname,
    s.source_type,
    t.threat_name,
    t.threat_category,
    t.mitre_tactic_name,
    t.mitre_technique_id,
    sev.severity_level,
    f.risk_score,
    u.username,                     -- Full username for analysts
    u.department,
    f.bytes_in,
    f.bytes_out,
    f.duration_ms,
    f.raw_log                       -- Full raw log for investigation
FROM fact_security_events f
LEFT JOIN dim_source s ON f.source_id = s.source_id
LEFT JOIN dim_threat t ON f.threat_id = t.threat_id
LEFT JOIN dim_severity sev ON f.severity_id = sev.severity_id
LEFT JOIN dim_user u ON f.user_id = u.user_id;

-- ============================================================
-- 3. GRANT ACCESS TO MASKED VIEWS
-- ============================================================

-- Viewers only see masked data
REVOKE SELECT ON fact_security_events FROM soc_viewer;
GRANT SELECT ON v_events_masked_viewer TO soc_viewer;

-- Analysts see partial masking
GRANT SELECT ON v_events_masked_analyst TO soc_analyst;

-- ============================================================
-- 4. COLUMN-LEVEL SECURITY (PostgreSQL approach)
-- ============================================================

-- Revoke direct access to sensitive columns for viewers
-- PostgreSQL doesn't support column-level REVOKE, so we use views
-- The masked views above serve this purpose.

-- For Snowflake, use MASKING POLICIES (see below)
-- CREATE OR REPLACE MASKING POLICY ip_mask AS
--     (val STRING) RETURNS STRING ->
--     CASE
--         WHEN CURRENT_ROLE() IN ('SECURITY_ADMIN', 'SOC_ANALYST')
--             THEN val
--         ELSE regexp_replace(val, '(\\d+\\.\\d+)\\.\\d+\\.\\d+', '\\1.xxx.xxx')
--     END;
--
-- ALTER TABLE fact_security_events
--     MODIFY COLUMN source_ip SET MASKING POLICY ip_mask;

-- ============================================================
-- 5. VERIFY MASKING
-- ============================================================

-- Test as viewer
-- SET ROLE soc_viewer;
-- SELECT * FROM v_events_masked_viewer LIMIT 5;
-- RESET ROLE;

-- Test as analyst
-- SET ROLE soc_analyst;
-- SELECT * FROM v_events_masked_analyst LIMIT 5;
-- RESET ROLE;
