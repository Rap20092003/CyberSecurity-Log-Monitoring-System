-- ============================================================
-- Cybersecurity Log Monitoring System
-- ROW-LEVEL SECURITY — Restrict data visibility by role/dept
-- ============================================================

-- ============================================================
-- 1. ENABLE ROW-LEVEL SECURITY
-- ============================================================

ALTER TABLE fact_security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fact_security_events FORCE ROW LEVEL SECURITY;

-- ============================================================
-- 2. POLICIES
-- ============================================================

-- ── Admin: Full access to all rows ──────────────────────────
CREATE POLICY admin_full_access ON fact_security_events
    FOR ALL
    TO security_admin
    USING (true);

-- ── ETL Service: Full access for pipeline operations ────────
CREATE POLICY etl_full_access ON fact_security_events
    FOR ALL
    TO etl_service
    USING (true);

-- ── Auditor: Full read access ───────────────────────────────
CREATE POLICY auditor_read_access ON fact_security_events
    FOR SELECT
    TO auditor
    USING (true);

-- ── SOC Analyst: Access events from the last 90 days ────────
-- and only severity Medium+ for older events
CREATE POLICY analyst_access ON fact_security_events
    FOR SELECT
    TO soc_analyst
    USING (
        event_timestamp >= NOW() - INTERVAL '90 days'
        OR severity_id IN (
            SELECT severity_id FROM dim_severity
            WHERE severity_code >= 3
        )
    );

-- Analysts can update their own annotations
CREATE POLICY analyst_update ON fact_security_events
    FOR UPDATE
    TO soc_analyst
    USING (
        event_timestamp >= NOW() - INTERVAL '90 days'
    )
    WITH CHECK (
        event_timestamp >= NOW() - INTERVAL '90 days'
    );

-- ── SOC Viewer: Only see events from last 30 days ──────────
-- with severity High or Critical
CREATE POLICY viewer_limited_access ON fact_security_events
    FOR SELECT
    TO soc_viewer
    USING (
        event_timestamp >= NOW() - INTERVAL '30 days'
        AND severity_id IN (
            SELECT severity_id FROM dim_severity
            WHERE severity_code >= 4
        )
    );

-- ============================================================
-- 3. DEPARTMENT-BASED ROW FILTERING
-- Analysts only see events related to their department.
-- ============================================================

-- Create user-department mapping table
CREATE TABLE IF NOT EXISTS user_department_mapping (
    db_username     VARCHAR(100) PRIMARY KEY,
    department      VARCHAR(100),
    allowed_sources TEXT[]           -- Array of source types
);

-- Insert mappings
INSERT INTO user_department_mapping VALUES
    ('analyst_user', 'SOC', ARRAY['firewall', 'ids', 'endpoint', 'cloud', 'email']),
    ('viewer_user', 'Executive', ARRAY['firewall', 'ids']),
    ('auditor_user', 'Compliance', ARRAY['firewall', 'ids', 'endpoint', 'cloud', 'email', 'database'])
ON CONFLICT (db_username) DO NOTHING;

-- Department-based policy for dim_source
ALTER TABLE dim_source ENABLE ROW LEVEL SECURITY;

CREATE POLICY source_department_filter ON dim_source
    FOR SELECT
    TO soc_analyst, soc_viewer
    USING (
        source_type = ANY(
            COALESCE(
                (SELECT allowed_sources FROM user_department_mapping
                 WHERE db_username = current_user),
                ARRAY['firewall', 'ids', 'endpoint', 'cloud', 'email', 'database']
            )
        )
    );

-- ============================================================
-- 4. VERIFY RLS POLICIES
-- ============================================================

-- List all policies
SELECT
    schemaname,
    tablename,
    policyname,
    permissive,
    roles,
    cmd,
    qual,
    with_check
FROM pg_policies
WHERE tablename IN ('fact_security_events', 'dim_source')
ORDER BY tablename, policyname;

-- Test row counts per role
-- SET ROLE soc_viewer;
-- SELECT COUNT(*) AS visible_events FROM fact_security_events;
-- RESET ROLE;

-- SET ROLE soc_analyst;
-- SELECT COUNT(*) AS visible_events FROM fact_security_events;
-- RESET ROLE;
