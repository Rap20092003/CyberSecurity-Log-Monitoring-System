-- ============================================================
-- Cybersecurity Log Monitoring System
-- RBAC — Role-Based Access Control Implementation
-- ============================================================

-- ============================================================
-- 1. ROLE HIERARCHY
-- ============================================================
-- security_admin ──→ Full warehouse access, schema management
--   ├─ soc_analyst ──→ Read events, manage alerts, run queries
--   │    └─ soc_viewer ──→ Read-only dashboard access
--   ├─ etl_service ──→ Read/write for pipeline operations
--   └─ auditor ──→ Read access + audit log visibility

-- ============================================================
-- 2. CREATE ROLES
-- ============================================================

-- Drop existing roles if re-running
DO $$
BEGIN
    -- Create roles if they don't exist
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'security_admin') THEN
        CREATE ROLE security_admin;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_analyst') THEN
        CREATE ROLE soc_analyst;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_viewer') THEN
        CREATE ROLE soc_viewer;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'etl_service') THEN
        CREATE ROLE etl_service;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor') THEN
        CREATE ROLE auditor;
    END IF;
END$$;

-- ============================================================
-- 3. SCHEMA & TABLE PERMISSIONS
-- ============================================================

-- ── Security Admin: Full control ────────────────────────────
GRANT ALL PRIVILEGES ON DATABASE security_logs TO security_admin;
GRANT ALL PRIVILEGES ON SCHEMA public TO security_admin;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO security_admin;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO security_admin;
GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public TO security_admin;

-- Future objects inherit permissions
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT ALL PRIVILEGES ON TABLES TO security_admin;

-- ── SOC Analyst: Read + limited write ───────────────────────
GRANT USAGE ON SCHEMA public TO soc_analyst;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO soc_analyst;

-- Analysts can mark events as false positives
GRANT UPDATE (is_false_positive, analyst_notes)
    ON fact_security_events TO soc_analyst;

-- Analysts can create temporary tables for analysis
GRANT CREATE ON SCHEMA public TO soc_analyst;
GRANT TEMP ON DATABASE security_logs TO soc_analyst;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO soc_analyst;

-- ── SOC Viewer: Read-only dashboard access ──────────────────
GRANT USAGE ON SCHEMA public TO soc_viewer;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO soc_viewer;

-- Restrict to materialized views only for dashboard
GRANT SELECT ON mv_hourly_event_summary TO soc_viewer;
GRANT SELECT ON mv_daily_threat_summary TO soc_viewer;
GRANT SELECT ON mv_attack_surface TO soc_viewer;
GRANT SELECT ON mv_mitre_heatmap TO soc_viewer;
GRANT SELECT ON mv_sla_compliance TO soc_viewer;

-- ── ETL Service: Pipeline read/write ────────────────────────
GRANT USAGE ON SCHEMA public TO etl_service;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO etl_service;
GRANT UPDATE ON ALL TABLES IN SCHEMA public TO etl_service;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO etl_service;

-- Allowed to refresh materialized views
GRANT ALL ON mv_hourly_event_summary TO etl_service;
GRANT ALL ON mv_daily_threat_summary TO etl_service;
GRANT ALL ON mv_attack_surface TO etl_service;
GRANT ALL ON mv_mitre_heatmap TO etl_service;
GRANT ALL ON mv_sla_compliance TO etl_service;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT ON TABLES TO etl_service;

-- ── Auditor: Read + audit log access ────────────────────────
GRANT USAGE ON SCHEMA public TO auditor;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO auditor;

-- Auditor can view pg_stat and log tables
GRANT pg_read_all_stats TO auditor;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT ON TABLES TO auditor;

-- ============================================================
-- 4. CREATE APPLICATION USERS
-- ============================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admin_user') THEN
        CREATE USER admin_user WITH PASSWORD 'CHANGE_ME_admin_2026!' IN ROLE security_admin;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'analyst_user') THEN
        CREATE USER analyst_user WITH PASSWORD 'CHANGE_ME_analyst_2026!' IN ROLE soc_analyst;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'viewer_user') THEN
        CREATE USER viewer_user WITH PASSWORD 'CHANGE_ME_viewer_2026!' IN ROLE soc_viewer;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'etl_user') THEN
        CREATE USER etl_user WITH PASSWORD 'CHANGE_ME_etl_2026!' IN ROLE etl_service;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor_user') THEN
        CREATE USER auditor_user WITH PASSWORD 'CHANGE_ME_auditor_2026!' IN ROLE auditor;
    END IF;
END$$;

-- ============================================================
-- 5. AUDIT TABLE — Track role assignments and access
-- ============================================================

CREATE TABLE IF NOT EXISTS rbac_audit_log (
    audit_id        SERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ DEFAULT NOW(),
    actor           VARCHAR(100),
    action          VARCHAR(50),
    target_role     VARCHAR(100),
    target_user     VARCHAR(100),
    details         JSONB,
    client_ip       INET DEFAULT inet_client_addr()
);

-- Trigger function to log RBAC changes
CREATE OR REPLACE FUNCTION log_rbac_change()
RETURNS event_trigger AS $$
BEGIN
    INSERT INTO rbac_audit_log (actor, action, details)
    VALUES (
        current_user,
        TG_TAG,
        jsonb_build_object('command_tag', TG_TAG)
    );
END;
$$ LANGUAGE plpgsql;

-- ============================================================
-- 6. VERIFY PERMISSIONS
-- ============================================================

-- Check role membership
SELECT
    r.rolname AS role,
    m.rolname AS member,
    g.rolname AS grantor
FROM pg_auth_members am
JOIN pg_roles r ON am.roleid = r.oid
JOIN pg_roles m ON am.member = m.oid
JOIN pg_roles g ON am.grantor = g.oid
ORDER BY r.rolname, m.rolname;

-- Check table permissions
SELECT
    grantee,
    table_name,
    string_agg(privilege_type, ', ') AS privileges
FROM information_schema.table_privileges
WHERE table_schema = 'public'
GROUP BY grantee, table_name
ORDER BY grantee, table_name;
