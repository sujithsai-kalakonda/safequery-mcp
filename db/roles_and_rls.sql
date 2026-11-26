-- ========================================================
-- SafeQuery MCP: Roles & Row-Level Security (RLS)
-- Ground-truth defense: the application role cannot write,
-- and RLS filters rows at the engine level.
-- ========================================================

-- 1. Create the dedicated restricted application role
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'safequery_app') THEN
        CREATE ROLE safequery_app WITH LOGIN PASSWORD 'safequery_app_secret_pass';
    END IF;
END
$$;

-- 2. Grant strictly read-only permissions to the application role
GRANT USAGE ON SCHEMA public TO safequery_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO safequery_app;

-- Ensure future tables inherit SELECT-only
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO safequery_app;

-- Revoke all write/DDL privileges explicitly
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM safequery_app;
REVOKE CREATE ON SCHEMA public FROM safequery_app;

-- 3. Enable Row-Level Security (RLS) on sensitive tables
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE employees ENABLE ROW LEVEL SECURITY;

-- Notice: By default, table owners bypass RLS, but normal roles are forced to follow RLS.
-- FORCE ROW LEVEL SECURITY ensures even table owners obey RLS if switched.
ALTER TABLE orders FORCE ROW LEVEL SECURITY;
ALTER TABLE employees FORCE ROW LEVEL SECURITY;

-- 4. RLS Policy for Orders:
-- - 'admin' or 'analyst': can see orders across all regions.
-- - 'manager': can only see orders where region matches 'app.current_user_region'.
DROP POLICY IF EXISTS orders_regional_policy ON orders;
CREATE POLICY orders_regional_policy ON orders
    FOR SELECT
    TO safequery_app
    USING (
        NULLIF(current_setting('app.current_user_role', true), '') IN ('admin', 'analyst')
        OR
        region = NULLIF(current_setting('app.current_user_region', true), '')
    );

-- 5. RLS Policy for Employees:
-- - 'admin': can see all employees.
-- - 'manager': can see employees within their own team.
-- - 'analyst': cannot see employee rows.
DROP POLICY IF EXISTS employees_team_policy ON employees;
CREATE POLICY employees_team_policy ON employees
    FOR SELECT
    TO safequery_app
    USING (
        NULLIF(current_setting('app.current_user_role', true), '') = 'admin'
        OR
        (
            NULLIF(current_setting('app.current_user_role', true), '') = 'manager'
            AND team = NULLIF(current_setting('app.current_user_team', true), '')
        )
    );
