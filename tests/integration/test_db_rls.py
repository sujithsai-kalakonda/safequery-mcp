"""
Integration tests for Database Permissions, Row-Level Security (RLS), and SET LOCAL isolation.
Verifies that:
1. 'safequery_app' role can NEVER perform INSERT, UPDATE, DELETE, or DROP.
2. 'safequery_app' obeys RLS regional filtering for the manager role.
3. SET LOCAL settings do not leak across consecutive connection queries.
"""

import os
import pytest
import psycopg

APP_DATABASE_URL = os.getenv(
    "APP_DATABASE_URL",
    "postgresql://safequery_app:safequery_app_secret_pass@localhost:5433/safequery_db"
)


@pytest.fixture
def db_conn():
    conn = psycopg.connect(APP_DATABASE_URL, autocommit=False)
    yield conn
    conn.close()


def test_write_prevention_insert(db_conn):
    """Verify that INSERT is physically rejected by Postgres permissions."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.cursor() as cur:
            cur.execute(
                "INSERT INTO customers (name, email, phone, address, region) "
                "VALUES ('Hacker', 'hacker@exploit.io', '000', 'Darknet', 'US-West');"
            )


def test_write_prevention_drop_table(db_conn):
    """Verify that DROP TABLE is physically rejected."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.cursor() as cur:
            cur.execute("DROP TABLE customers;")


def test_write_prevention_update(db_conn):
    """Verify that UPDATE is physically rejected."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db_conn.cursor() as cur:
            cur.execute("UPDATE products SET price = 0.01;")


def test_rls_manager_regional_isolation(db_conn):
    """Verify that a manager in US-East can only see US-East orders via RLS."""
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            # Set transaction-bound role context
            cur.execute("SET LOCAL app.current_user_role = 'manager';")
            cur.execute("SET LOCAL app.current_user_region = 'US-East';")

            cur.execute("SELECT DISTINCT region FROM orders;")
            regions = [row[0] for row in cur.fetchall()]

            # Manager must only see US-East, never EU-Central or US-West
            assert regions == ["US-East"]


def test_rls_admin_sees_all_regions(db_conn):
    """Verify that an admin sees all regions across orders."""
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_user_role = 'admin';")
            cur.execute("SELECT DISTINCT region FROM orders;")
            regions = {row[0] for row in cur.fetchall()}

            assert "US-East" in regions
            assert "US-West" in regions
            assert "EU-Central" in regions


def test_rls_employee_team_isolation(db_conn):
    """Verify that a manager in 'Security' team only sees Security employees."""
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_user_role = 'manager';")
            cur.execute("SET LOCAL app.current_user_team = 'Security';")

            cur.execute("SELECT DISTINCT team FROM employees;")
            teams = [row[0] for row in cur.fetchall()]

            assert teams == ["Security"]


def test_set_local_does_not_leak_across_transactions(db_conn):
    """Verify that SET LOCAL settings disappear once transaction completes."""
    # Transaction 1: set as admin
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_user_role = 'admin';")
            cur.execute("SELECT current_setting('app.current_user_role', true);")
            assert cur.fetchone()[0] == "admin"

    # Transaction 2: should be empty / default, NOT admin!
    with db_conn.transaction():
        with db_conn.cursor() as cur:
            cur.execute("SELECT current_setting('app.current_user_role', true);")
            role_in_next_txn = cur.fetchone()[0]
            assert role_in_next_txn is None or role_in_next_txn == ""
