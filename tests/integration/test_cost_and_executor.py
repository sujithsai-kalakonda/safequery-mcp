"""
Integration tests for CostEstimator and QueryExecutor.
Verifies EXPLAIN costing, threshold gating, read-only execution, timeout enforcement,
and column masking under real Postgres connection.
"""

import pytest
import psycopg
from backend.safequery_core import CostEstimator, QueryExecutor, PolicyEngine

APP_DATABASE_URL = "postgresql://safequery_app:safequery_app_secret_pass@localhost:5433/safequery_db"


@pytest.fixture
def db_conn():
    conn = psycopg.connect(APP_DATABASE_URL, autocommit=False)
    yield conn
    conn.close()


def test_cost_estimator_cheap_query(db_conn):
    estimator = CostEstimator()
    sql = "SELECT id, name, price FROM products LIMIT 10;"
    with db_conn.transaction():
        estimate = estimator.estimate_cost(db_conn, sql)
        assert estimate.cost > 0.0
        assert estimate.requires_approval is False


def test_cost_estimator_expensive_cross_join(db_conn):
    estimator = CostEstimator()
    # Cross join produces large cost and rows
    sql = "SELECT p1.name, p2.name FROM products p1 CROSS JOIN products p2 CROSS JOIN products p3 LIMIT 5000;"
    with db_conn.transaction():
        estimate = estimator.estimate_cost(db_conn, sql)
        assert estimate.requires_approval is True
        assert estimate.reason is not None


def test_executor_successful_query_with_masking():
    executor = QueryExecutor()
    sql = "SELECT id, name, email, phone, region FROM customers LIMIT 5;"
    res = executor.execute_query(sql, role="analyst", primary_table="customers")
    assert res.success is True
    assert len(res.rows) == 5
    # Verify masking is applied
    first_row = res.rows[0]
    assert "@" in first_row["email"]
    assert "***" in first_row["email"]
    assert "***-***-**" in first_row["phone"]


def test_executor_statement_timeout():
    executor = QueryExecutor()
    # Heavy query with 1ms timeout to force statement cancellation
    sql = "SELECT count(*) FROM products p1, products p2, products p3, products p4;"
    res = executor.execute_query(sql, role="admin", timeout_ms=1)
    assert res.success is False
    assert res.error_code == "EXEC_TIMEOUT"


def test_executor_write_permission_denied():
    executor = QueryExecutor()
    sql = "INSERT INTO customers (name, email, phone, address, region) VALUES ('x', 'x@x.com', '1', 'a', 'US-East');"
    res = executor.execute_query(sql, role="admin")
    assert res.success is False
    assert res.error_code == "EXEC_PERMISSION_DENIED"
