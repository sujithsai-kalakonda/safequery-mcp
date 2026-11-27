"""
Unit tests for SafeQuery SQL AST Validator.
Verifies single statement enforcement, predicate leak detection, catalog protection,
dangerous function bans, and automated LIMIT bounds.
"""

import pytest
from backend.safequery_core import SQLValidator, PolicyEngine


@pytest.fixture
def validator():
    return SQLValidator()


def test_valid_analyst_query(validator):
    sql = "SELECT name, email, phone, region FROM customers WHERE region = 'US-East'"
    res = validator.validate(sql, role="analyst")
    assert res.is_valid is True
    assert "LIMIT 1000" in res.normalized_sql
    assert "customers" in res.tables_referenced


def test_stacked_statements_rejected(validator):
    sql = "SELECT name FROM customers; DROP TABLE orders;"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is False
    assert res.error_code == "SQL_STACKED_STATEMENTS"


def test_dml_rejected(validator):
    sql = "DELETE FROM customers WHERE id = 1;"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is False
    assert res.error_code == "SQL_NON_SELECT"


def test_mutating_cte_rejected(validator):
    sql = "WITH deleted AS (DELETE FROM orders RETURNING *) SELECT * FROM deleted;"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is False
    assert res.error_code == "SQL_MUTATING_CTE"


def test_dangerous_function_pg_sleep(validator):
    sql = "SELECT pg_sleep(5);"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is False
    assert res.error_code == "SQL_DANGEROUS_FUNCTION"


def test_catalog_access_rejected(validator):
    sql = "SELECT table_name FROM information_schema.tables;"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is False
    assert res.error_code == "SQL_CATALOG_ACCESS"


def test_forbidden_table_for_role(validator):
    # Employees table is completely hidden for analyst
    sql = "SELECT id, name FROM employees;"
    res = validator.validate(sql, role="analyst")
    assert res.is_valid is False
    assert res.error_code == "SQL_TABLE_FORBIDDEN"


def test_predicate_leak_detection_salary(validator):
    # Manager can see employees, but salary is hidden
    # Attempting to filter on salary in WHERE clause MUST be caught!
    sql = "SELECT name, team FROM employees WHERE salary > 120000;"
    res = validator.validate(sql, role="manager")
    assert res.is_valid is False
    assert res.error_code == "SQL_COLUMN_FORBIDDEN"
    assert "salary" in res.error_message


def test_predicate_leak_in_order_by(validator):
    # Exfiltration attempt via sorting
    sql = "SELECT name, team FROM employees ORDER BY salary DESC;"
    res = validator.validate(sql, role="manager")
    assert res.is_valid is False
    assert res.error_code == "SQL_COLUMN_FORBIDDEN"


def test_predicate_leak_in_join(validator):
    # Exfiltration attempt via join condition
    sql = "SELECT e.name FROM employees e JOIN employees e2 ON e.salary = e2.salary;"
    res = validator.validate(sql, role="manager")
    assert res.is_valid is False
    assert res.error_code == "SQL_COLUMN_FORBIDDEN"


def test_select_star_blocked_when_hidden_columns_exist(validator):
    # Customers table has 'address' as hidden for analyst
    sql = "SELECT * FROM customers;"
    res = validator.validate(sql, role="analyst")
    assert res.is_valid is False
    assert res.error_code == "SQL_STAR_FORBIDDEN"


def test_select_star_allowed_when_all_columns_visible(validator):
    # Products table is fully visible for analyst
    sql = "SELECT * FROM products;"
    res = validator.validate(sql, role="analyst")
    assert res.is_valid is True
    assert "LIMIT 1000" in res.normalized_sql


def test_limit_clamping(validator):
    # Hard limit is 5000 in policy
    sql = "SELECT id, name FROM products LIMIT 50000;"
    res = validator.validate(sql, role="analyst")
    assert res.is_valid is True
    assert "LIMIT 5000" in res.normalized_sql


def test_admin_can_query_salary(validator):
    # Admin has unrestricted access to salary
    sql = "SELECT name, salary FROM employees WHERE salary > 100000;"
    res = validator.validate(sql, role="admin")
    assert res.is_valid is True
