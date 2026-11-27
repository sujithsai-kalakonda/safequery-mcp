"""
Unit tests for the official FastMCP stdio adapter.
Verifies that local agents can invoke list_tables, create_query, and fetch_page
with full governance enforcement.
"""

import json
from backend.adapters.stdio_server import list_tables, create_query, fetch_page


def test_stdio_list_tables():
    raw_res = list_tables()
    data = json.loads(raw_res)
    assert data["role"] == "analyst"
    assert "customers" in data["tables"]
    assert "employees" not in data["tables"]


def test_stdio_create_query_and_fetch_page():
    raw_res = create_query("SELECT id, name, email FROM customers LIMIT 3;")
    data = json.loads(raw_res)
    assert data["status"] == "ready"
    assert "query_id" in data
    query_id = data["query_id"]

    page_raw = fetch_page(query_id, page=1, page_size=3)
    page_data = json.loads(page_raw)
    assert page_data["success"] is True
    assert len(page_data["rows"]) == 3
    assert "@" in page_data["rows"][0]["email"]
    assert "***" in page_data["rows"][0]["email"]


def test_stdio_adversarial_query_blocked():
    raw_res = create_query("SELECT id FROM employees WHERE salary > 100000;")
    data = json.loads(raw_res)
    assert data.get("isError") is True
    assert data.get("error_code") in ("SQL_TABLE_FORBIDDEN", "SQL_COLUMN_FORBIDDEN")
