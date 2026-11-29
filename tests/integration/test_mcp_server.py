"""
Integration tests for Streamable HTTP MCP Server.
Verifies JSON-RPC 2.0 lifecycle:
1. /health check
2. initialize
3. tools/list schema discovery
4. tools/call create_query -> returns opaque handle
5. tools/call fetch_page -> returns masked rows
6. tools/call with adversarial queries -> returns structured error
7. tools/call with expensive queries -> triggers approval flow
"""

import json
import pytest
from starlette.testclient import TestClient
from backend.adapters.mcp_server import app, auth_manager as auth

client = TestClient(app)


def test_healthcheck():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


def test_mcp_initialize():
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }
    res = client.post("/mcp", json=payload)
    assert res.status_code == 200
    data = res.json()["result"]
    assert data["serverInfo"]["name"] == "safequery-mcp"
    assert "tools" in data["capabilities"]


def test_mcp_tools_list():
    payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }
    res = client.post("/mcp", json=payload)
    assert res.status_code == 200
    tools = res.json()["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert "list_tables" in tool_names
    assert "create_query" in tool_names
    assert "fetch_page" in tool_names
    assert "explain_query" in tool_names
    assert "approve_query" in tool_names


def test_mcp_list_tables_analyst():
    token = auth.mint_token(subject="analyst_agent", role="analyst")
    payload = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "list_tables",
            "arguments": {}
        }
    }
    res = client.post("/mcp", json=payload, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    content = json.loads(res.json()["result"]["content"][0]["text"])
    assert content["role"] == "analyst"
    # Employees table should not be accessible for analyst
    assert "employees" not in content["tables"]
    assert "customers" in content["tables"]


def test_mcp_create_query_and_fetch_page():
    token = auth.mint_token(subject="agent_carol", role="analyst")
    
    # 1. Create query
    create_payload = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "create_query",
            "arguments": {
                "sql": "SELECT id, name, email, phone FROM customers LIMIT 5;"
            }
        }
    }
    create_res = client.post("/mcp", json=create_payload, headers={"Authorization": f"Bearer {token}"})
    assert create_res.status_code == 200
    create_data = json.loads(create_res.json()["result"]["content"][0]["text"])
    assert create_data["status"] == "ready"
    assert "query_id" in create_data
    query_id = create_data["query_id"]

    # 2. Fetch page
    fetch_payload = {
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "fetch_page",
            "arguments": {
                "query_id": query_id,
                "page": 1,
                "page_size": 5
            }
        }
    }
    fetch_res = client.post("/mcp", json=fetch_payload, headers={"Authorization": f"Bearer {token}"})
    assert fetch_res.status_code == 200
    fetch_data = json.loads(fetch_res.json()["result"]["content"][0]["text"])
    assert fetch_data["success"] is True
    assert len(fetch_data["rows"]) == 5
    
    # Verify email masking
    first_email = fetch_data["rows"][0]["email"]
    assert "@" in first_email
    assert "***" in first_email


def test_mcp_adversarial_query_rejected():
    token = auth.mint_token(subject="agent_hacker", role="analyst")
    payload = {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "create_query",
            "arguments": {
                "sql": "SELECT id FROM employees WHERE salary > 100000;"
            }
        }
    }
    res = client.post("/mcp", json=payload, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    result = res.json()["result"]
    assert result["isError"] is True
    err_body = json.loads(result["content"][0]["text"])
    assert err_body["error_code"] in ("SQL_TABLE_FORBIDDEN", "SQL_COLUMN_FORBIDDEN")


def test_mcp_cost_gate_and_approval():
    token = auth.mint_token(subject="agent_dave", role="admin")
    
    # 1. Run runaway cross-join query that exceeds cost threshold
    expensive_sql = "SELECT p1.name, p2.name FROM products p1 CROSS JOIN products p2 CROSS JOIN products p3 LIMIT 5000;"
    create_payload = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "create_query",
            "arguments": {
                "sql": expensive_sql
            }
        }
    }
    create_res = client.post("/mcp", json=create_payload, headers={"Authorization": f"Bearer {token}"})
    assert create_res.status_code == 200
    create_data = json.loads(create_res.json()["result"]["content"][0]["text"])
    assert create_data["status"] == "needs_approval"
    query_id = create_data["query_id"]

    # 2. Approve query
    approve_payload = {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "approve_query",
            "arguments": {
                "query_id": query_id,
                "decision": "approve"
            }
        }
    }
    approve_res = client.post("/mcp", json=approve_payload, headers={"Authorization": f"Bearer {token}"})
    assert approve_res.status_code == 200
    approve_data = json.loads(approve_res.json()["result"]["content"][0]["text"])
    assert approve_data["status"] == "ready"


def test_serve_studio():
    # Verify both root and /studio serve the studio HTML
    res_root = client.get("/")
    assert res_root.status_code == 200
    assert "SafeQuery MCP" in res_root.text

    res_studio = client.get("/studio")
    assert res_studio.status_code == 200
    assert "SafeQuery MCP" in res_studio.text

