"""
Official MCP SDK stdio adapter for SafeQuery MCP.
Allows local desktop agents (Claude Desktop, Cursor, MCP Inspector) to run
SafeQuery as a local process via standard I/O pipes using FastMCP.
"""

import json
import os
import psycopg
from mcp.server.mcpserver import MCPServer

from backend.safequery_core import (
    PolicyEngine,
    SQLValidator,
    CostEstimator,
    QueryExecutor,
    HandleStore,
    CallerContext
)

# Initialize MCPServer application
mcp = MCPServer("safequery-mcp")

# Singletons from core governance engine
policy = PolicyEngine()
validator = SQLValidator(policy)
cost_estimator = CostEstimator()
executor = QueryExecutor(policy=policy)
handle_store = HandleStore()

# Configurable desktop role (defaults to analyst for safety)
DESKTOP_ROLE = os.getenv("SAFEQUERY_DESKTOP_ROLE", "analyst")
desktop_caller = CallerContext(
    subject="desktop_user",
    role=DESKTOP_ROLE
)


@mcp.tool()
def list_tables() -> str:
    """Lists database tables and permitted schema columns for your role."""
    allowed = policy.get_allowed_tables(desktop_caller.role)
    summary = {}
    for tbl in allowed:
        summary[tbl] = {
            "masked_columns": list(policy.get_masked_columns(desktop_caller.role, tbl)),
            "hidden_columns": list(policy.get_hidden_columns(desktop_caller.role, tbl))
        }
    return json.dumps({"role": desktop_caller.role, "tables": summary}, indent=2)


@mcp.tool()
def create_query(sql: str) -> str:
    """Validates, cost-checks, executes a read-only query, and returns a secure query_id handle."""
    val_res = validator.validate(sql, role=desktop_caller.role)
    if not val_res.is_valid:
        return json.dumps({
            "isError": True,
            "error_code": val_res.error_code,
            "message": val_res.error_message,
            "retryable": val_res.retryable
        }, indent=2)

    primary_table = val_res.tables_referenced[0] if val_res.tables_referenced else None

    # Estimate cost
    with psycopg.connect(executor.db_url, autocommit=False) as conn:
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY;")
            estimate = cost_estimator.estimate_cost(conn, val_res.normalized_sql)

    query_id = handle_store.mint_handle(desktop_caller.subject, desktop_caller.role)

    if estimate.requires_approval:
        return json.dumps({
            "status": "needs_approval",
            "query_id": query_id,
            "cost_estimate": estimate.cost,
            "reason": estimate.reason,
            "message": "Query cost exceeds threshold. Approval required."
        }, indent=2)

    exec_res = executor.execute_query(
        sql=val_res.normalized_sql,
        role=desktop_caller.role,
        primary_table=primary_table
    )

    if not exec_res.success:
        return json.dumps({
            "isError": True,
            "error_code": exec_res.error_code,
            "message": exec_res.error_message
        }, indent=2)

    handle_store.store_result(
        handle=query_id,
        subject=desktop_caller.subject,
        role=desktop_caller.role,
        rows=exec_res.rows,
        column_names=exec_res.column_names,
        cost=estimate.cost
    )

    return json.dumps({
        "status": "ready",
        "query_id": query_id,
        "row_count": exec_res.total_rows,
        "cost_estimate": estimate.cost,
        "message": f"Query executed successfully. Call fetch_page('{query_id}', page=1) to retrieve results."
    }, indent=2)


@mcp.tool()
def fetch_page(query_id: str, page: int = 1, page_size: int = 50) -> str:
    """Retrieves a page of masked rows for an existing query_id handle."""
    page_data = handle_store.fetch_page(
        handle=query_id,
        caller_subject=desktop_caller.subject,
        page=page,
        page_size=page_size
    )
    return json.dumps(page_data, indent=2)


if __name__ == "__main__":
    mcp.run()
