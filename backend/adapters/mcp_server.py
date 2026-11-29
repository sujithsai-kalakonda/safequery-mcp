"""
Streamable HTTP Model Context Protocol (MCP) Server for SafeQuery.
Exposes database query capabilities to AI agents over standard JSON-RPC 2.0.
Implements the 5 core tools:
1. list_tables
2. create_query
3. fetch_page
4. explain_query
5. approve_query
"""

import json
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, Request, Header
from fastapi.responses import JSONResponse, FileResponse
import os
from pydantic import BaseModel
import psycopg

from backend.safequery_core import (
    PolicyEngine,
    SQLValidator,
    CostEstimator,
    QueryExecutor,
    HandleStore,
    AuthManager,
    CallerContext
)

app = FastAPI(
    title="SafeQuery MCP Server",
    description="Governed Database MCP Server with Dual-Layer Defense & Cost Gating",
    version="1.0.0"
)

# Initialize core governance engine singletons
policy = PolicyEngine()
validator = SQLValidator(policy)
cost_estimator = CostEstimator()
executor = QueryExecutor(policy=policy)
handle_store = HandleStore()
auth_manager = AuthManager()

# Tool schemas exposed via tools/list
MCP_TOOLS = [
    {
        "name": "list_tables",
        "description": "Lists database tables and permitted schema columns for your authenticated role.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "required": []
        }
    },
    {
        "name": "create_query",
        "description": "Validates, cost-checks, executes a read-only query, and returns a secure query_id handle with masked rows.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "The SELECT query to execute."
                }
            },
            "required": ["sql"]
        }
    },
    {
        "name": "fetch_page",
        "description": "Retrieves a page of masked rows for an existing query_id handle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query_id": {
                    "type": "string",
                    "description": "The opaque query handle returned by create_query."
                },
                "page": {
                    "type": "integer",
                    "description": "Page number (1-based, default 1).",
                    "default": 1
                },
                "page_size": {
                    "type": "integer",
                    "description": "Number of rows per page (default 50, max 200).",
                    "default": 50
                }
            },
            "required": ["query_id"]
        }
    },
    {
        "name": "explain_query",
        "description": "Estimates query execution cost and plan rows without executing the query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "The SQL query to cost-estimate."
                }
            },
            "required": ["sql"]
        }
    },
    {
        "name": "approve_query",
        "description": "Approves and completes an expensive query that returned 'needs_approval'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query_id": {
                    "type": "string",
                    "description": "The query handle requiring approval."
                },
                "decision": {
                    "type": "string",
                    "enum": ["approve", "reject"],
                    "description": "Human decision to proceed or decline."
                }
            },
            "required": ["query_id", "decision"]
        }
    }
]


# In-memory store for pending approval queries: query_id -> {sql, caller_context, primary_table}
pending_approvals: Dict[str, Dict[str, Any]] = {}


@app.get("/health")
def healthcheck():
    """Healthcheck endpoint for Render / Cloud Run container probes."""
    return {"status": "healthy", "service": "safequery-mcp", "protocol": "mcp/streamable-http"}


@app.get("/")
@app.get("/studio")
async def serve_studio():
    """Serves the interactive SafeQuery MCP Recruiter Studio."""
    static_file = os.path.join(os.path.dirname(__file__), "static", "index.html")
    if os.path.exists(static_file):
        return FileResponse(static_file)
    return JSONResponse({"status": "running", "service": "safequery-mcp"})


def _format_mcp_success(data: Any) -> Dict[str, Any]:
    """Formats output into standard MCP content block."""
    text_content = json.dumps(data, indent=2, default=str)
    return {
        "content": [{"type": "text", "text": text_content}],
        "isError": False
    }


def _format_mcp_error(code: str, message: str, retryable: bool = False) -> Dict[str, Any]:
    """Formats structured error output into standard MCP error content block."""
    err_payload = {
        "error_code": code,
        "message": message,
        "retryable": retryable
    }
    return {
        "content": [{"type": "text", "text": json.dumps(err_payload, indent=2)}],
        "isError": True
    }


@app.post("/mcp")
async def handle_mcp_rpc(request: Request, authorization: Optional[str] = Header(None)):
    """
    Standard Streamable HTTP JSON-RPC 2.0 handler for MCP.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error: Invalid JSON"}, "id": None}
        )

    method = body.get("method")
    rpc_id = body.get("id")
    params = body.get("params", {})

    # 1. Handle MCP Lifecycle: initialize
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {"listChanged": False}
                },
                "serverInfo": {
                    "name": "safequery-mcp",
                    "version": "1.0.0"
                }
            }
        }

    # 2. Handle MCP Discovery: tools/list
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "tools": MCP_TOOLS
            }
        }

    # 3. Handle Tool Execution: tools/call
    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments", {})

        # Resolve authenticated caller
        try:
            caller = auth_manager.resolve_caller(authorization)
        except ValueError as e:
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": _format_mcp_error("AUTH_INVALID", str(e), retryable=False)
            }

        # Route tool execution
        tool_result = await execute_tool(tool_name, arguments, caller)
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": tool_result
        }

    # Unknown JSON-RPC method
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": -32601, "message": f"Method '{method}' not found"}
    }


async def execute_tool(tool_name: str, arguments: Dict[str, Any], caller: CallerContext) -> Dict[str, Any]:
    """Dispatches tool execution with governance checks."""
    
    # Tool 1: list_tables
    if tool_name == "list_tables":
        allowed_tables = policy.get_allowed_tables(caller.role)
        schema_summary = {}
        for tbl in allowed_tables:
            masked = list(policy.get_masked_columns(caller.role, tbl))
            hidden = list(policy.get_hidden_columns(caller.role, tbl))
            schema_summary[tbl] = {
                "access": "accessible",
                "masked_columns": masked,
                "hidden_columns": hidden
            }
        return _format_mcp_success({
            "role": caller.role,
            "tables": schema_summary
        })

    # Tool 2: explain_query
    if tool_name == "explain_query":
        raw_sql = arguments.get("sql", "")
        val_res = validator.validate(raw_sql, role=caller.role)
        if not val_res.is_valid:
            return _format_mcp_error(val_res.error_code, val_res.error_message, val_res.retryable)

        try:
            with psycopg.connect(executor.db_url, autocommit=False) as conn:
                with conn.transaction():
                    conn.execute("SET TRANSACTION READ ONLY;")
                    estimate = cost_estimator.estimate_cost(conn, val_res.normalized_sql)
                    return _format_mcp_success({
                        "sql": val_res.normalized_sql,
                        "cost": estimate.cost,
                        "estimated_rows": estimate.estimated_rows,
                        "requires_approval": estimate.requires_approval,
                        "reason": estimate.reason
                    })
        except Exception as e:
            return _format_mcp_error("EXPLAIN_ERROR", f"Failed to cost query: {str(e)}")

    # Tool 3: create_query
    if tool_name == "create_query":
        raw_sql = arguments.get("sql", "")
        
        # Step A: Validate AST
        val_res = validator.validate(raw_sql, role=caller.role)
        if not val_res.is_valid:
            return _format_mcp_error(val_res.error_code, val_res.error_message, val_res.retryable)

        normalized_sql = val_res.normalized_sql
        primary_table = val_res.tables_referenced[0] if val_res.tables_referenced else None

        # Step B: Estimate Cost
        try:
            with psycopg.connect(executor.db_url, autocommit=False) as conn:
                with conn.transaction():
                    conn.execute("SET TRANSACTION READ ONLY;")
                    estimate = cost_estimator.estimate_cost(conn, normalized_sql)
        except Exception as e:
            return _format_mcp_error("EXPLAIN_ERROR", f"Failed to cost query: {str(e)}")

        # Step C: Mint opaque handle
        query_id = handle_store.mint_handle(caller.subject, caller.role)

        # Step D: Check if approval required
        if estimate.requires_approval:
            pending_approvals[query_id] = {
                "sql": normalized_sql,
                "caller": caller,
                "primary_table": primary_table,
                "cost": estimate.cost
            }
            return _format_mcp_success({
                "status": "needs_approval",
                "query_id": query_id,
                "cost_estimate": estimate.cost,
                "estimated_rows": estimate.estimated_rows,
                "reason": estimate.reason,
                "message": "Query cost exceeds automatic threshold. Call approve_query(query_id, 'approve') to execute."
            })

        # Step E: Execute safely
        exec_res = executor.execute_query(
            sql=normalized_sql,
            role=caller.role,
            region=caller.region,
            team=caller.team,
            primary_table=primary_table
        )

        if not exec_res.success:
            return _format_mcp_error(exec_res.error_code, exec_res.error_message)

        # Step F: Store in Redis handle cache
        handle_store.store_result(
            handle=query_id,
            subject=caller.subject,
            role=caller.role,
            rows=exec_res.rows,
            column_names=exec_res.column_names,
            cost=estimate.cost
        )

        return _format_mcp_success({
            "status": "ready",
            "query_id": query_id,
            "row_count": exec_res.total_rows,
            "cost_estimate": estimate.cost,
            "message": f"Query executed successfully. Call fetch_page('{query_id}', page=1) to retrieve results."
        })

    # Tool 4: fetch_page
    if tool_name == "fetch_page":
        query_id = arguments.get("query_id", "")
        page = int(arguments.get("page", 1))
        page_size = int(arguments.get("page_size", 50))

        page_data = handle_store.fetch_page(
            handle=query_id,
            caller_subject=caller.subject,
            page=page,
            page_size=page_size
        )

        if not page_data.get("success"):
            return _format_mcp_error(page_data.get("error_code"), page_data.get("error_message"))

        return _format_mcp_success(page_data)

    # Tool 5: approve_query
    if tool_name == "approve_query":
        query_id = arguments.get("query_id", "")
        decision = arguments.get("decision", "").lower()

        pending = pending_approvals.pop(query_id, None)
        if not pending:
            return _format_mcp_error("NOT_FOUND", "No pending query found matching this handle.")

        if decision != "approve":
            return _format_mcp_success({
                "status": "rejected",
                "query_id": query_id,
                "message": "Query execution cancelled by approval rejection."
            })

        # Execute approved query
        exec_res = executor.execute_query(
            sql=pending["sql"],
            role=pending["caller"].role,
            region=pending["caller"].region,
            team=pending["caller"].team,
            primary_table=pending["primary_table"]
        )

        if not exec_res.success:
            return _format_mcp_error(exec_res.error_code, exec_res.error_message)

        handle_store.store_result(
            handle=query_id,
            subject=caller.subject,
            role=caller.role,
            rows=exec_res.rows,
            column_names=exec_res.column_names,
            cost=pending.get("cost", 0.0)
        )

        return _format_mcp_success({
            "status": "ready",
            "query_id": query_id,
            "row_count": exec_res.total_rows,
            "message": f"Approved query executed successfully. Call fetch_page('{query_id}', page=1) to retrieve results."
        })

    return _format_mcp_error("TOOL_NOT_FOUND", f"Unknown tool: '{tool_name}'")
