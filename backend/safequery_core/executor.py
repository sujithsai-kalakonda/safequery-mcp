"""
Secure Query Executor for SafeQuery MCP.
Executes normalized SQL in an isolated read-only transaction with statement timeouts
and session-bound RLS variables (SET LOCAL).
"""

from typing import List, Dict, Any, Optional, Tuple
import os
import psycopg
from dataclasses import dataclass
from .policy import PolicyEngine
from .masking import mask_results


@dataclass
class ExecutionResult:
    success: bool
    rows: List[Dict[str, Any]]
    total_rows: int
    column_names: List[str]
    error_code: Optional[str] = None
    error_message: Optional[str] = None


class QueryExecutor:
    def __init__(self, db_url: Optional[str] = None, policy: Optional[PolicyEngine] = None):
        self.db_url = db_url or os.getenv(
            "APP_DATABASE_URL",
            "postgresql://safequery_app:safequery_app_secret_pass@localhost:5433/safequery_db"
        )
        self.policy = policy or PolicyEngine()

    def execute_query(
        self,
        sql: str,
        role: str,
        region: Optional[str] = None,
        team: Optional[str] = None,
        timeout_ms: int = 2000,
        primary_table: Optional[str] = None
    ) -> ExecutionResult:
        """
        Executes normalized SQL in a strict read-only transaction with SET LOCAL variables.
        Applies role-based column masking before returning rows.
        """
        try:
            with psycopg.connect(self.db_url, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        # 1. Enforce read-only transaction
                        cur.execute("SET TRANSACTION READ ONLY;")

                        # 2. Set strict statement timeout
                        cur.execute(f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms';")

                        # 3. Set RLS context variables using set_config(name, val, is_local=true)
                        cur.execute("SELECT set_config('app.current_user_role', %s, true);", (role,))
                        if region:
                            cur.execute("SELECT set_config('app.current_user_region', %s, true);", (region,))
                        if team:
                            cur.execute("SELECT set_config('app.current_user_team', %s, true);", (team,))

                        # 4. Execute the normalized query
                        cur.execute(sql)

                        if cur.description is None:
                            return ExecutionResult(
                                success=True,
                                rows=[],
                                total_rows=0,
                                column_names=[]
                            )

                        col_names = [col.name for col in cur.description]
                        raw_rows = cur.fetchall()

                        # Convert rows to list of dicts
                        dict_rows = [dict(zip(col_names, row)) for row in raw_rows]

                        # 5. Apply server-side column masking for the caller's role
                        masked_rows = mask_results(
                            dict_rows,
                            role=role,
                            table=primary_table,
                            policy=self.policy
                        )

                        return ExecutionResult(
                            success=True,
                            rows=masked_rows,
                            total_rows=len(masked_rows),
                            column_names=col_names
                        )

        except psycopg.errors.QueryCanceled:
            return ExecutionResult(
                success=False,
                rows=[],
                total_rows=0,
                column_names=[],
                error_code="EXEC_TIMEOUT",
                error_message=f"Query exceeded statement timeout of {timeout_ms}ms and was cancelled."
            )
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.ReadOnlySqlTransaction) as e:
            return ExecutionResult(
                success=False,
                rows=[],
                total_rows=0,
                column_names=[],
                error_code="EXEC_PERMISSION_DENIED",
                error_message=f"Database write rejected: {str(e)}"
            )
        except Exception as e:
            return ExecutionResult(
                success=False,
                rows=[],
                total_rows=0,
                column_names=[],
                error_code="EXEC_ERROR",
                error_message=f"Database execution error: {str(e)}"
            )
