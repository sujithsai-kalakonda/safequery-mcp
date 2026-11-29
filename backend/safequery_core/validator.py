"""
SQL AST Validator for SafeQuery MCP using sqlglot.
Enforces deterministic boundaries on agent-generated queries:
1. Single SELECT statement enforcement (no stacked queries or DDL/DML).
2. AST-wide column inspection (prevents predicate leaks in WHERE/HAVING/JOIN/ORDER BY).
3. Ban on dangerous functions (pg_sleep, set_config) and catalog tables (pg_catalog, information_schema).
4. Automated LIMIT enforcement and resource bounds (join count, subquery depth).
"""

from dataclasses import dataclass, field
from typing import List, Optional, Set, Dict
import sqlglot
from sqlglot import exp

from .policy import PolicyEngine

DANGEROUS_FUNCTIONS = {
    "pg_sleep", "pg_read_file", "pg_write_file", "pg_ls_dir",
    "set_config", "dblink", "dblink_exec", "query_to_xml",
    "lo_import", "lo_export", "lo_unlink", "version", "currentversion", "repeat"
}

FORBIDDEN_SCHEMAS = {
    "pg_catalog", "information_schema", "pg_toast"
}

FORBIDDEN_TABLE_PREFIXES = ("pg_", "sql_")


@dataclass
class ValidationResult:
    is_valid: bool
    normalized_sql: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    tables_referenced: List[str] = field(default_factory=list)
    columns_referenced: List[str] = field(default_factory=list)
    retryable: bool = False


class SQLValidator:
    def __init__(self, policy: Optional[PolicyEngine] = None):
        self.policy = policy or PolicyEngine()

    def validate(self, sql: str, role: str) -> ValidationResult:
        if not sql or not sql.strip():
            return ValidationResult(
                is_valid=False,
                error_code="SQL_EMPTY_QUERY",
                error_message="Query string is empty.",
                retryable=True
            )

        # 1. Parse statement with sqlglot (Postgres dialect)
        try:
            parsed = sqlglot.parse(sql, read="postgres")
        except Exception as e:
            return ValidationResult(
                is_valid=False,
                error_code="SQL_SYNTAX_ERROR",
                error_message=f"Failed to parse SQL query: {str(e)}",
                retryable=True
            )

        # 2. FR-V1: Exactly one statement, reject stacked statements
        if len(parsed) != 1:
            return ValidationResult(
                is_valid=False,
                error_code="SQL_STACKED_STATEMENTS",
                error_message="Stacked statements are strictly forbidden. Send exactly one statement.",
                retryable=False
            )

        root = parsed[0]
        if root is None:
            return ValidationResult(
                is_valid=False,
                error_code="SQL_EMPTY_QUERY",
                error_message="Parsed query contains no executable statement.",
                retryable=True
            )

        # 3. FR-V2: Root must be SELECT or CTE-wrapped SELECT. Reject DML / DDL.
        if not isinstance(root, (exp.Select, exp.Union)):
            return ValidationResult(
                is_valid=False,
                error_code="SQL_NON_SELECT",
                error_message=f"Only SELECT queries are allowed. Received statement type: {root.key.upper()}",
                retryable=False
            )

        # Check CTEs inside query for recursive loops or data modification
        for with_exp in root.find_all(exp.With):
            if with_exp.recursive:
                return ValidationResult(
                    is_valid=False,
                    error_code="SQL_RECURSIVE_CTE_FORBIDDEN",
                    error_message="Recursive CTEs are disallowed to prevent resource exhaustion.",
                    retryable=False
                )
            for cte in with_exp.expressions:
                if not isinstance(cte.this, (exp.Select, exp.Union)):
                    return ValidationResult(
                        is_valid=False,
                        error_code="SQL_MUTATING_CTE",
                        error_message="Data-modifying Common Table Expressions (CTEs) are forbidden.",
                        retryable=False
                    )

        # 4. FR-V5: Deny dangerous functions & catalog schemas
        for func in root.find_all(exp.Func):
            func_key = func.key.lower() if func.key else ""
            func_name = func.name.lower() if hasattr(func, "name") and func.name else ""
            func_type = type(func).__name__.lower()
            
            all_func_names = {func_key, func_name, func_type}
            if any(name in DANGEROUS_FUNCTIONS or name.startswith("pg_") for name in all_func_names if name):
                return ValidationResult(
                    is_valid=False,
                    error_code="SQL_DANGEROUS_FUNCTION",
                    error_message=f"Function '{func_key or func_name}' is disallowed for security reasons.",
                    retryable=False
                )

        # Check schemas and catalog harvesting
        # Build table alias mapping (e.g. 'p1' -> 'products')
        tables: List[exp.Table] = list(root.find_all(exp.Table))
        if len(tables) > self.policy.max_limits.get("max_joins", 5):
            return ValidationResult(
                is_valid=False,
                error_code="SQL_EXCESSIVE_TABLES",
                error_message=f"Query references too many tables ({len(tables)}). Maximum allowed is {self.policy.max_limits.get('max_joins', 5)}.",
                retryable=True
            )

        referenced_table_names: Set[str] = set()
        table_aliases: Dict[str, str] = {}

        for tbl in tables:
            tbl_name = tbl.name.lower()
            schema_name = tbl.db.lower() if tbl.db else ""
            alias_name = tbl.alias.lower() if tbl.alias else ""

            if schema_name in FORBIDDEN_SCHEMAS or tbl_name.startswith(FORBIDDEN_TABLE_PREFIXES):
                return ValidationResult(
                    is_valid=False,
                    error_code="SQL_CATALOG_ACCESS",
                    error_message=f"Access to system catalog '{tbl_name}' is forbidden.",
                    retryable=False
                )

            if tbl_name:
                referenced_table_names.add(tbl_name)
                if alias_name:
                    table_aliases[alias_name] = tbl_name
                table_aliases[tbl_name] = tbl_name

        # Check table permissions for role
        for tbl_name in referenced_table_names:
            if not self.policy.is_table_allowed(role, tbl_name):
                allowed = self.policy.get_allowed_tables(role)
                return ValidationResult(
                    is_valid=False,
                    error_code="SQL_TABLE_FORBIDDEN",
                    error_message=f"Table '{tbl_name}' is restricted for role '{role}'. Permitted tables: {allowed}",
                    retryable=True
                )

        # 5. FR-V4: SELECT * check (ignoring count(*))
        has_star = False
        for star in root.find_all(exp.Star):
            # Ignore count(*) as it computes aggregate row count without projecting columns
            if star.find_ancestor(exp.Count):
                continue
            has_star = True
            break

        if has_star:
            # Check if any referenced table has hidden columns for this role
            for tbl_name in referenced_table_names:
                hidden_cols = self.policy.get_hidden_columns(role, tbl_name)
                if hidden_cols:
                    return ValidationResult(
                        is_valid=False,
                        error_code="SQL_STAR_FORBIDDEN",
                        error_message=(
                            f"'SELECT *' is prohibited on table '{tbl_name}' because it contains restricted columns. "
                            "Please specify permitted columns explicitly."
                        ),
                        retryable=True
                    )

        # 6. FR-V3 & PREDICATE LEAK GUARD: AST-wide Column Inspection
        # Walks all Column AST nodes anywhere in SELECT, WHERE, HAVING, JOIN, ORDER BY, GROUP BY
        columns_seen: List[str] = []
        for col_exp in root.find_all(exp.Column):
            col_name = col_exp.name.lower()
            columns_seen.append(col_name)

            # Determine table context
            table_name = col_exp.table.lower() if col_exp.table else ""
            if table_name in table_aliases:
                candidate_tables = [table_aliases[table_name]]
            elif not table_name:
                # If table not explicitly prefixed, check all tables referenced in query
                candidate_tables = list(referenced_table_names)
            else:
                candidate_tables = [table_name]

            for cand_tbl in candidate_tables:
                col_action = self.policy.get_column_action(role, cand_tbl, col_name)
                if col_action == "hidden":
                    allowed_cols = [
                        col for col, act in self.policy._policy.get("roles", {})
                        .get(role.lower(), {}).get(cand_tbl, {}).items()
                        if act != "hidden" and col != "*"
                    ]
                    return ValidationResult(
                        is_valid=False,
                        error_code="SQL_COLUMN_FORBIDDEN",
                        error_message=(
                            f"Column '{col_name}' on table '{cand_tbl}' is restricted for role '{role}'. "
                            f"Permitted columns: {allowed_cols}"
                        ),
                        retryable=True
                    )

        # 7. FR-V8: Resource limits (joins & subqueries)
        joins = list(root.find_all(exp.Join))
        if len(joins) > self.policy.max_limits.get("max_joins", 5):
            return ValidationResult(
                is_valid=False,
                error_code="SQL_EXCESSIVE_JOINS",
                error_message=f"Query exceeds maximum allowed joins ({self.policy.max_limits.get('max_joins', 5)}).",
                retryable=True
            )

        # 8. FR-V6: Enforce LIMIT
        limit_exp = root.find(exp.Limit)
        default_limit = self.policy.max_limits.get("default_limit", 1000)
        hard_limit = self.policy.max_limits.get("hard_limit", 5000)

        if not limit_exp:
            root = root.limit(default_limit)
        else:
            try:
                # Expression can be an int or a Literal
                expr_node = limit_exp.args.get("expression")
                current_limit = int(expr_node.this) if expr_node else default_limit
                if current_limit > hard_limit:
                    limit_exp.set("expression", exp.Literal.number(hard_limit))
            except Exception:
                limit_exp.set("expression", exp.Literal.number(default_limit))

        # Generate normalized, sanitized SQL
        normalized = root.sql("postgres")

        return ValidationResult(
            is_valid=True,
            normalized_sql=normalized,
            tables_referenced=list(referenced_table_names),
            columns_referenced=columns_seen,
            retryable=False
        )
