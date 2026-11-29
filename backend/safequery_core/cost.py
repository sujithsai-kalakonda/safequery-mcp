"""
Postgres Cost Estimator for SafeQuery MCP.
Runs EXPLAIN (FORMAT JSON) to extract plan cost and estimated rows before execution.
Enforces human-in-the-loop approval when thresholds are exceeded.
"""

from dataclasses import dataclass
from typing import Optional, Dict, Any
import os
import yaml
from pathlib import Path
import psycopg


@dataclass
class CostEstimate:
    cost: float
    estimated_rows: int
    requires_approval: bool
    reason: Optional[str] = None


class CostEstimator:
    def __init__(self, thresholds_path: Optional[str] = None):
        if not thresholds_path:
            base_dir = Path(__file__).resolve().parent.parent
            thresholds_path = os.path.join(base_dir, "config", "thresholds.yaml")
        
        self.thresholds_path = thresholds_path
        self.config = self._load_config()

    def _load_config(self) -> Dict[str, Any]:
        if not os.path.exists(self.thresholds_path):
            return {
                "cost_gate": {"max_cost_auto_approve": 500.0, "max_rows_auto_approve": 2000}
            }
        with open(self.thresholds_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def estimate_cost(self, conn: psycopg.Connection, sql: str) -> CostEstimate:
        """
        Runs EXPLAIN (FORMAT JSON) on the normalized query inside a read-only transaction.
        Never executes the actual query (no ANALYZE).
        """
        explain_sql = f"EXPLAIN (FORMAT JSON) {sql}"
        
        with conn.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '1500ms';")
            cur.execute(explain_sql)
            result = cur.fetchone()
            if not result or not result[0]:
                return CostEstimate(cost=0.0, estimated_rows=0, requires_approval=False)

            plan_data = result[0][0]["Plan"]
            total_cost = float(plan_data.get("Total Cost", 0.0))
            plan_rows = int(plan_data.get("Plan Rows", 0))

        cost_cfg = self.config.get("cost_gate", {})
        max_cost = float(cost_cfg.get("max_cost_auto_approve", 500.0))
        max_rows = int(cost_cfg.get("max_rows_auto_approve", 2000))

        requires_approval = False
        reason = None

        if total_cost > max_cost:
            requires_approval = True
            reason = f"Estimated query cost ({total_cost:.1f}) exceeds auto-approval threshold ({max_cost:.1f})."
        elif plan_rows > max_rows:
            requires_approval = True
            reason = f"Estimated output rows ({plan_rows}) exceeds auto-approval threshold ({max_rows})."

        return CostEstimate(
            cost=total_cost,
            estimated_rows=plan_rows,
            requires_approval=requires_approval,
            reason=reason
        )
