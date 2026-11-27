"""
Policy engine for SafeQuery MCP.
Loads role-based column visibility (visible, masked, hidden) and provides quick lookups.
"""

import os
from pathlib import Path
import yaml
from typing import Dict, Any, Literal

PolicyAction = Literal["visible", "masked", "hidden"]


class PolicyEngine:
    def __init__(self, policy_path: str | None = None):
        if not policy_path:
            # Default to backend/config/policy.yaml
            base_dir = Path(__file__).resolve().parent.parent
            policy_path = os.path.join(base_dir, "config", "policy.yaml")

        self.policy_path = policy_path
        self._policy = self._load_policy()

    def _load_policy(self) -> Dict[str, Any]:
        if not os.path.exists(self.policy_path):
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")
        with open(self.policy_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    @property
    def max_limits(self) -> Dict[str, int]:
        return self._policy.get("max_limits", {
            "default_limit": 1000,
            "hard_limit": 5000,
            "max_joins": 5,
            "max_subquery_depth": 3
        })

    def get_column_action(self, role: str, table: str, column: str) -> PolicyAction:
        """
        Returns 'visible', 'masked', or 'hidden' for a given role, table, and column.
        Defaults to 'hidden' (fail-closed) if table/role is unknown.
        """
        roles_config = self._policy.get("roles", {})
        role_config = roles_config.get(role.lower())
        if not role_config:
            return "hidden"  # Fail closed for unknown role

        table_config = role_config.get(table.lower())
        if not table_config:
            return "hidden"  # Fail closed for unknown table

        # Check wildcard table rule
        if table_config == "visible":
            return "visible"
        if table_config == "hidden":
            return "hidden"
        if isinstance(table_config, dict):
            if table_config.get("*") == "visible":
                # Check specific column overrides first
                return table_config.get(column.lower(), "visible")
            if table_config.get("*") == "hidden":
                return table_config.get(column.lower(), "hidden")

            # Check specific column
            col_action = table_config.get(column.lower())
            if col_action:
                return col_action

        return "hidden"  # Fail closed for undefined column

    def is_table_allowed(self, role: str, table: str) -> bool:
        """Check if role can access table at all."""
        roles_config = self._policy.get("roles", {})
        role_config = roles_config.get(role.lower(), {})
        table_config = role_config.get(table.lower())
        if not table_config or table_config == "hidden":
            return False
        if isinstance(table_config, dict) and table_config.get("*") == "hidden":
            return False
        return True

    def get_allowed_tables(self, role: str) -> list[str]:
        """Returns list of all tables accessible by this role."""
        roles_config = self._policy.get("roles", {})
        role_config = roles_config.get(role.lower(), {})
        return [
            tbl for tbl, cfg in role_config.items()
            if cfg != "hidden" and not (isinstance(cfg, dict) and cfg.get("*") == "hidden")
        ]

    def get_masked_columns(self, role: str, table: str) -> set[str]:
        """Returns set of column names that must be masked for this role."""
        roles_config = self._policy.get("roles", {})
        table_config = roles_config.get(role.lower(), {}).get(table.lower(), {})
        if not isinstance(table_config, dict):
            return set()
        return {col for col, action in table_config.items() if action == "masked"}

    def get_hidden_columns(self, role: str, table: str) -> set[str]:
        """Returns set of column names that are strictly hidden for this role."""
        roles_config = self._policy.get("roles", {})
        table_config = roles_config.get(role.lower(), {}).get(table.lower(), {})
        if not isinstance(table_config, dict):
            return set()
        return {col for col, action in table_config.items() if action == "hidden"}
