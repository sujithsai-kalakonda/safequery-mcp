"""
SafeQuery Core Governance Engine.
Exposes PolicyEngine, SQLValidator, Masking, CostEstimator, QueryExecutor, HandleStore, and AuthManager.
"""

from .policy import PolicyEngine
from .validator import SQLValidator, ValidationResult
from .masking import mask_results, mask_row, mask_email, mask_phone, mask_address
from .cost import CostEstimator, CostEstimate
from .executor import QueryExecutor, ExecutionResult
from .handles import HandleStore
from .auth import AuthManager, CallerContext

__all__ = [
    "PolicyEngine",
    "SQLValidator",
    "ValidationResult",
    "mask_results",
    "mask_row",
    "mask_email",
    "mask_phone",
    "mask_address",
    "CostEstimator",
    "CostEstimate",
    "QueryExecutor",
    "ExecutionResult",
    "HandleStore",
    "AuthManager",
    "CallerContext",
]
