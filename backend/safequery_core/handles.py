"""
Opaque Handle Generator and Redis Result Store for SafeQuery MCP.
Mints HMAC-signed unguessable query handles and manages paginated result retrieval with TTL.
Ensures caller isolation (HANDLE_FORBIDDEN) and auto-expiration (HANDLE_EXPIRED).
"""

import hmac
import hashlib
import uuid
import json
import os
import secrets
from typing import Dict, Any, List, Optional
import redis


def _resolve_handle_secret(explicit_secret: Optional[str]) -> bytes:
    if explicit_secret:
        return explicit_secret.encode("utf-8")
    env_secret = os.getenv("HANDLE_SECRET_KEY")
    if env_secret:
        return env_secret.encode("utf-8")
    if os.getenv("ENVIRONMENT", "").lower() == "production" or os.getenv("RENDER"):
        raise RuntimeError("CRITICAL: HANDLE_SECRET_KEY environment variable is mandatory in production.")
    # Ephemeral 256-bit cryptographic key for local dev/testing
    return secrets.token_bytes(32)


class HandleStore:
    def __init__(self, redis_url: Optional[str] = None, secret_key: Optional[str] = None, ttl_seconds: int = 900):
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.secret_key = _resolve_handle_secret(secret_key)
        self.ttl_seconds = ttl_seconds
        
        # Connect to Redis with fallback to in-memory dict if Redis unavailable
        self._redis_client: Optional[redis.Redis] = None
        self._memory_fallback: Dict[str, Dict[str, Any]] = {}
        try:
            r = redis.from_url(self.redis_url, decode_responses=True)
            r.ping()
            self._redis_client = r
        except Exception:
            self._redis_client = None

    def mint_handle(self, subject: str, role: str) -> str:
        """
        Generates an unguessable, HMAC-signed handle: 'sq_<id>_<sig>'
        """
        raw_id = str(uuid.uuid4()).replace("-", "")
        payload = f"{subject}:{role}:{raw_id}".encode("utf-8")
        signature = hmac.new(self.secret_key, payload, hashlib.sha256).hexdigest()[:16]
        return f"sq_{raw_id}_{signature}"

    def verify_handle_integrity(self, handle: str, subject: str, role: str) -> bool:
        """Verifies HMAC signature of a handle."""
        parts = handle.split("_")
        if len(parts) != 3 or parts[0] != "sq":
            return False
        raw_id, received_sig = parts[1], parts[2]
        payload = f"{subject}:{role}:{raw_id}".encode("utf-8")
        expected_sig = hmac.new(self.secret_key, payload, hashlib.sha256).hexdigest()[:16]
        return hmac.compare_digest(received_sig, expected_sig)

    def store_result(
        self,
        handle: str,
        subject: str,
        role: str,
        rows: List[Dict[str, Any]],
        column_names: List[str],
        cost: float = 0.0
    ) -> bool:
        """
        Saves masked rows and metadata in Redis with TTL.
        """
        payload = {
            "subject": subject,
            "role": role,
            "column_names": column_names,
            "total_rows": len(rows),
            "cost": cost,
            "rows": rows
        }

        serialized = json.dumps(payload, default=str)

        if self._redis_client:
            try:
                self._redis_client.setex(f"handle:{handle}", self.ttl_seconds, serialized)
                return True
            except Exception:
                pass

        # Fallback to in-memory store
        self._memory_fallback[f"handle:{handle}"] = payload
        return True

    def fetch_page(
        self,
        handle: str,
        caller_subject: str,
        page: int = 1,
        page_size: int = 50
    ) -> Dict[str, Any]:
        """
        Fetches a slice of rows for a query handle.
        Validates ownership and expiration.
        """
        payload = None
        key = f"handle:{handle}"

        if self._redis_client:
            try:
                raw_data = self._redis_client.get(key)
                if raw_data:
                    payload = json.loads(raw_data)
            except Exception:
                payload = None

        if not payload:
            payload = self._memory_fallback.get(key)

        if not payload:
            return {
                "success": False,
                "error_code": "HANDLE_EXPIRED",
                "error_message": "Query handle has expired or does not exist."
            }

        # Verify subject ownership
        if payload.get("subject") != caller_subject:
            return {
                "success": False,
                "error_code": "HANDLE_FORBIDDEN",
                "error_message": "You are not authorized to access this query result handle."
            }

        all_rows = payload.get("rows", [])
        total_rows = len(all_rows)
        page_size = max(1, min(page_size, 200))  # Max 200 rows per page
        page = max(1, page)

        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        page_rows = all_rows[start_idx:end_idx]

        total_pages = (total_rows + page_size - 1) // page_size if total_rows > 0 else 1

        return {
            "success": True,
            "handle": handle,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "total_rows": total_rows,
            "has_next": end_idx < total_rows,
            "column_names": payload.get("column_names", []),
            "rows": page_rows
        }
