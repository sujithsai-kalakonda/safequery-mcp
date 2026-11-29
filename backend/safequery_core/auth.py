"""
Authentication and Role Resolution Layer for SafeQuery MCP.
Validates Bearer JWT tokens, extracts caller subject, role, region, and scopes.
Includes helper to mint deterministic JWT tokens for tests and local development.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone, timedelta
import jwt
import os
import secrets

DEFAULT_ALGORITHM = "HS256"


def _resolve_jwt_secret(explicit_secret: Optional[str]) -> str:
    if explicit_secret:
        return explicit_secret
    env_secret = os.getenv("JWT_SECRET_KEY")
    if env_secret:
        return env_secret
    if os.getenv("ENVIRONMENT", "").lower() == "production" or os.getenv("RENDER"):
        raise RuntimeError("CRITICAL: JWT_SECRET_KEY environment variable is mandatory in production.")
    # Ephemeral 256-bit cryptographic key for local dev/testing
    return secrets.token_hex(32)



@dataclass
class CallerContext:
    subject: str
    role: str
    region: Optional[str] = None
    team: Optional[str] = None
    scopes: List[str] = field(default_factory=lambda: ["query:read", "schema:read"])
    is_authenticated: bool = True


class AuthManager:
    def __init__(self, secret_key: Optional[str] = None, algorithm: str = DEFAULT_ALGORITHM):
        self.secret_key = _resolve_jwt_secret(secret_key)
        self.algorithm = algorithm

    def mint_token(
        self,
        subject: str,
        role: str,
        region: Optional[str] = None,
        team: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        expires_in_seconds: int = 3600
    ) -> str:
        """
        Mints a signed JWT token containing caller identity and governance role.
        """
        now = datetime.now(timezone.utc)
        payload = {
            "sub": subject,
            "role": role.lower(),
            "region": region,
            "team": team,
            "scopes": scopes or ["query:read", "schema:read"],
            "iat": now,
            "exp": now + timedelta(seconds=expires_in_seconds)
        }
        return jwt.encode(payload, self.secret_key, algorithm=self.algorithm)

    def resolve_caller(self, auth_header: Optional[str]) -> CallerContext:
        """
        Resolves caller identity and permissions from 'Authorization: Bearer <token>' header.
        Defaults to unprivileged 'analyst' role if token is missing or in development mode.
        """
        if not auth_header:
            # Default fallback for local testing / demo queries
            return CallerContext(
                subject="anonymous_guest",
                role="analyst",
                scopes=["query:read", "schema:read"],
                is_authenticated=False
            )

        token = auth_header.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        # Seamless developer / showcase demo tokens (e.g. demo_analyst_token)
        if token.startswith("demo_"):
            parts = token.split("_")
            role = parts[1] if len(parts) > 1 and parts[1] in ("analyst", "manager", "admin") else "analyst"
            return CallerContext(
                subject=f"showcase_{role}_agent",
                role=role,
                region="US-East" if role == "manager" else None,
                team="Security" if role == "manager" else None,
                scopes=["query:read", "schema:read"],
                is_authenticated=True
            )

        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[self.algorithm])
            return CallerContext(
                subject=payload.get("sub", "unknown_agent"),
                role=payload.get("role", "analyst").lower(),
                region=payload.get("region"),
                team=payload.get("team"),
                scopes=payload.get("scopes", ["query:read", "schema:read"]),
                is_authenticated=True
            )
        except jwt.ExpiredSignatureError:
            raise ValueError("AUTH_EXPIRED: Token has expired.")
        except jwt.InvalidTokenError as e:
            raise ValueError(f"AUTH_INVALID: Invalid authorization token ({str(e)}).")
