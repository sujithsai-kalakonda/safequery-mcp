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

DEFAULT_JWT_SECRET = "safequery_jwt_super_secret_signing_key_2026"
DEFAULT_ALGORITHM = "HS256"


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
        self.secret_key = secret_key or os.getenv("JWT_SECRET_KEY", DEFAULT_JWT_SECRET)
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
