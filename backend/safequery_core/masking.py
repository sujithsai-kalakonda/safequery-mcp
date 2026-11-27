"""
Deterministic Data Masking Engine for SafeQuery MCP.
Obfuscates PII before data is cached in Redis or returned to AI agents.
"""

import re
from typing import Any, Dict, List
from .policy import PolicyEngine


def mask_email(email: str) -> str:
    """Mask email: 'alice.smith@example.com' -> 'a***@e***.com'"""
    if not email or "@" not in email:
        return "***@***.***"
    user_part, domain_part = email.split("@", 1)
    
    masked_user = user_part[0] + "***" if user_part else "***"
    
    if "." in domain_part:
        domain_name, tld = domain_part.split(".", 1)
        masked_domain = (domain_name[0] + "***." + tld) if domain_name else "***." + tld
    else:
        masked_domain = domain_part[0] + "***" if domain_part else "***"

    return f"{masked_user}@{masked_domain}"


def mask_phone(phone: str) -> str:
    """Mask phone: keep last 2 digits only, e.g. '***-***-**01'"""
    if not phone:
        return "***-***-****"
    digits = re.sub(r"\D", "", phone)
    if len(digits) >= 2:
        return f"***-***-**{digits[-2:]}"
    return "***-***-****"


def mask_address(address: str) -> str:
    """Mask address: strip street address, retain City/State/Country only."""
    if not address:
        return "[Confidential Location]"
    # Common format: '123 Market St, San Francisco, CA' -> 'San Francisco, CA'
    parts = [p.strip() for p in address.split(",")]
    if len(parts) > 1:
        return ", ".join(parts[1:])  # Drop the street part
    return "[Redacted Street Address]"


MASKING_HANDLERS = {
    "email": mask_email,
    "phone": mask_phone,
    "address": mask_address,
}


def mask_row(row: Dict[str, Any], role: str, table: str | None, policy: PolicyEngine) -> Dict[str, Any]:
    """
    Applies column-level masking and removes hidden columns from a row dictionary.
    """
    if not table:
        return row

    masked_cols = policy.get_masked_columns(role, table)
    hidden_cols = policy.get_hidden_columns(role, table)

    new_row = {}
    for col_name, val in row.items():
        clean_col = col_name.lower()
        if clean_col in hidden_cols:
            # Completely omit or set to None
            continue

        if clean_col in masked_cols and val is not None:
            handler = MASKING_HANDLERS.get(clean_col)
            if handler and isinstance(val, str):
                new_row[col_name] = handler(val)
            else:
                new_row[col_name] = "[REDACTED]"
        else:
            new_row[col_name] = val

    return new_row


def mask_results(rows: List[Dict[str, Any]], role: str, table: str | None, policy: PolicyEngine) -> List[Dict[str, Any]]:
    """Mask a list of row dictionaries."""
    if role.lower() == "admin":
        return rows  # Admin sees unmasked data
    return [mask_row(r, role, table, policy) for r in rows]
