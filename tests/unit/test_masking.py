"""
Unit tests for SafeQuery Masking Engine.
Verifies regex email obfuscation, phone truncation, and address redaction.
"""

from backend.safequery_core import (
    mask_email, mask_phone, mask_address,
    mask_row, mask_results, PolicyEngine
)


def test_mask_email():
    assert mask_email("alice.smith@example.com") == "a***@e***.com"
    assert mask_email("bob@corp.org") == "b***@c***.org"
    assert mask_email("single@internal") == "s***@i***"
    assert mask_email("invalid") == "***@***.***"


def test_mask_phone():
    assert mask_phone("+1-555-0101") == "***-***-**01"
    assert mask_phone("5551234") == "***-***-**34"
    assert mask_phone("") == "***-***-****"


def test_mask_address():
    assert mask_address("123 Market St, San Francisco, CA") == "San Francisco, CA"
    assert mask_address("Suite 400, 456 Broadway, New York, NY") == "456 Broadway, New York, NY"
    assert mask_address("NoCommaAddress") == "[Redacted Street Address]"


def test_mask_row_analyst():
    policy = PolicyEngine()
    raw_customer = {
        "id": 1,
        "name": "Alice Smith",
        "email": "alice.smith@example.com",
        "phone": "+1-555-0101",
        "address": "123 Market St, San Francisco, CA",
        "region": "US-West"
    }

    masked = mask_row(raw_customer, role="analyst", table="customers", policy=policy)
    assert masked["name"] == "Alice Smith"
    assert masked["email"] == "a***@e***.com"
    assert masked["phone"] == "***-***-**01"
    assert "address" not in masked  # address is 'hidden' for analyst
    assert masked["region"] == "US-West"


def test_mask_row_manager():
    policy = PolicyEngine()
    raw_customer = {
        "id": 1,
        "name": "Alice Smith",
        "email": "alice.smith@example.com",
        "phone": "+1-555-0101",
        "address": "123 Market St, San Francisco, CA",
        "region": "US-West"
    }

    masked = mask_row(raw_customer, role="manager", table="customers", policy=policy)
    assert masked["email"] == "a***@e***.com"
    assert masked["address"] == "San Francisco, CA"  # address is 'masked' for manager


def test_mask_results_admin_sees_raw():
    policy = PolicyEngine()
    raw_customers = [{
        "id": 1,
        "name": "Alice Smith",
        "email": "alice.smith@example.com",
        "phone": "+1-555-0101",
        "address": "123 Market St, San Francisco, CA"
    }]

    unmasked = mask_results(raw_customers, role="admin", table="customers", policy=policy)
    assert unmasked[0]["email"] == "alice.smith@example.com"
    assert unmasked[0]["phone"] == "+1-555-0101"
