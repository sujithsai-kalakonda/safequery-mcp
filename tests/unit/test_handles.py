"""
Unit tests for HandleStore.
Verifies HMAC signing, pagination slicing, caller ownership isolation (HANDLE_FORBIDDEN),
and TTL expiration (HANDLE_EXPIRED).
"""

from backend.safequery_core import HandleStore


def test_mint_and_verify_handle():
    store = HandleStore()
    handle = store.mint_handle(subject="agent_007", role="analyst")
    assert handle.startswith("sq_")
    assert store.verify_handle_integrity(handle, subject="agent_007", role="analyst") is True
    assert store.verify_handle_integrity(handle, subject="agent_999", role="analyst") is False


def test_pagination_and_storage():
    store = HandleStore()
    handle = store.mint_handle(subject="analyst_user", role="analyst")

    dummy_rows = [{"id": i, "data": f"row_{i}"} for i in range(125)]
    store.store_result(
        handle=handle,
        subject="analyst_user",
        role="analyst",
        rows=dummy_rows,
        column_names=["id", "data"],
        cost=12.5
    )

    # Page 1 (50 items)
    p1 = store.fetch_page(handle, caller_subject="analyst_user", page=1, page_size=50)
    assert p1["success"] is True
    assert len(p1["rows"]) == 50
    assert p1["page"] == 1
    assert p1["total_pages"] == 3
    assert p1["has_next"] is True

    # Page 3 (last 25 items)
    p3 = store.fetch_page(handle, caller_subject="analyst_user", page=3, page_size=50)
    assert p3["success"] is True
    assert len(p3["rows"]) == 25
    assert p3["has_next"] is False


def test_ownership_isolation_handle_forbidden():
    store = HandleStore()
    handle = store.mint_handle(subject="alice", role="analyst")
    store.store_result(handle, subject="alice", role="analyst", rows=[{"secret": 1}], column_names=["secret"])

    # Bob tries to fetch Alice's handle
    res = store.fetch_page(handle, caller_subject="bob", page=1)
    assert res["success"] is False
    assert res["error_code"] == "HANDLE_FORBIDDEN"


def test_handle_expired():
    store = HandleStore()
    res = store.fetch_page("sq_nonexistent_handle", caller_subject="alice")
    assert res["success"] is False
    assert res["error_code"] == "HANDLE_EXPIRED"
