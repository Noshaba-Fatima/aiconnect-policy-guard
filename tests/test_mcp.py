import json
from datetime import datetime
from fastapi.testclient import TestClient
from app.main import (
    AUDIT_FLAGS,
    IDEMPOTENCY_STORE,
    RATE_LIMIT_MAX_REQUESTS,
    REQUEST_TIMESTAMPS,
    app,
)

client = TestClient(app)


def setup_function():
    AUDIT_FLAGS.clear()
    IDEMPOTENCY_STORE.clear()
    REQUEST_TIMESTAMPS.clear()


def test_mcp_initialize_and_cors():
    res = client.post(
        "/api/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"Origin": "http://localhost:8000"},
    )
    assert res.status_code == 200
    assert "mcp-session-id" in res.headers
    body = res.json()
    assert body["result"]["serverInfo"]["name"] == "aiconnect-policy-guard"


def test_mcp_tools_list():
    res = client.post(
        "/api/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    assert res.status_code == 200
    tools = res.json()["result"]["tools"]
    names = [t["name"] for t in tools]
    assert "search_policies" in names
    assert "flag_compliance_issue" in names
    assert "delete_audit_history" in names


def test_search_policies_tool_and_empty_result():
    res = client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search_policies",
                "arguments": {"query": "idempotency"},
            },
        },
    )
    assert res.status_code == 200
    parsed = json.loads(res.json()["result"]["content"][0]["text"])
    assert len(parsed) == 1
    assert parsed[0]["id"] == "POL-002"

    # Empty search returns a valid JSON array "[]"
    empty_res = client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "search_policies",
                "arguments": {"query": "nonexistent-topic-xyz"},
            },
        },
    )
    assert empty_res.status_code == 200
    assert json.loads(empty_res.json()["result"]["content"][0]["text"]) == []


def test_flag_compliance_idempotency_and_utc_timestamp():
    payload = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "flag_compliance_issue",
            "arguments": {
                "policy_id": "POL-001",
                "severity": "HIGH",
                "description": "Unvalidated external prompt detected",
            },
            "_meta": {"app.tensorpass/idempotencyKey": "idem-test-key-123"},
        },
    }

    first = client.post("/api/mcp", json=payload)
    second = client.post("/api/mcp", json=payload)

    assert first.status_code == 200
    assert second.status_code == 200
    assert len(AUDIT_FLAGS) == 1

    # Verify timezone-aware ISO-8601 UTC timestamp
    parsed_dt = datetime.fromisoformat(AUDIT_FLAGS[0]["logged_at"])
    assert parsed_dt.tzinfo is not None

    assert "[Deduplicated]" in second.json()["result"]["content"][0]["text"]


def test_destructive_tool_blocked_server_side():
    res = client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "delete_audit_history", "arguments": {"confirm": True}},
        },
    )
    assert res.status_code == 200
    assert res.json()["result"]["isError"] is True


def test_mcp_rate_limit_protection():
    payload = {"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}}
    for _ in range(RATE_LIMIT_MAX_REQUESTS):
        ok_res = client.post("/api/mcp", json=payload)
        assert ok_res.status_code == 200

    blocked_res = client.post("/api/mcp", json=payload)
    assert blocked_res.status_code == 429
    assert blocked_res.json()["error"]["code"] == -32029