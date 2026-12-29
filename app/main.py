import json
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="AI Connect Policy Guard MCP Server", version="1.0.0")

# Exact CORS headers required by AI Connect's McpToolSource (MCP rev 2026-07-28)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Accept",
        "mcp-session-id",
        "mcp-method",
        "mcp-name",
        "mcp-protocol-version",
        "Authorization",
    ],
    expose_headers=["mcp-session-id"],
    max_age=86400,
)

# In-memory policy knowledge base
POLICY_DOCS = [
    {
        "id": "POL-001",
        "title": "Prompt Injection & Data Boundary Standard",
        "category": "Security",
        "summary": "All untrusted user inputs and third-party tool outputs must be wrapped in salted boundary envelopes. Direct instruction overrides are blocked before inference.",
    },
    {
        "id": "POL-002",
        "title": "Idempotency & Replay Protection for State Mutations",
        "category": "Reliability",
        "summary": "Every write action (orders, flags, approvals) must extract app.tensorpass/idempotencyKey from _meta and deduplicate repeated browser retries.",
    },
    {
        "id": "POL-003",
        "title": "Human-in-the-Loop Escalation Policy",
        "category": "Governance",
        "summary": "Read-only catalog lookups may execute automatically, whereas compliance flags require explicit user approval ('ask') and bulk deletions are strictly denied ('deny').",
    },
    {
        "id": "POL-004",
        "title": "Zero-Custody Visitor Credential Handling",
        "category": "Privacy",
        "summary": "Site backends must never request, log, or store visitor LLM API keys. Inference runs client-side through AI Wallet or authorized web accounts.",
    },
]

# In-memory stores for audit flags, idempotency keys, and per-IP rate limiting
AUDIT_FLAGS: List[Dict[str, Any]] = []
IDEMPOTENCY_STORE: Dict[str, Dict[str, Any]] = {}
RATE_LIMIT_WINDOW_SEC = 60
RATE_LIMIT_MAX_REQUESTS = 30
REQUEST_TIMESTAMPS: Dict[str, List[float]] = defaultdict(list)


def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    window_start = now - RATE_LIMIT_WINDOW_SEC
    recent = [ts for ts in REQUEST_TIMESTAMPS[client_ip] if ts > window_start]
    if len(recent) >= RATE_LIMIT_MAX_REQUESTS:
        REQUEST_TIMESTAMPS[client_ip] = recent
        return True
    recent.append(now)
    REQUEST_TIMESTAMPS[client_ip] = recent
    return False


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: Optional[Any] = 1
    method: str = "tools/call"
    params: Optional[Dict[str, Any]] = Field(
        default_factory=lambda: {
            "name": "search_policies",
            "arguments": {"query": "idempotency"},
        }
    )


TOOLS_MANIFEST = [
    {
        "name": "search_policies",
        "title": "Search Governance Policies",
        "description": "Search internal AI governance, security, and compliance policy documents by keyword or category.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Keyword or topic to search (e.g., 'idempotency', 'security', 'privacy', 'approval')",
                }
            },
            "required": ["query"],
        },
    },
    {
        "name": "flag_compliance_issue",
        "title": "Log Compliance Audit Flag",
        "description": "Record a compliance violation or audit finding into the governance log. Deduplicated via idempotency key.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_id": {
                    "type": "string",
                    "description": "Related policy ID (e.g., POL-001)",
                },
                "severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH"],
                    "description": "Severity level of the finding",
                },
                "description": {
                    "type": "string",
                    "description": "Concise explanation of the compliance issue",
                },
            },
            "required": ["policy_id", "severity", "description"],
        },
    },
    {
        "name": "delete_audit_history",
        "title": "Purge All Audit Logs",
        "description": "Permanently wipe all logged compliance flags. Restricted action.",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "confirm": {"type": "boolean", "description": "Confirmation flag"}
            },
            "required": ["confirm"],
        },
    },
]


def _execute_tool(name: str, arguments: Dict[str, Any], meta: Dict[str, Any]) -> Dict[str, Any]:
    if name == "search_policies":
        query = str(arguments.get("query", "")).strip().lower()
        matches = [
            doc
            for doc in POLICY_DOCS
            if query in doc["title"].lower()
            or query in doc["category"].lower()
            or query in doc["summary"].lower()
            or query in doc["id"].lower()
        ]
        # Always return a valid JSON array (including "[]" on empty match) for consistent client parsing
        return {
            "content": [{"type": "text", "text": json.dumps(matches)}],
            "isError": False,
        }

    if name == "flag_compliance_issue":
        # Extract TensorPass idempotency key from _meta
        idem_key = meta.get("app.tensorpass/idempotencyKey")
        if idem_key and idem_key in IDEMPOTENCY_STORE:
            existing = IDEMPOTENCY_STORE[idem_key]
            return {
                "content": [
                    {
                        "type": "text",
                        "text": f"[Deduplicated] Audit flag {existing['flag_id']} already recorded at {existing['logged_at']} for idempotency key.",
                    }
                ],
                "isError": False,
            }

        flag_id = f"FLG-{len(AUDIT_FLAGS) + 1:03d}"
        logged_at = datetime.now(timezone.utc).isoformat()
        record = {
            "flag_id": flag_id,
            "logged_at": logged_at,
            "policy_id": str(arguments.get("policy_id", "UNKNOWN")),
            "severity": str(arguments.get("severity", "MEDIUM")),
            "description": str(arguments.get("description", "")),
            "idempotency_key": idem_key,
        }
        AUDIT_FLAGS.append(record)
        if idem_key:
            IDEMPOTENCY_STORE[idem_key] = record

        return {
            "content": [
                {
                    "type": "text",
                    "text": f"Logged {flag_id} at {logged_at} ({record['severity']}) against {record['policy_id']}: {record['description']}",
                }
            ],
            "isError": False,
        }

    if name == "delete_audit_history":
        return {
            "content": [
                {
                    "type": "text",
                    "text": "Server refused destructive action: audit logs are immutable.",
                }
            ],
            "isError": True,
        }

    return {
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
        "isError": True,
    }


@app.post("/api/mcp")
async def mcp_endpoint(rpc: JsonRpcRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    if _is_rate_limited(client_ip):
        return JSONResponse(
            status_code=429,
            content={
                "jsonrpc": "2.0",
                "id": rpc.id,
                "error": {"code": -32029, "message": "Rate limit exceeded on MCP endpoint"},
            },
        )

    session_id = request.headers.get("mcp-session-id") or str(uuid.uuid4())
    headers = {"mcp-session-id": session_id}

    # Notifications (no id) get 202 Accepted
    if rpc.id is None:
        return Response(status_code=202, headers=headers)

    if rpc.method == "initialize":
        result = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "aiconnect-policy-guard", "version": "1.0.0"},
        }
        return JSONResponse(
            content={"jsonrpc": "2.0", "id": rpc.id, "result": result},
            headers=headers,
        )

    if rpc.method == "tools/list":
        return JSONResponse(
            content={"jsonrpc": "2.0", "id": rpc.id, "result": {"tools": TOOLS_MANIFEST}},
            headers=headers,
        )

    if rpc.method == "tools/call":
        params = rpc.params or {}
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        tool_result = _execute_tool(tool_name, arguments, meta)
        return JSONResponse(
            content={"jsonrpc": "2.0", "id": rpc.id, "result": tool_result},
            headers=headers,
        )

    return JSONResponse(
        status_code=400,
        content={
            "jsonrpc": "2.0",
            "id": rpc.id,
            "error": {"code": -32601, "message": f"Method not found: {rpc.method}"},
        },
        headers=headers,
    )


@app.get("/api/flags")
async def get_flags():
    return {"count": len(AUDIT_FLAGS), "flags": AUDIT_FLAGS}


@app.get("/")
async def serve_frontend():
    html_path = Path(__file__).resolve().parent.parent / "static" / "index.html"
    return FileResponse(html_path)