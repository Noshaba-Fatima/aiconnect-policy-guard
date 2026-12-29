# PolicyGuard MCP

**Zero-Custody AI Governance & Compliance Auditor powered by TensorPass AI Connect**

\<div align="center">


\


\</div>

---

## Tech Stack

\<p align="left">   \<img src="[https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" alt="Python" />   \<img src="[https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge\&logo=fastapi\&logoColor=white)" alt="FastAPI" />   \<img src="[https://img.shields.io/badge/Pydantic-v2-E92063?style=for-the-badge&logo=pydantic&logoColor=white](https://img.shields.io/badge/Pydantic-v2-E92063?style=for-the-badge\&logo=pydantic\&logoColor=white)" alt="Pydantic" />   \<img src="[https://img.shields.io/badge/TensorPass-AI_Connect-3B82F6?style=for-the-badge&logo=probot&logoColor=white](https://img.shields.io/badge/TensorPass-AI_Connect-3B82F6?style=for-the-badge\&logo=probot\&logoColor=white)" alt="TensorPass AI Connect" />   \<img src="[https://img.shields.io/badge/Web_Components-HTML5\_%2F_JS-E34F26?style=for-the-badge&logo=html5&logoColor=white](https://img.shields.io/badge/Web_Components-HTML5_%2F_JS-E34F26?style=for-the-badge\&logo=html5\&logoColor=white)" alt="HTML5 / JavaScript" />   \<img src="[https://img.shields.io/badge/Pytest-Automated_Tests-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white](https://img.shields.io/badge/Pytest-Automated_Tests-0A9EDC?style=for-the-badge\&logo=pytest\&logoColor=white)" alt="Pytest" />   \<img src="[https://img.shields.io/badge/GitHub_Actions-CI%2FCD-2088FF?style=for-the-badge&logo=githubactions&logoColor=white](https://img.shields.io/badge/GitHub_Actions-CI%2FCD-2088FF?style=for-the-badge\&logo=githubactions\&logoColor=white)" alt="GitHub Actions" /> \</p>

---

## Overview

**PolicyGuard MCP** demonstrates how a Python backend can support AI-driven governance and compliance workflows without storing server-side LLM API keys or directly paying per-token inference costs.

The application follows a **Bring Your Own AI (BYOAI)** architecture, allowing visitors to connect their own AI subscriptions through AI Wallet or web sign-in.

Using the `@tensorpass/aiconnect-elements` package, the `<aiconnect-chat>` Web Component communicates directly with a FastAPI-based Streamable HTTP MCP server exposed through the `/api/mcp` endpoint.

The system implements layered security policies combining client-side approval controls with server-side validation and safety guardrails.

### Core Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                     VISITOR BROWSER                                     │
│                     (static/index.html)                                 │
│                                                                         │
│  ┌──────────────────────┐       ┌────────────────────────────────────┐  │
│  │ AI Wallet / Account  │◄─────►│ <aiconnect-chat> Web Component     │  │
│  │                      │       │                                    │  │
│  │ Visitor's LLM Plan   │       │ • readOnlyHint → Auto-run + Cards  │  │
│  │                      │       │ • flag_*       → Ask Approval Gate │  │
│  └──────────────────────┘       │ • delete_*     → Deny Immediately  │  │
│                                 └──────────────────┬─────────────────┘  │
└────────────────────────────────────────────────────┼────────────────────┘
                                                     │
                                                     │ JSON-RPC 2.0
                                                     │ + Idempotency Key
                                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     FASTAPI MCP SERVER                                  │
│                     (app/main.py)                                       │
│                     POST /api/mcp                                       │
│                                                                         │
│  • CORS preflight headers                                               │
│  • Per-IP sliding-window rate limiter                                   │
│  • Idempotency-based request deduplication                              │
│  • Timezone-aware ISO-8601 UTC audit logging                            │
│  • Immutable audit log protection                                       │
└─────────────────────────────────────────────────────────────────────────┘
```

### How It Works

1. **AI Provider Connection:** Visitors connect their own AI provider through AI Wallet or web sign-in.
2. **Tool Discovery:** The AI interface discovers available MCP tools exposed by the FastAPI server.
3. **Policy Enforcement:** Each tool is governed by client-side execution policies based on its intended behavior.
4. **Human Approval:** Sensitive compliance operations require explicit visitor approval before execution.
5. **Server-Side Validation:** The backend independently enforces security restrictions, rate limits, and request deduplication.
6. **Audit Protection:** Compliance flags are timestamped and protected against unauthorized deletion and duplicate submissions.

---

## Key Features & Guardrails

| Layer                        | Capability                      | Implementation Details                                                                                                                                                                         |
| ---------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Zero-Custody Inference**   | Bring Your Own AI (BYOAI)       | Runs inference through the visitor's own AI plan using `@tensorpass/aiconnect-elements`. The backend does not store provider API keys.                                                         |
| **Read-Only Tool Execution** | `search_policies`               | Annotated with `readOnlyHint: true`, allowing automatic execution. Returns consistent JSON arrays, including `[]` for empty matches, and renders custom DOM cards through `renderToolResults`. |
| **Human-in-the-Loop Gate**   | `flag_compliance_issue`         | Implements client-side `effect: 'ask'` confirmation before execution and records timezone-aware ISO-8601 UTC timestamps.                                                                       |
| **Replay Deduplication**     | `app.tensorpass/idempotencyKey` | Extracts TensorPass's 16-byte `_meta` idempotency key to prevent duplicate audit flags when browser requests are retried.                                                                      |
| **Defense-in-Depth Denial**  | `delete_audit_history`          | Blocked client-side through `effect: 'deny'` and independently rejected server-side using `isError: true`, protecting audit log integrity.                                                     |
| **Abuse Protection**         | Per-IP Rate Limiter             | Implements a sliding-window rate limiter on `/api/mcp`, returning HTTP `429` with JSON-RPC error `-32029` when request thresholds are exceeded.                                                |

---

## MCP Tools

PolicyGuard MCP exposes the following governance-oriented tools:

### 1. `search_policies`

Retrieves relevant compliance policies and governance information.

- Designed for read-only execution.
- Uses the `readOnlyHint: true` annotation.
- Supports automatic execution without unnecessary approval prompts.
- Returns structured JSON results.
- Displays matching policies through custom DOM cards.

### 2. `flag_compliance_issue`

Allows visitors to flag potential compliance violations.

- Requires explicit human approval before execution.
- Records compliance flags with UTC timestamps.
- Uses idempotency keys to prevent duplicate submissions.
- Supports traceable compliance reporting.

### 3. `delete_audit_history`

Represents a restricted operation designed to demonstrate defense-in-depth security.

- Denied at the client level through `effect: 'deny'`.
- Explicitly rejected by the server.
- Returns an MCP error response using `isError: true`.
- Prevents unauthorized modification or deletion of audit records.

---

## Project Structure

```text
aiconnect-policy-guard/
│
├── app/
│   ├── __init__.py
│   └── main.py
│       # FastAPI Streamable HTTP MCP server and security guardrails
│
├── static/
│   └── index.html
│       # Dark-mode interface with AI Connect Web Component
│       # and client-side approval policies
│
├── tests/
│   ├── __init__.py
│   └── test_mcp.py
│       # Automated tests for CORS, JSON-RPC,
│       # idempotency, and rate limiting
│
├── .github/
│   └── workflows/
│       └── ci.yml
│           # GitHub Actions CI pipeline
│
├── requirements.txt
│
└── README.md
```

---

## Quickstart

### Prerequisites

- Python 3.11 or higher
- pip
- Chrome or Firefox
- AI Wallet extension or a configured TensorPass AI Connect site key

### 1. Clone the Repository

```bash
git clone https://github.com/Noshaba-Fatima/aiconnect-policy-guard.git

cd aiconnect-policy-guard
```

### 2. Create a Virtual Environment

**Windows:**

```bash
python -m venv venv

venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv venv

source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the MCP Server

```bash
uvicorn app.main:app --reload --port 8000
```

The FastAPI server will be available at:

```text
http://127.0.0.1:8000
```

### 5. Open the Dashboard

Open the following URL in Chrome or Firefox:

```text
http://127.0.0.1:8000
```

Connect through the AI Wallet extension or configure a valid `data-site-key="tpk_..."` attribute in the script tag inside `static/index.html` for the supported site-key authentication flow.

### 6. Explore API Documentation

FastAPI automatically provides interactive API documentation.

```text
http://127.0.0.1:8000/docs
```

Use the Swagger UI to inspect available endpoints and test the MCP endpoint and audit flag retrieval endpoint.

### 7. Run Automated Tests

```bash
python -m pytest -v
```

The test suite covers:

- CORS configuration and preflight requests.
- JSON-RPC request and response handling.
- Idempotency and duplicate request prevention.
- Rate-limiting behavior.

---

## Security Architecture

PolicyGuard MCP follows a defense-in-depth approach by distributing security enforcement across the client and server.

| Security Mechanism   | Client-Side Enforcement    | Server-Side Enforcement              |
| -------------------- | -------------------------- | ------------------------------------ |
| Read-only operations | Automatic execution policy | Tool implementation and validation   |
| Compliance flagging  | Explicit approval prompt   | Request validation and audit logging |
| Audit deletion       | Immediate denial           | Explicit server-side rejection       |
| Duplicate requests   | Idempotency metadata       | Idempotency key deduplication        |
| Request abuse        | —                          | Per-IP sliding-window rate limiting  |

**Important:** Client-side approval policies improve the user experience but are not treated as a security boundary. The backend independently enforces sensitive-operation restrictions.

---

## Production Deployment Notes

The current implementation uses in-memory storage to support simple, zero-dependency local execution.

The following considerations are important before deploying the application in a distributed production environment.

### 1. Shared State Across Workers

The reference implementation maintains the following in-memory stores:

- `AUDIT_FLAGS`
- `IDEMPOTENCY_STORE`
- `REQUEST_TIMESTAMPS`

These stores are suitable for local development and single-process execution.

For multi-worker deployments using Gunicorn, Uvicorn, or reverse proxies, consider migrating shared state to Redis or a relational database.

Recommended approaches:

- **Rate Limiting:** Redis-backed sliding-window counters with expiration.
- **Idempotency:** Redis `SET NX` with TTL or database-level unique constraints.
- **Audit Storage:** Persistent relational database with appropriate integrity controls.

### 2. Authentication for Internal Portals

For authenticated employee-facing applications:

- Pass the application user ID through the `<aiconnect-chat visitor="...">` attribute.
- Validate authentication tokens within the backend.
- Associate audit records with authenticated identities.
- Apply role-based access control where required.

### 3. Audit Log Integrity

For production compliance workflows, consider:

- Persistent audit storage.
- Restricted database permissions.
- Append-only audit records.
- Backup and recovery procedures.
- Access monitoring and retention policies.

### 4. Network and API Security

Before public deployment:

- Configure production CORS origins explicitly.
- Use HTTPS.
- Apply appropriate authentication and authorization.
- Configure trusted proxy handling for client IP extraction.
- Monitor rate-limit violations and suspicious requests.

---

## Design Principles

PolicyGuard MCP is built around five core engineering principles:

1. **Zero-Custody Architecture:** Avoid storing third-party LLM provider credentials on the application backend.
2. **Least Privilege:** Allow tools to perform only their intended operations.
3. **Human Oversight:** Require explicit approval for sensitive compliance actions.
4. **Defense in Depth:** Enforce critical restrictions independently on both client and server.
5. **Audit Integrity:** Prevent duplicate submissions and unauthorized audit history deletion.

---

## License

This project is licensed under the **Apache License 2.0**.

See the [LICENSE](LICENSE) file for details.

---

**PolicyGuard MCP**
*Building safer, more accountable AI-powered workflows through Model Context Protocol and layered governance.*
