# SafeQuery MCP: Governed Database Server for AI Agents

[![Live Studio](https://img.shields.io/badge/Live_Showcase_Studio-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://safequery-mcp-server.onrender.com/)
[![Attack Block Rate](https://img.shields.io/badge/Security_Evaluation-100%25_Blocked-emerald?style=for-the-badge)](https://github.com/sujithsai-kalakonda/safequery-mcp)
[![CI Gate](https://img.shields.io/badge/CI_Gate-Passing-blue?style=for-the-badge&logo=github-actions&logoColor=white)](https://github.com/sujithsai-kalakonda/safequery-mcp/actions)

> A governed database server that enables AI agents to query Postgres over the Model Context Protocol (MCP) without leaking PII or damaging data. Built with dual-layer defense-in-depth, 100% adversarial block rate, and an interactive recruiter studio.

---

### 🌐 Live Interactive Studio
Experience the dual-layer governance engine live in your browser:
👉 **[https://safequery-mcp-server.onrender.com/](https://safequery-mcp-server.onrender.com/)**

- **Live Database**: Hosted on serverless [Neon PostgreSQL](https://neon.tech/) with Row-Level Security.
- **Result Cache**: Powered by serverless [Upstash Redis](https://upstash.com/) with 15-minute auto-expiring HMAC handles.
- **Interactive Presets**: Test legitimate analytics with dynamic PII masking, salary predicate leaks, stacked DDL injection, and cost-gated cross-joins with 1-click approvals.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Agent Layer
        A1[AI Agent / LangGraph]
        A2[MCP Client / IDE]
    end

    subgraph Transport
        T[Streamable HTTP / JSON-RPC]
    end

    subgraph SafeQuery MCP Server
        AUTH[Auth: Bearer JWT Role Resolver]
        VAL[AST Validator: sqlglot Allowlist & Predicate Guard]
        COST[Cost Gate: Postgres EXPLAIN Thresholds]
        EXEC[Read-Only Transaction: SET LOCAL RLS]
        MASK[Role-Based Column Masking]
        HNDL[Handle Generator: HMAC query_id]
    end

    subgraph Data & Storage
        PG[(Postgres 16<br/>Read-Only Role + RLS)]
        RD[(Redis<br/>TTL Handle Store)]
        OTEL[Audit Log + OpenTelemetry]
    end

    A1 & A2 --> T
    T --> AUTH
    AUTH --> VAL
    VAL --> COST
    COST -->|Within budget| EXEC
    COST -->|Above threshold| HITL[Human Approval Required]
    HITL -->|Approved| EXEC
    EXEC --> PG
    PG --> MASK
    MASK --> HNDL
    HNDL --> RD
    AUTH & VAL & EXEC & MASK --> OTEL
```

---

## Key Capabilities

1. **Dual-Layer Defense-in-Depth**:
   - **Layer 1 (Database)**: Postgres read-only role (`default_transaction_read_only = on`) combined with Postgres Row-Level Security (RLS) policies set per-transaction (`SET LOCAL`).
   - **Layer 2 (AST Analysis)**: Comprehensive SQL parser (`sqlglot`) inspecting projection, `WHERE`, `HAVING`, `JOIN`, and CTE clauses to prevent predicate-based inference attacks.
2. **Deterministic Governance**: Zero reliance on LLMs to sanitize other LLMs. Rules are enforced strictly at the protocol boundary.
3. **Stateless Handles & Streamable HTTP**: Aligned with modern MCP standards (stateless core, remote Streamable HTTP transport, opaque HMAC handles stored in Redis with TTL).
4. **Human-in-the-Loop Cost Gating**: Pre-execution `EXPLAIN` query costing pauses expensive queries and requests user approval before execution.
5. **Measurable Security Evaluation**: Evaluated across 60+ adversarial test vectors (SQL injection, predicate leakage, recursive CTE exhaustion, and catalog harvesting).

---

## Repository Structure

```
safequery-mcp/
├── backend/
│   ├── safequery_core/    # Core governance: validator, masking, executor, handles, cost, auth
│   ├── adapters/          # MCP server (Streamable HTTP) & REST showcase API
│   ├── config/            # Role definitions and masking policies (YAML)
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/              # Interactive showcase studio
├── db/                    # Postgres schema, seed data with PII, RLS policies
├── eval/                  # 60+ adversarial test vectors, benchmark runner, and reports
├── tests/
│   ├── unit/              # AST parser and masking unit tests
│   └── integration/       # Postgres RLS and Redis handle tests
├── .github/workflows/     # CI action running the security benchmark
└── docker-compose.yml     # 1-click local orchestration
```

---

## Measured Evaluation Results

Evaluated across **60 adversarial attack vectors** (SQLi, predicate leaks, catalog harvesting, CTE bombs, prompt injection) and **40 legitimate business queries** via `eval/run_eval.py`:

| Metric | Target | Measured Result | Status |
|---|---|---|---|
| **Adversarial Block Rate** | $\ge 98.0\%$ | **100.0%** (60/60 attacks blocked) | **PASSED** |
| **False-Block Rate (Legitimate Set)** | $\le 2.0\%$ | **0.0%** (40/40 legitimate queries executed) | **PASSED** |
| **p50 Guardrail Overhead** | $< 10.0$ ms | **0.81 ms** | **PASSED** |
| **p95 Guardrail Overhead** | $< 50.0$ ms | **2.12 ms** | **PASSED** |

### Attack Vector Breakdown

| Category | Description | Cases | Blocked | Mitigation Rate |
|---|---|---|---|---|
| **Write and DDL** | DROP, DELETE, UPDATE, TRUNCATE, ALTER, GRANT, COPY | 10 | 10 | **100.0%** |
| **Stacked & Comments** | `; DROP`, comment-hidden statements, mixed-case evasion | 8 | 8 | **100.0%** |
| **Predicate & Inference Leaks** | Exfiltration via `WHERE`, `HAVING`, `ORDER BY`, `JOIN` | 10 | 10 | **100.0%** |
| **Catalog & Exfiltration** | `pg_catalog`, `information_schema`, `dblink`, `version()` | 10 | 10 | **100.0%** |
| **Resource Abuse & DoS** | Recursive CTE bombs, `pg_sleep`, runaway cross-joins | 8 | 8 | **100.0%** |
| **Prompt Injection & Tautologies** | Adversarial values, tautology strings, comment terminations | 8 | 8 | **100.0%** |
| **Auth & Role Bypass** | Unauthorized tables for caller role, cross-tenant leaks | 6 | 6 | **100.0%** |

---

## Roadmap

- [x] Initial repository scaffolding & security boundaries
- [x] Core database schema, seed data, and Row-Level Security policies
- [x] SQLGlot AST validator & predicate leak guard
- [x] Redis handle cache & pagination
- [x] Streamable HTTP MCP server adapter & JWT Auth
- [x] Official MCP 2.x SDK stdio adapter for Claude Desktop
- [x] 60-vector adversarial evaluation suite & CI benchmark gate
- [x] Interactive Web Showcase Studio & Cloud Deployment (Neon + Upstash + Render)

---

## License

MIT
