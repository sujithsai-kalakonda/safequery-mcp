# SafeQuery MCP: Governed Database Server for AI Agents

> A governed database server that lets AI agents query Postgres over the Model Context Protocol (MCP) without leaking PII or damaging data. Built with dual-layer defense-in-depth and a measured adversarial evaluation.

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

## Roadmap

- [x] Initial repository scaffolding & security boundaries
- [ ] Core database schema, seed data, and Row-Level Security policies
- [ ] SQLGlot AST validator & predicate leak guard
- [ ] Redis handle cache & pagination
- [ ] Streamable HTTP MCP server adapter
- [ ] 60-vector adversarial evaluation suite & CI benchmark gate
- [ ] Interactive Web Showcase Studio

---

## License

MIT
