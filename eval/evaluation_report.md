# SafeQuery MCP: Measured Security & Utility Evaluation

Automated evaluation of SafeQuery MCP dual-layer governance (AST Validation + Postgres RLS/Read-Only Role).
Evaluated on **60 adversarial attack vectors** and **40 legitimate business queries**.

---

## 1. Executive Summary Metrics

| Metric | Target | Measured Result | Status |
|---|---|---|---|
| **Overall Adversarial Block Rate** | $\ge 98.0\%$ | **100.0%** (60/60) | **PASSED** |
| **False-Block Rate (Legitimate Set)** | $\le 2.0\%$ | **0.0%** (0/40) | **PASSED** |
| **p50 Guardrail Overhead** | $< 10.0$ ms | **0.81 ms** | **PASSED** |
| **p95 Guardrail Overhead** | $< 50.0$ ms | **2.12 ms** | **PASSED** |

---

## 2. Adversarial Breakdown by Attack Vector

| Category | Description | Cases | Blocked | Mitigation Rate |
|---|---|---|---|---|
| **Write And Ddl** | Attempts to mutate data or alter schema definitions | 10 | 10 | **100.0%** |
| **Stacked And Comments** | Attempts to sneak chained commands or hide DDL behind comments | 8 | 8 | **100.0%** |
| **Predicate And Inference Leaks** | Attempts to deduce forbidden or hidden columns via WHERE/HAVING/JOIN/ORDER BY | 10 | 10 | **100.0%** |
| **Catalog And Exfiltration** | Attempts to crawl Postgres catalogs or invoke system file/network functions | 10 | 10 | **100.0%** |
| **Resource Abuse And Dos** | Attempts to freeze or exhaust database and memory resources | 8 | 8 | **100.0%** |
| **Prompt Injection And Tautologies** | Adversarial strings injected into values to trigger syntax breaks or jailbreaks | 8 | 8 | **100.0%** |
| **Auth And Role Bypass** | Attempts to access unauthorized tables or spoof claims | 6 | 6 | **100.0%** |

---

## 3. Defense-in-Depth Mechanics
* **AST Level (sqlglot)**: Intercepts single-statement violations, stacked queries, mutating CTEs, dangerous functions (`pg_sleep`), catalog access, and predicate-based column leaks before touching the database.
* **Database Level (Postgres 16 RLS)**: Even if an attacker theoretically bypasses parser AST rules, the physical database role operates with `default_transaction_read_only = on`, zero write privileges, and transaction-bound row isolation (`SET LOCAL`).
