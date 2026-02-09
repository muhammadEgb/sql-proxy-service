# SQL Proxy Service

A small SQL proxy that sits between users and a MySQL database. It analyzes SQL (DDL, DML, SELECT), enforces access policies, classifies sensitive data in result sets, audits every request, and executes only allowed statements.

**Stack:** Rust, Axum, sqlx (MySQL), sqlparser.

---

## Setup

1. **Environment** — Copy `.env.example` to `.env` and set `DATABASE_URL` (and optionally `PORT`, `AUDIT_LOG`):

   ```bash
   cp .env.example .env
   ```

2. **Database and tables** — Create the `sql_proxy` database and `customers` / `orders` tables:

   ```bash
   mysql -u YOUR_USER -p < sql/schema.sql
   ```

3. **Seed data** — Insert sample rows:

   ```bash
   mysql -u YOUR_USER -p sql_proxy < sql/seed.sql
   ```

4. **Run the service** — From the project root:

   ```bash
   cargo run
   ```

The service listens on `http://0.0.0.0:3000` (or the port in `PORT`). See [SETUP.md](SETUP.md) for more detail.

---

## API

**Endpoint:** `POST /query`

**Request body (JSON):**

```json
{
  "user_id": "alice",
  "sql": "SELECT id, name, email FROM customers LIMIT 2"
}
```

- **`user_id`** — Identity of the user issuing the SQL (used for policy and audit).
- **`sql`** — A single SQL statement (no semicolon-separated batches).

**Responses**

- **200 OK** — Statement allowed and executed. Body includes `allowed: true`, optional `result` (rows for SELECT, or `rows_affected` for DML/DDL), and optional `classifications` for SELECT result columns.
- **400 Bad Request** — Empty SQL or parse/analysis error. Body has `allowed: false` and `error`.
- **403 Forbidden** — Policy denied. Body has `allowed: false`, `error` (denial reason), and often `analysis`.
- **500 Internal Server Error** — Policy allowed but execution failed (e.g. DB error). Body has `allowed: false` and `error`.

**Example — allowed SELECT:**

```bash
curl -s -X POST http://127.0.0.1:3000/query \
  -H "Content-Type: application/json" \
  -d '{"user_id":"alice","sql":"SELECT id, name, email FROM customers LIMIT 1"}'
```

```json
{
  "allowed": true,
  "message": "Statement allowed",
  "analysis": "kind=Select, tables=[customers], columns=[id, name, email]",
  "result": {
    "columns": ["id", "name", "email"],
    "rows": [{"id": 1, "name": "Cristiano Ronaldo", "email": "cr7@gmail.com"}]
  },
  "classifications": [
    {"column": "email", "classification": "PII.Email"}
  ]
}
```

**Example — denied (no matching policy):**

```bash
curl -s -X POST http://127.0.0.1:3000/query \
  -H "Content-Type: application/json" \
  -d '{"user_id":"alice","sql":"SELECT * FROM other_table"}'
```

```json
{
  "allowed": false,
  "error": "no policy matches table 'other_table'; default deny",
  "analysis": "kind=Select, tables=[other_table], columns=[]"
}
```

**DDL/DML** — When policy allows, the proxy **executes** DML (INSERT, UPDATE, DELETE) and DDL (e.g. CREATE TABLE, ALTER, DROP) and returns `rows_affected` (or execution success). They are analyzed and policy-checked like SELECT; only the execution result shape differs.

---

## Access policy rules

- **Semantics**
  - **Default deny** — If no rule matches a referenced table, access is denied.
  - **Most specific match wins** — Table-level rules override schema-level, which override database-level.
  - **BLOCK overrides ALLOW** — When several rules at the same specificity match, any BLOCK results in deny.

- **Where rules are defined** — Policies are defined in code at startup. The demo uses `policy::default_demo_policies()` in `src/policy.rs`, which allows the database `sql_proxy` and the tables `customers` and `orders`. Rules can be user-scoped (`user_id` on a rule) or global.

- **Levels** — Rules can target **Database**, **Schema**, or **Table** (by name or qualified name like `schema.table`).

---

## SQL analysis

- **What we parse** — Single statements: **DDL** (CREATE/ALTER/DROP table, view, index, database, schema), **DML** (INSERT, UPDATE, DELETE), and **SELECT**.
- **What we extract**
  - Statement kind (DDL / Dml(Insert|Update|Delete) / Select).
  - Referenced database/schema and tables (from FROM, JOIN, INSERT INTO, UPDATE, DELETE FROM, etc.).
  - For **SELECT**: projection (column/expression names where easily available from the AST).
  - For **DML**: affected columns (e.g. INSERT column list, UPDATE SET columns).
- **Limitations** — Best-effort only. We do not support multiple statements per request, and we do not fully handle advanced SQL (e.g. arbitrary CTEs, complex subqueries, or dialect-specific syntax). `SELECT *` does not expand to column names in the analysis. Unsupported statement types return an analysis error.

---

## Data classification

- **Purpose** — Tag sensitive data exposure in SELECT result sets for audit and compliance.
- **Classifications**
  - **PII.Email** — Columns whose name (case-insensitive) indicates email (e.g. `email`, `user_email`, `email_address`, or names ending with `_email`).
  - **PII.Phone** — Columns indicating phone (e.g. `phone`, `phone_number`, `mobile`, `telephone`, or names ending with `_phone` / `_mobile`).
- **How** — Classification is done by **column name** only (no value-pattern matching in this version). The list appears in the API response as `classifications` and in the audit record when the request is allowed.

---

## Audit logging

- **When** — Every request produces one audit record, whether allowed or denied.
- **Where** — If `AUDIT_LOG` is set in the environment, records are appended to that file (one JSON line per request). Otherwise they are written to stdout.
- **What we log (and why)**
  - **timestamp** — When the request was processed (UTC).
  - **user_id** — Who submitted the SQL (attribution).
  - **sql** — The statement as received.
  - **statement_type** — From analysis (e.g. Select, Dml(Insert)).
  - **tables_referenced** — Tables touched (for access review).
  - **decision** — `allowed` or `denied`.
  - **denial_reason** — If denied (policy or analysis/parse error).
  - **classifications** — If SELECT was allowed and result columns were classified (PII exposure).
  - **execution_error** — If policy allowed but execution failed (e.g. DB error).

This supports attributing actions to users, debugging denials, and answering compliance questions about sensitive data access.

---

## DDL and DML execution

- **SELECT** — Allowed statements are executed; the proxy returns the result set (and classifications) in the response.
- **DML (INSERT, UPDATE, DELETE)** — Allowed statements are **executed**; the response includes `rows_affected`.
- **DDL (CREATE, ALTER, DROP, etc.)** — Allowed statements are **executed**; the response includes `rows_affected` (or success). There is no separate “analyze-only” mode for DDL in this implementation.

All execution happens only after analysis and policy check; denied statements are never run against the database.

---

## Project layout

| Path | Role |
|------|------|
| `src/main.rs` | Axum app, `POST /query` handler, app state (pool, policy, audit path). |
| `src/analysis.rs` | Parse SQL with sqlparser; produce statement kind, tables, columns. |
| `src/policy.rs` | Policy store and evaluation (default deny, most specific wins, BLOCK overrides ALLOW). |
| `src/execution.rs` | Run allowed SQL via sqlx (SELECT → rows, DML/DDL → execute). |
| `src/classification.rs` | Classify result columns (PII.Email, PII.Phone) by name. |
| `src/audit.rs` | Build and write one audit record per request (file or stdout). |
| `src/api.rs` | Request/response types and pipeline: analyze → policy → execute → classify → audit. |
| `src/config.rs` | Load `.env`; `database_url()`, `bind_port()`, `audit_log_path()`. |
| `sql/schema.sql` | Create `sql_proxy` DB and `customers` / `orders` tables. |
| `sql/seed.sql` | Sample rows for demo. |

---

## License and context

This project is a take-home exercise (SQL proxy service). It is not intended as production-ready software. Design choices, clarity, and documentation are emphasized over full production hardening.
