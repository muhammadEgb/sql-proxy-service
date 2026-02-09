# SQL Proxy Service — Data setup and run

## 1. Environment

Copy the example env file and edit as needed:

```bash
cp .env.example .env
```

Edit `.env` and set at least:

- **`DATABASE_URL`** — MySQL connection string, e.g. `mysql://USER:PASSWORD@localhost/sql_proxy`. The database name (`sql_proxy`) must match the one created in step 2.
- **`PORT`** (optional) — HTTP port; default is 3000.
- **`AUDIT_LOG`** (optional) — If set, audit records are appended to this file; otherwise they go to stdout.

## 2. Create database and tables

Using a MySQL client and a user that can create databases:

```bash
mysql -u YOUR_USER -p < sql/schema.sql
```

This creates the `sql_proxy` database and the `customers` and `orders` tables.

## 3. Seed sample data

```bash
mysql -u YOUR_USER -p sql_proxy < sql/seed.sql
```

Or, if your client uses the connection from `DATABASE_URL` and already selects the database:

```bash
mysql -u YOUR_USER -p < sql/seed.sql
```

This inserts sample rows into `customers` and `orders`.

## 4. Run the service

```bash
cargo run
```

The service will:

- Load `.env`
- Connect to MySQL using `DATABASE_URL`
- Listen on `http://0.0.0.0:PORT`
- Accept `POST /query` with JSON body `{ "user_id": "...", "sql": "..." }`

Example request:

```bash
curl -X POST http://127.0.0.1:3000/query \
  -H "Content-Type: application/json" \
  -d '{"user_id":"alice","sql":"SELECT id, name, email FROM customers LIMIT 2"}'
```

## 5. One-liner (schema + seed)

If `mysql` is on your PATH and you use the same user for both:

```bash
mysql -u YOUR_USER -p < sql/schema.sql && mysql -u YOUR_USER -p sql_proxy < sql/seed.sql
```

You will be prompted for the password twice unless you use a config file or `MYSQL_PWD` (use with care).
