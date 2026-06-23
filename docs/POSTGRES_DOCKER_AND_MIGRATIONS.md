# PostgreSQL in Docker and Migrations

Steps to run PostgreSQL in Docker and apply schema migrations for the CyberDragon Edge Collector.

---

## 1. Start PostgreSQL in Docker

From the project root:

```bash
cd /home/axtech/Documents/CyberDragon
docker compose up -d postgres
```

This creates:

- **Database:** `cyberdragon_edge`
- **User:** `edge`
- **Password:** `edge_secret` (or value of `EDGE_PG_PASSWORD` in `.env`)
- **Port:** `5432` on the host

Check that the container is up and healthy:

```bash
docker compose ps
docker compose exec postgres pg_isready -U edge -d cyberdragon_edge
```

---

## 2. Set the connection URL

Set the database URL so the Edge app and migration script can connect.

**Option A – export in the shell**

```bash
export EDGE_DATABASE_URL="postgresql://edge:edge_secret@localhost:5432/cyberdragon_edge"
```

**Option B – use a `.env` file**

Create `.env` in the project root (do not commit it):

```bash
# .env
EDGE_DATABASE_URL=postgresql://edge:edge_secret@localhost:5432/cyberdragon_edge
```

If you use a custom password with Docker Compose (`EDGE_PG_PASSWORD=mysecret`), use the same password in the URL:

```bash
EDGE_DATABASE_URL=postgresql://edge:mysecret@localhost:5432/cyberdragon_edge
```

---

## 3. Run migrations

Migrations create the tables (`schema_version`, `assets`, `events`, `audit_log`) inside the existing database.

**From project root, with virtualenv activated:**

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate

# Ensure EDGE_DATABASE_URL (or EDGE_PG_*) is set, then:
python scripts/run_migrations.py
```

You should see: `Migrations completed.`

**Alternative (one-liner with URL inline):**

```bash
EDGE_DATABASE_URL="postgresql://edge:edge_secret@localhost:5432/cyberdragon_edge" python scripts/run_migrations.py
```

---

## 4. Verify tables

Connect to the database and list tables:

```bash
docker compose exec postgres psql -U edge -d cyberdragon_edge -c "\dt"
```

Expected output includes:

- `schema_version`
- `assets`
- `events`
- `audit_log`

Check applied migration versions:

```bash
docker compose exec postgres psql -U edge -d cyberdragon_edge -c "SELECT * FROM schema_version;"
```

---

## 5. Run the Edge Collector

When the Edge app starts and uses `PostgresAssetStore`, it calls `ensure_schema()`, which runs the same migrations. So you can either:

- **Run migrations once** with `scripts/run_migrations.py` (e.g. after creating the DB), then start the app, or  
- **Just start the app** and let it run migrations on first connect.

Migrations are idempotent: safe to run multiple times; already-applied versions are skipped.

---

## Summary

| Step | Command / action |
|------|-------------------|
| 1. Start Postgres | `docker compose up -d postgres` |
| 2. Set URL | `export EDGE_DATABASE_URL=postgresql://edge:edge_secret@localhost:5432/cyberdragon_edge` (or use `.env`) |
| 3. Run migrations | `python scripts/run_migrations.py` |
| 4. Verify | `docker compose exec postgres psql -U edge -d cyberdragon_edge -c "\dt"` |
| 5. Run app | Start the Edge Collector; it will use the same DB and schema. |

---

## Stopping and removing

Stop the container (data remains in the volume):

```bash
docker compose stop postgres
```

Stop and remove the volume (deletes all data):

```bash
docker compose down -v
```
