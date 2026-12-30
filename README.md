# Excel Cleaner v2 — Multi-Tenant Data Cleaning SaaS

A demonstrable, GitHub-ready rebuild of a multi-user CSV/Excel cleaning
platform (originally built as an internship project at Paramantra):
upload a messy spreadsheet, get back a cleaned file plus an error report.

> **What this is:** a working portfolio project. Every feature listed
> below is implemented and covered by the tests in `tests/` — there are
> no fake users, fake customers, or invented performance numbers.

## What it does

- **File upload & cleaning** — CSV / `.xlsx` / `.xls` upload.
  - Automatic column-type detection: email, phone, URL, date, numeric, text
  - Cell validation for each type (invalid email/phone/URL/date/number)
  - Whitespace stripping, email lower-casing
  - **Fuzzy deduplication** (RapidFuzz, threshold 90) on user-chosen
    columns, keeping the **most complete** record in each duplicate group
  - Cleaned CSV download + a row-by-row **error report**
    (row, column, value, error)
- **Multi-tenancy & RBAC** — signup/login, roles `admin` / `manager` / `user`.
  The first account on a fresh install becomes admin. Admins and managers
  see all jobs; users see only their own. Admins can change roles.
- **Per-user job history** — every upload is a Job with status
  (`pending` → `processing` → `completed` / `failed`), stats and errors.
- **Async jobs** — Celery + Redis when Redis is reachable; otherwise the
  app runs the job **synchronously in-process**, so a local demo works
  with no infrastructure (`USE_CELERY=off` forces this).
- **Audit logging** — register, login, job created/completed/failed,
  download, role change — visible on the Admin page.
- **Database** — SQLite by default; set `DATABASE_URL` for PostgreSQL
  (e.g. `postgresql://user:pass@localhost:5432/excelcleaner`).

## Architecture

```
                ┌──────────────┐
                │  Browser UI  │  server-rendered templates + vanilla JS
                │  (Flask)     │  /dashboard, /jobs/<id>, /admin
                └──────┬───────┘
                       │ HTTP
                ┌──────▼───────┐
                │  Flask app   │  routes.py — auth, RBAC, upload, download
                │  app/        │  models.py — User, Job, AuditLog (SQLAlchemy)
                └──────┬───────┘
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
  ┌───────────┐  ┌───────────┐  ┌───────────┐
  │ cleaning  │  │  Celery   │  │  SQLite / │
  │ engine    │  │  worker   │  │ PostgreSQL│
  │ (pure     │  │  Redis    │  │           │
  │  pandas)  │  │  broker   │  │           │
  └───────────┘  └───────────┘  └───────────┘
  Sync fallback: if Redis is unreachable, routes.py runs the
  job in-process instead of enqueueing it.
```

## Quick start (local demo, no Redis needed)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run.py            # http://127.0.0.1:5000
# or: python scripts/seed_demo.py   # demo admin: admin@demo.local / demo1234
```

Or with Docker (includes Redis + a Celery worker):

```bash
docker compose up --build   # http://localhost:5000
```

## Try it

1. Sign up — the first account becomes admin.
2. Upload `sample_data/messy_customers.csv`, dedup columns `name,email`.
3. Open the job page and download the cleaned CSV.

Verified result for the sample file (run by `pytest`, see below):

| | |
|---|---|
| Rows in | 8 |
| Rows out | **5** |
| Removed — invalid | 1 (Rahul: bad email, bad phone, bad URL, non-numeric age) |
| Removed — duplicates | 2 (Asha Sharma ×2, Meera Iyer ×2 — most complete record kept) |
| Errors reported | 4 |
| Emails normalised | `ASHA@EXAMPLE.COM` → `asha@example.com` |

## Tests

```bash
pip install -r requirements.txt
python -m pytest -q
# 8 passed
```

`tests/test_cleaning.py` covers type detection, validation, invalid-row
removal, fuzzy dedup (keeps the most complete record), and the sample
file end-to-end. `tests/test_app.py` covers registration (first user is
admin), upload → completed job, and RBAC (a user cannot open another
user's job, a non-admin cannot open `/admin`).

A live smoke test was also run against the running server: register →
upload sample → job page shows `Rows in: 8, Rows out: 5` → cleaned CSV
downloads with 5 rows → Admin page shows the audit log.

## Project layout

```
run.py                    entry point
config.py                 SQLite default / DATABASE_URL / Celery settings
app/
  __init__.py             app factory (create_app)
  models.py               User, Job, AuditLog + audit()
  routes.py               auth, RBAC, upload, job pages, admin, API
  cleaning.py             pure cleaning engine (no Flask/DB)
  tasks.py                Celery task + synchronous fallback
  templates/              login, register, dashboard, job, admin
  static/style.css
sample_data/messy_customers.csv
tests/                    pytest: cleaning + app/RBAC
scripts/seed_demo.py      demo admin account (demo only)
Dockerfile, docker-compose.yml, .env.example
```

## What is still missing / known limits

- **No React frontend** — the UI is server-rendered templates + vanilla
  JS, by design for a zero-build demo. A React SPA is a natural next step.
- **No email verification / password reset** — auth is session-based
  with hashed passwords only.
- **No per-column rule editor in the UI** — rules are auto-detected;
  dedup columns are the only per-job option. Column-level rules
  (required, type override) exist in `clean_dataframe(rules=...)` but
  are not yet exposed as form fields.
- **No column-mapping / header normalisation** for files with different
  headers, and no scheduled / recurring cleaning jobs.
- **No production hardening** — `SECRET_KEY` default is a dev value,
  uploads are stored on local disk, and there is no rate limiting or
  virus scanning. Do not expose the demo as-is to the public internet.
- **No screenshots in this README yet** — run the demo, upload the
  sample file, and screenshot the dashboard / job page to add them.
- Celery worker in Docker uses the same SQLite file as the web process;
  for real concurrent use, switch `DATABASE_URL` to PostgreSQL.
