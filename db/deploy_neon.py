#!/usr/bin/env python3
"""
Neon Cloud Migration & Seeding Script for SafeQuery MCP.
Connects to a Neon Postgres database, executes schema.sql, roles_and_rls.sql,
and populates synthetic records with deterministic test fixtures.

Usage:
  python db/deploy_neon.py --url "postgresql://[user]:[password]@[host]/[dbname]?sslmode=require"
  or set NEON_DATABASE_URL environment variable.
"""

import sys
import os
import argparse
from pathlib import Path
import psycopg
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
# Load .env file from repository root
load_dotenv(os.path.join(ROOT_DIR, ".env"))

SCHEMA_PATH = os.path.join(ROOT_DIR, "db", "schema.sql")
ROLES_PATH = os.path.join(ROOT_DIR, "db", "roles_and_rls.sql")
sys.path.insert(0, str(ROOT_DIR))

from db.seed import seed_database


def run_migration(neon_url: str):
    print("=" * 60)
    print("       SafeQuery MCP -> Neon Cloud Database Migration")
    print("=" * 60)
    print(f"Target Database: {neon_url.split('@')[-1]}")

    print("\n[1/3] Applying Schema (tables, columns, indexes)...")
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema_sql = f.read()

    with psycopg.connect(neon_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(schema_sql)
    print("  ✓ Schema tables created successfully.")

    print("\n[2/3] Applying Roles and Row-Level Security (RLS)...")
    with open(ROLES_PATH, "r", encoding="utf-8") as f:
        roles_sql = f.read()

    with psycopg.connect(neon_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(roles_sql)
    print("  ✓ Roles & RLS policies configured successfully.")

    print("\n[3/3] Seeding Deterministic E-Commerce & PII Data...")
    seed_database(neon_url)
    print("  ✓ Cloud database seeded successfully!")

    print("\n" + "=" * 60)
    print(" Migration Complete! Your Neon database is ready for SafeQuery.")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migrate SafeQuery schema to Neon")
    parser.add_argument("--url", help="Neon PostgreSQL Connection String", default=None)
    args = parser.parse_args()

    target_url = args.url or os.getenv("NEON_DATABASE_URL") or os.getenv("DATABASE_URL")
    if not target_url or "localhost" in target_url:
        print("Error: Please provide your Neon connection string via --url or NEON_DATABASE_URL in .env")
        print('Example in .env: NEON_DATABASE_URL=postgresql://<user>:<password>@<host>/<dbname>?sslmode=require')
        sys.exit(1)

    run_migration(target_url)
