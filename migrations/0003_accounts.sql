-- PILK migration: accounts with username and password.
-- Run ONCE on the existing live database:
--   wrangler d1 execute pilk --remote --file=migrations/0003_accounts.sql
-- Works whether or not the earlier invite-code-only update (0002_users.sql) was run.
-- Its "users" table and reviews.user_id column, if present, are left unused.

CREATE TABLE IF NOT EXISTS accounts (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  username       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  password_hash  TEXT    NOT NULL,
  active         INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS invites (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash   TEXT    NOT NULL UNIQUE,
  purpose     TEXT    NOT NULL CHECK (purpose IN ('signup', 'reset')),
  note        TEXT    NOT NULL DEFAULT '',
  account_id  INTEGER REFERENCES accounts(id),
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at  TEXT    NOT NULL,
  used_at     TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash  TEXT    NOT NULL UNIQUE,
  account_id  INTEGER NOT NULL REFERENCES accounts(id),
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS login_failures (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_hash     TEXT    NOT NULL,
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions (account_id);
CREATE INDEX IF NOT EXISTS idx_login_failures_ip ON login_failures (ip_hash, created_at);

ALTER TABLE reviews ADD COLUMN account_id INTEGER REFERENCES accounts(id);

CREATE INDEX IF NOT EXISTS idx_reviews_account ON reviews (account_id);
