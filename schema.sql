-- PILK: Powder Into Liquid Knowledgebase
-- Full schema for a NEW, empty database:
--   wrangler d1 execute pilk --remote --file=schema.sql
-- For a database that already has the reviews table, run the files in
-- migrations/ instead.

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

CREATE TABLE IF NOT EXISTS reviews (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at  TEXT,
  reviewer    TEXT    NOT NULL,
  brand       TEXT    NOT NULL DEFAULT '',
  brand_key   TEXT    NOT NULL DEFAULT '',
  vegan       INTEGER NOT NULL DEFAULT 0 CHECK (vegan IN (0, 1)),
  whey        TEXT    NOT NULL,
  whey_key    TEXT    NOT NULL,
  mixer       TEXT    NOT NULL,
  mixer_key   TEXT    NOT NULL,
  category    TEXT    NOT NULL,
  extras      TEXT    NOT NULL DEFAULT '',
  scoops      REAL    NOT NULL,
  liquid_oz   REAL    NOT NULL,
  taste       REAL    NOT NULL CHECK (taste BETWEEN 1 AND 10),
  texture     REAL    NOT NULL CHECK (texture BETWEEN 1 AND 10),
  mixability  REAL    NOT NULL CHECK (mixability BETWEEN 1 AND 10),
  overall     REAL    NOT NULL CHECK (overall BETWEEN 1 AND 10),
  again       INTEGER NOT NULL CHECK (again IN (0, 1)),
  notes       TEXT    NOT NULL DEFAULT '',
  ip_hash     TEXT    NOT NULL,
  account_id  INTEGER REFERENCES accounts(id)
);

CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews (created_at);
CREATE INDEX IF NOT EXISTS idx_reviews_combo ON reviews (whey_key, mixer_key);
CREATE INDEX IF NOT EXISTS idx_reviews_ip ON reviews (ip_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_reviews_account ON reviews (account_id);
CREATE INDEX IF NOT EXISTS idx_reviews_brand ON reviews (brand_key);
