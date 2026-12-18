-- PILK: Powder Into Liquid Knowledgebase
-- D1 schema. Run once:
--   wrangler d1 execute pilk --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS reviews (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  reviewer    TEXT    NOT NULL,
  whey        TEXT    NOT NULL,
  whey_key    TEXT    NOT NULL,
  mixer       TEXT    NOT NULL,
  mixer_key   TEXT    NOT NULL,
  category    TEXT    NOT NULL,
  extras      TEXT    NOT NULL DEFAULT '',
  scoops      REAL    NOT NULL,
  liquid_oz   REAL    NOT NULL,
  taste       INTEGER NOT NULL CHECK (taste BETWEEN 1 AND 10),
  texture     INTEGER NOT NULL CHECK (texture BETWEEN 1 AND 10),
  mixability  INTEGER NOT NULL CHECK (mixability BETWEEN 1 AND 10),
  overall     INTEGER NOT NULL CHECK (overall BETWEEN 1 AND 10),
  again       INTEGER NOT NULL CHECK (again IN (0, 1)),
  notes       TEXT    NOT NULL DEFAULT '',
  ip_hash     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews (created_at);
CREATE INDEX IF NOT EXISTS idx_reviews_combo ON reviews (whey_key, mixer_key);
CREATE INDEX IF NOT EXISTS idx_reviews_ip ON reviews (ip_hash, created_at);
