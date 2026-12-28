-- PILK migration: vegan flag and review editing.
-- Run ONCE on the live database, after 0004_brand.sql:
--   wrangler d1 execute pilk --remote --file=migrations/0005_vegan.sql
-- Existing reviews are set to not vegan (0) and never edited (updated_at empty).
-- Half-point ratings need no change: the existing rating columns already accept 7.5.

ALTER TABLE reviews ADD COLUMN vegan INTEGER NOT NULL DEFAULT 0 CHECK (vegan IN (0, 1));
ALTER TABLE reviews ADD COLUMN updated_at TEXT;
