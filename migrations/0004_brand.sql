-- PILK migration: add powder brand to reviews.
-- Run ONCE on the live database, after 0003_accounts.sql:
--   wrangler d1 execute pilk --remote --file=migrations/0004_brand.sql
-- Existing reviews get an empty brand and show as "Unknown brand".

ALTER TABLE reviews ADD COLUMN brand TEXT NOT NULL DEFAULT '';
ALTER TABLE reviews ADD COLUMN brand_key TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_reviews_brand ON reviews (brand_key);
