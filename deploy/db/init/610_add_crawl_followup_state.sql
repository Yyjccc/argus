-- Additive migration only. No task is restarted and no historical result removed.
ALTER TABLE crawl_site_candidates ADD COLUMN IF NOT EXISTS scan_status text NOT NULL DEFAULT '';
ALTER TABLE crawl_site_candidates ADD COLUMN IF NOT EXISTS scan_reason text NOT NULL DEFAULT '';
ALTER TABLE crawl_site_candidates ADD COLUMN IF NOT EXISTS scan_batch_id text NOT NULL DEFAULT '';
ALTER TABLE crawl_site_candidates ADD COLUMN IF NOT EXISTS scan_task_id text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_crawl_site_candidates_scan_status ON crawl_site_candidates(scan_status);

INSERT INTO public.schema_migrations (version, name, checksum, applied_at)
VALUES ('610', 'add_crawl_followup_state', 'psql-managed', now())
ON CONFLICT (version) DO NOTHING;
