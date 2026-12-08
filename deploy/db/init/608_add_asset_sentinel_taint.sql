-- 扫描对抗哨兵：保留 Web 原始资产，同时记录 AI 复核后的质量污点。
-- 可信 Web 统计排除 suspect_catchall / duplicate_web；历史行默认空值，行为不变。
-- 回滚只需清空 taint_status/taint_reason；列本身可在确认无依赖后单独删除。

ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS taint_status TEXT NOT NULL DEFAULT '';
ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS taint_reason TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_assets_taint_status ON public.assets USING btree (taint_status);

INSERT INTO public.schema_migrations (version, name, checksum, applied_at)
VALUES ('608', 'add_asset_sentinel_taint', 'psql-managed', now())
ON CONFLICT (version) DO NOTHING;
