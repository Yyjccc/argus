-- 云弹性调度：策略可显式声明每台实例的 Agent worker 数。
-- 0 保持按 CPU 自动检测，AutoScaler 使用保守值 4 估算；1-16 由 Cloud-Init 显式传递。

ALTER TABLE cloud_scaling_policies
    ADD COLUMN IF NOT EXISTS agent_workers INTEGER NOT NULL DEFAULT 0;

INSERT INTO public.schema_migrations (version, name, checksum, applied_at)
VALUES ('609', 'add_cloud_policy_agent_workers', 'psql-managed', now())
ON CONFLICT (version) DO NOTHING;
