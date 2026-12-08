import React from 'react';
import { Button, InputNumber, Popconfirm, Select, Space, Spin, Switch, Table, Tag, Typography } from 'antd';
import { ProCard } from '@ant-design/pro-components';
import { ReloadOutlined, SecurityScanOutlined } from '@ant-design/icons';

const { Paragraph, Text } = Typography;

export const formatAITime = (value?: string) => {
    if (!value) return '-';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleString();
};

const sentinelClassificationColor = (value?: string) => {
    switch (value) {
        case 'banned': return 'red';
        case 'rate_limited': return 'orange';
        case 'waf_challenge': return 'volcano';
        case 'shared_frontend': return 'magenta';
        case 'duplicate_web': return 'cyan';
        case 'target_down': return 'geekblue';
        case 'scanner_bug': return 'purple';
        case 'false_positive': return 'default';
        default: return 'gold';
    }
};

const sentinelClassificationLabel = (value?: string) => {
    switch (value) {
        case 'banned': return '已封禁';
        case 'rate_limited': return '被限速';
        case 'waf_challenge': return 'WAF 拦截';
        case 'shared_frontend': return '默认前端 / 云反代';
        case 'duplicate_web': return '重复 Web 观察项';
        case 'target_down': return '目标宕机';
        case 'scanner_bug': return '扫描器故障';
        case 'false_positive': return '规则误报';
        case 'pending': return '待研判';
        default: return value || '-';
    }
};

const sentinelActionLabel = (value?: string) => {
    switch (value) {
        case 'backoff': return '退避冷却';
        case 'rescan_other_node': return '换节点重扫';
        case 'flag_findings': return '标记 finding 污点';
        case 'quarantine_assets': return '隔离 Web 观察项';
        case 'halt': return '建议暂停';
        case 'none': return '无需处理';
        default: return value || '-';
    }
};

const sentinelEventStatusColor = (value?: string) => {
    switch (value) {
        case 'open': return 'gold';
        case 'executed': return 'green';
        case 'dismissed': return 'default';
        case 'expired': return 'cyan';
        default: return 'default';
    }
};

export interface AISentinelTabProps {
    sentinelConfig: API.SentinelConfig | null;
    sentinelSaving: boolean;
    onSentinelConfigChange: (next: API.SentinelConfig) => void;
    onSaveSentinelPatch: (patch: Partial<API.SentinelConfig>) => void;
    sentinelEvents: API.SentinelEvent[];
    sentinelTotal: number;
    sentinelPage: number;
    sentinelLoading: boolean;
    sentinelStatusFilter: string;
    sentinelActing: number | null;
    onFilterChange: (status: string) => void;
    onPageChange: (page: number) => void;
    onRefresh: () => void;
    onExecute: (row: API.SentinelEvent) => void;
    onDismiss: (row: API.SentinelEvent) => void;
}

export const AISentinelTab: React.FC<AISentinelTabProps> = ({
    sentinelConfig,
    sentinelSaving,
    onSentinelConfigChange,
    onSaveSentinelPatch,
    sentinelEvents,
    sentinelTotal,
    sentinelPage,
    sentinelLoading,
    sentinelStatusFilter,
    sentinelActing,
    onFilterChange,
    onPageChange,
    onRefresh,
    onExecute,
    onDismiss,
}) => (
    <ProCard className="glass-card" style={{ background: 'transparent', border: 'none', padding: 0 }}>
        <div style={{ marginBottom: 16 }}>
            <Text strong><SecurityScanOutlined /> 扫描对抗哨兵</Text>
            <div style={{ marginTop: 4 }}>
                <Text type="secondary" style={{ fontSize: 12 }}>
                    规则实时检测（同主机多端口同响应页 / 成功率突降）→ AI 研判分类与建议 → 策略门控执行。
                    AI 只收敛不扩大：退避/打污点自动执行，换节点重扫需开启自动执行或人工确认。
                </Text>
            </div>
        </div>

        {sentinelConfig ? (
            <Space direction="vertical" size={12} style={{ width: '100%', maxWidth: 560, marginBottom: 24 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Space direction="vertical" size={0}>
                        <Text>启用哨兵检测</Text>
                        <Text type="secondary" style={{ fontSize: 12 }}>关闭后规则检测 / AI 研判 / 自动执行全部停止</Text>
                    </Space>
                    <Switch checked={sentinelConfig.enabled} loading={sentinelSaving} onChange={(v) => onSaveSentinelPatch({ enabled: v })} />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Space direction="vertical" size={0}>
                        <Text>自动执行换节点重扫</Text>
                        <Text type="secondary" style={{ fontSize: 12 }}>关闭时换节点/暂停类动作保持待处理，需人工在事件列表确认执行</Text>
                    </Space>
                    <Switch checked={sentinelConfig.auto_execute} loading={sentinelSaving} onChange={(v) => onSaveSentinelPatch({ auto_execute: v })} />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Space direction="vertical" size={0}>
                        <Text>封禁冷却基数（分钟）</Text>
                        <Text type="secondary" style={{ fontSize: 12 }}>已封禁出口按此冷却，封禁×3、WAF×2，默认 10</Text>
                    </Space>
                    <InputNumber
                        min={1}
                        max={1440}
                        value={sentinelConfig.cooldown_minutes}
                        disabled={sentinelSaving}
                        onChange={(v) => {
                            if (v != null) onSentinelConfigChange({ ...sentinelConfig, cooldown_minutes: v });
                        }}
                        onBlur={() => {
                            if (sentinelConfig.cooldown_minutes >= 1) {
                                onSaveSentinelPatch({ cooldown_minutes: sentinelConfig.cooldown_minutes });
                            }
                        }}
                    />
                </div>
            </Space>
        ) : (
            <Spin size="small" />
        )}

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
            <Space>
                <Text strong>对抗事件</Text>
                <Select
                    size="small"
                    value={sentinelStatusFilter}
                    style={{ width: 130 }}
                    onChange={onFilterChange}
                    options={[
                        { value: '', label: '全部状态' },
                        { value: 'open', label: '待处理' },
                        { value: 'executed', label: '已执行' },
                        { value: 'dismissed', label: '已忽略' },
                    ]}
                />
            </Space>
            <Button size="small" icon={<ReloadOutlined />} onClick={onRefresh} loading={sentinelLoading}>刷新</Button>
        </div>

        <Table<API.SentinelEvent>
            rowKey="ID"
            size="small"
            loading={sentinelLoading}
            dataSource={sentinelEvents}
            pagination={{
                current: sentinelPage,
                pageSize: 20,
                total: sentinelTotal,
                showSizeChanger: false,
                onChange: onPageChange,
            }}
            expandable={{
                expandedRowRender: (row: API.SentinelEvent) => (
                    <Space direction="vertical" size={6} style={{ width: '100%' }}>
                        {row.ActionReason && <div><Text type="secondary">研判理由：</Text><Text>{row.ActionReason}</Text></div>}
                        <div>
                            <Text type="secondary">证据：</Text>
                            <Paragraph copyable code style={{ whiteSpace: 'pre-wrap', marginBottom: 0, fontSize: 12 }}>
                                {row.Evidence || '-'}
                            </Paragraph>
                        </div>
                    </Space>
                ),
            }}
            columns={[
                { title: 'ID', dataIndex: 'ID', width: 70 },
                {
                    title: '信号',
                    dataIndex: 'SignalType',
                    width: 130,
                    render: (value: string) => <Tag color={value === 'homogeneity' ? 'volcano' : 'geekblue'}>{value}</Tag>,
                },
                {
                    title: '目标 / 主机',
                    dataIndex: 'Target',
                    render: (_: string, row: API.SentinelEvent) => (
                        <Space direction="vertical" size={0}>
                            <Text code>{row.Host || row.Target || '-'}</Text>
                            {row.AgentID && <Text type="secondary" style={{ fontSize: 12 }}>节点 {row.AgentID}</Text>}
                        </Space>
                    ),
                },
                {
                    title: 'AI 分类',
                    dataIndex: 'Classification',
                    width: 120,
                    render: (value: string) => <Tag color={sentinelClassificationColor(value)}>{sentinelClassificationLabel(value)}</Tag>,
                },
                {
                    title: '置信度',
                    dataIndex: 'Confidence',
                    width: 80,
                    render: (value: number) => (value > 0 ? `${(value * 100).toFixed(0)}%` : '-'),
                },
                {
                    title: '建议动作',
                    dataIndex: 'RecommendedAction',
                    width: 130,
                    render: (value: string) => sentinelActionLabel(value),
                },
                {
                    title: '状态',
                    dataIndex: 'Status',
                    width: 90,
                    render: (value: string) => <Tag color={sentinelEventStatusColor(value)}>{value}</Tag>,
                },
                { title: '时间', dataIndex: 'CreatedAt', width: 150, render: formatAITime },
                {
                    title: '操作',
                    width: 150,
                    render: (_: unknown, row: API.SentinelEvent) => (row.Status === 'open' ? (
                        <Space>
                            <Popconfirm
                                title="执行建议动作？"
                                description={sentinelActionLabel(row.RecommendedAction)}
                                okText="执行"
                                cancelText="取消"
                                onConfirm={() => onExecute(row)}
                            >
                                <Button size="small" type="primary" loading={sentinelActing === row.ID}>执行</Button>
                            </Popconfirm>
                            <Popconfirm title="忽略该事件？" okText="忽略" cancelText="取消" onConfirm={() => onDismiss(row)}>
                                <Button size="small" loading={sentinelActing === row.ID}>忽略</Button>
                            </Popconfirm>
                        </Space>
                    ) : (
                        <Text type="secondary" style={{ fontSize: 12 }}>
                            {row.ExecutedBy ? `${row.Status} by ${row.ExecutedBy}` : row.Status}
                        </Text>
                    )),
                },
            ]}
        />
    </ProCard>
);
