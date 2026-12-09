import { Button, Popover, Space, Tag, Tooltip, Typography } from 'antd';
import {
    LinkOutlined,
    LockOutlined,
    MinusCircleOutlined,
    PartitionOutlined,
    SendOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';
import { AIVerdictTag } from '../../components/VulnAITriagePanel';
import { getSeverityColor, getSeverityTitle } from '../../constants/severity';
import {
    fingerprintGroupSources,
    fingerprintSourceColor,
    fingerprintSourceLabel,
    type AssetKind,
} from '../../utils/taskResultTabs';
import {
    IPV4_PATTERN,
    PROTOCOL_COLORS,
    extractCredentialFindingId,
    extractHostFromTarget,
    extractPortFromTarget,
    isJsonString,
    parseAssetResolution,
} from './taskResultsHelpers';

const { Text } = Typography;

export interface BuildVulnColumnsOptions {
    isAdmin: boolean;
    vulnSort: { field?: string; order?: 'asc' | 'desc' };
    onExcludePlugin: (plugin: string) => void;
    onRevealCredential: (findingId: string) => void;
}

export function buildVulnColumns({
    isAdmin,
    vulnSort,
    onExcludePlugin,
    onRevealCredential,
}: BuildVulnColumnsOptions): ColumnsType<API.Vulnerability> {
    const columnSortOrder = (field: string): 'ascend' | 'descend' | null =>
        vulnSort.field === field ? (vulnSort.order === 'asc' ? 'ascend' : 'descend') : null;

    return [
        {
            title: '主机',
            key: 'host',
            width: 160,
            render: (_, record) => {
                const host = extractHostFromTarget(record.Target);
                return (
                    <Text
                        copyable={{ text: host }}
                        ellipsis={{ tooltip: host }}
                        style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, fontWeight: 500, maxWidth: 120, display: 'inline-block' }}
                    >
                        {host}
                    </Text>
                );
            },
        },
        {
            title: '插件',
            dataIndex: 'Plugin',
            key: 'plugin',
            ellipsis: true,
            sorter: true,
            sortOrder: columnSortOrder('plugin'),
            render: (v: string) => (
                <Space size={4} style={{ width: '100%', flexWrap: 'nowrap' }}>
                    <Tooltip title={v}>
                        <Text strong style={{ fontSize: 13, minWidth: 0 }} ellipsis>{v}</Text>
                    </Tooltip>
                    <Tooltip title={`快速排除漏洞类型：${v}`}>
                        <Button
                            type="text"
                            size="small"
                            className="result-exclude-button"
                            aria-label={`排除 ${v}`}
                            icon={<MinusCircleOutlined />}
                            onClick={(event) => {
                                event.stopPropagation();
                                onExcludePlugin(v);
                            }}
                        />
                    </Tooltip>
                </Space>
            ),
        },
        {
            title: '危害等级',
            dataIndex: 'Severity',
            key: 'severity',
            width: 100,
            render: (v: string) => <Tag color={getSeverityColor(v)}>{getSeverityTitle(v)}</Tag>,
            sorter: true,
            sortDirections: ['descend', 'ascend'],
            sortOrder: columnSortOrder('severity'),
        },
        {
            title: 'AI 研判',
            dataIndex: 'AIStatus',
            key: 'ai_status',
            width: 110,
            sorter: true,
            sortOrder: columnSortOrder('ai_status'),
            render: (v: string, record: API.Vulnerability) => (
                <Space direction="vertical" size={2}>
                    <AIVerdictTag verdict={v} />
                    {v && (record.AIConfidence ?? 0) > 0 && (
                        <Text type="secondary" style={{ fontSize: 11 }}>
                            {((record.AIConfidence ?? 0) * 100).toFixed(0)}%
                        </Text>
                    )}
                    {record.TaintStatus && (
                        <Tooltip title={record.TaintReason || '该主机多端口返回同一响应页，疑似 WAF/catch-all 拦截，证据不可信'}>
                            <Tag color="volcano" style={{ marginInlineEnd: 0, fontSize: 11 }}>疑似WAF页</Tag>
                        </Tooltip>
                    )}
                </Space>
            ),
        },
        {
            title: '匹配位置',
            dataIndex: 'MatchedAt',
            key: 'matched_at',
            ellipsis: true,
            sorter: true,
            sortOrder: columnSortOrder('matched_at'),
            render: (v: string) =>
                v ? (
                    <Text style={{ fontSize: 12, fontFamily: 'monospace', color: '#0ea5e9' }} ellipsis={{ tooltip: v }}>
                        {v}
                    </Text>
                ) : (
                    <Text type="secondary">-</Text>
                ),
        },
        {
            title: '请求/响应',
            key: 'has_packet',
            width: 90,
            align: 'center',
            render: (_: unknown, record: API.Vulnerability) => {
                const hasData = record.Request || record.Response;
                return hasData
                    ? <Tag color="green" style={{ cursor: 'pointer' }}><SendOutlined /> 有</Tag>
                    : <Text type="secondary" style={{ fontSize: 12 }}>-</Text>;
            },
        },
        {
            title: '凭据',
            key: 'credential',
            width: 104,
            align: 'center',
            render: (_: unknown, record: API.Vulnerability) => {
                const findingId = extractCredentialFindingId(record.Payload);
                if (!findingId) return <Text type="secondary" style={{ fontSize: 12 }}>-</Text>;
                return isAdmin ? (
                    <Button
                        size="small"
                        type="link"
                        style={{ padding: 0 }}
                        icon={<LockOutlined />}
                        onClick={(event) => {
                            event.stopPropagation();
                            onRevealCredential(findingId);
                        }}
                    >
                        审计揭示
                    </Button>
                ) : (
                    <Tooltip title="弱口令已命中，凭据已密封存储；仅 Admin 可审计揭示">
                        <Tag icon={<LockOutlined />} color="gold" style={{ marginInlineEnd: 0 }}>已捕获</Tag>
                    </Tooltip>
                );
            },
        },
        {
            title: '发现时间',
            dataIndex: 'CreatedAt',
            key: 'created_at',
            width: 170,
            sorter: true,
            sortOrder: columnSortOrder('created_at'),
            render: (v: string) => {
                if (!v) return '-';
                return <Text style={{ fontSize: 12, color: '#64748b' }}>{dayjs(v).format('YYYY-MM-DD HH:mm:ss')}</Text>;
            },
        },
    ];
}

export interface BuildAssetColumnsOptions {
    kind: AssetKind;
    ipToDomains: Map<string, string[]>;
    domainToIPs: Map<string, string[]>;
    onExcludeAsset: (dimension: 'title' | 'fingerprint', value: string) => void;
    onOpenAssetLineage: (asset: API.Asset) => void;
}

export function buildAssetColumnsForKind({
    kind,
    ipToDomains,
    domainToIPs,
    onExcludeAsset,
    onOpenAssetLineage,
}: BuildAssetColumnsOptions): ColumnsType<API.Asset> {
    const relatedHostsFor = (host: string): string[] =>
        IPV4_PATTERN.test(host) ? ipToDomains.get(host) || [] : domainToIPs.get(host) || [];

    const renderRelatedHost = (host: string, cdn?: boolean) => {
        const related = relatedHostsFor(host).filter((item) => item !== host);
        const shown = related.slice(0, 2);
        return (
            <Space size={4} wrap>
                <Text
                    copyable={{ text: host }}
                    ellipsis={{ tooltip: host }}
                    style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, fontWeight: 500, maxWidth: 190, display: 'inline-block' }}
                >
                    {host}
                </Text>
                {cdn && <Tag color="orange" style={{ margin: 0, fontSize: 10 }}>CDN</Tag>}
                {shown.length > 0 && (
                    <Tooltip title={`关联主机：${related.join('、')}`}>
                        <span style={{ display: 'inline-flex', gap: 2 }}>
                            <Text type="secondary" style={{ fontSize: 10 }}>↔</Text>
                            {shown.map((item) => (
                                <Tag key={item} color="default" style={{ margin: 0, fontSize: 10, fontFamily: "'JetBrains Mono', monospace" }}>
                                    {item}
                                </Tag>
                            ))}
                            {related.length > shown.length && (
                                <Tag style={{ margin: 0, fontSize: 10 }}>+{related.length - shown.length}</Tag>
                            )}
                        </span>
                    </Tooltip>
                )}
            </Space>
        );
    };

    const createdAtColumn: ColumnsType<API.Asset>[number] = {
        title: '发现时间',
        dataIndex: 'CreatedAt',
        key: 'created_at',
        width: 160,
        sorter: (a, b) => new Date(a.CreatedAt).getTime() - new Date(b.CreatedAt).getTime(),
        render: (v: string) => (v ? <Text style={{ fontSize: 12, color: '#64748b' }}>{dayjs(v).format('YYYY-MM-DD HH:mm:ss')}</Text> : '-'),
    };

    const lineageActionColumn: ColumnsType<API.Asset>[number] = {
        title: '操作',
        key: 'actions',
        width: 80,
        render: (_, record) => (
            <Button type="link" size="small" style={{ padding: 0 }} icon={<PartitionOutlined />} onClick={() => onOpenAssetLineage(record)}>
                溯源
            </Button>
        ),
    };

    const cdnColumn: ColumnsType<API.Asset>[number] = {
        title: 'CDN',
        key: 'cdn',
        width: 90,
        render: (_, record) => (record.CDN ? <Tag color="orange" style={{ margin: 0 }}>疑似 CDN</Tag> : <Text type="secondary">-</Text>),
    };

    const protocolColumn: ColumnsType<API.Asset>[number] = {
        title: '来源',
        dataIndex: 'Protocol',
        key: 'protocol',
        width: 120,
        render: (v: string) => <Tag color={PROTOCOL_COLORS[v] || 'default'} style={{ margin: 0, fontSize: 11 }}>{v}</Tag>,
    };

    const renderAssetURL = (url?: string) => {
        if (!url) return <Text type="secondary">-</Text>;
        if (url.startsWith('http://') || url.startsWith('https://')) {
            return (
                <Tooltip title={url}>
                    <a href={url} target="_blank" rel="noopener noreferrer" style={{ fontSize: 12, fontFamily: 'monospace' }}>
                        <LinkOutlined style={{ marginRight: 4 }} />{url.replace(/^https?:\/\//, '').slice(0, 40)}
                    </a>
                </Tooltip>
            );
        }
        if (isJsonString(url)) {
            let preview = 'data';
            let formatted = url;
            try {
                const parsed = JSON.parse(url) as { ip?: string; type?: string };
                preview = parsed.ip || parsed.type || 'evidence';
                formatted = JSON.stringify(parsed, null, 2);
            } catch {
                preview = 'data';
            }
            return (
                <Popover
                    content={<pre style={{ maxWidth: 500, maxHeight: 300, overflow: 'auto', fontSize: 11, margin: 0 }}>{formatted}</pre>}
                    title="原始数据"
                    trigger="hover"
                >
                    <Tag color="default" style={{ cursor: 'pointer', fontSize: 10, margin: 0 }}>📋 {preview}</Tag>
                </Popover>
            );
        }
        return <Text style={{ fontSize: 12, color: '#64748b' }} ellipsis={{ tooltip: url }}>{url}</Text>;
    };

    const renderAssetFingerprints = (matches?: API.AssetFingerprintMatch[]) => {
        if (!matches || matches.length === 0) return <Text type="secondary">-</Text>;
        return (
            <Space size={4} wrap>
                {matches.map((match) => {
                    const active = match.Source && match.Source !== 'passive';
                    return (
                        <Tooltip key={`${match.ProductName}-${match.Source || 'passive'}`} title={`点击排除此指纹：${match.ProductName}`}>
                            <Tag
                                color={active ? fingerprintSourceColor(match.Source) : 'cyan'}
                                style={{ margin: 0, cursor: 'pointer' }}
                                onClick={(event) => {
                                    event.stopPropagation();
                                    onExcludeAsset('fingerprint', match.ProductName);
                                }}
                            >
                                {match.ProductName}
                                {active ? ` · ${fingerprintSourceLabel(match.Source, match.SourceLabel)}` : ''}
                            </Tag>
                        </Tooltip>
                    );
                })}
            </Space>
        );
    };

    if (kind === 'resolution') {
        return [
            {
                title: '域名',
                key: 'domain',
                width: 240,
                render: (_, record) => {
                    const { domain } = parseAssetResolution(record, domainToIPs);
                    return renderRelatedHost(domain || record.Target, record.CDN);
                },
            },
            {
                title: '解析 IP',
                key: 'ips',
                render: (_, record) => {
                    const { ips } = parseAssetResolution(record, domainToIPs);
                    if (ips.length === 0) return <Text type="secondary">-</Text>;
                    return (
                        <Space size={4} wrap>
                            {ips.map((ip) => (
                                <Tag key={ip} style={{ margin: 0, fontFamily: "'JetBrains Mono', monospace" }}>{ip}</Tag>
                            ))}
                        </Space>
                    );
                },
            },
            cdnColumn,
            createdAtColumn,
            lineageActionColumn,
        ];
    }

    const hostColumn: ColumnsType<API.Asset>[number] = {
        title: kind === 'domain' ? '域名' : '主机',
        key: 'host',
        width: 240,
        render: (_, record) => renderRelatedHost(extractHostFromTarget(record.Target), record.CDN && kind !== 'web' && kind !== 'domain'),
    };

    if (kind === 'web') {
        return [
            hostColumn,
            cdnColumn,
            {
                title: '哨兵复核',
                key: 'sentinel_taint',
                width: 130,
                render: (_, record) => {
                    if (!record.TaintStatus) return <Text type="secondary">-</Text>;
                    const duplicate = record.TaintStatus === 'duplicate_web';
                    return (
                        <Tooltip title={record.TaintReason || '该结果仅作为观察项保留，不计入可信 Web 站点数'}>
                            <Tag color={duplicate ? 'cyan' : 'volcano'} style={{ margin: 0 }}>
                                {duplicate ? '重复站点' : '疑似 catch-all'}
                            </Tag>
                        </Tooltip>
                    );
                },
            },
            {
                title: 'URL',
                key: 'url',
                ellipsis: true,
                render: (_, record) => renderAssetURL(record.URL || record.Target),
            },
            {
                title: '标题',
                dataIndex: 'Title',
                key: 'title',
                ellipsis: { showTitle: false },
                render: (v: string) =>
                    v ? (
                        <Space size={4} style={{ width: '100%' }}>
                            <Tooltip title={v}><Text style={{ fontSize: 12 }} ellipsis>{v}</Text></Tooltip>
                            <Tooltip title={`排除此标题：${v}`}>
                                <Button
                                    type="text"
                                    size="small"
                                    icon={<MinusCircleOutlined />}
                                    onClick={(event) => {
                                        event.stopPropagation();
                                        onExcludeAsset('title', v);
                                    }}
                                />
                            </Tooltip>
                        </Space>
                    ) : (
                        <Text type="secondary">-</Text>
                    ),
            },
            {
                title: '匹配指纹',
                key: 'fingerprints',
                render: (_, record) => renderAssetFingerprints(record.Fingerprints),
            },
            {
                title: '服务',
                dataIndex: 'Service',
                key: 'service',
                width: 120,
                render: (v: string) => (v ? <Tag color="geekblue" style={{ margin: 0 }}>{v}</Tag> : <Text type="secondary">-</Text>),
            },
            protocolColumn,
            createdAtColumn,
            lineageActionColumn,
        ];
    }

    if (kind === 'host_port') {
        return [
            hostColumn,
            {
                title: '端口',
                key: 'port',
                width: 90,
                render: (_, record) => {
                    const port = extractPortFromTarget(record.Target, record.Port);
                    return port > 0
                        ? <Tag color="blue" style={{ margin: 0, fontFamily: 'monospace', fontWeight: 600 }}>{port}</Tag>
                        : <Text type="secondary">-</Text>;
                },
                sorter: (a, b) => extractPortFromTarget(a.Target, a.Port) - extractPortFromTarget(b.Target, b.Port),
            },
            protocolColumn,
            {
                title: '服务',
                dataIndex: 'Service',
                key: 'service',
                width: 140,
                render: (v: string) => (v ? <Tag color="geekblue" style={{ margin: 0 }}>{v}</Tag> : <Text type="secondary">-</Text>),
            },
            createdAtColumn,
            lineageActionColumn,
        ];
    }

    if (kind === 'domain') {
        return [
            hostColumn,
            cdnColumn,
            protocolColumn,
            {
                title: '关联 IP',
                key: 'related_ips',
                render: (_, record) => {
                    const host = extractHostFromTarget(record.Target);
                    const ips = relatedHostsFor(host).filter((item) => IPV4_PATTERN.test(item));
                    if (ips.length === 0) return <Text type="secondary">-</Text>;
                    return (
                        <Space size={4} wrap>
                            {ips.map((ip) => (
                                <Tag key={ip} style={{ margin: 0, fontFamily: "'JetBrains Mono', monospace" }}>{ip}</Tag>
                            ))}
                        </Space>
                    );
                },
            },
            createdAtColumn,
            lineageActionColumn,
        ];
    }

    return [
        hostColumn,
        cdnColumn,
        protocolColumn,
        {
            title: '标题',
            dataIndex: 'Title',
            key: 'title',
            ellipsis: { showTitle: false },
            render: (v: string) => (v ? <Tooltip title={v}><Text style={{ fontSize: 12 }}>{v}</Text></Tooltip> : <Text type="secondary">-</Text>),
        },
        createdAtColumn,
        lineageActionColumn,
    ];
}

export function buildFingerprintColumns(
    expandedProducts: string[],
    toggleGroup: (name: string, expanded: boolean) => void,
): ColumnsType<API.FingerprintGroup> {
    return [
        {
            title: '产品名称',
            dataIndex: 'ProductName',
            key: 'product_name',
            width: 280,
            render: (v: string, record) => (
                <Space size={4} wrap>
                    <Tag color="cyan">{v}</Tag>
                    {fingerprintGroupSources(record).map((source) => (
                        <Tag key={source} color={fingerprintSourceColor(source)} style={{ margin: 0 }}>
                            {fingerprintSourceLabel(source)}
                        </Tag>
                    ))}
                </Space>
            ),
        },
        {
            title: '命中数',
            dataIndex: 'TargetCount',
            key: 'target_count',
            width: 110,
            sorter: (a, b) => (a.TargetCount || 0) - (b.TargetCount || 0),
            defaultSortOrder: 'descend',
            render: (v: number) => <Tag color="blue">{v || 0}</Tag>,
        },
        {
            title: '目标',
            key: 'targets',
            render: (_, record) => {
                const hits = record.TargetCount || 0;
                const distinct = record.DistinctTargetCount ?? hits;
                const expanded = expandedProducts.includes(record.ProductName);
                return (
                    <Space size={6} wrap>
                        <Tag>{distinct} 个目标</Tag>
                        <Tag color="blue">{hits} 条命中</Tag>
                        <Button
                            type="link"
                            size="small"
                            style={{ padding: 0 }}
                            onClick={(event) => {
                                event.stopPropagation();
                                toggleGroup(record.ProductName, !expanded);
                            }}
                        >
                            {expanded ? '收起' : '展开查看'}
                        </Button>
                    </Space>
                );
            },
        },
        {
            title: '最近发现',
            dataIndex: 'LastSeen',
            key: 'last_seen',
            width: 170,
            render: (v: string) => (v ? <Text style={{ fontSize: 12, color: '#64748b' }}>{dayjs(v).format('YYYY-MM-DD HH:mm:ss')}</Text> : '-'),
        },
    ];
}
