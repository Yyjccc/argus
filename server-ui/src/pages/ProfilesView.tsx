import React, { useEffect, useState, useMemo, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Typography, Tag, Space, Spin, Input, Empty, Pagination, Segmented, Table } from 'antd';
import { ProCard } from '@ant-design/pro-components';
import { ProfileOutlined, SearchOutlined, BugOutlined, GlobalOutlined, ScanOutlined, ApiOutlined, RightOutlined, DownOutlined } from '@ant-design/icons';
import { getProfileMembers, getProfiles } from '../services/api';
import { getOptionalActiveProjectId } from '../utils/session';
import { getSeverityColor } from '../constants/severity';
import { PROFILE_GROUP_OPTIONS, parseProfilesViewState, profileGroupUnit, toProfilesSearchParams, updateProfilesViewState } from './profilesViewState';
import type { ProfileGroupBy, ProfilesViewState } from './profilesViewState';
import type { ColumnsType } from 'antd/es/table';
import NetworkCanvas from '../components/NetworkCanvas';
import { HostCard, normSeverity, statusColor } from './ProfileHostCard';

const { Title, Text } = Typography;

const SEVERITY_TAG_COLOR: Record<string, string> = {
    Critical: 'red', High: 'volcano', Medium: 'orange', Low: 'gold', Info: 'blue', Unknown: 'default',
};

const memberColumns: ColumnsType<API.ProfileMember> = [
    { title: '主机', dataIndex: 'host', key: 'host', width: 180, render: (v: string) => v || '-' },
    { title: '目标', dataIndex: 'target', key: 'target', ellipsis: true },
    { title: '端口', dataIndex: 'port', key: 'port', width: 80, render: (v: number) => v || '-' },
    { title: '标题', dataIndex: 'title', key: 'title', ellipsis: true, render: (v: string) => v || '-' },
    { title: '服务 / 产品', key: 'service', width: 160, render: (_, row) => row.product_name || row.plugin || row.service || row.protocol || '-' },
];

const MemberTable: React.FC<{
    groupBy: ProfileGroupBy;
    groupKey: string;
    search?: string;
    active: boolean;
}> = ({ groupBy, groupKey, search, active }) => {
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(10);
    const [loading, setLoading] = useState(false);
    const [items, setItems] = useState<API.ProfileMember[]>([]);
    const [total, setTotal] = useState(0);

    useEffect(() => {
        if (!active) return;
        let live = true;
        (async () => {
            setLoading(true);
            try {
                const projectId = getOptionalActiveProjectId();
                const result = await getProfileMembers({
                    groupBy,
                    key: groupKey,
                    page,
                    pageSize,
                    search,
                    projectId,
                });
                if (!live) return;
                setItems(result.items || []);
                setTotal(result.total || 0);
            } catch (error) {
                console.error('Failed to fetch profile members:', error);
                if (live) {
                    setItems([]);
                    setTotal(0);
                }
            } finally {
                if (live) setLoading(false);
            }
        })();
        return () => { live = false; };
    }, [active, groupBy, groupKey, search, page, pageSize]);

    useEffect(() => { setPage(1); }, [groupBy, groupKey, search]);

    if (!active) return null;
    return (
        <Table
            size="small"
            rowKey={(row, index) => `${row.target}-${row.port}-${index}`}
            columns={memberColumns}
            dataSource={items}
            loading={loading}
            pagination={{
                current: page,
                pageSize,
                total,
                showSizeChanger: true,
                pageSizeOptions: ['10', '20', '50'],
                showTotal: (t) => `共 ${t} 条`,
                onChange: (nextPage, nextSize) => { setPage(nextPage); setPageSize(nextSize); },
            }}
        />
    );
};

const GroupCard: React.FC<{
    title: React.ReactNode;
    extra?: React.ReactNode;
    groupBy: ProfileGroupBy;
    groupKey: string;
    search?: string;
    accent?: string;
}> = ({ title, extra, groupBy, groupKey, search, accent }) => {
    const [expanded, setExpanded] = useState(false);
    return (
        <div style={{
            background: '#fff',
            borderRadius: 12,
            border: '1px solid #e2e8f0',
            borderLeft: `3px solid ${accent || '#8b5cf6'}`,
            boxShadow: '0 1px 3px rgba(0,0,0,0.04), 0 1px 2px rgba(0,0,0,0.03)',
            overflow: 'hidden',
        }}>
            <div
                onClick={() => setExpanded((v) => !v)}
                style={{ padding: '14px 20px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 10 }}
            >
                {expanded ? <DownOutlined style={{ fontSize: 10, color: '#94a3b8' }} /> : <RightOutlined style={{ fontSize: 10, color: '#94a3b8' }} />}
                <div style={{ flex: 1, minWidth: 0 }}>{title}</div>
                {extra}
            </div>
            {expanded && (
                <div style={{ padding: '0 16px 16px' }} onClick={(e) => e.stopPropagation()}>
                    <MemberTable groupBy={groupBy} groupKey={groupKey} search={search} active={expanded} />
                </div>
            )}
        </div>
    );
};

const ProfilesView: React.FC = () => {
    const [searchParams, setSearchParams] = useSearchParams();
    const state = useMemo(() => parseProfilesViewState(searchParams), [searchParams]);
    const update = useCallback((patch: Partial<ProfilesViewState>) => {
        setSearchParams(toProfilesSearchParams(updateProfilesViewState(state, patch)), { replace: true });
    }, [state, setSearchParams]);

    const [loading, setLoading] = useState(true);
    const [hostItems, setHostItems] = useState<API.Profile[]>([]);
    const [vulnItems, setVulnItems] = useState<API.ProfileVulnGroup[]>([]);
    const [fingerprintItems, setFingerprintItems] = useState<API.ProfileFingerprintGroup[]>([]);
    const [webItems, setWebItems] = useState<API.ProfileWebGroup[]>([]);
    const [portItems, setPortItems] = useState<API.ProfilePortGroup[]>([]);
    const [total, setTotal] = useState(0);
    const [searchInput, setSearchInput] = useState(state.search || '');

    useEffect(() => {
        setSearchInput(state.search || '');
    }, [state.search]);

    useEffect(() => {
        const timer = setTimeout(() => {
            const next = searchInput.trim() || undefined;
            if (next !== state.search) update({ search: next });
        }, 300);
        return () => clearTimeout(timer);
    }, [searchInput, state.search, update]);

    const fetchData = useCallback(async () => {
        setLoading(true);
        try {
            const projectId = getOptionalActiveProjectId();
            const result = await getProfiles<unknown>({
                page: state.page,
                pageSize: state.pageSize,
                search: state.search,
                projectId,
                groupBy: state.groupBy,
            });
            const rows = (result.data || []) as unknown[];
            setTotal(result.total || 0);
            setHostItems(state.groupBy === 'host' ? rows as API.Profile[] : []);
            setVulnItems(state.groupBy === 'vuln' ? rows as API.ProfileVulnGroup[] : []);
            setFingerprintItems(state.groupBy === 'fingerprint' ? rows as API.ProfileFingerprintGroup[] : []);
            setWebItems(state.groupBy === 'web' ? rows as API.ProfileWebGroup[] : []);
            setPortItems(state.groupBy === 'port' ? rows as API.ProfilePortGroup[] : []);
        } catch (error) {
            console.error('Failed to fetch profiles:', error);
            setTotal(0);
            setHostItems([]);
            setVulnItems([]);
            setFingerprintItems([]);
            setWebItems([]);
            setPortItems([]);
        } finally {
            setLoading(false);
        }
    }, [state.page, state.pageSize, state.search, state.groupBy]);

    useEffect(() => {
        fetchData();
    }, [fetchData]);

    const hasItems = (
        state.groupBy === 'host' ? hostItems.length > 0
            : state.groupBy === 'vuln' ? vulnItems.length > 0
                : state.groupBy === 'fingerprint' ? fingerprintItems.length > 0
                    : state.groupBy === 'web' ? webItems.length > 0
                        : portItems.length > 0
    );

    return (
        <div style={{ position: 'relative', overflow: 'hidden' }}>
            <NetworkCanvas color="#8b5cf6" count={30} speed={0.15} linkDist={100} />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 16, position: 'relative', zIndex: 1, gap: 16, flexWrap: 'wrap' }}>
                <div>
                    <Title level={4} style={{ margin: 0, color: '#1e293b', fontWeight: 600 }}>
                        <ProfileOutlined style={{ marginRight: 8, color: '#8b5cf6' }} />
                        融合画像
                    </Title>
                    <Text style={{ fontSize: 12, color: '#94a3b8', marginTop: 2, display: 'block' }}>
                        按漏洞、指纹、Web、端口或主机汇聚已入库资产，可搜索端口、标题、目标和服务
                    </Text>
                </div>
                <Space size={12} wrap>
                    <Input
                        placeholder="搜索端口、标题、目标、服务..."
                        prefix={<SearchOutlined style={{ color: '#94a3b8' }} />}
                        value={searchInput}
                        onChange={(e) => setSearchInput(e.target.value)}
                        style={{ width: 280, borderRadius: 8 }}
                        allowClear
                    />
                    <Tag style={{ margin: 0, background: '#f5f3ff', border: '1px solid #ddd6fe', color: '#6d28d9', borderRadius: 6 }}>
                        共 {total} {profileGroupUnit(state.groupBy)}
                    </Tag>
                </Space>
            </div>

            <div style={{ marginBottom: 16, position: 'relative', zIndex: 1 }}>
                <Segmented
                    value={state.groupBy}
                    options={PROFILE_GROUP_OPTIONS.map((item) => ({ value: item.value, label: item.label }))}
                    onChange={(value) => update({ groupBy: value as ProfileGroupBy })}
                />
            </div>

            {loading ? (
                <div style={{ display: 'flex', justifyContent: 'center', padding: '80px 0' }}>
                    <Spin size="large" />
                </div>
            ) : !hasItems ? (
                <ProCard className="glass-card" style={{ background: 'transparent', border: 'none' }}>
                    <Empty description={state.search ? '没有匹配的已入库资产' : '暂无已入库的汇聚数据'} style={{ padding: '80px 0' }} />
                </ProCard>
            ) : (
                <>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, position: 'relative', zIndex: 1 }}>
                        {state.groupBy === 'host' && hostItems.map((item) => (
                            <div key={item.host}>
                                <HostCard profile={item} />
                            </div>
                        ))}
                        {state.groupBy === 'vuln' && vulnItems.map((item) => (
                            <GroupCard
                                key={item.key || item.plugin}
                                groupBy="vuln"
                                groupKey={item.key || item.plugin}
                                search={state.search}
                                accent={getSeverityColor(normSeverity(item.severity)) || '#ef4444'}
                                title={
                                    <Space size={8} wrap>
                                        <BugOutlined style={{ color: '#ef4444' }} />
                                        <Text strong style={{ fontSize: 14 }}>{item.plugin || '(未命名漏洞)'}</Text>
                                        <Tag color={SEVERITY_TAG_COLOR[normSeverity(item.severity)] || 'default'} style={{ margin: 0 }}>
                                            {normSeverity(item.severity)}
                                        </Tag>
                                    </Space>
                                }
                                extra={
                                    <Space size={4}>
                                        <Tag style={{ margin: 0 }}>{item.vuln_count} 条漏洞</Tag>
                                        <Tag style={{ margin: 0 }}>{item.host_count} 个主机</Tag>
                                    </Space>
                                }
                            />
                        ))}
                        {state.groupBy === 'fingerprint' && fingerprintItems.map((item) => (
                            <GroupCard
                                key={item.key || item.product_name}
                                groupBy="fingerprint"
                                groupKey={item.key || item.product_name}
                                search={state.search}
                                accent="#d97706"
                                title={
                                    <Space size={8} wrap>
                                        <ScanOutlined style={{ color: '#d97706' }} />
                                        <Text strong style={{ fontSize: 14 }}>{item.product_name || '(未命名指纹)'}</Text>
                                    </Space>
                                }
                                extra={
                                    <Space size={4}>
                                        <Tag style={{ margin: 0 }}>{item.hit_count} 条命中</Tag>
                                        <Tag style={{ margin: 0 }}>{item.host_count} 个主机</Tag>
                                    </Space>
                                }
                            />
                        ))}
                        {state.groupBy === 'web' && webItems.map((item) => (
                            <GroupCard
                                key={item.key}
                                groupBy="web"
                                groupKey={item.key}
                                search={state.search}
                                accent="#0284c7"
                                title={
                                    <Space size={8} wrap>
                                        <GlobalOutlined style={{ color: '#0284c7' }} />
                                        <Text strong style={{ fontSize: 14 }}>{item.title || item.host || item.url || '(未命名站点)'}</Text>
                                        <Text type="secondary" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                                            {item.host}{item.port ? `:${item.port}` : ''}
                                        </Text>
                                        {item.transport && <Tag style={{ margin: 0 }}>{item.transport}</Tag>}
                                        {item.status_code > 0 && <Tag style={{ margin: 0 }} color={statusColor(item.status_code) === '#22c55e' ? 'success' : 'default'}>{item.status_code}</Tag>}
                                    </Space>
                                }
                                extra={
                                    <Space size={4}>
                                        <Tag style={{ margin: 0 }}>{item.asset_count} 条资产</Tag>
                                        {item.fingerprint_count > 0 && <Tag style={{ margin: 0 }}>{item.fingerprint_count} 指纹</Tag>}
                                        {item.vuln_count > 0 && <Tag style={{ margin: 0 }} color="red">{item.vuln_count} 漏洞</Tag>}
                                    </Space>
                                }
                            />
                        ))}
                        {state.groupBy === 'port' && portItems.map((item) => (
                            <GroupCard
                                key={item.key || String(item.port)}
                                groupBy="port"
                                groupKey={item.key || String(item.port)}
                                search={state.search}
                                accent="#0f766e"
                                title={
                                    <Space size={8} wrap>
                                        <ApiOutlined style={{ color: '#0f766e' }} />
                                        <Text strong style={{ fontSize: 14 }}>端口 {item.port}</Text>
                                    </Space>
                                }
                                extra={
                                    <Space size={4}>
                                        <Tag style={{ margin: 0 }}>{item.asset_count} 条资产</Tag>
                                        <Tag style={{ margin: 0 }}>{item.host_count} 个主机</Tag>
                                    </Space>
                                }
                            />
                        ))}
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 20, position: 'relative', zIndex: 1 }}>
                        <Pagination
                            current={state.page}
                            pageSize={state.pageSize}
                            total={total}
                            showTotal={(t) => `共 ${t} ${profileGroupUnit(state.groupBy)}`}
                            showSizeChanger
                            pageSizeOptions={['10', '20', '50']}
                            onChange={(page, pageSize) => update({ page, pageSize })}
                        />
                    </div>
                </>
            )}
        </div>
    );
};

export default ProfilesView;
