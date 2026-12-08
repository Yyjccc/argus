import React from 'react';
import { Alert, Button, Empty, Input, Select, Space, Spin, Tabs, Tag, Typography } from 'antd';
import { ProCard } from '@ant-design/pro-components';
import {
    ArrowLeftOutlined,
    BugOutlined,
    InfoCircleOutlined,
    DownloadOutlined,
    FileTextOutlined,
    GlobalOutlined,
    ReloadOutlined,
    ScanOutlined,
} from '@ant-design/icons';
import { useNavigate, useParams } from 'react-router-dom';
import { useAutoContext } from '../contexts/GlobalAIContext';
import ContentFindingsPanel from '../components/tasks/ContentFindingsPanel';
import ResultTable from '../components/tasks/ResultTable';
import { getSeverityColor, getSeverityTitle } from '../constants/severity';
import {
    ASSET_KIND_LABELS,
    DEFAULT_RESULT_PAGE_SIZE,
    FINGERPRINT_SOURCE_FILTERS,
    assetKindCount,
    fingerprintGroupSources,
    visibleAssetKinds,
    type AssetKind,
    type FingerprintSource,
    type ResultTabKey,
} from '../utils/taskResultTabs';
import { AssetLineageDrawer, VulnDetailDrawer } from './taskResults/TaskResultsDrawers';
import { buildAssetColumnsForKind, buildFingerprintColumns, buildVulnColumns } from './taskResults/taskResultsColumns';
import { VULN_SORT_FIELD_MAP, type VulnFilterField } from './taskResults/taskResultsHelpers';
import { FingerprintTargetList } from './taskResults/FingerprintTargetList';
import { useTaskResultsController } from './taskResults/useTaskResultsController';

const { Title, Text } = Typography;

const TaskResults: React.FC = () => {
    const { taskId } = useParams<{ taskId: string }>();
    const navigate = useNavigate();
    const {
        loading,
        tabLoading,
        vulns,
        assets,
        fingerprints,
        vulnSort,
        vulnPagination,
        infoPagination,
        assetPagination,
        fingerprintPagination,
        contentFindingsTotal,
        fingerprintSearch,
        fingerprintSource,
        fingerprintStats,
        assetKind,
        assetKindCounts,
        assetTotal,
        activeTab,
        selectedVuln,
        drawerOpen,
        lineageDrawerOpen,
        lineageNodes,
        lineageComplete,
        lineageMessage,
        lineageLoading,
        lineageTitle,
        isAdmin,
        vulnSearch,
        assetSearch,
        vulnFilterField,
        vulnPluginFilter,
        vulnSeverityFilter,
        vulnStatusFilter,
        vulnAIStatusFilter,
        vulnHostFilter,
        vulnPortFilter,
        vulnFacets,
        assetServiceFilter,
        assetFingerprintFilter,
        assetTitleFilter,
        assetFacets,
        ipToDomains,
        domainToIPs,
        setSelectedVuln,
        setDrawerOpen,
        setLineageDrawerOpen,
        setVulnSearch,
        setAssetSearch,
        setFingerprintSearch,
        setFingerprintSource,
        setAssetKind,
        fetchVulnsPage,
        fetchAssetsPage,
        fetchAssetFacets,
        fetchFingerprintsPage,
        fetchCurrentPages,
        revealCredential,
        handleExport,
        handleExportWorkbook,
        changeResultTab,
        fingerprintDetails,
        handleViewAssets,
        handleViewVulns,
        submitAssetSearch,
        clearAssetFilter,
        submitVulnSearch,
        clearVulnFilter,
        handleVulnFieldChange,
        handleVulnValuesSelect,
        resetAllVulnFilters,
        excludeVulnPlugin,
        handleVulnSortAndPageChange,
        handleAssetFilterChange,
        addAssetExclude,
        removeAssetFilterValue,
        openAssetLineage,
    } = useTaskResultsController(taskId);

    useAutoContext({
        task_id: taskId,
        active_tab: activeTab,
        stats: {
            vulns: vulnPagination.total,
            assets: assetTotal,
            fingerprints: fingerprintPagination.total,
            asset_kind: assetKind,
            asset_kinds: assetKindCounts,
        },
        vulns_summary: vulns.slice(0, 10).map((v) => ({
            id: v.ID,
            target: v.Target,
            severity: v.Severity,
            plugin: v.Plugin,
        })),
        assets_summary: assets.slice(0, 10).map((a) => ({
            id: a.ID,
            target: a.Target,
            protocol: a.Protocol,
            port: a.Port,
            title: a.Title,
            service: a.Service,
            fingerprints: (a.Fingerprints || []).map((match) => match.ProductName),
        })),
        fingerprints_summary: fingerprints.slice(0, 10).map((f) => ({
            product_name: f.ProductName,
            target_count: f.TargetCount,
            sources: fingerprintGroupSources(f),
            targets: f.Targets?.slice(0, 5).map((target) => target.MatchedURL || target.Target) || [],
        })),
        viewing_vuln: drawerOpen ? selectedVuln : null,
    });

    const vulnValueByField: Record<VulnFilterField, string[]> = {
        plugin: vulnPluginFilter,
        severity: vulnSeverityFilter,
        status: vulnStatusFilter,
        aiStatus: vulnAIStatusFilter,
        host: vulnHostFilter,
        port: vulnPortFilter,
        search: [],
    };
    const vulnFacetByField: Record<VulnFilterField, Array<{ value: string; count: number }>> = {
        plugin: vulnFacets.plugins,
        severity: ['critical', 'high', 'medium', 'low', 'info'].map((value) => ({ value, count: 0 })),
        status: vulnFacets.statuses,
        aiStatus: vulnFacets.ai_statuses,
        host: vulnFacets.hosts,
        port: vulnFacets.ports.map((value) => ({ value: String(value), count: 0 })),
        search: [],
    };

    const vulnColumns = buildVulnColumns({
        isAdmin,
        vulnSort,
        onExcludePlugin: excludeVulnPlugin,
        onRevealCredential: (findingId) => void revealCredential(findingId),
    });

    const fpColumns = buildFingerprintColumns(fingerprintDetails.expandedFingerprintProducts, fingerprintDetails.toggleFingerprintGroup);

    const hasAssetFilters =
        Boolean(assetSearch)
        || assetServiceFilter.length > 0
        || assetFingerprintFilter.length > 0
        || assetTitleFilter.length > 0;

    const renderAssetFilterChips = () => {
        const chips: React.ReactNode[] = [];
        if (assetSearch) {
            chips.push(<Tag key="search" closable color="purple" onClose={() => submitAssetSearch('')}>搜索: {assetSearch}</Tag>);
        }
        assetServiceFilter.forEach((value) =>
            chips.push(
                <Tag key={`svc-${value}`} closable color="blue" onClose={() => removeAssetFilterValue('service', value)}>
                    服务: {value}
                </Tag>,
            ),
        );
        assetFingerprintFilter.forEach((value) => {
            const excluded = value.startsWith('!');
            chips.push(
                <Tag key={`fp-${value}`} closable color={excluded ? 'orange' : 'blue'} onClose={() => removeAssetFilterValue('fingerprint', value)}>
                    {excluded ? `排除指纹: ${value.slice(1)}` : `指纹: ${value}`}
                </Tag>,
            );
        });
        assetTitleFilter.forEach((value) => {
            const excluded = value.startsWith('!');
            chips.push(
                <Tag key={`ttl-${value}`} closable color={excluded ? 'orange' : 'blue'} onClose={() => removeAssetFilterValue('title', value)}>
                    {excluded ? `排除标题: ${value.slice(1)}` : `标题: ${value}`}
                </Tag>,
            );
        });
        return chips;
    };

    const severityStats = vulns.reduce((acc, v) => {
        const severity = getSeverityTitle(v.Severity);
        acc[severity] = (acc[severity] || 0) + 1;
        return acc;
    }, {} as Record<string, number>);

    const currentVulnPage = activeTab === 'info' ? infoPagination : vulnPagination;
    const vulnPanel = (
        <>
            {vulnSearch && (
                <Alert
                    type="info"
                    showIcon
                    style={{ marginBottom: 12 }}
                    message={(
                        <Space size={8}>
                            <span>已按关键词 <Text code>{vulnSearch}</Text> 过滤</span>
                            <Button type="link" size="small" style={{ padding: 0 }} onClick={clearVulnFilter}>清除过滤</Button>
                        </Space>
                    )}
                />
            )}
            <div className="result-filter-bar">
                <Select
                    aria-label="漏洞筛选字段"
                    value={vulnFilterField}
                    style={{ width: 145, flexShrink: 0 }}
                    onChange={handleVulnFieldChange}
                    options={[
                        { label: '漏洞名称', value: 'plugin' },
                        { label: '危害等级', value: 'severity' },
                        { label: '处理状态', value: 'status' },
                        { label: 'AI 研判', value: 'aiStatus' },
                        { label: '主机', value: 'host' },
                        { label: '端口', value: 'port' },
                        { label: '关键词', value: 'search' },
                    ]}
                />
                {vulnFilterField === 'search' ? (
                    <Input.Search
                        allowClear
                        placeholder="输入目标 / CVE / 描述，回车过滤"
                        value={vulnSearch}
                        onChange={(event) => setVulnSearch(event.target.value)}
                        onSearch={submitVulnSearch}
                        style={{ flex: 1, minWidth: 240 }}
                    />
                ) : (
                    <Select
                        mode="tags"
                        allowClear
                        showSearch
                        placeholder="选择或输入筛选值，可用 !值 排除"
                        aria-label="漏洞筛选值"
                        style={{ flex: 1, minWidth: 240 }}
                        maxTagCount="responsive"
                        value={vulnValueByField[vulnFilterField]}
                        onChange={handleVulnValuesSelect}
                        options={vulnFacetByField[vulnFilterField].map(({ value, count }) => ({
                            label: `${value}${count ? ` (${count})` : ''}`,
                            value,
                        }))}
                    />
                )}
                {(vulnValueByField[vulnFilterField].some((value) => value.length > 0) || (vulnFilterField === 'search' && vulnSearch.length > 0)) && (
                    <Button type="link" onClick={resetAllVulnFilters}>清除条件</Button>
                )}
            </div>
            <ResultTable
                bordered
                columns={vulnColumns}
                dataSource={vulns}
                rowKey="ID"
                loading={activeTab === 'info' ? tabLoading.info : tabLoading.vulns}
                pagination={{
                    current: currentVulnPage.current,
                    pageSize: currentVulnPage.pageSize,
                    total: currentVulnPage.total,
                    showSizeChanger: true,
                    pageSizeOptions: ['10', '20', '50', '100', '200'],
                    showTotal: (t) => `共 ${t} 条`,
                }}
                onChange={(pagination, _filters, sorter) => {
                    const sort = Array.isArray(sorter) ? sorter[0] : sorter;
                    const sortField = sort?.field ? VULN_SORT_FIELD_MAP[String(sort.field)] : undefined;
                    const sortOrder: 'asc' | 'desc' | undefined =
                        sort?.order === 'ascend' ? 'asc' : sort?.order === 'descend' ? 'desc' : undefined;
                    handleVulnSortAndPageChange(
                        pagination.current || 1,
                        pagination.pageSize || DEFAULT_RESULT_PAGE_SIZE,
                        sortField,
                        sortOrder,
                    );
                }}
                size="middle"
                onRow={(record) => ({
                    onClick: () => {
                        setSelectedVuln(record);
                        setDrawerOpen(true);
                    },
                    style: { cursor: 'pointer' },
                })}
                rowClassName={(_, index) => (index % 2 === 1 ? 'table-row-light' : 'table-row-dark')}
            />
        </>
    );

    return (
        <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
                <Space>
                    <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/tasks')}>返回</Button>
                    <Title level={4} style={{ margin: 0, color: '#1e293b', fontWeight: 600 }}>
                        扫描结果
                    </Title>
                    {taskId && (
                        <Tag color="blue" style={{ fontFamily: 'monospace', fontSize: 11 }}>
                            {taskId}
                        </Tag>
                    )}
                </Space>
                <Space>
                    {Object.entries(severityStats).map(([severity, count]) => (
                        <Tag key={severity} color={getSeverityColor(severity)}>
                            当前页 {severity}: {count}
                        </Tag>
                    ))}
                    <Tag color="blue"><GlobalOutlined /> 资产 {assetTotal}</Tag>
                    <Tag color="cyan"><ScanOutlined /> 指纹 {fingerprintPagination.total}</Tag>
                    <Button icon={<ReloadOutlined />} onClick={() => void fetchCurrentPages()} loading={loading}>刷新</Button>
                    <Button icon={<DownloadOutlined />} onClick={() => void handleExport()}>导出 CSV</Button>
                    <Button icon={<DownloadOutlined />} onClick={() => void handleExportWorkbook()}>导出 Excel</Button>
                </Space>
            </div>

            <ProCard className="glass-card" style={{ background: 'transparent', border: 'none' }}>
                {loading ? (
                    <div style={{ display: 'flex', justifyContent: 'center', padding: '60px 0' }}>
                        <Spin size="large" />
                    </div>
                ) : vulnPagination.total === 0 && infoPagination.total === 0 && assetTotal === 0 && fingerprintPagination.total === 0 && contentFindingsTotal === 0 ? (
                    <Empty description="暂无扫描结果" style={{ padding: '60px 0' }} />
                ) : (
                    <Tabs
                        activeKey={activeTab}
                        onChange={(key) => changeResultTab(key as ResultTabKey)}
                        items={[
                            {
                                key: 'vulns',
                                label: <span><BugOutlined /> 漏洞 ({vulnPagination.total})</span>,
                                children: activeTab === 'vulns' ? vulnPanel : null,
                            },
                            {
                                key: 'info',
                                label: <span><InfoCircleOutlined /> 信息 ({infoPagination.total})</span>,
                                children: activeTab === 'info' ? vulnPanel : null,
                            },
                            {
                                key: 'assets',
                                label: <span><GlobalOutlined /> 资产 ({assetTotal})</span>,
                                children: (
                                    <>
                                        <Space wrap style={{ marginBottom: 12 }}>
                                            <Input.Search
                                                allowClear
                                                placeholder="搜索目标/URL/标题/服务"
                                                value={assetSearch}
                                                onChange={(event) => setAssetSearch(event.target.value)}
                                                onSearch={submitAssetSearch}
                                                style={{ width: 240 }}
                                            />
                                            <Select
                                                mode="multiple"
                                                allowClear
                                                placeholder="按服务过滤"
                                                style={{ minWidth: 200 }}
                                                maxTagCount={2}
                                                value={assetServiceFilter}
                                                onChange={(values) => handleAssetFilterChange('service', values)}
                                                options={assetFacets.services.map((s) => ({ label: `${s.value} (${s.count})`, value: s.value }))}
                                            />
                                            <Select
                                                mode="multiple"
                                                allowClear
                                                placeholder="按指纹过滤"
                                                style={{ minWidth: 200 }}
                                                maxTagCount={2}
                                                value={assetFingerprintFilter.filter((v) => !v.startsWith('!'))}
                                                onChange={(values) => handleAssetFilterChange('fingerprint', values)}
                                                options={assetFacets.fingerprints.map((f) => ({ label: `${f.value} (${f.count})`, value: f.value }))}
                                            />
                                        </Space>
                                        {hasAssetFilters && (
                                            <Alert
                                                type="info"
                                                showIcon
                                                style={{ marginBottom: 12 }}
                                                message={(
                                                    <Space size={8} wrap>
                                                        {renderAssetFilterChips()}
                                                        <Button type="link" size="small" style={{ padding: 0 }} onClick={clearAssetFilter}>清除全部过滤</Button>
                                                    </Space>
                                                )}
                                            />
                                        )}
                                        <Tabs
                                            size="small"
                                            activeKey={assetKind}
                                            onChange={(key) => {
                                                const nextKind = key as AssetKind;
                                                setAssetKind(nextKind);
                                                void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, nextKind);
                                                void fetchAssetFacets(nextKind);
                                            }}
                                            items={visibleAssetKinds(assetKindCounts).map((kind) => ({
                                                key: kind,
                                                label: `${ASSET_KIND_LABELS[kind]} (${assetKindCount(assetKindCounts, kind)})`,
                                                children: (
                                                    <ResultTable
                                                        bordered
                                                        columns={buildAssetColumnsForKind({
                                                            kind,
                                                            ipToDomains,
                                                            domainToIPs,
                                                            onExcludeAsset: addAssetExclude,
                                                            onOpenAssetLineage: (asset) => void openAssetLineage(asset),
                                                        })}
                                                        dataSource={kind === assetKind ? assets : []}
                                                        rowKey="ID"
                                                        loading={tabLoading.assets}
                                                        pagination={{
                                                            current: assetPagination.current,
                                                            pageSize: assetPagination.pageSize,
                                                            total: assetPagination.total,
                                                            showSizeChanger: true,
                                                            pageSizeOptions: ['10', '20', '50', '100', '200'],
                                                            showTotal: (t) => `共 ${t} 条`,
                                                            onChange: (page, pageSize) => void fetchAssetsPage(page, pageSize, kind),
                                                        }}
                                                        size="middle"
                                                        rowClassName={(_, index) => (index % 2 === 1 ? 'table-row-light' : 'table-row-dark')}
                                                    />
                                                ),
                                            }))}
                                        />
                                    </>
                                ),
                            },
                            {
                                key: 'fingerprints',
                                label: <span><ScanOutlined /> 指纹 ({fingerprintPagination.total})</span>,
                                children: (
                                    <Space direction="vertical" size={12} style={{ width: '100%' }}>
                                        <Space wrap>
                                            <Input.Search
                                                allowClear
                                                placeholder="搜索产品名称或 URL"
                                                value={fingerprintSearch}
                                                onChange={(event) => setFingerprintSearch(event.target.value)}
                                                onSearch={(value) => {
                                                    const nextSearch = value.trim();
                                                    setFingerprintSearch(nextSearch);
                                                    void fetchFingerprintsPage(1, fingerprintPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, nextSearch, fingerprintSource);
                                                }}
                                                style={{ width: 280 }}
                                            />
                                            <Select
                                                value={fingerprintSource}
                                                options={FINGERPRINT_SOURCE_FILTERS}
                                                style={{ width: 220 }}
                                                onChange={(value) => {
                                                    const nextSource = value as '' | FingerprintSource;
                                                    setFingerprintSource(nextSource);
                                                    void fetchFingerprintsPage(1, fingerprintPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, fingerprintSearch, nextSource);
                                                }}
                                            />
                                            <Space size={8} wrap>
                                                <Tag>产品种类 {fingerprintPagination.total}</Tag>
                                                <Tag color="blue">命中总数 {fingerprintStats ? fingerprintStats.total_hits : '-'}</Tag>
                                                <Tag color="cyan">涉及目标 {fingerprintStats ? fingerprintStats.distinct_targets : '-'}</Tag>
                                                <Tag color="geekblue">当前页命中 {fingerprints.reduce((sum, f) => sum + (f.TargetCount || 0), 0)}</Tag>
                                            </Space>
                                        </Space>
                                        <ResultTable
                                            bordered
                                            columns={fpColumns}
                                            dataSource={fingerprints}
                                            rowKey="ProductName"
                                            expandable={{
                                                expandedRowKeys: fingerprintDetails.expandedFingerprintProducts,
                                                onExpand: (expanded, group) => fingerprintDetails.toggleFingerprintGroup(group.ProductName, expanded),
                                                expandedRowRender: (group) => (
                                                    <FingerprintTargetList productName={group.ProductName} details={fingerprintDetails} handleViewAssets={handleViewAssets} handleViewVulns={handleViewVulns} />
                                                ),
                                            }}
                                            loading={tabLoading.fingerprints}
                                            pagination={{
                                                current: fingerprintPagination.current,
                                                pageSize: fingerprintPagination.pageSize,
                                                total: fingerprintPagination.total,
                                                showSizeChanger: true,
                                                pageSizeOptions: ['10', '20', '50', '100', '200'],
                                                showTotal: (t) => `共 ${t} 条`,
                                                onChange: (page, pageSize) => void fetchFingerprintsPage(page, pageSize, fingerprintSearch, fingerprintSource),
                                            }}
                                            size="middle"
                                            rowClassName={(_, index) => (index % 2 === 1 ? 'table-row-light' : 'table-row-dark')}
                                        />
                                    </Space>
                                ),
                            },
                            {
                                key: 'content',
                                label: <span><FileTextOutlined /> 内容分析 ({contentFindingsTotal})</span>,
                                children: <ContentFindingsPanel taskId={taskId} active={activeTab === 'content'} />,
                            },
                        ]}
                    />
                )}
            </ProCard>

            <VulnDetailDrawer
                open={drawerOpen}
                vuln={selectedVuln}
                onClose={() => setDrawerOpen(false)}
                onTriageChanged={() => void fetchVulnsPage(currentVulnPage.current, currentVulnPage.pageSize)}
            />

            <AssetLineageDrawer
                open={lineageDrawerOpen}
                loading={lineageLoading}
                title={lineageTitle}
                nodes={lineageNodes}
                complete={lineageComplete}
                message={lineageMessage}
                onClose={() => setLineageDrawerOpen(false)}
            />
        </div>
    );
};

export default TaskResults;
