import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { App } from 'antd';
import {
    getAssetFacets,
    getAssets,
    getFingerprintGroups,
    getVulnFacets,
    getVulns,
} from '../../services/api';
import { getOptionalActiveProjectId } from '../../utils/session';
import {
    DEFAULT_RESULT_PAGE_SIZE,
    assetMatchesKind,
    emptyAssetKindCounts,
    firstNonEmptyAssetKind,
    firstNonEmptyResultTab,
    initialResultPageState,
    type AssetKind,
    type FingerprintSource,
    type ResultPageState,
    type ResultTabKey,
} from '../../utils/taskResultTabs';
import { useFingerprintDetails } from './useFingerprintDetails';
import { useTaskResultDrawers } from './useTaskResultDrawers';
import {
    buildHostResolutionMaps,
    downloadTaskResultsCSV,
    downloadScanWorkbook,
    joinFilterValues,
    getContentFindingsTotal,
    getInfoFindingTotal,
    extractHostFromTarget,
    type VulnFilterField,
} from './taskResultsHelpers';

export function useTaskResultsController(taskId?: string) {
    const { message } = App.useApp();
    const [loading, setLoading] = useState(true);
    const [tabLoading, setTabLoading] = useState<Record<ResultTabKey, boolean>>({
        vulns: false,
        info: false,
        assets: false,
        fingerprints: false,
        content: false,
    });
    const [vulns, setVulns] = useState<API.Vulnerability[]>([]);
    const [assets, setAssets] = useState<API.Asset[]>([]);
    const [fingerprints, setFingerprints] = useState<API.FingerprintGroup[]>([]);
    const [vulnSort, setVulnSort] = useState<{ field?: string; order?: 'asc' | 'desc' }>({});
    const [vulnPagination, setVulnPagination] = useState<ResultPageState>(initialResultPageState);
    const [infoPagination, setInfoPagination] = useState<ResultPageState>(initialResultPageState);
    const [assetPagination, setAssetPagination] = useState<ResultPageState>(initialResultPageState);
    const [fingerprintPagination, setFingerprintPagination] = useState<ResultPageState>(initialResultPageState);
    const [contentFindingsTotal, setContentFindingsTotal] = useState(0);
    const [fingerprintSearch, setFingerprintSearch] = useState('');
    const [fingerprintSource, setFingerprintSource] = useState<'' | FingerprintSource>('');
    const fingerprintDetails = useFingerprintDetails(taskId, fingerprintSearch, fingerprintSource);
    const { resetFingerprintDetails } = fingerprintDetails;
    const [assetKind, setAssetKind] = useState<AssetKind>('web');
    const [assetKindCounts, setAssetKindCounts] = useState<Record<AssetKind, number>>(emptyAssetKindCounts);
    const [assetTotal, setAssetTotal] = useState(0);
    const [assetResolutions, setAssetResolutions] = useState<API.AssetResolution[]>([]);
    const [activeTab, setActiveTab] = useState<ResultTabKey>('vulns');
    const drawers = useTaskResultDrawers();
    const { setDrawerOpen } = drawers;

    const [vulnSearch, setVulnSearch] = useState('');
    const [assetSearch, setAssetSearch] = useState('');
    const vulnSearchRef = useRef('');
    const assetSearchRef = useRef('');
    const vulnSortRef = useRef<{ field?: string; order?: 'asc' | 'desc' }>({});
    const vulnSeverityFilterRef = useRef<string[]>([]);
    const [vulnSeverityFilter, setVulnSeverityFilter] = useState<string[]>([]);
    const vulnSeverityViewRef = useRef<'vulns' | 'info'>('vulns');
    const [vulnPluginFilter, setVulnPluginFilter] = useState<string[]>([]);
    const [vulnStatusFilter, setVulnStatusFilter] = useState<string[]>([]);
    const [vulnAIStatusFilter, setVulnAIStatusFilter] = useState<string[]>([]);
    const vulnPluginFilterRef = useRef<string[]>([]);
    const vulnStatusFilterRef = useRef<string[]>([]);
    const vulnAIStatusFilterRef = useRef<string[]>([]);
    const [vulnHostFilter, setVulnHostFilter] = useState<string[]>([]);
    const [vulnPortFilter, setVulnPortFilter] = useState<string[]>([]);
    const [vulnFilterField, setVulnFilterField] = useState<VulnFilterField>('plugin');
    const vulnHostFilterRef = useRef<string[]>([]);
    const vulnPortFilterRef = useRef<string[]>([]);
    const [vulnFacets, setVulnFacets] = useState<API.VulnFacets>({ plugins: [], statuses: [], ai_statuses: [], hosts: [], ports: [] });
    const [fingerprintStats, setFingerprintStats] = useState<API.FingerprintGroupStats | null>(null);
    const [assetServiceFilter, setAssetServiceFilter] = useState<string[]>([]);
    const [assetFingerprintFilter, setAssetFingerprintFilter] = useState<string[]>([]);
    const [assetTitleFilter, setAssetTitleFilter] = useState<string[]>([]);
    const assetServiceFilterRef = useRef<string[]>([]);
    const assetFingerprintFilterRef = useRef<string[]>([]);
    const assetTitleFilterRef = useRef<string[]>([]);
    const [assetFacets, setAssetFacets] = useState<API.AssetFacets>({ services: [], fingerprints: [] });

    const setTabBusy = useCallback((key: ResultTabKey, value: boolean) => {
        setTabLoading((cur) => ({ ...cur, [key]: value }));
    }, []);

    const fetchVulnsPage = useCallback(
        async (page: number, pageSize: number, sortField?: string, sortOrder?: 'asc' | 'desc') => {
            const viewKey = vulnSeverityViewRef.current;
            setTabBusy(viewKey, true);
            try {
                const projectId = getOptionalActiveProjectId();
                const sort = sortField ?? vulnSortRef.current.field;
                const order = sortOrder ?? vulnSortRef.current.order;
                const severity = vulnSeverityFilterRef.current.length > 0
                    ? vulnSeverityFilterRef.current.join(',')
                    : (vulnSeverityViewRef.current === 'info' ? 'info' : '!info');
                const res = await getVulns({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    sort,
                    order,
                    search: vulnSearchRef.current || undefined,
                    severity,
                    plugin: vulnPluginFilterRef.current.join(',') || undefined,
                    status: vulnStatusFilterRef.current.join(',') || undefined,
                    aiStatus: vulnAIStatusFilterRef.current.join(',') || undefined,
                    host: vulnHostFilterRef.current.join(',') || undefined,
                    port: vulnPortFilterRef.current.join(',') || undefined,
                });
                setVulns(res.items || []);
                const setPage = viewKey === 'info' ? setInfoPagination : setVulnPagination;
                setPage({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.total || 0,
                });
                return res.total || 0;
            } catch (error) {
                console.error('Failed to fetch vulnerabilities:', error);
                setVulns([]);
                return 0;
            } finally {
                setTabBusy(viewKey, false);
            }
        },
        [setTabBusy, taskId],
    );

    const fetchInfoTotal = useCallback(async () => {
        const total = await getInfoFindingTotal(taskId);
        setInfoPagination((prev) => ({ ...prev, total }));
        return total;
    }, [taskId]);

    const fetchVulnFacets = useCallback(async () => {
        if (!taskId) return;
        try {
            const projectId = getOptionalActiveProjectId();
            const severity = vulnSeverityViewRef.current === 'info' ? 'info' : '!info';
            const facets = await getVulnFacets(taskId, {
                projectId,
                severity,
                search: vulnSearchRef.current || undefined,
                host: vulnHostFilterRef.current.join(',') || undefined,
                port: vulnPortFilterRef.current.join(',') || undefined,
            });
            setVulnFacets(facets);
        } catch (error) {
            console.error('Failed to fetch vuln facets:', error);
        }
    }, [taskId]);

    const fetchAssetFacets = useCallback(
        async (kind: AssetKind) => {
            if (!taskId) return;
            try {
                const projectId = getOptionalActiveProjectId();
                const facets = await getAssetFacets(taskId, {
                    projectId,
                    kind,
                    search: assetSearchRef.current || undefined,
                });
                setAssetFacets(facets);
            } catch (error) {
                console.error('Failed to fetch asset facets:', error);
            }
        },
        [taskId],
    );

    const applyAssetStats = useCallback(
        (stats: API.AssetKindStats | undefined, fallbackTotal: number, kind: AssetKind) => {
            const counts = emptyAssetKindCounts();
            if (stats) {
                counts.web = stats.web || 0;
                counts.host_port = stats.host_port || 0;
                counts.domain = stats.domain || 0;
                counts.resolution = stats.resolution || 0;
                counts.other = stats.other || 0;
                setAssetTotal(stats.total || fallbackTotal);
                setAssetResolutions(stats.resolutions || []);
            } else {
                counts[kind] = fallbackTotal;
                setAssetTotal(fallbackTotal);
                setAssetResolutions([]);
            }
            setAssetKindCounts(counts);
            return counts;
        },
        [],
    );

    const fetchAssetsPage = useCallback(
        async (page: number, pageSize: number, kind: AssetKind) => {
            setTabBusy('assets', true);
            try {
                const projectId = getOptionalActiveProjectId();
                const res = await getAssets({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    kind,
                    search: assetSearchRef.current || undefined,
                    service: joinFilterValues(assetServiceFilterRef.current) || undefined,
                    title: joinFilterValues(assetTitleFilterRef.current) || undefined,
                    fingerprint: joinFilterValues(assetFingerprintFilterRef.current) || undefined,
                });
                const items = (res.items || []).filter((asset) => assetMatchesKind(asset.Protocol, kind));
                setAssets(items);
                setAssetPagination({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.stats ? (res.total || 0) : items.length,
                });
                const counts = applyAssetStats(res.stats, res.stats?.total ?? res.total ?? items.length, kind);
                return { kindTotal: res.total || items.length, allTotal: res.stats?.total ?? res.total ?? items.length, counts };
            } catch (error) {
                console.error('Failed to fetch assets:', error);
                setAssets([]);
                applyAssetStats(undefined, 0, kind);
                return { kindTotal: 0, allTotal: 0, counts: emptyAssetKindCounts() };
            } finally {
                setTabBusy('assets', false);
            }
        },
        [applyAssetStats, setTabBusy, taskId],
    );

    const fetchFingerprintsPage = useCallback(
        async (page: number, pageSize: number, search = '', source: '' | FingerprintSource = '') => {
            setTabBusy('fingerprints', true);
            try {
                const projectId = getOptionalActiveProjectId();
                const res = await getFingerprintGroups({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    search: search.trim() || undefined,
                    source: source || undefined,
                });
                setFingerprints(res.items || []);
                setFingerprintStats(res.stats ?? null);
                setFingerprintPagination({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.total || 0,
                });
                resetFingerprintDetails();
                return res.total || 0;
            } catch (error) {
                console.error('Failed to fetch fingerprints:', error);
                setFingerprints([]);
                setFingerprintStats(null);
                resetFingerprintDetails();
                return 0;
            } finally {
                setTabBusy('fingerprints', false);
            }
        },
        [resetFingerprintDetails, setTabBusy, taskId],
    );

    const fetchContentTotals = useCallback(() => getContentFindingsTotal(taskId), [taskId]);

    const fetchFirstPages = useCallback(async () => {
        setLoading(true);
        try {
            const [vulnerabilityTotal, infoTotal, assetPage, fingerprintTotal, contentTotal] = await Promise.all([
                fetchVulnsPage(1, DEFAULT_RESULT_PAGE_SIZE),
                fetchInfoTotal(),
                fetchAssetsPage(1, DEFAULT_RESULT_PAGE_SIZE, 'web'),
                fetchFingerprintsPage(1, DEFAULT_RESULT_PAGE_SIZE),
                fetchContentTotals(),
                fetchVulnFacets(),
            ]);
            setContentFindingsTotal(contentTotal);
            const nextKind = firstNonEmptyAssetKind(assetPage.counts);
            let allAssets = assetPage.allTotal;
            if (nextKind !== 'web') {
                const selected = await fetchAssetsPage(1, DEFAULT_RESULT_PAGE_SIZE, nextKind);
                allAssets = selected.allTotal;
            }
            setAssetKind(nextKind);
            void fetchAssetFacets(nextKind);
            const nextTab = firstNonEmptyResultTab(vulnerabilityTotal, allAssets, fingerprintTotal, contentTotal, infoTotal);
            if (nextTab === 'info') {
                vulnSeverityViewRef.current = 'info';
                await fetchVulnsPage(1, DEFAULT_RESULT_PAGE_SIZE);
                void fetchVulnFacets();
            }
            setActiveTab(nextTab);
        } finally {
            setLoading(false);
        }
    }, [fetchAssetFacets, fetchAssetsPage, fetchContentTotals, fetchFingerprintsPage, fetchInfoTotal, fetchVulnFacets, fetchVulnsPage]);

    const fetchCurrentPages = useCallback(async () => {
        setLoading(true);
        try {
            const vulnPage = (activeTab === 'info' ? infoPagination : vulnPagination);
            if (activeTab === 'info') vulnSeverityViewRef.current = 'info';
            else if (activeTab === 'vulns') vulnSeverityViewRef.current = 'vulns';
            const [, , , contentTotal] = await Promise.all([
                fetchVulnsPage(vulnPage.current, vulnPage.pageSize),
                fetchAssetsPage(assetPagination.current, assetPagination.pageSize, assetKind),
                fetchFingerprintsPage(fingerprintPagination.current, fingerprintPagination.pageSize, fingerprintSearch, fingerprintSource),
                fetchContentTotals(),
                fetchInfoTotal(),
            ]);
            setContentFindingsTotal(contentTotal);
        } finally {
            setLoading(false);
        }
    }, [
        activeTab,
        assetKind,
        assetPagination,
        fetchAssetsPage,
        fetchContentTotals,
        fetchFingerprintsPage,
        fetchInfoTotal,
        fetchVulnsPage,
        fingerprintPagination,
        fingerprintSearch,
        fingerprintSource,
        infoPagination,
        vulnPagination,
    ]);

    useEffect(() => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        assetSearchRef.current = '';
        setAssetSearch('');
        assetServiceFilterRef.current = [];
        setAssetServiceFilter([]);
        assetFingerprintFilterRef.current = [];
        setAssetFingerprintFilter([]);
        assetTitleFilterRef.current = [];
        setAssetTitleFilter([]);
        setAssetFacets({ services: [], fingerprints: [] });
        vulnSortRef.current = {};
        setVulnSort({});
        vulnSeverityViewRef.current = 'vulns';
        setInfoPagination(initialResultPageState);
        resetFingerprintDetails();
        vulnSeverityFilterRef.current = [];
        setVulnSeverityFilter([]);
        vulnPluginFilterRef.current = [];
        setVulnPluginFilter([]);
        vulnStatusFilterRef.current = [];
        setVulnStatusFilter([]);
        vulnAIStatusFilterRef.current = [];
        setVulnAIStatusFilter([]);
        vulnHostFilterRef.current = [];
        setVulnHostFilter([]);
        vulnPortFilterRef.current = [];
        setVulnPortFilter([]);
        setVulnFacets({ plugins: [], statuses: [], ai_statuses: [], hosts: [], ports: [] });
        setFingerprintSearch('');
        setFingerprintSource('');
        setFingerprintStats(null);
        setDrawerOpen(false);
    }, [resetFingerprintDetails, setDrawerOpen, taskId]);

    useEffect(() => {
        void fetchFirstPages();
    }, [fetchFirstPages]);

    const { ipToDomains, domainToIPs } = useMemo(
        () => buildHostResolutionMaps(assetResolutions),
        [assetResolutions],
    );

    const handleExport = async () => {
        try {
            await downloadTaskResultsCSV({
                taskId,
                activeTab,
                assetKind,
                fingerprintSearch,
                fingerprintSource,
            });
        } catch {
            console.error('Export failed');
        }
    };

    const handleExportWorkbook = () => downloadScanWorkbook(taskId).catch(() => message.error('导出 Excel 失败'));

    const changeResultTab = (next: ResultTabKey) => {
        setActiveTab(next);
        if (next === 'info' || next === 'vulns') {
            vulnSeverityViewRef.current = next;
            const page = next === 'info' ? infoPagination : vulnPagination;
            void fetchVulnsPage(page.current || 1, page.pageSize || DEFAULT_RESULT_PAGE_SIZE);
            void fetchVulnFacets();
        }
    };

    const handleViewAssets = (target: string) => {
        const host = extractHostFromTarget(target);
        assetSearchRef.current = host;
        setAssetSearch(host);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        setActiveTab('assets');
        void fetchAssetsPage(1, assetPagination.pageSize, assetKind);
    };

    const handleViewVulns = (target: string) => {
        const host = extractHostFromTarget(target);
        vulnSearchRef.current = host;
        setVulnSearch(host);
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        setActiveTab('vulns');
        vulnSeverityViewRef.current = 'vulns';
        void fetchVulnsPage(1, vulnPagination.pageSize);
        void fetchVulnFacets();
    };

    const submitAssetSearch = (rawValue: string) => {
        const nextSearch = rawValue.trim();
        assetSearchRef.current = nextSearch;
        setAssetSearch(nextSearch);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
        void fetchAssetFacets(assetKind);
    };

    const clearAssetFilter = () => {
        assetSearchRef.current = '';
        setAssetSearch('');
        assetServiceFilterRef.current = [];
        setAssetServiceFilter([]);
        assetFingerprintFilterRef.current = [];
        setAssetFingerprintFilter([]);
        assetTitleFilterRef.current = [];
        setAssetTitleFilter([]);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize, assetKind);
        void fetchAssetFacets(assetKind);
    };

    const activeVulnPage = () => vulnSeverityViewRef.current === 'info' ? infoPagination : vulnPagination;
    const resetActiveVulnPage = () => {
        const setPage = vulnSeverityViewRef.current === 'info' ? setInfoPagination : setVulnPagination;
        setPage((prev) => ({ ...prev, current: 1 }));
    };

    const submitVulnSearch = (rawValue: string) => {
        const next = rawValue.trim();
        vulnSearchRef.current = next;
        setVulnSearch(next);
        resetActiveVulnPage();
        void fetchVulnsPage(1, activeVulnPage().pageSize);
        void fetchVulnFacets();
    };

    const clearVulnFilter = () => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        resetActiveVulnPage();
        void fetchVulnsPage(1, activeVulnPage().pageSize);
        void fetchVulnFacets();
    };

    const clearVulnDimensions = () => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        for (const [ref, setter] of [
            [vulnPluginFilterRef, setVulnPluginFilter],
            [vulnSeverityFilterRef, setVulnSeverityFilter],
            [vulnStatusFilterRef, setVulnStatusFilter],
            [vulnAIStatusFilterRef, setVulnAIStatusFilter],
            [vulnHostFilterRef, setVulnHostFilter],
            [vulnPortFilterRef, setVulnPortFilter],
        ] as const) {
            ref.current = [];
            setter([]);
        }
    };

    const refreshVulnFilter = () => {
        resetActiveVulnPage();
        void fetchVulnsPage(1, activeVulnPage().pageSize);
        void fetchVulnFacets();
    };

    const handleVulnFieldChange = (value: VulnFilterField) => {
        if (value === vulnFilterField) return;
        clearVulnDimensions();
        setVulnFilterField(value);
        refreshVulnFilter();
    };

    const handleVulnFilterChange = (kind: Exclude<VulnFilterField, 'search'>, values: string[]) => {
        if (kind === 'severity') {
            vulnSeverityFilterRef.current = values;
            setVulnSeverityFilter(values);
        } else if (kind === 'plugin') {
            vulnPluginFilterRef.current = values;
            setVulnPluginFilter(values);
        } else if (kind === 'status') {
            vulnStatusFilterRef.current = values;
            setVulnStatusFilter(values);
        } else if (kind === 'host') {
            vulnHostFilterRef.current = values;
            setVulnHostFilter(values);
        } else if (kind === 'port') {
            vulnPortFilterRef.current = values;
            setVulnPortFilter(values);
        } else {
            vulnAIStatusFilterRef.current = values;
            setVulnAIStatusFilter(values);
        }
        resetActiveVulnPage();
        void fetchVulnsPage(1, activeVulnPage().pageSize);
    };

    const handleVulnValuesSelect = (values: string[]) => {
        if (vulnFilterField === 'search') return;
        if (vulnFilterField === 'severity' && values.includes('info')) {
            clearVulnDimensions();
            vulnSeverityViewRef.current = 'info';
            setActiveTab('info');
            refreshVulnFilter();
            return;
        }
        if (activeTab === 'info') setActiveTab('vulns');
        vulnSeverityViewRef.current = 'vulns';
        handleVulnFilterChange(vulnFilterField, values);
    };

    const resetAllVulnFilters = () => {
        clearVulnDimensions();
        vulnSeverityViewRef.current = activeTab === 'info' ? 'info' : 'vulns';
        refreshVulnFilter();
    };

    const excludeVulnPlugin = (plugin: string) => {
        if (!plugin || vulnPluginFilterRef.current.includes(`!${plugin}`)) return;
        const next = [...vulnPluginFilterRef.current, `!${plugin}`];
        vulnPluginFilterRef.current = next;
        setVulnPluginFilter(next);
        resetActiveVulnPage();
        void fetchVulnsPage(1, activeVulnPage().pageSize);
    };

    const handleVulnSortAndPageChange = (page: number, pageSize: number, sortField?: string, sortOrder?: 'asc' | 'desc') => {
        const nextSort = { field: sortField, order: sortOrder };
        setVulnSort(nextSort);
        vulnSortRef.current = nextSort;
        void fetchVulnsPage(page, pageSize, sortField, sortOrder);
    };

    const refetchAssetsAtCurrentPage = () => {
        void fetchAssetsPage(assetPagination.current || 1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
    };

    const handleAssetFilterChange = (dimension: 'service' | 'fingerprint', values: string[]) => {
        if (dimension === 'service') {
            assetServiceFilterRef.current = values;
            setAssetServiceFilter(values);
        } else {
            const excludes = assetFingerprintFilterRef.current.filter((v) => v.startsWith('!'));
            const next = [...excludes, ...values];
            assetFingerprintFilterRef.current = next;
            setAssetFingerprintFilter(next);
        }
        refetchAssetsAtCurrentPage();
    };

    const addAssetExclude = (dimension: 'title' | 'fingerprint', rawValue: string) => {
        const value = rawValue.trim();
        if (!value) return;
        const excluded = `!${value}`;
        const ref = dimension === 'title' ? assetTitleFilterRef : assetFingerprintFilterRef;
        const set = dimension === 'title' ? setAssetTitleFilter : setAssetFingerprintFilter;
        if (ref.current.includes(excluded)) return;
        const next = [...ref.current, excluded];
        ref.current = next;
        set(next);
        refetchAssetsAtCurrentPage();
    };

    const removeAssetFilterValue = (dimension: 'service' | 'title' | 'fingerprint', value: string) => {
        if (dimension === 'service') {
            const next = assetServiceFilterRef.current.filter((v) => v !== value);
            assetServiceFilterRef.current = next;
            setAssetServiceFilter(next);
        } else if (dimension === 'title') {
            const next = assetTitleFilterRef.current.filter((v) => v !== value);
            assetTitleFilterRef.current = next;
            setAssetTitleFilter(next);
        } else {
            const next = assetFingerprintFilterRef.current.filter((v) => v !== value);
            assetFingerprintFilterRef.current = next;
            setAssetFingerprintFilter(next);
        }
        refetchAssetsAtCurrentPage();
    };

    return {
        ...drawers,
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
        setActiveTab,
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
    };
}
