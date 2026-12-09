import request, { downloadAuthorizedBlob } from '../request';

const pagedItems = <T,>(value: API.PagedResponse<T> | T[]): T[] => Array.isArray(value) ? value : value.items || [];

export type ResultPageParams = {
    taskId?: string;
    projectId?: string;
    page?: number;
    pageSize?: number;
    sort?: string;
    order?: 'asc' | 'desc';
    kind?: string;
    search?: string;
    source?: string;
    severity?: string;
    plugin?: string;
    status?: string;
    aiStatus?: string;
    host?: string;
    port?: string;
    service?: string;
    title?: string;
    fingerprint?: string;
};

const buildResultParams = (first?: string | ResultPageParams, projectId?: string): Record<string, string | number> => {
    const params: Record<string, string | number> = {};
    if (typeof first === 'object' && first !== null) {
        if (first.taskId) params.task_id = first.taskId;
        if (first.projectId) params.project_id = first.projectId;
        if (first.page) params.page = first.page;
        if (first.pageSize) params.page_size = first.pageSize;
        if (first.sort) params.sort = first.sort;
        if (first.order) params.order = first.order;
        if (first.kind) params.kind = first.kind;
        if (first.search) params.search = first.search;
        if (first.source) params.source = first.source;
        if (first.severity) params.severity = first.severity;
        if (first.plugin) params.plugin = first.plugin;
        if (first.status) params.status = first.status;
        if (first.aiStatus) params.ai_status = first.aiStatus;
        if (first.host) params.host = first.host;
        if (first.port) params.port = first.port;
        if (first.service) params.service = first.service;
        if (first.title) params.title = first.title;
        if (first.fingerprint) params.fingerprint = first.fingerprint;
        return params;
    }
    if (first) params.task_id = first;
    if (projectId) params.project_id = projectId;
    return params;
};

export async function getVulns(params?: ResultPageParams): Promise<API.PagedResponse<API.Vulnerability>>;
export async function getVulns(taskId?: string, projectId?: string): Promise<API.Vulnerability[]>;
export async function getVulns(first?: string | ResultPageParams, projectId?: string): Promise<API.PagedResponse<API.Vulnerability> | API.Vulnerability[]> {
    const result = await request.get<API.PagedResponse<API.Vulnerability> | API.Vulnerability[]>('/vulns', { params: buildResultParams(first, projectId) });
    return typeof first === 'object' && first !== null ? result : pagedItems(result);
}

export async function getAssets(params?: ResultPageParams): Promise<API.PagedResponse<API.Asset>>;
export async function getAssets(taskId?: string, projectId?: string): Promise<API.Asset[]>;
export async function getAssets(first?: string | ResultPageParams, projectId?: string): Promise<API.PagedResponse<API.Asset> | API.Asset[]> {
    const result = await request.get<API.PagedResponse<API.Asset> | API.Asset[]>('/assets', { params: buildResultParams(first, projectId) });
    return typeof first === 'object' && first !== null ? result : pagedItems(result);
}

export async function getFingerprints(params?: ResultPageParams): Promise<API.PagedResponse<API.FingerprintHit>>;
export async function getFingerprints(taskId?: string, projectId?: string): Promise<API.FingerprintHit[]>;
export async function getFingerprints(first?: string | ResultPageParams, projectId?: string): Promise<API.PagedResponse<API.FingerprintHit> | API.FingerprintHit[]> {
    const result = await request.get<API.PagedResponse<API.FingerprintHit> | API.FingerprintHit[]>('/fingerprints', { params: buildResultParams(first, projectId) });
    return typeof first === 'object' && first !== null ? result : pagedItems(result);
}

export async function getFingerprintGroups(params: ResultPageParams): Promise<API.FingerprintGroupsPage> {
    return request.get('/fingerprints', { params: { ...buildResultParams(params), group_by: 'product' } });
}

export async function getFingerprintGroupTargets(params: ResultPageParams & { productName: string; includeEvidence?: boolean }): Promise<API.PagedResponse<API.FingerprintGroupTarget>> {
    const query: Record<string, string | number> = {
        ...buildResultParams(params),
        product_name: params.productName,
    };
    if (params.includeEvidence) query.include_evidence = 1;
    return request.get('/fingerprints/targets', { params: query });
}

export async function getFingerprintTargetEvidence(id: number, params?: { taskId?: string; projectId?: string }): Promise<API.FingerprintTargetEvidence> {
    const query: Record<string, string> = {};
    if (params?.taskId) query.task_id = params.taskId;
    if (params?.projectId) query.project_id = params.projectId;
    return request.get(`/fingerprints/${encodeURIComponent(id)}/evidence`, { params: query });
}

export async function getAssetLineage(projectId: string, assetId: number): Promise<API.AssetLineageResponse> {
    return request.get(`/assets/${assetId}/lineage`, { params: { project_id: projectId } });
}

export async function getVulnLineage(projectId: string, vulnId: number): Promise<API.AssetLineageResponse> {
    return request.get(`/vulns/${vulnId}/lineage`, { params: { project_id: projectId } });
}

export async function getFingerprintLineage(projectId: string, fingerprintId: number): Promise<API.AssetLineageResponse> {
    return request.get(`/fingerprints/${fingerprintId}/lineage`, { params: { project_id: projectId } });
}

export async function getVulnFacets(taskId: string, params?: { projectId?: string; severity?: string; search?: string; host?: string; port?: string }): Promise<API.VulnFacets> {
    const query: Record<string, string> = {};
    if (params?.projectId) query.project_id = params.projectId;
    if (params?.severity) query.severity = params.severity;
    if (params?.search) query.search = params.search;
    if (params?.host) query.host = params.host;
    if (params?.port) query.port = params.port;
    return request.get(`/tasks/${encodeURIComponent(taskId)}/vulns/facets`, { params: query });
}

export async function getAssetFacets(taskId: string, params?: { projectId?: string; kind?: string; search?: string }): Promise<API.AssetFacets> {
    const query: Record<string, string> = {};
    if (params?.projectId) query.project_id = params.projectId;
    if (params?.kind) query.kind = params.kind;
    if (params?.search) query.search = params.search;
    return request.get(`/tasks/${encodeURIComponent(taskId)}/assets/facets`, { params: query });
}

export async function getVulnAIReview(vulnId: number): Promise<{
    vulnerability_id: number;
    ai_status: string;
    ai_confidence: number;
    ai_reason: string;
    ai_triaged_at?: string;
    reviews: API.AIFindingReview[];
}> {
    return request.get(`/vulns/${vulnId}/ai-review`);
}

export async function retriggerVulnAIReview(vulnId: number): Promise<API.AIFindingReview> {
    return request.post(`/vulns/${vulnId}/ai-review`);
}

export async function overrideVulnAIReview(vulnId: number, data: { verdict: string; reason?: string }): Promise<{ vulnerability_id: number; ai_status: string; override_applied: boolean }> {
    return request.patch(`/vulns/${vulnId}/ai-review`, data);
}

export async function listCrawlSiteCandidates(params?: {
    taskId?: string;
    projectId?: string;
    aiStatus?: string;
    search?: string;
    page?: number;
    pageSize?: number;
}): Promise<API.PagedResponse<API.CrawlSiteCandidate>> {
    const query: Record<string, string | number> = {};
    if (params?.taskId) query.task_id = params.taskId;
    if (params?.projectId) query.project_id = params.projectId;
    if (params?.aiStatus) query.ai_status = params.aiStatus;
    if (params?.search) query.search = params.search;
    if (params?.page) query.page = params.page;
    if (params?.pageSize) query.page_size = params.pageSize;
    return request.get('/crawl-site-candidates', { params: query });
}

export async function listSensitiveFindings(params?: {
    taskId?: string;
    projectId?: string;
    kind?: string;
    aiStatus?: string;
    search?: string;
    page?: number;
    pageSize?: number;
}): Promise<API.PagedResponse<API.SensitiveFinding>> {
    const query: Record<string, string | number> = {};
    if (params?.taskId) query.task_id = params.taskId;
    if (params?.projectId) query.project_id = params.projectId;
    if (params?.kind) query.kind = params.kind;
    if (params?.aiStatus) query.ai_status = params.aiStatus;
    if (params?.search) query.search = params.search;
    if (params?.page) query.page = params.page;
    if (params?.pageSize) query.page_size = params.pageSize;
    return request.get('/sensitive-findings', { params: query });
}

export interface ProfileListParams {
    page?: number;
    pageSize?: number;
    search?: string;
    projectId?: string;
    groupBy?: API.ProfileGroupBy;
    port?: string;
}

export async function getProfiles<T = API.Profile>(params: ProfileListParams = {}): Promise<API.ProfileListResponse<T>> {
    const query: Record<string, string | number> = {
        page: params.page ?? 1,
        page_size: params.pageSize ?? 20,
    };
    if (params.search) query.search = params.search;
    if (params.projectId) query.project_id = params.projectId;
    if (params.groupBy && params.groupBy !== 'host') query.group_by = params.groupBy;
    if (params.port) query.port = params.port;
    return request.get('/profiles', { params: query });
}

export async function getProfileMembers(params: ProfileListParams & { key: string }): Promise<API.PagedResponse<API.ProfileMember>> {
    const query: Record<string, string | number> = {
        page: params.page ?? 1,
        page_size: params.pageSize ?? 20,
        group_by: params.groupBy || 'host',
        key: params.key,
    };
    if (params.search) query.search = params.search;
    if (params.projectId) query.project_id = params.projectId;
    if (params.port) query.port = params.port;
    return request.get('/profiles/members', { params: query });
}

export async function getDomains(params?: ResultPageParams): Promise<API.PagedResponse<API.Domain>> {
    return request.get<API.PagedResponse<API.Domain>>('/domains', { params: buildResultParams(params) });
}

const exportReportBlob = async (
    kind: 'vulns' | 'assets' | 'fingerprints' | 'scan-workbook',
    projectId?: string,
    taskId?: string,
    assetKind?: string,
    extras?: { search?: string; source?: string },
): Promise<Blob> => {
    const params = new URLSearchParams();
    if (projectId) params.set('project_id', projectId);
    if (taskId) params.set('task_id', taskId);
    if (kind === 'assets' && assetKind) params.set('kind', assetKind);
    if (extras?.search) params.set('search', extras.search);
    if (extras?.source) params.set('source', extras.source);
    const queryString = params.toString();
    return downloadAuthorizedBlob(`/api/v1/reports/export/${kind}${queryString ? `?${queryString}` : ''}`);
};

export async function exportVulns(projectId?: string, taskId?: string): Promise<Blob> {
    return exportReportBlob('vulns', projectId, taskId);
}

export async function exportAssets(projectId?: string, taskId?: string, kind?: string): Promise<Blob> {
    return exportReportBlob('assets', projectId, taskId, kind);
}

export async function exportFingerprints(projectId?: string, taskId?: string, search?: string, source?: string): Promise<Blob> {
    return exportReportBlob('fingerprints', projectId, taskId, undefined, { search, source });
}

export async function exportScanWorkbook(projectId?: string, taskId?: string): Promise<Blob> {
    return exportReportBlob('scan-workbook', projectId, taskId);
}
