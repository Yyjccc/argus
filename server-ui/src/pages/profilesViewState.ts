export type ProfileGroupBy = 'host' | 'vuln' | 'fingerprint' | 'web' | 'port';

export interface ProfilesViewState {
    groupBy: ProfileGroupBy;
    page: number;
    pageSize: number;
    search?: string;
}

export const PROFILE_GROUP_OPTIONS: Array<{ value: ProfileGroupBy; label: string; unit: string }> = [
    { value: 'host', label: '按主机', unit: '个主机' },
    { value: 'vuln', label: '按漏洞', unit: '个漏洞' },
    { value: 'fingerprint', label: '按指纹', unit: '个指纹' },
    { value: 'web', label: '按 Web', unit: '个站点' },
    { value: 'port', label: '按端口', unit: '个端口' },
];

export const PROFILE_GROUP_LABELS: Record<ProfileGroupBy, string> = {
    host: '按主机',
    vuln: '按漏洞',
    fingerprint: '按指纹',
    web: '按 Web',
    port: '按端口',
};

const DEFAULT_STATE: ProfilesViewState = { groupBy: 'host', page: 1, pageSize: 20 };
const PAGE_SIZE_MIN = 10;
const PAGE_SIZE_MAX = 50;

function isGroupBy(value: string | null): value is ProfileGroupBy {
    return value === 'host' || value === 'vuln' || value === 'fingerprint' || value === 'web' || value === 'port';
}

function parsePage(raw: string | null): number {
    const n = parseInt(raw || '', 10);
    return Number.isFinite(n) && n >= 1 ? n : 1;
}

function parsePageSize(raw: string | null): number {
    const n = parseInt(raw || '', 10);
    if (!Number.isFinite(n) || n < PAGE_SIZE_MIN || n > PAGE_SIZE_MAX) return DEFAULT_STATE.pageSize;
    return n;
}

export function parseProfilesViewState(sp: URLSearchParams): ProfilesViewState {
    const groupParam = sp.get('group') || sp.get('group_by');
    return {
        groupBy: isGroupBy(groupParam) ? groupParam : DEFAULT_STATE.groupBy,
        page: parsePage(sp.get('page')),
        pageSize: parsePageSize(sp.get('pageSize') || sp.get('page_size')),
        search: sp.get('search') || undefined,
    };
}

export function toProfilesSearchParams(s: ProfilesViewState): URLSearchParams {
    const sp = new URLSearchParams();
    if (s.groupBy !== DEFAULT_STATE.groupBy) sp.set('group', s.groupBy);
    if (s.page !== DEFAULT_STATE.page) sp.set('page', String(s.page));
    if (s.pageSize !== DEFAULT_STATE.pageSize) sp.set('pageSize', String(s.pageSize));
    if (s.search) sp.set('search', s.search);
    return sp;
}

export function updateProfilesViewState(cur: ProfilesViewState, patch: Partial<ProfilesViewState>): ProfilesViewState {
    const next: ProfilesViewState = { ...cur, ...patch };
    const onlyPaging = Object.keys(patch).every((key) => key === 'page' || key === 'pageSize');
    next.page = onlyPaging ? Math.max(1, next.page) : 1;
    if (next.search) next.search = next.search.trim() || undefined;
    return next;
}

export function profileGroupUnit(groupBy: ProfileGroupBy): string {
    return PROFILE_GROUP_OPTIONS.find((item) => item.value === groupBy)?.unit || '项';
}
