import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from 'antd';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import TaskResults from './TaskResults';

const apiMocks = vi.hoisted(() => ({
    getVulns: vi.fn(),
    getVulnFacets: vi.fn(),
    getAssets: vi.fn(),
    getAssetFacets: vi.fn(),
    getFingerprints: vi.fn(),
    getFingerprintGroups: vi.fn(),
    getFingerprintGroupTargets: vi.fn(),
    getFingerprintTargetEvidence: vi.fn(),
    getAssetLineage: vi.fn(),
    listCrawlSiteCandidates: vi.fn(),
    listSensitiveFindings: vi.fn(),
    exportVulns: vi.fn(),
    exportAssets: vi.fn(),
    exportFingerprints: vi.fn(),
    revealCredentialFinding: vi.fn(),
}));

vi.mock('../contexts/GlobalAIContext', () => ({
    useAutoContext: vi.fn(),
}));

vi.mock('../services/api', () => apiMocks);

const paged = <T,>(items: T[], total: number, page: number, pageSize = 20, stats?: API.AssetKindStats) => ({
    items,
    total,
    page,
    page_size: pageSize,
    has_more: page * pageSize < total,
    generated_at: '2026-07-05T00:00:00Z',
    ...(stats ? { stats } : {}),
});

const assetStats = (partial: Partial<API.AssetKindStats>): API.AssetKindStats => ({
    total: 0,
    web: 0,
    host_port: 0,
    domain: 0,
    resolution: 0,
    other: 0,
    ...partial,
});

describe('TaskResults', () => {
    beforeEach(() => {
        apiMocks.listCrawlSiteCandidates.mockResolvedValue(paged([], 0, 1));
        apiMocks.listSensitiveFindings.mockResolvedValue(paged([], 0, 1));
        vi.clearAllMocks();
        localStorage.setItem('active_project_id', 'project-1');
        apiMocks.listCrawlSiteCandidates.mockResolvedValue(paged([], 0, 1));
        apiMocks.listSensitiveFindings.mockResolvedValue(paged([], 0, 1));
        apiMocks.getVulns.mockImplementation(({ page }: { page: number }) => paged([
            {
                ID: page,
                TenantID: 'default',
                TaskID: 'task-1',
                Target: `https://target-${page}.example`,
                Plugin: `poc-${page}`,
                Severity: 'high',
                CreatedAt: '2026-07-05T00:00:00Z',
            },
        ], 25, page));
        apiMocks.getAssets.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprints.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprintGroups.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprintGroupTargets.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprintTargetEvidence.mockResolvedValue({ ID: 0, Evidence: '' });
        apiMocks.getAssetLineage.mockResolvedValue({ nodes: [] });
        apiMocks.getVulnFacets.mockResolvedValue({ plugins: [], statuses: [], ai_statuses: [], hosts: [], ports: [] });
        apiMocks.getAssetFacets.mockResolvedValue({ services: [], fingerprints: [] });
        apiMocks.exportVulns.mockResolvedValue(new Blob(['vulns']));
        apiMocks.exportAssets.mockResolvedValue(new Blob(['assets']));
        apiMocks.exportFingerprints.mockResolvedValue(new Blob(['fingerprints']));
        vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:argus-test');
        vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => undefined);
    });

    it('requests the next vulnerability page from the server', async () => {
        const user = userEvent.setup();
        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        await waitFor(() => {
            expect(apiMocks.getVulns).toHaveBeenCalledWith({
                taskId: 'task-1',
                projectId: 'project-1',
                page: 1,
                pageSize: 20,
                severity: '!info',
            });
        });
        expect(await screen.findByText(/漏洞 \(25\)/)).toBeInTheDocument();

        const nextButton = document.querySelector('.ant-pagination-next button');
        expect(nextButton).toBeTruthy();
        await user.click(nextButton as HTMLButtonElement);

        await waitFor(() => {
            expect(apiMocks.getVulns).toHaveBeenCalledWith({
                taskId: 'task-1',
                projectId: 'project-1',
                page: 2,
                pageSize: 20,
                severity: '!info',
            });
        });
    });

    it('uses one compact filter and excludes a plugin from the vulnerability name', async () => {
        apiMocks.getVulnFacets.mockResolvedValue({
            plugins: [{ value: 'poc-1', count: 1 }],
            statuses: [], ai_statuses: [], hosts: [], ports: [],
        });
        apiMocks.getVulns.mockResolvedValue(paged([
            { ID: 1, TenantID: 'default', TaskID: 'task-1', Target: 'https://target-1.example', Plugin: 'poc-1', Severity: 'high', CreatedAt: '2026-07-05T00:00:00Z' },
        ], 1, 1));
        const user = userEvent.setup();
        render(<MemoryRouter initialEntries={['/tasks/task-1/results']}><App><Routes><Route path="/tasks/:taskId/results" element={<TaskResults />} /></Routes></App></MemoryRouter>);
        expect(await screen.findByText('poc-1')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '排除 poc-1' }));
        await waitFor(() => {
            expect(apiMocks.getVulns).toHaveBeenLastCalledWith(expect.objectContaining({ taskId: 'task-1', severity: '!info', plugin: '!poc-1', page: 1 }));
        });
        expect(screen.getByRole('combobox', { name: '漏洞筛选字段' })).toBeInTheDocument();
        expect(screen.getByRole('combobox', { name: '漏洞筛选值' })).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '清除条件' }));
        await waitFor(() => {
            expect(apiMocks.getVulns).toHaveBeenLastCalledWith({ taskId: 'task-1', projectId: 'project-1', page: 1, pageSize: 20, severity: '!info' });
        });
    });

    it('normalizes severity keys before counting current page stats', async () => {
        apiMocks.getVulns.mockResolvedValue(paged([
            {
                ID: 1,
                TenantID: 'default',
                TaskID: 'task-1',
                Target: 'https://target-1.example',
                Plugin: 'poc-info-lower',
                Severity: 'info',
                CreatedAt: '2026-07-05T00:00:00Z',
            },
            {
                ID: 2,
                TenantID: 'default',
                TaskID: 'task-1',
                Target: 'https://target-2.example',
                Plugin: 'poc-info-title',
                Severity: 'Info',
                CreatedAt: '2026-07-05T00:00:00Z',
            },
        ], 2, 1));

        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('当前页 Info: 2')).toBeInTheDocument();
        expect(screen.queryAllByText('当前页 Info: 1')).toHaveLength(0);
    });

    it('groups fingerprint results by product and loads matched urls on expand', async () => {
        apiMocks.getFingerprintGroups.mockResolvedValue(paged([
            {
                ProductName: 'nginx',
                TargetCount: 2,
                DistinctTargetCount: 2,
                Sources: ['passive'],
                SourceLabels: ['被动命中'],
                FirstSeen: '2026-07-05T00:00:00Z',
                LastSeen: '2026-07-05T00:01:00Z',
            },
        ], 1, 1));
        apiMocks.getFingerprintGroupTargets.mockResolvedValue(paged([
            { ID: 1, Target: 'https://a.example', RuleName: 'rule-a', Source: 'passive', SourceLabel: '被动命中' },
            { ID: 2, Target: 'https://b.example', RuleName: 'rule-b', Source: 'passive', SourceLabel: '被动命中' },
        ], 2, 1));

        const user = userEvent.setup();
        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        await user.click(await screen.findByText(/指纹 \(1\)/));

        await waitFor(() => {
            expect(apiMocks.getFingerprintGroups).toHaveBeenCalledWith({
                taskId: 'task-1',
                projectId: 'project-1',
                page: 1,
                pageSize: 20,
                search: undefined,
                source: undefined,
            });
        });
        expect(await screen.findByText('nginx')).toBeInTheDocument();
        expect(screen.getByText('2 个目标')).toBeInTheDocument();
        expect(screen.queryByText('https://a.example')).not.toBeInTheDocument();
        expect(apiMocks.getFingerprintGroupTargets).not.toHaveBeenCalled();

        await user.click(screen.getByRole('button', { name: '展开查看' }));
        expect(await screen.findByText('https://a.example')).toBeInTheDocument();
        expect(screen.getByText('https://b.example')).toBeInTheDocument();
        expect(apiMocks.getFingerprintGroupTargets).toHaveBeenCalledWith({
            taskId: 'task-1',
            projectId: 'project-1',
            productName: 'nginx',
            page: 1,
            pageSize: 20,
            search: undefined,
            source: undefined,
        });
    });

    it('queries fingerprints and marks directory-scan active fingerprints', async () => {
        apiMocks.getVulns.mockResolvedValue(paged([], 0, 1));
        apiMocks.getAssets.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprintGroups.mockResolvedValue(paged([
            {
                ProductName: 'Jenkins',
                TargetCount: 1,
                DistinctTargetCount: 1,
                Sources: ['directory'],
                SourceLabels: ['主动路径'],
                FirstSeen: '2026-07-05T00:00:00Z',
                LastSeen: '2026-07-05T00:00:00Z',
            },
        ], 1, 1));
        apiMocks.getFingerprintGroupTargets.mockResolvedValue(paged([{
            ID: 9,
            Target: 'https://jenkins.example:443',
            MatchedURL: 'https://jenkins.example/jenkins/login',
            RuleName: 'Active-Finger',
            Source: 'directory',
            SourceLabel: '主动路径',
        }], 1, 1));

        const user = userEvent.setup();
        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Jenkins')).toBeInTheDocument();
        expect(screen.getAllByText('主动路径').length).toBeGreaterThan(0);
        await user.click(screen.getByRole('button', { name: '展开查看' }));
        expect(await screen.findByText('https://jenkins.example/jenkins/login')).toBeInTheDocument();

        await user.type(screen.getByPlaceholderText('搜索产品名称或 URL'), 'jenkins');
        await user.keyboard('{Enter}');

        await waitFor(() => {
            expect(apiMocks.getFingerprintGroups).toHaveBeenCalledWith({
                taskId: 'task-1',
                projectId: 'project-1',
                page: 1,
                pageSize: 20,
                search: 'jenkins',
                source: undefined,
            });
        });
    });

    it('renders domain ↔ resolved-IP association badges from task-wide resolution stats', async () => {
        apiMocks.getVulns.mockResolvedValue(paged([], 0, 1));
        const stats = assetStats({
            total: 2,
            web: 1,
            resolution: 1,
            resolutions: [{ domain: 'assoc.test', ips: ['198.51.100.9'] }],
        });
        apiMocks.getAssets.mockImplementation((params: { kind?: string }) => {
            if (params.kind === 'resolution') {
                return paged([{
                    ID: 11,
                    TenantID: 'default',
                    TaskID: 'task-1',
                    Target: 'assoc.test',
                    Protocol: 'RealIP',
                    Port: 0,
                    Title: '',
                    Service: '',
                    Tags: JSON.stringify({ type: 'RealIP', domain: 'assoc.test', ips: ['198.51.100.9'] }),
                    CreatedAt: '2026-07-06T00:00:00Z',
                }], 1, 1, 20, stats);
            }
            return paged([{
                ID: 12,
                TenantID: 'default',
                TaskID: 'task-1',
                Target: 'http://198.51.100.9:8080',
                Protocol: 'Web',
                Port: 8080,
                Title: 'Origin page',
                Service: 'http/200',
                CreatedAt: '2026-07-06T00:00:00Z',
            }], 1, 1, 20, stats);
        });

        const user = userEvent.setup();
        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Origin page')).toBeInTheDocument();
        expect(screen.getByText('assoc.test')).toBeInTheDocument();
        expect(screen.getByText('198.51.100.9')).toBeInTheDocument();
        expect(screen.getByRole('tab', { name: /资产 \(2\)/ })).toBeInTheDocument();
        expect(screen.getByRole('tab', { name: /Web 站点 \(1\)/ })).toBeInTheDocument();

        await user.click(screen.getByRole('tab', { name: /解析关系 \(1\)/ }));
        expect(await screen.findAllByText('assoc.test')).not.toHaveLength(0);
        expect(screen.getAllByText('198.51.100.9').length).toBeGreaterThanOrEqual(1);
    });

    it('opens the first non-empty asset result instead of an empty vulnerability tab', async () => {
        apiMocks.getVulns.mockResolvedValue(paged([], 0, 1));
        apiMocks.getAssets.mockResolvedValue(paged([{
            ID: 7,
            TenantID: 'default',
            TaskID: 'task-1',
            Target: 'https://asset.example.invalid',
            Protocol: 'Web',
            Port: 443,
            Title: 'Asset result',
            Service: 'http/200',
            CreatedAt: '2026-07-05T00:00:00Z',
        }], 1, 1, 20, assetStats({ total: 1, web: 1 })));

        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Asset result')).toBeInTheDocument();
        expect(screen.getByRole('tab', { name: /资产 \(1\)/ })).toHaveAttribute('aria-selected', 'true');
    });

    it('opens fingerprints when they are the only available result', async () => {
        apiMocks.getVulns.mockResolvedValue(paged([], 0, 1));
        apiMocks.getAssets.mockResolvedValue(paged([], 0, 1));
        apiMocks.getFingerprintGroups.mockResolvedValue(paged([{
            ProductName: 'Apache-Tomcat',
            TargetCount: 1,
            Targets: [{ Target: 'http://127.0.0.1:8082' }],
            FirstSeen: '2026-07-05T00:00:00Z',
            LastSeen: '2026-07-05T00:00:00Z',
        }], 1, 1));

        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Apache-Tomcat')).toBeInTheDocument();
        expect(screen.getByRole('tab', { name: /指纹 \(1\)/ })).toHaveAttribute('aria-selected', 'true');
    });
    it('shows a visible 信息 tab for info-severity findings and keeps 漏洞 on !info', async () => {
        apiMocks.getVulns.mockImplementation(({ page, severity }: { page: number; severity?: string }) => {
            if (severity === 'info') {
                return paged([
                    { ID: 101, TenantID: 'default', TaskID: 'task-1', Target: 'https://info.example', Plugin: 'info-plugin', Severity: 'info', CreatedAt: '2026-07-05T00:00:00Z' },
                ], 395, page);
            }
            return paged([
                { ID: 1, TenantID: 'default', TaskID: 'task-1', Target: 'https://high.example', Plugin: 'poc-high', Severity: 'high', CreatedAt: '2026-07-05T00:00:00Z' },
            ], 11, page);
        });

        const user = userEvent.setup();
        render(
            <MemoryRouter initialEntries={['/tasks/task-1/results']}>
                <App>
                    <Routes>
                        <Route path="/tasks/:taskId/results" element={<TaskResults />} />
                    </Routes>
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByRole('tab', { name: /漏洞 \(11\)/ })).toHaveAttribute('aria-selected', 'true');
        expect(screen.getByRole('tab', { name: /信息 \(395\)/ })).toHaveAttribute('aria-selected', 'false');
        expect(screen.getByText('poc-high')).toBeInTheDocument();
        expect(screen.queryByText('info-plugin')).not.toBeInTheDocument();

        await user.click(screen.getByRole('tab', { name: /信息 \(395\)/ }));
        expect(await screen.findByText('info-plugin')).toBeInTheDocument();
        expect(screen.getByRole('tab', { name: /信息 \(395\)/ })).toHaveAttribute('aria-selected', 'true');
        await waitFor(() => {
            expect(apiMocks.getVulns).toHaveBeenCalledWith(expect.objectContaining({
                taskId: 'task-1',
                projectId: 'project-1',
                severity: 'info',
            }));
        });
        expect(screen.queryByText('poc-high')).not.toBeInTheDocument();
    });

});
