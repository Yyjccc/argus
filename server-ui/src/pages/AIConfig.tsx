import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { App, Form, Space, Tabs, Tag, Typography } from 'antd';
import { AuditOutlined, FileTextOutlined, RobotOutlined, SecurityScanOutlined } from '@ant-design/icons';
import {
    dismissSentinelEvent,
    executeSentinelEvent,
    getAIConfig,
    getAITriageConfig,
    getContentAnalysisConfig,
    getCopilotPromptProfiles,
    getSentinelConfig,
    listAIToolInvocations,
    listAIModels,
    listSentinelEvents,
    saveAIConfig,
    testAIConnection,
    updateAITriageConfig,
    updateContentAnalysisConfig,
    updateSentinelConfig,
} from '../services/api';
import { canAccessRole, getCurrentUserRole } from '../utils/auth';
import NetworkCanvas from '../components/NetworkCanvas';
import { AIModelConfigTab } from './ai/AIModelConfigTab';
import { AISentinelTab } from './ai/AISentinelTab';
import { AIAuditTab, AIConfigDetailDrawers, AIPromptRegistryTab } from './ai/AIPromptAuditTabs';

const { Text } = Typography;

const AIConfig: React.FC = () => {
    const [form] = Form.useForm<API.AIConfig>();
    const [auditForm] = Form.useForm<{ module?: string; tool_name?: string; status?: string }>();
    const currentRole = getCurrentUserRole();
    const isAdmin = canAccessRole('admin', currentRole);
    const defaultTab = isAdmin ? 'model' : 'audit';
    const [activeTab, setActiveTab] = useState(defaultTab);

    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [hasKey, setHasKey] = useState(false);
    const [maskedKey, setMaskedKey] = useState('');
    const [models, setModels] = useState<API.AIModelInfo[]>([]);
    const [modelsLoading, setModelsLoading] = useState(false);
    const [modelsError, setModelsError] = useState('');
    const [testing, setTesting] = useState(false);
    const [testResult, setTestResult] = useState<{
        success: boolean;
        response?: string;
        error?: string;
        elapsed_ms: number;
        base_url: string;
        model: string;
    } | null>(null);

    const [promptLoading, setPromptLoading] = useState(false);
    const [promptRegistry, setPromptRegistry] = useState<API.CopilotPromptRegistry | null>(null);
    const [selectedPrompt, setSelectedPrompt] = useState<API.CopilotPromptProfile | null>(null);

    const [auditLoading, setAuditLoading] = useState(false);
    const [auditItems, setAuditItems] = useState<API.AIToolInvocation[]>([]);
    const [auditTotal, setAuditTotal] = useState(0);
    const [auditPage, setAuditPage] = useState(1);
    const [auditPageSize, setAuditPageSize] = useState(50);
    const [auditFilters, setAuditFilters] = useState<{ module?: string; tool_name?: string; status?: string }>({});
    const [selectedAudit, setSelectedAudit] = useState<API.AIToolInvocation | null>(null);

    const [triageConfig, setTriageConfig] = useState<API.AITriageConfig | null>(null);
    const [triageSaving, setTriageSaving] = useState(false);
    const [contentConfig, setContentConfig] = useState<API.ContentAnalysisConfig | null>(null);
    const [contentSaving, setContentSaving] = useState(false);
    const [sentinelConfig, setSentinelConfig] = useState<API.SentinelConfig | null>(null);
    const [sentinelSaving, setSentinelSaving] = useState(false);
    const [sentinelEvents, setSentinelEvents] = useState<API.SentinelEvent[]>([]);
    const [sentinelTotal, setSentinelTotal] = useState(0);
    const [sentinelPage, setSentinelPage] = useState(1);
    const [sentinelLoading, setSentinelLoading] = useState(false);
    const [sentinelStatusFilter, setSentinelStatusFilter] = useState<string>('');
    const [sentinelActing, setSentinelActing] = useState<number | null>(null);

    const { message } = App.useApp();

    const fetchModels = useCallback(async (overrideBaseURL?: string, overrideAPIKey?: string) => {
        setModelsLoading(true);
        setModelsError('');
        try {
            const params: { base_url?: string; api_key?: string } = {};
            if (overrideBaseURL) params.base_url = overrideBaseURL;
            if (overrideAPIKey) params.api_key = overrideAPIKey;
            const resp = await listAIModels(Object.keys(params).length > 0 ? params : undefined);
            setModels(resp.models || []);
        } catch (err: unknown) {
            setModelsError(typeof err === 'string' ? err : '获取模型列表失败');
            setModels([]);
        } finally {
            setModelsLoading(false);
        }
    }, []);

    const fetchConfig = useCallback(async () => {
        if (!isAdmin) return;
        setLoading(true);
        try {
            const cfg = await getAIConfig();
            form.setFieldsValue({
                base_url: cfg.base_url || 'https://api.openai.com/v1',
                model: cfg.model,
                api_key: '',
            });
            setHasKey(!!cfg.has_api_key);
            setMaskedKey(cfg.api_key_masked || '');
            if (cfg.has_api_key) {
                void fetchModels();
            }
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载 AI 配置失败');
        } finally {
            setLoading(false);
        }
    }, [fetchModels, form, isAdmin, message]);

    const fetchPromptRegistry = useCallback(async () => {
        setPromptLoading(true);
        try {
            setPromptRegistry(await getCopilotPromptProfiles());
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载 Copilot Prompt 失败');
        } finally {
            setPromptLoading(false);
        }
    }, [message]);

    const fetchTriageConfig = useCallback(async () => {
        if (!isAdmin) return;
        try {
            setTriageConfig(await getAITriageConfig());
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载研判开关失败');
        }
    }, [isAdmin, message]);

    const handleTriageChange = async (patch: Partial<API.AITriageConfig>) => {
        const next = { ...triageConfig, ...patch } as API.AITriageConfig;
        setTriageConfig(next);
        setTriageSaving(true);
        try {
            setTriageConfig(await updateAITriageConfig(patch));
            message.success('研判开关已保存');
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '保存研判开关失败');
            void fetchTriageConfig();
        } finally {
            setTriageSaving(false);
        }
    };

    const fetchContentConfig = useCallback(async () => {
        if (!isAdmin) return;
        try {
            setContentConfig(await getContentAnalysisConfig());
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载内容分析开关失败');
        }
    }, [isAdmin, message]);

    const handleContentChange = async (patch: Partial<API.ContentAnalysisConfig>) => {
        const next = { ...contentConfig, ...patch } as API.ContentAnalysisConfig;
        setContentConfig(next);
        setContentSaving(true);
        try {
            setContentConfig(await updateContentAnalysisConfig(patch));
            message.success('内容分析开关已保存');
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '保存内容分析开关失败');
            void fetchContentConfig();
        } finally {
            setContentSaving(false);
        }
    };

    const fetchSentinelConfig = useCallback(async () => {
        if (!isAdmin) return;
        try {
            setSentinelConfig(await getSentinelConfig());
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载哨兵配置失败');
        }
    }, [isAdmin, message]);

    const handleSentinelChange = async (patch: Partial<API.SentinelConfig>) => {
        const next = { ...sentinelConfig, ...patch } as API.SentinelConfig;
        setSentinelConfig(next);
        setSentinelSaving(true);
        try {
            setSentinelConfig(await updateSentinelConfig(patch));
            message.success('哨兵配置已保存');
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '保存哨兵配置失败');
            void fetchSentinelConfig();
        } finally {
            setSentinelSaving(false);
        }
    };

    const fetchSentinelEvents = useCallback(async (page: number, status: string) => {
        setSentinelLoading(true);
        try {
            const resp = await listSentinelEvents({
                page,
                page_size: 20,
                ...(status ? { status } : {}),
            });
            setSentinelEvents(resp.items || []);
            setSentinelTotal(resp.total || 0);
            setSentinelPage(page);
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载哨兵事件失败');
        } finally {
            setSentinelLoading(false);
        }
    }, [message]);

    const handleSentinelExecute = async (row: API.SentinelEvent) => {
        setSentinelActing(row.ID);
        try {
            await executeSentinelEvent(row.ID);
            message.success('已执行建议动作');
            void fetchSentinelEvents(sentinelPage, sentinelStatusFilter);
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '执行失败');
        } finally {
            setSentinelActing(null);
        }
    };

    const handleSentinelDismiss = async (row: API.SentinelEvent) => {
        setSentinelActing(row.ID);
        try {
            await dismissSentinelEvent(row.ID);
            message.success('已忽略该事件');
            void fetchSentinelEvents(sentinelPage, sentinelStatusFilter);
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '忽略失败');
        } finally {
            setSentinelActing(null);
        }
    };

    const fetchAudit = useCallback(async (
        page: number,
        pageSize: number,
        filters: { module?: string; tool_name?: string; status?: string },
    ) => {
        setAuditLoading(true);
        try {
            const normalized = Object.fromEntries(
                Object.entries(filters).filter(([, value]) => typeof value === 'string' && value.trim() !== ''),
            ) as { module?: string; tool_name?: string; status?: string };
            const resp = await listAIToolInvocations({
                ...normalized,
                limit: pageSize,
                offset: (page - 1) * pageSize,
            });
            setAuditItems(resp.items || []);
            setAuditTotal(resp.total || 0);
            setAuditPage(page);
            setAuditPageSize(pageSize);
            setAuditFilters(normalized);
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '加载 Copilot 审计失败');
        } finally {
            setAuditLoading(false);
        }
    }, [message]);

    useEffect(() => {
        if (isAdmin) {
            void fetchConfig();
            void fetchSentinelConfig();
            void fetchSentinelEvents(1, 'open');
        }
        void fetchPromptRegistry();
        void fetchAudit(1, 50, {});
        void fetchTriageConfig();
        void fetchContentConfig();
    }, [
        fetchAudit,
        fetchConfig,
        fetchContentConfig,
        fetchPromptRegistry,
        fetchSentinelConfig,
        fetchSentinelEvents,
        fetchTriageConfig,
        isAdmin,
    ]);

    const handleFetchModels = () => {
        const baseURL = form.getFieldValue('base_url');
        const apiKey = form.getFieldValue('api_key');
        void fetchModels(baseURL || undefined, apiKey || undefined);
    };

    const handleSave = async () => {
        const values = await form.validateFields();
        const payload: API.AIConfig = { base_url: values.base_url, model: values.model };
        if (values.api_key?.trim()) {
            payload.api_key = values.api_key.trim();
        }
        setSaving(true);
        try {
            const cfg = await saveAIConfig(payload);
            form.setFieldsValue({ base_url: cfg.base_url, model: cfg.model, api_key: '' });
            setHasKey(!!cfg.has_api_key);
            setMaskedKey(cfg.api_key_masked || '');
            message.success('AI 配置已保存');
            if (cfg.has_api_key) {
                void fetchModels();
            }
        } catch (err: unknown) {
            message.error(typeof err === 'string' ? err : '保存 AI 配置失败');
        } finally {
            setSaving(false);
        }
    };

    const handleTest = async () => {
        setTesting(true);
        setTestResult(null);
        try {
            setTestResult(await testAIConnection());
        } catch (err: unknown) {
            setTestResult({
                success: false,
                error: typeof err === 'string' ? err : '连接测试失败',
                elapsed_ms: 0,
                base_url: form.getFieldValue('base_url') || '',
                model: form.getFieldValue('model') || '',
            });
        } finally {
            setTesting(false);
        }
    };

    const promptProfiles = useMemo(() => {
        if (!promptRegistry) return [];
        return [promptRegistry.default, ...promptRegistry.profiles];
    }, [promptRegistry]);

    const tabItems = [
        ...(isAdmin ? [{
            key: 'model',
            label: <span><RobotOutlined /> 模型配置</span>,
            children: (
                <AIModelConfigTab
                    form={form}
                    hasKey={hasKey}
                    maskedKey={maskedKey}
                    loading={loading}
                    saving={saving}
                    testing={testing}
                    models={models}
                    modelsLoading={modelsLoading}
                    modelsError={modelsError}
                    testResult={testResult}
                    triageConfig={triageConfig}
                    triageSaving={triageSaving}
                    onTriageConfigChange={setTriageConfig}
                    onSaveTriagePatch={(patch) => void handleTriageChange(patch)}
                    contentConfig={contentConfig}
                    contentSaving={contentSaving}
                    onSaveContentPatch={(patch) => void handleContentChange(patch)}
                    onRefresh={() => void fetchConfig()}
                    onTest={() => void handleTest()}
                    onSave={() => void handleSave()}
                    onFetchModels={handleFetchModels}
                />
            ),
        }] : []),
        ...(isAdmin ? [{
            key: 'sentinel',
            label: <span><SecurityScanOutlined /> 扫描对抗哨兵</span>,
            children: (
                <AISentinelTab
                    sentinelConfig={sentinelConfig}
                    sentinelSaving={sentinelSaving}
                    onSentinelConfigChange={setSentinelConfig}
                    onSaveSentinelPatch={(patch) => void handleSentinelChange(patch)}
                    sentinelEvents={sentinelEvents}
                    sentinelTotal={sentinelTotal}
                    sentinelPage={sentinelPage}
                    sentinelLoading={sentinelLoading}
                    sentinelStatusFilter={sentinelStatusFilter}
                    sentinelActing={sentinelActing}
                    onFilterChange={(status) => {
                        setSentinelStatusFilter(status);
                        void fetchSentinelEvents(1, status);
                    }}
                    onPageChange={(page) => void fetchSentinelEvents(page, sentinelStatusFilter)}
                    onRefresh={() => void fetchSentinelEvents(sentinelPage, sentinelStatusFilter)}
                    onExecute={(row) => void handleSentinelExecute(row)}
                    onDismiss={(row) => void handleSentinelDismiss(row)}
                />
            ),
        }] : []),
        {
            key: 'prompt',
            label: <span><FileTextOutlined /> Copilot Prompt</span>,
            children: (
                <AIPromptRegistryTab
                    promptRegistry={promptRegistry}
                    promptProfiles={promptProfiles}
                    promptLoading={promptLoading}
                    onRefresh={() => void fetchPromptRegistry()}
                    onSelectPrompt={setSelectedPrompt}
                />
            ),
        },
        {
            key: 'audit',
            label: <span><AuditOutlined /> 工具审计</span>,
            children: (
                <AIAuditTab
                    auditForm={auditForm}
                    auditLoading={auditLoading}
                    auditItems={auditItems}
                    auditTotal={auditTotal}
                    auditPage={auditPage}
                    auditPageSize={auditPageSize}
                    auditFilters={auditFilters}
                    onFetchAudit={(page, pageSize, filters) => void fetchAudit(page, pageSize, filters)}
                    onSelectAudit={setSelectedAudit}
                />
            ),
        },
    ];

    return (
        <div style={{ position: 'relative', overflow: 'hidden' }}>
            <NetworkCanvas color="#6366f1" count={25} speed={0.12} linkDist={90} />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, position: 'relative', zIndex: 1 }}>
                <Space>
                    <RobotOutlined style={{ color: '#6366f1' }} />
                    <Text strong>AI Copilot 管理</Text>
                    <Tag color={isAdmin ? 'gold' : 'blue'}>{isAdmin ? 'admin' : 'operator'}</Tag>
                </Space>
                {!isAdmin && <Text type="secondary">模型连接配置仅管理员可见；当前可管理 Prompt 与自己的审计记录。</Text>}
            </div>

            <div style={{ position: 'relative', zIndex: 1 }}>
                <Tabs activeKey={activeTab} onChange={setActiveTab} items={tabItems} />
            </div>

            <AIConfigDetailDrawers
                selectedPrompt={selectedPrompt}
                onClosePrompt={() => setSelectedPrompt(null)}
                selectedAudit={selectedAudit}
                onCloseAudit={() => setSelectedAudit(null)}
            />
        </div>
    );
};

export default AIConfig;
