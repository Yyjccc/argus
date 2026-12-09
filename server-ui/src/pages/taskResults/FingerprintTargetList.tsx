import { Button, Pagination, Popover, Space, Spin, Tag, Typography } from 'antd';
import { fingerprintSourceColor, fingerprintSourceLabel } from '../../utils/taskResultTabs';
import type { useFingerprintDetails } from './useFingerprintDetails';

interface FingerprintTargetListProps {
    productName: string;
    details: ReturnType<typeof useFingerprintDetails>;
    handleViewAssets: (target: string) => void;
    handleViewVulns: (target: string) => void;
}

const { Text } = Typography;

export function FingerprintTargetList({ productName, details, handleViewAssets, handleViewVulns }: FingerprintTargetListProps) {
    const { fingerprintTargetPages, fingerprintEvidence, fingerprintEvidenceLoading, fetchFingerprintTargets, loadFingerprintEvidence } = details;
    const page = fingerprintTargetPages[productName];
    if (!page || page.loading) {
        return <div style={{ padding: '12px 0' }}><Spin size="small" /> 加载目标…</div>;
    }
    if (page.items.length === 0) {
        return <Text type="secondary">暂无目标</Text>;
    }
    return (
        <Space direction="vertical" size={8} style={{ width: '100%' }}>
            <div style={{ display: 'grid', gap: 6 }}>
                {page.items.map((target, index) => {
                    const displayURL = target.MatchedURL || target.Target;
                    const evidenceText = target.ID ? fingerprintEvidence[target.ID] : target.Evidence;
                    const evidenceLoading = !!(target.ID && fingerprintEvidenceLoading[target.ID]);
                    return (
                        <Space key={`${target.ID || displayURL}-${index}`} size={6} wrap>
                            <Text
                                copyable={{ text: displayURL }}
                                style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                            >
                                {displayURL}
                            </Text>
                            {target.Source && (
                                <Tag color={fingerprintSourceColor(target.Source)} style={{ margin: 0, fontSize: 11 }}>
                                    {fingerprintSourceLabel(target.Source, target.SourceLabel)}
                                </Tag>
                            )}
                            {target.RuleName && target.RuleName !== 'Finger' && target.RuleName !== 'Active-Finger' && (
                                <Tag color="default">{target.RuleName}</Tag>
                            )}
                            {(target.HasEvidence || target.Evidence) && (
                                <Popover
                                    content={
                                        evidenceLoading
                                            ? <Spin size="small" />
                                            : <pre style={{ maxWidth: 520, maxHeight: 320, overflow: 'auto', fontSize: 11, margin: 0 }}>{evidenceText || '暂无证据'}</pre>
                                    }
                                    title="匹配证据"
                                    trigger="click"
                                    onOpenChange={(open) => {
                                        if (open && target.ID && evidenceText === undefined) {
                                            void loadFingerprintEvidence(target.ID);
                                        }
                                    }}
                                >
                                    <Tag color="geekblue" style={{ cursor: 'pointer', margin: 0, fontSize: 11 }}>证据</Tag>
                                </Popover>
                            )}
                            <Button type="link" size="small" style={{ padding: 0 }} onClick={() => handleViewAssets(target.Target)}>看资产</Button>
                            <Button type="link" size="small" style={{ padding: 0 }} onClick={() => handleViewVulns(target.Target)}>看漏洞</Button>
                        </Space>
                    );
                })}
            </div>
            <Pagination
                size="small"
                current={page.current}
                pageSize={page.pageSize}
                total={page.total}
                showSizeChanger
                pageSizeOptions={['10', '20', '50', '100']}
                showTotal={(total) => `共 ${total} 条`}
                onChange={(nextPage, nextSize) => fetchFingerprintTargets(productName, nextPage, nextSize)}
            />
        </Space>
    );
}
