import { Alert } from 'antd';
import React from 'react';
import { Descriptions, Divider, Drawer, Empty, Space, Spin, Steps, Tag, Typography } from 'antd';
import type { HookAPI as ModalHookAPI } from 'antd/es/modal/useModal';
import {
    BugOutlined,
    CloudDownloadOutlined,
    GlobalOutlined,
    LinkOutlined,
    LockOutlined,
    NodeIndexOutlined,
    PartitionOutlined,
    ScanOutlined,
    SendOutlined,
} from '@ant-design/icons';
import dayjs from 'dayjs';
import VulnAITriagePanel from '../../components/VulnAITriagePanel';
import { getSeverityColor, getSeverityTitle } from '../../constants/severity';
import { parseReferences } from './taskResultsHelpers';

const { Text } = Typography;

export function showRevealedCredentialModal(
    modal: Pick<ModalHookAPI, 'confirm'>,
    secret: { username: string; password: string },
) {
    modal.confirm({
        title: '已审计揭示凭据',
        icon: <LockOutlined />,
        okText: '关闭',
        cancelButtonProps: { style: { display: 'none' } },
        content: (
            <Space direction="vertical">
                <Text>用户名：<Text code copyable>{secret.username}</Text></Text>
                <Text>密码：<Text code copyable>{secret.password}</Text></Text>
                <Text type="secondary">本次揭示已写入审计记录，请按最小权限使用。</Text>
            </Space>
        ),
    });
}

export interface VulnDetailDrawerProps {
    open: boolean;
    vuln: API.Vulnerability | null;
    onClose: () => void;
    onTriageChanged: () => void;
}

export const VulnDetailDrawer: React.FC<VulnDetailDrawerProps> = ({
    open,
    vuln,
    onClose,
    onTriageChanged,
}) => {
    const references = parseReferences(vuln?.Reference);
    return (
        <Drawer
            title={
                <Space>
                    <BugOutlined style={{ color: getSeverityColor(vuln?.Severity) }} />
                    <span>漏洞详情</span>
                    {vuln && <Tag color={getSeverityColor(vuln.Severity)}>{getSeverityTitle(vuln.Severity)}</Tag>}
                </Space>
            }
            open={open}
            onClose={onClose}
            width={860}
            destroyOnClose
        >
            {vuln && (
                <div>
                    <Descriptions column={2} bordered size="small">
                        <Descriptions.Item label="插件 / 模板" span={2}>
                            <Text strong copyable>{vuln.Plugin}</Text>
                        </Descriptions.Item>
                        <Descriptions.Item label="目标">
                            <Text copyable style={{ fontFamily: 'monospace' }}>{vuln.Target}</Text>
                        </Descriptions.Item>
                        <Descriptions.Item label="危害等级">
                            <Tag color={getSeverityColor(vuln.Severity)}>
                                {getSeverityTitle(vuln.Severity)}
                            </Tag>
                        </Descriptions.Item>
                        {vuln.MatchedAt && (
                            <Descriptions.Item label="匹配位置" span={2}>
                                <a href={vuln.MatchedAt} target="_blank" rel="noopener noreferrer">
                                    <LinkOutlined /> {vuln.MatchedAt}
                                </a>
                            </Descriptions.Item>
                        )}
                        <Descriptions.Item label="发现时间" span={2}>
                            {vuln.CreatedAt ? dayjs(vuln.CreatedAt).format('YYYY-MM-DD HH:mm:ss') : '-'}
                        </Descriptions.Item>
                    </Descriptions>

                    <VulnAITriagePanel vuln={vuln} onChanged={onTriageChanged} />

                    {vuln.Description && (
                        <>
                            <Divider orientation="left" style={{ fontSize: 13 }}>漏洞描述</Divider>
                            <div
                                style={{
                                    background: '#f8fafc',
                                    border: '1px solid #e2e8f0',
                                    borderRadius: 8,
                                    padding: '12px 16px',
                                    whiteSpace: 'pre-wrap',
                                    fontSize: 13,
                                    lineHeight: 1.6,
                                    color: '#334155',
                                }}
                            >
                                {vuln.Description}
                            </div>
                        </>
                    )}

                    {references.length > 0 && (
                        <>
                            <Divider orientation="left" style={{ fontSize: 13 }}>参考链接</Divider>
                            <ul style={{ paddingLeft: 20 }}>
                                {references.map((ref, i) => (
                                    <li key={i} style={{ marginBottom: 4 }}>
                                        <a href={ref} target="_blank" rel="noopener noreferrer" style={{ fontSize: 13 }}>
                                            {ref}
                                        </a>
                                    </li>
                                ))}
                            </ul>
                        </>
                    )}

                    {(vuln.Request || vuln.Response) && (
                        <>
                            <Divider orientation="left" style={{ fontSize: 13 }}>
                                <SendOutlined /> 请求 / <CloudDownloadOutlined /> 响应
                            </Divider>
                            <div style={{ display: 'flex', gap: 12 }}>
                                <div style={{ flex: 1, minWidth: 0 }}>
                                    <div
                                        style={{
                                            background: '#0f172a',
                                            color: '#4ade80',
                                            borderRadius: '8px 8px 0 0',
                                            padding: '8px 12px',
                                            fontSize: 12,
                                            fontWeight: 600,
                                            display: 'flex',
                                            alignItems: 'center',
                                            gap: 6,
                                        }}
                                    >
                                        <SendOutlined /> Request
                                    </div>
                                    <pre
                                        style={{
                                            background: '#1e293b',
                                            color: '#e2e8f0',
                                            margin: 0,
                                            padding: 12,
                                            borderRadius: '0 0 8px 8px',
                                            fontSize: 12,
                                            lineHeight: 1.5,
                                            fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
                                            whiteSpace: 'pre-wrap',
                                            wordBreak: 'break-all',
                                            maxHeight: 400,
                                            overflow: 'auto',
                                            border: '1px solid #334155',
                                            borderTop: 'none',
                                        }}
                                    >
                                        {vuln.Request || '(无请求数据)'}
                                    </pre>
                                </div>
                                <div style={{ flex: 1, minWidth: 0 }}>
                                    <div
                                        style={{
                                            background: '#0f172a',
                                            color: '#fb923c',
                                            borderRadius: '8px 8px 0 0',
                                            padding: '8px 12px',
                                            fontSize: 12,
                                            fontWeight: 600,
                                            display: 'flex',
                                            alignItems: 'center',
                                            gap: 6,
                                        }}
                                    >
                                        <CloudDownloadOutlined /> Response
                                    </div>
                                    <pre
                                        style={{
                                            background: '#1e293b',
                                            color: '#e2e8f0',
                                            margin: 0,
                                            padding: 12,
                                            borderRadius: '0 0 8px 8px',
                                            fontSize: 12,
                                            lineHeight: 1.5,
                                            fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
                                            whiteSpace: 'pre-wrap',
                                            wordBreak: 'break-all',
                                            maxHeight: 400,
                                            overflow: 'auto',
                                            border: '1px solid #334155',
                                            borderTop: 'none',
                                        }}
                                    >
                                        {vuln.Response || '(无响应数据)'}
                                    </pre>
                                </div>
                            </div>
                        </>
                    )}

                    {vuln.Payload && (
                        <>
                            <Divider orientation="left" style={{ fontSize: 13 }}>原始 Payload</Divider>
                            <pre
                                style={{
                                    background: '#f1f5f9',
                                    border: '1px solid #e2e8f0',
                                    borderRadius: 8,
                                    padding: 12,
                                    fontSize: 11,
                                    maxHeight: 200,
                                    overflow: 'auto',
                                    whiteSpace: 'pre-wrap',
                                    wordBreak: 'break-all',
                                }}
                            >
                                {(() => {
                                    try {
                                        return JSON.stringify(JSON.parse(vuln.Payload), null, 2);
                                    } catch {
                                        return vuln.Payload;
                                    }
                                })()}
                            </pre>
                        </>
                    )}
                </div>
            )}
        </Drawer>
    );
};

export interface AssetLineageDrawerProps {
    open: boolean;
    loading: boolean;
    title: string;
    nodes: API.AssetLineageNode[];
    complete: boolean;
    message: string;
    onClose: () => void;
}

export const AssetLineageDrawer: React.FC<AssetLineageDrawerProps> = ({
    open,
    loading,
    title,
    nodes,
    complete,
    message,
    onClose,
}) => (
    <Drawer
        title={
            <Space>
                <PartitionOutlined style={{ color: '#1677ff' }} />
                <span>资产溯源</span>
                {title && <Text type="secondary" style={{ fontSize: 12, fontFamily: 'monospace' }}>{title}</Text>}
            </Space>
        }
        open={open}
        onClose={onClose}
        width={480}
        destroyOnClose
    >
        <Spin spinning={loading}>
            {!complete && (
                <Alert type="warning" showIcon message="链路不完整"
                    description={message || '起点未匹配 RootTask 原始输入；以下仅为已发现的下游节点。'}
                    style={{ marginBottom: 16 }} />
            )}
            {nodes.length === 0 && !loading ? (
                <Empty description="暂无链路数据（仅新扫描产生的资产含溯源信息）" />
            ) : (
                <Steps
                    direction="vertical"
                    current={nodes.length - 1}
                    items={nodes.map((node, index) => {
                        const isLast = index === nodes.length - 1;
                        const icon =
                            node.node_type === 'input'
                                ? <NodeIndexOutlined />
                                : node.node_type === 'vulnerability'
                                  ? <BugOutlined />
                                  : node.node_type === 'fingerprint'
                                    ? <ScanOutlined />
                                    : <GlobalOutlined />;
                        const stepTitle = node.node_type === 'input' ? '扫描起点' : (node.stage || node.node_type);
                        return {
                            icon,
                            title: (
                                <Text strong={isLast} style={{ fontSize: 13 }}>
                                    {stepTitle}
                                </Text>
                            ),
                            description: node.target ? (
                                <Text copyable={{ text: node.target }} style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}>
                                    {node.target}
                                </Text>
                            ) : (
                                <Text type="secondary" style={{ fontSize: 12 }}>原始扫描输入</Text>
                            ),
                        };
                    })}
                />
            )}
        </Spin>
    </Drawer>
);
