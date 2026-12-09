import { useCallback, useState } from 'react';
import { App } from 'antd';
import { getAssetLineage, revealCredentialFinding } from '../../services/api';
import { getCurrentUserRole } from '../../utils/auth';
import { getOptionalActiveProjectId } from '../../utils/session';
import { showRevealedCredentialModal } from './TaskResultsDrawers';

export function useTaskResultDrawers() {
    const { modal, message } = App.useApp();
    const [selectedVuln, setSelectedVuln] = useState<API.Vulnerability | null>(null);
    const [drawerOpen, setDrawerOpen] = useState(false);
    const [lineageDrawerOpen, setLineageDrawerOpen] = useState(false);
    const [lineageNodes, setLineageNodes] = useState<API.AssetLineageNode[]>([]);
    const [lineageComplete, setLineageComplete] = useState(true);
    const [lineageMessage, setLineageMessage] = useState('');
    const [lineageLoading, setLineageLoading] = useState(false);
    const [lineageTitle, setLineageTitle] = useState('');

    const isAdmin = getCurrentUserRole() === 'admin';
    const revealCredential = useCallback(
        async (findingId: string) => {
            try {
                const secret = await revealCredentialFinding(findingId);
                showRevealedCredentialModal(modal, secret);
            } catch (error) {
                message.error(typeof error === 'string' ? error : '凭据揭示失败');
            }
        },
        [modal, message],
    );

    const openAssetLineage = async (asset: API.Asset) => {
        const projectId = getOptionalActiveProjectId();
        if (!projectId) return;
        setLineageTitle(asset.Target);
        setLineageNodes([]);
        setLineageComplete(true);
        setLineageMessage('');
        setLineageDrawerOpen(true);
        setLineageLoading(true);
        try {
            const res = await getAssetLineage(projectId, asset.ID);
            setLineageNodes(res.nodes || []);
            setLineageComplete(res.complete !== false);
            setLineageMessage(res.message || '');
        } catch {
            setLineageNodes([]);
            setLineageComplete(false);
            setLineageMessage('溯源接口请求失败，无法确认 RootTask 原始输入');
        } finally {
            setLineageLoading(false);
        }
    };

    return {
        selectedVuln,
        drawerOpen,
        lineageDrawerOpen,
        lineageNodes,
        lineageComplete,
        lineageMessage,
        lineageLoading,
        lineageTitle,
        isAdmin,
        setSelectedVuln,
        setDrawerOpen,
        setLineageDrawerOpen,
        revealCredential,
        openAssetLineage,
    };
}
