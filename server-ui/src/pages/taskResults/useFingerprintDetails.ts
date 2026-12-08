import { useCallback, useState } from 'react';
import { getFingerprintGroupTargets, getFingerprintTargetEvidence } from '../../services/api';
import { getOptionalActiveProjectId } from '../../utils/session';
import { DEFAULT_RESULT_PAGE_SIZE, type FingerprintSource, type ResultPageState } from '../../utils/taskResultTabs';

type FingerprintTargetPage = ResultPageState & { items: API.FingerprintGroupTarget[]; loading: boolean };
const emptyFingerprintTargetPage = (page = 1, pageSize = DEFAULT_RESULT_PAGE_SIZE): FingerprintTargetPage => ({
    items: [],
    current: page,
    pageSize,
    total: 0,
    loading: false,
});

export function useFingerprintDetails(taskId: string | undefined, fingerprintSearch: string, fingerprintSource: '' | FingerprintSource) {
    const [expandedFingerprintProducts, setExpandedFingerprintProducts] = useState<string[]>([]);
    const [fingerprintTargetPages, setFingerprintTargetPages] = useState<Record<string, FingerprintTargetPage>>({});
    const [fingerprintEvidence, setFingerprintEvidence] = useState<Record<number, string>>({});
    const [fingerprintEvidenceLoading, setFingerprintEvidenceLoading] = useState<Record<number, boolean>>({});
    const resetFingerprintDetails = useCallback(() => {
        setExpandedFingerprintProducts([]);
        setFingerprintTargetPages({});
        setFingerprintEvidence({});
        setFingerprintEvidenceLoading({});
    }, []);

    const fetchFingerprintTargets = useCallback(async (productName: string, page: number, pageSize = DEFAULT_RESULT_PAGE_SIZE) => {
        const projectId = getOptionalActiveProjectId();
        setFingerprintTargetPages((prev) => ({
            ...prev,
            [productName]: {
                ...(prev[productName] || emptyFingerprintTargetPage(page, pageSize)),
                current: page,
                pageSize,
                loading: true,
            },
        }));
        try {
            const res = await getFingerprintGroupTargets({
                taskId,
                projectId,
                productName,
                page,
                pageSize,
                search: fingerprintSearch.trim() || undefined,
                source: fingerprintSource || undefined,
            });
            setFingerprintTargetPages((prev) => ({
                ...prev,
                [productName]: {
                    items: res.items || [],
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.total || 0,
                    loading: false,
                },
            }));
        } catch (error) {
            console.error('Failed to fetch fingerprint targets:', error);
            setFingerprintTargetPages((prev) => ({
                ...prev,
                [productName]: emptyFingerprintTargetPage(page, pageSize),
            }));
        }
    }, [fingerprintSearch, fingerprintSource, taskId]);

    const loadFingerprintEvidence = useCallback(async (id: number) => {
        if (!id || fingerprintEvidence[id] !== undefined || fingerprintEvidenceLoading[id]) return;
        const projectId = getOptionalActiveProjectId();
        setFingerprintEvidenceLoading((prev) => ({ ...prev, [id]: true }));
        try {
            const res = await getFingerprintTargetEvidence(id, { taskId, projectId });
            setFingerprintEvidence((prev) => ({ ...prev, [id]: res.Evidence || '' }));
        } catch (error) {
            console.error('Failed to fetch fingerprint evidence:', error);
            setFingerprintEvidence((prev) => ({ ...prev, [id]: '' }));
        } finally {
            setFingerprintEvidenceLoading((prev) => ({ ...prev, [id]: false }));
        }
    }, [fingerprintEvidence, fingerprintEvidenceLoading, taskId]);

    const toggleFingerprintGroup = useCallback((productName: string, expanded: boolean) => {
        setExpandedFingerprintProducts((keys) => {
            if (expanded) return keys.includes(productName) ? keys : [...keys, productName];
            return keys.filter((key) => key !== productName);
        });
        if (expanded && !fingerprintTargetPages[productName]) {
            void fetchFingerprintTargets(productName, 1);
        }
    }, [fetchFingerprintTargets, fingerprintTargetPages]);

    return {
        expandedFingerprintProducts, fingerprintTargetPages, fingerprintEvidence, fingerprintEvidenceLoading,
        fetchFingerprintTargets, loadFingerprintEvidence, toggleFingerprintGroup, resetFingerprintDetails,
    };
}
