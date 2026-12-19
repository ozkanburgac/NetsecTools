import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  ExternalLink,
  Eye,
  Globe,
  Info,
  Layers,
  Loader2,
  Plus,
  RefreshCw,
  Save,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import IocBatchQuerySection, {
  type BatchIocLookupResponse,
  type IocBatchLookupResponse,
} from './IocBatchQuerySection';
import IocTagEditor, {
  ASSIGNABLE_SEVERITIES,
  SeverityLevelSelector,
  type AssignableSeverity,
} from './IocTagEditor';
import IocThreatFeedSyncCard from './IocThreatFeedSyncCard';

export type IocType = 'ip' | 'domain' | 'url' | 'hash' | 'cve' | 'email';
export type IocVerdict = 'Malicious' | 'Suspicious' | 'Benign' | 'Unknown';
export type IocSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

interface IocSourceFinding {
  name: string;
  channel: 'Internet' | 'Google' | 'AI' | 'Local DB';
  status: 'hit' | 'clean' | 'info' | 'unavailable' | 'error';
  summary: string;
  url?: string | null;
}

interface IocGroundingLink {
  title: string;
  uri: string;
  domain: string;
}

interface IocRecord {
  id: string;
  indicator: string;
  type: IocType;
  verdict: IocVerdict;
  severity: IocSeverity;
  confidence: number;
  malwareFamily: string;
  threatActor: string;
  mitreTechniques: string[];
  tags: string[];
  summary: string;
  technicalDetails: Record<string, string>;
  sources: IocSourceFinding[];
  groundingLinks: IocGroundingLink[];
  recommendations: string[];
  relatedIndicators: string[];
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
  notes: string;
}

interface IocLookupResponse {
  indicator: string;
  normalizedIndicator: string;
  type: IocType;
  queriedAt: string;
  modesExecuted: { internet: boolean; google: boolean; ai: boolean };
  matchedInDatabase: boolean;
  databaseRecordId: string | null;
  result: IocRecord;
  searchQueries: string[];
  aiModel: string | null;
  aiError: string | null;
}

interface IocDatabaseViewProps {
  initialTarget?: string | null;
  onPivotTool?: (tool: string, target: string) => void;
}

const IOC_TYPE_LABELS: Record<IocType, string> = {
  ip: 'IP Address',
  domain: 'Domain',
  url: 'URL',
  hash: 'File Hash',
  cve: 'CVE',
  email: 'Email',
};

const QUICK_SAMPLE_IOCS: Array<{ label: string; value: string; type: IocType }> = [
  { label: 'CVE-2021-44228', value: 'CVE-2021-44228', type: 'cve' },
  { label: '185.220.101.5', value: '185.220.101.5', type: 'ip' },
  { label: '8.8.8.8', value: '8.8.8.8', type: 'ip' },
  {
    label: 'EICAR SHA-256',
    value: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    type: 'hash',
  },
];

function detectClientIocType(raw: string): IocType | null {
  const val = raw
    .trim()
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]/g, '@');
  if (!val) return null;
  if (/^CVE-\d{4}-\d{4,7}$/i.test(val)) return 'cve';
  if (/^[a-fA-F0-9]{32}$/.test(val) || /^[a-fA-F0-9]{40}$/.test(val) || /^[a-fA-F0-9]{64}$/.test(val)) {
    return 'hash';
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val)) return 'email';
  if (/^https?:\/\//i.test(val)) return 'url';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) return 'ip';
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}$/.test(val)) return 'domain';
  if (val.includes('/') && val.includes('.')) return 'url';
  return 'domain';
}

function defangText(indicator: string, type: IocType): string {
  if (type === 'hash' || type === 'cve') return indicator;
  return indicator
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}

function isSafeExternalUrl(raw?: string | null): raw is string {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function formatDateShort(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getVerdictBadgeClass(verdict: IocVerdict): string {
  if (verdict === 'Malicious') return 'bg-red-500/12 text-red-600 dark:text-red-400 border-red-500/30';
  if (verdict === 'Suspicious') return 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/30';
  if (verdict === 'Benign') return 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 border-emerald-500/30';
  return 'bg-zinc-500/10 text-zinc-600 dark:text-zinc-300 border-zinc-400/30';
}

function getSeverityBadgeClass(severity: IocSeverity): string {
  if (severity === 'Critical') return 'bg-red-600/15 text-red-600 dark:text-red-400 border-red-500/35';
  if (severity === 'High') return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/35';
  if (severity === 'Medium') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35';
  if (severity === 'Low') return 'bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/35';
  return 'bg-zinc-500/10 text-zinc-600 dark:text-zinc-400 border-zinc-400/25';
}

export default function IocDatabaseView({ initialTarget, onPivotTool }: IocDatabaseViewProps) {
  const { showToast } = useToast();

  // Query Console State
  const [queryMode, setQueryMode] = useState<'single' | 'batch'>('single');
  const [queryInput, setQueryInput] = useState(initialTarget || '');
  const [useInternet, setUseInternet] = useState(true);
  const [useGoogle, setUseGoogle] = useState(true);
  const [useAi, setUseAi] = useState(true);
  const [isQuerying, setIsQuerying] = useState(false);
  const [lookupResult, setLookupResult] = useState<IocLookupResponse | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [isSavingLookup, setIsSavingLookup] = useState(false);

  // Batch Query State
  const [batchText, setBatchText] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [batchAutoSave, setBatchAutoSave] = useState(false);
  const [isBatchQuerying, setIsBatchQuerying] = useState(false);
  const [batchResult, setBatchResult] = useState<IocBatchLookupResponse | null>(null);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [isSavingBatchAll, setIsSavingBatchAll] = useState(false);
  const [savingBatchRowKey, setSavingBatchRowKey] = useState<string | null>(null);

  // Known IOC Database Directory State
  const [records, setRecords] = useState<IocRecord[]>([]);
  const [loadingRecords, setLoadingRecords] = useState(true);
  const [dbSearch, setDbSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | IocType>('all');
  const [verdictFilter, setVerdictFilter] = useState<'all' | IocVerdict>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | AssignableSeverity>('all');
  const [tagFilter, setTagFilter] = useState<string>('all');
  const [defangDisplay, setDefangDisplay] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [updatingRowSeverityId, setUpdatingRowSeverityId] = useState<string | null>(null);

  // Selected IOC Detail Modal State
  const [selectedRecord, setSelectedRecord] = useState<IocRecord | null>(null);
  const [severityDraft, setSeverityDraft] = useState<IocSeverity>('Medium');
  const [tagsDraft, setTagsDraft] = useState<string[]>([]);
  const [notesDraft, setNotesDraft] = useState('');
  const [savingNotes, setSavingNotes] = useState(false);

  // Add Custom Indicator Form State
  const [isAddOpen, setIsAddOpen] = useState(false);
  const [newIndicator, setNewIndicator] = useState('');
  const [newVerdict, setNewVerdict] = useState<IocVerdict>('Suspicious');
  const [newSeverity, setNewSeverity] = useState<AssignableSeverity>('Medium');
  const [newMalwareFamily, setNewMalwareFamily] = useState('');
  const [newCustomTags, setNewCustomTags] = useState<string[]>([]);
  const [newSummary, setNewSummary] = useState('');
  const [savingManual, setSavingManual] = useState(false);

  const detectedInputType = useMemo(() => detectClientIocType(queryInput), [queryInput]);

  const fetchRecords = useCallback(async () => {
    setLoadingRecords(true);
    try {
      const resp = await fetch('/api/ioc/records');
      if (!resp.ok) throw new Error('Failed to load IOC database');
      const data = await resp.json();
      setRecords(Array.isArray(data.records) ? data.records : []);
    } catch (err: any) {
      showToast(err?.message || 'Unable to load IOC database records', 'error');
    } finally {
      setLoadingRecords(false);
    }
  }, [showToast]);

  useEffect(() => {
    fetchRecords();
  }, [fetchRecords]);

  useEffect(() => {
    if (initialTarget && initialTarget.trim()) {
      setQueryInput(initialTarget.trim());
    }
  }, [initialTarget]);

  const handleRunLookup = async (overrideIndicator?: string) => {
    const target = (overrideIndicator !== undefined ? overrideIndicator : queryInput).trim();
    if (!target) {
      setLookupError('Enter an IP address, domain, URL, file hash, CVE, or email indicator.');
      return;
    }
    if (!useInternet && !useGoogle && !useAi) {
      setLookupError('Enable at least one query source (Internet, Google Search, or AI).');
      return;
    }

    if (overrideIndicator !== undefined) {
      setQueryInput(target);
    }

    setIsQuerying(true);
    setLookupError(null);
    try {
      const resp = await fetch('/api/ioc/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          indicator: target,
          type: 'auto',
          modes: {
            internet: useInternet,
            google: useGoogle,
            ai: useAi,
          },
          saveToDatabase: false,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'IOC lookup failed');
      }
      setLookupResult(data as IocLookupResponse);
      showToast(`IOC lookup completed for ${data.normalizedIndicator}`, 'success');
    } catch (err: any) {
      const msg = err?.message || 'Failed to query IOC intelligence sources.';
      setLookupError(msg);
      showToast(msg, 'error');
    } finally {
      setIsQuerying(false);
    }
  };

  const handleSaveLookupToDatabase = async () => {
    if (!lookupResult || isSavingLookup) return;
    setIsSavingLookup(true);
    try {
      const resp = await fetch('/api/ioc/records', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(lookupResult.result),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to save IOC');
      const saved: IocRecord = data.record;
      setLookupResult((prev) =>
        prev
          ? {
              ...prev,
              matchedInDatabase: true,
              databaseRecordId: saved.id,
              result: saved,
            }
          : prev
      );
      setRecords((prev) => {
        const filtered = prev.filter((r) => r.id !== saved.id && r.indicator !== saved.indicator);
        return [saved, ...filtered];
      });
      showToast(`Saved "${saved.indicator}" to IOC Database.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save IOC record.', 'error');
    } finally {
      setIsSavingLookup(false);
    }
  };

  const handleRunBatchLookup = async (indicators: string[]) => {
    if (!indicators.length || isBatchQuerying) return;
    if (!useInternet && !useGoogle && !useAi) {
      setBatchError('Enable at least one query source (Internet, Google Search, or AI).');
      return;
    }

    setIsBatchQuerying(true);
    setBatchError(null);
    try {
      const resp = await fetch('/api/ioc/lookup/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          indicators,
          modes: {
            internet: useInternet,
            google: useGoogle,
            ai: useAi,
          },
          saveToDatabase: batchAutoSave,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Batch IOC lookup failed');
      }
      const batchResp = data as IocBatchLookupResponse;
      setBatchResult(batchResp);

      if (batchAutoSave) {
        const savedRecords = batchResp.results
          .filter((item) => item.status === 'ok' && item.lookup)
          .map((item) => item.lookup!.result as IocRecord);
        if (savedRecords.length > 0) {
          setRecords((prev) => {
            const byIndicator = new Map<string, IocRecord>();
            for (const rec of savedRecords) byIndicator.set(rec.indicator, rec);
            const remaining = prev.filter((r) => !byIndicator.has(r.indicator));
            return [...savedRecords, ...remaining];
          });
        }
      }

      showToast(
        `Batch completed: ${batchResp.summary.succeeded}/${batchResp.totalProcessed} succeeded (${batchResp.summary.malicious} malicious, ${batchResp.summary.suspicious} suspicious).`,
        'success'
      );
    } catch (err: any) {
      const msg = err?.message || 'Batch IOC lookup failed.';
      setBatchError(msg);
      showToast(msg, 'error');
    } finally {
      setIsBatchQuerying(false);
    }
  };

  const handleSaveBatchSingleResult = async (lookup: BatchIocLookupResponse) => {
    if (savingBatchRowKey) return;
    setSavingBatchRowKey(lookup.normalizedIndicator);
    try {
      const resp = await fetch('/api/ioc/records', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(lookup.result),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to save IOC');
      const saved: IocRecord = data.record;

      setRecords((prev) => [
        saved,
        ...prev.filter((r) => r.id !== saved.id && r.indicator !== saved.indicator),
      ]);
      setBatchResult((prev) =>
        prev
          ? {
              ...prev,
              results: prev.results.map((item) =>
                item.status === 'ok' && item.lookup?.normalizedIndicator === lookup.normalizedIndicator
                  ? {
                      ...item,
                      lookup: {
                        ...item.lookup,
                        matchedInDatabase: true,
                        databaseRecordId: saved.id,
                        result: saved,
                      },
                    }
                  : item
              ),
            }
          : prev
      );
      showToast(`Saved "${saved.indicator}" to IOC Database.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save IOC record.', 'error');
    } finally {
      setSavingBatchRowKey(null);
    }
  };

  const handleSaveAllBatchResults = async () => {
    if (!batchResult || isSavingBatchAll) return;
    const toSave = batchResult.results
      .filter((item) => item.status === 'ok' && item.lookup)
      .map((item) => item.lookup!.result);
    if (toSave.length === 0) return;

    setIsSavingBatchAll(true);
    try {
      const resp = await fetch('/api/ioc/records/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ records: toSave }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to save batch IOC records');
      const savedList: IocRecord[] = Array.isArray(data.records) ? data.records : [];
      const savedByIndicator = new Map<string, IocRecord>();
      for (const s of savedList) savedByIndicator.set(s.indicator, s);

      setRecords((prev) => {
        const remaining = prev.filter((r) => !savedByIndicator.has(r.indicator));
        return [...savedList, ...remaining];
      });
      setBatchResult((prev) =>
        prev
          ? {
              ...prev,
              results: prev.results.map((item) => {
                if (item.status !== 'ok' || !item.lookup) return item;
                const saved = savedByIndicator.get(item.lookup.result.indicator);
                if (!saved) return item;
                return {
                  ...item,
                  lookup: {
                    ...item.lookup,
                    matchedInDatabase: true,
                    databaseRecordId: saved.id,
                    result: saved,
                  },
                };
              }),
            }
          : prev
      );
      showToast(`Saved ${savedList.length} indicator(s) to IOC Database.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save batch IOC records.', 'error');
    } finally {
      setIsSavingBatchAll(false);
    }
  };

  const handleManualAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newIndicator.trim();
    if (!cleaned || savingManual) return;
    setSavingManual(true);
    try {
      const resp = await fetch('/api/ioc/records', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          indicator: cleaned,
          verdict: newVerdict,
          severity: newSeverity,
          confidence: newVerdict === 'Malicious' ? 85 : newVerdict === 'Suspicious' ? 70 : 90,
          malwareFamily: newMalwareFamily.trim() || 'None',
          threatActor: 'Analyst Submitted',
          tags: newCustomTags,
          summary:
            newSummary.trim() || `Custom indicator (${newVerdict} · ${newSeverity}).`,
          sources: [
            {
              name: 'Analyst Submission',
              channel: 'Local DB',
              status: newVerdict === 'Benign' ? 'clean' : 'hit',
              summary: 'Added as a custom indicator via IOC Database console.',
            },
          ],
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to add IOC');
      const saved: IocRecord = data.record;
      setRecords((prev) => [saved, ...prev.filter((r) => r.id !== saved.id)]);
      setNewIndicator('');
      setNewMalwareFamily('');
      setNewCustomTags([]);
      setNewSeverity('Medium');
      setNewSummary('');
      setIsAddOpen(false);
      showToast(`Added custom indicator "${saved.indicator}" (${saved.severity}).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to add IOC record.', 'error');
    } finally {
      setSavingManual(false);
    }
  };

  const handleInlineSeverityChange = async (record: IocRecord, nextSeverity: AssignableSeverity) => {
    if (updatingRowSeverityId || record.severity === nextSeverity) return;
    setUpdatingRowSeverityId(record.id);
    try {
      const resp = await fetch(`/api/ioc/records/${encodeURIComponent(record.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ severity: nextSeverity }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update severity');
      const updated: IocRecord = data.record;
      setRecords((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      if (selectedRecord?.id === updated.id) {
        setSelectedRecord(updated);
        setSeverityDraft(updated.severity);
      }
      showToast(`Severity for "${updated.indicator}" set to ${updated.severity}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update severity level.', 'error');
    } finally {
      setUpdatingRowSeverityId(null);
    }
  };

  const handleDeleteRecord = async (record: IocRecord) => {
    try {
      const resp = await fetch(`/api/ioc/records/${encodeURIComponent(record.id)}`, {
        method: 'DELETE',
      });
      if (!resp.ok) throw new Error('Failed to delete IOC record');
      setRecords((prev) => prev.filter((r) => r.id !== record.id));
      if (selectedRecord?.id === record.id) {
        setSelectedRecord(null);
      }
      showToast(`Removed "${record.indicator}" from IOC Database.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete IOC record.', 'error');
    }
  };

  const handleSaveNotes = async () => {
    if (!selectedRecord || savingNotes) return;
    setSavingNotes(true);
    try {
      const resp = await fetch(`/api/ioc/records/${encodeURIComponent(selectedRecord.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          severity: severityDraft,
          tags: tagsDraft,
          notes: notesDraft,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to save changes');
      const updated: IocRecord = data.record;
      setSelectedRecord(updated);
      setSeverityDraft(updated.severity);
      setTagsDraft(updated.tags || []);
      setNotesDraft(updated.notes || '');
      setRecords((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      showToast('Indicator severity, tags, and notes saved.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save indicator changes.', 'error');
    } finally {
      setSavingNotes(false);
    }
  };

  const handleCopyText = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1500);
    } catch {
      // clipboard unavailable
    }
  };

  const handleExportJson = () => {
    const blob = new Blob(
      [JSON.stringify({ exportedAt: new Date().toISOString(), count: filteredRecords.length, records: filteredRecords }, null, 2)],
      { type: 'application/json' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ioc_database_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`Exported ${filteredRecords.length} IOC records as JSON.`, 'success');
  };

  const metrics = useMemo(() => {
    let malicious = 0;
    let suspicious = 0;
    let benign = 0;
    for (const r of records) {
      if (r.verdict === 'Malicious') malicious++;
      else if (r.verdict === 'Suspicious') suspicious++;
      else if (r.verdict === 'Benign') benign++;
    }
    return { total: records.length, malicious, suspicious, benign };
  }, [records]);

  const tagCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of records) {
      for (const t of r.tags || []) {
        const clean = t.trim().toLowerCase();
        if (clean) counts.set(clean, (counts.get(clean) || 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [records]);

  const allKnownTags = useMemo(() => tagCounts.map(([t]) => t), [tagCounts]);

  const filteredRecords = useMemo(() => {
    const q = dbSearch.trim().toLowerCase();
    return records.filter((r) => {
      if (typeFilter !== 'all' && r.type !== typeFilter) return false;
      if (verdictFilter !== 'all' && r.verdict !== verdictFilter) return false;
      if (severityFilter !== 'all' && r.severity !== severityFilter) return false;
      if (tagFilter !== 'all' && !(r.tags || []).some((t) => t.toLowerCase() === tagFilter)) {
        return false;
      }
      if (!q) return true;
      return (
        r.indicator.toLowerCase().includes(q) ||
        r.malwareFamily.toLowerCase().includes(q) ||
        r.threatActor.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.tags.some((t) => t.toLowerCase().includes(q)) ||
        r.notes.toLowerCase().includes(q)
      );
    });
  }, [records, dbSearch, typeFilter, verdictFilter, severityFilter, tagFilter]);

  const openInspector = (rec: IocRecord) => {
    setSelectedRecord(rec);
    setSeverityDraft(rec.severity);
    setTagsDraft(rec.tags ? [...rec.tags] : []);
    setNotesDraft(rec.notes || '');
  };

  return (
    <div data-testid="ioc-database-view" className="space-y-6">
      {/* Live Public Threat Feed Auto-Sync */}
      <IocThreatFeedSyncCard onSynced={() => fetchRecords()} />

      {/* Multi-Engine IOC Query Console */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Database size={18} className="text-emerald-500" />
              IOC Database &amp; Multi-Source Threat Intelligence
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl">
              Query IPs, domains, URLs, file hashes, CVEs, or email addresses across live internet feeds (DNS, RDAP, GeoIP, URLhaus, ThreatFox, NVD), Google Search grounding, and AI-powered CTI analysis.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              data-testid="ioc-toggle-add-form-btn"
              onClick={() => setIsAddOpen((prev) => !prev)}
              className="px-3 py-1.5 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-semibold text-zinc-800 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Plus size={13} />
              Add Custom IOC
            </button>
            <button
              type="button"
              data-testid="ioc-export-json-btn"
              onClick={handleExportJson}
              disabled={filteredRecords.length === 0}
              className="px-3 py-1.5 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors disabled:opacity-45 whitespace-nowrap"
            >
              <Download size={13} />
              Export JSON
            </button>
          </div>
        </div>

        {/* Mode Switcher + Shared Query Sources */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div
            role="tablist"
            aria-label="IOC query mode"
            className="inline-flex items-center gap-1 p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
          >
            <button
              type="button"
              role="tab"
              aria-selected={queryMode === 'single'}
              data-testid="ioc-query-mode-single"
              onClick={() => setQueryMode('single')}
              className={clsx(
                'px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
                queryMode === 'single'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              )}
            >
              <Search size={13} />
              Single Lookup
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={queryMode === 'batch'}
              data-testid="ioc-query-mode-batch"
              onClick={() => setQueryMode('batch')}
              className={clsx(
                'px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
                queryMode === 'batch'
                  ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              )}
            >
              <Layers size={13} />
              Batch Paste / Upload
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Query sources">
            <span className="text-[11px] font-semibold text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
              Query Sources:
            </span>
            <button
              type="button"
              data-testid="ioc-mode-internet"
              aria-pressed={useInternet}
              onClick={() => setUseInternet((prev) => !prev)}
              className={clsx(
                'px-2.5 py-1 rounded-lg border text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                useInternet
                  ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-500'
              )}
            >
              <Globe size={12} />
              Internet Feeds
            </button>
            <button
              type="button"
              data-testid="ioc-mode-google"
              aria-pressed={useGoogle}
              onClick={() => setUseGoogle((prev) => !prev)}
              className={clsx(
                'px-2.5 py-1 rounded-lg border text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                useGoogle
                  ? 'bg-sky-500/12 border-sky-500/35 text-sky-700 dark:text-sky-300'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-500'
              )}
            >
              <Search size={12} />
              Google Search
            </button>
            <button
              type="button"
              data-testid="ioc-mode-ai"
              aria-pressed={useAi}
              onClick={() => setUseAi((prev) => !prev)}
              className={clsx(
                'px-2.5 py-1 rounded-lg border text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                useAi
                  ? 'bg-purple-500/12 border-purple-500/35 text-purple-700 dark:text-purple-300'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-500'
              )}
            >
              <Sparkles size={12} />
              AI Analysis
            </button>
          </div>
        </div>

        {/* Single Lookup Form OR Batch Upload / Multi-line Paste Section */}
        {queryMode === 'single' ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleRunLookup();
            }}
            className="space-y-3"
          >
            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <Search
                  size={15}
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none"
                />
                <input
                  type="text"
                  data-testid="ioc-query-input"
                  value={queryInput}
                  onChange={(e) => {
                    setQueryInput(e.target.value);
                    if (lookupError) setLookupError(null);
                  }}
                  onPaste={(e) => {
                    const pasted = e.clipboardData.getData('text');
                    if (pasted && /\r?\n/.test(pasted.trim())) {
                      const nonEmptyLines = pasted
                        .split(/\r?\n/)
                        .map((l) => l.trim())
                        .filter(Boolean);
                      if (nonEmptyLines.length > 1) {
                        e.preventDefault();
                        setBatchText(pasted);
                        setUploadedFileName(null);
                        setQueryMode('batch');
                        showToast(
                          `Detected ${nonEmptyLines.length} lines — switched to Batch Query mode.`,
                          'info'
                        );
                      }
                    }
                  }}
                  placeholder="Enter IP, domain, URL, MD5/SHA256 hash, CVE-YYYY-NNNN, or paste multiple lines for batch query..."
                  className="w-full pl-10 pr-24 py-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder:font-sans placeholder:text-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500"
                />
                {detectedInputType && (
                  <span
                    data-testid="ioc-detected-type-badge"
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 px-2 py-0.5 rounded-md bg-zinc-200/80 dark:bg-zinc-800 text-[10px] font-mono font-semibold uppercase text-zinc-600 dark:text-zinc-300"
                  >
                    {detectedInputType}
                  </span>
                )}
              </div>

              <button
                type="submit"
                data-testid="ioc-run-lookup-btn"
                disabled={isQuerying}
                className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-55 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap shrink-0"
              >
                {isQuerying ? (
                  <>
                    <Loader2 size={14} className="animate-spin" />
                    Investigating...
                  </>
                ) : (
                  <>
                    <Search size={14} />
                    Investigate IOC
                  </>
                )}
              </button>
            </div>

            {/* Quick Sample Indicators */}
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-[11px] text-zinc-400 whitespace-nowrap">Try:</span>
              {QUICK_SAMPLE_IOCS.map((sample) => (
                <button
                  key={sample.value}
                  type="button"
                  data-testid={`ioc-sample-${sample.type}-${sample.label.replace(/[^a-zA-Z0-9]/g, '')}`}
                  onClick={() => handleRunLookup(sample.value)}
                  disabled={isQuerying}
                  className="px-2 py-0.5 rounded-md bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-[11px] font-mono text-zinc-600 dark:text-zinc-300 transition-colors whitespace-nowrap"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            {lookupError && (
              <div
                role="alert"
                className="px-3 py-2 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-400 flex items-center gap-2"
              >
                <AlertTriangle size={14} className="shrink-0" />
                <span>{lookupError}</span>
              </div>
            )}
          </form>
        ) : (
          <IocBatchQuerySection
            batchText={batchText}
            onBatchTextChange={(next) => {
              setBatchText(next);
              if (batchError) setBatchError(null);
            }}
            uploadedFileName={uploadedFileName}
            onUploadedFileNameChange={setUploadedFileName}
            autoSaveToDb={batchAutoSave}
            onAutoSaveToDbChange={setBatchAutoSave}
            isRunning={isBatchQuerying}
            batchError={batchError}
            batchResult={batchResult}
            defangDisplay={defangDisplay}
            isSavingAll={isSavingBatchAll}
            savingRowKey={savingBatchRowKey}
            onRunBatch={handleRunBatchLookup}
            onClearBatchResult={() => setBatchResult(null)}
            onInspectLookup={(lookup) => setLookupResult(lookup as IocLookupResponse)}
            onSaveSingleResult={handleSaveBatchSingleResult}
            onSaveAllResults={handleSaveAllBatchResults}
            onToast={showToast}
          />
        )}

        {/* Live Lookup Result Dossier */}
        {lookupResult && (
          <div
            data-testid="ioc-lookup-result-panel"
            className="rounded-2xl border border-zinc-200 dark:border-zinc-700/80 bg-zinc-50/70 dark:bg-zinc-950/70 p-5 space-y-5"
          >
            {/* Verdict Header */}
            <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
              <div className="space-y-2 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    data-testid="ioc-result-verdict"
                    className={clsx(
                      'px-2.5 py-0.5 rounded-md border text-[11px] font-bold uppercase tracking-wide',
                      getVerdictBadgeClass(lookupResult.result.verdict)
                    )}
                  >
                    {lookupResult.result.verdict}
                  </span>
                  <span
                    className={clsx(
                      'px-2 py-0.5 rounded-md border text-[11px] font-semibold',
                      getSeverityBadgeClass(lookupResult.result.severity)
                    )}
                  >
                    {lookupResult.result.severity} Severity
                  </span>
                  <span className="px-2 py-0.5 rounded-md bg-zinc-200/70 dark:bg-zinc-800 text-[11px] font-mono uppercase text-zinc-700 dark:text-zinc-300">
                    {IOC_TYPE_LABELS[lookupResult.type]}
                  </span>
                  <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                    Confidence: {lookupResult.result.confidence}%
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <code
                    data-testid="ioc-result-indicator"
                    className="text-sm font-mono font-bold text-zinc-900 dark:text-zinc-100 break-all"
                  >
                    {defangDisplay
                      ? defangText(lookupResult.normalizedIndicator, lookupResult.type)
                      : lookupResult.normalizedIndicator}
                  </code>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyText(
                        defangText(lookupResult.normalizedIndicator, lookupResult.type),
                        'lookup-defang'
                      )
                    }
                    title="Copy defanged indicator"
                    className="px-2 py-0.5 rounded-md border border-zinc-200 dark:border-zinc-700 text-[10px] font-medium text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 inline-flex items-center gap-1"
                  >
                    {copiedKey === 'lookup-defang' ? <Check size={10} /> : <Copy size={10} />}
                    Copy Defanged
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                  <span>
                    <strong className="text-zinc-700 dark:text-zinc-300">Family:</strong>{' '}
                    {lookupResult.result.malwareFamily || 'None'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    <strong className="text-zinc-700 dark:text-zinc-300">Attribution:</strong>{' '}
                    {lookupResult.result.threatActor || 'Unknown'}
                  </span>
                  {lookupResult.aiModel && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-[10px] text-purple-600 dark:text-purple-400">
                        AI: {lookupResult.aiModel}
                      </span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="ioc-save-result-btn"
                  onClick={handleSaveLookupToDatabase}
                  disabled={isSavingLookup}
                  className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <Save size={13} />
                  {lookupResult.matchedInDatabase ? 'Update in IOC DB' : 'Save to IOC DB'}
                </button>
                {onPivotTool && (lookupResult.type === 'ip' || lookupResult.type === 'domain') && (
                  <button
                    type="button"
                    onClick={() => onPivotTool('osint', lookupResult.normalizedIndicator)}
                    className="px-3 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 whitespace-nowrap"
                  >
                    Pivot to OSINT
                  </button>
                )}
                {onPivotTool && lookupResult.type === 'cve' && (
                  <button
                    type="button"
                    onClick={() => onPivotTool('cve', lookupResult.normalizedIndicator)}
                    className="px-3 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 whitespace-nowrap"
                  >
                    Open in CVE Search
                  </button>
                )}
                <button
                  type="button"
                  aria-label="Close lookup result"
                  onClick={() => setLookupResult(null)}
                  className="p-2 rounded-xl text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800"
                >
                  <X size={14} />
                </button>
              </div>
            </div>

            {lookupResult.aiError && (
              <div className="px-3 py-2 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-800 dark:text-amber-300 flex items-center gap-2">
                <Info size={14} className="shrink-0" />
                <span>{lookupResult.aiError}</span>
              </div>
            )}

            {/* 2-Column Intelligence Breakdown */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
              {/* Left Column: Summary, MITRE, Recommendations, Related IOCs */}
              <div className="lg:col-span-7 space-y-4">
                <div className="space-y-1.5">
                  <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                    Intelligence Assessment
                  </h4>
                  <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
                    {lookupResult.result.summary}
                  </p>
                </div>

                {lookupResult.result.mitreTechniques.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                      MITRE ATT&amp;CK Techniques
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {lookupResult.result.mitreTechniques.map((tech) => (
                        <span
                          key={tech}
                          className="px-2 py-0.5 rounded-md bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px] text-zinc-700 dark:text-zinc-300"
                        >
                          {tech}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {lookupResult.result.recommendations.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                      Recommended SOC Actions
                    </h4>
                    <ul className="space-y-1.5 text-zinc-600 dark:text-zinc-300">
                      {lookupResult.result.recommendations.map((rec, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <CheckCircle2
                            size={13}
                            className="text-emerald-500 mt-0.5 shrink-0"
                          />
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {lookupResult.result.relatedIndicators.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                      Related Indicators (Click to Pivot)
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {lookupResult.result.relatedIndicators.map((rel) => (
                        <button
                          key={rel}
                          type="button"
                          onClick={() => handleRunLookup(rel)}
                          className="px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 hover:border-emerald-500 font-mono text-[11px] text-zinc-700 dark:text-zinc-200 transition-colors"
                        >
                          {rel}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Right Column: Query Sources, Technical Metadata, Google Citations */}
              <div className="lg:col-span-5 space-y-4">
                <div className="space-y-2">
                  <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                    Query Channel Results ({lookupResult.result.sources.length})
                  </h4>
                  <div className="space-y-1.5">
                    {lookupResult.result.sources.map((src, idx) => (
                      <div
                        key={`${src.name}-${idx}`}
                        className="p-2.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="font-semibold text-zinc-800 dark:text-zinc-100 truncate">
                              {src.name}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-mono text-zinc-500">
                              {src.channel}
                            </span>
                          </div>
                          <span
                            className={clsx(
                              'text-[10px] font-mono uppercase font-semibold shrink-0',
                              src.status === 'hit'
                                ? 'text-red-500'
                                : src.status === 'clean'
                                ? 'text-emerald-500'
                                : src.status === 'error'
                                ? 'text-amber-500'
                                : 'text-zinc-400'
                            )}
                          >
                            {src.status}
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-snug">
                          {src.summary}
                        </p>
                        {isSafeExternalUrl(src.url) && (
                          <a
                            href={src.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-600 dark:text-emerald-400 hover:underline"
                          >
                            View source <ExternalLink size={10} />
                          </a>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                {Object.keys(lookupResult.result.technicalDetails).length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                      Technical Telemetry
                    </h4>
                    <div className="rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {Object.entries(lookupResult.result.technicalDetails).map(([k, v]) => (
                        <div key={k} className="px-3 py-1.5 flex items-start justify-between gap-3">
                          <span className="text-[11px] text-zinc-500 shrink-0">{k}</span>
                          <span className="text-[11px] font-mono text-zinc-800 dark:text-zinc-200 text-right break-all">
                            {v}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {lookupResult.result.groundingLinks.length > 0 && (
                  <div className="space-y-1.5" data-testid="ioc-google-grounding-links">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                      Google Search Web Sources ({lookupResult.result.groundingLinks.length})
                    </h4>
                    <ul className="space-y-1">
                      {lookupResult.result.groundingLinks.slice(0, 6).map((link) => (
                        <li key={link.uri}>
                          {isSafeExternalUrl(link.uri) && (
                            <a
                              href={link.uri}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/50 transition-colors"
                            >
                              <span className="text-[11px] text-zinc-700 dark:text-zinc-200 truncate">
                                {link.title}
                              </span>
                              <span className="text-[10px] font-mono text-zinc-400 inline-flex items-center gap-1 shrink-0">
                                {link.domain}
                                <ExternalLink size={10} />
                              </span>
                            </a>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Collapsible Add Custom Indicator Form */}
        {isAddOpen && (
          <form
            onSubmit={handleManualAdd}
            data-testid="ioc-manual-add-form"
            className="rounded-2xl border border-emerald-500/35 bg-zinc-50 dark:bg-zinc-950/80 p-4 space-y-4 text-xs"
          >
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-2.5">
              <div>
                <h4 className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Add Custom Indicator to IOC Database
                </h4>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Assign a severity level (Critical, High, Medium, Low) and attach custom tags for filtering and triage.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close custom indicator form"
                onClick={() => setIsAddOpen(false)}
                className="p-1 text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100"
              >
                <X size={14} />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-6 space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Indicator Value
                </label>
                <input
                  type="text"
                  required
                  data-testid="ioc-manual-indicator-input"
                  value={newIndicator}
                  onChange={(e) => setNewIndicator(e.target.value)}
                  placeholder="IP, domain, URL, hash, CVE, or email (defanged supported)"
                  className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 font-mono text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="md:col-span-3 space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Verdict
                </label>
                <select
                  data-testid="ioc-manual-verdict-select"
                  value={newVerdict}
                  onChange={(e) => setNewVerdict(e.target.value as IocVerdict)}
                  className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="Malicious">Malicious</option>
                  <option value="Suspicious">Suspicious</option>
                  <option value="Benign">Benign</option>
                  <option value="Unknown">Unknown</option>
                </select>
              </div>

              <div className="md:col-span-3 space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Malware Family (Optional)
                </label>
                <input
                  type="text"
                  value={newMalwareFamily}
                  onChange={(e) => setNewMalwareFamily(e.target.value)}
                  placeholder="e.g. Cobalt Strike, LockBit"
                  className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 space-y-1.5">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Severity Level Assignment
                </label>
                <SeverityLevelSelector
                  value={newSeverity}
                  onChange={setNewSeverity}
                  testIdPrefix="ioc-manual"
                  disabled={savingManual}
                />
              </div>

              <div className="lg:col-span-7 space-y-1.5">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Custom Tags
                </label>
                <IocTagEditor
                  tags={newCustomTags}
                  onChange={setNewCustomTags}
                  existingPool={allKnownTags}
                  testIdPrefix="ioc-manual"
                  disabled={savingManual}
                />
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-end gap-3 pt-1">
              <div className="flex-1 space-y-1">
                <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                  Incident Summary / Context
                </label>
                <input
                  type="text"
                  value={newSummary}
                  onChange={(e) => setNewSummary(e.target.value)}
                  placeholder="Brief incident description, detection context, or campaign notes"
                  className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
              <button
                type="submit"
                data-testid="ioc-manual-submit-btn"
                disabled={savingManual || !newIndicator.trim()}
                className="px-5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 text-white font-semibold transition-colors whitespace-nowrap shrink-0"
              >
                {savingManual ? 'Saving...' : 'Save Custom IOC'}
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Known IOC Database Repository */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        {/* KPI Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <button
            type="button"
            onClick={() => setVerdictFilter('all')}
            className={clsx(
              'p-3.5 rounded-xl border text-left transition-colors',
              verdictFilter === 'all'
                ? 'bg-zinc-100 dark:bg-zinc-800 border-zinc-400 dark:border-zinc-600'
                : 'bg-zinc-50 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
            )}
          >
            <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">
              Known IOCs
            </div>
            <div
              data-testid="ioc-kpi-total"
              className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5"
            >
              {metrics.total}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setVerdictFilter((prev) => (prev === 'Malicious' ? 'all' : 'Malicious'))}
            className={clsx(
              'p-3.5 rounded-xl border text-left transition-colors',
              verdictFilter === 'Malicious'
                ? 'bg-red-500/15 border-red-500/50'
                : 'bg-red-500/5 border-red-500/20 hover:bg-red-500/10'
            )}
          >
            <div className="text-[10px] font-bold uppercase tracking-wider text-red-600 dark:text-red-400">
              Malicious
            </div>
            <div className="text-xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-0.5">
              {metrics.malicious}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setVerdictFilter((prev) => (prev === 'Suspicious' ? 'all' : 'Suspicious'))}
            className={clsx(
              'p-3.5 rounded-xl border text-left transition-colors',
              verdictFilter === 'Suspicious'
                ? 'bg-amber-500/15 border-amber-500/50'
                : 'bg-amber-500/5 border-amber-500/20 hover:bg-amber-500/10'
            )}
          >
            <div className="text-[10px] font-bold uppercase tracking-wider text-amber-700 dark:text-amber-300">
              Suspicious
            </div>
            <div className="text-xl font-bold font-mono tabular-nums text-amber-700 dark:text-amber-300 mt-0.5">
              {metrics.suspicious}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setVerdictFilter((prev) => (prev === 'Benign' ? 'all' : 'Benign'))}
            className={clsx(
              'p-3.5 rounded-xl border text-left transition-colors',
              verdictFilter === 'Benign'
                ? 'bg-emerald-500/15 border-emerald-500/50'
                : 'bg-emerald-500/5 border-emerald-500/20 hover:bg-emerald-500/10'
            )}
          >
            <div className="text-[10px] font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
              Verified Benign
            </div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400 mt-0.5">
              {metrics.benign}
            </div>
          </button>
        </div>

        {/* Repository Filters */}
        <div className="space-y-3 text-xs">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
              <input
                type="text"
                data-testid="ioc-db-search-input"
                value={dbSearch}
                onChange={(e) => setDbSearch(e.target.value)}
                placeholder="Filter known IOCs by indicator, family, tag, actor, or notes..."
                className="w-full pl-9 pr-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                role="group"
                aria-label="Filter IOC database by indicator type"
                className="inline-flex flex-wrap items-center p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
              >
                {(['all', 'ip', 'domain', 'url', 'hash', 'cve', 'email'] as Array<'all' | IocType>).map(
                  (t) => (
                    <button
                      key={t}
                      type="button"
                      data-testid={`ioc-type-filter-${t}`}
                      onClick={() => setTypeFilter(t)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-[11px] font-semibold uppercase transition-colors whitespace-nowrap',
                        typeFilter === t
                          ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                          : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                      )}
                    >
                      {t}
                    </button>
                  )
                )}
              </div>

              <button
                type="button"
                data-testid="ioc-defang-toggle"
                aria-pressed={defangDisplay}
                onClick={() => setDefangDisplay((prev) => !prev)}
                className={clsx(
                  'px-2.5 py-1.5 rounded-xl border text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                  defangDisplay
                    ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                    : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300'
                )}
              >
                <Shield size={12} />
                Defang View
              </button>

              <button
                type="button"
                onClick={fetchRecords}
                aria-label="Refresh IOC database"
                className="p-2 rounded-xl border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                <RefreshCw size={13} className={loadingRecords ? 'animate-spin' : ''} />
              </button>
            </div>
          </div>

          {/* Severity Level & Custom Tag Filter Row */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                Severity:
              </span>
              <div
                role="group"
                aria-label="Filter IOC database by severity level"
                className="inline-flex flex-wrap items-center p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
              >
                {(['all', ...ASSIGNABLE_SEVERITIES] as Array<'all' | AssignableSeverity>).map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    data-testid={`ioc-severity-filter-${sev.toLowerCase()}`}
                    onClick={() => setSeverityFilter(sev)}
                    className={clsx(
                      'px-2.5 py-1 rounded-lg text-[11px] font-medium transition-colors whitespace-nowrap',
                      severityFilter === sev
                        ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs font-semibold'
                        : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200'
                    )}
                  >
                    {sev === 'all' ? 'All' : sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label
                htmlFor="ioc-tag-filter-select"
                className="text-[11px] font-medium text-zinc-500 dark:text-zinc-400 inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Tag size={11} />
                Tag:
              </label>
              <select
                id="ioc-tag-filter-select"
                data-testid="ioc-tag-filter-select"
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
              >
                <option value="all">All tags ({tagCounts.length})</option>
                {tagCounts.map(([tag, count]) => (
                  <option key={tag} value={tag}>
                    #{tag} ({count})
                  </option>
                ))}
              </select>

              {(severityFilter !== 'all' || tagFilter !== 'all' || typeFilter !== 'all' || verdictFilter !== 'all' || dbSearch.trim()) && (
                <button
                  type="button"
                  data-testid="ioc-reset-filters-btn"
                  onClick={() => {
                    setDbSearch('');
                    setTypeFilter('all');
                    setVerdictFilter('all');
                    setSeverityFilter('all');
                    setTagFilter('all');
                  }}
                  className="px-2.5 py-1.5 rounded-xl text-[11px] font-medium text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap"
                >
                  Clear filters
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Known IOC Table */}
        {loadingRecords ? (
          <div className="p-10 text-center text-xs text-zinc-500 flex items-center justify-center gap-2">
            <Loader2 size={15} className="animate-spin text-emerald-500" />
            Loading IOC Database...
          </div>
        ) : filteredRecords.length === 0 ? (
          <div className="p-10 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2 text-xs text-zinc-500">
            <div>No known IOC records match your current filter.</div>
            {(dbSearch || typeFilter !== 'all' || verdictFilter !== 'all' || severityFilter !== 'all' || tagFilter !== 'all') && (
              <button
                type="button"
                onClick={() => {
                  setDbSearch('');
                  setTypeFilter('all');
                  setVerdictFilter('all');
                  setSeverityFilter('all');
                  setTagFilter('all');
                }}
                className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-200 font-semibold"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-2xl">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-zinc-50 dark:bg-zinc-800/70 border-b border-zinc-200 dark:border-zinc-800 text-[10px] uppercase tracking-wider text-zinc-400">
                  <th className="p-3 font-semibold">Indicator &amp; Custom Tags</th>
                  <th className="p-3 font-semibold">Type</th>
                  <th className="p-3 font-semibold">Verdict</th>
                  <th className="p-3 font-semibold">Severity</th>
                  <th className="p-3 font-semibold">Confidence</th>
                  <th className="p-3 font-semibold">Malware / Attribution</th>
                  <th className="p-3 font-semibold">Updated</th>
                  <th className="p-3 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
                {filteredRecords.map((rec) => {
                  const displayVal = defangDisplay ? defangText(rec.indicator, rec.type) : rec.indicator;
                  const isUpdatingSeverity = updatingRowSeverityId === rec.id;
                  return (
                    <tr
                      key={rec.id}
                      data-testid="ioc-db-row"
                      data-ioc-indicator={rec.indicator}
                      data-ioc-severity={rec.severity}
                      className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                    >
                      <td className="p-3 max-w-[280px] space-y-1">
                        <button
                          type="button"
                          onClick={() => openInspector(rec)}
                          title={displayVal}
                          className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 text-left truncate block max-w-full hover:text-emerald-600 dark:hover:text-emerald-400 hover:underline"
                        >
                          {displayVal}
                        </button>
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] font-mono">
                          {(rec.tags || []).slice(0, 4).map((tag) => (
                            <button
                              key={tag}
                              type="button"
                              data-testid={`ioc-row-tag-${rec.id}-${tag}`}
                              onClick={() => setTagFilter((prev) => (prev === tag ? 'all' : tag))}
                              title={`Filter by tag #${tag}`}
                              className={clsx(
                                'hover:underline transition-colors',
                                tagFilter === tag
                                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                                  : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                              )}
                            >
                              #{tag}
                            </button>
                          ))}
                          {(rec.tags || []).length > 4 && (
                            <span className="text-zinc-400 tabular-nums">
                              +{rec.tags.length - 4}
                            </span>
                          )}
                          <button
                            type="button"
                            data-testid={`ioc-row-edit-tags-btn-${rec.id}`}
                            onClick={() => openInspector(rec)}
                            className="text-emerald-600/80 dark:text-emerald-400/80 hover:text-emerald-600 dark:hover:text-emerald-300 hover:underline font-sans"
                          >
                            {(rec.tags || []).length > 0 ? 'Edit tags' : '+ Add tag'}
                          </button>
                        </div>
                      </td>
                      <td className="p-3 font-mono uppercase text-[10px] text-zinc-500 whitespace-nowrap">
                        {rec.type}
                      </td>
                      <td className="p-3 whitespace-nowrap">
                        <span
                          className={clsx(
                            'px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase',
                            getVerdictBadgeClass(rec.verdict)
                          )}
                        >
                          {rec.verdict}
                        </span>
                      </td>
                      <td className="p-3 whitespace-nowrap">
                        <select
                          aria-label={`Assign severity for ${rec.indicator}`}
                          data-testid={`ioc-row-severity-select-${rec.id}`}
                          value={rec.severity}
                          disabled={isUpdatingSeverity}
                          onChange={(e) =>
                            handleInlineSeverityChange(rec, e.target.value as AssignableSeverity)
                          }
                          className={clsx(
                            'px-2 py-0.5 rounded-md border text-[10px] font-semibold cursor-pointer focus:outline-none focus:ring-1 focus:ring-emerald-500 bg-transparent',
                            getSeverityBadgeClass(rec.severity),
                            isUpdatingSeverity && 'opacity-50'
                          )}
                        >
                          {ASSIGNABLE_SEVERITIES.map((sev) => (
                            <option
                              key={sev}
                              value={sev}
                              className="bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100"
                            >
                              {sev}
                            </option>
                          ))}
                          {rec.severity === 'Info' && (
                            <option
                              value="Info"
                              disabled
                              className="bg-white dark:bg-zinc-900 text-zinc-500"
                            >
                              Info
                            </option>
                          )}
                        </select>
                      </td>
                      <td className="p-3 font-mono tabular-nums text-[11px] text-zinc-600 dark:text-zinc-300 whitespace-nowrap">
                        {rec.confidence}%
                      </td>
                      <td className="p-3 max-w-[220px]">
                        <div className="font-medium text-zinc-800 dark:text-zinc-200 truncate">
                          {rec.malwareFamily || 'None'}
                        </div>
                        <div className="text-[10px] text-zinc-500 truncate">
                          {rec.threatActor || 'Unknown'}
                        </div>
                      </td>
                      <td className="p-3 font-mono tabular-nums text-[10px] text-zinc-500 whitespace-nowrap">
                        {formatDateShort(rec.updatedAt)}
                      </td>
                      <td className="p-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            data-testid={`ioc-inspect-btn-${rec.id}`}
                            onClick={() => openInspector(rec)}
                            className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 text-[11px] font-medium inline-flex items-center gap-1"
                          >
                            <Eye size={11} />
                            Details
                          </button>
                          <button
                            type="button"
                            data-testid={`ioc-requery-btn-${rec.id}`}
                            onClick={() => handleRunLookup(rec.indicator)}
                            title="Re-query across Internet, Google, and AI"
                            className="px-2 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 text-[11px] font-medium inline-flex items-center gap-1"
                          >
                            <Search size={11} />
                            Query
                          </button>
                          <button
                            type="button"
                            data-testid={`ioc-delete-btn-${rec.id}`}
                            onClick={() => handleDeleteRecord(rec)}
                            aria-label={`Delete ${rec.indicator}`}
                            className="p-1.5 rounded-lg text-zinc-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Known IOC Detail Modal */}
      {selectedRecord && (
        <div
          data-testid="ioc-detail-modal"
          className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4"
        >
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 max-w-2xl w-full max-h-[86vh] overflow-y-auto shadow-2xl space-y-5 text-xs">
            <div className="flex items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <ShieldAlert size={15} className="text-emerald-500 shrink-0" />
                  <span
                    className={clsx(
                      'px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase',
                      getVerdictBadgeClass(selectedRecord.verdict)
                    )}
                  >
                    {selectedRecord.verdict}
                  </span>
                  <span
                    className={clsx(
                      'px-2 py-0.5 rounded-md border text-[10px] font-semibold',
                      getSeverityBadgeClass(selectedRecord.severity)
                    )}
                  >
                    {selectedRecord.severity}
                  </span>
                  <span className="font-mono text-[10px] text-zinc-500">
                    {IOC_TYPE_LABELS[selectedRecord.type]} · {selectedRecord.confidence}% confidence
                  </span>
                </div>
                <h3 className="font-mono font-bold text-sm text-zinc-900 dark:text-zinc-100 break-all">
                  {defangDisplay
                    ? defangText(selectedRecord.indicator, selectedRecord.type)
                    : selectedRecord.indicator}
                </h3>
              </div>
              <button
                type="button"
                aria-label="Close IOC details"
                onClick={() => setSelectedRecord(null)}
                className="p-1 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
              >
                <X size={16} />
              </button>
            </div>

            <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
              {selectedRecord.summary}
            </p>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
              <div>
                <div className="text-[10px] text-zinc-500 uppercase font-semibold">Malware Family</div>
                <div className="font-semibold text-zinc-800 dark:text-zinc-200 mt-0.5">
                  {selectedRecord.malwareFamily || 'None'}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-zinc-500 uppercase font-semibold">Threat Actor</div>
                <div className="font-semibold text-zinc-800 dark:text-zinc-200 mt-0.5">
                  {selectedRecord.threatActor || 'Unknown'}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-zinc-500 uppercase font-semibold">Last Seen</div>
                <div className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200 mt-0.5">
                  {formatDateShort(selectedRecord.lastSeen)}
                </div>
              </div>
            </div>

            {Object.keys(selectedRecord.technicalDetails).length > 0 && (
              <div className="space-y-1.5">
                <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">Technical Details</h4>
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-100 dark:divide-zinc-800">
                  {Object.entries(selectedRecord.technicalDetails).map(([k, v]) => (
                    <div key={k} className="px-3 py-1.5 flex items-start justify-between gap-3">
                      <span className="text-zinc-500">{k}</span>
                      <span className="font-mono text-zinc-800 dark:text-zinc-200 text-right break-all">
                        {v}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selectedRecord.mitreTechniques.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                  MITRE ATT&amp;CK Mapping
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {selectedRecord.mitreTechniques.map((m) => (
                    <span
                      key={m}
                      className="px-2 py-0.5 rounded-md bg-zinc-100 dark:bg-zinc-800 font-mono text-[11px] text-zinc-700 dark:text-zinc-300"
                    >
                      {m}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {selectedRecord.recommendations.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                  Containment &amp; Detection Guidance
                </h4>
                <ul className="space-y-1 text-zinc-600 dark:text-zinc-300">
                  {selectedRecord.recommendations.map((r, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <ShieldCheck size={13} className="text-emerald-500 mt-0.5 shrink-0" />
                      <span>{r}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {selectedRecord.groundingLinks.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="font-semibold text-zinc-800 dark:text-zinc-200">
                  Reference Links
                </h4>
                <div className="space-y-1">
                  {selectedRecord.groundingLinks.map((link) =>
                    isSafeExternalUrl(link.uri) ? (
                      <a
                        key={link.uri}
                        href={link.uri}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/50"
                      >
                        <span className="truncate text-zinc-700 dark:text-zinc-200">{link.title}</span>
                        <span className="font-mono text-[10px] text-zinc-400 inline-flex items-center gap-1 shrink-0">
                          {link.domain} <ExternalLink size={10} />
                        </span>
                      </a>
                    ) : null
                  )}
                </div>
              </div>
            )}

            {/* Severity Level Assignment & Custom Tag Management */}
            <div className="border-t border-zinc-200 dark:border-zinc-800 pt-4 space-y-4">
              <div className="space-y-1.5">
                <label className="block font-semibold text-zinc-800 dark:text-zinc-200">
                  Severity Level Assignment
                </label>
                <SeverityLevelSelector
                  value={severityDraft}
                  onChange={setSeverityDraft}
                  testIdPrefix="ioc-detail"
                  disabled={savingNotes}
                />
              </div>

              <div className="space-y-1.5">
                <label className="block font-semibold text-zinc-800 dark:text-zinc-200">
                  Custom Tags
                </label>
                <IocTagEditor
                  tags={tagsDraft}
                  onChange={setTagsDraft}
                  existingPool={allKnownTags}
                  testIdPrefix="ioc-detail"
                  disabled={savingNotes}
                />
              </div>
            </div>

            {/* Analyst Notes */}
            <div className="border-t border-zinc-200 dark:border-zinc-800 pt-4 space-y-2">
              <label className="block font-semibold text-zinc-800 dark:text-zinc-200">
                Analyst Investigation Notes
              </label>
              <textarea
                rows={3}
                data-testid="ioc-detail-notes-input"
                value={notesDraft}
                onChange={(e) => setNotesDraft(e.target.value)}
                placeholder="Record incident ticket IDs, firewall blocks, or triage findings..."
                className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const ind = selectedRecord.indicator;
                    setSelectedRecord(null);
                    handleRunLookup(ind);
                  }}
                  className="px-3 py-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 font-semibold inline-flex items-center gap-1.5"
                >
                  <RefreshCw size={12} />
                  Re-Query Live (Internet + Google + AI)
                </button>
                <button
                  type="button"
                  data-testid="ioc-detail-save-notes-btn"
                  onClick={handleSaveNotes}
                  disabled={savingNotes}
                  className="px-4 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 text-white font-semibold inline-flex items-center gap-1.5"
                >
                  <Save size={12} />
                  {savingNotes ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
