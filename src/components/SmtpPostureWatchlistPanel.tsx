import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import {
  Eye,
  Plus,
  RefreshCw,
  Trash2,
  Loader2,
  AlertTriangle,
  CheckCircle2,
  Briefcase,
  Radio,
  Bell,
  GitCompareArrows,
  TrendingDown,
  TrendingUp,
  ArrowRight,
  Check,
  ShieldAlert,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';

interface ProtocolDiffItem {
  id: string;
  protocol: string;
  previousStatus: 'pass' | 'warn' | 'fail' | 'info';
  currentStatus: 'pass' | 'warn' | 'fail' | 'info';
  previousScore: number;
  currentScore: number;
  scoreDelta: number;
  previousRawRecord: string | null;
  currentRawRecord: string | null;
  changeType: 'regressed' | 'improved' | 'record_modified';
  summary: string;
}

export interface WatchlistDomainItem {
  id: number;
  domain: string;
  label: string;
  dkimSelectors: string[];
  checkIntervalMinutes: number;
  enabled: boolean;
  autoCreateSocCase: boolean;
  notifyWebhooks: boolean;
  lastScore: number | null;
  lastGrade: string | null;
  lastRiskLevel: string | null;
  lastCheckedAt: number | null;
  unacknowledgedDrifts: number;
  recentScores: Array<{ score: number; createdAt: number }>;
  createdAt: number;
  updatedAt: number;
}

interface PostureSnapshotItem {
  id: number;
  watchlistId: number;
  domain: string;
  score: number;
  grade: string;
  riskLevel: string;
  latencyMs: number;
  report: {
    checks?: Array<{
      id: string;
      protocol: string;
      status: 'pass' | 'warn' | 'fail' | 'info';
      score: number;
      maxScore: number;
      rawRecord: string | null;
    }>;
  };
  createdAt: number;
}

export interface PostureDriftEventItem {
  id: number;
  watchlistId: number;
  domain: string;
  previousSnapshotId: number | null;
  currentSnapshotId: number;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  direction: 'regressed' | 'improved' | 'changed';
  scoreDelta: number;
  previousScore: number;
  currentScore: number;
  summary: string;
  changes: ProtocolDiffItem[];
  acknowledged: boolean;
  socCaseNumber: string | null;
  siemLogged: boolean;
  webhookSentCount: number;
  createdAt: number;
}

interface WatchlistSummaryStats {
  totalDomains: number;
  enabledDomains: number;
  averageScore: number | null;
  unacknowledgedDrifts: number;
  criticalDrifts: number;
  lastScanAt: number | null;
}

interface SmtpPostureWatchlistPanelProps {
  onNavigateTab?: (tabId: string) => void;
  onUnackCountChange?: (count: number) => void;
  refreshTrigger?: number;
}

function scoreColorClass(score: number | null) {
  if (score === null) return 'text-slate-400';
  if (score >= 85) return 'text-emerald-600 dark:text-emerald-400';
  if (score >= 70) return 'text-amber-600 dark:text-amber-400';
  return 'text-red-600 dark:text-red-400';
}

function severityColorClass(sev: string) {
  if (sev === 'Critical') return 'text-red-600 dark:text-red-400 border-red-500/30 bg-red-500/10';
  if (sev === 'High') return 'text-amber-600 dark:text-amber-400 border-amber-500/30 bg-amber-500/10';
  if (sev === 'Medium') return 'text-blue-600 dark:text-blue-400 border-blue-500/30 bg-blue-500/10';
  return 'text-slate-500 border-slate-300/60 dark:border-slate-700 bg-slate-500/5';
}

export default function SmtpPostureWatchlistPanel({
  onNavigateTab,
  onUnackCountChange,
  refreshTrigger = 0,
}: SmtpPostureWatchlistPanelProps) {
  const { showToast } = useToast();
  const [domains, setDomains] = useState<WatchlistDomainItem[]>([]);
  const [summary, setSummary] = useState<WatchlistSummaryStats>({
    totalDomains: 0,
    enabledDomains: 0,
    averageScore: null,
    unacknowledgedDrifts: 0,
    criticalDrifts: 0,
    lastScanAt: null,
  });
  const [drifts, setDrifts] = useState<PostureDriftEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanningAll, setScanningAll] = useState(false);
  const [scanningId, setScanningId] = useState<number | null>(null);
  const [escalatingDriftId, setEscalatingDriftId] = useState<number | null>(null);
  const [showAckedDrifts, setShowAckedDrifts] = useState(false);

  // Add domain form
  const [newDomain, setNewDomain] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [newSelectors, setNewSelectors] = useState('');
  const [newAutoSoc, setNewAutoSoc] = useState(true);
  const [newWebhooks, setNewWebhooks] = useState(true);
  const [adding, setAdding] = useState(false);

  // Selected domain history & diff inspector
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyData, setHistoryData] = useState<{
    domain: WatchlistDomainItem | null;
    snapshots: PostureSnapshotItem[];
    drifts: PostureDriftEventItem[];
    latestDiff: ProtocolDiffItem[];
  } | null>(null);
  const [compareIdx, setCompareIdx] = useState<number>(0);

  const loadWatchlist = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await apiClient.get('/api/smtp/posture-watchlist');
        const list: WatchlistDomainItem[] = res.data?.domains || [];
        const stats: WatchlistSummaryStats = res.data?.summary || {
          totalDomains: 0,
          enabledDomains: 0,
          averageScore: null,
          unacknowledgedDrifts: 0,
          criticalDrifts: 0,
          lastScanAt: null,
        };
        setDomains(list);
        setSummary(stats);
        setDrifts(res.data?.recentDrifts || []);
        onUnackCountChange?.(stats.unacknowledgedDrifts || 0);
      } catch {
        if (!silent) showToast('Could not load domain posture watchlist.', 'error');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [onUnackCountChange, showToast]
  );

  const loadHistory = useCallback(
    async (id: number) => {
      setSelectedId(id);
      setCompareIdx(0);
      setHistoryLoading(true);
      try {
        const res = await apiClient.get(`/api/smtp/posture-watchlist/${id}/history`);
        setHistoryData(res.data);
      } catch {
        showToast('Could not load domain snapshot history.', 'error');
      } finally {
        setHistoryLoading(false);
      }
    },
    [showToast]
  );

  useEffect(() => {
    loadWatchlist();
  }, [loadWatchlist, refreshTrigger]);

  const handleAddDomain = async (e?: React.FormEvent, presetDomain?: string) => {
    e?.preventDefault();
    const target = (presetDomain ?? newDomain).trim();
    if (!target) {
      showToast('Enter a public domain name to monitor.', 'warning');
      return;
    }
    setAdding(true);
    try {
      const selectors = newSelectors
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiClient.post('/api/smtp/posture-watchlist', {
        domain: target,
        label: presetDomain ? '' : newLabel.trim(),
        dkimSelectors: presetDomain ? [] : selectors,
        autoCreateSocCase: newAutoSoc,
        notifyWebhooks: newWebhooks,
        scanNow: true,
      });
      const added: WatchlistDomainItem = res.data?.domain;
      if (!presetDomain) {
        setNewDomain('');
        setNewLabel('');
        setNewSelectors('');
      }
      showToast(
        `Added ${added.domain} to watchlist${added.lastGrade ? ` (Grade ${added.lastGrade}, ${added.lastScore}/100)` : ''}.`,
        'success'
      );
      await loadWatchlist(true);
      if (added?.id) loadHistory(added.id);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not add domain to watchlist.', 'error');
    } finally {
      setAdding(false);
    }
  };

  const handleScanOne = async (item: WatchlistDomainItem) => {
    setScanningId(item.id);
    try {
      const res = await apiClient.post(`/api/smtp/posture-watchlist/${item.id}/scan`);
      const drift = res.data?.drift as PostureDriftEventItem | null;
      const snap = res.data?.snapshot;
      if (drift) {
        showToast(
          `Drift detected on ${item.domain}: ${drift.summary}`,
          drift.direction === 'regressed' ? 'warning' : 'info'
        );
      } else {
        showToast(
          `${item.domain} audited: ${snap?.score}/100 (Grade ${snap?.grade}) — no posture drift.`,
          'success'
        );
      }
      await loadWatchlist(true);
      if (selectedId === item.id) {
        loadHistory(item.id);
      }
    } catch (err: any) {
      showToast(err?.response?.data?.error || `Failed to audit ${item.domain}.`, 'error');
    } finally {
      setScanningId(null);
    }
  };

  const handleScanAll = async () => {
    if (domains.length === 0) return;
    setScanningAll(true);
    try {
      const res = await apiClient.post('/api/smtp/posture-watchlist/scan-all');
      setDomains(res.data?.domains || []);
      setSummary(res.data?.summary || summary);
      setDrifts(res.data?.recentDrifts || []);
      onUnackCountChange?.(res.data?.summary?.unacknowledgedDrifts || 0);
      showToast(
        `Scanned ${res.data?.scannedCount || 0} domain(s): ${res.data?.driftsDetected || 0} drift event(s) detected.`,
        res.data?.regressionsDetected > 0 ? 'warning' : 'success'
      );
      if (selectedId) loadHistory(selectedId);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Watchlist scan failed.', 'error');
    } finally {
      setScanningAll(false);
    }
  };

  const handleToggleOption = async (
    item: WatchlistDomainItem,
    field: 'autoCreateSocCase' | 'notifyWebhooks' | 'enabled'
  ) => {
    try {
      await apiClient.patch(`/api/smtp/posture-watchlist/${item.id}`, {
        [field]: !item[field],
      });
      await loadWatchlist(true);
    } catch {
      showToast('Failed to update domain monitoring preference.', 'error');
    }
  };

  const handleDeleteDomain = async (item: WatchlistDomainItem) => {
    try {
      await apiClient.delete(`/api/smtp/posture-watchlist/${item.id}`);
      showToast(`Removed ${item.domain} from watchlist.`, 'info');
      if (selectedId === item.id) {
        setSelectedId(null);
        setHistoryData(null);
      }
      await loadWatchlist(true);
    } catch {
      showToast('Could not remove watched domain.', 'error');
    }
  };

  const handleAckDrift = async (drift: PostureDriftEventItem) => {
    try {
      await apiClient.post(`/api/smtp/posture-drifts/${drift.id}/acknowledge`, {
        acknowledged: !drift.acknowledged,
      });
      await loadWatchlist(true);
      if (selectedId) loadHistory(selectedId);
    } catch {
      showToast('Failed to update drift alert status.', 'error');
    }
  };

  const handleEscalateDrift = async (drift: PostureDriftEventItem) => {
    setEscalatingDriftId(drift.id);
    try {
      const res = await apiClient.post(`/api/smtp/posture-drifts/${drift.id}/escalate-soc`);
      const caseNo = res.data?.socCase?.caseNumber || 'SOC Case';
      showToast(`Opened ${caseNo} and logged SIEM syslog event.`, 'success');
      await loadWatchlist(true);
      if (selectedId) loadHistory(selectedId);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not escalate drift to SOC.', 'error');
    } finally {
      setEscalatingDriftId(null);
    }
  };

  const visibleDrifts = useMemo(
    () => (showAckedDrifts ? drifts : drifts.filter((d) => !d.acknowledged)),
    [drifts, showAckedDrifts]
  );

  const historyChartSeries = useMemo(() => {
    if (!historyData?.snapshots) return [];
    return [...historyData.snapshots]
      .reverse()
      .map((snap) => ({
        time: new Date(snap.createdAt).toLocaleString([], {
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
          hour12: false,
        }),
        Score: snap.score,
        grade: snap.grade,
      }));
  }, [historyData]);

  // Compute snapshot-to-snapshot comparison for the selected index
  const activeComparison = useMemo(() => {
    const snaps = historyData?.snapshots || [];
    if (snaps.length < 2) return null;
    const curr = snaps[compareIdx];
    const prev = snaps[compareIdx + 1];
    if (!curr || !prev) return null;

    type SnapCheck = NonNullable<PostureSnapshotItem['report']['checks']>[number];
    const prevMap = new Map<string, SnapCheck>(
      (prev.report?.checks || []).map((c) => [c.id, c])
    );
    const rows = (curr.report?.checks || []).map((c) => {
      const p = prevMap.get(c.id);
      const changed =
        !p ||
        p.status !== c.status ||
        p.score !== c.score ||
        (p.rawRecord || '') !== (c.rawRecord || '');
      return {
        id: c.id,
        protocol: c.protocol,
        prevStatus: p?.status || 'info',
        currStatus: c.status,
        scoreDelta: p ? c.score - p.score : 0,
        prevRaw: p?.rawRecord || null,
        currRaw: c.rawRecord || null,
        changed,
      };
    });
    return {
      curr,
      prev,
      scoreDelta: curr.score - prev.score,
      rows,
      changedCount: rows.filter((r) => r.changed).length,
    };
  }, [historyData, compareIdx]);

  return (
    <div data-testid="smtp-posture-watchlist-panel" className="space-y-6">
      {/* KPI Summary Strip + Controls */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Eye size={15} className="ui-accent-text" />
              <span>Continuous Multi-Domain Posture Watchlist &amp; Drift Monitor</span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Tracks SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and BIMI snapshots over time. Regressions auto-log to SIEM syslog, dispatch webhooks, and open SOC Cases.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => loadWatchlist(true)}
              className="p-2 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Refresh watchlist"
              aria-label="Refresh watchlist"
            >
              <RefreshCw size={13} />
            </button>
            <button
              type="button"
              data-testid="watchlist-scan-all-btn"
              disabled={scanningAll || domains.length === 0}
              onClick={handleScanAll}
              className="px-3.5 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              {scanningAll ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              <span>{scanningAll ? 'Scanning All...' : `Scan Watchlist (${summary.enabledDomains})`}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-200/70 dark:border-slate-800/80">
          <div>
            <div className="text-[11px] text-slate-500">Monitored Domains</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {summary.totalDomains}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500">Avg Posture Score</div>
            <div className={`text-xl font-bold font-mono tabular-nums ${scoreColorClass(summary.averageScore)}`}>
              {summary.averageScore !== null ? `${summary.averageScore}/100` : '—'}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500">Active Drift Alerts</div>
            <div
              className={`text-xl font-bold font-mono tabular-nums ${
                summary.unacknowledgedDrifts > 0
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {summary.unacknowledgedDrifts}
            </div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500">High / Critical Drifts</div>
            <div
              className={`text-xl font-bold font-mono tabular-nums ${
                summary.criticalDrifts > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-slate-700 dark:text-slate-300'
              }`}
            >
              {summary.criticalDrifts}
            </div>
          </div>
        </div>

        {/* Add Domain Inline Form */}
        <form
          onSubmit={(e) => handleAddDomain(e)}
          className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 space-y-2.5"
        >
          <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
            <input
              type="text"
              data-testid="watchlist-domain-input"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="Add domain (e.g. corp.example.com)"
              className="md:col-span-4 px-3 py-2 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder="Label (e.g. Primary Corporate)"
              className="md:col-span-3 px-3 py-2 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={newSelectors}
              onChange={(e) => setNewSelectors(e.target.value)}
              placeholder="Custom DKIM selectors (optional)"
              className="md:col-span-3 px-3 py-2 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              data-testid="watchlist-add-btn"
              disabled={adding}
              className="md:col-span-2 px-3 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              {adding ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
              <span>Add &amp; Audit</span>
            </button>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={newAutoSoc}
                  onChange={(e) => setNewAutoSoc(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                <span>Auto-open SOC Case on High/Critical drift</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={newWebhooks}
                  onChange={(e) => setNewWebhooks(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                <span>Dispatch Slack/Teams/PagerDuty webhooks</span>
              </label>
            </div>
            <div className="flex items-center gap-1.5">
              <span>Quick add:</span>
              {['google.com', 'cloudflare.com', 'github.com'].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  disabled={adding}
                  onClick={() => handleAddDomain(undefined, preset)}
                  className="px-2 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 font-mono text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  +{preset}
                </button>
              ))}
            </div>
          </div>
        </form>
      </div>

      {/* Monitored Domains Table */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Watched Domains ({domains.length})
          </div>
          {summary.lastScanAt && (
            <span className="text-[11px] font-mono tabular-nums text-slate-400">
              Last audit {new Date(summary.lastScanAt).toLocaleTimeString([], { hour12: false })}
            </span>
          )}
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400 inline-flex items-center justify-center w-full gap-2">
            <Loader2 size={14} className="animate-spin" />
            <span>Loading domain posture watchlist...</span>
          </div>
        ) : domains.length === 0 ? (
          <div className="p-8 text-center space-y-2">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              No corporate domains in your posture watchlist yet
            </p>
            <p className="text-xs text-slate-500">
              Add your primary mail domains above to establish a baseline and catch SPF, DKIM, DMARC, or MTA-STS drift automatically.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 font-medium">
                  <th className="px-5 py-2.5">Domain</th>
                  <th className="px-3 py-2.5">Grade / Score</th>
                  <th className="px-3 py-2.5">Trend</th>
                  <th className="px-3 py-2.5">Drifts</th>
                  <th className="px-3 py-2.5">Auto-Response</th>
                  <th className="px-3 py-2.5">Last Audited</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                {domains.map((item) => {
                  const isSelected = selectedId === item.id;
                  const prevScore =
                    item.recentScores.length >= 2
                      ? item.recentScores[item.recentScores.length - 2].score
                      : null;
                  const delta =
                    prevScore !== null && item.lastScore !== null ? item.lastScore - prevScore : null;

                  return (
                    <tr
                      key={item.id}
                      className={`transition-colors ${
                        isSelected
                          ? 'bg-blue-500/5 dark:bg-blue-500/10'
                          : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/30'
                      }`}
                    >
                      <td className="px-5 py-2.5">
                        <button
                          type="button"
                          onClick={() => loadHistory(item.id)}
                          className="text-left group"
                        >
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 group-hover:ui-accent-text">
                            {item.domain}
                          </div>
                          {item.label && (
                            <div className="text-[11px] text-slate-400">{item.label}</div>
                          )}
                        </button>
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums whitespace-nowrap">
                        {item.lastScore !== null ? (
                          <span className={`font-bold ${scoreColorClass(item.lastScore)}`}>
                            {item.lastGrade} · {item.lastScore}/100
                          </span>
                        ) : (
                          <span className="text-slate-400">Pending</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums whitespace-nowrap">
                        {delta !== null ? (
                          <span
                            className={`inline-flex items-center gap-1 text-[11px] font-semibold ${
                              delta < 0
                                ? 'text-red-600 dark:text-red-400'
                                : delta > 0
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-slate-400'
                            }`}
                          >
                            {delta < 0 ? (
                              <TrendingDown size={12} />
                            ) : delta > 0 ? (
                              <TrendingUp size={12} />
                            ) : null}
                            {delta > 0 ? `+${delta}` : delta}
                          </span>
                        ) : (
                          <span className="text-[11px] text-slate-400">
                            {item.recentScores.length} snap{item.recentScores.length === 1 ? '' : 's'}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        {item.unacknowledgedDrifts > 0 ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 ui-radius-sm text-[11px] font-semibold text-amber-700 dark:text-amber-400 bg-amber-500/10 border border-amber-500/30">
                            <AlertTriangle size={11} />
                            {item.unacknowledgedDrifts} open
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[11px] text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 size={11} />
                            Clean
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5 text-[10px]">
                          <button
                            type="button"
                            onClick={() => handleToggleOption(item, 'autoCreateSocCase')}
                            className={`px-2 py-0.5 ui-radius-sm border transition-colors ${
                              item.autoCreateSocCase
                                ? 'border-emerald-500/40 text-emerald-700 dark:text-emerald-400 bg-emerald-500/10'
                                : 'border-slate-200 dark:border-slate-700 text-slate-400'
                            }`}
                            title="Toggle automatic SOC Case creation on High/Critical drift"
                          >
                            SOC {item.autoCreateSocCase ? 'On' : 'Off'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleToggleOption(item, 'notifyWebhooks')}
                            className={`px-2 py-0.5 ui-radius-sm border transition-colors ${
                              item.notifyWebhooks
                                ? 'border-blue-500/40 text-blue-700 dark:text-blue-400 bg-blue-500/10'
                                : 'border-slate-200 dark:border-slate-700 text-slate-400'
                            }`}
                            title="Toggle Slack/Teams/PagerDuty webhook notifications"
                          >
                            Webhook {item.notifyWebhooks ? 'On' : 'Off'}
                          </button>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {item.lastCheckedAt
                          ? new Date(item.lastCheckedAt).toLocaleString([], {
                              month: 'short',
                              day: 'numeric',
                              hour: '2-digit',
                              minute: '2-digit',
                              hour12: false,
                            })
                          : 'Never'}
                      </td>
                      <td className="px-5 py-2.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={scanningId === item.id}
                          onClick={() => handleScanOne(item)}
                          className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 mr-1"
                          title="Run live posture check now"
                          aria-label={`Scan ${item.domain}`}
                        >
                          {scanningId === item.id ? (
                            <Loader2 size={13} className="animate-spin" />
                          ) : (
                            <RefreshCw size={13} />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => loadHistory(item.id)}
                          className="p-1.5 text-slate-500 hover:ui-accent-text mr-1"
                          title="Inspect snapshot history and DNS record diff"
                          aria-label={`History for ${item.domain}`}
                        >
                          <GitCompareArrows size={13} />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteDomain(item)}
                          className="p-1.5 text-slate-400 hover:text-red-500"
                          title="Remove from watchlist"
                          aria-label={`Remove ${item.domain}`}
                        >
                          <Trash2 size={13} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Selected Domain History & Side-by-Side DNS Record Diff Inspector */}
      {selectedId && (
        <div className="ui-surface-card p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/70 dark:border-slate-800/80 pb-3">
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <GitCompareArrows size={14} className="ui-accent-text" />
                <span>
                  Posture History &amp; DNS Diff:{' '}
                  <span className="font-mono">{historyData?.domain?.domain || '...'}</span>
                </span>
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5">
                {historyData?.snapshots.length || 0} persisted snapshot(s). Run a second scan any time to compare DNS records side by side.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedId(null);
                setHistoryData(null);
              }}
              className="text-xs text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              Close Inspector
            </button>
          </div>

          {historyLoading ? (
            <div className="py-8 text-center text-xs text-slate-400 inline-flex items-center justify-center w-full gap-2">
              <Loader2 size={14} className="animate-spin" />
              <span>Loading snapshot history...</span>
            </div>
          ) : (
            <>
              {historyChartSeries.length > 0 && (
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={historyChartSeries} margin={{ top: 6, right: 12, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                      <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                      <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                      <Tooltip
                        contentStyle={{
                          fontSize: '11px',
                          borderRadius: '6px',
                          border: '1px solid rgba(148,163,184,0.25)',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="Score"
                        stroke="#3b82f6"
                        strokeWidth={2}
                        fill="#3b82f6"
                        fillOpacity={0.14}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}

              {activeComparison ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500">Comparing snapshot:</span>
                      <select
                        value={compareIdx}
                        onChange={(e) => setCompareIdx(Number(e.target.value))}
                        className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs font-mono"
                      >
                        {(historyData?.snapshots || []).slice(0, -1).map((snap, idx) => (
                          <option key={snap.id} value={idx}>
                            {new Date(snap.createdAt).toLocaleString()} ({snap.score}/100) vs prev
                          </option>
                        ))}
                      </select>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      Delta:{' '}
                      <strong
                        className={
                          activeComparison.scoreDelta < 0
                            ? 'text-red-500'
                            : activeComparison.scoreDelta > 0
                            ? 'text-emerald-500'
                            : 'text-slate-500'
                        }
                      >
                        {activeComparison.scoreDelta > 0
                          ? `+${activeComparison.scoreDelta}`
                          : activeComparison.scoreDelta}
                      </strong>{' '}
                      · {activeComparison.changedCount} protocol change(s)
                    </span>
                  </div>

                  <div className="overflow-x-auto border border-slate-200/70 dark:border-slate-800/80 ui-radius-sm">
                    <table className="w-full text-xs text-left">
                      <thead>
                        <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500">
                          <th className="px-3 py-2">Protocol</th>
                          <th className="px-3 py-2">Status Shift</th>
                          <th className="px-3 py-2">Previous DNS Record</th>
                          <th className="px-3 py-2">Current DNS Record</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                        {activeComparison.rows.map((row) => (
                          <tr
                            key={row.id}
                            className={row.changed ? 'bg-amber-500/5' : ''}
                          >
                            <td className="px-3 py-2 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {row.protocol}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] whitespace-nowrap">
                              <span className="uppercase text-slate-500">{row.prevStatus}</span>
                              <ArrowRight size={10} className="inline mx-1 text-slate-400" />
                              <span
                                className={`uppercase font-semibold ${
                                  row.currStatus === 'pass'
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : row.currStatus === 'fail'
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-amber-600 dark:text-amber-400'
                                }`}
                              >
                                {row.currStatus}
                              </span>
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-slate-500 break-all max-w-[260px]">
                              {row.prevRaw || '—'}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-slate-800 dark:text-slate-200 break-all max-w-[260px]">
                              {row.currRaw || '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500 bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800 ui-radius-sm p-3">
                  Baseline snapshot recorded. Click the scan icon for this domain whenever you want to capture a new snapshot and inspect DNS record diffs.
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* Drift Alerts & Automated SIEM/Webhook/SOC Response Log */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <ShieldAlert size={14} className="text-amber-500" />
            <span>Posture Drift Alerts ({visibleDrifts.length})</span>
          </div>
          <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={showAckedDrifts}
              onChange={(e) => setShowAckedDrifts(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-700"
            />
            <span>Show acknowledged ({drifts.filter((d) => d.acknowledged).length})</span>
          </label>
        </div>

        {visibleDrifts.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No {showAckedDrifts ? '' : 'unacknowledged '}posture drift alerts recorded.
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {visibleDrifts.map((drift) => (
              <div
                key={drift.id}
                className="px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`px-2 py-0.5 ui-radius-sm border text-[10px] font-semibold uppercase ${severityColorClass(
                        drift.severity
                      )}`}
                    >
                      {drift.severity}
                    </span>
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {drift.domain}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {drift.previousScore} → {drift.currentScore}/100 ({drift.scoreDelta > 0 ? `+${drift.scoreDelta}` : drift.scoreDelta})
                    </span>
                    <span className="text-[11px] text-slate-400">
                      {new Date(drift.createdAt).toLocaleString()}
                    </span>
                  </div>
                  <div className="text-xs text-slate-700 dark:text-slate-300">{drift.summary}</div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    {drift.siemLogged && (
                      <button
                        type="button"
                        onClick={() => onNavigateTab?.('syslogsiem')}
                        className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        <Radio size={11} />
                        <span>SIEM Syslog Logged</span>
                      </button>
                    )}
                    {drift.webhookSentCount > 0 && (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <Bell size={11} />
                        <span>{drift.webhookSentCount} Webhook(s) Sent</span>
                      </span>
                    )}
                    {drift.socCaseNumber && (
                      <button
                        type="button"
                        onClick={() => onNavigateTab?.('soccases')}
                        className="inline-flex items-center gap-1 font-mono font-semibold text-amber-700 dark:text-amber-400 hover:underline"
                      >
                        <Briefcase size={11} />
                        <span>{drift.socCaseNumber}</span>
                      </button>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {!drift.socCaseNumber && (
                    <button
                      type="button"
                      disabled={escalatingDriftId === drift.id}
                      onClick={() => handleEscalateDrift(drift)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      {escalatingDriftId === drift.id ? (
                        <Loader2 size={12} className="animate-spin" />
                      ) : (
                        <Briefcase size={12} />
                      )}
                      <span>Open SOC Case</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleAckDrift(drift)}
                    className={`px-2.5 py-1.5 ui-radius-sm border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap ${
                      drift.acknowledged
                        ? 'border-emerald-500/30 text-emerald-700 dark:text-emerald-400 bg-emerald-500/10'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Check size={12} />
                    <span>{drift.acknowledged ? 'Acknowledged' : 'Acknowledge'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
