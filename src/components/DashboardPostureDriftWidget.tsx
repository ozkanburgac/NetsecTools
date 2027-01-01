import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Loader2,
  ArrowRight,
  Check,
  Briefcase,
  CheckCircle2,
  Eye,
  Lock,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import type {
  WatchlistDomainItem,
  PostureDriftEventItem,
} from './SmtpPostureWatchlistPanel';

interface DashboardPostureDriftWidgetProps {
  onOpenWatchlist: () => void;
  onOpenSocCases: () => void;
  onOpenTransportAudit?: () => void;
}

function scoreColor(score: number | null) {
  if (score === null) return 'text-slate-400';
  if (score >= 85) return 'text-emerald-600 dark:text-emerald-400';
  if (score >= 70) return 'text-amber-600 dark:text-amber-400';
  return 'text-red-600 dark:text-red-400';
}

export default function DashboardPostureDriftWidget({
  onOpenWatchlist,
  onOpenSocCases,
  onOpenTransportAudit,
}: DashboardPostureDriftWidgetProps) {
  const { showToast } = useToast();
  const [domains, setDomains] = useState<WatchlistDomainItem[]>([]);
  const [drifts, setDrifts] = useState<PostureDriftEventItem[]>([]);
  const [summary, setSummary] = useState<{
    totalDomains: number;
    enabledDomains: number;
    averageScore: number | null;
    unacknowledgedDrifts: number;
    criticalDrifts: number;
  }>({
    totalDomains: 0,
    enabledDomains: 0,
    averageScore: null,
    unacknowledgedDrifts: 0,
    criticalDrifts: 0,
  });
  const [transportStats, setTransportStats] = useState<{
    totalAudits: number;
    uniqueDomains: number;
    avgScore: number | null;
    mtaStsEnforcedCount: number;
    openIncidents: number;
    criticalOpenIncidents: number;
    escalatedIncidents: number;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanningAll, setScanningAll] = useState(false);

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [watchRes, transportRes] = await Promise.all([
        apiClient.get('/api/smtp/posture-watchlist'),
        apiClient.get('/api/smtp/transport-brand/summary?limit=5').catch(() => null),
      ]);
      setDomains(watchRes.data?.domains || []);
      setDrifts((watchRes.data?.recentDrifts || []).filter((d: PostureDriftEventItem) => !d.acknowledged));
      if (watchRes.data?.summary) setSummary(watchRes.data.summary);
      if (transportRes?.data?.stats) setTransportStats(transportRes.data.stats);
    } catch {
      // keep silent on dashboard
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleScanAll = async () => {
    setScanningAll(true);
    try {
      const res = await apiClient.post('/api/smtp/posture-watchlist/scan-all');
      setDomains(res.data?.domains || []);
      setDrifts((res.data?.recentDrifts || []).filter((d: PostureDriftEventItem) => !d.acknowledged));
      if (res.data?.summary) setSummary(res.data.summary);
      showToast(
        `Scanned ${res.data?.scannedCount || 0} monitored domain(s).`,
        res.data?.regressionsDetected > 0 ? 'warning' : 'success'
      );
    } catch {
      showToast('Failed to scan domain watchlist.', 'error');
    } finally {
      setScanningAll(false);
    }
  };

  const handleQuickAck = async (id: number) => {
    try {
      await apiClient.post(`/api/smtp/posture-drifts/${id}/acknowledge`, { acknowledged: true });
      loadData(true);
    } catch {}
  };

  return (
    <div data-testid="dashboard-posture-drift-widget" className="space-y-4">
      {/* Header & KPI Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-4 text-xs flex-wrap">
          <div className="flex items-baseline gap-1.5">
            <span className="text-slate-500">Watched:</span>
            <span className="font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {summary.totalDomains}
            </span>
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-slate-500">Avg Score:</span>
            <span className={`font-mono font-bold tabular-nums ${scoreColor(summary.averageScore)}`}>
              {summary.averageScore !== null ? `${summary.averageScore}/100` : '—'}
            </span>
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-slate-500">Open Drifts:</span>
            <span
              className={`font-mono font-bold tabular-nums ${
                summary.unacknowledgedDrifts > 0
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {summary.unacknowledgedDrifts}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {domains.length > 0 && (
            <button
              type="button"
              disabled={scanningAll}
              onClick={handleScanAll}
              className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              {scanningAll ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
              <span>Scan All</span>
            </button>
          )}
          {onOpenTransportAudit && (
            <button
              type="button"
              onClick={onOpenTransportAudit}
              className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Lock size={12} className="text-sky-500" />
              <span>Transport &amp; BIMI</span>
            </button>
          )}
          <button
            type="button"
            onClick={onOpenWatchlist}
            className="px-2.5 py-1 ui-radius-sm ui-accent-soft text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap"
          >
            <span>Open Watchlist</span>
            <ArrowRight size={12} />
          </button>
        </div>
      </div>

      {/* Live Transport Security (MTA-STS / TLS / BIMI) Correlated Ops Bar */}
      {transportStats && (
        <div className="px-3 py-2 ui-radius-sm border border-slate-200/70 dark:border-slate-800/80 bg-slate-50/70 dark:bg-slate-900/40 flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="font-semibold text-slate-700 dark:text-slate-300 inline-flex items-center gap-1">
              <Lock size={11} className="text-sky-500" />
              <span>Transport &amp; BIMI Ops:</span>
            </span>
            <span className="text-slate-500">
              Audited: <strong className="font-mono text-slate-900 dark:text-slate-100">{transportStats.uniqueDomains}</strong>
            </span>
            <span className="text-slate-500">
              MTA-STS Enforced:{' '}
              <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                {transportStats.mtaStsEnforcedCount}
              </strong>
            </span>
            <span className="text-slate-500">
              Correlated Alerts:{' '}
              <strong
                className={`font-mono ${
                  transportStats.openIncidents > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {transportStats.openIncidents}
              </strong>
              {transportStats.escalatedIncidents > 0 && (
                <span className="ml-1 text-rose-500 font-mono">
                  ({transportStats.escalatedIncidents} SOC)
                </span>
              )}
            </span>
          </div>
          {onOpenTransportAudit && (
            <button
              type="button"
              onClick={onOpenTransportAudit}
              className="text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
            >
              <span>Inspect TLS/BIMI</span>
              <ArrowRight size={11} />
            </button>
          )}
        </div>
      )}

      {loading ? (
        <div className="py-6 text-center text-xs text-slate-400 inline-flex items-center justify-center w-full gap-2">
          <Loader2 size={13} className="animate-spin" />
          <span>Loading email posture watchlist...</span>
        </div>
      ) : domains.length === 0 ? (
        <div className="p-4 ui-radius-sm border border-dashed border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
              <Eye size={13} className="ui-accent-text" />
              <span>Continuous Email Domain Posture Monitoring</span>
            </div>
            <p className="text-[11px] text-slate-500">
              Add your corporate domains to track SPF, DKIM, DMARC, and MTA-STS changes with automatic SIEM, webhook, and SOC alerts.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenWatchlist}
            className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold whitespace-nowrap self-start sm:self-auto"
          >
            Add Domains
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Watched Domains Compact List */}
          <div className="border border-slate-200/70 dark:border-slate-800/80 ui-radius-sm divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {domains.slice(0, 5).map((d) => (
              <div key={d.id} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {d.domain}
                  </div>
                  <div className="text-[10px] text-slate-400">
                    {d.label || (d.lastCheckedAt ? `Checked ${new Date(d.lastCheckedAt).toLocaleDateString()}` : 'Pending')}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0 font-mono tabular-nums">
                  {d.unacknowledgedDrifts > 0 ? (
                    <span className="text-[10px] text-amber-600 dark:text-amber-400 inline-flex items-center gap-0.5">
                      <AlertTriangle size={10} />
                      {d.unacknowledgedDrifts}
                    </span>
                  ) : (
                    <CheckCircle2 size={11} className="text-emerald-500" />
                  )}
                  <span className={`font-bold ${scoreColor(d.lastScore)}`}>
                    {d.lastGrade || '—'} {d.lastScore !== null ? `${d.lastScore}` : ''}
                  </span>
                </div>
              </div>
            ))}
          </div>

          {/* Active Drift Alerts Compact Feed */}
          <div className="border border-slate-200/70 dark:border-slate-800/80 ui-radius-sm divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {drifts.length === 0 ? (
              <div className="p-4 text-xs text-slate-500 flex items-center gap-2">
                <ShieldCheck size={14} className="text-emerald-500 shrink-0" />
                <span>All monitored domains are aligned with their last baseline — zero active drift alerts.</span>
              </div>
            ) : (
              drifts.slice(0, 4).map((drift) => (
                <div key={drift.id} className="px-3 py-2 flex items-start justify-between gap-2 text-xs">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`text-[10px] font-semibold uppercase ${
                          drift.severity === 'Critical'
                            ? 'text-red-500'
                            : drift.severity === 'High'
                            ? 'text-amber-500'
                            : 'text-blue-500'
                        }`}
                      >
                        {drift.severity}
                      </span>
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {drift.domain}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {drift.previousScore}→{drift.currentScore}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 line-clamp-1">{drift.summary}</div>
                    {drift.socCaseNumber && (
                      <button
                        type="button"
                        onClick={onOpenSocCases}
                        className="inline-flex items-center gap-1 text-[10px] font-mono text-amber-600 dark:text-amber-400 hover:underline"
                      >
                        <Briefcase size={10} />
                        <span>{drift.socCaseNumber}</span>
                      </button>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => handleQuickAck(drift.id)}
                    className="p-1 text-slate-400 hover:text-emerald-500 shrink-0"
                    title="Acknowledge drift alert"
                    aria-label={`Acknowledge drift on ${drift.domain}`}
                  >
                    <Check size={13} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
