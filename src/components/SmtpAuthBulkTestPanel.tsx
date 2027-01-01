import React, { useCallback, useEffect, useState } from 'react';
import {
  Layers,
  Play,
  Loader2,
  Download,
  RefreshCw,
  Trash2,
  XCircle,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  ArrowUpRight,
  ShieldCheck,
  ShieldAlert,
  Globe,
  FileCode2,
  Search,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

interface BulkDomainItemResult {
  domain: string;
  status: 'ok' | 'error';
  error?: string;
  dkimSelector: string;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  passedScenarios: number;
  totalScenarios: number;
  bypasses: number;
  falsePositives: number;
  spfValid: boolean;
  spfLookups: number;
  spfQualifier: string;
  dkimValid: boolean;
  dkimBits: number;
  dmarcPolicy: string;
  dmarcSubdomainPolicy: string;
  dmarcNpPolicy: string;
  dmarcPct: number;
  records: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
  wildcard: {
    checked: boolean;
    status: 'Protected' | 'Partial Protection' | 'Exposed' | 'Skipped';
    grade: string;
    score: number;
    hasWildcardSpf: boolean;
    hasWildcardMxOrA: boolean;
    effectiveNpPolicy: string;
    unallocatedSpoofDisposition: string;
  };
  topIssues: string[];
}

interface BulkDomainAuthRunRecord {
  id: string;
  createdAt: string;
  durationMs: number;
  mode: 'live_dns' | 'draft_template';
  includeWildcardCheck: boolean;
  customSelector: string;
  totalDomains: number;
  succeededDomains: number;
  failedDomains: number;
  avgReadinessScore: number;
  avgPassRate: number;
  enforcingRejectCount: number;
  totalBypasses: number;
  wildcardProtectedCount: number;
  wildcardExposedCount: number;
  results: BulkDomainItemResult[];
}

interface BulkDomainAuthRunSummary {
  id: string;
  createdAt: string;
  durationMs: number;
  mode: 'live_dns' | 'draft_template';
  includeWildcardCheck: boolean;
  totalDomains: number;
  avgReadinessScore: number;
  avgPassRate: number;
  enforcingRejectCount: number;
  totalBypasses: number;
  wildcardProtectedCount: number;
  wildcardExposedCount: number;
}

interface SmtpAuthBulkTestPanelProps {
  studioDomain: string;
  studioSelector: string;
  studioSpfRecord: string;
  studioDkimRecord: string;
  studioDmarcRecord: string;
  onLoadDomainIntoStudio: (payload: {
    domain: string;
    selector: string;
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  }) => void;
  onInspectWildcardDomain: (domain: string) => void;
  onInspectRunLogs?: (runId: string) => void;
}

function gradeBadgeClasses(grade: string): string {
  if (grade === 'A+' || grade === 'A') {
    return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
  }
  if (grade === 'B') return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
  if (grade === 'C') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
  return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
}

function wildcardBadgeClasses(status: string): string {
  if (status === 'Protected') return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';
  if (status === 'Partial Protection') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300';
  if (status === 'Exposed') return 'bg-rose-500/15 text-rose-700 dark:text-rose-300';
  return 'bg-slate-500/15 text-slate-500';
}

export default function SmtpAuthBulkTestPanel({
  studioDomain,
  studioSelector,
  studioSpfRecord,
  studioDkimRecord,
  studioDmarcRecord,
  onLoadDomainIntoStudio,
  onInspectWildcardDomain,
  onInspectRunLogs,
}: SmtpAuthBulkTestPanelProps) {
  const { showToast } = useToast();

  const [domainsInput, setDomainsInput] = useState<string>(
    `${studioDomain || 'corp.example.com'}\nmail.${studioDomain || 'corp.example.com'}\nbilling.${studioDomain || 'corp.example.com'}`
  );
  const [mode, setMode] = useState<'live_dns' | 'draft_template'>('draft_template');
  const [includeWildcardCheck, setIncludeWildcardCheck] = useState<boolean>(true);
  const [draftWildcardSpf, setDraftWildcardSpf] = useState<string>('v=spf1 -all');
  const [customSelector, setCustomSelector] = useState<string>(studioSelector || 's2026');

  const [running, setRunning] = useState<boolean>(false);
  const [loadingRuns, setLoadingRuns] = useState<boolean>(false);
  const [savedRuns, setSavedRuns] = useState<BulkDomainAuthRunSummary[]>([]);
  const [activeRun, setActiveRun] = useState<BulkDomainAuthRunRecord | null>(null);
  const [expandedDomain, setExpandedDomain] = useState<string | null>(null);
  const [filterText, setFilterText] = useState<string>('');
  const [filterRiskOnly, setFilterRiskOnly] = useState<boolean>(false);

  const fetchSavedRuns = useCallback(async () => {
    setLoadingRuns(true);
    try {
      const res = await fetch('/api/smtp/records/bulk-runs?limit=25');
      const data = await res.json();
      if (res.ok && data.ok) {
        setSavedRuns(data.runs || []);
      }
    } catch {
      // non-fatal
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  useEffect(() => {
    fetchSavedRuns();
  }, [fetchSavedRuns]);

  const handleRunBulk = async () => {
    setRunning(true);
    try {
      const res = await fetch('/api/smtp/records/bulk-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domains: domainsInput,
          mode,
          includeWildcardCheck,
          customSelector,
          templateSourceDomain: studioDomain,
          draftSpfRecord: studioSpfRecord,
          draftWildcardSpfRecord: draftWildcardSpf,
          draftDkimRecord: studioDkimRecord,
          draftDmarcRecord: studioDmarcRecord,
          logToEventLedger: true,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Bulk domain test failed');
      setActiveRun(data.run);
      setSavedRuns(data.runs || []);
      setExpandedDomain(null);
      showToast(
        `Bulk sweep completed for ${data.run.totalDomains} domain(s) — Avg Score ${data.run.avgReadinessScore}/100`,
        data.run.totalBypasses > 0 || data.run.wildcardExposedCount > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Bulk domain testing failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleLoadRun = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/records/bulk-runs/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Failed to load bulk run');
      setActiveRun(data.run);
      setExpandedDomain(null);
    } catch (err: any) {
      showToast(err?.message || 'Could not load bulk run', 'error');
    }
  };

  const handleDeleteRun = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/records/bulk-runs/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (res.ok && data.ok) {
        setSavedRuns(data.runs || []);
        if (activeRun?.id === id) setActiveRun(null);
        showToast('Bulk run deleted', 'info');
      }
    } catch {
      showToast('Failed to delete bulk run', 'error');
    }
  };

  const downloadFile = (filename: string, content: string, mime = 'text/plain') => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const exportCsv = (run: BulkDomainAuthRunRecord) => {
    const header = [
      'Domain',
      'Status',
      'Grade',
      'ReadinessScore',
      'PassRate%',
      'Bypasses',
      'SPF_Qualifier',
      'SPF_Lookups',
      'DKIM_Bits',
      'DMARC_p',
      'DMARC_sp',
      'DMARC_np',
      'Wildcard_Status',
      'Wildcard_Score',
      'Unallocated_Spoof_Verdict',
    ];
    const rows = run.results.map((r) => [
      r.domain,
      r.status,
      r.overallGrade,
      r.readinessScore,
      r.passRate,
      r.bypasses,
      r.spfQualifier,
      r.spfLookups,
      r.dkimBits,
      r.dmarcPolicy,
      r.dmarcSubdomainPolicy,
      r.dmarcNpPolicy,
      r.wildcard.status,
      r.wildcard.score,
      r.wildcard.unallocatedSpoofDisposition,
    ]);
    const csv = [header.join(','), ...rows.map((row) => row.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(','))].join('\n');
    downloadFile(`bulk-email-auth-${run.id}.csv`, csv, 'text/csv');
  };

  const filteredResults = (activeRun?.results || []).filter((item) => {
    if (filterRiskOnly && item.bypasses === 0 && item.wildcard.status !== 'Exposed' && item.status === 'ok') {
      return false;
    }
    if (filterText.trim() && !item.domain.toLowerCase().includes(filterText.trim().toLowerCase())) {
      return false;
    }
    return true;
  });

  const parsedPreviewCount = domainsInput
    .split(/[\n,;\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.includes('.')).length;

  return (
    <div data-testid="smtp-bulk-domain-panel" className="space-y-5">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-5 ui-surface-card p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Layers size={15} className="ui-accent-text" />
              <span>Bulk Domain Testing Suite (Up to 25 Domains)</span>
            </h4>
            <span className="px-2 py-0.5 ui-radius-sm bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">
              {Math.min(25, parsedPreviewCount)} queued
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              data-testid="bulk-mode-live"
              onClick={() => setMode('live_dns')}
              className={clsx(
                'p-2.5 ui-radius-sm border text-left transition-colors',
                mode === 'live_dns'
                  ? 'ui-accent-soft border-blue-500/40 font-semibold'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-900/40'
              )}
            >
              <div className="flex items-center gap-1.5">
                <Globe size={13} />
                <span>Live DNS Audit + Sim</span>
              </div>
              <div className="text-[10px] opacity-80 font-normal mt-0.5">
                Queries real public SPF/DKIM/DMARC + wildcards
              </div>
            </button>
            <button
              type="button"
              data-testid="bulk-mode-draft"
              onClick={() => setMode('draft_template')}
              className={clsx(
                'p-2.5 ui-radius-sm border text-left transition-colors',
                mode === 'draft_template'
                  ? 'ui-accent-soft border-blue-500/40 font-semibold'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-900/40'
              )}
            >
              <div className="flex items-center gap-1.5">
                <FileCode2 size={13} />
                <span>Apply Studio Draft</span>
              </div>
              <div className="text-[10px] opacity-80 font-normal mt-0.5">
                Pre-flight test your draft records across domains
              </div>
            </button>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                Domains (one per line or comma-separated)
              </label>
              <div className="flex items-center gap-2 text-[11px]">
                <button
                  type="button"
                  onClick={() => {
                    setMode('live_dns');
                    setDomainsInput('google.com\ngithub.com\ncloudflare.com\nexample.com');
                  }}
                  className="ui-accent-text hover:underline"
                >
                  Public Sample
                </button>
                <span className="text-slate-400">·</span>
                <button
                  type="button"
                  onClick={() => {
                    const base = studioDomain || 'corp.example.com';
                    setMode('draft_template');
                    setDomainsInput(`${base}\nmail.${base}\nbilling.${base}\nsupport.${base}\nparked-brand.example.net`);
                  }}
                  className="ui-accent-text hover:underline"
                >
                  Enterprise Portfolio
                </button>
              </div>
            </div>
            <textarea
              rows={5}
              data-testid="bulk-domains-textarea"
              value={domainsInput}
              onChange={(e) => setDomainsInput(e.target.value)}
              placeholder={'example.com\nmail.example.com\npartner-brand.org'}
              className="w-full p-2.5 ui-radius-sm font-mono text-xs bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">Custom DKIM Selector Hint</label>
              <input
                type="text"
                value={customSelector}
                onChange={(e) => setCustomSelector(e.target.value)}
                placeholder="s2026"
                className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>
            {mode === 'draft_template' && (
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Draft Wildcard SPF (*.domain)</label>
                <input
                  type="text"
                  value={draftWildcardSpf}
                  onChange={(e) => setDraftWildcardSpf(e.target.value)}
                  placeholder="v=spf1 -all"
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            )}
          </div>

          <label className="flex items-center gap-2 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={includeWildcardCheck}
              onChange={(e) => setIncludeWildcardCheck(e.target.checked)}
            />
            <span>Run per-domain Wildcard &amp; Unallocated Subdomain Verification (<code className="font-mono">*.domain / sp= / np=</code>)</span>
          </label>

          <button
            type="button"
            data-testid="bulk-run-suite-btn"
            onClick={handleRunBulk}
            disabled={running}
            className="w-full py-2.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-2 disabled:opacity-50"
          >
            {running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
            <span>{running ? 'Running Bulk Domain Suite…' : 'Run Bulk Domain Verification Suite'}</span>
          </button>

          <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-700 dark:text-slate-300">
                Saved Bulk Runs ({savedRuns.length})
              </span>
              <button
                type="button"
                onClick={fetchSavedRuns}
                className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1"
              >
                <RefreshCw size={11} className={loadingRuns ? 'animate-spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>
            {savedRuns.length === 0 ? (
              <div className="text-[11px] text-slate-500 py-2">No bulk sweeps recorded yet.</div>
            ) : (
              <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
                {savedRuns.map((r) => (
                  <div
                    key={r.id}
                    onClick={() => handleLoadRun(r.id)}
                    className={clsx(
                      'p-2 ui-radius-sm border cursor-pointer flex items-center justify-between gap-2 transition-colors',
                      activeRun?.id === r.id
                        ? 'ui-accent-soft border-blue-500/40'
                        : 'border-slate-200/70 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-900/50'
                    )}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-[11px] text-slate-900 dark:text-slate-100 truncate">
                        {r.totalDomains} domain{r.totalDomains !== 1 ? 's' : ''} · Avg {r.avgReadinessScore}/100 ({r.mode === 'live_dns' ? 'Live DNS' : 'Draft'})
                      </div>
                      <div className="text-[10px] text-slate-500">
                        {new Date(r.createdAt).toLocaleString()} · {r.totalBypasses} bypass · {r.wildcardExposedCount} wildcard exposed
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteRun(r.id);
                      }}
                      className="text-slate-400 hover:text-rose-500 p-1 shrink-0"
                      aria-label="Delete bulk run"
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="xl:col-span-7 space-y-4">
          {!activeRun ? (
            <div className="ui-surface-card p-12 text-center space-y-3">
              <Layers size={30} className="mx-auto text-slate-400" />
              <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                Evaluate Your Entire Domain Portfolio in One Sweep
              </div>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Paste up to 25 domains on the left to run concurrent SPF, DKIM, DMARC, 10-scenario spoofing simulations, and wildcard subdomain exposure verification.
              </p>
            </div>
          ) : (
            <>
              <div className="ui-surface-card p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                      Bulk Sweep Results ({activeRun.totalDomains} Domains · {activeRun.mode === 'live_dns' ? 'Live DNS' : 'Draft Template'})
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      Run <span className="font-mono">{activeRun.id}</span> · Completed in {activeRun.durationMs}ms
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <button
                      type="button"
                      onClick={() => exportCsv(activeRun)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                    >
                      <Download size={12} />
                      <span>Export CSV</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadFile(`bulk-email-auth-${activeRun.id}.json`, JSON.stringify(activeRun, null, 2), 'application/json')
                      }
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                    >
                      <Download size={12} />
                      <span>Export JSON</span>
                    </button>
                    {onInspectRunLogs && (
                      <button
                        type="button"
                        onClick={() => onInspectRunLogs(activeRun.id)}
                        className="px-2.5 py-1.5 ui-radius-sm ui-accent-soft font-semibold inline-flex items-center gap-1"
                      >
                        <ArrowUpRight size={12} />
                        <span>Event Logs</span>
                      </button>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
                  <div className="p-2.5 ui-radius-sm bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] uppercase text-slate-500">Avg Readiness</div>
                    <div className="text-lg font-bold text-slate-900 dark:text-slate-100">{activeRun.avgReadinessScore}/100</div>
                  </div>
                  <div className="p-2.5 ui-radius-sm bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] uppercase text-slate-500">p=reject Coverage</div>
                    <div className="text-lg font-bold text-slate-900 dark:text-slate-100">
                      {activeRun.enforcingRejectCount}/{activeRun.totalDomains}
                    </div>
                  </div>
                  <div className="p-2.5 ui-radius-sm bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] uppercase text-slate-500">Total Bypasses</div>
                    <div
                      className={clsx(
                        'text-lg font-bold',
                        activeRun.totalBypasses > 0 ? 'text-rose-500' : 'text-emerald-500'
                      )}
                    >
                      {activeRun.totalBypasses}
                    </div>
                  </div>
                  <div className="p-2.5 ui-radius-sm bg-emerald-500/5 border border-emerald-500/20">
                    <div className="text-[10px] uppercase text-emerald-600 dark:text-emerald-400">Wildcard Safe</div>
                    <div className="text-lg font-bold text-emerald-700 dark:text-emerald-300">
                      {activeRun.wildcardProtectedCount}
                    </div>
                  </div>
                  <div
                    className={clsx(
                      'p-2.5 ui-radius-sm border',
                      activeRun.wildcardExposedCount > 0
                        ? 'bg-rose-500/10 border-rose-500/30'
                        : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200/70 dark:border-slate-800'
                    )}
                  >
                    <div className="text-[10px] uppercase text-slate-500">Wildcard Exposed</div>
                    <div
                      className={clsx(
                        'text-lg font-bold',
                        activeRun.wildcardExposedCount > 0 ? 'text-rose-500' : 'text-emerald-500'
                      )}
                    >
                      {activeRun.wildcardExposedCount}
                    </div>
                  </div>
                </div>
              </div>

              <div className="ui-surface-card overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-200/70 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="relative flex-1 min-w-[180px] max-w-xs">
                    <Search size={13} className="absolute left-2.5 top-2 text-slate-400" />
                    <input
                      type="text"
                      value={filterText}
                      onChange={(e) => setFilterText(e.target.value)}
                      placeholder="Filter domains…"
                      className="w-full pl-8 pr-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs"
                    />
                  </div>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer text-[11px]">
                    <input
                      type="checkbox"
                      checked={filterRiskOnly}
                      onChange={(e) => setFilterRiskOnly(e.target.checked)}
                    />
                    <span>Show only at-risk / exposed domains</span>
                  </label>
                </div>

                <div className="divide-y divide-slate-200/70 dark:divide-slate-800">
                  {filteredResults.map((row) => {
                    const expanded = expandedDomain === row.domain;
                    return (
                      <div key={row.domain} className="text-xs">
                        <div
                          onClick={() => setExpandedDomain(expanded ? null : row.domain)}
                          className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-900/40 transition-colors"
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            {expanded ? (
                              <ChevronDown size={14} className="text-slate-400 shrink-0" />
                            ) : (
                              <ChevronRight size={14} className="text-slate-400 shrink-0" />
                            )}
                            <span
                              className={clsx(
                                'px-2 py-0.5 rounded text-[11px] font-bold border shrink-0',
                                gradeBadgeClasses(row.overallGrade)
                              )}
                            >
                              {row.overallGrade}
                            </span>
                            <div className="min-w-0">
                              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {row.domain}
                              </div>
                              <div className="text-[10px] text-slate-500">
                                Score {row.readinessScore}/100 · {row.passedScenarios}/{row.totalScenarios} tests · SPF{' '}
                                {row.spfQualifier} ({row.spfLookups}/10) · DMARC p={row.dmarcPolicy}
                                {row.dmarcSubdomainPolicy !== 'inherited' ? ` sp=${row.dmarcSubdomainPolicy}` : ''}
                                {row.dmarcNpPolicy !== 'inherited' ? ` np=${row.dmarcNpPolicy}` : ''}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {row.wildcard.checked && (
                              <span
                                className={clsx(
                                  'px-2 py-0.5 rounded text-[10px] font-semibold inline-flex items-center gap-1',
                                  wildcardBadgeClasses(row.wildcard.status)
                                )}
                              >
                                {row.wildcard.status === 'Protected' ? (
                                  <ShieldCheck size={11} />
                                ) : row.wildcard.status === 'Exposed' ? (
                                  <ShieldAlert size={11} />
                                ) : (
                                  <AlertTriangle size={11} />
                                )}
                                <span>WC: {row.wildcard.status}</span>
                              </span>
                            )}
                            {row.bypasses > 0 ? (
                              <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 font-mono text-[10px] font-bold">
                                {row.bypasses} BYPASS
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-mono text-[10px] font-bold">
                                0 BYPASS
                              </span>
                            )}
                          </div>
                        </div>

                        {expanded && (
                          <div className="px-9 pb-4 pt-1 bg-slate-50/70 dark:bg-slate-950/40 space-y-3">
                            {row.status === 'error' ? (
                              <div className="text-rose-500 text-xs">{row.error}</div>
                            ) : (
                              <>
                                <div className="grid grid-cols-1 gap-1.5 font-mono text-[10px] bg-slate-950 text-slate-200 p-3 ui-radius-sm overflow-x-auto">
                                  <div>
                                    <span className="text-sky-400">SPF:</span> {row.records.spfRecord || '(none)'}
                                  </div>
                                  <div>
                                    <span className="text-emerald-400">DKIM ({row.dkimSelector}):</span>{' '}
                                    {row.records.dkimRecord ? `${row.records.dkimRecord.slice(0, 96)}…` : '(none)'}
                                  </div>
                                  <div>
                                    <span className="text-amber-400">DMARC:</span> {row.records.dmarcRecord || '(none)'}
                                  </div>
                                </div>

                                {row.topIssues.length > 0 && (
                                  <div className="space-y-1">
                                    <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                      Top Findings
                                    </div>
                                    {row.topIssues.map((iss, i) => (
                                      <div key={i} className="text-[11px] text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                                        <XCircle size={12} className="shrink-0" />
                                        <span>{iss}</span>
                                      </div>
                                    ))}
                                  </div>
                                )}

                                <div className="flex flex-wrap gap-2 pt-1">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onLoadDomainIntoStudio({
                                        domain: row.domain,
                                        selector: row.dkimSelector,
                                        spfRecord: row.records.spfRecord,
                                        dkimRecord: row.records.dkimRecord,
                                        dmarcRecord: row.records.dmarcRecord,
                                      })
                                    }
                                    className="px-2.5 py-1 ui-radius-sm ui-accent-solid text-[11px] font-semibold"
                                  >
                                    Load Records into Studio
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onInspectWildcardDomain(row.domain)}
                                    className="px-2.5 py-1 ui-radius-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium"
                                  >
                                    Deep Wildcard Audit
                                  </button>
                                </div>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                  {filteredResults.length === 0 && (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No domains match the current filter.
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
