import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Search,
  RefreshCw,
  Download,
  Trash2,
  ChevronDown,
  ChevronUp,
  Play,
  Radio,
  Loader2,
  X,
  FileText,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

export interface SmtpEventLogRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  eventType: string;
  polarity: 'positive' | 'negative';
  testClass: 'positive_test' | 'negative_test' | 'diagnostic' | 'posture';
  outcome: 'PASS' | 'FAIL' | 'WARN';
  classification: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  source: string;
  scheduleId: string | null;
  scheduleName: string | null;
  runId: string | null;
  targetHost: string;
  targetPort: number | null;
  domain: string | null;
  templateName: string;
  smtpCode: number | null;
  expectedAction: string | null;
  actualAction: string | null;
  latencyMs: number;
  summary: string;
  details: Record<string, unknown>;
  siemForwarded: boolean;
}

interface EventStats {
  total: number;
  positiveCount: number;
  negativeCount: number;
  passCount: number;
  failCount: number;
  warnCount: number;
  truePositives: number;
  trueNegatives: number;
  falsePositives: number;
  falseNegatives: number;
  siemForwardedCount: number;
  positiveRate: number;
}

interface SmtpEventLogsPanelProps {
  defaultHost: string;
  defaultPort: number;
  defaultSecurity: 'none' | 'starttls' | 'ssl';
  defaultDomain: string;
  initialRunId?: string | null;
  onClearRunFilter?: () => void;
  onStatsChange?: (stats: { total: number; negativeCount: number }) => void;
}

export default function SmtpEventLogsPanel({
  defaultHost,
  defaultPort,
  defaultSecurity,
  defaultDomain,
  initialRunId,
  onClearRunFilter,
  onStatsChange,
}: SmtpEventLogsPanelProps) {
  const { showToast } = useToast();
  const [events, setEvents] = useState<SmtpEventLogRecord[]>([]);
  const [stats, setStats] = useState<EventStats>({
    total: 0,
    positiveCount: 0,
    negativeCount: 0,
    passCount: 0,
    failCount: 0,
    warnCount: 0,
    truePositives: 0,
    trueNegatives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    siemForwardedCount: 0,
    positiveRate: 100,
  });
  const [loading, setLoading] = useState(true);
  const [polarityFilter, setPolarityFilter] = useState<'all' | 'positive' | 'negative'>('all');
  const [testClassFilter, setTestClassFilter] = useState<string>('all');
  const [outcomeFilter, setOutcomeFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [runningQuickTest, setRunningQuickTest] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

  const loadLogs = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const qs = new URLSearchParams();
        if (polarityFilter !== 'all') qs.set('polarity', polarityFilter);
        if (testClassFilter !== 'all') qs.set('testClass', testClassFilter);
        if (outcomeFilter !== 'all') qs.set('outcome', outcomeFilter);
        if (sourceFilter !== 'all') qs.set('source', sourceFilter);
        if (initialRunId) qs.set('runId', initialRunId);
        if (search.trim()) qs.set('search', search.trim());
        qs.set('limit', '200');
        const res = await fetch(`/api/smtp/events?${qs.toString()}`);
        if (!res.ok) throw new Error('Failed to load SMTP event logs');
        const data = await res.json();
        setEvents(data.events || []);
        if (data.stats) {
          setStats(data.stats);
          onStatsChange?.({ total: data.stats.total, negativeCount: data.stats.negativeCount });
        }
      } catch (err: any) {
        if (!silent) showToast(err?.message || 'Could not load event logs.', 'error');
      } finally {
        setLoading(false);
      }
    },
    [polarityFilter, testClassFilter, outcomeFilter, sourceFilter, initialRunId, search, onStatsChange, showToast]
  );

  useEffect(() => {
    loadLogs();
    const timer = setInterval(() => loadLogs(true), 15000);
    return () => clearInterval(timer);
  }, [loadLogs]);

  const handleRunQuickBattery = async () => {
    setRunningQuickTest(true);
    try {
      const res = await fetch('/api/smtp/auto-tests/run-now', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleName: 'Quick Positive/Negative Verification',
          targetHost: defaultHost || 'mail.example.com',
          targetPort: defaultPort || 25,
          security: defaultSecurity,
          targetDomain: defaultDomain || 'example.com',
          testProfile: 'balanced_pos_neg',
          dmarcPolicy: 'reject',
          forwardNegativesToSiem: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Quick test battery failed');
      showToast(
        `Battery complete: ${data.run?.positiveEvents || 0} positive, ${data.run?.negativeEvents || 0} negative events logged.`,
        data.run?.negativeEvents > 0 ? 'warning' : 'success'
      );
      loadLogs(true);
    } catch (err: any) {
      showToast(err?.message || 'Could not run test battery.', 'error');
    } finally {
      setRunningQuickTest(false);
    }
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), stats, events }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `smtp-event-logs-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCsv = () => {
    const header = [
      'Timestamp',
      'Polarity',
      'Outcome',
      'Classification',
      'TestClass',
      'Severity',
      'Source',
      'TargetHost',
      'Domain',
      'Template',
      'SMTPCode',
      'Expected',
      'Actual',
      'Summary',
    ];
    const escape = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [
      header.join(','),
      ...events.map((e) =>
        [
          e.createdAt,
          e.polarity,
          e.outcome,
          e.classification,
          e.testClass,
          e.severity,
          e.source,
          e.targetHost,
          e.domain || '',
          e.templateName,
          e.smtpCode ?? '',
          e.expectedAction || '',
          e.actualAction || '',
          e.summary,
        ]
          .map(escape)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `smtp-event-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleClearLogs = async () => {
    try {
      const res = await fetch('/api/smtp/events', { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed to clear logs');
      setConfirmClear(false);
      showToast('SMTP event log ledger cleared.', 'info');
      loadLogs();
    } catch (err: any) {
      showToast(err?.message || 'Could not clear logs.', 'error');
    }
  };

  return (
    <div className="space-y-4">
      {/* KPI & Confusion Matrix Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] font-semibold text-slate-500 uppercase">Total Events</div>
          <div className="mt-1 text-2xl font-black text-slate-900 dark:text-slate-100 tabular-nums">{stats.total}</div>
          <div className="text-[10px] text-slate-500">{stats.siemForwardedCount} sent to SIEM</div>
        </div>
        <button
          type="button"
          onClick={() => setPolarityFilter(polarityFilter === 'positive' ? 'all' : 'positive')}
          className={clsx(
            'text-left border rounded-xl p-3.5 transition-colors',
            polarityFilter === 'positive'
              ? 'bg-emerald-500/15 border-emerald-500/50'
              : 'bg-white dark:bg-slate-900/75 border-slate-200 dark:border-slate-800 hover:border-emerald-500/40'
          )}
        >
          <div className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 uppercase flex items-center gap-1">
            <CheckCircle2 size={12} />
            Positive Events (+)
          </div>
          <div className="mt-1 text-2xl font-black text-emerald-600 dark:text-emerald-400 tabular-nums">
            {stats.positiveCount}
          </div>
          <div className="text-[10px] text-slate-500">{stats.positiveRate}% control pass rate</div>
        </button>
        <button
          type="button"
          onClick={() => setPolarityFilter(polarityFilter === 'negative' ? 'all' : 'negative')}
          className={clsx(
            'text-left border rounded-xl p-3.5 transition-colors',
            polarityFilter === 'negative'
              ? 'bg-red-500/15 border-red-500/50'
              : 'bg-white dark:bg-slate-900/75 border-slate-200 dark:border-slate-800 hover:border-red-500/40'
          )}
        >
          <div className="text-[11px] font-semibold text-red-600 dark:text-red-400 uppercase flex items-center gap-1">
            <XCircle size={12} />
            Negative Events (-)
          </div>
          <div className="mt-1 text-2xl font-black text-red-600 dark:text-red-400 tabular-nums">
            {stats.negativeCount}
          </div>
          <div className="text-[10px] text-slate-500">{stats.failCount} fail · {stats.warnCount} warn</div>
        </button>
        <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 uppercase">True Positives</div>
          <div className="mt-1 text-2xl font-black text-indigo-600 dark:text-indigo-400 tabular-nums">
            {stats.truePositives}
          </div>
          <div className="text-[10px] text-slate-500">Attacks blocked</div>
        </div>
        <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] font-semibold text-sky-600 dark:text-sky-400 uppercase">True Negatives</div>
          <div className="mt-1 text-2xl font-black text-sky-600 dark:text-sky-400 tabular-nums">
            {stats.trueNegatives}
          </div>
          <div className="text-[10px] text-slate-500">Clean mail allowed</div>
        </div>
        <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] font-semibold text-amber-600 dark:text-amber-400 uppercase">FP / FN Errors</div>
          <div className="mt-1 text-2xl font-black text-amber-600 dark:text-amber-400 tabular-nums">
            {stats.falsePositives} / {stats.falseNegatives}
          </div>
          <div className="text-[10px] text-slate-500">False Pos / Bypasses</div>
        </div>
      </div>

      {/* Positive vs Negative Ratio Bar */}
      {stats.total > 0 && (
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-xl px-4 py-2.5 flex items-center gap-3">
          <span className="text-[11px] font-semibold text-slate-500 whitespace-nowrap">Positive / Negative Ratio</span>
          <div className="flex-1 h-2 bg-red-500/30 rounded-full overflow-hidden">
            <div
              className="h-full bg-emerald-500 transition-all"
              style={{ width: `${stats.positiveRate}%` }}
            />
          </div>
          <span className="text-xs font-mono font-bold text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
            +{stats.positiveCount} / -{stats.negativeCount} ({stats.positiveRate}%)
          </span>
        </div>
      )}

      {/* Filter & Action Toolbar */}
      <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {(['all', 'positive', 'negative'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setPolarityFilter(p)}
                className={clsx(
                  'px-2.5 py-1 rounded-lg text-xs font-semibold capitalize transition-colors',
                  polarityFilter === p
                    ? p === 'positive'
                      ? 'bg-emerald-600 text-white'
                      : p === 'negative'
                        ? 'bg-red-600 text-white'
                        : 'bg-indigo-600 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                )}
              >
                {p === 'all' ? 'All Events' : p === 'positive' ? '+ Positive Events' : '- Negative Events'}
              </button>
            ))}

            {initialRunId && (
              <span className="px-2 py-1 rounded-lg text-[11px] font-mono bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1">
                Run: {initialRunId.slice(0, 16)}
                <button type="button" onClick={onClearRunFilter} className="hover:text-red-500">
                  <X size={11} />
                </button>
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={runningQuickTest}
              onClick={handleRunQuickBattery}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white inline-flex items-center gap-1.5"
            >
              {runningQuickTest ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
              Run +/- Test Battery
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
            >
              <Download size={12} />
              CSV
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
            >
              <Download size={12} />
              JSON
            </button>
            <button
              type="button"
              onClick={() => loadLogs()}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Refresh logs"
            >
              <RefreshCw size={13} className={clsx(loading && 'animate-spin')} />
            </button>
            {confirmClear ? (
              <div className="inline-flex items-center gap-1 bg-red-500/15 border border-red-500/40 rounded-lg px-2 py-1 text-[11px]">
                <span className="text-red-600 dark:text-red-300 font-semibold">Clear all?</span>
                <button
                  type="button"
                  onClick={handleClearLogs}
                  className="px-1.5 py-0.5 rounded bg-red-600 text-white font-bold"
                >
                  Yes
                </button>
                <button type="button" onClick={() => setConfirmClear(false)} className="text-slate-500">
                  No
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-red-500 hover:border-red-500/40"
                title="Clear all SMTP event logs"
              >
                <Trash2 size={13} />
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          <div className="relative">
            <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search template, host, domain, summary..."
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <select
            value={testClassFilter}
            onChange={(e) => setTestClassFilter(e.target.value)}
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="all">All Test Classes</option>
            <option value="positive_test">Positive Control Tests (Clean Mail)</option>
            <option value="negative_test">Negative Attack Tests (Spoof/AV/Relay)</option>
            <option value="posture">Domain Auth Posture Audits</option>
            <option value="diagnostic">Diagnostics</option>
          </select>
          <select
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="all">All Outcomes</option>
            <option value="PASS">PASS</option>
            <option value="FAIL">FAIL</option>
            <option value="WARN">WARN</option>
          </select>
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="all">All Sources</option>
            <option value="Scheduled">Scheduled Period</option>
            <option value="Auto-Suite">Auto-Suite Battery</option>
            <option value="Manual">Manual Simulation</option>
            <option value="Relay Probe">Relay Probe</option>
            <option value="Posture Audit">Posture Audit</option>
          </select>
        </div>
      </div>

      {/* Structured Event Log Feed */}
      <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {events.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <FileText size={26} className="mx-auto text-slate-400" />
            <div className="text-sm font-semibold text-slate-700 dark:text-slate-200">No SMTP Event Logs Yet</div>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Run a simulation, relay probe, domain posture audit, or click “Run +/- Test Battery” above to populate structured positive and negative test telemetry.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {events.map((ev) => {
              const isExpanded = expandedId === ev.id;
              const isPos = ev.polarity === 'positive';
              return (
                <div key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/35 transition-colors">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                    className="w-full text-left px-4 py-3 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="flex items-start gap-2.5 min-w-0 flex-1">
                      <span
                        className={clsx(
                          'mt-0.5 px-2 py-0.5 rounded text-[10px] font-black uppercase border shrink-0',
                          isPos
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                            : 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30'
                        )}
                      >
                        {isPos ? '+ POS' : '- NEG'}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-bold text-slate-900 dark:text-slate-100">
                            {ev.templateName}
                          </span>
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded text-[10px] font-semibold border',
                              ev.outcome === 'PASS'
                                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
                                : ev.outcome === 'WARN'
                                  ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25'
                                  : 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/25'
                            )}
                          >
                            {ev.classification}
                          </span>
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-100 dark:bg-slate-800 text-slate-500 font-medium">
                            {ev.source}
                            {ev.scheduleName ? ` · ${ev.scheduleName}` : ''}
                          </span>
                          {ev.siemForwarded && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-0.5 font-semibold">
                              <Radio size={10} />
                              SIEM
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{ev.summary}</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 text-[11px] font-mono text-slate-500">
                      {ev.smtpCode && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                          SMTP {ev.smtpCode}
                        </span>
                      )}
                      {ev.expectedAction && ev.actualAction && (
                        <span className="hidden md:inline">
                          Exp:{ev.expectedAction} → Act:{ev.actualAction}
                        </span>
                      )}
                      <span>{new Date(ev.createdAt).toLocaleTimeString()}</span>
                      {isExpanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-4 pb-3 pt-1 bg-slate-50/80 dark:bg-slate-950/60 border-t border-slate-100 dark:border-slate-800/80 text-xs space-y-2">
                      <div className="flex flex-wrap gap-4 text-[11px] text-slate-500 font-mono">
                        <span>Event ID: {ev.id}</span>
                        <span>Host: {ev.targetHost}{ev.targetPort ? `:${ev.targetPort}` : ''}</span>
                        {ev.domain && <span>Domain: {ev.domain}</span>}
                        <span>Latency: {ev.latencyMs}ms</span>
                        <span>Timestamp: {new Date(ev.createdAt).toLocaleString()}</span>
                      </div>
                      <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-200 text-[11px] font-mono overflow-x-auto max-h-48">
                        {JSON.stringify(ev.details, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
