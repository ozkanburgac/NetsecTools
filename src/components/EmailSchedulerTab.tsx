import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Clock,
  Play,
  Pause,
  Trash2,
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Loader2,
  Eye,
  TrendingDown,
  TrendingUp,
  Globe,
  CalendarClock,
  Download,
  X,
  Database,
  SlidersHorizontal,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { getRemediationTipsForItem } from '../utils/emailRemediation';
import { EmailRemediationTips } from './EmailRemediationTips';

export interface ScheduledEmailJob {
  id: string;
  name: string;
  domains: string[];
  dkimSelectors: string[];
  intervalMinutes: number;
  status: 'active' | 'paused';
  running: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  lastScore: number | null;
  lastStatusTier: 'pass' | 'partial' | 'fail' | null;
  lastSummary: string | null;
  runCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ScheduledEmailRunSummary {
  id: string;
  jobId: string;
  jobName: string;
  domains: string[];
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  triggerType: 'scheduled' | 'manual' | 'initial';
  totalDomains: number;
  passedCount: number;
  partialCount: number;
  failedCount: number;
  averageScore: number;
  scoreDelta: number | null;
  regressionDetected: boolean;
  riskFlags: string[];
}

export interface ScheduledEmailRunDetail extends ScheduledEmailRunSummary {
  results: any[];
}

interface SchedulerStats {
  totalJobs: number;
  activeJobs: number;
  pausedJobs: number;
  totalRuns: number;
  regressionsDetected: number;
}

const INTERVAL_PRESETS = [
  { label: 'Every 5 min', minutes: 5 },
  { label: 'Every 15 min', minutes: 15 },
  { label: 'Hourly', minutes: 60 },
  { label: 'Every 6h', minutes: 360 },
  { label: 'Daily (24h)', minutes: 1440 },
  { label: 'Weekly (7d)', minutes: 10080 },
];

function formatIntervalLabel(minutes: number): string {
  if (minutes < 60) return `Every ${minutes}m`;
  if (minutes % 1440 === 0) {
    const days = minutes / 1440;
    return days === 1 ? 'Daily (24h)' : `Every ${days}d`;
  }
  if (minutes % 60 === 0) {
    const hrs = minutes / 60;
    return hrs === 1 ? 'Hourly' : `Every ${hrs}h`;
  }
  return `Every ${minutes}m`;
}

function formatRelativeCountdown(isoDate: string, nowMs: number): string {
  const targetMs = new Date(isoDate).getTime();
  const diffSec = Math.round((targetMs - nowMs) / 1000);
  if (diffSec <= 0) return 'Due now (queued)';
  if (diffSec < 60) return `in ${diffSec}s`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `in ${mins}m ${diffSec % 60}s`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `in ${hrs}h ${mins % 60}m`;
  const days = Math.floor(hrs / 24);
  return `in ${days}d ${hrs % 24}h`;
}

export const EmailSchedulerTab: React.FC<{
  onSnapshotMeta?: (meta: { activeJobs: number; regressionsDetected: number }) => void;
}> = ({ onSnapshotMeta }) => {
  const [jobs, setJobs] = useState<ScheduledEmailJob[]>([]);
  const [recentRuns, setRecentRuns] = useState<ScheduledEmailRunSummary[]>([]);
  const [stats, setStats] = useState<SchedulerStats>({
    totalJobs: 0,
    activeJobs: 0,
    pausedJobs: 0,
    totalRuns: 0,
    regressionsDetected: 0,
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  // New Schedule Form State
  const [domainsInput, setDomainsInput] = useState('');
  const [jobName, setJobName] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState<number>(60);
  const [customIntervalMode, setCustomIntervalMode] = useState(false);
  const [customSelectorsInput, setCustomSelectorsInput] = useState('');
  const [runImmediately, setRunImmediately] = useState(true);
  const [creating, setCreating] = useState(false);

  // Per-job interaction states
  const [runningJobId, setRunningJobId] = useState<string | null>(null);
  const [confirmDeleteJobId, setConfirmDeleteJobId] = useState<string | null>(null);
  const [editingIntervalJobId, setEditingIntervalJobId] = useState<string | null>(null);
  const [editIntervalValue, setEditIntervalValue] = useState<number>(60);

  // History filtering & inspection
  const [jobFilterId, setJobFilterId] = useState<string>('ALL');
  const [triggerFilter, setTriggerFilter] = useState<string>('ALL');
  const [selectedRunDetail, setSelectedRunDetail] = useState<ScheduledEmailRunDetail | null>(null);
  const [loadingRunDetail, setLoadingRunDetail] = useState(false);

  const fetchSnapshot = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await apiClient.get('/api/email-test/scheduler/jobs');
        const data = res.data;
        const nextJobs: ScheduledEmailJob[] = Array.isArray(data?.jobs) ? data.jobs : [];
        const nextRuns: ScheduledEmailRunSummary[] = Array.isArray(data?.recentRuns)
          ? data.recentRuns
          : [];
        const nextStats: SchedulerStats = data?.stats || {
          totalJobs: nextJobs.length,
          activeJobs: nextJobs.filter((j) => j.status === 'active').length,
          pausedJobs: nextJobs.filter((j) => j.status === 'paused').length,
          totalRuns: nextRuns.length,
          regressionsDetected: nextRuns.filter((r) => r.regressionDetected).length,
        };
        setJobs(nextJobs);
        setRecentRuns(nextRuns);
        setStats(nextStats);
        setError(null);
        onSnapshotMeta?.({
          activeJobs: nextStats.activeJobs,
          regressionsDetected: nextStats.regressionsDetected,
        });
      } catch (err: any) {
        if (!silent) {
          setError(err.response?.data?.error || 'Failed to load scheduled email jobs.');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [onSnapshotMeta]
  );

  useEffect(() => {
    fetchSnapshot(false);
    const poll = setInterval(() => fetchSnapshot(true), 12000);
    const clock = setInterval(() => setNowTick(Date.now()), 1000);
    return () => {
      clearInterval(poll);
      clearInterval(clock);
    };
  }, [fetchSnapshot]);

  const handleCreateJob = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainsInput.trim()) {
      setError('Enter one or more domains to monitor (comma, space, or newline separated).');
      return;
    }

    setCreating(true);
    setError(null);
    setNotice(null);

    try {
      const dkimSelectors = customSelectorsInput
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const res = await apiClient.post('/api/email-test/scheduler/jobs', {
        name: jobName.trim() || undefined,
        domains: domainsInput,
        dkimSelectors,
        intervalMinutes,
        runImmediately,
      });

      const createdJob: ScheduledEmailJob | undefined = res.data?.job;
      const initialRun: ScheduledEmailRunDetail | null = res.data?.initialRun || null;
      const invalidEntries: string[] = Array.isArray(res.data?.invalidEntries)
        ? res.data.invalidEntries
        : [];

      setDomainsInput('');
      setJobName('');
      setCustomSelectorsInput('');

      if (initialRun) {
        setSelectedRunDetail(initialRun);
      }

      setNotice(
        `Scheduled recurring audit for ${createdJob?.domains.join(', ')}${
          invalidEntries.length > 0
            ? ` (skipped invalid entries: ${invalidEntries.join(', ')})`
            : ''
        }.`
      );
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to create scheduled scan job.');
    } finally {
      setCreating(false);
    }
  };

  const handleRunNow = async (jobId: string) => {
    setRunningJobId(jobId);
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.post(`/api/email-test/scheduler/jobs/${encodeURIComponent(jobId)}/run`);
      if (res.data?.run) {
        setSelectedRunDetail(res.data.run);
        setNotice(`Manual scan completed for "${res.data.job?.name}".`);
      }
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to run scheduled job.');
    } finally {
      setRunningJobId(null);
    }
  };

  const handleToggleStatus = async (job: ScheduledEmailJob) => {
    const nextStatus = job.status === 'active' ? 'paused' : 'active';
    setError(null);
    try {
      await apiClient.patch(`/api/email-test/scheduler/jobs/${encodeURIComponent(job.id)}`, {
        status: nextStatus,
      });
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to update job status.');
    }
  };

  const handleSaveInterval = async (jobId: string) => {
    setError(null);
    try {
      await apiClient.patch(`/api/email-test/scheduler/jobs/${encodeURIComponent(jobId)}`, {
        intervalMinutes: Math.max(1, Math.min(43200, editIntervalValue || 60)),
      });
      setEditingIntervalJobId(null);
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to update schedule interval.');
    }
  };

  const handleDeleteJob = async (jobId: string) => {
    setError(null);
    try {
      await apiClient.delete(`/api/email-test/scheduler/jobs/${encodeURIComponent(jobId)}`);
      setConfirmDeleteJobId(null);
      if (jobFilterId === jobId) setJobFilterId('ALL');
      if (selectedRunDetail?.jobId === jobId) setSelectedRunDetail(null);
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to delete scheduled job.');
    }
  };

  const handleInspectRun = async (runId: string) => {
    setLoadingRunDetail(true);
    setError(null);
    try {
      const res = await apiClient.get(`/api/email-test/scheduler/runs/${encodeURIComponent(runId)}`);
      setSelectedRunDetail(res.data);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to load run details.');
    } finally {
      setLoadingRunDetail(false);
    }
  };

  const handleDeleteRun = async (runId: string) => {
    try {
      await apiClient.delete(`/api/email-test/scheduler/runs/${encodeURIComponent(runId)}`);
      if (selectedRunDetail?.id === runId) setSelectedRunDetail(null);
      await fetchSnapshot(true);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to delete run log.');
    }
  };

  const handleExportHistoryJson = () => {
    const payload = JSON.stringify(
      { exportedAt: new Date().toISOString(), jobs, recentRuns },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `email-security-scheduler-logs-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const filteredRuns = useMemo(() => {
    return recentRuns.filter((r) => {
      if (jobFilterId !== 'ALL' && r.jobId !== jobFilterId) return false;
      if (triggerFilter !== 'ALL' && r.triggerType !== triggerFilter) return false;
      return true;
    });
  }, [recentRuns, jobFilterId, triggerFilter]);

  return (
    <div className="space-y-6">
      {/* Scheduler Overview + KPIs */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <span className="px-2.5 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-600 dark:text-emerald-400 text-[11px] font-semibold flex items-center gap-1.5">
                <Database size={12} /> Server Background Daemon (SQLite Persisted)
              </span>
              {stats.regressionsDetected > 0 && (
                <span className="px-2.5 py-0.5 rounded-md bg-amber-500/10 border border-amber-500/30 text-amber-600 dark:text-amber-400 text-[11px] font-semibold flex items-center gap-1">
                  <AlertTriangle size={12} /> {stats.regressionsDetected} Regression{stats.regressionsDetected === 1 ? '' : 's'} Logged
                </span>
              )}
            </div>
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <CalendarClock size={20} className="text-emerald-500" />
              Recurring Domain Email Security Scheduler
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-3xl">
              Automatically audit SPF, DKIM, DMARC, MX exchangers, and DNSBL IP reputation for target domains on a recurring server schedule — continuing even when this view is closed, with automatic score drift &amp; regression alerts.
            </p>
          </div>

          <button
            type="button"
            onClick={() => fetchSnapshot(false)}
            disabled={loading}
            className="px-3.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-xl text-xs font-semibold flex items-center gap-2 border border-zinc-200 dark:border-zinc-700 shrink-0 transition-colors"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh Status
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800">
            <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">Active Schedules</div>
            <div className="text-xl font-bold text-emerald-500 mt-0.5">{stats.activeJobs}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800">
            <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">Paused Jobs</div>
            <div className="text-xl font-bold text-zinc-500 dark:text-zinc-300 mt-0.5">{stats.pausedJobs}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800">
            <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">Completed Executions</div>
            <div className="text-xl font-bold text-blue-500 mt-0.5">{stats.totalRuns}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800">
            <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">Score Regressions</div>
            <div className={`text-xl font-bold mt-0.5 ${stats.regressionsDetected > 0 ? 'text-amber-500' : 'text-zinc-400'}`}>
              {stats.regressionsDetected}
            </div>
          </div>
        </div>
      </div>

      {/* Alerts / Notices */}
      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/25 text-red-600 dark:text-red-400 text-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert size={15} className="shrink-0" />
            <span>{error}</span>
          </div>
          <button type="button" onClick={() => setError(null)} className="text-xs opacity-70 hover:opacity-100">
            <X size={14} />
          </button>
        </div>
      )}

      {notice && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-emerald-700 dark:text-emerald-300 text-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <CheckCircle2 size={15} className="shrink-0" />
            <span>{notice}</span>
          </div>
          <button type="button" onClick={() => setNotice(null)} className="text-xs opacity-70 hover:opacity-100">
            <X size={14} />
          </button>
        </div>
      )}

      {/* Create New Recurring Domain Scan Form */}
      <form
        onSubmit={handleCreateJob}
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4"
      >
        <h4 className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 flex items-center gap-2">
          <Plus size={16} className="text-emerald-500" />
          Schedule New Recurring Domain Security Scan
        </h4>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-1.5">
            <label className="block font-semibold text-zinc-600 dark:text-zinc-300">
              Target Domain(s) *
            </label>
            <textarea
              rows={2}
              value={domainsInput}
              onChange={(e) => setDomainsInput(e.target.value)}
              placeholder={'example.com, mail.acme.org\n(or paste multiple domains / email addresses)'}
              className="w-full px-3.5 py-2.5 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl font-mono text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="space-y-3">
            <div className="space-y-1.5">
              <label className="block font-semibold text-zinc-600 dark:text-zinc-300">
                Schedule Label (Optional)
              </label>
              <input
                type="text"
                value={jobName}
                onChange={(e) => setJobName(e.target.value)}
                placeholder="e.g., Production Mail Domains"
                className="w-full px-3.5 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block font-semibold text-zinc-600 dark:text-zinc-300">
                Custom DKIM Selectors (Optional)
              </label>
              <input
                type="text"
                value={customSelectorsInput}
                onChange={(e) => setCustomSelectorsInput(e.target.value)}
                placeholder="e.g., selector1, google, k1 (defaults probed if empty)"
                className="w-full px-3.5 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl font-mono text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
        </div>

        {/* Interval Selector + Options */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pt-2 border-t border-zinc-200 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-semibold text-zinc-500 mr-1 flex items-center gap-1">
              <Clock size={13} /> Cadence:
            </span>
            {INTERVAL_PRESETS.map((preset) => {
              const selected = !customIntervalMode && intervalMinutes === preset.minutes;
              return (
                <button
                  key={preset.minutes}
                  type="button"
                  onClick={() => {
                    setCustomIntervalMode(false);
                    setIntervalMinutes(preset.minutes);
                  }}
                  className={`px-2.5 py-1.5 rounded-lg font-semibold transition-colors border ${
                    selected
                      ? 'bg-emerald-600 text-white border-emerald-500'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:border-emerald-500/50'
                  }`}
                >
                  {preset.label}
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => setCustomIntervalMode(true)}
              className={`px-2.5 py-1.5 rounded-lg font-semibold transition-colors border flex items-center gap-1 ${
                customIntervalMode
                  ? 'bg-emerald-600 text-white border-emerald-500'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:border-emerald-500/50'
              }`}
            >
              <SlidersHorizontal size={12} /> Custom
            </button>
            {customIntervalMode && (
              <div className="flex items-center gap-1.5 ml-1">
                <input
                  type="number"
                  min={1}
                  max={43200}
                  value={intervalMinutes}
                  onChange={(e) => setIntervalMinutes(Math.max(1, Number(e.target.value) || 1))}
                  className="w-20 px-2.5 py-1 bg-zinc-50 dark:bg-zinc-950 border border-zinc-300 dark:border-zinc-700 rounded-lg font-mono text-xs focus:outline-none focus:border-emerald-500"
                />
                <span className="text-zinc-500">min</span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <label className="flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={runImmediately}
                onChange={(e) => setRunImmediately(e.target.checked)}
                className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
              />
              Run baseline scan immediately
            </label>

            <button
              type="submit"
              disabled={creating || !domainsInput.trim()}
              className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-xl text-xs font-bold flex items-center gap-2 shadow-sm transition-colors"
            >
              {creating ? <Loader2 size={14} className="animate-spin" /> : <CalendarClock size={14} />}
              {creating ? 'Scheduling & Scanning...' : 'Create Scheduled Job'}
            </button>
          </div>
        </div>
      </form>

      {/* Scheduled Jobs List */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
          <h4 className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 flex items-center gap-2">
            <Clock size={16} className="text-emerald-500" />
            Configured Recurring Jobs ({jobs.length})
          </h4>
          <span className="text-[11px] font-mono text-zinc-500">Background worker ticks every 15s</span>
        </div>

        {loading && jobs.length === 0 ? (
          <div className="py-10 flex items-center justify-center text-zinc-500 text-xs gap-2">
            <Loader2 size={16} className="animate-spin text-emerald-500" />
            Loading scheduled domain jobs...
          </div>
        ) : jobs.length === 0 ? (
          <div className="py-10 text-center text-xs text-zinc-500 space-y-1">
            <Globe size={28} className="mx-auto opacity-25 mb-2" />
            <p className="font-medium text-zinc-600 dark:text-zinc-400">No recurring domain scans scheduled yet.</p>
            <p>Add a domain above (for example, <code className="font-mono text-emerald-500">google.com</code> or your mail domain) to start automated monitoring.</p>
          </div>
        ) : (
          <div className="space-y-3">
            {jobs.map((job) => {
              const isRunning = job.running || runningJobId === job.id;
              const isEditing = editingIntervalJobId === job.id;

              return (
                <div
                  key={job.id}
                  className="p-4 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-sm text-zinc-900 dark:text-zinc-100 truncate">
                        {job.name}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                          isRunning
                            ? 'bg-blue-500/10 text-blue-500 border-blue-500/30 animate-pulse'
                            : job.status === 'active'
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
                            : 'bg-zinc-500/10 text-zinc-500 border-zinc-500/25'
                        }`}
                      >
                        {isRunning ? 'Running' : job.status}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 font-mono text-[10px] font-semibold">
                        {formatIntervalLabel(job.intervalMinutes)}
                      </span>
                      {job.lastScore !== null && (
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${
                            job.lastScore >= 70
                              ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/25'
                              : job.lastScore >= 35
                              ? 'bg-amber-500/10 text-amber-500 border-amber-500/25'
                              : 'bg-red-500/10 text-red-500 border-red-500/25'
                          }`}
                        >
                          Score {job.lastScore}/100
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {job.domains.map((dom) => (
                        <span
                          key={dom}
                          className="px-2 py-0.5 rounded bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-700 dark:text-zinc-300"
                        >
                          {dom}
                        </span>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-zinc-500">
                      <span>
                        Runs: <strong className="text-zinc-700 dark:text-zinc-300">{job.runCount}</strong>
                      </span>
                      <span>
                        Last:{' '}
                        <strong className="text-zinc-700 dark:text-zinc-300">
                          {job.lastRunAt ? new Date(job.lastRunAt).toLocaleString() : 'Never'}
                        </strong>
                      </span>
                      <span>
                        Next:{' '}
                        <strong className={job.status === 'active' ? 'text-emerald-500' : 'text-zinc-400'}>
                          {job.status === 'paused'
                            ? 'Paused'
                            : `${formatRelativeCountdown(job.nextRunAt, nowTick)} (${new Date(
                                job.nextRunAt
                              ).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })})`}
                        </strong>
                      </span>
                    </div>

                    {job.lastSummary && (
                      <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 pt-0.5">
                        {job.lastSummary}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {isEditing ? (
                      <div className="flex items-center gap-1.5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg p-1">
                        <input
                          type="number"
                          min={1}
                          max={43200}
                          value={editIntervalValue}
                          onChange={(e) => setEditIntervalValue(Math.max(1, Number(e.target.value) || 1))}
                          className="w-16 px-2 py-1 text-xs font-mono bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded"
                        />
                        <span className="text-[10px] text-zinc-500">min</span>
                        <button
                          type="button"
                          onClick={() => handleSaveInterval(job.id)}
                          className="px-2 py-1 bg-emerald-600 text-white rounded text-[11px] font-semibold"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingIntervalJobId(null)}
                          className="px-2 py-1 bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded text-[11px]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingIntervalJobId(job.id);
                          setEditIntervalValue(job.intervalMinutes);
                        }}
                        className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-[11px] font-semibold transition-colors"
                      >
                        Edit Cadence
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => handleRunNow(job.id)}
                      disabled={isRunning}
                      className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg text-[11px] font-bold flex items-center gap-1.5 transition-colors"
                    >
                      {isRunning ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                      Run Now
                    </button>

                    <button
                      type="button"
                      onClick={() => handleToggleStatus(job)}
                      className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-lg text-[11px] font-semibold flex items-center gap-1 transition-colors"
                    >
                      {job.status === 'active' ? <Pause size={12} /> : <Play size={12} />}
                      {job.status === 'active' ? 'Pause' : 'Resume'}
                    </button>

                    {confirmDeleteJobId === job.id ? (
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => handleDeleteJob(job.id)}
                          className="px-2.5 py-1.5 bg-red-600 hover:bg-red-700 text-white rounded-lg text-[11px] font-bold"
                        >
                          Confirm Delete
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteJobId(null)}
                          className="px-2 py-1.5 bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded-lg text-[11px]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteJobId(job.id)}
                        title="Delete scheduled job"
                        className="p-1.5 text-zinc-400 hover:text-red-500 hover:bg-red-500/10 rounded-lg transition-colors"
                      >
                        <Trash2 size={14} />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Selected Run Inspector */}
      {(loadingRunDetail || selectedRunDetail) && (
        <div className="bg-white dark:bg-zinc-900 border border-emerald-500/30 rounded-2xl p-6 space-y-5 shadow-sm">
          {loadingRunDetail ? (
            <div className="py-8 flex items-center justify-center gap-2 text-xs text-zinc-500">
              <Loader2 size={16} className="animate-spin text-emerald-500" />
              Loading scheduled execution results...
            </div>
          ) : selectedRunDetail ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-500 border border-emerald-500/20 font-bold">
                      Run Inspector • {selectedRunDetail.triggerType}
                    </span>
                    <span className="text-xs font-mono text-zinc-400">
                      {new Date(selectedRunDetail.finishedAt).toLocaleString()} ({selectedRunDetail.durationMs} ms)
                    </span>
                  </div>
                  <h4 className="text-base font-bold text-zinc-900 dark:text-zinc-100 mt-1.5">
                    {selectedRunDetail.jobName}
                  </h4>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedRunDetail(null)}
                  className="p-1.5 text-zinc-400 hover:text-zinc-200 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-800"
                >
                  <X size={16} />
                </button>
              </div>

              <div className="space-y-4">
                {selectedRunDetail.results.map((item: any, idx: number) => {
                  const tips = getRemediationTipsForItem(item);
                  const score = item.securityScore ?? 0;
                  return (
                    <div
                      key={item.id || idx}
                      className="p-4 rounded-xl bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 space-y-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <div className="font-mono font-bold text-sm text-zinc-900 dark:text-zinc-100">
                            {item.domain || item.inputTarget}
                          </div>
                          <div className="text-[11px] text-zinc-500 mt-0.5 flex flex-wrap gap-3">
                            <span>
                              SPF:{' '}
                              <strong className={item.authResults?.spf?.status === 'pass' ? 'text-emerald-500' : 'text-red-500'}>
                                {item.authResults?.spf?.status?.toUpperCase()}
                              </strong>
                            </span>
                            <span>
                              DKIM:{' '}
                              <strong className={item.authResults?.dkim?.status === 'pass' ? 'text-emerald-500' : 'text-amber-500'}>
                                {item.authResults?.dkim?.status?.toUpperCase()}
                                {item.dkimSelector ? ` (${item.dkimSelector})` : ''}
                              </strong>
                            </span>
                            <span>
                              DMARC:{' '}
                              <strong className={item.authResults?.dmarc?.status === 'pass' ? 'text-emerald-500' : 'text-red-500'}>
                                {item.authResults?.dmarc?.status?.toUpperCase()}
                                {item.alignment?.dmarcPolicy ? ` (p=${item.alignment.dmarcPolicy})` : ''}
                              </strong>
                            </span>
                            <span>
                              DNSBL:{' '}
                              <strong className={item.blacklistedOn?.length > 0 ? 'text-red-500' : 'text-emerald-500'}>
                                {item.blacklistedOn?.length > 0
                                  ? `Listed (${item.blacklistedOn.join(', ')})`
                                  : item.checkedIp
                                  ? `Clean (${item.checkedIp})`
                                  : 'No MX IP'}
                              </strong>
                            </span>
                          </div>
                        </div>

                        <div
                          className={`px-3 py-1 rounded-xl font-mono text-xs font-bold border ${
                            score >= 70
                              ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/25'
                              : score >= 35
                              ? 'bg-amber-500/10 text-amber-500 border-amber-500/25'
                              : 'bg-red-500/10 text-red-500 border-red-500/25'
                          }`}
                        >
                          {score}/100
                        </div>
                      </div>

                      <EmailRemediationTips
                        tips={tips}
                        title={`Remediation Tips (${item.domain || item.inputTarget})`}
                        compact
                      />
                    </div>
                  );
                })}
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* Execution History Log */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
          <div>
            <h4 className="text-sm font-semibold text-zinc-800 dark:text-zinc-100 flex items-center gap-2">
              <ShieldCheck size={16} className="text-blue-500" />
              Scheduled Execution History ({filteredRuns.length})
            </h4>
            <p className="text-[11px] text-zinc-500">
              Inspect past scheduled/manual domain runs and track authentication posture drift.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={jobFilterId}
              onChange={(e) => setJobFilterId(e.target.value)}
              className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none"
            >
              <option value="ALL">All Jobs</option>
              {jobs.map((j) => (
                <option key={j.id} value={j.id}>
                  {j.name}
                </option>
              ))}
            </select>

            <select
              value={triggerFilter}
              onChange={(e) => setTriggerFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none"
            >
              <option value="ALL">All Triggers</option>
              <option value="scheduled">Scheduled</option>
              <option value="manual">Manual</option>
              <option value="initial">Baseline</option>
            </select>

            <button
              type="button"
              onClick={handleExportHistoryJson}
              disabled={recentRuns.length === 0}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-40 text-zinc-700 dark:text-zinc-200 rounded-lg text-xs font-semibold flex items-center gap-1.5 border border-zinc-200 dark:border-zinc-700"
            >
              <Download size={12} /> Export JSON
            </button>
          </div>
        </div>

        {filteredRuns.length === 0 ? (
          <div className="py-8 text-center text-xs text-zinc-500">
            No scheduled execution runs recorded yet for the selected filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase text-[10px]">
                  <th className="pb-2.5 font-semibold">Timestamp</th>
                  <th className="pb-2.5 font-semibold">Job / Domains</th>
                  <th className="pb-2.5 font-semibold">Trigger</th>
                  <th className="pb-2.5 font-semibold">Outcomes</th>
                  <th className="pb-2.5 font-semibold">Avg Score &amp; Drift</th>
                  <th className="pb-2.5 font-semibold">Risk Flags</th>
                  <th className="pb-2.5 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60">
                {filteredRuns.map((run) => (
                  <tr
                    key={run.id}
                    className={`hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors ${
                      selectedRunDetail?.id === run.id ? 'bg-emerald-500/5' : ''
                    }`}
                  >
                    <td className="py-3 font-mono text-[11px] text-zinc-500 whitespace-nowrap pr-3">
                      {new Date(run.finishedAt).toLocaleString()}
                    </td>
                    <td className="py-3 pr-3">
                      <div className="font-semibold text-zinc-800 dark:text-zinc-200">{run.jobName}</div>
                      <div className="text-[10px] font-mono text-zinc-500 truncate max-w-[200px]">
                        {run.domains.join(', ')}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 font-mono text-[10px] uppercase">
                        {run.triggerType}
                      </span>
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap font-mono text-[11px]">
                      <span className="text-emerald-500 font-bold">{run.passedCount} Pass</span>
                      {' · '}
                      <span className="text-amber-500 font-bold">{run.partialCount} Warn</span>
                      {' · '}
                      <span className="text-red-500 font-bold">{run.failedCount} Fail</span>
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <div className="flex items-center gap-2 font-mono">
                        <span
                          className={`font-bold ${
                            run.averageScore >= 70
                              ? 'text-emerald-500'
                              : run.averageScore >= 35
                              ? 'text-amber-500'
                              : 'text-red-500'
                          }`}
                        >
                          {run.averageScore}/100
                        </span>
                        {run.scoreDelta !== null && run.scoreDelta !== 0 && (
                          <span
                            className={`text-[10px] font-bold flex items-center gap-0.5 ${
                              run.scoreDelta > 0 ? 'text-emerald-500' : 'text-red-500'
                            }`}
                          >
                            {run.scoreDelta > 0 ? <TrendingUp size={11} /> : <TrendingDown size={11} />}
                            {run.scoreDelta > 0 ? `+${run.scoreDelta}` : run.scoreDelta}
                          </span>
                        )}
                        {run.regressionDetected && (
                          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-500 text-[9px] font-sans font-bold uppercase">
                            Regression
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      {run.riskFlags.length === 0 ? (
                        <span className="inline-flex items-center gap-1 text-[11px] text-emerald-500 font-medium">
                          <CheckCircle2 size={12} /> None
                        </span>
                      ) : (
                        <div className="flex flex-wrap gap-1 max-w-[220px]">
                          {run.riskFlags.slice(0, 3).map((flag) => (
                            <span
                              key={flag}
                              className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20 text-[10px] font-medium"
                            >
                              {flag}
                            </span>
                          ))}
                          {run.riskFlags.length > 3 && (
                            <span className="text-[10px] text-zinc-400">+{run.riskFlags.length - 3}</span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-1">
                      <button
                        type="button"
                        onClick={() => handleInspectRun(run.id)}
                        className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-lg text-[11px] font-semibold inline-flex items-center gap-1 border border-zinc-200 dark:border-zinc-700"
                      >
                        <Eye size={12} /> Inspect
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteRun(run.id)}
                        title="Delete run log"
                        className="p-1 text-zinc-400 hover:text-red-500 rounded transition-colors inline-flex items-center"
                      >
                        <XCircle size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
