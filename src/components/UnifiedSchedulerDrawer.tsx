import React, { useState, useEffect, useCallback } from 'react';
import {
  X,
  Play,
  Plus,
  Trash2,
  Repeat,
  CheckCircle2,
  AlertTriangle,
  Clock,
  ShieldAlert,
  Loader2,
  Bell,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import SchedulerWebhookModal from './SchedulerWebhookModal';

interface ScheduledJob {
  id: string;
  name: string;
  jobType: 'bas_drill' | 'stix_sync' | 'cmdb_sync' | 'posture_audit';
  tenantId: string;
  targetHost: string;
  scenarioId: string;
  intervalMinutes: number;
  autoCreateCase: boolean;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  lastStatus: 'idle' | 'ok' | 'alert' | 'error';
  lastSummary: string;
}

interface JobRun {
  id: string;
  jobId: string;
  jobName: string;
  jobType: string;
  tenantId: string;
  status: 'ok' | 'alert' | 'error';
  summary: string;
  createdCaseNumber: string | null;
  executedBy: string;
  executedAt: string;
}

interface UnifiedSchedulerDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigateTab: (tabId: string) => void;
}

const JOB_TYPE_LABEL: Record<string, string> = {
  bas_drill: 'BAS Purple-Team Drill',
  stix_sync: 'STIX/TAXII Feed Sync',
  cmdb_sync: 'CMDB Surface Sync',
  posture_audit: 'CIS Posture Audit',
};

export default function UnifiedSchedulerDrawer({
  isOpen,
  onClose,
  onNavigateTab,
}: UnifiedSchedulerDrawerProps) {
  const { tenants, selectedTenantId, selectedTenant } = useTenant();
  const [jobs, setJobs] = useState<ScheduledJob[]>([]);
  const [runs, setRuns] = useState<JobRun[]>([]);
  const [loading, setLoading] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [webhookModalOpen, setWebhookModalOpen] = useState(false);
  const [activeWebhookCount, setActiveWebhookCount] = useState(0);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Create form state
  const [name, setName] = useState('');
  const [jobType, setJobType] = useState<ScheduledJob['jobType']>('bas_drill');
  const [targetHost, setTargetHost] = useState('bastion-01.corp.local');
  const [intervalMinutes, setIntervalMinutes] = useState(60);
  const [autoCreateCase, setAutoCreateCase] = useState(true);

  const loadJobs = useCallback(async () => {
    setLoading(true);
    try {
      const q = selectedTenantId !== 'all' ? `?tenantId=${encodeURIComponent(selectedTenantId)}` : '';
      const res = await fetch(`/api/hybrid/jobs${q}`);
      if (res.ok) {
        const data = await res.json();
        setJobs(Array.isArray(data?.jobs) ? data.jobs : []);
        setRuns(Array.isArray(data?.runs) ? data.runs : []);
      }
    } finally {
      setLoading(false);
    }
  }, [selectedTenantId]);

  const loadWebhookSummary = useCallback(async () => {
    try {
      const q = selectedTenantId !== 'all' ? `?tenantId=${encodeURIComponent(selectedTenantId)}` : '';
      const res = await fetch(`/api/hybrid/webhooks${q}`);
      if (res.ok) {
        const data = await res.json();
        setActiveWebhookCount(Number(data?.summary?.activeChannels || 0));
      }
    } catch {
      // ignore transient error
    }
  }, [selectedTenantId]);

  useEffect(() => {
    if (isOpen) {
      void loadJobs();
      void loadWebhookSummary();
    }
  }, [isOpen, loadJobs, loadWebhookSummary]);

  useEffect(() => {
    if (!isOpen || webhookModalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, webhookModalOpen, onClose]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const res = await fetch('/api/hybrid/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        jobType,
        tenantId: selectedTenantId !== 'all' ? selectedTenantId : tenants[0]?.id || 'tenant-hq',
        targetHost,
        intervalMinutes,
        autoCreateCase,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback(data.error || 'Could not create scheduled job.');
      return;
    }
    setName('');
    setShowCreateForm(false);
    setFeedback('Scheduled job created.');
    await loadJobs();
  };

  const handleToggle = async (job: ScheduledJob) => {
    await fetch(`/api/hybrid/jobs/${encodeURIComponent(job.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !job.enabled }),
    });
    await loadJobs();
  };

  const handleRunNow = async (jobId: string) => {
    setRunningId(jobId);
    setFeedback(null);
    try {
      const res = await fetch(`/api/hybrid/jobs/${encodeURIComponent(jobId)}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await res.json();
      if (res.ok) {
        const caseSuffix = data.run?.createdCaseNumber
          ? ` — Auto-opened SOC Case ${data.run.createdCaseNumber}`
          : '';
        const whSent = Number(data.webhookDispatch?.sent || 0);
        const whFailed = Number(data.webhookDispatch?.failed || 0);
        const whSuffix =
          whSent > 0
            ? ` · Notified ${whSent} webhook channel${whSent === 1 ? '' : 's'}`
            : whFailed > 0
            ? ` · ${whFailed} webhook delivery failed (check Delivery Log)`
            : '';
        setFeedback(`${data.run?.summary || 'Job completed.'}${caseSuffix}${whSuffix}`);
        await loadJobs();
      } else {
        setFeedback(data.error || 'Job run failed.');
      }
    } finally {
      setRunningId(null);
    }
  };

  const handleDelete = async (jobId: string) => {
    await fetch(`/api/hybrid/jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' });
    await loadJobs();
  };

  if (!isOpen) return null;

  return (
    <div
      data-testid="unified-scheduler-drawer"
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/45 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="w-full max-w-xl h-full flex flex-col border-l border-slate-200 dark:border-slate-800 shadow-2xl" style={{ backgroundColor: 'var(--ui-surface)' }}>
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Repeat size={16} className="ui-accent-text shrink-0" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                Automated Job Scheduler
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
              {selectedTenant ? `Scoped to ${selectedTenant.name}` : 'All corporate tenants'} · Auto-escalates misses to SOC Cases
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setWebhookModalOpen(true)}
              data-testid="open-scheduler-webhooks-btn"
              className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
              title="Configure Slack & Microsoft Teams webhook alerts"
            >
              <Bell size={13} className={activeWebhookCount > 0 ? 'ui-accent-text' : ''} />
              <span className="tabular-nums">
                Webhooks{activeWebhookCount > 0 ? ` (${activeWebhookCount})` : ''}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setShowCreateForm((v) => !v)}
              className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus size={13} />
              <span>New Job</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 ui-radius-sm transition-colors"
              aria-label="Close scheduler"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-6">
          {feedback && (
            <div className="px-3.5 py-2.5 ui-radius-sm ui-accent-soft border ui-accent-border text-xs flex items-center justify-between gap-2">
              <span>{feedback}</span>
              <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
                <X size={12} />
              </button>
            </div>
          )}

          {/* Progressive Disclosure Create Form */}
          {showCreateForm && (
            <form onSubmit={handleCreate} className="ui-surface-card p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Create Recurring Job
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="sm:col-span-2">
                  <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">Job Name</label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. Nightly SSH Spray Verification"
                    className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">Automation Type</label>
                  <select
                    value={jobType}
                    onChange={(e) => setJobType(e.target.value as ScheduledJob['jobType'])}
                    className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="bas_drill">BAS Purple-Team Drill</option>
                    <option value="stix_sync">STIX/TAXII Feed Sync</option>
                    <option value="cmdb_sync">CMDB Surface Sync</option>
                    <option value="posture_audit">CIS Posture Audit</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">Interval (Minutes)</label>
                  <input
                    type="number"
                    min={5}
                    max={10080}
                    value={intervalMinutes}
                    onChange={(e) => setIntervalMinutes(Number(e.target.value) || 60)}
                    className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">Target Host</label>
                  <input
                    value={targetHost}
                    onChange={(e) => setTargetHost(e.target.value)}
                    placeholder="bastion-01.corp.local"
                    className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={autoCreateCase}
                  onChange={(e) => setAutoCreateCase(e.target.checked)}
                  className="rounded"
                />
                <span>Automatically open a SOC Case if detection fails or CIS drift drops below 75%</span>
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateForm(false)}
                  className="px-3 py-1.5 ui-radius-sm text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3.5 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold"
                >
                  Save Schedule
                </button>
              </div>
            </form>
          )}

          {/* Active Schedules */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Recurring Schedules ({jobs.length})
              </span>
              {loading && <Loader2 size={13} className="animate-spin text-slate-400" />}
            </div>

            {jobs.length === 0 ? (
              <div className="ui-surface-card p-6 text-center text-xs text-slate-500">
                No scheduled jobs for this tenant scope yet.
              </div>
            ) : (
              <div className="ui-surface-card divide-y divide-slate-200/70 dark:divide-slate-800/80">
                {jobs.map((job) => (
                  <div key={job.id} className="p-4 space-y-2">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span
                            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                              !job.enabled
                                ? 'bg-slate-400'
                                : job.lastStatus === 'alert'
                                ? 'bg-amber-500'
                                : job.lastStatus === 'error'
                                ? 'bg-red-500'
                                : 'bg-emerald-500'
                            }`}
                          />
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {job.name}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 flex items-center gap-1.5 flex-wrap">
                          <span>{JOB_TYPE_LABEL[job.jobType] || job.jobType}</span>
                          <span>·</span>
                          <span className="font-mono">Every {job.intervalMinutes}m</span>
                          <span>·</span>
                          <span className="font-mono">{job.tenantId}</span>
                          {job.autoCreateCase && (
                            <>
                              <span>·</span>
                              <span className="text-amber-600 dark:text-amber-400">Auto-Case</span>
                            </>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleRunNow(job.id)}
                          disabled={runningId === job.id}
                          className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 whitespace-nowrap"
                          title="Execute job immediately"
                        >
                          {runningId === job.id ? (
                            <Loader2 size={11} className="animate-spin" />
                          ) : (
                            <Play size={11} />
                          )}
                          <span>Run</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleToggle(job)}
                          className="px-2 py-1 ui-radius-sm text-[11px] font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
                        >
                          {job.enabled ? 'Pause' : 'Resume'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(job.id)}
                          className="p-1 text-slate-400 hover:text-red-500 transition-colors"
                          aria-label={`Delete ${job.name}`}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </div>

                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      {job.lastSummary}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Recent Run History */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Recent Executions ({runs.length})
              </span>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onNavigateTab('soccases');
                }}
                className="text-[11px] ui-accent-text hover:underline"
              >
                Open SOC Cases
              </button>
            </div>

            {runs.length === 0 ? (
              <div className="ui-surface-card p-5 text-center text-xs text-slate-500">
                Click <span className="font-medium">Run</span> on any job above to test live automation and auto-case escalation.
              </div>
            ) : (
              <div className="ui-surface-card divide-y divide-slate-200/70 dark:divide-slate-800/80">
                {runs.slice(0, 12).map((run) => (
                  <div key={run.id} className="px-4 py-3 space-y-1">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium text-slate-900 dark:text-slate-100 truncate flex items-center gap-1.5">
                        {run.status === 'ok' ? (
                          <CheckCircle2 size={13} className="text-emerald-500 shrink-0" />
                        ) : run.status === 'alert' ? (
                          <AlertTriangle size={13} className="text-amber-500 shrink-0" />
                        ) : (
                          <ShieldAlert size={13} className="text-red-500 shrink-0" />
                        )}
                        <span className="truncate">{run.jobName}</span>
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-400 shrink-0 flex items-center gap-1">
                        <Clock size={10} />
                        {new Date(run.executedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {run.summary}
                    </div>
                    {run.createdCaseNumber && (
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onNavigateTab('soccases');
                        }}
                        className="text-[11px] font-mono font-semibold text-amber-600 dark:text-amber-400 hover:underline"
                      >
                        Escalated to {run.createdCaseNumber} →
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </aside>

      <SchedulerWebhookModal
        isOpen={webhookModalOpen}
        onClose={() => setWebhookModalOpen(false)}
        onChannelsChanged={(count) => setActiveWebhookCount(count)}
      />
    </div>
  );
}
