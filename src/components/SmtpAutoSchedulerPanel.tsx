import React, { useCallback, useEffect, useState } from 'react';
import {
  Clock,
  Play,
  Pause,
  Plus,
  Trash2,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  CalendarClock,
  Loader2,
  FileText,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

type SchedulePeriod =
  | 'every_5m'
  | 'every_15m'
  | 'every_30m'
  | 'hourly'
  | 'every_6h'
  | 'every_12h'
  | 'daily'
  | 'weekly'
  | 'custom';

type TestProfile =
  | 'balanced_pos_neg'
  | 'negative_attack_battery'
  | 'positive_deliverability'
  | 'full_suite';

interface TestCaseDef {
  id: string;
  name: string;
  testClass: 'positive_test' | 'negative_test';
  category: string;
  expectedAction: string;
  description: string;
}

interface AutoSchedule {
  id: string;
  name: string;
  enabled: boolean;
  running: boolean;
  targetHost: string;
  targetPort: number;
  security: 'none' | 'starttls' | 'ssl';
  targetDomain: string;
  testProfile: TestProfile;
  selectedTests: string[];
  dmarcPolicy: 'reject' | 'quarantine' | 'none';
  schedulePeriod: SchedulePeriod;
  intervalMinutes: number;
  daysOfWeek: number[];
  windowStartHour: number;
  windowEndHour: number;
  forwardNegativesToSiem: boolean;
  autoOpenSocOnBypass: boolean;
  runCount: number;
  lastRunAt: string | null;
  nextRunAt: string;
  lastPositiveCount: number;
  lastNegativeCount: number;
  lastPassRate: number | null;
  lastStatus: 'healthy' | 'degraded' | 'failing' | 'idle';
}

interface AutoRunRecord {
  id: string;
  scheduleId: string | null;
  scheduleName: string;
  triggerType: 'scheduled' | 'manual' | 'initial';
  targetHost: string;
  targetPort: number;
  targetDomain: string;
  finishedAt: string;
  durationMs: number;
  totalTests: number;
  positiveEvents: number;
  negativeEvents: number;
  truePositives: number;
  trueNegatives: number;
  falsePositives: number;
  falseNegatives: number;
  passRate: number;
  status: 'healthy' | 'degraded' | 'failing';
  socCaseNumber: string | null;
  summary: string;
}

interface AutoTestSnapshot {
  schedules: AutoSchedule[];
  recentRuns: AutoRunRecord[];
  testCases: TestCaseDef[];
  stats: {
    totalSchedules: number;
    activeSchedules: number;
    totalRuns: number;
    avgPassRate: number;
    totalFalseNegatives: number;
    totalFalsePositives: number;
  };
}

interface SmtpAutoSchedulerPanelProps {
  defaultHost: string;
  defaultPort: number;
  defaultSecurity: 'none' | 'starttls' | 'ssl';
  defaultDomain: string;
  onInspectRunLogs: (runId: string) => void;
  onSchedulesCountChange?: (activeCount: number) => void;
}

const PERIOD_OPTIONS: Array<{ id: SchedulePeriod; label: string; minutes: number }> = [
  { id: 'every_5m', label: 'Every 5 min', minutes: 5 },
  { id: 'every_15m', label: 'Every 15 min', minutes: 15 },
  { id: 'every_30m', label: 'Every 30 min', minutes: 30 },
  { id: 'hourly', label: 'Hourly', minutes: 60 },
  { id: 'every_6h', label: 'Every 6h', minutes: 360 },
  { id: 'every_12h', label: 'Every 12h', minutes: 720 },
  { id: 'daily', label: 'Daily (24h)', minutes: 1440 },
  { id: 'weekly', label: 'Weekly (7d)', minutes: 10080 },
  { id: 'custom', label: 'Custom Period', minutes: 45 },
];

const DAY_LABELS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function formatCountdown(iso: string, nowMs: number): string {
  const diffSec = Math.round((new Date(iso).getTime() - nowMs) / 1000);
  if (diffSec <= 0) return 'Due now';
  if (diffSec < 60) return `in ${diffSec}s`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `in ${m}m ${diffSec % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `in ${h}h ${m % 60}m`;
  return `in ${Math.floor(h / 24)}d ${h % 24}h`;
}

export default function SmtpAutoSchedulerPanel({
  defaultHost,
  defaultPort,
  defaultSecurity,
  defaultDomain,
  onInspectRunLogs,
  onSchedulesCountChange,
}: SmtpAutoSchedulerPanelProps) {
  const { showToast } = useToast();
  const [snapshot, setSnapshot] = useState<AutoTestSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Form State
  const [name, setName] = useState('');
  const [targetHost, setTargetHost] = useState(defaultHost || 'mail.example.com');
  const [targetPort, setTargetPort] = useState(defaultPort || 25);
  const [security, setSecurity] = useState<'none' | 'starttls' | 'ssl'>(defaultSecurity);
  const [targetDomain, setTargetDomain] = useState(defaultDomain || 'example.com');
  const [testProfile, setTestProfile] = useState<TestProfile>('balanced_pos_neg');
  const [selectedTests, setSelectedTests] = useState<string[]>([]);
  const [dmarcPolicy, setDmarcPolicy] = useState<'reject' | 'quarantine' | 'none'>('reject');
  const [schedulePeriod, setSchedulePeriod] = useState<SchedulePeriod>('hourly');
  const [customMinutes, setCustomMinutes] = useState(45);
  const [daysOfWeek, setDaysOfWeek] = useState<number[]>([0, 1, 2, 3, 4, 5, 6]);
  const [windowStartHour, setWindowStartHour] = useState(0);
  const [windowEndHour, setWindowEndHour] = useState(23);
  const [forwardNegativesToSiem, setForwardNegativesToSiem] = useState(true);
  const [autoOpenSocOnBypass, setAutoOpenSocOnBypass] = useState(false);
  const [runImmediately, setRunImmediately] = useState(true);

  const [creating, setCreating] = useState(false);
  const [runningNow, setRunningNow] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [lastInstantRun, setLastInstantRun] = useState<AutoRunRecord | null>(null);

  const loadSnapshot = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch('/api/smtp/auto-tests');
        if (!res.ok) throw new Error('Failed to load automated SMTP schedules');
        const data: AutoTestSnapshot = await res.json();
        setSnapshot(data);
        onSchedulesCountChange?.(data.stats.activeSchedules);
      } catch (err: any) {
        if (!silent) showToast(err?.message || 'Could not load schedules.', 'error');
      } finally {
        setLoading(false);
      }
    },
    [onSchedulesCountChange, showToast]
  );

  useEffect(() => {
    loadSnapshot();
    const poll = setInterval(() => loadSnapshot(true), 15000);
    const tick = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearInterval(poll);
      clearInterval(tick);
    };
  }, [loadSnapshot]);

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetDomain.trim()) {
      showToast('Enter a target domain first.', 'error');
      return;
    }
    setCreating(true);
    try {
      const res = await fetch('/api/smtp/auto-tests/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim() || undefined,
          targetHost: targetHost.trim() || `mail.${targetDomain.trim()}`,
          targetPort: Number(targetPort) || 25,
          security,
          targetDomain: targetDomain.trim(),
          testProfile,
          selectedTests,
          dmarcPolicy,
          schedulePeriod,
          intervalMinutes: schedulePeriod === 'custom' ? customMinutes : undefined,
          daysOfWeek,
          windowStartHour,
          windowEndHour,
          forwardNegativesToSiem,
          autoOpenSocOnBypass,
          runImmediately,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not create schedule');
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.initialRun) setLastInstantRun(data.initialRun);
      setName('');
      showToast(`Scheduled automatic SMTP test "${data.schedule?.name}" created!`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create schedule.', 'error');
    } finally {
      setCreating(false);
    }
  };

  const handleRunOnDemand = async () => {
    if (!targetDomain.trim()) {
      showToast('Enter a target domain first.', 'error');
      return;
    }
    setRunningNow(true);
    try {
      const res = await fetch('/api/smtp/auto-tests/run-now', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleName: name.trim() || `On-Demand Battery (${targetDomain.trim()})`,
          targetHost: targetHost.trim() || `mail.${targetDomain.trim()}`,
          targetPort: Number(targetPort) || 25,
          security,
          targetDomain: targetDomain.trim(),
          testProfile,
          selectedTests,
          dmarcPolicy,
          forwardNegativesToSiem,
          autoOpenSocOnBypass,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Automated test run failed');
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.run) setLastInstantRun(data.run);
      showToast(
        `Automated suite complete: ${data.run?.positiveEvents || 0} positive, ${data.run?.negativeEvents || 0} negative (${data.run?.passRate}% pass).`,
        data.run?.negativeEvents > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Automated test run failed.', 'error');
    } finally {
      setRunningNow(false);
    }
  };

  const handleToggleSchedule = async (sched: AutoSchedule) => {
    setBusyId(sched.id);
    try {
      const res = await fetch(`/api/smtp/auto-tests/schedules/${sched.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !sched.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Update failed');
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`${sched.name} ${!sched.enabled ? 'resumed' : 'paused'}.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Could not update schedule.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleRunScheduleNow = async (sched: AutoSchedule) => {
    setBusyId(sched.id);
    try {
      const res = await fetch(`/api/smtp/auto-tests/schedules/${sched.id}/run`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Run failed');
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.run) setLastInstantRun(data.run);
      showToast(`Executed "${sched.name}": ${data.run?.summary}`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Execution failed.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteSchedule = async (sched: AutoSchedule) => {
    setBusyId(sched.id);
    try {
      const res = await fetch(`/api/smtp/auto-tests/schedules/${sched.id}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Delete failed');
      if (data.snapshot) setSnapshot(data.snapshot);
      showToast(`Deleted schedule "${sched.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Delete failed.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const toggleDay = (d: number) => {
    setDaysOfWeek((prev) => (prev.includes(d) ? (prev.length > 1 ? prev.filter((x) => x !== d) : prev) : [...prev, d].sort()));
  };

  const toggleTestId = (id: string) => {
    setSelectedTests((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const stats = snapshot?.stats;

  return (
    <div className="space-y-5">
      {/* Top KPI Row */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Active Schedules</div>
            <div className="mt-1 text-2xl font-black text-indigo-600 dark:text-indigo-400 tabular-nums">
              {stats.activeSchedules} <span className="text-xs font-normal text-slate-400">/ {stats.totalSchedules}</span>
            </div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Automated Runs</div>
            <div className="mt-1 text-2xl font-black text-slate-900 dark:text-slate-100 tabular-nums">{stats.totalRuns}</div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Avg Pass Rate</div>
            <div className="mt-1 text-2xl font-black text-emerald-600 dark:text-emerald-400 tabular-nums">
              {stats.avgPassRate}%
            </div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-red-600 dark:text-red-400 uppercase">Security Bypasses (FN)</div>
            <div className="mt-1 text-2xl font-black text-red-600 dark:text-red-400 tabular-nums">
              {stats.totalFalseNegatives}
            </div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-amber-600 dark:text-amber-400 uppercase">False Positives (FP)</div>
            <div className="mt-1 text-2xl font-black text-amber-600 dark:text-amber-400 tabular-nums">
              {stats.totalFalsePositives}
            </div>
          </div>
        </div>
      )}

      {/* Last Instant Run Confusion Matrix Banner */}
      {lastInstantRun && (
        <div
          className={clsx(
            'rounded-xl border p-4 flex flex-wrap items-center justify-between gap-3',
            lastInstantRun.status === 'failing'
              ? 'bg-red-500/10 border-red-500/35'
              : lastInstantRun.status === 'degraded'
                ? 'bg-amber-500/10 border-amber-500/35'
                : 'bg-emerald-500/10 border-emerald-500/35'
          )}
        >
          <div className="space-y-0.5">
            <div className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              {lastInstantRun.status === 'healthy' ? (
                <CheckCircle2 size={15} className="text-emerald-500" />
              ) : (
                <AlertTriangle size={15} className="text-amber-500" />
              )}
              Latest Run: {lastInstantRun.scheduleName} — {lastInstantRun.passRate}% Pass Rate
            </div>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300">
              +{lastInstantRun.positiveEvents} Positive · -{lastInstantRun.negativeEvents} Negative · TP:{lastInstantRun.truePositives} (Blocked) · TN:{lastInstantRun.trueNegatives} (Clean Allowed) · FP:{lastInstantRun.falsePositives} · FN:{lastInstantRun.falseNegatives} (Bypass)
            </div>
          </div>
          <button
            type="button"
            onClick={() => onInspectRunLogs(lastInstantRun.id)}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 inline-flex items-center gap-1.5"
          >
            <FileText size={13} />
            Inspect Run Event Logs
          </button>
        </div>
      )}

      {/* Create Scheduled Automatic Test Period Form */}
      <form
        onSubmit={handleCreateSchedule}
        className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <CalendarClock size={16} className="text-indigo-500" />
              Configure Automatic Positive/Negative SMTP Testing &amp; Scheduled Period
            </h3>
            <p className="text-xs text-slate-500">
              Schedule recurring gateway verification suites with custom periods, active UTC windows, and automatic SIEM/SOC escalation.
            </p>
          </div>
          <button
            type="button"
            disabled={runningNow}
            onClick={handleRunOnDemand}
            className="px-3.5 py-1.5 rounded-lg text-xs font-semibold border border-indigo-500/40 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1.5"
          >
            {runningNow ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
            Run Battery Once Now
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Schedule name (optional)"
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            required
            value={targetDomain}
            onChange={(e) => setTargetDomain(e.target.value)}
            placeholder="Target Domain (e.g. corp.com)"
            className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            placeholder="Mail Gateway Host / MX"
            className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />
          <select
            value={testProfile}
            onChange={(e) => setTestProfile(e.target.value as TestProfile)}
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="balanced_pos_neg">Balanced Positive + Negative (8 tests)</option>
            <option value="full_suite">Full Suite (+ Live Posture Audit)</option>
            <option value="negative_attack_battery">Negative Attack Battery Only (5 tests)</option>
            <option value="positive_deliverability">Positive Control Guard Only (3 tests)</option>
          </select>
          <select
            value={dmarcPolicy}
            onChange={(e) => setDmarcPolicy(e.target.value as 'reject' | 'quarantine' | 'none')}
            className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="reject">Gateway DMARC: p=reject</option>
            <option value="quarantine">Gateway DMARC: p=quarantine</option>
            <option value="none">Gateway DMARC: p=none (Bypass Test)</option>
          </select>
        </div>

        {/* Scheduled Period Selector */}
        <div className="space-y-2">
          <div className="text-[11px] font-semibold text-slate-500 uppercase">Scheduled Period</div>
          <div className="flex flex-wrap items-center gap-1.5">
            {PERIOD_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setSchedulePeriod(opt.id)}
                className={clsx(
                  'px-2.5 py-1 rounded-lg text-xs font-semibold border transition-colors',
                  schedulePeriod === opt.id
                    ? 'bg-indigo-600 text-white border-indigo-600'
                    : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                )}
              >
                {opt.label}
              </button>
            ))}
            {schedulePeriod === 'custom' && (
              <div className="inline-flex items-center gap-1.5 ml-1">
                <input
                  type="number"
                  min={1}
                  max={43200}
                  value={customMinutes}
                  onChange={(e) => setCustomMinutes(Number(e.target.value) || 15)}
                  className="w-20 px-2 py-1 text-xs font-mono rounded-lg border border-indigo-500/40 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <span className="text-xs text-slate-500">minutes</span>
              </div>
            )}
          </div>
        </div>

        {/* Active Days & UTC Window */}
        <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-500 mr-1">Active Days:</span>
            {DAY_LABELS.map((lbl, idx) => (
              <button
                key={lbl}
                type="button"
                onClick={() => toggleDay(idx)}
                className={clsx(
                  'px-2 py-0.5 rounded text-[11px] font-semibold border transition-colors',
                  daysOfWeek.includes(idx)
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-700 dark:text-emerald-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-400'
                )}
              >
                {lbl}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <span className="text-[11px] text-slate-500">UTC Window:</span>
            <input
              type="number"
              min={0}
              max={23}
              value={windowStartHour}
              onChange={(e) => setWindowStartHour(Number(e.target.value))}
              className="w-14 px-2 py-1 text-xs font-mono rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
            <span>:00 to</span>
            <input
              type="number"
              min={0}
              max={23}
              value={windowEndHour}
              onChange={(e) => setWindowEndHour(Number(e.target.value))}
              className="w-14 px-2 py-1 text-xs font-mono rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
            <span>:59 UTC</span>
          </div>
        </div>

        {/* Optional Custom Test Case Picker */}
        {snapshot && snapshot.testCases.length > 0 && (
          <div className="space-y-1.5 pt-1">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">
              Optional Specific Positive (+) &amp; Negative (-) Tests Override ({selectedTests.length || 'Profile Default'})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
              {snapshot.testCases.map((tc) => {
                const checked = selectedTests.includes(tc.id);
                const isPos = tc.testClass === 'positive_test';
                return (
                  <button
                    key={tc.id}
                    type="button"
                    onClick={() => toggleTestId(tc.id)}
                    className={clsx(
                      'text-left p-2 rounded-lg border text-[11px] transition-colors',
                      checked
                        ? isPos
                          ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-700 dark:text-emerald-300'
                          : 'bg-rose-500/15 border-rose-500/50 text-rose-700 dark:text-rose-300'
                        : 'bg-slate-50/70 dark:bg-slate-950/50 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                    )}
                  >
                    <div className="font-bold flex items-center gap-1">
                      {isPos ? <ShieldCheck size={12} className="text-emerald-500 shrink-0" /> : <ShieldAlert size={12} className="text-rose-500 shrink-0" />}
                      <span className="truncate">{tc.name}</span>
                    </div>
                    <div className="text-[10px] opacity-80 mt-0.5">Expects: {tc.expectedAction}</div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Automation Flags & Submit */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-300">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={forwardNegativesToSiem}
                onChange={(e) => setForwardNegativesToSiem(e.target.checked)}
                className="rounded"
              />
              Forward Negative Events to SIEM
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoOpenSocOnBypass}
                onChange={(e) => setAutoOpenSocOnBypass(e.target.checked)}
                className="rounded"
              />
              Auto-Open SOC Case on Bypass/FP
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={runImmediately}
                onChange={(e) => setRunImmediately(e.target.checked)}
                className="rounded"
              />
              Run Immediately on Save
            </label>
          </div>
          <button
            type="submit"
            disabled={creating}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white inline-flex items-center gap-1.5"
          >
            {creating ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
            Create Scheduled Auto-Test
          </button>
        </div>
      </form>

      {/* Active Scheduled Jobs List */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Clock size={15} className="text-indigo-500" />
            Scheduled Automatic Test Periods ({snapshot?.schedules.length ?? 0})
          </h3>
          <button
            type="button"
            onClick={() => loadSnapshot()}
            className="text-xs text-slate-500 hover:text-indigo-500 inline-flex items-center gap-1"
          >
            <RefreshCw size={12} className={clsx(loading && 'animate-spin')} />
            Refresh
          </button>
        </div>

        {!snapshot || snapshot.schedules.length === 0 ? (
          <div className="bg-white dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center text-xs text-slate-500">
            No scheduled automatic SMTP tests configured yet. Create a schedule above to continuously verify positive deliverability and negative attack defenses.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {snapshot.schedules.map((sched) => (
              <div
                key={sched.id}
                className={clsx(
                  'bg-white dark:bg-slate-900/75 border rounded-xl p-4 space-y-3',
                  sched.enabled ? 'border-slate-200 dark:border-slate-800' : 'border-slate-200/60 dark:border-slate-800/50 opacity-70'
                )}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-bold text-slate-900 dark:text-slate-100">{sched.name}</span>
                      <span
                        className={clsx(
                          'px-2 py-0.5 text-[10px] font-bold uppercase rounded border',
                          sched.lastStatus === 'healthy'
                            ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                            : sched.lastStatus === 'failing'
                              ? 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30'
                              : sched.lastStatus === 'degraded'
                                ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30'
                                : 'bg-slate-500/15 text-slate-500 border-slate-500/25'
                        )}
                      >
                        {sched.lastStatus}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                      {sched.targetDomain} → {sched.targetHost}:{sched.targetPort} ({sched.security.toUpperCase()})
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      Period: Every {sched.intervalMinutes}m · Window {String(sched.windowStartHour).padStart(2, '0')}:00–{String(sched.windowEndHour).padStart(2, '0')}:59 UTC · Runs: {sched.runCount}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={busyId === sched.id || sched.running}
                      onClick={() => handleRunScheduleNow(sched)}
                      className="p-1.5 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300"
                      title="Run scheduled test now"
                    >
                      {sched.running || busyId === sched.id ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                    </button>
                    <button
                      type="button"
                      disabled={busyId === sched.id}
                      onClick={() => handleToggleSchedule(sched)}
                      className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                      title={sched.enabled ? 'Pause schedule' : 'Resume schedule'}
                    >
                      {sched.enabled ? <Pause size={13} /> : <Play size={13} />}
                    </button>
                    <button
                      type="button"
                      disabled={busyId === sched.id}
                      onClick={() => handleDeleteSchedule(sched)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-500/10"
                      title="Delete schedule"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between text-xs pt-1 border-t border-slate-100 dark:border-slate-800">
                  <div className="font-mono">
                    <span className="text-emerald-600 dark:text-emerald-400 font-bold">+{sched.lastPositiveCount}</span>
                    {' / '}
                    <span className="text-red-600 dark:text-red-400 font-bold">-{sched.lastNegativeCount}</span>
                    {sched.lastPassRate !== null && <span className="text-slate-500 ml-1.5">({sched.lastPassRate}%)</span>}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    {sched.enabled ? `Next: ${formatCountdown(sched.nextRunAt, nowMs)}` : 'Paused'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Recent Automated Run History */}
      {snapshot && snapshot.recentRuns.length > 0 && (
        <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
          <div className="px-4 py-3 border-b border-slate-100 dark:border-slate-800 text-xs font-bold text-slate-900 dark:text-slate-100">
            Recent Automated Test Runs ({snapshot.recentRuns.length})
          </div>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-100 dark:border-slate-800 text-[10px] text-slate-500 uppercase">
                <th className="text-left py-2 px-3">Schedule / Run</th>
                <th className="text-left py-2 px-3">Trigger</th>
                <th className="text-center py-2 px-3">+ / -</th>
                <th className="text-center py-2 px-3">TP / TN / FP / FN</th>
                <th className="text-center py-2 px-3">Pass Rate</th>
                <th className="text-right py-2 px-3">Logs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {snapshot.recentRuns.slice(0, 15).map((r) => (
                <tr key={r.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-2 px-3">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{r.scheduleName}</div>
                    <div className="text-[10px] font-mono text-slate-500">
                      {r.targetDomain} · {new Date(r.finishedAt).toLocaleString()} ({r.durationMs}ms)
                    </div>
                  </td>
                  <td className="py-2 px-3">
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                      {r.triggerType}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-center font-mono">
                    <span className="text-emerald-600 dark:text-emerald-400 font-bold">+{r.positiveEvents}</span>
                    {' / '}
                    <span className="text-red-600 dark:text-red-400 font-bold">-{r.negativeEvents}</span>
                  </td>
                  <td className="py-2 px-3 text-center font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    {r.truePositives} / {r.trueNegatives} /{' '}
                    <span className={r.falsePositives > 0 ? 'text-amber-500 font-bold' : ''}>{r.falsePositives}</span> /{' '}
                    <span className={r.falseNegatives > 0 ? 'text-red-500 font-bold' : ''}>{r.falseNegatives}</span>
                  </td>
                  <td className="py-2 px-3 text-center font-bold">
                    <span
                      className={
                        r.passRate >= 90
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : r.passRate >= 60
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-red-600 dark:text-red-400'
                      }
                    >
                      {r.passRate}%
                    </span>
                  </td>
                  <td className="py-2 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => onInspectRunLogs(r.id)}
                      className="px-2 py-1 rounded text-[11px] font-semibold bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1"
                    >
                      <FileText size={11} />
                      Logs
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
