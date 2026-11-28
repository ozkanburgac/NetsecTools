import React, { useState } from 'react';
import {
  CalendarClock,
  Play,
  Pause,
  Trash2,
  Plus,
  Clock,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Sliders,
} from 'lucide-react';
import { clsx } from 'clsx';
import { isValidTarget } from '../utils/validation';

export interface ScheduledNmapScanConfig {
  scanTypes: string[];
  customFlags: string;
  portSpec: string;
  topPorts: string;
  timingTemplate: string;
  minRate: string;
  maxRate: string;
  maxRetries: string;
  hostTimeout: string;
  versionIntensity: string;
  nseScripts: string[];
  skipHostDiscovery: boolean;
  noDnsResolution: boolean;
  openOnly: boolean;
  showReason: boolean;
}

export interface ScheduledNmapScan {
  id: string;
  label: string;
  target: string;
  intervalSeconds: number;
  intervalLabel: string;
  profileId: string;
  profileName: string;
  flagsPreview: string;
  scanConfig: ScheduledNmapScanConfig;
  enabled: boolean;
  createdAt: string;
  nextRunAt: number;
  lastRunAt?: string;
  lastRunStatus?: 'running' | 'success' | 'error';
  lastRunOpenPorts?: number;
  lastRunError?: string;
  runCount: number;
}

export interface ScheduleProfileOption {
  id: string;
  name: string;
  flagsPreview: string;
  config: ScheduledNmapScanConfig;
}

export const NMAP_SCHEDULES_STORAGE_KEY = 'nmap_scheduled_scans_v1';

const INTERVAL_PRESETS = [
  { value: '60', label: 'Every 1 minute' },
  { value: '300', label: 'Every 5 minutes' },
  { value: '900', label: 'Every 15 minutes' },
  { value: '1800', label: 'Every 30 minutes' },
  { value: '3600', label: 'Every 1 hour' },
  { value: '21600', label: 'Every 6 hours' },
  { value: '86400', label: 'Every 24 hours' },
  { value: 'custom', label: 'Custom interval...' },
];

export function loadScheduledNmapScans(): ScheduledNmapScan[] {
  try {
    const raw = localStorage.getItem(NMAP_SCHEDULES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const now = Date.now();
    return parsed
      .filter(
        (item): item is ScheduledNmapScan =>
          item &&
          typeof item.id === 'string' &&
          typeof item.target === 'string' &&
          typeof item.intervalSeconds === 'number' &&
          item.intervalSeconds >= 60 &&
          item.scanConfig &&
          Array.isArray(item.scanConfig.scanTypes)
      )
      .map((item) => ({
        ...item,
        lastRunStatus: item.lastRunStatus === 'running' ? undefined : item.lastRunStatus,
        nextRunAt:
          item.enabled && item.nextRunAt <= now
            ? now + Math.min(item.intervalSeconds * 1000, 30_000)
            : item.nextRunAt,
      }));
  } catch {
    return [];
  }
}

export function persistScheduledNmapScans(schedules: ScheduledNmapScan[]): void {
  try {
    localStorage.setItem(NMAP_SCHEDULES_STORAGE_KEY, JSON.stringify(schedules.slice(0, 20)));
  } catch (e) {
    console.error('Failed to persist scheduled Nmap scans', e);
  }
}

function formatCountdown(remainingMs: number): string {
  if (remainingMs <= 0) return 'Due now';
  const totalSec = Math.ceil(remainingMs / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) return `${hours}h ${String(mins).padStart(2, '0')}m`;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

function formatIntervalLabel(seconds: number): string {
  if (seconds < 3600) {
    const mins = Math.round(seconds / 60);
    return mins === 1 ? 'Every 1 min' : `Every ${mins} min`;
  }
  const hrs = seconds / 3600;
  if (Number.isInteger(hrs)) {
    return hrs === 1 ? 'Every 1 hr' : `Every ${hrs} hrs`;
  }
  return `Every ${Math.round(seconds / 60)} min`;
}

interface NmapScanSchedulerPanelProps {
  defaultTarget: string;
  currentConfigOption: ScheduleProfileOption;
  profileOptions: ScheduleProfileOption[];
  schedules: ScheduledNmapScan[];
  nowMs: number;
  scanLoading: boolean;
  onAddSchedule: (schedule: ScheduledNmapScan) => void;
  onToggleSchedule: (id: string) => void;
  onDeleteSchedule: (id: string) => void;
  onRunNow: (schedule: ScheduledNmapScan) => void;
}

export default function NmapScanSchedulerPanel({
  defaultTarget,
  currentConfigOption,
  profileOptions,
  schedules,
  nowMs,
  scanLoading,
  onAddSchedule,
  onToggleSchedule,
  onDeleteSchedule,
  onRunNow,
}: NmapScanSchedulerPanelProps) {
  const [targetInput, setTargetInput] = useState(defaultTarget || '192.168.1.0/28');
  const [labelInput, setLabelInput] = useState('');
  const [intervalPreset, setIntervalPreset] = useState('300');
  const [customValue, setCustomValue] = useState('10');
  const [customUnit, setCustomUnit] = useState<'minutes' | 'hours'>('minutes');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('current');
  const [formError, setFormError] = useState('');

  const allProfileChoices = [currentConfigOption, ...profileOptions];

  const handleCreateSchedule = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    const cleanTarget = targetInput.trim();
    if (!cleanTarget || !isValidTarget(cleanTarget)) {
      setFormError('Enter a valid IPv4 address, hostname, comma-separated list, or CIDR IP range (e.g. 192.168.1.0/28).');
      return;
    }

    let intervalSeconds = parseInt(intervalPreset, 10);
    if (intervalPreset === 'custom') {
      const n = parseInt(customValue, 10);
      if (!Number.isInteger(n) || n < 1) {
        setFormError('Custom interval must be a positive whole number.');
        return;
      }
      intervalSeconds = customUnit === 'hours' ? n * 3600 : n * 60;
      if (intervalSeconds < 60 || intervalSeconds > 604800) {
        setFormError('Interval must be between 1 minute and 7 days.');
        return;
      }
    }

    const chosenProfile =
      allProfileChoices.find((p) => p.id === selectedProfileId) || currentConfigOption;

    const cleanLabel =
      labelInput.trim() || `${cleanTarget} · ${chosenProfile.name}`;

    const now = Date.now();
    const newSchedule: ScheduledNmapScan = {
      id: `sched-${now}-${Math.random().toString(36).slice(2, 7)}`,
      label: cleanLabel,
      target: cleanTarget,
      intervalSeconds,
      intervalLabel: formatIntervalLabel(intervalSeconds),
      profileId: chosenProfile.id,
      profileName: chosenProfile.name,
      flagsPreview: chosenProfile.flagsPreview,
      scanConfig: { ...chosenProfile.config, scanTypes: [...chosenProfile.config.scanTypes], nseScripts: [...chosenProfile.config.nseScripts] },
      enabled: true,
      createdAt: new Date(now).toISOString(),
      nextRunAt: now + intervalSeconds * 1000,
      runCount: 0,
    };

    onAddSchedule(newSchedule);
    setLabelInput('');
  };

  const activeCount = schedules.filter((s) => s.enabled).length;

  return (
    <div
      data-testid="nmap-scheduler-panel"
      className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-4"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="space-y-0.5">
          <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
            <CalendarClock size={14} className="text-emerald-500" />
            Recurring Scan Scheduler
          </h4>
          <p className="text-[11px] text-zinc-500">
            Automatically trigger recurring Nmap scans on specific IP ranges or hosts at fixed intervals while this workspace is open.
          </p>
        </div>
        <div className="text-[11px] font-mono tabular-nums text-zinc-500 shrink-0">
          <strong className="text-emerald-600 dark:text-emerald-400">{activeCount}</strong> active ·{' '}
          <span>{schedules.length} total</span>
        </div>
      </div>

      {/* Create Schedule Form */}
      <form
        data-testid="nmap-schedule-form"
        onSubmit={handleCreateSchedule}
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5 space-y-3"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <div className="md:col-span-4 space-y-1">
            <label htmlFor="nmap-schedule-target" className="block text-[11px] font-medium text-zinc-500">
              Target IP / CIDR Range
            </label>
            <input
              id="nmap-schedule-target"
              data-testid="nmap-schedule-target-input"
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="e.g. 192.168.1.0/28 or 1.1.1.1"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              required
            />
          </div>

          <div className="md:col-span-3 space-y-1">
            <label htmlFor="nmap-schedule-interval" className="block text-[11px] font-medium text-zinc-500">
              Recurrence Interval
            </label>
            <select
              id="nmap-schedule-interval"
              data-testid="nmap-schedule-interval-select"
              value={intervalPreset}
              onChange={(e) => setIntervalPreset(e.target.value)}
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-2 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            >
              {INTERVAL_PRESETS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3 space-y-1">
            <label htmlFor="nmap-schedule-profile" className="block text-[11px] font-medium text-zinc-500">
              Scan Profile
            </label>
            <select
              id="nmap-schedule-profile"
              data-testid="nmap-schedule-profile-select"
              value={selectedProfileId}
              onChange={(e) => setSelectedProfileId(e.target.value)}
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-2 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            >
              {allProfileChoices.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2 flex items-end">
            <button
              type="submit"
              data-testid="nmap-schedule-add-btn"
              className="w-full px-3 py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded-lg transition-colors inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
            >
              <Plus size={13} /> Add Schedule
            </button>
          </div>
        </div>

        {/* Optional Custom Interval & Schedule Label Row */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className={intervalPreset === 'custom' ? 'md:col-span-7 space-y-1' : 'md:col-span-12 space-y-1'}>
            <label htmlFor="nmap-schedule-label" className="block text-[11px] font-medium text-zinc-500">
              Schedule Name (optional)
            </label>
            <input
              id="nmap-schedule-label"
              data-testid="nmap-schedule-label-input"
              type="text"
              value={labelInput}
              onChange={(e) => setLabelInput(e.target.value)}
              placeholder="e.g. Hourly DMZ Subnet Sweep"
              maxLength={80}
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          {intervalPreset === 'custom' && (
            <div className="md:col-span-5 flex items-end gap-2">
              <div className="flex-1 space-y-1">
                <label htmlFor="nmap-schedule-custom-val" className="block text-[11px] font-medium text-zinc-500">
                  Every
                </label>
                <input
                  id="nmap-schedule-custom-val"
                  data-testid="nmap-schedule-custom-value"
                  type="number"
                  min={1}
                  max={10080}
                  value={customValue}
                  onChange={(e) => setCustomValue(e.target.value)}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs font-mono tabular-nums text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
              <div className="w-28 space-y-1">
                <label htmlFor="nmap-schedule-custom-unit" className="block text-[11px] font-medium text-zinc-500">
                  Unit
                </label>
                <select
                  id="nmap-schedule-custom-unit"
                  data-testid="nmap-schedule-custom-unit"
                  value={customUnit}
                  onChange={(e) => setCustomUnit(e.target.value as 'minutes' | 'hours')}
                  className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  <option value="minutes">Minutes</option>
                  <option value="hours">Hours</option>
                </select>
              </div>
            </div>
          )}
        </div>

        {formError && (
          <div className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1.5">
            <AlertTriangle size={13} className="shrink-0" />
            <span>{formError}</span>
          </div>
        )}
      </form>

      {/* Scheduled Jobs List */}
      <div data-testid="nmap-schedules-list" className="space-y-2">
        {schedules.length === 0 ? (
          <div className="text-center py-4 text-xs text-zinc-500 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl">
            No recurring scans scheduled yet. Enter an IP range, pick an interval, and click <strong>Add Schedule</strong>.
          </div>
        ) : (
          schedules.map((sched) => {
            const isRunningNow = sched.lastRunStatus === 'running';
            const remainingMs = sched.nextRunAt - nowMs;
            return (
              <div
                key={sched.id}
                data-testid="nmap-schedule-item"
                className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      data-testid="nmap-schedule-status"
                      className={clsx(
                        'inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold uppercase border',
                        isRunningNow
                          ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30'
                          : sched.enabled
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                          : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700'
                      )}
                    >
                      {isRunningNow ? (
                        <>
                          <Loader2 size={10} className="animate-spin" /> Running
                        </>
                      ) : sched.enabled ? (
                        <>
                          <CheckCircle2 size={10} /> Active
                        </>
                      ) : (
                        <>
                          <Pause size={10} /> Paused
                        </>
                      )}
                    </span>
                    <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                      {sched.label}
                    </span>
                    <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                      {sched.intervalLabel}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-zinc-500 tabular-nums">
                    <span className="text-zinc-800 dark:text-zinc-200 font-medium">{sched.target}</span>
                    <span className="inline-flex items-center gap-1">
                      <Sliders size={10} className="text-zinc-400" />
                      {sched.profileName} ({sched.flagsPreview})
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] font-mono text-zinc-500 tabular-nums">
                    <span className="inline-flex items-center gap-1">
                      <Clock size={11} className="text-zinc-400" />
                      {sched.enabled
                        ? `Next run in ${formatCountdown(remainingMs)}`
                        : 'Paused'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>Runs: {sched.runCount}</span>
                    {sched.lastRunAt && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>
                          Last: {new Date(sched.lastRunAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                          {typeof sched.lastRunOpenPorts === 'number' ? ` (${sched.lastRunOpenPorts} open)` : ''}
                        </span>
                      </>
                    )}
                    {sched.lastRunStatus === 'error' && sched.lastRunError && (
                      <span className="text-red-600 dark:text-red-400">Error: {sched.lastRunError}</span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    data-testid="nmap-schedule-run-now"
                    disabled={scanLoading || isRunningNow}
                    onClick={() => onRunNow(sched)}
                    className="px-2.5 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 rounded-lg transition-colors inline-flex items-center gap-1 disabled:opacity-40 whitespace-nowrap"
                    title="Trigger this scheduled scan immediately"
                  >
                    <Play size={11} /> Run Now
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-schedule-toggle"
                    onClick={() => onToggleSchedule(sched.id)}
                    className="px-2.5 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg transition-colors inline-flex items-center gap-1 whitespace-nowrap"
                  >
                    {sched.enabled ? (
                      <>
                        <Pause size={11} /> Pause
                      </>
                    ) : (
                      <>
                        <Play size={11} /> Resume
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    data-testid="nmap-schedule-delete"
                    onClick={() => onDeleteSchedule(sched.id)}
                    className="p-1.5 text-zinc-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-500/10 rounded-lg border border-transparent hover:border-red-500/20 transition-colors"
                    title="Delete schedule"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
