import React, { useEffect, useState, useRef, useMemo, useCallback } from 'react';
import {
  CalendarClock,
  ChevronDown,
  Check,
  FileDown,
  Clock,
  AlertCircle,
  ExternalLink,
  Power,
} from 'lucide-react';
import { useToast } from './Toast';
import { exportExecutiveBriefingPdf } from '../utils/complianceBriefingPdf';

export interface CronBriefingSchedule {
  id: string;
  name: string;
  cadence: 'daily' | 'weekly' | 'monthly';
  cronExpression: string;
  timezone: string;
  audience: string;
  recipients: string[];
  sections: string[];
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  createdAt: string;
}

interface ExecutiveBriefingCronDropdownProps {
  organizationName: string;
  department: string;
  schedules: CronBriefingSchedule[];
  onSchedulesUpdated: (schedules: CronBriefingSchedule[]) => void;
  onOpenFullModal: () => void;
}

const DOW_LABELS = [
  { value: 0, short: 'Sun', full: 'Sunday' },
  { value: 1, short: 'Mon', full: 'Monday' },
  { value: 2, short: 'Tue', full: 'Tuesday' },
  { value: 3, short: 'Wed', full: 'Wednesday' },
  { value: 4, short: 'Thu', full: 'Thursday' },
  { value: 5, short: 'Fri', full: 'Friday' },
  { value: 6, short: 'Sat', full: 'Saturday' },
] as const;

const WEEKLY_CRON_PRESETS = [
  { label: 'Mon 08:00', cron: '0 8 * * 1', cadence: 'weekly' as const },
  { label: 'Wed 09:00', cron: '0 9 * * 3', cadence: 'weekly' as const },
  { label: 'Fri 17:00', cron: '0 17 * * 5', cadence: 'weekly' as const },
  { label: 'Mon & Thu', cron: '0 8 * * 1,4', cadence: 'weekly' as const },
  { label: 'Weekdays', cron: '30 7 * * 1-5', cadence: 'daily' as const },
];

function validateCronClient(expr: string): { valid: boolean; error?: string; fields: string[] } {
  const normalized = expr.trim().replace(/\s+/g, ' ');
  const fields = normalized.split(' ');
  if (fields.length !== 5) {
    return { valid: false, error: 'Expected 5 fields: min hour dom month dow', fields };
  }
  const ranges: Array<[number, number, string]> = [
    [0, 59, 'minute'],
    [0, 23, 'hour'],
    [1, 31, 'day-of-month'],
    [1, 12, 'month'],
    [0, 7, 'day-of-week'],
  ];
  for (let i = 0; i < 5; i++) {
    const [min, max, name] = ranges[i];
    const parts = fields[i].split(',');
    for (const p of parts) {
      if (!p) return { valid: false, error: `Invalid ${name} field`, fields };
      const [rPart, stepPart] = p.split('/');
      if (stepPart !== undefined) {
        const st = Number(stepPart);
        if (!Number.isInteger(st) || st <= 0) return { valid: false, error: `Invalid ${name} step`, fields };
      }
      if (rPart !== '*') {
        if (rPart.includes('-')) {
          const [a, b] = rPart.split('-').map(Number);
          if (!Number.isInteger(a) || !Number.isInteger(b) || a < min || b > max || a > b) {
            return { valid: false, error: `Invalid ${name} range`, fields };
          }
        } else {
          const v = Number(rPart);
          if (!Number.isInteger(v) || v < min || v > max) {
            return { valid: false, error: `Invalid ${name} (${min}-${max})`, fields };
          }
        }
      }
    }
  }
  return { valid: true, fields };
}

function describeCronHuman(expr: string): string {
  const check = validateCronClient(expr);
  if (!check.valid) return check.error || 'Invalid cron expression';
  const [m, h, dom, mon, dow] = check.fields;
  const hh = /^\d+$/.test(h) ? h.padStart(2, '0') : h;
  const mm = /^\d+$/.test(m) ? m.padStart(2, '0') : m;
  const timeStr = /^\d+$/.test(h) && /^\d+$/.test(m) ? `${hh}:${mm} UTC` : `min ${m} hr ${h} UTC`;

  if (dom === '*' && mon === '*' && dow === '*') return `Every day at ${timeStr}`;
  if (dom === '*' && mon === '*') {
    if (dow === '1-5') return `Every weekday (Mon–Fri) at ${timeStr}`;
    const dayNames = dow
      .split(',')
      .map((d) => {
        const n = Number(d);
        return DOW_LABELS.find((x) => x.value === (n === 7 ? 0 : n))?.short || d;
      })
      .join(', ');
    return `Every ${dayNames} at ${timeStr}`;
  }
  if (mon === '*' && dow === '*') return `Monthly on day ${dom} at ${timeStr}`;
  return `Cron (${expr.trim()}) · ${timeStr}`;
}

export default function ExecutiveBriefingCronDropdown({
  organizationName,
  department,
  schedules,
  onSchedulesUpdated,
  onOpenFullModal,
}: ExecutiveBriefingCronDropdownProps) {
  const { showToast } = useToast();
  const [isOpen, setIsOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string>('');
  const [cronInput, setCronInput] = useState('0 8 * * 1');
  const [recipientsInput, setRecipientsInput] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [runningPdf, setRunningPdf] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const primarySchedule = useMemo(() => {
    if (schedules.length === 0) return null;
    if (selectedId) {
      const found = schedules.find((s) => s.id === selectedId);
      if (found) return found;
    }
    return (
      schedules.find((s) => s.id === 'sched-weekly-ciso') ||
      schedules.find((s) => s.cadence === 'weekly') ||
      schedules[0]
    );
  }, [schedules, selectedId]);

  useEffect(() => {
    if (!primarySchedule) return;
    setSelectedId(primarySchedule.id);
    setCronInput(primarySchedule.cronExpression || '0 8 * * 1');
    setRecipientsInput((primarySchedule.recipients || []).join(', '));
    setEnabled(primarySchedule.enabled);
  }, [primarySchedule]);

  useEffect(() => {
    if (!isOpen) return;
    const onPointer = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsOpen(false);
    };
    document.addEventListener('mousedown', onPointer);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onPointer);
      window.removeEventListener('keydown', onKey);
    };
  }, [isOpen]);

  const cronValidation = useMemo(() => validateCronClient(cronInput), [cronInput]);
  const cronHumanSummary = useMemo(() => describeCronHuman(cronInput), [cronInput]);

  const parsedControls = useMemo(() => {
    const fields = cronInput.trim().replace(/\s+/g, ' ').split(' ');
    const min = fields.length === 5 && /^\d+$/.test(fields[0]) ? Number(fields[0]) : 0;
    const hour = fields.length === 5 && /^\d+$/.test(fields[1]) ? Number(fields[1]) : 8;
    const dows = new Set<number>();
    if (fields.length === 5 && fields[4] !== '*') {
      for (const part of fields[4].split(',')) {
        if (part.includes('-')) {
          const [a, b] = part.split('-').map(Number);
          if (Number.isInteger(a) && Number.isInteger(b)) {
            for (let d = a; d <= b; d++) dows.add(d === 7 ? 0 : d);
          }
        } else {
          const n = Number(part);
          if (Number.isInteger(n)) dows.add(n === 7 ? 0 : n);
        }
      }
    }
    return { min, hour, dows };
  }, [cronInput]);

  const toggleDayOfWeek = useCallback(
    (dayVal: number) => {
      const next = new Set<number>(parsedControls.dows);
      if (next.has(dayVal)) {
        if (next.size > 1) next.delete(dayVal);
      } else {
        next.add(dayVal);
      }
      const sorted = Array.from(next).sort((a: number, b: number) => a - b);
      setCronInput(`${parsedControls.min} ${parsedControls.hour} * * ${sorted.join(',')}`);
    },
    [parsedControls]
  );

  const updateTime = (nextHour: number, nextMin: number) => {
    const fields = cronInput.trim().replace(/\s+/g, ' ').split(' ');
    const dom = fields[2] || '*';
    const mon = fields[3] || '*';
    const dow = fields[4] || '1';
    setCronInput(`${nextMin} ${nextHour} ${dom} ${mon} ${dow}`);
  };

  const handleSave = async () => {
    if (!primarySchedule || !cronValidation.valid) return;
    setSaving(true);
    try {
      const normalized = cronInput.trim().replace(/\s+/g, ' ');
      const fields = normalized.split(' ');
      const cadence: 'daily' | 'weekly' | 'monthly' =
        fields[2] !== '*' ? 'monthly' : fields[4] === '*' || fields[4] === '1-5' ? 'daily' : 'weekly';
      const recipients = recipientsInput
        .split(',')
        .map((r) => r.trim())
        .filter(Boolean);

      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(primarySchedule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          cronExpression: normalized,
          cadence,
          recipients,
          enabled,
          timezone: 'UTC',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to update cron schedule.');
      if (Array.isArray(data.schedules)) {
        onSchedulesUpdated(data.schedules);
      }
      showToast(`Saved weekly cron schedule (${normalized} UTC).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to save cron schedule.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleRunNow = async () => {
    if (!primarySchedule) return;
    setRunningPdf(true);
    try {
      const res = await fetch('/api/briefings/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleId: primarySchedule.id,
          organizationName: `${organizationName} · ${department}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to generate PDF briefing.');
      if (Array.isArray(data.schedules)) {
        onSchedulesUpdated(data.schedules);
      }
      if (data.briefing) {
        exportExecutiveBriefingPdf(data.briefing);
        showToast(`Dispatched executive PDF briefing (${data.briefing.id}).`, 'success');
      }
    } catch (err: any) {
      showToast(err?.message || 'Unable to dispatch PDF briefing.', 'error');
    } finally {
      setRunningPdf(false);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        data-testid="executive-cron-dropdown-trigger"
        onClick={() => setIsOpen((v) => !v)}
        aria-expanded={isOpen}
        aria-haspopup="dialog"
        className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
        title="Configure automated weekly PDF briefing cron schedule"
      >
        <CalendarClock size={14} className="text-blue-600 dark:text-blue-400" />
        <span>Cron</span>
        <span className="font-mono tabular-nums text-[11px] text-blue-600 dark:text-blue-400">
          {primarySchedule?.cronExpression || '0 8 * * 1'}
        </span>
        <ChevronDown
          size={13}
          className={`text-slate-400 transition-transform duration-150 ${isOpen ? 'rotate-180' : ''}`}
        />
      </button>

      {isOpen && (
        <div
          data-testid="executive-cron-dropdown-panel"
          role="dialog"
          aria-label="Weekly Executive PDF Briefing Cron Scheduler"
          className="absolute right-0 mt-2 w-[380px] max-w-[calc(100vw-2rem)] z-40 rounded-xl bg-white dark:bg-[#0f141d] border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden text-xs"
        >
          {/* Header */}
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 bg-slate-50/80 dark:bg-[#111722]">
            <div className="min-w-0">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Weekly PDF Briefing Cron Scheduler
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                POSIX 5-field UTC automation
              </div>
            </div>
            <button
              type="button"
              onClick={() => setEnabled((v) => !v)}
              className={`px-2 py-1 rounded-md border text-[11px] font-semibold inline-flex items-center gap-1 transition-colors ${
                enabled
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 text-slate-500'
              }`}
            >
              <Power size={11} />
              <span>{enabled ? 'Active' : 'Paused'}</span>
            </button>
          </div>

          <div className="p-4 space-y-3.5">
            {/* Schedule Profile Selector */}
            {schedules.length > 0 && (
              <div className="space-y-1">
                <label className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 block">
                  Briefing Profile
                </label>
                <select
                  value={primarySchedule?.id || ''}
                  onChange={(e) => setSelectedId(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f16] border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                >
                  {schedules.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.cronExpression})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Quick Weekly Presets */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                Weekly Presets
              </div>
              <div className="flex flex-wrap gap-1.5">
                {WEEKLY_CRON_PRESETS.map((p) => (
                  <button
                    key={p.cron}
                    type="button"
                    onClick={() => setCronInput(p.cron)}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium border transition-colors ${
                      cronInput.trim() === p.cron
                        ? 'border-blue-600 bg-blue-600 text-white'
                        : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:border-blue-500/50'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            {/* 7-Day Interactive Toggle + Time */}
            <div className="grid grid-cols-1 gap-2.5">
              <div className="space-y-1">
                <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                  Dispatch Days (UTC)
                </div>
                <div className="grid grid-cols-7 gap-1">
                  {DOW_LABELS.map((d) => {
                    const active = parsedControls.dows.has(d.value);
                    return (
                      <button
                        key={d.value}
                        type="button"
                        onClick={() => toggleDayOfWeek(d.value)}
                        className={`py-1.5 rounded-md text-[11px] font-mono font-semibold border transition-colors ${
                          active
                            ? 'border-blue-600 bg-blue-600 text-white'
                            : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {d.short}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <label className="space-y-1">
                  <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 block">
                    Hour (UTC)
                  </span>
                  <select
                    value={parsedControls.hour}
                    onChange={(e) => updateTime(Number(e.target.value), parsedControls.min)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f16] border border-slate-200 dark:border-slate-700 font-mono tabular-nums"
                  >
                    {Array.from({ length: 24 }, (_, h) => (
                      <option key={h} value={h}>
                        {String(h).padStart(2, '0')}:00
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 block">
                    Minute
                  </span>
                  <select
                    value={parsedControls.min}
                    onChange={(e) => updateTime(parsedControls.hour, Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f16] border border-slate-200 dark:border-slate-700 font-mono tabular-nums"
                  >
                    {[0, 15, 30, 45].map((m) => (
                      <option key={m} value={m}>
                        :{String(m).padStart(2, '0')}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            </div>

            {/* Raw 5-field Cron Expression */}
            <div className="space-y-1">
              <label className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 block">
                Cron Expression (min hour dom month dow)
              </label>
              <input
                type="text"
                data-testid="executive-cron-expression-input"
                value={cronInput}
                onChange={(e) => setCronInput(e.target.value)}
                className={`w-full px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f16] border font-mono tabular-nums ${
                  cronValidation.valid
                    ? 'border-slate-200 dark:border-slate-700 focus:border-blue-500'
                    : 'border-red-500'
                }`}
              />
              <div
                className={`text-[11px] flex items-center gap-1 ${
                  cronValidation.valid
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {cronValidation.valid ? <Clock size={11} /> : <AlertCircle size={11} />}
                <span>{cronHumanSummary}</span>
              </div>
            </div>

            {/* Recipients */}
            <div className="space-y-1">
              <label className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 block">
                Executive Recipients
              </label>
              <input
                type="text"
                value={recipientsInput}
                onChange={(e) => setRecipientsInput(e.target.value)}
                placeholder="ciso@enterprise.local, board-risk@enterprise.local"
                className="w-full px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f16] border border-slate-200 dark:border-slate-700"
              />
            </div>

            {primarySchedule && (
              <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                Next scheduled dispatch: {new Date(primarySchedule.nextRunAt).toUTCString()}
              </div>
            )}

            {/* Action Buttons */}
            <div className="flex items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={handleRunNow}
                disabled={runningPdf || !primarySchedule}
                className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 font-semibold inline-flex items-center gap-1 disabled:opacity-50"
              >
                <FileDown size={12} className="text-blue-600 dark:text-blue-400" />
                <span>{runningPdf ? 'Exporting...' : 'Run PDF'}</span>
              </button>
              <button
                type="button"
                onClick={handleSave}
                disabled={saving || !cronValidation.valid || !primarySchedule}
                className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1 disabled:opacity-50"
              >
                <Check size={12} />
                <span>{saving ? 'Saving...' : 'Save Cron Schedule'}</span>
              </button>
            </div>
          </div>

          <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#111722] flex items-center justify-between">
            <span className="text-[11px] text-slate-500">Manage all schedules &amp; PDF archive</span>
            <button
              type="button"
              onClick={() => {
                setIsOpen(false);
                onOpenFullModal();
              }}
              className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
            >
              <span>Full Generator</span>
              <ExternalLink size={11} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
