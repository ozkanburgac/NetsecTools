import React, { useEffect, useState, useRef, useCallback } from 'react';
import { Clock, ChevronDown, Check, Play, CalendarClock, Pause, Settings2 } from 'lucide-react';
import { useToast } from './Toast';
import { exportExecutiveBriefingPdf } from '../utils/complianceBriefingPdf';

interface CronScheduleItem {
  id: string;
  name: string;
  cadence: 'daily' | 'weekly' | 'monthly';
  cronExpression: string;
  timezone: string;
  autoDispatch: boolean;
  audience: string;
  recipients: string[];
  enabled: boolean;
  nextRunAt: string;
}

interface ExecutiveBriefingCronDropdownProps {
  organizationName: string;
  department: string;
  onSchedulesChanged?: (activeCount: number) => void;
  onOpenFullModal: () => void;
}

const WEEKDAYS = [
  { num: 1, label: 'Mon' },
  { num: 2, label: 'Tue' },
  { num: 3, label: 'Wed' },
  { num: 4, label: 'Thu' },
  { num: 5, label: 'Fri' },
  { num: 6, label: 'Sat' },
  { num: 0, label: 'Sun' },
];

const CRON_PRESETS = [
  { label: 'Mon 08:00 UTC', cron: '0 8 * * 1', cadence: 'weekly' as const },
  { label: 'Fri 17:00 UTC', cron: '0 17 * * 5', cadence: 'weekly' as const },
  { label: 'Daily 07:00 UTC', cron: '0 7 * * *', cadence: 'daily' as const },
  { label: '1st of Month', cron: '0 8 1 * *', cadence: 'monthly' as const },
];

export default function ExecutiveBriefingCronDropdown({
  organizationName,
  department,
  onSchedulesChanged,
  onOpenFullModal,
}: ExecutiveBriefingCronDropdownProps) {
  const { showToast } = useToast();
  const [open, setOpen] = useState(false);
  const [schedules, setSchedules] = useState<CronScheduleItem[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [cronExpr, setCronExpr] = useState('0 8 * * 1');
  const [hour, setHour] = useState(8);
  const [minute, setMinute] = useState(0);
  const [days, setDays] = useState<number[]>([1]);
  const [recipientsText, setRecipientsText] = useState('ciso@enterprise.local');
  const [saving, setSaving] = useState(false);
  const [dispatching, setDispatching] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const loadSchedules = useCallback(async () => {
    try {
      const res = await fetch('/api/briefings/schedules');
      if (!res.ok) return;
      const data = await res.json();
      const list: CronScheduleItem[] = Array.isArray(data.schedules) ? data.schedules : [];
      setSchedules(list);
      onSchedulesChanged?.(list.filter((s) => s.enabled).length);
      const weekly = list.find((s) => s.cadence === 'weekly') || list[0];
      if (weekly && !selectedId) {
        hydrateFromSchedule(weekly);
      }
    } catch {
      // ignore transient error
    }
  }, [onSchedulesChanged, selectedId]);

  const hydrateFromSchedule = (item: CronScheduleItem) => {
    setSelectedId(item.id);
    const expr = item.cronExpression || '0 8 * * 1';
    setCronExpr(expr);
    setRecipientsText((item.recipients || []).join(', '));
    const parts = expr.split(' ');
    if (parts.length === 5) {
      const m = Number(parts[0]);
      const h = Number(parts[1]);
      if (Number.isInteger(m) && m >= 0 && m <= 59) setMinute(m);
      if (Number.isInteger(h) && h >= 0 && h <= 23) setHour(h);
      if (parts[4] && parts[4] !== '*') {
        const parsedDays = parts[4]
          .split(',')
          .map(Number)
          .filter((n) => Number.isInteger(n) && n >= 0 && n <= 6);
        if (parsedDays.length > 0) setDays(parsedDays);
      }
    }
  };

  useEffect(() => {
    if (!open) return;
    loadSchedules();
    const onOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onOutside);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onOutside);
      window.removeEventListener('keydown', onKey);
    };
  }, [open, loadSchedules]);

  const updateCronFromBuilder = (nextMin: number, nextHour: number, nextDays: number[]) => {
    const sorted = Array.from(new Set<number>(nextDays)).sort((a: number, b: number) => a - b);
    const dow = sorted.length === 0 || sorted.length === 7 ? '*' : sorted.join(',');
    setCronExpr(`${nextMin} ${nextHour} * * ${dow}`);
  };

  const toggleWeekday = (dayNum: number) => {
    const next = new Set<number>(days);
    if (next.has(dayNum)) {
      if (next.size > 1) next.delete(dayNum);
    } else {
      next.add(dayNum);
    }
    const sorted = Array.from(next).sort((a: number, b: number) => a - b);
    setDays(sorted);
    updateCronFromBuilder(minute, hour, sorted);
  };

  const activeSchedule = schedules.find((s) => s.id === selectedId) || schedules[0] || null;

  const handleSaveCron = async () => {
    if (!activeSchedule) return;
    setSaving(true);
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(activeSchedule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          cronExpression: cronExpr.trim(),
          recipients: recipientsText
            .split(',')
            .map((r) => r.trim())
            .filter(Boolean),
          autoDispatch: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Invalid cron schedule.');
      const nextList: CronScheduleItem[] = Array.isArray(data.schedules) ? data.schedules : schedules;
      setSchedules(nextList);
      onSchedulesChanged?.(nextList.filter((s) => s.enabled).length);
      showToast(`Cron dispatch updated (${cronExpr.trim()} UTC).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save cron configuration.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async () => {
    if (!activeSchedule) return;
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(activeSchedule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !activeSchedule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Unable to toggle schedule.');
      const nextList: CronScheduleItem[] = Array.isArray(data.schedules) ? data.schedules : schedules;
      setSchedules(nextList);
      onSchedulesChanged?.(nextList.filter((s) => s.enabled).length);
      showToast(`${activeSchedule.name} ${!activeSchedule.enabled ? 'enabled' : 'paused'}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to update schedule state.', 'error');
    }
  };

  const handleDispatchNow = async () => {
    setDispatching(true);
    try {
      const res = await fetch('/api/briefings/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleId: activeSchedule?.id || null,
          organizationName: `${organizationName} · ${department}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Dispatch failed.');
      if (data.briefing) {
        exportExecutiveBriefingPdf(data.briefing);
        showToast(`Dispatched & downloaded executive PDF (${data.briefing.id}).`, 'success');
      }
      setOpen(false);
    } catch (err: any) {
      showToast(err?.message || 'Could not dispatch PDF briefing.', 'error');
    } finally {
      setDispatching(false);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        data-testid="executive-cron-dropdown-trigger"
        onClick={() => setOpen((v) => !v)}
        className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
        title="Configure POSIX cron schedule for automated weekly executive PDF briefings"
      >
        <Clock size={14} className="text-blue-600 dark:text-blue-400" />
        <span>Cron Dispatch</span>
        <ChevronDown size={13} className={`transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>

      {open && (
        <div
          data-testid="executive-cron-dropdown-menu"
          className="absolute right-0 mt-2 w-[360px] max-w-[92vw] z-50 rounded-xl bg-white dark:bg-[#0d1117] border border-slate-200 dark:border-slate-800 shadow-2xl p-4 space-y-3.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
              <CalendarClock size={14} className="text-blue-600 dark:text-blue-400" />
              <span>Cron PDF Dispatch Config</span>
            </div>
            {activeSchedule && (
              <button
                type="button"
                onClick={handleToggleEnabled}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400"
              >
                {activeSchedule.enabled ? <Pause size={11} /> : <Play size={11} />}
                <span>{activeSchedule.enabled ? 'Active' : 'Paused'}</span>
              </button>
            )}
          </div>

          {schedules.length > 0 && (
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Target Briefing Schedule
              </label>
              <select
                value={activeSchedule?.id || ''}
                onChange={(e) => {
                  const found = schedules.find((s) => s.id === e.target.value);
                  if (found) hydrateFromSchedule(found);
                }}
                className="w-full px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
              >
                {schedules.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.cronExpression})
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* Quick Presets */}
          <div className="grid grid-cols-2 gap-1.5">
            {CRON_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => setCronExpr(p.cron)}
                className={`px-2 py-1.5 rounded-md border text-left font-mono text-[11px] transition-colors ${
                  cronExpr === p.cron
                    ? 'border-blue-500 bg-blue-600/10 text-blue-700 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                <div className="font-sans font-medium">{p.label}</div>
                <div className="text-[10px] opacity-75">{p.cron}</div>
              </button>
            ))}
          </div>

          {/* Interactive Weekly Days & Time */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
              <span>Dispatch Days (UTC)</span>
              <span className="font-mono tabular-nums">{String(hour).padStart(2, '0')}:{String(minute).padStart(2, '0')} UTC</span>
            </div>
            <div className="grid grid-cols-7 gap-1">
              {WEEKDAYS.map((d) => {
                const active = days.includes(d.num);
                return (
                  <button
                    key={d.num}
                    type="button"
                    onClick={() => toggleWeekday(d.num)}
                    className={`py-1 rounded text-[10px] font-semibold border transition-colors ${
                      active
                        ? 'bg-blue-600 text-white border-blue-600'
                        : 'bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800'
                    }`}
                  >
                    {d.label}
                  </button>
                );
              })}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">Hour (0-23 UTC)</span>
                <input
                  type="number"
                  min={0}
                  max={23}
                  value={hour}
                  onChange={(e) => {
                    const h = Math.max(0, Math.min(23, Number(e.target.value) || 0));
                    setHour(h);
                    updateCronFromBuilder(minute, h, days);
                  }}
                  className="w-full px-2.5 py-1 rounded-md font-mono tabular-nums bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">Minute (0-59)</span>
                <input
                  type="number"
                  min={0}
                  max={59}
                  value={minute}
                  onChange={(e) => {
                    const m = Math.max(0, Math.min(59, Number(e.target.value) || 0));
                    setMinute(m);
                    updateCronFromBuilder(m, hour, days);
                  }}
                  className="w-full px-2.5 py-1 rounded-md font-mono tabular-nums bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
              </label>
            </div>
          </div>

          {/* 5-field POSIX Cron Input */}
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              5-Field POSIX Cron Expression
            </label>
            <input
              type="text"
              value={cronExpr}
              onChange={(e) => setCronExpr(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-md font-mono bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
              placeholder="0 8 * * 1"
            />
          </div>

          <div className="space-y-1">
            <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Recipients
            </label>
            <input
              type="text"
              value={recipientsText}
              onChange={(e) => setRecipientsText(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
              placeholder="ciso@corp.local, board@corp.local"
            />
          </div>

          <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onOpenFullModal();
              }}
              className="text-[11px] font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 inline-flex items-center gap-1"
            >
              <Settings2 size={12} />
              <span>Manage All</span>
            </button>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={handleDispatchNow}
                disabled={dispatching}
                className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 font-semibold inline-flex items-center gap-1 disabled:opacity-60"
              >
                <Play size={11} />
                <span>{dispatching ? 'Running...' : 'Run PDF'}</span>
              </button>
              <button
                type="button"
                onClick={handleSaveCron}
                disabled={saving}
                className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1 disabled:opacity-60"
              >
                <Check size={12} />
                <span>{saving ? 'Saving...' : 'Save Cron'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
