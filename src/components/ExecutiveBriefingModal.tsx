import React, { useEffect, useState, useCallback } from 'react';
import {
  X,
  FileDown,
  FileJson,
  CalendarClock,
  Play,
  Plus,
  Trash2,
  RefreshCw,
  ShieldCheck,
  CheckCircle2,
  Pause,
  ArrowUpRight,
} from 'lucide-react';
import { useToast } from './Toast';
import {
  exportExecutiveBriefingPdf,
  exportExecutiveBriefingJson,
  type BriefingPdfInput,
} from '../utils/complianceBriefingPdf';

interface BriefingSchedule {
  id: string;
  name: string;
  cadence: 'daily' | 'weekly' | 'monthly';
  cronExpression?: string;
  audience: string;
  recipients: string[];
  sections: string[];
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  createdAt: string;
}

interface ExecutiveBriefingModalProps {
  isOpen: boolean;
  organizationName: string;
  department: string;
  onClose: () => void;
  onSchedulesChanged?: (activeCount: number) => void;
  onOpenComplianceCenter: () => void;
}

export default function ExecutiveBriefingModal({
  isOpen,
  organizationName,
  department,
  onClose,
  onSchedulesChanged,
  onOpenComplianceCenter,
}: ExecutiveBriefingModalProps) {
  const { showToast } = useToast();
  const [loading, setLoading] = useState(false);
  const [schedules, setSchedules] = useState<BriefingSchedule[]>([]);
  const [history, setHistory] = useState<BriefingPdfInput[]>([]);

  // Instant export state
  const [title, setTitle] = useState('');
  const [audience, setAudience] = useState('Executive Leadership & Audit Committee');
  const [autoDownloadPdf, setAutoDownloadPdf] = useState(true);
  const [generatingKey, setGeneratingKey] = useState<string | null>(null);
  const [lastExported, setLastExported] = useState<BriefingPdfInput | null>(null);

  // New schedule form state
  const [showNewSchedule, setShowNewSchedule] = useState(false);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [newSched, setNewSched] = useState({
    name: '',
    cadence: 'weekly' as 'daily' | 'weekly' | 'monthly',
    cronExpression: '0 8 * * 1',
    audience: 'CISO & Board Risk Committee',
    recipients: 'ciso@enterprise.local, compliance@enterprise.local',
  });

  const loadBriefings = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/briefings/schedules');
      if (!res.ok) throw new Error('Failed to load executive briefing schedules.');
      const data = await res.json();
      const nextSchedules: BriefingSchedule[] = Array.isArray(data.schedules) ? data.schedules : [];
      const nextHistory: BriefingPdfInput[] = Array.isArray(data.history) ? data.history : [];
      setSchedules(nextSchedules);
      setHistory(nextHistory);
      onSchedulesChanged?.(nextSchedules.filter((s) => s.enabled).length);
    } catch (err: any) {
      showToast(err?.message || 'Unable to load briefing schedules.', 'error');
    } finally {
      setLoading(false);
    }
  }, [onSchedulesChanged, showToast]);

  useEffect(() => {
    if (!isOpen) return;
    loadBriefings();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, loadBriefings, onClose]);

  const handleGenerateAndExport = async (scheduleId?: string) => {
    const key = scheduleId || 'ad_hoc';
    setGeneratingKey(key);
    try {
      const res = await fetch('/api/briefings/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleId: scheduleId || null,
          title: scheduleId
            ? undefined
            : title.trim() || `${organizationName} Compliance & Threat Posture Briefing`,
          audience: scheduleId ? undefined : audience.trim() || 'Executive Leadership',
          organizationName: `${organizationName} · ${department}`,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to generate executive briefing.');

      const nextSchedules: BriefingSchedule[] = Array.isArray(data.schedules) ? data.schedules : schedules;
      const nextHistory: BriefingPdfInput[] = Array.isArray(data.history) ? data.history : history;
      setSchedules(nextSchedules);
      setHistory(nextHistory);
      onSchedulesChanged?.(nextSchedules.filter((s) => s.enabled).length);

      if (data.briefing) {
        setLastExported(data.briefing);
        if (autoDownloadPdf || scheduleId) {
          exportExecutiveBriefingPdf(data.briefing);
          showToast(`Generated & exported PDF briefing (${data.briefing.id}).`, 'success');
        } else {
          showToast(`Generated signed briefing snapshot (${data.briefing.id}).`, 'success');
        }
      }
      if (!scheduleId) setTitle('');
    } catch (err: any) {
      showToast(err?.message || 'Could not generate executive PDF briefing.', 'error');
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSched.name.trim()) return;
    setSavingSchedule(true);
    try {
      const res = await fetch('/api/briefings/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newSched.name.trim(),
          cadence: newSched.cadence,
          cronExpression: newSched.cronExpression.trim() || undefined,
          audience: newSched.audience.trim() || 'Executive Leadership',
          recipients: newSched.recipients
            .split(',')
            .map((r) => r.trim())
            .filter(Boolean),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to save schedule.');
      const nextSchedules: BriefingSchedule[] = Array.isArray(data.schedules) ? data.schedules : [];
      setSchedules(nextSchedules);
      onSchedulesChanged?.(nextSchedules.filter((s) => s.enabled).length);
      setShowNewSchedule(false);
      setNewSched({
        name: '',
        cadence: 'weekly',
        cronExpression: '0 8 * * 1',
        audience: 'CISO & Board Risk Committee',
        recipients: 'ciso@enterprise.local, compliance@enterprise.local',
      });
      showToast('Scheduled executive PDF briefing created.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to create briefing schedule.', 'error');
    } finally {
      setSavingSchedule(false);
    }
  };

  const handleToggleSchedule = async (sched: BriefingSchedule) => {
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !sched.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to update schedule.');
      const nextSchedules: BriefingSchedule[] = Array.isArray(data.schedules) ? data.schedules : [];
      setSchedules(nextSchedules);
      onSchedulesChanged?.(nextSchedules.filter((s) => s.enabled).length);
      showToast(`${sched.name} ${!sched.enabled ? 'resumed' : 'paused'}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to update schedule.', 'error');
    }
  };

  const handleDeleteSchedule = async (sched: BriefingSchedule) => {
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to delete schedule.');
      const nextSchedules: BriefingSchedule[] = Array.isArray(data.schedules) ? data.schedules : [];
      setSchedules(nextSchedules);
      onSchedulesChanged?.(nextSchedules.filter((s) => s.enabled).length);
      showToast(`Removed schedule "${sched.name}".`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete schedule.', 'error');
    }
  };

  if (!isOpen) return null;

  return (
    <div
      data-testid="executive-briefing-modal"
      role="dialog"
      aria-modal="true"
      aria-label="Scheduled Executive PDF Briefing Generator"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <div
        className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="relative z-10 w-full max-w-3xl max-h-[88vh] bg-white dark:bg-[#0d1117] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{organizationName}</span>
              <span aria-hidden="true">·</span>
              <span>Compliance, Asset Risk, SLA &amp; Audit Chain</span>
            </div>
            <h2 className="text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
              Scheduled Executive PDF Briefing Generator
            </h2>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={loadBriefings}
              disabled={loading}
              title="Refresh schedules and archive"
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close briefing generator"
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-6">
          {/* 1. Instant Compliance & Threat Posture PDF Export */}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Instant Compliance &amp; Threat Posture Export
              </h3>
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={autoDownloadPdf}
                  onChange={(e) => setAutoDownloadPdf(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                <span>Auto-download Board PDF</span>
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={`${organizationName} Compliance & Threat Posture Briefing`}
                className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
              <input
                type="text"
                value={audience}
                onChange={(e) => setAudience(e.target.value)}
                placeholder="Audience (e.g. CISO & Board Audit Committee)"
                className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Compiles live SOC 2 / ISO 27001 / NIST / PCI scores, top asset risks, MTTD/MTTR SLA posture, and SHA-256 audit chain proof.
              </p>
              <button
                type="button"
                data-testid="executive-generate-pdf-now"
                onClick={() => handleGenerateAndExport()}
                disabled={generatingKey !== null}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-60 shrink-0"
              >
                <FileDown size={14} />
                <span>
                  {generatingKey === 'ad_hoc' ? 'Compiling Live Posture...' : 'Generate & Export PDF'}
                </span>
              </button>
            </div>

            {lastExported && (
              <div className="px-4 py-3 rounded-lg bg-emerald-500/8 border border-emerald-500/25 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-300">
                  <CheckCircle2 size={14} className="shrink-0" />
                  <span>
                    Signed packet <strong className="font-mono">{lastExported.id}</strong> · Compliance{' '}
                    <strong className="font-mono tabular-nums">{lastExported.overallComplianceScore}%</strong> · Risk{' '}
                    <strong className="font-mono tabular-nums">{lastExported.avgAssetRiskScore}/100</strong>
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => exportExecutiveBriefingPdf(lastExported)}
                    className="font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                  >
                    <FileDown size={12} />
                    <span>PDF</span>
                  </button>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => exportExecutiveBriefingJson(lastExported)}
                    className="font-semibold text-slate-700 dark:text-slate-300 hover:underline inline-flex items-center gap-1"
                  >
                    <FileJson size={12} />
                    <span>JSON</span>
                  </button>
                </div>
              </div>
            )}
          </section>

          <hr className="border-slate-200 dark:border-slate-800" />

          {/* 2. Recurring Executive Briefing Schedules */}
          <section className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <CalendarClock size={15} className="text-blue-600 dark:text-blue-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Recurring Briefing Schedules ({schedules.filter((s) => s.enabled).length} active)
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowNewSchedule((v) => !v)}
                className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 transition-colors"
              >
                <Plus size={12} />
                <span>{showNewSchedule ? 'Cancel' : 'Add Schedule'}</span>
              </button>
            </div>

            {showNewSchedule && (
              <form
                onSubmit={handleCreateSchedule}
                className="p-4 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 space-y-3 text-xs"
              >
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <input
                    required
                    type="text"
                    value={newSched.name}
                    onChange={(e) => setNewSched({ ...newSched, name: e.target.value })}
                    placeholder="Schedule Name (e.g. Monday CISO Brief)"
                    className="sm:col-span-2 px-3 py-2 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                  />
                  <select
                    value={newSched.cadence}
                    onChange={(e) => setNewSched({ ...newSched, cadence: e.target.value as any })}
                    className="px-3 py-2 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                  >
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                    <option value="monthly">Monthly</option>
                  </select>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <input
                    type="text"
                    value={newSched.cronExpression}
                    onChange={(e) => setNewSched({ ...newSched, cronExpression: e.target.value })}
                    placeholder="5-field POSIX cron (0 8 * * 1)"
                    className="px-3 py-2 rounded-md font-mono bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                  />
                  <input
                    type="text"
                    value={newSched.audience}
                    onChange={(e) => setNewSched({ ...newSched, audience: e.target.value })}
                    placeholder="Target Audience"
                    className="px-3 py-2 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                  />
                  <input
                    type="text"
                    value={newSched.recipients}
                    onChange={(e) => setNewSched({ ...newSched, recipients: e.target.value })}
                    placeholder="Recipients (comma-separated)"
                    className="px-3 py-2 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={savingSchedule}
                    className="px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold disabled:opacity-60"
                  >
                    {savingSchedule ? 'Saving...' : 'Save Recurring Schedule'}
                  </button>
                </div>
              </form>
            )}

            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              {schedules.map((sched) => (
                <div
                  key={sched.id}
                  className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white dark:bg-[#11161f]/60"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {sched.name}
                      </span>
                      <span className="text-slate-400" aria-hidden="true">·</span>
                      <span className="font-mono capitalize text-blue-600 dark:text-blue-400">
                        {sched.cadence}
                      </span>
                      {sched.cronExpression && (
                        <>
                          <span className="text-slate-400" aria-hidden="true">·</span>
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            {sched.cronExpression}
                          </span>
                        </>
                      )}
                      <span className="text-slate-400" aria-hidden="true">·</span>
                      <span
                        className={
                          sched.enabled
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : 'text-slate-400'
                        }
                      >
                        {sched.enabled ? 'Active' : 'Paused'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {sched.audience} · Next run{' '}
                      <span className="font-mono tabular-nums">
                        {new Date(sched.nextRunAt).toLocaleDateString()}
                      </span>
                      {sched.lastRunAt && (
                        <>
                          {' '}· Last run{' '}
                          <span className="font-mono tabular-nums">
                            {new Date(sched.lastRunAt).toLocaleDateString()}
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0 text-xs">
                    <button
                      type="button"
                      onClick={() => handleGenerateAndExport(sched.id)}
                      disabled={generatingKey !== null}
                      className="px-2.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-60"
                    >
                      <Play size={11} />
                      <span>{generatingKey === sched.id ? 'Exporting...' : 'Run & PDF'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleSchedule(sched)}
                      title={sched.enabled ? 'Pause schedule' : 'Enable schedule'}
                      className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      {sched.enabled ? <Pause size={12} /> : <Play size={12} />}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteSchedule(sched)}
                      title="Delete schedule"
                      className="p-1.5 rounded-md text-slate-400 hover:text-red-500 transition-colors"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              ))}
              {schedules.length === 0 && (
                <div className="p-6 text-center text-xs text-slate-500">
                  No recurring executive briefing schedules configured.
                </div>
              )}
            </div>
          </section>

          {/* 3. Recent Signed Briefings Archive */}
          {history.length > 0 && (
            <section className="space-y-2.5">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Recent Exported Briefings ({history.length})
              </h3>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {history.slice(0, 5).map((item) => (
                  <div
                    key={item.id}
                    className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs bg-white dark:bg-[#11161f]/40"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.title}
                      </div>
                      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {new Date(item.generatedAt).toLocaleString()} · Compliance {item.overallComplianceScore}% · Risk {item.avgAssetRiskScore}/100 · {item.signatureSha256.slice(0, 10)}…
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          exportExecutiveBriefingPdf(item);
                          showToast('Downloaded Board PDF briefing.', 'success');
                        }}
                        className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 hover:border-blue-500/50 text-slate-700 dark:text-slate-200 font-semibold inline-flex items-center gap-1"
                      >
                        <FileDown size={12} className="text-blue-600 dark:text-blue-400" />
                        <span>PDF</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          exportExecutiveBriefingJson(item);
                          showToast('Downloaded signed JSON packet.', 'success');
                        }}
                        className="px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 font-medium inline-flex items-center gap-1"
                      >
                        <FileJson size={12} />
                        <span>JSON</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#11161f] flex items-center justify-between gap-3 text-xs shrink-0">
          <div className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
            <ShieldCheck size={14} className="text-emerald-600 dark:text-emerald-400" />
            <span>Every briefing is SHA-256 signed &amp; logged to the immutable audit chain</span>
          </div>
          <button
            type="button"
            onClick={() => {
              onClose();
              onOpenComplianceCenter();
            }}
            className="font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap"
          >
            <span>Open Compliance Center</span>
            <ArrowUpRight size={13} />
          </button>
        </div>
      </div>
    </div>
  );
}
