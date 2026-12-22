import React, { useEffect, useState, useCallback } from 'react';
import { Crosshair, Play, RefreshCw, CheckCircle2, AlertTriangle, ShieldAlert } from 'lucide-react';
import { useToast } from './Toast';

interface BasScenario {
  id: string;
  name: string;
  mitreTactic: string;
  mitreTechnique: string;
  description: string;
  expectedRuleHint: string;
}

interface BasRun {
  id: string;
  tenantId: string;
  scenarioId: string;
  scenarioName: string;
  mitreTactic: string;
  mitreTechnique: string;
  targetHost: string;
  status: 'detected' | 'missed' | 'blocked_by_guardrail';
  mttdSeconds: number | null;
  matchedRuleName: string | null;
  executedBy: string;
  executedAt: string;
  details: string;
}

export default function BreachAttackSimView({ onNavigateTab }: { onNavigateTab?: (tab: string) => void }) {
  const { showToast } = useToast();
  const [catalog, setCatalog] = useState<BasScenario[]>([]);
  const [runs, setRuns] = useState<BasRun[]>([]);
  const [summary, setSummary] = useState({ totalRuns: 0, detectedCount: 0, missedCount: 0, coveragePct: 100 });
  const [targetHost, setTargetHost] = useState('bastion-01.corp.local');
  const [runningId, setRunningId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const res = await fetch('/api/bas/runs');
      if (!res.ok) return;
      const data = await res.json();
      setCatalog(data.catalog || []);
      setRuns(data.runs || []);
      if (data.summary) setSummary(data.summary);
    } catch {
      showToast('Failed to load BAS purple-team data.', 'error');
    }
  }, [showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunDrill = async (scenarioId: string) => {
    setRunningId(scenarioId);
    try {
      const res = await fetch('/api/bas/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId, targetHost: targetHost.trim() || 'bastion-01.corp.local' }),
      });
      const data = await res.json();
      setRuns(data.runs || []);
      if (data.summary) setSummary(data.summary);
      if (!res.ok) {
        showToast(data?.error || 'Drill blocked by scope guardrails.', 'warning');
        return;
      }
      showToast(
        data.status === 'detected'
          ? `SIEM detected drill via "${data.matchedRuleName}".`
          : 'Telemetry emitted — no SIEM alert matched yet.',
        data.status === 'detected' ? 'success' : 'warning'
      );
    } finally {
      setRunningId(null);
    }
  };

  return (
    <div data-testid="bas-purple-team-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Non-Destructive MITRE ATT&amp;CK Telemetry Validation · Guardrail-Enforced Purple Team
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
              <Crosshair size={20} className="text-blue-600 dark:text-blue-400" />
              <span>Breach &amp; Attack Simulation (BAS)</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              type="text"
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              placeholder="Authorized target host (e.g. bastion-01.corp.local)"
              className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 w-64"
            />
            <button
              type="button"
              onClick={loadData}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300"
              title="Refresh runs"
            >
              <RefreshCw size={14} />
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('syslogsiem')}
                className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
              >
                Inspect SIEM Alerts
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Detection Coverage</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">
              {summary.coveragePct}%
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Total Drills</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {summary.totalRuns}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">SIEM Verified</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">
              {summary.detectedCount}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Gaps / Missed</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-0.5">
              {summary.missedCount}
            </div>
          </div>
        </div>
      </div>

      {/* Benign Simulation Catalog */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {catalog.map((s) => (
          <div
            key={s.id}
            className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-4"
          >
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-blue-600 dark:text-blue-400">
                {s.mitreTechnique} · {s.mitreTactic}
              </div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{s.name}</h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">{s.description}</p>
              <div className="text-[11px] text-slate-500">
                Expected SIEM rule: <span className="font-medium text-slate-700 dark:text-slate-300">{s.expectedRuleHint}</span>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => handleRunDrill(s.id)}
                disabled={runningId !== null}
                className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                <Play size={12} />
                <span>{runningId === s.id ? 'Emitting Telemetry...' : 'Run Safe Telemetry Drill'}</span>
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Validation Run History */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Purple-Team Validation Log ({runs.length})
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
          {runs.map((r) => (
            <div key={r.id} className="px-6 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="min-w-0 space-y-0.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {r.scenarioName}{' '}
                  <span className="font-mono font-normal text-slate-500">
                    · {r.mitreTechnique} · {r.targetHost}
                  </span>
                </div>
                <div className="text-slate-500">{r.details}</div>
              </div>
              <div className="flex items-center gap-2 font-mono tabular-nums shrink-0">
                {r.status === 'detected' ? (
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                    <CheckCircle2 size={13} /> DETECTED ({r.mttdSeconds ?? 1}s)
                  </span>
                ) : r.status === 'blocked_by_guardrail' ? (
                  <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-semibold">
                    <ShieldAlert size={13} /> BLOCKED
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-semibold">
                    <AlertTriangle size={13} /> MISSED
                  </span>
                )}
              </div>
            </div>
          ))}
          {runs.length === 0 && (
            <div className="p-8 text-center text-slate-500">
              No purple-team telemetry drills executed yet. Select a scenario above to validate live SIEM rules.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
