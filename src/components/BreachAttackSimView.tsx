import React, { useEffect, useState, useCallback } from 'react';
import {
  Crosshair,
  Play,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  RefreshCw,
  ArrowUpRight,
  Lock,
} from 'lucide-react';
import { useToast } from './Toast';

interface BasScenarioRecord {
  id: string;
  mitreId: string;
  tactic: string;
  name: string;
  description: string;
  targetDefault: string;
  probeType: string;
  expectedRuleHint: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  lastVerdict: 'untested' | 'detected' | 'logged_only' | 'blind_spot';
  lastRunAt: string | null;
  lastMttdSeconds: number | null;
}

interface BasRunHistoryRecord {
  id: string;
  scenarioId: string;
  mitreId: string;
  scenarioName: string;
  tenantId: string;
  target: string;
  verdict: 'detected' | 'logged_only' | 'blind_spot' | 'blocked_scope';
  matchedSigmaRules: string[];
  siemAlertCount: number;
  mttdSeconds: number | null;
  detail: string;
  executedBy: string;
  executedAt: string;
}

interface BreachAttackSimViewProps {
  activeTenantId?: string;
  onNavigateTab?: (tabId: string) => void;
}

export default function BreachAttackSimView({
  activeTenantId = 'tenant-hq',
  onNavigateTab,
}: BreachAttackSimViewProps) {
  const { showToast } = useToast();
  const [scenarios, setScenarios] = useState<BasScenarioRecord[]>([]);
  const [history, setHistory] = useState<BasRunHistoryRecord[]>([]);
  const [coveragePct, setCoveragePct] = useState(0);
  const [loading, setLoading] = useState(true);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [targetOverride, setTargetOverride] = useState('10.0.10.25');

  const loadState = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/bas/state?tenantId=${encodeURIComponent(activeTenantId)}`);
      if (!res.ok) throw new Error('Failed to load BAS purple-team state.');
      const data = await res.json();
      setScenarios(Array.isArray(data.scenarios) ? data.scenarios : []);
      setHistory(Array.isArray(data.history) ? data.history : []);
      setCoveragePct(Number(data.coveragePct ?? 0));
    } catch (err: any) {
      showToast(err?.message || 'Unable to load BAS scenarios.', 'error');
    } finally {
      setLoading(false);
    }
  }, [activeTenantId, showToast]);

  useEffect(() => {
    loadState();
  }, [loadState]);

  const runScenario = async (scenario: BasScenarioRecord) => {
    setRunningId(scenario.id);
    try {
      const res = await fetch('/api/bas/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId: scenario.id,
          target: targetOverride.trim() || scenario.targetDefault,
          tenantId: activeTenantId,
        }),
      });
      const data = await res.json();
      setScenarios(Array.isArray(data.scenarios) ? data.scenarios : scenarios);
      setHistory(Array.isArray(data.history) ? data.history : history);
      if (typeof data.coveragePct === 'number') setCoveragePct(data.coveragePct);
      if (!res.ok) {
        showToast(data?.error || 'Simulation blocked by scope guardrail.', 'error');
        return;
      }
      const verdict = data.run?.verdict;
      showToast(
        `${scenario.mitreId} completed — Verdict: ${String(verdict || '').toUpperCase()}`,
        verdict === 'detected' ? 'success' : 'info'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to execute BAS validation drill.', 'error');
    } finally {
      setRunningId(null);
    }
  };

  const runAllDrills = async () => {
    for (const sc of scenarios) {
      await runScenario(sc);
    }
  };

  return (
    <div data-testid="bas-purple-view" className="space-y-6">
      {/* Header */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Crosshair size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Purple-Team Detection Validation</span>
            <span aria-hidden="true">·</span>
            <span>Benign Non-Destructive Telemetry Drills</span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
              <Lock size={11} /> Scope Guardrail Enforced
            </span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Breach &amp; Attack Simulation (BAS) Purple-Team Engine
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Continuously tests MITRE ATT&amp;CK detection coverage by emitting authorized synthetic telemetry probes into your SIEM and Sigma rules to uncover blind spots before real incidents occur.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <input
            type="text"
            value={targetOverride}
            onChange={(e) => setTargetOverride(e.target.value)}
            placeholder="Authorized Target IP/Host"
            aria-label="Authorized target IP or host"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 text-xs font-mono text-slate-900 dark:text-slate-100 w-44 focus:outline-none focus:border-blue-500"
          />
          <button
            type="button"
            onClick={loadState}
            disabled={loading}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            title="Refresh BAS coverage"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          </button>
          <button
            type="button"
            onClick={runAllDrills}
            disabled={runningId !== null || scenarios.length === 0}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-60"
          >
            <Play size={13} />
            <span>{runningId ? 'Running Validation...' : 'Run Full Purple-Team Suite'}</span>
          </button>
        </div>
      </div>

      {/* Coverage KPI Band */}
      <div className="grid grid-cols-1 sm:grid-cols-3 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">MITRE Detection Coverage</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {coveragePct}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {scenarios.filter((s) => s.lastVerdict === 'detected').length} of {scenarios.length} techniques alerted
          </div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Logged-Only / Blind Spots</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400">
            {scenarios.filter((s) => s.lastVerdict === 'logged_only' || s.lastVerdict === 'blind_spot').length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Candidate gaps for Detection Studio Sigma rules
          </div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Validation Runs</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {history.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Logged to immutable SHA-256 audit chain
          </div>
        </div>
      </div>

      {/* Scenario Matrix Table */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            MITRE ATT&amp;CK Control Validation Catalog
          </h3>
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('detectionstudio')}
              className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
            >
              <span>Open Detection Engineering Studio</span>
              <ArrowUpRight size={13} />
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d1118] text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-semibold">MITRE ID</th>
                <th className="py-2.5 px-4 font-semibold">Tactic &amp; Drill</th>
                <th className="py-2.5 px-4 font-semibold">Expected Detection Rule</th>
                <th className="py-2.5 px-4 font-semibold">Last Verdict</th>
                <th className="py-2.5 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {scenarios.map((sc) => (
                <tr key={sc.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30">
                  <td className="py-3 px-4 font-mono font-semibold text-blue-600 dark:text-blue-400 whitespace-nowrap">
                    {sc.mitreId}
                  </td>
                  <td className="py-3 px-4">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{sc.name}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {sc.tactic} · {sc.description}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-300">{sc.expectedRuleHint}</td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    {sc.lastVerdict === 'detected' ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 size={13} /> Detected {sc.lastMttdSeconds ? `(${sc.lastMttdSeconds}s)` : ''}
                      </span>
                    ) : sc.lastVerdict === 'logged_only' ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-amber-600 dark:text-amber-400">
                        <AlertTriangle size={13} /> Logged Only
                      </span>
                    ) : sc.lastVerdict === 'blind_spot' ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-red-600 dark:text-red-400">
                        <ShieldAlert size={13} /> Blind Spot
                      </span>
                    ) : (
                      <span className="text-slate-400 font-mono">Untested</span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => runScenario(sc)}
                      disabled={runningId !== null}
                      className="px-3 py-1.5 rounded-md bg-slate-900 dark:bg-slate-800 hover:bg-blue-600 dark:hover:bg-blue-600 text-white font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-50"
                    >
                      <Play size={11} />
                      <span>{runningId === sc.id ? 'Verifying...' : 'Run & Verify'}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Validation Runs */}
      {history.length > 0 && (
        <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Recent Test-to-SIEM Purple-Team Runs
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {history.slice(0, 8).map((run) => (
              <div key={run.id} className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    <span className="font-mono text-blue-600 dark:text-blue-400 mr-1.5">{run.mitreId}</span>
                    {run.scenarioName}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    Target <span className="font-mono">{run.target}</span> · {run.detail}
                  </div>
                </div>
                <div className="text-right font-mono tabular-nums text-[11px] text-slate-500 shrink-0">
                  <div
                    className={
                      run.verdict === 'detected'
                        ? 'text-emerald-600 dark:text-emerald-400 font-semibold uppercase'
                        : run.verdict === 'blocked_scope'
                        ? 'text-red-600 dark:text-red-400 font-semibold uppercase'
                        : 'text-amber-600 dark:text-amber-400 font-semibold uppercase'
                    }
                  >
                    {run.verdict.replace('_', ' ')}
                  </div>
                  <div>{new Date(run.executedAt).toLocaleTimeString()}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
