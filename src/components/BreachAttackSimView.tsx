import React, { useEffect, useState, useCallback } from 'react';
import {
  Crosshair,
  Play,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  ShieldCheck,
  ArrowRight,
  ChevronRight,
  X,
  FileCode2,
  Briefcase,
} from 'lucide-react';
import { useToast } from './Toast';
import { useTenant } from '../context/TenantContext';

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
  const { selectedTenantId, selectedTenant } = useTenant();
  const [catalog, setCatalog] = useState<BasScenario[]>([]);
  const [runs, setRuns] = useState<BasRun[]>([]);
  const [summary, setSummary] = useState({ totalRuns: 0, detectedCount: 0, missedCount: 0, coveragePct: 100 });
  const [targetHost, setTargetHost] = useState('bastion-01.corp.local');
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('bas-sudo-escalation-telemetry');
  const [runningId, setRunningId] = useState<string | null>(null);
  const [selectedRun, setSelectedRun] = useState<BasRun | null>(null);

  // Guided Hybrid Pentest-to-SIEM Workflow state
  const [scopeCheck, setScopeCheck] = useState<{ checked: boolean; allowed: boolean; reason: string } | null>(null);
  const [lastWorkflowRun, setLastWorkflowRun] = useState<BasRun | null>(null);
  const [checkingScope, setCheckingScope] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const q = selectedTenantId !== 'all' ? `?tenantId=${encodeURIComponent(selectedTenantId)}` : '';
      const res = await fetch(`/api/bas/runs${q}`);
      if (!res.ok) return;
      const data = await res.json();
      const loadedCatalog: BasScenario[] = data.catalog || [];
      setCatalog(loadedCatalog);
      if (loadedCatalog.length > 0 && !loadedCatalog.some((s) => s.id === selectedScenarioId)) {
        setSelectedScenarioId(loadedCatalog[0].id);
      }
      setRuns(data.runs || []);
      if (data.summary) setSummary(data.summary);
    } catch {
      showToast('Failed to load BAS purple-team data.', 'error');
    }
  }, [selectedTenantId, selectedScenarioId, showToast]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!selectedRun) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelectedRun(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selectedRun]);

  const handleValidateScope = async () => {
    setCheckingScope(true);
    try {
      const res = await fetch('/api/hybrid/guardrails/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: targetHost.trim() || 'bastion-01.corp.local' }),
      });
      const data = await res.json();
      setScopeCheck({
        checked: true,
        allowed: Boolean(data?.allowed),
        reason: data?.reason || (data?.allowed ? 'Target authorized for benign telemetry validation.' : 'Blocked by scope guardrails.'),
      });
    } finally {
      setCheckingScope(false);
    }
  };

  const handleRunDrill = async (scenarioId: string) => {
    setRunningId(scenarioId);
    try {
      const res = await fetch('/api/bas/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId,
          targetHost: targetHost.trim() || 'bastion-01.corp.local',
          tenantId: selectedTenantId !== 'all' ? selectedTenantId : 'tenant-hq',
        }),
      });
      const data = await res.json();
      const updatedRuns: BasRun[] = data.runs || [];
      setRuns(updatedRuns);
      if (data.summary) setSummary(data.summary);
      if (updatedRuns[0]) setLastWorkflowRun(updatedRuns[0]);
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

  const workflowStep = !scopeCheck?.allowed
    ? 1
    : !lastWorkflowRun
    ? 2
    : lastWorkflowRun.status === 'detected'
    ? 4
    : 3;

  return (
    <div data-testid="bas-purple-team-view" className="space-y-6">
      {/* Minimalist Top Header + Flat 4-Metric Bar */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-6 py-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200/70 dark:border-slate-800/80">
          <div className="space-y-1">
            <h2 className="text-lg sm:text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Crosshair size={18} className="ui-accent-text" />
              <span>Breach &amp; Attack Simulation</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {selectedTenant ? `${selectedTenant.name} · ` : 'All Tenants · '}
              Guardrail-enforced MITRE ATT&amp;CK telemetry validation
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              type="text"
              value={targetHost}
              onChange={(e) => {
                setTargetHost(e.target.value);
                setScopeCheck(null);
              }}
              placeholder="Authorized target host"
              className="px-3 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 w-56 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <button
              type="button"
              onClick={loadData}
              className="p-2 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
              title="Refresh runs"
            >
              <RefreshCw size={13} />
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('syslogsiem')}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium whitespace-nowrap"
              >
                SIEM Alerts
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/70 dark:divide-slate-800/80">
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Detection Coverage</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
              {summary.coveragePct}%
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Total Drills</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
              {summary.totalRuns}
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">SIEM Verified</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
              {summary.detectedCount}
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Gaps / Missed</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1">
              {summary.missedCount}
            </div>
          </div>
        </div>
      </div>

      {/* Guided 4-Step Hybrid Pentest-to-SIEM Workflow */}
      <div data-testid="guided-hybrid-workflow" className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Guided Purple-Team Validation Workflow
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Verify target scope, emit benign MITRE telemetry, confirm SIEM alert latency, and close detection gaps.
            </p>
          </div>
          <div className="text-xs font-mono text-slate-500 whitespace-nowrap">
            Step {workflowStep} of 4
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          {/* Step 1: Scope Check */}
          <div className={`p-3.5 ui-radius-sm border ${scopeCheck?.allowed ? 'border-emerald-500/40 bg-emerald-500/5' : 'border-slate-200/80 dark:border-slate-800'}`}>
            <div className="flex items-center justify-between font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              <span>1. Scope Guardrail</span>
              {scopeCheck?.allowed && <ShieldCheck size={14} className="text-emerald-500" />}
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 mb-3 truncate font-mono">
              {targetHost || 'bastion-01.corp.local'}
            </p>
            <button
              type="button"
              onClick={handleValidateScope}
              disabled={checkingScope}
              className="w-full px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium text-slate-700 dark:text-slate-200"
            >
              {checkingScope ? 'Checking...' : scopeCheck?.allowed ? 'Authorized ✓' : 'Verify Target Scope'}
            </button>
          </div>

          {/* Step 2: Select & Emit */}
          <div className={`p-3.5 ui-radius-sm border ${lastWorkflowRun ? 'border-emerald-500/40 bg-emerald-500/5' : 'border-slate-200/80 dark:border-slate-800'}`}>
            <div className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              2. Execute Safe Drill
            </div>
            <select
              value={selectedScenarioId}
              onChange={(e) => setSelectedScenarioId(e.target.value)}
              className="w-full px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] text-slate-800 dark:text-slate-200 mb-2.5"
            >
              {catalog.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.mitreTechnique} · {s.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => handleRunDrill(selectedScenarioId)}
              disabled={runningId !== null}
              className="w-full px-2.5 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-1.5 disabled:opacity-60"
            >
              <Play size={11} />
              <span>{runningId ? 'Running...' : 'Run Validation'}</span>
            </button>
          </div>

          {/* Step 3: Live SIEM Verification */}
          <div className="p-3.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 flex flex-col justify-between">
            <div>
              <div className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                3. SIEM Verification
              </div>
              {lastWorkflowRun ? (
                <div className="space-y-1 text-[11px]">
                  <div className={`font-semibold ${lastWorkflowRun.status === 'detected' ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
                    {lastWorkflowRun.status === 'detected'
                      ? `Detected in ${lastWorkflowRun.mttdSeconds ?? 1}s`
                      : lastWorkflowRun.status === 'blocked_by_guardrail'
                      ? 'Blocked by Guardrail'
                      : 'No SIEM Alert Fired'}
                  </div>
                  <div className="text-slate-500 truncate">
                    {lastWorkflowRun.matchedRuleName || lastWorkflowRun.details}
                  </div>
                </div>
              ) : (
                <p className="text-[11px] text-slate-500">Awaiting telemetry drill execution.</p>
              )}
            </div>
            {lastWorkflowRun && (
              <button
                type="button"
                onClick={() => setSelectedRun(lastWorkflowRun)}
                className="mt-2 text-left text-[11px] ui-accent-text hover:underline inline-flex items-center gap-1"
              >
                Inspect telemetry <ArrowRight size={11} />
              </button>
            )}
          </div>

          {/* Step 4: Close Gap */}
          <div className="p-3.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                4. Tune or Escalate
              </div>
              <p className="text-[11px] text-slate-500">
                Author a Sigma/YARA rule or open an incident case for missed telemetry.
              </p>
            </div>
            {onNavigateTab && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => onNavigateTab('detectionstudio')}
                  className="flex-1 px-2 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium text-slate-700 dark:text-slate-200"
                >
                  Detection Studio
                </button>
                <button
                  type="button"
                  onClick={() => onNavigateTab('soccases')}
                  className="flex-1 px-2 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium text-slate-700 dark:text-slate-200"
                >
                  SOC Cases
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Clean Validation Run Table (Click row to open Slide-Over Detail Drawer) */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Validation History ({runs.length})
          </div>
          <span className="text-xs text-slate-400">Click any run for telemetry details</span>
        </div>

        <div className="divide-y divide-slate-200/70 dark:divide-slate-800/80 text-xs">
          {runs.map((r) => (
            <button
              key={r.id}
              type="button"
              onClick={() => setSelectedRun(r)}
              className="w-full px-6 py-3.5 text-left hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors flex items-center justify-between gap-4"
            >
              <div className="min-w-0 flex items-center gap-3">
                {r.status === 'detected' ? (
                  <CheckCircle2 size={14} className="text-emerald-500 shrink-0" />
                ) : r.status === 'blocked_by_guardrail' ? (
                  <ShieldAlert size={14} className="text-red-500 shrink-0" />
                ) : (
                  <AlertTriangle size={14} className="text-amber-500 shrink-0" />
                )}
                <div className="min-w-0">
                  <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                    {r.scenarioName}
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono truncate">
                    {r.mitreTechnique} · {r.targetHost} · {r.tenantId}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                <span
                  className={`font-medium ${
                    r.status === 'detected'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : r.status === 'blocked_by_guardrail'
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {r.status === 'detected'
                    ? `Detected (${r.mttdSeconds ?? 1}s)`
                    : r.status === 'blocked_by_guardrail'
                    ? 'Blocked'
                    : 'Missed'}
                </span>
                <ChevronRight size={14} className="text-slate-400" />
              </div>
            </button>
          ))}
          {runs.length === 0 && (
            <div className="p-8 text-center text-slate-500">
              No purple-team telemetry drills executed for this scope yet. Use the guided workflow above to run one.
            </div>
          )}
        </div>
      </div>

      {/* Progressive Disclosure Slide-Over Run Detail Drawer */}
      {selectedRun && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-950/40 backdrop-blur-[2px]"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setSelectedRun(null);
          }}
        >
          <aside
            className="w-full max-w-md h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col"
            style={{ backgroundColor: 'var(--ui-surface)' }}
          >
            <div className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-mono text-slate-400">{selectedRun.mitreTechnique} · {selectedRun.mitreTactic}</div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {selectedRun.scenarioName}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedRun(null)}
                className="p-1.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 ui-radius-sm"
              >
                <X size={15} />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="text-[11px] text-slate-400">Status</div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5 capitalize">
                    {selectedRun.status.replace(/_/g, ' ')}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">MTTD Latency</div>
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedRun.mttdSeconds !== null ? `${selectedRun.mttdSeconds}s` : '—'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Target Host</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{selectedRun.targetHost}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Tenant Scope</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">{selectedRun.tenantId}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Executed By</div>
                  <div className="text-slate-800 dark:text-slate-200 mt-0.5">{selectedRun.executedBy}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Timestamp</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">
                    {new Date(selectedRun.executedAt).toLocaleString()}
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200/70 dark:border-slate-800 space-y-1.5">
                <div className="text-[11px] text-slate-400">Matched SIEM Rule</div>
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  {selectedRun.matchedRuleName || 'None matched'}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] text-slate-400">Verification Telemetry Summary</div>
                <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                  {selectedRun.details}
                </p>
              </div>
            </div>

            {onNavigateTab && (
              <div className="p-4 border-t border-slate-200/80 dark:border-slate-800/80 flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedRun(null);
                    onNavigateTab('detectionstudio');
                  }}
                  className="flex-1 px-3 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                >
                  <FileCode2 size={13} />
                  <span>Tune Sigma Rule</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedRun(null);
                    onNavigateTab('soccases');
                  }}
                  className="flex-1 px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center justify-center gap-1.5"
                >
                  <Briefcase size={13} />
                  <span>SOC Cases</span>
                </button>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
