import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  GitBranch,
  Plus,
  Pencil,
  Trash2,
  Play,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Loader2,
  FlaskConical,
  Briefcase,
  Zap,
  Power,
  X,
  ArrowRight,
  Download,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useToast } from './Toast';
import type { SoarPlaybook, SoarSeverity } from './SoarPlaybookBuilder';

type DriftCategoryType = 'new_port' | 'new_cve' | 'new_vuln' | 'tls_regression' | 'closed_port';
type CaseRoutingMode = 'append_or_create' | 'always_create' | 'specific_case' | 'none';
type PlaybookExecutionMode = 'respect_playbook' | 'force_approval' | 'auto_execute';

interface DriftRoutingRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  minSeverity: SoarSeverity;
  driftTypes: DriftCategoryType[];
  portsFilter: number[];
  minCvss: number | null;
  hostPattern: string;
  caseRoutingMode: CaseRoutingMode;
  targetCaseId: string | null;
  caseTitleTemplate: string;
  caseAssignee: string;
  caseTags: string[];
  escalateCaseSeverity: boolean;
  playbookIds: string[];
  playbookExecutionMode: PlaybookExecutionMode;
  stopOnMatch: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

interface DriftRoutingRun {
  id: string;
  driftId: string;
  driftTitle: string;
  driftSeverity: SoarSeverity;
  targetHost: string;
  targetIp: string | null;
  matchedRules: Array<{ ruleId: string; ruleName: string; priority: number }>;
  routedCaseId: string | null;
  routedCaseNumber: string | null;
  caseAction: 'created' | 'appended' | 'skipped';
  triggeredPlaybooks: Array<{
    playbookId: string;
    playbookName: string;
    queueId: string | null;
    status: string;
  }>;
  dryRun: boolean;
  createdAt: string;
}

interface ActiveCaseOption {
  id: string;
  caseNumber: string;
  title: string;
  severity: SoarSeverity;
  status: string;
  assignee: string;
  affectedHosts: string[];
}

interface RecentDriftOption {
  id: string;
  title: string;
  severity: SoarSeverity;
  status: string;
  targetHostname: string;
  resolvedIp: string | null;
  socCaseNumber: string | null;
  lastSeenAt: string;
}

interface DryRunTrace {
  ruleId: string;
  ruleName: string;
  priority: number;
  enabled: boolean;
  matched: boolean;
  checks: Array<{ label: string; passed: boolean; actual: string }>;
  plannedCaseAction: string;
  plannedPlaybooks: Array<{ id: string; name: string; executionMode: PlaybookExecutionMode }>;
}

interface DryRunResponse {
  dryRun: true;
  outcome: {
    matchedRuleCount: number;
    matchedRules: Array<{ ruleId: string; ruleName: string; priority: number }>;
    routedCaseId: string | null;
    routedCaseNumber: string | null;
    caseAction: 'created' | 'appended' | 'skipped';
    triggeredPlaybooks: Array<{
      playbookId: string;
      playbookName: string;
      queueId: string | null;
      status: string;
    }>;
    ruleTraces: DryRunTrace[];
  };
}

interface SoarDriftRuleEngineProps {
  playbooks: SoarPlaybook[];
  onRefreshHub: () => Promise<void>;
}

const DRIFT_TYPE_OPTIONS: Array<{ id: DriftCategoryType; label: string }> = [
  { id: 'new_port', label: 'New Open Port' },
  { id: 'new_cve', label: 'New CVE Advisory' },
  { id: 'new_vuln', label: 'Posture Vulnerability' },
  { id: 'tls_regression', label: 'TLS Regression' },
  { id: 'closed_port', label: 'Closed Port' },
];

const CASE_MODE_LABELS: Record<CaseRoutingMode, string> = {
  append_or_create: 'Append to matching active Case, or open new',
  always_create: 'Always open a new active SOC Case',
  specific_case: 'Route into pinned active SOC Case',
  none: 'Trigger Playbooks only (no SOC Case)',
};

const PLAYBOOK_EXEC_LABELS: Record<PlaybookExecutionMode, string> = {
  respect_playbook: 'Respect Playbook Guardrail',
  force_approval: 'Always Require Approval',
  auto_execute: 'Auto-Execute Immediately',
};

function severityColor(sev: string): string {
  if (sev === 'Critical') return 'text-rose-600 dark:text-rose-400';
  if (sev === 'High') return 'text-orange-600 dark:text-orange-400';
  if (sev === 'Medium') return 'text-amber-600 dark:text-amber-400';
  return 'text-sky-600 dark:text-sky-400';
}

function fmtTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

interface RuleFormState {
  name: string;
  description: string;
  enabled: boolean;
  priority: string;
  minSeverity: SoarSeverity;
  driftTypes: DriftCategoryType[];
  portsText: string;
  minCvssText: string;
  hostPattern: string;
  caseRoutingMode: CaseRoutingMode;
  targetCaseId: string;
  caseTitleTemplate: string;
  caseAssignee: string;
  caseTagsText: string;
  escalateCaseSeverity: boolean;
  playbookIds: string[];
  playbookExecutionMode: PlaybookExecutionMode;
  stopOnMatch: boolean;
}

function createEmptyForm(defaultPlaybookIds: string[]): RuleFormState {
  return {
    name: '',
    description: '',
    enabled: true,
    priority: '25',
    minSeverity: 'High',
    driftTypes: ['new_port', 'new_cve'],
    portsText: '',
    minCvssText: '',
    hostPattern: '',
    caseRoutingMode: 'append_or_create',
    targetCaseId: '',
    caseTitleTemplate: '[Drift-Rule] {severity} Exposure on {host} ({ip})',
    caseAssignee: 'Tier-2 IR',
    caseTagsText: 'drift-routed, high-severity',
    escalateCaseSeverity: true,
    playbookIds: defaultPlaybookIds,
    playbookExecutionMode: 'respect_playbook',
    stopOnMatch: false,
  };
}

export default function SoarDriftRuleEngine({
  playbooks,
  onRefreshHub,
}: SoarDriftRuleEngineProps) {
  const { authFetch } = useSocAuth();
  const { showToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [rules, setRules] = useState<DriftRoutingRule[]>([]);
  const [runs, setRuns] = useState<DriftRoutingRun[]>([]);
  const [activeCases, setActiveCases] = useState<ActiveCaseOption[]>([]);
  const [recentDrifts, setRecentDrifts] = useState<RecentDriftOption[]>([]);
  const [unroutedCount, setUnroutedCount] = useState(0);

  // Rule Editor State
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [form, setForm] = useState<RuleFormState>(() =>
    createEmptyForm(playbooks[0] ? [playbooks[0].id] : [])
  );

  // Dry-Run Rule Tester State
  const [testMode, setTestMode] = useState<'sample' | 'existing'>('sample');
  const [testDriftId, setTestDriftId] = useState<string>('');
  const [sampleSeverity, setSampleSeverity] = useState<SoarSeverity>('Critical');
  const [sampleHost, setSampleHost] = useState('edge-gw-01.corp.local');
  const [samplePorts, setSamplePorts] = useState('3389, 22');
  const [sampleCve, setSampleCve] = useState('CVE-2024-6387');
  const [sampleCvss, setSampleCvss] = useState('8.1');
  const [sampleTlsReg, setSampleTlsReg] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<DryRunResponse | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await fetch('/api/soar/drift-rules');
      if (!resp.ok) return;
      const data = await resp.json();
      setRules(Array.isArray(data.rules) ? data.rules : []);
      setRuns(Array.isArray(data.runs) ? data.runs : []);
      setActiveCases(Array.isArray(data.activeCases) ? data.activeCases : []);
      setRecentDrifts(Array.isArray(data.recentDriftEvents) ? data.recentDriftEvents : []);
      setUnroutedCount(Number(data.unroutedOpenDriftCount) || 0);
      if (Array.isArray(data.recentDriftEvents) && data.recentDriftEvents.length > 0 && !testDriftId) {
        setTestDriftId(data.recentDriftEvents[0].id);
      }
    } catch {
      // ignore transient error
    } finally {
      setLoading(false);
    }
  }, [testDriftId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const playbookMap = useMemo(() => {
    const map = new Map<string, SoarPlaybook>();
    for (const pb of playbooks) map.set(pb.id, pb);
    return map;
  }, [playbooks]);

  const caseMap = useMemo(() => {
    const map = new Map<string, ActiveCaseOption>();
    for (const c of activeCases) map.set(c.id, c);
    return map;
  }, [activeCases]);

  const stats = useMemo(() => {
    const activeRules = rules.filter((r) => r.enabled).length;
    const totalHits = rules.reduce((acc, r) => acc + (r.hitCount || 0), 0);
    const routedCases = runs.filter((r) => r.routedCaseId).length;
    const playbooksTriggered = runs.reduce((acc, r) => acc + r.triggeredPlaybooks.length, 0);
    return { activeRules, totalHits, routedCases, playbooksTriggered };
  }, [rules, runs]);

  const openCreateForm = () => {
    setEditingRuleId(null);
    setForm(createEmptyForm(playbooks[0] ? [playbooks[0].id] : []));
    setEditorOpen(true);
  };

  const openEditForm = (rule: DriftRoutingRule) => {
    setEditingRuleId(rule.id);
    setForm({
      name: rule.name,
      description: rule.description,
      enabled: rule.enabled,
      priority: String(rule.priority),
      minSeverity: rule.minSeverity,
      driftTypes: [...rule.driftTypes],
      portsText: rule.portsFilter.join(', '),
      minCvssText: rule.minCvss !== null ? String(rule.minCvss) : '',
      hostPattern: rule.hostPattern,
      caseRoutingMode: rule.caseRoutingMode,
      targetCaseId: rule.targetCaseId || '',
      caseTitleTemplate: rule.caseTitleTemplate,
      caseAssignee: rule.caseAssignee,
      caseTagsText: rule.caseTags.join(', '),
      escalateCaseSeverity: rule.escalateCaseSeverity,
      playbookIds: [...rule.playbookIds],
      playbookExecutionMode: rule.playbookExecutionMode,
      stopOnMatch: rule.stopOnMatch,
    });
    setEditorOpen(true);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) {
      showToast('Enter a rule name before saving.', 'warning');
      return;
    }
    if (form.caseRoutingMode === 'specific_case' && !form.targetCaseId) {
      showToast('Select a target active SOC Case.', 'warning');
      return;
    }

    const portsFilter = form.portsText
      .split(/[,\s]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
    const minCvss = form.minCvssText.trim() !== '' && Number.isFinite(Number(form.minCvssText))
      ? Number(form.minCvssText)
      : null;
    const caseTags = form.caseTagsText
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    const payload = {
      name: form.name.trim(),
      description: form.description.trim(),
      enabled: form.enabled,
      priority: Number(form.priority) || 50,
      minSeverity: form.minSeverity,
      driftTypes: form.driftTypes,
      portsFilter,
      minCvss,
      hostPattern: form.hostPattern.trim(),
      caseRoutingMode: form.caseRoutingMode,
      targetCaseId: form.caseRoutingMode === 'specific_case' ? form.targetCaseId : null,
      caseTitleTemplate: form.caseTitleTemplate.trim(),
      caseAssignee: form.caseAssignee.trim() || 'Tier-2 IR',
      caseTags,
      escalateCaseSeverity: form.escalateCaseSeverity,
      playbookIds: form.playbookIds,
      playbookExecutionMode: form.playbookExecutionMode,
      stopOnMatch: form.stopOnMatch,
    };

    setBusyKey('save-rule');
    try {
      const url = editingRuleId
        ? `/api/soar/drift-rules/${encodeURIComponent(editingRuleId)}`
        : '/api/soar/drift-rules';
      const resp = await authFetch(url, {
        method: editingRuleId ? 'PATCH' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to save routing rule.');
      setRules(data.rules || []);
      setEditorOpen(false);
      setEditingRuleId(null);
      showToast(
        editingRuleId ? `Updated drift routing rule "${payload.name}".` : `Created drift routing rule "${payload.name}".`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to save routing rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleRule = async (rule: DriftRoutingRule) => {
    setBusyKey(`toggle-${rule.id}`);
    try {
      const resp = await authFetch(`/api/soar/drift-rules/${encodeURIComponent(rule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update rule.');
      setRules(data.rules || []);
      showToast(`${rule.enabled ? 'Paused' : 'Enabled'} rule "${rule.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to update rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteRule = async (rule: DriftRoutingRule) => {
    setBusyKey(`del-${rule.id}`);
    try {
      const resp = await authFetch(`/api/soar/drift-rules/${encodeURIComponent(rule.id)}`, {
        method: 'DELETE',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to delete rule.');
      setRules(data.rules || []);
      showToast(`Deleted rule "${rule.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleIngestUnrouted = async () => {
    setBusyKey('ingest');
    try {
      const resp = await authFetch('/api/soar/drift-rules/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to ingest open drift events.');
      await loadData();
      await onRefreshHub();
      showToast(
        data.evaluatedCount === 0
          ? 'All open drift events are already routed.'
          : `Evaluated ${data.evaluatedCount} open drift event(s): ${data.routedCount} routed via rules.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to ingest drift events.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSimulateLiveDriftRoute = async () => {
    setBusyKey('sim-live');
    try {
      const resp = await authFetch('/api/secmon/drift/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: 'new_rdp_cve' }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to simulate drift.');
      await loadData();
      await onRefreshHub();
      const caseNo = data.event?.socCaseNumber;
      const qCount = data.event?.soarQueueIds?.length || 0;
      showToast(
        caseNo
          ? `Drift auto-ingested into active case ${caseNo} with ${qCount} playbook action(s) queued.`
          : `Drift ingested (${qCount} playbook action(s) queued).`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to simulate drift routing.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDryRunTest = async () => {
    setBusyKey('dry-run');
    try {
      const body =
        testMode === 'existing' && testDriftId
          ? { driftId: testDriftId }
          : {
              sample: {
                severity: sampleSeverity,
                hostname: sampleHost.trim() || 'edge-gw-01',
                newPorts: samplePorts
                  .split(/[,\s]+/)
                  .map((s) => Number(s.trim()))
                  .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535),
                cveId: sampleCve.trim(),
                cvssScore: sampleCvss.trim() !== '' ? Number(sampleCvss) : null,
                tlsRegression: sampleTlsReg,
              },
            };

      const resp = await authFetch('/api/soar/drift-rules/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Dry-run evaluation failed.');
      setDryRunResult(data as DryRunResponse);
    } catch (err: any) {
      showToast(err?.message || 'Unable to test routing rules.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const toggleDriftTypeInForm = (dt: DriftCategoryType) => {
    setForm((prev) => ({
      ...prev,
      driftTypes: prev.driftTypes.includes(dt)
        ? prev.driftTypes.filter((x) => x !== dt)
        : [...prev.driftTypes, dt],
    }));
  };

  const togglePlaybookInForm = (pid: string) => {
    setForm((prev) => ({
      ...prev,
      playbookIds: prev.playbookIds.includes(pid)
        ? prev.playbookIds.filter((x) => x !== pid)
        : [...prev.playbookIds, pid],
    }));
  };

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Active Routing Rules</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {stats.activeRules}
            </span>
            <span className="text-xs text-zinc-500">of {rules.length} configured</span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Rule Matches &amp; Runs</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {runs.length}
            </span>
            <span className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
              {stats.totalHits} rule hits
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Routed to Active Cases</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {stats.routedCases}
            </span>
            <span className="text-xs text-zinc-500">{activeCases.length} active SOC cases</span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Predefined Playbooks Fired</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {stats.playbooksTriggered}
            </span>
            <span className="text-xs text-zinc-500">{unroutedCount} unrouted drift(s)</span>
          </div>
        </div>
      </div>

      {/* Header Action Bar */}
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
            Drift Ingestion &amp; Active Case Routing Engine
          </h2>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
            Automatically ingests Attack Surface Drift alerts in priority order, routes high-severity exposures into matching active SOC Cases (or opens new ones), and fires predefined SOAR playbooks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={busyKey !== null}
            onClick={() => void handleIngestUnrouted()}
            className="px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-semibold text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 transition-colors"
          >
            {busyKey === 'ingest' ? <Loader2 size={13} className="animate-spin" /> : <Download size={13} />}
            Ingest Open Drifts{unroutedCount > 0 ? ` (${unroutedCount})` : ''}
          </button>

          <button
            type="button"
            disabled={busyKey !== null}
            onClick={() => void handleSimulateLiveDriftRoute()}
            className="px-3 py-2 rounded-lg border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 text-xs font-semibold text-amber-700 dark:text-amber-300 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 transition-colors"
          >
            {busyKey === 'sim-live' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
            Test Live Drift Ingestion
          </button>

          <button
            type="button"
            data-testid="new-drift-rule-btn"
            onClick={openCreateForm}
            className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <Plus size={13} />
            New Routing Rule
          </button>

          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            title="Refresh drift rules and routing log"
            className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      {/* Create / Edit Rule Editor */}
      {editorOpen && (
        <form
          onSubmit={handleSaveRule}
          className="rounded-2xl border border-emerald-500/35 bg-white dark:bg-zinc-900/80 p-5 space-y-5"
        >
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
            <div>
              <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                {editingRuleId ? 'Edit Drift Routing Rule' : 'Create Drift Routing Rule'}
              </h3>
              <p className="text-xs text-zinc-500 mt-0.5">
                Define match criteria, active SOC Case routing behavior, and predefined SOAR playbooks.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setEditorOpen(false);
                setEditingRuleId(null);
              }}
              className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
            >
              <X size={16} />
            </button>
          </div>

          {/* Section 1: Identity & Priority */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
            <label className="md:col-span-5 block space-y-1">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Rule Name</span>
              <input
                type="text"
                required
                value={form.name}
                onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
                placeholder="e.g. Critical Production DB Exposure Routing"
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="md:col-span-2 block space-y-1">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Priority (1–999)</span>
              <input
                type="number"
                min={1}
                max={999}
                value={form.priority}
                onChange={(e) => setForm((p) => ({ ...p, priority: e.target.value }))}
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="md:col-span-5 block space-y-1">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Description</span>
              <input
                type="text"
                value={form.description}
                onChange={(e) => setForm((p) => ({ ...p, description: e.target.value }))}
                placeholder="Briefly describe when and why this rule routes alerts..."
                className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>

          {/* Section 2: Drift Match Criteria */}
          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
              1. Ingestion Match Criteria
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
              <label className="md:col-span-3 block space-y-1">
                <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Minimum Severity</span>
                <select
                  value={form.minSeverity}
                  onChange={(e) => setForm((p) => ({ ...p, minSeverity: e.target.value as SoarSeverity }))}
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  <option value="Critical">Critical only</option>
                  <option value="High">High &amp; Critical</option>
                  <option value="Medium">Medium &amp; above</option>
                  <option value="Low">All severities</option>
                </select>
              </label>

              <label className="md:col-span-2 block space-y-1">
                <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Min CVE CVSS</span>
                <input
                  type="number"
                  step="0.1"
                  min={0}
                  max={10}
                  value={form.minCvssText}
                  onChange={(e) => setForm((p) => ({ ...p, minCvssText: e.target.value }))}
                  placeholder="Optional (e.g. 7.0)"
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </label>

              <label className="md:col-span-3 block space-y-1">
                <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Host Pattern (wildcard)</span>
                <input
                  type="text"
                  value={form.hostPattern}
                  onChange={(e) => setForm((p) => ({ ...p, hostPattern: e.target.value }))}
                  placeholder="e.g. edge-* or *.prod.org"
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </label>

              <div className="md:col-span-4 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Specific TCP Ports (optional)
                  </span>
                  <div className="flex items-center gap-2 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setForm((p) => ({ ...p, portsText: '22, 23, 445, 3389, 5900' }))}
                      className="text-emerald-600 dark:text-emerald-400 hover:underline"
                    >
                      Admin
                    </button>
                    <button
                      type="button"
                      onClick={() => setForm((p) => ({ ...p, portsText: '1433, 3306, 5432, 6379, 9200, 27017' }))}
                      className="text-emerald-600 dark:text-emerald-400 hover:underline"
                    >
                      Databases
                    </button>
                  </div>
                </div>
                <input
                  type="text"
                  value={form.portsText}
                  onChange={(e) => setForm((p) => ({ ...p, portsText: e.target.value }))}
                  placeholder="e.g. 22, 3389, 6379 (blank = any)"
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                Drift Categories (leave all unchecked to match any drift change)
              </div>
              <div className="flex flex-wrap gap-2">
                {DRIFT_TYPE_OPTIONS.map((opt) => {
                  const checked = form.driftTypes.includes(opt.id);
                  return (
                    <label
                      key={opt.id}
                      className={clsx(
                        'px-3 py-1.5 rounded-lg border text-xs font-medium inline-flex items-center gap-2 cursor-pointer select-none transition-colors',
                        checked
                          ? 'border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/40 text-zinc-600 dark:text-zinc-400'
                      )}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleDriftTypeInForm(opt.id)}
                        className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                      />
                      <span>{opt.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Section 3: Active SOC Case Routing */}
          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
              2. Active SOC Case Routing
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
              <label className="md:col-span-5 block space-y-1">
                <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Case Routing Strategy</span>
                <select
                  value={form.caseRoutingMode}
                  onChange={(e) => setForm((p) => ({ ...p, caseRoutingMode: e.target.value as CaseRoutingMode }))}
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  <option value="append_or_create">Append to matching active SOC Case, or open new</option>
                  <option value="always_create">Always open a new active SOC Case</option>
                  <option value="specific_case">Route into a specific active SOC Case</option>
                  <option value="none">Trigger predefined Playbooks only (no SOC Case)</option>
                </select>
              </label>

              {form.caseRoutingMode === 'specific_case' && (
                <label className="md:col-span-7 block space-y-1">
                  <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Target Active SOC Case
                  </span>
                  <select
                    value={form.targetCaseId}
                    onChange={(e) => setForm((p) => ({ ...p, targetCaseId: e.target.value }))}
                    className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                  >
                    <option value="">Select an active SOC Case...</option>
                    {activeCases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.caseNumber} [{c.severity} · {c.status}] — {c.title}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              {form.caseRoutingMode !== 'none' && form.caseRoutingMode !== 'specific_case' && (
                <>
                  <label className="md:col-span-4 block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                      New Case Title Template
                    </span>
                    <input
                      type="text"
                      value={form.caseTitleTemplate}
                      onChange={(e) => setForm((p) => ({ ...p, caseTitleTemplate: e.target.value }))}
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="md:col-span-3 block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Default Assignee</span>
                    <input
                      type="text"
                      value={form.caseAssignee}
                      onChange={(e) => setForm((p) => ({ ...p, caseAssignee: e.target.value }))}
                      placeholder="Tier-2 IR"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                </>
              )}
            </div>

            {form.caseRoutingMode !== 'none' && (
              <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 items-center">
                <label className="md:col-span-6 block space-y-1">
                  <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    Case Tags (comma-separated)
                  </span>
                  <input
                    type="text"
                    value={form.caseTagsText}
                    onChange={(e) => setForm((p) => ({ ...p, caseTagsText: e.target.value }))}
                    placeholder="drift-routed, perimeter, high-severity"
                    className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <div className="md:col-span-6 flex flex-wrap items-center gap-4 pt-4">
                  <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={form.escalateCaseSeverity}
                      onChange={(e) => setForm((p) => ({ ...p, escalateCaseSeverity: e.target.checked }))}
                      className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                    />
                    <span>Escalate active Case severity if drift is higher</span>
                  </label>

                  <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={form.stopOnMatch}
                      onChange={(e) => setForm((p) => ({ ...p, stopOnMatch: e.target.checked }))}
                      className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                    />
                    <span>Stop evaluating lower-priority rules on match</span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* Section 4: Predefined SOAR Playbooks */}
          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                3. Predefined SOAR Playbooks to Trigger
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400">
                <span>Execution Policy:</span>
                <select
                  value={form.playbookExecutionMode}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, playbookExecutionMode: e.target.value as PlaybookExecutionMode }))
                  }
                  className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  <option value="respect_playbook">Respect Playbook Approval Setting</option>
                  <option value="force_approval">Always Queue for Analyst Approval</option>
                  <option value="auto_execute">Auto-Execute Immediately</option>
                </select>
              </label>
            </div>

            {playbooks.length === 0 ? (
              <div className="text-xs text-zinc-500">
                No SOAR playbooks configured yet. Create playbooks in the Approvals &amp; SOAR Playbooks tab.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {playbooks.map((pb) => {
                  const selected = form.playbookIds.includes(pb.id);
                  return (
                    <label
                      key={pb.id}
                      className={clsx(
                        'p-3 rounded-xl border flex items-start gap-2.5 cursor-pointer transition-colors',
                        selected
                          ? 'border-emerald-500/45 bg-emerald-500/5'
                          : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/30 hover:border-zinc-300 dark:hover:border-zinc-700'
                      )}
                    >
                      <input
                        type="checkbox"
                        checked={selected}
                        onChange={() => togglePlaybookInForm(pb.id)}
                        className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                      />
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                          {pb.name}
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          {pb.actions.join(', ')} · {pb.requireApproval ? 'Approve-First' : 'Auto'}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={() => {
                setEditorOpen(false);
                setEditingRuleId(null);
              }}
              className="px-3.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 text-xs font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busyKey === 'save-rule'}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
            >
              {busyKey === 'save-rule' && <Loader2 size={13} className="animate-spin" />}
              {editingRuleId ? 'Save Changes' : 'Create Routing Rule'}
            </button>
          </div>
        </form>
      )}

      {/* Priority-Ordered Configuration Rules List */}
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
        <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              Configured Drift Routing Rules (Priority Order)
            </h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Rules evaluate from lowest priority number to highest whenever a drift event is ingested.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-zinc-500">
            {rules.length} rule{rules.length === 1 ? '' : 's'}
          </span>
        </div>

        {rules.length === 0 ? (
          <div className="px-4 py-10 text-center space-y-2">
            <GitBranch size={22} className="mx-auto text-zinc-400" />
            <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              No Drift Routing Rules Configured
            </div>
            <p className="text-xs text-zinc-500">
              Add a configuration rule to automatically route high-severity drift into active SOC Cases with predefined playbooks.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {rules.map((rule) => {
              const pinnedCase = rule.targetCaseId ? caseMap.get(rule.targetCaseId) : null;
              const attachedPbs = rule.playbookIds
                .map((id) => playbookMap.get(id))
                .filter((p): p is SoarPlaybook => Boolean(p));

              return (
                <div
                  key={rule.id}
                  className={clsx(
                    'p-4 flex flex-col lg:flex-row lg:items-start justify-between gap-4 transition-colors',
                    !rule.enabled && 'opacity-60'
                  )}
                >
                  <div className="space-y-2 min-w-0 flex-1">
                    {/* Kicker metadata line (unboxed typography) */}
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">
                        P{rule.priority}
                      </span>
                      <span aria-hidden="true" className="text-zinc-400">·</span>
                      <span
                        className={
                          rule.enabled
                            ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                            : 'font-medium text-zinc-500'
                        }
                      >
                        {rule.enabled ? 'Active' : 'Paused'}
                      </span>
                      <span aria-hidden="true" className="text-zinc-400">·</span>
                      <span className={clsx('font-semibold', severityColor(rule.minSeverity))}>
                        Min {rule.minSeverity}
                      </span>
                      {rule.stopOnMatch && (
                        <>
                          <span aria-hidden="true" className="text-zinc-400">·</span>
                          <span className="text-amber-600 dark:text-amber-400 font-medium">Stop on match</span>
                        </>
                      )}
                      <span aria-hidden="true" className="text-zinc-400">·</span>
                      <span className="font-mono tabular-nums text-zinc-500">
                        {rule.hitCount} match{rule.hitCount === 1 ? '' : 'es'}
                      </span>
                      {rule.lastMatchedAt && (
                        <>
                          <span aria-hidden="true" className="text-zinc-400">·</span>
                          <span className="text-zinc-500">Last matched {fmtTime(rule.lastMatchedAt)}</span>
                        </>
                      )}
                    </div>

                    <div>
                      <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                        {rule.name}
                      </h4>
                      {rule.description && (
                        <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
                          {rule.description}
                        </p>
                      )}
                    </div>

                    {/* Crisp IF -> ROUTE -> PLAYBOOKS flow summary */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 pt-1 text-xs">
                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2 space-y-1">
                        <div className="text-[11px] font-semibold text-zinc-500">Match Conditions</div>
                        <div className="text-zinc-800 dark:text-zinc-200 leading-relaxed">
                          <div>
                            Types:{' '}
                            <span className="font-mono text-[11px]">
                              {rule.driftTypes.length > 0 ? rule.driftTypes.join(', ') : 'Any drift'}
                            </span>
                          </div>
                          {rule.portsFilter.length > 0 && (
                            <div>
                              Ports:{' '}
                              <span className="font-mono text-[11px]">
                                {rule.portsFilter.slice(0, 6).join(', ')}
                                {rule.portsFilter.length > 6 ? ` +${rule.portsFilter.length - 6}` : ''}
                              </span>
                            </div>
                          )}
                          {rule.minCvss !== null && (
                            <div>
                              CVSS:{' '}
                              <span className="font-mono text-[11px]">&gt;= {rule.minCvss.toFixed(1)}</span>
                            </div>
                          )}
                          {rule.hostPattern && (
                            <div>
                              Host: <span className="font-mono text-[11px]">{rule.hostPattern}</span>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2 space-y-1">
                        <div className="text-[11px] font-semibold text-zinc-500 flex items-center gap-1">
                          <Briefcase size={11} />
                          Active SOC Case Routing
                        </div>
                        <div className="text-zinc-800 dark:text-zinc-200 leading-relaxed">
                          <div>{CASE_MODE_LABELS[rule.caseRoutingMode]}</div>
                          {rule.caseRoutingMode === 'specific_case' && (
                            <div className="font-mono text-[11px] text-sky-600 dark:text-sky-400">
                              {pinnedCase ? `${pinnedCase.caseNumber} (${pinnedCase.title.slice(0, 34)})` : rule.targetCaseId}
                            </div>
                          )}
                          {rule.caseRoutingMode !== 'none' && (
                            <div className="text-[11px] text-zinc-500">
                              Owner: {rule.caseAssignee}
                              {rule.escalateCaseSeverity ? ' · Auto-escalate severity' : ''}
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2 space-y-1">
                        <div className="text-[11px] font-semibold text-zinc-500 flex items-center gap-1">
                          <Zap size={11} />
                          Predefined Playbooks
                        </div>
                        <div className="text-zinc-800 dark:text-zinc-200 leading-relaxed">
                          {attachedPbs.length > 0 ? (
                            <div className="font-medium">
                              {attachedPbs.map((p) => p.name).join(' · ')}
                            </div>
                          ) : (
                            <div className="text-zinc-500">No playbooks attached</div>
                          )}
                          <div className="text-[11px] text-zinc-500">
                            {PLAYBOOK_EXEC_LABELS[rule.playbookExecutionMode]}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Rule Controls */}
                  <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                    <button
                      type="button"
                      onClick={() => openEditForm(rule)}
                      className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <Pencil size={12} />
                      Edit
                    </button>
                    <button
                      type="button"
                      disabled={busyKey === `toggle-${rule.id}`}
                      onClick={() => void handleToggleRule(rule)}
                      className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                    >
                      <Power size={12} />
                      {rule.enabled ? 'Pause' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      disabled={busyKey === `del-${rule.id}`}
                      onClick={() => void handleDeleteRule(rule)}
                      title="Delete routing rule"
                      className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10 transition-colors disabled:opacity-50"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Bottom 2-Column Split: Dry-Run Rule Tester + Recent Routing Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Dry-Run Rule Tester */}
        <div className="xl:col-span-5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
          <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FlaskConical size={14} className="text-emerald-500" />
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Dry-Run Rule Evaluator
              </h3>
            </div>
            <div className="inline-flex rounded-lg border border-zinc-200 dark:border-zinc-700 p-0.5 bg-zinc-100 dark:bg-zinc-950">
              <button
                type="button"
                onClick={() => setTestMode('sample')}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors',
                  testMode === 'sample'
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100'
                    : 'text-zinc-500'
                )}
              >
                Custom Sample
              </button>
              <button
                type="button"
                onClick={() => setTestMode('existing')}
                disabled={recentDrifts.length === 0}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors disabled:opacity-40',
                  testMode === 'existing'
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100'
                    : 'text-zinc-500'
                )}
              >
                Recent Drift ({recentDrifts.length})
              </button>
            </div>
          </div>

          <div className="p-4 space-y-3">
            {testMode === 'existing' ? (
              <label className="block space-y-1">
                <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                  Select Recorded Drift Event
                </span>
                <select
                  value={testDriftId}
                  onChange={(e) => setTestDriftId(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                >
                  {recentDrifts.map((d) => (
                    <option key={d.id} value={d.id}>
                      [{d.severity}] {d.targetHostname} — {d.title.slice(0, 64)}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Severity</span>
                    <select
                      value={sampleSeverity}
                      onChange={(e) => setSampleSeverity(e.target.value as SoarSeverity)}
                      className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100"
                    >
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Target Host</span>
                    <input
                      type="text"
                      value={sampleHost}
                      onChange={(e) => setSampleHost(e.target.value)}
                      className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </label>
                </div>

                <div className="grid grid-cols-3 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">New Ports</span>
                    <input
                      type="text"
                      value={samplePorts}
                      onChange={(e) => setSamplePorts(e.target.value)}
                      placeholder="3389, 22"
                      className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">CVE ID</span>
                    <input
                      type="text"
                      value={sampleCve}
                      onChange={(e) => setSampleCve(e.target.value)}
                      placeholder="CVE-2024-6387"
                      className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">CVSS</span>
                    <input
                      type="number"
                      step="0.1"
                      min={0}
                      max={10}
                      value={sampleCvss}
                      onChange={(e) => setSampleCvss(e.target.value)}
                      className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                    />
                  </label>
                </div>

                <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={sampleTlsReg}
                    onChange={(e) => setSampleTlsReg(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                  />
                  <span>Include TLS certificate trust / protocol regression</span>
                </label>
              </div>
            )}

            <button
              type="button"
              data-testid="dry-run-drift-rules-btn"
              disabled={busyKey === 'dry-run'}
              onClick={() => void handleDryRunTest()}
              className="w-full py-2 px-3.5 rounded-lg bg-zinc-900 dark:bg-emerald-600 hover:bg-zinc-800 dark:hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors"
            >
              {busyKey === 'dry-run' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
              Dry-Run Rule Evaluation (Zero Side Effects)
            </button>

            {dryRunResult && (
              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
                <div className="text-xs space-y-1">
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                    Result: {dryRunResult.outcome.matchedRuleCount} rule(s) matched
                  </div>
                  <div className="text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5 flex-wrap">
                    <span>Case Action:</span>
                    <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                      {dryRunResult.outcome.caseAction === 'appended'
                        ? `Append to ${dryRunResult.outcome.routedCaseNumber}`
                        : dryRunResult.outcome.caseAction === 'created'
                        ? 'Open new active SOC Case'
                        : 'Skipped'}
                    </span>
                    <ArrowRight size={11} className="text-zinc-400" />
                    <span>
                      {dryRunResult.outcome.triggeredPlaybooks.length} playbook(s) would trigger
                    </span>
                  </div>
                </div>

                <div className="space-y-2 max-h-64 overflow-y-auto pr-0.5">
                  {dryRunResult.outcome.ruleTraces.map((tr) => (
                    <div
                      key={tr.ruleId}
                      className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 p-2.5 space-y-1.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                          P{tr.priority} · {tr.ruleName}
                        </span>
                        <span
                          className={clsx(
                            'text-[11px] font-semibold whitespace-nowrap shrink-0',
                            tr.matched && tr.enabled
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : tr.matched && !tr.enabled
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-zinc-500'
                          )}
                        >
                          {tr.matched ? (tr.enabled ? 'Matched' : 'Matched (Paused)') : 'No Match'}
                        </span>
                      </div>
                      <div className="space-y-1">
                        {tr.checks.map((c, idx) => (
                          <div key={idx} className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="inline-flex items-center gap-1.5 text-zinc-600 dark:text-zinc-300">
                              {c.passed ? (
                                <CheckCircle2 size={11} className="text-emerald-500 shrink-0" />
                              ) : (
                                <XCircle size={11} className="text-rose-500 shrink-0" />
                              )}
                              {c.label}
                            </span>
                            <span className="font-mono text-zinc-500">{c.actual}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Recent Drift Ingestion & Routing Execution Log */}
        <div className="xl:col-span-7 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
          <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Recent Drift Ingestion &amp; Routing Log
              </h3>
              <p className="text-xs text-zinc-500 mt-0.5">
                Audit trace of every automatically routed drift alert, active SOC Case assignment, and triggered playbook.
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-zinc-500">{runs.length} run(s)</span>
          </div>

          {runs.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-zinc-500">
              No live drift routing runs recorded yet. Trigger a scan drift or click &ldquo;Test Live Drift Ingestion&rdquo; above to see automated Case &amp; Playbook routing in action.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 bg-zinc-50/70 dark:bg-zinc-950/40">
                    <th className="px-4 py-2.5 font-medium">Time</th>
                    <th className="px-4 py-2.5 font-medium">Drift Event</th>
                    <th className="px-4 py-2.5 font-medium">Matched Rules</th>
                    <th className="px-4 py-2.5 font-medium">SOC Case</th>
                    <th className="px-4 py-2.5 font-medium">Playbooks</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                  {runs.map((run) => (
                    <tr key={run.id} className="hover:bg-zinc-50/60 dark:hover:bg-zinc-800/30">
                      <td className="px-4 py-3 font-mono text-[11px] text-zinc-500 whitespace-nowrap">
                        {fmtTime(run.createdAt)}
                      </td>
                      <td className="px-4 py-3 max-w-xs">
                        <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">
                          {run.driftTitle}
                        </div>
                        <div className="text-[11px] text-zinc-500 flex items-center gap-1.5">
                          <span className={clsx('font-semibold', severityColor(run.driftSeverity))}>
                            {run.driftSeverity}
                          </span>
                          <span>·</span>
                          <span className="font-mono">{run.targetHost}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-[11px] text-zinc-700 dark:text-zinc-300">
                        {run.matchedRules.map((r) => `P${r.priority} ${r.ruleName}`).join(', ') || '—'}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        {run.routedCaseNumber ? (
                          <div className="space-y-0.5">
                            <div className="font-mono font-semibold text-sky-600 dark:text-sky-400">
                              {run.routedCaseNumber}
                            </div>
                            <div className="text-[11px] text-zinc-500 capitalize">{run.caseAction}</div>
                          </div>
                        ) : (
                          <span className="text-zinc-500">None</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-[11px]">
                        {run.triggeredPlaybooks.length > 0 ? (
                          <div className="space-y-0.5">
                            {run.triggeredPlaybooks.map((tp, idx) => (
                              <div key={`${run.id}-tp-${idx}`} className="text-zinc-700 dark:text-zinc-300">
                                {tp.playbookName}{' '}
                                <span className="font-mono text-zinc-500">({tp.status})</span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <span className="text-zinc-500">0</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
