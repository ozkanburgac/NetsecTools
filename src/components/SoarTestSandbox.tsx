import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FlaskConical,
  ShieldCheck,
  ShieldAlert,
  ShieldBan,
  Play,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Loader2,
  Code2,
  SlidersHorizontal,
  ArrowRight,
  Clock,
  Globe,
  Crosshair,
  Pencil,
  Power,
  Lock,
  Unlock,
  RotateCcw,
  ChevronDown,
  ChevronUp,
  History,
  Database,
  Bell,
  Briefcase,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import { useToast } from './Toast';
import type {
  SoarActionType,
  SoarPlaybook,
  SoarSeverity,
  SoarTriggerType,
} from './SoarPlaybookBuilder';

export interface SoarSimulatedActionPreview {
  action: SoarActionType;
  order: number;
  status: 'would_execute' | 'would_skip' | 'blocked_by_guardrail';
  summary: string;
  details: Record<string, string | number | boolean | string[] | null>;
}

export interface SoarPlaybookSimulationResult {
  playbookId: string;
  playbookName: string;
  description: string;
  enabled: boolean;
  requireApproval: boolean;
  triggerType: SoarTriggerType;
  minSeverity: SoarSeverity;
  conditionLogic: 'ALL' | 'ANY';
  conditionsCount: number;
  matched: boolean;
  wouldTriggerLive: boolean;
  executionMode: 'would_auto_execute' | 'would_queue_approval' | 'disabled_match' | 'no_match';
  checks: Array<{ label: string; passed: boolean; actual: string }>;
  simulatedActions: SoarSimulatedActionPreview[];
}

export interface SoarSandboxSimulationResponse {
  evaluatedAt: string;
  durationMs: number;
  dryRun: true;
  normalizedPayload: {
    triggerType: 'alert' | 'correlation' | 'ioc_match';
    severity: SoarSeverity;
    title: string;
    summary: string;
    targetIp: string | null;
    targetHost: string | null;
    mitreTactic: string;
  };
  context: {
    ipValid: boolean;
    isPrivateIp: boolean;
    geo: {
      country: string;
      city: string;
      region: string;
      lat: number | null;
      lon: number | null;
      timezone: string;
    } | null;
    rdns: string | null;
    allowlistBlocked: boolean;
    allowlistRule: string | null;
    alreadyInEdl: boolean;
    existingIocVerdict: string | null;
    enabledWebhookChannels: Array<{ name: string; type: string; minSeverity: string }>;
  };
  summary: {
    totalEvaluated: number;
    matchedCount: number;
    wouldAutoExecuteCount: number;
    wouldQueueCount: number;
    disabledMatchedCount: number;
    noMatchCount: number;
  };
  results: SoarPlaybookSimulationResult[];
}

interface SandboxPayloadForm {
  triggerType: 'alert' | 'correlation' | 'ioc_match';
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp: string;
  targetHost: string;
  mitreTactic: string;
}

interface SandboxRunHistoryEntry {
  id: string;
  timestamp: string;
  inputMode: 'form' | 'json';
  payload: SandboxPayloadForm;
  rawJson: string;
  result: SoarSandboxSimulationResponse;
}

export interface IncomingSandboxPayload {
  triggerType: 'alert' | 'correlation' | 'ioc_match';
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string;
  mitreTactic: string;
}

interface SoarTestSandboxProps {
  playbooks: SoarPlaybook[];
  focusedPlaybookId: string | null;
  onClearFocus: () => void;
  onTogglePlaybook: (pb: SoarPlaybook, patch: Partial<SoarPlaybook>) => Promise<void>;
  onEditPlaybook: (pb: SoarPlaybook) => void;
  busyKey: string | null;
  incomingPayload?: IncomingSandboxPayload | null;
  onConsumeIncomingPayload?: () => void;
}

interface ScenarioPreset {
  id: string;
  label: string;
  hint: string;
  payload: SandboxPayloadForm;
}

const SCENARIO_PRESETS: ScenarioPreset[] = [
  {
    id: 'ssh-bruteforce',
    label: 'SSH Brute-Force (Tor)',
    hint: 'Critical alert · Public exit IP',
    payload: {
      triggerType: 'alert',
      severity: 'Critical',
      title: 'SSH Brute-Force Surge from External Tor Exit Node',
      summary: '48 failed root SSH logins in 60s targeting edge gateway from 185.220.101.44.',
      targetIp: '185.220.101.44',
      targetHost: 'edge-fw-01',
      mitreTactic: 'Credential Access (T1110)',
    },
  },
  {
    id: 'ioc-c2',
    label: 'IOC C2 Beacon Hit',
    hint: 'IOC match · Malicious outbound IP',
    payload: {
      triggerType: 'ioc_match',
      severity: 'High',
      title: 'Confirmed Threat-Feed C2 Beacon Communication',
      summary: 'Outbound HTTPS beacon to known Cobalt Strike C2 indicator 45.155.205.233 detected on app-srv-03.',
      targetIp: '45.155.205.233',
      targetHost: 'app-srv-03',
      mitreTactic: 'Command and Control (T1071)',
    },
  },
  {
    id: 'vpn-correlation',
    label: 'VPN Spray + Port Scan',
    hint: 'Multi-stage correlation',
    payload: {
      triggerType: 'correlation',
      severity: 'High',
      title: 'Correlated VPN Password Spray Followed by Perimeter Port Sweep',
      summary: 'Source 8.8.8.8 triggered 14 VPN auth failures followed by rapid TCP SYN probes across 18 ports.',
      targetIp: '8.8.8.8',
      targetHost: 'vpn-gw-02',
      mitreTactic: 'Initial Access (T1133)',
    },
  },
  {
    id: 'internal-scan',
    label: 'Internal LAN Scan (RFC1918)',
    hint: 'Tests EDL allowlist guard',
    payload: {
      triggerType: 'alert',
      severity: 'High',
      title: 'Lateral SMB Port Scan Inside Corporate LAN',
      summary: 'Workstation 10.0.42.19 scanned TCP/445 across 24 internal hosts in 30 seconds.',
      targetIp: '10.0.42.19',
      targetHost: 'dc-01',
      mitreTactic: 'Lateral Movement (T1021)',
    },
  },
  {
    id: 'low-noise',
    label: 'Low Info Noise',
    hint: 'Verifies non-matching floor',
    payload: {
      triggerType: 'alert',
      severity: 'Low',
      title: 'Routine DNS Resolver Timeout Notice',
      summary: 'Single transient UDP/53 timeout observed on web-01 toward 1.1.1.1.',
      targetIp: '1.1.1.1',
      targetHost: 'web-01',
      mitreTactic: 'Discovery (T1046)',
    },
  },
];

const ACTION_DISPLAY: Record<
  SoarActionType,
  { label: string; icon: React.ComponentType<{ size?: number; className?: string }> }
> = {
  enrich_ioc: { label: 'Enrich IP & Update IOC DB', icon: Database },
  create_case: { label: 'Open SOC Incident Case', icon: Briefcase },
  add_to_edl: { label: 'Push IP to Firewall EDL Blocklist', icon: ShieldBan },
  notify_webhooks: { label: 'Dispatch Outbound Webhooks', icon: Bell },
};

const TRIGGER_LABEL: Record<string, string> = {
  any: 'Any Event',
  alert: 'SIEM Alert',
  correlation: 'Correlation',
  ioc_match: 'IOC Match',
};

function formatDetailKey(key: string): string {
  return key
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/_/g, ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
}

function formatDetailValue(val: unknown): string {
  if (val === null || val === undefined) return '—';
  if (Array.isArray(val)) return val.length > 0 ? val.join(', ') : 'None';
  if (typeof val === 'boolean') return val ? 'Yes' : 'No';
  return String(val);
}

function executionModeBadge(mode: SoarPlaybookSimulationResult['executionMode']) {
  switch (mode) {
    case 'would_auto_execute':
      return {
        label: 'Matched · Would Auto-Execute',
        classes: 'bg-rose-500/15 border-rose-500/35 text-rose-600 dark:text-rose-300',
      };
    case 'would_queue_approval':
      return {
        label: 'Matched · Would Queue for Approval',
        classes: 'bg-amber-500/15 border-amber-500/35 text-amber-700 dark:text-amber-300',
      };
    case 'disabled_match':
      return {
        label: 'Matched · Paused (Ready to Enable)',
        classes: 'bg-emerald-500/15 border-emerald-500/35 text-emerald-700 dark:text-emerald-300',
      };
    default:
      return {
        label: 'Did Not Match',
        classes: 'bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-500 dark:text-zinc-400',
      };
  }
}

export default function SoarTestSandbox({
  playbooks,
  focusedPlaybookId,
  onClearFocus,
  onTogglePlaybook,
  onEditPlaybook,
  busyKey,
  incomingPayload,
  onConsumeIncomingPayload,
}: SoarTestSandboxProps) {
  const { authFetch } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const { showToast } = useToast();

  const [inputMode, setInputMode] = useState<'form' | 'json'>('form');
  const [payload, setPayload] = useState<SandboxPayloadForm>(SCENARIO_PRESETS[0].payload);
  const [rawJsonText, setRawJsonText] = useState<string>(() =>
    JSON.stringify(SCENARIO_PRESETS[0].payload, null, 2)
  );
  const [jsonError, setJsonError] = useState<string | null>(null);

  const [scopeMode, setScopeMode] = useState<'all' | 'selected'>(() =>
    focusedPlaybookId ? 'selected' : 'all'
  );
  const [selectedPlaybookIds, setSelectedPlaybookIds] = useState<string[]>(() =>
    focusedPlaybookId ? [focusedPlaybookId] : []
  );
  const [includeDisabled, setIncludeDisabled] = useState<boolean>(true);
  const [performLiveRdns, setPerformLiveRdns] = useState<boolean>(false);

  const [running, setRunning] = useState<boolean>(false);
  const [simulation, setSimulation] = useState<SoarSandboxSimulationResponse | null>(null);
  const [resultFilter, setResultFilter] = useState<'all' | 'matched' | 'no_match'>('all');
  const [expandedNoMatchIds, setExpandedNoMatchIds] = useState<Record<string, boolean>>({});
  const [runHistory, setRunHistory] = useState<SandboxRunHistoryEntry[]>([]);

  // When a user clicks "Test in Sandbox" on a specific playbook row, focus it cleanly.
  useEffect(() => {
    if (focusedPlaybookId) {
      setScopeMode('selected');
      setSelectedPlaybookIds([focusedPlaybookId]);
    }
  }, [focusedPlaybookId]);

  // When a user pivots an Attack Surface Drift alert from Security Monitoring, hydrate the composer immediately.
  useEffect(() => {
    if (!incomingPayload) return;
    const hydrated: SandboxPayloadForm = {
      triggerType: incomingPayload.triggerType || 'alert',
      severity: incomingPayload.severity || 'High',
      title: incomingPayload.title || 'Attack Surface Drift Alert',
      summary: incomingPayload.summary || '',
      targetIp: incomingPayload.targetIp || '',
      targetHost: incomingPayload.targetHost || '',
      mitreTactic: incomingPayload.mitreTactic || '',
    };
    setPayload(hydrated);
    setRawJsonText(JSON.stringify(hydrated, null, 2));
    setJsonError(null);
    setInputMode('form');
    setScopeMode('all');
    setIncludeDisabled(true);
    setSimulation(null);
    showToast('Loaded Attack Surface Drift alert into Playbook Test Sandbox.', 'info');
    onConsumeIncomingPayload?.();
  }, [incomingPayload, onConsumeIncomingPayload, showToast]);

  const playbookMap = useMemo(() => {
    const map = new Map<string, SoarPlaybook>();
    for (const pb of playbooks) map.set(pb.id, pb);
    return map;
  }, [playbooks]);

  const updateFormField = <K extends keyof SandboxPayloadForm>(
    key: K,
    value: SandboxPayloadForm[K]
  ) => {
    setPayload((prev) => {
      const next = { ...prev, [key]: value };
      setRawJsonText(JSON.stringify(next, null, 2));
      setJsonError(null);
      return next;
    });
  };

  const applyPreset = (preset: ScenarioPreset) => {
    setPayload(preset.payload);
    setRawJsonText(JSON.stringify(preset.payload, null, 2));
    setJsonError(null);
  };

  const handleRawJsonChange = (text: string) => {
    setRawJsonText(text);
    try {
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setJsonError('Payload must be a JSON object.');
      } else {
        setJsonError(null);
      }
    } catch (err: any) {
      setJsonError(err?.message || 'Invalid JSON syntax.');
    }
  };

  const handleFormatJson = () => {
    try {
      const parsed = JSON.parse(rawJsonText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setJsonError('Payload must be a JSON object.');
        return;
      }
      setRawJsonText(JSON.stringify(parsed, null, 2));
      setJsonError(null);
    } catch (err: any) {
      setJsonError(err?.message || 'Invalid JSON syntax.');
    }
  };

  const togglePlaybookSelection = (id: string) => {
    setSelectedPlaybookIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const runSimulation = useCallback(
    async (overrideOpts?: { recordHistory?: boolean }) => {
      if (scopeMode === 'selected' && selectedPlaybookIds.length === 0) {
        showToast('Select at least one playbook to simulate, or switch to All Playbooks.', 'warning');
        return;
      }

      if (inputMode === 'json') {
        try {
          const parsed = JSON.parse(rawJsonText);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            setJsonError('Payload must be a JSON object.');
            return;
          }
        } catch (err: any) {
          setJsonError(err?.message || 'Invalid JSON syntax.');
          return;
        }
      }

      setRunning(true);
      try {
        const body: Record<string, unknown> = {
          includeDisabled,
          performLiveRdns,
        };
        if (scopeMode === 'selected') {
          body.playbookIds = selectedPlaybookIds;
        }
        if (inputMode === 'json') {
          body.rawJson = rawJsonText;
        } else {
          body.payload = payload;
        }

        const resp = await authFetch('/api/soar/playbooks/simulate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data?.error || 'Simulation failed.');
        }

        const simResult = data as SoarSandboxSimulationResponse;
        setSimulation(simResult);
        setResultFilter('all');

        if (overrideOpts?.recordHistory !== false) {
          const entry: SandboxRunHistoryEntry = {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            timestamp: simResult.evaluatedAt,
            inputMode,
            payload: { ...payload },
            rawJson: rawJsonText,
            result: simResult,
          };
          setRunHistory((prev) => [entry, ...prev].slice(0, 6));
        }
      } catch (err: any) {
        showToast(err?.message || 'Failed to run SOAR sandbox simulation.', 'error');
      } finally {
        setRunning(false);
      }
    },
    [
      authFetch,
      includeDisabled,
      inputMode,
      payload,
      performLiveRdns,
      rawJsonText,
      scopeMode,
      selectedPlaybookIds,
      showToast,
    ]
  );

  // Re-run simulation right after enabling or toggling approval mode so verdict updates immediately.
  const handleLifecycleChange = async (pb: SoarPlaybook, patch: Partial<SoarPlaybook>) => {
    await onTogglePlaybook(pb, patch);
    await runSimulation({ recordHistory: false });
  };

  const filteredResults = useMemo(() => {
    if (!simulation) return [];
    if (resultFilter === 'matched') return simulation.results.filter((r) => r.matched);
    if (resultFilter === 'no_match') return simulation.results.filter((r) => !r.matched);
    return simulation.results;
  }, [simulation, resultFilter]);

  const pausedCount = useMemo(() => playbooks.filter((p) => !p.enabled).length, [playbooks]);

  return (
    <div className="space-y-4">
      {/* Zero-side-effect dry-run assurance banner */}
      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start sm:items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-600 dark:text-emerald-400 shrink-0">
            <ShieldCheck size={16} />
          </div>
          <div className="text-xs leading-relaxed">
            <span className="font-semibold text-zinc-900 dark:text-zinc-100">
              Isolated Dry-Run Execution Sandbox
            </span>
            <span className="text-zinc-600 dark:text-zinc-400">
              {' '}
              — Test structured alerts or raw SIEM/firewall JSON against paused or active If-Then playbooks. Zero SOC cases, Firewall EDL blocks, IOC writes, or outbound webhooks are dispatched.
            </span>
          </div>
        </div>
        {focusedPlaybookId && (
          <button
            type="button"
            onClick={() => {
              onClearFocus();
              setScopeMode('all');
              setSelectedPlaybookIds([]);
            }}
            className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 whitespace-nowrap shrink-0 inline-flex items-center gap-1.5"
          >
            <RotateCcw size={12} />
            Reset Playbook Scope
          </button>
        )}
      </div>

      {/* Main 2-column split: Composer (5 cols) | Evaluation Trace (7 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* LEFT COLUMN: Alert Payload Composer & Scope Controls */}
        <div className="lg:col-span-5 space-y-4">
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
            {/* Composer Header + Form/JSON Mode Switch */}
            <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2">
                <FlaskConical size={15} className="text-emerald-500 shrink-0" />
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  Incoming Alert Payload
                </h2>
              </div>

              <div className="inline-flex rounded-lg border border-zinc-200 dark:border-zinc-700 p-0.5 bg-zinc-100/80 dark:bg-zinc-950/60">
                <button
                  type="button"
                  onClick={() => setInputMode('form')}
                  className={clsx(
                    'px-2.5 py-1 rounded-md text-[11px] font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors',
                    inputMode === 'form'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  )}
                >
                  <SlidersHorizontal size={12} />
                  Structured Form
                </button>
                <button
                  type="button"
                  onClick={() => setInputMode('json')}
                  className={clsx(
                    'px-2.5 py-1 rounded-md text-[11px] font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors',
                    inputMode === 'json'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  )}
                >
                  <Code2 size={12} />
                  Raw JSON
                </button>
              </div>
            </div>

            <div className="p-4 space-y-4">
              {/* Scenario Presets */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                  Attack Scenario Presets
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {SCENARIO_PRESETS.map((preset) => {
                    const isSelected =
                      payload.title === preset.payload.title &&
                      payload.targetIp === preset.payload.targetIp;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => applyPreset(preset)}
                        title={preset.hint}
                        className={clsx(
                          'px-2.5 py-1.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap',
                          isSelected
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-700 dark:text-emerald-300 font-semibold'
                            : 'bg-zinc-50 dark:bg-zinc-950/50 border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-700'
                        )}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Input Body: Structured Form OR Raw JSON */}
              {inputMode === 'form' ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-3">
                    <label className="block space-y-1">
                      <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                        Event Type
                      </span>
                      <select
                        value={payload.triggerType}
                        onChange={(e) =>
                          updateFormField(
                            'triggerType',
                            e.target.value as SandboxPayloadForm['triggerType']
                          )
                        }
                        className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                      >
                        <option value="alert">SIEM Rule Alert</option>
                        <option value="correlation">Multi-Stage Correlation</option>
                        <option value="ioc_match">IOC Threat Match</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                        Severity
                      </span>
                      <select
                        value={payload.severity}
                        onChange={(e) =>
                          updateFormField('severity', e.target.value as SoarSeverity)
                        }
                        className="w-full px-2.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                      >
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </label>
                  </div>

                  <label className="block space-y-1">
                    <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                      Alert Title / Rule Name
                    </span>
                    <input
                      type="text"
                      value={payload.title}
                      onChange={(e) => updateFormField('title', e.target.value)}
                      placeholder="e.g. SSH Brute-Force Surge Detected"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>

                  <label className="block space-y-1">
                    <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                      Summary / Log Message
                    </span>
                    <textarea
                      rows={3}
                      value={payload.summary}
                      onChange={(e) => updateFormField('summary', e.target.value)}
                      placeholder="Detailed SIEM alert context or raw syslog excerpt..."
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500 resize-y"
                    />
                  </label>

                  <div className="grid grid-cols-2 gap-3">
                    <label className="block space-y-1">
                      <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                        Source / Target IP
                      </span>
                      <input
                        type="text"
                        value={payload.targetIp}
                        onChange={(e) => updateFormField('targetIp', e.target.value)}
                        placeholder="e.g. 185.220.101.44"
                        className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                      />
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                        Affected Host / Sensor
                      </span>
                      <input
                        type="text"
                        value={payload.targetHost}
                        onChange={(e) => updateFormField('targetHost', e.target.value)}
                        placeholder="e.g. edge-fw-01"
                        className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                      />
                    </label>
                  </div>

                  <label className="block space-y-1">
                    <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                      MITRE ATT&amp;CK Tactic / Technique
                    </span>
                    <input
                      type="text"
                      value={payload.mitreTactic}
                      onChange={(e) => updateFormField('mitreTactic', e.target.value)}
                      placeholder="e.g. Credential Access (T1110)"
                      className="w-full px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] text-zinc-500">
                      Accepts standard or SIEM/firewall keys (<code className="font-mono">src_ip</code>,{' '}
                      <code className="font-mono">rule_name</code>, <code className="font-mono">level</code>,{' '}
                      <code className="font-mono">hostname</code>)
                    </span>
                    <button
                      type="button"
                      onClick={handleFormatJson}
                      className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 hover:underline whitespace-nowrap shrink-0"
                    >
                      Format JSON
                    </button>
                  </div>
                  <textarea
                    rows={12}
                    spellCheck={false}
                    value={rawJsonText}
                    onChange={(e) => handleRawJsonChange(e.target.value)}
                    className={clsx(
                      'w-full p-3 rounded-xl border bg-zinc-950 text-zinc-100 font-mono text-[11px] leading-relaxed focus:outline-none resize-y',
                      jsonError
                        ? 'border-rose-500/60 focus:border-rose-500'
                        : 'border-zinc-800 focus:border-emerald-500'
                    )}
                  />
                  {jsonError && (
                    <div className="text-[11px] text-rose-500 flex items-center gap-1.5">
                      <AlertTriangle size={12} className="shrink-0" />
                      <span>{jsonError}</span>
                    </div>
                  )}
                </div>
              )}

              {/* Playbook Target Scope */}
              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                    Evaluation Target Scope
                  </span>
                  <div className="inline-flex rounded-lg border border-zinc-200 dark:border-zinc-700 p-0.5 bg-zinc-100/80 dark:bg-zinc-950/60">
                    <button
                      type="button"
                      onClick={() => setScopeMode('all')}
                      className={clsx(
                        'px-2 py-0.5 rounded-md text-[11px] font-semibold whitespace-nowrap transition-colors',
                        scopeMode === 'all'
                          ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100'
                          : 'text-zinc-500'
                      )}
                    >
                      All Playbooks ({playbooks.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setScopeMode('selected')}
                      className={clsx(
                        'px-2 py-0.5 rounded-md text-[11px] font-semibold whitespace-nowrap transition-colors',
                        scopeMode === 'selected'
                          ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100'
                          : 'text-zinc-500'
                      )}
                    >
                      Selected ({selectedPlaybookIds.length})
                    </button>
                  </div>
                </div>

                {scopeMode === 'all' ? (
                  <label className="flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={includeDisabled}
                      onChange={(e) => setIncludeDisabled(e.target.checked)}
                      className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                    />
                    <span>
                      Include paused/disabled playbooks ({pausedCount}) to test before enabling
                    </span>
                  </label>
                ) : (
                  <div className="max-h-44 overflow-y-auto rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/40">
                    {playbooks.length === 0 ? (
                      <div className="px-3 py-4 text-xs text-zinc-500 text-center">
                        No SOAR playbooks exist yet.
                      </div>
                    ) : (
                      playbooks.map((pb) => {
                        const checked = selectedPlaybookIds.includes(pb.id);
                        return (
                          <label
                            key={pb.id}
                            className="flex items-center justify-between gap-2 px-3 py-2 text-xs cursor-pointer hover:bg-zinc-100/70 dark:hover:bg-zinc-800/40"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => togglePlaybookSelection(pb.id)}
                                className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500 shrink-0"
                              />
                              <span className="font-medium text-zinc-800 dark:text-zinc-200 truncate">
                                {pb.name}
                              </span>
                            </div>
                            <span
                              className={clsx(
                                'text-[10px] font-semibold px-1.5 py-0.5 rounded border whitespace-nowrap shrink-0',
                                pb.enabled
                                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-zinc-200/70 dark:bg-zinc-800 border-zinc-300 dark:border-zinc-700 text-zinc-500'
                              )}
                            >
                              {pb.enabled ? (pb.requireApproval ? 'Approve-First' : 'Auto') : 'Paused'}
                            </span>
                          </label>
                        );
                      })
                    )}
                  </div>
                )}

                <label className="flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={performLiveRdns}
                    onChange={(e) => setPerformLiveRdns(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-500 focus:ring-emerald-500"
                  />
                  <span>Resolve live Reverse DNS (PTR) during enrichment preview</span>
                </label>
              </div>

              {/* Primary Run Button */}
              <button
                type="button"
                data-testid="run-sandbox-simulation"
                disabled={running || Boolean(inputMode === 'json' && jsonError)}
                onClick={() => void runSimulation()}
                className="w-full py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-2 transition-colors"
              >
                {running ? (
                  <>
                    <Loader2 size={14} className="animate-spin" />
                    Running Dry-Run Simulation...
                  </>
                ) : (
                  <>
                    <Play size={14} />
                    Run Dry-Run Simulation
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Session Run History */}
          {runHistory.length > 0 && (
            <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
              <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-bold text-zinc-900 dark:text-zinc-100">
                  <History size={13} className="text-zinc-400" />
                  Recent Sandbox Runs
                </div>
                <span className="text-[11px] font-mono text-zinc-500">
                  {runHistory.length} / 6
                </span>
              </div>
              <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {runHistory.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setInputMode(item.inputMode);
                      setPayload(item.payload);
                      setRawJsonText(item.rawJson);
                      setSimulation(item.result);
                      setJsonError(null);
                    }}
                    className="w-full text-left px-4 py-2.5 hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 truncate">
                        {item.result.normalizedPayload.title}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 flex items-center gap-2">
                        <span>{item.result.normalizedPayload.severity}</span>
                        <span>·</span>
                        <span>{item.result.normalizedPayload.targetIp || 'No IP'}</span>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="text-[11px] font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                        {item.result.summary.matchedCount}/{item.result.summary.totalEvaluated} matched
                      </div>
                      <div className="text-[10px] text-zinc-500 font-mono">
                        {new Date(item.timestamp).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                          second: '2-digit',
                        })}
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* RIGHT COLUMN: Dry-Run Evaluation Trace & Action Previews */}
        <div className="lg:col-span-7 space-y-4">
          {!simulation ? (
            <div className="rounded-2xl border border-dashed border-zinc-300 dark:border-zinc-700 bg-white/60 dark:bg-zinc-900/40 p-10 text-center space-y-4">
              <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/25 text-emerald-500 flex items-center justify-center mx-auto">
                <FlaskConical size={22} />
              </div>
              <div className="max-w-md mx-auto space-y-1.5">
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  Simulate Alert Payloads Before Going Live
                </h3>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
                  Pick a realistic SIEM attack preset or paste a raw JSON alert on the left, then run a dry-run simulation to inspect every rule check, EDL allowlist guardrail, IOC enrichment preview, and interpolated SOC case before enabling automated triggers.
                </p>
              </div>
              <button
                type="button"
                disabled={running}
                onClick={() => void runSimulation()}
                className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-2 transition-colors"
              >
                <Play size={13} />
                Run Default Scenario
              </button>
            </div>
          ) : (
            <>
              {/* 4-metric Dry-Run Summary Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-3.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                    Evaluated
                  </div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                      {simulation.summary.totalEvaluated}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500">
                      {simulation.durationMs}ms
                    </span>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-3.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                    Matched Rules
                  </div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                      {simulation.summary.matchedCount}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500">
                      {simulation.summary.noMatchCount} skipped
                    </span>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-3.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                    Live Triggers
                  </div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
                      {simulation.summary.wouldAutoExecuteCount + simulation.summary.wouldQueueCount}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500">
                      {simulation.summary.wouldAutoExecuteCount} auto · {simulation.summary.wouldQueueCount} queue
                    </span>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-3.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                    Paused Matches
                  </div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
                      {simulation.summary.disabledMatchedCount}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500">ready to enable</span>
                  </div>
                </div>
              </div>

              {/* Resolved Target & Guardrail Context Strip */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 px-4 py-3 space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2 text-xs font-bold text-zinc-900 dark:text-zinc-100">
                    <Globe size={14} className="text-sky-500" />
                    <span>Resolved Payload &amp; Guardrail Context</span>
                  </div>
                  <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-500">
                    <Clock size={12} />
                    <span>
                      Dry-Run ·{' '}
                      {new Date(simulation.evaluatedAt).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2.5 text-xs">
                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">Target IP</div>
                    <div className="mt-0.5 flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {simulation.normalizedPayload.targetIp || 'None'}
                      </span>
                      {simulation.context.ipValid && simulation.normalizedPayload.targetIp && (
                        <button
                          type="button"
                          onClick={() => inspectIp(simulation.normalizedPayload.targetIp!)}
                          className="text-[10px] font-semibold text-sky-600 dark:text-sky-400 hover:underline inline-flex items-center gap-0.5 shrink-0"
                        >
                          <Crosshair size={10} />
                          Inspect
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">
                      Network &amp; GeoIP
                    </div>
                    <div className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200 truncate">
                      {!simulation.context.ipValid
                        ? 'No valid IP'
                        : simulation.context.isPrivateIp
                        ? 'Private / RFC1918 Space'
                        : simulation.context.geo
                        ? [simulation.context.geo.city, simulation.context.geo.country]
                            .filter(Boolean)
                            .join(', ')
                        : 'Public IP (GeoIP unavailable)'}
                    </div>
                  </div>

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">
                      EDL Safety Allowlist
                    </div>
                    <div className="mt-0.5 font-medium truncate">
                      {simulation.context.allowlistBlocked ? (
                        <span className="text-amber-600 dark:text-amber-400 font-semibold">
                          Protected ({simulation.context.allowlistRule})
                        </span>
                      ) : (
                        <span className="text-emerald-600 dark:text-emerald-400">
                          Eligible for Blocklist
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">
                      Existing IOC Record
                    </div>
                    <div className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200 truncate">
                      {simulation.context.existingIocVerdict || 'Not in IOC Database'}
                    </div>
                  </div>

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">
                      Firewall EDL Status
                    </div>
                    <div className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200 truncate">
                      {simulation.context.alreadyInEdl ? 'Already Active in EDL' : 'Not Currently Blocked'}
                    </div>
                  </div>

                  <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 px-3 py-2">
                    <div className="text-[10px] uppercase font-semibold text-zinc-500">
                      Enabled Webhooks
                    </div>
                    <div className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200 truncate">
                      {simulation.context.enabledWebhookChannels.length > 0
                        ? `${simulation.context.enabledWebhookChannels.length} channel(s) ready`
                        : '0 active channels'}
                    </div>
                  </div>
                </div>
              </div>

              {/* Result Filter Bar */}
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-500">
                  Playbook Evaluation Trace
                </h3>
                <div className="inline-flex rounded-lg border border-zinc-200 dark:border-zinc-700 p-0.5 bg-zinc-100/80 dark:bg-zinc-900">
                  {(
                    [
                      { id: 'all', label: `All (${simulation.results.length})` },
                      { id: 'matched', label: `Matched (${simulation.summary.matchedCount})` },
                      { id: 'no_match', label: `No Match (${simulation.summary.noMatchCount})` },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setResultFilter(f.id)}
                      className={clsx(
                        'px-2.5 py-1 rounded-md text-[11px] font-semibold whitespace-nowrap transition-colors',
                        resultFilter === f.id
                          ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      )}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Evaluation Cards */}
              <div className="space-y-3">
                {filteredResults.length === 0 ? (
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-6 text-center text-xs text-zinc-500">
                    No playbooks fall into this filter category.
                  </div>
                ) : (
                  filteredResults.map((res) => {
                    const livePb = playbookMap.get(res.playbookId);
                    const badge = executionModeBadge(res.executionMode);
                    const isNoMatch = !res.matched;
                    const showNoMatchDetails = !isNoMatch || Boolean(expandedNoMatchIds[res.playbookId]);
                    const isMutating = busyKey === `pb-${res.playbookId}`;

                    return (
                      <div
                        key={res.playbookId}
                        className={clsx(
                          'rounded-2xl border bg-white dark:bg-zinc-900/60 overflow-hidden transition-colors',
                          res.executionMode === 'would_auto_execute'
                            ? 'border-rose-500/40'
                            : res.executionMode === 'would_queue_approval'
                            ? 'border-amber-500/40'
                            : res.executionMode === 'disabled_match'
                            ? 'border-emerald-500/40'
                            : 'border-zinc-200 dark:border-zinc-800'
                        )}
                      >
                        {/* Card Header */}
                        <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                          <div className="space-y-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                                {res.playbookName}
                              </span>
                              <span
                                className={clsx(
                                  'text-[10px] font-semibold px-2 py-0.5 rounded-md border whitespace-nowrap',
                                  badge.classes
                                )}
                              >
                                {badge.label}
                              </span>
                            </div>
                            <div className="text-[11px] text-zinc-500 flex items-center gap-2 flex-wrap">
                              <span>WHEN {TRIGGER_LABEL[res.triggerType] || res.triggerType}</span>
                              <span>·</span>
                              <span>Min {res.minSeverity}</span>
                              {res.conditionsCount > 0 && (
                                <>
                                  <span>·</span>
                                  <span>
                                    Match {res.conditionLogic} of {res.conditionsCount} custom rule(s)
                                  </span>
                                </>
                              )}
                            </div>
                          </div>

                          {/* Direct Lifecycle Controls */}
                          <div className="flex items-center gap-1.5 flex-wrap shrink-0">
                            {livePb && res.matched && !livePb.enabled && (
                              <button
                                type="button"
                                disabled={isMutating || running}
                                onClick={() => void handleLifecycleChange(livePb, { enabled: true })}
                                className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                              >
                                {isMutating ? (
                                  <Loader2 size={11} className="animate-spin" />
                                ) : (
                                  <Power size={11} />
                                )}
                                Enable Playbook
                              </button>
                            )}

                            {livePb && res.matched && livePb.enabled && (
                              <button
                                type="button"
                                disabled={isMutating || running}
                                onClick={() =>
                                  void handleLifecycleChange(livePb, {
                                    requireApproval: !livePb.requireApproval,
                                  })
                                }
                                className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 text-[11px] font-semibold inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                              >
                                {livePb.requireApproval ? <Unlock size={11} /> : <Lock size={11} />}
                                {livePb.requireApproval ? 'Switch to Auto' : 'Require Approval'}
                              </button>
                            )}

                            {livePb && (
                              <button
                                type="button"
                                onClick={() => onEditPlaybook(livePb)}
                                className="px-2.5 py-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 hover:bg-sky-500/20 text-sky-700 dark:text-sky-300 text-[11px] font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                              >
                                <Pencil size={11} />
                                Edit Flow
                              </button>
                            )}

                            {isNoMatch && (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedNoMatchIds((prev) => ({
                                    ...prev,
                                    [res.playbookId]: !prev[res.playbookId],
                                  }))
                                }
                                className="px-2 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-semibold text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-1 whitespace-nowrap"
                              >
                                {showNoMatchDetails ? (
                                  <>
                                    <ChevronUp size={12} /> Hide Trace
                                  </>
                                ) : (
                                  <>
                                    <ChevronDown size={12} /> Why Skipped
                                  </>
                                )}
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Evaluation Details (Always shown for matched, collapsible for non-matched) */}
                        {showNoMatchDetails && (
                          <div className="p-4 space-y-4">
                            {/* Step 1: IF Condition Checks */}
                            <div className="space-y-2">
                              <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                                <span>IF Criteria Evaluation</span>
                                <span className="font-mono font-normal text-zinc-400">
                                  ({res.checks.filter((c) => c.passed).length}/{res.checks.length} passed)
                                </span>
                              </div>
                              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 overflow-hidden">
                                {res.checks.map((chk, idx) => (
                                  <div
                                    key={`${res.playbookId}-chk-${idx}`}
                                    className={clsx(
                                      'px-3 py-2 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-1.5',
                                      chk.passed
                                        ? 'bg-emerald-500/[0.03]'
                                        : 'bg-rose-500/[0.04]'
                                    )}
                                  >
                                    <div className="flex items-center gap-2 min-w-0">
                                      {chk.passed ? (
                                        <CheckCircle2 size={14} className="text-emerald-500 shrink-0" />
                                      ) : (
                                        <XCircle size={14} className="text-rose-500 shrink-0" />
                                      )}
                                      <span className="font-medium text-zinc-800 dark:text-zinc-200">
                                        {chk.label}
                                      </span>
                                    </div>
                                    <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 sm:text-right break-all">
                                      {chk.actual}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>

                            {/* Step 2: THEN Action Pipeline Dry-Run */}
                            {res.matched && (
                              <div className="space-y-2">
                                <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                                  <ArrowRight size={12} className="text-emerald-500" />
                                  <span>THEN Simulated Action Pipeline (Execution Order)</span>
                                </div>

                                <div className="space-y-2.5">
                                  {res.simulatedActions.map((act) => {
                                    const meta = ACTION_DISPLAY[act.action];
                                    const ActionIcon = meta?.icon || ShieldAlert;
                                    const statusBadge =
                                      act.status === 'would_execute'
                                        ? {
                                            text: 'WOULD EXECUTE',
                                            cls: 'bg-emerald-500/15 border-emerald-500/35 text-emerald-700 dark:text-emerald-300',
                                          }
                                        : act.status === 'blocked_by_guardrail'
                                        ? {
                                            text: 'BLOCKED BY GUARDRAIL',
                                            cls: 'bg-amber-500/15 border-amber-500/35 text-amber-700 dark:text-amber-300',
                                          }
                                        : {
                                            text: 'WOULD SKIP',
                                            cls: 'bg-zinc-200/70 dark:bg-zinc-800 border-zinc-300 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400',
                                          };

                                    const detailEntries = Object.entries(act.details || {}).filter(
                                      ([, v]) => v !== null && v !== ''
                                    );

                                    return (
                                      <div
                                        key={`${res.playbookId}-act-${act.order}-${act.action}`}
                                        className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 p-3 space-y-2"
                                      >
                                        <div className="flex items-start sm:items-center justify-between gap-2 flex-wrap">
                                          <div className="flex items-center gap-2">
                                            <span className="w-5 h-5 rounded-md bg-zinc-200 dark:bg-zinc-800 text-[11px] font-mono font-bold text-zinc-700 dark:text-zinc-300 inline-flex items-center justify-center shrink-0">
                                              {act.order}
                                            </span>
                                            <ActionIcon
                                              size={14}
                                              className="text-zinc-600 dark:text-zinc-400 shrink-0"
                                            />
                                            <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                                              {meta?.label || act.action}
                                            </span>
                                          </div>
                                          <span
                                            className={clsx(
                                              'text-[10px] font-mono font-bold px-2 py-0.5 rounded border whitespace-nowrap',
                                              statusBadge.cls
                                            )}
                                          >
                                            {statusBadge.text}
                                          </span>
                                        </div>

                                        <p className="text-xs text-zinc-600 dark:text-zinc-300">
                                          {act.summary}
                                        </p>

                                        {detailEntries.length > 0 && (
                                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80 text-[11px]">
                                            {detailEntries.map(([k, v]) => (
                                              <div key={k} className="flex items-baseline gap-1.5 min-w-0">
                                                <span className="text-zinc-500 shrink-0">
                                                  {formatDetailKey(k)}:
                                                </span>
                                                <span className="font-mono text-zinc-800 dark:text-zinc-200 break-words">
                                                  {formatDetailValue(v)}
                                                </span>
                                              </div>
                                            ))}
                                          </div>
                                        )}
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
