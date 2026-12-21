import React, { useMemo, useState } from 'react';
import {
  GitCompareArrows,
  ShieldAlert,
  ShieldCheck,
  FlaskConical,
  Briefcase,
  CheckCircle2,
  BookmarkCheck,
  Crosshair,
  Trash2,
  Loader2,
  Play,
  ExternalLink,
  RefreshCw,
  ArrowUpRight,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import { useToast } from './Toast';

export type DriftSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type DriftStatus = 'open' | 'acknowledged' | 'accepted_baseline' | 'resolved';

export interface TargetBaselineRecord {
  targetId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  openPorts: Array<{ port: number; service: string; risk: string }>;
  cveIds: string[];
  vulnIds: string[];
  tlsAuthorized: boolean | null;
  tlsProtocol: string | null;
  sourceScanId: string | null;
  pinnedBy: string;
  updatedAt: string;
}

export interface DriftDiffDetails {
  newOpenPorts: Array<{ port: number; service: string; risk: string; banner?: string | null }>;
  closedPorts: Array<{ port: number; service: string }>;
  newCves: Array<{
    cveId: string;
    product: string;
    severity: string;
    cvssScore: number | null;
    summary: string;
  }>;
  resolvedCves: string[];
  newVulnerabilities: Array<{
    id: string;
    title: string;
    severity: string;
    category: string;
    evidence: string;
  }>;
  tlsRegressions: string[];
}

export interface DriftSoarSandboxPayload {
  triggerType: 'alert';
  severity: DriftSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string;
  mitreTactic: string;
}

export interface AttackSurfaceDriftEvent {
  id: string;
  targetId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  scanId: string;
  severity: DriftSeverity;
  status: DriftStatus;
  title: string;
  summary: string;
  mitreTactic: string;
  signature: string;
  diff: DriftDiffDetails;
  siemIngested: boolean;
  siemEventId: number | null;
  soarQueueIds: string[];
  socCaseId: string | null;
  socCaseNumber: string | null;
  occurrences: number;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedBy: string | null;
  resolvedAt: string | null;
  soarPayload: DriftSoarSandboxPayload;
}

export interface DriftCounts {
  open: number;
  criticalOpen: number;
  acknowledged: number;
  acceptedBaseline: number;
  resolved: number;
  total: number;
}

interface TargetSummaryRef {
  id: string;
  label: string;
  value: string;
  hostname: string;
  hasLatestScan: boolean;
}

interface SecMonDriftMonitorPanelProps {
  events: AttackSurfaceDriftEvent[];
  counts: DriftCounts;
  baselines: TargetBaselineRecord[];
  targets: TargetSummaryRef[];
  loading: boolean;
  onRefresh: () => Promise<void>;
  onEventsChange: (next: {
    events: AttackSurfaceDriftEvent[];
    counts: DriftCounts;
    baselines?: TargetBaselineRecord[];
  }) => void;
  onSendToSoarSandbox?: (payload: DriftSoarSandboxPayload) => void;
  onNavigateTab?: (tabId: string) => void;
}

function severityTextClass(sev: DriftSeverity): string {
  switch (sev) {
    case 'Critical':
      return 'text-rose-600 dark:text-rose-400';
    case 'High':
      return 'text-orange-600 dark:text-orange-400';
    case 'Medium':
      return 'text-amber-600 dark:text-amber-400';
    default:
      return 'text-sky-600 dark:text-sky-400';
  }
}

function statusLabel(status: DriftStatus): { text: string; cls: string } {
  switch (status) {
    case 'open':
      return { text: 'Open Drift', cls: 'text-rose-600 dark:text-rose-400' };
    case 'acknowledged':
      return { text: 'Acknowledged', cls: 'text-amber-600 dark:text-amber-400' };
    case 'accepted_baseline':
      return { text: 'Accepted into Baseline', cls: 'text-emerald-600 dark:text-emerald-400' };
    default:
      return { text: 'Resolved', cls: 'text-zinc-500 dark:text-zinc-400' };
  }
}

function fmtTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export default function SecMonDriftMonitorPanel({
  events,
  counts,
  baselines,
  targets,
  loading,
  onRefresh,
  onEventsChange,
  onSendToSoarSandbox,
  onNavigateTab,
}: SecMonDriftMonitorPanelProps) {
  const { authFetch } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const { showToast } = useToast();

  const [statusFilter, setStatusFilter] = useState<'all' | DriftStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | DriftSeverity>('all');
  const [simScenario, setSimScenario] = useState<'new_rdp_cve' | 'exposed_db_port' | 'tls_regression'>('new_rdp_cve');
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const baselineMap = useMemo(() => {
    const map = new Map<string, TargetBaselineRecord>();
    for (const b of baselines) map.set(b.targetId, b);
    return map;
  }, [baselines]);

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (statusFilter !== 'all' && ev.status !== statusFilter) return false;
      if (severityFilter !== 'all' && ev.severity !== severityFilter) return false;
      return true;
    });
  }, [events, statusFilter, severityFilter]);

  const totalSoarQueued = useMemo(
    () => events.reduce((acc, ev) => acc + (ev.soarQueueIds?.length || 0), 0),
    [events]
  );

  const totalCasesLinked = useMemo(
    () => events.filter((ev) => Boolean(ev.socCaseId)).length,
    [events]
  );

  const handleSimulateDrift = async () => {
    setBusyKey('simulate');
    try {
      const resp = await authFetch('/api/secmon/drift/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: simScenario }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to simulate drift.');
      onEventsChange({
        events: data.events || [],
        counts: data.counts || counts,
        baselines: data.baselines || baselines,
      });
      const queuedCount = data.event?.soarQueueIds?.length || 0;
      showToast(
        `Drift alert logged and forwarded to SIEM${queuedCount > 0 ? ` + ${queuedCount} SOAR approval item(s)` : ''}.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to simulate drift event.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleUpdateStatus = async (ev: AttackSurfaceDriftEvent, nextStatus: DriftStatus) => {
    setBusyKey(`${nextStatus}-${ev.id}`);
    try {
      const resp = await authFetch(`/api/secmon/drift/${encodeURIComponent(ev.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus, targetId: ev.targetId }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update drift event.');
      onEventsChange({
        events: data.events || [],
        counts: data.counts || counts,
        baselines: data.baselines || baselines,
      });
      showToast(
        nextStatus === 'accepted_baseline'
          ? `Accepted drift and updated baseline for ${ev.targetLabel}.`
          : `Marked drift event as ${nextStatus.replace(/_/g, ' ')}.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to update drift status.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handlePromoteCase = async (ev: AttackSurfaceDriftEvent) => {
    setBusyKey(`case-${ev.id}`);
    try {
      const resp = await authFetch(`/api/secmon/drift/${encodeURIComponent(ev.id)}/promote-case`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to open SOC case.');
      onEventsChange({
        events: data.events || [],
        counts: data.counts || counts,
      });
      showToast(
        data.alreadyLinked
          ? `Already linked to SOC case ${data.caseNumber || data.caseId}.`
          : `Opened SOC case ${data.caseNumber || data.caseId} with full drift evidence.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to promote drift to SOC case.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteDrift = async (ev: AttackSurfaceDriftEvent) => {
    setBusyKey(`del-${ev.id}`);
    try {
      const resp = await authFetch(`/api/secmon/drift/${encodeURIComponent(ev.id)}`, {
        method: 'DELETE',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to delete drift event.');
      onEventsChange({
        events: data.events || [],
        counts: data.counts || counts,
      });
      showToast('Removed drift event.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete drift event.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handlePinBaseline = async (target: TargetSummaryRef) => {
    setBusyKey(`pin-${target.id}`);
    try {
      const resp = await authFetch(`/api/secmon/targets/${encodeURIComponent(target.id)}/baseline`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to pin baseline.');
      onEventsChange({
        events,
        counts,
        baselines: data.baselines || baselines,
      });
      showToast(`Pinned latest scan as known-good baseline for ${target.label}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to pin baseline.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* KPI Summary Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Open Drift Alerts</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {counts.open}
            </span>
            <span className="text-xs font-mono text-rose-600 dark:text-rose-400">
              {counts.criticalOpen} critical
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Targets Baselined</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {baselines.length}
            </span>
            <span className="text-xs text-zinc-500">of {targets.length} monitored</span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">SOAR Approvals Queued</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {totalSoarQueued}
            </span>
            <span className="text-xs text-zinc-500">approve-first guard</span>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4">
          <div className="text-xs font-medium text-zinc-500">Linked SOC Cases</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
              {totalCasesLinked}
            </span>
            <span className="text-xs text-zinc-500">{counts.acceptedBaseline} baseline updates</span>
          </div>
        </div>
      </div>

      {/* Pipeline Controls: Filter Bar + Controlled Drift Test */}
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              Attack Surface Drift Feed
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              Every completed target scan is diffed against its pinned baseline. New ports, CVEs, or TLS regressions automatically emit SIEM logs and queue approve-first SOAR playbooks.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <select
              aria-label="Drift test scenario"
              value={simScenario}
              onChange={(e) => setSimScenario(e.target.value as typeof simScenario)}
              className="px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
            >
              <option value="new_rdp_cve">Simulate: New RDP/SSH + CVE-2024-6387</option>
              <option value="exposed_db_port">Simulate: Exposed Redis/Postgres + CVE-2022-0543</option>
              <option value="tls_regression">Simulate: TLS Downgrade + Port 8080</option>
            </select>

            <button
              type="button"
              data-testid="simulate-drift-btn"
              disabled={busyKey !== null}
              onClick={() => void handleSimulateDrift()}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
            >
              {busyKey === 'simulate' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
              Simulate Drift
            </button>

            <button
              type="button"
              onClick={() => void onRefresh()}
              disabled={loading}
              title="Refresh drift feed"
              className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>
          </div>
        </div>

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-zinc-200 dark:border-zinc-800">
          <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
            {(
              [
                { id: 'all', label: `All (${counts.total})` },
                { id: 'open', label: `Open (${counts.open})` },
                { id: 'acknowledged', label: `Acknowledged (${counts.acknowledged})` },
                { id: 'accepted_baseline', label: `Accepted (${counts.acceptedBaseline})` },
                { id: 'resolved', label: `Resolved (${counts.resolved})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors',
                  statusFilter === tab.id
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                )}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
            {(['all', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors',
                  severityFilter === sev
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                )}
              >
                {sev === 'all' ? 'All Severities' : sev}
              </button>
            ))}
          </div>
        </div>

        {/* Drift Events List */}
        {filteredEvents.length === 0 ? (
          <div className="py-10 text-center space-y-2 border-t border-zinc-200 dark:border-zinc-800">
            <ShieldCheck size={24} className="mx-auto text-emerald-500" />
            <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              No Attack Surface Drift Matching Current Filter
            </div>
            <p className="text-xs text-zinc-500 max-w-md mx-auto">
              The first completed scan on any monitored target automatically captures its baseline. Subsequent scans flag new open ports, CVEs, or TLS regressions here, or you can run a simulated drift above to verify your SIEM and SOAR pipeline.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-zinc-200 dark:divide-zinc-800 border-t border-zinc-200 dark:border-zinc-800">
            {filteredEvents.map((ev) => {
              const st = statusLabel(ev.status);
              const isBusy = busyKey !== null && busyKey.endsWith(`-${ev.id}`);

              return (
                <div key={ev.id} className="py-4 space-y-3">
                  {/* Top Title + Clean Unboxed Metadata */}
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 text-xs">
                        <span className={clsx('font-semibold', severityTextClass(ev.severity))}>
                          {ev.severity}
                        </span>
                        <span aria-hidden="true" className="text-zinc-400">·</span>
                        <span className={clsx('font-medium', st.cls)}>{st.text}</span>
                        <span aria-hidden="true" className="text-zinc-400">·</span>
                        <span className="font-mono text-zinc-500">{ev.targetHostname}</span>
                        {ev.resolvedIp && (
                          <>
                            <span aria-hidden="true" className="text-zinc-400">·</span>
                            <button
                              type="button"
                              onClick={() => inspectIp(ev.resolvedIp!)}
                              className="font-mono text-sky-600 dark:text-sky-400 hover:underline inline-flex items-center gap-1"
                              title="Open unified IP quick-inspect drawer"
                            >
                              <Crosshair size={11} />
                              {ev.resolvedIp}
                            </button>
                          </>
                        )}
                      </div>

                      <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 leading-snug">
                        {ev.title}
                      </h4>

                      <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                        {ev.summary}
                      </p>

                      {/* Clean Downstream Integration Trail */}
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-zinc-500 pt-0.5">
                        <span>{ev.mitreTactic}</span>
                        <span aria-hidden="true">·</span>
                        <span>Last seen {fmtTimestamp(ev.lastSeenAt)}</span>
                        {ev.occurrences > 1 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">{ev.occurrences} occurrences</span>
                          </>
                        )}
                        <span aria-hidden="true">·</span>
                        {ev.siemIngested ? (
                          <button
                            type="button"
                            onClick={() => onNavigateTab?.('syslogsiem')}
                            className="text-emerald-600 dark:text-emerald-400 hover:underline inline-flex items-center gap-0.5 font-medium"
                          >
                            SIEM Logged{ev.siemEventId ? ` #${ev.siemEventId}` : ''}
                            <ArrowUpRight size={11} />
                          </button>
                        ) : (
                          <span>SIEM pending</span>
                        )}
                        <span aria-hidden="true">·</span>
                        {ev.soarQueueIds.length > 0 ? (
                          <button
                            type="button"
                            onClick={() => onNavigateTab?.('soarhub')}
                            className="text-amber-600 dark:text-amber-400 hover:underline inline-flex items-center gap-0.5 font-medium"
                          >
                            SOAR Queue: {ev.soarQueueIds.length} matched
                            <ArrowUpRight size={11} />
                          </button>
                        ) : (
                          <span>0 SOAR playbooks matched</span>
                        )}
                        {ev.socCaseId && (
                          <>
                            <span aria-hidden="true">·</span>
                            <button
                              type="button"
                              onClick={() => onNavigateTab?.('soccases')}
                              className="text-sky-600 dark:text-sky-400 hover:underline inline-flex items-center gap-0.5 font-semibold font-mono"
                            >
                              {ev.socCaseNumber || ev.socCaseId}
                              <ArrowUpRight size={11} />
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* Action Controls */}
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {onSendToSoarSandbox && (
                        <button
                          type="button"
                          onClick={() => onSendToSoarSandbox(ev.soarPayload)}
                          className="px-3 py-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                        >
                          <FlaskConical size={12} />
                          Test in SOAR Sandbox
                        </button>
                      )}

                      {!ev.socCaseId ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handlePromoteCase(ev)}
                          className="px-3 py-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 hover:bg-sky-500/20 text-sky-700 dark:text-sky-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 transition-colors"
                        >
                          {busyKey === `case-${ev.id}` ? (
                            <Loader2 size={12} className="animate-spin" />
                          ) : (
                            <Briefcase size={12} />
                          )}
                          Promote to Case
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onNavigateTab?.('soccases')}
                          className="px-3 py-1.5 rounded-lg border border-sky-500/35 text-sky-700 dark:text-sky-300 hover:bg-sky-500/10 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                        >
                          <ExternalLink size={12} />
                          Open {ev.socCaseNumber || 'Case'}
                        </button>
                      )}

                      {ev.status !== 'accepted_baseline' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleUpdateStatus(ev, 'accepted_baseline')}
                          className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 transition-colors"
                          title="Accept current target exposure into the known-good baseline"
                        >
                          <BookmarkCheck size={12} />
                          Accept Baseline
                        </button>
                      )}

                      {ev.status === 'open' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleUpdateStatus(ev, 'acknowledged')}
                          className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50 transition-colors"
                        >
                          <CheckCircle2 size={12} />
                          Acknowledge
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleDeleteDrift(ev)}
                        title="Delete drift event"
                        className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10 transition-colors disabled:opacity-50"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>

                  {/* Structured Diff Details Grid */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1 text-xs">
                    {(ev.diff.newOpenPorts.length > 0 || ev.diff.closedPorts.length > 0) && (
                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 p-3 space-y-1.5">
                        <div className="font-semibold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
                          <GitCompareArrows size={12} className="text-rose-500" />
                          Port Exposure Diff
                        </div>
                        <div className="space-y-1 font-mono text-[11px]">
                          {ev.diff.newOpenPorts.map((p) => (
                            <div key={`new-${p.port}`} className="text-rose-600 dark:text-rose-400">
                              + TCP/{p.port} {p.service} ({p.risk})
                              {p.banner ? ` · ${p.banner.slice(0, 42)}` : ''}
                            </div>
                          ))}
                          {ev.diff.closedPorts.map((p) => (
                            <div key={`closed-${p.port}`} className="text-zinc-500">
                              - TCP/{p.port} {p.service} (closed)
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {ev.diff.newCves.length > 0 && (
                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 p-3 space-y-1.5">
                        <div className="font-semibold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
                          <ShieldAlert size={12} className="text-orange-500" />
                          New CVE Advisories
                        </div>
                        <div className="space-y-1 text-[11px]">
                          {ev.diff.newCves.map((c) => (
                            <div key={c.cveId} className="space-y-0.5">
                              <div className="font-mono font-semibold text-orange-600 dark:text-orange-400">
                                + {c.cveId} · {c.severity}
                                {c.cvssScore !== null ? ` (CVSS ${c.cvssScore.toFixed(1)})` : ''}
                              </div>
                              <div className="text-zinc-500 line-clamp-2">{c.summary}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {(ev.diff.newVulnerabilities.length > 0 || ev.diff.tlsRegressions.length > 0) && (
                      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/40 p-3 space-y-1.5">
                        <div className="font-semibold text-zinc-700 dark:text-zinc-300">
                          Posture &amp; TLS Regressions
                        </div>
                        <div className="space-y-1 text-[11px]">
                          {ev.diff.newVulnerabilities.map((v) => (
                            <div key={v.id} className="text-amber-700 dark:text-amber-300">
                              + {v.title} ({v.severity})
                            </div>
                          ))}
                          {ev.diff.tlsRegressions.map((msg, i) => (
                            <div key={`tls-${i}`} className="text-rose-600 dark:text-rose-400">
                              ! {msg}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Pinned Target Baselines Table */}
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
        <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              Known-Good Asset Baselines
            </h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Expected open ports, CVE inventory, and TLS posture pinned per monitored target.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-zinc-500">
            {baselines.length} / {targets.length} pinned
          </span>
        </div>

        {targets.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-zinc-500">
            Add monitored IP or URL targets in the Monitored Targets view to establish baselines automatically.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 bg-zinc-50/70 dark:bg-zinc-950/40">
                  <th className="px-4 py-2.5 font-medium">Target</th>
                  <th className="px-4 py-2.5 font-medium">Baseline Open Ports</th>
                  <th className="px-4 py-2.5 font-medium">Baseline CVEs</th>
                  <th className="px-4 py-2.5 font-medium">TLS Posture</th>
                  <th className="px-4 py-2.5 font-medium">Last Pinned</th>
                  <th className="px-4 py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {targets.map((t) => {
                  const base = baselineMap.get(t.id);
                  const pinning = busyKey === `pin-${t.id}`;
                  return (
                    <tr key={t.id} className="hover:bg-zinc-50/60 dark:hover:bg-zinc-800/30">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-zinc-900 dark:text-zinc-100">{t.label}</div>
                        <div className="font-mono text-[11px] text-zinc-500">{t.value}</div>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-zinc-700 dark:text-zinc-300">
                        {base
                          ? base.openPorts.length > 0
                            ? base.openPorts.slice(0, 6).map((p) => `${p.port}/${p.service}`).join(', ') +
                              (base.openPorts.length > 6 ? ` +${base.openPorts.length - 6}` : '')
                            : '0 open ports'
                          : 'Awaiting first scan'}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-zinc-700 dark:text-zinc-300">
                        {base ? `${base.cveIds.length} CVE(s)` : '—'}
                      </td>
                      <td className="px-4 py-3 text-zinc-600 dark:text-zinc-400">
                        {base
                          ? base.tlsProtocol
                            ? `${base.tlsProtocol} · ${base.tlsAuthorized ? 'Trusted' : 'Untrusted'}`
                            : 'No TLS'
                          : '—'}
                      </td>
                      <td className="px-4 py-3 text-zinc-500">
                        {base ? (
                          <div>
                            <div>{fmtTimestamp(base.updatedAt)}</div>
                            <div className="text-[11px] text-zinc-400">{base.pinnedBy}</div>
                          </div>
                        ) : (
                          'Not pinned'
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          disabled={!t.hasLatestScan || pinning}
                          onClick={() => void handlePinBaseline(t)}
                          className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-40 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                          title={
                            t.hasLatestScan
                              ? 'Pin the most recent scan result as this target’s known-good baseline'
                              : 'Run a scan first before pinning a baseline'
                          }
                        >
                          {pinning ? <Loader2 size={12} className="animate-spin" /> : <BookmarkCheck size={12} />}
                          {base ? 'Re-Pin Latest' : 'Pin Baseline'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
