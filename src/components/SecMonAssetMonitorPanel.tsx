import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Globe,
  Server,
  Plus,
  Trash2,
  RefreshCw,
  Play,
  Pause,
  Clock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Database,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Loader2,
  Crosshair,
  AlertTriangle,
  CheckCircle2,
  Lock,
  Layers,
  GitCompareArrows,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import { useToast } from './Toast';
import SecMonTargetProgressVisual, {
  type PortScanMode,
  type ScanStepProgress,
  type TargetScanProgress,
} from './SecMonTargetProgressVisual';
import SecMonDriftMonitorPanel, {
  type AttackSurfaceDriftEvent,
  type DriftCounts,
  type DriftSoarSandboxPayload,
  type TargetBaselineRecord,
} from './SecMonDriftMonitorPanel';

type MonitorTargetType = 'ip' | 'url';
type MonitorMode = 'realtime' | 'interval';
type FindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

interface ActivePortFinding {
  port: number;
  service: string;
  status: 'open' | 'closed' | 'filtered';
  latencyMs: number;
  risk: 'Critical' | 'High' | 'Medium' | 'Low';
  banner: string | null;
}

interface DefensiveVulnerabilityFinding {
  id: string;
  title: string;
  severity: FindingSeverity;
  category: string;
  description: string;
  evidence: string;
  remediation: string;
}

interface CveAdvisoryFinding {
  cveId: string;
  product: string;
  severity: FindingSeverity;
  cvssScore: number | null;
  published: string | null;
  summary: string;
  remediation: string;
  referenceUrl: string;
}

interface TargetScanResult {
  scanId: string;
  targetId: string;
  scannedAt: string;
  durationMs: number;
  resolvedIp: string | null;
  reachable: boolean;
  error: string | null;
  portScanMode?: PortScanMode;
  portsScannedCount?: number;
  cancelled?: boolean;
  stepsSummary?: ScanStepProgress[];
  activePorts: ActivePortFinding[];
  vulnerabilities: DefensiveVulnerabilityFinding[];
  cves: CveAdvisoryFinding[];
  detectedTechnologies: string[];
  httpSummary: {
    url: string;
    statusCode: number | null;
    responseTimeMs: number | null;
    serverHeader: string | null;
    poweredByHeader: string | null;
    redirectLocation: string | null;
  } | null;
  tlsSummary: {
    enabled: boolean;
    protocol: string | null;
    authorized: boolean;
    subjectCn: string | null;
    issuer: string | null;
    validTo: string | null;
    daysRemaining: number | null;
  } | null;
  counts: {
    openPorts: number;
    highRiskPorts: number;
    vulnerabilities: number;
    criticalOrHighVulns: number;
    cves: number;
  };
}

interface MonitoredTargetRecord {
  id: string;
  targetType: MonitorTargetType;
  value: string;
  hostname: string;
  label: string;
  enabled: boolean;
  monitorMode: MonitorMode;
  intervalSeconds: number;
  portScanMode: PortScanMode;
  ports: number[];
  enablePortScan: boolean;
  enableVulnScan: boolean;
  enableCveScan: boolean;
  createdAt: string;
  lastScannedAt: string | null;
  nextScanAt: string | null;
  lastStatus: 'idle' | 'scanning' | 'ok' | 'warning' | 'critical' | 'error';
  latestResult: TargetScanResult | null;
  scanProgress?: TargetScanProgress | null;
}

const INTERVAL_PRESETS = [
  { label: '1m', seconds: 60 },
  { label: '5m', seconds: 300 },
  { label: '15m', seconds: 900 },
  { label: '30m', seconds: 1800 },
  { label: '1h', seconds: 3600 },
];

function formatInterval(sec: number): string {
  if (sec < 60) return `${sec}s`;
  if (sec % 3600 === 0) return `${sec / 3600}h`;
  if (sec % 60 === 0) return `${sec / 60}m`;
  return `${Math.floor(sec / 60)}m ${sec % 60}s`;
}

function formatTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function sevStyle(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'bg-rose-500/15 text-rose-500 dark:text-rose-400 border-rose-500/35';
  if (s === 'high') return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/35';
  if (s === 'medium') return 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/35';
  if (s === 'low') return 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/35';
  return 'bg-zinc-500/15 text-zinc-500 border-zinc-500/30';
}

function isSafeHttpsUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

interface SecMonAssetMonitorPanelProps {
  onSendToSoarSandbox?: (payload: DriftSoarSandboxPayload) => void;
  onNavigateTab?: (tabId: string) => void;
}

export default function SecMonAssetMonitorPanel({
  onSendToSoarSandbox,
  onNavigateTab,
}: SecMonAssetMonitorPanelProps = {}) {
  const { authFetch } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const { showToast } = useToast();

  const [activeView, setActiveView] = useState<'targets' | 'drift'>('targets');
  const [targets, setTargets] = useState<MonitoredTargetRecord[]>([]);
  const [liveProgressById, setLiveProgressById] = useState<Record<string, TargetScanProgress>>({});
  const [loading, setLoading] = useState(true);
  const [driftLoading, setDriftLoading] = useState(true);
  const [driftEvents, setDriftEvents] = useState<AttackSurfaceDriftEvent[]>([]);
  const [driftCounts, setDriftCounts] = useState<DriftCounts>({
    open: 0,
    criticalOpen: 0,
    acknowledged: 0,
    acceptedBaseline: 0,
    resolved: 0,
    total: 0,
  });
  const [baselines, setBaselines] = useState<TargetBaselineRecord[]>([]);
  const [sseLive, setSseLive] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  // Add Targets Form
  const [targetsInput, setTargetsInput] = useState('');
  const [labelInput, setLabelInput] = useState('');
  const [monitorMode, setMonitorMode] = useState<MonitorMode>('interval');
  const [intervalValue, setIntervalValue] = useState('5');
  const [intervalUnit, setIntervalUnit] = useState<'seconds' | 'minutes'>('minutes');
  const [portScanMode, setPortScanMode] = useState<PortScanMode>('common');
  const [customPortsText, setCustomPortsText] = useState('21,22,25,53,80,443,3306,3389,5432,6379,8080,8443');
  const [enablePortScan, setEnablePortScan] = useState(true);
  const [enableVulnScan, setEnableVulnScan] = useState(true);
  const [enableCveScan, setEnableCveScan] = useState(true);
  const [showAdvancedAdd, setShowAdvancedAdd] = useState(false);

  // Per-target UI state
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [targetTabs, setTargetTabs] = useState<Record<string, 'ports' | 'vulns' | 'cves'>>({});
  const [showClosedPorts, setShowClosedPorts] = useState<Record<string, boolean>>({});
  const [editingIntervalId, setEditingIntervalId] = useState<string | null>(null);
  const [editingIntervalSec, setEditingIntervalSec] = useState<string>('300');

  const loadTargets = useCallback(async () => {
    try {
      const resp = await fetch('/api/secmon/targets');
      if (!resp.ok) return;
      const data = await resp.json();
      const loaded: MonitoredTargetRecord[] = Array.isArray(data.targets) ? data.targets : [];
      setTargets(loaded);
      setLiveProgressById((prev) => {
        const next = { ...prev };
        for (const t of loaded) {
          if (t.scanProgress && t.scanProgress.phase === 'running') {
            next[t.id] = t.scanProgress;
          } else if (t.lastStatus !== 'scanning') {
            delete next[t.id];
          }
        }
        return next;
      });
    } catch {
      // ignore transient poll error
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDrift = useCallback(async () => {
    setDriftLoading(true);
    try {
      const resp = await fetch('/api/secmon/drift');
      if (!resp.ok) return;
      const data = await resp.json();
      setDriftEvents(Array.isArray(data.events) ? data.events : []);
      if (data.counts) setDriftCounts(data.counts);
      setBaselines(Array.isArray(data.baselines) ? data.baselines : []);
    } catch {
      // ignore transient error
    } finally {
      setDriftLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTargets();
    void loadDrift();

    const es = new EventSource('/api/secmon/targets/stream');
    es.addEventListener('connected', () => setSseLive(true));
    es.addEventListener('target_scan_started', (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        if (d?.targetId) {
          setTargets((prev) =>
            prev.map((t) => (t.id === d.targetId ? { ...t, lastStatus: 'scanning' } : t))
          );
        }
      } catch {
        // ignore
      }
    });
    es.addEventListener('target_scan_progress', (ev) => {
      try {
        const prog = JSON.parse((ev as MessageEvent).data) as TargetScanProgress;
        if (prog?.targetId) {
          setLiveProgressById((prev) => ({ ...prev, [prog.targetId]: prog }));
          if (prog.phase === 'running') {
            setTargets((prev) =>
              prev.map((t) => (t.id === prog.targetId ? { ...t, lastStatus: 'scanning' } : t))
            );
          }
        }
      } catch {
        // ignore
      }
    });
    es.addEventListener('target_scan_complete', (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        if (d?.target) {
          setTargets((prev) => {
            const exists = prev.some((t) => t.id === d.target.id);
            if (!exists) return [d.target, ...prev];
            return prev.map((t) => (t.id === d.target.id ? d.target : t));
          });
          setLiveProgressById((prev) => {
            if (!prev[d.target.id]) return prev;
            const next = { ...prev };
            delete next[d.target.id];
            return next;
          });
        }
      } catch {
        void loadTargets();
      }
    });
    es.addEventListener('target_drift_detected', (ev) => {
      void loadDrift();
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        if (d?.drift?.title) {
          showToast(
            `${d.drift.severity} Drift Detected: ${d.drift.title}`,
            d.drift.severity === 'Critical' || d.drift.severity === 'High' ? 'warning' : 'info'
          );
        }
      } catch {
        // ignore
      }
    });
    es.addEventListener('targets_updated', () => {
      void loadTargets();
      void loadDrift();
    });
    es.onerror = () => setSseLive(false);

    return () => {
      es.close();
      setSseLive(false);
    };
  }, [loadTargets, loadDrift, showToast]);

  const totals = useMemo(() => {
    let openPorts = 0;
    let vulns = 0;
    let cves = 0;
    let realtimeCount = 0;
    let scanningCount = 0;
    for (const t of targets) {
      if (t.enabled && t.monitorMode === 'realtime') realtimeCount += 1;
      if (t.lastStatus === 'scanning' || liveProgressById[t.id]?.phase === 'running') scanningCount += 1;
      if (t.latestResult) {
        openPorts += t.latestResult.counts.openPorts;
        vulns += t.latestResult.counts.vulnerabilities;
        cves += t.latestResult.counts.cves;
      }
    }
    return { openPorts, vulns, cves, realtimeCount, scanningCount };
  }, [targets, liveProgressById]);

  const parsePortsInput = (raw: string): number[] => {
    return raw
      .split(/[\s,;]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
      .slice(0, 24);
  };

  const handleAddTargets = async (e: React.FormEvent) => {
    e.preventDefault();
    const lines = targetsInput
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (lines.length === 0) {
      showToast('Enter at least one public IP address or HTTP/HTTPS URL.', 'warning');
      return;
    }

    const numericInterval = Math.max(1, Number(intervalValue) || 5);
    const intervalSeconds = Math.max(
      30,
      Math.min(86400, intervalUnit === 'minutes' ? numericInterval * 60 : numericInterval)
    );

    setBusyKey('add');
    try {
      const resp = await authFetch('/api/secmon/targets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targets: lines,
          label: labelInput.trim() || undefined,
          monitorMode,
          intervalSeconds,
          portScanMode,
          ports: portScanMode === 'custom' ? parsePortsInput(customPortsText) : undefined,
          enablePortScan,
          enableVulnScan,
          enableCveScan,
          scanImmediately: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Failed to add targets.');
      }

      setTargets(data.targets || []);
      setTargetsInput('');
      setLabelInput('');
      if (Array.isArray(data.added) && data.added.length > 0) {
        const firstId = data.added[0].id;
        setExpandedIds((prev) => ({ ...prev, [firstId]: true }));
      }
      const skippedMsg =
        Array.isArray(data.skipped) && data.skipped.length > 0
          ? ` (${data.skipped.length} skipped: ${data.skipped[0].reason})`
          : '';
      showToast(
        `Added ${data.added?.length || 0} target(s) and started initial defensive scan${skippedMsg}.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Unable to add monitoring targets.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanTarget = async (id: string) => {
    setBusyKey(`scan-${id}`);
    setTargets((prev) => prev.map((t) => (t.id === id ? { ...t, lastStatus: 'scanning' } : t)));
    try {
      const resp = await authFetch(`/api/secmon/targets/${encodeURIComponent(id)}/scan?async=true`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Target scan failed.');
      if (Array.isArray(data.targets)) setTargets(data.targets);
      if (data.async) {
        showToast('Live scan started — streaming progress step by step.', 'info');
      } else {
        setExpandedIds((prev) => ({ ...prev, [id]: true }));
        showToast('Defensive asset scan completed.', 'success');
      }
    } catch (err: any) {
      showToast(err?.message || 'Target scan failed.', 'error');
      void loadTargets();
    } finally {
      setBusyKey(null);
    }
  };

  const handleCancelScan = async (id: string) => {
    setBusyKey(`cancel-${id}`);
    try {
      const resp = await authFetch(`/api/secmon/targets/${encodeURIComponent(id)}/cancel`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Unable to stop scan.');
      showToast('Stop requested — preserving discovered ports.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to stop scan.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanAll = async () => {
    setBusyKey('scan-all');
    try {
      const resp = await authFetch('/api/secmon/targets/scan-all', { method: 'POST' });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Bulk scan failed.');
      if (Array.isArray(data.targets)) setTargets(data.targets);
      showToast(`Started defensive scans for ${data.scannedCount || 0} enabled target(s).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Bulk scan failed.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handlePatchTarget = async (id: string, patch: Record<string, unknown>, msg?: string) => {
    setBusyKey(`patch-${id}`);
    try {
      const resp = await authFetch(`/api/secmon/targets/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update target.');
      if (Array.isArray(data.targets)) setTargets(data.targets);
      if (msg) showToast(msg, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Update failed.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteTarget = async (t: MonitoredTargetRecord) => {
    setBusyKey(`del-${t.id}`);
    try {
      const resp = await authFetch(`/api/secmon/targets/${encodeURIComponent(t.id)}`, {
        method: 'DELETE',
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to remove target.');
      if (Array.isArray(data.targets)) setTargets(data.targets);
      showToast(`Removed ${t.value} from continuous monitoring.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Remove failed.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-4">
      {/* Sub-view Switcher: Monitored Targets vs Attack Surface Drift & Baselines */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
        <div className="inline-flex items-center gap-1 p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 w-fit">
          <button
            type="button"
            onClick={() => setActiveView('targets')}
            className={clsx(
              'px-3.5 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-2 whitespace-nowrap transition-colors',
              activeView === 'targets'
                ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
            )}
          >
            <Server size={13} />
            <span>Monitored Targets</span>
            <span className="font-mono text-[11px] text-zinc-500">{targets.length}</span>
          </button>
          <button
            type="button"
            data-testid="secmon-drift-tab"
            onClick={() => setActiveView('drift')}
            className={clsx(
              'px-3.5 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-2 whitespace-nowrap transition-colors',
              activeView === 'drift'
                ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
            )}
          >
            <GitCompareArrows size={13} />
            <span>Attack Surface Drift</span>
            {driftCounts.open > 0 && (
              <span className="font-mono text-[11px] font-bold text-rose-600 dark:text-rose-400">
                {driftCounts.open} open
              </span>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
          <span className={sseLive ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-zinc-500'}>
            {sseLive ? 'Live Stream Connected' : 'Connecting Stream...'}
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">{baselines.length} baselined</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">{totals.openPorts} open ports</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">{totals.cves} CVEs</span>
        </div>
      </div>

      {activeView === 'drift' ? (
        <SecMonDriftMonitorPanel
          events={driftEvents}
          counts={driftCounts}
          baselines={baselines}
          targets={targets.map((t) => ({
            id: t.id,
            label: t.label,
            value: t.value,
            hostname: t.hostname,
            hasLatestScan: Boolean(t.latestResult),
          }))}
          loading={driftLoading}
          onRefresh={loadDrift}
          onEventsChange={(next) => {
            setDriftEvents(next.events);
            setDriftCounts(next.counts);
            if (next.baselines) setBaselines(next.baselines);
          }}
          onSendToSoarSandbox={onSendToSoarSandbox}
          onNavigateTab={onNavigateTab}
        />
      ) : (
        <>
          {/* Live Action Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
              <span className="font-mono tabular-nums">
                {targets.length} target{targets.length === 1 ? '' : 's'} ({totals.realtimeCount} real-time)
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{totals.vulns} posture findings</span>
              {driftCounts.open > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => setActiveView('drift')}
                    className="font-semibold text-rose-600 dark:text-rose-400 hover:underline"
                  >
                    {driftCounts.open} open drift alert{driftCounts.open === 1 ? '' : 's'}
                  </button>
                </>
              )}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={busyKey !== null || targets.length === 0}
                onClick={() => void handleScanAll()}
                className="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
              >
                {busyKey === 'scan-all' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                Scan All Enabled
              </button>
              <button
                type="button"
                onClick={() => void loadTargets()}
                className="p-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                title="Refresh monitored targets"
              >
                <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              </button>
            </div>
          </div>

          {/* Add Multiple IPs & URLs Form */}
          <form
            onSubmit={handleAddTargets}
            className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 p-4 space-y-3"
          >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-6 space-y-1">
            <label className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
              IP Addresses &amp; URLs (one per line or comma-separated)
            </label>
            <textarea
              rows={2}
              value={targetsInput}
              onChange={(e) => setTargetsInput(e.target.value)}
              placeholder={'https://example.com\n1.1.1.1\nhttps://api.yourdomain.org'}
              className="w-full px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
            />
          </div>

          <div className="lg:col-span-6 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                Monitoring Cadence
              </span>
              <div className="inline-flex rounded-xl border border-zinc-200 dark:border-zinc-700 overflow-hidden bg-white dark:bg-zinc-900">
                <button
                  type="button"
                  onClick={() => setMonitorMode('realtime')}
                  className={clsx(
                    'px-3 py-1 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors',
                    monitorMode === 'realtime'
                      ? 'bg-emerald-600 text-white'
                      : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                  )}
                >
                  <Radio size={11} /> Real-Time (20s)
                </button>
                <button
                  type="button"
                  onClick={() => setMonitorMode('interval')}
                  className={clsx(
                    'px-3 py-1 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors',
                    monitorMode === 'interval'
                      ? 'bg-sky-600 text-white'
                      : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                  )}
                >
                  <Clock size={11} /> Custom Interval
                </button>
              </div>
            </div>

            {monitorMode === 'interval' ? (
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1">
                  {INTERVAL_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setIntervalUnit('minutes');
                        setIntervalValue(String(p.seconds / 60));
                      }}
                      className={clsx(
                        'px-2 py-1 rounded-lg text-[11px] font-mono border transition-colors',
                        intervalUnit === 'minutes' && Number(intervalValue) * 60 === p.seconds
                          ? 'bg-sky-500/15 border-sky-500/40 text-sky-600 dark:text-sky-300 font-bold'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-700 text-zinc-500'
                      )}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="text-[11px] text-zinc-500">Every</span>
                  <input
                    type="number"
                    min={intervalUnit === 'seconds' ? 30 : 1}
                    max={intervalUnit === 'seconds' ? 86400 : 1440}
                    value={intervalValue}
                    onChange={(e) => setIntervalValue(e.target.value)}
                    className="w-16 px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                  />
                  <select
                    value={intervalUnit}
                    onChange={(e) => setIntervalUnit(e.target.value as 'seconds' | 'minutes')}
                    className="px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                  >
                    <option value="seconds">sec</option>
                    <option value="minutes">min</option>
                  </select>
                </div>
              </div>
            ) : (
              <div className="text-[11px] text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border border-emerald-500/25 rounded-lg px-3 py-1.5">
                Real-Time mode automatically re-checks enabled targets every 20 seconds and streams changes live via SSE.
              </div>
            )}

            {/* Scan Modules */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
              <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-700 dark:text-zinc-300">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enablePortScan}
                    onChange={(e) => setEnablePortScan(e.target.checked)}
                    className="rounded border-zinc-400"
                  />
                  Active Ports
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableVulnScan}
                    onChange={(e) => setEnableVulnScan(e.target.checked)}
                    className="rounded border-zinc-400"
                  />
                  Vulnerability Posture
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableCveScan}
                    onChange={(e) => setEnableCveScan(e.target.checked)}
                    className="rounded border-zinc-400"
                  />
                  CVE Scan
                </label>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowAdvancedAdd((v) => !v)}
                  className="text-[11px] text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 underline whitespace-nowrap"
                >
                  {showAdvancedAdd ? 'Hide Label' : 'Custom Label'}
                </button>
                <button
                  type="submit"
                  disabled={busyKey === 'add'}
                  className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  {busyKey === 'add' ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                  Add &amp; Monitor
                </button>
              </div>
            </div>

            {/* Active Ports Scope Selector (Common / Custom / All Ports 1-65535) */}
            {enablePortScan && (
              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800">
                <span className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400">
                  Active Ports Scope
                </span>
                <div
                  role="group"
                  aria-label="Active Ports scan scope"
                  className="inline-flex rounded-xl border border-zinc-200 dark:border-zinc-700 overflow-hidden bg-white dark:bg-zinc-900"
                >
                  <button
                    type="button"
                    data-testid="port-scope-common"
                    onClick={() => setPortScanMode('common')}
                    className={clsx(
                      'px-2.5 py-1 text-[11px] font-semibold whitespace-nowrap transition-colors',
                      portScanMode === 'common'
                        ? 'bg-emerald-600 text-white'
                        : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                    )}
                  >
                    Common (16)
                  </button>
                  <button
                    type="button"
                    data-testid="port-scope-custom"
                    onClick={() => setPortScanMode('custom')}
                    className={clsx(
                      'px-2.5 py-1 text-[11px] font-semibold whitespace-nowrap border-x border-zinc-200 dark:border-zinc-700 transition-colors',
                      portScanMode === 'custom'
                        ? 'bg-sky-600 text-white'
                        : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                    )}
                  >
                    Custom List
                  </button>
                  <button
                    type="button"
                    data-testid="port-scope-all"
                    onClick={() => setPortScanMode('all')}
                    className={clsx(
                      'px-2.5 py-1 text-[11px] font-semibold whitespace-nowrap transition-colors',
                      portScanMode === 'all'
                        ? 'bg-amber-600 text-white'
                        : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                    )}
                  >
                    All Ports (1–65,535)
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Conditional Custom Port List or All Ports Info */}
        {enablePortScan && portScanMode === 'custom' && (
          <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800">
            <label className="block text-[11px] text-zinc-500 mb-1">
              Custom TCP Ports (comma-separated, up to 24 ports)
            </label>
            <input
              type="text"
              value={customPortsText}
              onChange={(e) => setCustomPortsText(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
            />
          </div>
        )}

        {enablePortScan && portScanMode === 'all' && (
          <div className="text-[11px] text-amber-700 dark:text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg px-3 py-1.5">
            All Ports mode sweeps TCP ports 1–65,535 (common &amp; well-known ports first) with bounded concurrency, live step-by-step progress streaming, and on-demand Stop Scan support. Background re-sweeps run at most once every 10 minutes.
          </div>
        )}

        {showAdvancedAdd && (
          <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800">
            <label className="block text-[11px] text-zinc-500 mb-1">Custom Label (single target only)</label>
            <input
              type="text"
              value={labelInput}
              onChange={(e) => setLabelInput(e.target.value)}
              placeholder="e.g., Production Web Gateway"
              className="w-full max-w-md px-3 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
            />
          </div>
        )}

        <div className="text-[11px] text-zinc-500 flex items-center gap-1.5">
          <Lock size={11} className="text-emerald-500 shrink-0" />
          <span>
            Defensive passive monitoring only (TCP connectivity, TLS &amp; HTTP security header posture, and banner-to-NVD CVE advisories with remediation guidance). Private/metadata ranges are automatically blocked.
          </span>
        </div>
      </form>

      {/* Monitored Targets List */}
      {loading ? (
        <div className="py-10 flex items-center justify-center gap-2 text-xs text-zinc-500">
          <Loader2 size={16} className="animate-spin text-emerald-500" />
          Loading monitored IP and URL targets...
        </div>
      ) : targets.length === 0 ? (
        <div className="rounded-xl border border-dashed border-zinc-300 dark:border-zinc-700 p-8 text-center space-y-1.5">
          <Layers size={24} className="mx-auto text-zinc-400" />
          <div className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
            No IP addresses or URLs in continuous monitoring yet
          </div>
          <p className="text-xs text-zinc-500 max-w-md mx-auto">
            Add one or more public IPs or URLs above to continuously monitor active ports, defensive security posture, and correlated NVD CVE advisories in real time or on a custom schedule.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {targets.map((target) => {
            const expanded = Boolean(expandedIds[target.id]);
            const activeTab = targetTabs[target.id] || 'ports';
            const res = target.latestResult;
            const openPorts = res?.activePorts.filter((p) => p.status === 'open') || [];
            const displayedPorts = showClosedPorts[target.id] ? res?.activePorts || [] : openPorts;

            return (
              <div
                key={target.id}
                className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 overflow-hidden"
              >
                {/* Target Header Row */}
                <div className="p-3.5 sm:p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={clsx(
                          'w-2.5 h-2.5 rounded-full shrink-0',
                          target.lastStatus === 'scanning' && 'bg-sky-500 animate-ping',
                          target.lastStatus === 'critical' && 'bg-rose-500',
                          target.lastStatus === 'warning' && 'bg-amber-500',
                          target.lastStatus === 'ok' && 'bg-emerald-500',
                          target.lastStatus === 'error' && 'bg-rose-400',
                          target.lastStatus === 'idle' && 'bg-zinc-400'
                        )}
                      />
                      <span
                        className={clsx(
                          'text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border',
                          target.targetType === 'url'
                            ? 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/30'
                            : 'bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/30'
                        )}
                      >
                        {target.targetType}
                      </span>
                      <button
                        type="button"
                        onClick={() => setExpandedIds((prev) => ({ ...prev, [target.id]: !prev[target.id] }))}
                        className="font-mono text-xs sm:text-sm font-bold text-zinc-900 dark:text-zinc-100 hover:text-emerald-500 truncate"
                      >
                        {target.value}
                      </button>
                      {target.label && target.label !== target.hostname && (
                        <span className="text-xs text-zinc-500">({target.label})</span>
                      )}
                      {res?.resolvedIp && (
                        <button
                          type="button"
                          onClick={() => inspectIp(res.resolvedIp!, `Continuous Monitor: ${target.value}`)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/15 hover:text-emerald-500 text-[11px] font-mono text-zinc-600 dark:text-zinc-300"
                          title="Open Unified IP Quick-Inspect Drawer"
                        >
                          <Crosshair size={10} />
                          {res.resolvedIp}
                        </button>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-500">
                      <span className="inline-flex items-center gap-1 font-semibold text-zinc-700 dark:text-zinc-300">
                        {target.monitorMode === 'realtime' ? (
                          <>
                            <Radio size={11} className="text-emerald-500" /> Real-Time (20s)
                          </>
                        ) : (
                          <>
                            <Clock size={11} className="text-sky-500" /> Every {formatInterval(target.intervalSeconds)}
                          </>
                        )}
                      </span>
                      <span>·</span>
                      <span>Last scan: {formatTime(target.lastScannedAt)}</span>
                      {res && !res.error && (
                        <>
                          <span>·</span>
                          <span className="font-mono text-emerald-600 dark:text-emerald-400">
                            {res.counts.openPorts} open ports
                          </span>
                          <span>·</span>
                          <span className="font-mono text-amber-600 dark:text-amber-400">
                            {res.counts.vulnerabilities} posture findings
                          </span>
                          <span>·</span>
                          <span className="font-mono text-rose-600 dark:text-rose-400">
                            {res.counts.cves} CVEs
                          </span>
                          {res.httpSummary?.statusCode && (
                            <>
                              <span>·</span>
                              <span className="font-mono">
                                HTTP {res.httpSummary.statusCode} ({res.httpSummary.responseTimeMs}ms)
                              </span>
                            </>
                          )}
                        </>
                      )}
                      {res?.error && <span className="text-rose-500 font-medium">{res.error}</span>}
                    </div>
                  </div>

                  {/* Controls */}
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {/* Per-target Port Scope Switcher */}
                    {target.enablePortScan && (
                      <select
                        aria-label={`Port scan scope for ${target.value}`}
                        disabled={busyKey !== null || target.lastStatus === 'scanning'}
                        value={target.portScanMode || 'common'}
                        onChange={(e) => {
                          const nextMode = e.target.value as PortScanMode;
                          void handlePatchTarget(
                            target.id,
                            { portScanMode: nextMode },
                            `Updated ${target.value} Active Ports scope to ${
                              nextMode === 'all'
                                ? 'All Ports (1–65,535)'
                                : nextMode === 'custom'
                                ? 'Custom List'
                                : 'Common (16)'
                            }.`
                          );
                        }}
                        className="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-800 disabled:opacity-50"
                        title="Select Active Ports scan scope"
                      >
                        <option value="common">Ports: Common (16)</option>
                        <option value="custom">Ports: Custom ({target.ports.length})</option>
                        <option value="all">Ports: All (1–65,535)</option>
                      </select>
                    )}

                    {/* Quick Mode / Interval Editor */}
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() =>
                        void handlePatchTarget(
                          target.id,
                          { monitorMode: target.monitorMode === 'realtime' ? 'interval' : 'realtime' },
                          `Switched ${target.value} to ${target.monitorMode === 'realtime' ? 'Interval' : 'Real-Time'} mode.`
                        )
                      }
                      className="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 whitespace-nowrap"
                      title="Toggle Real-Time vs Interval monitoring"
                    >
                      {target.monitorMode === 'realtime' ? 'Switch to Interval' : 'Go Real-Time'}
                    </button>

                    {target.monitorMode === 'interval' && (
                      editingIntervalId === target.id ? (
                        <div className="inline-flex items-center gap-1">
                          <input
                            type="number"
                            min={30}
                            max={86400}
                            value={editingIntervalSec}
                            onChange={(e) => setEditingIntervalSec(e.target.value)}
                            className="w-16 px-1.5 py-1 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-300 dark:border-zinc-700 text-[11px] font-mono"
                            title="Interval in seconds (min 30s)"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const sec = Math.max(30, Math.min(86400, Number(editingIntervalSec) || 300));
                              setEditingIntervalId(null);
                              void handlePatchTarget(target.id, { intervalSeconds: sec }, `Updated interval to ${formatInterval(sec)}.`);
                            }}
                            className="px-2 py-1 rounded-lg bg-sky-600 text-white text-[10px] font-semibold"
                          >
                            Set(s)
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setEditingIntervalId(target.id);
                            setEditingIntervalSec(String(target.intervalSeconds));
                          }}
                          className="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-mono text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                          title="Edit interval in seconds"
                        >
                          {formatInterval(target.intervalSeconds)}
                        </button>
                      )
                    )}

                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() =>
                        void handlePatchTarget(
                          target.id,
                          { enabled: !target.enabled },
                          `${target.enabled ? 'Paused' : 'Resumed'} monitoring for ${target.value}.`
                        )
                      }
                      className={clsx(
                        'p-1.5 rounded-lg border transition-colors',
                        target.enabled
                          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                          : 'border-zinc-200 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 text-zinc-500'
                      )}
                      title={target.enabled ? 'Pause monitoring' : 'Resume monitoring'}
                    >
                      {target.enabled ? <Pause size={13} /> : <Play size={13} />}
                    </button>

                    <button
                      type="button"
                      disabled={busyKey !== null || target.lastStatus === 'scanning'}
                      onClick={() => void handleScanTarget(target.id)}
                      className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-[11px] font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      {target.lastStatus === 'scanning' || busyKey === `scan-${target.id}` ? (
                        <Loader2 size={12} className="animate-spin" />
                      ) : (
                        <RefreshCw size={12} />
                      )}
                      Scan
                    </button>

                    <button
                      type="button"
                      onClick={() => setExpandedIds((prev) => ({ ...prev, [target.id]: !prev[target.id] }))}
                      className="p-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                      title={expanded ? 'Collapse details' : 'Expand scan findings'}
                    >
                      {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                    </button>

                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void handleDeleteTarget(target)}
                      className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10"
                      title="Remove target"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>

                {/* Advanced Visual Scanning Status & 5-Step Progress Pipeline */}
                <SecMonTargetProgressVisual
                  status={target.lastStatus}
                  enabled={target.enabled}
                  portScanMode={target.portScanMode || 'common'}
                  configuredPortCount={target.ports.length}
                  enablePortScan={target.enablePortScan}
                  enableVulnScan={target.enableVulnScan}
                  enableCveScan={target.enableCveScan}
                  liveProgress={liveProgressById[target.id] || target.scanProgress || null}
                  persistedSteps={res?.stepsSummary}
                  persistedPortsScanned={res?.portsScannedCount ?? res?.activePorts.length}
                  persistedDurationMs={res?.durationMs}
                  persistedOpenPorts={res?.counts.openPorts}
                  persistedCancelled={res?.cancelled}
                  onCancelScan={() => void handleCancelScan(target.id)}
                  cancelling={busyKey === `cancel-${target.id}`}
                />

                {/* Expanded Findings Drawer */}
                {expanded && (
                  <div className="border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/60 p-4 space-y-3">
                    {!res ? (
                      <div className="text-xs text-zinc-500 py-4 text-center">
                        No scan results recorded yet. Click <strong>Scan</strong> to run a defensive check.
                      </div>
                    ) : (
                      <>
                        {/* TLS & Detected Tech Strip */}
                        <div className="flex flex-wrap items-center gap-2 text-[11px]">
                          {res.tlsSummary && (
                            <span
                              className={clsx(
                                'px-2 py-0.5 rounded-md border font-mono',
                                res.tlsSummary.authorized
                                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-rose-500/10 border-rose-500/30 text-rose-500'
                              )}
                            >
                              TLS: {res.tlsSummary.protocol || 'HTTPS'} ·{' '}
                              {res.tlsSummary.authorized ? 'Valid Chain' : 'Untrusted'}
                              {res.tlsSummary.daysRemaining !== null ? ` (${res.tlsSummary.daysRemaining}d left)` : ''}
                            </span>
                          )}
                          {res.detectedTechnologies.map((tech) => (
                            <span
                              key={tech}
                              className="px-2 py-0.5 rounded-md bg-zinc-200/80 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-mono"
                            >
                              Banner: {tech}
                            </span>
                          ))}
                        </div>

                        {/* Inner Tabs */}
                        <div className="flex flex-wrap items-center gap-1.5 border-b border-zinc-200 dark:border-zinc-800 pb-2">
                          {([
                            { id: 'ports', label: `Active Ports (${res.counts.openPorts} open)`, icon: Server },
                            { id: 'vulns', label: `Vulnerability Posture (${res.counts.vulnerabilities})`, icon: ShieldAlert },
                            { id: 'cves', label: `CVE Advisories (${res.counts.cves})`, icon: Database },
                          ] as const).map((t) => {
                            const Icon = t.icon;
                            const isAct = activeTab === t.id;
                            return (
                              <button
                                key={t.id}
                                type="button"
                                onClick={() => setTargetTabs((prev) => ({ ...prev, [target.id]: t.id }))}
                                className={clsx(
                                  'px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 border transition-colors',
                                  isAct
                                    ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                                    : 'border-transparent text-zinc-500 hover:bg-zinc-200/60 dark:hover:bg-zinc-800'
                                )}
                              >
                                <Icon size={13} />
                                {t.label}
                              </button>
                            );
                          })}
                        </div>

                        {/* Tab 1: Active Ports */}
                        {activeTab === 'ports' && (
                          <div className="space-y-2">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
                              <span className="font-mono tabular-nums">
                                Scanned {(res.portsScannedCount ?? res.activePorts.length).toLocaleString()} TCP ports (
                                {res.portScanMode === 'all'
                                  ? 'All Ports 1–65,535'
                                  : res.portScanMode === 'custom'
                                  ? 'Custom List'
                                  : 'Common Ports'}
                                ) in {res.durationMs >= 1000 ? `${(res.durationMs / 1000).toFixed(1)}s` : `${res.durationMs}ms`}
                              </span>
                              {res.portScanMode !== 'all' && (
                                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={Boolean(showClosedPorts[target.id])}
                                    onChange={(e) =>
                                      setShowClosedPorts((prev) => ({ ...prev, [target.id]: e.target.checked }))
                                    }
                                  />
                                  Show closed / filtered ports
                                </label>
                              )}
                            </div>
                            {displayedPorts.length === 0 ? (
                              <div className="text-xs text-zinc-500 py-3">
                                No open TCP ports detected across the scanned port range.
                              </div>
                            ) : (
                              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                                {displayedPorts.map((p) => (
                                  <div
                                    key={p.port}
                                    className={clsx(
                                      'p-2.5 rounded-lg border text-xs space-y-1',
                                      p.status === 'open'
                                        ? 'bg-white dark:bg-zinc-900 border-emerald-500/30'
                                        : 'bg-zinc-100/60 dark:bg-zinc-900/40 border-zinc-200 dark:border-zinc-800 opacity-70'
                                    )}
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">
                                        TCP/{p.port} ({p.service})
                                      </span>
                                      <span
                                        className={clsx(
                                          'text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border',
                                          p.status === 'open'
                                            ? sevStyle(p.risk)
                                            : 'bg-zinc-500/10 text-zinc-500 border-zinc-500/20'
                                        )}
                                      >
                                        {p.status === 'open' ? `OPEN · ${p.risk}` : p.status}
                                      </span>
                                    </div>
                                    <div className="text-[10px] text-zinc-500 flex items-center justify-between">
                                      <span>RTT: {p.latencyMs}ms</span>
                                    </div>
                                    {p.banner && (
                                      <div className="text-[10px] font-mono text-zinc-600 dark:text-zinc-400 truncate" title={p.banner}>
                                        {p.banner}
                                      </div>
                                    )}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}

                        {/* Tab 2: Defensive Vulnerability Posture */}
                        {activeTab === 'vulns' && (
                          <div className="space-y-2">
                            {res.vulnerabilities.length === 0 ? (
                              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                                <CheckCircle2 size={15} />
                                No defensive configuration, TLS, or high-risk port exposure findings detected on this target.
                              </div>
                            ) : (
                              res.vulnerabilities.map((v) => (
                                <div
                                  key={v.id}
                                  className="p-3.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 space-y-1.5"
                                >
                                  <div className="flex items-center justify-between gap-2 flex-wrap">
                                    <div className="flex items-center gap-2">
                                      <span className={clsx('text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border', sevStyle(v.severity))}>
                                        {v.severity}
                                      </span>
                                      <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                                        {v.title}
                                      </span>
                                    </div>
                                    <span className="text-[10px] font-semibold text-zinc-500 uppercase">
                                      {v.category}
                                    </span>
                                  </div>
                                  <p className="text-xs text-zinc-600 dark:text-zinc-400">{v.description}</p>
                                  <div className="text-[11px] font-mono bg-zinc-100 dark:bg-zinc-950 px-2.5 py-1.5 rounded-lg text-zinc-700 dark:text-zinc-300">
                                    Observed Evidence: {v.evidence}
                                  </div>
                                  <div className="text-[11px] text-emerald-700 dark:text-emerald-400 flex items-start gap-1.5 pt-0.5">
                                    <ShieldCheck size={13} className="shrink-0 mt-0.5" />
                                    <span>
                                      <strong>Remediation:</strong> {v.remediation}
                                    </span>
                                  </div>
                                </div>
                              ))
                            )}
                          </div>
                        )}

                        {/* Tab 3: CVE Advisories */}
                        {activeTab === 'cves' && (
                          <div className="space-y-2">
                            {res.cves.length === 0 ? (
                              <div className="p-4 rounded-xl bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-500 flex items-center gap-2">
                                <AlertTriangle size={14} className="text-zinc-400 shrink-0" />
                                <span>
                                  {res.detectedTechnologies.length === 0
                                    ? 'No explicit software version banners were exposed by this target (good security hygiene), so no version-specific CVEs were matched.'
                                    : `No NVD CVE advisories matched detected banners (${res.detectedTechnologies.join(', ')}).`}
                                </span>
                              </div>
                            ) : (
                              res.cves.map((c) => (
                                <div
                                  key={c.cveId}
                                  className="p-3.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 space-y-1.5"
                                >
                                  <div className="flex items-center justify-between gap-2 flex-wrap">
                                    <div className="flex items-center gap-2">
                                      <span className={clsx('text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border', sevStyle(c.severity))}>
                                        {c.severity} {c.cvssScore !== null ? `· CVSS ${c.cvssScore}` : ''}
                                      </span>
                                      <span className="font-mono text-xs font-bold text-zinc-900 dark:text-zinc-100">
                                        {c.cveId}
                                      </span>
                                      <span className="text-[11px] font-mono text-zinc-500">
                                        ({c.product})
                                      </span>
                                    </div>
                                    <div className="flex items-center gap-2">
                                      {c.published && <span className="text-[10px] text-zinc-500">{c.published}</span>}
                                      {isSafeHttpsUrl(c.referenceUrl) && (
                                        <a
                                          href={c.referenceUrl}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="text-[11px] font-semibold text-sky-600 dark:text-sky-400 hover:underline inline-flex items-center gap-1"
                                        >
                                          NVD Advisory <ExternalLink size={11} />
                                        </a>
                                      )}
                                    </div>
                                  </div>
                                  <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{c.summary}</p>
                                  <div className="text-[11px] text-emerald-700 dark:text-emerald-400 flex items-start gap-1.5">
                                    <ShieldCheck size={13} className="shrink-0 mt-0.5" />
                                    <span>
                                      <strong>Recommended Patch Action:</strong> {c.remediation}
                                    </span>
                                  </div>
                                </div>
                              ))
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
        </>
      )}
    </div>
  );
}
