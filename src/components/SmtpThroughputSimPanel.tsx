import React, { useCallback, useEffect, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  Gauge,
  Zap,
  Play,
  Loader2,
  Activity,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Copy,
  Check,
  Download,
  Trash2,
  History,
  Server,
  Sliders,
  TrendingUp,
  Clock,
  Layers,
  ShieldAlert,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import SmtpThroughputHistogramPanel, {
  type SelectedLatencyBinFilter,
} from './SmtpThroughputHistogramPanel';

// ============================================================================
// TYPES
// ============================================================================

type ThroughputRunMode = 'live_mta' | 'policy_simulator';
type LiveProbeDepth = 'banner' | 'ehlo_tls' | 'envelope_rset';
type TrafficPattern = 'steady' | 'ramp_up' | 'spike_burst' | 'wave_blast';
type SmtpSecurityMode = 'starttls' | 'implicit' | 'none';

interface MtaCapacityProfile {
  id: string;
  name: string;
  vendor: string;
  description: string;
  maxConcurrentSessions: number;
  maxConnPerMin: number;
  maxMsgPerMin: number;
  maxMsgsPerConn: number;
  baseLatencyMs: number;
  tlsOverheadMs: number;
  tarpitPenaltyMs: number;
}

interface ThroughputTimelinePoint {
  bucket: number;
  label: string;
  attemptedConns: number;
  acceptedConns: number;
  attemptedMsgs: number;
  deliveredMsgs: number;
  throttled4xx: number;
  rejected5xx: number;
  activeConcurrency: number;
  queueDepth: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  utilizationPct: number;
}

interface LiveConnectionAttempt {
  attemptNumber: number;
  workerId: number;
  status: 'accepted' | 'throttled' | 'rejected' | 'timeout' | 'error';
  smtpCode: number | null;
  response: string;
  connectMs: number;
  tlsMs: number;
  totalLatencyMs: number;
  tlsNegotiated: boolean;
  messagesAccepted: number;
  messagesThrottled: number;
  startedAt: number;
  finishedAt: number;
}

interface ThroughputRunSummary {
  capacityGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  bottleneck: string;
  bottleneckLabel: string;
  totalDurationMs: number;
  totalConnectionsAttempted: number;
  connectionsAccepted: number;
  connectionsThrottled: number;
  connectionsFailed: number;
  totalMessagesAttempted: number;
  messagesDelivered: number;
  messagesThrottled: number;
  acceptanceRatePct: number;
  throttleRatePct: number;
  achievedConnPerSec: number;
  achievedMsgPerSec: number;
  sustainableMsgPerSec: number;
  estimatedHourlyCapacity: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  avgLatencyMs: number;
  peakQueueDepth: number;
  firstThrottleAt: number | null;
  tarpitDetected: boolean;
  recommendations: string[];
  configSnippet: string;
}

interface ThroughputRunRecord {
  id: string;
  mode: ThroughputRunMode;
  targetLabel: string;
  profileId: string;
  config: Record<string, any>;
  summary: ThroughputRunSummary;
  timeline: ThroughputTimelinePoint[];
  attempts: LiveConnectionAttempt[];
  createdAt: number;
}

interface ThroughputOverview {
  profiles: MtaCapacityProfile[];
  recentRuns: Array<
    Omit<ThroughputRunRecord, 'timeline' | 'attempts'> & { timelineCount: number; attemptCount: number }
  >;
  stats: {
    totalRuns: number;
    liveRuns: number;
    simulatedRuns: number;
    bestSustainableMsgPerSec: number;
    avgThrottleRatePct: number;
  };
}

export interface SmtpThroughputSimPanelProps {
  defaultHost: string;
  defaultPort: number;
  defaultSecurity: SmtpSecurityMode;
  defaultRecipient: string;
}

// ============================================================================
// HELPERS
// ============================================================================

function formatRelTime(ts: number): string {
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

function gradeBadgeClass(grade: ThroughputRunSummary['capacityGrade']): string {
  if (grade === 'A+' || grade === 'A') return 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border-emerald-500/30';
  if (grade === 'B') return 'bg-sky-500/15 text-sky-600 dark:text-sky-300 border-sky-500/30';
  if (grade === 'C') return 'bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30';
  return 'bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30';
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpThroughputSimPanel({
  defaultHost,
  defaultPort,
  defaultSecurity,
  defaultRecipient,
}: SmtpThroughputSimPanelProps) {
  const { showToast } = useToast();

  const [overview, setOverview] = useState<ThroughputOverview | null>(null);
  const [activeRun, setActiveRun] = useState<ThroughputRunRecord | null>(null);
  const [loadingRunId, setLoadingRunId] = useState<string | null>(null);
  const [mode, setMode] = useState<ThroughputRunMode>('policy_simulator');

  // Policy Simulator Controls
  const [profileId, setProfileId] = useState<string>('postfix_anvil');
  const [trafficPattern, setTrafficPattern] = useState<TrafficPattern>('spike_burst');
  const [durationSec, setDurationSec] = useState<number>(30);
  const [targetMsgPerSec, setTargetMsgPerSec] = useState<number>(8);
  const [outboundConcurrency, setOutboundConcurrency] = useState<number>(12);
  const [msgsPerConnection, setMsgsPerConnection] = useState<number>(10);
  const [enableStarttls, setEnableStarttls] = useState<boolean>(true);
  const [enablePipelining, setEnablePipelining] = useState<boolean>(true);
  const [retryDeferredQueue, setRetryDeferredQueue] = useState<boolean>(true);

  // Editable MTA Limit Overrides
  const [maxConcurrentSessions, setMaxConcurrentSessions] = useState<number>(20);
  const [maxConnPerMin, setMaxConnPerMin] = useState<number>(60);
  const [maxMsgPerMin, setMaxMsgPerMin] = useState<number>(180);
  const [maxMsgsPerConn, setMaxMsgsPerConn] = useState<number>(20);
  const [baseLatencyMs, setBaseLatencyMs] = useState<number>(28);
  const [tlsOverheadMs, setTlsOverheadMs] = useState<number>(36);
  const [tarpitPenaltyMs, setTarpitPenaltyMs] = useState<number>(450);

  // Live MTA Probe Controls
  const [liveProbeDepth, setLiveProbeDepth] = useState<LiveProbeDepth>('ehlo_tls');
  const [liveConcurrency, setLiveConcurrency] = useState<number>(4);
  const [liveTotalConns, setLiveTotalConns] = useState<number>(12);
  const [liveMsgsPerConn, setLiveMsgsPerConn] = useState<number>(3);
  const [liveRampUpMs, setLiveRampUpMs] = useState<number>(300);
  const [liveTimeoutMs, setLiveTimeoutMs] = useState<number>(4000);
  const [liveSender, setLiveSender] = useState<string>('capacity-probe@company.com');

  const [running, setRunning] = useState<boolean>(false);
  const [copiedConfig, setCopiedConfig] = useState<boolean>(false);
  const [selectedLatencyBin, setSelectedLatencyBin] = useState<SelectedLatencyBinFilter | null>(null);

  useEffect(() => {
    setSelectedLatencyBin(null);
  }, [activeRun?.id]);

  const applyProfileDefaults = useCallback((p: MtaCapacityProfile) => {
    setProfileId(p.id);
    setMaxConcurrentSessions(p.maxConcurrentSessions);
    setMaxConnPerMin(p.maxConnPerMin);
    setMaxMsgPerMin(p.maxMsgPerMin);
    setMaxMsgsPerConn(p.maxMsgsPerConn);
    setBaseLatencyMs(p.baseLatencyMs);
    setTlsOverheadMs(p.tlsOverheadMs);
    setTarpitPenaltyMs(p.tarpitPenaltyMs);
  }, []);

  const fetchOverview = useCallback(async () => {
    try {
      const res = await fetch('/api/smtp/throughput/overview');
      const data: ThroughputOverview = await res.json();
      if (!res.ok) throw new Error((data as any).error || 'Failed to load throughput overview.');
      setOverview(data);
    } catch (err: any) {
      showToast(err?.message || 'Failed to load throughput simulator overview.', 'error');
    }
  }, [showToast]);

  useEffect(() => {
    fetchOverview();
  }, [fetchOverview]);

  const handleSelectProfile = (id: string) => {
    const found = overview?.profiles.find((p) => p.id === id);
    if (found) applyProfileDefaults(found);
    else setProfileId(id);
  };

  const handleRunSimulation = async () => {
    setRunning(true);
    try {
      const res = await fetch('/api/smtp/throughput/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          profileId,
          customLimits: {
            maxConcurrentSessions,
            maxConnPerMin,
            maxMsgPerMin,
            maxMsgsPerConn,
            baseLatencyMs,
            tlsOverheadMs,
            tarpitPenaltyMs,
          },
          trafficPattern,
          durationSec,
          targetMsgPerSec,
          outboundConcurrency,
          msgsPerConnection,
          enableStarttls,
          enablePipelining,
          retryDeferredQueue,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Simulation failed.');
      setActiveRun(data.run);
      if (data.overview) setOverview(data.overview);
      showToast(
        `Capacity simulation complete: ${data.run.summary.sustainableMsgPerSec} msg/s sustainable (Grade ${data.run.summary.capacityGrade}).`,
        data.run.summary.throttleRatePct > 20 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to run MTA simulation.', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleRunLiveProbe = async () => {
    if (!defaultHost.trim()) {
      showToast('Enter a Target Mail Gateway host in the shared bar above before running a live MTA probe.', 'warning');
      return;
    }
    setRunning(true);
    try {
      const res = await fetch('/api/smtp/throughput/live-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: defaultHost.trim(),
          port: defaultPort,
          security: defaultSecurity,
          probeDepth: liveProbeDepth,
          concurrency: liveConcurrency,
          totalConnections: liveTotalConns,
          messagesPerConnection: liveMsgsPerConn,
          rampUpMs: liveRampUpMs,
          timeoutMs: liveTimeoutMs,
          sender: liveSender,
          recipient: defaultRecipient || 'secops@example.com',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Live MTA benchmark failed.');
      setActiveRun(data.run);
      if (data.overview) setOverview(data.overview);
      showToast(
        `Live MTA probe finished: ${data.run.summary.connectionsAccepted}/${data.run.summary.totalConnectionsAttempted} accepted (${data.run.summary.achievedConnPerSec} conn/s).`,
        data.run.summary.connectionsAccepted === 0
          ? 'error'
          : data.run.summary.connectionsThrottled > 0
          ? 'warning'
          : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Live MTA throughput probe error.', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleLoadHistoricalRun = async (id: string) => {
    setLoadingRunId(id);
    try {
      const res = await fetch(`/api/smtp/throughput/runs/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load run.');
      setActiveRun(data.run);
    } catch (err: any) {
      showToast(err?.message || 'Failed to load historical run.', 'error');
    } finally {
      setLoadingRunId(null);
    }
  };

  const handleDeleteRun = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/throughput/runs/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to delete run.');
      if (activeRun?.id === id) setActiveRun(null);
      if (data.overview) setOverview(data.overview);
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete run.', 'error');
    }
  };

  const handleClearHistory = async () => {
    try {
      const res = await fetch('/api/smtp/throughput/runs', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to clear runs.');
      setActiveRun(null);
      if (data.overview) setOverview(data.overview);
      showToast(`Cleared ${data.deleted} throughput run(s).`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to clear history.', 'error');
    }
  };

  const handleExportRun = (format: 'json' | 'csv') => {
    if (!activeRun) return;
    if (format === 'json') {
      const blob = new Blob([JSON.stringify(activeRun, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `mta-throughput-${activeRun.id}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Exported MTA capacity report as JSON.', 'info');
      return;
    }

    const headers = [
      'Second',
      'Attempted Conns',
      'Accepted Conns',
      'Attempted Msgs',
      'Delivered Msgs',
      'Throttled 4xx',
      'Rejected 5xx',
      'Queue Depth',
      'Avg Latency ms',
      'P95 Latency ms',
      'Utilization %',
    ];
    const rows = activeRun.timeline.map((t) =>
      [
        t.bucket,
        t.attemptedConns,
        t.acceptedConns,
        t.attemptedMsgs,
        t.deliveredMsgs,
        t.throttled4xx,
        t.rejected5xx,
        t.queueDepth,
        t.avgLatencyMs,
        t.p95LatencyMs,
        t.utilizationPct,
      ].join(',')
    );
    const blob = new Blob([[headers.join(','), ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mta-throughput-${activeRun.id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported MTA timeline metrics as CSV.', 'info');
  };

  const copyConfigSnippet = () => {
    if (!activeRun?.summary.configSnippet) return;
    navigator.clipboard.writeText(activeRun.summary.configSnippet);
    setCopiedConfig(true);
    showToast('Copied recommended MTA configuration snippet.', 'info');
    setTimeout(() => setCopiedConfig(false), 1800);
  };

  const summary = activeRun?.summary;

  return (
    <div className="space-y-4">
      {/* Header & Mode Selector */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="inline-flex items-center justify-center w-8 h-8 ui-radius-md bg-violet-500/10 text-violet-600 dark:text-violet-400 border border-violet-500/20">
                <Gauge size={17} />
              </span>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Outbound MTA Rate-Limiting &amp; Connection Throughput Simulator
              </h3>
              <span className="px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ui-radius-sm bg-violet-500/10 text-violet-700 dark:text-violet-300 border border-violet-500/25">
                Capacity &amp; Throttle Lab
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Model outbound MTA capacity across Postfix, Exim, M365, Google Workspace, and AWS SES rate-limit ceilings, or run controlled concurrent live SMTP probes to measure real connection/sec, TLS overhead, and 4xx throttling thresholds.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 ui-radius-sm border border-slate-200/80 dark:border-slate-800 self-start">
            <button
              type="button"
              data-testid="throughput-mode-sim"
              onClick={() => setMode('policy_simulator')}
              className={clsx(
                'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                mode === 'policy_simulator'
                  ? 'ui-accent-solid font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              )}
            >
              <Sliders size={13} />
              MTA Capacity Policy Simulator
            </button>
            <button
              type="button"
              data-testid="throughput-mode-live"
              onClick={() => setMode('live_mta')}
              className={clsx(
                'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                mode === 'live_mta'
                  ? 'ui-accent-solid font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              )}
            >
              <Zap size={13} />
              Live Concurrent MTA Probe
            </button>
          </div>
        </div>

        {/* Mode-Specific Controls */}
        {mode === 'policy_simulator' ? (
          <div className="mt-4 pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-4 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Target Outbound MTA Profile</label>
                <select
                  data-testid="throughput-profile-select"
                  value={profileId}
                  onChange={(e) => handleSelectProfile(e.target.value)}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                >
                  {(overview?.profiles || []).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Outbound Traffic Pattern</label>
                <select
                  value={trafficPattern}
                  onChange={(e) => setTrafficPattern(e.target.value as TrafficPattern)}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                >
                  <option value="steady">Steady Sustained Load</option>
                  <option value="ramp_up">Linear Ramp-Up Stress</option>
                  <option value="spike_burst">2.6x Spike Burst Campaign</option>
                  <option value="wave_blast">Periodic Wave / Newsletter Blast</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Target Demand (msg / sec)</label>
                <input
                  type="number"
                  min={1}
                  max={2000}
                  value={targetMsgPerSec}
                  onChange={(e) => setTargetMsgPerSec(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Simulation Window (seconds)</label>
                <input
                  type="number"
                  min={10}
                  max={120}
                  value={durationSec}
                  onChange={(e) => setDurationSec(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            {/* Client Pooling + MTA Ceiling Controls */}
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5 p-3 ui-radius-md bg-slate-50/70 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">Client Concurrency</label>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={outboundConcurrency}
                  onChange={(e) => setOutboundConcurrency(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">Msgs / Conn Pool</label>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={msgsPerConnection}
                  onChange={(e) => setMsgsPerConnection(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">MTA Max Sessions</label>
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={maxConcurrentSessions}
                  onChange={(e) => setMaxConcurrentSessions(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">MTA Conn / min</label>
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={maxConnPerMin}
                  onChange={(e) => setMaxConnPerMin(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">MTA Msg / min</label>
                <input
                  type="number"
                  min={1}
                  max={50000}
                  value={maxMsgPerMin}
                  onChange={(e) => setMaxMsgPerMin(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">Base RTT (ms)</label>
                <input
                  type="number"
                  min={5}
                  max={2000}
                  value={baseLatencyMs}
                  onChange={(e) => setBaseLatencyMs(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">TLS Cost (ms)</label>
                <input
                  type="number"
                  min={0}
                  max={2000}
                  value={tlsOverheadMs}
                  onChange={(e) => setTlsOverheadMs(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 mb-1">Tarpit Delay (ms)</label>
                <input
                  type="number"
                  min={0}
                  max={5000}
                  value={tarpitPenaltyMs}
                  onChange={(e) => setTarpitPenaltyMs(Number(e.target.value))}
                  className="w-full px-2 py-1 ui-radius-sm font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={enableStarttls}
                    onChange={(e) => setEnableStarttls(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>STARTTLS Handshake</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={enablePipelining}
                    onChange={(e) => setEnablePipelining(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>RFC 2920 PIPELINING</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={retryDeferredQueue}
                    onChange={(e) => setRetryDeferredQueue(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Queue &amp; Retry 4xx Deferrals</span>
                </label>
              </div>

              <button
                type="button"
                data-testid="throughput-run-sim-btn"
                onClick={handleRunSimulation}
                disabled={running}
                className="px-4 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
              >
                {running ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                Run MTA Capacity Simulation
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-4 pt-4 border-t border-slate-200/80 dark:border-slate-800 space-y-3 text-xs">
            <div className="p-2.5 ui-radius-sm bg-amber-500/10 border border-amber-500/25 text-amber-800 dark:text-amber-200 flex items-center gap-2 text-[11px]">
              <AlertTriangle size={14} className="shrink-0" />
              <span>
                Live Concurrent Probe targets <strong className="font-mono">{defaultHost || '(set Target Mail Gateway above)'}:{defaultPort}</strong> ({defaultSecurity}). Safety caps enforce max 16 concurrent workers and 60 connections per run; only probe gateways you are authorized to test.
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Probe Protocol Depth</label>
                <select
                  value={liveProbeDepth}
                  onChange={(e) => setLiveProbeDepth(e.target.value as LiveProbeDepth)}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="banner">TCP + 220 Banner</option>
                  <option value="ehlo_tls">EHLO + STARTTLS</option>
                  <option value="envelope_rset">Envelope MAIL/RCPT/RSET</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Concurrency (1–16)</label>
                <input
                  type="number"
                  min={1}
                  max={16}
                  value={liveConcurrency}
                  onChange={(e) => setLiveConcurrency(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Total Connections (3–60)</label>
                <input
                  type="number"
                  min={3}
                  max={60}
                  value={liveTotalConns}
                  onChange={(e) => setLiveTotalConns(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Msgs / Conn (1–10)</label>
                <input
                  type="number"
                  min={1}
                  max={10}
                  disabled={liveProbeDepth !== 'envelope_rset'}
                  value={liveMsgsPerConn}
                  onChange={(e) => setLiveMsgsPerConn(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 disabled:opacity-40"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Ramp-Up (ms)</label>
                <input
                  type="number"
                  min={0}
                  max={4000}
                  step={100}
                  value={liveRampUpMs}
                  onChange={(e) => setLiveRampUpMs(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Socket Timeout (ms)</label>
                <input
                  type="number"
                  min={1500}
                  max={8000}
                  step={500}
                  value={liveTimeoutMs}
                  onChange={(e) => setLiveTimeoutMs(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <label className="text-[11px] text-slate-500">Probe Sender:</label>
                <input
                  type="email"
                  value={liveSender}
                  onChange={(e) => setLiveSender(e.target.value)}
                  className="px-2.5 py-1 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 w-60"
                />
              </div>

              <button
                type="button"
                data-testid="throughput-run-live-btn"
                onClick={handleRunLiveProbe}
                disabled={running}
                className="px-4 py-2 ui-radius-sm text-xs font-semibold bg-violet-600 hover:bg-violet-500 text-white disabled:opacity-50 inline-flex items-center gap-1.5"
              >
                {running ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}
                Execute Live MTA Benchmark
              </button>
            </div>
          </div>
        )}
      </div>

      {/* ===================================================================== */}
      {/* ACTIVE RUN RESULTS: KPIS, CHARTS, TUNING & ATTEMPTS                   */}
      {/* ===================================================================== */}
      {activeRun && summary ? (
        <div className="space-y-4">
          {/* Active Run Banner & Export */}
          <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 flex-wrap">
                <span
                  className={clsx(
                    'px-2.5 py-0.5 ui-radius-sm text-xs font-bold border',
                    gradeBadgeClass(summary.capacityGrade)
                  )}
                >
                  Capacity Grade {summary.capacityGrade}
                </span>
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {activeRun.targetLabel}
                </span>
                <span className="px-2 py-0.5 ui-radius-sm text-[10px] font-mono uppercase bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                  {activeRun.mode === 'live_mta' ? 'LIVE MTA PROBE' : 'POLICY SIMULATION'}
                </span>
                <span
                  className={clsx(
                    'px-2 py-0.5 ui-radius-sm text-[10px] font-semibold border',
                    summary.bottleneck === 'none'
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25'
                      : 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25'
                  )}
                >
                  {summary.bottleneckLabel}
                </span>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => handleExportRun('csv')}
                  className="px-2.5 py-1 ui-radius-sm text-xs border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                >
                  <Download size={12} /> CSV
                </button>
                <button
                  type="button"
                  onClick={() => handleExportRun('json')}
                  className="px-2.5 py-1 ui-radius-sm text-xs border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                >
                  <Download size={12} /> JSON
                </button>
              </div>
            </div>

            {/* 6 KPI Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Sustainable Rate</span>
                  <TrendingUp size={12} className="text-emerald-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
                  {summary.sustainableMsgPerSec} <span className="text-[10px] font-normal">msg/s</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  ~{summary.estimatedHourlyCapacity.toLocaleString()} / hr
                </div>
              </div>

              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Achieved Rate</span>
                  <Activity size={12} className="text-sky-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
                  {summary.achievedMsgPerSec} <span className="text-[10px] font-normal">msg/s</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono">{summary.achievedConnPerSec} conn/s</div>
              </div>

              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Delivery / Accept</span>
                  <CheckCircle2 size={12} className="text-emerald-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
                  {summary.acceptanceRatePct}%
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  {summary.messagesDelivered} / {summary.totalMessagesAttempted} msgs
                </div>
              </div>

              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Throttle / 4xx Rate</span>
                  <ShieldAlert size={12} className="text-rose-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-rose-600 dark:text-rose-400">
                  {summary.throttleRatePct}%
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  {summary.firstThrottleAt
                    ? `Onset @ ${activeRun.mode === 'live_mta' ? `#${summary.firstThrottleAt}` : `t=${summary.firstThrottleAt}s`}`
                    : 'No throttling'}
                </div>
              </div>

              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Latency (p50 / p95)</span>
                  <Clock size={12} className="text-violet-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
                  {summary.p50LatencyMs} / {summary.p95LatencyMs}
                  <span className="text-[10px] font-normal">ms</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  p99: {summary.p99LatencyMs}ms {summary.tarpitDetected ? '· TARPIT' : ''}
                </div>
              </div>

              <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
                <div className="text-[10px] text-slate-500 flex items-center justify-between">
                  <span>Peak Deferred Queue</span>
                  <Layers size={12} className="text-amber-500" />
                </div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
                  {summary.peakQueueDepth}
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  {summary.connectionsAccepted}/{summary.totalConnectionsAttempted} conns ok
                </div>
              </div>
            </div>
          </div>

          {/* Charts Grid */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Chart 1: Throughput & 4xx Throttling Timeline */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Outbound Throughput, 4xx Rate-Limiting &amp; Queue Depth
                </h4>
                <span className="text-[10px] font-mono text-slate-400">{activeRun.timeline.length}s window</span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={activeRun.timeline} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                    <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '8px',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Area
                      type="monotone"
                      dataKey="deliveredMsgs"
                      name="Delivered Msgs"
                      fill="#10b981"
                      fillOpacity={0.22}
                      stroke="#10b981"
                      strokeWidth={2}
                    />
                    <Bar dataKey="throttled4xx" name="Throttled / 4xx" fill="#f43f5e" radius={[3, 3, 0, 0]} />
                    <Line
                      type="monotone"
                      dataKey="queueDepth"
                      name="Deferred Queue"
                      stroke="#f59e0b"
                      strokeWidth={2}
                      dot={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Chart 2: Latency & Utilization Curve */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Connection Latency (Avg / p95 ms) &amp; MTA Utilization (%)
                </h4>
                <span className="text-[10px] font-mono text-slate-400">
                  {summary.tarpitDetected ? 'Tarpit degradation detected' : 'Latency stable'}
                </span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={activeRun.timeline} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                    <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <YAxis yAxisId="left" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <YAxis yAxisId="right" orientation="right" domain={[0, 100]} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '8px',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Area
                      yAxisId="right"
                      type="monotone"
                      dataKey="utilizationPct"
                      name="MTA Utilization %"
                      fill="#6366f1"
                      fillOpacity={0.14}
                      stroke="#6366f1"
                      strokeWidth={1.5}
                    />
                    <Line
                      yAxisId="left"
                      type="monotone"
                      dataKey="avgLatencyMs"
                      name="Avg Latency (ms)"
                      stroke="#0ea5e9"
                      strokeWidth={2}
                      dot={false}
                    />
                    <Line
                      yAxisId="left"
                      type="monotone"
                      dataKey="p95LatencyMs"
                      name="p95 Latency (ms)"
                      stroke="#ec4899"
                      strokeWidth={1.8}
                      strokeDasharray="4 3"
                      dot={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Interactive Latency Distribution & Connection Concurrency Histograms */}
          <SmtpThroughputHistogramPanel
            run={activeRun}
            selectedLatencyBin={selectedLatencyBin}
            onSelectLatencyBin={setSelectedLatencyBin}
          />

          {/* Recommendations & Recommended MTA Config Snippet */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2.5 text-xs">
              <h4 className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Server size={14} className="text-blue-500" />
                Outbound MTA Bottleneck Analysis &amp; Recommendations
              </h4>
              <ul className="space-y-1.5 text-slate-700 dark:text-slate-300">
                {summary.recommendations.map((rec, idx) => (
                  <li
                    key={idx}
                    className="p-2.5 ui-radius-sm bg-slate-50/70 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800 leading-relaxed"
                  >
                    {rec}
                  </li>
                ))}
              </ul>
            </div>

            <div className="lg:col-span-5 ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <h4 className="font-semibold text-slate-900 dark:text-slate-100">Recommended Outbound Tuning</h4>
                <button
                  type="button"
                  onClick={copyConfigSnippet}
                  className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                >
                  {copiedConfig ? <Check size={12} /> : <Copy size={12} />}
                  {copiedConfig ? 'Copied' : 'Copy Config'}
                </button>
              </div>
              <pre className="p-3 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[10.5px] overflow-x-auto whitespace-pre leading-relaxed">
                {summary.configSnippet}
              </pre>
            </div>
          </div>

          {/* Live Per-Connection Telemetry Table (Live MTA runs) */}
          {activeRun.attempts.length > 0 && (() => {
            const displayedAttempts = selectedLatencyBin
              ? activeRun.attempts.filter(
                  (a) =>
                    a.totalLatencyMs >= selectedLatencyBin.minMs &&
                    a.totalLatencyMs <= selectedLatencyBin.maxMs
                )
              : activeRun.attempts;

            return (
              <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200/80 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <h4 className="font-semibold text-slate-900 dark:text-slate-100">
                      Live SMTP Connection Telemetry (
                      {selectedLatencyBin
                        ? `${displayedAttempts.length} of ${activeRun.attempts.length}`
                        : activeRun.attempts.length}{' '}
                      connections)
                    </h4>
                    {selectedLatencyBin && (
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-sky-600 dark:text-sky-300 text-[10px] font-mono">
                        Latency bin: {selectedLatencyBin.label}
                        <button
                          type="button"
                          onClick={() => setSelectedLatencyBin(null)}
                          className="underline hover:text-sky-800 dark:hover:text-sky-100 font-sans font-semibold"
                        >
                          Clear
                        </button>
                      </span>
                    )}
                  </div>
                  <span className="text-[10px] font-mono text-slate-400">
                    TLS negotiated on {displayedAttempts.filter((a) => a.tlsNegotiated).length}/{displayedAttempts.length}
                  </span>
                </div>
                <div className="overflow-x-auto max-h-72 overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50/80 dark:bg-slate-900/70 text-[10px] text-slate-500 uppercase tracking-wider border-b border-slate-200/80 dark:border-slate-800 sticky top-0">
                      <tr>
                        <th className="px-3 py-2">#</th>
                        <th className="px-3 py-2">Worker</th>
                        <th className="px-3 py-2">Status</th>
                        <th className="px-3 py-2">Code</th>
                        <th className="px-3 py-2 text-right">Connect</th>
                        <th className="px-3 py-2 text-right">TLS</th>
                        <th className="px-3 py-2 text-right">Total</th>
                        <th className="px-3 py-2 text-right">Msgs OK/Throt</th>
                        <th className="px-3 py-2">Gateway Response</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60 font-mono text-[11px]">
                      {displayedAttempts.length === 0 ? (
                        <tr>
                          <td colSpan={9} className="px-3 py-6 text-center text-slate-500 font-sans">
                            No connections match the selected latency bin ({selectedLatencyBin?.label}).
                          </td>
                        </tr>
                      ) : (
                        displayedAttempts.map((a) => (
                          <tr key={a.attemptNumber}>
                            <td className="px-3 py-1.5 text-slate-500">#{a.attemptNumber}</td>
                            <td className="px-3 py-1.5 text-slate-500">W{a.workerId}</td>
                            <td className="px-3 py-1.5">
                              <span
                                className={clsx(
                                  'px-1.5 py-0.5 rounded text-[10px] uppercase font-sans font-semibold',
                                  a.status === 'accepted'
                                    ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                                    : a.status === 'throttled'
                                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                                    : 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                                )}
                              >
                                {a.status}
                              </span>
                            </td>
                            <td className="px-3 py-1.5">{a.smtpCode ?? '—'}</td>
                            <td className="px-3 py-1.5 text-right">{a.connectMs}ms</td>
                            <td className="px-3 py-1.5 text-right">{a.tlsNegotiated ? `${a.tlsMs}ms` : '—'}</td>
                            <td className="px-3 py-1.5 text-right font-semibold">{a.totalLatencyMs}ms</td>
                            <td className="px-3 py-1.5 text-right">
                              {a.messagesAccepted}/{a.messagesThrottled}
                            </td>
                            <td className="px-3 py-1.5 text-slate-500 max-w-[260px] truncate">{a.response}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })()}
        </div>
      ) : (
        <div className="ui-panel ui-radius-lg border border-dashed border-slate-300 dark:border-slate-800 p-8 text-center space-y-2">
          <Gauge size={28} className="mx-auto text-violet-500" />
          <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Ready to Evaluate Outbound MTA Capacity
          </p>
          <p className="text-xs text-slate-500 max-w-lg mx-auto">
            Select an MTA profile above and click <strong>Run MTA Capacity Simulation</strong> to model token-bucket throttling and queue buildup, or switch to <strong>Live Concurrent MTA Probe</strong> to benchmark a real SMTP gateway.
          </p>
        </div>
      )}

      {/* Historical Runs Comparison */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs">
            <History size={14} className="text-slate-400" />
            <h4 className="font-semibold text-slate-900 dark:text-slate-100">
              Saved Throughput &amp; Capacity Runs ({overview?.recentRuns.length || 0})
            </h4>
            {overview && overview.stats.totalRuns > 0 && (
              <span className="text-[11px] font-mono text-slate-500">
                Best Sustainable: {overview.stats.bestSustainableMsgPerSec} msg/s · Avg Throttle: {overview.stats.avgThrottleRatePct}%
              </span>
            )}
          </div>
          {overview && overview.recentRuns.length > 0 && (
            <button
              type="button"
              onClick={handleClearHistory}
              className="px-2.5 py-1 ui-radius-sm text-xs border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 inline-flex items-center gap-1"
            >
              <Trash2 size={12} /> Clear History
            </button>
          )}
        </div>

        {overview && overview.recentRuns.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50/80 dark:bg-slate-900/70 text-[11px] text-slate-500 uppercase tracking-wider border-b border-slate-200/80 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2">Target / Profile</th>
                  <th className="px-3 py-2">Mode</th>
                  <th className="px-3 py-2">Grade</th>
                  <th className="px-3 py-2 text-right">Sustainable</th>
                  <th className="px-3 py-2 text-right">Throttle %</th>
                  <th className="px-3 py-2 text-right">p95 Latency</th>
                  <th className="px-3 py-2">Bottleneck</th>
                  <th className="px-3 py-2 text-right">Run</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {overview.recentRuns.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => handleLoadHistoricalRun(r.id)}
                    className={clsx(
                      'cursor-pointer hover:bg-slate-50/80 dark:hover:bg-slate-900/50 transition-colors',
                      activeRun?.id === r.id && 'bg-violet-500/5'
                    )}
                  >
                    <td className="px-4 py-2 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {loadingRunId === r.id ? (
                        <Loader2 size={12} className="inline animate-spin mr-1.5" />
                      ) : null}
                      {r.targetLabel}
                    </td>
                    <td className="px-3 py-2 font-mono text-[10px] uppercase text-slate-500">
                      {r.mode === 'live_mta' ? 'Live' : 'Sim'}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={clsx(
                          'px-1.5 py-0.5 rounded text-[10px] font-bold border',
                          gradeBadgeClass(r.summary.capacityGrade)
                        )}
                      >
                        {r.summary.capacityGrade}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-right font-mono font-semibold">
                      {r.summary.sustainableMsgPerSec} msg/s
                    </td>
                    <td className="px-3 py-2 text-right font-mono">
                      <span className={r.summary.throttleRatePct > 10 ? 'text-rose-500' : 'text-emerald-500'}>
                        {r.summary.throttleRatePct}%
                      </span>
                    </td>
                    <td className="px-3 py-2 text-right font-mono">{r.summary.p95LatencyMs} ms</td>
                    <td className="px-3 py-2 text-[11px] text-slate-500 max-w-[200px] truncate">
                      {r.summary.bottleneckLabel}
                    </td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      <span className="text-[10px] text-slate-400 mr-2">{formatRelTime(r.createdAt)}</span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteRun(r.id);
                        }}
                        className="text-slate-400 hover:text-rose-500"
                        title="Delete run"
                      >
                        <XCircle size={13} className="inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-6 text-center text-xs text-slate-400">
            No throughput or rate-limit test runs saved yet.
          </div>
        )}
      </div>
    </div>
  );
}
