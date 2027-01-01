import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
  Cell,
} from 'recharts';
import {
  BarChart3,
  Clock,
  Layers,
  Filter,
  X,
  TrendingUp,
} from 'lucide-react';
import { clsx } from 'clsx';

// ============================================================================
// TYPES (SHARED WITH SmtpThroughputSimPanel)
// ============================================================================

export interface HistogramTimelinePoint {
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

export interface HistogramLiveAttempt {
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

export interface HistogramRunInput {
  id: string;
  mode: 'live_mta' | 'policy_simulator';
  config: Record<string, any>;
  summary: {
    p50LatencyMs: number;
    p95LatencyMs: number;
    p99LatencyMs: number;
    avgLatencyMs: number;
  };
  timeline: HistogramTimelinePoint[];
  attempts: HistogramLiveAttempt[];
}

export interface SelectedLatencyBinFilter {
  binIndex: number;
  label: string;
  minMs: number;
  maxMs: number;
}

interface LatencyHistogramBin {
  binIndex: number;
  label: string;
  rangeText: string;
  minMs: number;
  maxMs: number;
  accepted: number;
  throttled: number;
  failed: number;
  total: number;
  sharePct: number;
  cdfPct: number;
  avgConcurrency: number;
}

interface ConcurrencyHistogramBin {
  binIndex: number;
  label: string;
  minConc: number;
  maxConc: number;
  count: number;
  sharePct: number;
  avgLatencyMs: number;
  throttlePct: number;
  avgDeliveredMsgs: number;
  severity: 'healthy' | 'elevated' | 'saturated';
}

export interface SmtpThroughputHistogramPanelProps {
  run: HistogramRunInput;
  selectedLatencyBin: SelectedLatencyBinFilter | null;
  onSelectLatencyBin: (filter: SelectedLatencyBinFilter | null) => void;
}

// ============================================================================
// BUCKETING HELPERS
// ============================================================================

function computeNiceStep(span: number, targetBins: number): number {
  const raw = Math.max(1, span / Math.max(1, targetBins));
  const pow10 = Math.pow(10, Math.floor(Math.log10(raw)));
  const norm = raw / pow10;
  let nice = 1;
  if (norm <= 1.2) nice = 1;
  else if (norm <= 2.2) nice = 2;
  else if (norm <= 5.2) nice = 5;
  else nice = 10;
  return Math.max(1, Math.round(nice * pow10));
}

function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

function formatCompactCount(v: number): string {
  if (Math.abs(v) >= 1000) {
    const k = v / 1000;
    return `${Number.isInteger(k) ? k : k.toFixed(1)}k`;
  }
  return String(v);
}

// ============================================================================
// CUSTOM TOOLTIPS
// ============================================================================

function LatencyHistogramTooltip({ active, payload }: any) {
  if (!active || !payload || payload.length === 0) return null;
  const bin: LatencyHistogramBin | undefined = payload[0]?.payload;
  if (!bin) return null;
  return (
    <div className="p-2.5 ui-radius-md bg-slate-900/95 border border-slate-700 shadow-xl text-[11px] text-slate-100 space-y-1 min-w-[190px]">
      <div className="font-mono font-bold text-white flex items-center justify-between gap-2">
        <span>{bin.rangeText}</span>
        <span className="text-sky-300">{bin.sharePct}%</span>
      </div>
      <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] font-mono">
        <span className="text-slate-400">Samples:</span>
        <span className="text-right font-semibold">{bin.total}</span>
        <span className="text-emerald-300">Accepted / Normal:</span>
        <span className="text-right text-emerald-300">{bin.accepted}</span>
        <span className="text-amber-300">Throttled (4xx):</span>
        <span className="text-right text-amber-300">{bin.throttled}</span>
        {bin.failed > 0 && (
          <>
            <span className="text-rose-300">Rejected / Err:</span>
            <span className="text-right text-rose-300">{bin.failed}</span>
          </>
        )}
        <span className="text-violet-300">Cumulative (CDF):</span>
        <span className="text-right text-violet-300">{bin.cdfPct}%</span>
        <span className="text-slate-400">Avg Concurrency:</span>
        <span className="text-right">{bin.avgConcurrency}</span>
      </div>
      <div className="text-[10px] text-slate-400 pt-1 border-t border-slate-800">
        Click bar to filter matching entries
      </div>
    </div>
  );
}

function ConcurrencyHistogramTooltip({ active, payload, isLive }: any) {
  if (!active || !payload || payload.length === 0) return null;
  const bin: ConcurrencyHistogramBin | undefined = payload[0]?.payload;
  if (!bin) return null;
  return (
    <div className="p-2.5 ui-radius-md bg-slate-900/95 border border-slate-700 shadow-xl text-[11px] text-slate-100 space-y-1 min-w-[200px]">
      <div className="font-mono font-bold text-white flex items-center justify-between gap-2">
        <span>Concurrency: {bin.label}</span>
        <span className="text-sky-300">{bin.sharePct}%</span>
      </div>
      <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] font-mono">
        <span className="text-slate-400">{isLive ? 'Connections:' : 'Seconds Spent:'}</span>
        <span className="text-right font-semibold">{bin.count}</span>
        <span className="text-sky-300">Avg Latency:</span>
        <span className="text-right text-sky-300">{bin.avgLatencyMs} ms</span>
        <span className={bin.throttlePct > 10 ? 'text-rose-300' : 'text-emerald-300'}>Throttle Rate:</span>
        <span className={clsx('text-right', bin.throttlePct > 10 ? 'text-rose-300' : 'text-emerald-300')}>
          {bin.throttlePct}%
        </span>
        {!isLive && (
          <>
            <span className="text-slate-400">Avg Delivered/s:</span>
            <span className="text-right">{bin.avgDeliveredMsgs}</span>
          </>
        )}
      </div>
      <div className="text-[10px] text-slate-400 pt-1 border-t border-slate-800">
        Click bar to inspect concurrency tier
      </div>
    </div>
  );
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpThroughputHistogramPanel({
  run,
  selectedLatencyBin,
  onSelectLatencyBin,
}: SmtpThroughputHistogramPanelProps) {
  const [viewLayout, setViewLayout] = useState<'both' | 'latency' | 'concurrency'>('both');
  const [binCount, setBinCount] = useState<number>(10);
  const [statusFilter, setStatusFilter] = useState<'all' | 'accepted' | 'throttled_error'>('all');
  const [showCdf, setShowCdf] = useState<boolean>(true);
  const [selectedConcBinIdx, setSelectedConcBinIdx] = useState<number | null>(null);

  const isLive = run.mode === 'live_mta' && run.attempts.length > 0;

  // Compute exact in-flight overlapping concurrency for each live attempt
  const liveAttemptConcurrency = useMemo(() => {
    if (!isLive) return new Map<number, number>();
    const map = new Map<number, number>();
    for (const a of run.attempts) {
      let overlap = 0;
      for (const b of run.attempts) {
        if (b.startedAt <= a.finishedAt && b.finishedAt >= a.startedAt) {
          overlap += 1;
        }
      }
      map.set(a.attemptNumber, Math.max(1, overlap));
    }
    return map;
  }, [isLive, run.attempts]);

  // Build Latency Distribution Histogram Bins
  const { latencyBins, p50BinLabel, p95BinLabel, totalLatencySamples } = useMemo(() => {
    interface Sample {
      latencyMs: number;
      kind: 'accepted' | 'throttled' | 'failed';
      concurrency: number;
    }

    const samples: Sample[] = [];

    if (isLive) {
      for (const a of run.attempts) {
        const kind: Sample['kind'] =
          a.status === 'accepted' ? 'accepted' : a.status === 'throttled' ? 'throttled' : 'failed';
        if (statusFilter === 'accepted' && kind !== 'accepted') continue;
        if (statusFilter === 'throttled_error' && kind === 'accepted') continue;
        samples.push({
          latencyMs: Math.max(0, a.totalLatencyMs),
          kind,
          concurrency: liveAttemptConcurrency.get(a.attemptNumber) || 1,
        });
      }
    } else {
      for (const t of run.timeline) {
        const kind: Sample['kind'] = t.throttled4xx > 0 ? 'throttled' : t.rejected5xx > 0 ? 'failed' : 'accepted';
        if (statusFilter === 'accepted' && kind !== 'accepted') continue;
        if (statusFilter === 'throttled_error' && kind === 'accepted') continue;
        samples.push({
          latencyMs: Math.max(0, t.avgLatencyMs),
          kind,
          concurrency: t.activeConcurrency,
        });
      }
    }

    if (samples.length === 0) {
      return { latencyBins: [] as LatencyHistogramBin[], p50BinLabel: null, p95BinLabel: null, totalLatencySamples: 0 };
    }

    const minVal = Math.min(...samples.map((s) => s.latencyMs));
    const maxVal = Math.max(...samples.map((s) => s.latencyMs));
    const span = Math.max(10, maxVal - minVal);
    const step = computeNiceStep(span, binCount);
    const startEdge = Math.floor(minVal / step) * step;
    const actualBins = Math.max(3, Math.min(20, Math.ceil((maxVal - startEdge + 0.001) / step)));

    const bins: Array<{
      minMs: number;
      maxMs: number;
      accepted: number;
      throttled: number;
      failed: number;
      concSum: number;
    }> = Array.from({ length: actualBins }, (_, i) => ({
      minMs: startEdge + i * step,
      maxMs: startEdge + (i + 1) * step,
      accepted: 0,
      throttled: 0,
      failed: 0,
      concSum: 0,
    }));

    for (const s of samples) {
      const idx = Math.min(actualBins - 1, Math.max(0, Math.floor((s.latencyMs - startEdge) / step)));
      if (s.kind === 'accepted') bins[idx].accepted += 1;
      else if (s.kind === 'throttled') bins[idx].throttled += 1;
      else bins[idx].failed += 1;
      bins[idx].concSum += s.concurrency;
    }

    let runningCount = 0;
    const formatted: LatencyHistogramBin[] = bins.map((b, i) => {
      const total = b.accepted + b.throttled + b.failed;
      runningCount += total;
      const label = `${b.minMs}-${b.maxMs}`;
      return {
        binIndex: i,
        label,
        rangeText: `${b.minMs}–${b.maxMs} ms`,
        minMs: b.minMs,
        maxMs: b.maxMs,
        accepted: b.accepted,
        throttled: b.throttled,
        failed: b.failed,
        total,
        sharePct: round1((total / samples.length) * 100),
        cdfPct: round1((runningCount / samples.length) * 100),
        avgConcurrency: total > 0 ? round1(b.concSum / total) : 0,
      };
    });

    const findBinLabel = (val: number) => {
      const hit = formatted.find((b) => val >= b.minMs && val <= b.maxMs);
      return hit ? hit.label : null;
    };

    return {
      latencyBins: formatted,
      p50BinLabel: findBinLabel(run.summary.p50LatencyMs),
      p95BinLabel: findBinLabel(run.summary.p95LatencyMs),
      totalLatencySamples: samples.length,
    };
  }, [isLive, run.attempts, run.timeline, run.summary.p50LatencyMs, run.summary.p95LatencyMs, binCount, statusFilter, liveAttemptConcurrency]);

  // Build Connection Concurrency Distribution Histogram Bins
  const { concurrencyBins, concurrencyCapLabel } = useMemo(() => {
    interface ConcPoint {
      concurrency: number;
      latencyMs: number;
      throttled: boolean;
      deliveredMsgs: number;
    }

    const pts: ConcPoint[] = [];
    if (isLive) {
      for (const a of run.attempts) {
        pts.push({
          concurrency: liveAttemptConcurrency.get(a.attemptNumber) || 1,
          latencyMs: a.totalLatencyMs,
          throttled: a.status !== 'accepted',
          deliveredMsgs: a.messagesAccepted,
        });
      }
    } else {
      for (const t of run.timeline) {
        pts.push({
          concurrency: t.activeConcurrency,
          latencyMs: t.avgLatencyMs,
          throttled: t.throttled4xx > 0 || t.rejected5xx > 0,
          deliveredMsgs: t.deliveredMsgs,
        });
      }
    }

    if (pts.length === 0) {
      return { concurrencyBins: [] as ConcurrencyHistogramBin[], concurrencyCapLabel: null };
    }

    const minC = Math.min(...pts.map((p) => p.concurrency));
    const maxC = Math.max(...pts.map((p) => p.concurrency));
    const range = maxC - minC;
    const step = range <= 12 ? 1 : Math.max(1, Math.ceil((range + 1) / Math.min(binCount, 12)));
    const startC = step === 1 ? minC : Math.floor(minC / step) * step;
    const countBins = Math.max(1, Math.floor((maxC - startC) / step) + 1);

    const groups = Array.from({ length: countBins }, (_, i) => ({
      minConc: startC + i * step,
      maxConc: startC + (i + 1) * step - 1,
      count: 0,
      latencySum: 0,
      throttledCount: 0,
      deliveredSum: 0,
    }));

    for (const p of pts) {
      const idx = Math.min(countBins - 1, Math.max(0, Math.floor((p.concurrency - startC) / step)));
      groups[idx].count += 1;
      groups[idx].latencySum += p.latencyMs;
      if (p.throttled) groups[idx].throttledCount += 1;
      groups[idx].deliveredSum += p.deliveredMsgs;
    }

    const configuredCap: number | null = isLive
      ? Number(run.config?.concurrency || 0) || null
      : Number(run.config?.limits?.maxConcurrentSessions || 0) || null;

    const formatted: ConcurrencyHistogramBin[] = groups.map((g, i) => {
      const throttlePct = g.count > 0 ? round1((g.throttledCount / g.count) * 100) : 0;
      const severity: ConcurrencyHistogramBin['severity'] =
        throttlePct >= 30 ? 'saturated' : throttlePct > 0 ? 'elevated' : 'healthy';
      const label =
        g.minConc === g.maxConc
          ? formatCompactCount(g.minConc)
          : `${formatCompactCount(g.minConc)}-${formatCompactCount(g.maxConc)}`;
      return {
        binIndex: i,
        label,
        minConc: g.minConc,
        maxConc: g.maxConc,
        count: g.count,
        sharePct: round1((g.count / pts.length) * 100),
        avgLatencyMs: g.count > 0 ? round1(g.latencySum / g.count) : 0,
        throttlePct,
        avgDeliveredMsgs: g.count > 0 ? round1(g.deliveredSum / g.count) : 0,
        severity,
      };
    });

    const capHit = configuredCap
      ? formatted.find((b) => configuredCap >= b.minConc && configuredCap <= b.maxConc)
      : null;

    return {
      concurrencyBins: formatted,
      concurrencyCapLabel: capHit ? capHit.label : null,
    };
  }, [isLive, run.attempts, run.timeline, run.config, binCount, liveAttemptConcurrency]);

  const selectedConcBin =
    selectedConcBinIdx !== null ? concurrencyBins.find((b) => b.binIndex === selectedConcBinIdx) || null : null;

  return (
    <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3">
      {/* Header & Interactive Histogram Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5 border-b border-slate-200/70 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-2 flex-wrap">
          <BarChart3 size={15} className="text-sky-500" />
          <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Interactive Latency &amp; Connection Concurrency Histograms
          </h4>
          <span className="px-2 py-0.5 ui-radius-sm text-[10px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
            {totalLatencySamples} {isLive ? 'connections' : 'ticks'} bucketed
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          {/* View layout selector */}
          <div className="inline-flex items-center p-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/60">
            {[
              { id: 'both' as const, label: 'Both' },
              { id: 'latency' as const, label: 'Latency' },
              { id: 'concurrency' as const, label: 'Concurrency' },
            ].map((opt) => (
              <button
                key={opt.id}
                type="button"
                data-testid={`histogram-view-${opt.id}`}
                onClick={() => setViewLayout(opt.id)}
                className={clsx(
                  'px-2 py-0.5 ui-radius-sm font-medium transition-colors',
                  viewLayout === opt.id
                    ? 'ui-accent-solid font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Bin resolution */}
          <select
            data-testid="histogram-bins-select"
            value={binCount}
            onChange={(e) => {
              setBinCount(Number(e.target.value));
              onSelectLatencyBin(null);
              setSelectedConcBinIdx(null);
            }}
            className="px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 font-mono text-[11px]"
          >
            <option value={6}>6 Bins</option>
            <option value={10}>10 Bins</option>
            <option value={14}>14 Bins</option>
          </select>

          {/* Status filter */}
          <div className="inline-flex items-center gap-1">
            <Filter size={11} className="text-slate-400" />
            <select
              data-testid="histogram-status-filter"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as any);
                onSelectLatencyBin(null);
              }}
              className="px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 text-[11px]"
            >
              <option value="all">All Outcomes</option>
              <option value="accepted">Accepted / Healthy</option>
              <option value="throttled_error">Throttled / Error</option>
            </select>
          </div>

          {/* CDF toggle */}
          <label className="inline-flex items-center gap-1 cursor-pointer text-slate-600 dark:text-slate-300 select-none">
            <input
              type="checkbox"
              checked={showCdf}
              onChange={(e) => setShowCdf(e.target.checked)}
              className="rounded border-slate-300"
            />
            <span>CDF %</span>
          </label>
        </div>
      </div>

      {/* Active Bin Filter Pills */}
      {(selectedLatencyBin || selectedConcBin) && (
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          {selectedLatencyBin && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 ui-radius-sm bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/30 font-mono">
              <Clock size={11} />
              Latency Bin: {selectedLatencyBin.minMs}–{selectedLatencyBin.maxMs} ms
              <button
                type="button"
                onClick={() => onSelectLatencyBin(null)}
                className="hover:text-white ml-0.5"
                title="Clear latency bin filter"
              >
                <X size={11} />
              </button>
            </span>
          )}
          {selectedConcBin && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 ui-radius-sm bg-violet-500/15 text-violet-700 dark:text-violet-300 border border-violet-500/30 font-mono">
              <Layers size={11} />
              Concurrency {selectedConcBin.label}: {selectedConcBin.count} {isLive ? 'conns' : 'sec'} · Avg{' '}
              {selectedConcBin.avgLatencyMs}ms · {selectedConcBin.throttlePct}% throttled
              <button
                type="button"
                onClick={() => setSelectedConcBinIdx(null)}
                className="hover:text-white ml-0.5"
                title="Clear concurrency inspection"
              >
                <X size={11} />
              </button>
            </span>
          )}
        </div>
      )}

      {/* Charts Grid */}
      <div className={clsx('grid gap-4', viewLayout === 'both' ? 'grid-cols-1 xl:grid-cols-2' : 'grid-cols-1')}>
        {/* CHART A: LATENCY DISTRIBUTION HISTOGRAM */}
        {viewLayout !== 'concurrency' && (
          <div className="p-3 ui-radius-md border border-slate-200/70 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-900/30 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Clock size={13} className="text-sky-500" />
                Latency Distribution Histogram (ms)
              </span>
              <span className="text-[10px] font-mono text-slate-500">
                p50: {run.summary.p50LatencyMs}ms · p95: {run.summary.p95LatencyMs}ms · p99: {run.summary.p99LatencyMs}ms
              </span>
            </div>

            {latencyBins.length > 0 ? (
              <div className="h-64 w-full" data-testid="latency-histogram-chart">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={latencyBins}
                    margin={{ top: 10, right: 12, left: -14, bottom: 4 }}
                    onClick={(state: any) => {
                      const bin: LatencyHistogramBin | undefined = state?.activePayload?.[0]?.payload;
                      if (!bin) return;
                      if (selectedLatencyBin && selectedLatencyBin.binIndex === bin.binIndex) {
                        onSelectLatencyBin(null);
                      } else {
                        onSelectLatencyBin({
                          binIndex: bin.binIndex,
                          label: bin.label,
                          minMs: bin.minMs,
                          maxMs: bin.maxMs,
                        });
                      }
                    }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.16)" />
                    <XAxis
                      dataKey="label"
                      tick={{ fontSize: 10, fill: '#94a3b8' }}
                      interval={0}
                      angle={latencyBins.length > 8 ? -25 : 0}
                      textAnchor={latencyBins.length > 8 ? 'end' : 'middle'}
                      height={latencyBins.length > 8 ? 44 : 26}
                    />
                    <YAxis yAxisId="count" allowDecimals={false} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    {showCdf && (
                      <YAxis
                        yAxisId="cdf"
                        orientation="right"
                        domain={[0, 100]}
                        tickFormatter={(v) => `${v}%`}
                        tick={{ fontSize: 10, fill: '#a78bfa' }}
                      />
                    )}
                    <Tooltip content={<LatencyHistogramTooltip />} cursor={{ fill: 'rgba(56,189,248,0.08)' }} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />

                    {p50BinLabel && (
                      <ReferenceLine
                        yAxisId="count"
                        x={p50BinLabel}
                        stroke="#38bdf8"
                        strokeDasharray="3 3"
                        label={{ value: 'p50', position: 'top', fill: '#38bdf8', fontSize: 10 }}
                      />
                    )}
                    {p95BinLabel && p95BinLabel !== p50BinLabel && (
                      <ReferenceLine
                        yAxisId="count"
                        x={p95BinLabel}
                        stroke="#ec4899"
                        strokeDasharray="3 3"
                        label={{ value: 'p95', position: 'top', fill: '#ec4899', fontSize: 10 }}
                      />
                    )}

                    <Bar
                      yAxisId="count"
                      dataKey="accepted"
                      stackId="lat"
                      name="Accepted / Normal"
                      fill="#10b981"
                      radius={[2, 2, 0, 0]}
                      className="cursor-pointer"
                    >
                      {latencyBins.map((entry) => (
                        <Cell
                          key={`acc-${entry.binIndex}`}
                          fill="#10b981"
                          fillOpacity={
                            selectedLatencyBin && selectedLatencyBin.binIndex !== entry.binIndex ? 0.3 : 0.88
                          }
                        />
                      ))}
                    </Bar>
                    <Bar
                      yAxisId="count"
                      dataKey="throttled"
                      stackId="lat"
                      name="Throttled (4xx)"
                      fill="#f59e0b"
                      radius={[2, 2, 0, 0]}
                      className="cursor-pointer"
                    >
                      {latencyBins.map((entry) => (
                        <Cell
                          key={`thr-${entry.binIndex}`}
                          fill="#f59e0b"
                          fillOpacity={
                            selectedLatencyBin && selectedLatencyBin.binIndex !== entry.binIndex ? 0.3 : 0.92
                          }
                        />
                      ))}
                    </Bar>
                    <Bar
                      yAxisId="count"
                      dataKey="failed"
                      stackId="lat"
                      name="Rejected / Error"
                      fill="#f43f5e"
                      radius={[2, 2, 0, 0]}
                      className="cursor-pointer"
                    >
                      {latencyBins.map((entry) => (
                        <Cell
                          key={`fail-${entry.binIndex}`}
                          fill="#f43f5e"
                          fillOpacity={
                            selectedLatencyBin && selectedLatencyBin.binIndex !== entry.binIndex ? 0.3 : 0.92
                          }
                        />
                      ))}
                    </Bar>

                    {showCdf && (
                      <Line
                        yAxisId="cdf"
                        type="monotone"
                        dataKey="cdfPct"
                        name="Cumulative CDF %"
                        stroke="#a78bfa"
                        strokeWidth={2}
                        dot={{ r: 2.5, fill: '#a78bfa' }}
                      />
                    )}
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-64 flex items-center justify-center text-xs text-slate-400">
                No latency samples match the current outcome filter.
              </div>
            )}
          </div>
        )}

        {/* CHART B: CONNECTION CONCURRENCY HISTOGRAM */}
        {viewLayout !== 'latency' && (
          <div className="p-3 ui-radius-md border border-slate-200/70 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-900/30 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Layers size={13} className="text-violet-500" />
                Connection Concurrency Histogram
              </span>
              <span className="text-[10px] font-mono text-slate-500 flex items-center gap-1">
                <TrendingUp size={11} className="text-sky-400" />
                Bar: {isLive ? 'Connections' : 'Seconds'} · Line: Avg Latency (ms)
              </span>
            </div>

            {concurrencyBins.length > 0 ? (
              <div className="h-64 w-full" data-testid="concurrency-histogram-chart">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={concurrencyBins}
                    margin={{ top: 10, right: 12, left: -14, bottom: 4 }}
                    onClick={(state: any) => {
                      const bin: ConcurrencyHistogramBin | undefined = state?.activePayload?.[0]?.payload;
                      if (!bin) return;
                      setSelectedConcBinIdx((cur) => (cur === bin.binIndex ? null : bin.binIndex));
                    }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.16)" />
                    <XAxis
                      dataKey="label"
                      tick={{ fontSize: 10, fill: '#94a3b8' }}
                      label={{
                        value: 'Active Concurrent Connections',
                        position: 'insideBottom',
                        offset: -2,
                        fill: '#64748b',
                        fontSize: 10,
                      }}
                      height={36}
                    />
                    <YAxis yAxisId="freq" allowDecimals={false} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <YAxis
                      yAxisId="lat"
                      orientation="right"
                      tickFormatter={(v) => `${v}ms`}
                      tick={{ fontSize: 10, fill: '#38bdf8' }}
                    />
                    <Tooltip
                      content={<ConcurrencyHistogramTooltip isLive={isLive} />}
                      cursor={{ fill: 'rgba(139,92,246,0.08)' }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />

                    {concurrencyCapLabel && (
                      <ReferenceLine
                        yAxisId="freq"
                        x={concurrencyCapLabel}
                        stroke="#f43f5e"
                        strokeDasharray="4 3"
                        label={{ value: 'Cap', position: 'top', fill: '#f43f5e', fontSize: 10 }}
                      />
                    )}

                    <Bar
                      yAxisId="freq"
                      dataKey="count"
                      name={isLive ? 'Connections at Level' : 'Seconds at Concurrency'}
                      fill="#8b5cf6"
                      radius={[4, 4, 0, 0]}
                      className="cursor-pointer"
                    >
                      {concurrencyBins.map((entry) => {
                        const baseColor =
                          entry.severity === 'saturated'
                            ? '#f43f5e'
                            : entry.severity === 'elevated'
                            ? '#f59e0b'
                            : '#8b5cf6';
                        return (
                          <Cell
                            key={`conc-${entry.binIndex}`}
                            fill={baseColor}
                            fillOpacity={
                              selectedConcBinIdx !== null && selectedConcBinIdx !== entry.binIndex ? 0.3 : 0.88
                            }
                          />
                        );
                      })}
                    </Bar>

                    <Line
                      yAxisId="lat"
                      type="monotone"
                      dataKey="avgLatencyMs"
                      name="Avg Latency (ms)"
                      stroke="#38bdf8"
                      strokeWidth={2.2}
                      dot={{ r: 3, fill: '#38bdf8' }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-64 flex items-center justify-center text-xs text-slate-400">
                No concurrency data available for this run.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
