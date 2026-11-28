import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { TrendingUp, AlertTriangle } from 'lucide-react';
import { ThreatLogEntry } from '../utils/scanStorageIndexedDb';

export type TrendGranularity = 'auto' | '1m' | '5m' | '15m' | '1h' | '1d';
type SeriesMode = 'all' | 'total' | 'severity';

interface SiemThreatTrendChartProps {
  threats: ThreatLogEntry[];
  parseThreatTimeMs: (entry: ThreatLogEntry) => number | null;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
}

interface TrendBucket {
  bucketStartMs: number;
  label: string;
  fullWindow: string;
  total: number;
  criticalHigh: number;
  mediumLow: number;
  isSpike: boolean;
}

const GRANULARITY_OPTIONS: Array<{ id: TrendGranularity; label: string; ms?: number }> = [
  { id: 'auto', label: 'Auto' },
  { id: '1m', label: '1m', ms: 60 * 1000 },
  { id: '5m', label: '5m', ms: 5 * 60 * 1000 },
  { id: '15m', label: '15m', ms: 15 * 60 * 1000 },
  { id: '1h', label: '1h', ms: 60 * 60 * 1000 },
  { id: '1d', label: '1d', ms: 24 * 60 * 60 * 1000 },
];

function formatBucketLabel(ms: number, bucketMs: number, multiDay: boolean): string {
  const d = new Date(ms);
  if (bucketMs >= 24 * 60 * 60 * 1000) {
    return d.toLocaleDateString([], { month: 'short', day: '2-digit' });
  }
  if (multiDay) {
    return d.toLocaleString([], {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  }
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatFullWindow(startMs: number, bucketMs: number): string {
  const start = new Date(startMs);
  const end = new Date(startMs + bucketMs);
  if (bucketMs >= 24 * 60 * 60 * 1000) {
    return start.toLocaleDateString([], { year: 'numeric', month: 'short', day: '2-digit' });
  }
  const datePart = start.toLocaleDateString([], { month: 'short', day: '2-digit' });
  const startTime = start.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  const endTime = end.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  return `${datePart}, ${startTime} – ${endTime}`;
}

function resolveAutoBucketMs(spanMs: number): { ms: number; label: string } {
  if (spanMs <= 12 * 60 * 1000) return { ms: 60 * 1000, label: '1m' };
  if (spanMs <= 2 * 60 * 60 * 1000) return { ms: 5 * 60 * 1000, label: '5m' };
  if (spanMs <= 12 * 60 * 60 * 1000) return { ms: 15 * 60 * 1000, label: '15m' };
  if (spanMs <= 48 * 60 * 60 * 1000) return { ms: 60 * 60 * 1000, label: '1h' };
  return { ms: 24 * 60 * 60 * 1000, label: '1d' };
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    name: string;
    value: number;
    color: string;
    payload: TrendBucket;
  }>;
}

function TrendTooltip({ active, payload }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const bucket = payload[0].payload;
  return (
    <div className="bg-zinc-950/95 border border-zinc-700/90 rounded-xl px-3.5 py-2.5 shadow-xl text-xs text-zinc-100 min-w-[200px] space-y-1.5">
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800 pb-1.5">
        <span className="font-mono text-[11px] text-zinc-300">{bucket.fullWindow}</span>
        {bucket.isSpike && (
          <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-red-400">
            <AlertTriangle size={11} /> Spike
          </span>
        )}
      </div>
      <div className="space-y-1 font-mono tabular-nums">
        <div className="flex items-center justify-between gap-4">
          <span className="text-sky-400 font-sans">Total Threats</span>
          <span className="font-bold text-white">{bucket.total}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-red-400 font-sans">Critical / High</span>
          <span className="font-semibold text-red-300">{bucket.criticalHigh}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-amber-400 font-sans">Medium / Low / Info</span>
          <span className="font-semibold text-amber-300">{bucket.mediumLow}</span>
        </div>
      </div>
    </div>
  );
}

interface SpikeDotProps {
  cx?: number;
  cy?: number;
  payload?: TrendBucket;
}

function SpikeHighlightDot({ cx, cy, payload }: SpikeDotProps) {
  if (typeof cx !== 'number' || typeof cy !== 'number' || !payload) return null;
  if (payload.isSpike) {
    return (
      <g>
        <circle cx={cx} cy={cy} r={6} fill="#ef4444" fillOpacity={0.22} />
        <circle cx={cx} cy={cy} r={3.5} fill="#ef4444" stroke="#ffffff" strokeWidth={1.25} />
      </g>
    );
  }
  if (payload.total > 0) {
    return <circle cx={cx} cy={cy} r={2.5} fill="#0ea5e9" stroke="#0f172a" strokeWidth={1} />;
  }
  return null;
}

export default function SiemThreatTrendChart({
  threats,
  parseThreatTimeMs,
  hasActiveFilters,
  onResetFilters,
}: SiemThreatTrendChartProps) {
  const [granularity, setGranularity] = useState<TrendGranularity>('auto');
  const [seriesMode, setSeriesMode] = useState<SeriesMode>('all');

  const trendStats = useMemo(() => {
    const timedEntries: Array<{ ms: number; severity: ThreatLogEntry['severity'] }> = [];
    for (const entry of threats) {
      const ms = parseThreatTimeMs(entry);
      if (ms !== null && Number.isFinite(ms)) {
        timedEntries.push({ ms, severity: entry.severity });
      }
    }

    if (timedEntries.length === 0) {
      return {
        buckets: [] as TrendBucket[],
        resolvedLabel: granularity === 'auto' ? '5m' : granularity,
        peakBucket: null as TrendBucket | null,
        avgPerBucket: 0,
        spikeCount: 0,
        spikeThreshold: 2,
      };
    }

    let minMs = timedEntries[0].ms;
    let maxMs = timedEntries[0].ms;
    for (const item of timedEntries) {
      if (item.ms < minMs) minMs = item.ms;
      if (item.ms > maxMs) maxMs = item.ms;
    }

    const spanMs = Math.max(0, maxMs - minMs);
    const chosenOption = GRANULARITY_OPTIONS.find((g) => g.id === granularity);
    const autoResolved = resolveAutoBucketMs(spanMs);
    let bucketMs = chosenOption?.ms ?? autoResolved.ms;
    let resolvedLabel = chosenOption?.ms ? chosenOption.label : autoResolved.label;

    const MAX_BUCKETS = 48;
    const rawCount = Math.floor(spanMs / bucketMs) + 1;
    if (rawCount > MAX_BUCKETS) {
      // Scale window cleanly so we always show the most recent MAX_BUCKETS intervals if granularity is small
      minMs = maxMs - (MAX_BUCKETS - 1) * bucketMs;
    }

    const alignedEnd = Math.floor(maxMs / bucketMs) * bucketMs;
    // Ensure at least 8 contiguous intervals so spikes and trends read cleanly even with recent bursts
    const minWindowStart = alignedEnd - 7 * bucketMs;
    const alignedStart = Math.min(Math.floor(minMs / bucketMs) * bucketMs, minWindowStart);
    const multiDay = alignedEnd - alignedStart >= 24 * 60 * 60 * 1000;

    const map = new Map<number, { total: number; criticalHigh: number; mediumLow: number }>();
    for (let t = alignedStart; t <= alignedEnd; t += bucketMs) {
      map.set(t, { total: 0, criticalHigh: 0, mediumLow: 0 });
    }

    for (const item of timedEntries) {
      const key = Math.floor(item.ms / bucketMs) * bucketMs;
      if (key < alignedStart || key > alignedEnd) continue;
      const cell = map.get(key);
      if (!cell) continue;
      cell.total += 1;
      if (item.severity === 'Critical' || item.severity === 'High') {
        cell.criticalHigh += 1;
      } else {
        cell.mediumLow += 1;
      }
    }

    const rawTotals = Array.from(map.values()).map((v) => v.total);
    const totalSum = rawTotals.reduce((acc, v) => acc + v, 0);
    const avgPerBucket = rawTotals.length > 0 ? totalSum / rawTotals.length : 0;
    const variance =
      rawTotals.length > 0
        ? rawTotals.reduce((acc, v) => acc + (v - avgPerBucket) ** 2, 0) / rawTotals.length
        : 0;
    const stdDev = Math.sqrt(variance);
    const spikeThreshold = Math.max(2, Number((avgPerBucket + Math.max(stdDev, 0.75)).toFixed(1)));

    const buckets: TrendBucket[] = [];
    let peakBucket: TrendBucket | null = null;
    let spikeCount = 0;

    for (const [bucketStartMs, counts] of map.entries()) {
      const isSpike = counts.total >= spikeThreshold;
      const bucket: TrendBucket = {
        bucketStartMs,
        label: formatBucketLabel(bucketStartMs, bucketMs, multiDay),
        fullWindow: formatFullWindow(bucketStartMs, bucketMs),
        total: counts.total,
        criticalHigh: counts.criticalHigh,
        mediumLow: counts.mediumLow,
        isSpike,
      };
      if (isSpike) spikeCount += 1;
      if (!peakBucket || bucket.total > peakBucket.total) {
        peakBucket = bucket;
      }
      buckets.push(bucket);
    }

    return {
      buckets,
      resolvedLabel,
      peakBucket,
      avgPerBucket,
      spikeCount,
      spikeThreshold,
    };
  }, [threats, parseThreatTimeMs, granularity]);

  return (
    <section
      data-testid="siem-trend-chart-section"
      aria-label="Threat Occurrence Trend Analysis"
      className="bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 sm:p-5 space-y-4"
    >
      {/* Header Row: Title, Unboxed Metadata Summary, and Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <TrendingUp size={16} className="text-sky-500 shrink-0" />
            <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
              Threat Activity Trend &amp; Spike Analysis
            </h4>
          </div>
          <div
            data-testid="siem-trend-summary"
            className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-zinc-500 dark:text-zinc-400 font-mono tabular-nums"
          >
            <span>
              Peak:{' '}
              <strong className="text-zinc-800 dark:text-zinc-200">
                {trendStats.peakBucket ? `${trendStats.peakBucket.total} events` : '0 events'}
              </strong>
              {trendStats.peakBucket && trendStats.peakBucket.total > 0
                ? ` (${trendStats.peakBucket.label})`
                : ''}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Avg:{' '}
              <strong className="text-zinc-800 dark:text-zinc-200">
                {trendStats.avgPerBucket.toFixed(1)}/{trendStats.resolvedLabel}
              </strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Spike Threshold:{' '}
              <strong className="text-zinc-800 dark:text-zinc-200">
                {trendStats.spikeThreshold}
              </strong>
            </span>
            <span aria-hidden="true">·</span>
            <span className={trendStats.spikeCount > 0 ? 'text-red-600 dark:text-red-400 font-semibold' : ''}>
              {trendStats.spikeCount === 1
                ? '1 spike detected'
                : `${trendStats.spikeCount} spikes detected`}
            </span>
          </div>
        </div>

        {/* Functional Controls: Series View & Time Bucket Granularity */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div
            role="group"
            aria-label="Chart series mode"
            className="inline-flex items-center gap-0.5 p-1 bg-zinc-200/70 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl"
          >
            {(
              [
                { id: 'all', label: 'All Series' },
                { id: 'total', label: 'Total Only' },
                { id: 'severity', label: 'By Severity' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                data-testid={`siem-trend-series-${opt.id}`}
                onClick={() => setSeriesMode(opt.id)}
                className={`px-2.5 py-1 rounded-lg font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  seriesMode === opt.id
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div
            role="group"
            aria-label="Time bucket interval"
            className="inline-flex items-center gap-0.5 p-1 bg-zinc-200/70 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl"
          >
            {GRANULARITY_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                data-testid={`siem-trend-bucket-${opt.id}`}
                onClick={() => setGranularity(opt.id)}
                className={`px-2 py-1 rounded-lg font-mono text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  granularity === opt.id
                    ? 'bg-white dark:bg-zinc-800 text-sky-600 dark:text-sky-400 shadow-xs'
                    : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Inline Legend Key */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-[11px] text-zinc-600 dark:text-zinc-400">
        {(seriesMode === 'all' || seriesMode === 'total') && (
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-sky-500 inline-block rounded-full" />
            <span>Total Occurrences</span>
          </span>
        )}
        {(seriesMode === 'all' || seriesMode === 'severity') && (
          <>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 h-0.5 bg-red-500 inline-block rounded-full" />
              <span>Critical &amp; High</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 h-0.5 bg-amber-500 inline-block rounded-full" />
              <span>Medium / Low / Info</span>
            </span>
          </>
        )}
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 border-t border-dashed border-red-500/80 inline-block" />
          <span>Spike Baseline ({trendStats.spikeThreshold})</span>
        </span>
      </div>

      {/* Chart Viewport */}
      {trendStats.buckets.length === 0 ? (
        <div
          data-testid="siem-trend-empty"
          className="h-[300px] min-h-[300px] w-full flex flex-col items-center justify-center gap-2 text-xs text-zinc-500 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl"
        >
          <p>No timestamped threat occurrences match the current filter criteria.</p>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={onResetFilters}
              className="px-3 py-1.5 rounded-lg font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors"
            >
              Reset Filters
            </button>
          )}
        </div>
      ) : (
        <div
          data-testid="siem-trend-chart-container"
          className="h-[300px] min-h-[300px] w-full min-w-0"
        >
          <ResponsiveContainer
            width="100%"
            height={300}
            minWidth={0}
            minHeight={300}
            initialDimension={{ width: 640, height: 300 }}
          >
            <LineChart
              data={trendStats.buckets}
              margin={{ top: 14, right: 18, left: 0, bottom: 8 }}
            >
              <CartesianGrid
                strokeDasharray="3 3"
                stroke="#3f3f46"
                strokeOpacity={0.25}
                vertical={false}
              />
              <XAxis
                dataKey="label"
                tick={{ fill: '#71717a', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                tickLine={false}
                axisLine={{ stroke: '#3f3f46', strokeOpacity: 0.4 }}
                minTickGap={24}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: '#71717a', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                tickLine={false}
                axisLine={false}
                width={34}
                domain={[0, (dataMax: number) => Math.max(dataMax + 1, Math.ceil(trendStats.spikeThreshold) + 1)]}
              />
              <Tooltip
                content={<TrendTooltip />}
                cursor={{ stroke: '#71717a', strokeWidth: 1, strokeDasharray: '4 4' }}
              />
              <ReferenceLine
                y={trendStats.spikeThreshold}
                stroke="#ef4444"
                strokeOpacity={0.55}
                strokeDasharray="5 4"
              />

              {(seriesMode === 'all' || seriesMode === 'total') && (
                <Line
                  type="monotone"
                  dataKey="total"
                  name="Total Threats"
                  stroke="#0ea5e9"
                  strokeWidth={2.5}
                  dot={<SpikeHighlightDot />}
                  activeDot={{ r: 5, fill: '#0ea5e9', stroke: '#ffffff', strokeWidth: 1.5 }}
                  isAnimationActive={false}
                />
              )}

              {(seriesMode === 'all' || seriesMode === 'severity') && (
                <>
                  <Line
                    type="monotone"
                    dataKey="criticalHigh"
                    name="Critical & High"
                    stroke="#ef4444"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 4.5, fill: '#ef4444', stroke: '#ffffff', strokeWidth: 1.5 }}
                    isAnimationActive={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="mediumLow"
                    name="Medium / Low / Info"
                    stroke="#f59e0b"
                    strokeWidth={1.75}
                    strokeDasharray="4 3"
                    dot={false}
                    activeDot={{ r: 4, fill: '#f59e0b', stroke: '#ffffff', strokeWidth: 1.5 }}
                    isAnimationActive={false}
                  />
                </>
              )}
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
