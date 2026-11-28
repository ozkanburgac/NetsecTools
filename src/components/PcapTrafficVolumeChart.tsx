import React, { useMemo, useState } from 'react';
import {
  Activity,
  TrendingUp,
  Zap,
  Clock,
  X,
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  ReferenceDot,
} from 'recharts';
import { PcapTrafficVolumeDarkTooltip } from './PcapDarkTooltip';

export interface TrafficVolumeTimelinePoint {
  time: string;
  second?: number;
  TCP?: number;
  UDP?: number;
  ICMP?: number;
  Other?: number;
  total?: number;
  bytes?: number;
  kb?: number;
}

export interface PcapTrafficVolumeChartProps {
  timeline?: Record<string, number>;
  bytesTimeline?: Record<string, number>;
  protocolTimeline?: TrafficVolumeTimelinePoint[];
  packets?: Array<{ time: number; protocol: string; length?: number }>;
  selectedTimeSecond?: number | null;
  onSelectTimeSecond?: (second: number | null) => void;
}

type MetricMode = 'packets' | 'bandwidth' | 'both';

interface ChartPoint {
  second: number;
  time: string;
  packets: number;
  bytes: number;
  kb: number;
  movingAvgPackets: number;
  movingAvgKb: number;
  isPacketSpike: boolean;
  isBandwidthSpike: boolean;
  packetDeviationPct: number;
  bandwidthDeviationPct: number;
}

export const PcapTrafficVolumeChart: React.FC<PcapTrafficVolumeChartProps> = ({
  timeline = {},
  bytesTimeline = {},
  protocolTimeline = [],
  packets = [],
  selectedTimeSecond = null,
  onSelectTimeSecond,
}) => {
  const [metricMode, setMetricMode] = useState<MetricMode>('packets');
  const [showBaseline, setShowBaseline] = useState(true);
  const [showMovingAvg, setShowMovingAvg] = useState(true);

  const { series, stats } = useMemo(() => {
    let rawPoints: Array<{ second: number; time: string; packets: number; bytes: number; kb: number }> = [];

    if (Array.isArray(protocolTimeline) && protocolTimeline.length > 0) {
      rawPoints = protocolTimeline.map((pt, idx) => {
        const sec = typeof pt.second === 'number' ? pt.second : idx;
        const pktCount =
          typeof pt.total === 'number'
            ? pt.total
            : (Number(pt.TCP) || 0) + (Number(pt.UDP) || 0) + (Number(pt.ICMP) || 0) + (Number(pt.Other) || 0);
        const bytesVal = typeof pt.bytes === 'number' ? pt.bytes : pktCount * 512;
        const kbVal = typeof pt.kb === 'number' ? pt.kb : Number((bytesVal / 1024).toFixed(2));
        return {
          second: sec,
          time: pt.time || `${sec}s`,
          packets: pktCount,
          bytes: bytesVal,
          kb: kbVal,
        };
      });
    } else if (timeline && Object.keys(timeline).length > 0) {
      const sorted = Object.entries(timeline)
        .map(([ts, count]) => ({
          ts: parseInt(ts, 10) || 0,
          tsKey: ts,
          packets: typeof count === 'number' ? count : 0,
        }))
        .sort((a, b) => a.ts - b.ts);

      const minTs = sorted[0]?.ts || 0;
      rawPoints = sorted.slice(0, 60).map((entry) => {
        const sec = entry.ts - minTs;
        const b = bytesTimeline?.[entry.tsKey] ?? entry.packets * 512;
        return {
          second: sec,
          time: `${sec}s`,
          packets: entry.packets,
          bytes: b,
          kb: Number((b / 1024).toFixed(2)),
        };
      });
    } else if (Array.isArray(packets) && packets.length > 0) {
      const secMap = new Map<number, { packets: number; bytes: number }>();
      packets.forEach((pkt) => {
        const sec = Math.max(0, Math.floor(Number(pkt.time) || 0));
        const cur = secMap.get(sec) || { packets: 0, bytes: 0 };
        cur.packets += 1;
        cur.bytes += Number(pkt.length) || 256;
        secMap.set(sec, cur);
      });
      rawPoints = Array.from(secMap.keys())
        .sort((a, b) => a - b)
        .map((sec) => {
          const entry = secMap.get(sec)!;
          return {
            second: sec,
            time: `${sec}s`,
            packets: entry.packets,
            bytes: entry.bytes,
            kb: Number((entry.bytes / 1024).toFixed(2)),
          };
        });
    }

    if (rawPoints.length === 0) {
      return {
        series: [] as ChartPoint[],
        stats: {
          avgPackets: 0,
          avgKb: 0,
          peakPackets: 0,
          peakPacketsTime: '0s',
          peakKb: 0,
          peakKbTime: '0s',
          packetThreshold: 0,
          kbThreshold: 0,
          totalBytes: 0,
          spikePoints: [] as ChartPoint[],
        },
      };
    }

    const n = rawPoints.length;
    const sumPackets = rawPoints.reduce((acc, p) => acc + p.packets, 0);
    const sumKb = rawPoints.reduce((acc, p) => acc + p.kb, 0);
    const sumBytes = rawPoints.reduce((acc, p) => acc + p.bytes, 0);

    const avgPackets = sumPackets / n;
    const avgKb = sumKb / n;

    const stdPackets = Math.sqrt(
      rawPoints.reduce((acc, p) => acc + Math.pow(p.packets - avgPackets, 2), 0) / n
    );
    const stdKb = Math.sqrt(
      rawPoints.reduce((acc, p) => acc + Math.pow(p.kb - avgKb, 2), 0) / n
    );

    const packetThreshold = Math.max(avgPackets * 1.35, avgPackets + 1.4 * stdPackets);
    const kbThreshold = Math.max(avgKb * 1.35, avgKb + 1.4 * stdKb);

    let peakPackets = -1;
    let peakPacketsTime = rawPoints[0].time;
    let peakKb = -1;
    let peakKbTime = rawPoints[0].time;

    const computed: ChartPoint[] = rawPoints.map((pt, idx) => {
      const windowStart = Math.max(0, idx - 1);
      const windowEnd = Math.min(n - 1, idx + 1);
      const slice = rawPoints.slice(windowStart, windowEnd + 1);
      const movingAvgPackets = Number(
        (slice.reduce((acc, s) => acc + s.packets, 0) / slice.length).toFixed(1)
      );
      const movingAvgKb = Number(
        (slice.reduce((acc, s) => acc + s.kb, 0) / slice.length).toFixed(2)
      );

      if (pt.packets > peakPackets) {
        peakPackets = pt.packets;
        peakPacketsTime = pt.time;
      }
      if (pt.kb > peakKb) {
        peakKb = pt.kb;
        peakKbTime = pt.time;
      }

      const isPacketSpike = stdPackets > 0 && pt.packets >= packetThreshold && pt.packets > avgPackets * 1.25;
      const isBandwidthSpike = stdKb > 0 && pt.kb >= kbThreshold && pt.kb > avgKb * 1.25;

      const packetDeviationPct =
        avgPackets > 0 ? Math.round(((pt.packets - avgPackets) / avgPackets) * 100) : 0;
      const bandwidthDeviationPct =
        avgKb > 0 ? Math.round(((pt.kb - avgKb) / avgKb) * 100) : 0;

      return {
        ...pt,
        movingAvgPackets,
        movingAvgKb,
        isPacketSpike,
        isBandwidthSpike,
        packetDeviationPct,
        bandwidthDeviationPct,
      };
    });

    const spikePoints = computed.filter((p) =>
      metricMode === 'bandwidth' ? p.isBandwidthSpike : p.isPacketSpike || p.isBandwidthSpike
    );

    return {
      series: computed,
      stats: {
        avgPackets: Number(avgPackets.toFixed(1)),
        avgKb: Number(avgKb.toFixed(1)),
        peakPackets,
        peakPacketsTime,
        peakKb: Number(peakKb.toFixed(1)),
        peakKbTime,
        packetThreshold: Math.round(packetThreshold),
        kbThreshold: Number(kbThreshold.toFixed(1)),
        totalBytes: sumBytes,
        spikePoints,
      },
    };
  }, [protocolTimeline, timeline, bytesTimeline, packets, metricMode]);

  if (series.length === 0) {
    return null;
  }

  const activeThreshold = metricMode === 'bandwidth' ? stats.kbThreshold : stats.packetThreshold;
  const activeAverage = metricMode === 'bandwidth' ? stats.avgKb : stats.avgPackets;
  const activeSpikes =
    metricMode === 'bandwidth'
      ? series.filter((p) => p.isBandwidthSpike)
      : series.filter((p) => p.isPacketSpike);

  const handlePointClick = (sec: number) => {
    if (!onSelectTimeSecond) return;
    if (selectedTimeSecond === sec) {
      onSelectTimeSecond(null);
    } else {
      onSelectTimeSecond(sec);
    }
  };

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5 shadow-sm">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-100 dark:border-zinc-800 pb-4">
        <div className="flex items-start gap-3">
          <div className="p-2.5 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-xl shrink-0">
            <TrendingUp size={20} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="font-semibold text-base text-zinc-900 dark:text-zinc-100">
                Traffic Volume Over Time
              </h4>
              {activeSpikes.length > 0 ? (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20">
                  <Zap size={11} />
                  {activeSpikes.length} {activeSpikes.length === 1 ? 'Spike' : 'Spikes'} Detected
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                  Steady Baseline
                </span>
              )}
              {selectedTimeSecond !== null && (
                <button
                  type="button"
                  onClick={() => onSelectTimeSecond && onSelectTimeSecond(null)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20 hover:bg-cyan-500/20 transition-colors"
                  title="Clear selected timestamp window filter"
                >
                  <Clock size={11} />
                  Filtering: {selectedTimeSecond}s
                  <X size={11} />
                </button>
              )}
            </div>
            <p className="text-xs text-zinc-500 mt-0.5">
              Time-series rate analysis highlighting anomalous network bursts above baseline ({series[0]?.time} – {series[series.length - 1]?.time})
            </p>
          </div>
        </div>

        {/* Metric & Overlay Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowBaseline((prev) => !prev)}
            className={`px-2.5 py-1.5 rounded-xl text-[11px] font-mono font-medium border transition-colors ${
              showBaseline
                ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-zinc-200 dark:border-zinc-800'
            }`}
            title="Toggle baseline average & spike threshold lines"
          >
            Spike Threshold
          </button>

          <button
            type="button"
            onClick={() => setShowMovingAvg((prev) => !prev)}
            className={`px-2.5 py-1.5 rounded-xl text-[11px] font-mono font-medium border transition-colors ${
              showMovingAvg
                ? 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border-cyan-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-zinc-200 dark:border-zinc-800'
            }`}
            title="Toggle 3-interval smoothed moving average trend"
          >
            Moving Avg
          </button>

          <div className="flex bg-zinc-100 dark:bg-zinc-950 p-1 rounded-xl border border-zinc-200 dark:border-zinc-800 text-[11px] font-mono">
            <button
              type="button"
              onClick={() => setMetricMode('packets')}
              className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                metricMode === 'packets'
                  ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              Packets/s
            </button>
            <button
              type="button"
              onClick={() => setMetricMode('bandwidth')}
              className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                metricMode === 'bandwidth'
                  ? 'bg-white dark:bg-zinc-800 text-blue-600 dark:text-blue-400 shadow-xs'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              KB/s
            </button>
            <button
              type="button"
              onClick={() => setMetricMode('both')}
              className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                metricMode === 'both'
                  ? 'bg-white dark:bg-zinc-800 text-violet-600 dark:text-violet-400 shadow-xs'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              Dual Axis
            </button>
          </div>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="p-3 bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <p className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Peak Packet Rate</p>
          <p className="text-sm font-mono font-bold text-zinc-900 dark:text-zinc-100 mt-0.5">
            {stats.peakPackets.toLocaleString()} <span className="text-[11px] font-normal text-zinc-500">pkts/s @ {stats.peakPacketsTime}</span>
          </p>
        </div>
        <div className="p-3 bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <p className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Peak Bandwidth</p>
          <p className="text-sm font-mono font-bold text-blue-600 dark:text-blue-400 mt-0.5">
            {stats.peakKb.toLocaleString()} <span className="text-[11px] font-normal text-zinc-500">KB/s @ {stats.peakKbTime}</span>
          </p>
        </div>
        <div className="p-3 bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <p className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Baseline Avg</p>
          <p className="text-sm font-mono font-bold text-emerald-600 dark:text-emerald-400 mt-0.5">
            {metricMode === 'bandwidth'
              ? `${stats.avgKb} KB/s`
              : `${stats.avgPackets} pkts/s`}
          </p>
        </div>
        <div className="p-3 bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <p className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Spike Cutoff (μ+1.4σ)</p>
          <p className="text-sm font-mono font-bold text-amber-600 dark:text-amber-400 mt-0.5">
            {metricMode === 'bandwidth'
              ? `${stats.kbThreshold} KB/s`
              : `${stats.packetThreshold.toLocaleString()} pkts/s`}
          </p>
        </div>
      </div>

      {/* Line Chart */}
      <div className="w-full min-w-0 h-[300px] min-h-[300px]">
        <ResponsiveContainer
          width="100%"
          height={300}
          minWidth={0}
          minHeight={300}
          initialDimension={{ width: 640, height: 300 }}
        >
          <LineChart
            data={series}
            margin={{ top: 12, right: metricMode === 'both' ? 16 : 12, left: 0, bottom: 4 }}
            onClick={(state: any) => {
              const sec = state?.activePayload?.[0]?.payload?.second;
              if (typeof sec === 'number') {
                handlePointClick(sec);
              }
            }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#3f3f46" opacity={0.25} vertical={false} />
            <XAxis
              dataKey="time"
              tick={{ fontSize: 11, fill: '#71717a' }}
              tickLine={false}
              axisLine={{ stroke: '#3f3f46', opacity: 0.4 }}
              interval="preserveStartEnd"
            />
            <YAxis
              yAxisId="left"
              tick={{ fontSize: 11, fill: '#71717a' }}
              tickLine={false}
              axisLine={false}
              width={48}
              tickFormatter={(v) => (metricMode === 'bandwidth' ? `${v}k` : `${v}`)}
            />
            {metricMode === 'both' && (
              <YAxis
                yAxisId="right"
                orientation="right"
                tick={{ fontSize: 11, fill: '#60a5fa' }}
                tickLine={false}
                axisLine={false}
                width={52}
                tickFormatter={(v) => `${v}KB`}
              />
            )}

            <Tooltip
              cursor={{ stroke: '#52525b', strokeWidth: 1, strokeDasharray: '4 4' }}
              wrapperStyle={{ outline: 'none', zIndex: 50 }}
              content={
                <PcapTrafficVolumeDarkTooltip
                  metricMode={metricMode}
                  showMovingAvg={showMovingAvg}
                  hasClickHandler={Boolean(onSelectTimeSecond)}
                />
              }
            />

            {showBaseline && metricMode !== 'both' && (
              <>
                <ReferenceLine
                  yAxisId="left"
                  y={activeAverage}
                  stroke="#71717a"
                  strokeDasharray="3 3"
                  label={{
                    value: 'Avg',
                    position: 'insideTopRight',
                    fill: '#71717a',
                    fontSize: 10,
                  }}
                />
                <ReferenceLine
                  yAxisId="left"
                  y={activeThreshold}
                  stroke="#f59e0b"
                  strokeDasharray="5 5"
                  label={{
                    value: 'Spike Threshold',
                    position: 'insideTopRight',
                    fill: '#f59e0b',
                    fontSize: 10,
                  }}
                />
              </>
            )}

            {selectedTimeSecond !== null && (
              <ReferenceLine
                yAxisId="left"
                x={`${selectedTimeSecond}s`}
                stroke="#06b6d4"
                strokeWidth={2}
              />
            )}

            {(metricMode === 'packets' || metricMode === 'both') && (
              <Line
                yAxisId="left"
                type="monotone"
                dataKey="packets"
                name="Packets/s"
                stroke="#10b981"
                strokeWidth={2.5}
                activeDot={{ r: 6, fill: '#10b981', stroke: '#ffffff', strokeWidth: 2 }}
                dot={(props: any) => {
                  const { cx, cy, payload, index } = props;
                  if (typeof cx !== 'number' || typeof cy !== 'number') return <g key={`empty-${index}`} />;
                  if (payload?.isPacketSpike) {
                    return (
                      <circle
                        key={`spike-pkt-${index}`}
                        cx={cx}
                        cy={cy}
                        r={5}
                        fill="#ef4444"
                        stroke="#fef2f2"
                        strokeWidth={1.5}
                      />
                    );
                  }
                  return (
                    <circle
                      key={`dot-pkt-${index}`}
                      cx={cx}
                      cy={cy}
                      r={2.5}
                      fill="#10b981"
                    />
                  );
                }}
              />
            )}

            {(metricMode === 'bandwidth' || metricMode === 'both') && (
              <Line
                yAxisId={metricMode === 'both' ? 'right' : 'left'}
                type="monotone"
                dataKey="kb"
                name="KB/s"
                stroke="#3b82f6"
                strokeWidth={2.5}
                activeDot={{ r: 6, fill: '#3b82f6', stroke: '#ffffff', strokeWidth: 2 }}
                dot={(props: any) => {
                  const { cx, cy, payload, index } = props;
                  if (typeof cx !== 'number' || typeof cy !== 'number') return <g key={`empty-kb-${index}`} />;
                  if (payload?.isBandwidthSpike) {
                    return (
                      <circle
                        key={`spike-kb-${index}`}
                        cx={cx}
                        cy={cy}
                        r={5}
                        fill="#f59e0b"
                        stroke="#fffbeb"
                        strokeWidth={1.5}
                      />
                    );
                  }
                  return (
                    <circle
                      key={`dot-kb-${index}`}
                      cx={cx}
                      cy={cy}
                      r={2.5}
                      fill="#3b82f6"
                    />
                  );
                }}
              />
            )}

            {showMovingAvg && metricMode === 'packets' && (
              <Line
                yAxisId="left"
                type="monotone"
                dataKey="movingAvgPackets"
                name="3s Moving Avg"
                stroke="#06b6d4"
                strokeWidth={1.75}
                strokeDasharray="4 4"
                dot={false}
              />
            )}

            {showMovingAvg && metricMode === 'bandwidth' && (
              <Line
                yAxisId="left"
                type="monotone"
                dataKey="movingAvgKb"
                name="3s Moving Avg (KB/s)"
                stroke="#06b6d4"
                strokeWidth={1.75}
                strokeDasharray="4 4"
                dot={false}
              />
            )}

            {metricMode !== 'both' &&
              activeSpikes.map((sp) => (
                <ReferenceDot
                  key={`ref-spike-${sp.second}`}
                  yAxisId="left"
                  x={sp.time}
                  y={metricMode === 'bandwidth' ? sp.kb : sp.packets}
                  r={7}
                  fill="rgba(239, 68, 68, 0.18)"
                  stroke="#ef4444"
                  strokeWidth={1.5}
                />
              ))}
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* Detected Spike Intervals Interactive Strip */}
      <div className="pt-3 border-t border-zinc-100 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
            <Activity size={13} className="text-amber-500" />
            Spike Intervals:
          </span>
          {activeSpikes.length > 0 ? (
            activeSpikes.map((sp) => {
              const isSelected = selectedTimeSecond === sp.second;
              const valLabel =
                metricMode === 'bandwidth'
                  ? `${sp.kb} KB/s (+${sp.bandwidthDeviationPct}%)`
                  : `${sp.packets.toLocaleString()} pkts (+${sp.packetDeviationPct}%)`;
              return (
                <button
                  key={sp.second}
                  type="button"
                  onClick={() => handlePointClick(sp.second)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border transition-all flex items-center gap-1.5 ${
                    isSelected
                      ? 'bg-red-500 text-white border-red-500 shadow-sm'
                      : 'bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border-red-500/25'
                  }`}
                  title={`Click to filter Packet Detail List to ${sp.time} window`}
                >
                  <Zap size={11} />
                  <span>{sp.time}:</span>
                  <span>{valLabel}</span>
                </button>
              );
            })
          ) : (
            <span className="text-xs text-zinc-500 italic">
              No anomalous spikes exceeded the μ+1.4σ threshold.
            </span>
          )}
        </div>

        <div className="flex items-center gap-3 text-[11px] font-mono text-zinc-500">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block" />
            Packets/s
          </span>
          {(metricMode === 'bandwidth' || metricMode === 'both') && (
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-blue-500 inline-block" />
              KB/s
            </span>
          )}
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500 inline-block" />
            Spike
          </span>
        </div>
      </div>
    </div>
  );
};
