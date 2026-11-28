import React from 'react';
import { AlertTriangle } from 'lucide-react';

export interface ProtocolDonutTooltipDatum {
  name: string;
  value: number;
  percentage: string;
  activePercentage?: string;
  color: string;
}

interface DarkTooltipPayloadItem<T = any> {
  name?: string;
  value?: number;
  color?: string;
  dataKey?: string;
  payload?: T;
}

interface BaseDarkTooltipProps {
  active?: boolean;
  payload?: DarkTooltipPayloadItem[];
  label?: string | number;
}

export const PcapDonutDarkTooltip: React.FC<
  BaseDarkTooltipProps & { isFiltered?: boolean }
> = ({ active, payload, isFiltered = false }) => {
  if (!active || !payload || payload.length === 0) return null;
  const data = payload[0]?.payload as ProtocolDonutTooltipDatum | undefined;
  if (!data) return null;

  return (
    <div className="p-3 bg-zinc-950/95 backdrop-blur-md border border-zinc-700/80 text-zinc-100 rounded-xl text-xs font-mono shadow-2xl ring-1 ring-white/5 space-y-2 min-w-[180px]">
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800 pb-1.5">
        <span className="font-bold text-zinc-50 flex items-center gap-2">
          <span
            className="w-2.5 h-2.5 rounded-full shrink-0 ring-2 ring-white/10"
            style={{ backgroundColor: data.color }}
          />
          {data.name}
        </span>
        <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400">
          Protocol
        </span>
      </div>
      <div className="space-y-1">
        <div className="flex items-center justify-between gap-4">
          <span className="text-zinc-400">Volume:</span>
          <strong className="text-emerald-400">
            {data.value.toLocaleString()} pkts
          </strong>
        </div>
        {isFiltered && data.activePercentage ? (
          <>
            <div className="flex items-center justify-between gap-4">
              <span className="text-zinc-400">Visible Share:</span>
              <strong className="text-cyan-400">{data.activePercentage}%</strong>
            </div>
            <div className="flex items-center justify-between gap-4">
              <span className="text-zinc-400">Total Share:</span>
              <strong className="text-zinc-300">{data.percentage}%</strong>
            </div>
          </>
        ) : (
          <div className="flex items-center justify-between gap-4">
            <span className="text-zinc-400">Share:</span>
            <strong className="text-cyan-400">{data.percentage}%</strong>
          </div>
        )}
      </div>
    </div>
  );
};

export interface StackedProtocolSeriesMeta {
  key: 'TCP' | 'UDP' | 'ICMP' | 'Other';
  label: string;
  color: string;
}

export const PcapStackedBarDarkTooltip: React.FC<
  BaseDarkTooltipProps & {
    seriesMeta: ReadonlyArray<StackedProtocolSeriesMeta>;
    visibleProtocols: Record<string, boolean>;
  }
> = ({ active, payload, label, seriesMeta, visibleProtocols }) => {
  if (!active || !payload || payload.length === 0) return null;
  const row = payload[0]?.payload;
  if (!row) return null;

  const total = row.total || 0;
  const visibleSum = seriesMeta.reduce((acc, proto) => {
    if (!visibleProtocols[proto.key]) return acc;
    return acc + (Number(row[`raw${proto.key}`]) || 0);
  }, 0);
  const denom = visibleSum > 0 ? visibleSum : 1;

  return (
    <div className="p-3 bg-zinc-950/95 backdrop-blur-md border border-zinc-700/80 text-zinc-100 rounded-xl text-xs font-mono shadow-2xl ring-1 ring-white/5 space-y-2 min-w-[205px]">
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800 pb-1.5">
        <span className="font-bold text-zinc-50">Interval {label}</span>
        <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 font-bold text-[10px]">
          {total.toLocaleString()} pkts
        </span>
      </div>
      <div className="space-y-1.5">
        {seriesMeta.map((proto) => {
          if (!visibleProtocols[proto.key]) return null;
          const rawVal = Number(row[`raw${proto.key}`] ?? 0);
          const pct = ((rawVal / denom) * 100).toFixed(1);
          return (
            <div key={proto.key} className="flex items-center justify-between gap-4">
              <span className="flex items-center gap-2 text-zinc-300">
                <span
                  className="w-2.5 h-2.5 rounded-full shrink-0"
                  style={{ backgroundColor: proto.color }}
                />
                {proto.label}
              </span>
              <span className="text-zinc-100 font-semibold">
                {rawVal.toLocaleString()}{' '}
                <span className="text-zinc-400 font-normal">({pct}%)</span>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export interface TrafficVolumeTooltipRow {
  time: string;
  packets: number;
  kb: number;
  movingAvgPackets: number;
  movingAvgKb: number;
  isPacketSpike: boolean;
  isBandwidthSpike: boolean;
  packetDeviationPct: number;
  bandwidthDeviationPct: number;
}

export const PcapTrafficVolumeDarkTooltip: React.FC<
  BaseDarkTooltipProps & {
    metricMode: 'packets' | 'bandwidth' | 'both';
    showMovingAvg: boolean;
    hasClickHandler?: boolean;
  }
> = ({ active, payload, metricMode, showMovingAvg, hasClickHandler }) => {
  if (!active || !payload || payload.length === 0) return null;
  const row = payload[0]?.payload as TrafficVolumeTooltipRow | undefined;
  if (!row) return null;

  const spiked = metricMode === 'bandwidth' ? row.isBandwidthSpike : row.isPacketSpike;
  const devPct = metricMode === 'bandwidth' ? row.bandwidthDeviationPct : row.packetDeviationPct;

  return (
    <div className="p-3 bg-zinc-950/95 backdrop-blur-md border border-zinc-700/80 text-zinc-100 rounded-xl text-xs font-mono shadow-2xl ring-1 ring-white/5 space-y-2 min-w-[225px]">
      <div className="flex items-center justify-between border-b border-zinc-800 pb-1.5 gap-3">
        <span className="font-bold text-zinc-50">Time: {row.time}</span>
        {spiked ? (
          <span className="px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30 text-[10px] font-bold flex items-center gap-1">
            <AlertTriangle size={10} /> SPIKE
          </span>
        ) : (
          <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400">
            Baseline
          </span>
        )}
      </div>
      <div className="space-y-1">
        <div className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-zinc-400">
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
            Packet Rate:
          </span>
          <span className="font-bold text-emerald-400">
            {row.packets.toLocaleString()} pkts/s
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-zinc-400">
            <span className="w-2 h-2 rounded-full bg-blue-400" />
            Data Volume:
          </span>
          <span className="font-bold text-blue-400">
            {row.kb.toLocaleString()} KB/s
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-zinc-400">vs. Average:</span>
          <span
            className={`font-bold ${
              devPct > 30 ? 'text-amber-400' : 'text-zinc-200'
            }`}
          >
            {devPct >= 0 ? `+${devPct}%` : `${devPct}%`}
          </span>
        </div>
        {showMovingAvg && (
          <div className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-zinc-400">
              <span className="w-2 h-2 rounded-full bg-cyan-400" />
              Moving Avg:
            </span>
            <span className="text-cyan-400 font-semibold">
              {metricMode === 'bandwidth'
                ? `${row.movingAvgKb} KB/s`
                : `${row.movingAvgPackets} pkts/s`}
            </span>
          </div>
        )}
      </div>
      {hasClickHandler && (
        <p className="text-[10px] text-zinc-400 pt-1.5 border-t border-zinc-800/80">
          Click point to filter packet list to {row.time}
        </p>
      )}
    </div>
  );
};
