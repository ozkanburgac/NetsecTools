import React, { useEffect, useMemo, useState } from 'react';
import { 
  BarChart3, 
  PieChart as PieChartIcon, 
  Server, 
  Activity,
  Layers,
  RotateCcw
} from 'lucide-react';
import { 
  PieChart, 
  Pie, 
  Cell, 
  Tooltip, 
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid
} from 'recharts';
import { getProtocolColor } from './PcapTrafficFlowGraph';
import { PcapDonutDarkTooltip, PcapStackedBarDarkTooltip } from './PcapDarkTooltip';

export interface ProtocolTimelinePoint {
  time: string;
  second?: number;
  TCP: number;
  UDP: number;
  ICMP: number;
  Other: number;
  total?: number;
}

export interface PcapSummaryPanelProps {
  srcIps?: Record<string, number>;
  dstIps?: Record<string, number>;
  srcPorts?: Record<string, number>;
  dstPorts?: Record<string, number>;
  protocols?: Record<string, number>;
  packetCount?: number;
  timeline?: Record<string, number>;
  protocolTimeline?: ProtocolTimelinePoint[];
  packets?: Array<{ time: number; protocol: string; length?: number }>;
  onSelectIp?: (ip: string) => void;
}

const STACK_PROTOCOLS = [
  { key: 'TCP', label: 'TCP', color: '#3b82f6', dotClass: 'bg-blue-500' },
  { key: 'UDP', label: 'UDP', color: '#10b981', dotClass: 'bg-emerald-500' },
  { key: 'ICMP', label: 'ICMP', color: '#f59e0b', dotClass: 'bg-amber-500' },
  { key: 'Other', label: 'Other', color: '#8b5cf6', dotClass: 'bg-violet-500' },
] as const;

type StackProtocolKey = (typeof STACK_PROTOCOLS)[number]['key'];

function classifyProtocolGroup(protoRaw: string): StackProtocolKey {
  const p = (protoRaw || '').toUpperCase().trim();
  if (['TCP', 'HTTP', 'HTTPS', 'TLS', 'SSL', 'SSH', 'FTP', 'SMTP', 'SMB', 'RDP', 'MYSQL', 'REDIS', 'IMAP', 'POP3'].includes(p)) {
    return 'TCP';
  }
  if (['UDP', 'DNS', 'NTP', 'DHCP', 'QUIC', 'SNMP', 'TFTP'].includes(p)) {
    return 'UDP';
  }
  if (p === 'ICMP' || p === 'ICMPV6') {
    return 'ICMP';
  }
  return 'Other';
}

const WELL_KNOWN_PORTS: Record<string, string> = {
  '80': 'HTTP',
  '443': 'HTTPS',
  '53': 'DNS',
  '22': 'SSH',
  '21': 'FTP',
  '25': 'SMTP',
  '110': 'POP3',
  '143': 'IMAP',
  '445': 'SMB / NetBIOS',
  '3389': 'RDP',
  '8080': 'HTTP-Proxy',
  '8443': 'HTTPS-Alt',
  '3306': 'MySQL',
  '5432': 'PostgreSQL',
  '6379': 'Redis',
  '27017': 'MongoDB',
  '123': 'NTP',
  '67': 'DHCP BootP',
  '68': 'DHCP Client',
  '54321': 'Dynamic Ephemeral',
  '12345': 'Dynamic Ephemeral',
  '49152': 'Dynamic Private',
};

export const PcapSummaryPanel: React.FC<PcapSummaryPanelProps> = ({
  srcIps = {},
  dstIps = {},
  srcPorts = {},
  dstPorts = {},
  protocols = {},
  packetCount = 100,
  timeline = {},
  protocolTimeline,
  packets = [],
  onSelectIp,
}) => {
  const [stackMode, setStackMode] = useState<'count' | 'percent'>('count');
  const [visibleProtocols, setVisibleProtocols] = useState<Record<StackProtocolKey, boolean>>({
    TCP: true,
    UDP: true,
    ICMP: true,
    Other: true,
  });
  const [hiddenDonutProtocols, setHiddenDonutProtocols] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setHiddenDonutProtocols({});
  }, [protocols]);

  const toggleProtocolVisibility = (key: StackProtocolKey) => {
    setVisibleProtocols((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      // Keep at least one protocol visible
      if (!Object.values(next).some(Boolean)) return prev;
      return next;
    });
  };

  const toggleDonutProtocol = (protoName: string) => {
    setHiddenDonutProtocols((prev) => ({
      ...prev,
      [protoName]: !prev[protoName],
    }));
  };
  // Top 5 Source Talkers
  const topSrcTalkers = useMemo(() => {
    return Object.entries(srcIps)
      .sort(([, a], [, b]) => (b as number) - (a as number))
      .slice(0, 5)
      .map(([ip, count]) => {
        const c = typeof count === 'number' ? count : 0;
        const pct = packetCount > 0 ? ((c / packetCount) * 100).toFixed(1) : '0';
        return { ip, count: c, pct };
      });
  }, [srcIps, packetCount]);

  // Top 5 Destination Talkers
  const topDstTalkers = useMemo(() => {
    return Object.entries(dstIps)
      .sort(([, a], [, b]) => (b as number) - (a as number))
      .slice(0, 5)
      .map(([ip, count]) => {
        const c = typeof count === 'number' ? count : 0;
        const pct = packetCount > 0 ? ((c / packetCount) * 100).toFixed(1) : '0';
        return { ip, count: c, pct };
      });
  }, [dstIps, packetCount]);

  // Common Source Ports
  const topSrcPortsList = useMemo(() => {
    return Object.entries(srcPorts)
      .sort(([, a], [, b]) => (b as number) - (a as number))
      .slice(0, 5)
      .map(([port, count]) => {
        const c = typeof count === 'number' ? count : 0;
        const service = WELL_KNOWN_PORTS[port] || `Port ${port}`;
        const pct = packetCount > 0 ? ((c / packetCount) * 100).toFixed(1) : '0';
        return { port, service, count: c, pct };
      });
  }, [srcPorts, packetCount]);

  // Common Destination Ports
  const topDstPortsList = useMemo(() => {
    return Object.entries(dstPorts)
      .sort(([, a], [, b]) => (b as number) - (a as number))
      .slice(0, 5)
      .map(([port, count]) => {
        const c = typeof count === 'number' ? count : 0;
        const service = WELL_KNOWN_PORTS[port] || `Port ${port}`;
        const pct = packetCount > 0 ? ((c / packetCount) * 100).toFixed(1) : '0';
        return { port, service, count: c, pct };
      });
  }, [dstPorts, packetCount]);

  // Protocol Distribution for Donut Chart
  const protocolDonutData = useMemo(() => {
    const rawSum = Object.values(protocols).reduce<number>((sum, val) => sum + (typeof val === 'number' ? val : 0), 0);
    const totalP = rawSum > 0 ? rawSum : (typeof packetCount === 'number' && packetCount > 0 ? packetCount : 100);
    return Object.entries(protocols)
      .sort(([, a], [, b]) => (Number(b) || 0) - (Number(a) || 0))
      .map(([proto, count]) => {
        const c = typeof count === 'number' ? count : 0;
        const colorInfo = getProtocolColor(proto);
        const pct = totalP > 0 ? ((c / totalP) * 100).toFixed(1) : '0';
        return {
          name: proto.toUpperCase(),
          value: c,
          percentage: pct,
          color: colorInfo.stroke,
        };
      });
  }, [protocols, packetCount]);

  const totalProtocolVolume = useMemo(() => {
    return protocolDonutData.reduce((sum, d) => sum + d.value, 0);
  }, [protocolDonutData]);

  const visibleProtocolDonutData = useMemo(() => {
    const active = protocolDonutData.filter((d) => !hiddenDonutProtocols[d.name]);
    const activeSum = active.reduce((sum, d) => sum + d.value, 0);
    return active.map((d) => ({
      ...d,
      activePercentage: activeSum > 0 ? ((d.value / activeSum) * 100).toFixed(1) : '0',
    }));
  }, [protocolDonutData, hiddenDonutProtocols]);

  const visibleProtocolVolume = useMemo(() => {
    return visibleProtocolDonutData.reduce((sum, d) => sum + d.value, 0);
  }, [visibleProtocolDonutData]);

  const hiddenDonutCount = protocolDonutData.length - visibleProtocolDonutData.length;

  // Build Stacked Bar Chart series (TCP / UDP / ICMP / Other) over capture duration
  const stackedTimelineData = useMemo(() => {
    let baseSeries: Array<{ time: string; TCP: number; UDP: number; ICMP: number; Other: number; total: number }> = [];

    if (Array.isArray(protocolTimeline) && protocolTimeline.length > 0) {
      baseSeries = protocolTimeline.map((pt, idx) => {
        const tcp = Number(pt.TCP) || 0;
        const udp = Number(pt.UDP) || 0;
        const icmp = Number(pt.ICMP) || 0;
        const other = Number(pt.Other) || 0;
        return {
          time: pt.time || `${idx}s`,
          TCP: tcp,
          UDP: udp,
          ICMP: icmp,
          Other: other,
          total: tcp + udp + icmp + other,
        };
      });
    } else if (Array.isArray(packets) && packets.length > 0) {
      const bucketMap = new Map<number, { TCP: number; UDP: number; ICMP: number; Other: number }>();
      packets.forEach((pkt) => {
        const sec = Math.max(0, Math.floor(Number(pkt.time) || 0));
        if (!bucketMap.has(sec)) {
          bucketMap.set(sec, { TCP: 0, UDP: 0, ICMP: 0, Other: 0 });
        }
        const bucket = bucketMap.get(sec)!;
        bucket[classifyProtocolGroup(pkt.protocol)] += 1;
      });

      const sortedSecs = Array.from(bucketMap.keys()).sort((a, b) => a - b);
      baseSeries = sortedSecs.map((sec) => {
        const b = bucketMap.get(sec)!;
        return {
          time: `${sec}s`,
          TCP: b.TCP,
          UDP: b.UDP,
          ICMP: b.ICMP,
          Other: b.Other,
          total: b.TCP + b.UDP + b.ICMP + b.Other,
        };
      });
    } else if (timeline && Object.keys(timeline).length > 0) {
      const sortedEntries = Object.entries(timeline)
        .map(([ts, count]) => ({ ts: parseInt(ts, 10) || 0, count: Number(count) || 0 }))
        .sort((a, b) => a.ts - b.ts);
      const minTs = sortedEntries[0]?.ts || 0;

      // Derive ratios from aggregate protocols map
      let rawTcp = 0;
      let rawUdp = 0;
      let rawIcmp = 0;
      let rawOther = 0;
      Object.entries(protocols).forEach(([proto, count]) => {
        const c = Number(count) || 0;
        const grp = classifyProtocolGroup(proto);
        if (grp === 'TCP') rawTcp += c;
        else if (grp === 'UDP') rawUdp += c;
        else if (grp === 'ICMP') rawIcmp += c;
        else rawOther += c;
      });
      const sumProto = rawTcp + rawUdp + rawIcmp + rawOther || 1;

      baseSeries = sortedEntries.slice(0, 30).map((entry) => {
        const udp = Math.round((entry.count * rawUdp) / sumProto);
        const icmp = Math.round((entry.count * rawIcmp) / sumProto);
        const other = Math.round((entry.count * rawOther) / sumProto);
        const tcp = Math.max(0, entry.count - udp - icmp - other);
        return {
          time: `${entry.ts - minTs}s`,
          TCP: tcp,
          UDP: udp,
          ICMP: icmp,
          Other: other,
          total: tcp + udp + icmp + other,
        };
      });
    }

    return baseSeries.map((row) => {
      const visibleSum =
        (visibleProtocols.TCP ? row.TCP : 0) +
        (visibleProtocols.UDP ? row.UDP : 0) +
        (visibleProtocols.ICMP ? row.ICMP : 0) +
        (visibleProtocols.Other ? row.Other : 0);

      if (stackMode === 'percent') {
        const denom = visibleSum > 0 ? visibleSum : 1;
        return {
          time: row.time,
          TCP: Number(((row.TCP / denom) * 100).toFixed(1)),
          UDP: Number(((row.UDP / denom) * 100).toFixed(1)),
          ICMP: Number(((row.ICMP / denom) * 100).toFixed(1)),
          Other: Number(((row.Other / denom) * 100).toFixed(1)),
          rawTCP: row.TCP,
          rawUDP: row.UDP,
          rawICMP: row.ICMP,
          rawOther: row.Other,
          total: row.total,
        };
      }

      return {
        ...row,
        rawTCP: row.TCP,
        rawUDP: row.UDP,
        rawICMP: row.ICMP,
        rawOther: row.Other,
      };
    });
  }, [protocolTimeline, packets, timeline, protocols, stackMode, visibleProtocols]);

  const stackedSummaryMetrics = useMemo(() => {
    const totals = { TCP: 0, UDP: 0, ICMP: 0, Other: 0, peakBucket: 0, peakTime: '0s' };
    stackedTimelineData.forEach((d) => {
      totals.TCP += d.rawTCP;
      totals.UDP += d.rawUDP;
      totals.ICMP += d.rawICMP;
      totals.Other += d.rawOther;
      if (d.total > totals.peakBucket) {
        totals.peakBucket = d.total;
        totals.peakTime = d.time;
      }
    });
    return totals;
  }, [stackedTimelineData]);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-xl">
            <Activity size={18} />
          </div>
          <div>
            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              Statistical Summary Panel
              <span className="px-2 py-0.5 text-[10px] font-mono bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-full font-bold border border-emerald-500/20">
                Live Metrics
              </span>
            </h3>
            <p className="text-xs text-zinc-500">
              Top talkers, common port distributions, protocol composition &amp; duration timeline
            </p>
          </div>
        </div>
      </div>

      {/* Grid Dashboard */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Panel 1: Top 5 Talkers (Source & Destination IPs) */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4 shadow-sm flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
            <div className="flex items-center gap-2">
              <BarChart3 size={18} className="text-emerald-500" />
              <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Top 5 Talkers</h4>
            </div>
            <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">Click for OSINT</span>
          </div>

          <div className="space-y-4">
            {/* Top Source IPs */}
            <div className="space-y-2">
              <p className="text-[11px] font-mono font-bold text-zinc-400 uppercase tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500" /> Top Source Talkers
              </p>
              <div className="space-y-1.5">
                {topSrcTalkers.map((item, idx) => (
                  <div
                    key={idx}
                    onClick={() => onSelectIp && onSelectIp(item.ip)}
                    className="p-2.5 bg-zinc-50 dark:bg-zinc-950/80 hover:border-emerald-500/60 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono cursor-pointer transition-all hover:scale-[1.01]"
                  >
                    <div className="flex items-center gap-2">
                      <span className="w-5 h-5 rounded-md bg-emerald-500/10 text-emerald-500 font-bold text-[10px] flex items-center justify-center shrink-0">
                        #{idx + 1}
                      </span>
                      <span className="font-bold text-emerald-600 dark:text-emerald-400 hover:underline">{item.ip}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] text-zinc-500 font-normal">{item.pct}%</span>
                      <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-500 font-bold text-[10px]">
                        {item.count} pkts
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Top Destination IPs */}
            <div className="space-y-2 pt-2 border-t border-zinc-100 dark:border-zinc-800/80">
              <p className="text-[11px] font-mono font-bold text-zinc-400 uppercase tracking-wider flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-cyan-500" /> Top Destination Talkers
              </p>
              <div className="space-y-1.5">
                {topDstTalkers.map((item, idx) => (
                  <div
                    key={idx}
                    onClick={() => onSelectIp && onSelectIp(item.ip)}
                    className="p-2.5 bg-zinc-50 dark:bg-zinc-950/80 hover:border-cyan-500/60 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono cursor-pointer transition-all hover:scale-[1.01]"
                  >
                    <div className="flex items-center gap-2">
                      <span className="w-5 h-5 rounded-md bg-cyan-500/10 text-cyan-500 font-bold text-[10px] flex items-center justify-center shrink-0">
                        #{idx + 1}
                      </span>
                      <span className="font-bold text-cyan-600 dark:text-cyan-400 hover:underline">{item.ip}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] text-zinc-500 font-normal">{item.pct}%</span>
                      <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-500 font-bold text-[10px]">
                        {item.count} pkts
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Panel 2: Common Ports Distribution */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4 shadow-sm flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
            <div className="flex items-center gap-2">
              <Server size={18} className="text-blue-500" />
              <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Common Ports</h4>
            </div>
            <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">Service Breakdown</span>
          </div>

          <div className="space-y-4">
            {/* Top Destination Ports */}
            <div className="space-y-2">
              <p className="text-[11px] font-mono font-bold text-zinc-400 uppercase tracking-wider">
                Destination Service Ports
              </p>
              <div className="space-y-2">
                {topDstPortsList.map((item, idx) => (
                  <div key={idx} className="space-y-1">
                    <div className="flex justify-between text-xs font-mono">
                      <span className="font-bold text-zinc-800 dark:text-zinc-200">
                        Port {item.port} <span className="text-zinc-500 font-normal">({item.service})</span>
                      </span>
                      <span className="text-zinc-400">{item.count} pkts ({item.pct}%)</span>
                    </div>
                    <div className="w-full bg-zinc-100 dark:bg-zinc-950 rounded-full h-2 overflow-hidden border border-zinc-200/60 dark:border-zinc-800">
                      <div
                        className="bg-blue-500 h-full rounded-full transition-all duration-500"
                        style={{ width: `${Math.max(8, Number(item.pct))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Top Source Ports */}
            <div className="space-y-2 pt-2 border-t border-zinc-100 dark:border-zinc-800/80">
              <p className="text-[11px] font-mono font-bold text-zinc-400 uppercase tracking-wider">
                Source Ephemeral / Client Ports
              </p>
              <div className="space-y-2">
                {topSrcPortsList.map((item, idx) => (
                  <div key={idx} className="space-y-1">
                    <div className="flex justify-between text-xs font-mono">
                      <span className="font-bold text-zinc-800 dark:text-zinc-200">
                        Port {item.port} <span className="text-zinc-500 font-normal">({item.service})</span>
                      </span>
                      <span className="text-zinc-400">{item.count} pkts ({item.pct}%)</span>
                    </div>
                    <div className="w-full bg-zinc-100 dark:bg-zinc-950 rounded-full h-2 overflow-hidden border border-zinc-200/60 dark:border-zinc-800">
                      <div
                        className="bg-purple-500 h-full rounded-full transition-all duration-500"
                        style={{ width: `${Math.max(8, Number(item.pct))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Panel 3: Protocol Distribution Donut Chart */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4 shadow-sm flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-zinc-100 dark:border-zinc-800 pb-3">
            <div className="flex items-center gap-2">
              <PieChartIcon size={18} className="text-purple-500" />
              <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">Protocol Composition</h4>
            </div>
            <div className="flex items-center gap-2">
              {hiddenDonutCount > 0 && (
                <button
                  type="button"
                  onClick={() => setHiddenDonutProtocols({})}
                  className="px-2 py-0.5 rounded-md bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 text-purple-400 text-[10px] font-mono font-semibold flex items-center gap-1 transition-colors"
                  title="Show all hidden protocols"
                >
                  <RotateCcw size={10} />
                  Reset
                </button>
              )}
              <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest">
                {visibleProtocolDonutData.length}/{protocolDonutData.length} Active
              </span>
            </div>
          </div>

          {/* Interactive Recharts Donut Chart */}
          <div className="relative w-full min-w-0 h-[300px] min-h-[300px] flex items-center justify-center">
            {visibleProtocolDonutData.length > 0 ? (
              <ResponsiveContainer
                width="100%"
                height={300}
                minWidth={0}
                minHeight={300}
                initialDimension={{ width: 384, height: 300 }}
              >
                <PieChart>
                  <Pie
                    data={visibleProtocolDonutData}
                    cx="50%"
                    cy="50%"
                    innerRadius={62}
                    outerRadius={90}
                    paddingAngle={3}
                    dataKey="value"
                    isAnimationActive={true}
                  >
                    {visibleProtocolDonutData.map((entry) => (
                      <Cell key={`cell-${entry.name}`} fill={entry.color} stroke="#18181b" strokeWidth={2} />
                    ))}
                  </Pie>
                  <Tooltip
                    wrapperStyle={{ outline: 'none', zIndex: 50 }}
                    content={<PcapDonutDarkTooltip isFiltered={hiddenDonutCount > 0} />}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex flex-col items-center justify-center text-center gap-2 px-4">
                <p className="text-xs font-mono text-zinc-400">All protocol slices hidden</p>
                <button
                  type="button"
                  onClick={() => setHiddenDonutProtocols({})}
                  className="px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-100 border border-zinc-700 text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors"
                >
                  <RotateCcw size={12} />
                  Show All Protocols
                </button>
              </div>
            )}

            {/* Donut Hole Center Label */}
            {visibleProtocolDonutData.length > 0 && (
              <div className="absolute inset-0 pointer-events-none flex flex-col items-center justify-center text-center">
                <span className="text-[11px] font-mono text-zinc-500 uppercase tracking-wider">
                  {hiddenDonutCount > 0 ? 'Filtered' : 'Volume'}
                </span>
                <span className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {visibleProtocolVolume.toLocaleString()} <span className="text-[10px] font-normal text-zinc-400">pkts</span>
                </span>
                {hiddenDonutCount > 0 && (
                  <span className="text-[10px] font-mono text-zinc-500">
                    of {totalProtocolVolume.toLocaleString()}
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Interactive Protocol Legend Filter Items */}
          <div className="space-y-1.5 pt-2 border-t border-zinc-100 dark:border-zinc-800">
            <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
              <span>Click legend items to filter slices</span>
              {hiddenDonutCount > 0 && (
                <span className="text-purple-400">{hiddenDonutCount} hidden</span>
              )}
            </div>
            <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
              {protocolDonutData.map((item) => {
                const isVisible = !hiddenDonutProtocols[item.name];
                return (
                  <button
                    key={item.name}
                    type="button"
                    aria-pressed={isVisible}
                    onClick={() => toggleDonutProtocol(item.name)}
                    title={isVisible ? `Click to hide ${item.name} slice` : `Click to show ${item.name} slice`}
                    className={`flex items-center justify-between p-1.5 rounded-lg border text-left transition-all cursor-pointer ${
                      isVisible
                        ? 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800 hover:border-purple-500/60 shadow-xs'
                        : 'bg-zinc-100/50 dark:bg-zinc-950/25 border-zinc-200/40 dark:border-zinc-800/40 opacity-45 hover:opacity-75'
                    }`}
                  >
                    <span
                      className={`flex items-center gap-1.5 font-bold truncate ${
                        isVisible
                          ? 'text-zinc-800 dark:text-zinc-200'
                          : 'text-zinc-500 line-through'
                      }`}
                    >
                      <span
                        className="w-2 h-2 rounded-full shrink-0 transition-transform"
                        style={{
                          backgroundColor: isVisible ? item.color : '#71717a',
                        }}
                      />
                      {item.name}
                    </span>
                    <span className="text-zinc-400 text-[10px] shrink-0 ml-1">
                      {item.percentage}%
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Stacked Bar Chart: Packet Protocol Distribution Over Capture Duration */}
      {stackedTimelineData.length > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4 shadow-sm">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-zinc-100 dark:border-zinc-800 pb-3">
            <div className="flex items-center gap-2.5">
              <div className="p-2 bg-blue-500/10 text-blue-600 dark:text-blue-400 rounded-xl">
                <Layers size={18} />
              </div>
              <div>
                <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  Protocol Distribution Over Capture Duration
                  <span className="px-2 py-0.5 text-[10px] font-mono bg-blue-500/10 text-blue-600 dark:text-blue-400 rounded-full font-bold border border-blue-500/20">
                    {stackedTimelineData.length} Intervals ({stackedTimelineData[0]?.time} – {stackedTimelineData[stackedTimelineData.length - 1]?.time})
                  </span>
                </h4>
                <p className="text-xs text-zinc-500">
                  Stacked breakdown of TCP, UDP, ICMP &amp; Other traffic volume across capture duration (Peak: <span className="font-mono font-semibold text-zinc-700 dark:text-zinc-300">{stackedSummaryMetrics.peakBucket} pkts @ {stackedSummaryMetrics.peakTime}</span>)
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {/* Interactive Protocol Toggles */}
              <div className="flex items-center gap-1.5 flex-wrap">
                {STACK_PROTOCOLS.map((proto) => {
                  const active = visibleProtocols[proto.key];
                  const countVal = stackedSummaryMetrics[proto.key];
                  return (
                    <button
                      key={proto.key}
                      type="button"
                      onClick={() => toggleProtocolVisibility(proto.key)}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border transition-all flex items-center gap-1.5 ${
                        active
                          ? 'bg-zinc-50 dark:bg-zinc-950 border-zinc-300 dark:border-zinc-700 text-zinc-800 dark:text-zinc-100 shadow-xs'
                          : 'bg-zinc-100/50 dark:bg-zinc-900/40 border-zinc-200 dark:border-zinc-800 text-zinc-400 opacity-50'
                      }`}
                      title={`Toggle ${proto.label} series (${countVal.toLocaleString()} packets)`}
                    >
                      <span className={`w-2 h-2 rounded-full ${proto.dotClass}`} />
                      <span>{proto.label}</span>
                      <span className="text-[10px] text-zinc-400">({countVal.toLocaleString()})</span>
                    </button>
                  );
                })}
              </div>

              {/* Count vs Percentage Mode Toggle */}
              <div className="flex bg-zinc-100 dark:bg-zinc-950 p-1 rounded-xl border border-zinc-200 dark:border-zinc-800 text-[11px] font-mono">
                <button
                  type="button"
                  onClick={() => setStackMode('count')}
                  className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                    stackMode === 'count'
                      ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  }`}
                >
                  Packets
                </button>
                <button
                  type="button"
                  onClick={() => setStackMode('percent')}
                  className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                    stackMode === 'percent'
                      ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  }`}
                >
                  Share %
                </button>
              </div>
            </div>
          </div>

          <div className="w-full min-w-0 h-[300px] min-h-[300px]">
            <ResponsiveContainer width="100%" height={300} minWidth={0} minHeight={300} initialDimension={{ width: 640, height: 300 }}>
              <BarChart
                data={stackedTimelineData}
                margin={{ top: 8, right: 12, left: 0, bottom: 4 }}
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
                  tick={{ fontSize: 11, fill: '#71717a' }}
                  tickLine={false}
                  axisLine={false}
                  domain={stackMode === 'percent' ? [0, 100] : [0, 'auto']}
                  tickFormatter={(val) => (stackMode === 'percent' ? `${val}%` : `${val}`)}
                  width={44}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(161, 161, 170, 0.12)' }}
                  wrapperStyle={{ outline: 'none', zIndex: 50 }}
                  content={
                    <PcapStackedBarDarkTooltip
                      seriesMeta={STACK_PROTOCOLS}
                      visibleProtocols={visibleProtocols}
                    />
                  }
                />
                {STACK_PROTOCOLS.map((proto) =>
                  visibleProtocols[proto.key] ? (
                    <Bar
                      key={proto.key}
                      dataKey={proto.key}
                      name={proto.label}
                      stackId="protocol"
                      fill={proto.color}
                      radius={[0, 0, 0, 0]}
                      maxBarSize={28}
                    />
                  ) : null
                )}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </div>
  );
};
