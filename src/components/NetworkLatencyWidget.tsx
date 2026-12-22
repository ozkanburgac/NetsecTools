import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  Activity,
  Plus,
  X,
  RefreshCw,
  Play,
  Pause,
  Trash2,
  AlertTriangle,
  CheckCircle2,
  WifiOff,
  SlidersHorizontal,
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
} from 'recharts';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { fetchApiJson } from '../utils/api';

interface BatchPingResult {
  host: string;
  alive: boolean;
  latencyMs: number | null;
  method: 'ICMP' | 'TCP' | 'Timeout';
}

interface TargetConfig {
  host: string;
  label: string;
  source: 'Scope' | 'Custom';
  color: string;
}

interface LatencyPoint {
  time: string;
  ts: number;
  [hostKey: string]: number | string | null;
}

interface TargetStats {
  latestMs: number | null;
  avgMs: number | null;
  minMs: number | null;
  maxMs: number | null;
  sent: number;
  lost: number;
  lossPct: number;
  alive: boolean;
  method: 'ICMP' | 'TCP' | 'Timeout';
}

const SERIES_COLORS = [
  '#10b981', // emerald-500
  '#38bdf8', // sky-400
  '#a78bfa', // violet-400
  '#f59e0b', // amber-500
  '#f43f5e', // rose-500
  '#14b8a6', // teal-500
];

const MAX_SAMPLES = 20;

function cidrToProbeHost(cidr: string): string | null {
  const trimmed = cidr.trim();
  const [ipPart, maskPart] = trimmed.split('/');
  if (!ipPart) return null;
  const octets = ipPart.split('.').map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  const prefix = maskPart !== undefined ? Number(maskPart) : 32;
  if (prefix >= 31) {
    return octets.join('.');
  }
  // For subnet blocks (e.g. /24, /30), probe the first usable host (.1)
  if (octets[3] === 0) {
    return `${octets[0]}.${octets[1]}.${octets[2]}.1`;
  }
  return octets.join('.');
}

function isValidTargetInput(raw: string): boolean {
  const s = raw.trim();
  if (!s || s.length > 128) return false;
  return /^[a-zA-Z0-9._-]+$/.test(s);
}

export default function NetworkLatencyWidget({
  onOpenThresholdSettings,
}: {
  onOpenThresholdSettings?: () => void;
}) {
  const { monitoredCidrs, alertThresholds, ingestAlert } = useSecurityMonitor();

  const [customTargets, setCustomTargets] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_latency_custom_targets_v1');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed.filter((x) => typeof x === 'string');
      }
    } catch {
      // ignore storage errors
    }
    return [];
  });

  const [hiddenHosts, setHiddenHosts] = useState<string[]>([]);
  const [newTargetInput, setNewTargetInput] = useState('');
  const [inputError, setInputError] = useState<string | null>(null);
  const [pollIntervalMs, setPollIntervalMs] = useState<number>(5000);
  const [isPolling, setIsPolling] = useState<boolean>(true);
  const [isPinging, setIsPinging] = useState<boolean>(false);
  const [probeNotice, setProbeNotice] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string>('');
  const [history, setHistory] = useState<LatencyPoint[]>([]);
  const [statsByHost, setStatsByHost] = useState<Record<string, TargetStats>>({});

  const lastBreachAlertRef = useRef<Record<string, number>>({});
  const statsByHostRef = useRef<Record<string, TargetStats>>({});
  const inFlightRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem('netsec_latency_custom_targets_v1', JSON.stringify(customTargets));
    } catch {
      // ignore storage errors
    }
  }, [customTargets]);

  // Combine enabled monitored CIDR scope hosts + custom targets (max 6 active series)
  const targets = useMemo<TargetConfig[]>(() => {
    const list: TargetConfig[] = [];
    const seen = new Set<string>();

    for (const cidrItem of monitoredCidrs) {
      if (!cidrItem.enabled || cidrItem.policy === 'Exclude') continue;
      const host = cidrToProbeHost(cidrItem.cidr);
      if (!host || seen.has(host)) continue;
      seen.add(host);
      list.push({
        host,
        label: cidrItem.label || cidrItem.cidr,
        source: 'Scope',
        color: SERIES_COLORS[list.length % SERIES_COLORS.length],
      });
      if (list.length >= 4) break;
    }

    if (list.length === 0) {
      const fallbacks: Array<{ host: string; label: string }> = [
        { host: '127.0.0.1', label: 'Localhost Gateway' },
        { host: '1.1.1.1', label: 'Cloudflare DNS' },
      ];
      for (const fb of fallbacks) {
        if (!seen.has(fb.host)) {
          seen.add(fb.host);
          list.push({
            host: fb.host,
            label: fb.label,
            source: 'Scope',
            color: SERIES_COLORS[list.length % SERIES_COLORS.length],
          });
        }
      }
    }

    for (const customHost of customTargets) {
      if (seen.has(customHost) || list.length >= 6) continue;
      seen.add(customHost);
      list.push({
        host: customHost,
        label: customHost,
        source: 'Custom',
        color: SERIES_COLORS[list.length % SERIES_COLORS.length],
      });
    }

    return list;
  }, [monitoredCidrs, customTargets]);

  const targetHostsKey = useMemo(() => targets.map((t) => t.host).join(','), [targets]);

  const runBatchPing = useCallback(async () => {
    const hostList = targets.map((t) => t.host);
    if (hostList.length === 0 || inFlightRef.current) return;

    inFlightRef.current = true;
    setIsPinging(true);
    try {
      const result = await fetchApiJson<{ results?: BatchPingResult[] }>('/api/ping/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: hostList, timeoutMs: 1800 }),
      });
      if (!result.ok || !result.data) {
        if (!result.aborted) {
          setProbeNotice(
            result.isNonJson
              ? 'Ping telemetry service is reconnecting — retrying automatically.'
              : `Ping probe unavailable (${result.error || 'retry pending'}).`
          );
        }
        return;
      }
      setProbeNotice(null);
      const data = result.data;
      const results: BatchPingResult[] = Array.isArray(data?.results) ? data.results : [];
      const now = new Date();
      const timeLabel = now.toLocaleTimeString([], {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });

      const point: LatencyPoint = {
        time: timeLabel,
        ts: now.getTime(),
      };

      for (const r of results) {
        point[r.host] = r.alive && typeof r.latencyMs === 'number' ? r.latencyMs : null;
      }

      if (!isMountedRef.current) return;

      setHistory((prev) => [...prev.slice(-(MAX_SAMPLES - 1)), point]);
      setLastUpdated(timeLabel);

      const next: Record<string, TargetStats> = { ...statsByHostRef.current };
      const pendingBreachAlerts: Array<Parameters<typeof ingestAlert>[0]> = [];

      for (const r of results) {
        const existing = next[r.host] || {
          latestMs: null,
          avgMs: null,
          minMs: null,
          maxMs: null,
          sent: 0,
          lost: 0,
          lossPct: 0,
          alive: false,
          method: r.method,
        };
        const sent = existing.sent + 1;
        const lost = existing.lost + (r.alive ? 0 : 1);
        const lossPct = Math.round((lost / sent) * 100);
        const ms = r.alive && typeof r.latencyMs === 'number' ? r.latencyMs : null;
        const prevGoodCount = existing.sent - existing.lost;
        const newGoodCount = sent - lost;

        let avgMs = existing.avgMs;
        let minMs = existing.minMs;
        let maxMs = existing.maxMs;
        if (ms !== null) {
          avgMs =
            prevGoodCount > 0 && existing.avgMs !== null
              ? Number(((existing.avgMs * prevGoodCount + ms) / newGoodCount).toFixed(1))
              : ms;
          minMs = minMs === null ? ms : Math.min(minMs, ms);
          maxMs = maxMs === null ? ms : Math.max(maxMs, ms);
        }

        next[r.host] = {
          latestMs: ms,
          avgMs,
          minMs,
          maxMs,
          sent,
          lost,
          lossPct,
          alive: r.alive,
          method: r.method,
        };

        // Evaluate configured Global Alert Thresholds for latency or packet loss breach
        const nowMs = Date.now();
        const lastAlertTs = lastBreachAlertRef.current[r.host] || 0;
        const isCritLatency = ms !== null && ms >= alertThresholds.latencyCriticalMs;
        const isHighLatency = ms !== null && ms >= alertThresholds.latencyHighMs;
        const isCritLoss = sent >= 3 && lossPct >= alertThresholds.packetLossCriticalPct;
        const isHighLoss = sent >= 3 && lossPct >= alertThresholds.packetLossHighPct;

        if (
          (isCritLatency || isHighLatency || isCritLoss || isHighLoss) &&
          nowMs - lastAlertTs > 15000
        ) {
          lastBreachAlertRef.current[r.host] = nowMs;
          const severity: 'Critical' | 'High' =
            isCritLatency || isCritLoss ? 'Critical' : 'High';
          const reason =
            isCritLatency || isHighLatency
              ? `RTT ${ms}ms ≥ ${
                  isCritLatency
                    ? alertThresholds.latencyCriticalMs
                    : alertThresholds.latencyHighMs
                }ms`
              : `Packet loss ${lossPct}% ≥ ${
                  isCritLoss
                    ? alertThresholds.packetLossCriticalPct
                    : alertThresholds.packetLossHighPct
                }%`;

          if (alertThresholds.autoTriggerToastOnBreach) {
            pendingBreachAlerts.push({
              id: `netlat-${r.host}-${nowMs}`,
              timestamp: timeLabel,
              createdAtMs: nowMs,
              port: 0,
              service: r.method === 'TCP' ? 'TCP Probe' : 'ICMP Ping',
              severity,
              priorityScore: severity === 'Critical' ? 91 : 77,
              priorityRank: severity === 'Critical' ? 'P1' : 'P2',
              category: 'Network Latency / Availability',
              sourceIp: r.host,
              signature: `${severity} Target Latency Breach on ${r.host} (${reason})`,
              details: `Real-time ping monitor detected ${reason} against target ${r.host} (${r.method}).`,
              actionTaken: 'Flagged by Dashboard Network Latency Monitor',
              immediateMitigations: [],
              triageStatus: 'pending',
              sourceType: 'Latency Guard',
              acknowledged: false,
            });
          }
        }
      }

      statsByHostRef.current = next;
      setStatsByHost(next);

      for (const breachAlert of pendingBreachAlerts) {
        ingestAlert(breachAlert, false);
      }
    } finally {
      inFlightRef.current = false;
      if (isMountedRef.current) {
        setIsPinging(false);
      }
    }
  }, [targets, alertThresholds, ingestAlert]);

  const runBatchPingRef = useRef(runBatchPing);
  runBatchPingRef.current = runBatchPing;

  // Initial ping & polling interval
  useEffect(() => {
    runBatchPingRef.current();
    if (!isPolling) return;
    const id = setInterval(() => {
      runBatchPingRef.current();
    }, pollIntervalMs);
    return () => clearInterval(id);
  }, [isPolling, pollIntervalMs, targetHostsKey]);

  const handleAddTarget = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newTargetInput.trim();
    if (!isValidTargetInput(cleaned)) {
      setInputError('Enter a valid IPv4 address or hostname (e.g. 8.8.8.8 or cloudflare.com).');
      return;
    }
    if (targets.some((t) => t.host.toLowerCase() === cleaned.toLowerCase())) {
      setInputError(`${cleaned} is already being monitored.`);
      return;
    }
    if (targets.length >= 6) {
      setInputError('Maximum 6 concurrent targets supported for chart clarity.');
      return;
    }
    setInputError(null);
    setCustomTargets((prev) => [...prev, cleaned]);
    setNewTargetInput('');
  };

  const handleRemoveCustomTarget = (host: string) => {
    setCustomTargets((prev) => prev.filter((h) => h !== host));
    setHiddenHosts((prev) => prev.filter((h) => h !== host));
  };

  const toggleSeriesVisibility = (host: string) => {
    setHiddenHosts((prev) =>
      prev.includes(host) ? prev.filter((h) => h !== host) : [...prev, host]
    );
  };

  const handleClearHistory = () => {
    statsByHostRef.current = {};
    setHistory([]);
    setStatsByHost({});
  };

  const visibleTargets = targets.filter((t) => !hiddenHosts.includes(t.host));

  const yAxisMax = useMemo(() => {
    let maxVal = Math.max(alertThresholds.latencyCriticalMs * 1.15, 100);
    for (const pt of history) {
      for (const t of visibleTargets) {
        const v = pt[t.host];
        if (typeof v === 'number' && v * 1.2 > maxVal) {
          maxVal = Math.ceil(v * 1.2);
        }
      }
    }
    return Math.ceil(maxVal / 10) * 10;
  }, [history, visibleTargets, alertThresholds.latencyCriticalMs]);

  const getHostSeverity = (host: string): 'Critical' | 'High' | 'Normal' | 'Offline' => {
    const st = statsByHost[host];
    if (!st) return 'Normal';
    if (!st.alive && st.sent > 0) return 'Offline';
    if (
      (st.latestMs !== null && st.latestMs >= alertThresholds.latencyCriticalMs) ||
      (st.sent >= 3 && st.lossPct >= alertThresholds.packetLossCriticalPct)
    ) {
      return 'Critical';
    }
    if (
      (st.latestMs !== null && st.latestMs >= alertThresholds.latencyHighMs) ||
      (st.sent >= 3 && st.lossPct >= alertThresholds.packetLossHighPct)
    ) {
      return 'High';
    }
    return 'Normal';
  };

  return (
    <div
      data-testid="network-latency-widget"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-5"
    >
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-500 shrink-0">
            <Activity size={20} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-base font-bold text-zinc-900 dark:text-zinc-100">
                Network Latency Monitor
              </h4>
              <span
                className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md border ${
                  isPolling
                    ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                    : 'bg-zinc-200/70 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
                }`}
              >
                {isPolling ? 'Live Probe' : 'Paused'}
              </span>
              {lastUpdated && (
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
                  Last sample {lastUpdated}
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              Real-time ICMP/TCP ping RTT (ms) across configured monitoring scope targets.
              <span className="ml-1.5 font-mono text-[11px] text-amber-600 dark:text-amber-400">
                High ≥ {alertThresholds.latencyHighMs}ms
              </span>
              <span className="mx-1 text-zinc-400">&middot;</span>
              <span className="font-mono text-[11px] text-red-600 dark:text-red-400">
                Critical ≥ {alertThresholds.latencyCriticalMs}ms
              </span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Ping polling interval"
            value={pollIntervalMs}
            onChange={(e) => setPollIntervalMs(Number(e.target.value))}
            className="bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl px-2.5 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
          >
            <option value={3000}>Every 3s</option>
            <option value={5000}>Every 5s</option>
            <option value={10000}>Every 10s</option>
            <option value={30000}>Every 30s</option>
          </select>

          <button
            type="button"
            onClick={() => setIsPolling((p) => !p)}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 flex items-center gap-1.5 transition-colors"
          >
            {isPolling ? <Pause size={13} /> : <Play size={13} />}
            {isPolling ? 'Pause' : 'Resume'}
          </button>

          <button
            type="button"
            data-testid="latency-ping-now-btn"
            onClick={() => runBatchPing()}
            disabled={isPinging}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw size={13} className={isPinging ? 'animate-spin' : ''} />
            Ping Now
          </button>

          <button
            type="button"
            onClick={handleClearHistory}
            title="Clear latency chart history"
            className="p-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
          >
            <Trash2 size={14} />
          </button>

          {onOpenThresholdSettings && (
            <button
              type="button"
              onClick={onOpenThresholdSettings}
              title="Configure Global Alert Thresholds in Settings"
              className="px-2.5 py-1.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-300 flex items-center gap-1.5 transition-colors"
            >
              <SlidersHorizontal size={13} />
              Thresholds
            </button>
          )}
        </div>
      </div>

      {probeNotice && (
        <div className="flex items-center gap-2 px-3.5 py-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-700 dark:text-amber-300">
          <AlertTriangle size={14} className="shrink-0" />
          <span>{probeNotice}</span>
        </div>
      )}

      {/* Per-Target KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        {targets.map((target, idx) => {
          const st = statsByHost[target.host];
          const severity = getHostSeverity(target.host);
          const isHidden = hiddenHosts.includes(target.host);

          return (
            <div
              key={target.host}
              data-testid={`latency-target-card-${target.host}`}
              onClick={() => toggleSeriesVisibility(target.host)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  toggleSeriesVisibility(target.host);
                }
              }}
              style={{ '--kpi-delay': `${idx * 55}ms` } as React.CSSProperties}
              className={`kpi-metric-enter kpi-metric-card rounded-xl border p-3.5 cursor-pointer select-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 ${
                isHidden
                  ? 'opacity-45 bg-slate-50 dark:bg-slate-950/40 border-slate-200 dark:border-slate-800'
                  : severity === 'Critical'
                  ? 'bg-red-500/5 border-red-500/40 hover:border-red-500/60'
                  : severity === 'High'
                  ? 'bg-amber-500/5 border-amber-500/40 hover:border-amber-500/60'
                  : 'bg-slate-50 dark:bg-slate-950/70 border-slate-200 dark:border-slate-800 hover:border-blue-500/45'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className="w-2.5 h-2.5 rounded-full shrink-0"
                    style={{ backgroundColor: target.color }}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100 truncate font-mono">
                      {target.host}
                    </div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                      {target.label}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  {severity === 'Critical' && (
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-red-500/15 text-red-600 dark:text-red-400">
                      <AlertTriangle size={10} /> Critical
                    </span>
                  )}
                  {severity === 'High' && (
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/15 text-amber-600 dark:text-amber-400">
                      <AlertTriangle size={10} /> High
                    </span>
                  )}
                  {severity === 'Offline' && (
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-zinc-500/20 text-zinc-500 dark:text-zinc-400">
                      <WifiOff size={10} /> Timeout
                    </span>
                  )}
                  {severity === 'Normal' && st && st.alive && (
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 size={10} /> {st.method}
                    </span>
                  )}

                  {target.source === 'Custom' && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleRemoveCustomTarget(target.host);
                      }}
                      title={`Remove ${target.host}`}
                      className="p-0.5 text-zinc-400 hover:text-red-500 rounded"
                    >
                      <X size={13} />
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-2.5 flex items-baseline justify-between gap-2">
                <div className="text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100 tabular-nums">
                  {st && st.latestMs !== null ? `${st.latestMs} ms` : st && st.sent > 0 ? '—' : '...'}
                </div>
                <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 tabular-nums">
                  Avg {st?.avgMs !== null && st?.avgMs !== undefined ? `${st.avgMs}ms` : '—'} &middot; Loss{' '}
                  <span
                    className={
                      st && st.lossPct >= alertThresholds.packetLossHighPct
                        ? 'text-red-500 font-semibold'
                        : ''
                    }
                  >
                    {st ? `${st.lossPct}%` : '0%'}
                  </span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Recharts LineChart */}
      <div className="bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800/80 rounded-2xl p-4">
        <div className="h-[300px] min-h-[300px] w-full min-w-0">
          <ResponsiveContainer
            width="100%"
            height={300}
            minWidth={0}
            minHeight={300}
            initialDimension={{ width: 640, height: 300 }}
          >
            <LineChart data={history} margin={{ top: 12, right: 16, left: -8, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.45} />
              <XAxis
                dataKey="time"
                tick={{ fontSize: 11, fill: '#71717a' }}
                stroke="#3f3f46"
                minTickGap={24}
              />
              <YAxis
                unit="ms"
                domain={[0, yAxisMax]}
                tick={{ fontSize: 11, fill: '#71717a' }}
                stroke="#3f3f46"
                width={52}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#18181b',
                  borderColor: '#3f3f46',
                  borderRadius: '12px',
                  fontSize: '12px',
                  color: '#f4f4f5',
                }}
                labelStyle={{ color: '#a1a1aa', marginBottom: '4px', fontFamily: 'monospace' }}
                formatter={(value: any, name: any) =>
                  typeof value === 'number' ? [`${value} ms`, String(name)] : ['Timeout', String(name)]
                }
              />
              <ReferenceLine
                y={alertThresholds.latencyHighMs}
                stroke="#f59e0b"
                strokeDasharray="5 5"
                strokeWidth={1.5}
                label={{
                  value: `High ${alertThresholds.latencyHighMs}ms`,
                  position: 'insideTopRight',
                  fill: '#f59e0b',
                  fontSize: 10,
                }}
              />
              <ReferenceLine
                y={alertThresholds.latencyCriticalMs}
                stroke="#ef4444"
                strokeDasharray="4 4"
                strokeWidth={1.5}
                label={{
                  value: `Critical ${alertThresholds.latencyCriticalMs}ms`,
                  position: 'insideTopRight',
                  fill: '#ef4444',
                  fontSize: 10,
                }}
              />
              {visibleTargets.map((target) => (
                <Line
                  key={target.host}
                  type="monotone"
                  dataKey={target.host}
                  name={target.host}
                  stroke={target.color}
                  strokeWidth={2.25}
                  dot={{ r: 2.5, fill: target.color }}
                  activeDot={{ r: 5 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Inline Add Custom Target Bar */}
        <form
          onSubmit={handleAddTarget}
          className="mt-4 pt-3 border-t border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2 flex-1 max-w-md">
            <input
              type="text"
              value={newTargetInput}
              onChange={(e) => {
                setNewTargetInput(e.target.value);
                if (inputError) setInputError(null);
              }}
              placeholder="Add custom ping target (e.g. 8.8.8.8 or google.com)"
              data-testid="latency-add-target-input"
              className="flex-1 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-1.5 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="submit"
              data-testid="latency-add-target-btn"
              className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 hover:opacity-90 flex items-center gap-1 transition-opacity shrink-0"
            >
              <Plus size={13} /> Add Target
            </button>
          </div>
          <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
            Click any target card above to toggle its line series ({visibleTargets.length}/{targets.length} visible).
          </div>
        </form>
        {inputError && <p className="text-xs text-red-500 mt-1.5">{inputError}</p>}
      </div>
    </div>
  );
}
