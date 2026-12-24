import React, { useState, useEffect, useRef } from 'react';
import { Play, Square, Activity, RefreshCw } from 'lucide-react';
import { apiClient } from '../utils/api';
import { isValidTarget } from '../utils/validation';

interface HostPingStat {
  sent: number;
  received: number;
  min: number;
  max: number;
  totalMs: number;
  current: number;
  status: 'PENDING' | 'UP' | 'DOWN';
  history: number[];
}

export default function SecMonPingPanel({ initialTarget }: { initialTarget?: string | null }) {
  const [hostsInput, setHostsInput] = useState(initialTarget || '8.8.8.8, 1.1.1.1');
  const [activeHosts, setActiveHosts] = useState<string[]>([]);
  const [packetSize, setPacketSize] = useState(56);
  const [timeoutSec, setTimeoutSec] = useState(2);
  const [intervalMs, setIntervalMs] = useState(2000);
  const [isPinging, setIsPinging] = useState(false);
  const [stats, setStats] = useState<Record<string, HostPingStat>>({});
  const [error, setError] = useState('');
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (initialTarget) {
      setHostsInput(initialTarget);
    }
  }, [initialTarget]);

  const probeOnce = async (hosts: string[]) => {
    const results = await Promise.all(
      hosts.map(async (h) => {
        try {
          const res = await apiClient.post('/api/ping', {
            host: h,
            packetSize,
            timeout: timeoutSec,
          });
          return { host: h, ...res.data };
        } catch {
          return { host: h, alive: false, time: 'unknown' };
        }
      })
    );

    setStats((prev) => {
      const next = { ...prev };
      for (const r of results) {
        const ms = r.alive && r.time !== 'unknown' ? parseFloat(r.time) : 0;
        const p = next[r.host] || {
          sent: 0,
          received: 0,
          min: Infinity,
          max: 0,
          totalMs: 0,
          current: 0,
          status: 'PENDING',
          history: [],
        };
        const sent = p.sent + 1;
        const received = r.alive ? p.received + 1 : p.received;
        const min = r.alive && ms < p.min ? ms : p.min;
        const max = r.alive && ms > p.max ? ms : p.max;
        const totalMs = r.alive ? p.totalMs + ms : p.totalMs;
        next[r.host] = {
          sent,
          received,
          min,
          max,
          totalMs,
          current: ms,
          status: r.alive ? 'UP' : 'DOWN',
          history: [...p.history, r.alive ? ms : -1].slice(-24),
        };
      }
      return next;
    });
  };

  const stopPing = () => {
    setIsPinging(false);
    if (intervalRef.current) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  };

  const startPing = (singleShot = false) => {
    const hosts = hostsInput
      .split(',')
      .map((h) => h.trim())
      .filter(Boolean);
    if (hosts.length === 0) {
      setError('Enter at least one IP address or hostname.');
      return;
    }
    const invalid = hosts.filter((h) => !isValidTarget(h));
    if (invalid.length > 0) {
      setError(`Invalid target(s): ${invalid.join(', ')}`);
      return;
    }

    const limited = hosts.slice(0, 10);
    setError('');
    setActiveHosts(limited);

    if (singleShot) {
      void probeOnce(limited);
      return;
    }

    stopPing();
    const initial: Record<string, HostPingStat> = {};
    for (const h of limited) {
      initial[h] = {
        sent: 0,
        received: 0,
        min: Infinity,
        max: 0,
        totalMs: 0,
        current: 0,
        status: 'PENDING',
        history: [],
      };
    }
    setStats(initial);
    setIsPinging(true);
    void probeOnce(limited);
    intervalRef.current = setInterval(() => {
      void probeOnce(limited);
    }, intervalMs);
  };

  useEffect(() => {
    return () => stopPing();
  }, []);

  return (
    <div data-testid="secmon-ping-panel" className="space-y-4 text-xs">
      <div className="flex flex-col lg:flex-row gap-3 items-end">
        <div className="flex-1 w-full">
          <label className="block text-[11px] text-slate-500 mb-1">
            Target Hosts (comma-separated IPs or hostnames)
          </label>
          <input
            type="text"
            value={hostsInput}
            onChange={(e) => setHostsInput(e.target.value)}
            disabled={isPinging}
            placeholder="8.8.8.8, 1.1.1.1, gateway.corp.local"
            className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
          />
        </div>
        <div className="grid grid-cols-3 gap-2 w-full lg:w-auto">
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Bytes</label>
            <input
              type="number"
              min={16}
              max={65500}
              value={packetSize}
              onChange={(e) => setPacketSize(Number(e.target.value) || 56)}
              disabled={isPinging}
              className="w-full lg:w-20 px-2.5 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Timeout (s)</label>
            <input
              type="number"
              min={1}
              max={10}
              value={timeoutSec}
              onChange={(e) => setTimeoutSec(Number(e.target.value) || 2)}
              disabled={isPinging}
              className="w-full lg:w-20 px-2.5 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Interval (ms)</label>
            <input
              type="number"
              min={500}
              max={10000}
              step={500}
              value={intervalMs}
              onChange={(e) => setIntervalMs(Number(e.target.value) || 2000)}
              disabled={isPinging}
              className="w-full lg:w-24 px-2.5 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
            />
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 w-full lg:w-auto">
          <button
            type="button"
            onClick={() => startPing(true)}
            disabled={isPinging}
            className="px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw size={13} />
            <span>Ping Once</span>
          </button>
          {!isPinging ? (
            <button
              type="button"
              onClick={() => startPing(false)}
              className="flex-1 lg:flex-none px-4 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
            >
              <Play size={13} />
              <span>Start Continuous</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={stopPing}
              className="flex-1 lg:flex-none px-4 py-2 ui-radius-sm bg-red-600 hover:bg-red-500 text-white font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
            >
              <Square size={13} />
              <span>Stop</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="px-3.5 py-2.5 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400">
          {error}
        </div>
      )}

      {activeHosts.length > 0 ? (
        <div className="overflow-x-auto border border-slate-200/80 dark:border-slate-800 ui-radius-sm">
          <table className="w-full text-left">
            <thead className="border-b border-slate-200/80 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Host</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Loss</th>
                <th className="px-3 py-2.5 font-medium">Min / Avg / Max</th>
                <th className="px-3 py-2.5 font-medium">Current</th>
                <th className="px-3 py-2.5 font-medium">Recent RTT</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/80 font-mono tabular-nums">
              {activeHosts.map((host) => {
                const s = stats[host];
                if (!s) return null;
                const loss = s.sent > 0 ? Math.round(((s.sent - s.received) / s.sent) * 100) : 0;
                const avg = s.received > 0 ? Math.round(s.totalMs / s.received) : 0;
                const maxBar = Math.max(20, ...s.history.filter((v) => v > 0));
                return (
                  <tr key={host}>
                    <td className="px-4 py-2.5 font-semibold text-slate-900 dark:text-slate-100">{host}</td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`font-semibold ${
                          s.status === 'UP'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : s.status === 'DOWN'
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-slate-400'
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="px-3 py-2.5">
                      <span className={loss > 0 ? 'text-red-500 font-semibold' : 'text-slate-600 dark:text-slate-300'}>
                        {loss}%
                      </span>
                      <span className="text-slate-400 ml-1">({s.sent - s.received}/{s.sent})</span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {s.min === Infinity ? '—' : `${Math.round(s.min)}ms`} ·{' '}
                      {s.received > 0 ? `${avg}ms` : '—'} ·{' '}
                      {s.max === 0 && s.received === 0 ? '—' : `${Math.round(s.max)}ms`}
                    </td>
                    <td className="px-3 py-2.5 font-semibold text-slate-900 dark:text-slate-100">
                      {s.status === 'UP' ? `${Math.round(s.current)}ms` : '—'}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex items-end gap-0.5 h-5">
                        {s.history.map((val, idx) => (
                          <span
                            key={idx}
                            title={val < 0 ? 'Timeout' : `${Math.round(val)}ms`}
                            className={`w-1.5 rounded-t-xs ${
                              val < 0 ? 'bg-red-500/80 h-full' : 'bg-emerald-500/80'
                            }`}
                            style={
                              val >= 0
                                ? { height: `${Math.max(18, Math.round((val / maxBar) * 100))}%` }
                                : undefined
                            }
                          />
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="p-6 text-center text-slate-500 border border-dashed border-slate-200 dark:border-slate-800 ui-radius-sm flex flex-col items-center gap-1.5">
          <Activity size={18} className="opacity-45" />
          <span>Enter one or more hosts above to run instant or continuous ICMP reachability &amp; RTT checks.</span>
        </div>
      )}
    </div>
  );
}
