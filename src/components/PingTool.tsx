import { useState, useEffect, useRef } from 'react';
import { apiClient } from '../utils/api';
import { Play, Square, Activity } from 'lucide-react';
import { isValidTarget } from '../utils/validation';

const COLORS = ['#10b981', '#3b82f6', '#f59e0b', '#8b5cf6', '#ec4899', '#06b6d4', '#f43f5e', '#14b8a6', '#84cc16', '#f97316'];

export default function PingTool({ initialTarget }: { initialTarget?: string | null }) {
  const [hostsInput, setHostsInput] = useState(initialTarget || '8.8.8.8, 1.1.1.1');
  const [activeHosts, setActiveHosts] = useState<string[]>([]);
  const [packetSize, setPacketSize] = useState(56);
  const [timeout, setTimeoutVal] = useState(2);
  useEffect(() => {
    if (initialTarget) {
      setHostsInput(initialTarget);
    }
  }, [initialTarget]);

  const [intervalMs, setIntervalMs] = useState(2000);
  const [isPinging, setIsPinging] = useState(false);
  const [data, setData] = useState<any[]>([]);
  const [stats, setStats] = useState<Record<string, any>>({});
  const [error, setError] = useState('');
  
  const intervalRef = useRef<NodeJS.Timeout | null>(null);

  const startPing = () => {
    const hosts = hostsInput.split(',').map(h => h.trim()).filter(Boolean);
    if (hosts.length === 0) {
      setError('Please enter at least one valid host.');
      return;
    }

    const invalidHosts = hosts.filter(h => !isValidTarget(h));
    if (invalidHosts.length > 0) {
      setError(`The following hosts are invalid: ${invalidHosts.join(', ')}`);
      return;
    }
    
    // Limit to 10 hosts to prevent browser/server overload
    const limitedHosts = hosts.slice(0, 10);
    
    setActiveHosts(limitedHosts);
    setIsPinging(true);
    setData([]);
    
    const initialStats: Record<string, any> = {};
    limitedHosts.forEach(h => {
      initialStats[h] = { sent: 0, received: 0, min: Infinity, max: 0, totalMs: 0, current: 0, status: 'PENDING' };
    });
    setStats(initialStats);
    setError('');
    
    intervalRef.current = setInterval(async () => {
      const promises = limitedHosts.map(async (h) => {
        try {
          const res = await apiClient.post('/api/ping', { host: h, packetSize, timeout });
          return { host: h, ...res.data };
        } catch (err) {
          return { host: h, alive: false, time: 'unknown' };
        }
      });

      const results = await Promise.all(promises);
      
      const timeStr = new Date().toLocaleTimeString();
      const dataPoint: any = { time: timeStr };

      setStats(prev => {
        const next = { ...prev };
        results.forEach(r => {
          const ms = r.alive && r.time !== 'unknown' ? parseFloat(r.time) : 0;
          const p = next[r.host] || { sent: 0, received: 0, min: Infinity, max: 0, totalMs: 0 };
          
          const newSent = p.sent + 1;
          const newReceived = r.alive ? p.received + 1 : p.received;
          const newMin = r.alive && ms < p.min ? ms : p.min;
          const newMax = r.alive && ms > p.max ? ms : p.max;
          const newTotalMs = r.alive ? p.totalMs + ms : p.totalMs;

          next[r.host] = {
            sent: newSent,
            received: newReceived,
            min: newMin,
            max: newMax,
            totalMs: newTotalMs,
            current: ms,
            status: r.alive ? 'UP' : 'DOWN'
          };
          
          if (r.alive) {
            dataPoint[r.host] = ms;
          }
        });
        return next;
      });

      setData(prev => {
        const newData = [...prev, dataPoint];
        return newData.slice(-50); // Keep last 50 pings
      });
    }, intervalMs);
  };

  const stopPing = () => {
    setIsPinging(false);
    if (intervalRef.current) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  };

  useEffect(() => {
    return () => stopPing();
  }, []);

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <h3 className="text-lg font-medium mb-4">Continuous Ping Monitor</h3>
        <div className="flex flex-col gap-4">
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="flex-1">
              <label className="block text-xs text-zinc-500 mb-1 uppercase tracking-wider">Target Hosts (Comma Separated)</label>
              <input
                type="text"
                value={hostsInput}
                onChange={(e) => setHostsInput(e.target.value)}
                placeholder="e.g., 8.8.8.8, 1.1.1.1, google.com"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Target IP addresses or hostnames to ping, separated by commas"
                disabled={isPinging}
              />
            </div>
            <div className="w-full sm:w-32">
              <label className="block text-xs text-zinc-500 mb-1 uppercase tracking-wider">Packet Size (B)</label>
              <input
                type="number"
                value={packetSize}
                onChange={(e) => setPacketSize(Number(e.target.value))}
                min="16"
                max="65500"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Size of the ICMP packet in bytes (16-65500)"
                disabled={isPinging}
              />
            </div>
            <div className="w-full sm:w-32">
              <label className="block text-xs text-zinc-500 mb-1 uppercase tracking-wider">Timeout (s)</label>
              <input
                type="number"
                value={timeout}
                onChange={(e) => setTimeoutVal(Number(e.target.value))}
                min="1"
                max="10"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Maximum time to wait for a response in seconds (1-10)"
                disabled={isPinging}
              />
            </div>
            <div className="w-full sm:w-32">
              <label className="block text-xs text-zinc-500 mb-1 uppercase tracking-wider">Interval (ms)</label>
              <input
                type="number"
                value={intervalMs}
                onChange={(e) => setIntervalMs(Number(e.target.value))}
                min="500"
                max="10000"
                step="500"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
                title="Delay between each ping request in milliseconds (500-10000)"
                disabled={isPinging}
              />
            </div>
            <div className="flex items-end">
              {!isPinging ? (
                <button
                  onClick={startPing}
                  className="w-full sm:w-auto bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 h-[46px]"
                  title="Start continuous ping monitor"
                >
                  <Play size={18} />
                  Start
                </button>
              ) : (
                <button
                  onClick={stopPing}
                  className="w-full sm:w-auto bg-red-500 hover:bg-red-600 text-white font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 h-[46px]"
                  title="Stop continuous ping monitor"
                >
                  <Square size={18} />
                  Stop
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm">
          {error}
        </div>
      )}

      {activeHosts.length > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden p-6 space-y-6">
          
          {/* Statistics Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs text-zinc-500 uppercase bg-zinc-50 dark:bg-zinc-950/50">
                <tr>
                  <th className="px-4 py-3 rounded-tl-xl">Host</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Packet Loss</th>
                  <th className="px-4 py-3">Min</th>
                  <th className="px-4 py-3">Avg</th>
                  <th className="px-4 py-3">Max</th>
                  <th className="px-4 py-3 rounded-tr-xl">Current</th>
                </tr>
              </thead>
              <tbody>
                {activeHosts.map((host, i) => {
                  const s = stats[host];
                  if (!s) return null;
                  const loss = s.sent > 0 ? Math.round(((s.sent - s.received) / s.sent) * 100) : 0;
                  const avg = s.received > 0 ? Math.round(s.totalMs / s.received) : 0;
                  const color = COLORS[i % COLORS.length];
                  
                  return (
                    <tr key={host} className="border-b border-zinc-200 dark:border-zinc-800 last:border-0">
                      <td className="px-4 py-3 font-medium flex items-center gap-2 text-zinc-800 dark:text-zinc-200">
                        <div className="w-3 h-3 rounded-full" style={{ backgroundColor: color }}></div>
                        {host}
                      </td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-1 rounded text-xs font-medium ${s.status === 'UP' ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' : s.status === 'DOWN' ? 'bg-red-500/10 text-red-600 dark:text-red-400' : 'bg-zinc-500/10 text-zinc-500'}`}>
                          {s.status}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span className={loss > 0 ? 'text-red-500 font-medium' : 'text-zinc-700 dark:text-zinc-300'}>{loss}%</span>
                        <span className="text-xs text-zinc-400 ml-1">({s.sent - s.received}/{s.sent})</span>
                      </td>
                      <td className="px-4 py-3 text-zinc-700 dark:text-zinc-300">{s.min === Infinity ? '-' : `${Math.round(s.min)}ms`}</td>
                      <td className="px-4 py-3 text-blue-600 dark:text-blue-400 font-medium">{s.received > 0 ? `${avg}ms` : '-'}</td>
                      <td className="px-4 py-3 text-amber-600 dark:text-amber-400">{s.max === 0 && s.received === 0 ? '-' : `${Math.round(s.max)}ms`}</td>
                      <td className="px-4 py-3 font-mono text-zinc-800 dark:text-zinc-200">{s.status === 'UP' ? `${s.current}ms` : '-'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800">
            <div className="flex items-center justify-between mb-6">
              <h4 className="font-medium text-sm text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 flex items-center gap-2">
                <Activity size={16} className="text-emerald-600 dark:text-emerald-500" />
                Latency History (ms)
              </h4>
              <div className="flex items-center gap-4 text-sm">
                <button 
                  onClick={() => setData([])}
                  className="text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 transition-colors"
                  title="Clear chart data"
                >
                  Clear Chart
                </button>
                <div className="flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full ${isPinging ? 'bg-emerald-500 animate-pulse' : 'bg-zinc-500'}`}></span>
                  <span className="text-zinc-700 dark:text-zinc-300">
                    {isPinging ? 'Monitoring...' : 'Stopped'}
                  </span>
                </div>
              </div>
            </div>
            
            <div className="space-y-3 max-h-72 overflow-y-auto pr-1">
              {activeHosts.length === 0 ? (
                <div className="text-center py-10 text-xs text-zinc-400">No active hosts monitored.</div>
              ) : (
                activeHosts.map((host, i) => {
                  const hostData = data.map(d => d[host]).filter(val => val !== undefined && val !== null);
                  const latestVal = hostData.length > 0 ? hostData[hostData.length - 1] : null;
                  const avgVal = hostData.length > 0 ? (hostData.reduce((a, b) => a + b, 0) / hostData.length).toFixed(1) : 'N/A';
                  const color = COLORS[i % COLORS.length];

                  return (
                    <div key={host} className="p-3 bg-zinc-50 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center gap-2.5">
                        <span className="w-3 h-3 rounded-full" style={{ backgroundColor: color }} />
                        <span className="font-bold text-zinc-900 dark:text-zinc-100">{host}</span>
                      </div>
                      <div className="flex items-center gap-4">
                        <span className="text-zinc-500">Avg: <strong className="text-zinc-800 dark:text-zinc-200">{avgVal}ms</strong></span>
                        <span className="px-2.5 py-1 rounded-lg bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-bold">
                          {latestVal !== null ? `${latestVal}ms` : 'Connecting...'}
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
