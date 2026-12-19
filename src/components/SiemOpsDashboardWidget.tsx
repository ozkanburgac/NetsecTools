import React, { useEffect, useState, useCallback } from 'react';
import {
  Radio,
  ShieldAlert,
  GitBranch,
  HeartPulse,
  Bell,
  Database,
  ArrowRight,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';

interface SiemStatusSnapshot {
  udpRunning: boolean;
  tcpRunning: boolean;
  udpPort: number;
  tcpPort: number;
  totalStoredEvents: number;
  openAlertsCount: number;
  openCorrelationsCount: number;
  activeWebhookChannelsCount: number;
  totalWebhookChannelsCount: number;
  silentDevicesCount: number;
  monitoredDevicesCount: number;
  iocMatchesCount: number;
  eventsLastMinute: number;
}

interface SiemOpsDashboardWidgetProps {
  onNavigateTab: (tabId: string) => void;
}

export default function SiemOpsDashboardWidget({ onNavigateTab }: SiemOpsDashboardWidgetProps) {
  const [status, setStatus] = useState<SiemStatusSnapshot | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<
    Array<{ id: string; ruleName: string; alertSeverity: string; hostname: string; sourceIp: string; createdAt: string }>
  >([]);
  const [loading, setLoading] = useState(true);

  const loadSnapshot = useCallback(async () => {
    try {
      const [stRes, alRes] = await Promise.all([
        fetch('/api/siem/syslog/status'),
        fetch('/api/siem/syslog/alerts?status=open&limit=4'),
      ]);
      if (stRes.ok) {
        setStatus(await stRes.json());
      }
      if (alRes.ok) {
        const alData = await alRes.json();
        setRecentAlerts(alData.alerts || []);
      }
    } catch {
      // ignore transient poll errors
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSnapshot();
    const timer = setInterval(loadSnapshot, 15000);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  const collectorHealthy = Boolean(status?.udpRunning && status?.tcpRunning);

  return (
    <div data-testid="siem-ops-dashboard-widget" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div
            className={`p-2 rounded-xl border ${
              collectorHealthy
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-500'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-500'
            }`}
          >
            <Radio size={18} />
          </div>
          <div>
            <div className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <span>On-Premise SIEM Collector & Response</span>
              {status && (
                <span
                  className={`inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${
                    collectorHealthy
                      ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                      : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                  }`}
                >
                  {collectorHealthy ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />}
                  UDP:{status.udpPort} / TCP:{status.tcpPort}
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Live syslog ingestion, IOC auto-flagging, device heartbeat watchdog, and outbound alert channels
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadSnapshot}
            className="p-2 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-300 transition-colors"
            title="Refresh SIEM metrics"
          >
            <RefreshCw size={14} />
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('syslogsiem')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold transition-colors"
          >
            Open SIEM Collector
            <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {loading && !status ? (
        <div className="py-6 text-center text-xs text-zinc-500">Loading SIEM collector telemetry...</div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500 flex items-center gap-1">
                <ShieldAlert size={12} className="text-rose-500" /> Open Alerts
              </div>
              <div className={`text-xl font-black font-mono mt-1 ${(status?.openAlertsCount || 0) > 0 ? 'text-rose-500' : 'text-zinc-900 dark:text-zinc-100'}`}>
                {status?.openAlertsCount ?? 0}
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500 flex items-center gap-1">
                <GitBranch size={12} className="text-purple-500" /> Correlations
              </div>
              <div className="text-xl font-black font-mono mt-1 text-zinc-900 dark:text-zinc-100">
                {status?.openCorrelationsCount ?? 0}
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('iocdb')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500 flex items-center gap-1">
                <Database size={12} className="text-amber-500" /> IOC Hits
              </div>
              <div className={`text-xl font-black font-mono mt-1 ${(status?.iocMatchesCount || 0) > 0 ? 'text-amber-500' : 'text-zinc-900 dark:text-zinc-100'}`}>
                {status?.iocMatchesCount ?? 0}
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500 flex items-center gap-1">
                <HeartPulse size={12} className={(status?.silentDevicesCount || 0) > 0 ? 'text-rose-500' : 'text-emerald-500'} /> Silent Sources
              </div>
              <div className={`text-xl font-black font-mono mt-1 ${(status?.silentDevicesCount || 0) > 0 ? 'text-rose-500' : 'text-emerald-500'}`}>
                {status?.silentDevicesCount ?? 0}
                <span className="text-xs font-normal text-zinc-500">/{status?.monitoredDevicesCount ?? 0}</span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500 flex items-center gap-1">
                <Bell size={12} className="text-sky-500" /> Alert Channels
              </div>
              <div className="text-xl font-black font-mono mt-1 text-zinc-900 dark:text-zinc-100">
                {status?.activeWebhookChannelsCount ?? 0}
                <span className="text-xs font-normal text-zinc-500">/{status?.totalWebhookChannelsCount ?? 0}</span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-left p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40 transition-colors"
            >
              <div className="text-[11px] text-zinc-500">Stored Logs</div>
              <div className="text-xl font-black font-mono mt-1 text-zinc-900 dark:text-zinc-100">
                {(status?.totalStoredEvents ?? 0).toLocaleString()}
              </div>
            </button>
          </div>

          {recentAlerts.length > 0 && (
            <div className="rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800/70">
              {recentAlerts.map((a) => (
                <div key={a.id} className="px-3.5 py-2 flex items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded shrink-0 ${
                        a.alertSeverity === 'Critical'
                          ? 'bg-rose-500/15 text-rose-500'
                          : a.alertSeverity === 'High'
                            ? 'bg-orange-500/15 text-orange-500'
                            : 'bg-amber-500/15 text-amber-500'
                      }`}
                    >
                      {a.alertSeverity}
                    </span>
                    <span className="font-semibold text-zinc-800 dark:text-zinc-200 truncate">{a.ruleName}</span>
                    <span className="font-mono text-[11px] text-zinc-500 truncate hidden sm:inline">
                      {a.hostname} ({a.sourceIp})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('syslogsiem')}
                    className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 hover:underline shrink-0"
                  >
                    Triage
                  </button>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
