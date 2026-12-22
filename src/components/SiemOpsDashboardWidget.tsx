import React, { useEffect, useState, useCallback } from 'react';
import { motion, useReducedMotion } from 'motion/react';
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
  const prefersReducedMotion = useReducedMotion();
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
            className={`p-2 rounded-lg border ${
              collectorHealthy
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-600 dark:text-emerald-400'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-600 dark:text-amber-400'
            }`}
          >
            <Radio size={17} />
          </div>
          <div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2 flex-wrap">
              <span>On-Premise SIEM Collector &amp; Response</span>
              {status && (
                <span
                  className={`inline-flex items-center gap-1 text-[11px] font-mono font-medium px-2 py-0.5 rounded border tabular-nums ${
                    collectorHealthy
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30'
                  }`}
                >
                  {collectorHealthy ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />}
                  UDP:{status.udpPort} / TCP:{status.tcpPort}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live syslog ingestion, IOC auto-flagging, device heartbeat watchdog, and outbound alert channels
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadSnapshot}
            className="p-2 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors"
            title="Refresh SIEM metrics"
          >
            <RefreshCw size={13} />
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('syslogsiem')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition-colors"
          >
            Open SIEM Collector
            <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {loading && !status ? (
        <div className="py-6 text-center text-xs text-slate-500">Loading SIEM collector telemetry...</div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            {[
              {
                key: 'open-alerts',
                tab: 'syslogsiem',
                label: 'Open Alerts',
                icon: <ShieldAlert size={12} className="text-red-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.openAlertsCount ?? 0,
                suffix: null,
                valueClass:
                  (status?.openAlertsCount || 0) > 0
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-slate-900 dark:text-slate-100',
              },
              {
                key: 'correlations',
                tab: 'syslogsiem',
                label: 'Correlations',
                icon: <GitBranch size={12} className="text-blue-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.openCorrelationsCount ?? 0,
                suffix: null,
                valueClass: 'text-slate-900 dark:text-slate-100',
              },
              {
                key: 'ioc-hits',
                tab: 'iocdb',
                label: 'IOC Hits',
                icon: <Database size={12} className="text-amber-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.iocMatchesCount ?? 0,
                suffix: null,
                valueClass:
                  (status?.iocMatchesCount || 0) > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-900 dark:text-slate-100',
              },
              {
                key: 'silent-sources',
                tab: 'syslogsiem',
                label: 'Silent Sources',
                icon: (
                  <HeartPulse
                    size={12}
                    className={`transition-transform duration-200 group-hover:scale-110 ${
                      (status?.silentDevicesCount || 0) > 0 ? 'text-red-500' : 'text-emerald-500'
                    }`}
                  />
                ),
                value: status?.silentDevicesCount ?? 0,
                suffix: `/${status?.monitoredDevicesCount ?? 0}`,
                valueClass:
                  (status?.silentDevicesCount || 0) > 0
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-emerald-600 dark:text-emerald-400',
              },
              {
                key: 'alert-channels',
                tab: 'syslogsiem',
                label: 'Alert Channels',
                icon: <Bell size={12} className="text-blue-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.activeWebhookChannelsCount ?? 0,
                suffix: `/${status?.totalWebhookChannelsCount ?? 0}`,
                valueClass: 'text-slate-900 dark:text-slate-100',
              },
              {
                key: 'stored-logs',
                tab: 'syslogsiem',
                label: 'Stored Logs',
                icon: null,
                value: (status?.totalStoredEvents ?? 0).toLocaleString(),
                suffix: null,
                valueClass: 'text-slate-900 dark:text-slate-100',
              },
            ].map((tile, idx) => (
              <motion.button
                key={tile.key}
                type="button"
                onClick={() => onNavigateTab(tile.tab)}
                initial={prefersReducedMotion ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{
                  duration: prefersReducedMotion ? 0 : 0.3,
                  delay: prefersReducedMotion ? 0 : idx * 0.045,
                  ease: [0.16, 1, 0.3, 1],
                }}
                className="group kpi-metric-card text-left p-3 rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 hover:bg-white dark:hover:bg-slate-800/75 hover:border-blue-500/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50"
              >
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 group-hover:text-slate-700 dark:group-hover:text-slate-200 transition-colors flex items-center gap-1">
                  {tile.icon} {tile.label}
                </div>
                <div className={`text-xl font-bold font-mono tabular-nums mt-1 ${tile.valueClass}`}>
                  {tile.value}
                  {tile.suffix && <span className="text-xs font-normal text-slate-500">{tile.suffix}</span>}
                </div>
              </motion.button>
            ))}
          </div>

          {recentAlerts.length > 0 && (
            <div className="rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 divide-y divide-slate-200/80 dark:divide-slate-800/70">
              {recentAlerts.map((a) => (
                <div key={a.id} className="px-3.5 py-2 flex items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded shrink-0 ${
                        a.alertSeverity === 'Critical'
                          ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                          : a.alertSeverity === 'High'
                            ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                            : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {a.alertSeverity}
                    </span>
                    <span className="font-semibold text-slate-800 dark:text-slate-200 truncate">{a.ruleName}</span>
                    <span className="font-mono text-[11px] text-slate-500 truncate hidden sm:inline">
                      {a.hostname} ({a.sourceIp})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('syslogsiem')}
                    className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline shrink-0"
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
