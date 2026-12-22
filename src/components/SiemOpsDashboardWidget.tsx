import React, { useEffect, useState, useCallback, useRef } from 'react';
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
  Volume2,
  VolumeX,
  Zap,
} from 'lucide-react';
import {
  bindSiemAudioUnlock,
  armSiemAlertAudio,
  playSiemAlertChime,
  isSiemAudioUnlocked,
} from '../utils/siemAlertAudio';

interface SiemStatusSnapshot {
  udpRunning: boolean;
  tcpRunning: boolean;
  tlsRunning?: boolean;
  tlsConfigured?: boolean;
  udpPort: number;
  tcpPort: number;
  tlsPort?: number;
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

interface RecentAlertRow {
  id: string;
  ruleName: string;
  alertSeverity: string;
  hostname: string;
  sourceIp: string;
  createdAt: string;
  isPreview?: boolean;
}

interface SiemOpsDashboardWidgetProps {
  onNavigateTab: (tabId: string) => void;
}

const AUDIO_PREF_KEY = 'netsec_siem_alert_sound_enabled';

export default function SiemOpsDashboardWidget({ onNavigateTab }: SiemOpsDashboardWidgetProps) {
  const prefersReducedMotion = useReducedMotion();
  const [status, setStatus] = useState<SiemStatusSnapshot | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<RecentAlertRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(AUDIO_PREF_KEY);
      return saved === null ? true : saved === '1';
    } catch {
      return true;
    }
  });
  const [audioBlocked, setAudioBlocked] = useState(false);
  const [pulseState, setPulseState] = useState<{ severity: 'Critical' | 'High'; seq: number } | null>(null);
  const [freshAlertIds, setFreshAlertIds] = useState<Record<string, 'Critical' | 'High'>>({});

  const soundEnabledRef = useRef(soundEnabled);
  soundEnabledRef.current = soundEnabled;
  const seenIdsRef = useRef<Set<string>>(new Set());
  const pulseTimerRef = useRef<number | null>(null);

  const triggerIncomingAlertEffect = useCallback(
    async (id: string, severity: 'Critical' | 'High') => {
      setPulseState((prev) => ({ severity, seq: (prev?.seq || 0) + 1 }));
      setFreshAlertIds((prev) => ({ ...prev, [id]: severity }));

      if (pulseTimerRef.current) window.clearTimeout(pulseTimerRef.current);
      pulseTimerRef.current = window.setTimeout(() => {
        setPulseState(null);
      }, 3400);

      window.setTimeout(() => {
        setFreshAlertIds((prev) => {
          const next = { ...prev };
          delete next[id];
          return next;
        });
      }, 3600);

      if (soundEnabledRef.current) {
        const played = await playSiemAlertChime(severity);
        setAudioBlocked(!played);
      }
    },
    []
  );

  const loadSnapshot = useCallback(async () => {
    try {
      const [stRes, alRes] = await Promise.all([
        fetch('/api/siem/syslog/status'),
        fetch('/api/siem/syslog/alerts?status=open&limit=5'),
      ]);
      if (stRes.ok) {
        setStatus(await stRes.json());
      }
      if (alRes.ok) {
        const alData = await alRes.json();
        const incoming: RecentAlertRow[] = Array.isArray(alData.alerts) ? alData.alerts : [];
        for (const a of incoming) {
          seenIdsRef.current.add(a.id);
        }
        setRecentAlerts((prev) => {
          const previews = prev.filter((p) => p.isPreview);
          return [...previews, ...incoming].slice(0, 5);
        });
      }
    } catch {
      // ignore transient poll errors
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    bindSiemAudioUnlock((unlocked) => {
      if (unlocked) setAudioBlocked(false);
    });
    loadSnapshot();
    const timer = setInterval(loadSnapshot, 15000);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  // Live SSE subscription for real-time incoming Critical/High SIEM alerts, correlations & severe events
  useEffect(() => {
    if (typeof EventSource === 'undefined') return;
    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/siem/syslog/stream');

      const handleIncoming = (row: RecentAlertRow) => {
        if (seenIdsRef.current.has(row.id)) return;
        seenIdsRef.current.add(row.id);

        setRecentAlerts((prev) => [row, ...prev.filter((r) => r.id !== row.id)].slice(0, 5));
        setStatus((prev) =>
          prev ? { ...prev, openAlertsCount: prev.openAlertsCount + 1 } : prev
        );

        const sev = row.alertSeverity === 'Critical' ? 'Critical' : row.alertSeverity === 'High' ? 'High' : null;
        if (sev) {
          void triggerIncomingAlertEffect(row.id, sev);
        }
      };

      es.addEventListener('syslog-alert', (ev) => {
        try {
          const payload = JSON.parse((ev as MessageEvent).data);
          const a = payload?.alert || payload;
          if (!a?.id) return;
          handleIncoming({
            id: a.id,
            ruleName: a.ruleName || 'SIEM Detection Alert',
            alertSeverity: a.alertSeverity || 'High',
            hostname: a.hostname || 'unknown',
            sourceIp: a.sourceIp || '0.0.0.0',
            createdAt: a.createdAt || new Date().toISOString(),
          });
        } catch {}
      });

      es.addEventListener('syslog-correlation', (ev) => {
        try {
          const c = JSON.parse((ev as MessageEvent).data);
          if (!c?.id) return;
          handleIncoming({
            id: c.id,
            ruleName: `[Correlation] ${c.playbookName || 'Multi-Stage Chain'}`,
            alertSeverity: c.severity || 'Critical',
            hostname: c.entityKey || 'multi-host',
            sourceIp: c.entityKey || '0.0.0.0',
            createdAt: c.createdAt || new Date().toISOString(),
          });
        } catch {}
      });

      es.addEventListener('syslog-event', (ev) => {
        try {
          const e = JSON.parse((ev as MessageEvent).data);
          if (typeof e?.severity === 'number' && e.severity <= 3) {
            const sevLabel = e.severity <= 2 ? 'Critical' : 'High';
            handleIncoming({
              id: `ev-${e.id}`,
              ruleName: e.matchedRuleName || `${e.appName || 'syslog'}: ${String(e.message || '').slice(0, 60)}`,
              alertSeverity: sevLabel,
              hostname: e.hostname || 'unknown',
              sourceIp: e.sourceIp || '0.0.0.0',
              createdAt: e.receivedAt || new Date().toISOString(),
            });
          }
        } catch {}
      });
    } catch {
      // fallback polling remains active
    }
    return () => {
      es?.close();
    };
  }, [triggerIncomingAlertEffect]);

  const handleToggleSound = async () => {
    const next = !soundEnabled;
    setSoundEnabled(next);
    try {
      localStorage.setItem(AUDIO_PREF_KEY, next ? '1' : '0');
    } catch {}
    if (next) {
      const armed = await armSiemAlertAudio();
      setAudioBlocked(!armed);
    } else {
      setAudioBlocked(false);
    }
  };

  const handleTestAlertPreview = async () => {
    await armSiemAlertAudio();
    setAudioBlocked(false);
    const previewId = `preview-${Date.now()}`;
    const previewRow: RecentAlertRow = {
      id: previewId,
      ruleName: 'Alert Preview · Critical Privilege Escalation Signal',
      alertSeverity: 'Critical',
      hostname: 'bastion-01.corp.local',
      sourceIp: '10.10.20.14',
      createdAt: new Date().toISOString(),
      isPreview: true,
    };
    setRecentAlerts((prev) => [previewRow, ...prev.filter((r) => !r.isPreview)].slice(0, 5));
    await triggerIncomingAlertEffect(previewId, 'Critical');
    window.setTimeout(() => {
      setRecentAlerts((prev) => prev.filter((r) => r.id !== previewId));
    }, 6500);
  };

  const collectorHealthy = Boolean(status?.udpRunning && status?.tcpRunning);

  return (
    <div data-testid="siem-ops-dashboard-widget" className="relative space-y-4">
      {/* Subtle GPU-composited halo ring when a Critical or High alert arrives */}
      {pulseState && !prefersReducedMotion && (
        <span
          key={pulseState.seq}
          aria-hidden="true"
          className={`pointer-events-none absolute -inset-1.5 rounded-xl border-2 siem-halo-ring ${
            pulseState.severity === 'Critical' ? 'border-red-500/70' : 'border-orange-500/60'
          }`}
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div
            className={`p-2 rounded-lg border transition-colors ${
              pulseState?.severity === 'Critical'
                ? 'bg-red-500/15 border-red-500/50 text-red-600 dark:text-red-400'
                : collectorHealthy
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
                <span className="inline-flex items-center gap-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {collectorHealthy ? (
                    <CheckCircle2 size={11} className="text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <AlertTriangle size={11} className="text-amber-600 dark:text-amber-400" />
                  )}
                  UDP:{status.udpPort} / TCP:{status.tcpPort} / TLS:{status.tlsPort ?? 6514}
                  {status.tlsRunning ? ' (Live)' : ' (Ready)'}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live RFC 5424/5425 syslog ingestion, Sigma rules, IOC flagging, and real-time high-severity alert chimes
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {soundEnabled && (audioBlocked || !isSiemAudioUnlocked()) && (
            <button
              type="button"
              onClick={async () => {
                const ok = await armSiemAlertAudio();
                setAudioBlocked(!ok);
              }}
              className="px-2 py-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-[11px] font-semibold"
              title="Browser paused background audio; click to arm alert chimes"
            >
              Arm Audio
            </button>
          )}
          <button
            type="button"
            data-testid="siem-sound-toggle"
            onClick={handleToggleSound}
            className="p-2 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors"
            title={soundEnabled ? 'Mute SIEM alert chimes' : 'Enable SIEM alert chimes'}
            aria-label={soundEnabled ? 'Mute SIEM alert chimes' : 'Enable SIEM alert chimes'}
          >
            {soundEnabled ? <Volume2 size={13} className="text-blue-600 dark:text-blue-400" /> : <VolumeX size={13} />}
          </button>
          <button
            type="button"
            data-testid="siem-test-alert-btn"
            onClick={handleTestAlertPreview}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-[11px] font-semibold transition-colors"
            title="Preview pulse animation and chime for incoming Critical alert"
          >
            <Zap size={12} className="text-red-500" />
            <span>Test Alert</span>
          </button>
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
            <div className="rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 divide-y divide-slate-200/80 dark:divide-slate-800/70 overflow-hidden">
              {recentAlerts.map((a) => {
                const freshSev = freshAlertIds[a.id];
                const flashClass =
                  freshSev === 'Critical'
                    ? 'siem-alert-flash-critical'
                    : freshSev === 'High'
                    ? 'siem-alert-flash-high'
                    : '';
                return (
                  <div
                    key={a.id}
                    className={`px-3.5 py-2 flex items-center justify-between gap-3 text-xs border border-transparent transition-colors ${flashClass}`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`text-[10px] font-mono font-bold uppercase shrink-0 ${
                          a.alertSeverity === 'Critical'
                            ? 'text-red-600 dark:text-red-400'
                            : a.alertSeverity === 'High'
                              ? 'text-orange-600 dark:text-orange-400'
                              : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {a.alertSeverity}
                      </span>
                      <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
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
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
