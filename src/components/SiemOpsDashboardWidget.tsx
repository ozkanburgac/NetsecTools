import React, { useEffect, useState, useCallback, useRef } from 'react';
import { motion, AnimatePresence, useReducedMotion } from 'motion/react';
import {
  Radio,
  ShieldAlert,
  GitBranch,
  HeartPulse,
  Bell,
  BellRing,
  Database,
  ArrowRight,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Volume2,
  VolumeX,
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

interface SiemAlertItem {
  id: string;
  ruleName: string;
  alertSeverity: string;
  hostname: string;
  sourceIp: string;
  createdAt: string;
}

interface SiemOpsDashboardWidgetProps {
  onNavigateTab: (tabId: string) => void;
}

const SOUND_PREF_KEY = 'netsec_siem_widget_sound_v1';

function isHighSeverity(sev: string | undefined | null): 'Critical' | 'High' | null {
  if (!sev) return null;
  const normalized = sev.trim().toLowerCase();
  if (normalized === 'critical') return 'Critical';
  if (normalized === 'high') return 'High';
  return null;
}

export default function SiemOpsDashboardWidget({ onNavigateTab }: SiemOpsDashboardWidgetProps) {
  const prefersReducedMotion = useReducedMotion();
  const [status, setStatus] = useState<SiemStatusSnapshot | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<SiemAlertItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(SOUND_PREF_KEY);
      return saved === null ? true : saved === '1';
    } catch {
      return true;
    }
  });
  const [freshAlertIds, setFreshAlertIds] = useState<Record<string, 'Critical' | 'High'>>({});
  const [tilePulseSeverity, setTilePulseSeverity] = useState<'Critical' | 'High' | null>(null);
  const [lastIncomingBanner, setLastIncomingBanner] = useState<{
    severity: 'Critical' | 'High';
    ruleName: string;
    source: string;
  } | null>(null);

  const audioCtxRef = useRef<AudioContext | null>(null);
  const seenAlertIdsRef = useRef<Set<string>>(new Set());
  const initializedRef = useRef(false);
  const lastSoundAtRef = useRef(0);
  const soundEnabledRef = useRef(soundEnabled);
  const tilePulseTimerRef = useRef<number | null>(null);
  const bannerTimerRef = useRef<number | null>(null);
  const rowTimersRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
    try {
      localStorage.setItem(SOUND_PREF_KEY, soundEnabled ? '1' : '0');
    } catch {
      // ignore storage errors
    }
  }, [soundEnabled]);

  const getOrCreateAudioContext = useCallback((): AudioContext | null => {
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return null;
      if (!audioCtxRef.current) {
        audioCtxRef.current = new AudioCtx();
      }
      if (audioCtxRef.current.state === 'suspended') {
        void audioCtxRef.current.resume().catch(() => {});
      }
      return audioCtxRef.current;
    } catch {
      return null;
    }
  }, []);

  const playSeverityChime = useCallback(
    (severity: 'Critical' | 'High', force = false) => {
      if (!force && !soundEnabledRef.current) return;
      const nowMs = Date.now();
      if (!force && nowMs - lastSoundAtRef.current < 1500) return;
      lastSoundAtRef.current = nowMs;

      const ctx = getOrCreateAudioContext();
      if (!ctx) return;

      try {
        const now = ctx.currentTime;
        const notes =
          severity === 'Critical'
            ? [
                { freq: 880, start: 0, dur: 0.14, gain: 0.095, type: 'triangle' as OscillatorType },
                { freq: 1174.66, start: 0.15, dur: 0.22, gain: 0.11, type: 'triangle' as OscillatorType },
              ]
            : [
                { freq: 659.25, start: 0, dur: 0.13, gain: 0.07, type: 'sine' as OscillatorType },
                { freq: 783.99, start: 0.13, dur: 0.18, gain: 0.08, type: 'sine' as OscillatorType },
              ];

        for (const n of notes) {
          const osc = ctx.createOscillator();
          const gainNode = ctx.createGain();
          osc.type = n.type;
          osc.frequency.setValueAtTime(n.freq, now + n.start);

          gainNode.gain.setValueAtTime(0.0001, now + n.start);
          gainNode.gain.exponentialRampToValueAtTime(n.gain, now + n.start + 0.02);
          gainNode.gain.exponentialRampToValueAtTime(0.0001, now + n.start + n.dur);

          osc.connect(gainNode);
          gainNode.connect(ctx.destination);
          osc.start(now + n.start);
          osc.stop(now + n.start + n.dur + 0.02);
        }
      } catch {
        // Autoplay policy or audio hardware unavailable
      }
    },
    [getOrCreateAudioContext]
  );

  const triggerIncomingAlertFeedback = useCallback(
    (alert: SiemAlertItem, severity: 'Critical' | 'High', forceSound = false) => {
      // Subtle row highlight for 6.5 seconds
      setFreshAlertIds((prev) => ({ ...prev, [alert.id]: severity }));
      const existingRowTimer = rowTimersRef.current.get(alert.id);
      if (existingRowTimer) window.clearTimeout(existingRowTimer);
      const rowTimer = window.setTimeout(() => {
        setFreshAlertIds((prev) => {
          if (!(alert.id in prev)) return prev;
          const next = { ...prev };
          delete next[alert.id];
          return next;
        });
        rowTimersRef.current.delete(alert.id);
      }, 6500);
      rowTimersRef.current.set(alert.id, rowTimer);

      // Subtle pulse on Open Alerts KPI card
      setTilePulseSeverity((prev) => (prev === 'Critical' ? 'Critical' : severity));
      if (tilePulseTimerRef.current) window.clearTimeout(tilePulseTimerRef.current);
      tilePulseTimerRef.current = window.setTimeout(() => {
        setTilePulseSeverity(null);
      }, 7000);

      // Compact incoming notification ribbon
      setLastIncomingBanner({
        severity,
        ruleName: alert.ruleName,
        source: alert.hostname || alert.sourceIp,
      });
      if (bannerTimerRef.current) window.clearTimeout(bannerTimerRef.current);
      bannerTimerRef.current = window.setTimeout(() => {
        setLastIncomingBanner(null);
      }, 7000);

      playSeverityChime(severity, forceSound);
    },
    [playSeverityChime]
  );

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
        const incoming: SiemAlertItem[] = alData.alerts || [];
        setRecentAlerts(incoming);

        if (!initializedRef.current) {
          for (const a of incoming) seenAlertIdsRef.current.add(a.id);
          initializedRef.current = true;
        } else {
          let highestNew: { alert: SiemAlertItem; severity: 'Critical' | 'High' } | null = null;
          for (const a of incoming) {
            if (!seenAlertIdsRef.current.has(a.id)) {
              seenAlertIdsRef.current.add(a.id);
              const highSev = isHighSeverity(a.alertSeverity);
              if (highSev) {
                if (!highestNew || highSev === 'Critical') {
                  highestNew = { alert: a, severity: highSev };
                }
              }
            }
          }
          if (highestNew) {
            triggerIncomingAlertFeedback(highestNew.alert, highestNew.severity);
          }
        }
      }
    } catch {
      // ignore transient poll errors
    } finally {
      setLoading(false);
    }
  }, [triggerIncomingAlertFeedback]);

  useEffect(() => {
    loadSnapshot();
    const timer = setInterval(loadSnapshot, 15000);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  // Real-time SSE stream for instant incoming high-severity alert pulse + sound
  useEffect(() => {
    const es = new EventSource('/api/siem/syslog/stream');

    const handleAlertEvent = (evt: Event) => {
      try {
        const payload = JSON.parse((evt as MessageEvent).data);
        const alertRec: SiemAlertItem | undefined = payload?.alert;
        if (!alertRec || !alertRec.id) return;

        const isNew = !seenAlertIdsRef.current.has(alertRec.id);
        seenAlertIdsRef.current.add(alertRec.id);

        setRecentAlerts((prev) => {
          const deduped = prev.filter((a) => a.id !== alertRec.id);
          return [alertRec, ...deduped].slice(0, 4);
        });

        setStatus((prev) =>
          prev
            ? {
                ...prev,
                openAlertsCount: prev.openAlertsCount + (isNew ? 1 : 0),
              }
            : prev
        );

        const highSev = isHighSeverity(alertRec.alertSeverity);
        if (isNew && highSev) {
          triggerIncomingAlertFeedback(alertRec, highSev);
        }
      } catch {
        // ignore malformed SSE chunk
      }
    };

    const handleSyslogEvent = () => {
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              totalStoredEvents: prev.totalStoredEvents + 1,
              eventsLastMinute: prev.eventsLastMinute + 1,
            }
          : prev
      );
    };

    es.addEventListener('syslog-alert', handleAlertEvent);
    es.addEventListener('syslog-event', handleSyslogEvent);

    return () => {
      es.removeEventListener('syslog-alert', handleAlertEvent);
      es.removeEventListener('syslog-event', handleSyslogEvent);
      es.close();
    };
  }, [triggerIncomingAlertFeedback]);

  useEffect(() => {
    return () => {
      if (tilePulseTimerRef.current) window.clearTimeout(tilePulseTimerRef.current);
      if (bannerTimerRef.current) window.clearTimeout(bannerTimerRef.current);
      for (const t of rowTimersRef.current.values()) window.clearTimeout(t);
      rowTimersRef.current.clear();
      if (audioCtxRef.current && audioCtxRef.current.state !== 'closed') {
        void audioCtxRef.current.close().catch(() => {});
      }
    };
  }, []);

  const handleToggleSound = () => {
    const next = !soundEnabled;
    setSoundEnabled(next);
    if (next) {
      // Unlock AudioContext on explicit user gesture with a subtle confirmation tone
      playSeverityChime('High', true);
    }
  };

  const handlePreviewAlert = () => {
    const targetAlert = recentAlerts.find((a) => isHighSeverity(a.alertSeverity)) || recentAlerts[0];
    const previewSev: 'Critical' | 'High' =
      (targetAlert && isHighSeverity(targetAlert.alertSeverity)) || 'Critical';
    triggerIncomingAlertFeedback(
      targetAlert || {
        id: '__preview__',
        ruleName: 'High-Severity SIEM Alert Preview',
        alertSeverity: previewSev,
        hostname: 'siem-collector',
        sourceIp: '10.0.10.25',
        createdAt: new Date().toISOString(),
      },
      previewSev,
      soundEnabled
    );
  };

  const collectorHealthy = Boolean(status?.udpRunning && status?.tcpRunning);
  const hasActiveCriticalOrHigh = recentAlerts.some((a) => isHighSeverity(a.alertSeverity) !== null);
  const highestVisibleSeverity: 'Critical' | 'High' | null = recentAlerts.some(
    (a) => isHighSeverity(a.alertSeverity) === 'Critical'
  )
    ? 'Critical'
    : hasActiveCriticalOrHigh
      ? 'High'
      : null;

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

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            data-testid="siem-widget-sound-toggle"
            onClick={handleToggleSound}
            aria-pressed={soundEnabled}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border transition-colors ${
              soundEnabled
                ? 'bg-slate-100 dark:bg-slate-800/90 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700/80 hover:bg-slate-200 dark:hover:bg-slate-800'
                : 'bg-slate-100/60 dark:bg-slate-900/60 text-slate-400 dark:text-slate-500 border-slate-200/80 dark:border-slate-800 hover:text-slate-700 dark:hover:text-slate-300'
            }`}
            title={
              soundEnabled
                ? 'High-severity alert chimes enabled (click to mute)'
                : 'High-severity alert chimes muted (click to enable)'
            }
          >
            {soundEnabled ? (
              <Volume2 size={13} className="text-emerald-600 dark:text-emerald-400" />
            ) : (
              <VolumeX size={13} />
            )}
            <span className="hidden sm:inline">{soundEnabled ? 'Sound On' : 'Muted'}</span>
          </button>

          <button
            type="button"
            data-testid="siem-widget-test-alert"
            onClick={handlePreviewAlert}
            className="p-2 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors"
            title="Preview high-severity pulse and sound notification"
            aria-label="Preview high-severity alert pulse and sound"
          >
            <BellRing size={13} />
          </button>

          <button
            type="button"
            onClick={loadSnapshot}
            className="p-2 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors"
            title="Refresh SIEM metrics"
            aria-label="Refresh SIEM metrics"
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

      <AnimatePresence>
        {lastIncomingBanner && (
          <motion.div
            key="siem-incoming-banner"
            initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4 }}
            transition={{ duration: 0.2 }}
            role="status"
            aria-live="polite"
            className={`px-3 py-2 rounded-lg border flex items-center justify-between gap-3 text-xs ${
              lastIncomingBanner.severity === 'Critical'
                ? 'bg-red-500/10 border-red-500/35 text-red-700 dark:text-red-300'
                : 'bg-orange-500/10 border-orange-500/35 text-orange-700 dark:text-orange-300'
            }`}
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className="relative flex h-2 w-2 shrink-0">
                {!prefersReducedMotion && (
                  <span
                    className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-70 ${
                      lastIncomingBanner.severity === 'Critical' ? 'bg-red-500' : 'bg-orange-500'
                    }`}
                  />
                )}
                <span
                  className={`relative inline-flex rounded-full h-2 w-2 ${
                    lastIncomingBanner.severity === 'Critical' ? 'bg-red-600' : 'bg-orange-500'
                  }`}
                />
              </span>
              <span className="font-semibold uppercase tracking-wide text-[10px] shrink-0">
                Incoming {lastIncomingBanner.severity}
              </span>
              <span className="text-slate-400 dark:text-slate-500" aria-hidden="true">·</span>
              <span className="font-medium truncate">{lastIncomingBanner.ruleName}</span>
              <span className="font-mono text-[11px] opacity-75 truncate hidden sm:inline">
                ({lastIncomingBanner.source})
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('syslogsiem')}
              className="text-[11px] font-semibold underline-offset-2 hover:underline shrink-0"
            >
              Inspect
            </button>
          </motion.div>
        )}
      </AnimatePresence>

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
                icon: (
                  <span className="relative inline-flex items-center">
                    <ShieldAlert
                      size={12}
                      className="text-red-500 transition-transform duration-200 group-hover:scale-110"
                    />
                    {(tilePulseSeverity || highestVisibleSeverity) && !prefersReducedMotion && (
                      <span
                        className={`ml-1 inline-block h-1.5 w-1.5 rounded-full animate-pulse ${
                          (tilePulseSeverity || highestVisibleSeverity) === 'Critical'
                            ? 'bg-red-500'
                            : 'bg-orange-500'
                        }`}
                      />
                    )}
                  </span>
                ),
                value: status?.openAlertsCount ?? 0,
                suffix: null,
                valueClass:
                  (status?.openAlertsCount || 0) > 0
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-slate-900 dark:text-slate-100',
                pulseClass:
                  tilePulseSeverity === 'Critical'
                    ? 'siem-pulse-critical'
                    : tilePulseSeverity === 'High'
                      ? 'siem-pulse-high'
                      : '',
              },
              {
                key: 'correlations',
                tab: 'syslogsiem',
                label: 'Correlations',
                icon: <GitBranch size={12} className="text-blue-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.openCorrelationsCount ?? 0,
                suffix: null,
                valueClass: 'text-slate-900 dark:text-slate-100',
                pulseClass: '',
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
                pulseClass: '',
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
                pulseClass: '',
              },
              {
                key: 'alert-channels',
                tab: 'syslogsiem',
                label: 'Alert Channels',
                icon: <Bell size={12} className="text-blue-500 transition-transform duration-200 group-hover:scale-110" />,
                value: status?.activeWebhookChannelsCount ?? 0,
                suffix: `/${status?.totalWebhookChannelsCount ?? 0}`,
                valueClass: 'text-slate-900 dark:text-slate-100',
                pulseClass: '',
              },
              {
                key: 'stored-logs',
                tab: 'syslogsiem',
                label: 'Stored Logs',
                icon: null,
                value: (status?.totalStoredEvents ?? 0).toLocaleString(),
                suffix: null,
                valueClass: 'text-slate-900 dark:text-slate-100',
                pulseClass: '',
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
                className={`group kpi-metric-card text-left p-3 rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 hover:bg-white dark:hover:bg-slate-800/75 hover:border-blue-500/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 ${tile.pulseClass}`}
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
              <AnimatePresence initial={false}>
                {recentAlerts.map((a) => {
                  const freshSev = freshAlertIds[a.id];
                  const highSev = isHighSeverity(a.alertSeverity);
                  return (
                    <motion.div
                      key={a.id}
                      layout={!prefersReducedMotion}
                      initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={prefersReducedMotion ? undefined : { opacity: 0 }}
                      transition={{ duration: 0.22 }}
                      className={`px-3.5 py-2 flex items-center justify-between gap-3 text-xs border-l-2 transition-colors ${
                        freshSev === 'Critical'
                          ? 'border-l-red-500 siem-row-arrival-critical'
                          : freshSev === 'High'
                            ? 'border-l-orange-500 siem-row-arrival-high'
                            : highSev === 'Critical'
                              ? 'border-l-red-500/70'
                              : highSev === 'High'
                                ? 'border-l-orange-500/65'
                                : 'border-l-transparent'
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {highSev && (
                          <span className="relative flex h-1.5 w-1.5 shrink-0" aria-hidden="true">
                            {!prefersReducedMotion && (
                              <span
                                className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-60 ${
                                  highSev === 'Critical' ? 'bg-red-500' : 'bg-orange-500'
                                }`}
                              />
                            )}
                            <span
                              className={`relative inline-flex rounded-full h-1.5 w-1.5 ${
                                highSev === 'Critical' ? 'bg-red-600' : 'bg-orange-500'
                              }`}
                            />
                          </span>
                        )}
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
                    </motion.div>
                  );
                })}
              </AnimatePresence>
            </div>
          )}
        </>
      )}
    </div>
  );
}
