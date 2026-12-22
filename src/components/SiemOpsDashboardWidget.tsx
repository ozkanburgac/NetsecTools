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
import {
  bindGlobalAudioUnlock,
  playSiemAlertChime,
  subscribeSiemAudioState,
  unlockSiemAudioContext,
} from '../utils/siemAlertAudio';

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
  isPreview?: boolean;
}

interface SiemOpsDashboardWidgetProps {
  onNavigateTab: (tabId: string) => void;
}

const SOUND_PREF_KEY = 'netsec_siem_widget_sound_v1';

function isHighSeverity(sev: string | undefined | null): 'Critical' | 'High' | null {
  if (!sev) return null;
  const normalized = sev.trim().toLowerCase();
  if (normalized === 'critical' || normalized === 'emergency' || normalized === 'alert') return 'Critical';
  if (normalized === 'high') return 'High';
  return null;
}

export default function SiemOpsDashboardWidget({ onNavigateTab }: SiemOpsDashboardWidgetProps) {
  const prefersReducedMotion = useReducedMotion();
  const [status, setStatus] = useState<SiemStatusSnapshot | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<SiemAlertItem[]>([]);
  const [previewAlert, setPreviewAlert] = useState<SiemAlertItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [sseLive, setSseLive] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(SOUND_PREF_KEY);
      return saved === null ? true : saved === '1';
    } catch {
      return true;
    }
  });
  const [audioBlocked, setAudioBlocked] = useState(false);
  const [freshAlertIds, setFreshAlertIds] = useState<Record<string, 'Critical' | 'High'>>({});
  const [tilePulseSeverity, setTilePulseSeverity] = useState<'Critical' | 'High' | null>(null);
  const [lastIncomingBanner, setLastIncomingBanner] = useState<{
    id: string;
    severity: 'Critical' | 'High';
    ruleName: string;
    source: string;
  } | null>(null);

  const seenAlertIdsRef = useRef<Set<string>>(new Set());
  const initializedRef = useRef(false);
  const lastSoundAtRef = useRef(0);
  const soundEnabledRef = useRef(soundEnabled);
  const tilePulseTimerRef = useRef<number | null>(null);
  const bannerTimerRef = useRef<number | null>(null);
  const previewTimerRef = useRef<number | null>(null);
  const rowTimersRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
    try {
      localStorage.setItem(SOUND_PREF_KEY, soundEnabled ? '1' : '0');
    } catch {
      // ignore storage errors
    }
  }, [soundEnabled]);

  useEffect(() => {
    const unbind = bindGlobalAudioUnlock();
    const unsub = subscribeSiemAudioState((state) => {
      if (state === 'ready') setAudioBlocked(false);
    });
    return () => {
      unbind();
      unsub();
    };
  }, []);

  const triggerChime = useCallback(async (severity: 'Critical' | 'High', force = false) => {
    if (!force && !soundEnabledRef.current) return;
    const nowMs = Date.now();
    if (!force && nowMs - lastSoundAtRef.current < 1400) return;
    lastSoundAtRef.current = nowMs;

    const result = await playSiemAlertChime(severity);
    if (result.blocked) {
      setAudioBlocked(true);
    } else if (result.played) {
      setAudioBlocked(false);
    }
  }, []);

  const triggerIncomingAlertFeedback = useCallback(
    (alert: SiemAlertItem, severity: 'Critical' | 'High', forceSound = false) => {
      // Subtle pulsing row highlight for 7 seconds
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
      }, 7000);
      rowTimersRef.current.set(alert.id, rowTimer);

      // Subtle expanding ring + glow pulse on Open Alerts KPI card
      setTilePulseSeverity((prev) => (prev === 'Critical' ? 'Critical' : severity));
      if (tilePulseTimerRef.current) window.clearTimeout(tilePulseTimerRef.current);
      tilePulseTimerRef.current = window.setTimeout(() => {
        setTilePulseSeverity(null);
      }, 7000);

      // Live incoming alert status ribbon
      setLastIncomingBanner({
        id: alert.id,
        severity,
        ruleName: alert.ruleName,
        source: alert.hostname || alert.sourceIp,
      });
      if (bannerTimerRef.current) window.clearTimeout(bannerTimerRef.current);
      bannerTimerRef.current = window.setTimeout(() => {
        setLastIncomingBanner(null);
      }, 7000);

      void triggerChime(severity, forceSound);
    },
    [triggerChime]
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

  // Real-time SSE stream for instant incoming high-severity alerts, correlations, and critical syslog events
  useEffect(() => {
    const es = new EventSource('/api/siem/syslog/stream');

    const handleConnected = (evt: Event) => {
      setSseLive(true);
      try {
        const snapshot = JSON.parse((evt as MessageEvent).data);
        if (snapshot && typeof snapshot === 'object') {
          setStatus((prev) => ({ ...(prev || ({} as SiemStatusSnapshot)), ...snapshot }));
        }
      } catch {
        // ignore
      }
    };

    const handleAlertEvent = (evt: Event) => {
      try {
        const payload = JSON.parse((evt as MessageEvent).data);
        const alertRec: SiemAlertItem | undefined = payload?.alert || (payload?.id ? payload : undefined);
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

    const handleCorrelationEvent = (evt: Event) => {
      try {
        const corr = JSON.parse((evt as MessageEvent).data);
        if (!corr || !corr.id) return;
        const syntheticId = `corr-${corr.id}`;
        const isNew = !seenAlertIdsRef.current.has(syntheticId);
        seenAlertIdsRef.current.add(syntheticId);

        setStatus((prev) =>
          prev
            ? {
                ...prev,
                openCorrelationsCount: prev.openCorrelationsCount + (isNew ? 1 : 0),
              }
            : prev
        );

        const highSev = isHighSeverity(corr.severity);
        if (isNew && highSev) {
          const item: SiemAlertItem = {
            id: syntheticId,
            ruleName: corr.playbookName || corr.title || 'Correlated Multi-Stage Threat',
            alertSeverity: highSev,
            hostname: corr.hostname || corr.groupKey || 'siem-correlation',
            sourceIp: corr.sourceIp || '0.0.0.0',
            createdAt: corr.createdAt || new Date().toISOString(),
          };
          setRecentAlerts((prev) => [item, ...prev.filter((a) => a.id !== syntheticId)].slice(0, 4));
          triggerIncomingAlertFeedback(item, highSev);
        }
      } catch {
        // ignore
      }
    };

    const handleSyslogEvent = (evt: Event) => {
      try {
        const rec = JSON.parse((evt as MessageEvent).data);
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                totalStoredEvents: prev.totalStoredEvents + 1,
                eventsLastMinute: prev.eventsLastMinute + 1,
                iocMatchesCount: prev.iocMatchesCount + (rec?.iocMatch ? 1 : 0),
              }
            : prev
        );

        // If a Critical syslog event (RFC severity <= 2) or High/Critical alertSeverity arrives
        // without triggering a separate alert rule, still notify visually + audibly
        const eventHighSev =
          isHighSeverity(rec?.alertSeverity) ||
          (typeof rec?.severity === 'number' && rec.severity <= 2 ? 'Critical' : null);
        if (eventHighSev && rec?.id && !rec?.matchedRuleId) {
          const syntheticId = `ev-${rec.id}`;
          if (!seenAlertIdsRef.current.has(syntheticId)) {
            seenAlertIdsRef.current.add(syntheticId);
            const item: SiemAlertItem = {
              id: syntheticId,
              ruleName: rec.appName ? `${rec.appName}: ${String(rec.message || '').slice(0, 64)}` : String(rec.message || 'Critical Syslog Event').slice(0, 72),
              alertSeverity: eventHighSev,
              hostname: rec.hostname || rec.sourceIp || 'syslog-host',
              sourceIp: rec.sourceIp || '0.0.0.0',
              createdAt: rec.receivedAt || new Date().toISOString(),
            };
            triggerIncomingAlertFeedback(item, eventHighSev);
          }
        }
      } catch {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                totalStoredEvents: prev.totalStoredEvents + 1,
                eventsLastMinute: prev.eventsLastMinute + 1,
              }
            : prev
        );
      }
    };

    const handleError = () => {
      setSseLive(false);
    };

    es.addEventListener('connected', handleConnected);
    es.addEventListener('syslog-alert', handleAlertEvent);
    es.addEventListener('syslog-correlation', handleCorrelationEvent);
    es.addEventListener('syslog-event', handleSyslogEvent);
    es.onerror = handleError;

    return () => {
      es.removeEventListener('connected', handleConnected);
      es.removeEventListener('syslog-alert', handleAlertEvent);
      es.removeEventListener('syslog-correlation', handleCorrelationEvent);
      es.removeEventListener('syslog-event', handleSyslogEvent);
      es.close();
    };
  }, [triggerIncomingAlertFeedback]);

  useEffect(() => {
    return () => {
      if (tilePulseTimerRef.current) window.clearTimeout(tilePulseTimerRef.current);
      if (bannerTimerRef.current) window.clearTimeout(bannerTimerRef.current);
      if (previewTimerRef.current) window.clearTimeout(previewTimerRef.current);
      for (const t of rowTimersRef.current.values()) window.clearTimeout(t);
      rowTimersRef.current.clear();
    };
  }, []);

  const handleToggleSound = async () => {
    if (soundEnabled && audioBlocked) {
      // User clicked to arm/unlock blocked autoplay without turning off sound
      await unlockSiemAudioContext();
      await triggerChime('High', true);
      return;
    }
    const next = !soundEnabled;
    setSoundEnabled(next);
    if (next) {
      await unlockSiemAudioContext();
      await triggerChime('High', true);
    } else {
      setAudioBlocked(false);
    }
  };

  const handlePreviewAlert = async () => {
    await unlockSiemAudioContext();
    const previewId = `__preview__-${Date.now()}`;
    const simulated: SiemAlertItem = {
      id: previewId,
      ruleName: 'Critical SIEM Alert Preview · Unauthorized Root Escalation',
      alertSeverity: 'Critical',
      hostname: 'edge-fw-01',
      sourceIp: '198.51.100.42',
      createdAt: new Date().toISOString(),
      isPreview: true,
    };

    setPreviewAlert(simulated);
    if (previewTimerRef.current) window.clearTimeout(previewTimerRef.current);
    previewTimerRef.current = window.setTimeout(() => {
      setPreviewAlert(null);
    }, 7000);

    triggerIncomingAlertFeedback(simulated, 'Critical', soundEnabled);
  };

  const collectorHealthy = Boolean(status?.udpRunning && status?.tcpRunning);
  const displayedAlerts = previewAlert
    ? [previewAlert, ...recentAlerts.filter((a) => a.id !== previewAlert.id)].slice(0, 4)
    : recentAlerts;

  const hasActiveCriticalOrHigh = displayedAlerts.some((a) => isHighSeverity(a.alertSeverity) !== null);
  const highestVisibleSeverity: 'Critical' | 'High' | null = displayedAlerts.some(
    (a) => isHighSeverity(a.alertSeverity) === 'Critical'
  )
    ? 'Critical'
    : hasActiveCriticalOrHigh
      ? 'High'
      : null;

  const activeTileSeverity = tilePulseSeverity || highestVisibleSeverity;

  return (
    <div data-testid="siem-ops-dashboard-widget" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div
            className={`relative p-2 rounded-lg border ${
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
                  {sseLive && (
                    <>
                      <span className="opacity-40">·</span>
                      <span className="text-emerald-600 dark:text-emerald-400">Live</span>
                    </>
                  )}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live syslog ingestion, IOC auto-flagging, device heartbeat watchdog, and outbound alert channels
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            type="button"
            data-testid="siem-widget-sound-toggle"
            onClick={handleToggleSound}
            aria-pressed={soundEnabled}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border transition-colors ${
              soundEnabled && audioBlocked
                ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/40 hover:bg-amber-500/20'
                : soundEnabled
                  ? 'bg-slate-100 dark:bg-slate-800/90 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700/80 hover:bg-slate-200 dark:hover:bg-slate-800'
                  : 'bg-slate-100/60 dark:bg-slate-900/60 text-slate-400 dark:text-slate-500 border-slate-200/80 dark:border-slate-800 hover:text-slate-700 dark:hover:text-slate-300'
            }`}
            title={
              soundEnabled && audioBlocked
                ? 'Browser blocked automatic audio until clicked — click to arm alert chimes'
                : soundEnabled
                  ? 'High-severity alert chimes enabled (click to mute)'
                  : 'High-severity alert chimes muted (click to enable)'
            }
          >
            {soundEnabled ? (
              <Volume2
                size={13}
                className={audioBlocked ? 'text-amber-500' : 'text-emerald-600 dark:text-emerald-400'}
              />
            ) : (
              <VolumeX size={13} />
            )}
            <span>{soundEnabled ? (audioBlocked ? 'Arm Audio' : 'Sound On') : 'Muted'}</span>
          </button>

          <button
            type="button"
            data-testid="siem-widget-test-alert"
            onClick={handlePreviewAlert}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 text-xs font-medium transition-colors"
            title="Preview incoming high-severity pulse animation and sound notification"
            aria-label="Test high-severity alert pulse and sound"
          >
            <BellRing size={13} className="text-red-500 dark:text-red-400" />
            <span className="hidden sm:inline">Test Alert</span>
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
            key={lastIncomingBanner.id}
            data-testid="siem-incoming-alert-banner"
            initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4 }}
            transition={{ duration: 0.22 }}
            role="status"
            aria-live="polite"
            className={`relative px-3.5 py-2.5 rounded-lg border flex items-center justify-between gap-3 text-xs ${
              lastIncomingBanner.severity === 'Critical'
                ? 'bg-red-500/12 border-red-500/45 text-red-700 dark:text-red-300'
                : 'bg-orange-500/12 border-orange-500/45 text-orange-700 dark:text-orange-300'
            }`}
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className="relative flex h-2.5 w-2.5 shrink-0">
                {!prefersReducedMotion && (
                  <span
                    className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                      lastIncomingBanner.severity === 'Critical' ? 'bg-red-500' : 'bg-orange-500'
                    }`}
                  />
                )}
                <span
                  className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                    lastIncomingBanner.severity === 'Critical' ? 'bg-red-600' : 'bg-orange-500'
                  }`}
                />
              </span>
              <span className="font-bold uppercase tracking-wide text-[10px] shrink-0">
                Incoming {lastIncomingBanner.severity}
              </span>
              <span className="opacity-45" aria-hidden="true">·</span>
              <span className="font-semibold truncate">{lastIncomingBanner.ruleName}</span>
              <span className="font-mono text-[11px] opacity-80 truncate hidden sm:inline">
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
                    {activeTileSeverity && (
                      <span className="relative ml-1.5 flex h-2 w-2" aria-hidden="true">
                        {!prefersReducedMotion && (
                          <span
                            className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                              activeTileSeverity === 'Critical' ? 'bg-red-500' : 'bg-orange-500'
                            }`}
                          />
                        )}
                        <span
                          className={`relative inline-flex rounded-full h-2 w-2 ${
                            activeTileSeverity === 'Critical' ? 'bg-red-600' : 'bg-orange-500'
                          }`}
                        />
                      </span>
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
                haloSeverity: tilePulseSeverity,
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
                haloSeverity: null as 'Critical' | 'High' | null,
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
                haloSeverity: null as 'Critical' | 'High' | null,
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
                haloSeverity: null as 'Critical' | 'High' | null,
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
                haloSeverity: null as 'Critical' | 'High' | null,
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
                haloSeverity: null as 'Critical' | 'High' | null,
              },
            ].map((tile, idx) => (
              <motion.button
                key={tile.key}
                type="button"
                data-testid={`siem-kpi-${tile.key}`}
                onClick={() => onNavigateTab(tile.tab)}
                initial={prefersReducedMotion ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{
                  duration: prefersReducedMotion ? 0 : 0.3,
                  delay: prefersReducedMotion ? 0 : idx * 0.045,
                  ease: [0.16, 1, 0.3, 1],
                }}
                className={`relative group kpi-metric-card text-left p-3 rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 hover:bg-white dark:hover:bg-slate-800/75 hover:border-blue-500/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 ${tile.pulseClass}`}
              >
                {tile.haloSeverity && !prefersReducedMotion && (
                  <span
                    aria-hidden="true"
                    className={`siem-halo-ring pointer-events-none absolute -inset-px rounded-lg border-2 ${
                      tile.haloSeverity === 'Critical' ? 'border-red-500/80' : 'border-orange-500/80'
                    }`}
                  />
                )}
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

          {displayedAlerts.length > 0 && (
            <div className="rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200/90 dark:border-slate-800 divide-y divide-slate-200/80 dark:divide-slate-800/70 overflow-hidden">
              <AnimatePresence initial={false}>
                {displayedAlerts.map((a) => {
                  const freshSev = freshAlertIds[a.id];
                  const highSev = isHighSeverity(a.alertSeverity);
                  return (
                    <motion.div
                      key={a.id}
                      layout={!prefersReducedMotion}
                      initial={prefersReducedMotion ? false : { opacity: 0, y: -8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={prefersReducedMotion ? undefined : { opacity: 0, height: 0 }}
                      transition={{ duration: 0.22 }}
                      className={`px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs border-l-2 transition-colors ${
                        freshSev === 'Critical'
                          ? 'border-l-red-500 siem-row-arrival-critical'
                          : freshSev === 'High'
                            ? 'border-l-orange-500 siem-row-arrival-high'
                            : highSev === 'Critical'
                              ? 'border-l-red-500/75'
                              : highSev === 'High'
                                ? 'border-l-orange-500/70'
                                : 'border-l-transparent'
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {highSev && (
                          <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
                            {!prefersReducedMotion && (
                              <span
                                className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-70 ${
                                  highSev === 'Critical' ? 'bg-red-500' : 'bg-orange-500'
                                }`}
                              />
                            )}
                            <span
                              className={`relative inline-flex rounded-full h-2 w-2 ${
                                highSev === 'Critical' ? 'bg-red-600' : 'bg-orange-500'
                              }`}
                            />
                          </span>
                        )}
                        <span
                          className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded shrink-0 ${
                            highSev === 'Critical'
                              ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                              : highSev === 'High'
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
                        {a.isPreview && (
                          <span className="text-[10px] font-mono text-slate-400 dark:text-slate-500 shrink-0">
                            · Preview
                          </span>
                        )}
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
