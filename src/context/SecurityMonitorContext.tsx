import React, {
  createContext,
  useContext,
  useState,
  useEffect,
  useRef,
  useCallback,
  useMemo,
} from 'react';
import { getApiUrl } from '../utils/api';
import {
  saveThreatLog,
  bulkAcknowledgeThreatLogs,
  getAllThreatLogs,
  type ThreatLogEntry,
} from '../utils/scanStorageIndexedDb';
import { useToast } from '../components/Toast';
import {
  DEFAULT_ASNS,
  DEFAULT_CIDRS,
  DEFAULT_GLOBAL_ALERT_THRESHOLDS,
  DEFAULT_SCAN_CONFIG,
  DEFAULT_SECMON_UI_CONFIG,
  SECMON_PANELS,
  inferPortDefaults,
  normalizeAsn,
  normalizeCidr,
  parsePortSpec,
  PORT_PRESET_PROFILES,
  type AsnPolicy,
  type CidrPolicy,
  type GlobalAlertThresholds,
  type MonitoredAsn,
  type MonitoredCidr,
  type PortCategory,
  type PortProtocol,
  type ScopeScanReport,
  type SecMonPanelId,
  type SecMonScanConfig,
  type SecMonUiConfig,
} from '../utils/secmonScope';

export interface MonitoredPort {
  port: number;
  service: string;
  protocol: PortProtocol;
  category: PortCategory;
  currentPps: number;
  baselinePps: number;
  trafficMb: number;
  status: 'Normal' | 'Elevated' | 'Spike' | 'Critical';
  enabled: boolean;
}

export type ThreatSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type ToastSeverityThreshold = 'High' | 'Critical';

export interface ImmediateMitigationStep {
  step: string;
  command?: string;
  urgency: 'Immediate' | 'Short-Term';
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  createdAtMs: number;
  port: number;
  service: string;
  severity: ThreatSeverity;
  priorityScore: number;
  priorityRank: 'P1' | 'P2' | 'P3' | 'P4';
  category: string;
  mitreTactic?: string;
  sourceIp: string;
  signature: string;
  details: string;
  rawLog?: string;
  actionTaken: string;
  aiRationale?: string;
  immediateMitigations: ImmediateMitigationStep[];
  triageStatus: 'pending' | 'triaging' | 'triaged' | 'error';
  triageError?: string;
  sourceType: 'Live Stream' | 'Port Monitor' | 'Latency Guard' | 'Manual Ingest' | 'Scope Scanner';
  acknowledged: boolean;
}

export interface LiveFeedThreatRef {
  id: string;
  headline: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Advisory';
  category?: string;
  publishedAt?: string;
}

export const SEVERITY_ORDER: Record<ThreatSeverity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const INITIAL_PORTS: MonitoredPort[] = [
  { port: 22, service: 'SSH', protocol: 'TCP', category: 'Remote Access', currentPps: 45, baselinePps: 50, trafficMb: 1.2, status: 'Normal', enabled: true },
  { port: 80, service: 'HTTP', protocol: 'TCP', category: 'Web', currentPps: 420, baselinePps: 400, trafficMb: 12.5, status: 'Normal', enabled: true },
  { port: 443, service: 'HTTPS', protocol: 'TCP', category: 'Web', currentPps: 1250, baselinePps: 1100, trafficMb: 45.8, status: 'Normal', enabled: true },
  { port: 3306, service: 'MySQL', protocol: 'TCP', category: 'Database', currentPps: 180, baselinePps: 200, trafficMb: 5.4, status: 'Normal', enabled: true },
  { port: 3389, service: 'RDP', protocol: 'TCP', category: 'Remote Access', currentPps: 310, baselinePps: 80, trafficMb: 8.9, status: 'Spike', enabled: true },
  { port: 6379, service: 'Redis', protocol: 'TCP', category: 'Database', currentPps: 25, baselinePps: 30, trafficMb: 0.8, status: 'Normal', enabled: true },
  { port: 53, service: 'DNS', protocol: 'UDP', category: 'Infrastructure', currentPps: 620, baselinePps: 500, trafficMb: 3.1, status: 'Normal', enabled: true },
  { port: 21, service: 'FTP', protocol: 'TCP', category: 'Infrastructure', currentPps: 15, baselinePps: 20, trafficMb: 0.4, status: 'Normal', enabled: true },
];

const INITIAL_ALERTS: SecurityAlert[] = [
  {
    id: 'alt-01',
    timestamp: new Date(Date.now() - 120000).toLocaleTimeString(),
    createdAtMs: Date.now() - 120000,
    port: 3389,
    service: 'RDP',
    severity: 'High',
    priorityScore: 82,
    priorityRank: 'P2',
    category: 'Credential Brute Force',
    sourceIp: '198.51.100.88',
    signature: 'RDP Brute Force & Connection Burst Anomaly',
    details: 'Detected 310 packets/sec spike exceeding baseline (80 pps). 45 failed NLA authentication attempts in 10s.',
    actionTaken: 'Auto-rate-limited source IP in Firewall & alerted SIEM',
    immediateMitigations: [],
    triageStatus: 'pending',
    sourceType: 'Port Monitor',
    acknowledged: false,
  },
  {
    id: 'alt-02',
    timestamp: new Date(Date.now() - 360000).toLocaleTimeString(),
    createdAtMs: Date.now() - 360000,
    port: 22,
    service: 'SSH',
    severity: 'Medium',
    priorityScore: 54,
    priorityRank: 'P3',
    category: 'Reconnaissance & Port Scan',
    sourceIp: '203.0.113.14',
    signature: 'SSH Port Scan & Key Exchange Probe',
    details: 'Unusual cipher negotiation attempt from non-whitelisted subnet.',
    actionTaken: 'Enforced Fail2ban jail rule',
    immediateMitigations: [],
    triageStatus: 'pending',
    sourceType: 'Port Monitor',
    acknowledged: false,
  },
];

interface SecurityMonitorContextValue {
  ports: MonitoredPort[];
  alerts: SecurityAlert[];
  isMonitoring: boolean;
  setIsMonitoring: React.Dispatch<React.SetStateAction<boolean>>;
  isSseConnected: boolean;

  // Configurable Scope: ASNs, CIDR Blocks, Ports
  monitoredAsns: MonitoredAsn[];
  resolvingAsnId: string | null;
  addAsn: (asnInput: string, label?: string, policy?: AsnPolicy) => { ok: boolean; error?: string; item?: MonitoredAsn };
  updateAsn: (id: string, patch: Partial<Pick<MonitoredAsn, 'label' | 'policy' | 'enabled'>>) => void;
  removeAsn: (id: string) => void;
  resolveAsnPrefixes: (id: string) => Promise<MonitoredAsn | null>;

  monitoredCidrs: MonitoredCidr[];
  addCidr: (cidrInput: string, label?: string, policy?: CidrPolicy, source?: string) => { ok: boolean; error?: string };
  addCidrsBulk: (rawText: string, policy?: CidrPolicy, source?: string) => { added: number; skipped: number };
  updateCidr: (id: string, patch: Partial<Pick<MonitoredCidr, 'label' | 'policy' | 'enabled'>>) => void;
  removeCidr: (id: string) => void;

  addPort: (input: { port: number; service?: string; protocol?: PortProtocol; category?: PortCategory; baselinePps?: number }) => { ok: boolean; error?: string };
  addPortsFromSpec: (spec: string, category?: PortCategory, protocol?: PortProtocol) => { added: number; skipped: number };
  updatePort: (portNum: number, patch: Partial<Pick<MonitoredPort, 'service' | 'protocol' | 'category' | 'baselinePps' | 'enabled'>>) => void;
  removePort: (portNum: number) => void;
  applyPortPreset: (presetId: string) => number;
  resetDefaultPorts: () => void;

  // Active Scope Scanner & Options
  scanConfig: SecMonScanConfig;
  updateScanConfig: (patch: Partial<SecMonScanConfig>) => void;
  isScanningScope: boolean;
  latestScanReport: ScopeScanReport | null;
  scanHistory: ScopeScanReport[];
  runScopeScan: (overrides?: { cidrs?: string[]; ports?: number[] }) => Promise<ScopeScanReport | null>;

  // Global Alert Thresholds (High vs Critical network conditions)
  alertThresholds: GlobalAlertThresholds;
  updateAlertThresholds: (patch: Partial<GlobalAlertThresholds>) => void;
  resetAlertThresholds: () => void;

  // Customizable SecMon UI Layout
  uiConfig: SecMonUiConfig;
  updateUiConfig: (patch: Partial<SecMonUiConfig>) => void;
  togglePanelVisibility: (panelId: SecMonPanelId) => void;
  reorderPanels: (sourceId: SecMonPanelId, targetId: SecMonPanelId, position?: 'before' | 'after') => void;
  movePanelStep: (panelId: SecMonPanelId, direction: -1 | 1) => void;
  resetUiConfig: () => void;

  autoAiTriage: boolean;
  setAutoAiTriage: React.Dispatch<React.SetStateAction<boolean>>;
  aiServiceError: string | null;
  setAiServiceError: React.Dispatch<React.SetStateAction<string | null>>;
  isBatchTriaging: boolean;

  isThreatToastEnabled: boolean;
  setIsThreatToastEnabled: (enabled: boolean) => void;
  toastMinSeverity: ToastSeverityThreshold;
  setToastMinSeverity: (threshold: ToastSeverityThreshold) => void;
  notifPermission: NotificationPermission;
  requestNotificationPermission: () => Promise<void>;
  backgroundToastCount: number;

  latencyThresholdMs: number;
  setLatencyThresholdMs: React.Dispatch<React.SetStateAction<number>>;
  isLatencyToastEnabled: boolean;
  setIsLatencyToastEnabled: React.Dispatch<React.SetStateAction<boolean>>;
  currentLatencyMs: number;
  latencyHistory: number[];
  isSimulatingHighLatency: boolean;
  setIsSimulatingHighLatency: React.Dispatch<React.SetStateAction<boolean>>;

  unacknowledgedCount: number;
  highSeverityUnackCount: number;
  liveFeedThreats: LiveFeedThreatRef[];
  unackLiveFeedCount: number;
  totalUnacknowledgedThreats: number;
  highestUnackSeverity: ThreatSeverity | null;
  lastAccessedAtMs: number;
  newEventsSinceLastAccessCount: number;
  highestNewEventSeverity: ThreatSeverity | null;
  markDashboardEventsSeen: () => void;
  syncLiveFeedThreats: (items: LiveFeedThreatRef[]) => void;
  acknowledgeLiveFeedThreat: (id: string) => void;
  acknowledgeAllLiveFeedThreats: () => void;
  isLiveFeedThreatAcknowledged: (id: string) => boolean;

  triageAlertsWithGemini: (targetAlerts: SecurityAlert[], isManual?: boolean) => Promise<void>;
  ingestAlert: (alert: SecurityAlert, runAiTriage?: boolean) => void;
  acknowledgeAlert: (alertId: string) => void;
  acknowledgeAllAlerts: () => void;
  clearAcknowledgedAlerts: () => void;
  dismissAlert: (alertId: string) => void;
  triggerTestHighThreat: (severity?: 'High' | 'Critical') => Promise<void>;
}

const APP_LAST_ACCESSED_STORAGE_KEY = 'netsec_app_last_accessed_at_v1';

interface MissedServerEventRef {
  id: string;
  severity: ThreatSeverity;
  createdAtMs: number;
}

const SecurityMonitorContext = createContext<SecurityMonitorContextValue | undefined>(undefined);

function parseValidSeverity(raw: any): ThreatSeverity {
  if (raw === 'Critical' || raw === 'High' || raw === 'Medium' || raw === 'Low') return raw;
  return 'Medium';
}

function loadJsonFromStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function SecurityMonitorProvider({
  children,
  onNavigateToSecmon,
}: {
  children: React.ReactNode;
  onNavigateToSecmon?: () => void;
}) {
  const { showToast } = useToast();

  const [ports, setPorts] = useState<MonitoredPort[]>(() => {
    const saved = loadJsonFromStorage<MonitoredPort[] | null>('secmon_ports_v2', null);
    if (Array.isArray(saved) && saved.length > 0) {
      return saved.map((p) => ({
        ...inferPortDefaults(Number(p.port) || 80),
        ...p,
        port: Number(p.port),
        enabled: p.enabled !== false,
      }));
    }
    return INITIAL_PORTS;
  });

  const [monitoredAsns, setMonitoredAsns] = useState<MonitoredAsn[]>(() => {
    const saved = loadJsonFromStorage<MonitoredAsn[] | null>('secmon_asns_v1', null);
    return Array.isArray(saved) ? saved : DEFAULT_ASNS;
  });
  const [resolvingAsnId, setResolvingAsnId] = useState<string | null>(null);

  const [monitoredCidrs, setMonitoredCidrs] = useState<MonitoredCidr[]>(() => {
    const saved = loadJsonFromStorage<MonitoredCidr[] | null>('secmon_cidrs_v1', null);
    return Array.isArray(saved) ? saved : DEFAULT_CIDRS;
  });

  const [scanConfig, setScanConfig] = useState<SecMonScanConfig>(() => ({
    ...DEFAULT_SCAN_CONFIG,
    ...loadJsonFromStorage<Partial<SecMonScanConfig>>('secmon_scan_config_v1', {}),
  }));
  const [isScanningScope, setIsScanningScope] = useState<boolean>(false);
  const [scanHistory, setScanHistory] = useState<ScopeScanReport[]>([]);
  const latestScanReport = scanHistory[0] || null;

  const [uiConfig, setUiConfig] = useState<SecMonUiConfig>(() => {
    const saved = loadJsonFromStorage<Partial<SecMonUiConfig>>('secmon_ui_config_v1', {});
    const validIds = new Set<SecMonPanelId>(SECMON_PANELS.map((p) => p.id));
    const savedOrder = Array.isArray(saved.panelOrder)
      ? saved.panelOrder.filter((id): id is SecMonPanelId => validIds.has(id))
      : [];
    const missing = SECMON_PANELS.map((p) => p.id).filter((id) => !savedOrder.includes(id));
    const prepended = missing.filter((id) => id === 'asset_monitor');
    const afterAsset = missing.filter((id) => id === 'ping_monitor' || id === 'threat_timeline');
    const appended = missing.filter((id) => id !== 'asset_monitor' && id !== 'ping_monitor' && id !== 'threat_timeline');
    let mergedOrder: SecMonPanelId[] = [...prepended, ...savedOrder, ...appended];
    if (afterAsset.length > 0) {
      const assetIdx = mergedOrder.indexOf('asset_monitor');
      if (assetIdx >= 0) {
        mergedOrder = [
          ...mergedOrder.slice(0, assetIdx + 1),
          ...afterAsset,
          ...mergedOrder.slice(assetIdx + 1),
        ];
      } else {
        mergedOrder = [...afterAsset, ...mergedOrder];
      }
    }
    const hidden = Array.isArray(saved.hiddenPanels)
      ? saved.hiddenPanels.filter((id): id is SecMonPanelId => validIds.has(id))
      : [];
    return {
      ...DEFAULT_SECMON_UI_CONFIG,
      ...saved,
      panelOrder: mergedOrder,
      hiddenPanels: hidden,
    };
  });

  const [alerts, setAlerts] = useState<SecurityAlert[]>(INITIAL_ALERTS);
  const [liveFeedThreats, setLiveFeedThreats] = useState<LiveFeedThreatRef[]>([]);
  const [acknowledgedFeedIds, setAcknowledgedFeedIds] = useState<string[]>(() => {
    const saved = loadJsonFromStorage<unknown>('secmon_ack_live_feed_ids_v1', []);
    return Array.isArray(saved) ? saved.filter((id): id is string => typeof id === 'string') : [];
  });
  const [isMonitoring, setIsMonitoring] = useState<boolean>(() => {
    const saved = localStorage.getItem('secmon_active');
    return saved === null ? true : saved === 'true';
  });
  const [isSseConnected, setIsSseConnected] = useState<boolean>(false);

  // Track last time user accessed the application for real-time Dashboard sidebar badge
  const [lastAccessedAtMs, setLastAccessedAtMs] = useState<number>(() => {
    try {
      const raw = localStorage.getItem(APP_LAST_ACCESSED_STORAGE_KEY);
      if (raw) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed) && parsed > 0 && parsed <= Date.now()) {
          return parsed;
        }
      }
    } catch {
      // ignore storage errors
    }
    return Date.now() - 10 * 60 * 1000;
  });
  const [missedServerEvents, setMissedServerEvents] = useState<MissedServerEventRef[]>([]);
  const initialLastAccessedAtRef = useRef<number>(lastAccessedAtMs);

  const [autoAiTriage, setAutoAiTriage] = useState<boolean>(true);
  const [aiServiceError, setAiServiceError] = useState<string | null>(null);
  const [isBatchTriaging, setIsBatchTriaging] = useState<boolean>(false);

  // Real-time system toast policy for background threats
  const [isThreatToastEnabled, setIsThreatToastEnabledState] = useState<boolean>(() => {
    const saved = localStorage.getItem('secmon_threat_toast_enabled');
    return saved === null ? true : saved === 'true';
  });
  const [toastMinSeverity, setToastMinSeverityState] = useState<ToastSeverityThreshold>(() => {
    const saved = localStorage.getItem('secmon_toast_min_severity');
    return saved === 'Critical' ? 'Critical' : 'High';
  });
  const [backgroundToastCount, setBackgroundToastCount] = useState<number>(0);

  // Global Alert Thresholds (persisted in localStorage)
  const [alertThresholds, setAlertThresholds] = useState<GlobalAlertThresholds>(() => ({
    ...DEFAULT_GLOBAL_ALERT_THRESHOLDS,
    ...loadJsonFromStorage<Partial<GlobalAlertThresholds>>('secmon_global_alert_thresholds_v1', {}),
  }));

  // Latency guard (defaults synced with Global Alert Thresholds)
  const [latencyThresholdMs, setLatencyThresholdMs] = useState<number>(() => {
    const saved = loadJsonFromStorage<Partial<GlobalAlertThresholds>>('secmon_global_alert_thresholds_v1', {});
    return typeof saved.latencyHighMs === 'number' && saved.latencyHighMs > 0
      ? saved.latencyHighMs
      : DEFAULT_GLOBAL_ALERT_THRESHOLDS.latencyHighMs;
  });
  const [isLatencyToastEnabled, setIsLatencyToastEnabled] = useState<boolean>(true);
  const [currentLatencyMs, setCurrentLatencyMs] = useState<number>(18);
  const [latencyHistory, setLatencyHistory] = useState<number[]>([15, 18, 14, 22, 19, 21, 17]);
  const [isSimulatingHighLatency, setIsSimulatingHighLatency] = useState<boolean>(false);

  const [notifPermission, setNotifPermission] = useState<NotificationPermission>(() => {
    if (typeof window !== 'undefined' && 'Notification' in window) {
      return Notification.permission;
    }
    return 'default';
  });

  // Refs for idempotent deduplication & rate guards
  const toastedIdsRef = useRef<Set<string>>(new Set(INITIAL_ALERTS.map((a) => a.id)));
  const seenAlertIdsRef = useRef<Set<string>>(new Set(INITIAL_ALERTS.map((a) => a.id)));
  const lastLatencyToastTimeRef = useRef<number>(0);
  const isTriagingRef = useRef<boolean>(false);
  const lastAutoTriageTimeRef = useRef<number>(0);
  const onNavigateToSecmonRef = useRef(onNavigateToSecmon);
  onNavigateToSecmonRef.current = onNavigateToSecmon;

  useEffect(() => {
    localStorage.setItem('secmon_active', String(isMonitoring));
  }, [isMonitoring]);

  // Hydrate persisted alert acknowledgments from IndexedDB on mount
  useEffect(() => {
    let cancelled = false;
    getAllThreatLogs()
      .then((logs) => {
        if (cancelled || !Array.isArray(logs) || logs.length === 0) return;
        const ackedIds = new Set(logs.filter((l) => l.acknowledged).map((l) => l.id));
        if (ackedIds.size === 0) return;
        setAlerts((prev) =>
          prev.map((a) => (ackedIds.has(a.id) ? { ...a, acknowledged: true } : a))
        );
      })
      .catch(() => {
        // Ignore IndexedDB unavailability
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Fetch security events that occurred on the server while the user was away
  useEffect(() => {
    let cancelled = false;
    const sinceMs = initialLastAccessedAtRef.current;

    const loadMissedEvents = async () => {
      try {
        const res = await fetch(getApiUrl(`/api/secmon/events/since?since=${sinceMs}`), {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        });
        if (!res.ok) return;
        const data = await res.json();
        if (cancelled || !Array.isArray(data?.events)) return;
        const parsed: MissedServerEventRef[] = data.events
          .filter((evt: any) => evt && typeof evt.id === 'string')
          .map((evt: any) => ({
            id: evt.id,
            severity: parseValidSeverity(evt.severity),
            createdAtMs:
              typeof evt.createdAtMs === 'number' && Number.isFinite(evt.createdAtMs)
                ? evt.createdAtMs
                : Date.parse(evt.timestamp) || Date.now(),
          }));
        setMissedServerEvents(parsed);
      } catch {
        // fallback gracefully to client SSE alerts
      }
    };

    loadMissedEvents();
    return () => {
      cancelled = true;
    };
  }, []);

  // Persist last accessed timestamp whenever the user leaves or hides the application
  useEffect(() => {
    const persistLastAccessed = () => {
      try {
        localStorage.setItem(APP_LAST_ACCESSED_STORAGE_KEY, String(Date.now()));
      } catch {
        // ignore storage errors
      }
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        persistLastAccessed();
      }
    };

    window.addEventListener('pagehide', persistLastAccessed);
    window.addEventListener('beforeunload', persistLastAccessed);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      window.removeEventListener('pagehide', persistLastAccessed);
      window.removeEventListener('beforeunload', persistLastAccessed);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, []);

  const setIsThreatToastEnabled = useCallback((enabled: boolean) => {
    setIsThreatToastEnabledState(enabled);
    localStorage.setItem('secmon_threat_toast_enabled', String(enabled));
  }, []);

  const setToastMinSeverity = useCallback((threshold: ToastSeverityThreshold) => {
    setToastMinSeverityState(threshold);
    localStorage.setItem('secmon_toast_min_severity', threshold);
  }, []);

  const sendWebNotification = useCallback((title: string, body: string, tag: string) => {
    if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'granted') {
      try {
        new Notification(title, { body, tag });
      } catch (err) {
        console.error('Failed to trigger web notification:', err);
      }
    }
  }, []);

  const requestNotificationPermission = useCallback(async () => {
    if (typeof window !== 'undefined' && 'Notification' in window) {
      try {
        const perm = await Notification.requestPermission();
        setNotifPermission(perm);
        if (perm === 'granted') {
          new Notification('NetSec Security Monitoring Enabled', {
            body: 'Desktop notifications are active. You will receive real-time alerts for high-severity threats and anomalies.',
            tag: 'netsec-init',
          });
          showToast('Desktop Web Notifications enabled!', 'success');
        }
      } catch (err) {
        console.error('Error requesting notification permission:', err);
      }
    }
  }, [showToast]);

  const notifyIfHighSeverity = useCallback(
    (alert: SecurityAlert) => {
      const meetsSeverity = SEVERITY_ORDER[alert.severity] >= SEVERITY_ORDER[toastMinSeverity];
      if (!meetsSeverity) return;
      if (toastedIdsRef.current.has(alert.id)) return;

      toastedIdsRef.current.add(alert.id);
      if (toastedIdsRef.current.size > 500) {
        const oldest = toastedIdsRef.current.values().next().value;
        if (oldest) toastedIdsRef.current.delete(oldest);
      }

      if (isThreatToastEnabled) {
        setBackgroundToastCount((prev) => prev + 1);
        showToast(
          `${alert.signature} (${alert.sourceIp} → Port ${alert.port}/${alert.service})`,
          alert.severity === 'Critical' ? 'error' : 'warning',
          {
            title: `${alert.severity.toUpperCase()} THREAT DETECTED [${alert.priorityRank}]`,
            durationMs: alert.severity === 'Critical' ? 8000 : 6500,
            actionLabel: onNavigateToSecmonRef.current ? 'Inspect Threat' : undefined,
            onAction: () => onNavigateToSecmonRef.current?.(),
          }
        );
      }

      sendWebNotification(
        `${alert.severity.toUpperCase()} SECURITY ALERT [${alert.priorityRank}]`,
        `${alert.signature} from ${alert.sourceIp} (Port ${alert.port}/${alert.service})`,
        alert.id
      );
    },
    [isThreatToastEnabled, toastMinSeverity, showToast, sendWebNotification]
  );

  const notifyIfHighSeverityRef = useRef(notifyIfHighSeverity);
  notifyIfHighSeverityRef.current = notifyIfHighSeverity;

  const triageAlertsWithGemini = useCallback(
    async (targetAlerts: SecurityAlert[], isManual = false) => {
      if (targetAlerts.length === 0 || isTriagingRef.current) return;
      isTriagingRef.current = true;
      lastAutoTriageTimeRef.current = Date.now();
      if (isManual) setIsBatchTriaging(true);

      const targetIds = new Set(targetAlerts.map((a) => a.id));
      setAlerts((prev) =>
        prev.map((a) =>
          targetIds.has(a.id) ? { ...a, triageStatus: 'triaging', triageError: undefined } : a
        )
      );

      try {
        const response = await fetch(getApiUrl('/api/secmon/triage'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            events: targetAlerts.map((a) => ({
              id: a.id,
              timestamp: a.timestamp,
              port: a.port,
              service: a.service,
              sourceIp: a.sourceIp,
              signature: a.signature,
              details: a.details,
              rawLog: a.rawLog,
            })),
          }),
        });

        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(data.error || `Gemini AI triage failed (${response.status})`);
        }

        const resultMap = new Map<string, any>();
        (data.results || []).forEach((r: any) => {
          resultMap.set(r.id, r);
        });

        setAiServiceError(null);
        const newlyTriagedHigh: SecurityAlert[] = [];

        setAlerts((prev) =>
          prev.map((a) => {
            if (!targetIds.has(a.id)) return a;
            const triaged = resultMap.get(a.id);
            if (!triaged) {
              return {
                ...a,
                triageStatus: 'error',
                triageError: 'No triage output returned for event.',
              };
            }
            const updated: SecurityAlert = {
              ...a,
              severity: parseValidSeverity(triaged.severity),
              priorityScore: triaged.priorityScore ?? a.priorityScore,
              priorityRank: triaged.priorityRank ?? a.priorityRank,
              category: triaged.category || a.category,
              mitreTactic: triaged.mitreTactic,
              aiRationale: triaged.rationale,
              actionTaken: triaged.recommendedActionSummary || a.actionTaken,
              immediateMitigations: triaged.immediateMitigations || [],
              triageStatus: 'triaged',
              triageError: undefined,
            };

            saveThreatLog({
              id: updated.id,
              timestamp: updated.timestamp,
              createdAtMs: updated.createdAtMs,
              port: updated.port,
              service: updated.service,
              severity: updated.severity,
              sourceIp: updated.sourceIp,
              signature: updated.signature,
              details: updated.details,
              actionTaken: updated.actionTaken,
              category: updated.category,
              priorityScore: updated.priorityScore,
              mitigationSteps: updated.immediateMitigations.map((m) => m.step),
              acknowledged: updated.acknowledged,
            }).catch((err) => console.error('IndexedDB threat save error:', err));

            if (updated.severity === 'Critical' || updated.severity === 'High') {
              newlyTriagedHigh.push(updated);
            }

            return updated;
          })
        );

        newlyTriagedHigh.forEach((a) => notifyIfHighSeverity(a));

        if (isManual) {
          showToast(`Gemini AI triaged & prioritized ${resultMap.size} security alert(s)`, 'success');
        }
      } catch (err: any) {
        const msg = err?.message || 'Gemini AI triage request failed.';
        setAiServiceError(msg);
        setAlerts((prev) =>
          prev.map((a) =>
            targetIds.has(a.id) ? { ...a, triageStatus: 'error', triageError: msg } : a
          )
        );
        if (isManual) {
          showToast(msg, 'error');
        }
      } finally {
        isTriagingRef.current = false;
        if (isManual) setIsBatchTriaging(false);
      }
    },
    [notifyIfHighSeverity, showToast]
  );

  // Auto-Triage pending events in the background
  useEffect(() => {
    if (!autoAiTriage || !isMonitoring) return;
    const pendingAlerts = alerts.filter((a) => a.triageStatus === 'pending');
    if (pendingAlerts.length === 0 || isTriagingRef.current) return;

    const elapsed = Date.now() - lastAutoTriageTimeRef.current;
    const delayMs = elapsed > 4000 ? 400 : 4000 - elapsed;
    const timer = setTimeout(() => {
      triageAlertsWithGemini(pendingAlerts.slice(0, 5), false);
    }, delayMs);

    return () => clearTimeout(timer);
  }, [alerts, autoAiTriage, isMonitoring, triageAlertsWithGemini]);

  // Persistent App-Wide SSE Threat Event Stream (stays active in background across all tabs)
  useEffect(() => {
    if (!isMonitoring) {
      setIsSseConnected(false);
      return;
    }

    const eventSource = new EventSource(getApiUrl('/api/secmon/stream'));

    eventSource.addEventListener('connected', () => {
      setIsSseConnected(true);
    });

    eventSource.addEventListener('threat-event', (event: MessageEvent) => {
      try {
        const payload = JSON.parse(event.data);
        const nowMs = Date.now();
        const alertId = payload.id || `sse-${nowMs}`;

        // Idempotent guard against duplicate deliveries
        if (seenAlertIdsRef.current.has(alertId)) return;
        seenAlertIdsRef.current.add(alertId);

        const severity = parseValidSeverity(payload.severity);
        const priorityScore =
          typeof payload.priorityScore === 'number'
            ? payload.priorityScore
            : severity === 'Critical'
            ? 94
            : severity === 'High'
            ? 82
            : severity === 'Medium'
            ? 52
            : 28;
        const priorityRank =
          payload.priorityRank ||
          (severity === 'Critical'
            ? 'P1'
            : severity === 'High'
            ? 'P2'
            : severity === 'Medium'
            ? 'P3'
            : 'P4');

        const incomingAlert: SecurityAlert = {
          id: alertId,
          timestamp: payload.displayTime || new Date().toLocaleTimeString(),
          createdAtMs: nowMs,
          port: Number(payload.port) || 0,
          service: payload.service || 'TCP',
          severity,
          priorityScore,
          priorityRank,
          category: payload.category || 'Network Intrusion Telemetry',
          sourceIp: payload.sourceIp || '0.0.0.0',
          signature: payload.signature || 'Incoming Network Telemetry Event',
          details: payload.details || '',
          rawLog: payload.rawLog,
          actionTaken: payload.actionTaken || 'Ingested from Live Security Stream',
          immediateMitigations: [],
          triageStatus: 'pending',
          sourceType: 'Live Stream',
          acknowledged: false,
        };

        saveThreatLog({
          id: incomingAlert.id,
          timestamp: incomingAlert.timestamp,
          createdAtMs: incomingAlert.createdAtMs,
          port: incomingAlert.port,
          service: incomingAlert.service,
          severity: incomingAlert.severity,
          sourceIp: incomingAlert.sourceIp,
          signature: incomingAlert.signature,
          details: incomingAlert.details,
          actionTaken: incomingAlert.actionTaken,
          category: incomingAlert.category,
          priorityScore: incomingAlert.priorityScore,
          acknowledged: incomingAlert.acknowledged,
        }).catch((err) => console.error('IndexedDB threat save error:', err));

        setAlerts((prev) => [incomingAlert, ...prev.slice(0, 49)]);

        // Immediately trigger browser toast notification if severity is High/Critical
        notifyIfHighSeverityRef.current(incomingAlert);
      } catch (e) {
        console.error('Failed to parse SSE threat event:', e);
      }
    });

    eventSource.onerror = () => {
      setIsSseConnected(false);
    };

    return () => {
      eventSource.close();
      setIsSseConnected(false);
    };
  }, [isMonitoring]);

  // Background Latency Guard & Toast Trigger
  useEffect(() => {
    if (!isMonitoring) return;

    const latencyInterval = setInterval(async () => {
      const startTime = performance.now();
      let measuredMs = 15;

      try {
        await fetch(getApiUrl('/api/system/metrics'), {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        });
        const endTime = performance.now();
        measuredMs = Math.round(endTime - startTime);
      } catch {
        measuredMs = Math.floor(Math.random() * 10) + 20;
      }

      if (isSimulatingHighLatency) {
        measuredMs += Math.floor(Math.random() * 40) + 65;
      }

      setCurrentLatencyMs(measuredMs);
      setLatencyHistory((prev) => [...prev.slice(-14), measuredMs]);

      const highLatencyLimit = Math.min(latencyThresholdMs, alertThresholds.latencyHighMs);
      const criticalLatencyLimit = Math.max(highLatencyLimit + 1, alertThresholds.latencyCriticalMs);

      if (measuredMs > highLatencyLimit && isLatencyToastEnabled) {
        const now = Date.now();
        if (now - lastLatencyToastTimeRef.current > 8000) {
          lastLatencyToastTimeRef.current = now;

          const isCriticalLatency = measuredMs >= criticalLatencyLimit;
          const breachedLimit = isCriticalLatency ? criticalLatencyLimit : highLatencyLimit;
          const latencyAlert: SecurityAlert = {
            id: `lat-${now}`,
            timestamp: new Date().toLocaleTimeString(),
            createdAtMs: now,
            port: 0,
            service: 'ICMP / RTT',
            severity: isCriticalLatency ? 'Critical' : 'High',
            priorityScore: isCriticalLatency ? 92 : 78,
            priorityRank: isCriticalLatency ? 'P1' : 'P2',
            category: 'Network Latency / Availability',
            sourceIp: '127.0.0.1 (Gateway)',
            signature: `${isCriticalLatency ? 'Critical' : 'High'} Latency Alert (${measuredMs}ms ≥ ${breachedLimit}ms)`,
            details: `Round-trip time of ${measuredMs}ms breached the configured ${isCriticalLatency ? 'Critical' : 'High'} threshold (${breachedLimit}ms).`,
            actionTaken: alertThresholds.autoTriggerToastOnBreach
              ? 'Triggered Real-Time Toast Alert & Logged SIEM Event'
              : 'Logged SIEM Event (Auto-Toast Disabled)',
            immediateMitigations: [],
            triageStatus: 'pending',
            sourceType: 'Latency Guard',
            acknowledged: false,
          };

          seenAlertIdsRef.current.add(latencyAlert.id);
          saveThreatLog({
            id: latencyAlert.id,
            timestamp: latencyAlert.timestamp,
            createdAtMs: latencyAlert.createdAtMs,
            port: latencyAlert.port,
            service: latencyAlert.service,
            severity: latencyAlert.severity,
            sourceIp: latencyAlert.sourceIp,
            signature: latencyAlert.signature,
            details: latencyAlert.details,
            actionTaken: latencyAlert.actionTaken,
            category: latencyAlert.category,
            priorityScore: latencyAlert.priorityScore,
            acknowledged: latencyAlert.acknowledged,
          }).catch((err) => console.error('IndexedDB threat save error:', err));

          setAlerts((prev) => [latencyAlert, ...prev.slice(0, 49)]);
          if (alertThresholds.autoTriggerToastOnBreach) {
            notifyIfHighSeverityRef.current(latencyAlert);
          }
        }
      }
    }, 4000);

    return () => clearInterval(latencyInterval);
  }, [
    isMonitoring,
    latencyThresholdMs,
    isLatencyToastEnabled,
    isSimulatingHighLatency,
    alertThresholds.latencyHighMs,
    alertThresholds.latencyCriticalMs,
    alertThresholds.autoTriggerToastOnBreach,
  ]);

  // Persist configurable scope, alert thresholds & UI layout preferences
  useEffect(() => {
    localStorage.setItem('secmon_ports_v2', JSON.stringify(ports));
  }, [ports]);

  useEffect(() => {
    localStorage.setItem('secmon_asns_v1', JSON.stringify(monitoredAsns));
  }, [monitoredAsns]);

  useEffect(() => {
    localStorage.setItem('secmon_cidrs_v1', JSON.stringify(monitoredCidrs));
  }, [monitoredCidrs]);

  useEffect(() => {
    localStorage.setItem('secmon_scan_config_v1', JSON.stringify(scanConfig));
  }, [scanConfig]);

  useEffect(() => {
    localStorage.setItem('secmon_ui_config_v1', JSON.stringify(uiConfig));
  }, [uiConfig]);

  useEffect(() => {
    localStorage.setItem('secmon_global_alert_thresholds_v1', JSON.stringify(alertThresholds));
  }, [alertThresholds]);

  // Background Port Traffic Monitor Loop (respects configured pollIntervalMs, enabled ports & global PPS thresholds)
  useEffect(() => {
    if (!isMonitoring) return;

    const intervalMs = Math.max(1500, scanConfig.pollIntervalMs || 4000);
    const highMult = Math.max(1.05, alertThresholds.ppsSpikeHighMultiplier || 1.5);
    const critMult = Math.max(highMult + 0.1, alertThresholds.ppsSpikeCriticalMultiplier || 2.5);
    const elevatedMult = Math.max(1.05, 1 + (highMult - 1) * 0.5);

    const intervalId = setInterval(() => {
      setPorts((prevPorts) =>
        prevPorts.map((p) => {
          if (!p.enabled) {
            return { ...p, status: 'Normal' };
          }
          const variation = (Math.random() - 0.48) * 0.25;
          const newPps = Math.max(5, Math.round(p.baselinePps * (1 + variation)));
          let status: MonitoredPort['status'] = 'Normal';

          if (newPps >= p.baselinePps * critMult) {
            status = 'Critical';
          } else if (newPps >= p.baselinePps * highMult) {
            status = 'Spike';
          } else if (newPps >= p.baselinePps * elevatedMult) {
            status = 'Elevated';
          }

          return {
            ...p,
            currentPps: newPps,
            trafficMb: parseFloat((p.trafficMb + (newPps / 1000) * 0.1).toFixed(1)),
            status,
          };
        })
      );
    }, intervalMs);

    return () => clearInterval(intervalId);
  }, [
    isMonitoring,
    scanConfig.pollIntervalMs,
    alertThresholds.ppsSpikeHighMultiplier,
    alertThresholds.ppsSpikeCriticalMultiplier,
  ]);

  // --- ASN Scope Management ---
  const addAsn = useCallback(
    (asnInput: string, label = '', policy: AsnPolicy = 'Monitor') => {
      const normalized = normalizeAsn(asnInput);
      if (!normalized) {
        return { ok: false, error: 'Invalid ASN format. Enter e.g. AS13335 or 13335.' };
      }
      const duplicate = monitoredAsns.some((a) => a.asnNumber === normalized.asnNumber);
      if (duplicate) {
        return { ok: false, error: `${normalized.asn} is already configured.` };
      }
      const newItem: MonitoredAsn = {
        id: `asn-${normalized.asnNumber}-${Date.now().toString(36)}`,
        asn: normalized.asn,
        asnNumber: normalized.asnNumber,
        label: label.trim() || `${normalized.asn} Autonomous System`,
        policy,
        enabled: true,
        prefixes: [],
      };
      setMonitoredAsns((prev) => [newItem, ...prev]);
      return { ok: true, item: newItem };
    },
    [monitoredAsns]
  );

  const updateAsn = useCallback(
    (id: string, patch: Partial<Pick<MonitoredAsn, 'label' | 'policy' | 'enabled'>>) => {
      setMonitoredAsns((prev) => prev.map((a) => (a.id === id ? { ...a, ...patch } : a)));
    },
    []
  );

  const removeAsn = useCallback((id: string) => {
    setMonitoredAsns((prev) => prev.filter((a) => a.id !== id));
  }, []);

  const resolveAsnPrefixes = useCallback(
    async (id: string): Promise<MonitoredAsn | null> => {
      const target = monitoredAsns.find((a) => a.id === id);
      if (!target) return null;
      setResolvingAsnId(id);
      try {
        const res = await fetch(getApiUrl('/api/secmon/asn/resolve'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ asn: target.asn }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.error || `Failed to resolve ${target.asn} (${res.status})`);
        }
        const updated: MonitoredAsn = {
          ...target,
          holder: data.holder || target.holder,
          label:
            target.label === `${target.asn} Autonomous System` && data.holder
              ? data.holder
              : target.label,
          prefixes: Array.isArray(data.ipv4Prefixes) ? data.ipv4Prefixes : target.prefixes,
          totalIpv4Prefixes: data.totalIpv4Prefixes ?? data.ipv4Prefixes?.length ?? 0,
          ipv6Count: data.ipv6Count ?? 0,
          lastResolvedAt: data.resolvedAt || new Date().toISOString(),
        };
        setMonitoredAsns((prev) => prev.map((a) => (a.id === id ? updated : a)));
        showToast(
          `Resolved ${target.asn}: ${updated.prefixes.length} IPv4 prefix(es) discovered (${updated.holder})`,
          'success'
        );
        return updated;
      } catch (err: any) {
        showToast(err?.message || `Unable to resolve ${target.asn}`, 'error');
        return null;
      } finally {
        setResolvingAsnId(null);
      }
    },
    [monitoredAsns, showToast]
  );

  // --- CIDR Block Management ---
  const addCidr = useCallback(
    (cidrInput: string, label = '', policy: CidrPolicy = 'Scan & Monitor', source = 'Manual') => {
      const normalized = normalizeCidr(cidrInput);
      if (!normalized) {
        return { ok: false, error: 'Invalid IPv4 CIDR or IP (e.g. 192.168.1.0/24 or 1.1.1.1).' };
      }
      if (monitoredCidrs.some((c) => c.cidr === normalized)) {
        return { ok: false, error: `${normalized} is already in your CIDR scope.` };
      }
      const item: MonitoredCidr = {
        id: `cidr-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        cidr: normalized,
        label: label.trim() || (source !== 'Manual' ? `Imported from ${source}` : `Subnet ${normalized}`),
        source,
        policy,
        enabled: true,
        addedAt: new Date().toISOString(),
      };
      setMonitoredCidrs((prev) => [item, ...prev]);
      return { ok: true };
    },
    [monitoredCidrs]
  );

  const addCidrsBulk = useCallback(
    (rawText: string, policy: CidrPolicy = 'Scan & Monitor', source = 'Manual') => {
      const tokens = String(rawText || '')
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const existing = new Set(monitoredCidrs.map((c) => c.cidr));
      const newItems: MonitoredCidr[] = [];
      let skipped = 0;

      for (const token of tokens) {
        const normalized = normalizeCidr(token);
        if (!normalized || existing.has(normalized)) {
          skipped += 1;
          continue;
        }
        existing.add(normalized);
        newItems.push({
          id: `cidr-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
          cidr: normalized,
          label: source !== 'Manual' ? `Imported from ${source}` : `Subnet ${normalized}`,
          source,
          policy,
          enabled: true,
          addedAt: new Date().toISOString(),
        });
      }

      if (newItems.length > 0) {
        setMonitoredCidrs((prev) => [...newItems, ...prev]);
      }
      return { added: newItems.length, skipped };
    },
    [monitoredCidrs]
  );

  const updateCidr = useCallback(
    (id: string, patch: Partial<Pick<MonitoredCidr, 'label' | 'policy' | 'enabled'>>) => {
      setMonitoredCidrs((prev) => prev.map((c) => (c.id === id ? { ...c, ...patch } : c)));
    },
    []
  );

  const removeCidr = useCallback((id: string) => {
    setMonitoredCidrs((prev) => prev.filter((c) => c.id !== id));
  }, []);

  // --- Monitored Ports Management ---
  const addPort = useCallback(
    (input: {
      port: number;
      service?: string;
      protocol?: PortProtocol;
      category?: PortCategory;
      baselinePps?: number;
    }) => {
      const portNum = Math.floor(Number(input.port));
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return { ok: false, error: 'Port must be an integer between 1 and 65535.' };
      }
      if (ports.some((p) => p.port === portNum)) {
        return { ok: false, error: `Port ${portNum} is already configured.` };
      }
      const defaults = inferPortDefaults(portNum);
      const baseline = Math.max(5, Number(input.baselinePps) || defaults.baselinePps);
      const newPort: MonitoredPort = {
        port: portNum,
        service: input.service?.trim() || defaults.service,
        protocol: input.protocol || defaults.protocol,
        category: input.category || defaults.category,
        baselinePps: baseline,
        currentPps: Math.max(5, Math.round(baseline * 0.9)),
        trafficMb: 0.2,
        status: 'Normal',
        enabled: true,
      };
      setPorts((prev) => [...prev, newPort].sort((a, b) => a.port - b.port));
      return { ok: true };
    },
    [ports]
  );

  const addPortsFromSpec = useCallback(
    (spec: string, category?: PortCategory, protocol?: PortProtocol) => {
      const parsed = parsePortSpec(spec, 64);
      const existing = new Set(ports.map((p) => p.port));
      const additions: MonitoredPort[] = [];
      let skipped = 0;

      for (const portNum of parsed) {
        if (existing.has(portNum)) {
          skipped += 1;
          continue;
        }
        existing.add(portNum);
        const defaults = inferPortDefaults(portNum);
        additions.push({
          port: portNum,
          service: defaults.service,
          protocol: protocol || defaults.protocol,
          category: category || defaults.category,
          baselinePps: defaults.baselinePps,
          currentPps: Math.max(5, Math.round(defaults.baselinePps * 0.9)),
          trafficMb: 0.1,
          status: 'Normal',
          enabled: true,
        });
      }

      if (additions.length > 0) {
        setPorts((prev) => [...prev, ...additions].sort((a, b) => a.port - b.port));
      }
      return { added: additions.length, skipped };
    },
    [ports]
  );

  const updatePort = useCallback(
    (
      portNum: number,
      patch: Partial<Pick<MonitoredPort, 'service' | 'protocol' | 'category' | 'baselinePps' | 'enabled'>>
    ) => {
      setPorts((prev) =>
        prev.map((p) => (p.port === portNum ? { ...p, ...patch } : p))
      );
    },
    []
  );

  const removePort = useCallback((portNum: number) => {
    setPorts((prev) => prev.filter((p) => p.port !== portNum));
  }, []);

  const applyPortPreset = useCallback(
    (presetId: string) => {
      const preset = PORT_PRESET_PROFILES.find((pr) => pr.id === presetId);
      if (!preset) return 0;
      const { added } = addPortsFromSpec(preset.ports.join(','));
      return added;
    },
    [addPortsFromSpec]
  );

  const resetDefaultPorts = useCallback(() => {
    setPorts(INITIAL_PORTS);
  }, []);

  // --- Scan Config & Active TCP Scope Scanner ---
  const updateScanConfig = useCallback((patch: Partial<SecMonScanConfig>) => {
    setScanConfig((prev) => ({ ...prev, ...patch }));
  }, []);

  const runScopeScan = useCallback(
    async (overrides?: { cidrs?: string[]; ports?: number[] }): Promise<ScopeScanReport | null> => {
      const targetCidrs =
        overrides?.cidrs && overrides.cidrs.length > 0
          ? overrides.cidrs
          : monitoredCidrs
              .filter((c) => c.enabled && c.policy === 'Scan & Monitor')
              .map((c) => c.cidr);

      const targetPorts =
        overrides?.ports && overrides.ports.length > 0
          ? overrides.ports
          : ports.filter((p) => p.enabled).map((p) => p.port);

      if (targetCidrs.length === 0) {
        showToast('Enable at least one CIDR block with "Scan & Monitor" policy first.', 'warning');
        return null;
      }
      if (targetPorts.length === 0) {
        showToast('Enable at least one monitored port before scanning.', 'warning');
        return null;
      }

      setIsScanningScope(true);
      try {
        const res = await fetch(getApiUrl('/api/secmon/scan'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            cidrs: targetCidrs,
            ports: targetPorts,
            timeoutMs: scanConfig.timeoutMs,
            maxHostsPerCidr: scanConfig.maxHostsPerCidr,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.error || `Scope scan failed (${res.status})`);
        }

        const report = data as ScopeScanReport;
        setScanHistory((prev) => [report, ...prev.slice(0, 9)]);

        // Optionally generate threat feed alerts for exposed High/Critical ports discovered during scan
        if (scanConfig.alertOnHighRiskOpenPorts) {
          const newAlerts: SecurityAlert[] = [];
          const nowMs = Date.now();
          for (const host of report.hosts) {
            if (host.highRiskCount < alertThresholds.openRiskPortsHighCount) continue;
            const hostEscalatedCritical =
              host.highRiskCount >= alertThresholds.openRiskPortsCriticalCount;
            for (const p of host.ports) {
              if (p.status === 'open' && (p.risk === 'Critical' || p.risk === 'High')) {
                const alertId = `scan-alert-${report.scanId}-${host.ip}-${p.port}`;
                if (seenAlertIdsRef.current.has(alertId)) continue;
                seenAlertIdsRef.current.add(alertId);
                const effectiveSeverity: ThreatSeverity =
                  p.risk === 'Critical' || hostEscalatedCritical ? 'Critical' : 'High';
                const alert: SecurityAlert = {
                  id: alertId,
                  timestamp: new Date().toLocaleTimeString(),
                  createdAtMs: nowMs,
                  port: p.port,
                  service: p.service,
                  severity: effectiveSeverity,
                  priorityScore: effectiveSeverity === 'Critical' ? 92 : 78,
                  priorityRank: effectiveSeverity === 'Critical' ? 'P1' : 'P2',
                  category: 'Exposed Service / Open Port',
                  sourceIp: host.ip,
                  signature: `Exposed ${p.service} (Port ${p.port}) Detected in ${host.cidr}`,
                  details: `Active scope TCP probe connected to ${host.ip}:${p.port} in ${p.latencyMs}ms while scanning configured CIDR ${host.cidr} (${host.highRiskCount} high-risk open port(s) on host).`,
                  actionTaken: 'Flagged by SecMon Active Scope Scanner',
                  immediateMitigations: [],
                  triageStatus: 'pending',
                  sourceType: 'Scope Scanner',
                  acknowledged: false,
                };
                newAlerts.push(alert);
              }
            }
          }
          if (newAlerts.length > 0) {
            setAlerts((prev) => [...newAlerts, ...prev].slice(0, 50));
            if (alertThresholds.autoTriggerToastOnBreach) {
              newAlerts.forEach((a) => notifyIfHighSeverityRef.current(a));
            }
          }
        }

        showToast(
          `Scope scan finished in ${report.durationMs}ms: ${report.summary.openPortsCount} open port(s) across ${report.summary.totalHosts} host(s).`,
          report.summary.highRiskOpenCount > 0 ? 'warning' : 'success'
        );
        return report;
      } catch (err: any) {
        showToast(err?.message || 'Scope scan failed', 'error');
        return null;
      } finally {
        setIsScanningScope(false);
      }
    },
    [monitoredCidrs, ports, scanConfig, alertThresholds, showToast]
  );

  const runScopeScanRef = useRef(runScopeScan);
  runScopeScanRef.current = runScopeScan;

  // Optional automatic recurring scope scan timer
  useEffect(() => {
    if (!isMonitoring || !scanConfig.autoScanIntervalSec || scanConfig.autoScanIntervalSec <= 0) {
      return;
    }
    const id = setInterval(() => {
      runScopeScanRef.current();
    }, scanConfig.autoScanIntervalSec * 1000);
    return () => clearInterval(id);
  }, [isMonitoring, scanConfig.autoScanIntervalSec]);

  // --- Customizable UI Layout Config ---
  const updateUiConfig = useCallback((patch: Partial<SecMonUiConfig>) => {
    setUiConfig((prev) => ({ ...prev, ...patch }));
  }, []);

  const togglePanelVisibility = useCallback((panelId: SecMonPanelId) => {
    setUiConfig((prev) => {
      const exists = prev.hiddenPanels.includes(panelId);
      return {
        ...prev,
        hiddenPanels: exists
          ? prev.hiddenPanels.filter((id) => id !== panelId)
          : [...prev.hiddenPanels, panelId],
      };
    });
  }, []);

  const reorderPanels = useCallback(
    (sourceId: SecMonPanelId, targetId: SecMonPanelId, position: 'before' | 'after' = 'before') => {
      if (sourceId === targetId) return;
      setUiConfig((prev) => {
        const next = prev.panelOrder.filter((id) => id !== sourceId);
        const targetIdx = next.indexOf(targetId);
        if (targetIdx === -1) return prev;
        const insertIdx = position === 'after' ? targetIdx + 1 : targetIdx;
        next.splice(insertIdx, 0, sourceId);
        return { ...prev, panelOrder: next };
      });
    },
    []
  );

  const movePanelStep = useCallback((panelId: SecMonPanelId, direction: -1 | 1) => {
    setUiConfig((prev) => {
      const idx = prev.panelOrder.indexOf(panelId);
      const nextIdx = idx + direction;
      if (idx === -1 || nextIdx < 0 || nextIdx >= prev.panelOrder.length) return prev;
      const next = [...prev.panelOrder];
      [next[idx], next[nextIdx]] = [next[nextIdx], next[idx]];
      return { ...prev, panelOrder: next };
    });
  }, []);

  const resetUiConfig = useCallback(() => {
    setUiConfig(DEFAULT_SECMON_UI_CONFIG);
  }, []);

  // --- Global Alert Thresholds ---
  const updateAlertThresholds = useCallback((patch: Partial<GlobalAlertThresholds>) => {
    setAlertThresholds((prev) => {
      const next = { ...prev, ...patch };
      if (typeof patch.latencyHighMs === 'number' && patch.latencyHighMs > 0) {
        setLatencyThresholdMs(patch.latencyHighMs);
      }
      return next;
    });
  }, []);

  const resetAlertThresholds = useCallback(() => {
    setAlertThresholds(DEFAULT_GLOBAL_ALERT_THRESHOLDS);
    setLatencyThresholdMs(DEFAULT_GLOBAL_ALERT_THRESHOLDS.latencyHighMs);
  }, []);

  const ingestAlert = useCallback(
    (alert: SecurityAlert, runAiTriage = true) => {
      seenAlertIdsRef.current.add(alert.id);
      setAlerts((prev) => [alert, ...prev.slice(0, 49)]);
      notifyIfHighSeverity(alert);
      if (runAiTriage) {
        triageAlertsWithGemini([alert], true);
      }
    },
    [notifyIfHighSeverity, triageAlertsWithGemini]
  );

  useEffect(() => {
    try {
      localStorage.setItem(
        'secmon_ack_live_feed_ids_v1',
        JSON.stringify(acknowledgedFeedIds.slice(-200))
      );
    } catch {
      // ignore storage quota errors
    }
  }, [acknowledgedFeedIds]);

  const acknowledgedFeedIdSet = useMemo(
    () => new Set(acknowledgedFeedIds),
    [acknowledgedFeedIds]
  );

  const syncLiveFeedThreats = useCallback((items: LiveFeedThreatRef[]) => {
    setLiveFeedThreats((prev) => {
      const byId = new Map<string, LiveFeedThreatRef>();
      for (const item of items) {
        if (item?.id) byId.set(item.id, item);
      }
      // Keep previously seen live-feed items that are still unacknowledged during topic filtering
      for (const existing of prev) {
        if (!byId.has(existing.id)) {
          byId.set(existing.id, existing);
        }
      }
      return Array.from(byId.values()).slice(0, 60);
    });
  }, []);

  const acknowledgeLiveFeedThreat = useCallback((id: string) => {
    if (!id) return;
    setAcknowledgedFeedIds((prev) => (prev.includes(id) ? prev : [...prev.slice(-199), id]));
  }, []);

  const acknowledgeAllLiveFeedThreats = useCallback(() => {
    setAcknowledgedFeedIds((prev) => {
      const merged = new Set(prev);
      for (const item of liveFeedThreats) {
        merged.add(item.id);
      }
      return Array.from(merged).slice(-200);
    });
  }, [liveFeedThreats]);

  const isLiveFeedThreatAcknowledged = useCallback(
    (id: string) => acknowledgedFeedIdSet.has(id),
    [acknowledgedFeedIdSet]
  );

  const toThreatLogEntry = useCallback(
    (alert: SecurityAlert, existing?: ThreatLogEntry): ThreatLogEntry => ({
      ...(existing || {}),
      id: alert.id,
      timestamp: alert.timestamp,
      createdAtMs: alert.createdAtMs,
      port: alert.port,
      service: alert.service,
      severity: alert.severity,
      sourceIp: alert.sourceIp,
      signature: alert.signature,
      details: alert.details,
      actionTaken: alert.actionTaken,
      category: alert.category,
      priorityScore: alert.priorityScore,
      mitigationSteps:
        alert.immediateMitigations.length > 0
          ? alert.immediateMitigations.map((m) => m.step)
          : existing?.mitigationSteps,
      acknowledged: true,
      acknowledgedAt: existing?.acknowledgedAt || new Date().toISOString(),
    }),
    []
  );

  const acknowledgeAlert = useCallback(
    (alertId: string) => {
      let matchedAlert: SecurityAlert | undefined;
      setAlerts((prev) =>
        prev.map((a) => {
          if (a.id === alertId) {
            matchedAlert = a;
            return { ...a, acknowledged: true };
          }
          return a;
        })
      );

      getAllThreatLogs()
        .then((existingLogs) => {
          const existing = existingLogs.find((item) => item.id === alertId);
          if (existing) {
            return bulkAcknowledgeThreatLogs([existing]);
          }
          if (matchedAlert) {
            return bulkAcknowledgeThreatLogs([toThreatLogEntry(matchedAlert)]);
          }
          return [];
        })
        .catch((err) => console.error('IndexedDB acknowledge persist error:', err));
    },
    [toThreatLogEntry]
  );

  const acknowledgeAllAlerts = useCallback(() => {
    let snapshot: SecurityAlert[] = [];
    setAlerts((prev) => {
      snapshot = prev;
      return prev.map((a) => ({ ...a, acknowledged: true }));
    });
    setAcknowledgedFeedIds((prev) => {
      const merged = new Set(prev);
      for (const item of liveFeedThreats) {
        merged.add(item.id);
      }
      return Array.from(merged).slice(-200);
    });

    getAllThreatLogs()
      .then((existingLogs) => {
        const existingById = new Map(existingLogs.map((item) => [item.id, item]));
        const toAck: ThreatLogEntry[] = [];
        const seen = new Set<string>();

        for (const entry of existingLogs) {
          if (!entry.acknowledged) {
            toAck.push(entry);
            seen.add(entry.id);
          }
        }
        for (const alert of snapshot) {
          if (!seen.has(alert.id) && !existingById.get(alert.id)?.acknowledged) {
            toAck.push(toThreatLogEntry(alert, existingById.get(alert.id)));
            seen.add(alert.id);
          }
        }
        if (toAck.length > 0) {
          return bulkAcknowledgeThreatLogs(toAck);
        }
        return [];
      })
      .catch((err) => console.error('IndexedDB bulk acknowledge persist error:', err));
  }, [liveFeedThreats, toThreatLogEntry]);

  const clearAcknowledgedAlerts = useCallback(() => {
    setAlerts((prev) => prev.filter((a) => !a.acknowledged));
  }, []);

  const dismissAlert = useCallback((alertId: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== alertId));
  }, []);

  const triggerTestHighThreat = useCallback(
    async (severity: 'High' | 'Critical' = 'High') => {
      try {
        const res = await fetch(getApiUrl('/api/secmon/events/emit'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            port: severity === 'Critical' ? 445 : 22,
            service: severity === 'Critical' ? 'SMB' : 'SSH',
            severity,
            sourceIp: severity === 'Critical' ? '185.220.101.44' : '203.0.113.84',
            signature:
              severity === 'Critical'
                ? 'Critical SMBv1 EternalBlue Exploitation Attempt'
                : 'High-Severity Distributed SSH Brute Force Burst',
            details:
              'Live background sensor alert triggered via server SSE broadcast stream.',
            category:
              severity === 'Critical' ? 'Exploitation & Lateral Movement' : 'Credential Brute Force',
          }),
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
      } catch (err: any) {
        showToast(err?.message || 'Failed to emit server threat event', 'error');
      }
    },
    [showToast]
  );

  const unacknowledgedCount = useMemo(
    () => alerts.filter((a) => !a.acknowledged).length,
    [alerts]
  );

  const highSeverityUnackCount = useMemo(
    () =>
      alerts.filter(
        (a) => !a.acknowledged && (a.severity === 'High' || a.severity === 'Critical')
      ).length,
    [alerts]
  );

  const unackLiveFeedCount = useMemo(
    () => liveFeedThreats.filter((item) => !acknowledgedFeedIdSet.has(item.id)).length,
    [liveFeedThreats, acknowledgedFeedIdSet]
  );

  const totalUnacknowledgedThreats = unacknowledgedCount + unackLiveFeedCount;

  const highestUnackSeverity = useMemo<ThreatSeverity | null>(() => {
    let best: ThreatSeverity | null = null;
    const rank = (s: ThreatSeverity | null) => (s ? SEVERITY_ORDER[s] : 0);

    for (const a of alerts) {
      if (!a.acknowledged && rank(a.severity) > rank(best)) {
        best = a.severity;
      }
    }
    for (const item of liveFeedThreats) {
      if (acknowledgedFeedIdSet.has(item.id)) continue;
      const mapped: ThreatSeverity =
        item.severity === 'Critical'
          ? 'Critical'
          : item.severity === 'High'
          ? 'High'
          : item.severity === 'Medium'
          ? 'Medium'
          : 'Low';
      if (rank(mapped) > rank(best)) {
        best = mapped;
      }
    }
    return best;
  }, [alerts, liveFeedThreats, acknowledgedFeedIdSet]);

  const markDashboardEventsSeen = useCallback(() => {
    const now = Date.now();
    setLastAccessedAtMs(now);
    setMissedServerEvents([]);
    try {
      localStorage.setItem(APP_LAST_ACCESSED_STORAGE_KEY, String(now));
    } catch {
      // ignore storage errors
    }
  }, []);

  const { newEventsSinceLastAccessCount, highestNewEventSeverity } = useMemo(() => {
    const seenIds = new Set<string>();
    let best: ThreatSeverity | null = null;
    const rank = (s: ThreatSeverity | null) => (s ? SEVERITY_ORDER[s] : 0);

    for (const evt of missedServerEvents) {
      if (evt.createdAtMs <= lastAccessedAtMs) continue;
      if (seenIds.has(evt.id)) continue;
      seenIds.add(evt.id);
      if (rank(evt.severity) > rank(best)) {
        best = evt.severity;
      }
    }

    for (const a of alerts) {
      if (a.createdAtMs <= lastAccessedAtMs) continue;
      if (seenIds.has(a.id)) continue;
      seenIds.add(a.id);
      if (rank(a.severity) > rank(best)) {
        best = a.severity;
      }
    }

    return {
      newEventsSinceLastAccessCount: seenIds.size,
      highestNewEventSeverity: best,
    };
  }, [missedServerEvents, alerts, lastAccessedAtMs]);

  const value: SecurityMonitorContextValue = {
    ports,
    alerts,
    isMonitoring,
    setIsMonitoring,
    isSseConnected,
    monitoredAsns,
    resolvingAsnId,
    addAsn,
    updateAsn,
    removeAsn,
    resolveAsnPrefixes,
    monitoredCidrs,
    addCidr,
    addCidrsBulk,
    updateCidr,
    removeCidr,
    addPort,
    addPortsFromSpec,
    updatePort,
    removePort,
    applyPortPreset,
    resetDefaultPorts,
    scanConfig,
    updateScanConfig,
    isScanningScope,
    latestScanReport,
    scanHistory,
    runScopeScan,
    alertThresholds,
    updateAlertThresholds,
    resetAlertThresholds,
    uiConfig,
    updateUiConfig,
    togglePanelVisibility,
    reorderPanels,
    movePanelStep,
    resetUiConfig,
    autoAiTriage,
    setAutoAiTriage,
    aiServiceError,
    setAiServiceError,
    isBatchTriaging,
    isThreatToastEnabled,
    setIsThreatToastEnabled,
    toastMinSeverity,
    setToastMinSeverity,
    notifPermission,
    requestNotificationPermission,
    backgroundToastCount,
    latencyThresholdMs,
    setLatencyThresholdMs,
    isLatencyToastEnabled,
    setIsLatencyToastEnabled,
    currentLatencyMs,
    latencyHistory,
    isSimulatingHighLatency,
    setIsSimulatingHighLatency,
    unacknowledgedCount,
    highSeverityUnackCount,
    liveFeedThreats,
    unackLiveFeedCount,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    lastAccessedAtMs,
    newEventsSinceLastAccessCount,
    highestNewEventSeverity,
    markDashboardEventsSeen,
    syncLiveFeedThreats,
    acknowledgeLiveFeedThreat,
    acknowledgeAllLiveFeedThreats,
    isLiveFeedThreatAcknowledged,
    triageAlertsWithGemini,
    ingestAlert,
    acknowledgeAlert,
    acknowledgeAllAlerts,
    clearAcknowledgedAlerts,
    dismissAlert,
    triggerTestHighThreat,
  };

  return (
    <SecurityMonitorContext.Provider value={value}>{children}</SecurityMonitorContext.Provider>
  );
}

export function useSecurityMonitor() {
  const ctx = useContext(SecurityMonitorContext);
  if (!ctx) {
    throw new Error('useSecurityMonitor must be used within a SecurityMonitorProvider');
  }
  return ctx;
}
