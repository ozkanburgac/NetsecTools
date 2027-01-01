import React, { useState, useMemo } from 'react';
import {
  ShieldAlert,
  Activity,
  Radio,
  AlertTriangle,
  CheckCircle2,
  Play,
  Pause,
  Bell,
  X,
  Shield,
  Filter,
  BellRing,
  Wifi,
  Sliders,
  Sparkles,
  Loader2,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Terminal,
  Plus,
  RefreshCw,
  ArrowUpDown,
  Send,
  GripVertical,
  ArrowUp,
  ArrowDown,
  EyeOff,
  Radar,
  Download,
  CheckCheck,
  Trash2,
  Power,
  Target,
  Clock,
} from 'lucide-react';
import { useToast } from './Toast';
import {
  useSecurityMonitor,
  SEVERITY_ORDER,
  type SecurityAlert,
  type ThreatSeverity,
} from '../context/SecurityMonitorContext';
import {
  SECMON_PANELS,
  ipMatchesCidr,
  type SecMonPanelId,
} from '../utils/secmonScope';
import SecMonScopeManager from './SecMonScopeManager';
import SecMonCustomizeDrawer from './SecMonCustomizeDrawer';
import SecMonAssetMonitorPanel from './SecMonAssetMonitorPanel';
import SecMonThreatTimeline from './SecMonThreatTimeline';
import SecMonPingPanel from './SecMonPingPanel';
import type { DriftSoarSandboxPayload } from './SecMonDriftMonitorPanel';
import ReconScannerBar from './ReconScannerBar';

const QUICK_THREAT_SIMULATIONS = [
  {
    label: 'SMB Lateral Probe',
    port: 445,
    service: 'SMB',
    severity: 'Critical' as ThreatSeverity,
    priorityScore: 96,
    priorityRank: 'P1' as const,
    sourceIp: '185.220.101.44',
    signature: 'SMB EternalBlue / Named-Pipe Lateral Movement',
    details: 'External relay attempted rapid SMBv1 negotiation and IPC$ pipe enumeration across internal subnet.',
    rawLog: 'IDS[4091]: ET EXPLOIT SMBv1 EternalBlue / IPC$ Pipe Enumeration SRC=185.220.101.44 DST_PORT=445',
  },
  {
    label: 'Redis Unauth RCE',
    port: 6379,
    service: 'Redis',
    severity: 'Critical' as ThreatSeverity,
    priorityScore: 94,
    priorityRank: 'P1' as const,
    sourceIp: '198.51.100.203',
    signature: 'Unauthenticated Redis CONFIG SET Cron Write',
    details: 'Remote host issued CONFIG SET dir /var/spool/cron and SLAVEOF commands without authentication.',
    rawLog: 'redis-sec[1102]: Unauthenticated CONFIG SET / SLAVEOF attempt from 198.51.100.203:6379',
  },
  {
    label: 'SSH Brute Force',
    port: 22,
    service: 'SSH',
    severity: 'High' as ThreatSeverity,
    priorityScore: 81,
    priorityRank: 'P2' as const,
    sourceIp: '203.0.113.84',
    signature: 'High-Velocity SSH Root Credential Brute Force',
    details: '92 failed password and publickey auth attempts targeting root and deploy users in 10 seconds.',
    rawLog: 'sshd[8821]: Failed password for root from 203.0.113.84 port 51204 ssh2 (92 failures/10s)',
  },
  {
    label: 'NTP Monlist Poll',
    port: 123,
    service: 'NTP',
    severity: 'Low' as ThreatSeverity,
    priorityScore: 28,
    priorityRank: 'P4' as const,
    sourceIp: '192.0.2.210',
    signature: 'Low-Rate NTP Version & Monlist Probe',
    details: 'Single external UDP/123 monlist amplification probe dropped at edge stateless ACL.',
    rawLog: 'fw-drop: IN=eth0 SRC=192.0.2.210 PROTO=UDP DPT=123 LEN=48 (monlist probe blocked)',
  },
];

function getSeverityBadgeClass(severity: ThreatSeverity) {
  switch (severity) {
    case 'Critical':
      return 'bg-red-600 text-white border-red-700';
    case 'High':
      return 'bg-orange-500 text-white border-orange-600';
    case 'Medium':
      return 'bg-amber-500 text-white border-amber-600';
    case 'Low':
      return 'bg-sky-500 text-white border-sky-600';
  }
}

function getAlertCardClass(alert: SecurityAlert) {
  if (alert.acknowledged) {
    return 'bg-zinc-50 dark:bg-zinc-800/30 border-zinc-200 dark:border-zinc-800 opacity-65';
  }
  switch (alert.severity) {
    case 'Critical':
      return 'bg-red-500/10 border-red-500/40 dark:border-red-500/35';
    case 'High':
      return 'bg-orange-500/10 border-orange-500/35';
    case 'Medium':
      return 'bg-amber-500/10 border-amber-500/30';
    case 'Low':
      return 'bg-sky-500/5 border-sky-500/25';
  }
}

interface SecurityMonitoringServiceProps {
  onSendToSoarSandbox?: (payload: DriftSoarSandboxPayload) => void;
  onNavigateTab?: (tabId: string) => void;
  onPivotTool?: (toolId: string, target?: string) => void;
  initialPingTarget?: string | null;
}

export default function SecurityMonitoringService({
  onSendToSoarSandbox,
  onNavigateTab,
  onPivotTool,
  initialPingTarget,
}: SecurityMonitoringServiceProps = {}) {
  const { showToast } = useToast();
  const {
    ports,
    updatePort,
    removePort,
    monitoredCidrs,
    monitoredAsns,
    alerts,
    isMonitoring,
    setIsMonitoring,
    isSseConnected,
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
    unackLiveFeedCount,
    totalUnacknowledgedThreats,
    triageAlertsWithGemini,
    ingestAlert,
    acknowledgeAlert,
    acknowledgeAllAlerts,
    clearAcknowledgedAlerts,
    dismissAlert,
    triggerTestHighThreat,
    isScanningScope,
    latestScanReport,
    runScopeScan,
    uiConfig,
    togglePanelVisibility,
    reorderPanels,
    movePanelStep,
    resetUiConfig,
  } = useSecurityMonitor();

  const [isCustomizerOpen, setIsCustomizerOpen] = useState(false);
  const [collapsedPanels, setCollapsedPanels] = useState<Record<string, boolean>>({});
  const [draggedPanelId, setDraggedPanelId] = useState<SecMonPanelId | null>(null);
  const [dropTargetPanel, setDropTargetPanel] = useState<{
    id: SecMonPanelId;
    position: 'before' | 'after';
  } | null>(null);

  // Port matrix filter
  const [portCategoryFilter, setPortCategoryFilter] = useState<string>('ALL');

  // Scan results filter
  const [scanOpenOnly, setScanOpenOnly] = useState<boolean>(false);

  // Alert feed filter & sort
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [scopeOnlyAlerts, setScopeOnlyAlerts] = useState<boolean>(false);
  const [sortBy, setSortBy] = useState<'priority' | 'latest'>('priority');
  const [expandedAlertIds, setExpandedAlertIds] = useState<Record<string, boolean>>({ 'alt-01': true });
  const [copiedCmdKey, setCopiedCmdKey] = useState<string | null>(null);

  // Custom Event Ingestion form state
  const [showIngestForm, setShowIngestForm] = useState<boolean>(false);
  const [ingestPort, setIngestPort] = useState<string>('443');
  const [ingestService, setIngestService] = useState<string>('HTTPS');
  const [ingestSourceIp, setIngestSourceIp] = useState<string>('198.51.100.99');
  const [ingestSignature, setIngestSignature] = useState<string>('');
  const [ingestDetails, setIngestDetails] = useState<string>('');

  const isCompact = uiConfig.density === 'compact';

  const panelMetaMap = useMemo(() => new Map(SECMON_PANELS.map((p) => [p.id, p])), []);

  const visiblePanels = useMemo(
    () => uiConfig.panelOrder.filter((id) => !uiConfig.hiddenPanels.includes(id)),
    [uiConfig.panelOrder, uiConfig.hiddenPanels]
  );

  const toggleCollapsePanel = (id: SecMonPanelId) => {
    setCollapsedPanels((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleSimulateThreatEvent = (preset: (typeof QUICK_THREAT_SIMULATIONS)[number]) => {
    const now = Date.now();
    const simAlert: SecurityAlert = {
      id: `sim-${now}`,
      timestamp: new Date().toLocaleTimeString(),
      createdAtMs: now,
      port: preset.port,
      service: preset.service,
      severity: preset.severity,
      priorityScore: preset.priorityScore,
      priorityRank: preset.priorityRank,
      category: 'Pending AI Classification',
      sourceIp: preset.sourceIp,
      signature: preset.signature,
      details: preset.details,
      rawLog: preset.rawLog,
      actionTaken: 'Queued for Gemini AI Triage...',
      immediateMitigations: [],
      triageStatus: 'pending',
      sourceType: 'Manual Ingest',
      acknowledged: false,
    };

    ingestAlert(simAlert, true);
  };

  const handleIngestCustomEvent = (e: React.FormEvent) => {
    e.preventDefault();
    if (!ingestSignature.trim() && !ingestDetails.trim()) {
      showToast('Enter an event signature or raw log details to ingest', 'error');
      return;
    }

    const now = Date.now();
    const customAlert: SecurityAlert = {
      id: `ing-${now}`,
      timestamp: new Date().toLocaleTimeString(),
      createdAtMs: now,
      port: Number(ingestPort) || 0,
      service: ingestService.trim() || 'CUSTOM',
      severity: 'Medium',
      priorityScore: 50,
      priorityRank: 'P3',
      category: 'Pending AI Classification',
      sourceIp: ingestSourceIp.trim() || '0.0.0.0',
      signature: ingestSignature.trim() || 'Custom Ingested Security Log',
      details: ingestDetails.trim() || ingestSignature.trim(),
      rawLog: ingestDetails.trim(),
      actionTaken: 'Analyzing with Gemini AI...',
      immediateMitigations: [],
      triageStatus: 'pending',
      sourceType: 'Manual Ingest',
      acknowledged: false,
    };

    ingestAlert(customAlert, true);
    setIngestSignature('');
    setIngestDetails('');
    setShowIngestForm(false);
  };

  const handleTriageAllPending = () => {
    const candidates = alerts.filter((a) => a.triageStatus !== 'triaging' && !a.acknowledged);
    if (candidates.length === 0) {
      showToast('No active alerts available to analyze', 'info');
      return;
    }
    triageAlertsWithGemini(candidates.slice(0, 10), true);
  };

  const triggerTestLatencyToast = () => {
    const fakeLatency = Math.max(latencyThresholdMs + 35, 95);
    showToast(
      `High Latency Alert: Network latency reached ${fakeLatency}ms (Exceeds user threshold of ${latencyThresholdMs}ms)!`,
      'error'
    );
  };

  const handleCopyCommand = async (key: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmdKey(key);
      showToast('Mitigation command copied to clipboard', 'success');
      setTimeout(() => setCopiedCmdKey((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      showToast('Unable to copy to clipboard', 'error');
    }
  };

  const handleExportScanJson = () => {
    if (!latestScanReport) return;
    const blob = new Blob([JSON.stringify(latestScanReport, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secmon-scan-${latestScanReport.scanId}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Exported active scope scan report as JSON', 'success');
  };

  const toggleExpandAlert = (id: string) => {
    setExpandedAlertIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const severityCounts = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    alerts.forEach((a) => {
      if (!a.acknowledged && counts[a.severity] !== undefined) {
        counts[a.severity] += 1;
      }
    });
    return counts;
  }, [alerts]);

  const availableCategories = useMemo(() => {
    const cats = new Set<string>();
    alerts.forEach((a) => {
      if (a.category && a.category !== 'Pending AI Classification') {
        cats.add(a.category);
      }
    });
    return Array.from(cats).sort();
  }, [alerts]);

  const activeMonitoredPortSet = useMemo(
    () => new Set(ports.filter((p) => p.enabled).map((p) => p.port)),
    [ports]
  );

  const activeIncludedCidrs = useMemo(
    () => monitoredCidrs.filter((c) => c.enabled && c.policy !== 'Exclude').map((c) => c.cidr),
    [monitoredCidrs]
  );

  const filteredAndSortedAlerts = useMemo(() => {
    const filtered = alerts.filter((a) => {
      const matchesSeverity = selectedSeverity === 'ALL' || a.severity === selectedSeverity;
      const matchesCategory = selectedCategory === 'ALL' || a.category === selectedCategory;
      if (!matchesSeverity || !matchesCategory) return false;

      if (scopeOnlyAlerts) {
        const portMatch = activeMonitoredPortSet.has(a.port);
        const ipMatch = activeIncludedCidrs.some((cidr) => ipMatchesCidr(a.sourceIp, cidr));
        return portMatch || ipMatch;
      }
      return true;
    });

    return [...filtered].sort((a, b) => {
      if (a.acknowledged !== b.acknowledged) {
        return a.acknowledged ? 1 : -1;
      }
      if (sortBy === 'priority') {
        const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
        if (sevDiff !== 0) return sevDiff;
        if (b.priorityScore !== a.priorityScore) return b.priorityScore - a.priorityScore;
      }
      return b.createdAtMs - a.createdAtMs;
    });
  }, [
    alerts,
    selectedSeverity,
    selectedCategory,
    scopeOnlyAlerts,
    activeMonitoredPortSet,
    activeIncludedCidrs,
    sortBy,
  ]);

  const filteredPorts = useMemo(() => {
    if (portCategoryFilter === 'ALL') return ports;
    return ports.filter((p) => p.category === portCategoryFilter);
  }, [ports, portCategoryFilter]);

  const portGridClass = useMemo(() => {
    switch (uiConfig.portGridCols) {
      case '4':
        return 'grid-cols-2 sm:grid-cols-4';
      case '6':
        return 'grid-cols-2 sm:grid-cols-3 lg:grid-cols-6';
      case '8':
        return 'grid-cols-2 sm:grid-cols-4 lg:grid-cols-8';
      default:
        return uiConfig.layoutMode === 'split'
          ? 'grid-cols-2 sm:grid-cols-3 lg:grid-cols-4'
          : 'grid-cols-2 sm:grid-cols-4 lg:grid-cols-8';
    }
  }, [uiConfig.portGridCols, uiConfig.layoutMode]);

  const maxLatencyRecorded = useMemo(() => {
    if (latencyHistory.length === 0) return 0;
    return Math.max(...latencyHistory);
  }, [latencyHistory]);

  const isCurrentLatencyExceeded = currentLatencyMs > latencyThresholdMs;
  const pendingCount = alerts.filter((a) => a.triageStatus === 'pending' || a.triageStatus === 'error').length;
  const acknowledgedCount = alerts.filter((a) => a.acknowledged).length;

  // Renderers for each customizable panel
  const renderPanelContent = (panelId: SecMonPanelId) => {
    switch (panelId) {
      case 'asset_monitor':
        return (
          <SecMonAssetMonitorPanel
            onSendToSoarSandbox={onSendToSoarSandbox}
            onNavigateTab={onNavigateTab}
          />
        );

      case 'ping_monitor':
        return <SecMonPingPanel initialTarget={initialPingTarget} />;

      case 'threat_timeline':
        return (
          <SecMonThreatTimeline
            compact={isCompact}
            onSendToSoarSandbox={onSendToSoarSandbox}
            onNavigateTab={onNavigateTab}
          />
        );

      case 'scope':
        return <SecMonScopeManager compact={isCompact} />;

      case 'notifications':
        return (
          <div className="bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div
                className={`p-2 rounded-xl border shrink-0 ${
                  isThreatToastEnabled
                    ? 'bg-orange-500/10 text-orange-500 border-orange-500/30'
                    : 'bg-zinc-200/60 dark:bg-zinc-800 text-zinc-400 border-zinc-300 dark:border-zinc-700'
                }`}
              >
                <BellRing size={18} />
              </div>
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                    Background Threat System Notifications
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                      isThreatToastEnabled && isMonitoring
                        ? 'bg-emerald-500/15 text-emerald-500'
                        : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-500'
                    }`}
                  >
                    {isThreatToastEnabled && isMonitoring ? 'Live Across All Tabs' : 'Paused'}
                  </span>
                  {backgroundToastCount > 0 && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-orange-500/15 text-orange-500">
                      {backgroundToastCount} Toast{backgroundToastCount === 1 ? '' : 's'} Fired
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                  Triggers an instant browser toast alert whenever a new{' '}
                  <strong className="text-zinc-700 dark:text-zinc-200">
                    {toastMinSeverity === 'High' ? 'High or Critical' : 'Critical'}
                  </strong>{' '}
                  threat is detected on the background SSE stream, scope scanner, latency guard, or AI triage pipeline.
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 flex-wrap shrink-0 text-xs">
              <div className="inline-flex rounded-xl bg-zinc-200/70 dark:bg-zinc-900 p-0.5 border border-zinc-200 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => setToastMinSeverity('High')}
                  className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold transition-colors ${
                    toastMinSeverity === 'High'
                      ? 'bg-orange-500 text-white'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  }`}
                >
                  High &amp; Critical
                </button>
                <button
                  type="button"
                  onClick={() => setToastMinSeverity('Critical')}
                  className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold transition-colors ${
                    toastMinSeverity === 'Critical'
                      ? 'bg-red-600 text-white'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  }`}
                >
                  Critical Only
                </button>
              </div>

              <button
                type="button"
                onClick={() => setIsThreatToastEnabled(!isThreatToastEnabled)}
                className={`px-3 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 border transition-colors ${
                  isThreatToastEnabled
                    ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                    : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 border-zinc-200 dark:border-zinc-700'
                }`}
              >
                <Bell size={13} />
                {isThreatToastEnabled ? 'Threat Toasts: ON' : 'Threat Toasts: OFF'}
              </button>

              <button
                type="button"
                onClick={() => triggerTestHighThreat('High')}
                className="px-3 py-2 bg-orange-600 hover:bg-orange-500 text-white rounded-xl text-xs font-bold flex items-center gap-1.5 transition-colors shadow-xs"
                title="Push a live High-Severity threat over SSE to verify toast delivery"
              >
                <ShieldAlert size={13} />
                Test High Alert
              </button>
            </div>
          </div>
        );

      case 'latency':
        return (
          <div className="bg-slate-50/90 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-2xl p-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
              <div className="space-y-3 flex-1">
                <div className="flex items-center gap-2">
                  <Wifi size={18} className="text-blue-600 dark:text-blue-400" />
                  <h4 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Network Latency Threshold &amp; Real-Time Toast Trigger
                  </h4>
                </div>

                <div className="flex items-center gap-4 flex-wrap">
                  <div className="flex items-baseline gap-2 bg-white dark:bg-slate-900 px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-800">
                    <span className="text-xs text-slate-500 font-medium">RTT Latency:</span>
                    <span
                      className={`text-xl font-extrabold font-mono tabular-nums ${
                        isCurrentLatencyExceeded
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {currentLatencyMs} ms
                    </span>
                  </div>

                  <div className="flex items-center gap-3">
                    {isCurrentLatencyExceeded ? (
                      <span className="text-xs font-semibold text-red-600 dark:text-red-400 flex items-center gap-1.5">
                        <AlertTriangle size={14} /> Threshold Exceeded
                      </span>
                    ) : (
                      <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">
                        <CheckCircle2 size={14} /> Normal (Below Limit)
                      </span>
                    )}
                    <span className="text-xs text-slate-400 font-mono tabular-nums">
                      · Peak {maxLatencyRecorded}ms
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-4 bg-white dark:bg-slate-900/90 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800">
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs font-semibold text-slate-700 dark:text-slate-300">
                    <label htmlFor="latency-slider" className="flex items-center gap-1">
                      <Sliders size={13} className="text-blue-600 dark:text-blue-400" /> Latency Threshold:
                    </label>
                    <span className="font-mono tabular-nums text-blue-600 dark:text-blue-400 font-bold">
                      {latencyThresholdMs} ms
                    </span>
                  </div>
                  <input
                    id="latency-slider"
                    type="range"
                    min="10"
                    max="300"
                    step="5"
                    value={latencyThresholdMs}
                    onChange={(e) => setLatencyThresholdMs(Number(e.target.value))}
                    className="w-44 accent-blue-600 dark:accent-blue-500 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-400 font-mono">
                    <span>10ms (Strict)</span>
                    <span>300ms (Relaxed)</span>
                  </div>
                </div>

                <div className="h-8 w-px bg-slate-200 dark:bg-slate-800 hidden sm:block"></div>

                <div className="flex items-center gap-2 flex-wrap">
                  <button
                    onClick={() => setIsLatencyToastEnabled(!isLatencyToastEnabled)}
                    className={`px-3 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-1.5 border ${
                      isLatencyToastEnabled
                        ? 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/30'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-500 border-slate-200 dark:border-slate-700'
                    }`}
                  >
                    <Bell size={14} />
                    {isLatencyToastEnabled ? 'Toast Alerts On' : 'Toast Alerts Off'}
                  </button>

                  <button
                    onClick={() => setIsSimulatingHighLatency(!isSimulatingHighLatency)}
                    className={`px-3 py-2 rounded-xl text-xs font-semibold transition-all border ${
                      isSimulatingHighLatency
                        ? 'bg-amber-500/20 text-amber-700 dark:text-amber-300 border-amber-500/40'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 border-slate-200 dark:border-slate-700'
                    }`}
                    title="Toggle artificial latency spike simulation"
                  >
                    {isSimulatingHighLatency ? 'Simulating Spike' : 'Inject Spike'}
                  </button>

                  <button
                    onClick={triggerTestLatencyToast}
                    className="px-3 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold transition-all flex items-center gap-1 shrink-0"
                  >
                    <Sparkles size={13} /> Test Toast
                  </button>
                </div>
              </div>
            </div>
          </div>
        );

      case 'ports':
        return (
          <div className="space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 flex-wrap text-xs">
                {['ALL', 'Web', 'Database', 'Remote Access', 'Infrastructure', 'Custom'].map(
                  (cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setPortCategoryFilter(cat)}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors ${
                        portCategoryFilter === cat
                          ? 'bg-blue-600 text-white'
                          : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-700'
                      }`}
                    >
                      {cat}
                    </button>
                  )
                )}
              </div>
              <span className="text-[11px] font-mono tabular-nums text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                {ports.filter((p) => p.enabled).length}/{ports.length} Active Ports Polling
              </span>
            </div>

            {filteredPorts.length === 0 ? (
              <div className="p-4 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                No ports configured in this category. Add custom ports in the Target Scope panel above.
              </div>
            ) : (
              <div className={`grid ${portGridClass} gap-3 text-xs`}>
                {filteredPorts.map((p) => {
                  const isSpike = p.enabled && (p.status === 'Spike' || p.status === 'Critical');
                  return (
                    <div
                      key={p.port}
                      data-testid={`port-matrix-card-${p.port}`}
                      className={`${isCompact ? 'p-2.5' : 'p-3'} rounded-2xl border transition-all relative group ${
                        !p.enabled
                          ? 'bg-zinc-100/50 dark:bg-zinc-900/40 border-zinc-200 dark:border-zinc-800 opacity-55'
                          : isSpike
                          ? 'bg-red-500/10 border-red-500/30 shadow-red-500/10'
                          : 'bg-zinc-50 dark:bg-zinc-800/60 border-zinc-200 dark:border-zinc-700/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100 text-xs">
                          {p.port}/{p.protocol}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold truncate max-w-[70px] ${
                            isSpike
                              ? 'bg-red-500 text-white'
                              : 'bg-zinc-200 dark:bg-zinc-700 text-zinc-700 dark:text-zinc-300'
                          }`}
                        >
                          {p.service}
                        </span>
                      </div>

                      <div className="mt-2 space-y-0.5 font-mono">
                        <div
                          className={`text-base font-extrabold ${
                            !p.enabled
                              ? 'text-zinc-400'
                              : isSpike
                              ? 'text-red-500 animate-pulse'
                              : 'text-zinc-800 dark:text-zinc-200'
                          }`}
                        >
                          {p.enabled ? p.currentPps : 'OFF'}{' '}
                          {p.enabled && (
                            <span className="text-[10px] font-normal text-zinc-500">PPS</span>
                          )}
                        </div>
                        <div className="flex items-center justify-between text-[10px] text-zinc-500">
                          <span>Base: {p.baselinePps}</span>
                          <div className="flex items-center gap-1 opacity-70 group-hover:opacity-100">
                            <button
                              type="button"
                              onClick={() => updatePort(p.port, { enabled: !p.enabled })}
                              className="p-0.5 hover:text-emerald-500"
                              title={p.enabled ? 'Pause port monitoring' : 'Resume port monitoring'}
                            >
                              <Power size={11} />
                            </button>
                            <button
                              type="button"
                              onClick={() => removePort(p.port)}
                              className="p-0.5 hover:text-red-500"
                              title="Remove port"
                            >
                              <Trash2 size={11} />
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );

      case 'scan_results':
        return (
          <div className="space-y-3" data-testid="secmon-scan-results">
            {!latestScanReport ? (
              <div className="p-6 text-center bg-zinc-50 dark:bg-zinc-950/70 border border-dashed border-zinc-300 dark:border-zinc-800 rounded-2xl space-y-2.5">
                <Radar size={24} className="mx-auto text-emerald-500 opacity-80" />
                <div className="text-xs font-bold text-zinc-800 dark:text-zinc-200">
                  No Active Scope Scan Run Yet
                </div>
                <p className="text-xs text-zinc-500 max-w-md mx-auto">
                  Configure your target ASNs, CIDR blocks, and ports above, then click{' '}
                  <strong>Scan Active Scope</strong> to run live TCP port probes across your perimeter.
                </p>
                <button
                  type="button"
                  onClick={() => runScopeScan()}
                  disabled={isScanningScope}
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold inline-flex items-center gap-1.5"
                >
                  {isScanningScope ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <Radar size={13} />
                  )}
                  Run Scope Scan Now
                </button>
              </div>
            ) : (
              <div className="space-y-3">
                {/* Summary KPI Row */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                  <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
                    <div className="text-[10px] uppercase text-zinc-500 font-semibold">
                      Hosts Probed
                    </div>
                    <div className="text-lg font-extrabold font-mono text-zinc-900 dark:text-zinc-100">
                      {latestScanReport.summary.totalHosts}
                    </div>
                    <div className="text-[10px] text-zinc-500 font-mono">
                      {latestScanReport.summary.totalProbes} TCP probes · {latestScanReport.durationMs}ms
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
                    <div className="text-[10px] uppercase text-zinc-500 font-semibold">
                      Open Ports Found
                    </div>
                    <div className="text-lg font-extrabold font-mono text-emerald-600 dark:text-emerald-400">
                      {latestScanReport.summary.openPortsCount}
                    </div>
                    <div className="text-[10px] text-zinc-500">
                      Across {latestScanReport.summary.hostsWithOpenPorts} host(s)
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
                    <div className="text-[10px] uppercase text-zinc-500 font-semibold">
                      High-Risk Open
                    </div>
                    <div
                      className={`text-lg font-extrabold font-mono ${
                        latestScanReport.summary.highRiskOpenCount > 0
                          ? 'text-red-500'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {latestScanReport.summary.highRiskOpenCount}
                    </div>
                    <div className="text-[10px] text-zinc-500">Critical / High exposure</div>
                  </div>
                  <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 flex flex-col justify-between">
                    <div className="text-[10px] uppercase text-zinc-500 font-semibold">
                      Actions
                    </div>
                    <div className="flex items-center gap-1.5 mt-1">
                      <button
                        type="button"
                        onClick={() => setScanOpenOnly((prev) => !prev)}
                        className={`px-2 py-1 rounded-lg text-[10px] font-bold border ${
                          scanOpenOnly
                            ? 'bg-emerald-600 text-white border-emerald-500'
                            : 'bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700'
                        }`}
                      >
                        {scanOpenOnly ? 'Open Only' : 'All Hosts'}
                      </button>
                      <button
                        type="button"
                        onClick={handleExportScanJson}
                        className="px-2 py-1 rounded-lg text-[10px] font-bold bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1"
                      >
                        <Download size={10} /> JSON
                      </button>
                    </div>
                  </div>
                </div>

                {/* Per-Host Results */}
                <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
                  {latestScanReport.hosts
                    .filter((h) => !scanOpenOnly || h.openCount > 0)
                    .map((host) => (
                      <div
                        key={host.ip}
                        data-testid={`scan-host-row-${host.ip}`}
                        className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2 font-mono text-xs">
                            <span className="font-bold text-zinc-900 dark:text-zinc-100">
                              {host.ip}
                            </span>
                            <span className="text-[10px] px-2 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                              {host.cidr}
                            </span>
                          </div>
                          <span
                            className={`text-[11px] font-bold font-mono ${
                              host.openCount > 0 ? 'text-emerald-500' : 'text-zinc-500'
                            }`}
                          >
                            {host.openCount}/{host.ports.length} open
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {host.ports.map((pr) => (
                            <span
                              key={pr.port}
                              className={`px-2 py-0.5 rounded-md font-mono text-[10px] font-semibold border ${
                                pr.status === 'open'
                                  ? pr.risk === 'Critical' || pr.risk === 'High'
                                    ? 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/35'
                                    : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/35'
                                  : pr.status === 'closed'
                                  ? 'bg-zinc-100 dark:bg-zinc-900 text-zinc-500 border-zinc-200 dark:border-zinc-800'
                                  : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25'
                              }`}
                              title={`${pr.service} (${pr.status}) · ${pr.latencyMs}ms · Risk: ${pr.risk}`}
                            >
                              {pr.port}/{pr.service}: {pr.status.toUpperCase()} ({pr.latencyMs}ms)
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                </div>
              </div>
            )}
          </div>
        );

      case 'alerts':
        return (
          <div className="space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 flex-wrap">
                {totalUnacknowledgedThreats > 0 && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-red-500 text-white">
                    {totalUnacknowledgedThreats} Active
                    {unackLiveFeedCount > 0 ? ` (${unackLiveFeedCount} Feed)` : ''}
                  </span>
                )}
                <div className="flex items-center gap-1.5 text-[11px] font-mono">
                  <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-600 dark:text-red-400 font-bold">
                    C: {severityCounts.Critical}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-orange-500/15 text-orange-600 dark:text-orange-400 font-bold">
                    H: {severityCounts.High}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 font-bold">
                    M: {severityCounts.Medium}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-400 font-bold">
                    L: {severityCounts.Low}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                {totalUnacknowledgedThreats > 0 && (
                  <button
                    type="button"
                    data-testid="secmon-ack-all-btn"
                    onClick={acknowledgeAllAlerts}
                    className="px-2.5 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1 transition-colors"
                  >
                    <CheckCheck size={13} /> Ack All
                  </button>
                )}

                {acknowledgedCount > 0 && (
                  <button
                    type="button"
                    onClick={clearAcknowledgedAlerts}
                    className="px-2.5 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-red-500/10 hover:text-red-500 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1 transition-colors"
                  >
                    <Trash2 size={12} /> Clear Ack ({acknowledgedCount})
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => setShowIngestForm((prev) => !prev)}
                  className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5 transition-colors"
                >
                  <Plus size={13} />
                  {showIngestForm ? 'Close Ingest' : 'Ingest Custom Event'}
                </button>

                <button
                  type="button"
                  onClick={handleTriageAllPending}
                  disabled={isBatchTriaging}
                  className="px-3 py-1.5 rounded-xl text-xs font-bold bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white flex items-center gap-1.5 transition-colors"
                >
                  {isBatchTriaging ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <Sparkles size={13} />
                  )}
                  {pendingCount > 0
                    ? `Prioritize Pending (${pendingCount})`
                    : 'Re-Prioritize Feed with AI'}
                </button>
              </div>
            </div>

            {/* Quick Threat Event Simulation Bar */}
            <div className="flex flex-wrap items-center gap-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl px-3.5 py-2.5">
              <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mr-1">
                Simulate Incoming Event:
              </span>
              {QUICK_THREAT_SIMULATIONS.map((sim) => (
                <button
                  key={sim.label}
                  type="button"
                  onClick={() => handleSimulateThreatEvent(sim)}
                  className="text-xs px-2.5 py-1 rounded-lg bg-white dark:bg-slate-900 hover:bg-blue-500/10 hover:text-blue-600 dark:hover:text-blue-400 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 font-medium transition-colors"
                >
                  + {sim.label}
                </button>
              ))}
            </div>

            {/* Custom Event Ingestion Drawer */}
            {showIngestForm && (
              <form
                onSubmit={handleIngestCustomEvent}
                className="bg-slate-50 dark:bg-slate-950 border border-blue-500/30 rounded-2xl p-4 space-y-3"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                    <Terminal size={14} className="text-blue-600 dark:text-blue-400" />
                    Ingest Raw Firewall / IDS / Auth Event for AI Triage
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    type="text"
                    value={ingestSourceIp}
                    onChange={(e) => setIngestSourceIp(e.target.value)}
                    placeholder="Source IP (e.g. 198.51.100.99)"
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-blue-500"
                  />
                  <input
                    type="number"
                    value={ingestPort}
                    onChange={(e) => setIngestPort(e.target.value)}
                    placeholder="Target Port (e.g. 443)"
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-blue-500"
                  />
                  <input
                    type="text"
                    value={ingestService}
                    onChange={(e) => setIngestService(e.target.value)}
                    placeholder="Service (e.g. HTTPS, SSH, MySQL)"
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-blue-500"
                  />
                </div>
                <input
                  type="text"
                  value={ingestSignature}
                  onChange={(e) => setIngestSignature(e.target.value)}
                  placeholder="Event Signature / Title (e.g., Repeated SQL Injection Payload on /api/users)"
                  className="w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-3 py-2 text-xs focus:outline-none focus:border-blue-500"
                />
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={ingestDetails}
                    onChange={(e) => setIngestDetails(e.target.value)}
                    placeholder="Raw log line or event telemetry details..."
                    className="flex-1 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="submit"
                    className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold flex items-center justify-center gap-1.5 shrink-0"
                  >
                    <Send size={13} /> Analyze &amp; Add to Feed
                  </button>
                </div>
              </form>
            )}

            {/* Gemini AI Service Error Propagation Banner */}
            {aiServiceError && (
              <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle size={16} className="shrink-0 mt-0.5 text-red-500" />
                  <div>
                    <span className="font-bold">Gemini AI Triage Warning: </span>
                    <span>{aiServiceError}</span>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={handleTriageAllPending}
                    className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold flex items-center gap-1"
                  >
                    <RefreshCw size={12} /> Retry
                  </button>
                  <button
                    type="button"
                    onClick={() => setAiServiceError(null)}
                    className="p-1 text-red-500 hover:text-red-700"
                  >
                    <X size={14} />
                  </button>
                </div>
              </div>
            )}

            {/* Filter & Priority Sort Controls */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex items-center gap-1.5 text-xs flex-wrap">
                <Filter size={12} className="text-zinc-400 mr-1" />
                <span className="text-zinc-500 font-semibold mr-1">Severity:</span>
                {['ALL', 'Critical', 'High', 'Medium', 'Low'].map((sev) => (
                  <button
                    key={sev}
                    onClick={() => setSelectedSeverity(sev)}
                    className={`px-2.5 py-1 rounded-lg font-semibold transition-colors ${
                      selectedSeverity === sev
                        ? 'bg-blue-600 text-white'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-700'
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2 text-xs flex-wrap">
                <button
                  type="button"
                  onClick={() => setScopeOnlyAlerts((prev) => !prev)}
                  className={`px-2.5 py-1 rounded-lg font-semibold border flex items-center gap-1 transition-colors ${
                    scopeOnlyAlerts
                      ? 'bg-emerald-600 text-white border-emerald-500'
                      : 'bg-slate-100 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                  }`}
                  title="Filter alerts matching your active configured CIDRs or monitored ports"
                >
                  <Target size={12} />
                  {scopeOnlyAlerts ? 'Configured Scope Only' : 'All Telemetry'}
                </button>

                <select
                  value={selectedCategory}
                  onChange={(e) => setSelectedCategory(e.target.value)}
                  className="bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-700 dark:text-slate-300 focus:outline-none focus:border-blue-500"
                >
                  <option value="ALL">All Categories</option>
                  {availableCategories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>

                <button
                  type="button"
                  onClick={() => setSortBy((prev) => (prev === 'priority' ? 'latest' : 'priority'))}
                  className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 font-semibold flex items-center gap-1.5 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                >
                  <ArrowUpDown size={12} className="text-blue-600 dark:text-blue-400" />
                  Sort: {sortBy === 'priority' ? 'AI Priority (High-Low)' : 'Most Recent'}
                </button>
              </div>
            </div>

            {/* Feed Stream Cards */}
            <div className="space-y-3 max-h-[640px] overflow-y-auto pr-1">
              {filteredAndSortedAlerts.length === 0 ? (
                <div className="p-6 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-800/40 rounded-2xl border border-zinc-200 dark:border-zinc-800">
                  No real-time security alerts match your current filters.
                </div>
              ) : (
                filteredAndSortedAlerts.map((alert) => {
                  const isExpanded = !!expandedAlertIds[alert.id];
                  return (
                    <div
                      key={alert.id}
                      className={`${isCompact ? 'p-3' : 'p-4'} rounded-2xl border transition-colors space-y-2.5 ${getAlertCardClass(alert)}`}
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[10px] font-bold border uppercase tracking-wider ${getSeverityBadgeClass(
                              alert.severity
                            )}`}
                          >
                            {alert.severity}
                          </span>

                          <span
                            className="px-2 py-0.5 rounded-md bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-[10px] font-mono font-bold"
                            title="Gemini AI Priority Rank & Score"
                          >
                            {alert.priorityRank} · {alert.priorityScore}/100
                          </span>

                          <span className="px-2 py-0.5 rounded-md bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/25 text-[10px] font-semibold">
                            {alert.category}
                          </span>

                          {alert.mitreTactic && (
                            <span className="px-2 py-0.5 rounded-md bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300 text-[10px] font-mono">
                              {alert.mitreTactic}
                            </span>
                          )}

                          {alert.triageStatus === 'triaging' && (
                            <span className="px-2 py-0.5 rounded-md bg-blue-600 text-white text-[10px] font-bold flex items-center gap-1">
                              <Loader2 size={10} className="animate-spin" /> AI Triaging...
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                          <span className="text-slate-700 dark:text-slate-300 font-semibold">
                            Port {alert.port}/{alert.service}
                          </span>
                          <span>·</span>
                          <span>{alert.sourceIp}</span>
                          <span>·</span>
                          <span>{alert.timestamp}</span>
                        </div>
                      </div>

                      <div>
                        <div className="font-bold text-sm text-slate-900 dark:text-slate-100">
                          {alert.signature}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed mt-0.5">
                          {alert.details}
                        </p>
                        {alert.aiRationale && (
                          <div className="mt-2 p-2.5 rounded-xl bg-white/80 dark:bg-slate-950/60 border border-blue-500/20 text-xs text-slate-700 dark:text-slate-300 flex items-start gap-2">
                            <Sparkles size={14} className="text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
                            <div>
                              <span className="font-semibold text-blue-700 dark:text-blue-400">
                                AI Assessment:{' '}
                              </span>
                              {alert.aiRationale}
                            </div>
                          </div>
                        )}
                        {alert.triageStatus === 'error' && alert.triageError && (
                          <div className="mt-2 p-2 rounded-lg bg-red-500/10 border border-red-500/25 text-[11px] text-red-600 dark:text-red-400 flex items-center justify-between gap-2">
                            <span>{alert.triageError}</span>
                            <button
                              type="button"
                              onClick={() => triageAlertsWithGemini([alert], true)}
                              className="px-2 py-0.5 rounded bg-red-600 text-white font-semibold shrink-0"
                            >
                              Retry AI
                            </button>
                          </div>
                        )}
                      </div>

                      {alert.immediateMitigations.length > 0 && (
                        <div className="pt-1">
                          <button
                            type="button"
                            onClick={() => toggleExpandAlert(alert.id)}
                            className="text-xs font-bold text-emerald-700 dark:text-emerald-400 hover:underline flex items-center gap-1.5"
                          >
                            <Shield size={13} />
                            Immediate Mitigation Steps ({alert.immediateMitigations.length})
                            {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                          </button>

                          {isExpanded && (
                            <div className="mt-2 space-y-2">
                              {alert.immediateMitigations.map((m, idx) => {
                                const cmdKey = `${alert.id}-${idx}`;
                                return (
                                  <div
                                    key={idx}
                                    className="p-2.5 rounded-xl bg-white/80 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 space-y-1.5 text-xs"
                                  >
                                    <div className="flex items-start justify-between gap-2">
                                      <div className="flex items-start gap-2">
                                        <span className="font-mono font-bold text-emerald-600 dark:text-emerald-400 shrink-0">
                                          {idx + 1}.
                                        </span>
                                        <span className="text-zinc-800 dark:text-zinc-200 font-medium leading-snug">
                                          {m.step}
                                        </span>
                                      </div>
                                      <span
                                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                                          m.urgency === 'Immediate'
                                            ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                                            : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
                                        }`}
                                      >
                                        {m.urgency}
                                      </span>
                                    </div>
                                    {m.command && (
                                      <div className="flex items-center justify-between gap-2 bg-zinc-900 dark:bg-black text-emerald-400 rounded-lg px-3 py-1.5 font-mono text-[11px]">
                                        <code className="truncate">{m.command}</code>
                                        <button
                                          type="button"
                                          onClick={() => handleCopyCommand(cmdKey, m.command!)}
                                          className="text-zinc-400 hover:text-white shrink-0 p-1"
                                          title="Copy command"
                                        >
                                          {copiedCmdKey === cmdKey ? (
                                            <Check size={12} className="text-emerald-400" />
                                          ) : (
                                            <Copy size={12} />
                                          )}
                                        </button>
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] border-t border-zinc-200/60 dark:border-zinc-800/60 pt-2">
                        <span className="text-emerald-700 dark:text-emerald-400 font-medium flex items-center gap-1.5">
                          <Shield size={12} />
                          <span>{alert.actionTaken}</span>
                          <span className="text-zinc-400 font-mono">({alert.sourceType})</span>
                        </span>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => triageAlertsWithGemini([alert], true)}
                            disabled={alert.triageStatus === 'triaging'}
                            className="px-2.5 py-1 bg-blue-500/10 hover:bg-blue-500/20 text-blue-700 dark:text-blue-300 border border-blue-500/25 rounded-lg text-[10px] font-bold transition-colors flex items-center gap-1 disabled:opacity-50"
                          >
                            <Sparkles size={11} />
                            {alert.triageStatus === 'triaged' ? 'Re-Analyze AI' : 'AI Triage'}
                          </button>

                          {!alert.acknowledged && (
                            <button
                              type="button"
                              onClick={() => acknowledgeAlert(alert.id)}
                              className="px-2.5 py-1 bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-lg text-[10px] font-bold transition-colors"
                            >
                              Acknowledge
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => dismissAlert(alert.id)}
                            className="p-1 text-zinc-400 hover:text-red-500 transition-colors"
                            title="Dismiss alert"
                          >
                            <X size={13} />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        );

      default:
        return null;
    }
  };

  return (
    <div
      className={`bg-white dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-2xl ${
        isCompact ? 'p-4 space-y-4' : 'p-6 space-y-6'
      } shadow-xs`}
    >
      <ReconScannerBar
        activeTool="secmon"
        target={initialPingTarget || monitoredCidrs.find((c) => c.enabled)?.cidr || null}
        onPivotTool={
          onPivotTool || (onNavigateTab ? (toolId) => onNavigateTab(toolId) : undefined)
        }
      />
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-2 mb-1.5 flex-wrap text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5 font-sans font-semibold text-emerald-600 dark:text-emerald-400">
              <Radio size={13} className={isSseConnected ? 'text-emerald-500' : 'text-slate-400'} />
              {isSseConnected ? 'SSE Stream Connected' : 'Telemetry Standby'}
            </span>
            <span className="text-slate-300 dark:text-slate-700">·</span>
            <span>
              {monitoredAsns.filter((a) => a.enabled).length} ASNs
            </span>
            <span className="text-slate-300 dark:text-slate-700">·</span>
            <span>
              {monitoredCidrs.filter((c) => c.enabled).length} CIDRs
            </span>
            <span className="text-slate-300 dark:text-slate-700">·</span>
            <span>
              {ports.filter((p) => p.enabled).length} Ports
            </span>
          </div>
          <h3 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Activity className="text-blue-600 dark:text-blue-400" size={22} />
            Security Monitoring &amp; Active Scope Console
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-2xl leading-relaxed">
            Configure target ASNs, CIDR blocks, and service ports for real-time TCP scanning, attack surface drift detection, and forensic timeline auditing.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => {
              if (uiConfig.hiddenPanels.includes('threat_timeline')) {
                togglePanelVisibility('threat_timeline');
              }
              setCollapsedPanels((prev) => ({ ...prev, threat_timeline: false }));
              window.setTimeout(() => {
                document
                  .getElementById('secmon-panel-threat_timeline')
                  ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              }, 40);
            }}
            data-testid="jump-secmon-timeline-btn"
            className="px-3.5 py-2 rounded-xl font-bold text-xs bg-blue-600 hover:bg-blue-500 text-white flex items-center gap-1.5 transition-colors"
            title="Jump to the Chronological Threat Event Timeline for forensic auditing"
          >
            <Clock size={14} />
            Audit Timeline
          </button>

          <button
            type="button"
            onClick={() => setIsCustomizerOpen((prev) => !prev)}
            data-testid="open-secmon-customizer-btn"
            className={`px-3.5 py-2 rounded-xl font-bold text-xs flex items-center gap-1.5 transition-colors border ${
              isCustomizerOpen
                ? 'bg-blue-600 text-white border-blue-500'
                : 'bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 border-slate-200 dark:border-slate-700'
            }`}
          >
            <Sliders size={14} />
            Customize UI
            {uiConfig.hiddenPanels.length > 0 && (
              <span className="font-mono text-[10px] opacity-80">
                ({uiConfig.hiddenPanels.length} hidden)
              </span>
            )}
          </button>

          {notifPermission !== 'granted' && (
            <button
              onClick={requestNotificationPermission}
              className="px-3.5 py-2 rounded-xl font-bold text-xs bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-400 border border-amber-500/30 flex items-center gap-1.5 transition-colors"
            >
              <BellRing size={14} />
              Enable Web Notifications
            </button>
          )}

          <button
            onClick={() => setAutoAiTriage((prev) => !prev)}
            className={`px-3.5 py-2 rounded-xl font-bold text-xs flex items-center gap-1.5 transition-colors border ${
              autoAiTriage
                ? 'bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-500 border-slate-200 dark:border-slate-700'
            }`}
            title="Toggle automatic AI triage for incoming alerts"
          >
            <Sparkles size={14} />
            {autoAiTriage ? 'Auto-Triage: ON' : 'Auto-Triage: OFF'}
          </button>

          <button
            onClick={() => setIsMonitoring(!isMonitoring)}
            className={`px-4 py-2 rounded-xl font-bold text-xs flex items-center gap-1.5 transition-colors border ${
              isMonitoring
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
            }`}
          >
            {isMonitoring ? <Pause size={14} /> : <Play size={14} />}
            {isMonitoring ? 'Monitoring Active' : 'Resume Monitoring'}
          </button>
        </div>
      </div>

      {/* Collapsible Workspace Customizer */}
      <SecMonCustomizeDrawer
        isOpen={isCustomizerOpen}
        onClose={() => setIsCustomizerOpen(false)}
      />

      {/* Dynamic Customizable Panels Container */}
      {visiblePanels.length === 0 ? (
        <div className="p-8 text-center rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 space-y-3">
          <div className="text-sm font-bold text-slate-800 dark:text-slate-200">
            All Monitoring Modules Are Hidden
          </div>
          <p className="text-xs text-slate-500">
            Open Customize UI or restore the default workspace layout to display your monitoring panels.
          </p>
          <button
            type="button"
            onClick={resetUiConfig}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold"
          >
            Restore Default Layout
          </button>
        </div>
      ) : (
        <div
          data-testid="secmon-panels-grid"
          data-layout-mode={uiConfig.layoutMode}
          data-density={uiConfig.density}
          className={
            uiConfig.layoutMode === 'split'
              ? `grid grid-cols-1 xl:grid-cols-2 ${isCompact ? 'gap-4' : 'gap-5'} items-start`
              : isCompact
              ? 'space-y-4'
              : 'space-y-5'
          }
        >
          {visiblePanels.map((panelId, idx) => {
            const meta = panelMetaMap.get(panelId);
            if (!meta) return null;
            const isCollapsed = !!collapsedPanels[panelId];
            const isDragging = draggedPanelId === panelId;
            const dropPos = dropTargetPanel?.id === panelId ? dropTargetPanel.position : null;
            const fullWidthInSplit =
              uiConfig.layoutMode === 'split' &&
              (panelId === 'asset_monitor' ||
                panelId === 'ping_monitor' ||
                panelId === 'threat_timeline' ||
                panelId === 'scope' ||
                panelId === 'alerts');

            return (
              <section
                key={panelId}
                id={`secmon-panel-${panelId}`}
                data-testid={`secmon-panel-${panelId}`}
                onDragOver={(e) => {
                  if (!draggedPanelId || draggedPanelId === panelId) return;
                  e.preventDefault();
                  const rect = e.currentTarget.getBoundingClientRect();
                  const pos: 'before' | 'after' =
                    e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
                  if (dropTargetPanel?.id !== panelId || dropTargetPanel.position !== pos) {
                    setDropTargetPanel({ id: panelId, position: pos });
                  }
                }}
                onDragLeave={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                    if (dropTargetPanel?.id === panelId) setDropTargetPanel(null);
                  }
                }}
                onDrop={(e) => {
                  const source =
                    draggedPanelId ||
                    (e.dataTransfer.getData('application/x-secmon-panel') as SecMonPanelId);
                  if (source && source !== panelId) {
                    e.preventDefault();
                    reorderPanels(source, panelId, dropPos || 'before');
                  }
                  setDraggedPanelId(null);
                  setDropTargetPanel(null);
                }}
                className={`rounded-2xl border transition-all ${
                  fullWidthInSplit ? 'xl:col-span-2' : ''
                } ${
                  isDragging
                    ? 'opacity-50 ring-2 ring-blue-500 border-blue-500'
                    : dropPos === 'before'
                    ? 'border-t-4 border-t-blue-500 border-slate-200 dark:border-slate-800'
                    : dropPos === 'after'
                    ? 'border-b-4 border-b-blue-500 border-slate-200 dark:border-slate-800'
                    : 'border-slate-200/90 dark:border-slate-800'
                } bg-white dark:bg-slate-900/70 overflow-hidden`}
              >
                {/* Draggable Panel Control Header */}
                <div
                  draggable
                  onDragStart={(e) => {
                    setDraggedPanelId(panelId);
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('application/x-secmon-panel', panelId);
                  }}
                  onDragEnd={() => {
                    setDraggedPanelId(null);
                    setDropTargetPanel(null);
                  }}
                  className="flex items-center justify-between gap-2 px-4 py-2.5 bg-slate-50/90 dark:bg-slate-950/70 border-b border-slate-200/90 dark:border-slate-800 cursor-grab active:cursor-grabbing select-none"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <GripVertical size={14} className="text-slate-400 shrink-0" />
                    <span className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 truncate">
                      {meta.label}
                    </span>
                  </div>

                  <div
                    className="flex items-center gap-1 shrink-0"
                    onMouseDown={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      onClick={() => movePanelStep(panelId, -1)}
                      disabled={idx === 0}
                      className="p-1 rounded-lg text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-200/60 dark:hover:bg-slate-800 disabled:opacity-25"
                      title="Move module up"
                    >
                      <ArrowUp size={13} />
                    </button>
                    <button
                      type="button"
                      onClick={() => movePanelStep(panelId, 1)}
                      disabled={idx === visiblePanels.length - 1}
                      className="p-1 rounded-lg text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-200/60 dark:hover:bg-slate-800 disabled:opacity-25"
                      title="Move module down"
                    >
                      <ArrowDown size={13} />
                    </button>
                    <button
                      type="button"
                      onClick={() => toggleCollapsePanel(panelId)}
                      className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-slate-800"
                      title={isCollapsed ? 'Expand module' : 'Collapse module'}
                    >
                      {isCollapsed ? <ChevronDown size={13} /> : <ChevronUp size={13} />}
                    </button>
                    <button
                      type="button"
                      onClick={() => togglePanelVisibility(panelId)}
                      className="p-1 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-500/10"
                      title="Hide module (re-enable via Customize UI)"
                    >
                      <EyeOff size={13} />
                    </button>
                  </div>
                </div>

                {!isCollapsed && (
                  <div className={isCompact ? 'p-3.5' : 'p-4'}>
                    {renderPanelContent(panelId)}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
