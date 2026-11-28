import React, { useState, useRef, useEffect } from 'react';
import {
  Zap,
  ChevronDown,
  Trash2,
  HeartPulse,
  FileBarChart2,
  Radar,
  CheckCircle2,
  AlertTriangle,
  X,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { useToast } from './Toast';
import { fetchApiJson } from '../utils/api';

export interface SystemHealthPanelData {
  kind: 'health';
  checkedAt: string;
  apiReachable: boolean;
  apiRttMs: number;
  uptimeSeconds: number;
  memory: {
    heapUsedMb: number;
    heapTotalMb: number;
    rssMb: number;
  } | null;
  sseConnected: boolean;
  isMonitoring: boolean;
  activeTargets: {
    asns: number;
    cidrs: number;
    ports: number;
  };
  unacknowledgedAlerts: number;
  highSeverityAlerts: number;
  overallStatus: 'Healthy' | 'Degraded' | 'Attention Required';
}

export interface SecuritySummaryPanelData {
  kind: 'summary';
  generatedAt: string;
  postureLevel: 'Optimal' | 'Guarded' | 'Elevated' | 'Critical';
  counts: {
    totalAlerts: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    unacknowledged: number;
  };
  scope: {
    asns: number;
    cidrs: number;
    enabledPorts: number;
    lastScanOpenPorts: number | null;
    lastScanHighRiskPorts: number | null;
    lastScanAt: string | null;
  };
  thresholds: {
    latencyHighMs: number;
    latencyCriticalMs: number;
    ppsSpikeHighMultiplier: number;
    ppsSpikeCriticalMultiplier: number;
    packetLossHighPct: number;
    packetLossCriticalPct: number;
  };
  topFindings: Array<{
    id: string;
    severity: string;
    signature: string;
    sourceIp: string;
    timestamp: string;
  }>;
  markdownText: string;
}

export type QuickActionPanelData = SystemHealthPanelData | SecuritySummaryPanelData;

interface DashboardQuickActionsProps {
  onResultPanel: (panel: QuickActionPanelData | null) => void;
}

export default function DashboardQuickActions({ onResultPanel }: DashboardQuickActionsProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const dropdownRef = useRef<HTMLDivElement | null>(null);

  const {
    alerts,
    ports,
    monitoredAsns,
    monitoredCidrs,
    isMonitoring,
    isSseConnected,
    latestScanReport,
    alertThresholds,
    unacknowledgedCount,
    highSeverityUnackCount,
    clearAcknowledgedAlerts,
    runScopeScan,
  } = useSecurityMonitor();
  const { showToast } = useToast();

  useEffect(() => {
    if (!isOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const handleClearCache = async () => {
    setIsOpen(false);
    setBusyAction('clear-cache');
    try {
      const sessionKeysCleared = sessionStorage.length;
      sessionStorage.clear();

      let cacheBucketsCleared = 0;
      if (typeof window !== 'undefined' && 'caches' in window) {
        try {
          const keys = await window.caches.keys();
          await Promise.all(keys.map((k) => window.caches.delete(k)));
          cacheBucketsCleared = keys.length;
        } catch {
          // ignore restricted cache storage environments
        }
      }

      const ackCount = alerts.filter((a) => a.acknowledged).length;
      clearAcknowledgedAlerts();

      showToast(
        `Cache cleared (${sessionKeysCleared} session entries, ${cacheBucketsCleared} browser caches, ${ackCount} acknowledged alerts pruned).`,
        'success',
        { title: 'Cache Cleared' }
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleCheckSystemHealth = async () => {
    setIsOpen(false);
    setBusyAction('health');
    const start = performance.now();
    try {
      const result = await fetchApiJson<{
        uptime?: number;
        memory?: { heapUsedMb?: number; heapTotalMb?: number; rssMb?: number };
      }>('/api/system/metrics');
      const rttMs = Math.max(1, Math.round(performance.now() - start));
      let apiReachable = result.ok && Boolean(result.data);
      let uptimeSeconds = 0;
      let memory: SystemHealthPanelData['memory'] = null;

      if (result.ok && result.data) {
        const data = result.data;
        uptimeSeconds = Number(data?.uptime) || 0;
        if (data?.memory) {
          memory = {
            heapUsedMb: Number(data.memory.heapUsedMb) || 0,
            heapTotalMb: Number(data.memory.heapTotalMb) || 0,
            rssMb: Number(data.memory.rssMb) || 0,
          };
        }
      } else {
        apiReachable = false;
      }

      const overallStatus: SystemHealthPanelData['overallStatus'] = !apiReachable
        ? 'Degraded'
        : highSeverityUnackCount > 0 || rttMs >= alertThresholds.latencyHighMs
        ? 'Attention Required'
        : 'Healthy';

      const panel: SystemHealthPanelData = {
        kind: 'health',
        checkedAt: new Date().toLocaleTimeString(),
        apiReachable,
        apiRttMs: rttMs,
        uptimeSeconds,
        memory,
        sseConnected: isSseConnected,
        isMonitoring,
        activeTargets: {
          asns: monitoredAsns.filter((a) => a.enabled).length,
          cidrs: monitoredCidrs.filter((c) => c.enabled && c.policy !== 'Exclude').length,
          ports: ports.filter((p) => p.enabled).length,
        },
        unacknowledgedAlerts: unacknowledgedCount,
        highSeverityAlerts: highSeverityUnackCount,
        overallStatus,
      };

      onResultPanel(panel);
      showToast(
        `System health check complete: ${overallStatus} (API ${rttMs}ms, SSE ${
          isSseConnected ? 'Connected' : 'Standby'
        }).`,
        overallStatus === 'Healthy' ? 'success' : 'warning',
        { title: 'System Health Checked' }
      );
    } catch {
      const rttMs = Math.max(1, Math.round(performance.now() - start));
      onResultPanel({
        kind: 'health',
        checkedAt: new Date().toLocaleTimeString(),
        apiReachable: false,
        apiRttMs: rttMs,
        uptimeSeconds: 0,
        memory: null,
        sseConnected: isSseConnected,
        isMonitoring,
        activeTargets: {
          asns: monitoredAsns.filter((a) => a.enabled).length,
          cidrs: monitoredCidrs.filter((c) => c.enabled && c.policy !== 'Exclude').length,
          ports: ports.filter((p) => p.enabled).length,
        },
        unacknowledgedAlerts: unacknowledgedCount,
        highSeverityAlerts: highSeverityUnackCount,
        overallStatus: 'Degraded',
      });
      showToast('Backend health probe failed to reach /api/system/metrics.', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleGenerateSecuritySummary = () => {
    setIsOpen(false);
    const critical = alerts.filter((a) => a.severity === 'Critical').length;
    const high = alerts.filter((a) => a.severity === 'High').length;
    const medium = alerts.filter((a) => a.severity === 'Medium').length;
    const low = alerts.filter((a) => a.severity === 'Low').length;

    const postureLevel: SecuritySummaryPanelData['postureLevel'] =
      critical > 0
        ? 'Critical'
        : high > 0
        ? 'Elevated'
        : medium > 0
        ? 'Guarded'
        : 'Optimal';

    const enabledAsns = monitoredAsns.filter((a) => a.enabled).length;
    const enabledCidrs = monitoredCidrs.filter((c) => c.enabled && c.policy !== 'Exclude').length;
    const enabledPorts = ports.filter((p) => p.enabled).length;

    const topFindings = [...alerts]
      .sort((a, b) => b.priorityScore - a.priorityScore)
      .slice(0, 4)
      .map((a) => ({
        id: a.id,
        severity: a.severity,
        signature: a.signature,
        sourceIp: a.sourceIp,
        timestamp: a.timestamp,
      }));

    const generatedAt = new Date().toLocaleString();
    const markdownLines = [
      `# NetSec Executive Security Summary`,
      `Generated: ${generatedAt}`,
      `Overall Security Posture: **${postureLevel}**`,
      ``,
      `## Alert Breakdown`,
      `- Critical: ${critical}`,
      `- High: ${high}`,
      `- Medium: ${medium}`,
      `- Low: ${low}`,
      `- Unacknowledged Active Alerts: ${unacknowledgedCount}`,
      ``,
      `## Monitoring Coverage`,
      `- Enabled ASNs: ${enabledAsns}`,
      `- Active CIDR Blocks: ${enabledCidrs}`,
      `- Monitored Ports: ${enabledPorts}`,
      `- Latest Scope Scan: ${
        latestScanReport
          ? `${latestScanReport.summary.openPortsCount} open ports (${latestScanReport.summary.highRiskOpenCount} high-risk)`
          : 'No active scope scan run in this session'
      }`,
      ``,
      `## Active Global Alert Thresholds`,
      `- Latency RTT: High >= ${alertThresholds.latencyHighMs}ms | Critical >= ${alertThresholds.latencyCriticalMs}ms`,
      `- Traffic Burst: High >= ${alertThresholds.ppsSpikeHighMultiplier}x | Critical >= ${alertThresholds.ppsSpikeCriticalMultiplier}x baseline PPS`,
      `- Packet Loss: High >= ${alertThresholds.packetLossHighPct}% | Critical >= ${alertThresholds.packetLossCriticalPct}%`,
    ];

    if (topFindings.length > 0) {
      markdownLines.push('', '## Priority Findings');
      topFindings.forEach((f, idx) => {
        markdownLines.push(
          `${idx + 1}. [${f.severity}] ${f.signature} — Source ${f.sourceIp} (${f.timestamp})`
        );
      });
    }

    const panel: SecuritySummaryPanelData = {
      kind: 'summary',
      generatedAt,
      postureLevel,
      counts: {
        totalAlerts: alerts.length,
        critical,
        high,
        medium,
        low,
        unacknowledged: unacknowledgedCount,
      },
      scope: {
        asns: enabledAsns,
        cidrs: enabledCidrs,
        enabledPorts,
        lastScanOpenPorts: latestScanReport ? latestScanReport.summary.openPortsCount : null,
        lastScanHighRiskPorts: latestScanReport ? latestScanReport.summary.highRiskOpenCount : null,
        lastScanAt: latestScanReport ? latestScanReport.completedAt : null,
      },
      thresholds: {
        latencyHighMs: alertThresholds.latencyHighMs,
        latencyCriticalMs: alertThresholds.latencyCriticalMs,
        ppsSpikeHighMultiplier: alertThresholds.ppsSpikeHighMultiplier,
        ppsSpikeCriticalMultiplier: alertThresholds.ppsSpikeCriticalMultiplier,
        packetLossHighPct: alertThresholds.packetLossHighPct,
        packetLossCriticalPct: alertThresholds.packetLossCriticalPct,
      },
      topFindings,
      markdownText: markdownLines.join('\n'),
    };

    onResultPanel(panel);
    showToast(`Security Summary generated (Posture: ${postureLevel}).`, 'info', {
      title: 'Security Summary Ready',
    });
  };

  const handleRunScopeScan = async () => {
    setIsOpen(false);
    setBusyAction('scope-scan');
    try {
      await runScopeScan();
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div ref={dropdownRef} className="relative">
      <button
        type="button"
        data-testid="quick-actions-btn"
        onClick={() => setIsOpen((prev) => !prev)}
        disabled={busyAction !== null}
        aria-haspopup="menu"
        aria-expanded={isOpen}
        className="px-4 py-2.5 bg-zinc-900 dark:bg-zinc-100 hover:bg-zinc-800 dark:hover:bg-white text-white dark:text-zinc-950 rounded-xl text-xs font-bold flex items-center gap-2 shadow-sm transition-all border border-zinc-800 dark:border-zinc-200"
      >
        {busyAction ? (
          <Loader2 size={14} className="animate-spin" />
        ) : (
          <Zap size={14} className="text-emerald-400 dark:text-emerald-600" />
        )}
        Quick Actions
        <ChevronDown
          size={14}
          className={`transition-transform duration-150 ${isOpen ? 'rotate-180' : ''}`}
        />
      </button>

      {isOpen && (
        <div
          role="menu"
          data-testid="quick-actions-menu"
          className="absolute right-0 mt-2 w-72 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-2xl shadow-2xl p-2 z-50 space-y-1"
        >
          <div className="px-3 py-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-400 dark:text-zinc-500">
            Instant SOC Actions
          </div>

          <button
            type="button"
            role="menuitem"
            data-testid="quick-action-check-health"
            onClick={handleCheckSystemHealth}
            className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-start gap-3 transition-colors group"
          >
            <div className="p-1.5 rounded-lg bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0">
              <HeartPulse size={15} />
            </div>
            <div>
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Check System Health
              </div>
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Probe API latency, server memory, SSE stream &amp; scope sensors
              </div>
            </div>
          </button>

          <button
            type="button"
            role="menuitem"
            data-testid="quick-action-security-summary"
            onClick={handleGenerateSecuritySummary}
            className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-start gap-3 transition-colors group"
          >
            <div className="p-1.5 rounded-lg bg-sky-500/10 text-sky-600 dark:text-sky-400 mt-0.5 shrink-0">
              <FileBarChart2 size={15} />
            </div>
            <div>
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Generate Security Summary
              </div>
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Compile live posture snapshot, top alerts &amp; threshold status
              </div>
            </div>
          </button>

          <button
            type="button"
            role="menuitem"
            data-testid="quick-action-clear-cache"
            onClick={handleClearCache}
            className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-start gap-3 transition-colors group"
          >
            <div className="p-1.5 rounded-lg bg-amber-500/10 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0">
              <Trash2 size={15} />
            </div>
            <div>
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Clear Cache
              </div>
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Purge session storage, browser cache buckets &amp; acknowledged alerts
              </div>
            </div>
          </button>

          <div className="border-t border-zinc-200 dark:border-zinc-800 my-1" />

          <button
            type="button"
            role="menuitem"
            data-testid="quick-action-scope-scan"
            onClick={handleRunScopeScan}
            className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-start gap-3 transition-colors group"
          >
            <div className="p-1.5 rounded-lg bg-violet-500/10 text-violet-600 dark:text-violet-400 mt-0.5 shrink-0">
              <Radar size={15} />
            </div>
            <div>
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Run Active Scope Scan
              </div>
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Execute TCP port probe across enabled CIDR monitoring targets
              </div>
            </div>
          </button>
        </div>
      )}
    </div>
  );
}

function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export function QuickActionResultPanel({
  panel,
  onClose,
  onNavigateTab,
}: {
  panel: QuickActionPanelData;
  onClose: () => void;
  onNavigateTab: (tabId: string) => void;
}) {
  const { showToast } = useToast();

  if (panel.kind === 'health') {
    const isHealthy = panel.overallStatus === 'Healthy';
    const isDegraded = panel.overallStatus === 'Degraded';

    return (
      <div
        data-testid="quick-action-health-panel"
        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className={`p-2.5 rounded-xl border ${
                isHealthy
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-500'
                  : isDegraded
                  ? 'bg-red-500/10 border-red-500/30 text-red-500'
                  : 'bg-amber-500/10 border-amber-500/30 text-amber-500'
              }`}
            >
              <Server size={18} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  System Health Check Report
                </h4>
                <span
                  className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md ${
                    isHealthy
                      ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                      : isDegraded
                      ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                      : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {panel.overallStatus}
                </span>
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Checked at {panel.checkedAt}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Dismiss health report"
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              API Gateway RTT
            </div>
            <div className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
              {panel.apiReachable ? `${panel.apiRttMs} ms` : 'Unreachable'}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              Uptime {formatUptime(panel.uptimeSeconds)}
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Server Memory
            </div>
            <div className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
              {panel.memory ? `${panel.memory.heapUsedMb} MB` : 'N/A'}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {panel.memory ? `RSS ${panel.memory.rssMb} MB / Heap ${panel.memory.heapTotalMb} MB` : 'Telemetry unavailable'}
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Monitoring Engine
            </div>
            <div className="text-sm font-bold text-zinc-900 dark:text-zinc-100 mt-1.5 flex items-center gap-1.5">
              {panel.sseConnected ? (
                <CheckCircle2 size={15} className="text-emerald-500" />
              ) : (
                <AlertTriangle size={15} className="text-amber-500" />
              )}
              {panel.sseConnected ? 'SSE Live Stream' : panel.isMonitoring ? 'Connecting...' : 'Paused'}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {panel.activeTargets.asns} ASNs &middot; {panel.activeTargets.cidrs} CIDRs &middot; {panel.activeTargets.ports} Ports
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Active Threats
            </div>
            <div className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
              {panel.unacknowledgedAlerts} Unack
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {panel.highSeverityAlerts} High/Critical priority
            </div>
          </div>
        </div>
      </div>
    );
  }

  // Security Summary Panel
  const handleCopyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(panel.markdownText);
      showToast('Security Summary copied to clipboard.', 'success');
    } catch {
      showToast('Unable to copy summary to clipboard.', 'error');
    }
  };

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(panel, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netsec-security-summary-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Downloaded Security Summary JSON.', 'success');
  };

  const postureColor =
    panel.postureLevel === 'Critical'
      ? 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30'
      : panel.postureLevel === 'Elevated'
      ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30'
      : panel.postureLevel === 'Guarded'
      ? 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30'
      : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30';

  return (
    <div
      data-testid="quick-action-summary-panel"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4"
    >
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-sky-500/10 border border-sky-500/20 text-sky-500">
            <ShieldAlert size={18} />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                Executive Security Summary
              </h4>
              <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md border ${postureColor}`}>
                Posture: {panel.postureLevel}
              </span>
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Snapshot generated {panel.generatedAt}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 flex items-center gap-1.5 transition-colors"
          >
            <Copy size={13} /> Copy Summary
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 flex items-center gap-1.5 transition-colors"
          >
            <Download size={13} /> JSON
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('reportgen')}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white flex items-center gap-1.5 transition-colors"
          >
            <ExternalLink size={13} /> Full Report
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Dismiss security summary"
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
          >
            <X size={16} />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
            Critical / High
          </div>
          <div className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
            <span className="text-red-500">{panel.counts.critical}</span> /{' '}
            <span className="text-amber-500">{panel.counts.high}</span>
          </div>
          <div className="text-[11px] text-zinc-500">
            {panel.counts.medium} Medium &middot; {panel.counts.low} Low
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
            Monitored Scope
          </div>
          <div className="text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
            {panel.scope.cidrs} CIDRs
          </div>
          <div className="text-[11px] text-zinc-500">
            {panel.scope.asns} ASNs &middot; {panel.scope.enabledPorts} Ports
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
            Latency Policy
          </div>
          <div className="text-sm font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1.5">
            {panel.thresholds.latencyHighMs}ms / {panel.thresholds.latencyCriticalMs}ms
          </div>
          <div className="text-[11px] text-zinc-500">
            PPS {panel.thresholds.ppsSpikeHighMultiplier}x / {panel.thresholds.ppsSpikeCriticalMultiplier}x
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
            Last Scope Scan
          </div>
          <div className="text-sm font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1.5">
            {panel.scope.lastScanOpenPorts !== null
              ? `${panel.scope.lastScanOpenPorts} Open Ports`
              : 'Not Run Yet'}
          </div>
          <div className="text-[11px] text-zinc-500">
            {panel.scope.lastScanHighRiskPorts !== null
              ? `${panel.scope.lastScanHighRiskPorts} high-risk exposed`
              : 'Use Quick Actions → Scope Scan'}
          </div>
        </div>
      </div>

      {panel.topFindings.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500">
            Top Priority Alerts
          </div>
          <div className="divide-y divide-zinc-200 dark:divide-zinc-800 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
            {panel.topFindings.map((f) => (
              <div key={f.id} className="px-3.5 py-2 flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                      f.severity === 'Critical'
                        ? 'bg-red-500/15 text-red-500'
                        : f.severity === 'High'
                        ? 'bg-amber-500/15 text-amber-500'
                        : 'bg-zinc-500/15 text-zinc-500'
                    }`}
                  >
                    {f.severity}
                  </span>
                  <span className="font-medium text-zinc-800 dark:text-zinc-200 truncate">
                    {f.signature}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-zinc-500 shrink-0">
                  {f.sourceIp} &middot; {f.timestamp}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
