import React, { useEffect, useState, useCallback } from 'react';
import {
  Briefcase,
  Radio,
  Zap,
  Activity,
  FileText,
  ArrowUpRight,
  RefreshCw,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import type { CorporateProfile } from '../hooks/useWorkspaceNavigation';

interface ExecutiveMetrics {
  openCases: number;
  investigatingCases: number;
  criticalCases: number;
  openSiemAlerts: number;
  correlatedChains: number;
  collectorHealthy: boolean;
  activeDriftRules: number;
  automatedRoutings: number;
  unroutedDrifts: number;
}

interface CorporateExecutiveStripProps {
  corporateProfile: CorporateProfile;
  onNavigateTab: (tabId: string) => void;
  actionsSlot: React.ReactNode;
  quickLaunchSlot?: React.ReactNode;
}

export default function CorporateExecutiveStrip({
  corporateProfile,
  onNavigateTab,
  actionsSlot,
  quickLaunchSlot,
}: CorporateExecutiveStripProps) {
  const {
    isMonitoring,
    isSseConnected,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    monitoredAsns,
    monitoredCidrs,
  } = useSecurityMonitor();

  const [metrics, setMetrics] = useState<ExecutiveMetrics | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const loadExecutiveMetrics = useCallback(async () => {
    setRefreshing(true);
    try {
      const [siemRes, casesRes, driftRes] = await Promise.all([
        fetch('/api/siem/syslog/status').catch(() => null),
        fetch('/api/soc/cases').catch(() => null),
        fetch('/api/soar/drift-rules').catch(() => null),
      ]);

      const siem = siemRes && siemRes.ok ? await siemRes.json() : null;
      const casesData = casesRes && casesRes.ok ? await casesRes.json() : null;
      const driftData = driftRes && driftRes.ok ? await driftRes.json() : null;

      const casesList = Array.isArray(casesData?.cases) ? casesData.cases : [];
      const openCases = casesList.filter((c: any) => c.status === 'open').length;
      const investigatingCases = casesList.filter((c: any) => c.status === 'investigating').length;
      const criticalCases = casesList.filter(
        (c: any) =>
          (c.status === 'open' || c.status === 'investigating') &&
          String(c.severity || '').toLowerCase() === 'critical'
      ).length;

      const rulesList = Array.isArray(driftData?.rules) ? driftData.rules : [];
      const runsList = Array.isArray(driftData?.runs) ? driftData.runs : [];

      setMetrics({
        openCases,
        investigatingCases,
        criticalCases,
        openSiemAlerts: Number(siem?.openAlertsCount ?? 0),
        correlatedChains: Number(siem?.openCorrelationsCount ?? 0),
        collectorHealthy: Boolean(siem?.udpRunning && siem?.tcpRunning),
        activeDriftRules: rulesList.filter((r: any) => r.enabled).length,
        automatedRoutings: runsList.length,
        unroutedDrifts: Number(driftData?.unroutedOpenDriftCount ?? 0),
      });
    } catch {
      // keep previous metrics on transient poll failures
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadExecutiveMetrics();
    const timer = setInterval(loadExecutiveMetrics, 30000);
    return () => clearInterval(timer);
  }, [loadExecutiveMetrics]);

  const activeIncidentCount = (metrics?.openCases ?? 0) + (metrics?.investigatingCases ?? 0);
  const scopeCount = monitoredAsns.length + monitoredCidrs.length;

  return (
    <section
      data-testid="corporate-executive-strip"
      className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Top Executive Header Row */}
      <div className="px-6 py-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-200/90 dark:border-slate-800/90">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-medium text-slate-700 dark:text-slate-300">
              {corporateProfile.organizationName}
            </span>
            <span aria-hidden="true">·</span>
            <span>{corporateProfile.department}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{corporateProfile.environment}</span>
          </div>
          <h3 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Security Operations Executive Overview
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadExecutiveMetrics}
            disabled={refreshing}
            title="Refresh live operational posture"
            aria-label="Refresh live operational posture"
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
          </button>

          <button
            type="button"
            onClick={() => onNavigateTab('reportgen')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <FileText size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Executive Report</span>
          </button>

          {actionsSlot}
        </div>
      </div>

      {/* 4-Column Single-Elevation Corporate KPI Bar (100% Live Data) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/90 dark:divide-slate-800/90">
        {/* KPI 1: Active SOC Cases */}
        <button
          type="button"
          onClick={() => onNavigateTab('soccases')}
          className="group px-6 py-4 text-left hover:bg-slate-50/90 dark:hover:bg-slate-800/35 transition-colors flex flex-col justify-between gap-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Briefcase size={13} className="text-blue-600 dark:text-blue-400" />
              Active Incident Cases
            </span>
            <ArrowUpRight
              size={14}
              className="text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity"
            />
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {metrics ? activeIncidentCount : '—'}
            </span>
            <span
              className={`text-xs font-mono tabular-nums ${
                (metrics?.criticalCases ?? 0) > 0
                  ? 'text-red-600 dark:text-red-400 font-semibold'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              {metrics
                ? `${metrics.criticalCases} critical · ${metrics.investigatingCases} active`
                : 'Loading...'}
            </span>
          </div>
        </button>

        {/* KPI 2: SIEM Open Alerts */}
        <button
          type="button"
          onClick={() => onNavigateTab('syslogsiem')}
          className="group px-6 py-4 text-left hover:bg-slate-50/90 dark:hover:bg-slate-800/35 transition-colors flex flex-col justify-between gap-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Radio size={13} className="text-blue-600 dark:text-blue-400" />
              SIEM Open Alerts
            </span>
            <ArrowUpRight
              size={14}
              className="text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity"
            />
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span
              className={`text-2xl font-semibold font-mono tabular-nums ${
                (metrics?.openSiemAlerts ?? 0) > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {metrics ? metrics.openSiemAlerts : '—'}
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {metrics
                ? `${metrics.correlatedChains} correlated · ${
                    metrics.collectorHealthy ? 'Collector Nominal' : 'Collector Standby'
                  }`
                : 'Loading...'}
            </span>
          </div>
        </button>

        {/* KPI 3: SOAR Drift Automation */}
        <button
          type="button"
          onClick={() => onNavigateTab('soarhub')}
          className="group px-6 py-4 text-left hover:bg-slate-50/90 dark:hover:bg-slate-800/35 transition-colors flex flex-col justify-between gap-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Zap size={13} className="text-blue-600 dark:text-blue-400" />
              SOAR Routing Rules
            </span>
            <ArrowUpRight
              size={14}
              className="text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity"
            />
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {metrics ? metrics.activeDriftRules : '—'}
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {metrics
                ? `${metrics.automatedRoutings} routed · ${metrics.unroutedDrifts} pending`
                : 'Loading...'}
            </span>
          </div>
        </button>

        {/* KPI 4: Security Monitoring Scope */}
        <button
          type="button"
          onClick={() => onNavigateTab('secmon')}
          className="group px-6 py-4 text-left hover:bg-slate-50/90 dark:hover:bg-slate-800/35 transition-colors flex flex-col justify-between gap-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Activity size={13} className="text-blue-600 dark:text-blue-400" />
              Unacknowledged Threats
            </span>
            <ArrowUpRight
              size={14}
              className="text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity"
            />
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span
              className={`text-2xl font-semibold font-mono tabular-nums ${
                totalUnacknowledgedThreats > 0
                  ? highestUnackSeverity === 'Critical'
                    ? 'text-red-600 dark:text-red-400'
                    : 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {totalUnacknowledgedThreats}
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {isMonitoring && isSseConnected ? 'Stream Active' : 'Standby'} · {scopeCount} scopes
            </span>
          </div>
        </button>
      </div>

      {/* Optional Quick-Launch Strip */}
      {quickLaunchSlot && (
        <div className="px-6 py-3 bg-slate-50/70 dark:bg-[#0d1118] border-t border-slate-200/90 dark:border-slate-800/90">
          {quickLaunchSlot}
        </div>
      )}
    </section>
  );
}
