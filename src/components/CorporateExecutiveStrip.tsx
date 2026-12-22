import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import {
  Briefcase,
  Radio,
  Zap,
  Activity,
  FileText,
  ArrowUpRight,
  RefreshCw,
  Clock,
  Flame,
  AlertTriangle,
  CheckCircle2,
  Timer,
  ShieldCheck,
  CalendarClock,
  OctagonAlert,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import type { CorporateProfile } from '../hooks/useWorkspaceNavigation';
import ExecutiveBriefingModal from './ExecutiveBriefingModal';
import ExecutiveBriefingCronDropdown, {
  type CronBriefingSchedule,
} from './ExecutiveBriefingCronDropdown';
import {
  useLiveTick,
  formatDurationCompact,
  formatMinutesShort,
  type SocCaseRecord,
  type SocSlaStatus,
} from './SocCaseSlaBadge';

interface ExecutiveMetrics {
  openCases: number;
  investigatingCases: number;
  containedCases: number;
  criticalCases: number;
  avgMttdMinutes: number | null;
  avgMttrMinutes: number | null;
  pendingApprovalsCount: number;
  activeCases: SocCaseRecord[];
  openSiemAlerts: number;
  correlatedChains: number;
  collectorHealthy: boolean;
  activeDriftRules: number;
  automatedRoutings: number;
  unroutedDrifts: number;
  complianceScorePct: number | null;
  complianceGrade: string | null;
  complianceFailCount: number;
  auditChainValid: boolean;
  activeBriefingSchedules: number;
}

interface CorporateExecutiveStripProps {
  corporateProfile: CorporateProfile;
  onNavigateTab: (tabId: string) => void;
  actionsSlot: React.ReactNode;
  quickLaunchSlot?: React.ReactNode;
  onOpenGuardrails?: () => void;
  killSwitchActive?: boolean;
}

const KPI_EASE: [number, number, number, number] = [0.16, 1, 0.3, 1];

interface LiveSlaSnapshot {
  urgentCase: SocCaseRecord | null;
  remainingSec: number | null;
  progressPct: number;
  status: SocSlaStatus;
  breachedCount: number;
  atRiskCount: number;
  trackedCount: number;
  targetMinutes: number | null;
}

function evaluateLiveTimer(
  cases: SocCaseRecord[],
  mode: 'mttd' | 'mttr',
  nowMs: number
): LiveSlaSnapshot {
  const candidates = cases.filter((c) => {
    if (!c.sla || c.status === 'closed') return false;
    if (mode === 'mttd') {
      return !c.acknowledgedAt && c.status === 'open';
    }
    return true;
  });

  if (candidates.length === 0) {
    return {
      urgentCase: null,
      remainingSec: null,
      progressPct: 0,
      status: 'met',
      breachedCount: 0,
      atRiskCount: 0,
      trackedCount: 0,
      targetMinutes: null,
    };
  }

  let breachedCount = 0;
  let atRiskCount = 0;

  const scored = candidates.map((c) => {
    const deadlineIso = mode === 'mttd' ? c.sla.ackDeadlineAt : c.sla.resolveDeadlineAt;
    const targetMinutes = mode === 'mttd' ? c.sla.ackTargetMinutes : c.sla.resolveTargetMinutes;
    const deadlineMs = new Date(deadlineIso).getTime();
    const createdMs = new Date(c.createdAt).getTime();
    const remainingSec = Math.round((deadlineMs - nowMs) / 1000);
    const warnThresholdMin = mode === 'mttd' ? Math.max(5, targetMinutes * 0.25) : Math.max(15, targetMinutes * 0.25);

    let status: SocSlaStatus = 'healthy';
    if (remainingSec <= 0) {
      status = 'breached';
      breachedCount++;
    } else if (remainingSec / 60 <= warnThresholdMin) {
      status = 'at_risk';
      atRiskCount++;
    }

    const totalWindowMs = Math.max(1, deadlineMs - createdMs);
    const elapsedMs = Math.max(0, nowMs - createdMs);
    const progressPct = Math.min(100, Math.max(4, Math.round((elapsedMs / totalWindowMs) * 100)));

    return {
      caseRecord: c,
      remainingSec,
      progressPct,
      status,
      targetMinutes,
      isCritical: c.severity === 'Critical',
    };
  });

  // Prioritize breached/most urgent remaining time, with Critical severity as tiebreaker
  scored.sort((a, b) => {
    if (a.remainingSec !== b.remainingSec) return a.remainingSec - b.remainingSec;
    return Number(b.isCritical) - Number(a.isCritical);
  });

  const top = scored[0];
  return {
    urgentCase: top.caseRecord,
    remainingSec: top.remainingSec,
    progressPct: top.progressPct,
    status: top.status,
    breachedCount,
    atRiskCount,
    trackedCount: candidates.length,
    targetMinutes: top.targetMinutes,
  };
}

export default function CorporateExecutiveStrip({
  corporateProfile,
  onNavigateTab,
  actionsSlot,
  quickLaunchSlot,
  onOpenGuardrails,
  killSwitchActive = false,
}: CorporateExecutiveStripProps) {
  const prefersReducedMotion = useReducedMotion();
  const nowMs = useLiveTick(1000);
  const {
    isMonitoring,
    isSseConnected,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    monitoredAsns,
    monitoredCidrs,
  } = useSecurityMonitor();

  const [metrics, setMetrics] = useState<ExecutiveMetrics | null>(null);
  const [briefingSchedules, setBriefingSchedules] = useState<CronBriefingSchedule[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [isBriefingModalOpen, setIsBriefingModalOpen] = useState(false);

  const loadExecutiveMetrics = useCallback(async () => {
    setRefreshing(true);
    try {
      const [siemRes, casesRes, driftRes, complianceRes, briefRes] = await Promise.all([
        fetch('/api/siem/syslog/status').catch(() => null),
        fetch('/api/soc/cases').catch(() => null),
        fetch('/api/soar/drift-rules').catch(() => null),
        fetch('/api/compliance/posture').catch(() => null),
        fetch('/api/briefings/schedules').catch(() => null),
      ]);

      const siem = siemRes && siemRes.ok ? await siemRes.json() : null;
      const casesData = casesRes && casesRes.ok ? await casesRes.json() : null;
      const driftData = driftRes && driftRes.ok ? await driftRes.json() : null;
      const complianceData = complianceRes && complianceRes.ok ? await complianceRes.json() : null;
      const briefData = briefRes && briefRes.ok ? await briefRes.json() : null;
      const schedulesList: CronBriefingSchedule[] = Array.isArray(briefData?.schedules)
        ? briefData.schedules
        : [];
      setBriefingSchedules(schedulesList);

      const casesList: SocCaseRecord[] = Array.isArray(casesData?.cases) ? casesData.cases : [];
      const activeCases = casesList.filter((c) => c.status !== 'closed');
      const openCases = casesList.filter((c) => c.status === 'open').length;
      const investigatingCases = casesList.filter((c) => c.status === 'investigating').length;
      const containedCases = casesList.filter((c) => c.status === 'contained').length;
      const criticalCases = activeCases.filter(
        (c) => String(c.severity || '').toLowerCase() === 'critical'
      ).length;

      const rulesList = Array.isArray(driftData?.rules) ? driftData.rules : [];
      const runsList = Array.isArray(driftData?.runs) ? driftData.runs : [];

      setMetrics({
        openCases,
        investigatingCases,
        containedCases,
        criticalCases,
        avgMttdMinutes:
          typeof casesData?.stats?.avgMttdMinutes === 'number'
            ? casesData.stats.avgMttdMinutes
            : null,
        avgMttrMinutes:
          typeof casesData?.stats?.avgMttrMinutes === 'number'
            ? casesData.stats.avgMttrMinutes
            : null,
        pendingApprovalsCount: Number(casesData?.stats?.pendingApprovalsCount ?? 0),
        activeCases,
        openSiemAlerts: Number(siem?.openAlertsCount ?? 0),
        correlatedChains: Number(siem?.openCorrelationsCount ?? 0),
        collectorHealthy: Boolean(siem?.udpRunning && siem?.tcpRunning),
        activeDriftRules: rulesList.filter((r: any) => r.enabled).length,
        automatedRoutings: runsList.length,
        unroutedDrifts: Number(driftData?.unroutedOpenDriftCount ?? 0),
        complianceScorePct:
          typeof complianceData?.overallScorePct === 'number'
            ? complianceData.overallScorePct
            : null,
        complianceGrade: complianceData?.readinessGrade || null,
        complianceFailCount: Number(complianceData?.failCount ?? 0),
        auditChainValid: complianceData?.telemetrySummary?.auditChainValid !== false,
        activeBriefingSchedules: schedulesList.filter((s: any) => s.enabled).length,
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

  const handleSchedulesUpdated = useCallback((nextSchedules: CronBriefingSchedule[]) => {
    setBriefingSchedules(nextSchedules);
    const activeCount = nextSchedules.filter((s) => s.enabled).length;
    setMetrics((prev) => (prev ? { ...prev, activeBriefingSchedules: activeCount } : prev));
  }, []);

  const mttdLive = useMemo(
    () => evaluateLiveTimer(metrics?.activeCases || [], 'mttd', nowMs),
    [metrics?.activeCases, nowMs]
  );

  const mttrLive = useMemo(
    () => evaluateLiveTimer(metrics?.activeCases || [], 'mttr', nowMs),
    [metrics?.activeCases, nowMs]
  );

  const activeIncidentCount =
    (metrics?.openCases ?? 0) + (metrics?.investigatingCases ?? 0) + (metrics?.containedCases ?? 0);
  const scopeCount = monitoredAsns.length + monitoredCidrs.length;

  const kpiCards = [
    {
      id: 'soccases',
      label: 'Active Incident Cases',
      icon: Briefcase,
      value: metrics ? activeIncidentCount : '—',
      valueClass: 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.criticalCases} critical · ${metrics.investigatingCases} active`
        : 'Loading...',
      subtextClass:
        (metrics?.criticalCases ?? 0) > 0
          ? 'text-red-600 dark:text-red-400 font-semibold'
          : 'text-slate-500 dark:text-slate-400',
      accentClass:
        (metrics?.criticalCases ?? 0) > 0 ? 'bg-red-500 dark:bg-red-400' : 'bg-blue-600 dark:bg-blue-400',
    },
    {
      id: 'syslogsiem',
      label: 'SIEM Open Alerts',
      icon: Radio,
      value: metrics ? metrics.openSiemAlerts : '—',
      valueClass:
        (metrics?.openSiemAlerts ?? 0) > 0
          ? 'text-red-600 dark:text-red-400'
          : 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.correlatedChains} correlated · ${
            metrics.collectorHealthy ? 'Collector Nominal' : 'Collector Standby'
          }`
        : 'Loading...',
      subtextClass: 'text-slate-500 dark:text-slate-400',
      accentClass:
        (metrics?.openSiemAlerts ?? 0) > 0 ? 'bg-red-500 dark:bg-red-400' : 'bg-blue-600 dark:bg-blue-400',
    },
    {
      id: 'soarhub',
      label: 'SOAR Routing Rules',
      icon: Zap,
      value: metrics ? metrics.activeDriftRules : '—',
      valueClass: 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.automatedRoutings} routed · ${metrics.unroutedDrifts} pending`
        : 'Loading...',
      subtextClass: 'text-slate-500 dark:text-slate-400',
      accentClass: 'bg-blue-600 dark:bg-blue-400',
    },
    {
      id: 'secmon',
      label: 'Unacknowledged Threats',
      icon: Activity,
      value: totalUnacknowledgedThreats,
      valueClass:
        totalUnacknowledgedThreats > 0
          ? highestUnackSeverity === 'Critical'
            ? 'text-red-600 dark:text-red-400'
            : 'text-amber-600 dark:text-amber-400'
          : 'text-emerald-600 dark:text-emerald-400',
      subtext: `${isMonitoring && isSseConnected ? 'Stream Active' : 'Standby'} · ${scopeCount} scopes`,
      subtextClass: 'text-slate-500 dark:text-slate-400',
      accentClass:
        totalUnacknowledgedThreats > 0
          ? highestUnackSeverity === 'Critical'
            ? 'bg-red-500 dark:bg-red-400'
            : 'bg-amber-500 dark:bg-amber-400'
          : 'bg-emerald-500 dark:bg-emerald-400',
    },
  ];

  const slaPanels = [
    {
      key: 'mttd',
      title: 'Live MTTD SLA Breach Timer',
      subtitle: 'Mean Time to Detect & Acknowledge',
      icon: Timer,
      live: mttdLive,
      avgMinutes: metrics?.avgMttdMinutes ?? null,
      avgLabel: 'Avg MTTD',
      policyHint: 'Critical 15m · High 30m',
      nominalText: 'All active incidents acknowledged within SLA',
      countdownSuffix: 'to acknowledge',
    },
    {
      key: 'mttr',
      title: 'Live MTTR SLA Breach Timer',
      subtitle: 'Mean Time to Contain & Resolve',
      icon: Clock,
      live: mttrLive,
      avgMinutes: metrics?.avgMttrMinutes ?? null,
      avgLabel: 'Avg MTTR',
      policyHint: 'Critical 4h · High 8h',
      nominalText: 'Zero unresolved SLA breach timers',
      countdownSuffix: 'to resolve',
    },
  ];

  return (
    <section
      data-testid="corporate-executive-strip"
      className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-visible"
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
            data-testid="executive-compliance-button"
            onClick={() => onNavigateTab('compliance')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <ShieldCheck
              size={14}
              className={
                metrics?.complianceScorePct !== null && metrics?.complianceScorePct !== undefined
                  ? metrics.complianceScorePct >= 82
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : metrics.complianceScorePct >= 65
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-red-600 dark:text-red-400'
                  : 'text-blue-600 dark:text-blue-400'
              }
            />
            <span>
              Compliance{' '}
              <span className="font-mono tabular-nums">
                {metrics?.complianceScorePct !== null && metrics?.complianceScorePct !== undefined
                  ? `${metrics.complianceScorePct}%`
                  : '—'}
              </span>
            </span>
          </button>

          {onOpenGuardrails && (
            <button
              type="button"
              data-testid="executive-guardrails-trigger"
              onClick={onOpenGuardrails}
              className={`px-3 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                killSwitchActive
                  ? 'border-red-500 bg-red-600 text-white hover:bg-red-500'
                  : 'border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200'
              }`}
              title="Open Authorized Scope Guardrails, Global Kill-Switch, Test-to-SIEM & SOAR Controls"
            >
              <OctagonAlert size={14} className={killSwitchActive ? 'text-white' : 'text-amber-600 dark:text-amber-400'} />
              <span>{killSwitchActive ? 'Kill-Switch Active' : 'Guardrails'}</span>
            </button>
          )}

          <ExecutiveBriefingCronDropdown
            organizationName={corporateProfile.organizationName}
            department={corporateProfile.department}
            schedules={briefingSchedules}
            onSchedulesUpdated={handleSchedulesUpdated}
            onOpenFullModal={() => setIsBriefingModalOpen(true)}
          />

          <button
            type="button"
            data-testid="executive-briefing-trigger"
            onClick={() => setIsBriefingModalOpen(true)}
            className="px-3 py-2 rounded-lg border border-blue-500/35 bg-blue-600/10 hover:bg-blue-600/15 text-blue-700 dark:text-blue-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            title="Generate or schedule Executive Compliance & Threat Posture PDF briefings"
          >
            <CalendarClock size={14} className="text-blue-600 dark:text-blue-400" />
            <span>
              PDF Briefing
              {metrics && metrics.activeBriefingSchedules > 0 && (
                <span className="ml-1 font-mono tabular-nums opacity-80">
                  ({metrics.activeBriefingSchedules})
                </span>
              )}
            </span>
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
        {kpiCards.map((card, index) => {
          const Icon = card.icon;
          return (
            <motion.button
              key={card.id}
              type="button"
              onClick={() => onNavigateTab(card.id)}
              initial={prefersReducedMotion ? false : { opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{
                duration: prefersReducedMotion ? 0 : 0.34,
                delay: prefersReducedMotion ? 0 : index * 0.06,
                ease: KPI_EASE,
              }}
              whileTap={prefersReducedMotion ? undefined : { scale: 0.992 }}
              className="group relative px-6 py-4 text-left hover:bg-slate-50/95 dark:hover:bg-slate-800/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500/60 transition-colors duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] flex flex-col justify-between gap-2 overflow-hidden"
            >
              {/* Subtle top accent reveal on hover */}
              <span
                aria-hidden="true"
                className={`pointer-events-none absolute inset-x-0 top-0 h-[2px] origin-left scale-x-0 group-hover:scale-x-100 group-focus-visible:scale-x-100 transition-transform duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] ${card.accentClass}`}
              />

              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400 group-hover:text-slate-800 dark:group-hover:text-slate-200 transition-colors duration-150 flex items-center gap-1.5">
                  <Icon
                    size={13}
                    className="text-blue-600 dark:text-blue-400 transition-transform duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] group-hover:scale-110"
                  />
                  {card.label}
                </span>
                <ArrowUpRight
                  size={14}
                  className="text-blue-600 dark:text-blue-400 opacity-0 -translate-x-1 translate-y-1 group-hover:opacity-100 group-hover:translate-x-0 group-hover:translate-y-0 group-focus-visible:opacity-100 group-focus-visible:translate-x-0 group-focus-visible:translate-y-0 transition-all duration-200 ease-[cubic-bezier(0.16,1,0.3,1)]"
                />
              </div>

              <div className="flex items-baseline justify-between gap-2 transition-transform duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] group-hover:translate-x-0.5">
                <span
                  className={`text-2xl font-semibold font-mono tabular-nums transition-colors duration-200 ${card.valueClass}`}
                >
                  {card.value}
                </span>
                <span className={`text-xs font-mono tabular-nums ${card.subtextClass}`}>
                  {card.subtext}
                </span>
              </div>
            </motion.button>
          );
        })}
      </div>

      {/* Live MTTD & MTTR SLA Breach Timers Band */}
      <div
        data-testid="executive-sla-timers"
        className={`grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/90 dark:divide-slate-800/90 border-t border-slate-200/90 dark:border-slate-800/90 bg-slate-50/45 dark:bg-[#0e131c] ${
          quickLaunchSlot ? '' : 'rounded-b-xl overflow-hidden'
        }`}
      >
        {slaPanels.map((panel, idx) => {
          const Icon = panel.icon;
          const { live } = panel;
          const isBreached = live.status === 'breached';
          const isAtRisk = live.status === 'at_risk';
          const isHealthy = live.status === 'healthy';
          const isNominal = !live.urgentCase;

          const topAccent = isBreached
            ? 'bg-red-500 dark:bg-red-400'
            : isAtRisk
            ? 'bg-amber-500 dark:bg-amber-400'
            : isHealthy
            ? 'bg-blue-600 dark:bg-blue-400'
            : 'bg-emerald-500 dark:bg-emerald-400';

          const barColor = isBreached
            ? 'bg-red-500'
            : isAtRisk
            ? 'bg-amber-500'
            : isHealthy
            ? 'bg-blue-600 dark:bg-blue-500'
            : 'bg-emerald-500';

          const statusTextColor = isBreached
            ? 'text-red-600 dark:text-red-400'
            : isAtRisk
            ? 'text-amber-600 dark:text-amber-400'
            : isHealthy
            ? 'text-blue-600 dark:text-blue-400'
            : 'text-emerald-600 dark:text-emerald-400';

          const statusBadgeClass = isBreached
            ? 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/35'
            : isAtRisk
            ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35'
            : isHealthy
            ? 'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/25'
            : 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25';

          return (
            <motion.button
              key={panel.key}
              type="button"
              onClick={() => onNavigateTab('soccases')}
              initial={prefersReducedMotion ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{
                duration: prefersReducedMotion ? 0 : 0.34,
                delay: prefersReducedMotion ? 0 : 0.24 + idx * 0.06,
                ease: KPI_EASE,
              }}
              whileTap={prefersReducedMotion ? undefined : { scale: 0.995 }}
              className="group relative px-6 py-3.5 text-left hover:bg-slate-100/70 dark:hover:bg-slate-800/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500/60 transition-colors duration-200 space-y-2.5 overflow-hidden"
            >
              <span
                aria-hidden="true"
                className={`pointer-events-none absolute inset-x-0 top-0 h-[2px] origin-left scale-x-0 group-hover:scale-x-100 group-focus-visible:scale-x-100 transition-transform duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] ${topAccent}`}
              />

              {/* Top row: Label + Status tag + Mean metric */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Icon size={14} className={statusTextColor} />
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-100 whitespace-nowrap">
                    {panel.title}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] font-mono uppercase font-semibold whitespace-nowrap ${statusBadgeClass}`}
                  >
                    {isBreached ? (
                      <Flame size={10} />
                    ) : isAtRisk ? (
                      <AlertTriangle size={10} />
                    ) : isNominal ? (
                      <CheckCircle2 size={10} />
                    ) : (
                      <Clock size={10} />
                    )}
                    {isBreached
                      ? `${live.breachedCount} Breached`
                      : isAtRisk
                      ? `${live.atRiskCount} At Risk`
                      : isNominal
                      ? 'Nominal'
                      : `${live.trackedCount} Tracked`}
                  </span>
                </div>

                <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  <span>
                    {panel.avgLabel}:{' '}
                    <strong className="text-slate-800 dark:text-slate-200">
                      {formatMinutesShort(panel.avgMinutes)}
                    </strong>
                  </span>
                  <ArrowUpRight
                    size={13}
                    className="text-blue-600 dark:text-blue-400 opacity-0 -translate-x-1 translate-y-1 group-hover:opacity-100 group-hover:translate-x-0 group-hover:translate-y-0 transition-all duration-200"
                  />
                </div>
              </div>

              {/* Middle row: Live ticking countdown + urgent incident context */}
              <div className="flex flex-wrap items-baseline justify-between gap-3">
                {live.urgentCase && live.remainingSec !== null ? (
                  <>
                    <div className="flex items-baseline gap-2">
                      <span className={`text-lg font-bold font-mono tabular-nums ${statusTextColor}`}>
                        {live.remainingSec <= 0
                          ? `+${formatDurationCompact(Math.abs(live.remainingSec))} OVER`
                          : formatDurationCompact(live.remainingSec)}
                      </span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        {live.remainingSec <= 0 ? 'past SLA breach' : panel.countdownSuffix}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300 truncate max-w-[260px]">
                      <span className="font-semibold text-blue-600 dark:text-blue-400">
                        {live.urgentCase.caseNumber}
                      </span>{' '}
                      <span className="text-slate-400">[{live.urgentCase.severity}]</span>{' '}
                      <span className="font-sans text-slate-600 dark:text-slate-400">
                        {live.urgentCase.title}
                      </span>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="flex items-baseline gap-2">
                      <span className="text-sm font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                        00m 00s OVER
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {metrics ? panel.nominalText : 'Syncing live SLA deadlines...'}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      Policy: {panel.policyHint}
                    </span>
                  </>
                )}
              </div>

              {/* Progress bar */}
              <div className="h-1.5 rounded-full bg-slate-200/90 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-[width] duration-300 ${barColor}`}
                  style={{ width: `${isNominal ? 100 : live.progressPct}%`, opacity: isNominal ? 0.3 : 1 }}
                />
              </div>
            </motion.button>
          );
        })}
      </div>

      {/* Optional Quick-Launch Strip */}
      {quickLaunchSlot && (
        <div className="px-6 py-3 bg-slate-50/70 dark:bg-[#0d1118] border-t border-slate-200/90 dark:border-slate-800/90 rounded-b-xl">
          {quickLaunchSlot}
        </div>
      )}

      {/* Scheduled Executive PDF Briefing Generator Modal */}
      <ExecutiveBriefingModal
        isOpen={isBriefingModalOpen}
        organizationName={corporateProfile.organizationName}
        department={corporateProfile.department}
        onClose={() => setIsBriefingModalOpen(false)}
        onSchedulesChanged={(activeCount, updatedSchedules) => {
          if (updatedSchedules) {
            handleSchedulesUpdated(updatedSchedules);
          } else {
            setMetrics((prev) =>
              prev ? { ...prev, activeBriefingSchedules: activeCount } : prev
            );
          }
        }}
        onOpenComplianceCenter={() => onNavigateTab('compliance')}
      />
    </section>
  );
}

