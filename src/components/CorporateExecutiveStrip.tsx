import React, { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import {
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
  FileText,
  ChevronDown,
  ChevronUp,
  MoreHorizontal,
  Repeat,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { useTenant } from '../context/TenantContext';
import type { CorporateProfile } from '../hooks/useWorkspaceNavigation';
import ExecutiveBriefingModal from './ExecutiveBriefingModal';
import ExecutiveBriefingCronDropdown from './ExecutiveBriefingCronDropdown';
import HybridGuardrailCenterModal from './HybridGuardrailCenterModal';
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
  showSlaBanner?: boolean;
  showQuickLaunch?: boolean;
  onNavigateTab: (tabId: string) => void;
  onOpenScheduler?: () => void;
  actionsSlot: React.ReactNode;
  quickActionsTriggerSlot?: React.ReactNode;
  quickLaunchSlot?: React.ReactNode;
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
    const warnThresholdMin =
      mode === 'mttd' ? Math.max(5, targetMinutes * 0.25) : Math.max(15, targetMinutes * 0.25);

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
  showSlaBanner = false,
  showQuickLaunch = false,
  onNavigateTab,
  onOpenScheduler,
  actionsSlot,
  quickActionsTriggerSlot,
  quickLaunchSlot,
}: CorporateExecutiveStripProps) {
  const prefersReducedMotion = useReducedMotion();
  const nowMs = useLiveTick(1000);
  const { selectedTenant, selectedTenantId } = useTenant();
  const {
    isMonitoring,
    isSseConnected,
    totalUnacknowledgedThreats,
    highestUnackSeverity,
    monitoredAsns,
    monitoredCidrs,
  } = useSecurityMonitor();

  const [metrics, setMetrics] = useState<ExecutiveMetrics | null>(null);
  const [tenantSnapshot, setTenantSnapshot] = useState<{
    cmdbAssets: number;
    basCoveragePct: number;
    openFindings: number;
    canaryHits: number;
  } | null>(null);
  const [enabledJobsCount, setEnabledJobsCount] = useState<number>(0);
  const [refreshing, setRefreshing] = useState(false);
  const [isBriefingModalOpen, setIsBriefingModalOpen] = useState(false);
  const [isGuardrailModalOpen, setIsGuardrailModalOpen] = useState(false);
  const [killSwitchActive, setKillSwitchActive] = useState(false);
  const [slaManuallyExpanded, setSlaManuallyExpanded] = useState(false);
  const [opsMenuOpen, setOpsMenuOpen] = useState(false);
  const opsMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!opsMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (opsMenuRef.current && !opsMenuRef.current.contains(e.target as Node)) {
        setOpsMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpsMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [opsMenuOpen]);

  const loadExecutiveMetrics = useCallback(async () => {
    setRefreshing(true);
    try {
      const tenantQuery = selectedTenantId !== 'all' ? `?tenantId=${encodeURIComponent(selectedTenantId)}` : '';
      const [siemRes, casesRes, driftRes, complianceRes, briefRes, guardRes, jobsRes, portalRes] = await Promise.all([
        fetch('/api/siem/syslog/status').catch(() => null),
        fetch('/api/soc/cases').catch(() => null),
        fetch('/api/soar/drift-rules').catch(() => null),
        fetch('/api/compliance/posture').catch(() => null),
        fetch('/api/briefings/schedules').catch(() => null),
        fetch('/api/hybrid/guardrails').catch(() => null),
        fetch(`/api/hybrid/jobs${tenantQuery}`).catch(() => null),
        selectedTenantId !== 'all'
          ? fetch(`/api/tenants/${encodeURIComponent(selectedTenantId)}/portal`).catch(() => null)
          : Promise.resolve(null),
      ]);
      if (guardRes && guardRes.ok) {
        const gData = await guardRes.json();
        setKillSwitchActive(Boolean(gData?.killSwitchActive));
      }
      if (jobsRes && jobsRes.ok) {
        const jData = await jobsRes.json();
        setEnabledJobsCount(Number(jData?.summary?.enabledJobs ?? 0));
      }
      if (portalRes && portalRes.ok) {
        const pData = await portalRes.json();
        setTenantSnapshot({
          cmdbAssets: Number(pData?.kpis?.cmdbAssets ?? 0),
          basCoveragePct: Number(pData?.kpis?.basCoveragePct ?? 100),
          openFindings: Number(pData?.kpis?.openFindings ?? 0),
          canaryHits: Number(pData?.kpis?.canaryHits ?? 0),
        });
      } else {
        setTenantSnapshot(null);
      }

      const siem = siemRes && siemRes.ok ? await siemRes.json() : null;
      const casesData = casesRes && casesRes.ok ? await casesRes.json() : null;
      const driftData = driftRes && driftRes.ok ? await driftRes.json() : null;
      const complianceData = complianceRes && complianceRes.ok ? await complianceRes.json() : null;
      const briefData = briefRes && briefRes.ok ? await briefRes.json() : null;
      const schedulesList = Array.isArray(briefData?.schedules) ? briefData.schedules : [];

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
  }, [selectedTenantId]);

  useEffect(() => {
    loadExecutiveMetrics();
    const timer = setInterval(loadExecutiveMetrics, 30000);
    return () => clearInterval(timer);
  }, [loadExecutiveMetrics]);

  const mttdLive = useMemo(
    () => evaluateLiveTimer(metrics?.activeCases || [], 'mttd', nowMs),
    [metrics?.activeCases, nowMs]
  );

  const mttrLive = useMemo(
    () => evaluateLiveTimer(metrics?.activeCases || [], 'mttr', nowMs),
    [metrics?.activeCases, nowMs]
  );

  const hasUrgentSla =
    mttdLive.status === 'breached' ||
    mttdLive.status === 'at_risk' ||
    mttrLive.status === 'breached' ||
    mttrLive.status === 'at_risk';

  const isSlaExpanded = showSlaBanner || slaManuallyExpanded || hasUrgentSla;

  const activeIncidentCount =
    (metrics?.openCases ?? 0) + (metrics?.investigatingCases ?? 0) + (metrics?.containedCases ?? 0);
  const scopeCount = monitoredAsns.length + monitoredCidrs.length;

  const kpiCards = [
    {
      id: 'soccases',
      label: 'Active Cases',
      value: metrics ? activeIncidentCount : '—',
      valueClass: 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.criticalCases} critical · ${metrics.investigatingCases} active`
        : 'Syncing...',
      subtextClass:
        (metrics?.criticalCases ?? 0) > 0
          ? 'text-red-600 dark:text-red-400 font-medium'
          : 'text-slate-500 dark:text-slate-400',
    },
    {
      id: 'syslogsiem',
      label: 'SIEM Alerts',
      value: metrics ? metrics.openSiemAlerts : '—',
      valueClass:
        (metrics?.openSiemAlerts ?? 0) > 0
          ? 'text-red-600 dark:text-red-400'
          : 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.correlatedChains} correlated · ${
            metrics.collectorHealthy ? 'Collector online' : 'Collector standby'
          }`
        : 'Syncing...',
      subtextClass: 'text-slate-500 dark:text-slate-400',
    },
    {
      id: 'compliance',
      label: 'Compliance Posture',
      value:
        metrics?.complianceScorePct !== null && metrics?.complianceScorePct !== undefined
          ? `${metrics.complianceScorePct}%`
          : '—',
      valueClass:
        metrics?.complianceScorePct !== null && metrics?.complianceScorePct !== undefined
          ? metrics.complianceScorePct >= 82
            ? 'text-emerald-600 dark:text-emerald-400'
            : metrics.complianceScorePct >= 65
            ? 'text-amber-600 dark:text-amber-400'
            : 'text-red-600 dark:text-red-400'
          : 'text-slate-900 dark:text-slate-100',
      subtext: metrics
        ? `${metrics.activeDriftRules} SOAR rules · ${metrics.activeBriefingSchedules} briefings`
        : 'Syncing...',
      subtextClass: 'text-slate-500 dark:text-slate-400',
    },
    {
      id: 'secmon',
      label: 'Unacknowledged Threats',
      value: totalUnacknowledgedThreats,
      valueClass:
        totalUnacknowledgedThreats > 0
          ? highestUnackSeverity === 'Critical'
            ? 'text-red-600 dark:text-red-400'
            : 'text-amber-600 dark:text-amber-400'
          : 'text-emerald-600 dark:text-emerald-400',
      subtext: `${isMonitoring && isSseConnected ? 'Stream active' : 'Standby'} · ${scopeCount} scopes`,
      subtextClass: 'text-slate-500 dark:text-slate-400',
    },
  ];

  const slaPanels = [
    {
      key: 'mttd',
      title: 'MTTD Response SLA',
      icon: Timer,
      live: mttdLive,
      avgMinutes: metrics?.avgMttdMinutes ?? null,
      avgLabel: 'Avg MTTD',
      policyHint: 'Critical 15m · High 30m',
      nominalText: 'All incidents acknowledged within SLA',
      countdownSuffix: 'to acknowledge',
    },
    {
      key: 'mttr',
      title: 'MTTR Resolution SLA',
      icon: Clock,
      live: mttrLive,
      avgMinutes: metrics?.avgMttrMinutes ?? null,
      avgLabel: 'Avg MTTR',
      policyHint: 'Critical 4h · High 8h',
      nominalText: 'Zero overdue resolution timers',
      countdownSuffix: 'to resolve',
    },
  ];

  return (
    <section
      data-testid="corporate-executive-strip"
      className="ui-surface-card overflow-visible"
    >
      {/* Calm Minimalist Header Row */}
      <div className="px-6 py-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-200/70 dark:border-slate-800/80">
        <div className="space-y-1 min-w-0">
          <h3 className="text-lg sm:text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {selectedTenant ? selectedTenant.name : 'Security Overview'}
          </h3>
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 flex-wrap">
            <span>{selectedTenant ? selectedTenant.slaTier : corporateProfile.organizationName}</span>
            <span aria-hidden="true">·</span>
            <span>{selectedTenant ? selectedTenant.environment : corporateProfile.environment}</span>
            {tenantSnapshot && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {tenantSnapshot.cmdbAssets} assets · {tenantSnapshot.basCoveragePct}% BAS · {tenantSnapshot.openFindings} findings
                </span>
              </>
            )}
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={loadExecutiveMetrics}
              disabled={refreshing}
              className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
            >
              <RefreshCw size={11} className={refreshing ? 'animate-spin' : ''} />
              <span>{refreshing ? 'Refreshing' : 'Live'}</span>
            </button>
          </div>
        </div>

        {/* Focused Action Cluster: Only critical state + Clean Operations Menu + Layout Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {killSwitchActive && (
            <button
              type="button"
              data-testid="executive-guardrails-trigger"
              onClick={() => setIsGuardrailModalOpen(true)}
              className="px-3 py-1.5 ui-radius-sm bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <OctagonAlert size={13} />
              <span>Kill-Switch Active</span>
            </button>
          )}

          {/* Consolidated Operations Dropdown (Guardrails, Briefings, Compliance, Quick Actions) */}
          <div ref={opsMenuRef} className="relative">
            <button
              type="button"
              onClick={() => setOpsMenuOpen((v) => !v)}
              className="px-3 py-1.5 ui-radius-sm border border-slate-200/90 dark:border-slate-800 bg-transparent hover:bg-slate-100/80 dark:hover:bg-slate-800/60 text-slate-700 dark:text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <MoreHorizontal size={14} />
              <span>Operations</span>
              <ChevronDown size={12} className="opacity-65" />
            </button>

            {opsMenuOpen && (
              <div className="absolute right-0 top-full mt-1.5 z-40 w-64 ui-surface-card shadow-xl p-1.5 space-y-0.5 text-xs">
                {onOpenScheduler && (
                  <button
                    type="button"
                    data-testid="executive-scheduler-trigger"
                    onClick={() => {
                      setOpsMenuOpen(false);
                      onOpenScheduler();
                    }}
                    className="w-full px-2.5 py-2 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800/80 text-left flex items-center justify-between gap-2 text-slate-700 dark:text-slate-200 transition-colors"
                  >
                    <span className="flex items-center gap-2">
                      <Repeat size={14} className="ui-accent-text" />
                      <span>Automated Job Scheduler</span>
                    </span>
                    <span className="text-[10px] font-mono tabular-nums text-slate-400">
                      {enabledJobsCount} active
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  data-testid="executive-guardrails-trigger"
                  onClick={() => {
                    setOpsMenuOpen(false);
                    setIsGuardrailModalOpen(true);
                  }}
                  className="w-full px-2.5 py-2 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800/80 text-left flex items-center justify-between gap-2 text-slate-700 dark:text-slate-200 transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <OctagonAlert size={14} className="text-amber-600 dark:text-amber-400" />
                    <span>Guardrails &amp; Kill-Switch</span>
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">
                    {killSwitchActive ? 'ACTIVE' : 'Armed'}
                  </span>
                </button>

                <button
                  type="button"
                  data-testid="executive-briefing-trigger"
                  onClick={() => {
                    setOpsMenuOpen(false);
                    setIsBriefingModalOpen(true);
                  }}
                  className="w-full px-2.5 py-2 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800/80 text-left flex items-center justify-between gap-2 text-slate-700 dark:text-slate-200 transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <CalendarClock size={14} className="ui-accent-text" />
                    <span>Executive PDF Briefings</span>
                  </span>
                  {metrics && metrics.activeBriefingSchedules > 0 && (
                    <span className="text-[10px] font-mono tabular-nums text-slate-400">
                      {metrics.activeBriefingSchedules} active
                    </span>
                  )}
                </button>

                <button
                  type="button"
                  data-testid="executive-compliance-button"
                  onClick={() => {
                    setOpsMenuOpen(false);
                    onNavigateTab('compliance');
                  }}
                  className="w-full px-2.5 py-2 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800/80 text-left flex items-center justify-between gap-2 text-slate-700 dark:text-slate-200 transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <ShieldCheck size={14} className="text-emerald-600 dark:text-emerald-400" />
                    <span>Compliance Center</span>
                  </span>
                  <span className="text-[10px] font-mono tabular-nums text-slate-400">
                    {metrics?.complianceScorePct != null ? `${metrics.complianceScorePct}%` : '—'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setOpsMenuOpen(false);
                    onNavigateTab('reportgen');
                  }}
                  className="w-full px-2.5 py-2 ui-radius-sm hover:bg-slate-100 dark:hover:bg-slate-800/80 text-left flex items-center gap-2 text-slate-700 dark:text-slate-200 transition-colors"
                >
                  <FileText size={14} className="text-slate-400" />
                  <span>Pentest Report Generator</span>
                </button>

                <div className="my-1 border-t border-slate-200/70 dark:border-slate-800" />

                <div className="px-2 py-1.5 flex items-center justify-between gap-2">
                  <ExecutiveBriefingCronDropdown
                    organizationName={corporateProfile.organizationName}
                    department={corporateProfile.department}
                    onSchedulesChanged={(activeCount) =>
                      setMetrics((prev) =>
                        prev ? { ...prev, activeBriefingSchedules: activeCount } : prev
                      )
                    }
                    onOpenFullModal={() => {
                      setOpsMenuOpen(false);
                      setIsBriefingModalOpen(true);
                    }}
                  />
                </div>

                {quickActionsTriggerSlot && (
                  <div className="px-2 py-1 border-t border-slate-200/70 dark:border-slate-800">
                    {quickActionsTriggerSlot}
                  </div>
                )}
              </div>
            )}
          </div>

          {actionsSlot}
        </div>
      </div>

      {/* 4-Column Flat Single-Elevation KPI Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/70 dark:divide-slate-800/80">
        {kpiCards.map((card, index) => (
          <motion.button
            key={card.id}
            type="button"
            onClick={() => onNavigateTab(card.id)}
            initial={prefersReducedMotion ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{
              duration: prefersReducedMotion ? 0 : 0.24,
              delay: prefersReducedMotion ? 0 : index * 0.04,
              ease: KPI_EASE,
            }}
            className="group px-6 py-5 text-left hover:bg-slate-50/70 dark:hover:bg-slate-800/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500/50 transition-colors duration-150 flex flex-col justify-between gap-2.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400 group-hover:text-slate-900 dark:group-hover:text-slate-200 transition-colors">
                {card.label}
              </span>
              <ArrowUpRight
                size={13}
                className="text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity duration-150"
              />
            </div>

            <div className="space-y-1">
              <div className={`text-2xl font-semibold font-mono tabular-nums tracking-tight ${card.valueClass}`}>
                {card.value}
              </div>
              <div className={`text-xs truncate ${card.subtextClass}`}>
                {card.subtext}
              </div>
            </div>
          </motion.button>
        ))}
      </div>

      {/* Progressive Disclosure SLA Strip */}
      {!isSlaExpanded ? (
        <div
          data-testid="executive-sla-timers"
          className="px-6 py-2.5 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400"
        >
          <div className="flex items-center gap-2 min-w-0 flex-wrap">
            <CheckCircle2 size={13} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
            <span className="text-slate-700 dark:text-slate-300 font-medium">SLA Nominal</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              MTTD {formatMinutesShort(metrics?.avgMttdMinutes ?? null)}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              MTTR {formatMinutesShort(metrics?.avgMttrMinutes ?? null)}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setSlaManuallyExpanded(true)}
            className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0"
          >
            <span>SLA timers</span>
            <ChevronDown size={13} />
          </button>
        </div>
      ) : (
        <div
          data-testid="executive-sla-timers"
          className="border-t border-slate-200/70 dark:border-slate-800/80"
        >
          <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/70 dark:divide-slate-800/80">
            {slaPanels.map((panel) => {
              const Icon = panel.icon;
              const { live } = panel;
              const isBreached = live.status === 'breached';
              const isAtRisk = live.status === 'at_risk';
              const isNominal = !live.urgentCase;

              const statusColor = isBreached
                ? 'text-red-600 dark:text-red-400'
                : isAtRisk
                ? 'text-amber-600 dark:text-amber-400'
                : isNominal
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'ui-accent-text';

              const barColor = isBreached
                ? 'bg-red-500'
                : isAtRisk
                ? 'bg-amber-500'
                : isNominal
                ? 'bg-emerald-500'
                : 'bg-blue-500';

              return (
                <button
                  key={panel.key}
                  type="button"
                  onClick={() => onNavigateTab('soccases')}
                  className="px-6 py-3.5 text-left hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors space-y-2"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <Icon size={13} className={statusColor} />
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {panel.title}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                      <span className={`font-medium inline-flex items-center gap-1 ${statusColor}`}>
                        {isBreached ? (
                          <Flame size={11} />
                        ) : isAtRisk ? (
                          <AlertTriangle size={11} />
                        ) : (
                          <CheckCircle2 size={11} />
                        )}
                        {isBreached
                          ? `${live.breachedCount} breached`
                          : isAtRisk
                          ? `${live.atRiskCount} at risk`
                          : isNominal
                          ? 'Nominal'
                          : `${live.trackedCount} tracked`}
                      </span>
                    </div>
                    <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                      {panel.avgLabel} {formatMinutesShort(panel.avgMinutes)}
                    </span>
                  </div>

                  <div className="flex items-baseline justify-between gap-3">
                    {live.urgentCase && live.remainingSec !== null ? (
                      <>
                        <span className={`text-base font-semibold font-mono tabular-nums ${statusColor}`}>
                          {live.remainingSec <= 0
                            ? `+${formatDurationCompact(Math.abs(live.remainingSec))} over`
                            : `${formatDurationCompact(live.remainingSec)} ${panel.countdownSuffix}`}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[220px]">
                          {live.urgentCase.caseNumber} · {live.urgentCase.title}
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          {metrics ? panel.nominalText : 'Syncing deadlines...'}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">
                          {panel.policyHint}
                        </span>
                      </>
                    )}
                  </div>

                  <div className="h-1 rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-[width] duration-300 ${barColor}`}
                      style={{ width: `${isNominal ? 100 : live.progressPct}%`, opacity: isNominal ? 0.35 : 1 }}
                    />
                  </div>
                </button>
              );
            })}
          </div>

          {!showSlaBanner && !hasUrgentSla && (
            <div className="px-6 py-1.5 border-t border-slate-200/60 dark:border-slate-800/60 flex justify-end">
              <button
                type="button"
                onClick={() => setSlaManuallyExpanded(false)}
                className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                <span>Collapse timers</span>
                <ChevronUp size={12} />
              </button>
            </div>
          )}
        </div>
      )}

      {/* Optional Quick-Launch Strip (User-configurable in Design Studio) */}
      {showQuickLaunch && quickLaunchSlot && (
        <div className="px-6 py-3 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-4 flex-wrap">
          {quickLaunchSlot}
        </div>
      )}

      {/* Scheduled Executive PDF Briefing Generator Modal */}
      <ExecutiveBriefingModal
        isOpen={isBriefingModalOpen}
        organizationName={corporateProfile.organizationName}
        department={corporateProfile.department}
        onClose={() => setIsBriefingModalOpen(false)}
        onSchedulesChanged={(activeCount) =>
          setMetrics((prev) => (prev ? { ...prev, activeBriefingSchedules: activeCount } : prev))
        }
        onOpenComplianceCenter={() => onNavigateTab('compliance')}
      />

      {/* Hybrid Scope Guardrails, Kill-Switch & Pentest-to-SIEM Control Center */}
      <HybridGuardrailCenterModal
        isOpen={isGuardrailModalOpen}
        onClose={() => setIsGuardrailModalOpen(false)}
        onKillSwitchChanged={(active) => setKillSwitchActive(active)}
      />
    </section>
  );
}
