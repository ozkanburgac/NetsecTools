import React, { useEffect, useState } from 'react';
import { clsx } from 'clsx';
import { Clock, AlertTriangle, CheckCircle2, Flame } from 'lucide-react';

export type SocCaseStatus = 'open' | 'investigating' | 'contained' | 'closed';
export type SocCaseSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type SocCaseNoteType = 'note' | 'status_change' | 'containment' | 'evidence';
export type SocSlaStatus = 'healthy' | 'at_risk' | 'breached' | 'met';
export type SocCaseChecklistPhase =
  | 'identification'
  | 'containment'
  | 'eradication'
  | 'recovery'
  | 'lessons_learned';
export type SocEvidenceArtifactType =
  | 'pcap'
  | 'log_bundle'
  | 'memory_dump'
  | 'file_hash'
  | 'screenshot'
  | 'ioc_snapshot'
  | 'firewall_rule'
  | 'other';
export type SocApprovalActionType = 'close_critical' | 'escalate_critical';
export type SocApprovalStatus = 'pending' | 'approved' | 'rejected';

export interface SocCaseSlaSummary {
  ackTargetMinutes: number;
  resolveTargetMinutes: number;
  ackDeadlineAt: string;
  resolveDeadlineAt: string;
  ackElapsedMinutes: number;
  resolveElapsedMinutes: number;
  ackRemainingMinutes: number;
  resolveRemainingMinutes: number;
  ackStatus: SocSlaStatus;
  resolveStatus: SocSlaStatus;
  overallStatus: SocSlaStatus;
}

export interface SocCaseNote {
  id: string;
  caseId: string;
  author: string;
  noteType: SocCaseNoteType;
  content: string;
  createdAt: string;
}

export interface SocCaseChecklistItem {
  id: string;
  caseId: string;
  phase: SocCaseChecklistPhase;
  title: string;
  completed: boolean;
  completedBy: string | null;
  completedAt: string | null;
  sortOrder: number;
  createdAt: string;
}

export interface SocCaseEvidenceItem {
  id: string;
  caseId: string;
  artifactType: SocEvidenceArtifactType;
  title: string;
  source: string;
  sha256: string;
  notes: string;
  collectedBy: string;
  collectedAt: string;
}

export interface SocCaseApproval {
  id: string;
  caseId: string;
  caseNumber?: string;
  caseTitle?: string;
  caseSeverity?: SocCaseSeverity;
  caseStatus?: SocCaseStatus;
  actionType: SocApprovalActionType;
  status: SocApprovalStatus;
  reason: string;
  requestedBy: string;
  requestedAt: string;
  reviewedBy: string | null;
  reviewNote: string | null;
  reviewedAt: string | null;
}

export interface SocShiftHandoff {
  id: string;
  shiftName: string;
  outgoingAnalyst: string;
  incomingAnalyst: string;
  summaryText: string;
  openCasesCount: number;
  breachedSlaCount: number;
  pendingApprovalsCount: number;
  createdAt: string;
}

export interface SocAnalystWorkload {
  analyst: string;
  openCount: number;
  investigatingCount: number;
  containedCount: number;
  closedCount: number;
  activeCount: number;
  criticalCount: number;
  breachedSlaCount: number;
  atRiskSlaCount: number;
  avgMttdMinutes: number | null;
  avgMttrMinutes: number | null;
}

export interface SocWorkloadResponse {
  slaOverview: {
    totalCases: number;
    activeCases: number;
    breachedCount: number;
    atRiskCount: number;
    healthyCount: number;
    complianceRatePct: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    pendingApprovalsCount: number;
  };
  analysts: SocAnalystWorkload[];
  pendingApprovals: SocCaseApproval[];
  handoffs: SocShiftHandoff[];
}

export interface SocCaseRecord {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  severity: SocCaseSeverity;
  status: SocCaseStatus;
  assignee: string;
  mitreTactic: string;
  sourceType: 'alert' | 'correlation' | 'manual' | 'ioc';
  sourceId: string | null;
  sourceIps: string[];
  affectedHosts: string[];
  tags: string[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  acknowledgedAt: string | null;
  mttdMinutes: number | null;
  closedAt: string | null;
  mttrMinutes: number | null;
  escalationLevel: number;
  escalatedAt: string | null;
  sla: SocCaseSlaSummary;
  noteCount?: number;
  checklistProgress?: { completed: number; total: number };
  evidenceCount?: number;
  pendingApprovalsCount?: number;
  notes?: SocCaseNote[];
  checklist?: SocCaseChecklistItem[];
  evidence?: SocCaseEvidenceItem[];
  approvals?: SocCaseApproval[];
}

export interface SocCorrelationResult {
  caseId: string;
  caseNumber: string;
  indicators: string[];
  siemEvents: Array<{
    id: string;
    receivedAt: string;
    sourceIp: string;
    hostname: string;
    appName: string;
    severityName: string;
    message: string;
    matchedRuleName?: string | null;
  }>;
  driftEvents: Array<{
    id: string;
    target: string;
    targetLabel: string;
    severity: string;
    status: string;
    summary: string;
    detectedAt: string;
    newOpenPorts?: number[];
    newCves?: string[];
  }>;
  iocRecords: Array<{
    id: string;
    indicator: string;
    type: string;
    verdict: string;
    severity: string;
    malwareFamily?: string;
    threatActor?: string;
    summary?: string;
  }>;
  relatedCases: Array<{
    id: string;
    caseNumber: string;
    title: string;
    severity: SocCaseSeverity;
    status: SocCaseStatus;
    assignee: string;
    updatedAt: string;
  }>;
  generatedAt: string;
}

export function formatDurationCompact(totalSeconds: number): string {
  const abs = Math.abs(Math.floor(totalSeconds));
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const secs = abs % 60;
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${String(mins).padStart(2, '0')}m`;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

export function formatMinutesShort(minutes: number | null | undefined): string {
  if (minutes === null || minutes === undefined || Number.isNaN(minutes)) return '—';
  if (minutes < 60) return `${minutes}m`;
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return m > 0 ? `${h}h ${m}m` : `${h}h`;
}

export function useLiveTick(intervalMs = 1000): number {
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return nowMs;
}

export function SocCaseSlaCompactBadge({
  caseRecord,
  nowMs,
}: {
  caseRecord: SocCaseRecord;
  nowMs: number;
}) {
  if (!caseRecord.sla) return null;

  if (caseRecord.status === 'closed') {
    const met = caseRecord.sla.resolveStatus === 'met';
    return (
      <span
        className={clsx(
          'inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono tabular-nums font-medium border whitespace-nowrap',
          met
            ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25'
            : 'bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/25'
        )}
      >
        {met ? <CheckCircle2 size={10} /> : <AlertTriangle size={10} />}
        {met ? 'SLA MET' : 'SLA MISSED'}
      </span>
    );
  }

  // Track MTTD if still unacknowledged (open), otherwise MTTR resolution deadline
  const trackingAck = !caseRecord.acknowledgedAt && caseRecord.status === 'open';
  const deadlineMs = new Date(
    trackingAck ? caseRecord.sla.ackDeadlineAt : caseRecord.sla.resolveDeadlineAt
  ).getTime();
  const targetMinutes = trackingAck
    ? caseRecord.sla.ackTargetMinutes
    : caseRecord.sla.resolveTargetMinutes;
  const remainingSec = Math.round((deadlineMs - nowMs) / 1000);
  const remainingMin = remainingSec / 60;

  let state: SocSlaStatus = 'healthy';
  if (remainingSec <= 0) state = 'breached';
  else if (remainingMin <= Math.max(5, targetMinutes * 0.25)) state = 'at_risk';

  const prefix = trackingAck ? 'MTTD' : 'MTTR';

  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono tabular-nums font-semibold border whitespace-nowrap',
        state === 'breached' &&
          'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/35',
        state === 'at_risk' &&
          'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35',
        state === 'healthy' &&
          'bg-blue-500/10 text-blue-700 dark:text-blue-300 border-blue-500/25'
      )}
      title={`${prefix} SLA target: ${formatMinutesShort(targetMinutes)}`}
    >
      {state === 'breached' ? (
        <Flame size={10} />
      ) : state === 'at_risk' ? (
        <AlertTriangle size={10} />
      ) : (
        <Clock size={10} />
      )}
      {prefix}{' '}
      {remainingSec <= 0
        ? `+${formatDurationCompact(Math.abs(remainingSec))} OVER`
        : formatDurationCompact(remainingSec)}
    </span>
  );
}

export function SocCaseSlaDetailBar({
  caseRecord,
  nowMs,
  onAcknowledge,
  acknowledging,
}: {
  caseRecord: SocCaseRecord;
  nowMs: number;
  onAcknowledge?: () => void;
  acknowledging?: boolean;
}) {
  const { sla } = caseRecord;
  if (!sla) return null;

  const createdMs = new Date(caseRecord.createdAt).getTime();
  const ackDeadlineMs = new Date(sla.ackDeadlineAt).getTime();
  const resolveDeadlineMs = new Date(sla.resolveDeadlineAt).getTime();

  const ackDone = Boolean(caseRecord.acknowledgedAt || caseRecord.status !== 'open');
  const ackRefMs = caseRecord.acknowledgedAt
    ? new Date(caseRecord.acknowledgedAt).getTime()
    : caseRecord.closedAt
    ? new Date(caseRecord.closedAt).getTime()
    : nowMs;
  const ackRemSec = Math.round((ackDeadlineMs - ackRefMs) / 1000);
  const ackPct = Math.min(
    100,
    Math.max(4, Math.round(((ackRefMs - createdMs) / Math.max(1, ackDeadlineMs - createdMs)) * 100))
  );
  const ackBreached = ackRemSec < 0;
  const ackAtRisk = !ackDone && !ackBreached && ackRemSec / 60 <= Math.max(5, sla.ackTargetMinutes * 0.25);

  const resolveDone = caseRecord.status === 'closed';
  const resolveRefMs = caseRecord.closedAt ? new Date(caseRecord.closedAt).getTime() : nowMs;
  const resolveRemSec = Math.round((resolveDeadlineMs - resolveRefMs) / 1000);
  const resolvePct = Math.min(
    100,
    Math.max(
      4,
      Math.round(((resolveRefMs - createdMs) / Math.max(1, resolveDeadlineMs - createdMs)) * 100)
    )
  );
  const resolveBreached = resolveRemSec < 0;
  const resolveAtRisk =
    !resolveDone && !resolveBreached && resolveRemSec / 60 <= Math.max(15, sla.resolveTargetMinutes * 0.25);

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
      {/* MTTD / Acknowledge SLA */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/75 dark:bg-slate-950/60 p-3 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
            <Clock size={12} className="text-blue-500" />
            MTTD Acknowledge SLA ({formatMinutesShort(sla.ackTargetMinutes)})
          </div>
          {!ackDone && onAcknowledge ? (
            <button
              type="button"
              onClick={onAcknowledge}
              disabled={acknowledging}
              className="px-2 py-0.5 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-[10px] font-semibold whitespace-nowrap transition-colors"
            >
              {acknowledging ? 'Acknowledging...' : 'Acknowledge Now'}
            </button>
          ) : (
            <span
              className={clsx(
                'text-[10px] font-mono tabular-nums font-semibold uppercase',
                ackBreached
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              )}
            >
              {ackDone ? `ACK ${formatMinutesShort(caseRecord.mttdMinutes ?? sla.ackElapsedMinutes)}` : 'ACTIVE'}
            </span>
          )}
        </div>
        <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
          <div
            className={clsx(
              'h-full rounded-full transition-[width] duration-300',
              ackBreached
                ? 'bg-red-500'
                : ackAtRisk
                ? 'bg-amber-500'
                : ackDone
                ? 'bg-emerald-500'
                : 'bg-blue-500'
            )}
            style={{ width: `${ackPct}%` }}
          />
        </div>
        <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
          <span className="text-slate-500">
            {ackDone
              ? ackBreached
                ? 'Acknowledged after SLA'
                : 'Acknowledged within SLA'
              : 'Awaiting analyst triage'}
          </span>
          <span
            className={clsx(
              'font-semibold',
              ackBreached
                ? 'text-red-600 dark:text-red-400'
                : ackAtRisk
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-slate-700 dark:text-slate-300'
            )}
          >
            {ackDone
              ? ackBreached
                ? `+${formatDurationCompact(Math.abs(ackRemSec))} over`
                : 'MET'
              : ackBreached
              ? `BREACHED +${formatDurationCompact(Math.abs(ackRemSec))}`
              : `${formatDurationCompact(ackRemSec)} left`}
          </span>
        </div>
      </div>

      {/* MTTR / Resolution SLA */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/75 dark:bg-slate-950/60 p-3 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
            <Clock size={12} className="text-indigo-500" />
            MTTR Resolution SLA ({formatMinutesShort(sla.resolveTargetMinutes)})
          </div>
          <span
            className={clsx(
              'text-[10px] font-mono tabular-nums font-semibold uppercase',
              resolveBreached
                ? 'text-red-600 dark:text-red-400'
                : resolveAtRisk
                ? 'text-amber-600 dark:text-amber-400'
                : resolveDone
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-blue-600 dark:text-blue-400'
            )}
          >
            {resolveDone
              ? `MTTR ${formatMinutesShort(caseRecord.mttrMinutes)}`
              : resolveBreached
              ? 'BREACHED'
              : resolveAtRisk
              ? 'AT RISK'
              : 'ON TRACK'}
          </span>
        </div>
        <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
          <div
            className={clsx(
              'h-full rounded-full transition-[width] duration-300',
              resolveBreached
                ? 'bg-red-500'
                : resolveAtRisk
                ? 'bg-amber-500'
                : resolveDone
                ? 'bg-emerald-500'
                : 'bg-indigo-500'
            )}
            style={{ width: `${resolvePct}%` }}
          />
        </div>
        <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
          <span className="text-slate-500">
            Deadline: {new Date(sla.resolveDeadlineAt).toLocaleString()}
          </span>
          <span
            className={clsx(
              'font-semibold',
              resolveBreached
                ? 'text-red-600 dark:text-red-400'
                : resolveAtRisk
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-slate-700 dark:text-slate-300'
            )}
          >
            {resolveDone
              ? resolveBreached
                ? `+${formatDurationCompact(Math.abs(resolveRemSec))} over`
                : 'MET'
              : resolveBreached
              ? `+${formatDurationCompact(Math.abs(resolveRemSec))} overdue`
              : `${formatDurationCompact(resolveRemSec)} left`}
          </span>
        </div>
      </div>
    </div>
  );
}
