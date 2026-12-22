import React, { useEffect, useState, useCallback } from 'react';
import { clsx } from 'clsx';
import {
  Users,
  Clock,
  AlertTriangle,
  ShieldCheck,
  FileDown,
  FileJson,
  RefreshCw,
  Send,
  Sparkles,
  Copy,
  Check,
  Loader2,
  ArrowUpRight,
  Flame,
  CheckCircle2,
} from 'lucide-react';
import type { SocCaseRecord, SocWorkloadResponse } from './SocCaseSlaBadge';
import { formatMinutesShort } from './SocCaseSlaBadge';
import {
  exportBoardSocAuditPdf,
  downloadSignedAuditJsonPackage,
} from '../utils/siemPdfReports';

interface SocShiftHandoffPanelProps {
  cases: SocCaseRecord[];
  currentActorName: string;
  authFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  onJumpToCase: (caseId: string, openGovernance?: boolean) => void;
  onRefreshCases: () => void;
  onNotify: (msg: { type: 'success' | 'error'; text: string }) => void;
  onRequireAuth: () => void;
}

export function SocShiftHandoffPanel({
  cases,
  currentActorName,
  authFetch,
  onJumpToCase,
  onRefreshCases,
  onNotify,
  onRequireAuth,
}: SocShiftHandoffPanelProps) {
  const [workload, setWorkload] = useState<SocWorkloadResponse | null>(null);
  const [loading, setLoading] = useState(true);

  // Handoff composer
  const [shiftName, setShiftName] = useState(() => {
    const hr = new Date().getHours();
    const label = hr < 12 ? 'Day Shift (08:00–16:00)' : hr < 20 ? 'Swing Shift (16:00–00:00)' : 'Night Shift (00:00–08:00)';
    return `${new Date().toISOString().slice(0, 10)} · ${label}`;
  });
  const [outgoingAnalyst, setOutgoingAnalyst] = useState(currentActorName || 'SOC Analyst');
  const [incomingAnalyst, setIncomingAnalyst] = useState('Tier-2 Incoming Lead');
  const [summaryText, setSummaryText] = useState('');
  const [savingHandoff, setSavingHandoff] = useState(false);
  const [copiedBrief, setCopiedBrief] = useState(false);

  // Board exports
  const [exportingPackage, setExportingPackage] = useState(false);
  const [lastDigest, setLastDigest] = useState<string | null>(null);
  const [decidingApprovalId, setDecidingApprovalId] = useState<string | null>(null);

  const loadWorkload = useCallback(async () => {
    setLoading(true);
    try {
      const res = await authFetch('/api/soc/workload');
      const data = await res.json();
      if (res.ok) setWorkload(data);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, [authFetch]);

  useEffect(() => {
    loadWorkload();
  }, [loadWorkload]);

  useEffect(() => {
    if (currentActorName) setOutgoingAnalyst(currentActorName);
  }, [currentActorName]);

  const handleAutoDraftBrief = () => {
    const activeCases = cases.filter((c) => c.status !== 'closed');
    const criticalActive = activeCases.filter((c) => c.severity === 'Critical');
    const breachedActive = activeCases.filter((c) => c.sla?.overallStatus === 'breached');
    const pendingApprovals = workload?.pendingApprovals || [];

    const lines: string[] = [
      `SHIFT HANDOFF BRIEF — ${shiftName}`,
      `Outgoing: ${outgoingAnalyst} -> Incoming: ${incomingAnalyst}`,
      `Active Cases: ${activeCases.length} | Critical Active: ${criticalActive.length} | SLA Breached: ${breachedActive.length} | Pending Approvals: ${pendingApprovals.length}`,
      '',
    ];

    if (criticalActive.length > 0) {
      lines.push('PRIORITY CRITICAL INCIDENTS:');
      criticalActive.slice(0, 6).forEach((c) => {
        lines.push(
          `- ${c.caseNumber} [${c.status.toUpperCase()}] ${c.title} (Assignee: ${c.assignee}, SLA: ${c.sla.overallStatus.toUpperCase()})`
        );
      });
      lines.push('');
    }

    if (breachedActive.length > 0) {
      lines.push('SLA BREACH WATCHLIST:');
      breachedActive.slice(0, 6).forEach((c) => {
        lines.push(`- ${c.caseNumber} (${c.severity}) — ${c.title} [Owner: ${c.assignee}]`);
      });
      lines.push('');
    }

    if (pendingApprovals.length > 0) {
      lines.push('PENDING GOVERNANCE APPROVALS:');
      pendingApprovals.slice(0, 6).forEach((ap) => {
        lines.push(
          `- ${ap.caseNumber || ap.caseId}: ${ap.actionType === 'close_critical' ? 'Critical Closure' : 'Critical Escalation'} requested by ${ap.requestedBy}`
        );
      });
      lines.push('');
    }

    if (criticalActive.length === 0 && breachedActive.length === 0 && pendingApprovals.length === 0) {
      lines.push('All active incidents are within SLA thresholds and no governance sign-offs are pending.');
    }

    lines.push('NEXT SHIFT FOCUS: Continue containment validation and verify perimeter firewall blocks.');
    setSummaryText(lines.join('\n'));
  };

  const handleSubmitHandoff = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!summaryText.trim()) return;
    setSavingHandoff(true);
    try {
      const res = await authFetch('/api/soc/handoffs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          shiftName,
          outgoingAnalyst,
          incomingAnalyst,
          summaryText,
        }),
      });
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to save shift handoff.' });
        return;
      }
      setWorkload({
        slaOverview: data.slaOverview,
        analysts: data.analysts,
        pendingApprovals: data.pendingApprovals,
        handoffs: data.handoffs,
      });
      setSummaryText('');
      onNotify({ type: 'success', text: 'Shift handoff brief logged to SQLite & immutable audit trail.' });
    } finally {
      setSavingHandoff(false);
    }
  };

  const handleQuickDecideApproval = async (
    caseId: string,
    approvalId: string,
    decision: 'approved' | 'rejected'
  ) => {
    setDecidingApprovalId(approvalId);
    try {
      const res = await authFetch(
        `/api/soc/cases/${encodeURIComponent(caseId)}/approvals/${encodeURIComponent(approvalId)}/decide`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision, reviewNote: 'Reviewed via Shift Handoff Queue' }),
        }
      );
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to decide approval.' });
        return;
      }
      onNotify({
        type: 'success',
        text: `Governance request ${decision}.`,
      });
      await loadWorkload();
      onRefreshCases();
    } finally {
      setDecidingApprovalId(null);
    }
  };

  const handleExportAuditPackage = async (format: 'pdf' | 'json') => {
    setExportingPackage(true);
    try {
      const res = await authFetch('/api/soc/audit-package');
      const pkg = await res.json();
      if (!res.ok) {
        onNotify({ type: 'error', text: pkg.error || 'Failed to assemble audit package.' });
        return;
      }
      const digest = pkg.integrity?.sha256Digest || '';
      setLastDigest(digest);

      if (format === 'json') {
        downloadSignedAuditJsonPackage(pkg, 'soc_posture_audit_package');
        onNotify({
          type: 'success',
          text: `Signed SHA-256 JSON audit package exported (${digest.slice(0, 14)}...).`,
        });
      } else {
        exportBoardSocAuditPdf({
          generatedAt: pkg.generatedAt,
          sha256Digest: digest,
          slaOverview: pkg.payload.slaOverview,
          analysts: pkg.payload.analystWorkload || [],
          cases: pkg.payload.cases || [],
          handoffs: pkg.payload.recentShiftHandoffs || [],
        });
        onNotify({
          type: 'success',
          text: 'Board-ready Executive SOC Audit PDF generated.',
        });
      }
    } catch (err: any) {
      onNotify({ type: 'error', text: err?.message || 'Audit export failed.' });
    } finally {
      setExportingPackage(false);
    }
  };

  const overview = workload?.slaOverview;

  return (
    <div className="space-y-5">
      {/* Executive Board Export & SLA Health Bar */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/90 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <ShieldCheck size={16} className="text-blue-600 dark:text-blue-400" />
            Executive Governance, Shift Handoff &amp; Tamper-Evident Audit Exports
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Track live analyst workload, resolve pending Critical incident sign-offs, and export SHA-256 verified board packages.
          </p>
          {lastDigest && (
            <div className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400 pt-0.5">
              Latest Package SHA-256: {lastDigest}
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadWorkload}
            disabled={loading}
            className="px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-blue-500 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
          <button
            type="button"
            disabled={exportingPackage}
            onClick={() => handleExportAuditPackage('pdf')}
            className="px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            {exportingPackage ? <Loader2 size={13} className="animate-spin" /> : <FileDown size={13} />}
            Board Audit PDF
          </button>
          <button
            type="button"
            disabled={exportingPackage}
            onClick={() => handleExportAuditPackage('json')}
            className="px-3.5 py-2 rounded-xl border border-blue-500/35 bg-blue-500/10 hover:bg-blue-500/15 disabled:opacity-50 text-blue-700 dark:text-blue-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileJson size={13} />
            SHA-256 JSON Package
          </button>
        </div>
      </div>

      {/* SLA Overview KPI Strip */}
      {overview && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          {[
            {
              label: 'SLA Compliance',
              value: `${overview.complianceRatePct}%`,
              tone:
                overview.complianceRatePct >= 90
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : overview.complianceRatePct >= 75
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-red-600 dark:text-red-400',
              icon: CheckCircle2,
            },
            {
              label: 'Breached SLAs',
              value: String(overview.breachedCount),
              tone: overview.breachedCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-700 dark:text-slate-200',
              icon: Flame,
            },
            {
              label: 'At-Risk SLAs',
              value: String(overview.atRiskCount),
              tone: overview.atRiskCount > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-700 dark:text-slate-200',
              icon: AlertTriangle,
            },
            {
              label: 'Avg MTTD / MTTR',
              value: `${formatMinutesShort(overview.avgMttdMinutes)} / ${formatMinutesShort(overview.avgMttrMinutes)}`,
              tone: 'text-blue-600 dark:text-blue-400',
              icon: Clock,
            },
            {
              label: 'Pending Approvals',
              value: String(overview.pendingApprovalsCount),
              tone: overview.pendingApprovalsCount > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-700 dark:text-slate-200',
              icon: ShieldCheck,
            },
          ].map((tile, idx) => {
            const Icon = tile.icon;
            return (
              <div
                key={tile.label}
                style={{ '--kpi-delay': `${idx * 45}ms` } as React.CSSProperties}
                className="kpi-metric-enter kpi-metric-card rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5"
              >
                <div className="flex items-center justify-between text-[11px] text-slate-500">
                  <span>{tile.label}</span>
                  <Icon size={13} className="text-slate-400" />
                </div>
                <div className={clsx('text-xl font-bold font-mono tabular-nums mt-1', tile.tone)}>
                  {tile.value}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Pending Governance Approvals Queue */}
      {workload && workload.pendingApprovals.length > 0 && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/5 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
              <ShieldCheck size={14} />
              Pending Critical Governance Approvals ({workload.pendingApprovals.length})
            </h4>
          </div>
          <div className="space-y-2">
            {workload.pendingApprovals.map((ap) => (
              <div
                key={ap.id}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <button
                      type="button"
                      onClick={() => onJumpToCase(ap.caseId, true)}
                      className="font-mono font-bold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                    >
                      {ap.caseNumber} <ArrowUpRight size={11} />
                    </button>
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {ap.actionType === 'close_critical' ? 'Critical Closure' : 'Critical Escalation'}
                    </span>
                    <span className="text-slate-500 truncate">{ap.caseTitle}</span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Requested by <strong>{ap.requestedBy}</strong>: {ap.reason}
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={decidingApprovalId === ap.id}
                    onClick={() => handleQuickDecideApproval(ap.caseId, ap.id, 'approved')}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap"
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    disabled={decidingApprovalId === ap.id}
                    onClick={() => handleQuickDecideApproval(ap.caseId, ap.id, 'rejected')}
                    className="px-3 py-1.5 rounded-lg border border-red-500/35 text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-50 text-xs font-semibold whitespace-nowrap"
                  >
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Main Split: Analyst Workload Table + Shift Handoff Composer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Analyst Workload Matrix */}
        <div className="lg:col-span-7 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Users size={15} className="text-blue-600 dark:text-blue-400" />
              Analyst Workload &amp; SLA Queue
            </h4>
            <span className="text-[11px] font-mono text-slate-500">
              {workload?.analysts.length || 0} active queues
            </span>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950 text-[10px] uppercase tracking-wider text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-2.5">Analyst</th>
                  <th className="px-2.5 py-2.5 text-right">Active</th>
                  <th className="px-2.5 py-2.5 text-right">Critical</th>
                  <th className="px-2.5 py-2.5 text-right">Breached</th>
                  <th className="px-2.5 py-2.5 text-right">Closed</th>
                  <th className="px-2.5 py-2.5 text-right">Avg MTTD</th>
                  <th className="px-2.5 py-2.5 text-right">Avg MTTR</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {!workload || workload.analysts.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                      No assigned incidents yet. Assign cases to analysts to track workload balance.
                    </td>
                  </tr>
                ) : (
                  workload.analysts.map((a) => (
                    <tr key={a.analyst} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-3 py-2.5 font-semibold text-slate-900 dark:text-slate-100">
                        {a.analyst}
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums">
                        {a.activeCount}
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums">
                        <span className={a.criticalCount > 0 ? 'text-red-600 dark:text-red-400 font-bold' : 'text-slate-500'}>
                          {a.criticalCount}
                        </span>
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums">
                        <span className={a.breachedSlaCount > 0 ? 'text-red-600 dark:text-red-400 font-bold' : 'text-slate-500'}>
                          {a.breachedSlaCount}
                        </span>
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                        {a.closedCount}
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {formatMinutesShort(a.avgMttdMinutes)}
                      </td>
                      <td className="px-2.5 py-2.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {formatMinutesShort(a.avgMttrMinutes)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Logged Shift Handoffs History */}
          <div className="pt-2 space-y-2">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Recent Shift Handoff Log ({workload?.handoffs.length || 0})
            </div>
            <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
              {!workload || workload.handoffs.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-4 text-center text-xs text-slate-500">
                  No shift handoffs archived yet.
                </div>
              ) : (
                workload.handoffs.map((h) => (
                  <div
                    key={h.id}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {h.shiftName} · {h.outgoingAnalyst} &rarr; {h.incomingAnalyst}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {new Date(h.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500">
                      Snapshot: {h.openCasesCount} active · {h.breachedSlaCount} breached · {h.pendingApprovalsCount} pending approvals
                    </div>
                    <pre className="text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans pt-1">
                      {h.summaryText}
                    </pre>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Shift Handoff Brief Composer */}
        <div className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Compose Shift Handoff Brief
            </h4>
            <button
              type="button"
              onClick={handleAutoDraftBrief}
              className="px-2.5 py-1 rounded-lg bg-blue-500/10 border border-blue-500/25 text-blue-700 dark:text-blue-300 hover:bg-blue-500/15 text-[11px] font-semibold inline-flex items-center gap-1 whitespace-nowrap"
            >
              <Sparkles size={12} />
              Auto-Draft Live Brief
            </button>
          </div>

          <form onSubmit={handleSubmitHandoff} className="space-y-2.5">
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Shift Identifier
              </label>
              <input
                type="text"
                required
                value={shiftName}
                onChange={(e) => setShiftName(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  Outgoing Analyst
                </label>
                <input
                  type="text"
                  required
                  value={outgoingAnalyst}
                  onChange={(e) => setOutgoingAnalyst(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  Incoming Analyst
                </label>
                <input
                  type="text"
                  required
                  value={incomingAnalyst}
                  onChange={(e) => setIncomingAnalyst(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                />
              </div>
            </div>
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Handoff Summary &amp; Active Risks
              </label>
              <textarea
                rows={9}
                required
                value={summaryText}
                onChange={(e) => setSummaryText(e.target.value)}
                placeholder="Click 'Auto-Draft Live Brief' to populate active criticals, breached SLAs, and pending approvals, or write shift notes manually..."
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs font-mono leading-relaxed"
              />
            </div>

            <div className="flex items-center justify-between gap-2 pt-1">
              <button
                type="button"
                disabled={!summaryText.trim()}
                onClick={() => {
                  navigator.clipboard?.writeText(summaryText);
                  setCopiedBrief(true);
                  setTimeout(() => setCopiedBrief(false), 1500);
                }}
                className="px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 disabled:opacity-45 text-xs font-medium text-slate-700 dark:text-slate-300 inline-flex items-center gap-1.5"
              >
                {copiedBrief ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                Copy Brief
              </button>
              <button
                type="submit"
                disabled={savingHandoff || !summaryText.trim()}
                className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {savingHandoff ? <Loader2 size={13} className="animate-spin" /> : <Send size={13} />}
                Log Shift Handoff
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
