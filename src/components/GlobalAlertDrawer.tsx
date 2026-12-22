import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  X,
  Bell,
  Clock,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  CheckCircle2,
  Check,
  XCircle,
  ArrowUpRight,
  RefreshCw,
} from 'lucide-react';
import { useToast } from './Toast';

export interface GlobalAlertItem {
  id: string;
  category: 'sla_breach' | 'approval' | 'drift' | 'compliance' | 'audit_integrity';
  severity: 'Critical' | 'High' | 'Medium';
  title: string;
  detail: string;
  createdAt: string;
  acknowledged: boolean;
  acknowledgedBy: string | null;
  acknowledgedAt: string | null;
  pivotTab: string;
  pivotTarget?: string;
  meta?: {
    caseId?: string;
    caseNumber?: string;
    approvalId?: string;
    actionType?: 'close_critical' | 'escalate_critical';
    requestedBy?: string;
    controlId?: string;
    driftId?: string;
  };
}

export interface GlobalAlertFeedData {
  generatedAt: string;
  unreadCount: number;
  criticalUnreadCount: number;
  countsByCategory: {
    sla_breach: number;
    approval: number;
    drift: number;
    compliance: number;
    audit_integrity: number;
  };
  alerts: GlobalAlertItem[];
}

export function useGlobalAlertFeed(pollMs = 25000) {
  const [feed, setFeed] = useState<GlobalAlertFeedData | null>(null);
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/alerts/global');
      if (res.ok) {
        setFeed(await res.json());
      }
    } catch {
      // ignore transient network errors
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, pollMs);
    return () => clearInterval(timer);
  }, [refresh, pollMs]);

  return { feed, loading, refresh, setFeed };
}

interface GlobalAlertDrawerProps {
  isOpen: boolean;
  feed: GlobalAlertFeedData | null;
  loading: boolean;
  onRefresh: () => void;
  onUpdateFeed: (next: GlobalAlertFeedData) => void;
  onClose: () => void;
  onNavigateTab: (tabId: string, target?: string) => void;
}

export default function GlobalAlertDrawer({
  isOpen,
  feed,
  loading,
  onRefresh,
  onUpdateFeed,
  onClose,
  onNavigateTab,
}: GlobalAlertDrawerProps) {
  const { showToast } = useToast();
  const [categoryFilter, setCategoryFilter] = useState<'all' | GlobalAlertItem['category']>('all');
  const [showAcknowledged, setShowAcknowledged] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    onRefresh();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose, onRefresh]);

  const visibleAlerts = useMemo(() => {
    const list = feed?.alerts || [];
    return list.filter((item) => {
      if (!showAcknowledged && item.acknowledged) return false;
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      return true;
    });
  }, [feed, categoryFilter, showAcknowledged]);

  const handleAcknowledge = async (alertId: string) => {
    setBusyId(alertId);
    try {
      const res = await fetch(`/api/alerts/global/${encodeURIComponent(alertId)}/acknowledge`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to acknowledge alert.');
      onUpdateFeed(data);
    } catch (err: any) {
      showToast(err?.message || 'Unable to acknowledge alert.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleAcknowledgeAll = async () => {
    setBusyId('all');
    try {
      const res = await fetch('/api/alerts/global/acknowledge-all', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to acknowledge alerts.');
      onUpdateFeed(data);
      showToast('Acknowledged all non-approval alerts.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to acknowledge alerts.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleApprovalDecision = async (
    item: GlobalAlertItem,
    decision: 'approved' | 'rejected'
  ) => {
    if (!item.meta?.caseId || !item.meta?.approvalId) return;
    setBusyId(item.id);
    try {
      const res = await fetch(
        `/api/soc/cases/${encodeURIComponent(item.meta.caseId)}/approvals/${encodeURIComponent(item.meta.approvalId)}/decide`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            decision,
            reviewNote: `${decision === 'approved' ? 'Approved' : 'Rejected'} via Global Escalation Drawer`,
          }),
        }
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Governance decision failed.');
      showToast(
        `${decision === 'approved' ? 'Approved' : 'Rejected'} governance gate for ${item.meta.caseNumber || item.meta.caseId}.`,
        'success'
      );
      onRefresh();
    } catch (err: any) {
      showToast(err?.message || 'Could not submit governance decision.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  if (!isOpen) return null;

  const categoryIcon = (cat: GlobalAlertItem['category']) => {
    if (cat === 'sla_breach') return Clock;
    if (cat === 'approval') return ShieldAlert;
    if (cat === 'drift') return AlertTriangle;
    if (cat === 'audit_integrity') return XCircle;
    return ShieldCheck;
  };

  const categoryLabel = (cat: GlobalAlertItem['category']) => {
    if (cat === 'sla_breach') return 'SLA Breach';
    if (cat === 'approval') return 'Approval Gate';
    if (cat === 'drift') return 'Surface Drift';
    if (cat === 'audit_integrity') return 'Audit Integrity';
    return 'Compliance Gap';
  };

  return (
    <div
      data-testid="global-alert-drawer"
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label="Global Alerts and Governance Approvals"
    >
      <div
        className="fixed inset-0 bg-slate-950/55 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="relative z-10 w-full max-w-lg h-full bg-white dark:bg-[#0d1117] border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col">
        {/* Drawer Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Bell size={16} className="text-blue-600 dark:text-blue-400 shrink-0" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                Escalation &amp; Approval Inbox
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
              {feed?.unreadCount ?? 0} unread · {feed?.criticalUnreadCount ?? 0} critical
            </p>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              title="Refresh live alerts"
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close alert drawer"
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Category Filter Tabs */}
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#11161f] space-y-2.5 shrink-0">
          <div className="flex flex-wrap items-center gap-1">
            {(
              [
                { id: 'all' as const, label: 'All', count: feed?.unreadCount ?? 0 },
                { id: 'sla_breach' as const, label: 'SLA', count: feed?.countsByCategory.sla_breach ?? 0 },
                { id: 'approval' as const, label: 'Approvals', count: feed?.countsByCategory.approval ?? 0 },
                { id: 'drift' as const, label: 'Drift', count: feed?.countsByCategory.drift ?? 0 },
                { id: 'compliance' as const, label: 'Compliance', count: feed?.countsByCategory.compliance ?? 0 },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategoryFilter(tab.id)}
                className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors inline-flex items-center gap-1.5 ${
                  categoryFilter === tab.id
                    ? 'bg-white dark:bg-slate-800 text-blue-700 dark:text-blue-400 shadow-xs border border-slate-200 dark:border-slate-700'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <span>{tab.label}</span>
                {tab.count > 0 && (
                  <span className="font-mono tabular-nums text-[10px] opacity-80">{tab.count}</span>
                )}
              </button>
            ))}
          </div>

          <div className="flex items-center justify-between text-xs">
            <label className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-400 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={showAcknowledged}
                onChange={(e) => setShowAcknowledged(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700"
              />
              <span>Show acknowledged</span>
            </label>

            {(feed?.unreadCount ?? 0) > 0 && (
              <button
                type="button"
                onClick={handleAcknowledgeAll}
                disabled={busyId === 'all'}
                className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
              >
                Acknowledge all alerts
              </button>
            )}
          </div>
        </div>

        {/* Alert Stream */}
        <div className="flex-1 overflow-y-auto custom-scrollbar divide-y divide-slate-200 dark:divide-slate-800">
          {visibleAlerts.length === 0 ? (
            <div className="p-12 text-center space-y-2 text-xs text-slate-500">
              <CheckCircle2 size={28} className="mx-auto text-emerald-500" />
              <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                All clear in this queue
              </div>
              <p>
                No active SLA breaches, pending governance approvals, or unacknowledged escalations match this filter.
              </p>
            </div>
          ) : (
            visibleAlerts.map((item) => {
              const Icon = categoryIcon(item.category);
              const sevColor =
                item.severity === 'Critical'
                  ? 'text-red-600 dark:text-red-400'
                  : item.severity === 'High'
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-blue-600 dark:text-blue-400';

              return (
                <div
                  key={item.id}
                  className={`px-5 py-4 space-y-2.5 transition-colors ${
                    item.acknowledged
                      ? 'opacity-60 bg-slate-50/40 dark:bg-[#0b0f15]'
                      : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/30'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                        <Icon size={12} className={sevColor} />
                        <span className={`font-semibold ${sevColor}`}>{item.severity}</span>
                        <span aria-hidden="true">·</span>
                        <span>{categoryLabel(item.category)}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">
                          {new Date(item.createdAt).toLocaleTimeString([], { hour12: false })}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                        {item.title}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                        {item.detail}
                      </p>
                    </div>
                  </div>

                  {/* Inline Governance Approval Controls OR Standard Ack + Pivot */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    {item.category === 'approval' && item.meta?.approvalId ? (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busyId === item.id}
                          onClick={() => handleApprovalDecision(item, 'approved')}
                          className="px-3 py-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-60"
                        >
                          <Check size={12} />
                          <span>Approve</span>
                        </button>
                        <button
                          type="button"
                          disabled={busyId === item.id}
                          onClick={() => handleApprovalDecision(item, 'rejected')}
                          className="px-3 py-1.5 rounded-md border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-red-700 dark:text-red-300 text-xs font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-60"
                        >
                          <X size={12} />
                          <span>Reject</span>
                        </button>
                      </div>
                    ) : !item.acknowledged ? (
                      <button
                        type="button"
                        disabled={busyId === item.id}
                        onClick={() => handleAcknowledge(item.id)}
                        className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1 transition-colors"
                      >
                        <Check size={12} />
                        <span>Acknowledge</span>
                      </button>
                    ) : (
                      <span className="text-[11px] text-slate-400">
                        Acknowledged by {item.acknowledgedBy || 'Operator'}
                      </span>
                    )}

                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigateTab(item.pivotTab, item.pivotTarget);
                      }}
                      className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                    >
                      <span>Open Module</span>
                      <ArrowUpRight size={13} />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
