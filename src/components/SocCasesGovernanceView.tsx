import React, { useCallback, useEffect, useState } from 'react';
import {
  Briefcase,
  Shield,
  FileDown,
  FileJson,
  Plus,
  Search,
  Clock,
  Users,
  ScrollText,
  Lock,
  Unlock,
  UserPlus,
  Trash2,
  Ban,
  RefreshCw,
  LogOut,
  LogIn,
  Download,
  Tag,
  Server,
  Globe,
  Loader2,
  Crosshair,
  ShieldAlert,
  ClipboardList,
  CheckSquare,
  FileLock2,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import { useSocAuth, type SocRole, type SocUserPublic } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import FirewallBlockModal from './FirewallBlockModal';
import {
  exportIncidentCasePdf,
  exportSiemExecutiveDigestPdf,
  downloadSignedAuditJsonPackage,
  type PdfExecutiveSummaryPayload,
} from '../utils/siemPdfReports';
import {
  SocCaseSlaCompactBadge,
  SocCaseSlaDetailBar,
  useLiveTick,
  formatMinutesShort,
  type SocCaseRecord,
  type SocCaseStatus,
  type SocCaseSeverity,
  type SocApprovalActionType,
} from './SocCaseSlaBadge';
import { SocCaseWorkbenchTabs, type CaseWorkbenchTab } from './SocCaseWorkbenchTabs';
import { SocShiftHandoffPanel } from './SocShiftHandoffPanel';

interface CaseStats {
  total: number;
  open: number;
  investigating: number;
  contained: number;
  closed: number;
  avgMttdMinutes: number | null;
  avgMttrMinutes: number | null;
  slaBreachedCount: number;
  slaAtRiskCount: number;
  pendingApprovalsCount: number;
}

interface AuditEntry {
  id: string;
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  details: Record<string, unknown>;
  ipAddress: string;
  createdAt: string;
}

const SEVERITY_BADGE: Record<SocCaseSeverity, string> = {
  Critical: 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Low: 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30',
};

const STATUS_BADGE: Record<SocCaseStatus, string> = {
  open: 'bg-red-500/12 text-red-600 dark:text-red-400 border-red-500/25',
  investigating: 'bg-amber-500/12 text-amber-600 dark:text-amber-400 border-amber-500/25',
  contained: 'bg-blue-500/12 text-blue-600 dark:text-blue-400 border-blue-500/25',
  closed: 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 border-emerald-500/25',
};

interface SocCasesGovernanceViewProps {
  onNavigateTab?: (tabId: string, target?: string) => void;
}

export default function SocCasesGovernanceView({ onNavigateTab }: SocCasesGovernanceViewProps = {}) {
  const { showToast } = useToast();
  const { status: authStatus, user, openAuthModal, logout, authFetch, refreshStatus } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const nowMs = useLiveTick(1000);

  const [subTab, setSubTab] = useState<'cases' | 'handoff' | 'access' | 'audit'>('cases');
  const [workbenchTab, setWorkbenchTab] = useState<CaseWorkbenchTab>('timeline');
  const [pendingApprovalPrompt, setPendingApprovalPrompt] = useState<SocApprovalActionType | null>(null);

  // Cases State
  const [cases, setCases] = useState<SocCaseRecord[]>([]);
  const [stats, setStats] = useState<CaseStats>({
    total: 0,
    open: 0,
    investigating: 0,
    contained: 0,
    closed: 0,
    avgMttdMinutes: null,
    avgMttrMinutes: null,
    slaBreachedCount: 0,
    slaAtRiskCount: 0,
    pendingApprovalsCount: 0,
  });
  const [loadingCases, setLoadingCases] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCase, setSelectedCase] = useState<SocCaseRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Create Case Form State
  const [showCreateCase, setShowCreateCase] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState<SocCaseSeverity>('High');
  const [newAssignee, setNewAssignee] = useState('');
  const [newMitre, setNewMitre] = useState('');
  const [newIps, setNewIps] = useState('');
  const [newHosts, setNewHosts] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  // Edit & Acknowledge State
  const [assigneeDraft, setAssigneeDraft] = useState('');
  const [savingCaseUpdate, setSavingCaseUpdate] = useState(false);
  const [acknowledgingCase, setAcknowledgingCase] = useState(false);
  const [exportingCaseJson, setExportingCaseJson] = useState(false);

  // Executive PDF Export State
  const [exportingExecPdf, setExportingExecPdf] = useState(false);

  // Firewall Block Modal
  const [blockTarget, setBlockTarget] = useState<{ ip: string; reason: string } | null>(null);

  // Access & Users State
  const [users, setUsers] = useState<SocUserPublic[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [newUserUsername, setNewUserUsername] = useState('');
  const [newUserDisplayName, setNewUserDisplayName] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<SocRole>('analyst');
  const [creatingUser, setCreatingUser] = useState(false);

  // Audit Trail State
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditSearch, setAuditSearch] = useState('');
  const [loadingAudit, setLoadingAudit] = useState(false);

  const loadCases = useCallback(async () => {
    setLoadingCases(true);
    try {
      const qs = new URLSearchParams();
      if (statusFilter !== 'all') qs.set('status', statusFilter);
      if (severityFilter !== 'all') qs.set('severity', severityFilter);
      if (searchQuery.trim()) qs.set('search', searchQuery.trim());
      const resp = await authFetch(`/api/soc/cases?${qs.toString()}`);
      const data = await resp.json();
      if (resp.ok) {
        setCases(Array.isArray(data.cases) ? data.cases : []);
        if (data.stats) setStats(data.stats);
      }
    } catch {
      // ignore
    } finally {
      setLoadingCases(false);
    }
  }, [authFetch, statusFilter, severityFilter, searchQuery]);

  const loadCaseDetail = useCallback(
    async (caseId: string) => {
      setLoadingDetail(true);
      try {
        const resp = await authFetch(`/api/soc/cases/${encodeURIComponent(caseId)}`);
        const data = await resp.json();
        if (resp.ok && data.caseRecord) {
          setSelectedCase(data.caseRecord);
          setAssigneeDraft(data.caseRecord.assignee || '');
        }
      } catch {
        // ignore
      } finally {
        setLoadingDetail(false);
      }
    },
    [authFetch]
  );

  const loadUsers = useCallback(async () => {
    setLoadingUsers(true);
    try {
      const resp = await authFetch('/api/soc/users');
      if (resp.ok) {
        const data = await resp.json();
        setUsers(Array.isArray(data.users) ? data.users : []);
      } else {
        setUsers([]);
      }
    } catch {
      setUsers([]);
    } finally {
      setLoadingUsers(false);
    }
  }, [authFetch]);

  const loadAuditLogs = useCallback(async () => {
    setLoadingAudit(true);
    try {
      const qs = new URLSearchParams({ limit: '200' });
      if (auditSearch.trim()) qs.set('search', auditSearch.trim());
      const resp = await authFetch(`/api/soc/audit?${qs.toString()}`);
      if (resp.ok) {
        const data = await resp.json();
        setAuditEntries(Array.isArray(data.entries) ? data.entries : []);
        setAuditTotal(Number(data.total) || 0);
      }
    } catch {
      // ignore
    } finally {
      setLoadingAudit(false);
    }
  }, [authFetch, auditSearch]);

  useEffect(() => {
    loadCases();
  }, [loadCases]);

  useEffect(() => {
    if (subTab === 'access') {
      refreshStatus();
      loadUsers();
    } else if (subTab === 'audit') {
      loadAuditLogs();
    }
  }, [subTab, refreshStatus, loadUsers, loadAuditLogs]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim() || creatingCase) return;
    setCreatingCase(true);
    try {
      const resp = await authFetch('/api/soc/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: newTitle.trim(),
          description: newDesc.trim(),
          severity: newSeverity,
          assignee: newAssignee.trim() || 'Unassigned',
          mitreTactic: newMitre.trim(),
          sourceType: 'manual',
          sourceIps: newIps
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          affectedHosts: newHosts
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to create case.', 'error');
        return;
      }
      setShowCreateCase(false);
      setNewTitle('');
      setNewDesc('');
      setNewAssignee('');
      setNewMitre('');
      setNewIps('');
      setNewHosts('');
      if (Array.isArray(data.cases)) setCases(data.cases);
      if (data.stats) setStats(data.stats);
      if (data.caseRecord) {
        setSelectedCase(data.caseRecord);
        setAssigneeDraft(data.caseRecord.assignee || '');
      }
      showToast(`Opened incident case ${data.caseRecord?.caseNumber}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create incident case.', 'error');
    } finally {
      setCreatingCase(false);
    }
  };

  const handleUpdateCase = async (caseId: string, patch: Record<string, unknown>) => {
    setSavingCaseUpdate(true);
    try {
      const resp = await authFetch(`/api/soc/cases/${encodeURIComponent(caseId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await resp.json();
      if (resp.status === 409 && data?.approvalRequired) {
        setWorkbenchTab('governance');
        setPendingApprovalPrompt('close_critical');
        showToast(
          data.error || 'Critical Closure requires Governance Gate sign-off. Switched to Governance Gate tab.',
          'error'
        );
        return;
      }
      if (!resp.ok) {
        showToast(data?.error || 'Failed to update case.', 'error');
        return;
      }
      if (Array.isArray(data.cases)) setCases(data.cases);
      if (data.stats) setStats(data.stats);
      if (data.caseRecord) {
        setSelectedCase(data.caseRecord);
        setAssigneeDraft(data.caseRecord.assignee || '');
      }
      showToast('Incident case updated.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update case.', 'error');
    } finally {
      setSavingCaseUpdate(false);
    }
  };

  const handleAcknowledgeCase = async (caseId: string) => {
    setAcknowledgingCase(true);
    try {
      const resp = await authFetch(`/api/soc/cases/${encodeURIComponent(caseId)}/acknowledge`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (resp.status === 401 || resp.status === 403) {
        openAuthModal('login');
        showToast(data?.error || 'Analyst sign-in required.', 'error');
        return;
      }
      if (!resp.ok) {
        showToast(data?.error || 'Failed to acknowledge case.', 'error');
        return;
      }
      if (Array.isArray(data.cases)) setCases(data.cases);
      if (data.stats) setStats(data.stats);
      if (data.caseRecord) {
        setSelectedCase(data.caseRecord);
      }
      showToast(`Incident acknowledged (MTTD: ${formatMinutesShort(data.caseRecord?.mttdMinutes)}).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to acknowledge case.', 'error');
    } finally {
      setAcknowledgingCase(false);
    }
  };

  const handleExportCaseJsonPackage = async (caseRecord: SocCaseRecord) => {
    setExportingCaseJson(true);
    try {
      const resp = await authFetch(`/api/soc/audit-package?caseId=${encodeURIComponent(caseRecord.id)}`);
      const pkg = await resp.json();
      if (!resp.ok) {
        showToast(pkg?.error || 'Failed to generate signed JSON package.', 'error');
        return;
      }
      downloadSignedAuditJsonPackage(pkg, caseRecord.caseNumber.toLowerCase());
      showToast(
        `Signed SHA-256 JSON audit package downloaded (${String(pkg.integrity?.sha256Digest || '').slice(0, 12)}...).`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to export JSON audit package.', 'error');
    } finally {
      setExportingCaseJson(false);
    }
  };

  const handleDeleteCase = async (caseId: string) => {
    try {
      const resp = await authFetch(`/api/soc/cases/${encodeURIComponent(caseId)}`, {
        method: 'DELETE',
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to delete case.', 'error');
        return;
      }
      if (selectedCase?.id === caseId) setSelectedCase(null);
      if (Array.isArray(data.cases)) setCases(data.cases);
      if (data.stats) setStats(data.stats);
      showToast('Incident case deleted.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete case.', 'error');
    }
  };

  const handleExportExecutivePdf = async () => {
    if (exportingExecPdf) return;
    setExportingExecPdf(true);
    try {
      const resp = await authFetch('/api/siem/syslog/executive-summary');
      const data = (await resp.json()) as PdfExecutiveSummaryPayload;
      if (!resp.ok) {
        throw new Error((data as any)?.error || 'Failed to compile executive summary');
      }
      exportSiemExecutiveDigestPdf(data);
      showToast('SIEM Executive Security Digest PDF downloaded.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to export executive PDF.', 'error');
    } finally {
      setExportingExecPdf(false);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creatingUser) return;
    setCreatingUser(true);
    try {
      const resp = await authFetch('/api/soc/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: newUserUsername.trim(),
          displayName: newUserDisplayName.trim(),
          password: newUserPassword,
          role: newUserRole,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to create user.', 'error');
        return;
      }
      setNewUserUsername('');
      setNewUserDisplayName('');
      setNewUserPassword('');
      setNewUserRole('analyst');
      if (Array.isArray(data.users)) setUsers(data.users);
      refreshStatus();
      showToast(`Created ${data.user?.role} account '${data.user?.username}'.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create user.', 'error');
    } finally {
      setCreatingUser(false);
    }
  };

  const handleChangeUserRole = async (userId: string, role: SocRole) => {
    try {
      const resp = await authFetch(`/api/soc/users/${encodeURIComponent(userId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to update role.', 'error');
        return;
      }
      if (Array.isArray(data.users)) setUsers(data.users);
      showToast('User role updated.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update role.', 'error');
    }
  };

  const handleDeleteUser = async (userId: string) => {
    try {
      const resp = await authFetch(`/api/soc/users/${encodeURIComponent(userId)}`, {
        method: 'DELETE',
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to delete user.', 'error');
        return;
      }
      if (Array.isArray(data.users)) setUsers(data.users);
      refreshStatus();
      showToast('User account removed.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete user.', 'error');
    }
  };

  const handleExportAuditCsv = () => {
    const header = ['Timestamp', 'Actor', 'Role', 'Action', 'Resource', 'Client IP', 'Details'];
    const escape = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = auditEntries.map((e) =>
      [e.createdAt, e.actor, e.actorRole, e.action, e.resource, e.ipAddress, JSON.stringify(e.details)].map(escape).join(',')
    );
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `soc_audit_trail_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`Exported ${auditEntries.length} audit events to CSV.`, 'success');
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2.5">
              <Briefcase size={20} className="text-blue-600 dark:text-blue-400" />
              SOC Incident Cases, SLA Governance &amp; Audit Workbench
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
              Enforce live MTTD/MTTR SLA timers, NIST response checklists, SHA-256 evidence chain-of-custody, critical approval gates, shift handoffs, and cross-module pivots.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportExecutivePdf}
              disabled={exportingExecPdf}
              className="px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              {exportingExecPdf ? <Loader2 size={14} className="animate-spin" /> : <FileDown size={14} />}
              Executive SIEM PDF
            </button>
            {!authStatus.initialized ? (
              <button
                type="button"
                onClick={() => openAuthModal('bootstrap')}
                className="px-3.5 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
              >
                <Lock size={14} />
                Claim Admin Password
              </button>
            ) : user ? (
              <button
                type="button"
                onClick={logout}
                className="px-3 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <LogOut size={13} />
                Sign Out ({user.username})
              </button>
            ) : (
              <button
                type="button"
                onClick={() => openAuthModal('login')}
                className="px-3.5 py-2 rounded-xl bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <LogIn size={13} />
                Operator Sign In
              </button>
            )}
          </div>
        </div>

        {/* Sub-Navigation */}
        <div className="flex flex-wrap items-center gap-2 mt-5 pt-4 border-t border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab('cases')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              subTab === 'cases'
                ? 'bg-blue-600 text-white'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
            )}
          >
            <Briefcase size={13} />
            Incident Cases ({stats.total})
          </button>
          <button
            type="button"
            onClick={() => setSubTab('handoff')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              subTab === 'handoff'
                ? 'bg-blue-600 text-white'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
            )}
          >
            <ClipboardList size={13} />
            Shift Handoff &amp; Workload
            {stats.pendingApprovalsCount > 0 && (
              <span
                className={clsx(
                  'ml-1 px-1.5 py-0.5 rounded text-[10px] font-mono tabular-nums',
                  subTab === 'handoff'
                    ? 'bg-white/20 text-white'
                    : 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                )}
              >
                {stats.pendingApprovalsCount} pending
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('access')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              subTab === 'access'
                ? 'bg-blue-600 text-white'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
            )}
          >
            <Users size={13} />
            Access Control &amp; Roles
            {!authStatus.initialized && (
              <span className="ml-1 px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-600 dark:text-amber-300 text-[10px]">
                Unclaimed
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('audit')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              subTab === 'audit'
                ? 'bg-blue-600 text-white'
                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
            )}
          >
            <ScrollText size={13} />
            Immutable Audit Trail
          </button>
        </div>
      </div>

      {/* TAB 1: INCIDENT CASES */}
      {subTab === 'cases' && (
        <div className="space-y-5">
          {/* KPI Strip with smooth entry & hover animations */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {[
              { label: 'Active Cases', value: stats.open + stats.investigating + stats.contained, color: 'text-slate-900 dark:text-slate-100' },
              { label: 'SLA Breached', value: stats.slaBreachedCount, color: stats.slaBreachedCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400' },
              { label: 'SLA At-Risk', value: stats.slaAtRiskCount, color: stats.slaAtRiskCount > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-700 dark:text-slate-300' },
              { label: 'Pending Approvals', value: stats.pendingApprovalsCount, color: stats.pendingApprovalsCount > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-700 dark:text-slate-300' },
              { label: 'Avg MTTD', value: formatMinutesShort(stats.avgMttdMinutes), color: 'text-blue-600 dark:text-blue-400' },
              { label: 'Avg MTTR', value: formatMinutesShort(stats.avgMttrMinutes), color: 'text-indigo-600 dark:text-indigo-400' },
            ].map((kpi, idx) => (
              <div
                key={kpi.label}
                style={{ '--kpi-delay': `${idx * 45}ms` } as React.CSSProperties}
                className="kpi-metric-enter kpi-metric-card bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5"
              >
                <div className={clsx('text-xl font-bold font-mono tabular-nums', kpi.color)}>{kpi.value}</div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{kpi.label}</div>
              </div>
            ))}
          </div>

          {/* Filter & Create Bar */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
              <div className="relative flex-1 min-w-[200px] max-w-sm">
                <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search case #, title, IP, host, assignee..."
                  className="w-full pl-9 pr-3 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200"
              >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="contained">Contained</option>
                <option value="closed">Closed</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200"
              >
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <button
                type="button"
                onClick={loadCases}
                className="p-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                title="Refresh cases"
              >
                <RefreshCw size={14} className={loadingCases ? 'animate-spin' : ''} />
              </button>
            </div>

            <button
              type="button"
              onClick={() => setShowCreateCase((prev) => !prev)}
              className="px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus size={14} />
              New Incident Case
            </button>
          </div>

          {/* Inline Create Case Form */}
          {showCreateCase && (
            <form
              onSubmit={handleCreateCase}
              className="bg-white dark:bg-slate-900 border border-blue-500/35 rounded-2xl p-5 space-y-4"
            >
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Open New SOC Incident Case</h3>
                <button
                  type="button"
                  onClick={() => setShowCreateCase(false)}
                  className="text-xs text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  Cancel
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="md:col-span-2 space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Incident Title *</label>
                  <input
                    type="text"
                    required
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    placeholder="e.g., Coordinated SSH Brute-Force Against Core Gateway"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Severity (Auto-Sets SLA)</label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as SocCaseSeverity)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                  >
                    <option value="Critical">Critical (15m MTTD / 4h MTTR)</option>
                    <option value="High">High (30m MTTD / 8h MTTR)</option>
                    <option value="Medium">Medium (2h MTTD / 24h MTTR)</option>
                    <option value="Low">Low (8h MTTD / 72h MTTR)</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Assignee</label>
                  <input
                    type="text"
                    value={newAssignee}
                    onChange={(e) => setNewAssignee(e.target.value)}
                    placeholder="e.g., Tier-2 SOC"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">MITRE ATT&amp;CK Tactic</label>
                  <input
                    type="text"
                    value={newMitre}
                    onChange={(e) => setNewMitre(e.target.value)}
                    placeholder="e.g., Credential Access (TA0006)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Attacker IPs (comma separated)</label>
                  <input
                    type="text"
                    value={newIps}
                    onChange={(e) => setNewIps(e.target.value)}
                    placeholder="185.220.101.44, 45.142.120.10"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="md:col-span-3 space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Affected Hosts (comma separated)</label>
                  <input
                    type="text"
                    value={newHosts}
                    onChange={(e) => setNewHosts(e.target.value)}
                    placeholder="edge-fw-01, core-rtr-02"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="md:col-span-3 space-y-1">
                  <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">Incident Summary</label>
                  <textarea
                    rows={3}
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                    placeholder="Describe observed behavior, impacted assets, and initial containment steps..."
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="submit"
                  disabled={creatingCase}
                  className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {creatingCase ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                  Create Case
                </button>
              </div>
            </form>
          )}

          {/* Master-Detail Case Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Case List */}
            <div className="lg:col-span-5 space-y-2.5">
              {cases.length === 0 ? (
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 text-center space-y-2">
                  <Briefcase size={24} className="mx-auto text-slate-400" />
                  <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">No Incident Cases Yet</div>
                  <p className="text-xs text-slate-500">
                    Click <strong>Create Case</strong> on any SIEM alert or attack surface drift event, or open a manual case above.
                  </p>
                </div>
              ) : (
                cases.map((c) => {
                  const isSelected = selectedCase?.id === c.id;
                  return (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => loadCaseDetail(c.id)}
                      className={clsx(
                        'w-full text-left rounded-2xl border p-4 transition-all space-y-2',
                        isSelected
                          ? 'bg-blue-500/8 border-blue-500/50 shadow-xs'
                          : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-mono font-bold text-slate-500 dark:text-slate-400">
                          {c.caseNumber}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <SocCaseSlaCompactBadge caseRecord={c} nowMs={nowMs} />
                          <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-semibold', SEVERITY_BADGE[c.severity])}>
                            {c.severity}
                          </span>
                          <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-semibold uppercase', STATUS_BADGE[c.status])}>
                            {c.status}
                          </span>
                        </div>
                      </div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 line-clamp-2">{c.title}</div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                        <span className="truncate">Owner: {c.assignee}</span>
                        <div className="flex items-center gap-2.5 font-mono text-[10px]">
                          {c.checklistProgress && c.checklistProgress.total > 0 && (
                            <span className="inline-flex items-center gap-1" title="IR Checklist Progress">
                              <CheckSquare size={10} className="text-blue-500" />
                              {c.checklistProgress.completed}/{c.checklistProgress.total}
                            </span>
                          )}
                          {(c.evidenceCount || 0) > 0 && (
                            <span className="inline-flex items-center gap-1" title="Sealed Evidence Artifacts">
                              <FileLock2 size={10} className="text-indigo-500" />
                              {c.evidenceCount}
                            </span>
                          )}
                          {(c.pendingApprovalsCount || 0) > 0 && (
                            <span className="text-amber-600 dark:text-amber-400 font-semibold inline-flex items-center gap-0.5">
                              <ShieldAlert size={10} /> {c.pendingApprovalsCount} Gate
                            </span>
                          )}
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* Case Detail Dossier */}
            <div className="lg:col-span-7">
              {loadingDetail ? (
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-12 flex items-center justify-center text-xs text-slate-500 gap-2">
                  <Loader2 size={16} className="animate-spin text-blue-500" />
                  Loading incident dossier...
                </div>
              ) : !selectedCase ? (
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-12 text-center text-xs text-slate-500">
                  Select an incident case on the left to inspect live SLA timers, verify NIST IR steps, seal SHA-256 evidence, approve critical actions, or pivot across SIEM logs, drift, and IOCs.
                </div>
              ) : (
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-mono font-bold text-blue-600 dark:text-blue-400">
                          {selectedCase.caseNumber}
                        </span>
                        <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-bold', SEVERITY_BADGE[selectedCase.severity])}>
                          {selectedCase.severity}
                        </span>
                        <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase', STATUS_BADGE[selectedCase.status])}>
                          {selectedCase.status}
                        </span>
                        {selectedCase.escalationLevel > 0 && (
                          <span className="px-2 py-0.5 rounded-md border border-red-500/35 bg-red-500/10 text-red-600 dark:text-red-400 text-[10px] font-mono font-bold">
                            ESCALATED TIER-{selectedCase.escalationLevel + 1}
                          </span>
                        )}
                      </div>
                      <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">{selectedCase.title}</h3>
                      <p className="text-xs text-slate-600 dark:text-slate-400 whitespace-pre-wrap">
                        {selectedCase.description || 'No description provided.'}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          setWorkbenchTab('governance');
                          setPendingApprovalPrompt('escalate_critical');
                        }}
                        className="px-2.5 py-1.5 rounded-xl border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/15 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                        title="Request Critical Tier Escalation"
                      >
                        <ShieldAlert size={12} />
                        Escalate
                      </button>
                      <button
                        type="button"
                        onClick={() => exportIncidentCasePdf(selectedCase)}
                        className="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
                      >
                        <FileDown size={13} />
                        Case PDF
                      </button>
                      <button
                        type="button"
                        disabled={exportingCaseJson}
                        onClick={() => handleExportCaseJsonPackage(selectedCase)}
                        className="px-2.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-700 hover:border-blue-500 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                        title="Download Tamper-Evident SHA-256 JSON Audit Package"
                      >
                        {exportingCaseJson ? <Loader2 size={12} className="animate-spin" /> : <FileJson size={12} />}
                        JSON
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteCase(selectedCase.id)}
                        className="p-1.5 rounded-xl border border-red-500/30 text-red-500 hover:bg-red-500/10"
                        title="Delete Case (Admin)"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>

                  {/* Live MTTD & MTTR SLA Countdown Bars */}
                  <SocCaseSlaDetailBar
                    caseRecord={selectedCase}
                    nowMs={nowMs}
                    onAcknowledge={() => handleAcknowledgeCase(selectedCase.id)}
                    acknowledging={acknowledgingCase}
                  />

                  {/* Workflow Status & Assignee */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
                        Workflow Stage
                        {selectedCase.severity === 'Critical' && selectedCase.status !== 'closed' && (
                          <span className="text-[10px] normal-case font-normal text-amber-600 dark:text-amber-400">
                            (Closure gated by Governance Sign-Off)
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {(['open', 'investigating', 'contained', 'closed'] as SocCaseStatus[]).map((st) => (
                          <button
                            key={st}
                            type="button"
                            disabled={savingCaseUpdate || selectedCase.status === st}
                            onClick={() => handleUpdateCase(selectedCase.id, { status: st })}
                            className={clsx(
                              'px-2.5 py-1 rounded-lg border text-[11px] font-semibold capitalize transition-colors',
                              selectedCase.status === st
                                ? 'bg-blue-600 border-blue-600 text-white'
                                : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-blue-500/50'
                            )}
                          >
                            {st}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Assignee</div>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={assigneeDraft}
                          onChange={(e) => setAssigneeDraft(e.target.value)}
                          className="flex-1 px-2.5 py-1 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
                        />
                        <button
                          type="button"
                          disabled={savingCaseUpdate}
                          onClick={() => handleUpdateCase(selectedCase.id, { assignee: assigneeDraft })}
                          className="px-2.5 py-1 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold"
                        >
                          Save
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Linked Attacker IPs + Affected Hosts */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                      <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
                        <Globe size={12} className="text-red-500" />
                        Linked Attacker IPs ({selectedCase.sourceIps.length})
                      </div>
                      {selectedCase.sourceIps.length === 0 ? (
                        <div className="text-xs text-slate-500">None attached</div>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {selectedCase.sourceIps.map((ip) => (
                            <span
                              key={ip}
                              className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs font-mono"
                            >
                              <button
                                type="button"
                                onClick={() => inspectIp(ip, `${selectedCase.caseNumber}: ${selectedCase.title}`)}
                                className="inline-flex items-center gap-1 hover:text-blue-500 transition-colors"
                                title="Open Unified IP Quick-Inspect Drawer"
                              >
                                <Crosshair size={11} className="text-blue-500" />
                                {ip}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  setBlockTarget({
                                    ip,
                                    reason: `${selectedCase.caseNumber}: ${selectedCase.title}`,
                                  })
                                }
                                className="text-red-500 hover:text-red-400"
                                title="Generate Firewall Block Commands"
                              >
                                <Ban size={12} />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                      <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
                        <Server size={12} className="text-blue-500" />
                        Affected Hosts &amp; MITRE Context
                      </div>
                      <div className="flex flex-wrap gap-1.5 text-xs">
                        {selectedCase.affectedHosts.map((h) => (
                          <span
                            key={h}
                            className="px-2 py-0.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 font-mono text-[11px]"
                          >
                            {h}
                          </span>
                        ))}
                        {selectedCase.mitreTactic && (
                          <span className="px-2 py-0.5 rounded-md bg-indigo-500/10 border border-indigo-500/25 text-indigo-600 dark:text-indigo-400 text-[11px] inline-flex items-center gap-1">
                            <Tag size={10} /> {selectedCase.mitreTactic}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Full 5-Tab Case Workbench (Timeline, IR Checklist, Evidence Locker, Governance Gate, Cross-Module Pivot) */}
                  <SocCaseWorkbenchTabs
                    selectedCase={selectedCase}
                    activeTab={workbenchTab}
                    onTabChange={setWorkbenchTab}
                    authFetch={authFetch}
                    onCaseUpdated={(updated, refreshList) => {
                      setSelectedCase(updated);
                      setAssigneeDraft(updated.assignee || '');
                      if (refreshList) loadCases();
                    }}
                    onSelectCaseId={(id) => loadCaseDetail(id)}
                    onNavigateTab={onNavigateTab}
                    onNotify={(msg) => showToast(msg.text, msg.type)}
                    onRequireAuth={() => openAuthModal('login')}
                    pendingApprovalPrompt={pendingApprovalPrompt}
                    onClearApprovalPrompt={() => setPendingApprovalPrompt(null)}
                  />
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: SHIFT HANDOFF & ANALYST WORKLOAD */}
      {subTab === 'handoff' && (
        <SocShiftHandoffPanel
          cases={cases}
          currentActorName={user?.displayName || user?.username || 'SOC Analyst'}
          authFetch={authFetch}
          onJumpToCase={(caseId, openGovernance) => {
            setSubTab('cases');
            if (openGovernance) setWorkbenchTab('governance');
            loadCaseDetail(caseId);
          }}
          onRefreshCases={loadCases}
          onNotify={(msg) => showToast(msg.text, msg.type)}
          onRequireAuth={() => openAuthModal('login')}
        />
      )}

      {/* TAB 2: ACCESS CONTROL & ROLES */}
      {subTab === 'access' && (
        <div className="space-y-5">
          {/* Protection Status Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div
                className={clsx(
                  'w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border',
                  authStatus.protectionEnabled
                    ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-500'
                    : 'bg-amber-500/15 border-amber-500/30 text-amber-500'
                )}
              >
                {authStatus.protectionEnabled ? <Lock size={18} /> : <Unlock size={18} />}
              </div>
              <div className="space-y-1">
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  {authStatus.protectionEnabled
                    ? 'Role-Based SOC Protection Active'
                    : 'First-Run Unclaimed Mode — Claim Administrator Account'}
                </h3>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl">
                  {authStatus.protectionEnabled
                    ? 'Admin actions (clearing logs, webhooks, retention, HTTP ingest auth, feed schedule, user management) enforce Admin Bearer tokens. Case creation and feed sync require Analyst or Admin. Session tokens stay strictly in memory.'
                    : 'No administrator password has been claimed yet. Claim your first admin password now (or set SOC_ADMIN_PASSWORD in Docker env) before sharing this console on your network.'}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {!authStatus.initialized ? (
                <button
                  type="button"
                  onClick={() => openAuthModal('bootstrap')}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  <UserPlus size={14} />
                  Claim Admin Account
                </button>
              ) : user ? (
                <div className="flex items-center gap-2">
                  <span className="px-3 py-1.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                    {user.displayName} ({user.role.toUpperCase()})
                  </span>
                  <button
                    type="button"
                    onClick={logout}
                    className="px-3 py-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-300"
                  >
                    Sign Out
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => openAuthModal('login')}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  <LogIn size={14} />
                  Sign In as Admin
                </button>
              )}
            </div>
          </div>

          {/* Role Matrix & Operator Accounts */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <UserPlus size={15} className="text-emerald-500" />
                Add SOC Operator Account
              </h3>
              <form onSubmit={handleCreateUser} className="space-y-3">
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Username</label>
                  <input
                    type="text"
                    required
                    value={newUserUsername}
                    onChange={(e) => setNewUserUsername(e.target.value)}
                    placeholder="analyst.jane"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Display Name</label>
                  <input
                    type="text"
                    value={newUserDisplayName}
                    onChange={(e) => setNewUserDisplayName(e.target.value)}
                    placeholder="Jane Doe (Tier-2)"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Password (min 8 chars)</label>
                  <input
                    type="password"
                    required
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Role</label>
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as SocRole)}
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  >
                    <option value="analyst">Analyst (Cases, Notes, Threat Feed Sync)</option>
                    <option value="admin">Admin (Full SIEM Config, Webhooks, Users)</option>
                    <option value="viewer">Viewer (Read-only Dashboards &amp; Audit View)</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={creatingUser}
                  className="w-full py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                >
                  {creatingUser ? <Loader2 size={13} className="animate-spin" /> : <UserPlus size={13} />}
                  Create Operator
                </button>
              </form>
            </div>

            <div className="lg:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Shield size={15} className="text-emerald-500" />
                  Registered Operators ({users.length})
                </h3>
                <button
                  type="button"
                  onClick={loadUsers}
                  className="p-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                >
                  <RefreshCw size={13} className={loadingUsers ? 'animate-spin' : ''} />
                </button>
              </div>

              {users.length === 0 ? (
                <div className="rounded-xl border border-dashed border-zinc-300 dark:border-zinc-700 p-6 text-center text-xs text-zinc-500">
                  {authStatus.protectionEnabled && user?.role !== 'admin'
                    ? 'Sign in with an Admin account to view and manage SOC users.'
                    : 'No local SQLite operator accounts registered yet.'}
                </div>
              ) : (
                <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
                  {users.map((u) => (
                    <div key={u.id} className="py-3 flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                          {u.displayName}{' '}
                          <span className="font-mono text-zinc-500 font-normal">@{u.username}</span>
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          Last login: {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : 'Never'}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <select
                          value={u.role}
                          onChange={(e) => handleChangeUserRole(u.id, e.target.value as SocRole)}
                          className="px-2 py-1 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                        >
                          <option value="admin">Admin</option>
                          <option value="analyst">Analyst</option>
                          <option value="viewer">Viewer</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => handleDeleteUser(u.id)}
                          className="p-1.5 rounded-lg border border-red-500/30 text-red-500 hover:bg-red-500/10"
                          title="Delete operator"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: IMMUTABLE AUDIT TRAIL */}
      {subTab === 'audit' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <ScrollText size={15} className="text-emerald-500" />
                Append-Only SOC Audit Trail ({auditTotal} recorded events)
              </h3>
              <p className="text-xs text-zinc-500">
                Records sign-ins, failed logins, role changes, SIEM retention/webhook edits, threat feed syncs, and case updates.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                  placeholder="Filter actor, action, resource..."
                  className="pl-8 pr-3 py-1.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                />
              </div>
              <button
                type="button"
                onClick={loadAuditLogs}
                className="p-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
              >
                <RefreshCw size={14} className={loadingAudit ? 'animate-spin' : ''} />
              </button>
              <button
                type="button"
                onClick={handleExportAuditCsv}
                disabled={auditEntries.length === 0}
                className="px-3 py-1.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-xs font-medium inline-flex items-center gap-1.5 disabled:opacity-45"
              >
                <Download size={13} />
                Export CSV
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-zinc-200 dark:border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-50 dark:bg-zinc-950 text-[11px] uppercase tracking-wider text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                <tr>
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Actor</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Resource</th>
                  <th className="px-3 py-2.5">Details</th>
                  <th className="px-3 py-2.5">Client IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {auditEntries.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                      No audit records match the current filter.
                    </td>
                  </tr>
                ) : (
                  auditEntries.map((entry) => (
                    <tr key={entry.id} className="hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30">
                      <td className="px-3 py-2 font-mono text-[11px] whitespace-nowrap text-zinc-500">
                        {new Date(entry.createdAt).toLocaleString()}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span className="font-semibold text-zinc-900 dark:text-zinc-100">{entry.actor}</span>{' '}
                        <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-[10px] font-mono text-zinc-500">
                          {entry.actorRole}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
                        {entry.action}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-zinc-700 dark:text-zinc-300">
                        {entry.resource}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-zinc-500 max-w-xs truncate">
                        {Object.keys(entry.details || {}).length > 0 ? JSON.stringify(entry.details) : '—'}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-zinc-500 whitespace-nowrap">
                        {entry.ipAddress || '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {blockTarget && (
        <FirewallBlockModal
          ip={blockTarget.ip}
          reason={blockTarget.reason}
          onClose={() => setBlockTarget(null)}
        />
      )}
    </div>
  );
}
