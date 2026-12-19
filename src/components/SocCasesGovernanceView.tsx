import React, { useCallback, useEffect, useState } from 'react';
import {
  Briefcase,
  Shield,
  FileDown,
  Plus,
  Search,
  Clock,
  CheckCircle2,
  AlertTriangle,
  Users,
  ScrollText,
  Lock,
  Unlock,
  UserPlus,
  Trash2,
  Send,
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
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import { useSocAuth, type SocRole, type SocUserPublic } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import FirewallBlockModal from './FirewallBlockModal';
import {
  exportIncidentCasePdf,
  exportSiemExecutiveDigestPdf,
  type PdfExecutiveSummaryPayload,
} from '../utils/siemPdfReports';

type CaseStatus = 'open' | 'investigating' | 'contained' | 'closed';
type CaseSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
type CaseNoteType = 'note' | 'status_change' | 'containment' | 'evidence';

interface SocCaseNote {
  id: string;
  caseId: string;
  author: string;
  noteType: CaseNoteType;
  content: string;
  createdAt: string;
}

interface SocCaseRecord {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  severity: CaseSeverity;
  status: CaseStatus;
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
  closedAt: string | null;
  mttrMinutes: number | null;
  noteCount?: number;
  notes?: SocCaseNote[];
}

interface CaseStats {
  total: number;
  open: number;
  investigating: number;
  contained: number;
  closed: number;
  avgMttrMinutes: number | null;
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

const SEVERITY_BADGE: Record<CaseSeverity, string> = {
  Critical: 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Low: 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30',
};

const STATUS_BADGE: Record<CaseStatus, string> = {
  open: 'bg-red-500/12 text-red-600 dark:text-red-400 border-red-500/25',
  investigating: 'bg-amber-500/12 text-amber-600 dark:text-amber-400 border-amber-500/25',
  contained: 'bg-sky-500/12 text-sky-600 dark:text-sky-400 border-sky-500/25',
  closed: 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 border-emerald-500/25',
};

function formatMttr(mins: number | null | undefined): string {
  if (mins === null || mins === undefined) return '—';
  if (mins < 60) return `${mins}m`;
  return `${Math.floor(mins / 60)}h ${mins % 60}m`;
}

export default function SocCasesGovernanceView() {
  const { showToast } = useToast();
  const { status: authStatus, user, openAuthModal, logout, authFetch, refreshStatus } = useSocAuth();
  const { inspectIp } = useIpInspect();

  const [subTab, setSubTab] = useState<'cases' | 'access' | 'audit'>('cases');

  // Cases State
  const [cases, setCases] = useState<SocCaseRecord[]>([]);
  const [stats, setStats] = useState<CaseStats>({
    total: 0,
    open: 0,
    investigating: 0,
    contained: 0,
    closed: 0,
    avgMttrMinutes: null,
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
  const [newSeverity, setNewSeverity] = useState<CaseSeverity>('High');
  const [newAssignee, setNewAssignee] = useState('');
  const [newMitre, setNewMitre] = useState('');
  const [newIps, setNewIps] = useState('');
  const [newHosts, setNewHosts] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  // Note & Edit State
  const [noteContent, setNoteContent] = useState('');
  const [noteType, setNoteType] = useState<CaseNoteType>('note');
  const [addingNote, setAddingNote] = useState(false);
  const [assigneeDraft, setAssigneeDraft] = useState('');
  const [savingCaseUpdate, setSavingCaseUpdate] = useState(false);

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

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCase || !noteContent.trim() || addingNote) return;
    setAddingNote(true);
    try {
      const resp = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/notes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: noteContent.trim(), noteType }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to add note.', 'error');
        return;
      }
      setNoteContent('');
      if (data.caseRecord) setSelectedCase(data.caseRecord);
      loadCases();
      showToast('Investigation note recorded.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to add note.', 'error');
    } finally {
      setAddingNote(false);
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
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2.5">
              <Briefcase size={20} className="text-emerald-500" />
              SOC Incident Cases, Governance &amp; Audit Trail
            </h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl">
              Track promoted SIEM alerts and correlated attacks through containment and closure, export executive PDF digests, manage operator roles, and review the immutable SOC audit log.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportExecutivePdf}
              disabled={exportingExecPdf}
              className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
            >
              {exportingExecPdf ? <Loader2 size={14} className="animate-spin" /> : <FileDown size={14} />}
              Export Executive SIEM PDF
            </button>
            {!authStatus.initialized ? (
              <button
                type="button"
                onClick={() => openAuthModal('bootstrap')}
                className="px-3.5 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
              >
                <Lock size={14} />
                Claim Admin Password
              </button>
            ) : user ? (
              <button
                type="button"
                onClick={logout}
                className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5"
              >
                <LogOut size={13} />
                Sign Out ({user.username})
              </button>
            ) : (
              <button
                type="button"
                onClick={() => openAuthModal('login')}
                className="px-3.5 py-2 rounded-xl bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <LogIn size={13} />
                Operator Sign In
              </button>
            )}
          </div>
        </div>

        {/* Sub-Navigation */}
        <div className="flex flex-wrap items-center gap-2 mt-5 pt-4 border-t border-zinc-200 dark:border-zinc-800">
          <button
            type="button"
            onClick={() => setSubTab('cases')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors',
              subTab === 'cases'
                ? 'bg-emerald-600 text-white'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
            )}
          >
            <Briefcase size={13} />
            Incident Cases ({stats.total})
          </button>
          <button
            type="button"
            onClick={() => setSubTab('access')}
            className={clsx(
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors',
              subTab === 'access'
                ? 'bg-emerald-600 text-white'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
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
              'px-3.5 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 transition-colors',
              subTab === 'audit'
                ? 'bg-emerald-600 text-white'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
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
          {/* KPI Strip */}
          <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
            {[
              { label: 'Total Cases', value: stats.total, color: 'text-zinc-900 dark:text-zinc-100' },
              { label: 'Open', value: stats.open, color: 'text-red-500' },
              { label: 'Investigating', value: stats.investigating, color: 'text-amber-500' },
              { label: 'Contained', value: stats.contained, color: 'text-sky-500' },
              { label: 'Closed', value: stats.closed, color: 'text-emerald-500' },
              { label: 'Avg MTTR', value: formatMttr(stats.avgMttrMinutes), color: 'text-purple-500' },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5"
              >
                <div className={clsx('text-xl font-bold font-mono tabular-nums', kpi.color)}>{kpi.value}</div>
                <div className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">{kpi.label}</div>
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
              className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Plus size={14} />
              New Incident Case
            </button>
          </div>

          {/* Inline Create Case Form */}
          {showCreateCase && (
            <form
              onSubmit={handleCreateCase}
              className="bg-white dark:bg-zinc-900 border border-emerald-500/35 rounded-2xl p-5 space-y-4"
            >
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Open New SOC Incident Case</h3>
                <button
                  type="button"
                  onClick={() => setShowCreateCase(false)}
                  className="text-xs text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
                >
                  Cancel
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="md:col-span-2 space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Incident Title *</label>
                  <input
                    type="text"
                    required
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    placeholder="e.g., Coordinated SSH Brute-Force Against Core Gateway"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Severity</label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as CaseSeverity)}
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Assignee</label>
                  <input
                    type="text"
                    value={newAssignee}
                    onChange={(e) => setNewAssignee(e.target.value)}
                    placeholder="e.g., Tier-2 SOC"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">MITRE ATT&amp;CK Tactic</label>
                  <input
                    type="text"
                    value={newMitre}
                    onChange={(e) => setNewMitre(e.target.value)}
                    placeholder="e.g., Credential Access (TA0006)"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Attacker IPs (comma separated)</label>
                  <input
                    type="text"
                    value={newIps}
                    onChange={(e) => setNewIps(e.target.value)}
                    placeholder="185.220.101.44, 45.142.120.10"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono"
                  />
                </div>
                <div className="md:col-span-3 space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Affected Hosts (comma separated)</label>
                  <input
                    type="text"
                    value={newHosts}
                    onChange={(e) => setNewHosts(e.target.value)}
                    placeholder="edge-fw-01, core-rtr-02"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono"
                  />
                </div>
                <div className="md:col-span-3 space-y-1">
                  <label className="text-[11px] font-medium text-zinc-600 dark:text-zinc-400">Incident Summary</label>
                  <textarea
                    rows={3}
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                    placeholder="Describe observed behavior, impacted assets, and initial containment steps..."
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="submit"
                  disabled={creatingCase}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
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
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-8 text-center space-y-2">
                  <Briefcase size={24} className="mx-auto text-zinc-400" />
                  <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">No Incident Cases Yet</div>
                  <p className="text-xs text-zinc-500">
                    Click <strong>Create Case</strong> on any SIEM alert or correlated attack chain, or open a manual case above.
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
                          ? 'bg-emerald-500/8 border-emerald-500/45 shadow-xs'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-mono font-bold text-zinc-500 dark:text-zinc-400">
                          {c.caseNumber}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-semibold', SEVERITY_BADGE[c.severity])}>
                            {c.severity}
                          </span>
                          <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-semibold uppercase', STATUS_BADGE[c.status])}>
                            {c.status}
                          </span>
                        </div>
                      </div>
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 line-clamp-2">{c.title}</div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
                        <span>Assignee: {c.assignee}</span>
                        <span>{new Date(c.updatedAt).toLocaleString()}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* Case Detail Dossier */}
            <div className="lg:col-span-7">
              {loadingDetail ? (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-12 flex items-center justify-center text-xs text-zinc-500 gap-2">
                  <Loader2 size={16} className="animate-spin text-emerald-500" />
                  Loading incident dossier...
                </div>
              ) : !selectedCase ? (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-12 text-center text-xs text-zinc-500">
                  Select an incident case on the left to inspect evidence, update containment status, add analyst notes, or export an Incident PDF Report.
                </div>
              ) : (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-4">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-mono font-bold text-emerald-600 dark:text-emerald-400">
                          {selectedCase.caseNumber}
                        </span>
                        <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-bold', SEVERITY_BADGE[selectedCase.severity])}>
                          {selectedCase.severity}
                        </span>
                        <span className={clsx('px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase', STATUS_BADGE[selectedCase.status])}>
                          {selectedCase.status}
                        </span>
                        {selectedCase.mttrMinutes !== null && (
                          <span className="text-[11px] font-mono text-purple-600 dark:text-purple-400 inline-flex items-center gap-1">
                            <Clock size={11} /> MTTR: {formatMttr(selectedCase.mttrMinutes)}
                          </span>
                        )}
                      </div>
                      <h3 className="text-base font-bold text-zinc-900 dark:text-zinc-100">{selectedCase.title}</h3>
                      <p className="text-xs text-zinc-600 dark:text-zinc-400 whitespace-pre-wrap">
                        {selectedCase.description || 'No description provided.'}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => exportIncidentCasePdf(selectedCase)}
                        className="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        <FileDown size={13} />
                        Case PDF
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

                  {/* Workflow Status & Assignee */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                        Workflow Stage
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {(['open', 'investigating', 'contained', 'closed'] as CaseStatus[]).map((st) => (
                          <button
                            key={st}
                            type="button"
                            disabled={savingCaseUpdate || selectedCase.status === st}
                            onClick={() => handleUpdateCase(selectedCase.id, { status: st })}
                            className={clsx(
                              'px-2.5 py-1 rounded-lg border text-[11px] font-semibold capitalize transition-colors',
                              selectedCase.status === st
                                ? 'bg-emerald-600 border-emerald-600 text-white'
                                : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:border-emerald-500/50'
                            )}
                          >
                            {st}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">Assignee</div>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={assigneeDraft}
                          onChange={(e) => setAssigneeDraft(e.target.value)}
                          className="flex-1 px-2.5 py-1 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                        />
                        <button
                          type="button"
                          disabled={savingCaseUpdate}
                          onClick={() => handleUpdateCase(selectedCase.id, { assignee: assigneeDraft })}
                          className="px-2.5 py-1 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-semibold"
                        >
                          Save
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Linked Attacker IPs + One-Click Block */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 p-3 space-y-2">
                      <div className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5">
                        <Globe size={12} className="text-red-500" />
                        Linked Attacker IPs ({selectedCase.sourceIps.length})
                      </div>
                      {selectedCase.sourceIps.length === 0 ? (
                        <div className="text-xs text-zinc-500">None attached</div>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {selectedCase.sourceIps.map((ip) => (
                            <span
                              key={ip}
                              className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono"
                            >
                              <button
                                type="button"
                                onClick={() => inspectIp(ip, `${selectedCase.caseNumber}: ${selectedCase.title}`)}
                                className="inline-flex items-center gap-1 hover:text-emerald-500 transition-colors"
                                title="Open Unified IP Quick-Inspect Drawer"
                              >
                                <Crosshair size={11} className="text-emerald-500" />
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

                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 p-3 space-y-2">
                      <div className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5">
                        <Server size={12} className="text-sky-500" />
                        Affected Hosts &amp; MITRE Context
                      </div>
                      <div className="flex flex-wrap gap-1.5 text-xs">
                        {selectedCase.affectedHosts.map((h) => (
                          <span
                            key={h}
                            className="px-2 py-0.5 rounded-md bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px]"
                          >
                            {h}
                          </span>
                        ))}
                        {selectedCase.mitreTactic && (
                          <span className="px-2 py-0.5 rounded-md bg-purple-500/10 border border-purple-500/25 text-purple-600 dark:text-purple-400 text-[11px] inline-flex items-center gap-1">
                            <Tag size={10} /> {selectedCase.mitreTactic}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Investigation Timeline & Add Note */}
                  <div className="space-y-3">
                    <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                      Investigation Timeline ({selectedCase.notes?.length || 0})
                    </div>
                    <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                      {(selectedCase.notes || []).map((note) => (
                        <div
                          key={note.id}
                          className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/60 p-3 space-y-1"
                        >
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                              {note.author}{' '}
                              <span className="ml-1 px-1.5 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-[10px] uppercase text-zinc-600 dark:text-zinc-400">
                                {note.noteType}
                              </span>
                            </span>
                            <span className="text-zinc-400 font-mono text-[10px]">
                              {new Date(note.createdAt).toLocaleString()}
                            </span>
                          </div>
                          <p className="text-xs text-zinc-700 dark:text-zinc-300 whitespace-pre-wrap">{note.content}</p>
                        </div>
                      ))}
                    </div>

                    <form onSubmit={handleAddNote} className="space-y-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
                      <div className="flex items-center gap-2">
                        <select
                          value={noteType}
                          onChange={(e) => setNoteType(e.target.value as CaseNoteType)}
                          className="px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                        >
                          <option value="note">Analyst Note</option>
                          <option value="containment">Containment Action</option>
                          <option value="evidence">Evidence Artifact</option>
                        </select>
                        <input
                          type="text"
                          value={noteContent}
                          onChange={(e) => setNoteContent(e.target.value)}
                          placeholder="Add timestamped investigation finding, firewall block confirmation, or handoff note..."
                          className="flex-1 px-3 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs"
                        />
                        <button
                          type="submit"
                          disabled={addingNote || !noteContent.trim()}
                          className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1"
                        >
                          <Send size={12} />
                          Add
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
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
