import React, { useEffect, useState, useCallback } from 'react';
import { clsx } from 'clsx';
import {
  CheckSquare,
  Square,
  Plus,
  Trash2,
  ShieldCheck,
  ShieldAlert,
  FileLock2,
  Copy,
  Check,
  Send,
  GitBranch,
  ArrowUpRight,
  RefreshCw,
  Loader2,
  FileText,
  Radar,
  Database,
  Briefcase,
  Lock,
  Upload,
} from 'lucide-react';
import type {
  SocCaseRecord,
  SocCaseNoteType,
  SocCaseChecklistPhase,
  SocEvidenceArtifactType,
  SocApprovalActionType,
  SocCorrelationResult,
} from './SocCaseSlaBadge';

export type CaseWorkbenchTab = 'timeline' | 'checklist' | 'evidence' | 'governance' | 'pivot';

interface SocCaseWorkbenchTabsProps {
  selectedCase: SocCaseRecord;
  activeTab: CaseWorkbenchTab;
  onTabChange: (tab: CaseWorkbenchTab) => void;
  authFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  onCaseUpdated: (updated: SocCaseRecord, refreshList?: boolean) => void;
  onSelectCaseId: (caseId: string) => void;
  onNavigateTab?: (tabId: string, target?: string) => void;
  onNotify: (msg: { type: 'success' | 'error'; text: string }) => void;
  onRequireAuth: () => void;
  pendingApprovalPrompt?: SocApprovalActionType | null;
  onClearApprovalPrompt?: () => void;
}

const PHASE_META: Record<SocCaseChecklistPhase, { label: string; color: string }> = {
  identification: { label: 'Identification', color: 'text-blue-600 dark:text-blue-400 bg-blue-500/10 border-blue-500/25' },
  containment: { label: 'Containment', color: 'text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/25' },
  eradication: { label: 'Eradication', color: 'text-orange-600 dark:text-orange-400 bg-orange-500/10 border-orange-500/25' },
  recovery: { label: 'Recovery', color: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/25' },
  lessons_learned: { label: 'Lessons Learned', color: 'text-indigo-600 dark:text-indigo-400 bg-indigo-500/10 border-indigo-500/25' },
};

const EVIDENCE_TYPES: Array<{ value: SocEvidenceArtifactType; label: string }> = [
  { value: 'log_bundle', label: 'SIEM Log Bundle' },
  { value: 'pcap', label: 'PCAP Capture' },
  { value: 'file_hash', label: 'Malware / Binary Hash' },
  { value: 'ioc_snapshot', label: 'IOC Intel Snapshot' },
  { value: 'firewall_rule', label: 'Firewall Block Rule' },
  { value: 'memory_dump', label: 'Memory / Process Dump' },
  { value: 'screenshot', label: 'Forensic Screenshot' },
  { value: 'other', label: 'Other Artifact' },
];

export function SocCaseWorkbenchTabs({
  selectedCase,
  activeTab,
  onTabChange,
  authFetch,
  onCaseUpdated,
  onSelectCaseId,
  onNavigateTab,
  onNotify,
  onRequireAuth,
  pendingApprovalPrompt,
  onClearApprovalPrompt,
}: SocCaseWorkbenchTabsProps) {
  // Timeline note form
  const [noteType, setNoteType] = useState<SocCaseNoteType>('note');
  const [noteContent, setNoteContent] = useState('');
  const [addingNote, setAddingNote] = useState(false);

  // Checklist form
  const [newStepPhase, setNewStepPhase] = useState<SocCaseChecklistPhase>('containment');
  const [newStepTitle, setNewStepTitle] = useState('');
  const [savingChecklist, setSavingChecklist] = useState(false);

  // Evidence form
  const [evType, setEvType] = useState<SocEvidenceArtifactType>('log_bundle');
  const [evTitle, setEvTitle] = useState('');
  const [evSource, setEvSource] = useState('');
  const [evSha256, setEvSha256] = useState('');
  const [evNotes, setEvNotes] = useState('');
  const [savingEvidence, setSavingEvidence] = useState(false);
  const [hashingFile, setHashingFile] = useState(false);
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);

  // Governance approval form
  const [approvalAction, setApprovalAction] = useState<SocApprovalActionType>('close_critical');
  const [approvalReason, setApprovalReason] = useState('');
  const [submittingApproval, setSubmittingApproval] = useState(false);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [decidingId, setDecidingId] = useState<string | null>(null);

  // Cross-module pivot
  const [correlation, setCorrelation] = useState<SocCorrelationResult | null>(null);
  const [loadingPivot, setLoadingPivot] = useState(false);

  useEffect(() => {
    if (pendingApprovalPrompt) {
      setApprovalAction(pendingApprovalPrompt);
      onTabChange('governance');
      onClearApprovalPrompt?.();
    }
  }, [pendingApprovalPrompt, onTabChange, onClearApprovalPrompt]);

  const loadCorrelation = useCallback(async () => {
    setLoadingPivot(true);
    try {
      const res = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/correlate`);
      const data = await res.json();
      if (res.ok) {
        setCorrelation(data);
      }
    } catch {
      // ignore network error
    } finally {
      setLoadingPivot(false);
    }
  }, [authFetch, selectedCase.id]);

  useEffect(() => {
    setCorrelation(null);
    if (activeTab === 'pivot') {
      loadCorrelation();
    }
  }, [selectedCase.id, activeTab, loadCorrelation]);

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteContent.trim()) return;
    setAddingNote(true);
    try {
      const res = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/notes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: noteContent, noteType }),
      });
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to add note.' });
        return;
      }
      setNoteContent('');
      if (data.caseRecord) onCaseUpdated(data.caseRecord);
    } catch (err: any) {
      onNotify({ type: 'error', text: err?.message || 'Failed to add note.' });
    } finally {
      setAddingNote(false);
    }
  };

  const handleToggleChecklist = async (itemId: string, completed: boolean) => {
    try {
      const res = await authFetch(
        `/api/soc/cases/${encodeURIComponent(selectedCase.id)}/checklist/${encodeURIComponent(itemId)}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ completed }),
        }
      );
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (res.ok && data.caseRecord) {
        onCaseUpdated(data.caseRecord, true);
      }
    } catch {
      onNotify({ type: 'error', text: 'Failed to update checklist step.' });
    }
  };

  const handleAddChecklistStep = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newStepTitle.trim()) return;
    setSavingChecklist(true);
    try {
      const res = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/checklist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phase: newStepPhase, title: newStepTitle }),
      });
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to add checklist step.' });
        return;
      }
      setNewStepTitle('');
      if (data.caseRecord) onCaseUpdated(data.caseRecord, true);
    } finally {
      setSavingChecklist(false);
    }
  };

  const handleDeleteChecklistStep = async (itemId: string) => {
    try {
      const res = await authFetch(
        `/api/soc/cases/${encodeURIComponent(selectedCase.id)}/checklist/${encodeURIComponent(itemId)}`,
        { method: 'DELETE' }
      );
      const data = await res.json();
      if (res.ok && data.caseRecord) {
        onCaseUpdated(data.caseRecord, true);
      }
    } catch {
      onNotify({ type: 'error', text: 'Failed to delete checklist step.' });
    }
  };

  const handleHashLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setHashingFile(true);
    try {
      const buf = await file.arrayBuffer();
      const digestBuf = await window.crypto.subtle.digest('SHA-256', buf);
      const hex = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      setEvSha256(hex);
      if (!evTitle.trim()) setEvTitle(file.name);
      if (!evSource.trim()) setEvSource(`Local upload (${(file.size / 1024).toFixed(1)} KB)`);
    } catch {
      onNotify({ type: 'error', text: 'Could not compute browser SHA-256 for selected file.' });
    } finally {
      setHashingFile(false);
      e.target.value = '';
    }
  };

  const handleAddEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!evTitle.trim()) return;
    setSavingEvidence(true);
    try {
      const res = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/evidence`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          artifactType: evType,
          title: evTitle,
          source: evSource,
          sha256: evSha256.trim() || undefined,
          notes: evNotes,
        }),
      });
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to log evidence.' });
        return;
      }
      setEvTitle('');
      setEvSource('');
      setEvSha256('');
      setEvNotes('');
      onNotify({ type: 'success', text: 'Forensic artifact sealed in Evidence Locker with SHA-256 hash.' });
      if (data.caseRecord) onCaseUpdated(data.caseRecord, true);
    } finally {
      setSavingEvidence(false);
    }
  };

  const handleDeleteEvidence = async (evidenceId: string) => {
    try {
      const res = await authFetch(
        `/api/soc/cases/${encodeURIComponent(selectedCase.id)}/evidence/${encodeURIComponent(evidenceId)}`,
        { method: 'DELETE' }
      );
      const data = await res.json();
      if (res.ok && data.caseRecord) {
        onCaseUpdated(data.caseRecord, true);
      }
    } catch {
      onNotify({ type: 'error', text: 'Failed to remove evidence artifact.' });
    }
  };

  const handleRequestApproval = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!approvalReason.trim()) return;
    setSubmittingApproval(true);
    try {
      const res = await authFetch(`/api/soc/cases/${encodeURIComponent(selectedCase.id)}/approvals`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actionType: approvalAction,
          reason: approvalReason,
        }),
      });
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to submit governance approval request.' });
        return;
      }
      setApprovalReason('');
      onNotify({ type: 'success', text: 'Governance sign-off request queued for peer/lead approval.' });
      if (data.caseRecord) onCaseUpdated(data.caseRecord, true);
    } finally {
      setSubmittingApproval(false);
    }
  };

  const handleDecideApproval = async (approvalId: string, decision: 'approved' | 'rejected') => {
    setDecidingId(approvalId);
    try {
      const res = await authFetch(
        `/api/soc/cases/${encodeURIComponent(selectedCase.id)}/approvals/${encodeURIComponent(approvalId)}/decide`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            decision,
            reviewNote: reviewNotes[approvalId] || '',
          }),
        }
      );
      const data = await res.json();
      if (res.status === 401 || res.status === 403) {
        onRequireAuth();
        onNotify({ type: 'error', text: data.error || 'Analyst authentication required.' });
        return;
      }
      if (!res.ok) {
        onNotify({ type: 'error', text: data.error || 'Failed to record approval decision.' });
        return;
      }
      onNotify({
        type: 'success',
        text:
          decision === 'approved'
            ? 'Governance approval granted and action executed.'
            : 'Governance approval request rejected and logged.',
      });
      if (data.caseRecord) onCaseUpdated(data.caseRecord, true);
    } finally {
      setDecidingId(null);
    }
  };

  const checklist = selectedCase.checklist || [];
  const checklistDone = checklist.filter((i) => i.completed).length;
  const checklistPct = checklist.length > 0 ? Math.round((checklistDone / checklist.length) * 100) : 0;
  const evidence = selectedCase.evidence || [];
  const approvals = selectedCase.approvals || [];
  const pendingCount = approvals.filter((a) => a.status === 'pending').length;

  return (
    <div className="space-y-4">
      {/* Sub-navigation bar */}
      <div className="flex items-center gap-1 border-b border-slate-200 dark:border-slate-800 overflow-x-auto">
        {(
          [
            { id: 'timeline', label: 'Timeline', count: selectedCase.notes?.length || 0, icon: FileText },
            {
              id: 'checklist',
              label: 'IR Checklist',
              count: `${checklistDone}/${checklist.length}`,
              icon: CheckSquare,
            },
            { id: 'evidence', label: 'Evidence Locker', count: evidence.length, icon: FileLock2 },
            {
              id: 'governance',
              label: 'Governance Gate',
              count: pendingCount > 0 ? `${pendingCount} pending` : approvals.length,
              icon: ShieldCheck,
              highlight: pendingCount > 0,
            },
            { id: 'pivot', label: 'Cross-Module Pivot', icon: GitBranch },
          ] as Array<{
            id: CaseWorkbenchTab;
            label: string;
            count?: string | number;
            icon: React.ComponentType<{ size?: number }>;
            highlight?: boolean;
          }>
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onTabChange(tab.id)}
              className={clsx(
                'px-3 py-2 text-xs font-semibold border-b-2 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0',
                active
                  ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                  : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              )}
            >
              <Icon size={13} />
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span
                  className={clsx(
                    'px-1.5 py-0.2 rounded text-[10px] font-mono tabular-nums',
                    tab.highlight
                      ? 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                  )}
                >
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB A: TIMELINE & ANALYST NOTES */}
      {activeTab === 'timeline' && (
        <div className="space-y-3">
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {(selectedCase.notes || []).map((note) => (
              <div
                key={note.id}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-1"
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    {note.author}{' '}
                    <span className="ml-1 px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[10px] uppercase font-mono text-slate-600 dark:text-slate-400">
                      {note.noteType}
                    </span>
                  </span>
                  <span className="text-slate-400 font-mono tabular-nums text-[10px]">
                    {new Date(note.createdAt).toLocaleString()}
                  </span>
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap">
                  {note.content}
                </p>
              </div>
            ))}
          </div>

          <form onSubmit={handleAddNote} className="pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
              <select
                value={noteType}
                onChange={(e) => setNoteType(e.target.value as SocCaseNoteType)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
              >
                <option value="note">Analyst Note</option>
                <option value="containment">Containment Action</option>
                <option value="evidence">Evidence Reference</option>
              </select>
              <input
                type="text"
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Log timestamped finding, containment confirmation, or escalation context..."
                className="flex-1 min-w-[200px] px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
              />
              <button
                type="submit"
                disabled={addingNote || !noteContent.trim()}
                className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Send size={12} />
                Add Note
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TAB B: STRUCTURED NIST IR CHECKLIST */}
      {activeTab === 'checklist' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 px-3.5 py-2.5">
            <div className="space-y-0.5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                NIST SP 800-61 Response Progress
              </div>
              <div className="text-[11px] text-slate-500">
                {checklistDone} of {checklist.length} required response steps verified
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <div className="w-28 h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full rounded-full bg-blue-600 transition-[width] duration-300"
                  style={{ width: `${checklistPct}%` }}
                />
              </div>
              <span className="text-xs font-mono tabular-nums font-bold text-blue-600 dark:text-blue-400">
                {checklistPct}%
              </span>
            </div>
          </div>

          <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
            {checklist.map((item) => {
              const phaseStyle = PHASE_META[item.phase] || PHASE_META.containment;
              return (
                <div
                  key={item.id}
                  className={clsx(
                    'flex items-start gap-2.5 rounded-xl border p-2.5 transition-colors',
                    item.completed
                      ? 'border-slate-200/70 dark:border-slate-800/70 bg-slate-50/40 dark:bg-slate-950/30'
                      : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70'
                  )}
                >
                  <button
                    type="button"
                    onClick={() => handleToggleChecklist(item.id, !item.completed)}
                    className="mt-0.5 text-blue-600 dark:text-blue-400 hover:text-blue-500 shrink-0"
                    title={item.completed ? 'Mark incomplete' : 'Mark verified'}
                  >
                    {item.completed ? <CheckSquare size={16} /> : <Square size={16} className="text-slate-400" />}
                  </button>
                  <div className="flex-1 min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={clsx(
                          'px-1.5 py-0.5 rounded text-[10px] font-mono uppercase border',
                          phaseStyle.color
                        )}
                      >
                        {phaseStyle.label}
                      </span>
                      <span
                        className={clsx(
                          'text-xs',
                          item.completed
                            ? 'line-through text-slate-400 dark:text-slate-500'
                            : 'text-slate-800 dark:text-slate-200 font-medium'
                        )}
                      >
                        {item.title}
                      </span>
                    </div>
                    {item.completed && item.completedBy && (
                      <div className="text-[10px] font-mono text-slate-400">
                        Verified by {item.completedBy} ·{' '}
                        {item.completedAt ? new Date(item.completedAt).toLocaleString() : ''}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeleteChecklistStep(item.id)}
                    className="p-1 rounded text-slate-400 hover:text-red-500 transition-colors shrink-0"
                    title="Remove checklist step"
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              );
            })}
          </div>

          <form onSubmit={handleAddChecklistStep} className="pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
              <select
                value={newStepPhase}
                onChange={(e) => setNewStepPhase(e.target.value as SocCaseChecklistPhase)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
              >
                <option value="identification">Identification</option>
                <option value="containment">Containment</option>
                <option value="eradication">Eradication</option>
                <option value="recovery">Recovery</option>
                <option value="lessons_learned">Lessons Learned</option>
              </select>
              <input
                type="text"
                value={newStepTitle}
                onChange={(e) => setNewStepTitle(e.target.value)}
                placeholder="Add custom response verification step..."
                className="flex-1 min-w-[180px] px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-xs"
              />
              <button
                type="submit"
                disabled={savingChecklist || !newStepTitle.trim()}
                className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Plus size={13} />
                Add Step
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TAB C: FORENSIC EVIDENCE LOCKER */}
      {activeTab === 'evidence' && (
        <div className="space-y-4">
          <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
            {evidence.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center text-xs text-slate-500">
                No forensic artifacts logged yet. Seal PCAPs, log bundles, binary hashes, or firewall rules below with SHA-256 chain-of-custody verification.
              </div>
            ) : (
              evidence.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-1.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="px-1.5 py-0.5 rounded bg-blue-500/10 border border-blue-500/25 text-blue-600 dark:text-blue-400 text-[10px] font-mono uppercase">
                          {ev.artifactType.replace('_', ' ')}
                        </span>
                        <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {ev.title}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {ev.source ? `Source: ${ev.source} · ` : ''}
                        Collected by {ev.collectedBy} · {new Date(ev.collectedAt).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeleteEvidence(ev.id)}
                      className="p-1 rounded text-slate-400 hover:text-red-500 shrink-0"
                      title="Delete evidence record"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 px-2.5 py-1.5">
                    <span className="text-[10px] font-mono text-slate-600 dark:text-slate-300 truncate">
                      SHA-256: {ev.sha256}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(ev.sha256);
                        setCopiedHashId(ev.id);
                        setTimeout(() => setCopiedHashId(null), 1500);
                      }}
                      className="text-slate-400 hover:text-blue-500 shrink-0"
                      title="Copy SHA-256 digest"
                    >
                      {copiedHashId === ev.id ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                    </button>
                  </div>
                  {ev.notes && <p className="text-xs text-slate-600 dark:text-slate-400">{ev.notes}</p>}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={handleAddEvidence}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 p-3.5 space-y-2.5"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <FileLock2 size={13} className="text-blue-500" />
                Seal New Evidence Artifact
              </div>
              <label className="cursor-pointer px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:border-blue-500 inline-flex items-center gap-1.5">
                {hashingFile ? <Loader2 size={11} className="animate-spin" /> : <Upload size={11} />}
                Hash Local File (SHA-256)
                <input type="file" onChange={handleHashLocalFile} className="hidden" />
              </label>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select
                value={evType}
                onChange={(e) => setEvType(e.target.value as SocEvidenceArtifactType)}
                className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              >
                {EVIDENCE_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
              <input
                type="text"
                required
                value={evTitle}
                onChange={(e) => setEvTitle(e.target.value)}
                placeholder="Artifact title (e.g., fw-edge-01_capture.pcap)"
                className="sm:col-span-2 px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input
                type="text"
                value={evSource}
                onChange={(e) => setEvSource(e.target.value)}
                placeholder="Collection source (host, sensor, URL)"
                className="px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              />
              <input
                type="text"
                value={evSha256}
                onChange={(e) => setEvSha256(e.target.value)}
                placeholder="SHA-256 (64 hex chars, or leave blank to auto-seal)"
                className="px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs font-mono"
              />
            </div>
            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
              <input
                type="text"
                value={evNotes}
                onChange={(e) => setEvNotes(e.target.value)}
                placeholder="Chain-of-custody notes or analyst observations..."
                className="flex-1 min-w-[180px] px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              />
              <button
                type="submit"
                disabled={savingEvidence || !evTitle.trim()}
                className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {savingEvidence ? <Loader2 size={12} className="animate-spin" /> : <Lock size={12} />}
                Seal Artifact
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TAB D: CRITICAL GOVERNANCE APPROVAL GATE */}
      {activeTab === 'governance' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3 flex items-start gap-2.5 text-xs">
            <ShieldAlert size={16} className="text-amber-500 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Corporate Incident Governance Policy
              </div>
              <p className="text-slate-600 dark:text-slate-400">
                Closing a <strong>Critical</strong> incident or escalating an incident to Tier-2+ command requires an explicit analyst/lead sign-off recorded in the immutable audit trail.
              </p>
            </div>
          </div>

          <form
            onSubmit={handleRequestApproval}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-3.5 space-y-2.5"
          >
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Submit Sign-Off Request
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select
                value={approvalAction}
                onChange={(e) => setApprovalAction(e.target.value as SocApprovalActionType)}
                className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              >
                <option value="close_critical">Approve Critical Case Closure</option>
                <option value="escalate_critical">Approve Critical Tier Escalation</option>
              </select>
              <input
                type="text"
                required
                value={approvalReason}
                onChange={(e) => setApprovalReason(e.target.value)}
                placeholder="Justification (containment verified, IOC blocked, executive paging needed...)"
                className="sm:col-span-2 px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={submittingApproval || !approvalReason.trim()}
                className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {submittingApproval ? <Loader2 size={12} className="animate-spin" /> : <ShieldCheck size={13} />}
                Request Governance Sign-Off
              </button>
            </div>
          </form>

          <div className="space-y-2">
            {approvals.length === 0 ? (
              <div className="text-xs text-slate-500 text-center py-4">
                No governance approval requests recorded for this case.
              </div>
            ) : (
              approvals.map((ap) => (
                <div
                  key={ap.id}
                  className={clsx(
                    'rounded-xl border p-3 space-y-2',
                    ap.status === 'pending'
                      ? 'border-amber-500/35 bg-amber-500/5'
                      : ap.status === 'approved'
                      ? 'border-emerald-500/25 bg-emerald-500/5'
                      : 'border-red-500/25 bg-red-500/5'
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                      <span
                        className={clsx(
                          'px-1.5 py-0.5 rounded text-[10px] font-mono uppercase border',
                          ap.status === 'pending' &&
                            'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
                          ap.status === 'approved' &&
                            'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
                          ap.status === 'rejected' &&
                            'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30'
                        )}
                      >
                        {ap.status}
                      </span>
                      <span>
                        {ap.actionType === 'close_critical'
                          ? 'Critical Closure Sign-Off'
                          : 'Critical Tier Escalation'}
                      </span>
                    </div>
                    <span className="text-[10px] font-mono text-slate-400">
                      Requested by {ap.requestedBy} · {new Date(ap.requestedAt).toLocaleString()}
                    </span>
                  </div>
                  <p className="text-xs text-slate-700 dark:text-slate-300">{ap.reason}</p>

                  {ap.status === 'pending' ? (
                    <div className="flex flex-wrap items-center gap-2 pt-1.5 border-t border-slate-200/70 dark:border-slate-800/70">
                      <input
                        type="text"
                        value={reviewNotes[ap.id] || ''}
                        onChange={(e) =>
                          setReviewNotes((prev) => ({ ...prev, [ap.id]: e.target.value }))
                        }
                        placeholder="Optional reviewer sign-off note..."
                        className="flex-1 min-w-[160px] px-2.5 py-1 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
                      />
                      <button
                        type="button"
                        disabled={decidingId === ap.id}
                        onClick={() => handleDecideApproval(ap.id, 'approved')}
                        className="px-3 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap"
                      >
                        Approve &amp; Execute
                      </button>
                      <button
                        type="button"
                        disabled={decidingId === ap.id}
                        onClick={() => handleDecideApproval(ap.id, 'rejected')}
                        className="px-3 py-1 rounded-lg border border-red-500/35 text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-50 text-xs font-semibold whitespace-nowrap"
                      >
                        Reject
                      </button>
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-500 font-mono">
                      Reviewed by {ap.reviewedBy} ·{' '}
                      {ap.reviewedAt ? new Date(ap.reviewedAt).toLocaleString() : ''}
                      {ap.reviewNote ? ` — "${ap.reviewNote}"` : ''}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB E: ONE-CLICK CROSS-MODULE PIVOT */}
      {activeTab === 'pivot' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-slate-500">
              Live correlation across SIEM Syslog, Attack Surface Drift, Local IOC DB, and sibling cases for{' '}
              <span className="font-mono text-slate-800 dark:text-slate-200">
                {selectedCase.sourceIps.length + selectedCase.affectedHosts.length} linked indicator(s)
              </span>
              .
            </div>
            <button
              type="button"
              onClick={loadCorrelation}
              disabled={loadingPivot}
              className="px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-blue-600 inline-flex items-center gap-1.5"
            >
              <RefreshCw size={12} className={loadingPivot ? 'animate-spin' : ''} />
              Re-Correlate
            </button>
          </div>

          {loadingPivot && !correlation ? (
            <div className="py-10 flex items-center justify-center gap-2 text-xs text-slate-500">
              <Loader2 size={16} className="animate-spin text-blue-500" />
              Querying SIEM logs, drift telemetry, and local IOC intelligence...
            </div>
          ) : !correlation ? (
            <div className="text-xs text-slate-500 text-center py-6">
              Click Re-Correlate to fetch cross-module telemetry.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {/* SIEM Syslog Pivot */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                    <FileText size={13} className="text-blue-500" />
                    SIEM Syslog Hits ({correlation.siemEvents.length})
                  </div>
                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigateTab('syslogsiem', correlation.indicators[0] || undefined)
                      }
                      className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                    >
                      Open SIEM <ArrowUpRight size={11} />
                    </button>
                  )}
                </div>
                {correlation.siemEvents.length === 0 ? (
                  <p className="text-[11px] text-slate-500">No matching syslog records found.</p>
                ) : (
                  <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                    {correlation.siemEvents.slice(0, 8).map((ev) => (
                      <div
                        key={ev.id}
                        className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2 text-[11px] space-y-0.5"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-slate-500">
                          <span>
                            {ev.sourceIp} · {ev.hostname}
                          </span>
                          <span>{new Date(ev.receivedAt).toLocaleTimeString()}</span>
                        </div>
                        <div className="text-slate-700 dark:text-slate-300 line-clamp-2">{ev.message}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Attack Surface Drift Pivot */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                    <Radar size={13} className="text-indigo-500" />
                    Attack Surface Drift ({correlation.driftEvents.length})
                  </div>
                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigateTab('secmon', correlation.indicators[0] || undefined)
                      }
                      className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                    >
                      Open SecMon <ArrowUpRight size={11} />
                    </button>
                  )}
                </div>
                {correlation.driftEvents.length === 0 ? (
                  <p className="text-[11px] text-slate-500">No linked port/CVE drift events.</p>
                ) : (
                  <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                    {correlation.driftEvents.slice(0, 6).map((d) => (
                      <div
                        key={d.id}
                        className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2 text-[11px] space-y-0.5"
                      >
                        <div className="flex items-center justify-between font-mono text-[10px]">
                          <span className="font-semibold text-slate-800 dark:text-slate-200">{d.target}</span>
                          <span className="uppercase text-amber-600 dark:text-amber-400">{d.severity}</span>
                        </div>
                        <div className="text-slate-600 dark:text-slate-400 line-clamp-2">{d.summary}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Local IOC Intelligence Pivot */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                    <Database size={13} className="text-red-500" />
                    Local IOC Matches ({correlation.iocRecords.length})
                  </div>
                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigateTab('iocdb', correlation.indicators[0] || undefined)
                      }
                      className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                    >
                      Open IOC DB <ArrowUpRight size={11} />
                    </button>
                  )}
                </div>
                {correlation.iocRecords.length === 0 ? (
                  <p className="text-[11px] text-slate-500">No indicators matched in Local IOC DB.</p>
                ) : (
                  <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                    {correlation.iocRecords.slice(0, 6).map((ioc) => (
                      <div
                        key={ioc.id}
                        className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2 text-[11px] flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="font-mono font-semibold text-slate-800 dark:text-slate-200 truncate">
                            {ioc.indicator}
                          </div>
                          <div className="text-[10px] text-slate-500 truncate">
                            {ioc.malwareFamily || ioc.threatActor || ioc.type.toUpperCase()}
                          </div>
                        </div>
                        <span className="px-1.5 py-0.5 rounded bg-red-500/10 border border-red-500/25 text-red-600 dark:text-red-400 text-[10px] font-mono uppercase shrink-0">
                          {ioc.verdict}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Related SOC Cases */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <Briefcase size={13} className="text-emerald-500" />
                  Related SOC Cases ({correlation.relatedCases.length})
                </div>
                {correlation.relatedCases.length === 0 ? (
                  <p className="text-[11px] text-slate-500">No other cases share these IPs or hosts.</p>
                ) : (
                  <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                    {correlation.relatedCases.map((rc) => (
                      <button
                        key={rc.id}
                        type="button"
                        onClick={() => onSelectCaseId(rc.id)}
                        className="w-full text-left rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-blue-500/50 p-2 text-[11px] space-y-0.5 transition-colors"
                      >
                        <div className="flex items-center justify-between font-mono text-[10px]">
                          <span className="font-semibold text-blue-600 dark:text-blue-400">
                            {rc.caseNumber}
                          </span>
                          <span className="uppercase text-slate-500">{rc.status}</span>
                        </div>
                        <div className="text-slate-800 dark:text-slate-200 line-clamp-1 font-medium">
                          {rc.title}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
