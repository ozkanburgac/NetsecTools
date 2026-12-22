import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ShieldCheck,
  Server,
  Lock,
  FileText,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Search,
  ExternalLink,
  Plus,
  Download,
  FileJson,
  CalendarClock,
  Play,
  Trash2,
  Copy,
  Check,
  Briefcase,
  Edit3,
  X,
  Link2,
} from 'lucide-react';
import { useToast } from './Toast';
import {
  exportExecutiveBriefingPdf,
  exportExecutiveBriefingJson,
  type BriefingPdfInput,
} from '../utils/complianceBriefingPdf';

type ComplianceFrameworkId = 'SOC2' | 'ISO27001' | 'NIST_CSF' | 'PCI_DSS';
type ControlStatus = 'pass' | 'warn' | 'fail';
type AssetCriticalityTier = 'Tier-0' | 'Tier-1' | 'Tier-2' | 'Tier-3';

interface ComplianceControl {
  id: string;
  framework: ComplianceFrameworkId;
  frameworkName: string;
  code: string;
  title: string;
  category: string;
  description: string;
  autoStatus: ControlStatus;
  effectiveStatus: ControlStatus;
  statusOverride: ControlStatus | null;
  score: number;
  liveMetricLabel: string;
  liveEvidenceSummary: string;
  remediationAction: string;
  pivotTab: string;
  owner: string;
  evidenceNote: string;
  lastReviewedBy: string | null;
  lastReviewedAt: string | null;
  linkedCaseId: string | null;
}

interface FrameworkSummary {
  id: ComplianceFrameworkId;
  name: string;
  edition: string;
  scorePct: number;
  totalControls: number;
  passCount: number;
  warnCount: number;
  failCount: number;
}

interface CompliancePostureData {
  evaluatedAt: string;
  overallScorePct: number;
  readinessGrade: 'Audit Ready' | 'Conditional' | 'At Risk';
  totalControls: number;
  passCount: number;
  warnCount: number;
  failCount: number;
  frameworks: FrameworkSummary[];
  controls: ComplianceControl[];
  telemetrySummary: {
    activeCases: number;
    breachedSlaCount: number;
    pendingApprovalsCount: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    collectorHealthy: boolean;
    openSiemAlerts: number;
    activePlaybooks: number;
    activeDriftRules: number;
    monitoredTargets: number;
    pinnedBaselines: number;
    openDriftEvents: number;
    iocCount: number;
    auditChainValid: boolean;
    auditChainCount: number;
  };
}

interface AssetRiskProfile {
  assetKey: string;
  displayName: string;
  assetType: 'host' | 'ip' | 'domain' | 'service' | 'cidr';
  criticalityTier: AssetCriticalityTier;
  businessOwner: string;
  department: string;
  environment: string;
  notes: string;
  riskScore: number;
  riskLevel: 'Critical' | 'High' | 'Medium' | 'Low';
  sources: string[];
  signals: {
    openSocCases: number;
    criticalSocCases: number;
    breachedSlaCases: number;
    openDriftEvents: number;
    criticalDriftEvents: number;
    vulnFindings: number;
    cveFindings: number;
    openPortsCount: number;
    highSeveritySiemEvents: number;
    iocHits: number;
    baselinePinned: boolean;
  };
  linkedCaseIds: string[];
  monitoredTargetId: string | null;
  lastSeenAt: string;
  updatedAt: string | null;
}

interface AssetRiskSummary {
  totalAssets: number;
  criticalRiskCount: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  avgRiskScore: number;
  tier0Count: number;
}

interface AuditLogEntry {
  id: string;
  chainSeq: number;
  prevHash: string;
  entryHash: string;
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  details: Record<string, unknown>;
  ipAddress: string;
  createdAt: string;
}

interface AuditVerification {
  valid: boolean;
  totalChecked: number;
  brokenCount: number;
  genesisHash: string;
  headHash: string;
  verifiedAt: string;
  brokenEntries: Array<{ id: string; chainSeq: number; reason: string }>;
}

interface BriefingSchedule {
  id: string;
  name: string;
  cadence: 'daily' | 'weekly' | 'monthly';
  audience: string;
  recipients: string[];
  sections: string[];
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  createdAt: string;
}

interface ComplianceRiskCenterViewProps {
  organizationName: string;
  onNavigateTab: (tabId: string, target?: string) => void;
}

type SubTab = 'controls' | 'assets' | 'audit' | 'briefings';

export default function ComplianceRiskCenterView({
  organizationName,
  onNavigateTab,
}: ComplianceRiskCenterViewProps) {
  const { showToast } = useToast();
  const [activeSubTab, setActiveSubTab] = useState<SubTab>('controls');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // State
  const [posture, setPosture] = useState<CompliancePostureData | null>(null);
  const [assets, setAssets] = useState<AssetRiskProfile[]>([]);
  const [assetSummary, setAssetSummary] = useState<AssetRiskSummary | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditVerify, setAuditVerify] = useState<AuditVerification | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [schedules, setSchedules] = useState<BriefingSchedule[]>([]);
  const [briefingHistory, setBriefingHistory] = useState<BriefingPdfInput[]>([]);

  // Controls Filters & Attestation Drawer
  const [fwFilter, setFwFilter] = useState<'ALL' | ComplianceFrameworkId>('ALL');
  const [statusFilter, setStatusFilter] = useState<'all' | ControlStatus>('all');
  const [controlSearch, setControlSearch] = useState('');
  const [attestingControl, setAttestingControl] = useState<ComplianceControl | null>(null);
  const [attestOverride, setAttestOverride] = useState<'auto' | ControlStatus>('auto');
  const [attestOwner, setAttestOwner] = useState('');
  const [attestNote, setAttestNote] = useState('');
  const [savingAttest, setSavingAttest] = useState(false);
  const [openingCaseControlId, setOpeningCaseControlId] = useState<string | null>(null);

  // Asset Filters & Metadata Editor
  const [assetSearch, setAssetSearch] = useState('');
  const [assetRiskFilter, setAssetRiskFilter] = useState<'all' | 'Critical' | 'High' | 'Medium' | 'Low'>('all');
  const [assetTierFilter, setAssetTierFilter] = useState<'all' | AssetCriticalityTier>('all');
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [assetForm, setAssetForm] = useState({
    assetKey: '',
    displayName: '',
    assetType: 'host' as AssetRiskProfile['assetType'],
    criticalityTier: 'Tier-1' as AssetCriticalityTier,
    businessOwner: '',
    department: 'Infrastructure Ops',
    environment: 'Production',
    notes: '',
  });
  const [savingAsset, setSavingAsset] = useState(false);

  // Audit Search
  const [auditSearch, setAuditSearch] = useState('');
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);

  // Briefings Forms
  const [generatingBriefing, setGeneratingBriefing] = useState(false);
  const [customBriefTitle, setCustomBriefTitle] = useState('');
  const [customBriefAudience, setCustomBriefAudience] = useState('Executive Board & Audit Committee');
  const [showScheduleForm, setShowScheduleForm] = useState(false);
  const [scheduleForm, setScheduleForm] = useState({
    name: '',
    cadence: 'weekly' as 'daily' | 'weekly' | 'monthly',
    audience: 'CISO & Security Leadership',
    recipients: 'ciso@enterprise.local, compliance@enterprise.local',
  });
  const [savingSchedule, setSavingSchedule] = useState(false);

  const loadAll = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setRefreshing(true);
    try {
      const [postureRes, assetsRes, auditRes, verifyRes, briefRes] = await Promise.all([
        fetch('/api/compliance/posture'),
        fetch('/api/assets/risk-profiles'),
        fetch('/api/soc/audit?limit=150'),
        fetch('/api/soc/audit/verify'),
        fetch('/api/briefings/schedules'),
      ]);

      if (postureRes.ok) setPosture(await postureRes.json());
      if (assetsRes.ok) {
        const ad = await assetsRes.json();
        setAssets(Array.isArray(ad.profiles) ? ad.profiles : []);
        setAssetSummary(ad.summary || null);
      }
      if (auditRes.ok) {
        const au = await auditRes.json();
        setAuditEntries(Array.isArray(au.entries) ? au.entries : []);
        setAuditTotal(Number(au.total || 0));
      }
      if (verifyRes.ok) setAuditVerify(await verifyRes.json());
      if (briefRes.ok) {
        const bd = await briefRes.json();
        setSchedules(Array.isArray(bd.schedules) ? bd.schedules : []);
        setBriefingHistory(Array.isArray(bd.history) ? bd.history : []);
      }
    } catch (err: any) {
      showToast(err?.message || 'Unable to load compliance posture data.', 'error');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleOpenAttest = (ctrl: ComplianceControl) => {
    setAttestingControl(ctrl);
    setAttestOverride(ctrl.statusOverride || 'auto');
    setAttestOwner(ctrl.owner || 'Security Governance');
    setAttestNote(ctrl.evidenceNote || '');
  };

  const handleSaveAttest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!attestingControl) return;
    setSavingAttest(true);
    try {
      const res = await fetch(`/api/compliance/controls/${encodeURIComponent(attestingControl.id)}/attest`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          statusOverride: attestOverride,
          owner: attestOwner,
          evidenceNote: attestNote,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to save attestation.');
      setPosture(data);
      setAttestingControl(null);
      showToast(`Saved control attestation for ${attestingControl.frameworkName} ${attestingControl.code}.`, 'success');
      loadAll(true);
    } catch (err: any) {
      showToast(err?.message || 'Could not update control attestation.', 'error');
    } finally {
      setSavingAttest(false);
    }
  };

  const handleOpenRemediationCase = async (ctrl: ComplianceControl) => {
    setOpeningCaseControlId(ctrl.id);
    try {
      const res = await fetch(`/api/compliance/controls/${encodeURIComponent(ctrl.id)}/open-case`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to open remediation case.');
      if (data.posture) setPosture(data.posture);
      showToast(`Opened SOC Case ${data.caseRecord?.caseNumber} for ${ctrl.code}.`, 'success');
      loadAll(true);
    } catch (err: any) {
      showToast(err?.message || 'Unable to create SOC case.', 'error');
    } finally {
      setOpeningCaseControlId(null);
    }
  };

  const handleEditAsset = (asset: AssetRiskProfile) => {
    setAssetForm({
      assetKey: asset.assetKey,
      displayName: asset.displayName,
      assetType: asset.assetType,
      criticalityTier: asset.criticalityTier,
      businessOwner: asset.businessOwner === 'Unassigned Owner' ? '' : asset.businessOwner,
      department: asset.department,
      environment: asset.environment,
      notes: asset.notes || '',
    });
    setShowAssetForm(true);
  };

  const handleSaveAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assetForm.assetKey.trim()) return;
    setSavingAsset(true);
    try {
      const res = await fetch('/api/assets/risk-profiles', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(assetForm),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to save asset.');
      setAssets(Array.isArray(data.profiles) ? data.profiles : []);
      setAssetSummary(data.summary || null);
      setShowAssetForm(false);
      setAssetForm({
        assetKey: '',
        displayName: '',
        assetType: 'host',
        criticalityTier: 'Tier-1',
        businessOwner: '',
        department: 'Infrastructure Ops',
        environment: 'Production',
        notes: '',
      });
      showToast('Corporate asset risk profile saved and audited.', 'success');
      loadAll(true);
    } catch (err: any) {
      showToast(err?.message || 'Failed to save asset metadata.', 'error');
    } finally {
      setSavingAsset(false);
    }
  };

  const handleVerifyHashChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await fetch('/api/soc/audit/verify');
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Verification failed.');
      setAuditVerify(data);
      showToast(
        data.valid
          ? `Cryptographic SHA-256 chain verified across ${data.totalChecked} entries.`
          : `Integrity alert: ${data.brokenCount} broken chain link(s) detected.`,
        data.valid ? 'success' : 'error'
      );
    } catch (err: any) {
      showToast(err?.message || 'Audit verification failed.', 'error');
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleExportAuditChainJson = () => {
    const bundle = {
      exportedAt: new Date().toISOString(),
      organizationName,
      verification: auditVerify,
      totalEntries: auditTotal,
      entries: auditEntries,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Immutable_Audit_Chain_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Exported tamper-evident SHA-256 audit ledger JSON.', 'success');
  };

  const handleGenerateBriefing = async (scheduleId?: string) => {
    setGeneratingBriefing(true);
    try {
      const res = await fetch('/api/briefings/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scheduleId: scheduleId || null,
          title: scheduleId ? undefined : customBriefTitle.trim() || `${organizationName} Executive Risk Briefing`,
          audience: scheduleId ? undefined : customBriefAudience.trim() || 'Executive Leadership',
          organizationName,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to generate executive briefing.');
      if (Array.isArray(data.schedules)) setSchedules(data.schedules);
      if (Array.isArray(data.history)) setBriefingHistory(data.history);
      setCustomBriefTitle('');
      showToast(`Generated signed executive briefing (${data.briefing?.id}).`, 'success');
      loadAll(true);
    } catch (err: any) {
      showToast(err?.message || 'Failed to generate briefing.', 'error');
    } finally {
      setGeneratingBriefing(false);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scheduleForm.name.trim()) return;
    setSavingSchedule(true);
    try {
      const res = await fetch('/api/briefings/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: scheduleForm.name.trim(),
          cadence: scheduleForm.cadence,
          audience: scheduleForm.audience.trim(),
          recipients: scheduleForm.recipients
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to create schedule.');
      setSchedules(Array.isArray(data.schedules) ? data.schedules : []);
      setShowScheduleForm(false);
      setScheduleForm({
        name: '',
        cadence: 'weekly',
        audience: 'CISO & Security Leadership',
        recipients: 'ciso@enterprise.local',
      });
      showToast('Executive briefing schedule created.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Could not create briefing schedule.', 'error');
    } finally {
      setSavingSchedule(false);
    }
  };

  const handleToggleSchedule = async (sched: BriefingSchedule) => {
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !sched.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to update schedule.');
      setSchedules(Array.isArray(data.schedules) ? data.schedules : []);
      showToast(`${sched.name} ${!sched.enabled ? 'enabled' : 'paused'}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to toggle schedule.', 'error');
    }
  };

  const handleDeleteSchedule = async (sched: BriefingSchedule) => {
    try {
      const res = await fetch(`/api/briefings/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to delete schedule.');
      setSchedules(Array.isArray(data.schedules) ? data.schedules : []);
      showToast(`Deleted schedule "${sched.name}".`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete schedule.', 'error');
    }
  };

  const filteredControls = useMemo(() => {
    if (!posture) return [];
    const q = controlSearch.trim().toLowerCase();
    return posture.controls.filter((c) => {
      if (fwFilter !== 'ALL' && c.framework !== fwFilter) return false;
      if (statusFilter !== 'all' && c.effectiveStatus !== statusFilter) return false;
      if (q) {
        return (
          c.code.toLowerCase().includes(q) ||
          c.title.toLowerCase().includes(q) ||
          c.category.toLowerCase().includes(q) ||
          c.frameworkName.toLowerCase().includes(q) ||
          c.owner.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [posture, fwFilter, statusFilter, controlSearch]);

  const filteredAssets = useMemo(() => {
    const q = assetSearch.trim().toLowerCase();
    return assets.filter((a) => {
      if (assetRiskFilter !== 'all' && a.riskLevel !== assetRiskFilter) return false;
      if (assetTierFilter !== 'all' && a.criticalityTier !== assetTierFilter) return false;
      if (q) {
        return (
          a.assetKey.toLowerCase().includes(q) ||
          a.displayName.toLowerCase().includes(q) ||
          a.businessOwner.toLowerCase().includes(q) ||
          a.department.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [assets, assetRiskFilter, assetTierFilter, assetSearch]);

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return auditEntries;
    return auditEntries.filter(
      (e) =>
        e.actor.toLowerCase().includes(q) ||
        e.action.toLowerCase().includes(q) ||
        e.resource.toLowerCase().includes(q) ||
        e.entryHash.toLowerCase().includes(q)
    );
  }, [auditEntries, auditSearch]);

  const copyHash = (id: string, hash: string) => {
    navigator.clipboard?.writeText(hash).catch(() => {});
    setCopiedHashId(id);
    setTimeout(() => setCopiedHashId((cur) => (cur === id ? null : cur)), 1600);
  };

  if (loading && !posture) {
    return (
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500">
        Evaluating live compliance controls, asset exposure telemetry, and cryptographic audit chain...
      </div>
    );
  }

  return (
    <div data-testid="compliance-risk-center" className="space-y-6">
      {/* Unified Executive Posture Header */}
      <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{organizationName}</span>
              <span aria-hidden="true">·</span>
              <span>Auto-Aggregated Live Telemetry</span>
              {posture?.evaluatedAt && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    Updated {new Date(posture.evaluatedAt).toLocaleTimeString([], { hour12: false })}
                  </span>
                </>
              )}
            </div>
            <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Compliance &amp; Corporate Risk Posture Center
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => loadAll(true)}
              disabled={refreshing}
              className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
              <span>Re-Evaluate Posture</span>
            </button>
            <button
              type="button"
              onClick={() => handleGenerateBriefing()}
              disabled={generatingBriefing}
              className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-60"
            >
              <FileText size={13} />
              <span>{generatingBriefing ? 'Generating...' : 'Generate Executive Brief'}</span>
            </button>
          </div>
        </div>

        {/* 4-Column Posture KPI Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
          <button
            type="button"
            onClick={() => setActiveSubTab('controls')}
            className="px-6 py-4 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors space-y-1.5"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Overall Compliance Score
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <span
                className={`text-2xl font-semibold font-mono tabular-nums ${
                  (posture?.overallScorePct ?? 0) >= 82
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : (posture?.overallScorePct ?? 0) >= 65
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {posture?.overallScorePct ?? 0}%
              </span>
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                {posture?.readinessGrade || 'Evaluating'}
              </span>
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {posture?.passCount ?? 0} pass · {posture?.warnCount ?? 0} warn · {posture?.failCount ?? 0} fail
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveSubTab('assets')}
            className="px-6 py-4 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors space-y-1.5"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Unified Asset Risk Index
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <span
                className={`text-2xl font-semibold font-mono tabular-nums ${
                  (assetSummary?.avgRiskScore ?? 0) >= 70
                    ? 'text-red-600 dark:text-red-400'
                    : (assetSummary?.avgRiskScore ?? 0) >= 45
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-900 dark:text-slate-100'
                }`}
              >
                {assetSummary?.avgRiskScore ?? 0}
                <span className="text-sm font-normal text-slate-400">/100</span>
              </span>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {assetSummary?.totalAssets ?? 0} assets
              </span>
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {assetSummary?.criticalRiskCount ?? 0} critical · {assetSummary?.highRiskCount ?? 0} high · {assetSummary?.tier0Count ?? 0} Tier-0
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveSubTab('audit')}
            className="px-6 py-4 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors space-y-1.5"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Tamper-Evident Audit Chain
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <span
                className={`text-xl font-semibold font-mono ${
                  auditVerify?.valid
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {auditVerify?.valid ? 'Verified' : 'Tamper Alert'}
              </span>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {auditVerify?.totalChecked ?? 0} links
              </span>
            </div>
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
              Head {auditVerify?.headHash ? `${auditVerify.headHash.slice(0, 14)}…` : 'Genesis'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveSubTab('briefings')}
            className="px-6 py-4 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors space-y-1.5"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Executive Briefing Automation
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {schedules.filter((s) => s.enabled).length}
                <span className="text-sm font-normal text-slate-400">/{schedules.length}</span>
              </span>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {briefingHistory.length} generated
              </span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Board PDF &amp; SHA-256 JSON packets
            </div>
          </button>
        </div>

        {/* Workspace Sub-Navigation Tabs */}
        <div className="px-6 py-2.5 bg-slate-50/80 dark:bg-[#0d1118] border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'controls' as const, label: 'Compliance Controls', icon: ShieldCheck, count: posture?.totalControls ?? 0 },
              { id: 'assets' as const, label: 'Unified Asset Risk', icon: Server, count: assetSummary?.totalAssets ?? 0 },
              { id: 'audit' as const, label: 'Immutable Audit Chain', icon: Lock, count: auditTotal },
              { id: 'briefings' as const, label: 'Executive Briefings', icon: CalendarClock, count: briefingHistory.length },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeSubTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                data-testid={`compliance-subtab-${tab.id}`}
                onClick={() => setActiveSubTab(tab.id)}
                className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-2 transition-colors ${
                  active
                    ? 'bg-white dark:bg-slate-800 text-blue-700 dark:text-blue-400 shadow-xs border border-slate-200 dark:border-slate-700'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/50 dark:hover:bg-slate-800/50'
                }`}
              >
                <Icon size={14} />
                <span>{tab.label}</span>
                <span className="font-mono tabular-nums text-[11px] opacity-70">{tab.count}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* ============================================================
       * TAB 1: LIVE COMPLIANCE CONTROLS (SOC 2 / ISO 27001 / NIST / PCI)
       * ========================================================== */}
      {activeSubTab === 'controls' && posture && (
        <div className="space-y-6">
          {/* Framework Scorecards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            {posture.frameworks.map((fw) => {
              const selected = fwFilter === fw.id;
              return (
                <button
                  key={fw.id}
                  type="button"
                  onClick={() => setFwFilter(selected ? 'ALL' : fw.id)}
                  className={`p-5 rounded-xl border text-left transition-colors space-y-3 ${
                    selected
                      ? 'bg-blue-600/5 dark:bg-blue-500/10 border-blue-500/60'
                      : 'bg-white dark:bg-[#11161f] border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {fw.name}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">{fw.edition}</div>
                    </div>
                    <span
                      className={`text-lg font-semibold font-mono tabular-nums ${
                        fw.scorePct >= 82
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : fw.scorePct >= 65
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      {fw.scorePct}%
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        fw.scorePct >= 82
                          ? 'bg-emerald-500'
                          : fw.scorePct >= 65
                          ? 'bg-amber-500'
                          : 'bg-red-500'
                      }`}
                      style={{ width: `${fw.scorePct}%` }}
                    />
                  </div>
                  <div className="flex items-center gap-2 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    <span className="text-emerald-600 dark:text-emerald-400">{fw.passCount} pass</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-amber-600 dark:text-amber-400">{fw.warnCount} warn</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-red-600 dark:text-red-400">{fw.failCount} fail</span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Control Register Table */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search size={13} className="absolute left-3 top-2.5 text-slate-400 pointer-events-none" />
                  <input
                    type="text"
                    value={controlSearch}
                    onChange={(e) => setControlSearch(e.target.value)}
                    placeholder="Filter controls, codes, owners..."
                    className="pl-8 pr-3 py-1.5 w-64 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#0b0f15]">
                  {(['all', 'fail', 'warn', 'pass'] as const).map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => setStatusFilter(st)}
                      className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors capitalize ${
                        statusFilter === st
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {st === 'all' ? 'All Controls' : st}
                    </button>
                  ))}
                </div>
              </div>
              <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                Showing {filteredControls.length} of {posture.totalControls} controls
                {fwFilter !== 'ALL' && (
                  <button
                    type="button"
                    onClick={() => setFwFilter('ALL')}
                    className="ml-2 text-blue-600 dark:text-blue-400 hover:underline font-sans"
                  >
                    Clear framework filter
                  </button>
                )}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                    <th className="py-3 px-6 font-medium">Control</th>
                    <th className="py-3 px-4 font-medium">Live Telemetry Signal</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium">Owner &amp; Review</th>
                    <th className="py-3 px-6 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
                  {filteredControls.map((ctrl) => (
                    <tr
                      key={ctrl.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors align-top"
                    >
                      <td className="py-4 px-6 max-w-md">
                        <div className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                          <span className="font-semibold text-blue-600 dark:text-blue-400">
                            {ctrl.frameworkName}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                            {ctrl.code}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{ctrl.category}</span>
                        </div>
                        <div className="font-semibold text-sm text-slate-900 dark:text-slate-100 mt-1">
                          {ctrl.title}
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                          {ctrl.liveEvidenceSummary}
                        </p>
                        {ctrl.evidenceNote && (
                          <div className="mt-1.5 text-xs text-slate-600 dark:text-slate-300 italic">
                            Attestation note: {ctrl.evidenceNote}
                          </div>
                        )}
                      </td>

                      <td className="py-4 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        <div>{ctrl.liveMetricLabel}</div>
                        {ctrl.linkedCaseId && (
                          <button
                            type="button"
                            onClick={() => onNavigateTab('soccases')}
                            className="mt-1.5 inline-flex items-center gap-1 text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                          >
                            <Link2 size={11} />
                            <span>Case {ctrl.linkedCaseId}</span>
                          </button>
                        )}
                      </td>

                      <td className="py-4 px-4 whitespace-nowrap">
                        <div
                          className={`inline-flex items-center gap-1.5 font-semibold ${
                            ctrl.effectiveStatus === 'pass'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : ctrl.effectiveStatus === 'warn'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          {ctrl.effectiveStatus === 'pass' ? (
                            <CheckCircle2 size={14} />
                          ) : ctrl.effectiveStatus === 'warn' ? (
                            <AlertTriangle size={14} />
                          ) : (
                            <XCircle size={14} />
                          )}
                          <span className="capitalize">{ctrl.effectiveStatus}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {ctrl.statusOverride ? `Attested (auto: ${ctrl.autoStatus})` : 'Live auto-score'}
                        </div>
                      </td>

                      <td className="py-4 px-4 whitespace-nowrap">
                        <div className="font-medium text-slate-800 dark:text-slate-200">{ctrl.owner}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {ctrl.lastReviewedAt
                            ? `Reviewed ${new Date(ctrl.lastReviewedAt).toLocaleDateString()}`
                            : 'Auto-evaluated'}
                        </div>
                      </td>

                      <td className="py-4 px-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleOpenAttest(ctrl)}
                            className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 font-medium transition-colors"
                          >
                            Attest
                          </button>
                          {ctrl.effectiveStatus !== 'pass' && (
                            <button
                              type="button"
                              onClick={() => handleOpenRemediationCase(ctrl)}
                              disabled={openingCaseControlId === ctrl.id}
                              className="px-2.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-medium inline-flex items-center gap-1 transition-colors disabled:opacity-60"
                            >
                              <Briefcase size={12} />
                              <span>{openingCaseControlId === ctrl.id ? 'Opening...' : 'Open Case'}</span>
                            </button>
                          )}
                          {ctrl.pivotTab !== 'compliance' && (
                            <button
                              type="button"
                              onClick={() => onNavigateTab(ctrl.pivotTab)}
                              title={`Open ${ctrl.pivotTab} module`}
                              className="p-1.5 rounded-md text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                            >
                              <ExternalLink size={14} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Attestation Modal */}
          {attestingControl && (
            <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4">
              <form
                onSubmit={handleSaveAttest}
                className="w-full max-w-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl overflow-hidden"
              >
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <div>
                    <div className="text-xs text-blue-600 dark:text-blue-400 font-semibold">
                      {attestingControl.frameworkName} · {attestingControl.code}
                    </div>
                    <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      Control Attestation &amp; Evidence
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setAttestingControl(null)}
                    className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  >
                    <X size={16} />
                  </button>
                </div>

                <div className="p-6 space-y-4 text-xs">
                  <div className="text-slate-600 dark:text-slate-300 leading-relaxed">
                    <strong>{attestingControl.title}</strong> — {attestingControl.liveEvidenceSummary}
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <label className="space-y-1.5">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Status Evaluation</span>
                      <select
                        value={attestOverride}
                        onChange={(e) => setAttestOverride(e.target.value as any)}
                        className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
                      >
                        <option value="auto">Automatic Telemetry ({attestingControl.autoStatus})</option>
                        <option value="pass">Attest Pass (Compensating Control)</option>
                        <option value="warn">Mark Warning (Partial)</option>
                        <option value="fail">Mark Fail (Gap Confirmed)</option>
                      </select>
                    </label>
                    <label className="space-y-1.5">
                      <span className="font-medium text-slate-700 dark:text-slate-300">Control Owner</span>
                      <input
                        type="text"
                        value={attestOwner}
                        onChange={(e) => setAttestOwner(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
                      />
                    </label>
                  </div>

                  <label className="block space-y-1.5">
                    <span className="font-medium text-slate-700 dark:text-slate-300">Auditor Evidence &amp; Rationale</span>
                    <textarea
                      rows={3}
                      value={attestNote}
                      onChange={(e) => setAttestNote(e.target.value)}
                      placeholder="Document compensating controls, ticket references, or auditor sign-off notes..."
                      className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
                    />
                  </label>
                </div>

                <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1118] flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setAttestingControl(null)}
                    className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-300"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={savingAttest}
                    className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold disabled:opacity-60"
                  >
                    {savingAttest ? 'Saving...' : 'Save Attestation'}
                  </button>
                </div>
              </form>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
       * TAB 2: UNIFIED CORPORATE ASSET RISK PROFILES
       * ========================================================== */}
      {activeSubTab === 'assets' && (
        <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search size={13} className="absolute left-3 top-2.5 text-slate-400 pointer-events-none" />
                <input
                  type="text"
                  value={assetSearch}
                  onChange={(e) => setAssetSearch(e.target.value)}
                  placeholder="Search hostname, IP, owner..."
                  className="pl-8 pr-3 py-1.5 w-60 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-500"
                />
              </div>

              <select
                value={assetRiskFilter}
                onChange={(e) => setAssetRiskFilter(e.target.value as any)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-200"
              >
                <option value="all">All Risk Levels</option>
                <option value="Critical">Critical Risk (75+)</option>
                <option value="High">High Risk (50-74)</option>
                <option value="Medium">Medium Risk (25-49)</option>
                <option value="Low">Low Risk (&lt;25)</option>
              </select>

              <select
                value={assetTierFilter}
                onChange={(e) => setAssetTierFilter(e.target.value as any)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-200"
              >
                <option value="all">All Criticality Tiers</option>
                <option value="Tier-0">Tier-0 Crown Jewel</option>
                <option value="Tier-1">Tier-1 Mission Critical</option>
                <option value="Tier-2">Tier-2 Standard</option>
                <option value="Tier-3">Tier-3 Low Impact</option>
              </select>
            </div>

            <button
              type="button"
              onClick={() => setShowAssetForm((prev) => !prev)}
              className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors self-start lg:self-auto"
            >
              <Plus size={14} />
              <span>{showAssetForm ? 'Close Asset Editor' : 'Register / Classify Asset'}</span>
            </button>
          </div>

          {showAssetForm && (
            <form
              onSubmit={handleSaveAsset}
              className="px-6 py-5 bg-slate-50/90 dark:bg-[#0d1118] border-b border-slate-200 dark:border-slate-800 space-y-4 text-xs"
            >
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                Corporate Asset Classification &amp; Ownership
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-500">Asset Key (IP / Hostname / Domain)</span>
                  <input
                    required
                    type="text"
                    value={assetForm.assetKey}
                    onChange={(e) => setAssetForm({ ...assetForm, assetKey: e.target.value })}
                    placeholder="e.g. prod-core-db.corp.local"
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700 font-mono"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Display Name</span>
                  <input
                    type="text"
                    value={assetForm.displayName}
                    onChange={(e) => setAssetForm({ ...assetForm, displayName: e.target.value })}
                    placeholder="Core Billing Database"
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Criticality Tier</span>
                  <select
                    value={assetForm.criticalityTier}
                    onChange={(e) => setAssetForm({ ...assetForm, criticalityTier: e.target.value as AssetCriticalityTier })}
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  >
                    <option value="Tier-0">Tier-0 (Crown Jewel · 1.25x risk)</option>
                    <option value="Tier-1">Tier-1 (Mission Critical · 1.12x risk)</option>
                    <option value="Tier-2">Tier-2 (Standard · 1.0x risk)</option>
                    <option value="Tier-3">Tier-3 (Low Impact · 0.85x risk)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Business Owner</span>
                  <input
                    type="text"
                    value={assetForm.businessOwner}
                    onChange={(e) => setAssetForm({ ...assetForm, businessOwner: e.target.value })}
                    placeholder="Jane Doe (Platform Lead)"
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  />
                </label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-500">Department</span>
                  <input
                    type="text"
                    value={assetForm.department}
                    onChange={(e) => setAssetForm({ ...assetForm, department: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Environment</span>
                  <select
                    value={assetForm.environment}
                    onChange={(e) => setAssetForm({ ...assetForm, environment: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  >
                    <option value="Production">Production</option>
                    <option value="DMZ">DMZ / Perimeter</option>
                    <option value="Staging">Staging</option>
                    <option value="Disaster Recovery">Disaster Recovery</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Governance Notes</span>
                  <input
                    type="text"
                    value={assetForm.notes}
                    onChange={(e) => setAssetForm({ ...assetForm, notes: e.target.value })}
                    placeholder="PCI cardholder scope, SLA priority..."
                    className="w-full px-3 py-2 rounded-lg bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700"
                  />
                </label>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowAssetForm(false)}
                  className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 font-semibold"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingAsset}
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold disabled:opacity-60"
                >
                  {savingAsset ? 'Saving...' : 'Save Asset Profile'}
                </button>
              </div>
            </form>
          )}

          {filteredAssets.length === 0 ? (
            <div className="p-12 text-center space-y-2 text-xs text-slate-500">
              <p className="text-sm font-semibold text-slate-700 dark:text-slate-300">
                No unified assets match your current filter.
              </p>
              <p>
                Assets appear automatically from Security Monitoring targets, Attack Surface Drift, SIEM hosts, SOC Cases, or manual CMDB registration above.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                    <th className="py-3 px-6 font-medium">Asset &amp; Sources</th>
                    <th className="py-3 px-4 font-medium">Tier &amp; Ownership</th>
                    <th className="py-3 px-4 font-medium">Cross-Module Exposure Signals</th>
                    <th className="py-3 px-4 font-medium">Composite Risk</th>
                    <th className="py-3 px-6 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
                  {filteredAssets.map((asset) => (
                    <tr
                      key={asset.assetKey}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <td className="py-3.5 px-6">
                        <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                          {asset.displayName}
                        </div>
                        <div className="flex items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                          <span>{asset.assetKey}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-sans">{asset.sources.join(' / ')}</span>
                        </div>
                      </td>

                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="font-semibold text-slate-800 dark:text-slate-200">
                          {asset.criticalityTier}{' '}
                          <span className="font-normal text-slate-500">· {asset.environment}</span>
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {asset.businessOwner} · {asset.department}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 font-mono tabular-nums text-[11px] text-slate-600 dark:text-slate-300">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                          <span className={asset.signals.openSocCases > 0 ? 'text-red-600 dark:text-red-400 font-semibold' : ''}>
                            {asset.signals.openSocCases} SOC case
                          </span>
                          <span className={asset.signals.openDriftEvents > 0 ? 'text-amber-600 dark:text-amber-400 font-semibold' : ''}>
                            {asset.signals.openDriftEvents} drift
                          </span>
                          <span>{asset.signals.cveFindings + asset.signals.vulnFindings} vulns</span>
                          <span>{asset.signals.highSeveritySiemEvents} SIEM high</span>
                          {asset.signals.iocHits > 0 && (
                            <span className="text-red-600 dark:text-red-400 font-semibold">
                              {asset.signals.iocHits} IOC hit
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2.5">
                          <span
                            className={`text-sm font-bold font-mono tabular-nums ${
                              asset.riskLevel === 'Critical'
                                ? 'text-red-600 dark:text-red-400'
                                : asset.riskLevel === 'High'
                                ? 'text-amber-600 dark:text-amber-400'
                                : asset.riskLevel === 'Medium'
                                ? 'text-blue-600 dark:text-blue-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {asset.riskScore}
                          </span>
                          <div className="w-20 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${
                                asset.riskLevel === 'Critical'
                                  ? 'bg-red-500'
                                  : asset.riskLevel === 'High'
                                  ? 'bg-amber-500'
                                  : asset.riskLevel === 'Medium'
                                  ? 'bg-blue-500'
                                  : 'bg-emerald-500'
                              }`}
                              style={{ width: `${asset.riskScore}%` }}
                            />
                          </div>
                          <span className="text-[11px] font-medium text-slate-500">
                            {asset.riskLevel}
                          </span>
                        </div>
                      </td>

                      <td className="py-3.5 px-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleEditAsset(asset)}
                            className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 font-medium inline-flex items-center gap-1"
                          >
                            <Edit3 size={12} />
                            <span>Classify</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onNavigateTab('osint', asset.assetKey)}
                            className="px-2.5 py-1.5 rounded-md text-blue-600 dark:text-blue-400 hover:bg-blue-600/10 font-medium"
                          >
                            Pivot OSINT
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ============================================================
       * TAB 3: IMMUTABLE OPERATOR AUDIT LOG WITH SHA-256 HASH CHAIN
       * ========================================================== */}
      {activeSubTab === 'audit' && (
        <div className="space-y-4">
          {/* Cryptographic Integrity Verification Bar */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1.5 min-w-0">
              <div className="flex items-center gap-2">
                {auditVerify?.valid ? (
                  <CheckCircle2 size={18} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
                ) : (
                  <XCircle size={18} className="text-red-600 dark:text-red-400 shrink-0" />
                )}
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {auditVerify?.valid
                    ? `SHA-256 Hash Chain Verified (${auditVerify.totalChecked} Immutable Records)`
                    : `Audit Chain Integrity Failure (${auditVerify?.brokenCount ?? 0} Broken Links)`}
                </h2>
              </div>
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                Head Digest: <span className="text-slate-800 dark:text-slate-200">{auditVerify?.headHash || 'N/A'}</span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Every operator mutation (case approvals, compliance attestations, asset classification, SOAR execution, briefings) is chained to the previous SHA-256 hash.
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleVerifyHashChain}
                disabled={verifyingChain}
                className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-60"
              >
                <ShieldCheck size={14} />
                <span>{verifyingChain ? 'Verifying Chain...' : 'Verify Chain Integrity'}</span>
              </button>
              <button
                type="button"
                onClick={handleExportAuditChainJson}
                className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
              >
                <FileJson size={14} />
                <span>Export Signed Ledger</span>
              </button>
            </div>
          </section>

          {/* Hash-Chained Ledger Table */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="relative">
                <Search size={13} className="absolute left-3 top-2.5 text-slate-400 pointer-events-none" />
                <input
                  type="text"
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                  placeholder="Search actor, action, resource, or SHA-256..."
                  className="pl-8 pr-3 py-1.5 w-80 max-w-full rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-500"
                />
              </div>
              <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                Showing {filteredAudit.length} of {auditTotal} chained events
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                    <th className="py-3 px-5 font-medium">Seq</th>
                    <th className="py-3 px-4 font-medium">Timestamp (UTC)</th>
                    <th className="py-3 px-4 font-medium">Operator</th>
                    <th className="py-3 px-4 font-medium">Action &amp; Resource</th>
                    <th className="py-3 px-5 font-medium">SHA-256 Chain Link</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
                  {filteredAudit.map((entry) => (
                    <tr
                      key={entry.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <td className="py-3 px-5 font-mono tabular-nums text-slate-500">
                        #{entry.chainSeq}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {entry.createdAt.replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {entry.actor}
                        </span>
                        <span className="text-slate-400 ml-1.5">({entry.actorRole})</span>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-mono font-semibold text-blue-600 dark:text-blue-400">
                          {entry.action}
                        </div>
                        <div className="text-slate-600 dark:text-slate-300 truncate max-w-md">
                          {entry.resource}
                        </div>
                      </td>
                      <td className="py-3 px-5 font-mono text-[11px] whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span className="text-slate-400" title={`Previous: ${entry.prevHash}`}>
                            {entry.prevHash.slice(0, 8)}…
                          </span>
                          <span className="text-slate-400">-&gt;</span>
                          <span className="text-emerald-600 dark:text-emerald-400 font-semibold" title={entry.entryHash}>
                            {entry.entryHash.slice(0, 14)}…
                          </span>
                          <button
                            type="button"
                            onClick={() => copyHash(entry.id, entry.entryHash)}
                            title="Copy full SHA-256 entry hash"
                            className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          >
                            {copiedHashId === entry.id ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-500">
                        No audit entries match your search.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* ============================================================
       * TAB 4: SCHEDULED & ON-DEMAND EXECUTIVE BRIEFINGS
       * ========================================================== */}
      {activeSubTab === 'briefings' && (
        <div className="space-y-6">
          {/* On-Demand Briefing Builder */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  On-Demand Board Briefing Generator
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Compile live Compliance scores, top Asset Risk exposures, SOC SLA timers, and cryptographic Audit Chain proof into a signed packet.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowScheduleForm((v) => !v)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 self-start sm:self-auto"
              >
                <Plus size={13} />
                <span>New Recurring Schedule</span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <input
                type="text"
                value={customBriefTitle}
                onChange={(e) => setCustomBriefTitle(e.target.value)}
                placeholder={`${organizationName} Executive Risk Briefing`}
                className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
              />
              <input
                type="text"
                value={customBriefAudience}
                onChange={(e) => setCustomBriefAudience(e.target.value)}
                placeholder="Audience (e.g. Audit Committee & CISO)"
                className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => handleGenerateBriefing()}
                disabled={generatingBriefing}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-60"
              >
                <FileText size={14} />
                <span>{generatingBriefing ? 'Compiling Live Telemetry...' : 'Generate Signed Briefing Now'}</span>
              </button>
            </div>

            {showScheduleForm && (
              <form
                onSubmit={handleCreateSchedule}
                className="pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs"
              >
                <input
                  required
                  type="text"
                  value={scheduleForm.name}
                  onChange={(e) => setScheduleForm({ ...scheduleForm, name: e.target.value })}
                  placeholder="Schedule Name (e.g. Friday CISO Pulse)"
                  className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                />
                <select
                  value={scheduleForm.cadence}
                  onChange={(e) => setScheduleForm({ ...scheduleForm, cadence: e.target.value as any })}
                  className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                >
                  <option value="daily">Daily Cadence</option>
                  <option value="weekly">Weekly Cadence</option>
                  <option value="monthly">Monthly Cadence</option>
                </select>
                <input
                  type="text"
                  value={scheduleForm.recipients}
                  onChange={(e) => setScheduleForm({ ...scheduleForm, recipients: e.target.value })}
                  placeholder="Comma-separated recipients"
                  className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                />
                <button
                  type="submit"
                  disabled={savingSchedule}
                  className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-blue-600 hover:opacity-90 text-white font-semibold"
                >
                  {savingSchedule ? 'Saving...' : 'Save Schedule'}
                </button>
              </form>
            )}
          </section>

          {/* Recurring Briefing Schedules */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Scheduled Executive Briefings
              </h3>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {schedules.filter((s) => s.enabled).length} active
              </span>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {schedules.map((sched) => (
                <div
                  key={sched.id}
                  className="px-6 py-4 flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {sched.name}
                      </span>
                      <span className="text-xs font-mono text-blue-600 dark:text-blue-400 capitalize">
                        · {sched.cadence}
                      </span>
                      <span
                        className={`text-xs font-medium ${
                          sched.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                        }`}
                      >
                        · {sched.enabled ? 'Active' : 'Paused'}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      Audience: {sched.audience} · Recipients: {sched.recipients.join(', ') || 'Download Archive Only'} · Next Run:{' '}
                      <span className="font-mono tabular-nums">
                        {new Date(sched.nextRunAt).toLocaleDateString()}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 text-xs">
                    <button
                      type="button"
                      onClick={() => handleGenerateBriefing(sched.id)}
                      disabled={generatingBriefing}
                      className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1"
                    >
                      <Play size={12} />
                      <span>Run Now</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleToggleSchedule(sched)}
                      className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 font-medium"
                    >
                      {sched.enabled ? 'Pause' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteSchedule(sched)}
                      title="Delete schedule"
                      className="p-1.5 rounded-md text-slate-400 hover:text-red-500"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Signed Briefing Archive */}
          <section className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Signed Briefing Archive ({briefingHistory.length})
              </h3>
              <span className="text-xs text-slate-500">SHA-256 attested snapshots</span>
            </div>

            {briefingHistory.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">
                No briefings generated yet. Click <strong>Generate Signed Briefing Now</strong> or run a scheduled profile above.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                      <th className="py-3 px-6 font-medium">Briefing</th>
                      <th className="py-3 px-4 font-medium">Snapshot Metrics</th>
                      <th className="py-3 px-4 font-medium">SHA-256 Signature</th>
                      <th className="py-3 px-6 font-medium text-right">Export</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
                    {briefingHistory.map((b) => (
                      <tr key={b.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <td className="py-3.5 px-6">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">{b.title}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                            {new Date(b.generatedAt).toLocaleString()} · {b.generatedBy} · {b.audience}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 font-mono tabular-nums text-[11px] text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          Compliance {b.overallComplianceScore}% · Risk {b.avgAssetRiskScore}/100 · {b.slaBreachedCount} SLA breached
                        </td>
                        <td className="py-3.5 px-4 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
                          {b.signatureSha256.slice(0, 16)}…
                        </td>
                        <td className="py-3.5 px-6 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                exportExecutiveBriefingPdf(b);
                                showToast('Exported Executive Board PDF briefing.', 'success');
                              }}
                              className="px-2.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1"
                            >
                              <Download size={12} />
                              <span>Board PDF</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                exportExecutiveBriefingJson(b);
                                showToast('Exported signed JSON executive packet.', 'success');
                              }}
                              className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 font-medium inline-flex items-center gap-1"
                            >
                              <FileJson size={12} />
                              <span>JSON</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
