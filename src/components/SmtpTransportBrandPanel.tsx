import React, { useCallback, useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Loader2,
  RefreshCw,
  Globe,
  FileText,
  Award,
  KeyRound,
  Briefcase,
  SlidersHorizontal,
  Copy,
  Check,
  Download,
  Trash2,
  EyeOff,
  RotateCcw,
  Radio,
  Server,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

// ============================================================================
// TYPES (MATCHING SERVER CONTRACT)
// ============================================================================

type TransportIncidentSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
type TransportIncidentStatus = 'open' | 'acknowledged' | 'suppressed' | 'escalated';

interface MxTlsProbeResult {
  exchange: string;
  priority: number;
  port: number;
  reachable: boolean;
  banner: string | null;
  supportsStartTls: boolean;
  tlsNegotiated: boolean;
  tlsProtocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  certAuthorized: boolean;
  certAuthError: string | null;
  certSubject: string | null;
  certIssuer: string | null;
  certSans: string[];
  sanMatchesHost: boolean | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  fingerprint256: string | null;
  latencyMs: number;
  error?: string;
}

interface MtaStsPolicyCheck {
  dnsHost: string;
  dnsRecord: string | null;
  policyId: string | null;
  policyUrl: string;
  policyFetched: boolean;
  httpStatus: number | null;
  contentType: string | null;
  rawPolicy: string | null;
  version: string | null;
  mode: 'enforce' | 'testing' | 'none' | 'unknown' | null;
  maxAge: number | null;
  mxPatterns: string[];
  mxCoverage: Array<{ exchange: string; matched: boolean; matchedPattern: string | null }>;
  uncoveredMxHosts: string[];
  status: 'pass' | 'warn' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
  recommendedPolicyText: string;
}

interface TlsRptCheck {
  dnsHost: string;
  dnsRecord: string | null;
  versionValid: boolean;
  ruaEndpoints: Array<{ uri: string; scheme: 'mailto' | 'https' | 'invalid'; valid: boolean }>;
  status: 'pass' | 'warn' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
}

interface DaneTlsaRecord {
  usage: number;
  usageLabel: string;
  selector: number;
  selectorLabel: string;
  matchingType: number;
  matchingTypeLabel: string;
  certDataPreview: string;
}

interface DaneMxCheck {
  exchange: string;
  tlsaHost: string;
  dnssecValidated: boolean;
  records: DaneTlsaRecord[];
  status: 'pass' | 'warn' | 'info';
  note: string;
}

interface BimiVmcCheck {
  selector: string;
  dnsHost: string;
  dnsRecord: string | null;
  versionValid: boolean;
  logoUrl: string | null;
  authorityUrl: string | null;
  logoFetched: boolean;
  logoStatus: 'valid_tiny_ps' | 'svg_non_compliant' | 'fetch_failed' | 'not_configured';
  logoIssues: string[];
  logoDataUri: string | null;
  logoByteSize: number | null;
  vmcFetched: boolean;
  vmcSubject: string | null;
  vmcIssuer: string | null;
  vmcValidFrom: string | null;
  vmcValidTo: string | null;
  vmcDaysRemaining: number | null;
  vmcExpired: boolean | null;
  vmcError?: string;
  status: 'pass' | 'warn' | 'info' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
}

interface CorrelatedTransportIncident {
  id: string;
  auditId: string;
  domain: string;
  ruleId: string;
  title: string;
  category: 'MTA-STS' | 'TLS/CERT' | 'TLS-RPT' | 'DANE' | 'BIMI/VMC';
  severity: TransportIncidentSeverity;
  status: TransportIncidentStatus;
  summary: string;
  remediation: string;
  autoEscalated: boolean;
  socCaseNumber: string | null;
  siemEventId: number | null;
  createdAt: string;
  updatedAt: string;
}

interface TransportBrandPolicyConfig {
  autoEscalateCritical: boolean;
  emitSiemOnHigh: boolean;
  certExpiryWarnDays: number;
  requireMtaStsEnforce: boolean;
  updatedAt: string;
}

interface SmtpTransportBrandAuditReport {
  id: string;
  domain: string;
  bimiSelector: string;
  probePort: number;
  auditedAt: string;
  durationMs: number;
  score: number;
  grade: string;
  riskLevel: string;
  mxRecords: Array<{ exchange: string; priority: number }>;
  mxTlsProbes: MxTlsProbeResult[];
  mtaSts: MtaStsPolicyCheck;
  tlsRpt: TlsRptCheck;
  daneChecks: DaneMxCheck[];
  bimi: BimiVmcCheck;
  incidents: CorrelatedTransportIncident[];
}

interface AuditHistoryItem {
  id: string;
  domain: string;
  bimiSelector: string;
  auditedAt: string;
  durationMs: number;
  score: number;
  grade: string;
  riskLevel: string;
  mtaStsMode: string | null;
  bimiStatus: string;
  daneCount: number;
  tlsReachableCount: number;
  openIncidentCount: number;
}

interface SmtpTransportBrandPanelProps {
  defaultDomain?: string;
  onNavigateTab?: (tabId: string) => void;
}

// ============================================================================
// HELPERS
// ============================================================================

const QUICK_AUDIT_DOMAINS = ['google.com', 'cloudflare.com', 'github.com', 'cnn.com'];

function isPublicDomain(d?: string): boolean {
  const clean = String(d || '').trim().toLowerCase();
  if (!clean || !clean.includes('.')) return false;
  if (
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean === 'example.com' ||
    clean.endsWith('.example.com') ||
    clean === 'your-company.com'
  ) {
    return false;
  }
  return true;
}

function severityPillClass(sev: TransportIncidentSeverity): string {
  switch (sev) {
    case 'Critical':
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/35';
    case 'High':
      return 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/35';
    case 'Medium':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35';
    default:
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-400/30';
  }
}

function statusPillClass(status: 'pass' | 'warn' | 'fail' | 'info'): string {
  switch (status) {
    case 'pass':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    case 'warn':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    case 'fail':
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
    default:
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-400/30';
  }
}

function scoreColorClass(score: number): string {
  if (score >= 84) return 'text-emerald-600 dark:text-emerald-400';
  if (score >= 65) return 'text-amber-600 dark:text-amber-400';
  return 'text-rose-600 dark:text-rose-400';
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpTransportBrandPanel({
  defaultDomain,
  onNavigateTab,
}: SmtpTransportBrandPanelProps) {
  const { showToast } = useToast();

  const [domainInput, setDomainInput] = useState<string>(() =>
    isPublicDomain(defaultDomain) ? defaultDomain!.trim().toLowerCase() : 'google.com'
  );
  const [bimiSelector, setBimiSelector] = useState<string>('default');
  const [probePort, setProbePort] = useState<number>(25);

  const [detailTab, setDetailTab] = useState<'mta_sts' | 'mx_tls' | 'dane' | 'bimi' | 'incidents'>('mta_sts');
  const [auditing, setAuditing] = useState<boolean>(false);
  const [loadingSummary, setLoadingSummary] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showPolicyConfig, setShowPolicyConfig] = useState<boolean>(false);
  const [actingIncidentId, setActingIncidentId] = useState<string | null>(null);

  const [activeReport, setActiveReport] = useState<SmtpTransportBrandAuditReport | null>(null);
  const [history, setHistory] = useState<AuditHistoryItem[]>([]);
  const [allIncidents, setAllIncidents] = useState<CorrelatedTransportIncident[]>([]);
  const [policy, setPolicy] = useState<TransportBrandPolicyConfig>({
    autoEscalateCritical: true,
    emitSiemOnHigh: true,
    certExpiryWarnDays: 30,
    requireMtaStsEnforce: true,
    updatedAt: '',
  });

  const loadSummary = useCallback(async (selectFirstIfEmpty = false) => {
    try {
      const res = await fetch('/api/smtp/transport-brand/summary?limit=20');
      const data = await res.json();
      if (data?.ok) {
        setHistory(data.recentAudits || []);
        setAllIncidents(data.incidents || []);
        if (data.policy) setPolicy(data.policy);
        if (selectFirstIfEmpty && data.recentAudits?.length > 0) {
          const latestId = data.recentAudits[0].id;
          const r2 = await fetch(`/api/smtp/transport-brand/audits/${encodeURIComponent(latestId)}`);
          const d2 = await r2.json();
          if (d2?.ok && d2.report) {
            setActiveReport(d2.report);
            setDomainInput(d2.report.domain);
          }
        }
      }
    } catch {
      // ignore initial fetch error
    } finally {
      setLoadingSummary(false);
    }
  }, []);

  useEffect(() => {
    loadSummary(true);
  }, [loadSummary]);

  const runAudit = async (overrideDomain?: string) => {
    const target = (overrideDomain ?? domainInput).trim().toLowerCase();
    if (!target) {
      setErrorMsg('Enter a public domain name to inspect MTA-STS, MX TLS, DANE, and BIMI.');
      return;
    }
    setAuditing(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/smtp/transport-brand/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: target,
          bimiSelector: bimiSelector.trim() || 'default',
          probePort,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        throw new Error(data?.error || 'Transport & brand audit failed.');
      }
      setActiveReport(data.report);
      if (data.summary) {
        setHistory(data.summary.recentAudits || []);
        setAllIncidents(data.summary.incidents || []);
        if (data.summary.policy) setPolicy(data.summary.policy);
      }
      const escCount = (data.report.incidents || []).filter((i: CorrelatedTransportIncident) => i.autoEscalated).length;
      showToast(
        escCount > 0
          ? `Audited ${data.report.domain} (${data.report.grade}) — ${escCount} Critical finding(s) auto-escalated to SOC`
          : `Audited ${data.report.domain} — Transport & Brand Grade ${data.report.grade} (${data.report.score}/100)`,
        escCount > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      const msg = err?.message || 'Audit failed.';
      setErrorMsg(msg);
      showToast(msg, 'error');
    } finally {
      setAuditing(false);
    }
  };

  const selectAudit = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/transport-brand/audits/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (data?.ok && data.report) {
        setActiveReport(data.report);
        setDomainInput(data.report.domain);
      }
    } catch {
      showToast('Failed to load audit report.', 'error');
    }
  };

  const deleteAudit = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/transport-brand/audits/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data?.ok) {
        setHistory(data.summary?.recentAudits || []);
        setAllIncidents(data.summary?.incidents || []);
        if (activeReport?.id === id) setActiveReport(null);
        showToast('Deleted transport audit record.', 'success');
      }
    } catch {
      showToast('Could not delete audit record.', 'error');
    }
  };

  const updatePolicy = async (patch: Partial<TransportBrandPolicyConfig>) => {
    try {
      const res = await fetch('/api/smtp/transport-brand/policy', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await res.json();
      if (data?.ok && data.policy) {
        setPolicy(data.policy);
        showToast('Updated real-time correlation & auto-escalation policy.', 'success');
      }
    } catch {
      showToast('Failed to save policy update.', 'error');
    }
  };

  const handleIncidentAction = async (
    incidentId: string,
    action: 'acknowledge' | 'suppress' | 'reopen' | 'escalate'
  ) => {
    setActingIncidentId(incidentId);
    try {
      const res = await fetch(`/api/smtp/transport-brand/incidents/${encodeURIComponent(incidentId)}/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) throw new Error(data?.error || 'Action failed');
      if (data.summary) {
        setHistory(data.summary.recentAudits || []);
        setAllIncidents(data.summary.incidents || []);
      }
      if (activeReport) {
        setActiveReport({
          ...activeReport,
          incidents: activeReport.incidents.map((inc) => (inc.id === incidentId ? data.incident : inc)),
        });
      }
      showToast(
        action === 'escalate'
          ? `Escalated to SOC Case ${data.incident.socCaseNumber || ''} & emitted SIEM alert`
          : `Incident marked as ${data.incident.status}`,
        action === 'escalate' ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Incident action failed.', 'error');
    } finally {
      setActingIncidentId(null);
    }
  };

  const copyText = (key: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    showToast('Copied to clipboard', 'success');
    window.setTimeout(() => setCopiedKey(null), 1500);
  };

  const exportReportJson = () => {
    if (!activeReport) return;
    const blob = new Blob([JSON.stringify(activeReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `smtp-transport-brand-${activeReport.domain}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported Transport & Brand Security JSON report', 'success');
  };

  const openIncidentCount = allIncidents.filter((i) => i.status === 'open' || i.status === 'escalated').length;

  return (
    <div data-testid="smtp-transport-brand-panel" className="space-y-5">
      {/* Top Audit Control & Auto-Correlation Trigger Bar */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Lock size={16} className="ui-accent-text" />
              <span>Email Transport Security (MTA-STS, STARTTLS, DANE) &amp; BIMI / VMC Auditor</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live HTTPS MTA-STS policy validation, real MX STARTTLS X.509 certificate inspection, DANE/DNSSEC verification, BIMI SVG Tiny-PS &amp; VMC checks, and automated SOC/SIEM alert correlation.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              data-testid="transport-policy-toggle"
              onClick={() => setShowPolicyConfig((v) => !v)}
              className={clsx(
                'px-3 py-1.5 ui-radius-sm text-xs font-medium border inline-flex items-center gap-1.5 transition-colors',
                showPolicyConfig
                  ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              )}
            >
              <SlidersHorizontal size={13} />
              <span>Auto-Trigger Policy</span>
              {policy.autoEscalateCritical && (
                <span className="w-2 h-2 rounded-full bg-emerald-500" title="Auto-escalation enabled" />
              )}
            </button>

            <button
              type="button"
              disabled={!activeReport}
              onClick={exportReportJson}
              className="px-3 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1.5"
            >
              <Download size={13} />
              <span>Export JSON</span>
            </button>
          </div>
        </div>

        {/* Auto-Trigger & Manual Override Policy Drawer */}
        {showPolicyConfig && (
          <div className="p-4 ui-radius-sm border border-indigo-500/30 bg-indigo-500/5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Radio size={13} className="text-indigo-500" />
                <span>Real-Time Correlation Triggers &amp; Manual Override Policy</span>
              </div>
              <span className="text-[10px] text-slate-500">
                Analysts can manually escalate, acknowledge, or suppress any correlated incident below.
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
              <label className="flex items-start gap-2 cursor-pointer p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-white/70 dark:bg-slate-900/50">
                <input
                  type="checkbox"
                  checked={policy.autoEscalateCritical}
                  onChange={(e) => updatePolicy({ autoEscalateCritical: e.target.checked })}
                  className="mt-0.5 rounded"
                />
                <div>
                  <div className="font-semibold text-slate-800 dark:text-slate-200">Auto-Escalate Critical</div>
                  <div className="text-[10px] text-slate-500">Open SOC Case + emit SIEM alert on Critical findings</div>
                </div>
              </label>

              <label className="flex items-start gap-2 cursor-pointer p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-white/70 dark:bg-slate-900/50">
                <input
                  type="checkbox"
                  checked={policy.emitSiemOnHigh}
                  onChange={(e) => updatePolicy({ emitSiemOnHigh: e.target.checked })}
                  className="mt-0.5 rounded"
                />
                <div>
                  <div className="font-semibold text-slate-800 dark:text-slate-200">Emit SIEM Syslog (High+)</div>
                  <div className="text-[10px] text-slate-500">Push High/Critical transport drifts to SIEM pipeline</div>
                </div>
              </label>

              <label className="flex items-start gap-2 cursor-pointer p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-white/70 dark:bg-slate-900/50">
                <input
                  type="checkbox"
                  checked={policy.requireMtaStsEnforce}
                  onChange={(e) => updatePolicy({ requireMtaStsEnforce: e.target.checked })}
                  className="mt-0.5 rounded"
                />
                <div>
                  <div className="font-semibold text-slate-800 dark:text-slate-200">Require MTA-STS Enforce</div>
                  <div className="text-[10px] text-slate-500">Flag missing or testing-only policies as incidents</div>
                </div>
              </label>

              <div className="p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-white/70 dark:bg-slate-900/50 space-y-1">
                <div className="font-semibold text-slate-800 dark:text-slate-200">Cert Expiry Warning (Days)</div>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    min={7}
                    max={180}
                    value={policy.certExpiryWarnDays}
                    onChange={(e) => updatePolicy({ certExpiryWarnDays: Number(e.target.value) || 30 })}
                    className="w-20 px-2 py-1 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                  <span className="text-[10px] text-slate-500">days before expiry</span>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Query Bar */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-5 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Target Public Domain
            </label>
            <input
              type="text"
              data-testid="transport-domain-input"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') runAudit();
              }}
              placeholder="e.g. google.com, cloudflare.com"
              className="w-full px-3 py-2 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500/40"
            />
          </div>

          <div className="md:col-span-2 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              BIMI Selector
            </label>
            <input
              type="text"
              value={bimiSelector}
              onChange={(e) => setBimiSelector(e.target.value)}
              placeholder="default"
              className="w-full px-3 py-2 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="md:col-span-2 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              MX TLS Probe Port
            </label>
            <select
              value={probePort}
              onChange={(e) => setProbePort(Number(e.target.value))}
              className="w-full px-3 py-2 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value={25}>25 (STARTTLS)</option>
              <option value={587}>587 (STARTTLS)</option>
              <option value={465}>465 (Implicit TLS)</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <button
              type="button"
              data-testid="transport-run-audit-button"
              disabled={auditing}
              onClick={() => runAudit()}
              className="w-full px-4 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid inline-flex items-center justify-center gap-2 disabled:opacity-60"
            >
              {auditing ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
              <span>{auditing ? 'Running Deep Audit…' : 'Run Live Transport & BIMI Audit'}</span>
            </button>
          </div>
        </div>

        {/* Quick Picks */}
        <div className="flex items-center gap-1.5 flex-wrap pt-1 border-t border-slate-200/70 dark:border-slate-800">
          <span className="text-[11px] text-slate-500">Quick audit:</span>
          {QUICK_AUDIT_DOMAINS.map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => {
                setDomainInput(d);
                runAudit(d);
              }}
              className={clsx(
                'px-2 py-0.5 ui-radius-sm text-[11px] font-mono border transition-colors',
                domainInput === d
                  ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
              )}
            >
              {d}
            </button>
          ))}
        </div>

        {errorMsg && (
          <div className="p-3 ui-radius-sm bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
            <AlertTriangle size={14} className="shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </div>

      {/* Executive Scorecard */}
      {activeReport && (
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500">Transport &amp; Brand Grade</div>
            <div className={clsx('text-2xl font-bold font-mono', scoreColorClass(activeReport.score))}>
              {activeReport.grade}{' '}
              <span className="text-sm font-semibold">({activeReport.score}/100)</span>
            </div>
            <div className="text-[11px] text-slate-500 truncate">
              {activeReport.domain} · {activeReport.durationMs}ms
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>MTA-STS Mode</span>
              <Lock size={13} className="text-sky-500" />
            </div>
            <div className="text-lg font-bold font-mono uppercase text-slate-900 dark:text-slate-100">
              {activeReport.mtaSts.mode || 'Missing'}
            </div>
            <div className="text-[11px] text-slate-500">
              {activeReport.mtaSts.policyFetched
                ? `${activeReport.mtaSts.mxCoverage.filter((c) => c.matched).length}/${activeReport.mtaSts.mxCoverage.length} MX covered`
                : 'Policy unreachable'}
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>TLS-RPT Reporting</span>
              <FileText size={13} className="text-indigo-500" />
            </div>
            <div className="text-lg font-bold font-mono uppercase text-slate-900 dark:text-slate-100">
              {activeReport.tlsRpt.status === 'pass' ? 'Active' : activeReport.tlsRpt.status === 'warn' ? 'Partial' : 'Missing'}
            </div>
            <div className="text-[11px] text-slate-500">
              {activeReport.tlsRpt.ruaEndpoints.length} RUA endpoint(s)
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>MX STARTTLS Probes</span>
              <Server size={13} className="text-emerald-500" />
            </div>
            <div className="text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
              {activeReport.mxTlsProbes.filter((p) => p.tlsNegotiated).length}/{activeReport.mxTlsProbes.length}
            </div>
            <div className="text-[11px] text-slate-500">
              {activeReport.mxTlsProbes.some((p) => p.reachable)
                ? activeReport.mxTlsProbes.find((p) => p.tlsProtocol)?.tlsProtocol || 'Checked'
                : `Port ${activeReport.probePort} filtered`}
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>DANE / DNSSEC</span>
              <KeyRound size={13} className="text-violet-500" />
            </div>
            <div className="text-lg font-bold font-mono text-slate-900 dark:text-slate-100">
              {activeReport.daneChecks.filter((d) => d.status === 'pass').length}/{activeReport.daneChecks.length}
            </div>
            <div className="text-[11px] text-slate-500">
              {activeReport.daneChecks.some((d) => d.status === 'pass') ? 'Signed TLSA' : 'Not published'}
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>BIMI &amp; VMC</span>
              <Award size={13} className="text-amber-500" />
            </div>
            <div className="text-lg font-bold font-mono uppercase text-slate-900 dark:text-slate-100">
              {activeReport.bimi.vmcFetched
                ? activeReport.bimi.vmcExpired
                  ? 'Expired'
                  : 'Verified'
                : activeReport.bimi.dnsRecord
                ? 'Logo Only'
                : 'None'}
            </div>
            <div className="text-[11px] text-slate-500">
              {activeReport.bimi.vmcDaysRemaining !== null
                ? `${activeReport.bimi.vmcDaysRemaining}d VMC left`
                : activeReport.bimi.logoFetched
                ? 'SVG fetched'
                : 'Not configured'}
            </div>
          </div>
        </div>
      )}

      {/* Main Content Grid: Inspection Workspace (8 cols) + Audit History (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 space-y-4">
          {/* Sub-navigation tabs */}
          <div className="flex items-center gap-1 p-1 ui-surface-card w-fit flex-wrap">
            {[
              { id: 'mta_sts' as const, label: 'MTA-STS & TLS-RPT', icon: Lock },
              { id: 'mx_tls' as const, label: 'MX STARTTLS & Certs', icon: Server },
              { id: 'dane' as const, label: 'DANE / DNSSEC', icon: KeyRound },
              { id: 'bimi' as const, label: 'BIMI & VMC Brand', icon: Award },
              {
                id: 'incidents' as const,
                label: openIncidentCount > 0 ? `Correlated Incidents (${openIncidentCount})` : 'Correlated Incidents',
                icon: ShieldAlert,
              },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = detailTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`transport-subtab-${tab.id}`}
                  onClick={() => setDetailTab(tab.id)}
                  className={clsx(
                    'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors',
                    active
                      ? 'ui-accent-solid font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  )}
                >
                  <Icon size={13} />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {!activeReport && detailTab !== 'incidents' ? (
            <div className="ui-surface-card p-10 text-center space-y-2 text-xs text-slate-500">
              {loadingSummary ? (
                <div className="inline-flex items-center gap-2">
                  <Loader2 size={15} className="animate-spin" />
                  <span>Loading recent audits…</span>
                </div>
              ) : (
                <>
                  <Lock size={28} className="mx-auto opacity-30" />
                  <p className="font-medium text-slate-700 dark:text-slate-300">
                    Run a Live Transport &amp; BIMI Audit to inspect HTTPS MTA-STS policies, MX TLS certificates, DANE, and brand certificates.
                  </p>
                </>
              )}
            </div>
          ) : (
            <>
              {/* TAB 1: MTA-STS & TLS-RPT */}
              {detailTab === 'mta_sts' && activeReport && (
                <div className="space-y-4">
                  <div className="ui-surface-card p-5 space-y-4">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          MTA-STS Policy Validation (RFC 8461)
                        </h4>
                        <p className="text-[11px] font-mono text-slate-500">{activeReport.mtaSts.policyUrl}</p>
                      </div>
                      <span
                        className={clsx(
                          'px-2.5 py-0.5 text-[11px] font-semibold uppercase ui-radius-sm border',
                          statusPillClass(activeReport.mtaSts.status)
                        )}
                      >
                        {activeReport.mtaSts.status}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                      <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40">
                        <div className="text-[10px] text-slate-500 uppercase">Policy Mode</div>
                        <div className="font-mono font-bold text-slate-900 dark:text-slate-100 mt-0.5">
                          {activeReport.mtaSts.mode || 'Not Published'}
                        </div>
                      </div>
                      <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40">
                        <div className="text-[10px] text-slate-500 uppercase">Max Age</div>
                        <div className="font-mono font-bold text-slate-900 dark:text-slate-100 mt-0.5">
                          {activeReport.mtaSts.maxAge !== null
                            ? `${activeReport.mtaSts.maxAge.toLocaleString()}s (${Math.round(activeReport.mtaSts.maxAge / 86400)}d)`
                            : '—'}
                        </div>
                      </div>
                      <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40">
                        <div className="text-[10px] text-slate-500 uppercase">DNS Policy ID</div>
                        <div className="font-mono font-bold text-slate-900 dark:text-slate-100 mt-0.5 truncate">
                          {activeReport.mtaSts.policyId || 'Missing'}
                        </div>
                      </div>
                    </div>

                    {/* MX Coverage Matrix */}
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                        Live MX-to-Policy Pattern Coverage
                      </div>
                      {activeReport.mtaSts.mxCoverage.length === 0 ? (
                        <div className="text-xs text-slate-500">No MX records found for this domain.</div>
                      ) : (
                        <div className="border border-slate-200/80 dark:border-slate-800 ui-radius-sm divide-y divide-slate-200/70 dark:divide-slate-800 text-xs">
                          {activeReport.mtaSts.mxCoverage.map((row) => (
                            <div key={row.exchange} className="px-3 py-2 flex items-center justify-between gap-2">
                              <span className="font-mono text-slate-800 dark:text-slate-200">{row.exchange}</span>
                              {row.matched ? (
                                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
                                  <CheckCircle2 size={12} />
                                  Matched by {row.matchedPattern}
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-rose-600 dark:text-rose-400">
                                  <XCircle size={12} />
                                  Uncovered by policy
                                </span>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Raw Policy & DNS Record */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                      <div className="space-y-1">
                        <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                          Live Fetched Policy File
                        </div>
                        <pre className="p-3 ui-radius-sm bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto max-h-44">
                          {activeReport.mtaSts.rawPolicy || 'No HTTPS policy file retrieved.'}
                        </pre>
                      </div>
                      <div className="space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                            Recommended Hardened Policy
                          </span>
                          <button
                            type="button"
                            onClick={() => copyText('rec-sts', activeReport.mtaSts.recommendedPolicyText)}
                            className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
                          >
                            {copiedKey === 'rec-sts' ? <Check size={11} /> : <Copy size={11} />}
                            <span>Copy</span>
                          </button>
                        </div>
                        <pre className="p-3 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[11px] overflow-x-auto max-h-44">
                          {activeReport.mtaSts.recommendedPolicyText}
                        </pre>
                      </div>
                    </div>

                    {activeReport.mtaSts.issues.length > 0 && (
                      <div className="p-3 ui-radius-sm bg-amber-500/10 border border-amber-500/30 text-xs text-amber-800 dark:text-amber-200 space-y-1">
                        <div className="font-semibold">MTA-STS Findings</div>
                        <ul className="list-disc list-inside space-y-0.5 text-[11px]">
                          {activeReport.mtaSts.issues.map((iss, idx) => (
                            <li key={idx}>{iss}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  {/* TLS-RPT Card */}
                  <div className="ui-surface-card p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          SMTP TLS-RPT Failure Reporting (RFC 8460)
                        </h4>
                        <p className="text-[11px] font-mono text-slate-500">{activeReport.tlsRpt.dnsHost}</p>
                      </div>
                      <span
                        className={clsx(
                          'px-2.5 py-0.5 text-[11px] font-semibold uppercase ui-radius-sm border',
                          statusPillClass(activeReport.tlsRpt.status)
                        )}
                      >
                        {activeReport.tlsRpt.status}
                      </span>
                    </div>
                    <div className="p-3 ui-radius-sm bg-slate-950 text-slate-200 font-mono text-[11px] break-all">
                      {activeReport.tlsRpt.dnsRecord || 'Not published'}
                    </div>
                    {activeReport.tlsRpt.status !== 'pass' && (
                      <div className="flex items-center justify-between gap-2 p-2.5 ui-radius-sm border border-slate-200 dark:border-slate-800 text-xs">
                        <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400 truncate">
                          Recommended: {activeReport.tlsRpt.recommendedDnsRecord}
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText('rec-tlsrpt', activeReport.tlsRpt.recommendedDnsRecord)}
                          className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline shrink-0 inline-flex items-center gap-1"
                        >
                          {copiedKey === 'rec-tlsrpt' ? <Check size={11} /> : <Copy size={11} />}
                          <span>Copy</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* TAB 2: MX STARTTLS & X.509 CERT INSPECTOR */}
              {detailTab === 'mx_tls' && activeReport && (
                <div className="ui-surface-card p-5 space-y-4">
                  <div>
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Live MX STARTTLS &amp; X.509 Certificate Inspection (Port {activeReport.probePort})
                    </h4>
                    <p className="text-[11px] text-slate-500">
                      Direct TCP + SMTP STARTTLS negotiation verifying negotiated TLS protocol, cipher suite, SAN hostname match, and certificate expiration.
                    </p>
                  </div>

                  {activeReport.mxTlsProbes.length === 0 ? (
                    <div className="text-xs text-slate-500 py-6 text-center">No MX hosts resolved for {activeReport.domain}.</div>
                  ) : (
                    <div className="space-y-3">
                      {activeReport.mxTlsProbes.map((probe) => (
                        <div
                          key={probe.exchange}
                          className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-3 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                                PRIO {probe.priority}
                              </span>
                              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                                {probe.exchange}:{probe.port}
                              </span>
                            </div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[11px] text-slate-500">{probe.latencyMs}ms</span>
                              {probe.tlsNegotiated ? (
                                <span className="px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30">
                                  {probe.tlsProtocol || 'TLS OK'}
                                </span>
                              ) : probe.reachable ? (
                                <span className="px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30">
                                  No TLS
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-400/30">
                                  Port Filtered / Timeout
                                </span>
                              )}
                            </div>
                          </div>

                          {probe.tlsNegotiated ? (
                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-[11px]">
                              <div className="p-2.5 rounded bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                                <div className="text-slate-500">Cipher Suite</div>
                                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                                  {probe.cipherName || '—'}
                                </div>
                              </div>
                              <div className="p-2.5 rounded bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                                <div className="text-slate-500">Issuer CA</div>
                                <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                                  {probe.certIssuer || 'Unknown'}
                                </div>
                              </div>
                              <div className="p-2.5 rounded bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                                <div className="text-slate-500">SAN Match</div>
                                <div
                                  className={clsx(
                                    'font-semibold',
                                    probe.sanMatchesHost
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : 'text-rose-600 dark:text-rose-400'
                                  )}
                                >
                                  {probe.sanMatchesHost ? 'Verified Match' : 'Hostname Mismatch'}
                                </div>
                              </div>
                              <div className="p-2.5 rounded bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                                <div className="text-slate-500">Cert Expiry</div>
                                <div
                                  className={clsx(
                                    'font-mono font-semibold',
                                    probe.daysRemaining !== null && probe.daysRemaining <= policy.certExpiryWarnDays
                                      ? 'text-rose-600 dark:text-rose-400'
                                      : 'text-emerald-600 dark:text-emerald-400'
                                  )}
                                >
                                  {probe.daysRemaining !== null ? `${probe.daysRemaining} days left` : '—'}
                                </div>
                              </div>
                            </div>
                          ) : (
                            <div className="text-[11px] text-slate-500 font-mono bg-slate-50 dark:bg-slate-900/40 p-2.5 rounded">
                              {probe.error || 'Unable to complete STARTTLS handshake.'}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* TAB 3: DANE / TLSA & DNSSEC */}
              {detailTab === 'dane' && activeReport && (
                <div className="ui-surface-card p-5 space-y-4">
                  <div>
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      DANE / TLSA &amp; DNSSEC Verification (RFC 7672)
                    </h4>
                    <p className="text-[11px] text-slate-500">
                      Probes _25._tcp.&lt;mx&gt; TLSA records with DNSSEC Authenticated Data (AD) validation via Cloudflare DoH.
                    </p>
                  </div>

                  <div className="space-y-3">
                    {activeReport.daneChecks.map((dc) => (
                      <div
                        key={dc.exchange}
                        className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-2.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">{dc.tlsaHost}</div>
                            <div className="text-[11px] text-slate-500">{dc.note}</div>
                          </div>
                          <div className="flex items-center gap-2">
                            <span
                              className={clsx(
                                'px-2 py-0.5 text-[10px] font-mono uppercase ui-radius-sm border',
                                dc.dnssecValidated
                                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                                  : 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-400/30'
                              )}
                            >
                              DNSSEC AD={dc.dnssecValidated ? '1' : '0'}
                            </span>
                            <span
                              className={clsx(
                                'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                                statusPillClass(dc.status)
                              )}
                            >
                              {dc.status}
                            </span>
                          </div>
                        </div>

                        {dc.records.length > 0 && (
                          <div className="space-y-1.5">
                            {dc.records.map((rec, i) => (
                              <div
                                key={i}
                                className="p-2 rounded bg-slate-950 text-slate-200 font-mono text-[10px] flex flex-wrap items-center gap-2"
                              >
                                <span className="px-1.5 py-0.5 rounded bg-indigo-500/25 text-indigo-300">
                                  {rec.usageLabel}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-sky-500/25 text-sky-300">
                                  {rec.selectorLabel}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-emerald-500/25 text-emerald-300">
                                  {rec.matchingTypeLabel}
                                </span>
                                <span className="text-slate-400">{rec.certDataPreview}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* TAB 4: BIMI & VMC BRAND SECURITY */}
              {detailTab === 'bimi' && activeReport && (
                <div className="ui-surface-card p-5 space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        BIMI Brand Indicators &amp; Verified Mark Certificate (VMC)
                      </h4>
                      <p className="text-[11px] font-mono text-slate-500">{activeReport.bimi.dnsHost}</p>
                    </div>
                    <span
                      className={clsx(
                        'px-2.5 py-0.5 text-[11px] font-semibold uppercase ui-radius-sm border',
                        statusPillClass(activeReport.bimi.status)
                      )}
                    >
                      {activeReport.bimi.status}
                    </span>
                  </div>

                  <div className="p-3 ui-radius-sm bg-slate-950 text-slate-200 font-mono text-[11px] break-all">
                    {activeReport.bimi.dnsRecord || 'No BIMI TXT record published'}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    {/* SVG Tiny-PS Logo Inspector */}
                    <div className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">SVG Tiny-PS Brand Mark</span>
                        <span className="text-[10px] font-mono uppercase text-slate-500">
                          {activeReport.bimi.logoStatus.replace(/_/g, ' ')}
                        </span>
                      </div>

                      <div className="flex items-center gap-4">
                        <div className="w-20 h-20 rounded-xl border border-slate-200 dark:border-slate-700 bg-white flex items-center justify-center p-2 shrink-0 overflow-hidden">
                          {activeReport.bimi.logoDataUri ? (
                            <img
                              src={activeReport.bimi.logoDataUri}
                              alt={`${activeReport.domain} BIMI Logo`}
                              className="w-full h-full object-contain"
                            />
                          ) : (
                            <Award size={26} className="text-slate-300" />
                          )}
                        </div>
                        <div className="min-w-0 space-y-1 text-[11px]">
                          <div className="text-slate-500 truncate" title={activeReport.bimi.logoUrl || ''}>
                            URL: <span className="font-mono">{activeReport.bimi.logoUrl || 'Not configured'}</span>
                          </div>
                          <div className="text-slate-500">
                            Size:{' '}
                            <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                              {activeReport.bimi.logoByteSize
                                ? `${(activeReport.bimi.logoByteSize / 1024).toFixed(1)} KB`
                                : '—'}
                            </span>
                          </div>
                        </div>
                      </div>

                      {activeReport.bimi.logoIssues.length > 0 && (
                        <ul className="list-disc list-inside text-[11px] text-amber-700 dark:text-amber-300 space-y-0.5">
                          {activeReport.bimi.logoIssues.map((li, i) => (
                            <li key={i}>{li}</li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {/* VMC X.509 Inspector */}
                    <div className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-2.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">VMC / CMC Certificate</span>
                        {activeReport.bimi.vmcFetched && (
                          <span
                            className={clsx(
                              'px-2 py-0.5 text-[10px] font-mono rounded',
                              activeReport.bimi.vmcExpired
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                                : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            )}
                          >
                            {activeReport.bimi.vmcExpired
                              ? 'EXPIRED'
                              : `${activeReport.bimi.vmcDaysRemaining}d remaining`}
                          </span>
                        )}
                      </div>

                      {activeReport.bimi.vmcFetched ? (
                        <div className="space-y-1.5 text-[11px]">
                          <div>
                            <span className="text-slate-500">Subject: </span>
                            <span className="font-mono text-slate-800 dark:text-slate-200 break-all">
                              {activeReport.bimi.vmcSubject}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500">Issuer CA: </span>
                            <span className="font-mono text-slate-800 dark:text-slate-200 break-all">
                              {activeReport.bimi.vmcIssuer}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500">Valid Until: </span>
                            <span className="font-mono text-slate-800 dark:text-slate-200">
                              {activeReport.bimi.vmcValidTo}
                            </span>
                          </div>
                        </div>
                      ) : (
                        <div className="text-[11px] text-slate-500">
                          {activeReport.bimi.vmcError ||
                            'No a= Verified Mark Certificate PEM URL configured on this BIMI record.'}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* TAB 5: CORRELATED INCIDENTS & MANUAL OVERRIDE QUEUE */}
              {detailTab === 'incidents' && (
                <div className="ui-surface-card p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        Correlated Email Transport &amp; Brand Incidents
                      </h4>
                      <p className="text-[11px] text-slate-500">
                        Automatically correlated from live MTA-STS, STARTTLS, DANE, and BIMI audits with manual SOC escalation, acknowledgement, and suppression overrides.
                      </p>
                    </div>
                    {onNavigateTab && (
                      <button
                        type="button"
                        onClick={() => onNavigateTab('soccases')}
                        className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5"
                      >
                        <Briefcase size={12} />
                        <span>Open SOC Cases</span>
                      </button>
                    )}
                  </div>

                  {allIncidents.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-500 space-y-2">
                      <ShieldCheck size={28} className="mx-auto text-emerald-500 opacity-60" />
                      <p>Zero transport or brand security incidents recorded yet.</p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {allIncidents.map((inc) => (
                        <div
                          key={inc.id}
                          className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-2.5 text-xs"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="space-y-1">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span
                                  className={clsx(
                                    'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                                    severityPillClass(inc.severity)
                                  )}
                                >
                                  {inc.severity}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                                  {inc.category}
                                </span>
                                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                                  {inc.domain}
                                </span>
                                <span className="text-[10px] uppercase font-semibold text-slate-500">
                                  · {inc.status}
                                </span>
                              </div>
                              <div className="font-semibold text-slate-900 dark:text-slate-100">{inc.title}</div>
                            </div>

                            <div className="flex items-center gap-1.5 flex-wrap">
                              {inc.status !== 'escalated' && (
                                <button
                                  type="button"
                                  disabled={actingIncidentId === inc.id}
                                  onClick={() => handleIncidentAction(inc.id, 'escalate')}
                                  className="px-2.5 py-1 ui-radius-sm text-[11px] font-semibold bg-rose-600 hover:bg-rose-500 text-white inline-flex items-center gap-1 disabled:opacity-50"
                                >
                                  <Briefcase size={11} />
                                  <span>Escalate to SOC</span>
                                </button>
                              )}
                              {inc.status === 'open' && (
                                <button
                                  type="button"
                                  disabled={actingIncidentId === inc.id}
                                  onClick={() => handleIncidentAction(inc.id, 'acknowledge')}
                                  className="px-2 py-1 ui-radius-sm text-[11px] border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                                >
                                  <Check size={11} />
                                  <span>Ack</span>
                                </button>
                              )}
                              {inc.status !== 'suppressed' ? (
                                <button
                                  type="button"
                                  disabled={actingIncidentId === inc.id}
                                  onClick={() => handleIncidentAction(inc.id, 'suppress')}
                                  className="px-2 py-1 ui-radius-sm text-[11px] border border-slate-200 dark:border-slate-700 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                                  title="Manual override: suppress rule finding"
                                >
                                  <EyeOff size={11} />
                                  <span>Suppress</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  disabled={actingIncidentId === inc.id}
                                  onClick={() => handleIncidentAction(inc.id, 'reopen')}
                                  className="px-2 py-1 ui-radius-sm text-[11px] border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                                >
                                  <RotateCcw size={11} />
                                  <span>Reopen</span>
                                </button>
                              )}
                            </div>
                          </div>

                          <p className="text-[11px] text-slate-600 dark:text-slate-400">{inc.summary}</p>
                          <div className="text-[11px] text-emerald-700 dark:text-emerald-400">
                            <span className="font-semibold">Remediation: </span>
                            {inc.remediation}
                          </div>

                          {(inc.socCaseNumber || inc.siemEventId) && (
                            <div className="flex items-center gap-3 pt-1 text-[10px] font-mono text-slate-500">
                              {inc.socCaseNumber && (
                                <button
                                  type="button"
                                  onClick={() => onNavigateTab?.('soccases')}
                                  className="text-amber-600 dark:text-amber-400 hover:underline inline-flex items-center gap-1"
                                >
                                  <Briefcase size={10} />
                                  <span>SOC Case {inc.socCaseNumber}</span>
                                </button>
                              )}
                              {inc.siemEventId && <span>SIEM Event #{inc.siemEventId}</span>}
                              {inc.autoEscalated && <span className="text-indigo-500">Auto-Triggered</span>}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>

        {/* Right Column: Recent Audit History & Quick Correlated Findings */}
        <div className="xl:col-span-4 space-y-4">
          <div className="ui-surface-card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h5 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Globe size={14} className="ui-accent-text" />
                <span>Audit History ({history.length})</span>
              </h5>
            </div>

            {history.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500">No transport audits saved yet.</div>
            ) : (
              <div className="divide-y divide-slate-200/70 dark:divide-slate-800 max-h-[420px] overflow-y-auto">
                {history.map((item) => {
                  const selected = activeReport?.id === item.id;
                  return (
                    <div
                      key={item.id}
                      onClick={() => selectAudit(item.id)}
                      className={clsx(
                        'py-2.5 px-2 cursor-pointer flex items-center justify-between gap-2 text-xs rounded transition-colors',
                        selected
                          ? 'bg-indigo-500/10'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-900/50'
                      )}
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {item.domain}
                        </div>
                        <div className="text-[10px] text-slate-500 flex items-center gap-2">
                          <span>STS: {item.mtaStsMode || 'none'}</span>
                          <span>·</span>
                          <span>{new Date(item.auditedAt).toLocaleTimeString()}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        {item.openIncidentCount > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-300 font-mono text-[10px]">
                            {item.openIncidentCount}
                          </span>
                        )}
                        <span className={clsx('font-mono font-bold', scoreColorClass(item.score))}>
                          {item.grade}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            deleteAudit(item.id);
                          }}
                          className="p-1 text-slate-400 hover:text-rose-500"
                          title="Delete audit"
                          aria-label={`Delete audit for ${item.domain}`}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
