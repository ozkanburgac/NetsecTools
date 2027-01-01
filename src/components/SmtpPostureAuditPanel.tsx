import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  Search,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Info,
  Copy,
  Check,
  Briefcase,
  Globe,
  Eye,
  Plus,
  Radar,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import SmtpPostureWatchlistPanel from './SmtpPostureWatchlistPanel';

interface DomainPostureCheck {
  id: 'mx' | 'spf' | 'dkim' | 'dmarc' | 'mta_sts' | 'tls_rpt' | 'bimi';
  protocol: string;
  status: 'pass' | 'warn' | 'fail' | 'info';
  score: number;
  maxScore: number;
  recordHost: string;
  rawRecord: string | null;
  summary: string;
  details: Record<string, string | number | boolean | string[] | null>;
  remediation?: {
    title: string;
    recordType: string;
    host: string;
    recommendedValue: string;
    impact: 'Critical' | 'High' | 'Medium' | 'Low';
  };
}

interface SmtpDomainPostureReport {
  domain: string;
  auditedAt: number;
  latencyMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: 'Low' | 'Moderate' | 'Elevated' | 'High';
  mxRecords: Array<{ exchange: string; priority: number }>;
  dkimFoundSelectors: Array<{ selector: string; host: string; keyType: string; keyLengthHint: string; raw: string }>;
  dkimProbedSelectors: string[];
  checks: DomainPostureCheck[];
  remediationActions: Array<{
    protocol: string;
    impact: 'Critical' | 'High' | 'Medium' | 'Low';
    title: string;
    recordType: string;
    host: string;
    recommendedValue: string;
  }>;
}

interface SmtpPostureAuditPanelProps {
  defaultDomain?: string;
  initialSubView?: 'audit' | 'watchlist';
  onNavigateTab?: (tabId: string) => void;
}

export default function SmtpPostureAuditPanel({
  defaultDomain = '',
  initialSubView = 'audit',
  onNavigateTab,
}: SmtpPostureAuditPanelProps) {
  const { showToast } = useToast();
  const [subView, setSubView] = useState<'audit' | 'watchlist'>(initialSubView);
  const [unackDriftCount, setUnackDriftCount] = useState<number>(0);
  const [watchlistRefresh, setWatchlistRefresh] = useState<number>(0);
  const [addingToWatchlist, setAddingToWatchlist] = useState<boolean>(false);
  const [domainInput, setDomainInput] = useState<string>(defaultDomain || 'google.com');
  const [customSelectorInput, setCustomSelectorInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [escalating, setEscalating] = useState<boolean>(false);
  const [createdCaseNumber, setCreatedCaseNumber] = useState<string | null>(null);
  const [report, setReport] = useState<SmtpDomainPostureReport | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setSubView(initialSubView);
  }, [initialSubView]);

  useEffect(() => {
    if (defaultDomain) {
      setDomainInput(defaultDomain);
    }
  }, [defaultDomain]);

  useEffect(() => {
    apiClient
      .get('/api/smtp/posture-watchlist')
      .then((res) => {
        setUnackDriftCount(res.data?.summary?.unacknowledgedDrifts || 0);
      })
      .catch(() => {});
  }, [watchlistRefresh]);

  const runAudit = async (e?: React.FormEvent, overrideDomain?: string) => {
    e?.preventDefault();
    const target = (overrideDomain ?? domainInput).trim();
    if (!target) {
      showToast('Enter a public domain name to audit.', 'warning');
      return;
    }
    setLoading(true);
    setCreatedCaseNumber(null);
    try {
      const selectors = customSelectorInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiClient.post('/api/smtp/posture-audit', {
        domain: target,
        selectors,
      });
      setReport(res.data);
      showToast(`Completed live DNS posture audit for ${res.data.domain} (Grade ${res.data.grade}).`, 'success');
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not audit domain email posture.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleEscalateToSoc = async () => {
    if (!report) return;
    setEscalating(true);
    try {
      const gaps = report.remediationActions.map((a) => `[${a.impact}] ${a.protocol}: ${a.title}`).join('; ');
      const severity =
        report.score < 50 ? 'Critical' : report.score < 72 ? 'High' : report.score < 85 ? 'Medium' : 'Low';
      const res = await apiClient.post('/api/smtp/escalate-soc', {
        title: `Email DNS Posture Remediation: ${report.domain} (Grade ${report.grade}, ${report.score}/100)`,
        description:
          gaps ||
          `Domain posture audit for ${report.domain} scored ${report.score}/100 (Grade ${report.grade}).`,
        severity,
        department: 'Email Security',
        campaignName: 'Live DNS Posture Auditor',
        host: report.domain,
        tags: ['dns-posture', 'dmarc', 'spf', 'mta-sts'],
        emitSiemEvent: true,
      });
      const caseNo = res.data?.caseRecord?.caseNumber || 'SOC-CASE';
      setCreatedCaseNumber(caseNo);
      showToast(
        `Created SOC Case ${caseNo} and emitted SIEM syslog event.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to escalate posture findings to SOC.', 'error');
    } finally {
      setEscalating(false);
    }
  };

  const handleAddAuditedToWatchlist = async () => {
    if (!report) return;
    setAddingToWatchlist(true);
    try {
      const selectors = customSelectorInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      await apiClient.post('/api/smtp/posture-watchlist', {
        domain: report.domain,
        dkimSelectors: selectors,
        autoCreateSocCase: true,
        notifyWebhooks: true,
        scanNow: true,
      });
      setWatchlistRefresh((n) => n + 1);
      showToast(`Added ${report.domain} to continuous posture watchlist.`, 'success');
      setSubView('watchlist');
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not add domain to watchlist.', 'error');
    } finally {
      setAddingToWatchlist(false);
    }
  };

  const statusMeta = (status: DomainPostureCheck['status']) => {
    if (status === 'pass') {
      return {
        label: 'Pass',
        icon: CheckCircle2,
        cls: 'text-emerald-600 dark:text-emerald-400',
      };
    }
    if (status === 'warn') {
      return {
        label: 'Warning',
        icon: AlertTriangle,
        cls: 'text-amber-600 dark:text-amber-400',
      };
    }
    if (status === 'fail') {
      return {
        label: 'Fail',
        icon: XCircle,
        cls: 'text-red-600 dark:text-red-400',
      };
    }
    return {
      label: 'Optional',
      icon: Info,
      cls: 'text-slate-500 dark:text-slate-400',
    };
  };

  return (
    <div data-testid="smtp-posture-audit-panel" className="space-y-6">
      {/* Sub-view Switcher: Ad-Hoc Auditor vs Continuous Multi-Domain Watchlist */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center gap-0.5 p-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 text-xs">
          <button
            type="button"
            data-testid="posture-subtab-audit"
            onClick={() => setSubView('audit')}
            className={`px-3 py-1.5 ui-radius-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
              subView === 'audit'
                ? 'ui-accent-soft font-semibold'
                : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Search size={13} />
            <span>Single Domain Audit</span>
          </button>
          <button
            type="button"
            data-testid="posture-subtab-watchlist"
            onClick={() => setSubView('watchlist')}
            className={`px-3 py-1.5 ui-radius-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
              subView === 'watchlist'
                ? 'ui-accent-soft font-semibold'
                : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Eye size={13} />
            <span>Domain Watchlist &amp; Drift</span>
            {unackDriftCount > 0 && (
              <span className="ml-0.5 px-1.5 py-0.2 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
                {unackDriftCount}
              </span>
            )}
          </button>
        </div>
      </div>

      {subView === 'watchlist' ? (
        <SmtpPostureWatchlistPanel
          onNavigateTab={onNavigateTab}
          onUnackCountChange={setUnackDriftCount}
          refreshTrigger={watchlistRefresh}
        />
      ) : (
        <>
      {/* Live DNS Audit Input Card */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="space-y-1">
            <h3 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <ShieldCheck size={16} className="ui-accent-text" />
              <span>Live Domain Email Security Posture Auditor</span>
            </h3>
            <p className="text-xs text-slate-500">
              Resolves live DNS records for MX, SPF, DKIM selectors, DMARC, MTA-STS (including HTTPS policy validation), TLS-RPT, and BIMI.
            </p>
          </div>
          <div className="flex items-center gap-1.5 text-[11px] text-slate-500 flex-wrap">
            <span>Quick test:</span>
            {['google.com', 'cloudflare.com', 'github.com'].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => {
                  setDomainInput(sample);
                  runAudit(undefined, sample);
                }}
                className="px-2 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600 font-mono text-[11px] text-slate-600 dark:text-slate-300"
              >
                {sample}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={(e) => runAudit(e)} className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs items-end">
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-500 mb-1">Target Domain (or Email Address)</label>
            <div className="relative">
              <Globe size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                required
                data-testid="posture-domain-input"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="company.com"
                className="w-full pl-8 pr-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>
          </div>

          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-500 mb-1">
              Optional Custom DKIM Selectors (comma-separated)
            </label>
            <input
              value={customSelectorInput}
              onChange={(e) => setCustomSelectorInput(e.target.value)}
              placeholder="e.g. s2024, sendgrid, postmark (10 common selectors always probed)"
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
            />
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={loading}
              data-testid="run-posture-audit-btn"
              className="w-full px-4 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap disabled:opacity-60"
            >
              {loading ? <Loader2 size={13} className="animate-spin" /> : <Search size={13} />}
              <span>{loading ? 'Auditing...' : 'Audit DNS'}</span>
            </button>
          </div>
        </form>
      </div>

      {report && (
        <>
          {/* Posture Summary KPI Strip */}
          <div className="ui-surface-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-center gap-5">
              <div className="flex items-baseline gap-2">
                <span
                  className={`text-3xl font-bold font-mono tabular-nums ${
                    report.score >= 85
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : report.score >= 70
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  {report.grade}
                </span>
                <span className="text-sm font-mono tabular-nums text-slate-500">
                  {report.score}/100
                </span>
              </div>

              <div className="space-y-0.5">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 font-mono">
                  {report.domain}
                </div>
                <div className="text-xs text-slate-500 flex items-center gap-2 flex-wrap">
                  <span>{report.riskLevel} Spoofing Risk</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{report.mxRecords.length} MX</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {report.dkimFoundSelectors.length} DKIM selector{report.dkimFoundSelectors.length === 1 ? '' : 's'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{report.latencyMs}ms</span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => onNavigateTab?.(`dossier:${report.domain}`)}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Radar size={13} className="ui-accent-text" />
                <span>360° Dossier</span>
              </button>
              <button
                type="button"
                data-testid="posture-add-to-watchlist-btn"
                disabled={addingToWatchlist}
                onClick={handleAddAuditedToWatchlist}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
              >
                {addingToWatchlist ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                <span>Add to Watchlist</span>
              </button>
              {createdCaseNumber ? (
                <button
                  type="button"
                  onClick={() => onNavigateTab?.('soccases')}
                  className="px-3 py-1.5 ui-radius-sm border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <CheckCircle2 size={13} />
                  <span>Opened {createdCaseNumber} — View in SOC Cases</span>
                </button>
              ) : (
                <button
                  type="button"
                  disabled={escalating}
                  onClick={handleEscalateToSoc}
                  data-testid="escalate-posture-soc-btn"
                  className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                >
                  {escalating ? <Loader2 size={12} className="animate-spin" /> : <Briefcase size={12} />}
                  <span>Escalate to SOC Case &amp; SIEM</span>
                </button>
              )}
            </div>
          </div>

          {/* 7-Protocol Live Verification Matrix */}
          <div className="ui-surface-card overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Protocol Verification Matrix
              </div>
              <span className="text-[11px] font-mono tabular-nums text-slate-400">
                Audited {new Date(report.auditedAt).toLocaleTimeString([], { hour12: false })}
              </span>
            </div>

            <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
              {report.checks.map((chk) => {
                const meta = statusMeta(chk.status);
                const Icon = meta.icon;
                return (
                  <div key={chk.id} className="p-4 sm:px-5 space-y-2">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 flex-wrap">
                        <span className={`inline-flex items-center gap-1 text-xs font-semibold ${meta.cls}`}>
                          <Icon size={14} />
                          <span>{meta.label}</span>
                        </span>
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {chk.protocol}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">
                          {chk.recordHost}
                        </span>
                      </div>
                      <span className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap">
                        {chk.score} / {chk.maxScore} pts
                      </span>
                    </div>

                    <p className="text-xs text-slate-600 dark:text-slate-300">{chk.summary}</p>

                    {chk.rawRecord && (
                      <div className="relative group">
                        <pre className="p-2.5 pr-10 ui-radius-sm bg-slate-950/90 text-slate-200 text-[11px] font-mono overflow-x-auto whitespace-pre-wrap break-all">
                          {chk.rawRecord}
                        </pre>
                        <button
                          type="button"
                          onClick={() => handleCopy(`raw-${chk.id}`, chk.rawRecord || '')}
                          className="absolute top-2 right-2 p-1 text-slate-400 hover:text-white"
                          title="Copy DNS record"
                          aria-label={`Copy ${chk.protocol} record`}
                        >
                          {copiedKey === `raw-${chk.id}` ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Copy-Ready DNS Remediation Checklist */}
          {report.remediationActions.length > 0 && (
            <div className="ui-surface-card overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Recommended DNS Hardening Actions ({report.remediationActions.length})
                </div>
                <span className="text-[11px] text-slate-400">Copy-ready authoritative DNS entries</span>
              </div>

              <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                {report.remediationActions.map((act, idx) => {
                  const impactCls =
                    act.impact === 'Critical'
                      ? 'text-red-600 dark:text-red-400'
                      : act.impact === 'High'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-blue-600 dark:text-blue-400';
                  const copyKey = `rem-${idx}`;
                  return (
                    <div key={copyKey} className="p-4 sm:px-5 space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`font-semibold ${impactCls}`}>{act.impact}</span>
                          <span aria-hidden="true" className="text-slate-400">·</span>
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {act.title}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-500">
                          {act.recordType} · {act.host}
                        </span>
                      </div>
                      <div className="flex items-start justify-between gap-2 p-2.5 ui-radius-sm bg-slate-100/80 dark:bg-slate-900/70 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                        <code className="break-all whitespace-pre-wrap">{act.recommendedValue}</code>
                        <button
                          type="button"
                          onClick={() => handleCopy(copyKey, act.recommendedValue)}
                          className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
                          title="Copy recommended value"
                        >
                          {copiedKey === copyKey ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}
        </>
      )}
    </div>
  );
}
