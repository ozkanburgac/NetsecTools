import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  X,
  Search,
  Loader2,
  RefreshCw,
  Download,
  Radar,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  Globe,
  Database,
  Server,
  Radio,
  Briefcase,
  Eye,
  Ban,
  AlertTriangle,
  CheckCircle2,
  Info,
  Activity,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';

interface TargetDossierSnapshot {
  target: string;
  originalInput: string;
  kind: 'ipv4' | 'ipv6' | 'domain' | 'hostname';
  generatedAt: number;
  latencyMs: number;
  riskScore: number;
  riskLevel: 'Critical' | 'High' | 'Moderate' | 'Low';
  summaryLine: string;
  dns: {
    a: string[];
    aaaa: string[];
    mx: Array<{ exchange: string; priority: number }>;
    ptr: string[];
    geo: { country: string; region: string; city: string; timezone: string } | null;
    isPrivateIp: boolean;
  };
  emailPosture: {
    available: boolean;
    report: {
      domain: string;
      score: number;
      grade: string;
      riskLevel: string;
      checks: Array<{
        id: string;
        protocol: string;
        status: 'pass' | 'warn' | 'fail' | 'info';
        score: number;
        maxScore: number;
        summary: string;
      }>;
      remediationActions: Array<{ protocol: string; impact: string; title: string }>;
    } | null;
    watchedDomain: { id: number; domain: string; lastScore: number | null; lastGrade: string | null } | null;
    activeDrifts: Array<{ id: number; severity: string; summary: string; scoreDelta: number }>;
    error?: string;
  };
  ioc: {
    totalMatches: number;
    maliciousCount: number;
    suspiciousCount: number;
    matches: Array<{
      id: string;
      indicator: string;
      type: string;
      verdict: string;
      severity: string;
      malwareFamily: string;
      threatActor: string;
      summary: string;
      tags: string[];
    }>;
  };
  cmdb: {
    totalMatches: number;
    assets: Array<{
      id: string;
      hostname: string;
      ipAddress: string;
      assetClass: string;
      environment: string;
      criticality: string;
      owner: string;
      openPortsCount: number;
      vulnCount: number;
      sourceSystem: string;
      lastSeenAt: string;
    }>;
  };
  secmon: {
    totalMatches: number;
    targets: Array<{
      id: string;
      label: string;
      value: string;
      enabled: boolean;
      openPorts: number;
      vulnerabilities: number;
      lastScannedAt: string | null;
    }>;
  };
  siem: {
    totalEvents: number;
    alertEvents: number;
    recentEvents: Array<{
      id: number;
      timestamp: string;
      severityName: string;
      hostname: string;
      sourceIp: string;
      appName: string;
      message: string;
      matchedRuleName: string | null;
    }>;
  };
  soc: {
    totalCases: number;
    openCases: number;
    cases: Array<{
      id: string;
      caseNumber: string;
      title: string;
      severity: string;
      status: string;
      createdAt: string;
    }>;
  };
  soar: {
    edlBlocked: boolean;
    edlEntryId: string | null;
    edlReason: string | null;
    allowlisted: boolean;
    allowlistRule: string | null;
    primaryIp: string | null;
  };
  signals: Array<{
    severity: 'Critical' | 'High' | 'Medium' | 'Info';
    source: string;
    text: string;
  }>;
}

interface TargetDossierDrawerProps {
  isOpen: boolean;
  initialTarget: string | null;
  onClose: () => void;
  onPivotTool: (toolId: string, target?: string) => void;
}

function riskColorClass(level: string) {
  if (level === 'Critical') return 'text-red-600 dark:text-red-400';
  if (level === 'High') return 'text-amber-600 dark:text-amber-400';
  if (level === 'Moderate') return 'text-blue-600 dark:text-blue-400';
  return 'text-emerald-600 dark:text-emerald-400';
}

export default function TargetDossierDrawer({
  isOpen,
  initialTarget,
  onClose,
  onPivotTool,
}: TargetDossierDrawerProps) {
  const { showToast } = useToast();
  const [inputTarget, setInputTarget] = useState(initialTarget || '');
  const [dossier, setDossier] = useState<TargetDossierSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmBlockIp, setConfirmBlockIp] = useState(false);
  const [createdCaseNumber, setCreatedCaseNumber] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const fetchDossier = useCallback(async (targetValue: string) => {
    const clean = targetValue.trim();
    if (!clean) return;
    setLoading(true);
    setError(null);
    setConfirmBlockIp(false);
    setCreatedCaseNumber(null);
    try {
      const res = await apiClient.get('/api/dossier', { params: { target: clean } });
      setDossier(res.data);
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not load 360° target dossier.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  useEffect(() => {
    if (!isOpen) return;
    if (initialTarget && initialTarget.trim()) {
      setInputTarget(initialTarget.trim());
      fetchDossier(initialTarget.trim());
    } else {
      setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [isOpen, initialTarget, fetchDossier]);

  if (!isOpen) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchDossier(inputTarget);
  };

  const handlePivot = (toolId: string) => {
    if (!dossier) return;
    onPivotTool(toolId, dossier.target);
    onClose();
  };

  const handleQuickAction = async (action: 'open_soc_case' | 'add_watchlist' | 'block_edl_ip') => {
    if (!dossier) return;
    setBusyAction(action);
    try {
      const res = await apiClient.post('/api/dossier/quick-action', {
        action,
        target: dossier.target,
        ip: dossier.soar.primaryIp || undefined,
        severity:
          dossier.riskLevel === 'Critical'
            ? 'Critical'
            : dossier.riskLevel === 'High'
            ? 'High'
            : 'Medium',
        summary: `${dossier.summaryLine}. Top signals: ${dossier.signals
          .slice(0, 3)
          .map((s) => `[${s.source}] ${s.text}`)
          .join(' | ')}`,
        ttlHours: 24,
      });

      if (action === 'open_soc_case') {
        const caseNo = res.data?.socCase?.caseNumber || 'SOC Case';
        setCreatedCaseNumber(caseNo);
        showToast(`Opened ${caseNo} and logged SIEM syslog event.`, 'success');
      } else if (action === 'add_watchlist') {
        showToast(`Added ${dossier.target} to continuous Domain Posture Watchlist.`, 'success');
      } else if (action === 'block_edl_ip') {
        setConfirmBlockIp(false);
        showToast(`Blocked ${dossier.soar.primaryIp} in SOAR Firewall EDL (24h).`, 'success');
      }
      await fetchDossier(dossier.target);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Quick action failed.', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportJson = () => {
    if (!dossier) return;
    const blob = new Blob([JSON.stringify(dossier, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `target-dossier-${dossier.target.replace(/[^a-z0-9.-]/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported 360° Target Dossier JSON.', 'info');
  };

  return (
    <div
      data-testid="target-dossier-drawer"
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/50 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <aside
        className="w-full max-w-2xl h-full bg-white dark:bg-slate-950 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Drawer Header */}
        <div className="px-5 py-4 border-b border-slate-200/80 dark:border-slate-800/80 space-y-3 shrink-0">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Radar size={16} className="ui-accent-text shrink-0" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                Unified 360° Target &amp; Asset Dossier
              </h2>
            </div>
            <div className="flex items-center gap-1.5">
              {dossier && (
                <>
                  <button
                    type="button"
                    onClick={() => fetchDossier(dossier.target)}
                    disabled={loading}
                    className="p-1.5 ui-radius-sm text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                    title="Refresh dossier"
                  >
                    <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
                  </button>
                  <button
                    type="button"
                    onClick={handleExportJson}
                    className="p-1.5 ui-radius-sm text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                    title="Export dossier JSON"
                  >
                    <Download size={14} />
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={onClose}
                className="p-1.5 ui-radius-sm text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                aria-label="Close dossier drawer"
              >
                <X size={16} />
              </button>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="flex items-center gap-2">
            <div className="relative flex-1">
              <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                ref={inputRef}
                type="text"
                data-testid="dossier-target-input"
                value={inputTarget}
                onChange={(e) => setInputTarget(e.target.value)}
                placeholder="Inspect any domain, IP, URL, or email (e.g. google.com, 1.1.1.1)..."
                className="w-full pl-8 pr-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>
            <button
              type="submit"
              data-testid="dossier-inspect-btn"
              disabled={loading || !inputTarget.trim()}
              className="px-3.5 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              {loading ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
              <span>Inspect</span>
            </button>
          </form>

          <div className="flex items-center gap-1.5 text-[11px] text-slate-500 flex-wrap">
            <span>Quick inspect:</span>
            {['google.com', 'cloudflare.com', '1.1.1.1', 'github.com'].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => {
                  setInputTarget(sample);
                  fetchDossier(sample);
                }}
                className="px-2 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 font-mono text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {sample}
              </button>
            ))}
          </div>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-5 space-y-5">
          {loading && !dossier && (
            <div className="py-16 text-center space-y-2 text-xs text-slate-500">
              <Loader2 size={20} className="animate-spin mx-auto ui-accent-text" />
              <div>Correlating DNS, Email Posture, IOC Intel, CMDB, SIEM, SOC Cases &amp; SOAR EDL...</div>
            </div>
          )}

          {error && (
            <div className="p-3.5 ui-radius-sm border border-red-500/30 bg-red-500/10 text-xs text-red-600 dark:text-red-400">
              {error}
            </div>
          )}

          {!loading && !dossier && !error && (
            <div className="py-12 text-center space-y-2">
              <Radar size={28} className="mx-auto text-slate-300 dark:text-slate-700" />
              <div className="text-sm font-medium text-slate-700 dark:text-slate-300">
                Enter any IP address, domain, or host above
              </div>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Aggregates live DNS &amp; SPF/DKIM/DMARC/MTA-STS posture, IOC hits, CMDB inventory, SIEM syslog matches, open SOC cases, and SOAR EDL blocklist status in one view.
              </p>
            </div>
          )}

          {dossier && (
            <>
              {/* Composite Risk Header */}
              <div className="ui-surface-card p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-base font-bold text-slate-900 dark:text-slate-100 break-all">
                        {dossier.target}
                      </span>
                      <span className="px-1.5 py-0.5 ui-radius-sm text-[10px] font-mono uppercase border border-slate-200 dark:border-slate-700 text-slate-500">
                        {dossier.kind}
                      </span>
                      {dossier.dns.geo?.country && (
                        <span className="text-[11px] text-slate-500">
                          {[dossier.dns.geo.city, dossier.dns.geo.country].filter(Boolean).join(', ')}
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      {dossier.summaryLine} · {dossier.latencyMs}ms
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className={`text-2xl font-bold font-mono tabular-nums ${riskColorClass(dossier.riskLevel)}`}>
                      {dossier.riskScore}
                      <span className="text-xs font-normal text-slate-400">/100</span>
                    </div>
                    <div className={`text-[11px] font-semibold ${riskColorClass(dossier.riskLevel)}`}>
                      {dossier.riskLevel} Risk
                    </div>
                  </div>
                </div>

                {/* One-Click Pivots */}
                <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span className="text-slate-400 mr-1">Pivot:</span>
                  <button
                    type="button"
                    onClick={() => handlePivot('nmap')}
                    className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Terminal size={11} />
                    <span>Nmap</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePivot('zmap')}
                    className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Globe size={11} />
                    <span>ZMap</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePivot('dns')}
                    className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Globe size={11} />
                    <span>DNS</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePivot('osint')}
                    className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Radar size={11} />
                    <span>OSINT</span>
                  </button>
                  {dossier.kind === 'domain' && (
                    <button
                      type="button"
                      onClick={() => handlePivot('smtp:posture')}
                      className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                    >
                      <ShieldCheck size={11} />
                      <span>Email Posture</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handlePivot('syslogsiem')}
                    className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Radio size={11} />
                    <span>SIEM Logs</span>
                  </button>
                </div>

                {/* Analyst-Approved Quick Actions */}
                <div className="pt-2.5 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center gap-2 text-xs">
                  {createdCaseNumber ? (
                    <button
                      type="button"
                      onClick={() => handlePivot('soccases')}
                      className="px-2.5 py-1.5 ui-radius-sm border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-medium inline-flex items-center gap-1.5"
                    >
                      <CheckCircle2 size={12} />
                      <span>Opened {createdCaseNumber} → View SOC Cases</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      data-testid="dossier-open-soc-case-btn"
                      disabled={busyAction !== null}
                      onClick={() => handleQuickAction('open_soc_case')}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                    >
                      {busyAction === 'open_soc_case' ? (
                        <Loader2 size={12} className="animate-spin" />
                      ) : (
                        <Briefcase size={12} />
                      )}
                      <span>Open SOC Case</span>
                    </button>
                  )}

                  {dossier.kind === 'domain' && !dossier.emailPosture.watchedDomain && (
                    <button
                      type="button"
                      data-testid="dossier-add-watchlist-btn"
                      disabled={busyAction !== null}
                      onClick={() => handleQuickAction('add_watchlist')}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                    >
                      {busyAction === 'add_watchlist' ? (
                        <Loader2 size={12} className="animate-spin" />
                      ) : (
                        <Eye size={12} />
                      )}
                      <span>Add to Posture Watchlist</span>
                    </button>
                  )}

                  {dossier.soar.primaryIp &&
                    !dossier.dns.isPrivateIp &&
                    !dossier.soar.edlBlocked &&
                    !dossier.soar.allowlisted &&
                    (confirmBlockIp ? (
                      <div className="inline-flex items-center gap-1.5 px-2 py-1 ui-radius-sm border border-red-500/40 bg-red-500/10">
                        <span className="text-[11px] font-medium text-red-700 dark:text-red-300">
                          Confirm EDL Block {dossier.soar.primaryIp} (24h)?
                        </span>
                        <button
                          type="button"
                          disabled={busyAction !== null}
                          onClick={() => handleQuickAction('block_edl_ip')}
                          className="px-2 py-0.5 ui-radius-sm bg-red-600 text-white text-[11px] font-semibold"
                        >
                          {busyAction === 'block_edl_ip' ? 'Blocking...' : 'Approve'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmBlockIp(false)}
                          className="text-[11px] text-slate-500 hover:text-slate-700"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmBlockIp(true)}
                        className="px-2.5 py-1.5 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400 hover:bg-red-500/10 font-medium inline-flex items-center gap-1.5"
                      >
                        <Ban size={12} />
                        <span>Block {dossier.soar.primaryIp} (EDL)</span>
                      </button>
                    ))}
                </div>
              </div>

              {/* Correlated Key Signals */}
              <div className="ui-surface-card p-4 space-y-2">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Correlated Risk Signals ({dossier.signals.length})
                </div>
                <div className="space-y-1.5">
                  {dossier.signals.map((sig, i) => (
                    <div key={i} className="flex items-start gap-2 text-xs">
                      {sig.severity === 'Critical' || sig.severity === 'High' ? (
                        <AlertTriangle
                          size={13}
                          className={`mt-0.5 shrink-0 ${
                            sig.severity === 'Critical' ? 'text-red-500' : 'text-amber-500'
                          }`}
                        />
                      ) : (
                        <Info size={13} className="mt-0.5 shrink-0 text-blue-500" />
                      )}
                      <div>
                        <span className="font-semibold text-slate-800 dark:text-slate-200">
                          {sig.source}:
                        </span>{' '}
                        <span className="text-slate-600 dark:text-slate-400">{sig.text}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* DNS & Email Authentication Posture */}
              <div className="ui-surface-card p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <ShieldCheck size={14} className="ui-accent-text" />
                    <span>DNS Resolution &amp; Email Posture</span>
                  </div>
                  {dossier.emailPosture.report && (
                    <span className="font-mono text-xs font-bold text-emerald-600 dark:text-emerald-400">
                      Grade {dossier.emailPosture.report.grade} ({dossier.emailPosture.report.score}/100)
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px] font-mono">
                  <div className="p-2.5 ui-radius-sm border border-slate-200/70 dark:border-slate-800/80">
                    <div className="text-slate-400 font-sans mb-1">A / AAAA / PTR</div>
                    <div className="text-slate-800 dark:text-slate-200 break-all">
                      {[...dossier.dns.a, ...dossier.dns.aaaa, ...dossier.dns.ptr].slice(0, 4).join(', ') || 'No DNS records resolved'}
                    </div>
                  </div>
                  <div className="p-2.5 ui-radius-sm border border-slate-200/70 dark:border-slate-800/80">
                    <div className="text-slate-400 font-sans mb-1">MX Mail Exchangers</div>
                    <div className="text-slate-800 dark:text-slate-200 break-all">
                      {dossier.dns.mx.length > 0
                        ? dossier.dns.mx.slice(0, 3).map((m) => `${m.exchange} (${m.priority})`).join(', ')
                        : 'None'}
                    </div>
                  </div>
                </div>

                {dossier.emailPosture.report && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {dossier.emailPosture.report.checks.map((chk) => (
                      <span
                        key={chk.id}
                        className={`px-2 py-0.5 ui-radius-sm text-[10px] font-mono border ${
                          chk.status === 'pass'
                            ? 'border-emerald-500/30 text-emerald-700 dark:text-emerald-400 bg-emerald-500/10'
                            : chk.status === 'fail'
                            ? 'border-red-500/30 text-red-700 dark:text-red-400 bg-red-500/10'
                            : chk.status === 'warn'
                            ? 'border-amber-500/30 text-amber-700 dark:text-amber-400 bg-amber-500/10'
                            : 'border-slate-200 dark:border-slate-700 text-slate-500'
                        }`}
                      >
                        {chk.id.toUpperCase()}: {chk.status.toUpperCase()}
                      </span>
                    ))}
                    {dossier.emailPosture.watchedDomain && (
                      <span className="px-2 py-0.5 ui-radius-sm text-[10px] font-semibold border border-blue-500/30 text-blue-600 dark:text-blue-400 bg-blue-500/10">
                        WATCHLISTED
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* 4-Quadrant Cross-Module Correlation Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* IOC Threat Intel */}
                <div className="ui-surface-card p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5">
                      <Database size={13} className="ui-accent-text" />
                      <span>IOC Matches</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">{dossier.ioc.totalMatches}</span>
                  </div>
                  {dossier.ioc.matches.length === 0 ? (
                    <div className="text-[11px] text-slate-400">No matching IOC records.</div>
                  ) : (
                    <div className="space-y-1.5">
                      {dossier.ioc.matches.slice(0, 4).map((m) => (
                        <div key={m.id} className="text-[11px] flex items-center justify-between gap-2">
                          <span className="font-mono truncate text-slate-800 dark:text-slate-200">{m.indicator}</span>
                          <span
                            className={`uppercase font-semibold shrink-0 ${
                              m.verdict === 'malicious'
                                ? 'text-red-500'
                                : m.verdict === 'suspicious'
                                ? 'text-amber-500'
                                : 'text-emerald-500'
                            }`}
                          >
                            {m.verdict}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* CMDB & SecMon Assets */}
                <div className="ui-surface-card p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5">
                      <Server size={13} className="ui-accent-text" />
                      <span>CMDB &amp; SecMon</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {dossier.cmdb.totalMatches + dossier.secmon.totalMatches}
                    </span>
                  </div>
                  {dossier.cmdb.assets.length === 0 && dossier.secmon.targets.length === 0 ? (
                    <div className="text-[11px] text-slate-400">Not registered in CMDB or SecMon.</div>
                  ) : (
                    <div className="space-y-1.5 text-[11px]">
                      {dossier.cmdb.assets.slice(0, 3).map((a) => (
                        <div key={a.id} className="flex items-center justify-between gap-2">
                          <span className="font-mono truncate text-slate-800 dark:text-slate-200">
                            {a.hostname} ({a.criticality})
                          </span>
                          <span className="text-slate-500 shrink-0 font-mono">
                            {a.openPortsCount}p · {a.vulnCount}v
                          </span>
                        </div>
                      ))}
                      {dossier.secmon.targets.slice(0, 2).map((t) => (
                        <div key={t.id} className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1 truncate text-slate-700 dark:text-slate-300">
                            <Activity size={10} className="text-emerald-500 shrink-0" />
                            {t.label}
                          </span>
                          <span className="text-slate-500 shrink-0 font-mono">
                            {t.openPorts}p · {t.vulnerabilities}v
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Open SOC Cases */}
                <div className="ui-surface-card p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5">
                      <Briefcase size={13} className="ui-accent-text" />
                      <span>SOC Cases</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {dossier.soc.openCases} open / {dossier.soc.totalCases}
                    </span>
                  </div>
                  {dossier.soc.cases.length === 0 ? (
                    <div className="text-[11px] text-slate-400">No SOC cases reference this target.</div>
                  ) : (
                    <div className="space-y-1.5 text-[11px]">
                      {dossier.soc.cases.slice(0, 4).map((c) => (
                        <button
                          key={c.id}
                          type="button"
                          onClick={() => handlePivot('soccases')}
                          className="w-full text-left flex items-center justify-between gap-2 hover:underline"
                        >
                          <span className="truncate text-slate-800 dark:text-slate-200">
                            <span className="font-mono font-semibold">{c.caseNumber}</span> · {c.title}
                          </span>
                          <span className="text-[10px] uppercase text-amber-600 dark:text-amber-400 shrink-0">
                            {c.status}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {/* SIEM Syslog Events */}
                <div className="ui-surface-card p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5">
                      <Radio size={13} className="ui-accent-text" />
                      <span>SIEM Syslog Hits</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {dossier.siem.totalEvents} ({dossier.siem.alertEvents} alerts)
                    </span>
                  </div>
                  {dossier.siem.recentEvents.length === 0 ? (
                    <div className="text-[11px] text-slate-400">No matching SIEM syslog events.</div>
                  ) : (
                    <div className="space-y-1.5 text-[11px]">
                      {dossier.siem.recentEvents.slice(0, 3).map((ev) => (
                        <div key={ev.id} className="truncate text-slate-600 dark:text-slate-400">
                          <span className="font-mono text-[10px] uppercase text-slate-500 mr-1">
                            [{ev.severityName}]
                          </span>
                          {ev.message}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
