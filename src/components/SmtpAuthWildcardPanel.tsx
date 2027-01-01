import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Play,
  Loader2,
  Copy,
  Check,
  Download,
  Globe,
  FileCode2,
  Sparkles,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

interface WildcardCheckItem {
  id: string;
  title: string;
  protocol: 'SPF' | 'DKIM' | 'DMARC' | 'DNS';
  status: 'pass' | 'warn' | 'fail' | 'info';
  score: number;
  maxScore: number;
  probedHost: string;
  observedRecord: string | null;
  summary: string;
  remediation?: string;
}

interface WildcardVerificationReport {
  domain: string;
  mode: 'live_dns' | 'draft_simulation';
  verifiedAt: string;
  latencyMs: number;
  probedSubdomain: string;
  probedDkimHost: string;
  wildcardScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  status: 'Protected' | 'Partial Protection' | 'Exposed';
  hasWildcardSpf: boolean;
  wildcardSpfRestrictive: boolean;
  hasWildcardA: boolean;
  hasWildcardMx: boolean;
  hasWildcardDkim: boolean;
  effectiveNonExistentSubdomainPolicy: 'reject' | 'quarantine' | 'none';
  checks: WildcardCheckItem[];
  unallocatedSubdomainSimulation: {
    scenarioName: string;
    headerFrom: string;
    envelopeFrom: string;
    sendingIp: string;
    dmarc: {
      result: string;
      effectivePolicy: string;
      disposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT';
      reason: string;
    };
    authenticationResultsHeader: string;
  };
  recommendedWildcardZoneExport: string;
}

interface SmtpAuthWildcardPanelProps {
  studioDomain: string;
  studioSelector: string;
  studioSpfRecord: string;
  studioDkimRecord: string;
  studioDmarcRecord: string;
  autoProbeDomain?: string | null;
  onClearAutoProbe?: () => void;
}

function gradeBadgeClasses(grade: string): string {
  if (grade === 'A+' || grade === 'A') {
    return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
  }
  if (grade === 'B') return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
  if (grade === 'C') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
  return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
}

export default function SmtpAuthWildcardPanel({
  studioDomain,
  studioSelector,
  studioSpfRecord,
  studioDkimRecord,
  studioDmarcRecord,
  autoProbeDomain,
  onClearAutoProbe,
}: SmtpAuthWildcardPanelProps) {
  const { showToast } = useToast();

  const [targetDomain, setTargetDomain] = useState<string>(autoProbeDomain || studioDomain || 'corp.example.com');
  const [mode, setMode] = useState<'live_dns' | 'draft_simulation'>(autoProbeDomain ? 'live_dns' : 'draft_simulation');
  const [draftWildcardSpf, setDraftWildcardSpf] = useState<string>('v=spf1 -all');
  const [draftWildcardDkim, setDraftWildcardDkim] = useState<string>('v=DKIM1; p=');
  const [running, setRunning] = useState<boolean>(false);
  const [report, setReport] = useState<WildcardVerificationReport | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const runWildcardCheck = async (overrideDomain?: string, overrideMode?: 'live_dns' | 'draft_simulation') => {
    const dom = (overrideDomain ?? targetDomain).trim();
    const runMode = overrideMode ?? mode;
    setRunning(true);
    try {
      const res = await fetch('/api/smtp/records/wildcard-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: dom,
          mode: runMode,
          dkimSelector: studioSelector,
          draftSpfRecord: studioSpfRecord,
          draftWildcardSpfRecord: draftWildcardSpf,
          draftDkimRecord: studioDkimRecord,
          draftWildcardDkimRecord: draftWildcardDkim,
          draftDmarcRecord: studioDmarcRecord,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Wildcard verification failed');
      setReport(data.report);
      showToast(
        `Wildcard check for ${data.report.domain}: ${data.report.status} (Grade ${data.report.grade})`,
        data.report.status === 'Exposed' ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Wildcard verification failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    if (autoProbeDomain) {
      setTargetDomain(autoProbeDomain);
      setMode('live_dns');
      runWildcardCheck(autoProbeDomain, 'live_dns');
      onClearAutoProbe?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoProbeDomain]);

  const handleCopy = (id: string, text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    showToast(`${label} copied`, 'success');
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const downloadZone = (dom: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${dom}-wildcard-email-auth.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div data-testid="smtp-wildcard-verify-panel" className="grid grid-cols-1 xl:grid-cols-12 gap-5">
      <div className="xl:col-span-5 ui-surface-card p-5 space-y-4 text-xs h-fit">
        <div className="space-y-1">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
            <Sparkles size={15} className="ui-accent-text" />
            <span>Wildcard &amp; Unallocated Subdomain Verification</span>
          </h4>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            Verifies defensive <code className="font-mono">*.domain</code> SPF deny-all records, catch-all MX/A exposure, DMARC <code className="font-mono">sp=</code> / DMARCbis <code className="font-mono">np=</code> inheritance, and <code className="font-mono">*._domainkey</code> wildcard DKIM safety.
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            data-testid="wildcard-mode-live"
            onClick={() => setMode('live_dns')}
            className={clsx(
              'p-2.5 ui-radius-sm border text-left transition-colors',
              mode === 'live_dns'
                ? 'ui-accent-soft border-blue-500/40 font-semibold'
                : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
            )}
          >
            <div className="flex items-center gap-1.5">
              <Globe size={13} />
              <span>Live DNS Probe</span>
            </div>
            <div className="text-[10px] opacity-80 font-normal mt-0.5">
              Queries randomized non-existent subdomains live
            </div>
          </button>
          <button
            type="button"
            data-testid="wildcard-mode-draft"
            onClick={() => setMode('draft_simulation')}
            className={clsx(
              'p-2.5 ui-radius-sm border text-left transition-colors',
              mode === 'draft_simulation'
                ? 'ui-accent-soft border-blue-500/40 font-semibold'
                : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
            )}
          >
            <div className="flex items-center gap-1.5">
              <FileCode2 size={13} />
              <span>Pre-Publish Draft Sim</span>
            </div>
            <div className="text-[10px] opacity-80 font-normal mt-0.5">
              Tests Studio draft DMARC + draft wildcard TXT
            </div>
          </button>
        </div>

        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Target Domain</label>
          <input
            type="text"
            data-testid="wildcard-domain-input"
            value={targetDomain}
            onChange={(e) => setTargetDomain(e.target.value)}
            placeholder="corp.example.com"
            className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
          />
        </div>

        {mode === 'draft_simulation' && (
          <div className="space-y-3 p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] text-slate-500">Draft Wildcard SPF (*.{targetDomain} TXT)</label>
                <button
                  type="button"
                  onClick={() => setDraftWildcardSpf('v=spf1 -all')}
                  className="text-[10px] ui-accent-text hover:underline"
                >
                  Strict Deny
                </button>
              </div>
              <input
                type="text"
                value={draftWildcardSpf}
                onChange={(e) => setDraftWildcardSpf(e.target.value)}
                placeholder="v=spf1 -all (or leave empty to test missing)"
                className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] text-slate-500">Draft Wildcard DKIM (*._domainkey.{targetDomain})</label>
                <button
                  type="button"
                  onClick={() => setDraftWildcardDkim('v=DKIM1; p=')}
                  className="text-[10px] ui-accent-text hover:underline"
                >
                  Revoked Wildcard
                </button>
              </div>
              <input
                type="text"
                value={draftWildcardDkim}
                onChange={(e) => setDraftWildcardDkim(e.target.value)}
                placeholder="v=DKIM1; p= (or leave empty)"
                className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>

            <div className="text-[10px] text-slate-500">
              Uses your active Studio DMARC record: <code className="font-mono break-all">{studioDmarcRecord || '(empty)'}</code>
            </div>
          </div>
        )}

        <button
          type="button"
          data-testid="wildcard-run-btn"
          onClick={() => runWildcardCheck()}
          disabled={running}
          className="w-full py-2.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-2 disabled:opacity-50"
        >
          {running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
          <span>{running ? 'Probing Wildcard Records…' : 'Verify Wildcard Email Auth'}</span>
        </button>
      </div>

      <div className="xl:col-span-7 space-y-4">
        {!report ? (
          <div className="ui-surface-card p-12 text-center space-y-3">
            <ShieldCheck size={30} className="mx-auto text-slate-400" />
            <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
              Verify Wildcard Records &amp; Subdomain Spoofing Defenses
            </div>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Test whether attackers can forge emails from unallocated random subdomains (e.g. <code className="font-mono">billing-fake.yourdomain.com</code>) or abuse catch-all wildcard SPF, MX, or DKIM records.
            </p>
          </div>
        ) : (
          <>
            <div className="ui-surface-card p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span
                      className={clsx(
                        'px-2.5 py-0.5 ui-radius-sm text-sm font-bold border',
                        gradeBadgeClasses(report.grade)
                      )}
                    >
                      Grade {report.grade}
                    </span>
                    <h4 className="text-base font-bold font-mono text-slate-900 dark:text-slate-100">
                      *.{report.domain}
                    </h4>
                    <span
                      className={clsx(
                        'px-2 py-0.5 rounded text-[11px] font-semibold',
                        report.status === 'Protected'
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          : report.status === 'Partial Protection'
                            ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                            : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                      )}
                    >
                      {report.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-1">
                    Probed randomized subdomain: <code className="font-mono">{report.probedSubdomain}</code> ({report.latencyMs}ms ·{' '}
                    {report.mode === 'live_dns' ? 'Live DNS' : 'Draft Sim'})
                  </div>
                </div>

                <div className="text-right">
                  <div className="text-[10px] uppercase text-slate-500">Wildcard Score</div>
                  <div className="text-xl font-bold text-slate-900 dark:text-slate-100">{report.wildcardScore}/100</div>
                </div>
              </div>

              <div
                className={clsx(
                  'p-3.5 ui-radius-sm border text-xs space-y-2',
                  report.unallocatedSubdomainSimulation.dmarc.disposition === 'REJECT'
                    ? 'bg-emerald-500/10 border-emerald-500/30'
                    : report.unallocatedSubdomainSimulation.dmarc.disposition === 'QUARANTINE'
                      ? 'bg-amber-500/10 border-amber-500/30'
                      : 'bg-rose-500/10 border-rose-500/30'
                )}
              >
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div className="font-semibold flex items-center gap-1.5">
                    {report.unallocatedSubdomainSimulation.dmarc.disposition === 'REJECT' ? (
                      <ShieldCheck size={14} className="text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <ShieldAlert size={14} className="text-rose-600 dark:text-rose-400" />
                    )}
                    <span>
                      Simulated Spoof from <code className="font-mono">{report.unallocatedSubdomainSimulation.headerFrom}</code>
                    </span>
                  </div>
                  <span className="font-mono font-bold px-2 py-0.5 rounded bg-black/10 dark:bg-white/10">
                    {report.unallocatedSubdomainSimulation.dmarc.disposition}
                  </span>
                </div>
                <div className="text-[11px] opacity-90">{report.unallocatedSubdomainSimulation.dmarc.reason}</div>
                <pre className="p-2 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[10px] overflow-x-auto">
                  {report.unallocatedSubdomainSimulation.authenticationResultsHeader}
                </pre>
              </div>
            </div>

            <div className="ui-surface-card p-5 space-y-2.5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                5-Point Wildcard &amp; Subdomain Security Checks
              </div>
              {report.checks.map((chk) => (
                <div
                  key={chk.id}
                  className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                      {chk.status === 'pass' ? (
                        <CheckCircle2 size={14} className="text-emerald-500 shrink-0" />
                      ) : chk.status === 'warn' ? (
                        <AlertTriangle size={14} className="text-amber-500 shrink-0" />
                      ) : (
                        <XCircle size={14} className="text-rose-500 shrink-0" />
                      )}
                      <span>{chk.title}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                        {chk.protocol}
                      </span>
                      <span className="font-mono text-[11px] font-semibold">
                        {chk.score}/{chk.maxScore}
                      </span>
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-600 dark:text-slate-300">{chk.summary}</div>
                  <div className="text-[10px] font-mono text-slate-500">
                    Host: {chk.probedHost} · Observed: {chk.observedRecord || 'None'}
                  </div>
                  {chk.remediation && (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300 font-medium pt-1 border-t border-slate-200/60 dark:border-slate-800">
                      Fix: {chk.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div className="ui-surface-card p-5 space-y-2.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Recommended Defensive Wildcard DNS Zone Export
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopy('wc-zone', report.recommendedWildcardZoneExport, 'Wildcard DNS zone')}
                    className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-[11px] inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {copiedId === 'wc-zone' ? <Check size={12} /> : <Copy size={12} />}
                    <span>Copy Zone</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadZone(report.domain, report.recommendedWildcardZoneExport)}
                    className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-[11px] inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Download size={12} />
                    <span>Download .txt</span>
                  </button>
                </div>
              </div>
              <pre className="p-3 ui-radius-sm bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto leading-relaxed">
                {report.recommendedWildcardZoneExport}
              </pre>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
