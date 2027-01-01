import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle,
  ClipboardList,
  Copy,
  Download,
  FileText,
  Globe,
  Info,
  Lock,
  Play,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import jsPDF from 'jspdf';
import { OWASP_TOP_10_GUIDELINES } from '../data/owaspGuidelines';

export interface OwaspAuditCheck {
  id: string;
  categoryCode:
    | 'A01:2021'
    | 'A02:2021'
    | 'A03:2021'
    | 'A04:2021'
    | 'A05:2021'
    | 'A06:2021'
    | 'A07:2021'
    | 'A08:2021'
    | 'A09:2021'
    | 'A10:2021';
  categoryTitle: string;
  testName: string;
  status: 'PASS' | 'FAIL' | 'WARNING' | 'MANUAL_REVIEW';
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Pass' | 'Info';
  cvssScore: number;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  asvsRef: string;
}

interface HeaderAuditResult {
  score: number;
  grade: string;
  bannerLeaks: string[];
  corsIssue: string | null;
  cookieIssues: string[];
}

interface LiveAuditResponse {
  ok: boolean;
  error?: string;
  targetUrl: string;
  httpStatus: number;
  durationMs: number;
  complianceScore: number;
  summary: {
    passCount: number;
    warnCount: number;
    failCount: number;
    manualCount: number;
  };
  headerAudit: HeaderAuditResult;
  checks: OwaspAuditCheck[];
  auditedAt: string;
}

const LAB_PRESETS = [
  { label: 'WAF Lab Endpoint', url: 'http://localhost:3000/api/mock/waf-lab' },
  { label: 'Hardened Lab', url: 'http://localhost:3000/api/mock/php2shell-lab?vuln=hardened' },
  { label: 'Exposed Cmd Lab', url: 'http://localhost:3000/api/mock/php2shell-lab?vuln=exposed_cmd' },
];

export default function OwaspSecurityAssessor({ initialTarget }: { initialTarget?: string }) {
  const [targetUrl, setTargetUrl] = useState(initialTarget || 'http://localhost:3000/api/mock/waf-lab');
  const [isAuditing, setIsAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditData, setAuditData] = useState<LiveAuditResponse | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [selectedStatus, setSelectedStatus] = useState<string>('ALL');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const runAudit = async (overrideUrl?: string) => {
    const urlToAudit = (overrideUrl ?? targetUrl).trim();
    if (!urlToAudit) return;
    if (overrideUrl) setTargetUrl(overrideUrl);

    setIsAuditing(true);
    setAuditError(null);

    try {
      const resp = await fetch('/api/vuln-scanner/owasp-audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetUrl: urlToAudit }),
      });

      const data = (await resp.json()) as LiveAuditResponse;
      if (!resp.ok || !data.ok) {
        setAuditError(data.error || `Audit failed with HTTP ${resp.status}`);
        setAuditData(null);
      } else {
        setAuditData(data);
      }
    } catch (err: any) {
      setAuditError(err?.message || 'Network request failed while running OWASP audit.');
      setAuditData(null);
    } finally {
      setIsAuditing(false);
    }
  };

  const filteredChecks = useMemo(() => {
    const checks = auditData?.checks || [];
    const q = searchQuery.trim().toLowerCase();
    return checks.filter((c) => {
      const matchesQuery =
        !q ||
        c.testName.toLowerCase().includes(q) ||
        c.categoryCode.toLowerCase().includes(q) ||
        c.categoryTitle.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        c.asvsRef.toLowerCase().includes(q);
      const matchesCat = selectedCategory === 'ALL' || c.categoryCode === selectedCategory;
      const matchesStatus = selectedStatus === 'ALL' || c.status === selectedStatus;
      return matchesQuery && matchesCat && matchesStatus;
    });
  }, [auditData, searchQuery, selectedCategory, selectedStatus]);

  const exportJsonReport = () => {
    if (!auditData) return;
    const blob = new Blob([JSON.stringify(auditData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `owasp_audit_${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const exportPdfReport = () => {
    if (!auditData) return;
    const doc = new jsPDF();
    doc.setFontSize(16);
    doc.text('OWASP Top 10 Passive Security Assessment', 14, 18);
    doc.setFontSize(10);
    doc.text(`Target: ${auditData.targetUrl}`, 14, 26);
    doc.text(`Audited: ${new Date(auditData.auditedAt).toLocaleString()}`, 14, 32);
    doc.text(
      `OWASP Score: ${auditData.complianceScore}%  |  Header Grade: ${auditData.headerAudit.grade} (${auditData.headerAudit.score}/100)  |  HTTP ${auditData.httpStatus}`,
      14,
      38
    );
    doc.text(
      `Pass: ${auditData.summary.passCount}  |  Warning: ${auditData.summary.warnCount}  |  Fail: ${auditData.summary.failCount}  |  Manual Review: ${auditData.summary.manualCount}`,
      14,
      44
    );

    let y = 56;
    auditData.checks.forEach((c, idx) => {
      if (y > 268) {
        doc.addPage();
        y = 18;
      }
      doc.setFontSize(10);
      doc.text(`${idx + 1}. [${c.categoryCode}] [${c.status}] ${c.testName}`, 14, y);
      y += 5;
      doc.setFontSize(8);
      doc.text(`Ref: ${c.asvsRef} | CVSS: ${c.cvssScore.toFixed(1)}`, 18, y);
      y += 4;
      doc.text(`Remediation: ${c.remediation.slice(0, 95)}`, 18, y);
      y += 8;
    });
    doc.save(`owasp_assessment_${Date.now()}.pdf`);
  };

  const statusBadge = (status: OwaspAuditCheck['status']) => {
    if (status === 'FAIL') return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/25';
    if (status === 'WARNING') return 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25';
    if (status === 'MANUAL_REVIEW') return 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/25';
    return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25';
  };

  const gradeColor = (grade: string) => {
    if (grade === 'A+' || grade === 'A') return 'text-emerald-600 dark:text-emerald-400';
    if (grade === 'B' || grade === 'C') return 'text-amber-600 dark:text-amber-400';
    return 'text-red-600 dark:text-red-400';
  };

  return (
    <div className="space-y-5">
      {/* Control Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-purple-500" size={20} />
              Live OWASP Top 10 Passive Assessor
            </h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl leading-relaxed">
              Executes safe, non-destructive HTTP GET, OPTIONS, and TRACE checks against the target URL, grades all 8 OWASP security headers, checks CORS/cookie/SRI hygiene, and flags controls requiring manual staging verification.
            </p>
          </div>
          <div className="flex items-center gap-1.5 text-[11px] text-zinc-500 shrink-0">
            <Lock size={13} className="text-emerald-500" />
            Internal & metadata hosts blocked
          </div>
        </div>

        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Globe size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400" />
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com or http://localhost:3000/api/mock/waf-lab"
              className="w-full pl-10 pr-3.5 py-2.5 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-purple-500"
            />
          </div>
          <button
            type="button"
            onClick={() => runAudit()}
            disabled={isAuditing || !targetUrl.trim()}
            className="px-5 py-2.5 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center justify-center gap-2 shrink-0 transition-colors"
          >
            {isAuditing ? <RefreshCw size={14} className="animate-spin" /> : <Play size={14} />}
            {isAuditing ? 'Running Passive Audit...' : 'Run OWASP Audit'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-zinc-400">Built-in labs:</span>
          {LAB_PRESETS.map((preset) => (
            <button
              key={preset.url}
              type="button"
              onClick={() => runAudit(preset.url)}
              className="px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 font-medium transition-colors"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {auditError && (
          <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
            <AlertTriangle size={15} className="shrink-0 mt-0.5" />
            <span>{auditError}</span>
          </div>
        )}
      </div>

      {/* Results Summary Strip */}
      {auditData && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-[11px] font-medium text-zinc-500">OWASP Score</div>
              <div
                className={`text-2xl font-bold mt-0.5 font-mono ${
                  auditData.complianceScore >= 80
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : auditData.complianceScore >= 55
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {auditData.complianceScore}%
              </div>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-[11px] font-medium text-zinc-500">Header Grade</div>
              <div className={`text-2xl font-bold mt-0.5 font-mono ${gradeColor(auditData.headerAudit.grade)}`}>
                {auditData.headerAudit.grade}{' '}
                <span className="text-xs font-normal text-zinc-400">({auditData.headerAudit.score})</span>
              </div>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-[11px] font-medium text-zinc-500">Failed / Warn</div>
              <div className="text-2xl font-bold mt-0.5 font-mono text-red-600 dark:text-red-400">
                {auditData.summary.failCount}{' '}
                <span className="text-amber-500 text-base font-semibold">/ {auditData.summary.warnCount}</span>
              </div>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-[11px] font-medium text-zinc-500">Passed</div>
              <div className="text-2xl font-bold mt-0.5 font-mono text-emerald-600 dark:text-emerald-400">
                {auditData.summary.passCount}
              </div>
            </div>
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4">
              <div className="text-[11px] font-medium text-zinc-500">HTTP / Latency</div>
              <div className="text-2xl font-bold mt-0.5 font-mono text-zinc-900 dark:text-zinc-100">
                {auditData.httpStatus}{' '}
                <span className="text-xs font-normal text-zinc-400">{auditData.durationMs}ms</span>
              </div>
            </div>
          </div>

          {/* Filters & Export */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <div className="relative w-full sm:w-60">
                <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search checks or ASVS refs..."
                  className="w-full pl-8 pr-3 py-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-purple-500"
                />
              </div>

              <select
                value={selectedCategory}
                onChange={(e) => setSelectedCategory(e.target.value)}
                className="px-2.5 py-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl text-zinc-800 dark:text-zinc-200 font-medium"
              >
                <option value="ALL">All Categories</option>
                {OWASP_TOP_10_GUIDELINES.map((g) => (
                  <option key={g.code} value={g.code}>
                    {g.code} — {g.title}
                  </option>
                ))}
              </select>

              <select
                value={selectedStatus}
                onChange={(e) => setSelectedStatus(e.target.value)}
                className="px-2.5 py-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl text-zinc-800 dark:text-zinc-200 font-medium"
              >
                <option value="ALL">All Statuses</option>
                <option value="FAIL">Fail</option>
                <option value="WARNING">Warning</option>
                <option value="PASS">Pass</option>
                <option value="MANUAL_REVIEW">Manual Review</option>
              </select>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={exportJsonReport}
                className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-xs font-semibold flex items-center gap-1.5"
              >
                <Download size={13} />
                Export JSON
              </button>
              <button
                type="button"
                onClick={exportPdfReport}
                className="px-3 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-1.5"
              >
                <FileText size={13} />
                Export PDF
              </button>
            </div>
          </div>

          {/* Checks List */}
          <div className="space-y-3">
            {filteredChecks.map((check) => (
              <div
                key={check.id}
                className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`px-2 py-0.5 rounded text-[11px] font-bold border ${statusBadge(check.status)}`}>
                      {check.status === 'MANUAL_REVIEW' ? 'MANUAL REVIEW' : check.status}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 font-mono text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                      {check.categoryCode}
                    </span>
                    <span className="text-xs text-zinc-500">{check.categoryTitle}</span>
                  </div>
                  <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-500">
                    <span>{check.asvsRef}</span>
                    {check.cvssScore > 0 && (
                      <span className="text-zinc-700 dark:text-zinc-300 font-semibold">
                        CVSS {check.cvssScore.toFixed(1)}
                      </span>
                    )}
                  </div>
                </div>

                <div>
                  <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    {check.status === 'FAIL' ? (
                      <XCircle size={15} className="text-red-500 shrink-0" />
                    ) : check.status === 'WARNING' ? (
                      <AlertTriangle size={15} className="text-amber-500 shrink-0" />
                    ) : check.status === 'MANUAL_REVIEW' ? (
                      <ClipboardList size={15} className="text-sky-500 shrink-0" />
                    ) : (
                      <CheckCircle size={15} className="text-emerald-500 shrink-0" />
                    )}
                    {check.testName}
                  </h3>
                  <p className="text-xs text-zinc-600 dark:text-zinc-300 mt-1 leading-relaxed">{check.description}</p>
                </div>

                <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3 space-y-1">
                  <div className="flex items-center justify-between text-[10px] uppercase font-semibold text-zinc-500">
                    <span>Live Evidence</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(check.evidence, check.id)}
                      className="flex items-center gap-1 text-zinc-400 hover:text-white"
                    >
                      {copiedKey === check.id ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                      {copiedKey === check.id ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="font-mono text-[11px] text-zinc-200 whitespace-pre-wrap leading-relaxed">
                    {check.evidence}
                  </pre>
                </div>

                <div className="flex items-start gap-2 text-xs bg-zinc-50 dark:bg-zinc-800/40 border border-zinc-200 dark:border-zinc-700/60 rounded-lg p-3">
                  <ShieldCheck size={14} className="text-emerald-500 shrink-0 mt-0.5" />
                  <div>
                    <span className="font-semibold text-zinc-800 dark:text-zinc-200">Remediation: </span>
                    <span className="text-zinc-600 dark:text-zinc-300">{check.remediation}</span>
                  </div>
                </div>
              </div>
            ))}
            {filteredChecks.length === 0 && (
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-8 text-center text-xs text-zinc-500">
                No audit checks match the current filter criteria.
              </div>
            )}
          </div>
        </>
      )}

      {!auditData && !isAuditing && !auditError && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-10 text-center space-y-2">
          <Shield size={28} className="mx-auto text-purple-500/70" />
          <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">
            Ready to evaluate live OWASP posture
          </div>
          <p className="text-xs text-zinc-500 max-w-md mx-auto">
            Enter a public target URL or select one of the built-in lab endpoints to inspect live response headers, CORS configuration, TRACE exposure, cookie flags, and SRI coverage.
          </p>
          <div className="pt-2 inline-flex items-center gap-1.5 text-[11px] text-zinc-400">
            <Info size={12} />
            Auth, rate-limiting, and SIEM logging checks are transparently marked for manual review.
          </div>
        </div>
      )}
    </div>
  );
}
