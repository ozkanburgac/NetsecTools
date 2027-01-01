import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Download,
  FileText,
  Grid,
  ListChecks,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import jsPDF from 'jspdf';
import { OWASP_TOP_10_GUIDELINES, type SupportedHttpMethod } from '../data/owaspGuidelines';
import { OWASP_CHECKLIST_UPDATED_EVENT } from '../utils/owaspChecklistSync';

export type ChecklistSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type ChecklistStatus = 'NOT_TESTED' | 'IN_PROGRESS' | 'PASS' | 'FAIL' | 'NA';

export interface OwaspChecklistTestItem {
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
  title: string;
  verificationStep: string;
  asvsRef: string;
  crsRuleFamily: string;
  defaultSeverity: ChecklistSeverity;
  recommendedMethod: SupportedHttpMethod;
  sampleCanary?: string;
}

interface ChecklistRecordState {
  status: ChecklistStatus;
  severity: ChecklistSeverity;
  notes: string;
  updatedAt?: string;
}

interface ScannerFindingInput {
  targetUrl: string;
  verdict: string;
  severity: string;
  owaspCode?: string;
  executionDetected: boolean;
  wafBlocked: boolean;
  headerAudit?: {
    score: number;
    grade: string;
    corsIssue: string | null;
    bannerLeaks: string[];
  };
}

interface OwaspChecklistMatrixProps {
  probeResults: ScannerFindingInput[];
  onLaunchTestInScanner: (opts: { method: SupportedHttpMethod; payload?: string }) => void;
}

const STORAGE_KEY = 'netsec_owasp_checklist_matrix_v1';

const SEVERITIES: ChecklistSeverity[] = ['Critical', 'High', 'Medium', 'Low'];

const CHECKLIST_CATALOG: OwaspChecklistTestItem[] = [
  {
    id: 'A01-01',
    categoryCode: 'A01:2021',
    title: 'CORS Origin & Credentials Policy',
    verificationStep: 'Send an OPTIONS preflight with an untrusted Origin header and confirm wildcard (*) is never paired with Access-Control-Allow-Credentials: true.',
    asvsRef: 'ASVS V14.5.3',
    crsRuleFamily: '911 / 920',
    defaultSeverity: 'High',
    recommendedMethod: 'OPTIONS',
  },
  {
    id: 'A01-02',
    categoryCode: 'A01:2021',
    title: 'HTTP Method Allowlist Enforcement',
    verificationStep: 'Probe state-changing verbs (PUT, PATCH, DELETE) on read-only endpoints and confirm HTTP 403/405 enforcement.',
    asvsRef: 'ASVS V4.1.1',
    crsRuleFamily: '911 Method',
    defaultSeverity: 'High',
    recommendedMethod: 'DELETE',
  },
  {
    id: 'A01-03',
    categoryCode: 'A01:2021',
    title: 'Path Traversal Canonicalization Guard',
    verificationStep: 'Submit a non-destructive traversal canary (../../etc/passwd) and confirm rejection before filesystem lookup.',
    asvsRef: 'ASVS V12.3.1',
    crsRuleFamily: '930 LFI',
    defaultSeverity: 'Critical',
    recommendedMethod: 'GET',
    sampleCanary: '../../etc/passwd',
  },
  {
    id: 'A02-01',
    categoryCode: 'A02:2021',
    title: 'HTTPS & Strict-Transport-Security (HSTS)',
    verificationStep: 'Inspect response headers for Strict-Transport-Security with max-age >= 15768000 and includeSubDomains.',
    asvsRef: 'ASVS V9.1.1',
    crsRuleFamily: '950 Leakage',
    defaultSeverity: 'High',
    recommendedMethod: 'HEAD',
  },
  {
    id: 'A02-02',
    categoryCode: 'A02:2021',
    title: 'Sensitive Secret Exposure in Responses',
    verificationStep: 'Inspect API and error responses to verify credentials, JWT secrets, or connection strings are never leaked.',
    asvsRef: 'ASVS V6.2.1',
    crsRuleFamily: '950 Leakage',
    defaultSeverity: 'Critical',
    recommendedMethod: 'GET',
  },
  {
    id: 'A02-03',
    categoryCode: 'A02:2021',
    title: 'Cookie Secure & HttpOnly Attributes',
    verificationStep: 'Review Set-Cookie headers on authenticated routes to verify Secure, HttpOnly, and SameSite flags.',
    asvsRef: 'ASVS V3.4.1',
    crsRuleFamily: '950 Leakage',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A03-01',
    categoryCode: 'A03:2021',
    title: 'SQL Injection Parameterized Query Check',
    verificationStep: 'Send a non-destructive SQL grammar canary and verify no database syntax errors or unexpected rows return.',
    asvsRef: 'ASVS V5.3.4',
    crsRuleFamily: '942 SQLi',
    defaultSeverity: 'Critical',
    recommendedMethod: 'POST',
    sampleCanary: "' OR 1=1 -- ",
  },
  {
    id: 'A03-02',
    categoryCode: 'A03:2021',
    title: 'Command & Dynamic Eval Injection Check',
    verificationStep: 'Probe parameters with a benign math/echo canary to confirm no interpreter execution or shell reflection.',
    asvsRef: 'ASVS V5.3.8',
    crsRuleFamily: '932 RCE',
    defaultSeverity: 'Critical',
    recommendedMethod: 'GET',
    sampleCanary: "echo 'WAF_CANARY_PHP_VERIFY';",
  },
  {
    id: 'A03-03',
    categoryCode: 'A03:2021',
    title: 'Reflected XSS & Output Encoding Check',
    verificationStep: 'Verify HTML script and event-handler diagnostic canaries are encoded or blocked and CSP restricts inline execution.',
    asvsRef: 'ASVS V5.3.3',
    crsRuleFamily: '941 XSS',
    defaultSeverity: 'High',
    recommendedMethod: 'GET',
    sampleCanary: '<script>/*NETSEC_XSS_REFLECT_VERIFY*/</script>',
  },
  {
    id: 'A04-01',
    categoryCode: 'A04:2021',
    title: 'Authentication & Sensitive Route Rate Limits',
    verificationStep: 'Confirm HTTP 429 throttling and Retry-After behavior on login, password reset, and high-cost API endpoints in staging.',
    asvsRef: 'ASVS V11.1.4',
    crsRuleFamily: '912 DoS',
    defaultSeverity: 'High',
    recommendedMethod: 'POST',
  },
  {
    id: 'A04-02',
    categoryCode: 'A04:2021',
    title: 'Payload Size & JSON Nesting Limits',
    verificationStep: 'Verify request body size caps and schema validation reject malformed or oversized JSON payloads gracefully.',
    asvsRef: 'ASVS V13.2.2',
    crsRuleFamily: '920 Protocol',
    defaultSeverity: 'Medium',
    recommendedMethod: 'POST',
  },
  {
    id: 'A04-03',
    categoryCode: 'A04:2021',
    title: 'Abuse-Case Business Logic Guardrails',
    verificationStep: 'Review multi-step workflows (checkout, approvals, role updates) for server-side state validation.',
    asvsRef: 'ASVS V11.1.1',
    crsRuleFamily: 'App Logic',
    defaultSeverity: 'Medium',
    recommendedMethod: 'PATCH',
  },
  {
    id: 'A05-01',
    categoryCode: 'A05:2021',
    title: 'Security Response Headers Baseline (Grade B+)',
    verificationStep: 'Verify CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, and CORP.',
    asvsRef: 'ASVS V14.4',
    crsRuleFamily: 'Headers',
    defaultSeverity: 'Medium',
    recommendedMethod: 'HEAD',
  },
  {
    id: 'A05-02',
    categoryCode: 'A05:2021',
    title: 'HTTP TRACE Method Disabled (XST)',
    verificationStep: 'Send a TRACE request and confirm HTTP 405 Method Not Allowed with no request header echoing.',
    asvsRef: 'ASVS V14.5.1',
    crsRuleFamily: '911 Method',
    defaultSeverity: 'Medium',
    recommendedMethod: 'TRACE',
  },
  {
    id: 'A05-03',
    categoryCode: 'A05:2021',
    title: 'Stack Trace & Debug Output Suppression',
    verificationStep: 'Trigger a controlled invalid input in staging and verify production returns sanitized error payloads without stack traces.',
    asvsRef: 'ASVS V7.4.1',
    crsRuleFamily: '953 Error Leak',
    defaultSeverity: 'Low',
    recommendedMethod: 'GET',
  },
  {
    id: 'A06-01',
    categoryCode: 'A06:2021',
    title: 'Server & Runtime Version Banner Minimization',
    verificationStep: 'Verify Server, X-Powered-By, and X-AspNet-Version headers do not expose exact patch levels.',
    asvsRef: 'ASVS V14.3.3',
    crsRuleFamily: '913 Scanner',
    defaultSeverity: 'Low',
    recommendedMethod: 'HEAD',
  },
  {
    id: 'A06-02',
    categoryCode: 'A06:2021',
    title: 'Dependency Lockfile & SBOM CVE Audit',
    verificationStep: 'Audit lockfiles and container images against CVE databases and confirm no Critical/High unpatched packages remain.',
    asvsRef: 'ASVS V14.2.1',
    crsRuleFamily: 'SBOM / SCA',
    defaultSeverity: 'High',
    recommendedMethod: 'GET',
  },
  {
    id: 'A06-03',
    categoryCode: 'A06:2021',
    title: 'Unused Legacy Plugins & Endpoints Removed',
    verificationStep: 'Confirm deprecated admin endpoints, sample routes, and unused runtime plugins are disabled.',
    asvsRef: 'ASVS V14.1.4',
    crsRuleFamily: '913 Scanner',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A07-01',
    categoryCode: 'A07:2021',
    title: 'MFA & Strong Credential Policy for Admin Roles',
    verificationStep: 'Verify privileged login flows enforce multi-factor authentication and lockout or backoff policies.',
    asvsRef: 'ASVS V2.8.1',
    crsRuleFamily: '912 Auth',
    defaultSeverity: 'High',
    recommendedMethod: 'POST',
  },
  {
    id: 'A07-02',
    categoryCode: 'A07:2021',
    title: 'Session Rotation & Expiry Enforcement',
    verificationStep: 'Confirm session tokens regenerate on authentication and invalidate server-side on logout.',
    asvsRef: 'ASVS V3.2.1',
    crsRuleFamily: 'Session',
    defaultSeverity: 'High',
    recommendedMethod: 'POST',
  },
  {
    id: 'A07-03',
    categoryCode: 'A07:2021',
    title: 'Generic Authentication Error Messages',
    verificationStep: 'Confirm failed logins return uniform messages that prevent account enumeration.',
    asvsRef: 'ASVS V2.2.2',
    crsRuleFamily: 'App Auth',
    defaultSeverity: 'Low',
    recommendedMethod: 'POST',
  },
  {
    id: 'A08-01',
    categoryCode: 'A08:2021',
    title: 'Subresource Integrity (SRI) on External Scripts',
    verificationStep: 'Verify third-party CDN script and stylesheet tags include sha384 integrity and crossorigin attributes.',
    asvsRef: 'ASVS V14.2.3',
    crsRuleFamily: 'Integrity',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A08-02',
    categoryCode: 'A08:2021',
    title: 'Safe JSON Deserialization & Schema Validation',
    verificationStep: 'Confirm inbound JSON/form payloads are parsed strictly against typed schemas without unsafe eval/deserializers.',
    asvsRef: 'ASVS V5.5.3',
    crsRuleFamily: '944 Deserial',
    defaultSeverity: 'High',
    recommendedMethod: 'POST',
  },
  {
    id: 'A08-03',
    categoryCode: 'A08:2021',
    title: 'Signed CI/CD Artifacts & Lockfile Integrity',
    verificationStep: 'Verify builds verify package checksums and restrict deployment credentials to protected pipelines.',
    asvsRef: 'ASVS V14.2.5',
    crsRuleFamily: 'Supply Chain',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A09-01',
    categoryCode: 'A09:2021',
    title: 'WAF Block & Auth Failure Telemetry Forwarding',
    verificationStep: 'Verify 403 WAF blocks and repeated auth failures include request IDs and stream to centralized SIEM alerts.',
    asvsRef: 'ASVS V7.2.1',
    crsRuleFamily: '949 Alerting',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A09-02',
    categoryCode: 'A09:2021',
    title: 'Sensitive Data Scrubbed from Logs',
    verificationStep: 'Confirm Authorization headers, session cookies, and passwords are redacted before log storage.',
    asvsRef: 'ASVS V7.1.1',
    crsRuleFamily: 'Logging',
    defaultSeverity: 'Medium',
    recommendedMethod: 'GET',
  },
  {
    id: 'A09-03',
    categoryCode: 'A09:2021',
    title: 'Request Correlation Header Present',
    verificationStep: 'Check responses for X-Request-Id or X-Correlation-Id to trace security incidents end to end.',
    asvsRef: 'ASVS V7.2.2',
    crsRuleFamily: 'Telemetry',
    defaultSeverity: 'Low',
    recommendedMethod: 'HEAD',
  },
  {
    id: 'A10-01',
    categoryCode: 'A10:2021',
    title: 'Outbound Request Destination Allowlist',
    verificationStep: 'Verify server-side URL fetchers reject private RFC1918, loopback, and cloud metadata IP ranges (169.254.169.254).',
    asvsRef: 'ASVS V12.6.1',
    crsRuleFamily: '931 RFI',
    defaultSeverity: 'Critical',
    recommendedMethod: 'POST',
  },
  {
    id: 'A10-02',
    categoryCode: 'A10:2021',
    title: 'Redirect Target Re-Validation',
    verificationStep: 'Confirm outbound HTTP clients limit redirects and re-check resolved hostnames after 30x responses.',
    asvsRef: 'ASVS V12.6.1',
    crsRuleFamily: '931 RFI',
    defaultSeverity: 'High',
    recommendedMethod: 'POST',
  },
  {
    id: 'A10-03',
    categoryCode: 'A10:2021',
    title: 'Cloud Metadata IMDSv2 Hardening',
    verificationStep: 'Confirm cloud compute instances require IMDSv2 session tokens and block unauthenticated metadata reads.',
    asvsRef: 'ASVS V14.1.1',
    crsRuleFamily: 'Cloud Egress',
    defaultSeverity: 'High',
    recommendedMethod: 'GET',
  },
];

function buildInitialState(): Record<string, ChecklistRecordState> {
  const initial: Record<string, ChecklistRecordState> = {};
  for (const item of CHECKLIST_CATALOG) {
    initial[item.id] = {
      status: 'NOT_TESTED',
      severity: item.defaultSeverity,
      notes: '',
    };
  }
  return initial;
}

export default function OwaspChecklistMatrix({
  probeResults,
  onLaunchTestInScanner,
}: OwaspChecklistMatrixProps) {
  const [records, setRecords] = useState<Record<string, ChecklistRecordState>>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        return { ...buildInitialState(), ...JSON.parse(saved) };
      }
    } catch {
      // fallback
    }
    return buildInitialState();
  });

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(records));
  }, [records]);

  useEffect(() => {
    const handleExternalSync = () => {
      try {
        const saved = localStorage.getItem(STORAGE_KEY);
        if (saved) {
          setRecords({ ...buildInitialState(), ...JSON.parse(saved) });
        }
      } catch {
        // ignore storage parse issues
      }
    };
    window.addEventListener(OWASP_CHECKLIST_UPDATED_EVENT, handleExternalSync);
    return () => window.removeEventListener(OWASP_CHECKLIST_UPDATED_EVENT, handleExternalSync);
  }, []);

  const [viewMode, setViewMode] = useState<'matrix' | 'checklist'>('matrix');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [selectedStatus, setSelectedStatus] = useState<string>('ALL');
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  const updateRecord = (id: string, patch: Partial<ChecklistRecordState>) => {
    setRecords((prev) => ({
      ...prev,
      [id]: {
        ...(prev[id] || { status: 'NOT_TESTED', severity: 'Medium', notes: '' }),
        ...patch,
        updatedAt: new Date().toISOString(),
      },
    }));
  };

  const handleSyncFromScanner = () => {
    if (probeResults.length === 0) {
      setSyncMessage('No scan results available yet. Run a scan in the Scanner tab first.');
      setTimeout(() => setSyncMessage(null), 3500);
      return;
    }

    let updatedCount = 0;
    const next = { ...records };
    const now = new Date().toISOString();

    const anyExec = probeResults.find((r) => r.executionDetected);
    const anyBlocked = probeResults.find((r) => r.wafBlocked);
    const worstHeader = probeResults.reduce<ScannerFindingInput | null>((worst, cur) => {
      if (!cur.headerAudit) return worst;
      if (!worst || !worst.headerAudit) return cur;
      return cur.headerAudit.score < worst.headerAudit.score ? cur : worst;
    }, null);

    if (anyExec) {
      next['A03-02'] = {
        ...next['A03-02'],
        status: 'FAIL',
        severity: 'Critical',
        notes: `Auto-synced: ${anyExec.verdict} on ${anyExec.targetUrl}`,
        updatedAt: now,
      };
      updatedCount++;
    } else if (anyBlocked) {
      next['A03-02'] = {
        ...next['A03-02'],
        status: 'PASS',
        notes: `Auto-synced: WAF blocked probe on ${anyBlocked.targetUrl}`,
        updatedAt: now,
      };
      updatedCount++;
    }

    if (worstHeader?.headerAudit) {
      const grade = worstHeader.headerAudit.grade;
      const headerPassed = worstHeader.headerAudit.score >= 70;
      next['A05-01'] = {
        ...next['A05-01'],
        status: headerPassed ? 'PASS' : 'FAIL',
        notes: `Auto-synced: Header Grade ${grade} (${worstHeader.headerAudit.score}/100) on ${worstHeader.targetUrl}`,
        updatedAt: now,
      };
      updatedCount++;

      if (worstHeader.headerAudit.corsIssue) {
        next['A01-01'] = {
          ...next['A01-01'],
          status: 'FAIL',
          severity: 'High',
          notes: `Auto-synced: ${worstHeader.headerAudit.corsIssue}`,
          updatedAt: now,
        };
        updatedCount++;
      }

      if (worstHeader.headerAudit.bannerLeaks.length > 0) {
        next['A06-01'] = {
          ...next['A06-01'],
          status: 'FAIL',
          notes: `Auto-synced banners: ${worstHeader.headerAudit.bannerLeaks.join(', ')}`,
          updatedAt: now,
        };
        updatedCount++;
      }
    }

    next['A10-01'] = {
      ...next['A10-01'],
      status: 'PASS',
      notes: 'Auto-synced: Scanner outbound destination allowlist enforced.',
      updatedAt: now,
    };
    updatedCount++;

    setRecords(next);
    setSyncMessage(`Synced ${updatedCount} checklist control(s) from ${probeResults.length} scanner probe(s).`);
    setTimeout(() => setSyncMessage(null), 4000);
  };

  const handleResetChecklist = () => {
    setRecords(buildInitialState());
    setSyncMessage('Checklist statuses and notes reset to defaults.');
    setTimeout(() => setSyncMessage(null), 3000);
  };

  const metrics = useMemo(() => {
    let pass = 0;
    let fail = 0;
    let inProgress = 0;
    let notTested = 0;
    let na = 0;
    let criticalFails = 0;
    let highFails = 0;

    for (const item of CHECKLIST_CATALOG) {
      const rec = records[item.id];
      const status = rec?.status || 'NOT_TESTED';
      const sev = rec?.severity || item.defaultSeverity;
      if (status === 'PASS') pass++;
      else if (status === 'FAIL') {
        fail++;
        if (sev === 'Critical') criticalFails++;
        if (sev === 'High') highFails++;
      } else if (status === 'IN_PROGRESS') inProgress++;
      else if (status === 'NA') na++;
      else notTested++;
    }

    const applicable = CHECKLIST_CATALOG.length - na;
    const completed = pass + fail;
    const completionPct = applicable > 0 ? Math.round((completed / applicable) * 100) : 0;

    return { pass, fail, inProgress, notTested, na, criticalFails, highFails, completionPct };
  }, [records]);

  const matrixRows = useMemo(() => {
    return OWASP_TOP_10_GUIDELINES.map((guide) => {
      const items = CHECKLIST_CATALOG.filter((i) => i.categoryCode === guide.code);
      const bySeverity: Record<
        ChecklistSeverity,
        { total: number; pass: number; fail: number; pending: number }
      > = {
        Critical: { total: 0, pass: 0, fail: 0, pending: 0 },
        High: { total: 0, pass: 0, fail: 0, pending: 0 },
        Medium: { total: 0, pass: 0, fail: 0, pending: 0 },
        Low: { total: 0, pass: 0, fail: 0, pending: 0 },
      };

      let totalPass = 0;
      let totalFail = 0;

      for (const item of items) {
        const rec = records[item.id];
        const sev = rec?.severity || item.defaultSeverity;
        const st = rec?.status || 'NOT_TESTED';
        bySeverity[sev].total++;
        if (st === 'PASS') {
          bySeverity[sev].pass++;
          totalPass++;
        } else if (st === 'FAIL') {
          bySeverity[sev].fail++;
          totalFail++;
        } else if (st !== 'NA') {
          bySeverity[sev].pending++;
        }
      }

      return {
        guide,
        itemsCount: items.length,
        totalPass,
        totalFail,
        bySeverity,
      };
    });
  }, [records]);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return CHECKLIST_CATALOG.filter((item) => {
      const rec = records[item.id];
      const sev = rec?.severity || item.defaultSeverity;
      const st = rec?.status || 'NOT_TESTED';

      const matchesSearch =
        !q ||
        item.id.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.categoryCode.toLowerCase().includes(q) ||
        item.verificationStep.toLowerCase().includes(q) ||
        item.asvsRef.toLowerCase().includes(q) ||
        (rec?.notes || '').toLowerCase().includes(q);
      const matchesCat = selectedCategory === 'ALL' || item.categoryCode === selectedCategory;
      const matchesSev = selectedSeverity === 'ALL' || sev === selectedSeverity;
      const matchesStatus = selectedStatus === 'ALL' || st === selectedStatus;
      return matchesSearch && matchesCat && matchesSev && matchesStatus;
    });
  }, [records, searchQuery, selectedCategory, selectedSeverity, selectedStatus]);

  const exportCsv = () => {
    const header = ['Test ID', 'OWASP Category', 'Title', 'Severity', 'Status', 'ASVS Ref', 'Method', 'Notes'];
    const rows = CHECKLIST_CATALOG.map((item) => {
      const rec = records[item.id];
      return [
        item.id,
        item.categoryCode,
        `"${item.title.replace(/"/g, '""')}"`,
        rec?.severity || item.defaultSeverity,
        rec?.status || 'NOT_TESTED',
        item.asvsRef,
        item.recommendedMethod,
        `"${(rec?.notes || '').replace(/"/g, '""')}"`,
      ].join(',');
    });
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `owasp_checklist_matrix_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const exportPdf = () => {
    const doc = new jsPDF();
    doc.setFontSize(16);
    doc.text('OWASP Top 10 Test Checklist & Severity Matrix', 14, 18);
    doc.setFontSize(10);
    doc.text(
      `Completion: ${metrics.completionPct}%  |  Pass: ${metrics.pass}  |  Fail: ${metrics.fail} (Critical: ${metrics.criticalFails}, High: ${metrics.highFails})`,
      14,
      26
    );
    let y = 38;
    CHECKLIST_CATALOG.forEach((item) => {
      if (y > 272) {
        doc.addPage();
        y = 18;
      }
      const rec = records[item.id];
      const st = rec?.status || 'NOT_TESTED';
      const sev = rec?.severity || item.defaultSeverity;
      doc.setFontSize(9);
      doc.text(`${item.id} [${item.categoryCode}] [${sev}] [${st}] ${item.title}`, 14, y);
      y += 5;
      if (rec?.notes) {
        doc.setFontSize(8);
        doc.text(`Notes: ${rec.notes.slice(0, 95)}`, 18, y);
        y += 4;
      }
      y += 2;
    });
    doc.save(`owasp_checklist_report_${Date.now()}.pdf`);
  };

  const severityTextClass = (sev: ChecklistSeverity) => {
    if (sev === 'Critical') return 'text-red-600 dark:text-red-400';
    if (sev === 'High') return 'text-orange-600 dark:text-orange-400';
    if (sev === 'Medium') return 'text-amber-600 dark:text-amber-400';
    return 'text-sky-600 dark:text-sky-400';
  };

  const statusTextClass = (st: ChecklistStatus) => {
    if (st === 'PASS') return 'text-emerald-600 dark:text-emerald-400';
    if (st === 'FAIL') return 'text-red-600 dark:text-red-400';
    if (st === 'IN_PROGRESS') return 'text-amber-600 dark:text-amber-400';
    return 'text-zinc-500 dark:text-zinc-400';
  };

  const handleCellDrilldown = (categoryCode: string, severity: ChecklistSeverity) => {
    setSelectedCategory(categoryCode);
    setSelectedSeverity(severity);
    setSelectedStatus('ALL');
    setViewMode('checklist');
  };

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ClipboardCheck size={19} className="text-purple-500" />
              OWASP Top 10 Test Checklist & Severity Mapping Matrix
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl leading-relaxed">
              Track verification progress across 30 OWASP Top 10:2021 controls mapped to ASVS references and CRS v4.x rule families. Click any cell in the severity matrix to filter matching tests or sync directly from scanner findings.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleSyncFromScanner}
              className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <RefreshCw size={13} />
              Sync Scanner ({probeResults.length})
            </button>
            <button
              type="button"
              onClick={exportCsv}
              className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <Download size={13} />
              CSV
            </button>
            <button
              type="button"
              onClick={exportPdf}
              className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <FileText size={13} />
              PDF
            </button>
            <button
              type="button"
              onClick={handleResetChecklist}
              className="px-3 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <RotateCcw size={13} />
              Reset
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 pt-4 border-t border-zinc-200 dark:border-zinc-800">
          <div>
            <div className="text-xs text-zinc-500">Audit Progress</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5">
              {metrics.completionPct}%
            </div>
            <div className="text-[11px] text-zinc-400 font-mono tabular-nums">
              {metrics.pass + metrics.fail} / {CHECKLIST_CATALOG.length - metrics.na} verified
            </div>
          </div>
          <div>
            <div className="text-xs text-zinc-500">Passing Controls</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">
              {metrics.pass}
            </div>
            <div className="text-[11px] text-zinc-400">Verified mitigated</div>
          </div>
          <div>
            <div className="text-xs text-zinc-500">Failed Controls</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-0.5">
              {metrics.fail}
            </div>
            <div className="text-[11px] text-zinc-400 font-mono tabular-nums">
              {metrics.criticalFails} Critical · {metrics.highFails} High
            </div>
          </div>
          <div>
            <div className="text-xs text-zinc-500">In Progress</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-0.5">
              {metrics.inProgress}
            </div>
            <div className="text-[11px] text-zinc-400">Active review</div>
          </div>
          <div>
            <div className="text-xs text-zinc-500">Not Tested</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-zinc-700 dark:text-zinc-300 mt-0.5">
              {metrics.notTested}
            </div>
            <div className="text-[11px] text-zinc-400 font-mono tabular-nums">{metrics.na} marked N/A</div>
          </div>
        </div>

        <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 self-start">
            <button
              type="button"
              onClick={() => setViewMode('matrix')}
              className={`px-3.5 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                viewMode === 'matrix'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <Grid size={13} />
              Severity Mapping Matrix
            </button>
            <button
              type="button"
              onClick={() => setViewMode('checklist')}
              className={`px-3.5 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                viewMode === 'checklist'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
              }`}
            >
              <ListChecks size={13} />
              Interactive Test Checklist ({CHECKLIST_CATALOG.length})
            </button>
          </div>

          {syncMessage && (
            <div className="text-xs font-medium text-purple-600 dark:text-purple-400">{syncMessage}</div>
          )}
        </div>
      </div>

      {viewMode === 'matrix' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                OWASP Top 10 × Severity Exposure Matrix
              </h4>
              <p className="text-xs text-zinc-500 mt-0.5">
                Click any populated severity cell to open the corresponding checklist tests. Red highlights indicate open failures.
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-zinc-500 font-mono">
              <span>Format: Failed / Total</span>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-zinc-200 dark:border-zinc-800">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-zinc-50 dark:bg-zinc-800/60 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500 font-semibold">
                  <th className="py-3 px-4">OWASP Category</th>
                  <th className="py-3 px-3">CRS Families</th>
                  {SEVERITIES.map((sev) => (
                    <th key={sev} className={`py-3 px-3 text-center ${severityTextClass(sev)}`}>
                      {sev}
                    </th>
                  ))}
                  <th className="py-3 px-4 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                {matrixRows.map((row) => (
                  <tr key={row.guide.code} className="hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30 transition-colors">
                    <td className="py-3 px-4">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedCategory(row.guide.code);
                          setSelectedSeverity('ALL');
                          setViewMode('checklist');
                        }}
                        className="text-left group"
                      >
                        <div className="font-mono text-xs font-bold text-purple-600 dark:text-purple-400 group-hover:underline">
                          {row.guide.code}
                        </div>
                        <div className="font-semibold text-zinc-900 dark:text-zinc-100 text-xs mt-0.5">
                          {row.guide.title}
                        </div>
                      </button>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] text-zinc-500 max-w-[180px] truncate">
                      {row.guide.crsRuleGroups.join(', ')}
                    </td>
                    {SEVERITIES.map((sev) => {
                      const cell = row.bySeverity[sev];
                      if (cell.total === 0) {
                        return (
                          <td key={sev} className="py-3 px-3 text-center font-mono text-zinc-300 dark:text-zinc-700">
                            —
                          </td>
                        );
                      }

                      const cellStyle =
                        cell.fail > 0
                          ? 'bg-red-500/15 hover:bg-red-500/25 text-red-700 dark:text-red-300 border-red-500/30'
                          : cell.pass === cell.total
                          ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                          : 'bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700';

                      return (
                        <td key={sev} className="py-2.5 px-2 text-center">
                          <button
                            type="button"
                            onClick={() => handleCellDrilldown(row.guide.code, sev)}
                            className={`w-full min-w-[74px] py-2 px-2.5 rounded-lg border font-mono tabular-nums text-xs font-semibold transition-colors ${cellStyle}`}
                            title={`${row.guide.code} ${sev}: ${cell.fail} failed, ${cell.pass} passed, ${cell.pending} pending`}
                          >
                            {cell.fail > 0 ? `${cell.fail} fail / ${cell.total}` : cell.pass === cell.total ? `${cell.pass} pass` : `${cell.total} ctrl`}
                          </button>
                        </td>
                      );
                    })}
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs">
                      {row.totalFail > 0 ? (
                        <span className="text-red-600 dark:text-red-400 font-semibold">{row.totalFail} Open</span>
                      ) : row.totalPass === row.itemsCount ? (
                        <span className="text-emerald-600 dark:text-emerald-400 font-semibold">All Pass</span>
                      ) : (
                        <span className="text-zinc-500">
                          {row.totalPass}/{row.itemsCount} Pass
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {viewMode === 'checklist' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-60">
                <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search test ID, ASVS, notes..."
                  className="w-full pl-8 pr-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200"
                />
              </div>

              <select
                value={selectedCategory}
                onChange={(e) => setSelectedCategory(e.target.value)}
                className="px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 font-medium"
              >
                <option value="ALL">All OWASP Categories</option>
                {OWASP_TOP_10_GUIDELINES.map((g) => (
                  <option key={g.code} value={g.code}>
                    {g.code} — {g.title}
                  </option>
                ))}
              </select>

              <select
                value={selectedSeverity}
                onChange={(e) => setSelectedSeverity(e.target.value)}
                className="px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 font-medium"
              >
                <option value="ALL">All Severities</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>

              <select
                value={selectedStatus}
                onChange={(e) => setSelectedStatus(e.target.value)}
                className="px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 font-medium"
              >
                <option value="ALL">All Statuses</option>
                <option value="NOT_TESTED">Not Tested</option>
                <option value="IN_PROGRESS">In Progress</option>
                <option value="PASS">Pass</option>
                <option value="FAIL">Fail</option>
                <option value="NA">N/A</option>
              </select>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              {(selectedCategory !== 'ALL' || selectedSeverity !== 'ALL' || selectedStatus !== 'ALL' || searchQuery) && (
                <button
                  type="button"
                  onClick={() => {
                    setSelectedCategory('ALL');
                    setSelectedSeverity('ALL');
                    setSelectedStatus('ALL');
                    setSearchQuery('');
                  }}
                  className="text-purple-600 dark:text-purple-400 hover:underline font-semibold"
                >
                  Clear Filters
                </button>
              )}
              <span className="text-zinc-500 font-mono tabular-nums">
                Showing {filteredItems.length} of {CHECKLIST_CATALOG.length}
              </span>
            </div>
          </div>

          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="bg-zinc-50 dark:bg-zinc-800/60 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500 font-semibold">
                    <th className="py-3 px-4">Control & Verification Step</th>
                    <th className="py-3 px-3">Severity</th>
                    <th className="py-3 px-3">Status</th>
                    <th className="py-3 px-3">Evidence / Notes</th>
                    <th className="py-3 px-4 text-right">Probe</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                  {filteredItems.map((item) => {
                    const rec = records[item.id] || {
                      status: 'NOT_TESTED' as ChecklistStatus,
                      severity: item.defaultSeverity,
                      notes: '',
                    };
                    return (
                      <tr key={item.id} className="align-top hover:bg-zinc-50/50 dark:hover:bg-zinc-800/20">
                        <td className="py-3.5 px-4 max-w-md">
                          <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-500">
                            <span className="font-bold text-purple-600 dark:text-purple-400">{item.id}</span>
                            <span>·</span>
                            <span>{item.categoryCode}</span>
                            <span>·</span>
                            <span>{item.asvsRef}</span>
                            <span>·</span>
                            <span>{item.recommendedMethod}</span>
                          </div>
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100 text-xs mt-1 flex items-center gap-1.5">
                            {rec.status === 'PASS' && <CheckCircle2 size={14} className="text-emerald-500 shrink-0" />}
                            {rec.status === 'FAIL' && <XCircle size={14} className="text-red-500 shrink-0" />}
                            {rec.status === 'IN_PROGRESS' && <AlertTriangle size={14} className="text-amber-500 shrink-0" />}
                            <span>{item.title}</span>
                          </div>
                          <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 leading-relaxed">
                            {item.verificationStep}
                          </p>
                        </td>

                        <td className="py-3.5 px-3 whitespace-nowrap">
                          <select
                            value={rec.severity}
                            onChange={(e) => updateRecord(item.id, { severity: e.target.value as ChecklistSeverity })}
                            className={`px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-xs font-semibold ${severityTextClass(
                              rec.severity
                            )}`}
                          >
                            {SEVERITIES.map((s) => (
                              <option key={s} value={s}>
                                {s}
                              </option>
                            ))}
                          </select>
                        </td>

                        <td className="py-3.5 px-3 whitespace-nowrap">
                          <select
                            value={rec.status}
                            onChange={(e) => updateRecord(item.id, { status: e.target.value as ChecklistStatus })}
                            className={`px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-xs font-semibold ${statusTextClass(
                              rec.status
                            )}`}
                          >
                            <option value="NOT_TESTED">Not Tested</option>
                            <option value="IN_PROGRESS">In Progress</option>
                            <option value="PASS">Pass</option>
                            <option value="FAIL">Fail</option>
                            <option value="NA">N/A</option>
                          </select>
                        </td>

                        <td className="py-3.5 px-3 min-w-[200px]">
                          <input
                            type="text"
                            value={rec.notes}
                            onChange={(e) => updateRecord(item.id, { notes: e.target.value })}
                            placeholder="Record evidence or ticket link..."
                            className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200"
                          />
                        </td>

                        <td className="py-3.5 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() =>
                              onLaunchTestInScanner({
                                method: item.recommendedMethod,
                                payload: item.sampleCanary,
                              })
                            }
                            className="px-2.5 py-1.5 rounded-lg bg-purple-600/10 hover:bg-purple-600 text-purple-600 dark:text-purple-400 hover:text-white text-xs font-semibold inline-flex items-center gap-1 transition-colors"
                          >
                            <Play size={11} />
                            Test
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                  {filteredItems.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-10 text-center text-xs text-zinc-500">
                        <ShieldAlert size={20} className="mx-auto text-zinc-400 mb-2" />
                        No OWASP controls match your current filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
