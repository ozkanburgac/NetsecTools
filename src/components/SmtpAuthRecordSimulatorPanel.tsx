import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  KeyRound,
  ShieldCheck,
  ShieldAlert,
  Play,
  Copy,
  Check,
  Download,
  RefreshCw,
  Loader2,
  FileText,
  Sparkles,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Info,
  Globe,
  Trash2,
  ChevronDown,
  ChevronRight,
  Sliders,
  Send,
  ClipboardCheck,
  Eye,
  EyeOff,
  Wrench,
  Layers,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import SmtpAuthBulkTestPanel from './SmtpAuthBulkTestPanel';
import SmtpAuthWildcardPanel from './SmtpAuthWildcardPanel';
import SmtpAuthPropagationMapPanel from './SmtpAuthPropagationMapPanel';

// ============================================================================
// TYPES (MATCHING SERVER CONTRACT)
// ============================================================================

type DkimAlgorithm = 'rsa-2048' | 'rsa-1024' | 'ed25519';

interface GeneratedDkimKeyBundle {
  selector: string;
  domain: string;
  host: string;
  algorithm: DkimAlgorithm;
  keyType: 'rsa' | 'ed25519';
  bitLength: number;
  publicKeyBase64: string;
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprintSha256: string;
  txtRecord: string;
  chunkedZoneRecord: string;
  createdAt: string;
}

interface RecordValidationFinding {
  id: string;
  protocol: 'SPF' | 'DKIM' | 'DMARC';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'pass';
  code: string;
  title: string;
  detail: string;
  remediation?: string;
}

interface AuthBundleValidationReport {
  domain: string;
  validatedAt: string;
  overallScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessStatus: string;
  spf: {
    valid: boolean;
    score: number;
    maxScore: number;
    rawRecord: string;
    directLookups: number;
    estimatedNestedLookups: number;
    totalEstimatedLookups: number;
    qualifier: string;
    authorizedCidrs: string[];
    includes: string[];
    charLength: number;
    findings: RecordValidationFinding[];
  };
  dkim: {
    valid: boolean;
    score: number;
    maxScore: number;
    selector: string;
    host: string;
    rawRecord: string;
    keyType: string;
    estimatedBits: number;
    revoked: boolean;
    testingMode: boolean;
    strictSubdomain: boolean;
    charLength: number;
    chunkedZoneRecord: string;
    findings: RecordValidationFinding[];
  };
  dmarc: {
    valid: boolean;
    score: number;
    maxScore: number;
    host: string;
    rawRecord: string;
    policy: string;
    subdomainPolicy: string;
    pct: number;
    adkim: 'r' | 's';
    aspf: 'r' | 's';
    rua: string[];
    ruf: string[];
    fo: string;
    ri: number;
    findings: RecordValidationFinding[];
  };
  findings: RecordValidationFinding[];
  dnsZoneExport: string;
  recommendedHardenedRecords: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
}

interface AuthSimulationResult {
  scenarioName: string;
  headerFrom: string;
  headerFromDomain: string;
  envelopeFrom: string;
  envelopeFromDomain: string;
  sendingIp: string;
  spf: {
    result: string;
    matchedMechanism: string | null;
    reason: string;
    aligned: boolean;
    alignmentMode: 'strict' | 'relaxed';
  };
  dkim: {
    result: string;
    signedDomain: string | null;
    selector: string | null;
    reason: string;
    aligned: boolean;
    alignmentMode: 'strict' | 'relaxed';
  };
  dmarc: {
    result: string;
    effectivePolicy: string;
    appliedScope: 'domain' | 'subdomain';
    pctCoverage: number;
    disposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT';
    reason: string;
  };
  authenticationResultsHeader: string;
  steps: Array<{ stage: 'SPF' | 'DKIM' | 'Alignment' | 'DMARC'; status: 'pass' | 'warn' | 'fail'; message: string }>;
}

interface AutomatedAuthScenarioResult {
  id: string;
  name: string;
  category: string;
  polarity: 'positive' | 'negative';
  expectedDisposition: string;
  actualDisposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT';
  passed: boolean;
  classification: string;
  severity: string;
  summary: string;
  simulation: AuthSimulationResult;
}

interface AutomatedAuthTestReport {
  id: string;
  domain: string;
  dkimSelector: string;
  createdAt: string;
  durationMs: number;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  totalScenarios: number;
  passedScenarios: number;
  failedScenarios: number;
  positivePassed: number;
  negativeBlocked: number;
  bypasses: number;
  falsePositives: number;
  records: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
  validation: AuthBundleValidationReport;
  scenarios: AutomatedAuthScenarioResult[];
  recommendations: Array<{
    priority: 'Critical' | 'High' | 'Medium' | 'Low';
    protocol: 'SPF' | 'DKIM' | 'DMARC';
    title: string;
    action: string;
  }>;
  eventLogRunId: string | null;
}

interface AutomatedAuthTestReportSummary {
  id: string;
  domain: string;
  dkimSelector: string;
  createdAt: string;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  totalScenarios: number;
  passedScenarios: number;
  bypasses: number;
  falsePositives: number;
}

interface SmtpAuthRecordSimulatorPanelProps {
  defaultDomain: string;
  onInspectRunLogs?: (runId: string) => void;
}

const ESP_PRESETS = [
  { id: '_spf.google.com', label: 'Google Workspace', sampleIp: '209.85.220.41' },
  { id: 'spf.protection.outlook.com', label: 'Microsoft 365', sampleIp: '40.107.22.45' },
  { id: 'amazonses.com', label: 'Amazon SES', sampleIp: '54.240.14.22' },
  { id: 'sendgrid.net', label: 'SendGrid', sampleIp: '167.89.42.19' },
  { id: 'spf.mtasv.net', label: 'Postmark', sampleIp: '50.31.156.96' },
  { id: 'mailgun.org', label: 'Mailgun', sampleIp: '69.72.38.12' },
  { id: 'mail.zendesk.com', label: 'Zendesk', sampleIp: '192.161.146.50' },
  { id: '_spf.salesforce.com', label: 'Salesforce', sampleIp: '13.110.54.18' },
];

function gradeBadgeClasses(grade: string): string {
  if (grade === 'A+' || grade === 'A') {
    return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
  }
  if (grade === 'B') {
    return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
  }
  if (grade === 'C') {
    return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
  }
  return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
}

function findingSeverityClasses(sev: RecordValidationFinding['severity']): string {
  switch (sev) {
    case 'critical':
      return 'bg-rose-500/10 border-rose-500/30 text-rose-700 dark:text-rose-300';
    case 'high':
      return 'bg-orange-500/10 border-orange-500/30 text-orange-700 dark:text-orange-300';
    case 'medium':
      return 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300';
    case 'pass':
      return 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300';
    default:
      return 'bg-slate-500/10 border-slate-400/30 text-slate-600 dark:text-slate-300';
  }
}

export default function SmtpAuthRecordSimulatorPanel({
  defaultDomain,
  onInspectRunLogs,
}: SmtpAuthRecordSimulatorPanelProps) {
  const { showToast: toast } = useToast();

  // Workspace mode
  const [subView, setSubView] = useState<'studio' | 'simulator' | 'bulk' | 'wildcard' | 'propagation' | 'reports'>('studio');
  const [builderTab, setBuilderTab] = useState<'spf' | 'dkim' | 'dmarc'>('spf');
  const [wildcardAutoProbeDomain, setWildcardAutoProbeDomain] = useState<string | null>(null);

  // Target domain & selector
  const initialCleanDomain = useMemo(() => {
    const cleaned = (defaultDomain || '').trim().toLowerCase();
    return cleaned && cleaned.includes('.') ? cleaned : 'corp.example.com';
  }, [defaultDomain]);

  const [domain, setDomain] = useState<string>(initialCleanDomain);
  const [dkimSelector, setDkimSelector] = useState<string>('s2026');

  // SPF interactive builder state
  const [spfIncludes, setSpfIncludes] = useState<string[]>(['_spf.google.com']);
  const [spfIp4s, setSpfIp4s] = useState<string[]>(['203.0.113.10']);
  const [newSpfIp4, setNewSpfIp4] = useState<string>('');
  const [newCustomInclude, setNewCustomInclude] = useState<string>('');
  const [spfAllowA, setSpfAllowA] = useState<boolean>(false);
  const [spfAllowMx, setSpfAllowMx] = useState<boolean>(false);
  const [spfQualifier, setSpfQualifier] = useState<'-all' | '~all' | '?all' | '+all'>('-all');
  const [spfRecord, setSpfRecord] = useState<string>('v=spf1 include:_spf.google.com ip4:203.0.113.10 -all');

  // DKIM builder & cryptographic key state
  const [dkimAlgorithm, setDkimAlgorithm] = useState<DkimAlgorithm>('rsa-2048');
  const [dkimTestingMode, setDkimTestingMode] = useState<boolean>(false);
  const [dkimStrictSubdomain, setDkimStrictSubdomain] = useState<boolean>(false);
  const [dkimRecord, setDkimRecord] = useState<string>('');
  const [generatedKeyBundle, setGeneratedKeyBundle] = useState<GeneratedDkimKeyBundle | null>(null);
  const [showPrivateKey, setShowPrivateKey] = useState<boolean>(false);
  const [generatingKey, setGeneratingKey] = useState<boolean>(false);

  // DMARC builder state
  const [dmarcPolicy, setDmarcPolicy] = useState<'none' | 'quarantine' | 'reject'>('reject');
  const [dmarcSubPolicy, setDmarcSubPolicy] = useState<'inherited' | 'none' | 'quarantine' | 'reject'>('reject');
  const [dmarcNpPolicy, setDmarcNpPolicy] = useState<'inherited' | 'none' | 'quarantine' | 'reject'>('reject');
  const [dmarcPct, setDmarcPct] = useState<number>(100);
  const [dmarcAdkim, setDmarcAdkim] = useState<'r' | 's'>('r');
  const [dmarcAspf, setDmarcAspf] = useState<'r' | 's'>('r');
  const [dmarcRua, setDmarcRua] = useState<string>(`mailto:dmarc-reports@${initialCleanDomain}`);
  const [dmarcRuf, setDmarcRuf] = useState<string>('');
  const [dmarcFo, setDmarcFo] = useState<'0' | '1' | 'd' | 's'>('1');
  const [dmarcRi, setDmarcRi] = useState<number>(86400);
  const [dmarcRecord, setDmarcRecord] = useState<string>(
    `v=DMARC1; p=reject; sp=reject; np=reject; pct=100; adkim=r; aspf=r; fo=1; rua=mailto:dmarc-reports@${initialCleanDomain}`
  );

  // Live validation state
  const [validation, setValidation] = useState<AuthBundleValidationReport | null>(null);
  const [validating, setValidating] = useState<boolean>(false);
  const [importingLive, setImportingLive] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Interactive message simulator state
  const [simScenarioName, setSimScenarioName] = useState<string>('Authorized Corporate Sender');
  const [simHeaderFrom, setSimHeaderFrom] = useState<string>(`ceo@${initialCleanDomain}`);
  const [simEnvelopeFrom, setSimEnvelopeFrom] = useState<string>(`bounce@${initialCleanDomain}`);
  const [simSendingIp, setSimSendingIp] = useState<string>('209.85.220.41');
  const [simDkimSigned, setSimDkimSigned] = useState<boolean>(true);
  const [simDkimDomain, setSimDkimDomain] = useState<string>(initialCleanDomain);
  const [simDkimSelector, setSimDkimSelector] = useState<string>('s2026');
  const [simBodyTampered, setSimBodyTampered] = useState<boolean>(false);
  const [simKeyMismatch, setSimKeyMismatch] = useState<boolean>(false);
  const [simResult, setSimResult] = useState<AuthSimulationResult | null>(null);
  const [simulating, setSimulating] = useState<boolean>(false);

  // Automated Test Reports state
  const [reportsList, setReportsList] = useState<AutomatedAuthTestReportSummary[]>([]);
  const [activeReport, setActiveReport] = useState<AutomatedAuthTestReport | null>(null);
  const [runningReport, setRunningReport] = useState<boolean>(false);
  const [loadingReports, setLoadingReports] = useState<boolean>(false);
  const [expandedScenarioId, setExpandedScenarioId] = useState<string | null>(null);

  // ============================================================================
  // COPY & DOWNLOAD UTILITIES
  // ============================================================================

  const handleCopy = (id: string, text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    toast(`${label} copied to clipboard`, 'success');
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const downloadFile = (filename: string, content: string, mime = 'text/plain') => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  // ============================================================================
  // BUILDERS -> RAW RECORD SYNTHESIS
  // ============================================================================

  const rebuildSpfString = useCallback(
    (
      includes: string[],
      ip4s: string[],
      allowA: boolean,
      allowMx: boolean,
      qualifier: '-all' | '~all' | '?all' | '+all'
    ) => {
      const parts = ['v=spf1'];
      if (allowA) parts.push('a');
      if (allowMx) parts.push('mx');
      for (const inc of includes) parts.push(`include:${inc}`);
      for (const ip of ip4s) parts.push(`ip4:${ip}`);
      parts.push(qualifier);
      setSpfRecord(parts.join(' '));
    },
    []
  );

  const rebuildDmarcString = useCallback(
    (
      p: 'none' | 'quarantine' | 'reject',
      sp: 'inherited' | 'none' | 'quarantine' | 'reject',
      pct: number,
      adkim: 'r' | 's',
      aspf: 'r' | 's',
      rua: string,
      ruf: string,
      fo: '0' | '1' | 'd' | 's',
      ri: number,
      np?: 'inherited' | 'none' | 'quarantine' | 'reject'
    ) => {
      const effectiveNp = np !== undefined ? np : dmarcNpPolicy;
      const parts = [`v=DMARC1`, `p=${p}`];
      if (sp !== 'inherited') parts.push(`sp=${sp}`);
      if (effectiveNp !== 'inherited') parts.push(`np=${effectiveNp}`);
      if (pct !== 100) parts.push(`pct=${pct}`);
      else parts.push(`pct=100`);
      parts.push(`adkim=${adkim}`, `aspf=${aspf}`);
      if (fo !== '0') parts.push(`fo=${fo}`);
      if (ri !== 86400) parts.push(`ri=${ri}`);
      if (rua.trim()) parts.push(`rua=${rua.trim()}`);
      if (ruf.trim()) parts.push(`ruf=${ruf.trim()}`);
      setDmarcRecord(parts.join('; '));
    },
    [dmarcNpPolicy]
  );

  // ============================================================================
  // API CALLS
  // ============================================================================

  const handleGenerateDkimKey = useCallback(
    async (opts?: { silent?: boolean; domainOverride?: string; selectorOverride?: string; algOverride?: DkimAlgorithm }) => {
      setGeneratingKey(true);
      try {
        const res = await fetch('/api/smtp/records/generate-dkim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            domain: opts?.domainOverride || domain,
            selector: opts?.selectorOverride || dkimSelector,
            algorithm: opts?.algOverride || dkimAlgorithm,
            testingMode: dkimTestingMode,
            strictSubdomain: dkimStrictSubdomain,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'Failed to generate DKIM keypair');
        setGeneratedKeyBundle(data.keyBundle);
        setDkimRecord(data.keyBundle.txtRecord);
        setSimDkimSelector(data.keyBundle.selector);
        if (!opts?.silent) {
          toast(
            `Generated fresh ${data.keyBundle.algorithm.toUpperCase()} DKIM keypair (${data.keyBundle.host})`,
            'success'
          );
        }
      } catch (err: any) {
        if (!opts?.silent) toast(err?.message || 'DKIM generation failed', 'error');
      } finally {
        setGeneratingKey(false);
      }
    },
    [domain, dkimSelector, dkimAlgorithm, dkimTestingMode, dkimStrictSubdomain, toast]
  );

  const runLiveValidation = useCallback(async () => {
    setValidating(true);
    try {
      const res = await fetch('/api/smtp/records/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain,
          dkimSelector,
          spfRecord,
          dkimRecord,
          dmarcRecord,
        }),
      });
      const data = await res.json();
      if (res.ok && data.ok) {
        setValidation(data.validation);
      }
    } catch {
      // ignore transient network errors during live debounce
    } finally {
      setValidating(false);
    }
  }, [domain, dkimSelector, spfRecord, dkimRecord, dmarcRecord]);

  const fetchReportsList = useCallback(async () => {
    setLoadingReports(true);
    try {
      const res = await fetch('/api/smtp/records/reports?limit=30');
      const data = await res.json();
      if (res.ok && data.ok) {
        setReportsList(data.reports || []);
      }
    } catch {
      // non-fatal
    } finally {
      setLoadingReports(false);
    }
  }, []);

  // Bootstrap real DKIM keypair & saved reports on initial mount
  useEffect(() => {
    handleGenerateDkimKey({ silent: true });
    fetchReportsList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Debounced live RFC validation whenever draft records change
  useEffect(() => {
    const t = setTimeout(() => {
      runLiveValidation();
    }, 280);
    return () => clearTimeout(t);
  }, [runLiveValidation]);

  const handleImportLiveDns = async () => {
    setImportingLive(true);
    try {
      const res = await fetch('/api/smtp/records/import-live', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, selector: dkimSelector }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Could not import live DNS records');
      const imp = data.imported;
      setDomain(imp.domain);
      setDkimSelector(imp.dkimSelector);
      setSpfRecord(imp.spfRecord || '');
      setDkimRecord(imp.dkimRecord || '');
      setDmarcRecord(imp.dmarcRecord || '');
      setSimHeaderFrom(`ceo@${imp.domain}`);
      setSimEnvelopeFrom(`bounce@${imp.domain}`);
      setSimDkimDomain(imp.domain);
      setSimDkimSelector(imp.dkimSelector);
      setGeneratedKeyBundle(null);
      toast(
        `Imported live DNS for ${imp.domain} (SPF: ${imp.importedFields.spf ? 'Yes' : 'None'}, DKIM: ${
          imp.importedFields.dkim ? imp.dkimSelector : 'None'
        }, DMARC: ${imp.importedFields.dmarc ? 'Yes' : 'None'})`,
        'success'
      );
    } catch (err: any) {
      toast(err?.message || 'Live DNS import failed', 'error');
    } finally {
      setImportingLive(false);
    }
  };

  const handleRunInteractiveSim = async (override?: Partial<{
    scenarioName: string;
    headerFrom: string;
    envelopeFrom: string;
    sendingIp: string;
    dkimSigned: boolean;
    dkimDomain: string;
    dkimHeaderSelector: string;
    dkimBodyTampered: boolean;
    dkimKeyMismatch: boolean;
  }>) => {
    setSimulating(true);
    try {
      const payload = {
        domain,
        dkimSelector,
        spfRecord,
        dkimRecord,
        dmarcRecord,
        scenarioName: override?.scenarioName ?? simScenarioName,
        headerFrom: override?.headerFrom ?? simHeaderFrom,
        envelopeFrom: override?.envelopeFrom ?? simEnvelopeFrom,
        sendingIp: override?.sendingIp ?? simSendingIp,
        dkimSigned: override?.dkimSigned ?? simDkimSigned,
        dkimDomain: override?.dkimDomain ?? simDkimDomain,
        dkimHeaderSelector: override?.dkimHeaderSelector ?? simDkimSelector,
        dkimBodyTampered: override?.dkimBodyTampered ?? simBodyTampered,
        dkimKeyMismatch: override?.dkimKeyMismatch ?? simKeyMismatch,
      };
      const res = await fetch('/api/smtp/records/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Simulation failed');
      setSimResult(data.simulation);
    } catch (err: any) {
      toast(err?.message || 'Simulation failed', 'error');
    } finally {
      setSimulating(false);
    }
  };

  const handleRunAutomatedReport = async () => {
    setRunningReport(true);
    try {
      const res = await fetch('/api/smtp/records/test-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain,
          dkimSelector,
          spfRecord,
          dkimRecord,
          dmarcRecord,
          logToEventLedger: true,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Failed to generate automated test report');
      setActiveReport(data.report);
      setReportsList(data.reports || []);
      setSubView('reports');
      setExpandedScenarioId(null);
      toast(
        `Automated Test Report generated: Grade ${data.report.overallGrade} (${data.report.passedScenarios}/${data.report.totalScenarios} passed)`,
        data.report.bypasses > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      toast(err?.message || 'Automated test report failed', 'error');
    } finally {
      setRunningReport(false);
    }
  };

  const handleLoadSavedReport = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/records/reports/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || 'Could not load report');
      setActiveReport(data.report);
      setExpandedScenarioId(null);
    } catch (err: any) {
      toast(err?.message || 'Failed to load report', 'error');
    }
  };

  const handleDeleteSavedReport = async (id: string) => {
    try {
      const res = await fetch(`/api/smtp/records/reports/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (res.ok && data.ok) {
        setReportsList(data.reports || []);
        if (activeReport?.id === id) setActiveReport(null);
        toast('Test report deleted', 'info');
      }
    } catch {
      toast('Failed to delete test report', 'error');
    }
  };

  const handleApplyRecommendedHardening = (recommended: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  }) => {
    setSpfRecord(recommended.spfRecord);
    setDkimRecord(recommended.dkimRecord);
    setDmarcRecord(recommended.dmarcRecord);
    setDmarcPolicy('reject');
    setDmarcSubPolicy('reject');
    setDmarcPct(100);
    setSpfQualifier('-all');
    setSubView('studio');
    toast('Applied recommended hardened SPF, DKIM, and DMARC records to studio', 'success');
  };

  const exportReportAsMarkdown = (report: AutomatedAuthTestReport) => {
    const lines = [
      `# SPF / DKIM / DMARC Automated Validation & Test Report`,
      ``,
      `- **Report ID**: \`${report.id}\``,
      `- **Target Domain**: \`${report.domain}\` (DKIM Selector: \`${report.dkimSelector}\`)`,
      `- **Generated**: ${new Date(report.createdAt).toLocaleString()}`,
      `- **Overall Grade**: **${report.overallGrade}** (${report.readinessScore}/100 Readiness Score)`,
      `- **Automated Test Pass Rate**: **${report.passRate}%** (${report.passedScenarios}/${report.totalScenarios} passed · ${report.bypasses} bypasses · ${report.falsePositives} legit issues)`,
      ``,
      `## Tested DNS Records`,
      `\`\`\``,
      report.validation.dnsZoneExport,
      `\`\`\``,
      ``,
      `## 10-Scenario Automated Authentication Test Matrix`,
      `| Scenario | Category | Polarity | Expected | Actual | Result |`,
      `|---|---|---|---|---|---|`,
      ...report.scenarios.map(
        (s) =>
          `| ${s.name} | ${s.category} | ${s.polarity.toUpperCase()} | ${s.expectedDisposition} | ${s.actualDisposition} | ${
            s.passed ? 'PASS' : 'FAIL'
          } (${s.classification}) |`
      ),
      ``,
      `## Prioritized Remediation Actions`,
      ...(report.recommendations.length === 0
        ? [`- None — all RFC validation and attack simulations passed.`]
        : report.recommendations.map(
            (r) => `- **[${r.priority}] (${r.protocol}) ${r.title}**: ${r.action}`
          )),
    ];
    downloadFile(`auth-test-report-${report.domain}-${report.id}.md`, lines.join('\n'), 'text/markdown');
  };

  const applySimPreset = (presetId: string) => {
    const authIp = validation?.spf.authorizedCidrs[0]?.split('/')[0] || '209.85.220.41';
    const presets: Record<
      string,
      {
        name: string;
        headerFrom: string;
        envelopeFrom: string;
        sendingIp: string;
        dkimSigned: boolean;
        dkimDomain: string;
        dkimSelector: string;
        bodyTampered: boolean;
        keyMismatch: boolean;
      }
    > = {
      authorized: {
        name: 'Authorized Corporate Sender',
        headerFrom: `notifications@${domain}`,
        envelopeFrom: `bounce@${domain}`,
        sendingIp: authIp,
        dkimSigned: true,
        dkimDomain: domain,
        dkimSelector,
        bodyTampered: false,
        keyMismatch: false,
      },
      ceo_spoof: {
        name: 'Direct CEO Spoof Attack',
        headerFrom: `ceo@${domain}`,
        envelopeFrom: `ceo@${domain}`,
        sendingIp: '198.51.100.77',
        dkimSigned: false,
        dkimDomain: domain,
        dkimSelector,
        bodyTampered: false,
        keyMismatch: false,
      },
      forwarder: {
        name: 'Mailing List Forward (SPF Broken, DKIM Valid)',
        headerFrom: `team@${domain}`,
        envelopeFrom: `list-bounce@external-list.org`,
        sendingIp: '192.0.2.88',
        dkimSigned: true,
        dkimDomain: domain,
        dkimSelector,
        bodyTampered: false,
        keyMismatch: false,
      },
      unaligned_bec: {
        name: 'Unaligned BEC Relay (SPF Pass on Attacker Domain)',
        headerFrom: `cfo@${domain}`,
        envelopeFrom: `mailer@attacker-relay.xyz`,
        sendingIp: '198.51.100.77',
        dkimSigned: true,
        dkimDomain: 'attacker-relay.xyz',
        dkimSelector: 's1',
        bodyTampered: false,
        keyMismatch: false,
      },
      dkim_tamper: {
        name: 'DKIM Body Tampering / Wire Swap',
        headerFrom: `finance@${domain}`,
        envelopeFrom: `finance@${domain}`,
        sendingIp: '198.51.100.77',
        dkimSigned: true,
        dkimDomain: domain,
        dkimSelector,
        bodyTampered: true,
        keyMismatch: false,
      },
      subdomain_spoof: {
        name: 'Subdomain Impersonation (sp= Check)',
        headerFrom: `billing@invoices.${domain}`,
        envelopeFrom: `billing@invoices.${domain}`,
        sendingIp: '198.51.100.77',
        dkimSigned: false,
        dkimDomain: `invoices.${domain}`,
        dkimSelector,
        bodyTampered: false,
        keyMismatch: false,
      },
    };
    const p = presets[presetId];
    if (!p) return;
    setSimScenarioName(p.name);
    setSimHeaderFrom(p.headerFrom);
    setSimEnvelopeFrom(p.envelopeFrom);
    setSimSendingIp(p.sendingIp);
    setSimDkimSigned(p.dkimSigned);
    setSimDkimDomain(p.dkimDomain);
    setSimDkimSelector(p.dkimSelector);
    setSimBodyTampered(p.bodyTampered);
    setSimKeyMismatch(p.keyMismatch);
    handleRunInteractiveSim({
      scenarioName: p.name,
      headerFrom: p.headerFrom,
      envelopeFrom: p.envelopeFrom,
      sendingIp: p.sendingIp,
      dkimSigned: p.dkimSigned,
      dkimDomain: p.dkimDomain,
      dkimHeaderSelector: p.dkimSelector,
      dkimBodyTampered: p.bodyTampered,
      dkimKeyMismatch: p.keyMismatch,
    });
  };

  // ============================================================================
  // RENDER
  // ============================================================================

  const lookupCount = validation?.spf.totalEstimatedLookups ?? 0;
  const lookupPct = Math.min(100, Math.round((lookupCount / 10) * 100));

  return (
    <div data-testid="smtp-record-simulator-panel" className="space-y-5">
      {/* Top Control Bar & Sub-View Navigation */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <KeyRound size={16} className="ui-accent-text" />
              <span>DMARC, DKIM &amp; SPF Record Studio &amp; Validation Simulator</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Generate RFC-compliant DNS records &amp; real RSA-2048/Ed25519 DKIM keys, simulate SPF/DKIM/DMARC alignment decisions, and produce persistent automated test reports.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 ui-radius-sm border border-slate-200/80 dark:border-slate-800 self-start flex-wrap">
            {[
              { id: 'studio' as const, label: 'Record Studio & Validator', icon: Sliders },
              { id: 'simulator' as const, label: 'Interactive Auth Sim', icon: Send },
              { id: 'bulk' as const, label: 'Bulk Domain Suite', icon: Layers },
              { id: 'wildcard' as const, label: 'Wildcard Verification', icon: Sparkles },
              { id: 'propagation' as const, label: 'Propagation Map', icon: Globe },
              {
                id: 'reports' as const,
                label: reportsList.length > 0 ? `Automated Reports (${reportsList.length})` : 'Automated Reports',
                icon: ClipboardCheck,
              },
            ].map((item) => {
              const Icon = item.icon;
              const active = subView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`record-sim-subtab-${item.id}`}
                  onClick={() => setSubView(item.id)}
                  className={clsx(
                    'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                    active
                      ? 'ui-accent-solid font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  )}
                >
                  <Icon size={13} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Target Domain Bar + Primary Actions */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-3 border-t border-slate-200/70 dark:border-slate-800/80 text-xs items-end">
          <div className="md:col-span-4">
            <label className="block text-[11px] text-slate-500 mb-1">Target Domain</label>
            <input
              type="text"
              data-testid="record-sim-domain-input"
              value={domain}
              onChange={(e) => {
                const v = e.target.value;
                setDomain(v);
                if (v.includes('.')) {
                  setSimHeaderFrom(`ceo@${v.trim()}`);
                  setSimEnvelopeFrom(`bounce@${v.trim()}`);
                  setSimDkimDomain(v.trim());
                }
              }}
              placeholder="corp.example.com"
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-500 mb-1">DKIM Selector</label>
            <input
              type="text"
              data-testid="record-sim-selector-input"
              value={dkimSelector}
              onChange={(e) => {
                setDkimSelector(e.target.value);
                setSimDkimSelector(e.target.value);
              }}
              placeholder="s2026"
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div className="md:col-span-6 flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              data-testid="record-sim-import-live-btn"
              onClick={handleImportLiveDns}
              disabled={importingLive}
              className="px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 font-medium transition-colors disabled:opacity-50"
            >
              {importingLive ? <Loader2 size={13} className="animate-spin" /> : <Globe size={13} />}
              <span>Import Live DNS</span>
            </button>
            <button
              type="button"
              data-testid="record-sim-run-report-btn"
              onClick={handleRunAutomatedReport}
              disabled={runningReport}
              className="px-3.5 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 transition-opacity disabled:opacity-50"
            >
              {runningReport ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
              <span>Run Automated Test Report (10 Scenarios)</span>
            </button>
          </div>
        </div>

        {/* Live Readiness KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 pt-1">
          <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 flex items-center justify-between">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Policy Grade</div>
              <div className="text-lg font-bold text-slate-900 dark:text-slate-100 mt-0.5">
                {validation ? `${validation.overallScore}/100` : '—'}
              </div>
              <div className="text-[11px] text-slate-500 truncate max-w-[140px]">
                {validation?.readinessStatus || (validating ? 'Validating…' : 'Draft')}
              </div>
            </div>
            {validation && (
              <span
                className={clsx(
                  'px-2.5 py-1 ui-radius-sm text-sm font-bold border',
                  gradeBadgeClasses(validation.grade)
                )}
              >
                {validation.grade}
              </span>
            )}
          </div>

          <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40">
            <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">
              <span>SPF DNS Lookups</span>
              <span
                className={clsx(
                  'font-mono font-semibold',
                  lookupCount > 10 ? 'text-rose-500' : lookupCount >= 8 ? 'text-amber-500' : 'text-emerald-500'
                )}
              >
                {validation?.spf.directLookups ?? 0} direct / ~{lookupCount} est.
              </span>
            </div>
            <div className="mt-2 h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className={clsx(
                  'h-full rounded-full transition-all',
                  lookupCount > 10 ? 'bg-rose-500' : lookupCount >= 8 ? 'bg-amber-500' : 'bg-emerald-500'
                )}
                style={{ width: `${lookupPct}%` }}
              />
            </div>
            <div className="text-[11px] text-slate-500 mt-1.5">
              RFC 7208 max 10 · Fallback <span className="font-mono font-semibold">{validation?.spf.qualifier || 'none'}</span>
            </div>
          </div>

          <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">DKIM Key Strength</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100 mt-1 font-mono">
              {validation?.dkim.valid
                ? `${validation.dkim.keyType.toUpperCase()}-${validation.dkim.estimatedBits}`
                : validation?.dkim.revoked
                  ? 'REVOKED'
                  : 'NOT READY'}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5 truncate">
              Selector: <span className="font-mono">{dkimSelector || 's2026'}</span>
            </div>
          </div>

          <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">DMARC Enforcement</div>
            <div className="text-sm font-bold text-slate-900 dark:text-slate-100 mt-1 font-mono">
              p={validation?.dmarc.policy || 'missing'} · pct={validation?.dmarc.pct ?? 0}%
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              adkim={validation?.dmarc.adkim || 'r'} · aspf={validation?.dmarc.aspf || 'r'}
            </div>
          </div>

          <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">RFC Lint Findings</div>
            <div className="flex items-center gap-2 mt-1 text-xs font-semibold">
              <span className="text-rose-500">
                {validation?.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length ?? 0} Critical/High
              </span>
              <span className="text-slate-400">·</span>
              <span className="text-emerald-500">
                {validation?.findings.filter((f) => f.severity === 'pass').length ?? 0} Pass
              </span>
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {validating ? 'Re-validating…' : 'Real-time RFC 7208/6376/7489'}
            </div>
          </div>
        </div>
      </div>

      {/* ===================================================================== */}
      {/* SUB-VIEW 1: INTERACTIVE RECORD STUDIO & VALIDATOR                     */}
      {/* ===================================================================== */}
      {subView === 'studio' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 7 Cols: Interactive SPF / DKIM / DMARC Builder */}
          <div className="xl:col-span-7 space-y-4">
            <div className="ui-surface-card overflow-hidden">
              {/* Protocol Tabs */}
              <div className="px-5 py-3 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-1">
                  {[
                    { id: 'spf' as const, label: 'SPF Builder', score: validation ? `${validation.spf.score}/35` : '' },
                    { id: 'dkim' as const, label: 'DKIM Key & Builder', score: validation ? `${validation.dkim.score}/30` : '' },
                    { id: 'dmarc' as const, label: 'DMARC Policy Builder', score: validation ? `${validation.dmarc.score}/35` : '' },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      data-testid={`record-builder-tab-${tab.id}`}
                      onClick={() => setBuilderTab(tab.id)}
                      className={clsx(
                        'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors',
                        builderTab === tab.id
                          ? 'ui-accent-soft font-semibold'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      )}
                    >
                      <span>{tab.label}</span>
                      {tab.score && <span className="text-[10px] font-mono opacity-80">{tab.score}</span>}
                    </button>
                  ))}
                </div>

                {validation && (
                  <button
                    type="button"
                    onClick={() => handleApplyRecommendedHardening(validation.recommendedHardenedRecords)}
                    className="px-2.5 py-1 ui-radius-sm text-[11px] font-medium border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 inline-flex items-center gap-1 transition-colors"
                  >
                    <Sparkles size={12} />
                    <span>Auto-Harden All</span>
                  </button>
                )}
              </div>

              {/* SPF BUILDER */}
              {builderTab === 'spf' && (
                <div className="p-5 space-y-4 text-xs">
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-300 mb-2">
                      Authorized Email Service Providers (click to toggle include:)
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {ESP_PRESETS.map((esp) => {
                        const active = spfIncludes.includes(esp.id);
                        return (
                          <button
                            key={esp.id}
                            type="button"
                            onClick={() => {
                              const next = active
                                ? spfIncludes.filter((x) => x !== esp.id)
                                : [...spfIncludes, esp.id];
                              setSpfIncludes(next);
                              rebuildSpfString(next, spfIp4s, spfAllowA, spfAllowMx, spfQualifier);
                            }}
                            className={clsx(
                              'px-2.5 py-1 ui-radius-sm border text-[11px] font-medium transition-colors',
                              active
                                ? 'ui-accent-soft border-blue-500/40 font-semibold'
                                : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:border-slate-400'
                            )}
                          >
                            {active ? '✓ ' : '+ '}
                            {esp.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Add IPv4 / CIDR Relay</label>
                      <div className="flex gap-1.5">
                        <input
                          type="text"
                          value={newSpfIp4}
                          onChange={(e) => setNewSpfIp4(e.target.value)}
                          placeholder="203.0.113.0/24"
                          className="flex-1 px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                        />
                        <button
                          type="button"
                          onClick={() => {
                            const v = newSpfIp4.trim();
                            if (!v) return;
                            const next = Array.from(new Set([...spfIp4s, v]));
                            setSpfIp4s(next);
                            setNewSpfIp4('');
                            rebuildSpfString(spfIncludes, next, spfAllowA, spfAllowMx, spfQualifier);
                          }}
                          className="px-2.5 py-1.5 ui-radius-sm ui-accent-solid font-medium"
                        >
                          Add
                        </button>
                      </div>
                      {spfIp4s.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-2">
                          {spfIp4s.map((ip) => (
                            <span
                              key={ip}
                              className="inline-flex items-center gap-1 px-2 py-0.5 ui-radius-sm bg-slate-100 dark:bg-slate-800 font-mono text-[11px]"
                            >
                              ip4:{ip}
                              <button
                                type="button"
                                onClick={() => {
                                  const next = spfIp4s.filter((x) => x !== ip);
                                  setSpfIp4s(next);
                                  rebuildSpfString(spfIncludes, next, spfAllowA, spfAllowMx, spfQualifier);
                                }}
                                className="text-slate-400 hover:text-rose-500"
                                aria-label={`Remove ${ip}`}
                              >
                                ×
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Add Custom include: Domain</label>
                      <div className="flex gap-1.5">
                        <input
                          type="text"
                          value={newCustomInclude}
                          onChange={(e) => setNewCustomInclude(e.target.value)}
                          placeholder="_spf.vendor.com"
                          className="flex-1 px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                        />
                        <button
                          type="button"
                          onClick={() => {
                            const v = newCustomInclude.trim().toLowerCase();
                            if (!v) return;
                            const next = Array.from(new Set([...spfIncludes, v]));
                            setSpfIncludes(next);
                            setNewCustomInclude('');
                            rebuildSpfString(next, spfIp4s, spfAllowA, spfAllowMx, spfQualifier);
                          }}
                          className="px-2.5 py-1.5 ui-radius-sm ui-accent-solid font-medium"
                        >
                          Add
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                    <div className="flex items-center gap-4">
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={spfAllowA}
                          onChange={(e) => {
                            setSpfAllowA(e.target.checked);
                            rebuildSpfString(spfIncludes, spfIp4s, e.target.checked, spfAllowMx, spfQualifier);
                          }}
                        />
                        <span>Allow A record (<code className="font-mono">a</code>)</span>
                      </label>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={spfAllowMx}
                          onChange={(e) => {
                            setSpfAllowMx(e.target.checked);
                            rebuildSpfString(spfIncludes, spfIp4s, spfAllowA, e.target.checked, spfQualifier);
                          }}
                        />
                        <span>Allow MX hosts (<code className="font-mono">mx</code>)</span>
                      </label>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">All Mechanism Qualifier</label>
                      <select
                        value={spfQualifier}
                        onChange={(e) => {
                          const q = e.target.value as '-all' | '~all' | '?all' | '+all';
                          setSpfQualifier(q);
                          rebuildSpfString(spfIncludes, spfIp4s, spfAllowA, spfAllowMx, q);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                      >
                        <option value="-all">-all (Hard Fail — Recommended)</option>
                        <option value="~all">~all (Soft Fail — Transition)</option>
                        <option value="?all">?all (Neutral — Weak)</option>
                        <option value="+all">+all (Pass All — Critical Risk)</option>
                      </select>
                    </div>
                  </div>

                  {/* Raw SPF TXT Editor */}
                  <div className="space-y-1.5 pt-2 border-t border-slate-200/70 dark:border-slate-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                        Generated / Raw SPF TXT Record (<span className="font-mono">{domain}</span>)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('spf', spfRecord, 'SPF record')}
                        className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                      >
                        {copiedId === 'spf' ? <Check size={12} /> : <Copy size={12} />}
                        <span>Copy TXT</span>
                      </button>
                    </div>
                    <textarea
                      rows={3}
                      data-testid="record-sim-spf-textarea"
                      value={spfRecord}
                      onChange={(e) => setSpfRecord(e.target.value)}
                      className="w-full p-2.5 ui-radius-sm font-mono text-xs bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
              )}

              {/* DKIM KEYPAIR GENERATOR & BUILDER */}
              {builderTab === 'dkim' && (
                <div className="p-5 space-y-4 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Key Algorithm</label>
                      <select
                        value={dkimAlgorithm}
                        onChange={(e) => setDkimAlgorithm(e.target.value as DkimAlgorithm)}
                        className="w-full px-2.5 py-2 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                      >
                        <option value="rsa-2048">RSA 2048-bit (Recommended)</option>
                        <option value="ed25519">Ed25519 (RFC 8463 Compact)</option>
                        <option value="rsa-1024">RSA 1024-bit (Legacy DNS)</option>
                      </select>
                    </div>
                    <div className="flex flex-col gap-1.5 pb-1">
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={dkimTestingMode}
                          onChange={(e) => setDkimTestingMode(e.target.checked)}
                        />
                        <span>Testing mode (<code className="font-mono">t=y</code>)</span>
                      </label>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={dkimStrictSubdomain}
                          onChange={(e) => setDkimStrictSubdomain(e.target.checked)}
                        />
                        <span>Strict domain (<code className="font-mono">t=s</code>)</span>
                      </label>
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        data-testid="record-sim-generate-dkim-btn"
                        onClick={() => handleGenerateDkimKey()}
                        disabled={generatingKey}
                        className="w-full px-3 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
                      >
                        {generatingKey ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}
                        <span>Generate Keypair</span>
                      </button>
                    </div>
                  </div>

                  {generatedKeyBundle && (
                    <div className="p-3 ui-radius-sm border border-emerald-500/30 bg-emerald-500/5 space-y-2">
                      <div className="flex items-center justify-between flex-wrap gap-2">
                        <div className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-300 flex items-center gap-1.5">
                          <ShieldCheck size={13} />
                          <span>
                            Cryptographic {generatedKeyBundle.algorithm.toUpperCase()} Keypair Ready · SHA-256:{' '}
                            <code className="font-mono">{generatedKeyBundle.fingerprintSha256}</code>
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setShowPrivateKey((v) => !v)}
                            className="inline-flex items-center gap-1 text-[11px] text-slate-600 dark:text-slate-300 hover:underline"
                          >
                            {showPrivateKey ? <EyeOff size={12} /> : <Eye size={12} />}
                            <span>{showPrivateKey ? 'Hide Private Key' : 'Reveal Private Key'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              downloadFile(
                                `${generatedKeyBundle.selector}.${generatedKeyBundle.domain}.dkim.private.pem`,
                                generatedKeyBundle.privateKeyPem,
                                'application/x-pem-file'
                              )
                            }
                            className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                          >
                            <Download size={12} />
                            <span>Download Private PEM</span>
                          </button>
                        </div>
                      </div>
                      {showPrivateKey && (
                        <pre className="p-2 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[10px] overflow-x-auto max-h-36">
                          {generatedKeyBundle.privateKeyPem}
                        </pre>
                      )}
                    </div>
                  )}

                  <div className="space-y-1.5 pt-2 border-t border-slate-200/70 dark:border-slate-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                        DKIM DNS TXT Value (<span className="font-mono">{dkimSelector}._domainkey.{domain}</span>)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('dkim', dkimRecord, 'DKIM TXT record')}
                        className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                      >
                        {copiedId === 'dkim' ? <Check size={12} /> : <Copy size={12} />}
                        <span>Copy TXT</span>
                      </button>
                    </div>
                    <textarea
                      rows={4}
                      data-testid="record-sim-dkim-textarea"
                      value={dkimRecord}
                      onChange={(e) => setDkimRecord(e.target.value)}
                      placeholder="v=DKIM1; k=rsa; p=MIIBIjANBgkq..."
                      className="w-full p-2.5 ui-radius-sm font-mono text-[11px] bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
              )}

              {/* DMARC POLICY BUILDER */}
              {builderTab === 'dmarc' && (
                <div className="p-5 space-y-4 text-xs">
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Root Policy (p=)</label>
                      <select
                        value={dmarcPolicy}
                        onChange={(e) => {
                          const v = e.target.value as 'none' | 'quarantine' | 'reject';
                          setDmarcPolicy(v);
                          rebuildDmarcString(v, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, dmarcRi, dmarcNpPolicy);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                      >
                        <option value="reject">reject (Recommended)</option>
                        <option value="quarantine">quarantine</option>
                        <option value="none">none (Monitor)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Subdomain (sp=)</label>
                      <select
                        value={dmarcSubPolicy}
                        onChange={(e) => {
                          const v = e.target.value as 'inherited' | 'none' | 'quarantine' | 'reject';
                          setDmarcSubPolicy(v);
                          rebuildDmarcString(dmarcPolicy, v, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, dmarcRi, dmarcNpPolicy);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                      >
                        <option value="reject">reject</option>
                        <option value="quarantine">quarantine</option>
                        <option value="none">none</option>
                        <option value="inherited">(Inherit p=)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Non-Existent Sub (np=)</label>
                      <select
                        value={dmarcNpPolicy}
                        onChange={(e) => {
                          const v = e.target.value as 'inherited' | 'none' | 'quarantine' | 'reject';
                          setDmarcNpPolicy(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, dmarcRi, v);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                      >
                        <option value="reject">reject (DMARCbis)</option>
                        <option value="quarantine">quarantine</option>
                        <option value="none">none</option>
                        <option value="inherited">(Inherit sp=/p=)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">
                        Rollout Pct (pct={dmarcPct}%)
                      </label>
                      <input
                        type="range"
                        min={0}
                        max={100}
                        step={5}
                        value={dmarcPct}
                        onChange={(e) => {
                          const v = Number(e.target.value);
                          setDmarcPct(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, v, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, dmarcRi, dmarcNpPolicy);
                        }}
                        className="w-full mt-1.5"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">DKIM Alignment (adkim=)</label>
                      <select
                        value={dmarcAdkim}
                        onChange={(e) => {
                          const v = e.target.value as 'r' | 's';
                          setDmarcAdkim(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, v, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, dmarcRi);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                      >
                        <option value="r">Relaxed (r)</option>
                        <option value="s">Strict (s)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">SPF Alignment (aspf=)</label>
                      <select
                        value={dmarcAspf}
                        onChange={(e) => {
                          const v = e.target.value as 'r' | 's';
                          setDmarcAspf(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, v, dmarcRua, dmarcRuf, dmarcFo, dmarcRi);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                      >
                        <option value="r">Relaxed (r)</option>
                        <option value="s">Strict (s)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Failure Options (fo=)</label>
                      <select
                        value={dmarcFo}
                        onChange={(e) => {
                          const v = e.target.value as '0' | '1' | 'd' | 's';
                          setDmarcFo(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, v, dmarcRi);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                      >
                        <option value="1">1 (Any auth fail)</option>
                        <option value="0">0 (Both fail)</option>
                        <option value="d">d (DKIM fail)</option>
                        <option value="s">s (SPF fail)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Report Interval (ri= sec)</label>
                      <input
                        type="number"
                        min={3600}
                        step={3600}
                        value={dmarcRi}
                        onChange={(e) => {
                          const v = Number(e.target.value) || 86400;
                          setDmarcRi(v);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, dmarcRuf, dmarcFo, v);
                        }}
                        className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Aggregate Report URI (rua=)</label>
                      <input
                        type="text"
                        value={dmarcRua}
                        onChange={(e) => {
                          setDmarcRua(e.target.value);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, e.target.value, dmarcRuf, dmarcFo, dmarcRi);
                        }}
                        placeholder={`mailto:dmarc-reports@${domain}`}
                        className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-500 mb-1">Forensic Report URI (ruf= optional)</label>
                      <input
                        type="text"
                        value={dmarcRuf}
                        onChange={(e) => {
                          setDmarcRuf(e.target.value);
                          rebuildDmarcString(dmarcPolicy, dmarcSubPolicy, dmarcPct, dmarcAdkim, dmarcAspf, dmarcRua, e.target.value, dmarcFo, dmarcRi);
                        }}
                        placeholder={`mailto:dmarc-forensic@${domain}`}
                        className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5 pt-2 border-t border-slate-200/70 dark:border-slate-800">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                        Generated / Raw DMARC TXT Record (<span className="font-mono">_dmarc.{domain}</span>)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('dmarc', dmarcRecord, 'DMARC record')}
                        className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                      >
                        {copiedId === 'dmarc' ? <Check size={12} /> : <Copy size={12} />}
                        <span>Copy TXT</span>
                      </button>
                    </div>
                    <textarea
                      rows={3}
                      data-testid="record-sim-dmarc-textarea"
                      value={dmarcRecord}
                      onChange={(e) => setDmarcRecord(e.target.value)}
                      className="w-full p-2.5 ui-radius-sm font-mono text-xs bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
              )}
            </div>

            {/* DNS Zone Publish Export */}
            {validation && (
              <div className="ui-surface-card p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <FileText size={14} className="ui-accent-text" />
                    <span>Ready-to-Publish DNS Zone Export (BIND / Cloudflare / Route 53)</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleCopy('zone', validation.dnsZoneExport, 'DNS Zone export')}
                      className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-[11px] inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      {copiedId === 'zone' ? <Check size={12} /> : <Copy size={12} />}
                      <span>Copy Zone</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadFile(`${domain}-email-auth-zone.txt`, validation.dnsZoneExport)}
                      className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-[11px] inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Download size={12} />
                      <span>Download .txt</span>
                    </button>
                  </div>
                </div>
                <pre className="p-3 ui-radius-sm bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto leading-relaxed">
                  {validation.dnsZoneExport}
                </pre>
              </div>
            )}
          </div>

          {/* Right 5 Cols: Real-Time RFC Validation Findings */}
          <div className="xl:col-span-5 ui-surface-card p-5 space-y-3 h-fit">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <ShieldCheck size={14} className="ui-accent-text" />
                <span>Live RFC 7208 / 6376 / 7489 Validation Findings</span>
              </h4>
              <button
                type="button"
                onClick={() => runLiveValidation()}
                className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1"
              >
                <RefreshCw size={12} className={validating ? 'animate-spin' : ''} />
                <span>Re-check</span>
              </button>
            </div>

            {!validation ? (
              <div className="py-10 text-center text-xs text-slate-500">Validating draft records…</div>
            ) : (
              <div className="space-y-2 max-h-[640px] overflow-y-auto pr-1">
                {validation.findings.map((f) => (
                  <div
                    key={f.id}
                    className={clsx('p-3 ui-radius-sm border text-xs space-y-1', findingSeverityClasses(f.severity))}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold flex items-center gap-1.5">
                        {f.severity === 'pass' ? (
                          <CheckCircle2 size={13} />
                        ) : f.severity === 'critical' || f.severity === 'high' ? (
                          <XCircle size={13} />
                        ) : f.severity === 'medium' ? (
                          <AlertTriangle size={13} />
                        ) : (
                          <Info size={13} />
                        )}
                        <span>{f.title}</span>
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-black/10 dark:bg-white/10 font-mono text-[10px] uppercase">
                        {f.protocol}
                      </span>
                    </div>
                    <p className="text-[11px] opacity-90 leading-relaxed">{f.detail}</p>
                    {f.remediation && (
                      <div className="text-[11px] font-medium pt-1 border-t border-current/15">
                        Fix: {f.remediation}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 2: INTERACTIVE MESSAGE AUTHENTICATION SIMULATOR              */}
      {/* ===================================================================== */}
      {subView === 'simulator' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 5 Cols: Craft Message Scenario */}
          <div className="xl:col-span-5 ui-surface-card p-5 space-y-4 text-xs">
            <div className="space-y-2">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                1-Click Attack &amp; Legitimate Delivery Presets
              </div>
              <div className="flex flex-wrap gap-1.5">
                {[
                  { id: 'authorized', label: '✓ Authorized Sender' },
                  { id: 'ceo_spoof', label: '✗ CEO Spoof Attack' },
                  { id: 'forwarder', label: '↻ Mailing List Forward' },
                  { id: 'unaligned_bec', label: '✗ Unaligned BEC Relay' },
                  { id: 'dkim_tamper', label: '✗ DKIM Body Tamper' },
                  { id: 'subdomain_spoof', label: '✗ Subdomain Spoof' },
                ].map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => applySimPreset(p.id)}
                    className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium transition-colors"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-3 pt-3 border-t border-slate-200/70 dark:border-slate-800">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Visible Header From (RFC 5322.From)</label>
                <input
                  type="text"
                  value={simHeaderFrom}
                  onChange={(e) => setSimHeaderFrom(e.target.value)}
                  className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Envelope Mail-From (RFC 5321.MailFrom)</label>
                <input
                  type="text"
                  value={simEnvelopeFrom}
                  onChange={(e) => setSimEnvelopeFrom(e.target.value)}
                  className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Sending Server IPv4</label>
                <input
                  type="text"
                  value={simSendingIp}
                  onChange={(e) => setSimSendingIp(e.target.value)}
                  className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>

              <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-2.5">
                <label className="inline-flex items-center gap-2 font-semibold cursor-pointer">
                  <input
                    type="checkbox"
                    checked={simDkimSigned}
                    onChange={(e) => setSimDkimSigned(e.target.checked)}
                  />
                  <span>Message includes DKIM-Signature header</span>
                </label>

                {simDkimSigned && (
                  <div className="space-y-2.5 pl-1">
                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <label className="block text-[10px] text-slate-500 mb-1">DKIM d= Domain</label>
                        <input
                          type="text"
                          value={simDkimDomain}
                          onChange={(e) => setSimDkimDomain(e.target.value)}
                          className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                        />
                      </div>
                      <div>
                        <label className="block text-[10px] text-slate-500 mb-1">DKIM s= Selector</label>
                        <input
                          type="text"
                          value={simDkimSelector}
                          onChange={(e) => setSimDkimSelector(e.target.value)}
                          className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                        />
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-4">
                      <label className="inline-flex items-center gap-1.5 cursor-pointer text-rose-600 dark:text-rose-400">
                        <input
                          type="checkbox"
                          checked={simBodyTampered}
                          onChange={(e) => setSimBodyTampered(e.target.checked)}
                        />
                        <span>Simulate body tampering</span>
                      </label>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer text-rose-600 dark:text-rose-400">
                        <input
                          type="checkbox"
                          checked={simKeyMismatch}
                          onChange={(e) => setSimKeyMismatch(e.target.checked)}
                        />
                        <span>Simulate key mismatch</span>
                      </label>
                    </div>
                  </div>
                )}
              </div>

              <button
                type="button"
                data-testid="record-sim-execute-single-btn"
                onClick={() => handleRunInteractiveSim()}
                disabled={simulating}
                className="w-full py-2.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-2 disabled:opacity-50"
              >
                {simulating ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
                <span>Simulate Receiver Gateway Verdict</span>
              </button>
            </div>
          </div>

          {/* Right 7 Cols: Live Decision Pipeline & RFC 8601 Auth-Results */}
          <div className="xl:col-span-7 ui-surface-card p-5 space-y-4">
            {!simResult ? (
              <div className="py-16 text-center space-y-2">
                <Send size={28} className="mx-auto text-slate-400" />
                <div className="text-sm font-semibold text-slate-700 dark:text-slate-200">
                  Run a Simulated Delivery to Trace SPF, DKIM &amp; DMARC Evaluation
                </div>
                <p className="text-xs text-slate-500 max-w-md mx-auto">
                  Select any preset on the left or configure custom Header From, Envelope From, Sending IP, and DKIM parameters to test your draft records before publishing.
                </p>
              </div>
            ) : (
              <>
                <div className="flex items-center justify-between flex-wrap gap-3 pb-3 border-b border-slate-200/70 dark:border-slate-800">
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-slate-500">Receiver Final Disposition</div>
                    <div className="text-base font-bold text-slate-900 dark:text-slate-100 mt-0.5">
                      {simResult.scenarioName}
                    </div>
                  </div>
                  <span
                    className={clsx(
                      'px-3.5 py-1.5 ui-radius-sm text-sm font-bold border',
                      simResult.dmarc.disposition === 'ACCEPT'
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                        : simResult.dmarc.disposition === 'QUARANTINE'
                          ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30'
                          : 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30'
                    )}
                  >
                    {simResult.dmarc.disposition}
                  </span>
                </div>

                {/* 3-Card Verdict Breakdown */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">SPF Check</span>
                      <span
                        className={clsx(
                          'font-mono font-bold uppercase text-[11px]',
                          simResult.spf.result === 'pass' ? 'text-emerald-500' : 'text-rose-500'
                        )}
                      >
                        {simResult.spf.result}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Alignment ({simResult.spf.alignmentMode}):{' '}
                      <span className={simResult.spf.aligned ? 'text-emerald-500 font-semibold' : 'text-rose-500 font-semibold'}>
                        {simResult.spf.aligned ? 'ALIGNED' : 'FAILED'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">{simResult.spf.reason}</div>
                  </div>

                  <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">DKIM Check</span>
                      <span
                        className={clsx(
                          'font-mono font-bold uppercase text-[11px]',
                          simResult.dkim.result === 'pass' ? 'text-emerald-500' : 'text-rose-500'
                        )}
                      >
                        {simResult.dkim.result}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Alignment ({simResult.dkim.alignmentMode}):{' '}
                      <span className={simResult.dkim.aligned ? 'text-emerald-500 font-semibold' : 'text-rose-500 font-semibold'}>
                        {simResult.dkim.aligned ? 'ALIGNED' : 'FAILED'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">{simResult.dkim.reason}</div>
                  </div>

                  <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">DMARC Policy</span>
                      <span
                        className={clsx(
                          'font-mono font-bold uppercase text-[11px]',
                          simResult.dmarc.result === 'pass' ? 'text-emerald-500' : 'text-rose-500'
                        )}
                      >
                        {simResult.dmarc.result}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Scope: <span className="font-mono">{simResult.dmarc.appliedScope}</span> · p={simResult.dmarc.effectivePolicy} ({simResult.dmarc.pctCoverage}%)
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">{simResult.dmarc.reason}</div>
                  </div>
                </div>

                {/* Step-by-Step Pipeline */}
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">Evaluation Trace</div>
                  {simResult.steps.map((step, idx) => (
                    <div
                      key={`${step.stage}-${idx}`}
                      className="p-2.5 ui-radius-sm border border-slate-200/70 dark:border-slate-800 flex items-start gap-2.5 text-xs"
                    >
                      {step.status === 'pass' ? (
                        <CheckCircle2 size={15} className="text-emerald-500 shrink-0 mt-0.5" />
                      ) : step.status === 'warn' ? (
                        <AlertTriangle size={15} className="text-amber-500 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle size={15} className="text-rose-500 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <span className="font-semibold mr-1.5">{step.stage}:</span>
                        <span className="text-slate-600 dark:text-slate-300">{step.message}</span>
                      </div>
                    </div>
                  ))}
                </div>

                {/* RFC 8601 Authentication-Results Header */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      Simulated RFC 8601 Authentication-Results Header
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('auth-hdr', simResult.authenticationResultsHeader, 'Authentication-Results header')}
                      className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                    >
                      {copiedId === 'auth-hdr' ? <Check size={12} /> : <Copy size={12} />}
                      <span>Copy Header</span>
                    </button>
                  </div>
                  <pre className="p-3 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[11px] overflow-x-auto">
                    {simResult.authenticationResultsHeader}
                  </pre>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 3: AUTOMATED TEST REPORTS & PERSISTENT HISTORY               */}
      {/* ===================================================================== */}
      {subView === 'reports' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 4 Cols: Saved Automated Reports History */}
          <div className="xl:col-span-4 ui-surface-card p-4 space-y-3 h-fit">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Saved Automated Test Reports ({reportsList.length})
              </h4>
              <button
                type="button"
                onClick={fetchReportsList}
                className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1"
              >
                <RefreshCw size={12} className={loadingReports ? 'animate-spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>

            {reportsList.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-500 space-y-2">
                <p>No automated test reports generated yet.</p>
                <button
                  type="button"
                  onClick={handleRunAutomatedReport}
                  disabled={runningReport}
                  className="px-3 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5"
                >
                  <Play size={12} />
                  <span>Generate First Report</span>
                </button>
              </div>
            ) : (
              <div className="space-y-2 max-h-[620px] overflow-y-auto pr-1">
                {reportsList.map((r) => {
                  const selected = activeReport?.id === r.id;
                  return (
                    <div
                      key={r.id}
                      onClick={() => handleLoadSavedReport(r.id)}
                      className={clsx(
                        'p-3 ui-radius-sm border cursor-pointer transition-colors space-y-1.5',
                        selected
                          ? 'ui-accent-soft border-blue-500/40'
                          : 'border-slate-200/80 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-900/50'
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {r.domain}
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded text-[10px] font-bold border',
                              gradeBadgeClasses(r.overallGrade)
                            )}
                          >
                            {r.overallGrade}
                          </span>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteSavedReport(r.id);
                            }}
                            className="text-slate-400 hover:text-rose-500 p-0.5"
                            aria-label="Delete report"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>
                      <div className="flex items-center justify-between text-[11px] text-slate-500">
                        <span>
                          {r.passedScenarios}/{r.totalScenarios} passed ({r.passRate}%)
                        </span>
                        {r.bypasses > 0 ? (
                          <span className="text-rose-500 font-semibold">{r.bypasses} bypass</span>
                        ) : (
                          <span className="text-emerald-500 font-semibold">0 bypasses</span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {new Date(r.createdAt).toLocaleString()} · Selector: {r.dkimSelector}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Right 8 Cols: Active Report Viewer */}
          <div className="xl:col-span-8 space-y-4">
            {!activeReport ? (
              <div className="ui-surface-card p-12 text-center space-y-3">
                <ClipboardCheck size={30} className="mx-auto text-slate-400" />
                <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                  Select a Saved Report or Run a New 10-Scenario Automated Validation Battery
                </div>
                <p className="text-xs text-slate-500 max-w-lg mx-auto">
                  Automated reports test positive legitimate senders, forwarding resilience, direct spoofing, subdomain impersonation, unaligned BEC relays, DKIM body tampering, SPF lookup limits, and DMARC rollout coverage.
                </p>
                <button
                  type="button"
                  onClick={handleRunAutomatedReport}
                  disabled={runningReport}
                  className="px-4 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {runningReport ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                  <span>Run Automated Test Report Now</span>
                </button>
              </div>
            ) : (
              <>
                {/* Report Header & Export Bar */}
                <div className="ui-surface-card p-5 space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span
                          className={clsx(
                            'px-2.5 py-0.5 ui-radius-sm text-sm font-bold border',
                            gradeBadgeClasses(activeReport.overallGrade)
                          )}
                        >
                          Grade {activeReport.overallGrade}
                        </span>
                        <h4 className="text-base font-bold text-slate-900 dark:text-slate-100 font-mono">
                          {activeReport.domain}
                        </h4>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        Report <span className="font-mono">{activeReport.id}</span> · Generated{' '}
                        {new Date(activeReport.createdAt).toLocaleString()} ({activeReport.durationMs}ms)
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <button
                        type="button"
                        onClick={() => exportReportAsMarkdown(activeReport)}
                        className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5"
                      >
                        <Download size={13} />
                        <span>Export Markdown</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          downloadFile(
                            `auth-test-report-${activeReport.domain}-${activeReport.id}.json`,
                            JSON.stringify(activeReport, null, 2),
                            'application/json'
                          )
                        }
                        className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5"
                      >
                        <Download size={13} />
                        <span>Export JSON</span>
                      </button>
                      {activeReport.eventLogRunId && onInspectRunLogs && (
                        <button
                          type="button"
                          onClick={() => onInspectRunLogs(activeReport.eventLogRunId!)}
                          className="px-2.5 py-1.5 ui-radius-sm ui-accent-soft font-semibold inline-flex items-center gap-1.5"
                        >
                          <FileText size={13} />
                          <span>View in Event Logs (+/-)</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Confusion Matrix / Scorecard */}
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                    <div className="p-3 ui-radius-sm bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                      <div className="text-[10px] uppercase text-slate-500">Readiness</div>
                      <div className="text-lg font-bold text-slate-900 dark:text-slate-100">
                        {activeReport.readinessScore}/100
                      </div>
                    </div>
                    <div className="p-3 ui-radius-sm bg-slate-50 dark:bg-slate-900/50 border border-slate-200/70 dark:border-slate-800">
                      <div className="text-[10px] uppercase text-slate-500">Pass Rate</div>
                      <div className="text-lg font-bold text-slate-900 dark:text-slate-100">
                        {activeReport.passRate}%
                      </div>
                    </div>
                    <div className="p-3 ui-radius-sm bg-emerald-500/5 border border-emerald-500/20">
                      <div className="text-[10px] uppercase text-emerald-600 dark:text-emerald-400">Attacks Blocked (TP)</div>
                      <div className="text-lg font-bold text-emerald-700 dark:text-emerald-300">
                        {activeReport.negativeBlocked}
                      </div>
                    </div>
                    <div className="p-3 ui-radius-sm bg-emerald-500/5 border border-emerald-500/20">
                      <div className="text-[10px] uppercase text-emerald-600 dark:text-emerald-400">Legit Allowed (TN)</div>
                      <div className="text-lg font-bold text-emerald-700 dark:text-emerald-300">
                        {activeReport.positivePassed}
                      </div>
                    </div>
                    <div
                      className={clsx(
                        'p-3 ui-radius-sm border',
                        activeReport.bypasses + activeReport.falsePositives > 0
                          ? 'bg-rose-500/10 border-rose-500/30'
                          : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200/70 dark:border-slate-800'
                      )}
                    >
                      <div className="text-[10px] uppercase text-slate-500">Bypasses / FP</div>
                      <div
                        className={clsx(
                          'text-lg font-bold',
                          activeReport.bypasses + activeReport.falsePositives > 0
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        )}
                      >
                        {activeReport.bypasses} / {activeReport.falsePositives}
                      </div>
                    </div>
                  </div>
                </div>

                {/* 10-Scenario Automated Test Matrix */}
                <div className="ui-surface-card overflow-hidden">
                  <div className="px-5 py-3 border-b border-slate-200/70 dark:border-slate-800 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Automated Test Suite Scenarios ({activeReport.passedScenarios}/{activeReport.totalScenarios} Passed)
                    </span>
                    <span className="text-[11px] text-slate-500">Click any scenario for RFC 8601 header trace</span>
                  </div>
                  <div className="divide-y divide-slate-200/70 dark:divide-slate-800/80">
                    {activeReport.scenarios.map((sc) => {
                      const expanded = expandedScenarioId === sc.id;
                      return (
                        <div key={sc.id} className="text-xs">
                          <div
                            onClick={() => setExpandedScenarioId(expanded ? null : sc.id)}
                            className="px-5 py-3 flex items-center justify-between gap-3 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-900/40 transition-colors"
                          >
                            <div className="flex items-start gap-2.5 min-w-0">
                              {expanded ? (
                                <ChevronDown size={14} className="mt-0.5 text-slate-400 shrink-0" />
                              ) : (
                                <ChevronRight size={14} className="mt-0.5 text-slate-400 shrink-0" />
                              )}
                              {sc.passed ? (
                                <CheckCircle2 size={15} className="text-emerald-500 mt-0.5 shrink-0" />
                              ) : (
                                <XCircle size={15} className="text-rose-500 mt-0.5 shrink-0" />
                              )}
                              <div className="min-w-0">
                                <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                                  {sc.name}
                                </div>
                                <div className="text-[11px] text-slate-500 mt-0.5">{sc.summary}</div>
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <span
                                className={clsx(
                                  'px-2 py-0.5 rounded font-mono text-[10px] font-semibold',
                                  sc.polarity === 'positive'
                                    ? 'bg-sky-500/10 text-sky-600 dark:text-sky-300'
                                    : 'bg-purple-500/10 text-purple-600 dark:text-purple-300'
                                )}
                              >
                                {sc.polarity === 'positive' ? '+ POS' : '- NEG'}
                              </span>
                              <span
                                className={clsx(
                                  'px-2 py-0.5 rounded font-mono text-[10px] font-bold',
                                  sc.passed
                                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                    : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                )}
                              >
                                {sc.actualDisposition}
                              </span>
                            </div>
                          </div>

                          {expanded && (
                            <div className="px-10 pb-4 pt-1 space-y-2.5 bg-slate-50/70 dark:bg-slate-950/40">
                              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                                <div>Header From: {sc.simulation.headerFrom}</div>
                                <div>Envelope From: {sc.simulation.envelopeFrom}</div>
                                <div>Sending IP: {sc.simulation.sendingIp}</div>
                              </div>
                              <pre className="p-2.5 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[10px] overflow-x-auto">
                                {sc.simulation.authenticationResultsHeader}
                              </pre>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Remediation Action Plan */}
                <div className="ui-surface-card p-5 space-y-3">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                      <Wrench size={14} className="ui-accent-text" />
                      <span>Prioritized Remediation Action Plan ({activeReport.recommendations.length})</span>
                    </h4>
                    <button
                      type="button"
                      onClick={() =>
                        handleApplyRecommendedHardening(activeReport.validation.recommendedHardenedRecords)
                      }
                      className="px-3 py-1.5 ui-radius-sm bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors"
                    >
                      <Sparkles size={12} />
                      <span>Apply Recommended Hardening to Studio</span>
                    </button>
                  </div>

                  {activeReport.recommendations.length === 0 ? (
                    <div className="p-3 ui-radius-sm bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                      <ShieldCheck size={15} />
                      <span>All 10 authentication scenarios and RFC checks passed — records are production hardened!</span>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {activeReport.recommendations.map((rec, i) => (
                        <div
                          key={`${rec.protocol}-${i}`}
                          className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 text-xs space-y-1"
                        >
                          <div className="flex items-center gap-2">
                            <span
                              className={clsx(
                                'px-1.5 py-0.5 rounded text-[10px] font-bold uppercase',
                                rec.priority === 'Critical'
                                  ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                                  : rec.priority === 'High'
                                    ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                                    : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                              )}
                            >
                              {rec.priority}
                            </span>
                            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800">
                              {rec.protocol}
                            </span>
                            <span className="font-semibold text-slate-900 dark:text-slate-100">{rec.title}</span>
                          </div>
                          <p className="text-[11px] text-slate-600 dark:text-slate-400">{rec.action}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 4: BULK DOMAIN TESTING SUITE                                 */}
      {/* ===================================================================== */}
      {subView === 'bulk' && (
        <SmtpAuthBulkTestPanel
          studioDomain={domain}
          studioSelector={dkimSelector}
          studioSpfRecord={spfRecord}
          studioDkimRecord={dkimRecord}
          studioDmarcRecord={dmarcRecord}
          onLoadDomainIntoStudio={(payload) => {
            setDomain(payload.domain);
            setDkimSelector(payload.selector);
            setSpfRecord(payload.spfRecord);
            setDkimRecord(payload.dkimRecord);
            setDmarcRecord(payload.dmarcRecord);
            setSimHeaderFrom(`ceo@${payload.domain}`);
            setSimEnvelopeFrom(`bounce@${payload.domain}`);
            setSimDkimDomain(payload.domain);
            setSimDkimSelector(payload.selector);
            setSubView('studio');
            toast(`Loaded ${payload.domain} records into Studio`, 'success');
          }}
          onInspectWildcardDomain={(dom) => {
            setWildcardAutoProbeDomain(dom);
            setSubView('wildcard');
          }}
          onInspectRunLogs={onInspectRunLogs}
        />
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 5: WILDCARD RECORD VERIFICATION                              */}
      {/* ===================================================================== */}
      {subView === 'wildcard' && (
        <SmtpAuthWildcardPanel
          studioDomain={domain}
          studioSelector={dkimSelector}
          studioSpfRecord={spfRecord}
          studioDkimRecord={dkimRecord}
          studioDmarcRecord={dmarcRecord}
          autoProbeDomain={wildcardAutoProbeDomain}
          onClearAutoProbe={() => setWildcardAutoProbeDomain(null)}
        />
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 6: GLOBAL DNS PROPAGATION MAP & LATENCY BENCHMARK            */}
      {/* ===================================================================== */}
      {subView === 'propagation' && (
        <SmtpAuthPropagationMapPanel
          studioDomain={domain}
          studioSelector={dkimSelector}
          studioSpfRecord={spfRecord}
          studioDkimRecord={dkimRecord}
          studioDmarcRecord={dmarcRecord}
        />
      )}
    </div>
  );
}
