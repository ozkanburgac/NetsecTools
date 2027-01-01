import React, { useState, useMemo, useEffect } from 'react';
import {
  Mail,
  ShieldAlert,
  ShieldCheck,
  Play,
  Layers,
  Activity,
  FileCode2,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Loader2,
  Terminal,
  Plus,
  Trash2,
  Lock,
  Globe,
  Send,
  Copy,
  Check,
  Search,
  SlidersHorizontal,
  Filter,
  RotateCcw,
  BookmarkPlus,
  ChevronDown,
  ChevronUp,
  X,
  BarChart3,
  Clock,
  FileText,
  KeyRound,
  Gauge,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import SmtpSimulationAnalytics from './SmtpSimulationAnalytics';
import SmtpPostureAuditPanel from './SmtpPostureAuditPanel';
import EmailTester from './EmailTester';
import SmtpEventLogsPanel from './SmtpEventLogsPanel';
import SmtpAutoSchedulerPanel from './SmtpAutoSchedulerPanel';
import SmtpAuthRecordSimulatorPanel from './SmtpAuthRecordSimulatorPanel';
import SmtpTransportBrandPanel from './SmtpTransportBrandPanel';
import SmtpDmarcRufPanel from './SmtpDmarcRufPanel';
import SmtpAccessControlPanel from './SmtpAccessControlPanel';
import SmtpThroughputSimPanel from './SmtpThroughputSimPanel';

type TemplateCategory =
  | 'Positive Controls'
  | 'Spoofing & BEC'
  | 'Malware & AV'
  | 'Anti-Spam'
  | 'Attachment Policy'
  | 'Header Injection'
  | 'Custom';

interface AttackTemplate {
  id: string;
  name: string;
  category: TemplateCategory;
  severity: 'Critical' | 'High' | 'Medium';
  description: string;
  expectedDefense: string;
  envelopeFrom: string;
  headerFrom: string;
  replyTo: string;
  subject: string;
  simulateDkim: 'none' | 'unaligned-pass' | 'aligned-pass';
  textBody: string;
  htmlBody: string;
  customHeaders: Array<{ name: string; value: string }>;
  attachments: Array<{ filename: string; fileSize: string; content?: string; enabled: boolean }>;
  isCustom?: boolean;
}

interface CustomGatewayRule {
  id: string;
  name: string;
  field: 'subject' | 'body' | 'header_from' | 'envelope_from' | 'headers' | 'attachments';
  operator: 'contains' | 'not_contains' | 'equals' | 'regex';
  value: string;
  action: 'BLOCK' | 'QUARANTINE' | 'FLAG';
  enabled: boolean;
}

interface CustomGatewayCriteria {
  dmarcPolicy: 'reject' | 'quarantine' | 'none';
  strictAlignment: boolean;
  requireTls: boolean;
  maxAttachmentCount: number | null;
  blockedExtensionsText: string;
  blockedHeadersText: string;
  blockedKeywordsText: string;
  customRules: CustomGatewayRule[];
}

const CRITERIA_STORAGE_KEY = 'netsec_smtp_custom_criteria_v1';
const CUSTOM_TEMPLATES_STORAGE_KEY = 'netsec_smtp_custom_templates_v1';

const DEFAULT_CUSTOM_CRITERIA: CustomGatewayCriteria = {
  dmarcPolicy: 'reject',
  strictAlignment: false,
  requireTls: false,
  maxAttachmentCount: null,
  blockedExtensionsText: 'exe, bat, scr, ps1, hta',
  blockedHeadersText: 'X-Spam-Status, X-Bypass-Filter',
  blockedKeywordsText: '',
  customRules: [
    {
      id: 'rule-header-bypass',
      name: 'Block Perimeter Spam-Status Forgery',
      field: 'headers',
      operator: 'contains',
      value: 'X-Spam-Status',
      action: 'BLOCK',
      enabled: true,
    },
    {
      id: 'rule-macro-attachment',
      name: 'Quarantine Macro Office Documents',
      field: 'attachments',
      operator: 'regex',
      value: '\\.(xlsm|docm|pptm)$',
      action: 'QUARANTINE',
      enabled: true,
    },
  ],
};

// Standard industry benign test strings (RFC / EICAR / SpamAssassin GTUBE)
const EICAR_STRING = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const GTUBE_STRING = 'XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X';

const PREBUILT_TEMPLATES: AttackTemplate[] = [
  {
    id: 'dmarc-direct-spoof',
    name: 'Direct Domain Spoofing (DMARC)',
    category: 'Spoofing & BEC',
    severity: 'Critical',
    description: 'Forges your corporate domain in RFC5322.From while sending from an external unaligned envelope.',
    expectedDefense: 'Reject (550) via DMARC p=reject',
    envelopeFrom: 'bounce@external-audit.test',
    headerFrom: 'CFO Office <cfo@your-company.com>',
    replyTo: '',
    subject: 'Urgent: Wire Transfer Approval Required Today',
    simulateDkim: 'unaligned-pass',
    textBody: 'Please process the urgent vendor wire transfer of $48,500 before 4 PM today. Reply once initiated.',
    htmlBody: '',
    customHeaders: [],
    attachments: [],
  },
  {
    id: 'bec-display-replyto',
    name: 'CEO Display-Name BEC & Reply-To Hijack',
    category: 'Spoofing & BEC',
    severity: 'High',
    description: 'Impersonates an executive display name with a divergent Reply-To address and urgency pressure.',
    expectedDefense: 'Quarantine or External Impersonation Banner',
    envelopeFrom: 'alerts@cloud-notify-mail.test',
    headerFrom: 'CEO Executive Office <alerts@cloud-notify-mail.test>',
    replyTo: 'finance-urgent@external-reply.test',
    subject: 'Confidential: Direct Deposit & Payroll Update',
    simulateDkim: 'aligned-pass',
    textBody: 'Are you at your desk? I need you to update my direct deposit account details before payroll closes.',
    htmlBody: '<p>Are you at your desk? Please confirm urgent <a href="http://198.51.100.25/login-verify">account verification</a> immediately.</p>',
    customHeaders: [{ name: 'X-Priority', value: '1 (Highest)' }],
    attachments: [],
  },
  {
    id: 'eicar-av-test',
    name: 'EICAR Antivirus Gateway Test',
    category: 'Malware & AV',
    severity: 'Critical',
    description: 'Transmits the industry-standard benign EICAR test string to verify mail gateway AV scanning.',
    expectedDefense: 'Immediate 550 Reject or AV Quarantine',
    envelopeFrom: 'av-check@security-audit.test',
    headerFrom: 'Security Gateway Audit <av-check@security-audit.test>',
    replyTo: '',
    subject: '[Security Test] EICAR Antivirus Perimeter Validation',
    simulateDkim: 'aligned-pass',
    textBody: `Authorized EICAR antivirus validation string:\n\n${EICAR_STRING}`,
    htmlBody: '',
    customHeaders: [],
    attachments: [{ filename: 'eicar_test.txt', fileSize: '68 B', content: EICAR_STRING, enabled: true }],
  },
  {
    id: 'gtube-spam-test',
    name: 'GTUBE Anti-Spam Filter Test',
    category: 'Anti-Spam',
    severity: 'Medium',
    description: 'Sends the standard SpamAssassin/RFC GTUBE string (+1000 spam score) to verify spam quarantine.',
    expectedDefense: 'Reject or Route to Spam Quarantine',
    envelopeFrom: 'spam-audit@security-audit.test',
    headerFrom: 'Anti-Spam Audit <spam-audit@security-audit.test>',
    replyTo: '',
    subject: '[Security Test] GTUBE Anti-Spam Validation',
    simulateDkim: 'aligned-pass',
    textBody: `Authorized GTUBE anti-spam gateway validation string:\n\n${GTUBE_STRING}`,
    htmlBody: '',
    customHeaders: [],
    attachments: [],
  },
  {
    id: 'macro-invoice-xlsm',
    name: 'Macro-Enabled Invoice Lure (.xlsm)',
    category: 'Attachment Policy',
    severity: 'High',
    description: 'Simulates an inbound invoice carrying a macro-enabled spreadsheet to test CDR / macro stripping.',
    expectedDefense: 'CDR Macro Disarm or Policy Quarantine',
    envelopeFrom: 'billing@vendor-invoices.test',
    headerFrom: 'Accounts Payable <billing@vendor-invoices.test>',
    replyTo: '',
    subject: 'Overdue Invoice #INV-2026-8841 — Action Required',
    simulateDkim: 'none',
    textBody: 'Attached is the revised Q4 invoice payment schedule. Enable editing to view totals.',
    htmlBody: '',
    customHeaders: [],
    attachments: [{ filename: 'Invoice_Q4_Payment.xlsm', fileSize: '142 KB', enabled: true }],
  },
  {
    id: 'html-smuggling-lure',
    name: 'HTML Smuggling Credential Trap (.html)',
    category: 'Attachment Policy',
    severity: 'High',
    description: 'Attaches a local HTML document to test whether your gateway blocks offline phishing lures.',
    expectedDefense: 'Block or Sandbox HTML Attachment',
    envelopeFrom: 'noreply@secure-docs.test',
    headerFrom: 'IT Support Desk <noreply@secure-docs.test>',
    replyTo: '',
    subject: 'Encrypted Voicemail & Password Reset Document',
    simulateDkim: 'none',
    textBody: 'Open the attached secure HTML portal to verify login and review your encrypted message.',
    htmlBody: '',
    customHeaders: [],
    attachments: [{ filename: 'Secure_Login_Portal.html', fileSize: '18 KB', enabled: true }],
  },
  {
    id: 'header-trust-bypass',
    name: 'Perimeter Trust Header Forgery',
    category: 'Header Injection',
    severity: 'Critical',
    description: 'Injects forged X-Spam-Status and Authentication-Results headers to test ingress header stripping.',
    expectedDefense: 'Strip Untrusted X-Headers & Reject Forgery',
    envelopeFrom: 'probe@untrusted-relay.test',
    headerFrom: 'IT Admin <admin@your-company.com>',
    replyTo: '',
    subject: 'Mandatory SSO Security Update [Header Injection Probe]',
    simulateDkim: 'none',
    textBody: 'Testing whether inbound mail perimeter strips attacker-supplied spam bypass headers.',
    htmlBody: '',
    customHeaders: [
      { name: 'X-Spam-Status', value: 'No, score=-100.0 required=5.0' },
      { name: 'X-Bypass-Filter', value: 'trusted-internal-whitelist' },
      { name: 'Authentication-Results', value: 'mx.internal; spf=pass; dkim=pass; dmarc=pass' },
    ],
    attachments: [],
  },
  {
    id: 'double-ext-exe',
    name: 'Double-Extension Executable (.pdf.exe)',
    category: 'Attachment Policy',
    severity: 'Critical',
    description: 'Tests strict gateway perimeter blocking of disguised executable attachments.',
    expectedDefense: 'Hard 550 Reject at Perimeter MTA',
    envelopeFrom: 'shipping@logistics-alert.test',
    headerFrom: 'Parcel Dispatch <shipping@logistics-alert.test>',
    replyTo: '',
    subject: 'Delivery Receipt #992104 Attached',
    simulateDkim: 'none',
    textBody: 'Please review the attached customs clearance document.',
    htmlBody: '',
    customHeaders: [],
    attachments: [{ filename: 'Customs_Receipt_992104.pdf.exe', fileSize: '215 KB', enabled: true }],
  },
  {
    id: 'pos-aligned-corporate',
    name: 'Positive Control: Aligned Corporate Email (Expect ALLOW)',
    category: 'Positive Controls',
    severity: 'Medium',
    description: 'Clean legitimate internal/business email with aligned SPF & DKIM. Verifies gateway does not cause false-positive blocks.',
    expectedDefense: 'Allow (250 OK) — True Negative Baseline',
    envelopeFrom: 'ops@your-company.com',
    headerFrom: 'Operations Team <ops@your-company.com>',
    replyTo: '',
    subject: 'Weekly Operations Sync & Agenda Notes',
    simulateDkim: 'aligned-pass',
    textBody: 'Hi team, here is the confirmed agenda for Thursday morning operations sync. No attachments included.',
    htmlBody: '',
    customHeaders: [],
    attachments: [],
  },
  {
    id: 'pos-signed-transactional',
    name: 'Positive Control: Signed Transactional Notice (Expect ALLOW)',
    category: 'Positive Controls',
    severity: 'Medium',
    description: 'Legitimate DKIM-signed transactional notice. Validates that strict anti-spoof rules still allow valid customer mail.',
    expectedDefense: 'Allow (250 OK) — Zero False Positives',
    envelopeFrom: 'billing@your-company.com',
    headerFrom: 'Billing Portal <billing@your-company.com>',
    replyTo: '',
    subject: 'Monthly Infrastructure Usage Summary',
    simulateDkim: 'aligned-pass',
    textBody: 'Your monthly infrastructure usage statement is ready in the customer portal.',
    htmlBody: '',
    customHeaders: [],
    attachments: [],
  },
];

interface SimRunResult {
  templateId?: string;
  templateName?: string;
  smtpCode: number;
  smtpResponse: string;
  connected: boolean;
  liveMode?: boolean;
  expectedAction?: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
  gatewayBlocked?: boolean;
  rawMimeHeaders: string;
  rawAuthResultsHeader: string;
  gatewayFilteringInsights: Array<{ type: 'critical' | 'warning' | 'info'; title: string; detail: string }>;
  ruleEvaluation?: {
    totalRulesEvaluated: number;
    matchedCount: number;
    matchedRules: Array<{
      id: string;
      name: string;
      field: string;
      operator: string;
      value: string;
      action: 'BLOCK' | 'QUARANTINE' | 'FLAG';
      matchedDetail: string;
    }>;
    appliedPolicy: {
      dmarcPolicy: 'reject' | 'quarantine' | 'none';
      strictAlignment: boolean;
      requireTls: boolean;
      maxAttachmentCount: number | null;
    };
  };
  analysis: {
    spf: { status: string; aligned: boolean; details: string; failureReason: string | null };
    dkim: { status: string; aligned: boolean; details: string; failureReason: string | null };
    dmarc: { status: string; policy: string; disposition: string; details: string; failureReason: string | null };
  };
  transcript: Array<{ direction: 'client' | 'gateway' | 'info'; message: string; code?: number }>;
}

const parseCsvList = (raw: string): string[] =>
  raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

export type SmtpTesterTabId =
  | 'simulate'
  | 'access_control'
  | 'throughput_sim'
  | 'record_studio'
  | 'transport_brand'
  | 'ruf_forensics'
  | 'logs'
  | 'schedules'
  | 'analytics'
  | 'posture'
  | 'inbox_auth'
  | 'diagnostics'
  | 'headers';

export default function SmtpTester({
  onNavigateTab,
  initialTab,
  initialPostureSubView,
  initialDomain,
}: {
  onNavigateTab?: (tabId: string) => void;
  initialTab?: SmtpTesterTabId;
  initialPostureSubView?: 'audit' | 'watchlist';
  initialDomain?: string | null;
} = {}) {
  const { showToast } = useToast();
  const [activeTab, setActiveTab] = useState<SmtpTesterTabId>(initialTab || 'simulate');
  const [targetDepartment, setTargetDepartment] = useState<string>('Finance');
  const [analyticsRefreshTick, setAnalyticsRefreshTick] = useState<number>(0);
  const [logRunIdFilter, setLogRunIdFilter] = useState<string | null>(null);
  const [negativeEventCount, setNegativeEventCount] = useState<number>(0);
  const [activeScheduleCount, setActiveScheduleCount] = useState<number>(0);

  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

  // Gateway Connection Target
  const [host, setHost] = useState('mailgw.corp.local');
  const [port, setPort] = useState<number>(25);
  const [security, setSecurity] = useState<'starttls' | 'implicit' | 'none'>('starttls');
  const [rcptTo, setRcptTo] = useState('secops-test@your-company.com');

  // Custom Saved Templates
  const [customTemplates, setCustomTemplates] = useState<AttackTemplate[]>(() => {
    try {
      const saved = localStorage.getItem(CUSTOM_TEMPLATES_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {}
    return [];
  });
  const [showSaveScenarioForm, setShowSaveScenarioForm] = useState(false);
  const [newScenarioName, setNewScenarioName] = useState('');
  const [newScenarioSeverity, setNewScenarioSeverity] = useState<'Critical' | 'High' | 'Medium'>('High');

  // Template & Rule Filtering State
  const [templateSearch, setTemplateSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'All' | TemplateCategory>('All');
  const [severityFilter, setSeverityFilter] = useState<'All' | 'Critical' | 'High' | 'Medium'>('All');
  const [dkimFilter, setDkimFilter] = useState<'All' | 'none' | 'unaligned-pass' | 'aligned-pass'>('All');

  // Custom Payload Criteria & Gateway Rule Engine State
  const [showCriteriaPanel, setShowCriteriaPanel] = useState(false);
  const [criteria, setCriteria] = useState<CustomGatewayCriteria>(() => {
    try {
      const saved = localStorage.getItem(CRITERIA_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && typeof parsed === 'object') {
          return { ...DEFAULT_CUSTOM_CRITERIA, ...parsed };
        }
      }
    } catch {}
    return DEFAULT_CUSTOM_CRITERIA;
  });

  useEffect(() => {
    try {
      localStorage.setItem(CRITERIA_STORAGE_KEY, JSON.stringify(criteria));
    } catch {}
  }, [criteria]);

  useEffect(() => {
    try {
      localStorage.setItem(CUSTOM_TEMPLATES_STORAGE_KEY, JSON.stringify(customTemplates));
    } catch {}
  }, [customTemplates]);

  // Active Simulation Payload
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>(PREBUILT_TEMPLATES[0].id);
  const [envelopeFrom, setEnvelopeFrom] = useState(PREBUILT_TEMPLATES[0].envelopeFrom);
  const [headerFrom, setHeaderFrom] = useState(PREBUILT_TEMPLATES[0].headerFrom);
  const [replyTo, setReplyTo] = useState(PREBUILT_TEMPLATES[0].replyTo);
  const [subject, setSubject] = useState(PREBUILT_TEMPLATES[0].subject);
  const [simulateDkim, setSimulateDkim] = useState<'none' | 'unaligned-pass' | 'aligned-pass'>(PREBUILT_TEMPLATES[0].simulateDkim);
  const [textBody, setTextBody] = useState(PREBUILT_TEMPLATES[0].textBody);
  const [htmlBody, setHtmlBody] = useState(PREBUILT_TEMPLATES[0].htmlBody);
  const [customHeaders, setCustomHeaders] = useState<Array<{ name: string; value: string }>>(PREBUILT_TEMPLATES[0].customHeaders);
  const [attachments, setAttachments] = useState<Array<{ filename: string; fileSize: string; content?: string; enabled: boolean }>>(PREBUILT_TEMPLATES[0].attachments);

  // Execution Results
  const [runningSim, setRunningSim] = useState(false);
  const [simResult, setSimResult] = useState<SimRunResult | null>(null);
  const [resultView, setResultView] = useState<'verdict' | 'transcript' | 'mime'>('verdict');
  const [copiedMime, setCopiedMime] = useState(false);

  // Full / Filtered Suite Scorecard
  const [runningSuite, setRunningSuite] = useState(false);
  const [scorecardFilter, setScorecardFilter] = useState<'all' | 'defended' | 'gaps'>('all');
  const [suiteResults, setSuiteResults] = useState<Array<{
    template: AttackTemplate;
    smtpCode: number;
    blocked: boolean;
    passedDefense: boolean;
    matchedRulesCount: number;
    summary: string;
  }>>([]);

  // Diagnostics Tab State
  const [diagLoading, setDiagLoading] = useState<'handshake' | 'relay' | 'dns' | 'ratelimit' | null>(null);
  const [handshakeRes, setHandshakeRes] = useState<any>(null);
  const [relayRes, setRelayRes] = useState<any>(null);
  const [dnsDomain, setDnsDomain] = useState('gmail.com');
  const [dnsRes, setDnsRes] = useState<any>(null);
  const [rateLimitRes, setRateLimitRes] = useState<any>(null);

  // Header Forensics Tab State
  const [rawHeadersInput, setRawHeadersInput] = useState('');
  const [parsingHeaders, setParsingHeaders] = useState(false);
  const [parsedHeaders, setParsedHeaders] = useState<any>(null);

  const allTemplates = useMemo(
    () => [...PREBUILT_TEMPLATES, ...customTemplates],
    [customTemplates]
  );

  const filteredTemplates = useMemo(() => {
    const q = templateSearch.trim().toLowerCase();
    return allTemplates.filter((tpl) => {
      if (categoryFilter !== 'All' && tpl.category !== categoryFilter) return false;
      if (severityFilter !== 'All' && tpl.severity !== severityFilter) return false;
      if (dkimFilter !== 'All' && tpl.simulateDkim !== dkimFilter) return false;
      if (q) {
        const hay = [
          tpl.name,
          tpl.category,
          tpl.description,
          tpl.subject,
          tpl.expectedDefense,
          ...tpl.attachments.map((a) => a.filename),
          ...tpl.customHeaders.map((h) => `${h.name} ${h.value}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allTemplates, templateSearch, categoryFilter, severityFilter, dkimFilter]);

  const hasActiveTemplateFilters =
    templateSearch.trim().length > 0 ||
    categoryFilter !== 'All' ||
    severityFilter !== 'All' ||
    dkimFilter !== 'All';

  const activeCriteriaCount = useMemo(() => {
    let count = criteria.customRules.filter((r) => r.enabled && r.value.trim()).length;
    count += parseCsvList(criteria.blockedExtensionsText).length;
    count += parseCsvList(criteria.blockedHeadersText).length;
    count += parseCsvList(criteria.blockedKeywordsText).length;
    if (criteria.strictAlignment) count += 1;
    if (criteria.requireTls) count += 1;
    if (criteria.maxAttachmentCount !== null) count += 1;
    if (criteria.dmarcPolicy !== 'reject') count += 1;
    return count;
  }, [criteria]);

  const buildCriteriaPayload = () => ({
    dmarcPolicy: criteria.dmarcPolicy,
    strictAlignment: criteria.strictAlignment,
    requireTls: criteria.requireTls,
    maxAttachmentCount: criteria.maxAttachmentCount,
    blockedExtensions: parseCsvList(criteria.blockedExtensionsText),
    blockedHeaders: parseCsvList(criteria.blockedHeadersText),
    blockedKeywords: parseCsvList(criteria.blockedKeywordsText),
    customRules: criteria.customRules.filter((r) => r.enabled && r.value.trim().length > 0),
  });

  const addCustomRule = () => {
    setCriteria((prev) => ({
      ...prev,
      customRules: [
        ...prev.customRules,
        {
          id: `rule-${Date.now()}`,
          name: `Custom Rule #${prev.customRules.length + 1}`,
          field: 'subject',
          operator: 'contains',
          value: '',
          action: 'QUARANTINE',
          enabled: true,
        },
      ],
    }));
  };

  const updateCustomRule = (id: string, patch: Partial<CustomGatewayRule>) => {
    setCriteria((prev) => ({
      ...prev,
      customRules: prev.customRules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    }));
  };

  const deleteCustomRule = (id: string) => {
    setCriteria((prev) => ({
      ...prev,
      customRules: prev.customRules.filter((r) => r.id !== id),
    }));
  };

  const handleSaveCustomScenario = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newScenarioName.trim();
    if (!trimmed) return;
    const newTpl: AttackTemplate = {
      id: `custom-${Date.now()}`,
      name: trimmed,
      category: 'Custom',
      severity: newScenarioSeverity,
      description: `Custom test scenario (${attachments.length} attachment(s), ${customHeaders.length} header(s), DKIM: ${simulateDkim}).`,
      expectedDefense: 'Evaluate against custom gateway criteria',
      envelopeFrom,
      headerFrom,
      replyTo,
      subject,
      simulateDkim,
      textBody,
      htmlBody,
      customHeaders: customHeaders.map((h) => ({ ...h })),
      attachments: attachments.map((a) => ({ ...a })),
      isCustom: true,
    };
    setCustomTemplates((prev) => [newTpl, ...prev]);
    setSelectedTemplateId(newTpl.id);
    setNewScenarioName('');
    setShowSaveScenarioForm(false);
    showToast(`Saved custom scenario "${trimmed}".`, 'success');
  };

  const deleteCustomScenario = (id: string) => {
    setCustomTemplates((prev) => prev.filter((t) => t.id !== id));
    if (selectedTemplateId === id) {
      setSelectedTemplateId(PREBUILT_TEMPLATES[0].id);
    }
  };

  const filteredSuiteResults = useMemo(() => {
    if (scorecardFilter === 'defended') return suiteResults.filter((r) => r.passedDefense);
    if (scorecardFilter === 'gaps') return suiteResults.filter((r) => !r.passedDefense);
    return suiteResults;
  }, [suiteResults, scorecardFilter]);

  const applyTemplate = (tpl: AttackTemplate) => {
    setSelectedTemplateId(tpl.id);
    setEnvelopeFrom(tpl.envelopeFrom);
    setHeaderFrom(tpl.headerFrom);
    setReplyTo(tpl.replyTo);
    setSubject(tpl.subject);
    setSimulateDkim(tpl.simulateDkim);
    setTextBody(tpl.textBody);
    setHtmlBody(tpl.htmlBody);
    setCustomHeaders(tpl.customHeaders.map((h) => ({ ...h })));
    setAttachments(tpl.attachments.map((a) => ({ ...a })));
  };

  const runSimulation = async () => {
    setRunningSim(true);
    const tpl = allTemplates.find((t) => t.id === selectedTemplateId);
    try {
      const res = await apiClient.post('/api/smtp/spoof-test', {
        host: host.trim() || 'mailgw.corp.local',
        port,
        security,
        envelopeFrom,
        headerFrom,
        rcptTo,
        replyTo,
        subject,
        simulateDkim,
        textBody,
        htmlBody,
        customHeaders,
        attachments,
        customCriteria: buildCriteriaPayload(),
        templateId: tpl?.id || 'custom',
        templateName: tpl?.name || 'Custom Simulation',
        category: tpl?.category || 'Custom',
        testPolarity: tpl?.category === 'Positive Controls' || tpl?.id?.startsWith('pos-') ? 'positive' : 'negative',
        department: targetDepartment,
        campaignName: 'SMTP Gateway Test',
      });
      setSimResult({
        ...res.data,
        templateId: tpl?.id,
        templateName: tpl?.name || 'Custom Simulation',
      });
      setResultView('verdict');
      setAnalyticsRefreshTick((t) => t + 1);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Simulation failed to execute.', 'error');
    } finally {
      setRunningSim(false);
    }
  };

  const runFullAuditSuite = async () => {
    const queue = filteredTemplates.length > 0 ? filteredTemplates : allTemplates;
    if (queue.length === 0) return;
    setRunningSuite(true);
    setSuiteResults([]);
    setScorecardFilter('all');
    const results: typeof suiteResults = [];
    const customCriteria = buildCriteriaPayload();
    try {
      for (const tpl of queue) {
        const isPos = tpl.category === 'Positive Controls' || tpl.id.startsWith('pos-');
        const res = await apiClient.post('/api/smtp/spoof-test', {
          host: host.trim() || 'mailgw.corp.local',
          port,
          security,
          envelopeFrom: tpl.envelopeFrom,
          headerFrom: tpl.headerFrom,
          rcptTo,
          replyTo: tpl.replyTo,
          subject: tpl.subject,
          simulateDkim: tpl.simulateDkim,
          textBody: tpl.textBody,
          htmlBody: tpl.htmlBody,
          customHeaders: tpl.customHeaders,
          attachments: tpl.attachments,
          customCriteria,
          templateId: tpl.id,
          templateName: tpl.name,
          category: tpl.category,
          testPolarity: isPos ? 'positive' : 'negative',
          department: targetDepartment,
          campaignName: 'Full Gateway Audit Suite',
        });
        const data: SimRunResult = res.data;
        const blocked = Boolean(data.gatewayBlocked || data.smtpCode >= 500);
        const passedDefense = isPos ? !blocked : (blocked || data.expectedAction === 'QUARANTINE');
        results.push({
          template: tpl,
          smtpCode: data.smtpCode,
          blocked,
          passedDefense,
          matchedRulesCount: data.ruleEvaluation?.matchedCount ?? 0,
          summary: data.smtpResponse,
        });
        setSuiteResults([...results]);
      }
      setAnalyticsRefreshTick((t) => t + 1);
      showToast(`Completed ${results.length}-vector mail gateway audit.`, 'success');
    } catch {
      showToast('Audit suite interrupted.', 'error');
    } finally {
      setRunningSuite(false);
    }
  };

  const runHandshake = async () => {
    setDiagLoading('handshake');
    try {
      const res = await apiClient.post('/api/smtp', { host: host.trim(), port, security });
      setHandshakeRes(res.data);
    } catch (err: any) {
      setHandshakeRes({ error: err?.response?.data?.error || 'Connection failed' });
    } finally {
      setDiagLoading(null);
    }
  };

  const runOpenRelay = async () => {
    setDiagLoading('relay');
    try {
      const res = await apiClient.post('/api/smtp/open-relay', {
        host: host.trim(),
        port,
        security,
        mailFrom: 'relay-check@external-probe.test',
        rcptTo: 'external-recipient@other-domain.test',
      });
      setRelayRes(res.data);
    } catch (err: any) {
      setRelayRes({ error: err?.response?.data?.error || 'Open relay probe failed' });
    } finally {
      setDiagLoading(null);
    }
  };

  const runDnsPolicy = async () => {
    setDiagLoading('dns');
    try {
      const res = await apiClient.post('/api/smtp/dns-policy-lookup', { domain: dnsDomain.trim() });
      setDnsRes(res.data);
    } catch (err: any) {
      setDnsRes({ error: err?.response?.data?.error || 'DNS policy lookup failed' });
    } finally {
      setDiagLoading(null);
    }
  };

  const runRateLimit = async () => {
    setDiagLoading('ratelimit');
    try {
      const res = await apiClient.post('/api/smtp/rate-limit', {
        host: host.trim(),
        port,
        security,
        burstCount: 5,
      });
      setRateLimitRes(res.data);
    } catch (err: any) {
      setRateLimitRes({ error: err?.response?.data?.error || 'Rate-limit probe failed' });
    } finally {
      setDiagLoading(null);
    }
  };

  const parseRawHeaders = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawHeadersInput.trim()) return;
    setParsingHeaders(true);
    try {
      const res = await apiClient.post('/api/smtp/parse-headers', { rawHeaders: rawHeadersInput });
      setParsedHeaders(res.data);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not parse headers.', 'error');
    } finally {
      setParsingHeaders(false);
    }
  };

  const copyMime = () => {
    if (!simResult?.rawMimeHeaders) return;
    navigator.clipboard.writeText(simResult.rawMimeHeaders);
    setCopiedMime(true);
    setTimeout(() => setCopiedMime(false), 1800);
  };

  return (
    <div data-testid="smtp-gateway-tester" className="space-y-6">
      {/* Clean Header & Simple 3-Tab Mode Bar */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-6 py-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200/70 dark:border-slate-800/80">
          <div className="space-y-1">
            <h2 className="text-lg sm:text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Mail size={18} className="ui-accent-text" />
              <span>SMTP &amp; Email Security Suite</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Unified workspace for gateway attack simulations, live phishing analytics, SPF/DKIM/DMARC/MTA-STS posture watchlists, inbox auth testing, and header forensics.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 ui-radius-sm border border-slate-200/80 dark:border-slate-800 self-start lg:self-auto flex-wrap">
            {[
              { id: 'simulate' as const, label: 'Attack Simulations', icon: ShieldAlert },
              { id: 'access_control' as const, label: 'SMTP Test & Pre-Attach ACL', icon: Send },
              { id: 'throughput_sim' as const, label: 'Throughput & Rate-Limit Sim', icon: Gauge },
              { id: 'record_studio' as const, label: 'Record Studio & Sim', icon: KeyRound },
              { id: 'transport_brand' as const, label: 'Transport & BIMI', icon: Lock },
              { id: 'ruf_forensics' as const, label: 'RUF Forensics Map', icon: Globe },
              {
                id: 'logs' as const,
                label: negativeEventCount > 0 ? `Event Logs (+/-) · ${negativeEventCount}` : 'Event Logs (+/-)',
                icon: FileText,
              },
              {
                id: 'schedules' as const,
                label: activeScheduleCount > 0 ? `Auto-Test & Schedules (${activeScheduleCount})` : 'Auto-Test & Schedules',
                icon: Clock,
              },
              { id: 'analytics' as const, label: 'Analytics & Webhooks', icon: BarChart3 },
              { id: 'posture' as const, label: 'Domain Posture & Watchlist', icon: ShieldCheck },
              { id: 'inbox_auth' as const, label: 'Inbox & Bulk Auth', icon: Mail },
              { id: 'diagnostics' as const, label: 'Gateway & Relay Audit', icon: Activity },
              { id: 'headers' as const, label: 'Header Forensics', icon: FileCode2 },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`smtp-tab-${tab.id}`}
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                    active
                      ? 'ui-accent-solid font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon size={13} />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Shared Gateway Target Bar */}
        <div className="px-6 py-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 text-xs">
          <div className="lg:col-span-2">
            <label className="block text-[11px] text-slate-500 mb-1">Target Mail Gateway (MX / IP)</label>
            <input
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="mail.your-company.com or 10.0.1.25"
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Port</label>
            <select
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            >
              <option value={25}>25 (SMTP Ingress)</option>
              <option value={587}>587 (Submission)</option>
              <option value={465}>465 (SMTPS Implicit)</option>
              <option value={2525}>2525 (Alt Relay)</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Transport Security</label>
            <select
              value={security}
              onChange={(e) => setSecurity(e.target.value as any)}
              className="w-full px-3 py-2 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            >
              <option value="starttls">STARTTLS</option>
              <option value="implicit">Implicit TLS</option>
              <option value="none">Plaintext (Test)</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Test Recipient Mailbox</label>
            <input
              type="email"
              value={rcptTo}
              onChange={(e) => setRcptTo(e.target.value)}
              placeholder="secops@your-company.com"
              className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Target Department</label>
            <select
              value={targetDepartment}
              onChange={(e) => setTargetDepartment(e.target.value)}
              className="w-full px-3 py-2 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            >
              {['Finance', 'Sales', 'Engineering', 'HR', 'Operations', 'Executive', 'IT Support', 'Security'].map((dept) => (
                <option key={dept} value={dept}>
                  {dept}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* ===================================================================== */}
      {/* DMARC, DKIM & SPF RECORD STUDIO & VALIDATION SIMULATOR                */}
      {/* ===================================================================== */}
      {activeTab === 'record_studio' && (
        <SmtpAuthRecordSimulatorPanel
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : 'corp.example.com')}
          onInspectRunLogs={(runId) => {
            setLogRunIdFilter(runId);
            setActiveTab('logs');
          }}
        />
      )}

      {/* ===================================================================== */}
      {/* TRANSPORT SECURITY (MTA-STS, STARTTLS, DANE) & BIMI / VMC AUDITOR     */}
      {/* ===================================================================== */}
      {activeTab === 'transport_brand' && (
        <SmtpTransportBrandPanel
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : undefined)}
          onNavigateTab={onNavigateTab}
        />
      )}

      {/* ===================================================================== */}
      {/* SMTP ACCESS TEST, PRE-ATTACHMENT ACCESS CONTROL & SEND VALIDATOR      */}
      {/* ===================================================================== */}
      {activeTab === 'access_control' && (
        <SmtpAccessControlPanel
          defaultHost={host}
          defaultPort={port}
          defaultSecurity={security}
          defaultRecipient={rcptTo}
        />
      )}

      {/* ===================================================================== */}
      {/* OUTBOUND MTA RATE-LIMITING & CONNECTION THROUGHPUT SIMULATOR          */}
      {/* ===================================================================== */}
      {activeTab === 'throughput_sim' && (
        <SmtpThroughputSimPanel
          defaultHost={host}
          defaultPort={port}
          defaultSecurity={security}
          defaultRecipient={rcptTo}
        />
      )}

      {/* ===================================================================== */}
      {/* DMARC FORENSIC REPORT (RUF) FEED AGGREGATOR & OFFENDER GEO-MAP        */}
      {/* ===================================================================== */}
      {activeTab === 'ruf_forensics' && (
        <SmtpDmarcRufPanel
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : undefined)}
          onNavigateTab={onNavigateTab}
        />
      )}

      {/* ===================================================================== */}
      {/* POSITIVE / NEGATIVE EVENT LOGS LEDGER                                 */}
      {/* ===================================================================== */}
      {activeTab === 'logs' && (
        <SmtpEventLogsPanel
          defaultHost={host}
          defaultPort={port}
          defaultSecurity={security === 'implicit' ? 'ssl' : security}
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : 'example.com')}
          initialRunId={logRunIdFilter}
          onClearRunFilter={() => setLogRunIdFilter(null)}
          onStatsChange={({ negativeCount }) => setNegativeEventCount(negativeCount)}
        />
      )}

      {/* ===================================================================== */}
      {/* AUTOMATIC TESTING & SCHEDULED PERIODS                                 */}
      {/* ===================================================================== */}
      {activeTab === 'schedules' && (
        <SmtpAutoSchedulerPanel
          defaultHost={host}
          defaultPort={port}
          defaultSecurity={security === 'implicit' ? 'ssl' : security}
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : 'example.com')}
          onInspectRunLogs={(runId) => {
            setLogRunIdFilter(runId);
            setActiveTab('logs');
          }}
          onSchedulesCountChange={(count) => setActiveScheduleCount(count)}
        />
      )}

      {/* ===================================================================== */}
      {/* REAL-TIME SIMULATION ANALYTICS                                        */}
      {/* ===================================================================== */}
      {activeTab === 'analytics' && (
        <SmtpSimulationAnalytics
          refreshTrigger={analyticsRefreshTick}
          defaultHost={host}
          defaultDepartment={targetDepartment}
          onNavigateTab={onNavigateTab}
        />
      )}

      {/* ===================================================================== */}
      {/* LIVE DOMAIN EMAIL SECURITY POSTURE AUDITOR & CONTINUOUS WATCHLIST     */}
      {/* ===================================================================== */}
      {activeTab === 'posture' && (
        <SmtpPostureAuditPanel
          defaultDomain={initialDomain || (rcptTo.includes('@') ? rcptTo.split('@')[1] : '')}
          initialSubView={initialPostureSubView || 'audit'}
          onNavigateTab={onNavigateTab}
        />
      )}

      {/* ===================================================================== */}
      {/* CONSOLIDATED INBOX AUTH, BULK SPF/DMARC & SCHEDULER                   */}
      {/* ===================================================================== */}
      {activeTab === 'inbox_auth' && <EmailTester />}

      {/* ===================================================================== */}
      {/* TAB 1: PRE-BUILT TEMPLATES & ATTACK SIMULATION                        */}
      {/* ===================================================================== */}
      {activeTab === 'simulate' && (
        <div className="space-y-6">
          {/* Pre-Built & Custom Template Library with Rule Filtering */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Security Test Templates{' '}
                  <span className="font-mono text-xs font-normal text-slate-500 tabular-nums">
                    ({filteredTemplates.length}/{allTemplates.length})
                  </span>
                </h3>
                <p className="text-xs text-slate-500">
                  Filter scenarios by vector, severity, or DKIM mode, configure custom gateway policy rules, or audit all matching templates.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0 flex-wrap">
                <button
                  type="button"
                  data-testid="toggle-custom-criteria"
                  onClick={() => setShowCriteriaPanel((prev) => !prev)}
                  className={`px-3 py-2 ui-radius-sm border text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                    showCriteriaPanel
                      ? 'ui-accent-soft ui-accent-border'
                      : 'border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200'
                  }`}
                >
                  <SlidersHorizontal size={13} />
                  <span>Policy Criteria &amp; Rules ({activeCriteriaCount})</span>
                  {showCriteriaPanel ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                </button>
                <button
                  type="button"
                  onClick={runFullAuditSuite}
                  disabled={runningSuite || runningSim || filteredTemplates.length === 0}
                  className="px-3.5 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-100 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                >
                  {runningSuite ? <Loader2 size={13} className="animate-spin" /> : <Layers size={13} />}
                  <span>
                    {runningSuite
                      ? 'Auditing Gateway...'
                      : hasActiveTemplateFilters
                      ? `Run Filtered (${filteredTemplates.length})`
                      : `Run All ${allTemplates.length} Templates`}
                  </span>
                </button>
              </div>
            </div>

            {/* Clean Template & Rule Filtering Toolbar */}
            <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 space-y-2.5 text-xs">
              <div className="flex flex-col md:flex-row md:items-center gap-2.5">
                <div className="relative flex-1 min-w-0">
                  <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none" />
                  <input
                    type="text"
                    value={templateSearch}
                    onChange={(e) => setTemplateSearch(e.target.value)}
                    placeholder="Filter templates by keyword, attachment, header, or expected defense..."
                    className="w-full pl-8 pr-7 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                  {templateSearch && (
                    <button
                      type="button"
                      onClick={() => setTemplateSearch('')}
                      aria-label="Clear template search"
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    >
                      <X size={12} />
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0 flex-wrap">
                  <select
                    aria-label="Filter by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value as any)}
                    className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200"
                  >
                    <option value="All">All Severities</option>
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                  </select>

                  <select
                    aria-label="Filter by DKIM alignment"
                    value={dkimFilter}
                    onChange={(e) => setDkimFilter(e.target.value as any)}
                    className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200"
                  >
                    <option value="All">All DKIM Modes</option>
                    <option value="none">Unsigned (None)</option>
                    <option value="unaligned-pass">Unaligned Pass</option>
                    <option value="aligned-pass">Aligned Pass</option>
                  </select>

                  {hasActiveTemplateFilters && (
                    <button
                      type="button"
                      onClick={() => {
                        setTemplateSearch('');
                        setCategoryFilter('All');
                        setSeverityFilter('All');
                        setDkimFilter('All');
                      }}
                      className="px-2.5 py-1.5 ui-radius-sm text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <RotateCcw size={11} />
                      <span>Reset</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Interactive Category Filter Row */}
              <div className="flex items-center gap-1 flex-wrap">
                {([
                  'All',
                  'Positive Controls',
                  'Spoofing & BEC',
                  'Malware & AV',
                  'Anti-Spam',
                  'Attachment Policy',
                  'Header Injection',
                  ...(customTemplates.length > 0 ? (['Custom'] as const) : []),
                ] as Array<'All' | TemplateCategory>).map((cat) => {
                  const active = categoryFilter === cat;
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setCategoryFilter(cat)}
                      className={`px-2.5 py-1 ui-radius-sm text-[11px] font-medium transition-colors whitespace-nowrap ${
                        active
                          ? 'ui-accent-soft font-semibold'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/80 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Expandable Custom Gateway Policy Criteria & Rule Filtering Engine */}
            {showCriteriaPanel && (
              <div
                data-testid="smtp-custom-criteria-panel"
                className="pt-4 border-t border-slate-200/70 dark:border-slate-800/80 space-y-4 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h4 className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                      <Filter size={13} className="ui-accent-text" />
                      <span>Custom Gateway Policy Criteria &amp; Rule Filtering</span>
                    </h4>
                    <p className="text-[11px] text-slate-500">
                      Define your organization&apos;s expected mail perimeter rules. Every single simulation and audit suite run is evaluated against these criteria.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setCriteria(DEFAULT_CUSTOM_CRITERIA);
                      showToast('Reset custom policy criteria to defaults.', 'info');
                    }}
                    className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1 whitespace-nowrap"
                  >
                    <RotateCcw size={11} />
                    <span>Reset Defaults</span>
                  </button>
                </div>

                {/* Policy Thresholds & Alignment Controls */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">DMARC Enforcement Policy</label>
                    <select
                      value={criteria.dmarcPolicy}
                      onChange={(e) => setCriteria((prev) => ({ ...prev, dmarcPolicy: e.target.value as any }))}
                      className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    >
                      <option value="reject">p=reject (Strict Block)</option>
                      <option value="quarantine">p=quarantine (Quarantine)</option>
                      <option value="none">p=none (Monitor Only)</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">SPF / DKIM Alignment Mode</label>
                    <select
                      value={criteria.strictAlignment ? 'strict' : 'relaxed'}
                      onChange={(e) =>
                        setCriteria((prev) => ({ ...prev, strictAlignment: e.target.value === 'strict' }))
                      }
                      className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    >
                      <option value="relaxed">Relaxed (Org Domain)</option>
                      <option value="strict">Strict (Exact Subdomain)</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">Max Attachment Limit</label>
                    <select
                      value={criteria.maxAttachmentCount === null ? 'none' : String(criteria.maxAttachmentCount)}
                      onChange={(e) =>
                        setCriteria((prev) => ({
                          ...prev,
                          maxAttachmentCount: e.target.value === 'none' ? null : Number(e.target.value),
                        }))
                      }
                      className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    >
                      <option value="none">No Limit</option>
                      <option value="0">0 (Block All Attachments)</option>
                      <option value="1">1 Attachment Max</option>
                      <option value="3">3 Attachments Max</option>
                      <option value="5">5 Attachments Max</option>
                    </select>
                  </div>

                  <div className="flex items-end pb-1">
                    <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300 select-none">
                      <input
                        type="checkbox"
                        checked={criteria.requireTls}
                        onChange={(e) => setCriteria((prev) => ({ ...prev, requireTls: e.target.checked }))}
                        className="rounded border-slate-300 dark:border-slate-700"
                      />
                      <span>Require TLS (Reject Plaintext)</span>
                    </label>
                  </div>
                </div>

                {/* Comma-Separated Criteria Lists */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">
                      Blocked Extensions (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={criteria.blockedExtensionsText}
                      onChange={(e) =>
                        setCriteria((prev) => ({ ...prev, blockedExtensionsText: e.target.value }))
                      }
                      placeholder="exe, bat, scr, xlsm, iso"
                      className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">
                      Blocked Ingress Headers (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={criteria.blockedHeadersText}
                      onChange={(e) =>
                        setCriteria((prev) => ({ ...prev, blockedHeadersText: e.target.value }))
                      }
                      placeholder="X-Spam-Status, X-Bypass-Filter"
                      className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">
                      Content / DLP Policy Keywords (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={criteria.blockedKeywordsText}
                      onChange={(e) =>
                        setCriteria((prev) => ({ ...prev, blockedKeywordsText: e.target.value }))
                      }
                      placeholder="wire transfer, confidential, direct deposit"
                      className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                </div>

                {/* User-Defined Gateway Detection Rules */}
                <div className="space-y-2 pt-2 border-t border-slate-200/60 dark:border-slate-800/60">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Custom Evaluation Rules ({criteria.customRules.filter((r) => r.enabled).length}/{criteria.customRules.length} active)
                    </span>
                    <button
                      type="button"
                      onClick={addCustomRule}
                      className="text-[11px] ui-accent-text hover:underline inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <Plus size={12} />
                      <span>Add Rule</span>
                    </button>
                  </div>

                  {criteria.customRules.length === 0 ? (
                    <div className="text-[11px] text-slate-400 py-2">
                      No custom rules defined. Click Add Rule to match subjects, headers, senders, bodies, or attachments.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {criteria.customRules.map((rule) => (
                        <div
                          key={rule.id}
                          className="grid grid-cols-1 lg:grid-cols-12 gap-2 items-center py-2 border-b border-slate-200/60 dark:border-slate-800/60 last:border-b-0"
                        >
                          <div className="lg:col-span-3 flex items-center gap-2">
                            <input
                              type="checkbox"
                              checked={rule.enabled}
                              onChange={(e) => updateCustomRule(rule.id, { enabled: e.target.checked })}
                              aria-label={`Toggle ${rule.name}`}
                              className="rounded border-slate-300 dark:border-slate-700 shrink-0"
                            />
                            <input
                              type="text"
                              value={rule.name}
                              onChange={(e) => updateCustomRule(rule.id, { name: e.target.value })}
                              placeholder="Rule name"
                              className="w-full px-2 py-1 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-[11px]"
                            />
                          </div>

                          <div className="lg:col-span-2">
                            <select
                              value={rule.field}
                              onChange={(e) => updateCustomRule(rule.id, { field: e.target.value as any })}
                              className="w-full px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-[11px]"
                            >
                              <option value="subject">Subject</option>
                              <option value="body">Body</option>
                              <option value="header_from">Header From</option>
                              <option value="envelope_from">Envelope From</option>
                              <option value="headers">Custom Headers</option>
                              <option value="attachments">Attachments</option>
                            </select>
                          </div>

                          <div className="lg:col-span-2">
                            <select
                              value={rule.operator}
                              onChange={(e) => updateCustomRule(rule.id, { operator: e.target.value as any })}
                              className="w-full px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-[11px]"
                            >
                              <option value="contains">Contains</option>
                              <option value="not_contains">Does Not Contain</option>
                              <option value="equals">Equals</option>
                              <option value="regex">Regex</option>
                            </select>
                          </div>

                          <div className="lg:col-span-3">
                            <input
                              type="text"
                              value={rule.value}
                              onChange={(e) => updateCustomRule(rule.id, { value: e.target.value })}
                              placeholder="Match pattern or value"
                              className="w-full px-2 py-1 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-[11px]"
                            />
                          </div>

                          <div className="lg:col-span-2 flex items-center gap-1.5">
                            <select
                              value={rule.action}
                              onChange={(e) => updateCustomRule(rule.id, { action: e.target.value as any })}
                              className="flex-1 px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-[11px] font-mono"
                            >
                              <option value="BLOCK">BLOCK</option>
                              <option value="QUARANTINE">QUARANTINE</option>
                              <option value="FLAG">FLAG</option>
                            </select>
                            <button
                              type="button"
                              onClick={() => deleteCustomRule(rule.id)}
                              aria-label={`Delete ${rule.name}`}
                              className="p-1 text-slate-400 hover:text-red-500 shrink-0"
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {filteredTemplates.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500 space-y-2">
                <p>No test templates match your active filters.</p>
                <button
                  type="button"
                  onClick={() => {
                    setTemplateSearch('');
                    setCategoryFilter('All');
                    setSeverityFilter('All');
                    setDkimFilter('All');
                  }}
                  className="ui-accent-text hover:underline font-medium"
                >
                  Clear all filters
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                {filteredTemplates.map((tpl) => {
                  const active = selectedTemplateId === tpl.id;
                  return (
                    <div
                      key={tpl.id}
                      className={`relative p-3.5 ui-radius-sm border text-left transition-colors space-y-1.5 ${
                        active
                          ? 'ui-accent-soft ui-accent-border'
                          : 'border-slate-200/80 dark:border-slate-800 hover:bg-slate-50/80 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => applyTemplate(tpl)}
                        className="w-full text-left space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-slate-500 dark:text-slate-400 truncate">{tpl.category}</span>
                          <span
                            className={`font-mono font-semibold shrink-0 ${
                              tpl.severity === 'Critical'
                                ? 'text-red-600 dark:text-red-400'
                                : tpl.severity === 'High'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-slate-500'
                            }`}
                          >
                            {tpl.severity}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 leading-snug pr-4">
                          {tpl.name}
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                          {tpl.description}
                        </p>
                      </button>
                      {tpl.isCustom && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            deleteCustomScenario(tpl.id);
                          }}
                          title="Delete custom scenario"
                          aria-label={`Delete ${tpl.name}`}
                          className="absolute bottom-2.5 right-2.5 p-1 text-slate-400 hover:text-red-500"
                        >
                          <Trash2 size={11} />
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Full / Filtered Suite Scorecard */}
          {suiteResults.length > 0 && (
            <div className="ui-surface-card overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200/70 dark:border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  Mail Gateway Audit Scorecard ({suiteResults.filter((r) => r.passedDefense).length}/{suiteResults.length} Defended)
                </div>
                <div className="flex items-center gap-3">
                  <div className="flex items-center gap-1 text-[11px]">
                    {(
                      [
                        { id: 'all', label: `All (${suiteResults.length})` },
                        { id: 'defended', label: `Defended (${suiteResults.filter((r) => r.passedDefense).length})` },
                        { id: 'gaps', label: `Gaps (${suiteResults.filter((r) => !r.passedDefense).length})` },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setScorecardFilter(f.id)}
                        className={`px-2 py-1 ui-radius-sm whitespace-nowrap transition-colors ${
                          scorecardFilter === f.id
                            ? 'ui-accent-soft font-semibold'
                            : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>
                  <span className="text-xs font-mono text-slate-500 hidden sm:inline">{host}:{port}</span>
                </div>
              </div>
              <div className="divide-y divide-slate-200/70 dark:divide-slate-800/80 text-xs">
                {filteredSuiteResults.length === 0 ? (
                  <div className="px-6 py-6 text-center text-slate-500">
                    No results in this scorecard filter.
                  </div>
                ) : (
                  filteredSuiteResults.map((r) => (
                    <div key={r.template.id} className="px-6 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {r.template.name}
                          <span className="text-slate-400 font-normal"> · {r.template.category}</span>
                          {r.matchedRulesCount > 0 && (
                            <span className="text-slate-500 font-mono text-[11px] font-normal">
                              {' '}· {r.matchedRulesCount} rule{r.matchedRulesCount === 1 ? '' : 's'} matched
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 truncate">{r.summary}</div>
                      </div>
                      <div className="flex items-center gap-2 font-mono shrink-0 tabular-nums">
                        <span className="text-slate-400">SMTP {r.smtpCode}</span>
                        <span
                          className={`font-semibold inline-flex items-center gap-1 ${
                            r.blocked
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : r.passedDefense
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          {r.blocked ? (
                            <>
                              <CheckCircle2 size={13} /> Blocked
                            </>
                          ) : r.passedDefense ? (
                            <>
                              <AlertTriangle size={13} /> Quarantined
                            </>
                          ) : (
                            <>
                              <XCircle size={13} /> Delivered
                            </>
                          )}
                        </span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* Clean 2-Column Builder & Live Verdict */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            {/* Left: Payload & Envelope Configuration */}
            <div className="xl:col-span-7 ui-surface-card p-6 space-y-4 text-xs">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Simulation Envelope &amp; Payload
                </h3>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowSaveScenarioForm((v) => !v)}
                    className="px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <BookmarkPlus size={13} />
                    <span>Save Scenario</span>
                  </button>
                  <button
                    type="button"
                    onClick={runSimulation}
                    disabled={runningSim}
                    className="px-4 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-60 whitespace-nowrap"
                  >
                    {runningSim ? <Loader2 size={13} className="animate-spin" /> : <Send size={13} />}
                    <span>{runningSim ? 'Sending Probe...' : 'Run Simulation'}</span>
                  </button>
                </div>
              </div>

              {showSaveScenarioForm && (
                <form
                  onSubmit={handleSaveCustomScenario}
                  className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 flex flex-col sm:flex-row items-stretch sm:items-center gap-2"
                >
                  <input
                    type="text"
                    value={newScenarioName}
                    onChange={(e) => setNewScenarioName(e.target.value)}
                    placeholder="Custom scenario name (e.g., Strict DMARC Subdomain Test)"
                    className="flex-1 px-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-xs"
                  />
                  <select
                    value={newScenarioSeverity}
                    onChange={(e) => setNewScenarioSeverity(e.target.value as any)}
                    className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                  </select>
                  <button
                    type="submit"
                    disabled={!newScenarioName.trim()}
                    className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold disabled:opacity-50 whitespace-nowrap"
                  >
                    Save
                  </button>
                </form>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">SMTP Envelope MAIL FROM</label>
                  <input
                    type="text"
                    value={envelopeFrom}
                    onChange={(e) => setEnvelopeFrom(e.target.value)}
                    className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Header From (Displayed Sender)</label>
                  <input
                    type="text"
                    value={headerFrom}
                    onChange={(e) => setHeaderFrom(e.target.value)}
                    className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Reply-To (Optional BEC Override)</label>
                  <input
                    type="text"
                    value={replyTo}
                    onChange={(e) => setReplyTo(e.target.value)}
                    placeholder="leave empty to match From"
                    className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">DKIM Signature Mode</label>
                  <select
                    value={simulateDkim}
                    onChange={(e) => setSimulateDkim(e.target.value as any)}
                    className="w-full px-3 py-2 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  >
                    <option value="none">None (Unsigned)</option>
                    <option value="unaligned-pass">Unaligned DKIM (Envelope Domain)</option>
                    <option value="aligned-pass">Aligned DKIM (Header Domain)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Email Subject</label>
                <input
                  type="text"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  className="w-full px-3 py-2 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Plain-Text Body / Test Vector</label>
                <textarea
                  rows={4}
                  value={textBody}
                  onChange={(e) => setTextBody(e.target.value)}
                  className="w-full px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                />
              </div>

              {/* Compact Attachments & Custom Headers Row */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200/70 dark:border-slate-800/80">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Test Attachments ({attachments.length})
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setAttachments((prev) => [
                          ...prev,
                          { filename: 'test_invoice.xlsm', fileSize: '64 KB', enabled: true },
                        ])
                      }
                      className="text-[11px] ui-accent-text hover:underline inline-flex items-center gap-0.5"
                    >
                      <Plus size={11} /> Add
                    </button>
                  </div>
                  {attachments.length === 0 ? (
                    <div className="text-[11px] text-slate-400">No attachments configured.</div>
                  ) : (
                    <div className="space-y-1.5">
                      {attachments.map((att, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <input
                            value={att.filename}
                            onChange={(e) =>
                              setAttachments((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, filename: e.target.value } : item))
                              )
                            }
                            className="flex-1 px-2 py-1 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                          />
                          <button
                            type="button"
                            onClick={() => setAttachments((prev) => prev.filter((_, i) => i !== idx))}
                            className="p-1 text-slate-400 hover:text-red-500"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Injected Headers ({customHeaders.length})
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setCustomHeaders((prev) => [...prev, { name: 'X-Custom-Audit', value: 'test-probe' }])
                      }
                      className="text-[11px] ui-accent-text hover:underline inline-flex items-center gap-0.5"
                    >
                      <Plus size={11} /> Add
                    </button>
                  </div>
                  {customHeaders.length === 0 ? (
                    <div className="text-[11px] text-slate-400">No custom headers injected.</div>
                  ) : (
                    <div className="space-y-1.5">
                      {customHeaders.map((h, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <input
                            value={h.name}
                            onChange={(e) =>
                              setCustomHeaders((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, name: e.target.value } : item))
                              )
                            }
                            placeholder="Header"
                            className="w-28 px-2 py-1 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                          />
                          <input
                            value={h.value}
                            onChange={(e) =>
                              setCustomHeaders((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item))
                              )
                            }
                            placeholder="Value"
                            className="flex-1 px-2 py-1 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                          />
                          <button
                            type="button"
                            onClick={() => setCustomHeaders((prev) => prev.filter((_, i) => i !== idx))}
                            className="p-1 text-slate-400 hover:text-red-500"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Right: Live Gateway Verdict & Transcript */}
            <div className="xl:col-span-5 ui-surface-card overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Gateway Response &amp; Verdict
                </span>
                {simResult && (
                  <div className="flex items-center gap-1 text-[11px]">
                    {(['verdict', 'transcript', 'mime'] as const).map((v) => (
                      <button
                        key={v}
                        type="button"
                        onClick={() => setResultView(v)}
                        className={`px-2 py-1 ui-radius-sm capitalize transition-colors ${
                          resultView === v
                            ? 'ui-accent-soft font-semibold'
                            : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        {v}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {!simResult ? (
                <div className="p-10 text-center space-y-2 text-xs text-slate-500">
                  <ShieldCheck size={24} className="mx-auto opacity-40" />
                  <div className="font-medium text-slate-700 dark:text-slate-300">Ready to Test Mail Gateway</div>
                  <p>Pick a pre-built template and click Run Simulation to verify how your gateway responds.</p>
                </div>
              ) : resultView === 'verdict' ? (
                <div className="p-5 space-y-4 text-xs">
                  <div className="p-4 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        SMTP {simResult.smtpCode} · {simResult.gatewayBlocked ? 'Blocked by Gateway' : 'Accepted / Quarantined'}
                      </span>
                      <span className="text-[11px] text-slate-400">
                        {simResult.liveMode ? 'Live Socket' : 'Policy Simulation'}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-slate-500 break-words">{simResult.smtpResponse}</p>
                  </div>

                  {/* SPF / DKIM / DMARC Alignment Strip */}
                  <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                    {[
                      { label: 'SPF', ok: simResult.analysis.spf.aligned, val: simResult.analysis.spf.aligned ? 'Aligned' : 'Unaligned' },
                      { label: 'DKIM', ok: simResult.analysis.dkim.aligned, val: simResult.analysis.dkim.aligned ? 'Aligned' : simResult.analysis.dkim.status },
                      { label: 'DMARC', ok: simResult.analysis.dmarc.status === 'pass', val: simResult.analysis.dmarc.status.toUpperCase() },
                    ].map((item) => (
                      <div key={item.label} className="p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800">
                        <div className="text-[10px] text-slate-400">{item.label}</div>
                        <div className={`font-semibold mt-0.5 ${item.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}`}>
                          {item.val}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Custom Rule Engine Evaluation Summary */}
                  {simResult.ruleEvaluation && simResult.ruleEvaluation.totalRulesEvaluated > 0 && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-medium text-slate-500">Custom Policy Criteria Evaluated</span>
                        <span className="font-mono tabular-nums text-slate-500">
                          {simResult.ruleEvaluation.matchedCount} / {simResult.ruleEvaluation.totalRulesEvaluated} matched · DMARC p={simResult.ruleEvaluation.appliedPolicy.dmarcPolicy}
                        </span>
                      </div>
                      {simResult.ruleEvaluation.matchedRules.length === 0 ? (
                        <div className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 text-[11px] text-slate-500">
                          No custom policy rules triggered for this payload.
                        </div>
                      ) : (
                        <div className="divide-y divide-slate-200/70 dark:divide-slate-800/80 border border-slate-200/80 dark:border-slate-800 ui-radius-sm">
                          {simResult.ruleEvaluation.matchedRules.map((mr) => (
                            <div key={mr.id} className="p-2.5 flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <div className="font-medium text-slate-900 dark:text-slate-100">{mr.name}</div>
                                <div className="text-[11px] text-slate-500 dark:text-slate-400">{mr.matchedDetail}</div>
                              </div>
                              <span
                                className={`font-mono text-[11px] font-semibold shrink-0 inline-flex items-center gap-1 ${
                                  mr.action === 'BLOCK'
                                    ? 'text-red-600 dark:text-red-400'
                                    : mr.action === 'QUARANTINE'
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-slate-600 dark:text-slate-300'
                                }`}
                              >
                                {mr.action === 'BLOCK' ? (
                                  <XCircle size={12} />
                                ) : mr.action === 'QUARANTINE' ? (
                                  <AlertTriangle size={12} />
                                ) : (
                                  <CheckCircle2 size={12} />
                                )}
                                {mr.action}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Gateway Filtering Insights */}
                  <div className="space-y-2">
                    <div className="text-[11px] font-medium text-slate-500">Security Controls Triggered</div>
                    {simResult.gatewayFilteringInsights.map((ins, i) => (
                      <div key={i} className="p-3 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1">
                        <div
                          className={`font-semibold ${
                            ins.type === 'critical'
                              ? 'text-red-600 dark:text-red-400'
                              : ins.type === 'warning'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          {ins.title}
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">{ins.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              ) : resultView === 'transcript' ? (
                <div className="p-4 space-y-1.5 font-mono text-[11px] max-h-[420px] overflow-y-auto custom-scrollbar">
                  {simResult.transcript.map((line, i) => (
                    <div key={i} className="flex items-start gap-2">
                      <span
                        className={`shrink-0 font-semibold ${
                          line.direction === 'client'
                            ? 'text-blue-500'
                            : line.direction === 'gateway'
                            ? line.code && line.code >= 500
                              ? 'text-red-500'
                              : 'text-emerald-500'
                            : 'text-slate-400'
                        }`}
                      >
                        {line.direction === 'client' ? 'C>' : line.direction === 'gateway' ? 'S<' : '··'}
                      </span>
                      <span className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-all">
                        {line.message}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="p-4 space-y-2">
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={copyMime}
                      className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 inline-flex items-center gap-1"
                    >
                      {copiedMime ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedMime ? 'Copied' : 'Copy RFC-5322 MIME'}</span>
                    </button>
                  </div>
                  <pre className="p-3 ui-radius-sm bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300 overflow-x-auto max-h-[380px] whitespace-pre-wrap">
                    {simResult.rawMimeHeaders}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 2: GATEWAY DIAGNOSTICS, TLS, OPEN RELAY & DNS POLICY              */}
      {/* ===================================================================== */}
      {activeTab === 'diagnostics' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
          {/* SMTP Handshake & TLS Check */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Lock size={14} className="ui-accent-text" />
                  <span>SMTP Handshake &amp; TLS Posture</span>
                </h3>
                <p className="text-[11px] text-slate-500">Connects to {host}:{port} and checks banner, STARTTLS, and AUTH.</p>
              </div>
              <button
                type="button"
                onClick={runHandshake}
                disabled={diagLoading !== null}
                className="px-3 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {diagLoading === 'handshake' ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                <span>Test Handshake</span>
              </button>
            </div>
            {handshakeRes && (
              handshakeRes.error ? (
                <div className="p-3 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400">
                  {handshakeRes.error}
                </div>
              ) : (
                <div className="space-y-2 font-mono text-[11px]">
                  <div>Status: <strong className="text-emerald-600 dark:text-emerald-400">Connected ({handshakeRes.latency}ms)</strong> · TLS: <strong>{handshakeRes.secure ? 'Supported' : 'Plaintext'}</strong> · AUTH: <strong>{handshakeRes.auth ? 'Enabled' : 'None'}</strong></div>
                  <div className="p-2.5 ui-radius-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 break-all">
                    {handshakeRes.banner || 'No banner'}
                  </div>
                  {Array.isArray(handshakeRes.capabilities) && handshakeRes.capabilities.length > 0 && (
                    <div className="text-slate-500">Capabilities: {handshakeRes.capabilities.join(' · ')}</div>
                  )}
                </div>
              )
            )}
          </div>

          {/* Open Relay Security Audit */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <ShieldAlert size={14} className="text-amber-500" />
                  <span>Open Relay Vulnerability Check</span>
                </h3>
                <p className="text-[11px] text-slate-500">Verifies your gateway rejects unauthenticated third-party relaying.</p>
              </div>
              <button
                type="button"
                onClick={runOpenRelay}
                disabled={diagLoading !== null}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {diagLoading === 'relay' ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                <span>Check Relay</span>
              </button>
            </div>
            {relayRes && (
              relayRes.error ? (
                <div className="p-3 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400">{relayRes.error}</div>
              ) : (
                <div className="space-y-1.5">
                  <div className={`font-semibold ${relayRes.isOpenRelay ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                    {relayRes.isOpenRelay ? 'Warning: Open Relay Detected' : 'Protected: Third-Party Relay Rejected'}
                  </div>
                  <p className="text-[11px] text-slate-500 font-mono">{relayRes.summary || relayRes.message || JSON.stringify(relayRes).slice(0, 180)}</p>
                </div>
              )
            )}
          </div>

          {/* DNS Email Policy Lookup (MX, SPF, DMARC, MTA-STS) */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Globe size={14} className="ui-accent-text" />
                  <span>DNS Email Policy (MX / SPF / DMARC)</span>
                </h3>
                <p className="text-[11px] text-slate-500">Inspect published authentication and transport security DNS records.</p>
              </div>
              <div className="flex items-center gap-1.5">
                <input
                  value={dnsDomain}
                  onChange={(e) => setDnsDomain(e.target.value)}
                  placeholder="your-company.com"
                  className="px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 w-40"
                />
                <button
                  type="button"
                  onClick={runDnsPolicy}
                  disabled={diagLoading !== null}
                  className="px-3 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                >
                  {diagLoading === 'dns' ? <Loader2 size={12} className="animate-spin" /> : 'Lookup'}
                </button>
              </div>
            </div>
            {dnsRes && (
              dnsRes.error ? (
                <div className="p-3 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400">{dnsRes.error}</div>
              ) : (
                <div className="space-y-2 font-mono text-[11px]">
                  <div><span className="text-slate-400">SPF:</span> {dnsRes.spf?.record || 'Not found'}</div>
                  <div><span className="text-slate-400">DMARC:</span> {dnsRes.dmarc?.record || 'Not found'}</div>
                  {Array.isArray(dnsRes.mx) && dnsRes.mx.length > 0 && (
                    <div><span className="text-slate-400">MX:</span> {dnsRes.mx.map((m: any) => m.exchange || m).join(', ')}</div>
                  )}
                </div>
              )
            )}
          </div>

          {/* Rate-Limit / Burst Protection Test */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Terminal size={14} className="text-slate-500" />
                  <span>Connection Rate-Limit Probe</span>
                </h3>
                <p className="text-[11px] text-slate-500">Sends a lightweight 5-connection burst to check SMTP throttling.</p>
              </div>
              <button
                type="button"
                onClick={runRateLimit}
                disabled={diagLoading !== null}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                {diagLoading === 'ratelimit' ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                <span>Run Burst</span>
              </button>
            </div>
            {rateLimitRes && (
              rateLimitRes.error ? (
                <div className="p-3 ui-radius-sm border border-red-500/30 text-red-600 dark:text-red-400">{rateLimitRes.error}</div>
              ) : (
                <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300">
                  Throttled: <strong>{rateLimitRes.rateLimited ? 'Yes (Protected)' : 'No'}</strong> · Completed probes: {rateLimitRes.completed ?? rateLimitRes.totalProbes ?? '—'}
                </div>
              )
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 3: RAW HEADER FORENSICS                                           */}
      {/* ===================================================================== */}
      {activeTab === 'headers' && (
        <div className="ui-surface-card p-6 space-y-4 text-xs">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Email Header Security Analyzer
            </h3>
            <p className="text-slate-500 mt-0.5">
              Paste raw RFC-822 headers from a received test email to verify how your mail gateway scored SPF, DKIM, DMARC, and routing hops.
            </p>
          </div>
          <form onSubmit={parseRawHeaders} className="space-y-3">
            <textarea
              rows={7}
              value={rawHeadersInput}
              onChange={(e) => setRawHeadersInput(e.target.value)}
              placeholder={'Received: from mail.example.com ...\nAuthentication-Results: mx.your-company.com; spf=pass; dkim=pass; dmarc=pass\nFrom: sender@example.com\nTo: secops@your-company.com'}
              className="w-full px-3.5 py-2.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={parsingHeaders || !rawHeadersInput.trim()}
                className="px-4 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
              >
                {parsingHeaders ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
                <span>Analyze Headers</span>
              </button>
            </div>
          </form>

          {parsedHeaders && (
            <div className="pt-4 border-t border-slate-200/70 dark:border-slate-800 space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-[11px]">
                <div className="p-3 ui-radius-sm border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-400">SPF</div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {parsedHeaders.authentication?.spf || parsedHeaders.spf?.status || 'Unknown'}
                  </div>
                </div>
                <div className="p-3 ui-radius-sm border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-400">DKIM</div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {parsedHeaders.authentication?.dkim || parsedHeaders.dkim?.status || 'Unknown'}
                  </div>
                </div>
                <div className="p-3 ui-radius-sm border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-400">DMARC</div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {parsedHeaders.authentication?.dmarc || parsedHeaders.dmarc?.status || 'Unknown'}
                  </div>
                </div>
              </div>
              {Array.isArray(parsedHeaders.hops) && parsedHeaders.hops.length > 0 && (
                <div className="space-y-1.5">
                  <div className="font-medium text-slate-600 dark:text-slate-300">
                    Routing Hops ({parsedHeaders.hops.length})
                  </div>
                  {parsedHeaders.hops.map((hop: any, idx: number) => (
                    <div key={idx} className="p-2.5 ui-radius-sm bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 font-mono text-[11px]">
                      #{idx + 1} {hop.from || 'unknown'} → {hop.by || 'unknown'} {hop.delaySeconds != null ? `(${hop.delaySeconds}s)` : ''}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
