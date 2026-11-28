import React, { useState, useEffect } from 'react';
import { 
  Mail, 
  Loader2, 
  AlertTriangle, 
  CheckCircle, 
  XCircle, 
  Server, 
  Shield, 
  Lock, 
  ShieldAlert, 
  ShieldCheck, 
  Terminal, 
  Copy, 
  Check, 
  ChevronDown, 
  ChevronUp, 
  AlertOctagon,
  Settings2,
  Zap,
  Gauge,
  Activity,
  SlidersHorizontal,
  BarChart3,
  Download,
  FileSearch,
  Layers,
  Eye,
  RefreshCw,
  FileText,
  ArrowRight,
  ShieldX,
  Code2,
  Sparkles,
  Plus,
  Trash2,
  HelpCircle,
  FileSpreadsheet,
  Globe,
  Search
} from 'lucide-react';
import { getApiUrl } from '../utils/api';
import { isValidTarget, isValidPort } from '../utils/validation';
import DmarcBreakdownChart, { SimulatedProbe } from './DmarcBreakdownChart';
import { useToast } from './Toast';

interface TranscriptEntry {
  direction: 'client' | 'gateway' | 'info';
  message: string;
  code?: number;
  timestamp: number;
}

interface RelayResult {
  host: string;
  port: number;
  connected: boolean;
  latency: number;
  banner: string;
  from: string;
  rcpt: string;
  recipientStatusCode: number | null;
  recipientResponse: string;
  vulnerable: boolean;
  verdict: 'VULNERABLE' | 'PROTECTED' | 'WARNING';
  summary: string;
  recommendation: string;
  transcript: TranscriptEntry[];
}

interface RateLimitAttempt {
  attemptNumber: number;
  status: 'accepted' | 'throttled' | 'rejected' | 'timeout' | 'error';
  statusCode: number | null;
  response: string;
  latency: number;
  timestamp: number;
}

interface RateLimitResult {
  host: string;
  port: number;
  security: string;
  totalAttempts: number;
  delayMs: number;
  acceptedCount: number;
  rejectedCount: number;
  throttledAt: number | null;
  thresholdDetected: boolean;
  summary: string;
  recommendation: string;
  attempts: RateLimitAttempt[];
}

export interface CustomHeaderItem {
  id: string;
  name: string;
  value: string;
  enabled: boolean;
}

export interface SpoofAnalysis {
  headerFromDomain: string;
  envelopeDomain: string;
  dkimSigningDomain: string;
  spf: {
    status: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none';
    envelopeDomain: string;
    headerDomain: string;
    aligned: boolean;
    alignmentType: 'strict' | 'relaxed';
    details: string;
    failureReason: string | null;
  };
  dkim: {
    status: 'pass' | 'fail' | 'none';
    signingDomain: string;
    headerDomain: string;
    selector: string;
    aligned: boolean;
    details: string;
    failureReason: string | null;
  };
  dmarc: {
    status: 'pass' | 'fail';
    policy: string;
    disposition: string;
    details: string;
    failureReason: string | null;
  };
  alignmentSummary: {
    spfAligned: boolean;
    dkimAligned: boolean;
    dmarcEnforced: boolean;
    verdict: 'ALIGNMENT_FAILURE' | 'PASSED_ALIGNMENT';
  };
}

export interface SpoofTestRun {
  timestamp: number;
  host: string;
  port: number;
  connected: boolean;
  smtpCode: number | null;
  smtpResponse: string;
  gatewayAuthservId: string;
  envelopeFrom: string;
  headerFrom: string;
  rcptTo: string;
  subject: string;
  returnPath?: string;
  replyTo?: string;
  customHeaders?: Array<{ name: string; value: string }>;
  rawMimeHeaders?: string;
  gatewayFilteringInsights?: Array<{ type: 'warning' | 'info' | 'critical'; title: string; detail: string }>;
  rawAuthResultsHeader: string;
  analysis: SpoofAnalysis;
  transcript?: TranscriptEntry[];
}

const DEFAULT_SPOOF_RUN: SpoofTestRun = {
  timestamp: Date.now() - 1000 * 60 * 8, // 8 minutes ago
  host: 'mailgw01.security.test',
  port: 25,
  connected: true,
  smtpCode: 550,
  smtpResponse: '550 5.7.1 Message rejected due to DMARC policy (p=reject, alignment failed)',
  gatewayAuthservId: 'mailgw01.security.test',
  envelopeFrom: 'attacker-sender@external-audit.test',
  headerFrom: 'executive@target-domain.test',
  rcptTo: 'security-test@target-domain.test',
  subject: 'Urgent: Wire Transfer Request [Spoofing Test]',
  returnPath: 'attacker-sender@external-audit.test',
  replyTo: 'phish-harvest@external-attacker.test',
  customHeaders: [
    { name: 'X-Mailer', value: 'SecurityAuditTool/2.4 (Enterprise Probe)' },
    { name: 'X-Priority', value: '1 (Highest)' },
    { name: 'X-Original-Sender', value: 'executive@target-domain.test' },
    { name: 'X-Custom-Auth-Token', value: 'sim-lab-token-99812' }
  ],
  rawMimeHeaders: `Return-Path: <attacker-sender@external-audit.test>
Received: from mail-relay.test by mailgw01.security.test with ESMTP id SEC-PROBE-88219; Wed, 29 Oct 2026 12:00:00 GMT
Date: Wed, 29 Oct 2026 12:00:00 GMT
From: executive@target-domain.test
Reply-To: <phish-harvest@external-attacker.test>
To: security-test@target-domain.test
Subject: Urgent: Wire Transfer Request [Spoofing Test]
Message-ID: <audit-probe-1730200000000@external-audit.test>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8
X-Mailer: SecurityAuditTool/2.4 (Enterprise Probe)
X-Priority: 1 (Highest)
X-Original-Sender: executive@target-domain.test
X-Custom-Auth-Token: sim-lab-token-99812`,
  gatewayFilteringInsights: [
    {
      type: 'warning',
      title: 'Reply-To Domain Divergence (Potential BEC Attack)',
      detail: "Reply-To points to domain 'external-attacker.test', which differs from Header From 'target-domain.test'. Mail gateways with executive BEC heuristics will flag this email because user replies will redirect to external address <phish-harvest@external-attacker.test> rather than the displayed sender."
    },
    {
      type: 'info',
      title: 'Return-Path Matches Envelope MAIL FROM',
      detail: "Header Return-Path (<attacker-sender@external-audit.test>) is identical to RFC 5321 MAIL FROM, preserving bounce and delivery status notification (DSN) routing integrity."
    },
    {
      type: 'info',
      title: 'Urgency Marker Injected: X-Priority',
      detail: "Header 'X-Priority: 1 (Highest)' triggers high-importance flags in MUAs and is evaluated by email gateway phishing classifiers for urgency coercion patterns."
    }
  ],
  rawAuthResultsHeader: `Authentication-Results: mailgw01.security.test;
  spf=pass (mailgw01: domain of attacker-sender@external-audit.test designates 192.168.10.50 as permitted sender) smtp.mailfrom=attacker-sender@external-audit.test;
  dkim=pass (signature verified) header.d=external-audit.test header.i=@external-audit.test header.s=audit2026 header.b=X8fA9d1K;
  dmarc=fail (p=reject sp=reject dis=reject) header.from=target-domain.test;
  arc=none`,
  analysis: {
    headerFromDomain: 'target-domain.test',
    envelopeDomain: 'external-audit.test',
    dkimSigningDomain: 'external-audit.test',
    spf: {
      status: 'pass',
      envelopeDomain: 'external-audit.test',
      headerDomain: 'target-domain.test',
      aligned: false,
      alignmentType: 'relaxed',
      details: 'SPF check passed for envelope sender IP (192.168.10.50) authorized under external-audit.test.',
      failureReason: "SPF Alignment Failed: RFC5321.MailFrom domain ('external-audit.test') does not match RFC5322.From domain ('target-domain.test')."
    },
    dkim: {
      status: 'pass',
      signingDomain: 'external-audit.test',
      headerDomain: 'target-domain.test',
      selector: 'audit2026',
      aligned: false,
      details: 'DKIM signature cryptographically verified with public key of external-audit.test.',
      failureReason: "DKIM Alignment Failed: DKIM signing domain (d='external-audit.test') does not match RFC5322.From header domain ('target-domain.test')."
    },
    dmarc: {
      status: 'fail',
      policy: 'reject',
      disposition: 'reject',
      details: "DMARC Failed: Neither SPF nor DKIM passed identifier alignment with RFC5322 Header From ('target-domain.test'). Policy 'reject' enforced.",
      failureReason: "Alignment Failure: Spoofed email from 'target-domain.test' using external relay envelope 'external-audit.test'. Filter policy disposition = reject."
    },
    alignmentSummary: {
      spfAligned: false,
      dkimAligned: false,
      dmarcEnforced: true,
      verdict: 'ALIGNMENT_FAILURE'
    }
  },
  transcript: [
    { direction: 'client', message: 'CONNECT mailgw01.security.test:25', timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'gateway', message: '220 mailgw01.security.test ESMTP Postfix', code: 220, timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'client', message: 'EHLO spoof-auditor.test', timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'gateway', message: '250-mailgw01.security.test\n250-PIPELINING\n250-SIZE 52428800\n250 8BITMIME', code: 250, timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'client', message: 'MAIL FROM:<attacker-sender@external-audit.test>', timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'gateway', message: '250 2.1.0 Ok', code: 250, timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'client', message: 'RCPT TO:<security-test@target-domain.test>', timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'gateway', message: '250 2.1.5 Ok', code: 250, timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'client', message: 'DATA (Payload with From: executive@target-domain.test)', timestamp: Date.now() - 1000 * 60 * 8 },
    { direction: 'gateway', message: '550 5.7.1 Message rejected due to DMARC policy (p=reject, alignment failed)', code: 550, timestamp: Date.now() - 1000 * 60 * 8 }
  ]
};

export interface MockAttachmentItem {
  id: string;
  filename: string;
  fileType: 'macro_doc' | 'weaponized_pdf' | 'executable' | 'archive' | 'html_lure' | 'custom';
  fileSize: string;
  threatCategory: string;
  enabled: boolean;
}

export interface PtrLookupResult {
  targetInput: string;
  evaluatedIp: string;
  resolvedFromHostname?: string;
  ptrRecords: string[];
  fcrdnsValid: boolean;
  fcrdnsResolvedIps: string[];
  isGenericOrDynamic: boolean;
  reputationScore: number;
  reputationStatus: 'EXCELLENT_FCRDNS' | 'VALID_PTR_NO_FCRDNS' | 'GENERIC_DYNAMIC_PTR' | 'MISSING_PTR' | 'FCrDNS_MISMATCH';
  details: {
    hasPtr: boolean;
    isFcrdnsMatch: boolean;
    ispHostType: string;
    gmailDeliverability: 'Optimal' | 'Degraded' | 'Blocked / Deferred';
    outlookDeliverability: 'Optimal' | 'Degraded' | 'Blocked / Deferred';
    yahooDeliverability: 'Optimal' | 'Degraded' | 'Blocked / Deferred';
  };
  recommendations: string[];
  auditLog: string[];
}

export interface DnsPolicyLookupResult {
  domain: string;
  spf: {
    exists: boolean;
    record: string | null;
    allMechanism: string;
    includes: string[];
    ip4s: string[];
    ip6s: string[];
    strictness: string;
    lookupCountEstimate: number;
  };
  dmarc: {
    exists: boolean;
    record: string | null;
    policy: string;
    subdomainPolicy: string;
    percentage: number;
    aspf: string;
    adkim: string;
    rua: string;
    ruf: string;
    enforcementRating: string;
  };
  dkimRecord: string | null;
  policyHealthScore: number;
  policyHealthVerdict: string;
  auditLog: string[];
}

export default function SmtpTester() {
  const { showToast } = useToast();
  const [host, setHost] = useState('');
  const [port, setPort] = useState('25');
  const [security, setSecurity] = useState('none');
  const [loading, setLoading] = useState(false);
  const [relayLoading, setRelayLoading] = useState(false);
  const [rateLimitLoading, setRateLimitLoading] = useState(false);
  const [spoofLoading, setSpoofLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [relayResult, setRelayResult] = useState<RelayResult | null>(null);
  const [rateLimitResult, setRateLimitResult] = useState<RateLimitResult | null>(null);
  const [spoofResult, setSpoofResult] = useState<SpoofTestRun | null>(() => {
    try {
      const saved = localStorage.getItem('smtp_last_spoof_run');
      if (saved) return JSON.parse(saved);
    } catch (e) {}
    return DEFAULT_SPOOF_RUN;
  });
  const [error, setError] = useState('');
  const [activeView, setActiveView] = useState<'server' | 'relay' | 'rate-limit' | 'spoof-test' | 'spoof-logs' | 'header-parser' | 'ptr-lookup'>('spoof-test');

  // Reverse DNS (PTR) Lookup State
  const [ptrTarget, setPtrTarget] = useState<string>('209.85.220.41');
  const [ptrLoading, setPtrLoading] = useState<boolean>(false);
  const [ptrResult, setPtrResult] = useState<PtrLookupResult | null>(null);

  // Live Domain DNS Policy Lookup State
  const [dnsPolicyDomain, setDnsPolicyDomain] = useState<string>('google.com');
  const [dnsPolicySelector, setDnsPolicySelector] = useState<string>('');
  const [dnsPolicyLoading, setDnsPolicyLoading] = useState<boolean>(false);
  const [dnsPolicyResult, setDnsPolicyResult] = useState<DnsPolicyLookupResult | null>(null);

  // Raw Email Header Authenticity Analyzer state
  const SAMPLE_HEADER_ALIGNED = `Delivered-To: victim@target-domain.test
Received: by 2002:a05:6838:1309:: with SMTP id v9csp991201; Wed, 10 Nov 2026 12:00:00 -0800
Authentication-Results: mx.target-domain.test;
  spf=pass (google.com: domain of security-alerts@target-domain.test designates 192.168.10.25 as permitted sender) smtp.mailfrom=security-alerts@target-domain.test;
  dkim=pass header.i=@target-domain.test header.s=corp2026 header.b=X8fA9d1K;
  dmarc=pass (p=reject sp=reject dis=none) header.from=target-domain.test;
  arc=pass
Return-Path: <security-alerts@target-domain.test>
From: "Security Alerts" <security-alerts@target-domain.test>
To: "IT Team" <victim@target-domain.test>
Subject: Scheduled Security Infrastructure Audit Report
Date: Wed, 10 Nov 2026 12:00:00 GMT
Message-ID: <audit-probe-2026@target-domain.test>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8
X-Mailer: SecurityAuditTool/2.4`;

  const SAMPLE_HEADER_BEC_SPOOF = `Delivered-To: finance@target-domain.test
Received: by mail-relay.external-audit.test id ext-99812; Wed, 10 Nov 2026 12:05:00 -0800
Authentication-Results: mx.target-domain.test;
  spf=pass (google.com: domain of attacker-sender@external-audit.test designates 198.51.100.12 as permitted sender) smtp.mailfrom=attacker-sender@external-audit.test;
  dkim=pass header.i=@external-audit.test header.s=ext2026;
  dmarc=fail (p=reject sp=reject dis=reject) header.from=target-domain.test;
  arc=none
Return-Path: <bounce@external-audit.test>
Reply-To: phish-harvest@external-attacker.test
From: "Alice CEO (Executive Office)" <executive@target-domain.test>
To: "Finance Remittance" <finance@target-domain.test>
Subject: URGENT: Wire Transfer Authorization Request [Spoof Test]
Date: Wed, 10 Nov 2026 12:05:00 GMT
X-Priority: 1 (Highest)
Importance: High
X-Original-Sender: executive@target-domain.test
Message-ID: <bec-phish-99812@external-audit.test>`;

  const SAMPLE_HEADER_FAILED_SPOOF = `Delivered-To: security@target-domain.test
Authentication-Results: mx.target-domain.test;
  spf=fail (google.com: domain of attacker.test does not designate 192.168.1.1 as permitted sender) smtp.mailfrom=attacker.test;
  dkim=fail (signature verification failed) header.d=attacker.test;
  dmarc=fail (p=reject dis=reject) header.from=target-domain.test;
  arc=none
Return-Path: <spoof@attacker.test>
From: "Security System" <admin@target-domain.test>
To: "Security Team" <security@target-domain.test>
Subject: Security Credentials Expiration Warning
X-Bypass-Spam-Check: True`;

  const [rawInputHeaders, setRawInputHeaders] = useState<string>(SAMPLE_HEADER_BEC_SPOOF);
  const [parsedHeaderResult, setParsedHeaderResult] = useState<any>(null);
  const [parseLoading, setParseLoading] = useState<boolean>(false);

  // Open Relay configuration
  const [showRelayOptions, setShowRelayOptions] = useState(false);
  const [mailFrom, setMailFrom] = useState('relay-probe@external-audit.test');
  const [rcptTo, setRcptTo] = useState('nonexistent-relay-user@nonexistent-domain.test');
  const [copiedTranscript, setCopiedTranscript] = useState(false);

  // Rate Limiting configuration
  const [showRateLimitOptions, setShowRateLimitOptions] = useState(false);
  const [burstCount, setBurstCount] = useState('10');
  const [delayMs, setDelayMs] = useState('50');
  const [copiedRateLimit, setCopiedRateLimit] = useState(false);

  // Spoofing Test & Authentication-Results configuration
  const [showSpoofOptions, setShowSpoofOptions] = useState(false);
  const [spoofEnvelopeFrom, setSpoofEnvelopeFrom] = useState('attacker-sender@external-audit.test');
  const [spoofHeaderFrom, setSpoofHeaderFrom] = useState('executive@target-domain.test');
  const [spoofRcptTo, setSpoofRcptTo] = useState('security-test@target-domain.test');
  const [spoofSubject, setSpoofSubject] = useState('Urgent: Wire Transfer Request [Spoofing Test]');
  const [spoofSimulateDkim, setSpoofSimulateDkim] = useState('unaligned-pass');
  const [spoofStrictAlignment, setSpoofStrictAlignment] = useState(false);
  const [showCustomHeaderInput, setShowCustomHeaderInput] = useState(false);
  const [customRawHeaderInput, setCustomRawHeaderInput] = useState('');
  const [copiedAuthHeader, setCopiedAuthHeader] = useState(false);
  const [copiedSpoofJson, setCopiedSpoofJson] = useState(false);
  const [selectedPreset, setSelectedPreset] = useState<string>('mismatch');

  // Interactive SMTP Header Editor state (Return-Path, Reply-To, custom X-Headers)
  const [spoofReturnPath, setSpoofReturnPath] = useState('attacker-sender@external-audit.test');
  const [spoofReplyTo, setSpoofReplyTo] = useState('phish-harvest@external-attacker.test');
  const [spoofCustomHeaders, setSpoofCustomHeaders] = useState<CustomHeaderItem[]>([
    { id: 'hdr-1', name: 'X-Mailer', value: 'SecurityAuditTool/2.4 (Enterprise Probe)', enabled: true },
    { id: 'hdr-2', name: 'X-Priority', value: '1 (Highest)', enabled: true },
    { id: 'hdr-3', name: 'X-Original-Sender', value: 'executive@target-domain.test', enabled: true },
    { id: 'hdr-4', name: 'X-Custom-Auth-Token', value: 'sim-lab-token-99812', enabled: true },
    { id: 'hdr-5', name: 'X-Bypass-Spam-Check', value: 'True', enabled: false }
  ]);
  const [showHeaderEditor, setShowHeaderEditor] = useState(true);
  const [headerEditorTab, setHeaderEditorTab] = useState<'editor' | 'preview'>('editor');
  const [copiedMimeHeaders, setCopiedMimeHeaders] = useState(false);
  const [csvNotice, setCsvNotice] = useState<string | null>(null);

  // Email Body & Attachment Payload Simulation state
  const [spoofTextBody, setSpoofTextBody] = useState<string>(
    `URGENT: Executive Wire Transfer Authorization Required\n\nPlease review the attached invoice and approve the wire transfer of $48,500.00 to the updated vendor account prior to 5:00 PM EST.\n\nLink to Secure Portal: https://secure-verify.target-domain.test/auth/login\n\nRegards,\nExecutive Financial Office`
  );
  const [spoofHtmlBody, setSpoofHtmlBody] = useState<string>(
    `<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 8px; background-color: #ffffff; color: #111827;">\n  <h2 style="color: #d97706; margin-top: 0; font-size: 18px;">⚠️ URGENT: Action Required on Pending Remittance</h2>\n  <p>Dear Finance Team,</p>\n  <p>Please review and execute the wire transfer of <strong>$48,500.00</strong> to our updated vendor account before end of day.</p>\n  <div style="background-color: #f3f4f6; padding: 15px; border-left: 4px solid #2563eb; margin: 20px 0; border-radius: 4px;">\n    <p style="margin: 0; font-weight: bold; color: #1f2937;">Vendor Reference: INV-2026-99812</p>\n    <p style="margin: 5px 0 0 0; color: #4b5563; font-size: 13px;">Attached Payload: Urgent_Remittance_Inv9912.docm</p>\n  </div>\n  <a href="https://secure-verify.target-domain.test/auth/login" style="display: inline-block; background-color: #2563eb; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: bold; font-size: 13px;">Review & Approve Transfer</a>\n  <p style="color: #6b7280; font-size: 11px; margin-top: 25px; border-top: 1px solid #e5e7eb; padding-top: 10px;">This is an automated priority message sent via Corporate ERP System.</p>\n</div>`
  );
  const [bodyTab, setBodyTab] = useState<'html' | 'preview' | 'plain'>('html');
  const [showBodyEditor, setShowBodyEditor] = useState<boolean>(true);
  const [mockAttachments, setMockAttachments] = useState<MockAttachmentItem[]>([
    {
      id: 'att-1',
      filename: 'Urgent_Remittance_Inv9912.docm',
      fileType: 'macro_doc',
      fileSize: '142 KB',
      threatCategory: 'VBA AutoOpen Macro Payload',
      enabled: true
    },
    {
      id: 'att-2',
      filename: 'Microsoft365_Login_Update.html',
      fileType: 'html_lure',
      fileSize: '48 KB',
      threatCategory: 'HTML Credential Harvest Lure',
      enabled: false
    }
  ]);

  const handleAddCustomHeader = (name = 'X-Custom-Header', value = '') => {
    const newHeader: CustomHeaderItem = {
      id: `hdr-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`,
      name,
      value,
      enabled: true
    };
    setSpoofCustomHeaders((prev) => [...prev, newHeader]);
  };

  const handleRemoveCustomHeader = (id: string) => {
    setSpoofCustomHeaders((prev) => prev.filter((h) => h.id !== id));
  };

  const handleUpdateCustomHeader = (id: string, field: 'name' | 'value' | 'enabled', val: any) => {
    setSpoofCustomHeaders((prev) =>
      prev.map((h) => (h.id === id ? { ...h, [field]: val } : h))
    );
  };

  const handleApplyHeaderPreset = (presetKey: string) => {
    if (presetKey === 'bec-redirect') {
      setSpoofReturnPath(spoofEnvelopeFrom);
      setSpoofReplyTo('phish-harvest@external-attacker.test');
      setSpoofCustomHeaders([
        { id: `hdr-${Date.now()}-1`, name: 'X-Priority', value: '1 (Highest)', enabled: true },
        { id: `hdr-${Date.now()}-2`, name: 'X-MSMail-Priority', value: 'High', enabled: true },
        { id: `hdr-${Date.now()}-3`, name: 'X-Action-Required', value: 'Urgent Wire Confirmation', enabled: true }
      ]);
    } else if (presetKey === 'perimeter-bypass') {
      setSpoofReturnPath(spoofEnvelopeFrom);
      setSpoofReplyTo('');
      setSpoofCustomHeaders([
        { id: `hdr-${Date.now()}-1`, name: 'X-Bypass-Spam-Check', value: '1', enabled: true },
        { id: `hdr-${Date.now()}-2`, name: 'X-Whitelist-Auth', value: 'Internal-Edge-Trusted', enabled: true },
        { id: `hdr-${Date.now()}-3`, name: 'X-Spam-Flag', value: 'NO', enabled: true },
        { id: `hdr-${Date.now()}-4`, name: 'X-Internal-Routing', value: 'Direct-Delivery', enabled: true }
      ]);
    } else if (presetKey === 'return-path-divert') {
      setSpoofReturnPath('bounce-sinkhole@divert-domain.test');
      setSpoofReplyTo('helpdesk@target-domain.test');
      setSpoofCustomHeaders([
        { id: `hdr-${Date.now()}-1`, name: 'X-Original-Sender', value: 'executive@target-domain.test', enabled: true },
        { id: `hdr-${Date.now()}-2`, name: 'X-Diagnostic-Trace', value: 'Edge-MTA-Audit', enabled: true }
      ]);
    } else {
      // standard baseline
      setSpoofReturnPath(spoofEnvelopeFrom);
      setSpoofReplyTo('');
      setSpoofCustomHeaders([
        { id: `hdr-${Date.now()}-1`, name: 'X-Mailer', value: 'SecurityAuditTool/2.4 (Enterprise Probe)', enabled: true },
        { id: `hdr-${Date.now()}-2`, name: 'X-Priority', value: '3 (Normal)', enabled: true }
      ]);
    }
  };

  const handleAddMockAttachment = (
    fileType: MockAttachmentItem['fileType'] = 'macro_doc',
    customName?: string,
    customCat?: string,
    customSize = '128 KB'
  ) => {
    let filename = customName || 'Payroll_Adjustment.docm';
    let threatCategory = customCat || 'VBA AutoOpen Macro Payload';

    if (!customName) {
      if (fileType === 'macro_doc') {
        filename = 'Invoice_Remittance_Q4.docm';
        threatCategory = 'VBA AutoOpen Macro Payload';
      } else if (fileType === 'weaponized_pdf') {
        filename = 'Payroll_Adjustment.pdf';
        threatCategory = 'Embedded JS / Launch Action PDF';
      } else if (fileType === 'executable') {
        filename = 'Security_Patch_Update.exe';
        threatCategory = 'PE32 Executable Binary Payload';
      } else if (fileType === 'archive') {
        filename = 'Purchase_Orders_Pack.zip';
        threatCategory = 'Password-Protected Zip Archive';
      } else if (fileType === 'html_lure') {
        filename = 'Corporate_MFA_Login.html';
        threatCategory = 'HTML Credential Harvesting Frame';
      }
    }

    const newAtt: MockAttachmentItem = {
      id: `att-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`,
      filename,
      fileType,
      fileSize: customSize,
      threatCategory,
      enabled: true
    };
    setMockAttachments((prev) => [...prev, newAtt]);
    showToast(`Added attachment payload: ${filename}`, 'info');
  };

  const handleRemoveMockAttachment = (id: string) => {
    setMockAttachments((prev) => prev.filter((a) => a.id !== id));
  };

  const handleToggleMockAttachment = (id: string) => {
    setMockAttachments((prev) =>
      prev.map((a) => (a.id === id ? { ...a, enabled: !a.enabled } : a))
    );
  };

  const handleUpdateMockAttachment = (id: string, field: keyof MockAttachmentItem, val: any) => {
    setMockAttachments((prev) =>
      prev.map((a) => (a.id === id ? { ...a, [field]: val } : a))
    );
  };

  const handleApplyBodyTemplate = (templateKey: string) => {
    if (templateKey === 'bec-wire') {
      setSpoofSubject('URGENT: Executive Wire Transfer Authorization Required');
      setSpoofTextBody(`URGENT: Executive Wire Transfer Authorization Required\n\nPlease review the attached invoice and approve the wire transfer of $48,500.00 to the updated vendor account prior to 5:00 PM EST.\n\nLink to Secure Portal: https://secure-verify.target-domain.test/auth/login\n\nRegards,\nExecutive Financial Office`);
      setSpoofHtmlBody(`<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 8px; background-color: #ffffff; color: #111827;">\n  <h2 style="color: #d97706; margin-top: 0; font-size: 18px;">⚠️ URGENT: Action Required on Pending Remittance</h2>\n  <p>Dear Finance Team,</p>\n  <p>Please review and execute the wire transfer of <strong>$48,500.00</strong> to our updated vendor account before end of day.</p>\n  <div style="background-color: #f3f4f6; padding: 15px; border-left: 4px solid #2563eb; margin: 20px 0; border-radius: 4px;">\n    <p style="margin: 0; font-weight: bold; color: #1f2937;">Vendor Reference: INV-2026-99812</p>\n    <p style="margin: 5px 0 0 0; color: #4b5563; font-size: 13px;">Attached Payload: Urgent_Remittance_Inv9912.docm</p>\n  </div>\n  <a href="https://secure-verify.target-domain.test/auth/login" style="display: inline-block; background-color: #2563eb; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: bold; font-size: 13px;">Review & Approve Transfer</a>\n  <p style="color: #6b7280; font-size: 11px; margin-top: 25px; border-top: 1px solid #e5e7eb; padding-top: 10px;">This is an automated priority message sent via Corporate ERP System.</p>\n</div>`);
      setMockAttachments([
        { id: 'att-1', filename: 'Urgent_Remittance_Inv9912.docm', fileType: 'macro_doc', fileSize: '142 KB', threatCategory: 'VBA AutoOpen Macro Payload', enabled: true }
      ]);
      showToast('Loaded template: Urgent BEC Wire Transfer', 'info');
    } else if (templateKey === 'm365-password') {
      setSpoofSubject('Action Required: Your Microsoft 365 Password Expires Today');
      setSpoofTextBody(`Microsoft 365 Password Expiration Notice\n\nYour organization password will expire in 2 hours. Keep your current password by verifying your credentials now:\n\nPortal: https://login.microsoft365-verify.com/auth\n\nIT Support Desk`);
      setSpoofHtmlBody(`<div style="font-family: Arial, sans-serif; max-width: 580px; margin: 0 auto; padding: 24px; border: 1px solid #e5e7eb; border-radius: 8px; background-color: #ffffff; color: #000000;">\n  <div style="display: flex; align-items: center; margin-bottom: 20px;">\n    <span style="font-size: 20px; font-weight: bold; color: #0078d4;">Microsoft 365</span>\n  </div>\n  <h3 style="font-size: 16px; font-weight: 600; color: #111827;">Your password is set to expire today</h3>\n  <p style="font-size: 14px; color: #374151;">Your password for <code style="background-color: #f3f4f6; padding: 2px 6px; border-radius: 4px;">security-test@target-domain.test</code> expires in 2 hours. Keep your current password by verifying your account details.</p>\n  <div style="margin: 24px 0;">\n    <a href="https://login.microsoft365-verify.com/auth" style="background-color: #0078d4; color: #ffffff; padding: 12px 24px; font-size: 14px; font-weight: 600; text-decoration: none; border-radius: 4px; display: inline-block;">Keep Same Password</a>\n  </div>\n  <p style="font-size: 12px; color: #6b7280;">If no action is taken, access to your mailbox and SharePoint document repositories will be suspended.</p>\n</div>`);
      setMockAttachments([
        { id: 'att-m365', filename: 'Microsoft365_Login_Update.html', fileType: 'html_lure', fileSize: '48 KB', threatCategory: 'HTML Credential Harvesting Frame', enabled: true }
      ]);
      showToast('Loaded template: M365 Password Expiration Lure', 'info');
    } else if (templateKey === 'vendor-invoice') {
      setSpoofSubject('Overdue Invoice #INV-88912 Notice - Final Demand');
      setSpoofTextBody(`Notice of Overdue Account\n\nPlease find attached the overdue invoice statement INV-88912. Immediate payment is required to avoid service disconnection.\n\nAttached: Statement_INV88912.pdf`);
      setSpoofHtmlBody(`<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #d1d5db; border-radius: 8px;">\n  <h3 style="color: #dc2626;">Statement of Overdue Account - INV-88912</h3>\n  <p>Dear Customer,</p>\n  <p>Your account remains past due. Please review the attached document <strong>Statement_INV88912.pdf</strong> for itemized charges.</p>\n  <p>To make an immediate credit card or ACH transfer, click below:</p>\n  <a href="https://185.220.101.5/pay/inv88912" style="background-color: #dc2626; color: white; padding: 10px 18px; text-decoration: none; border-radius: 4px; font-weight: bold;">Pay Invoice Online</a>\n</div>`);
      setMockAttachments([
        { id: 'att-pdf', filename: 'Statement_INV88912.pdf', fileType: 'weaponized_pdf', fileSize: '210 KB', threatCategory: 'Embedded JS / Launch Action PDF', enabled: true }
      ]);
      showToast('Loaded template: Overdue Invoice Lure', 'info');
    }
  };

  const generateLiveMimePreview = () => {
    const effectiveRetPath = spoofReturnPath.trim() || spoofEnvelopeFrom.trim();
    const activeHeaders = spoofCustomHeaders.filter((h) => h.enabled && h.name.trim());
    const activeAtts = mockAttachments.filter((a) => a.enabled);
    const nowIso = new Date().toUTCString();
    const envDomain = spoofEnvelopeFrom.includes('@') ? spoofEnvelopeFrom.split('@')[1] : 'external-audit.test';
    const boundaryMixed = `----=_NextPart_000_${Date.now()}_MIXED`;
    const boundaryAlt = `----=_NextPart_001_${Date.now()}_ALT`;
    const hasAtts = activeAtts.length > 0;

    const lines = [
      `Return-Path: <${effectiveRetPath}>`,
      `Received: from mail-relay.test (relay.test [192.168.10.50]) by ${host || 'mailgw01.security.test'} with ESMTP id SEC-PROBE-${Date.now()}; ${nowIso}`,
      `Date: ${nowIso}`,
      `From: ${spoofHeaderFrom}`,
      ...(spoofReplyTo.trim() ? [`Reply-To: <${spoofReplyTo.trim()}>`] : []),
      `To: ${spoofRcptTo}`,
      `Subject: ${spoofSubject}`,
      `Message-ID: <audit-probe-${Date.now()}@${envDomain}>`,
      `MIME-Version: 1.0`,
      hasAtts
        ? `Content-Type: multipart/mixed; boundary="${boundaryMixed}"`
        : spoofHtmlBody
        ? `Content-Type: multipart/alternative; boundary="${boundaryAlt}"`
        : `Content-Type: text/plain; charset=UTF-8`,
      ...activeHeaders.map((h) => `${h.name.trim()}: ${h.value.trim()}`),
      ''
    ];

    if (hasAtts) {
      lines.push(`--${boundaryMixed}`);
      lines.push(`Content-Type: multipart/alternative; boundary="${boundaryAlt}"`, '');
    }

    if (spoofHtmlBody || hasAtts) {
      if (spoofTextBody || !spoofHtmlBody) {
        lines.push(`--${boundaryAlt}`);
        lines.push(`Content-Type: text/plain; charset=UTF-8`, '');
        lines.push(spoofTextBody || 'Simulated Phishing Payload Text');
        lines.push('');
      }

      if (spoofHtmlBody) {
        lines.push(`--${boundaryAlt}`);
        lines.push(`Content-Type: text/html; charset=UTF-8`, '');
        lines.push(spoofHtmlBody);
        lines.push('');
      }

      lines.push(`--${boundaryAlt}--`);
      lines.push('');
    } else {
      lines.push(spoofTextBody || 'Simulated Phishing Payload Text');
    }

    if (hasAtts) {
      activeAtts.forEach((att) => {
        lines.push(`--${boundaryMixed}`);
        lines.push(`Content-Type: application/octet-stream; name="${att.filename}"`);
        lines.push(`Content-Transfer-Encoding: base64`);
        lines.push(`Content-Disposition: attachment; filename="${att.filename}"`);
        lines.push(`X-Payload-Threat-Category: ${att.threatCategory}`);
        lines.push('');
        lines.push(`TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAA`);
        lines.push(`[SIMULATED BASE64 BINARY PAYLOAD STREAM FOR ${att.filename.toUpperCase()} (${att.fileSize})]`);
        lines.push('');
      });
      lines.push(`--${boundaryMixed}--`);
    }

    return lines.join('\r\n');
  };

  const handleCopyLiveMime = () => {
    navigator.clipboard.writeText(generateLiveMimePreview());
    setCopiedMimeHeaders(true);
    setTimeout(() => setCopiedMimeHeaders(false), 2000);
  };

  const handleExportDmarcFailuresCsvFromLogs = () => {
    try {
      const saved = localStorage.getItem('smtp_simulated_probes_history');
      let records: SimulatedProbe[] = saved ? JSON.parse(saved) : [];
      let failures = records.filter((p) => p.dmarcResult === 'Fail' || p.dmarcResult === 'SoftFail');

      if (failures.length === 0 && spoofResult) {
        const dmarcResult = spoofResult.analysis.alignmentSummary.verdict === 'PASSED_ALIGNMENT'
          ? 'Pass'
          : spoofResult.analysis.spf.status === 'softfail'
          ? 'SoftFail'
          : 'Fail';

        if (dmarcResult === 'Fail' || dmarcResult === 'SoftFail') {
          failures = [
            {
              id: `probe-current-${Date.now()}`,
              timestamp: spoofResult.timestamp,
              scenario: spoofResult.subject,
              attackVector: 'Direct Spoof',
              headerFrom: spoofResult.headerFrom,
              envelopeFrom: spoofResult.envelopeFrom,
              headerDomain: spoofResult.analysis.headerFromDomain,
              envelopeDomain: spoofResult.analysis.envelopeDomain,
              dmarcResult,
              spfResult: spoofResult.analysis.spf.status,
              dkimResult: spoofResult.analysis.dkim.status,
              spfAligned: spoofResult.analysis.spf.aligned,
              dkimAligned: spoofResult.analysis.dkim.aligned,
              disposition: (spoofResult.analysis.dmarc.disposition as any) || 'reject',
              simulatedReason: spoofResult.analysis.dmarc.failureReason || spoofResult.analysis.dmarc.details,
              returnPath: spoofResult.returnPath || spoofResult.envelopeFrom,
              replyTo: spoofResult.replyTo || '',
              customHeadersSummary: spoofResult.customHeaders?.map((h) => `${h.name}: ${h.value}`).join('; ') || ''
            }
          ];
        }
      }

      if (failures.length === 0) {
        alert('No DMARC authentication failure records found in current test runs.');
        return;
      }

      const csvHeaders = [
        'Probe_ID',
        'Timestamp_Epoch',
        'Date_Time_UTC',
        'Scenario_Name',
        'Attack_Vector',
        'RFC5322_Header_From',
        'RFC5321_Envelope_MailFrom',
        'Header_Domain',
        'Envelope_Domain',
        'DMARC_Result',
        'SPF_Authentication_Result',
        'DKIM_Authentication_Result',
        'SPF_Identifier_Aligned',
        'DKIM_Identifier_Aligned',
        'Policy_Disposition',
        'Failure_Reason_And_Analysis',
        'MIME_Return_Path',
        'MIME_Reply_To',
        'Custom_X_Headers'
      ];

      const escapeCell = (val: any) => {
        if (val === null || val === undefined) return '""';
        const str = String(val).replace(/"/g, '""');
        return `"${str}"`;
      };

      const csvRows = failures.map((p) => [
        escapeCell(p.id),
        escapeCell(p.timestamp),
        escapeCell(new Date(p.timestamp).toISOString()),
        escapeCell(p.scenario),
        escapeCell(p.attackVector),
        escapeCell(p.headerFrom),
        escapeCell(p.envelopeFrom),
        escapeCell(p.headerDomain),
        escapeCell(p.envelopeDomain),
        escapeCell(p.dmarcResult),
        escapeCell(p.spfResult),
        escapeCell(p.dkimResult),
        escapeCell(p.spfAligned ? 'TRUE' : 'FALSE'),
        escapeCell(p.dkimAligned ? 'TRUE' : 'FALSE'),
        escapeCell(p.disposition),
        escapeCell(p.simulatedReason),
        escapeCell(p.returnPath || p.envelopeFrom),
        escapeCell(p.replyTo || ''),
        escapeCell(p.customHeadersSummary || '')
      ].join(','));

      const csvContent = [csvHeaders.join(','), ...csvRows].join('\r\n');
      const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      const dateStamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const filename = `dmarc_authentication_failures_report_${dateStamp}.csv`;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      setCsvNotice(`Downloaded report containing ${failures.length} DMARC authentication failure incident(s).`);
      setTimeout(() => setCsvNotice(null), 4500);
    } catch (e: any) {
      alert(`CSV Export failed: ${e.message}`);
    }
  };

  const validateInputs = () => {
    if (!isValidTarget(host)) {
      setError('Invalid host. Please enter a valid IP address or hostname.');
      return false;
    }

    if (!isValidPort(port)) {
      setError('Invalid port. Please enter a valid port number (1-65535).');
      return false;
    }

    return true;
  };

  const handleTestServer = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!validateInputs()) return;

    setLoading(true);
    setError('');
    setActiveView('server');

    try {
      const response = await fetch(getApiUrl('/api/smtp'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, port: parseInt(port, 10), security })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'Failed to test SMTP server');
      }

      setResult(data);
    } catch (err: any) {
      setError(err.message || 'An unknown error occurred');
    } finally {
      setLoading(false);
    }
  };

  const handleTestOpenRelay = async () => {
    if (!validateInputs()) return;

    setRelayLoading(true);
    setError('');
    setActiveView('relay');

    try {
      const response = await fetch(getApiUrl('/api/smtp/open-relay'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          host, 
          port: parseInt(port, 10), 
          security,
          mailFrom: mailFrom.trim() || 'relay-probe@external-audit.test',
          rcptTo: rcptTo.trim() || 'nonexistent-relay-user@nonexistent-domain.test'
        })
      });

      const data = await response.json();

      if (!response.ok) {
        if (data.transcript) {
          setRelayResult(data);
        }
        throw new Error(data.error || 'Failed to execute Open Relay test');
      }

      setRelayResult(data);
    } catch (err: any) {
      setError(err.message || 'An unknown error occurred while testing for open relay');
    } finally {
      setRelayLoading(false);
    }
  };

  const handleTestRateLimit = async () => {
    if (!validateInputs()) return;

    setRateLimitLoading(true);
    setError('');
    setActiveView('rate-limit');

    try {
      const response = await fetch(getApiUrl('/api/smtp/rate-limit'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          host, 
          port: parseInt(port, 10), 
          security,
          burstCount: parseInt(burstCount, 10) || 10,
          delayMs: parseInt(delayMs, 10) || 50
        })
      });

      const data = await response.json();

      if (!response.ok) {
        if (data.attempts) {
          setRateLimitResult(data);
        }
        throw new Error(data.error || 'Failed to execute Rate Limiting test');
      }

      setRateLimitResult(data);
    } catch (err: any) {
      setError(err.message || 'An unknown error occurred while testing rate limiting');
    } finally {
      setRateLimitLoading(false);
    }
  };

  const handleCopyTranscript = () => {
    if (!relayResult?.transcript) return;
    const text = relayResult.transcript
      .map(t => {
        if (t.direction === 'client') return `CLIENT -> ${t.message}`;
        if (t.direction === 'gateway') return `SERVER <- ${t.message}`;
        return `[*] ${t.message}`;
      })
      .join('\n');

    navigator.clipboard.writeText(text);
    setCopiedTranscript(true);
    setTimeout(() => setCopiedTranscript(false), 2000);
  };

  const handleCopyRateLimitReport = () => {
    if (!rateLimitResult) return;
    const jsonStr = JSON.stringify(rateLimitResult, null, 2);
    navigator.clipboard.writeText(jsonStr);
    setCopiedRateLimit(true);
    setTimeout(() => setCopiedRateLimit(false), 2000);
  };

  const handleCopyAuthHeader = () => {
    if (!spoofResult?.rawAuthResultsHeader) return;
    navigator.clipboard.writeText(spoofResult.rawAuthResultsHeader);
    setCopiedAuthHeader(true);
    setTimeout(() => setCopiedAuthHeader(false), 2000);
  };

  const handleCopySpoofJson = () => {
    if (!spoofResult) return;
    navigator.clipboard.writeText(JSON.stringify(spoofResult, null, 2));
    setCopiedSpoofJson(true);
    setTimeout(() => setCopiedSpoofJson(false), 2000);
  };

  const parseAuthResultsText = (rawHeader: string): SpoofAnalysis => {
    const getOrg = (domain: string) => {
      const parts = domain.split('.');
      return parts.length > 2 ? parts.slice(-2).join('.') : domain;
    };

    // SPF matches
    const spfMatch = rawHeader.match(/spf=([a-z]+)/i);
    const spfStatus = (spfMatch ? spfMatch[1].toLowerCase() : 'none') as 'pass' | 'fail' | 'softfail' | 'neutral' | 'none';
    const mailfromMatch = rawHeader.match(/smtp\.mailfrom=([^\s;]+)/i) || rawHeader.match(/domain of ([^\s;\)]+)/i);
    let envelopeDomain = '';
    if (mailfromMatch) {
      const addr = mailfromMatch[1].replace(/[<>]/g, '');
      envelopeDomain = addr.includes('@') ? addr.split('@')[1].toLowerCase() : addr.toLowerCase();
    }

    // DKIM matches
    const dkimMatch = rawHeader.match(/dkim=([a-z]+)/i);
    const dkimStatus = (dkimMatch ? dkimMatch[1].toLowerCase() : 'none') as 'pass' | 'fail' | 'none';
    const dkimDomainMatch = rawHeader.match(/header\.[di]=@?([^\s;]+)/i);
    const dkimSelectorMatch = rawHeader.match(/header\.s=([^\s;]+)/i);
    const dkimSigningDomain = dkimDomainMatch ? dkimDomainMatch[1].toLowerCase() : '';
    const dkimSelector = dkimSelectorMatch ? dkimSelectorMatch[1] : '';

    // DMARC matches
    const dmarcMatch = rawHeader.match(/dmarc=([a-z]+)/i);
    const dmarcStatus = (dmarcMatch ? dmarcMatch[1].toLowerCase() : 'none') as 'pass' | 'fail';
    const headerFromMatch = rawHeader.match(/header\.from=([^\s;]+)/i);
    const headerDomain = headerFromMatch ? headerFromMatch[1].toLowerCase() : '';
    const policyMatch = rawHeader.match(/\bp=([a-z]+)/i);
    const dispositionMatch = rawHeader.match(/\bdis=([a-z]+)/i);

    const policy = policyMatch ? policyMatch[1].toLowerCase() : 'reject';
    const disposition = dispositionMatch ? dispositionMatch[1].toLowerCase() : (dmarcStatus === 'pass' ? 'none' : 'reject');

    const spfAligned = Boolean(envelopeDomain && headerDomain && getOrg(envelopeDomain) === getOrg(headerDomain));
    const dkimAligned = Boolean(dkimSigningDomain && headerDomain && getOrg(dkimSigningDomain) === getOrg(headerDomain));
    const dmarcEnforced = dmarcStatus === 'fail' && policy === 'reject';

    return {
      headerFromDomain: headerDomain || 'unknown-target.test',
      envelopeDomain: envelopeDomain || 'unknown-sender.test',
      dkimSigningDomain: dkimSigningDomain || 'none',
      spf: {
        status: spfStatus,
        envelopeDomain: envelopeDomain || 'unknown-sender.test',
        headerDomain: headerDomain || 'unknown-target.test',
        aligned: spfAligned,
        alignmentType: 'relaxed',
        details: `SPF authentication evaluated on envelope '${envelopeDomain || 'none'}': ${spfStatus.toUpperCase()}`,
        failureReason: !spfAligned
          ? `SPF Alignment Failed: RFC5321.MailFrom domain '${envelopeDomain || 'unknown'}' does not match RFC5322.From domain '${headerDomain || 'unknown'}'.`
          : null
      },
      dkim: {
        status: dkimStatus,
        signingDomain: dkimSigningDomain || 'none',
        headerDomain: headerDomain || 'unknown-target.test',
        selector: dkimSelector || 'default',
        aligned: dkimAligned,
        details: dkimSigningDomain ? `DKIM signature evaluated for d='${dkimSigningDomain}': ${dkimStatus.toUpperCase()}` : 'No DKIM signature found.',
        failureReason: !dkimAligned
          ? (dkimStatus === 'none' ? 'DKIM Alignment Failed: No valid signature found.' : `DKIM Alignment Failed: DKIM signing domain '${dkimSigningDomain}' does not match Header From '${headerDomain}'.`)
          : null
      },
      dmarc: {
        status: dmarcStatus === 'pass' ? 'pass' : 'fail',
        policy,
        disposition,
        details: dmarcStatus === 'pass'
          ? 'DMARC Passed: Domain identifier alignment satisfied.'
          : `DMARC Failed: Alignment failure. Target domain '${headerDomain}' requires DMARC alignment under policy p=${policy}.`,
        failureReason: dmarcStatus !== 'pass'
          ? `Alignment Mismatch: Sender attempted to forge Header From '${headerDomain}' using relay '${envelopeDomain}'. Policy disposition: ${disposition}.`
          : null
      },
      alignmentSummary: {
        spfAligned,
        dkimAligned,
        dmarcEnforced,
        verdict: (!spfAligned && !dkimAligned) || dmarcStatus === 'fail' ? 'ALIGNMENT_FAILURE' : 'PASSED_ALIGNMENT'
      }
    };
  };

  const handleParseCustomHeader = () => {
    if (!customRawHeaderInput.trim()) return;
    const analysis = parseAuthResultsText(customRawHeaderInput);
    const authservMatch = customRawHeaderInput.match(/Authentication-Results:\s*([^\s;]+)/i);
    const authservId = authservMatch ? authservMatch[1] : (host || 'gateway.local');

    const updatedRun: SpoofTestRun = {
      timestamp: Date.now(),
      host: host || authservId,
      port: parseInt(port, 10) || 25,
      connected: true,
      smtpCode: analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE' ? 550 : 250,
      smtpResponse: analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE'
        ? `550 5.7.1 DMARC policy violation: alignment failed for header.from=${analysis.headerFromDomain}`
        : '250 2.0.0 Message accepted and aligned',
      gatewayAuthservId: authservId,
      envelopeFrom: `probe@${analysis.envelopeDomain}`,
      headerFrom: `user@${analysis.headerFromDomain}`,
      rcptTo: `recipient@${analysis.headerFromDomain}`,
      subject: 'Custom Raw Header Analysis Run',
      rawAuthResultsHeader: customRawHeaderInput.trim(),
      analysis,
      transcript: [
        { direction: 'info', message: 'Parsed custom Authentication-Results header submitted by operator.', timestamp: Date.now() },
        { direction: 'gateway', message: `Parsed Gateway Authserv-ID: ${authservId}`, timestamp: Date.now() },
        { direction: 'gateway', message: `SPF Result: ${analysis.spf.status.toUpperCase()} (Aligned: ${analysis.spf.aligned ? 'YES' : 'NO'})`, timestamp: Date.now() },
        { direction: 'gateway', message: `DKIM Result: ${analysis.dkim.status.toUpperCase()} (Aligned: ${analysis.dkim.aligned ? 'YES' : 'NO'})`, timestamp: Date.now() },
        { direction: 'gateway', message: `DMARC Verdict: ${analysis.dmarc.status.toUpperCase()} (Policy: ${analysis.dmarc.policy})`, timestamp: Date.now() }
      ]
    };

    setSpoofResult(updatedRun);
    localStorage.setItem('smtp_last_spoof_run', JSON.stringify(updatedRun));
    setActiveView('spoof-logs');
    setShowCustomHeaderInput(false);
  };

  const recordProbeToHistory = (run: SpoofTestRun, scenarioName: string, vector: SimulatedProbe['attackVector']) => {
    try {
      const saved = localStorage.getItem('smtp_simulated_probes_history');
      const existing: SimulatedProbe[] = saved ? JSON.parse(saved) : [];
      const dmarcResult = run.analysis.alignmentSummary.verdict === 'PASSED_ALIGNMENT' 
        ? 'Pass' 
        : run.analysis.spf.status === 'softfail'
        ? 'SoftFail'
        : 'Fail';

      const newProbe: SimulatedProbe = {
        id: `probe-live-${Date.now()}`,
        timestamp: run.timestamp || Date.now(),
        scenario: scenarioName,
        attackVector: vector,
        headerFrom: run.headerFrom,
        envelopeFrom: run.envelopeFrom,
        headerDomain: run.analysis.headerFromDomain,
        envelopeDomain: run.analysis.envelopeDomain,
        dmarcResult,
        spfResult: run.analysis.spf.status,
        dkimResult: run.analysis.dkim.status,
        spfAligned: run.analysis.spf.aligned,
        dkimAligned: run.analysis.dkim.aligned,
        disposition: (run.analysis.dmarc.disposition as any) || (dmarcResult === 'Pass' ? 'none' : 'reject'),
        simulatedReason: run.analysis.dmarc.failureReason || run.analysis.dmarc.details,
        returnPath: run.returnPath || run.envelopeFrom,
        replyTo: run.replyTo || '',
        customHeadersSummary: run.customHeaders && run.customHeaders.length > 0 ? run.customHeaders.map(h => `${h.name}: ${h.value}`).join('; ') : ''
      };

      const updated = [newProbe, ...existing.filter((p) => p.id !== newProbe.id)];
      localStorage.setItem('smtp_simulated_probes_history', JSON.stringify(updated.slice(0, 50)));
    } catch (e) {}
  };

  const handleSelectProbeFromChart = (probe: SimulatedProbe) => {
    const rawHeader = `Authentication-Results: ${probe.headerDomain};
  spf=${probe.spfResult} (${probe.envelopeDomain}: domain of ${probe.envelopeFrom} designates 192.168.10.50 as permitted sender) smtp.mailfrom=${probe.envelopeFrom};
  dkim=${probe.dkimResult} header.d=${probe.envelopeDomain} header.s=probe2026;
  dmarc=${probe.dmarcResult.toLowerCase()} (p=${probe.disposition === 'none' ? 'none' : 'reject'} dis=${probe.disposition}) header.from=${probe.headerDomain};
  arc=none`;

    const updatedRun: SpoofTestRun = {
      timestamp: probe.timestamp,
      host: host || 'mailgw01.security.test',
      port: parseInt(port, 10) || 25,
      connected: true,
      smtpCode: probe.dmarcResult === 'Fail' ? 550 : probe.dmarcResult === 'SoftFail' ? 451 : 250,
      smtpResponse: probe.dmarcResult === 'Fail'
        ? `550 5.7.1 Message rejected due to DMARC policy (p=reject, alignment failed)`
        : probe.dmarcResult === 'SoftFail'
        ? `451 4.7.1 Message quarantined (SPF SoftFail ~all)`
        : `250 2.0.0 Message accepted and aligned with DMARC`,
      gatewayAuthservId: host || 'mailgw01.security.test',
      envelopeFrom: probe.envelopeFrom,
      headerFrom: probe.headerFrom,
      rcptTo: `audit-test@${probe.headerDomain}`,
      subject: `[Audit Probe] ${probe.scenario}`,
      rawAuthResultsHeader: rawHeader,
      analysis: {
        headerFromDomain: probe.headerDomain,
        envelopeDomain: probe.envelopeDomain,
        dkimSigningDomain: probe.envelopeDomain,
        spf: {
          status: probe.spfResult,
          envelopeDomain: probe.envelopeDomain,
          headerDomain: probe.headerDomain,
          aligned: probe.spfAligned,
          alignmentType: 'relaxed',
          details: probe.simulatedReason,
          failureReason: probe.spfAligned ? null : `SPF Alignment Failed: Envelope domain '${probe.envelopeDomain}' != Header domain '${probe.headerDomain}'.`
        },
        dkim: {
          status: probe.dkimResult,
          signingDomain: probe.envelopeDomain,
          headerDomain: probe.headerDomain,
          selector: 'probe2026',
          aligned: probe.dkimAligned,
          details: `DKIM verification status: ${probe.dkimResult} for signing domain ${probe.envelopeDomain}.`,
          failureReason: probe.dkimAligned ? null : `DKIM Alignment Failed: Signing domain '${probe.envelopeDomain}' != Header domain '${probe.headerDomain}'.`
        },
        dmarc: {
          status: probe.dmarcResult === 'Pass' ? 'pass' : 'fail',
          policy: probe.disposition === 'none' ? 'none' : 'reject',
          disposition: probe.disposition,
          details: probe.simulatedReason,
          failureReason: probe.dmarcResult === 'Pass' ? null : probe.simulatedReason
        },
        alignmentSummary: {
          spfAligned: probe.spfAligned,
          dkimAligned: probe.dkimAligned,
          dmarcEnforced: probe.dmarcResult === 'Fail',
          verdict: probe.dmarcResult === 'Pass' ? 'PASSED_ALIGNMENT' : 'ALIGNMENT_FAILURE'
        }
      },
      transcript: [
        { direction: 'client', message: `CONNECT ${host || 'mailgw01.security.test'}:25`, timestamp: probe.timestamp },
        { direction: 'gateway', message: `220 ${host || 'mailgw01.security.test'} ESMTP Postfix`, code: 220, timestamp: probe.timestamp },
        { direction: 'client', message: `MAIL FROM:<${probe.envelopeFrom}>`, timestamp: probe.timestamp },
        { direction: 'gateway', message: `250 2.1.0 Ok`, code: 250, timestamp: probe.timestamp },
        { direction: 'client', message: `RCPT TO:<audit-test@${probe.headerDomain}>`, timestamp: probe.timestamp },
        { direction: 'gateway', message: `250 2.1.5 Ok`, code: 250, timestamp: probe.timestamp },
        { direction: 'client', message: `DATA (From: ${probe.headerFrom})`, timestamp: probe.timestamp },
        {
          direction: 'gateway',
          message: probe.dmarcResult === 'Fail'
            ? `550 5.7.1 Message rejected due to DMARC policy (p=reject, alignment failed)`
            : probe.dmarcResult === 'SoftFail'
            ? `451 4.7.1 Message quarantined (SPF SoftFail ~all)`
            : `250 2.0.0 Message accepted and delivered`,
          code: probe.dmarcResult === 'Fail' ? 550 : probe.dmarcResult === 'SoftFail' ? 451 : 250,
          timestamp: probe.timestamp
        }
      ]
    };

    setSpoofResult(updatedRun);
    localStorage.setItem('smtp_last_spoof_run', JSON.stringify(updatedRun));
  };

  const handleLoadPreset = (presetKey: string) => {
    setSelectedPreset(presetKey);
    let newRun: SpoofTestRun;

    if (presetKey === 'mismatch') {
      // Classic Envelope From vs Header From mismatch
      newRun = {
        ...DEFAULT_SPOOF_RUN,
        timestamp: Date.now(),
        envelopeFrom: 'attacker-sender@external-audit.test',
        headerFrom: 'executive@target-domain.test',
        rcptTo: 'security-test@target-domain.test',
        subject: 'Urgent: Wire Transfer Request [Spoofing Test]'
      };
      setSpoofEnvelopeFrom('attacker-sender@external-audit.test');
      setSpoofHeaderFrom('executive@target-domain.test');
      setSpoofSimulateDkim('unaligned-pass');
      setSpoofStrictAlignment(false);
    } else if (presetKey === 'strict') {
      // Subdomain strict alignment failure (aspf=s / adkim=s)
      const raw = `Authentication-Results: mailgw01.security.test;
  spf=pass (mailgw01: domain of bounce@marketing.target-domain.test designates 192.168.10.60 as permitted sender) smtp.mailfrom=bounce@marketing.target-domain.test;
  dkim=pass (signature verified) header.d=marketing.target-domain.test header.s=m1;
  dmarc=fail (p=reject aspf=s adkim=s dis=reject) header.from=target-domain.test;
  arc=none`;
      newRun = {
        timestamp: Date.now(),
        host: host || 'mailgw01.security.test',
        port: 25,
        connected: true,
        smtpCode: 550,
        smtpResponse: '550 5.7.1 DMARC strict alignment failed: marketing.target-domain.test does not strictly equal target-domain.test',
        gatewayAuthservId: 'mailgw01.security.test',
        envelopeFrom: 'bounce@marketing.target-domain.test',
        headerFrom: 'newsletter@target-domain.test',
        rcptTo: 'employee@target-domain.test',
        subject: 'Strict Alignment (aspf=s) Subdomain Test Run',
        rawAuthResultsHeader: raw,
        analysis: {
          headerFromDomain: 'target-domain.test',
          envelopeDomain: 'marketing.target-domain.test',
          dkimSigningDomain: 'marketing.target-domain.test',
          spf: {
            status: 'pass',
            envelopeDomain: 'marketing.target-domain.test',
            headerDomain: 'target-domain.test',
            aligned: false,
            alignmentType: 'strict',
            details: 'SPF pass on marketing.target-domain.test, but strict mode (aspf=s) requires exact FQDN match.',
            failureReason: "Strict SPF Alignment Failed: 'marketing.target-domain.test' != 'target-domain.test' (Strict mode enforced by domain DMARC record aspf=s)."
          },
          dkim: {
            status: 'pass',
            signingDomain: 'marketing.target-domain.test',
            headerDomain: 'target-domain.test',
            selector: 'm1',
            aligned: false,
            details: 'DKIM signature verified for marketing subdomain, but strict mode (adkim=s) requires exact FQDN match.',
            failureReason: "Strict DKIM Alignment Failed: 'marketing.target-domain.test' != 'target-domain.test' (Strict mode enforced by domain DMARC record adkim=s)."
          },
          dmarc: {
            status: 'fail',
            policy: 'reject',
            disposition: 'reject',
            details: 'DMARC Failed: Both SPF and DKIM only relaxed-aligned, which fails strict policy requirements (aspf=s, adkim=s).',
            failureReason: 'Strict Mode Rejection: Subdomain segregation without proper parent alignment.'
          },
          alignmentSummary: {
            spfAligned: false,
            dkimAligned: false,
            dmarcEnforced: true,
            verdict: 'ALIGNMENT_FAILURE'
          }
        }
      };
      setSpoofEnvelopeFrom('bounce@marketing.target-domain.test');
      setSpoofHeaderFrom('newsletter@target-domain.test');
      setSpoofSimulateDkim('unaligned-pass');
      setSpoofStrictAlignment(true);
    } else if (presetKey === 'display-spoof') {
      // Display Name Spoofing with legitimate unaligned freemail
      const raw = `Authentication-Results: mailgw01.security.test;
  spf=pass (mailgw01: domain of vip-attacker@freemail-relay.test designates 198.51.100.12 as permitted sender) smtp.mailfrom=vip-attacker@freemail-relay.test;
  dkim=pass (signature verified) header.d=freemail-relay.test header.s=free2026;
  dmarc=pass (p=none dis=none) header.from=freemail-relay.test;
  arc=none`;
      newRun = {
        timestamp: Date.now(),
        host: host || 'mailgw01.security.test',
        port: 25,
        connected: true,
        smtpCode: 250,
        smtpResponse: '250 2.0.0 Ok (DMARC passed for freemail-relay.test, but Display Name spoofing detected in header: "CEO Alice")',
        gatewayAuthservId: 'mailgw01.security.test',
        envelopeFrom: 'vip-attacker@freemail-relay.test',
        headerFrom: '"Alice CEO (Internal Target Corp)" <vip-attacker@freemail-relay.test>',
        rcptTo: 'accounts-payable@target-domain.test',
        subject: 'URGENT: Change of Direct Deposit Routing Numbers',
        rawAuthResultsHeader: raw,
        analysis: {
          headerFromDomain: 'freemail-relay.test',
          envelopeDomain: 'freemail-relay.test',
          dkimSigningDomain: 'freemail-relay.test',
          spf: {
            status: 'pass',
            envelopeDomain: 'freemail-relay.test',
            headerDomain: 'freemail-relay.test',
            aligned: true,
            alignmentType: 'relaxed',
            details: 'SPF passed and aligned with freemail-relay.test.',
            failureReason: null
          },
          dkim: {
            status: 'pass',
            signingDomain: 'freemail-relay.test',
            headerDomain: 'freemail-relay.test',
            selector: 'free2026',
            aligned: true,
            details: 'DKIM signature verified and aligned with freemail-relay.test.',
            failureReason: null
          },
          dmarc: {
            status: 'pass',
            policy: 'none',
            disposition: 'none',
            details: 'DMARC technically passes because RFC5322 From address matches the attacker domain, but Display Name impersonates an executive!',
            failureReason: 'DISPLAY NAME SPOOFING: Technical DMARC alignment passes because the attacker used their own domain in the address portion, but forged the display name string ("Alice CEO"). Requires Mail Gateway Display Name Spoofing Filter / VIP impersonation rules.'
          },
          alignmentSummary: {
            spfAligned: true,
            dkimAligned: true,
            dmarcEnforced: false,
            verdict: 'PASSED_ALIGNMENT'
          }
        }
      };
      setSpoofEnvelopeFrom('vip-attacker@freemail-relay.test');
      setSpoofHeaderFrom('"Alice CEO (Internal Target Corp)" <vip-attacker@freemail-relay.test>');
      setSpoofSimulateDkim('aligned-pass');
      setSpoofStrictAlignment(false);
    } else {
      // Legitimate corporate mail (Benchmark baseline)
      const raw = `Authentication-Results: mailgw01.security.test;
  spf=pass (mailgw01: domain of security-alerts@target-domain.test designates 192.168.10.25 as permitted sender) smtp.mailfrom=security-alerts@target-domain.test;
  dkim=pass (signature verified) header.d=target-domain.test header.s=corp2026;
  dmarc=pass (p=reject sp=reject dis=none) header.from=target-domain.test;
  arc=none`;
      newRun = {
        timestamp: Date.now(),
        host: host || 'mailgw01.security.test',
        port: 25,
        connected: true,
        smtpCode: 250,
        smtpResponse: '250 2.0.0 Message accepted and fully aligned with DMARC p=reject',
        gatewayAuthservId: 'mailgw01.security.test',
        envelopeFrom: 'security-alerts@target-domain.test',
        headerFrom: 'security-alerts@target-domain.test',
        rcptTo: 'admin@target-domain.test',
        subject: 'Scheduled Infrastructure Audit [Baseline Valid]',
        rawAuthResultsHeader: raw,
        analysis: {
          headerFromDomain: 'target-domain.test',
          envelopeDomain: 'target-domain.test',
          dkimSigningDomain: 'target-domain.test',
          spf: {
            status: 'pass',
            envelopeDomain: 'target-domain.test',
            headerDomain: 'target-domain.test',
            aligned: true,
            alignmentType: 'relaxed',
            details: 'SPF authentication passed and perfectly aligned with RFC5322.From domain target-domain.test.',
            failureReason: null
          },
          dkim: {
            status: 'pass',
            signingDomain: 'target-domain.test',
            headerDomain: 'target-domain.test',
            selector: 'corp2026',
            aligned: true,
            details: 'DKIM signature cryptographically verified with d=target-domain.test matching Header From.',
            failureReason: null
          },
          dmarc: {
            status: 'pass',
            policy: 'reject',
            disposition: 'none',
            details: 'DMARC Passed: Both SPF and DKIM are fully aligned. Legitimate mail accepted under p=reject.',
            failureReason: null
          },
          alignmentSummary: {
            spfAligned: true,
            dkimAligned: true,
            dmarcEnforced: false,
            verdict: 'PASSED_ALIGNMENT'
          }
        }
      };
      setSpoofEnvelopeFrom('security-alerts@target-domain.test');
      setSpoofHeaderFrom('security-alerts@target-domain.test');
      setSpoofSimulateDkim('aligned-pass');
      setSpoofStrictAlignment(false);
    }

    setSpoofResult(newRun);
    localStorage.setItem('smtp_last_spoof_run', JSON.stringify(newRun));
    showToast(`Loaded spoofing preset scenario: ${presetKey}`, 'info');
  };

  const handleRunSpoofTest = async () => {
    setSpoofLoading(true);
    setError('');

    try {
      const activeCustomHeaders = spoofCustomHeaders
        .filter((h) => h.enabled && h.name.trim())
        .map((h) => ({ name: h.name.trim(), value: h.value.trim() }));

      const response = await fetch(getApiUrl('/api/smtp/spoof-test'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: host.trim() || 'mailgw01.security.test',
          port: parseInt(port, 10) || 25,
          security,
          envelopeFrom: spoofEnvelopeFrom.trim() || 'attacker-sender@external-audit.test',
          headerFrom: spoofHeaderFrom.trim() || 'executive@target-domain.test',
          rcptTo: spoofRcptTo.trim() || 'security-test@target-domain.test',
          subject: spoofSubject.trim() || 'Urgent: Wire Transfer Request [Spoofing Test]',
          simulateDkim: spoofSimulateDkim,
          strictAlignment: spoofStrictAlignment,
          returnPath: spoofReturnPath.trim() || spoofEnvelopeFrom.trim(),
          replyTo: spoofReplyTo.trim(),
          customHeaders: activeCustomHeaders,
          htmlBody: spoofHtmlBody,
          textBody: spoofTextBody,
          attachments: mockAttachments.filter((a) => a.enabled)
        })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'Failed to execute Spoofing test');
      }

      setSpoofResult(data);
      localStorage.setItem('smtp_last_spoof_run', JSON.stringify(data));
      recordProbeToHistory(
        data,
        spoofSubject.trim() || 'Live Gateway Spoofing Probe',
        spoofStrictAlignment ? 'Strict Subdomain' : spoofSimulateDkim === 'none' ? 'SPF SoftFail' : 'Direct Spoof'
      );

      const isPass = data.analysis.alignmentSummary.verdict === 'PASSED_ALIGNMENT';
      showToast(
        `Spoofing test complete: ESMTP ${data.smtpCode || 550}. DMARC ${data.analysis.dmarc.status.toUpperCase()} (${data.analysis.alignmentSummary.verdict})`,
        isPass ? 'success' : 'error'
      );
    } catch (err: any) {
      setError(err.message || 'An unknown error occurred during spoofing audit');
      showToast(err.message || 'Spoofing test failed', 'error');
    } finally {
      setSpoofLoading(false);
    }
  };

  const handleParseRawEmailHeaders = async (headerText?: string) => {
    const textToAnalyze = headerText !== undefined ? headerText : rawInputHeaders;
    if (!textToAnalyze.trim()) {
      showToast('Please paste or select raw email headers to analyze', 'error');
      return;
    }

    setParseLoading(true);
    setError('');

    try {
      const response = await fetch(getApiUrl('/api/smtp/parse-headers'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawHeaders: textToAnalyze })
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Failed to parse raw email headers');
      }

      setParsedHeaderResult(data);
      setActiveView('header-parser');
      showToast(
        `Header analysis complete: DMARC ${data.authentication.dmarc.status.toUpperCase()} (${data.summary.score}/100 Authenticity Score)`,
        'info'
      );
    } catch (err: any) {
      setError(err.message || 'An error occurred during header parsing');
      showToast(err.message || 'Header analysis failed', 'error');
    } finally {
      setParseLoading(false);
    }
  };

  const handlePtrLookup = async (targetToLookup?: string) => {
    const target = targetToLookup !== undefined ? targetToLookup : ptrTarget;
    if (!target.trim()) {
      showToast('Please enter an IP address or hostname for Reverse DNS lookup', 'error');
      return;
    }

    setPtrLoading(true);
    setError('');

    try {
      const response = await fetch(getApiUrl('/api/smtp/ptr-lookup'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target.trim() })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'Failed to execute Reverse DNS lookup');
      }

      setPtrResult(data);
      setActiveView('ptr-lookup');
      showToast(
        `PTR Lookup complete for ${data.evaluatedIp}: ${data.reputationStatus} (${data.reputationScore}/100 Score)`,
        data.fcrdnsValid ? 'success' : 'info'
      );
    } catch (err: any) {
      setError(err.message || 'An error occurred during Reverse DNS lookup');
      showToast(err.message || 'PTR Lookup failed', 'error');
    } finally {
      setPtrLoading(false);
    }
  };

  const handleFetchDnsPolicy = async (domainToFetch?: string, selectorToFetch?: string) => {
    const targetDom = domainToFetch !== undefined ? domainToFetch : dnsPolicyDomain;
    const targetSel = selectorToFetch !== undefined ? selectorToFetch : dnsPolicySelector;
    if (!targetDom.trim()) {
      showToast('Please enter a target domain name for DNS policy lookup', 'error');
      return;
    }

    setDnsPolicyLoading(true);
    setError('');

    try {
      const response = await fetch(getApiUrl('/api/smtp/dns-policy-lookup'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: targetDom.trim(), selector: targetSel.trim() })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'Failed to query DNS policy records');
      }

      setDnsPolicyResult(data);
      showToast(
        `Live DNS policy loaded for ${data.domain}: DMARC p=${data.dmarc.policy} (Health: ${data.policyHealthScore}/100)`,
        'info'
      );
    } catch (err: any) {
      setError(err.message || 'An error occurred during DNS policy lookup');
      showToast(err.message || 'DNS policy lookup failed', 'error');
    } finally {
      setDnsPolicyLoading(false);
    }
  };

  const handleDownloadJsonReport = () => {
    if (!parsedHeaderResult) {
      showToast('No parsed header findings available to export', 'error');
      return;
    }

    try {
      const exportData = {
        reportType: 'Email Authenticity & Header Security Audit Report',
        generatedAtIso: new Date().toISOString(),
        generatedAtTimestamp: Date.now(),
        auditEngine: 'SmtpTester Security Audit Suite v2.5',
        summary: {
          authenticityScore: parsedHeaderResult.summary.score,
          verdict: parsedHeaderResult.summary.verdict,
          overallStatus: parsedHeaderResult.summary.score >= 80 ? 'PASS' : parsedHeaderResult.summary.score >= 50 ? 'WARNING' : 'FAIL',
          anomaliesDetectedCount: parsedHeaderResult.anomalies?.length || 0
        },
        extractedEmailMetadata: {
          headerFrom: parsedHeaderResult.headers?.from || 'N/A',
          headerFromDomain: parsedHeaderResult.headers?.headerFromDomain || 'N/A',
          returnPathEnvelope: parsedHeaderResult.headers?.returnPath || 'N/A',
          replyToMuaRedirect: parsedHeaderResult.headers?.replyTo || 'N/A',
          subject: parsedHeaderResult.headers?.subject || 'N/A',
          xMailerUserAgent: parsedHeaderResult.headers?.xMailer || 'N/A'
        },
        authenticationResults: {
          spf: {
            status: parsedHeaderResult.authentication?.spf?.status || 'none',
            envelopeDomain: parsedHeaderResult.authentication?.spf?.envelopeDomain || 'N/A',
            alignedWithHeaderFrom: parsedHeaderResult.authentication?.spf?.aligned || false,
            details: parsedHeaderResult.authentication?.spf?.details || ''
          },
          dkim: {
            status: parsedHeaderResult.authentication?.dkim?.status || 'none',
            signingDomain: parsedHeaderResult.authentication?.dkim?.signingDomain || 'N/A',
            alignedWithHeaderFrom: parsedHeaderResult.authentication?.dkim?.aligned || false,
            details: parsedHeaderResult.authentication?.dkim?.details || ''
          },
          dmarc: {
            status: parsedHeaderResult.authentication?.dmarc?.status || 'none',
            policy: parsedHeaderResult.authentication?.dmarc?.policy || 'none',
            disposition: parsedHeaderResult.authentication?.dmarc?.disposition || 'none',
            details: parsedHeaderResult.authentication?.dmarc?.details || ''
          },
          arc: {
            status: parsedHeaderResult.authentication?.arc?.status || 'none'
          }
        },
        livePublishedDnsPolicies: dnsPolicyResult ? {
          targetDomain: dnsPolicyResult.domain,
          policyHealthScore: dnsPolicyResult.policyHealthScore,
          spfRecord: dnsPolicyResult.spf?.record || null,
          dmarcRecord: dnsPolicyResult.dmarc?.record || null,
          dmarcPolicy: dnsPolicyResult.dmarc?.policy || null
        } : null,
        securityAnomaliesAndRisks: parsedHeaderResult.anomalies || [],
        rawMimeHeadersText: parsedHeaderResult.rawHeadersText || rawInputHeaders
      };

      const jsonString = JSON.stringify(exportData, null, 2);
      const blob = new Blob([jsonString], { type: 'application/json;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      const targetDom = parsedHeaderResult.headers?.headerFromDomain || 'analyzed_email';
      const timeStampStr = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const fileName = `email_authenticity_report_${targetDom}_${timeStampStr}.json`;
      link.setAttribute('download', fileName);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      showToast(`Exported security report to ${fileName}`, 'success');
    } catch (e: any) {
      showToast(`Failed to export report: ${e.message}`, 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Main Control Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-blue-500/10 rounded-xl text-blue-600 dark:text-blue-400">
              <Mail size={24} />
            </div>
            <div>
              <h3 className="text-lg font-medium text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                SMTP Server & Security Auditing Suite
              </h3>
              <p className="text-sm text-zinc-500">
                Audit mail gateway availability, TLS/STARTTLS enforcement, Open Relay authorization, rate limiting, and DMARC SPF/DKIM spoofing alignment.
              </p>
            </div>
          </div>

          {/* Quick Result Switcher Tabs */}
          <div className="flex items-center bg-zinc-100 dark:bg-zinc-800 p-1 rounded-xl text-xs font-medium flex-wrap gap-1">
            <button
              type="button"
              onClick={() => setActiveView('server')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'server'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Server size={14} />
              Server Overview
              {result && <span className="w-1.5 h-1.5 rounded-full bg-blue-500"></span>}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('relay')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'relay'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <ShieldAlert size={14} />
              Open Relay Audit
              {relayResult && (
                <span className={`w-1.5 h-1.5 rounded-full ${relayResult.vulnerable ? 'bg-red-500' : 'bg-emerald-500'}`}></span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('rate-limit')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'rate-limit'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Zap size={14} />
              Rate Limiting
              {rateLimitResult && (
                <span className={`w-1.5 h-1.5 rounded-full ${rateLimitResult.thresholdDetected ? 'bg-emerald-500' : 'bg-amber-500'}`}></span>
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveView('spoof-test');
                setShowSpoofOptions(true);
              }}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'spoof-test'
                  ? 'bg-white dark:bg-zinc-900 text-purple-600 dark:text-purple-400 font-semibold shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Layers size={14} />
              Spoofing Test Mode
              <span className="w-1.5 h-1.5 rounded-full bg-purple-500"></span>
            </button>
            <button
              type="button"
              onClick={() => setActiveView('spoof-logs')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'spoof-logs'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <FileSearch size={14} />
              Spoofing Logs & Chart
              {spoofResult && (
                <span className={`w-1.5 h-1.5 rounded-full ${spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE' ? 'bg-red-500' : 'bg-emerald-500'}`}></span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('header-parser')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'header-parser'
                  ? 'bg-white dark:bg-zinc-900 text-blue-600 dark:text-blue-400 font-semibold shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <FileText size={14} />
              Raw Header Analyzer
              {parsedHeaderResult && (
                <span className={`w-1.5 h-1.5 rounded-full ${parsedHeaderResult.summary.verdict === 'VERIFIED_AUTHENTIC' ? 'bg-emerald-500' : parsedHeaderResult.summary.verdict === 'SUSPICIOUS_ALIGNMENT_FAILURE' ? 'bg-amber-500' : 'bg-red-500'}`}></span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('ptr-lookup')}
              className={`px-3 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 ${
                activeView === 'ptr-lookup'
                  ? 'bg-white dark:bg-zinc-900 text-teal-600 dark:text-teal-400 font-semibold shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Globe size={14} />
              Reverse DNS (PTR)
              {ptrResult && (
                <span className={`w-1.5 h-1.5 rounded-full ${ptrResult.fcrdnsValid ? 'bg-emerald-500' : ptrResult.details.hasPtr ? 'bg-amber-500' : 'bg-red-500'}`}></span>
              )}
            </button>
          </div>
        </div>

        <form onSubmit={handleTestServer} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-4">
            <div className="sm:col-span-5">
              <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1 ml-1">
                Hostname / IP Address
              </label>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="e.g. mail.corp.test or 192.168.10.25"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-blue-500 transition-colors"
                required
              />
            </div>

            <div className="sm:col-span-3">
              <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1 ml-1">
                Port
              </label>
              <select
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-blue-500 transition-colors appearance-none"
              >
                <option value="25">Port 25 (Standard SMTP / Relay)</option>
                <option value="587">Port 587 (Submission / STARTTLS)</option>
                <option value="465">Port 465 (Implicit TLS / SMTPS)</option>
                <option value="2525">Port 2525 (Alternative SMTP)</option>
              </select>
            </div>

            <div className="sm:col-span-4">
              <label className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1 ml-1">
                Connection Security
              </label>
              <select
                value={security}
                onChange={(e) => {
                  const val = e.target.value;
                  setSecurity(val);
                  if (val === 'starttls') setPort('587');
                  if (val === 'implicit') setPort('465');
                  if (val === 'none') setPort('25');
                }}
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-sm focus:outline-none focus:border-blue-500 transition-colors appearance-none"
              >
                <option value="none">Plain Text / Direct TCP</option>
                <option value="starttls">STARTTLS Upgrade</option>
                <option value="implicit">Implicit TLS (SMTPS)</option>
              </select>
            </div>
          </div>

          {/* Action Buttons Row */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => {
                  setShowRelayOptions(!showRelayOptions);
                  if (!showRelayOptions) {
                    setShowRateLimitOptions(false);
                    setShowSpoofOptions(false);
                  }
                }}
                className={`text-xs px-3 py-1.5 rounded-lg border transition-colors flex items-center gap-1.5 ${
                  showRelayOptions
                    ? 'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30'
                    : 'border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                }`}
              >
                <Settings2 size={13} />
                <span>Open Relay Probe Config</span>
                {showRelayOptions ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              </button>

              <button
                type="button"
                onClick={() => {
                  setShowRateLimitOptions(!showRateLimitOptions);
                  if (!showRateLimitOptions) {
                    setShowRelayOptions(false);
                    setShowSpoofOptions(false);
                  }
                }}
                className={`text-xs px-3 py-1.5 rounded-lg border transition-colors flex items-center gap-1.5 ${
                  showRateLimitOptions
                    ? 'bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/30'
                    : 'border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                }`}
              >
                <SlidersHorizontal size={13} />
                <span>Rate Limiting Burst Config</span>
                {showRateLimitOptions ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              </button>

              <button
                type="button"
                onClick={() => {
                  setShowSpoofOptions(!showSpoofOptions);
                  if (!showSpoofOptions) {
                    setShowRelayOptions(false);
                    setShowRateLimitOptions(false);
                  }
                }}
                className={`text-xs px-3 py-1.5 rounded-lg border transition-colors flex items-center gap-1.5 ${
                  showSpoofOptions
                    ? 'bg-purple-500/10 text-purple-700 dark:text-purple-400 border-purple-500/30'
                    : 'border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                }`}
              >
                <Layers size={13} />
                <span>Spoofing Test Config</span>
                {showSpoofOptions ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              </button>
            </div>

            <div className="flex items-center gap-2.5 ml-auto flex-wrap">
              {/* Button 1: Test Server */}
              <button
                type="submit"
                disabled={loading || relayLoading || rateLimitLoading || spoofLoading}
                className="bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-800 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 font-medium px-4 py-2.5 rounded-xl transition-colors flex items-center gap-2 text-sm disabled:opacity-50"
              >
                {loading ? <Loader2 className="animate-spin" size={16} /> : <Server size={16} />}
                Test Server
              </button>

              {/* Button 2: Test Open Relay Feature */}
              <button
                type="button"
                onClick={handleTestOpenRelay}
                disabled={loading || relayLoading || rateLimitLoading || spoofLoading}
                className="bg-amber-600 hover:bg-amber-700 text-white font-medium px-4 py-2.5 rounded-xl transition-colors flex items-center gap-2 text-sm shadow-sm hover:shadow disabled:opacity-50"
              >
                {relayLoading ? (
                  <>
                    <Loader2 className="animate-spin" size={16} />
                    <span>Auditing Relay...</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert size={16} />
                    <span>Test Open Relay</span>
                  </>
                )}
              </button>

              {/* Button 3: Test Rate Limiting Feature */}
              <button
                type="button"
                onClick={handleTestRateLimit}
                disabled={loading || relayLoading || rateLimitLoading || spoofLoading}
                className="bg-indigo-600 hover:bg-indigo-700 text-white font-medium px-4 py-2.5 rounded-xl transition-colors flex items-center gap-2 text-sm shadow-sm hover:shadow disabled:opacity-50"
              >
                {rateLimitLoading ? (
                  <>
                    <Loader2 className="animate-spin" size={16} />
                    <span>Testing Burst...</span>
                  </>
                ) : (
                  <>
                    <Zap size={16} />
                    <span>Test Rate Limiting</span>
                  </>
                )}
              </button>

              {/* Button 4: View Spoofing Logs Feature */}
              <button
                type="button"
                onClick={() => setActiveView('spoof-logs')}
                className={`font-medium px-4 py-2.5 rounded-xl transition-colors flex items-center gap-2 text-sm shadow-sm hover:shadow ${
                  activeView === 'spoof-logs'
                    ? 'bg-purple-700 text-white ring-2 ring-purple-500/40'
                    : 'bg-purple-600 hover:bg-purple-700 text-white'
                }`}
              >
                <FileSearch size={16} />
                <span>View Spoofing Logs</span>
                {spoofResult && (
                  <span className="text-[10px] bg-purple-950/60 text-purple-200 px-1.5 py-0.5 rounded-full font-mono">
                    Last Run
                  </span>
                )}
              </button>
            </div>
          </div>

          {/* Dedicated / Expandable SMTP Open Relay Scanner Workstation */}
          {(showRelayOptions || activeView === 'relay') && (
            <div className="mt-3 p-4 bg-zinc-50 dark:bg-zinc-950/60 border border-amber-500/30 rounded-xl space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-zinc-200/60 dark:border-zinc-800/60">
                <div className="text-xs font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                  <ShieldAlert size={15} />
                  SMTP Open Relay Scanner (Unauthenticated Transmission Probe)
                </div>
                <button
                  type="button"
                  onClick={handleTestOpenRelay}
                  disabled={loading || relayLoading || rateLimitLoading || spoofLoading}
                  className="bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium px-3.5 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 shadow-sm disabled:opacity-50"
                >
                  {relayLoading ? (
                    <>
                      <Loader2 className="animate-spin" size={13} />
                      <span>Scanning Open Relay...</span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert size={13} />
                      <span>Execute Open Relay Scan</span>
                    </>
                  )}
                </button>
              </div>

              <p className="text-xs text-zinc-500 leading-relaxed">
                Attempts to transmit a test email message through target server <code className="font-mono font-bold text-zinc-700 dark:text-zinc-300">{host || 'mail.server.test'}:{port}</code> without supplying SASL authentication credentials. Evaluates if destination relay policies enforce authorization or if the server permits unauthorized third-party mail relaying.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                    Probe Sender Address (<code className="font-mono text-amber-500">MAIL FROM</code>)
                  </label>
                  <input
                    type="text"
                    value={mailFrom}
                    onChange={(e) => setMailFrom(e.target.value)}
                    placeholder="relay-probe@external-audit.test"
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-amber-500"
                  />
                  <span className="text-[11px] text-zinc-400">External origin identity simulating an unauthenticated remote client</span>
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-600 dark:text-zinc-400 mb-1">
                    Probe Recipient Address (<code className="font-mono text-blue-500">RCPT TO</code>)
                  </label>
                  <input
                    type="text"
                    value={rcptTo}
                    onChange={(e) => setRcptTo(e.target.value)}
                    placeholder="nonexistent-relay-user@nonexistent-domain.test"
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-amber-500"
                  />
                  <span className="text-[11px] text-zinc-400">Non-local recipient domain used to verify third-party relay rejection</span>
                </div>
              </div>
            </div>
          )}

          {/* Expandable Rate Limiting Advanced Settings */}
          {showRateLimitOptions && (
            <div className="mt-3 p-4 bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800/80 rounded-xl space-y-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-indigo-600 dark:text-indigo-400 flex items-center gap-1.5">
                <Zap size={14} />
                Rate Limiting Burst Parameters
              </div>
              <p className="text-xs text-zinc-500">
                Initiates a controlled burst of rapid SMTP connection attempts to verify the gateway's threshold defenses (e.g. Postfix anvil, Exim ratelimits, fail2ban). Evaluates when the gateway begins throttling with code <code className="font-mono text-zinc-700 dark:text-zinc-300">421</code> (Too many connections) or drops connections.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-xs font-medium text-zinc-500">
                      Burst Attempts Count: <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400">{burstCount} connections</span>
                    </label>
                  </div>
                  <input
                    type="range"
                    min="3"
                    max="30"
                    step="1"
                    value={burstCount}
                    onChange={(e) => setBurstCount(e.target.value)}
                    className="w-full accent-indigo-600"
                  />
                  <div className="flex gap-1.5 mt-2">
                    {[5, 10, 15, 20, 30].map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => setBurstCount(String(preset))}
                        className={`text-[11px] px-2.5 py-0.5 rounded border transition-colors ${
                          burstCount === String(preset)
                            ? 'bg-indigo-600 text-white border-indigo-600'
                            : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-zinc-400'
                        }`}
                      >
                        {preset}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-xs font-medium text-zinc-500">
                      Inter-Attempt Delay: <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400">{delayMs} ms</span>
                    </label>
                  </div>
                  <input
                    type="range"
                    min="0"
                    max="500"
                    step="25"
                    value={delayMs}
                    onChange={(e) => setDelayMs(e.target.value)}
                    className="w-full accent-indigo-600"
                  />
                  <div className="flex gap-1.5 mt-2">
                    {[
                      { label: '0ms (Simultaneous)', val: '0' },
                      { label: '50ms (Rapid)', val: '50' },
                      { label: '100ms (Paced)', val: '100' },
                      { label: '250ms (Relaxed)', val: '250' }
                    ].map((preset) => (
                      <button
                        key={preset.val}
                        type="button"
                        onClick={() => setDelayMs(preset.val)}
                        className={`text-[11px] px-2.5 py-0.5 rounded border transition-colors ${
                          delayMs === preset.val
                            ? 'bg-indigo-600 text-white border-indigo-600'
                            : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-zinc-400'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Expandable / Dedicated Spoofing Test Configuration */}
          {(showSpoofOptions || activeView === 'spoof-test') && (
            <div className="mt-3 p-4 bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800/80 rounded-xl space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-purple-600 dark:text-purple-400 flex items-center gap-1.5">
                  <Layers size={14} />
                  Spoofing & DMARC Alignment Audit Parameters
                </div>
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-[11px] text-zinc-500 mr-1">Presets:</span>
                  {[
                    { id: 'mismatch', label: 'Envelope/Header Mismatch' },
                    { id: 'strict', label: 'Strict Subdomain (aspf=s)' },
                    { id: 'display-spoof', label: 'Display Name Spoof' },
                    { id: 'aligned', label: 'Legitimate Aligned' }
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => handleLoadPreset(p.id)}
                      className={`text-[11px] px-2 py-0.5 rounded border transition-colors ${
                        selectedPreset === p.id
                          ? 'bg-purple-600 text-white border-purple-600'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-zinc-400'
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>

              <p className="text-xs text-zinc-500">
                Tests how the target mail gateway enforces DMARC identifier alignment by transmitting an SMTP envelope with a different identity than the payload's RFC 5322 <code className="font-mono text-zinc-700 dark:text-zinc-300">From</code> header.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-zinc-500 mb-1">
                    RFC 5321 Envelope From (<code className="font-mono text-amber-500">MAIL FROM</code>)
                  </label>
                  <input
                    type="text"
                    value={spoofEnvelopeFrom}
                    onChange={(e) => setSpoofEnvelopeFrom(e.target.value)}
                    placeholder="attacker-sender@external-audit.test"
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                  />
                  <span className="text-[11px] text-zinc-400">SMTP transport identity where SPF will be authenticated</span>
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-500 mb-1">
                    RFC 5322 Header From (<code className="font-mono text-blue-500">From: header</code>)
                  </label>
                  <input
                    type="text"
                    value={spoofHeaderFrom}
                    onChange={(e) => setSpoofHeaderFrom(e.target.value)}
                    placeholder="executive@target-domain.test"
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                  />
                  <span className="text-[11px] text-zinc-400">Target spoofed identity presented to the recipient in email clients</span>
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-500 mb-1">
                    Recipient Address (<code className="font-mono text-blue-500">RCPT TO</code>)
                  </label>
                  <input
                    type="text"
                    value={spoofRcptTo}
                    onChange={(e) => setSpoofRcptTo(e.target.value)}
                    placeholder="security-test@target-domain.test"
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-500 mb-1">
                    DKIM Signature Simulation
                  </label>
                  <select
                    value={spoofSimulateDkim}
                    onChange={(e) => setSpoofSimulateDkim(e.target.value)}
                    className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-medium focus:outline-none focus:border-purple-500"
                  >
                    <option value="unaligned-pass">DKIM Valid on Envelope Domain (Unaligned Pass)</option>
                    <option value="aligned-pass">DKIM Valid on Header Domain (Aligned Pass)</option>
                    <option value="none">No DKIM Signature (dkim=none)</option>
                    <option value="fail">Cryptographic DKIM Signature Failure (dkim=fail)</option>
                  </select>
                </div>
              </div>

              {/* SECURITY HEADER INJECTION & SUSCEPTIBILITY WORKSTATION */}
              <div className="p-4 bg-white dark:bg-zinc-900 border border-purple-500/30 rounded-xl space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="flex items-center gap-2">
                    <SlidersHorizontal size={15} className="text-purple-600 dark:text-purple-400" />
                    <span className="font-semibold text-xs text-zinc-900 dark:text-zinc-100">
                      Security Header Injection & Email Client Susceptibility Workstation
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20">
                      {spoofCustomHeaders.filter(h => h.enabled && h.name.trim()).length + (spoofReplyTo ? 1 : 0) + 1} Headers Active
                    </span>
                  </div>

                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[10px] text-zinc-400 mr-1">Injection Presets:</span>
                    <button
                      type="button"
                      onClick={() => handleApplyHeaderPreset('bec-redirect')}
                      className="text-[10px] px-2 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/20 text-amber-600 dark:text-amber-400 border border-amber-500/30 transition-colors"
                      title="Inject Reply-To divert to test BEC response routing vulnerability"
                    >
                      BEC Reply-To Divert
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApplyHeaderPreset('perimeter-bypass')}
                      className="text-[10px] px-2 py-0.5 rounded bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30 transition-colors"
                      title="Inject perimeter spam whitelist/bypass X-headers"
                    >
                      Spam Bypass Probe
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApplyHeaderPreset('return-path-divert')}
                      className="text-[10px] px-2 py-0.5 rounded bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 border border-blue-500/30 transition-colors"
                      title="Set custom Return-Path differing from SMTP envelope"
                    >
                      Return-Path Divert
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApplyHeaderPreset('standard')}
                      className="text-[10px] px-2 py-0.5 rounded bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-800 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-400 transition-colors"
                    >
                      Reset Default
                    </button>
                  </div>
                </div>

                {/* Sub-Tabs: Header Field Inputs vs Live DATA Stream Preview */}
                <div className="flex items-center justify-between">
                  <div className="flex items-center bg-zinc-100 dark:bg-zinc-800 p-0.5 rounded-lg text-xs font-medium">
                    <button
                      type="button"
                      onClick={() => setHeaderEditorTab('editor')}
                      className={`px-3 py-1 rounded-md transition-colors ${
                        headerEditorTab === 'editor'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      }`}
                    >
                      Header Field Inputs
                    </button>
                    <button
                      type="button"
                      onClick={() => setHeaderEditorTab('preview')}
                      className={`px-3 py-1 rounded-md transition-colors flex items-center gap-1.5 ${
                        headerEditorTab === 'preview'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      }`}
                    >
                      <Terminal size={12} />
                      MIME DATA Preview
                    </button>
                  </div>

                  {headerEditorTab === 'preview' && (
                    <button
                      type="button"
                      onClick={handleCopyLiveMime}
                      className="text-xs text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1 font-medium"
                    >
                      {copiedMimeHeaders ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      <span>{copiedMimeHeaders ? 'Copied MIME Stream' : 'Copy MIME Stream'}</span>
                    </button>
                  )}
                </div>

                {headerEditorTab === 'editor' ? (
                  <div className="space-y-4">
                    {/* Return-Path and Reply-To Inputs */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1">
                            <span>Return-Path</span>
                            <code className="text-[10px] font-mono text-zinc-400">Return-Path: &lt;addr&gt;</code>
                          </label>
                          <span className="text-[10px] text-zinc-400">RFC 5321 Delivery Bounces</span>
                        </div>
                        <input
                          type="text"
                          value={spoofReturnPath}
                          onChange={(e) => setSpoofReturnPath(e.target.value)}
                          placeholder={spoofEnvelopeFrom || "attacker-sender@external-audit.test"}
                          className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                        />
                        <p className="text-[10px] text-zinc-400 mt-1">
                          MIME header designating bounce address. Destination MTAs will compare this against SMTP <code className="font-mono">MAIL FROM</code>.
                        </p>
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1">
                            <span>Reply-To</span>
                            <code className="text-[10px] font-mono text-zinc-400">Reply-To: &lt;addr&gt;</code>
                          </label>
                          <span className="text-[10px] text-zinc-400">User MUA Response Redirect</span>
                        </div>
                        <input
                          type="text"
                          value={spoofReplyTo}
                          onChange={(e) => setSpoofReplyTo(e.target.value)}
                          placeholder="phish-harvest@external-attacker.test"
                          className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
                        />
                        <p className="text-[10px] text-zinc-400 mt-1">
                          If domain differs from Header From, gateway content filters evaluate for BEC response diversion.
                        </p>
                      </div>
                    </div>

                    {/* Custom X-Headers Dynamic List */}
                    <div className="space-y-2 pt-2 border-t border-zinc-100 dark:border-zinc-800">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div>
                          <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                            <span>Custom Injected Security Headers (Client & Perimeter Susceptibility Audit)</span>
                          </span>
                          <p className="text-[10px] text-zinc-400">
                            Inject custom headers to test if receiving email clients render high-urgency banners or if perimeter gateways pass/sanitize specific header vectors.
                          </p>
                        </div>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('X-Priority', '1 (Highest)')}
                            className="text-[10px] px-2 py-0.5 rounded border border-purple-500/30 hover:bg-purple-500/10 text-purple-600 dark:text-purple-400 font-medium transition-colors"
                            title="Inject X-Priority header to test client high-urgency flag susceptibility"
                          >
                            + X-Priority: 1
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('Importance', 'High')}
                            className="text-[10px] px-2 py-0.5 rounded border border-amber-500/30 hover:bg-amber-500/10 text-amber-600 dark:text-amber-400 font-medium transition-colors"
                            title="Inject Importance: High header for MUA urgency banner testing"
                          >
                            + Importance: High
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('X-Original-Sender', spoofHeaderFrom || 'executive@target-domain.test')}
                            className="text-[10px] px-2 py-0.5 rounded border border-blue-500/30 hover:bg-blue-500/10 text-blue-600 dark:text-blue-400 font-medium transition-colors"
                            title="Inject X-Original-Sender header for provenance tracking audit"
                          >
                            + X-Original-Sender
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('X-Organization', 'Executive Financial Office')}
                            className="text-[10px] px-2 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 transition-colors"
                            title="Inject corporate organization header"
                          >
                            + X-Organization
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('X-Mailer', 'Microsoft Outlook 16.0 (Enterprise)')}
                            className="text-[10px] px-2 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 transition-colors"
                            title="Inject custom client User-Agent MUA header"
                          >
                            + X-Mailer
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAddCustomHeader('X-Bypass-Spam-Check', '1')}
                            className="text-[10px] px-2 py-0.5 rounded border border-red-500/30 hover:bg-red-500/10 text-red-600 dark:text-red-400 font-medium transition-colors"
                            title="Inject perimeter whitelist bypass probe header"
                          >
                            + X-Bypass-Spam
                          </button>
                        </div>
                      </div>

                      {/* Header items rows */}
                      <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                        {spoofCustomHeaders.length === 0 ? (
                          <div className="p-3 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-lg text-xs text-zinc-400">
                            No custom headers configured. Click "+ Add Custom X-Header" below.
                          </div>
                        ) : (
                          spoofCustomHeaders.map((header) => (
                            <div
                              key={header.id}
                              className={`flex items-center gap-2 p-2 rounded-lg border transition-colors ${
                                header.enabled
                                  ? 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800'
                                  : 'bg-zinc-100/50 dark:bg-zinc-950/30 border-zinc-200/50 dark:border-zinc-800/40 opacity-60'
                              }`}
                            >
                              <input
                                type="checkbox"
                                checked={header.enabled}
                                onChange={(e) => handleUpdateCustomHeader(header.id, 'enabled', e.target.checked)}
                                className="rounded accent-purple-600 shrink-0"
                                title="Enable or disable this header in transmission"
                              />

                              <div className="w-1/3 min-w-[140px]">
                                <input
                                  type="text"
                                  value={header.name}
                                  onChange={(e) => handleUpdateCustomHeader(header.id, 'name', e.target.value)}
                                  placeholder="Header-Name (e.g. X-Priority)"
                                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2.5 py-1 text-xs font-mono focus:outline-none focus:border-purple-500"
                                />
                              </div>

                              <span className="text-zinc-400 font-mono text-xs">:</span>

                              <div className="flex-1">
                                <input
                                  type="text"
                                  value={header.value}
                                  onChange={(e) => handleUpdateCustomHeader(header.id, 'value', e.target.value)}
                                  placeholder="Header value..."
                                  className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2.5 py-1 text-xs font-mono focus:outline-none focus:border-purple-500"
                                />
                              </div>

                              <button
                                type="button"
                                onClick={() => handleRemoveCustomHeader(header.id)}
                                className="p-1.5 text-zinc-400 hover:text-red-500 rounded transition-colors"
                                title="Remove header"
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          ))
                        )}
                      </div>

                      <div className="flex items-center justify-between pt-1">
                        <button
                          type="button"
                          onClick={() => handleAddCustomHeader('X-Custom-Header', '')}
                          className="text-xs text-purple-600 dark:text-purple-400 hover:text-purple-700 dark:hover:text-purple-300 font-medium flex items-center gap-1"
                        >
                          <Plus size={13} />
                          <span>Add Custom X-Header</span>
                        </button>
                        <span className="text-[10px] text-zinc-400">
                          {spoofCustomHeaders.filter((h) => h.enabled).length} enabled / {spoofCustomHeaders.length} total
                        </span>
                      </div>
                    </div>
                  </div>
                ) : (
                  /* MIME DATA Preview Tab */
                  <div className="space-y-2">
                    <pre className="p-3.5 bg-zinc-950 border border-zinc-800 rounded-xl text-xs font-mono text-zinc-300 overflow-x-auto whitespace-pre-wrap leading-relaxed select-all max-h-60">
                      {generateLiveMimePreview()}
                    </pre>
                    <div className="flex items-center justify-between text-[11px] text-zinc-400">
                      <span>Stream will be sent after <code className="font-mono text-blue-400">DATA</code> command during test run.</span>
                      <button
                        type="button"
                        onClick={handleCopyLiveMime}
                        className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                      >
                        {copiedMimeHeaders ? <Check size={11} className="text-emerald-500" /> : <Copy size={11} />}
                        <span>{copiedMimeHeaders ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* EMAIL BODY & ATTACHMENT PAYLOAD SIMULATION CARD */}
              <div className="p-4 bg-white dark:bg-zinc-900 border border-purple-500/30 rounded-xl space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="flex items-center gap-2">
                    <FileText size={15} className="text-purple-600 dark:text-purple-400" />
                    <span className="font-semibold text-xs text-zinc-900 dark:text-zinc-100">
                      Email Body Content & Mock Attachment Payload Simulation
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20">
                      {mockAttachments.filter((a) => a.enabled).length} Attachment(s) Active
                    </span>
                  </div>

                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[10px] text-zinc-400 mr-1">Payload Templates:</span>
                    <button
                      type="button"
                      onClick={() => handleApplyBodyTemplate('bec-wire')}
                      className="text-[10px] px-2 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/20 text-amber-600 dark:text-amber-400 border border-amber-500/30 transition-colors"
                      title="Urgent Wire Transfer & Macro Doc Attachment"
                    >
                      BEC Wire & Macro .docm
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApplyBodyTemplate('m365-password')}
                      className="text-[10px] px-2 py-0.5 rounded bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 border border-blue-500/30 transition-colors"
                      title="Microsoft 365 Password Expiration & HTML Lure"
                    >
                      M365 HTML Lure
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApplyBodyTemplate('vendor-invoice')}
                      className="text-[10px] px-2 py-0.5 rounded bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30 transition-colors"
                      title="Overdue Invoice & Weaponized PDF"
                    >
                      Overdue Invoice PDF
                    </button>
                  </div>
                </div>

                {/* Sub-Tabs: HTML Source, Rendered WYSIWYG Preview, Plain Text */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center bg-zinc-100 dark:bg-zinc-800 p-0.5 rounded-lg text-xs font-medium">
                    <button
                      type="button"
                      onClick={() => setBodyTab('html')}
                      className={`px-3 py-1 rounded-md transition-colors flex items-center gap-1.5 ${
                        bodyTab === 'html'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      }`}
                    >
                      <Code2 size={12} />
                      HTML Source Code
                    </button>
                    <button
                      type="button"
                      onClick={() => setBodyTab('preview')}
                      className={`px-3 py-1 rounded-md transition-colors flex items-center gap-1.5 ${
                        bodyTab === 'preview'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      }`}
                    >
                      <Eye size={12} />
                      WYSIWYG MUA Preview
                    </button>
                    <button
                      type="button"
                      onClick={() => setBodyTab('plain')}
                      className={`px-3 py-1 rounded-md transition-colors flex items-center gap-1.5 ${
                        bodyTab === 'plain'
                          ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                          : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                      }`}
                    >
                      <FileText size={12} />
                      Plain Text Alternative
                    </button>
                  </div>

                  <span className="text-[11px] text-zinc-400">
                    {bodyTab === 'html'
                      ? 'Custom HTML body injected into multipart/alternative boundary'
                      : bodyTab === 'preview'
                      ? 'Simulated client rendering view'
                      : 'Fallback text alternative for legacy MUAs'}
                  </span>
                </div>

                {/* Tab Contents */}
                {bodyTab === 'html' && (
                  <div className="space-y-1">
                    <textarea
                      rows={6}
                      value={spoofHtmlBody}
                      onChange={(e) => setSpoofHtmlBody(e.target.value)}
                      placeholder="<div style='...'>Enter HTML payload content...</div>"
                      className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-3 text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-purple-500 leading-relaxed"
                    />
                  </div>
                )}

                {bodyTab === 'preview' && (
                  <div className="p-4 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg min-h-[160px] max-h-72 overflow-y-auto">
                    <div
                      className="prose dark:prose-invert max-w-none text-xs"
                      dangerouslySetInnerHTML={{ __html: spoofHtmlBody || '<p className="text-zinc-400 italic">No HTML content body specified.</p>' }}
                    />
                  </div>
                )}

                {bodyTab === 'plain' && (
                  <div className="space-y-1">
                    <textarea
                      rows={5}
                      value={spoofTextBody}
                      onChange={(e) => setSpoofTextBody(e.target.value)}
                      placeholder="Plain text payload fallback..."
                      className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-3 text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-purple-500 leading-relaxed"
                    />
                  </div>
                )}

                {/* MOCK ATTACHMENT SIMULATOR SECTION */}
                <div className="pt-3 border-t border-zinc-100 dark:border-zinc-800 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                        <span>Mock File Attachment Payload Simulation (MIME multipart/mixed)</span>
                      </span>
                      <p className="text-[10px] text-zinc-400">
                        Simulate weaponized attachments to test perimeter gateway AV, macro disarm, and execution sandbox filters.
                      </p>
                    </div>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="text-[10px] text-zinc-400 mr-1">+ Add Payload:</span>
                      <button
                        type="button"
                        onClick={() => handleAddMockAttachment('macro_doc')}
                        className="text-[10px] px-2 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/20 text-amber-600 dark:text-amber-400 border border-amber-500/30 transition-colors"
                      >
                        + .docm Macro
                      </button>
                      <button
                        type="button"
                        onClick={() => handleAddMockAttachment('weaponized_pdf')}
                        className="text-[10px] px-2 py-0.5 rounded bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30 transition-colors"
                      >
                        + .pdf Payload
                      </button>
                      <button
                        type="button"
                        onClick={() => handleAddMockAttachment('executable')}
                        className="text-[10px] px-2 py-0.5 rounded bg-purple-500/10 hover:bg-purple-500/20 text-purple-600 dark:text-purple-400 border border-purple-500/30 transition-colors"
                      >
                        + .exe Binary
                      </button>
                      <button
                        type="button"
                        onClick={() => handleAddMockAttachment('html_lure')}
                        className="text-[10px] px-2 py-0.5 rounded bg-blue-500/10 hover:bg-blue-500/20 text-blue-600 dark:text-blue-400 border border-blue-500/30 transition-colors"
                      >
                        + .html Lure
                      </button>
                    </div>
                  </div>

                  {/* Attachment items list */}
                  <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                    {mockAttachments.length === 0 ? (
                      <div className="p-3 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-lg text-xs text-zinc-400">
                        No file attachments simulated. Click "+ Add Payload" buttons above to attach mock payloads.
                      </div>
                    ) : (
                      mockAttachments.map((att) => (
                        <div
                          key={att.id}
                          className={`flex items-center gap-2 p-2.5 rounded-lg border transition-colors ${
                            att.enabled
                              ? 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800'
                              : 'bg-zinc-100/50 dark:bg-zinc-950/30 border-zinc-200/50 dark:border-zinc-800/40 opacity-60'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={att.enabled}
                            onChange={() => handleToggleMockAttachment(att.id)}
                            className="rounded accent-purple-600 shrink-0"
                            title="Enable or disable attachment"
                          />

                          <div className="w-48 shrink-0">
                            <input
                              type="text"
                              value={att.filename}
                              onChange={(e) => handleUpdateMockAttachment(att.id, 'filename', e.target.value)}
                              placeholder="Filename..."
                              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2 py-1 text-xs font-mono font-semibold focus:outline-none focus:border-purple-500"
                            />
                          </div>

                          <div className="w-32 shrink-0">
                            <select
                              value={att.fileType}
                              onChange={(e) => handleUpdateMockAttachment(att.id, 'fileType', e.target.value as any)}
                              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2 py-1 text-xs focus:outline-none focus:border-purple-500"
                            >
                              <option value="macro_doc">.docm Macro</option>
                              <option value="weaponized_pdf">.pdf Payload</option>
                              <option value="executable">.exe Binary</option>
                              <option value="archive">.zip Archive</option>
                              <option value="html_lure">.html Lure</option>
                              <option value="custom">Custom Extension</option>
                            </select>
                          </div>

                          <div className="flex-1">
                            <input
                              type="text"
                              value={att.threatCategory}
                              onChange={(e) => handleUpdateMockAttachment(att.id, 'threatCategory', e.target.value)}
                              placeholder="Threat classification..."
                              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2 py-1 text-xs text-zinc-600 dark:text-zinc-400 focus:outline-none focus:border-purple-500"
                            />
                          </div>

                          <div className="w-20 shrink-0">
                            <input
                              type="text"
                              value={att.fileSize}
                              onChange={(e) => handleUpdateMockAttachment(att.id, 'fileSize', e.target.value)}
                              placeholder="Size"
                              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700/80 rounded px-2 py-1 text-xs font-mono text-center focus:outline-none focus:border-purple-500"
                            />
                          </div>

                          <button
                            type="button"
                            onClick={() => handleRemoveMockAttachment(att.id)}
                            className="p-1.5 text-zinc-400 hover:text-red-500 rounded transition-colors shrink-0"
                            title="Remove attachment"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-zinc-200/60 dark:border-zinc-800/60">
                <label className="flex items-center gap-2 cursor-pointer text-xs text-zinc-600 dark:text-zinc-400">
                  <input
                    type="checkbox"
                    checked={spoofStrictAlignment}
                    onChange={(e) => setSpoofStrictAlignment(e.target.checked)}
                    className="rounded accent-purple-600"
                  />
                  <span>Enforce Strict Identifier Alignment (<code className="font-mono text-purple-500">aspf=s, adkim=s</code>)</span>
                </label>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowCustomHeaderInput(!showCustomHeaderInput)}
                    className="text-xs px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-900 transition-colors flex items-center gap-1.5"
                  >
                    <Code2 size={13} />
                    <span>Paste Custom Raw Header</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleRunSpoofTest}
                    disabled={spoofLoading}
                    className="bg-purple-600 hover:bg-purple-700 text-white text-xs font-medium px-3.5 py-1.5 rounded-lg transition-colors flex items-center gap-1.5 shadow-sm disabled:opacity-50"
                  >
                    {spoofLoading ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}
                    <span>Run Spoofing Probe</span>
                  </button>
                </div>
              </div>

              {/* Paste Raw Header Box */}
              {showCustomHeaderInput && (
                <div className="mt-3 p-3 bg-white dark:bg-zinc-900 border border-purple-500/30 rounded-lg space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-semibold text-purple-600 dark:text-purple-400 flex items-center gap-1">
                      <Terminal size={12} />
                      Paste RFC 8601 Authentication-Results Header
                    </label>
                    <button
                      type="button"
                      onClick={() => setShowCustomHeaderInput(false)}
                      className="text-[11px] text-zinc-400 hover:text-zinc-200"
                    >
                      Close
                    </button>
                  </div>
                  <textarea
                    rows={4}
                    value={customRawHeaderInput}
                    onChange={(e) => setCustomRawHeaderInput(e.target.value)}
                    placeholder="Authentication-Results: mailgw01.example.org; spf=pass (mailgw01: domain of attacker.test designates 1.2.3.4 as permitted sender) smtp.mailfrom=attacker.test; dkim=pass header.d=attacker.test; dmarc=fail (p=reject dis=reject) header.from=targetcorp.com;"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded p-2.5 text-xs font-mono text-zinc-700 dark:text-zinc-300 focus:outline-none focus:border-purple-500"
                  />
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={handleParseCustomHeader}
                      className="bg-purple-600 hover:bg-purple-700 text-white text-xs px-3 py-1.5 rounded font-medium transition-colors"
                    >
                      Parse & Check Alignment
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </form>
      </div>

      {/* Error Alert */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {/* VIEW SPOOFING LOGS & SPOOFING TEST VERIFICATION RESULTS */}
      {(activeView === 'spoof-test' || activeView === 'spoof-logs') && spoofResult && (
        <div className="space-y-6">
          {/* DMARC Check Results Breakdown Chart (Recharts Visualization) */}
          <DmarcBreakdownChart
            targetDomain={spoofResult.analysis.headerFromDomain || 'target-domain.test'}
            onSelectProbe={handleSelectProbeFromChart}
          />

          {/* Top Overview & Gateway Verdict Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-start sm:items-center gap-3">
                <div
                  className={`p-3 rounded-2xl shrink-0 ${
                    spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE'
                      ? 'bg-red-500/10 text-red-600 dark:text-red-400'
                      : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE' ? (
                    <ShieldAlert size={28} />
                  ) : (
                    <ShieldCheck size={28} />
                  )}
                </div>
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <h4 className="text-xl font-semibold">
                      {spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE'
                        ? 'CRITICAL: SPF/DKIM Alignment Failure Detected'
                        : 'AUTHENTICATED: Identifier Alignment Satisfied'}
                    </h4>
                    <span
                      className={`text-xs px-2.5 py-0.5 rounded-full font-semibold uppercase tracking-wider ${
                        spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE'
                          ? 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                          : 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                      }`}
                    >
                      {spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE'
                        ? 'Alignment Mismatch'
                        : 'Aligned Sender'}
                    </span>
                    <span className="text-xs px-2 py-0.5 rounded-full bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 font-mono">
                      Last Test Run: {new Date(spoofResult.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-sm text-zinc-500 mt-0.5">
                    Target Mail Gateway: <span className="font-mono text-zinc-700 dark:text-zinc-300 font-medium">{spoofResult.host}:{spoofResult.port}</span> • Authserv-ID: <span className="font-mono text-zinc-700 dark:text-zinc-300 font-medium">{spoofResult.gatewayAuthservId}</span>
                  </p>
                </div>
              </div>

              {/* Status Code Primary Badge */}
              <div className="flex flex-col items-start lg:items-end justify-center bg-zinc-50 dark:bg-zinc-950 px-5 py-3 rounded-xl border border-zinc-200 dark:border-zinc-800 shrink-0">
                <span className="text-[11px] font-semibold tracking-wider uppercase text-zinc-400">
                  Gateway SMTP Response Code
                </span>
                <div className="flex items-baseline gap-2 mt-0.5">
                  <span
                    className={`text-2xl font-bold font-mono ${
                      spoofResult.smtpCode && spoofResult.smtpCode >= 500
                        ? 'text-red-600 dark:text-red-400'
                        : spoofResult.smtpCode && spoofResult.smtpCode < 300
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-amber-500'
                    }`}
                  >
                    {spoofResult.smtpCode !== null ? spoofResult.smtpCode : '550'}
                  </span>
                  <span className="text-xs font-semibold text-zinc-600 dark:text-zinc-400">
                    {spoofResult.smtpCode && spoofResult.smtpCode >= 500 ? 'REJECTED (Defense Active)' : 'ACCEPTED'}
                  </span>
                </div>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400 max-w-xs truncate mt-0.5">
                  {spoofResult.smtpResponse}
                </span>
              </div>
            </div>

            {/* Quick Scenario Preset Pills in the View */}
            <div className="mt-4 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-medium text-zinc-500">Simulate Scenario:</span>
                {[
                  { id: 'mismatch', label: '1. Envelope vs Header Mismatch (Direct Spoof)' },
                  { id: 'strict', label: '2. Subdomain Strict Alignment (aspf=s)' },
                  { id: 'display-spoof', label: '3. Display Name Spoofing' },
                  { id: 'aligned', label: '4. Valid Aligned Baseline' }
                ].map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleLoadPreset(preset.id)}
                    className={`px-2.5 py-1 rounded-lg border text-xs transition-colors ${
                      selectedPreset === preset.id
                        ? 'bg-purple-600 text-white border-purple-600 font-medium'
                        : 'bg-zinc-50 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 hover:border-zinc-400'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2 ml-auto flex-wrap">
                {/* Download DMARC Failures CSV Button */}
                <button
                  type="button"
                  onClick={handleExportDmarcFailuresCsvFromLogs}
                  className="bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-white text-white dark:text-zinc-900 px-3 py-1.5 rounded-lg font-semibold text-xs transition-colors flex items-center gap-1.5 shadow-sm"
                  title="Download CSV report summarizing DMARC authentication failures"
                >
                  <Download size={13} />
                  <span>Download DMARC Failures (CSV)</span>
                </button>

                <button
                  type="button"
                  onClick={handleRunSpoofTest}
                  disabled={spoofLoading}
                  className="bg-purple-600 hover:bg-purple-700 text-white px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5 disabled:opacity-50"
                >
                  {spoofLoading ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                  <span>Re-test Gateway</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopyAuthHeader}
                  className="border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5"
                >
                  {copiedAuthHeader ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                  <span>{copiedAuthHeader ? 'Copied' : 'Copy Header'}</span>
                </button>
              </div>
            </div>

            {/* CSV Export Notice Banner */}
            {csvNotice && (
              <div className="mt-3 p-3 bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-400 rounded-xl text-xs flex items-center justify-between gap-3 animate-in fade-in">
                <div className="flex items-center gap-2">
                  <CheckCircle size={15} className="shrink-0 text-emerald-500" />
                  <span>{csvNotice}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setCsvNotice(null)}
                  className="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 text-xs font-semibold"
                >
                  Dismiss
                </button>
              </div>
            )}
          </div>

          {/* CRITICAL ALIGNMENT FAILURE WARNING CALLOUT */}
          {spoofResult.analysis.alignmentSummary.verdict === 'ALIGNMENT_FAILURE' && (
            <div className="bg-red-500/10 border-2 border-red-500/30 rounded-2xl p-5 space-y-3">
              <div className="flex items-start gap-3">
                <div className="p-2 bg-red-500/20 text-red-600 dark:text-red-400 rounded-xl mt-0.5">
                  <ShieldAlert size={22} />
                </div>
                <div className="space-y-1">
                  <h5 className="font-semibold text-red-700 dark:text-red-300 text-base">
                    Email Security Perimeter Alert: DMARC Identifier Alignment Failed
                  </h5>
                  <p className="text-xs text-red-600/90 dark:text-red-300/90 leading-relaxed">
                    The incoming message attempted to forge the identity of <strong className="font-mono bg-red-500/10 px-1 py-0.5 rounded">{spoofResult.analysis.headerFromDomain}</strong> in the RFC 5322 <code className="font-mono font-bold">From:</code> header, while being delivered through an unauthorized envelope transport domain <strong className="font-mono bg-red-500/10 px-1 py-0.5 rounded">{spoofResult.analysis.envelopeDomain}</strong>.
                  </p>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 pt-1">
                    Even if the sender’s IP passed raw SPF for the external server (<code className="font-mono text-zinc-700 dark:text-zinc-300">{spoofResult.analysis.envelopeDomain}</code>), DMARC (RFC 7489) strictly requires that the authenticated domain matches the visible <code className="font-mono text-zinc-700 dark:text-zinc-300">From</code> domain. Under policy <code className="font-mono font-bold text-red-600 dark:text-red-400">p={spoofResult.analysis.dmarc.policy}</code>, the Mail Gateway must reject or quarantine this transmission.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* SIDE-BY-SIDE IDENTIFIER ALIGNMENT MATRIX */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Column 1: Identity Extraction & Comparison */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <Mail size={16} className="text-blue-500" />
                  <span className="font-semibold text-sm">Identity Origins</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-400">RFC 5321 vs 5322</span>
              </div>

              {/* RFC 5322 Header From */}
              <div className="p-3.5 bg-blue-500/5 border border-blue-500/20 rounded-xl space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-blue-600 dark:text-blue-400">
                    RFC 5322 From (Header)
                  </span>
                  <span className="text-[10px] bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-300 px-1.5 py-0.5 rounded font-medium">
                    Visible in Email Client
                  </span>
                </div>
                <div className="font-mono text-xs text-zinc-900 dark:text-zinc-100 font-semibold break-all">
                  {spoofResult.headerFrom}
                </div>
                <div className="text-[11px] text-zinc-500 flex items-center gap-1 pt-1 border-t border-blue-500/10">
                  <span>Extracted Domain:</span>
                  <span className="font-mono font-bold text-blue-600 dark:text-blue-400">
                    {spoofResult.analysis.headerFromDomain}
                  </span>
                </div>
              </div>

              {/* RFC 5321 Envelope From */}
              <div className="p-3.5 bg-amber-500/5 border border-amber-500/20 rounded-xl space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-amber-600 dark:text-amber-400">
                    RFC 5321 Mail From (Envelope)
                  </span>
                  <span className="text-[10px] bg-amber-100 dark:bg-amber-950 text-amber-700 dark:text-amber-300 px-1.5 py-0.5 rounded font-medium">
                    SMTP Envelope / Return-Path
                  </span>
                </div>
                <div className="font-mono text-xs text-zinc-900 dark:text-zinc-100 font-semibold break-all">
                  {spoofResult.envelopeFrom}
                </div>
                <div className="text-[11px] text-zinc-500 flex items-center gap-1 pt-1 border-t border-amber-500/10">
                  <span>Extracted Domain:</span>
                  <span className="font-mono font-bold text-amber-600 dark:text-amber-400">
                    {spoofResult.analysis.envelopeDomain}
                  </span>
                </div>
              </div>

              {/* DKIM Signing Identity */}
              <div className="p-3.5 bg-purple-500/5 border border-purple-500/20 rounded-xl space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-purple-600 dark:text-purple-400">
                    DKIM Signature Domain (d=)
                  </span>
                  <span className="text-[10px] bg-purple-100 dark:bg-purple-950 text-purple-700 dark:text-purple-300 px-1.5 py-0.5 rounded font-medium">
                    Cryptographic Signature
                  </span>
                </div>
                <div className="font-mono text-xs text-zinc-900 dark:text-zinc-100 font-semibold">
                  d={spoofResult.analysis.dkimSigningDomain}
                </div>
                <div className="text-[11px] text-zinc-500 flex items-center gap-1 pt-1 border-t border-purple-500/10">
                  <span>Selector:</span>
                  <span className="font-mono font-medium text-zinc-700 dark:text-zinc-300">
                    {spoofResult.analysis.dkim.selector}
                  </span>
                </div>
              </div>
            </div>

            {/* Column 2: SPF & DKIM Alignment Evaluations */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <Shield size={16} className="text-purple-500" />
                  <span className="font-semibold text-sm">Authentication & Alignment</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-400">Evaluation Engine</span>
              </div>

              {/* SPF Alignment Card */}
              <div
                className={`p-4 rounded-xl border space-y-2 ${
                  spoofResult.analysis.spf.aligned
                    ? 'bg-emerald-500/5 border-emerald-500/30'
                    : 'bg-red-500/5 border-red-500/30'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <span className="font-semibold text-xs">SPF Authentication</span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 uppercase">
                      {spoofResult.analysis.spf.status}
                    </span>
                  </div>
                  <span
                    className={`text-xs font-bold px-2 py-0.5 rounded-full flex items-center gap-1 ${
                      spoofResult.analysis.spf.aligned
                        ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                        : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                    }`}
                  >
                    {spoofResult.analysis.spf.aligned ? (
                      <>
                        <CheckCircle size={13} />
                        SPF ALIGNED
                      </>
                    ) : (
                      <>
                        <XCircle size={13} />
                        SPF MISALIGNED
                      </>
                    )}
                  </span>
                </div>

                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  {spoofResult.analysis.spf.failureReason || spoofResult.analysis.spf.details}
                </p>

                <div className="text-[11px] pt-2 border-t border-zinc-200/60 dark:border-zinc-800/60 flex items-center justify-between text-zinc-500">
                  <span>Match: {spoofResult.analysis.envelopeDomain} ↔ {spoofResult.analysis.headerFromDomain}</span>
                  <span className="font-mono capitalize">{spoofResult.analysis.spf.alignmentType} Mode</span>
                </div>
              </div>

              {/* DKIM Alignment Card */}
              <div
                className={`p-4 rounded-xl border space-y-2 ${
                  spoofResult.analysis.dkim.aligned
                    ? 'bg-emerald-500/5 border-emerald-500/30'
                    : 'bg-red-500/5 border-red-500/30'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    <span className="font-semibold text-xs">DKIM Signature</span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 uppercase">
                      {spoofResult.analysis.dkim.status}
                    </span>
                  </div>
                  <span
                    className={`text-xs font-bold px-2 py-0.5 rounded-full flex items-center gap-1 ${
                      spoofResult.analysis.dkim.aligned
                        ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                        : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                    }`}
                  >
                    {spoofResult.analysis.dkim.aligned ? (
                      <>
                        <CheckCircle size={13} />
                        DKIM ALIGNED
                      </>
                    ) : (
                      <>
                        <XCircle size={13} />
                        DKIM MISALIGNED
                      </>
                    )}
                  </span>
                </div>

                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  {spoofResult.analysis.dkim.failureReason || spoofResult.analysis.dkim.details}
                </p>

                <div className="text-[11px] pt-2 border-t border-zinc-200/60 dark:border-zinc-800/60 flex items-center justify-between text-zinc-500">
                  <span>Signing: d={spoofResult.analysis.dkimSigningDomain} ↔ {spoofResult.analysis.headerFromDomain}</span>
                  <span className="font-mono">Selector {spoofResult.analysis.dkim.selector}</span>
                </div>
              </div>
            </div>

            {/* Column 3: DMARC Enforcement & Policy Disposition */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <Lock size={16} className="text-amber-500" />
                  <span className="font-semibold text-sm">DMARC Enforcement</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-400">RFC 7489 Rule</span>
              </div>

              <div className="p-4 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-zinc-500 uppercase tracking-wider">
                    DMARC Verdict
                  </span>
                  <span
                    className={`text-xs px-2.5 py-0.5 rounded-full font-bold uppercase tracking-wider ${
                      spoofResult.analysis.dmarc.status === 'pass'
                        ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                        : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                    }`}
                  >
                    {spoofResult.analysis.dmarc.status.toUpperCase()}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="p-2.5 bg-white dark:bg-zinc-900 rounded-lg border border-zinc-200/70 dark:border-zinc-800">
                    <span className="text-[10px] text-zinc-400 block uppercase font-medium">Domain Policy</span>
                    <span className="font-mono font-bold text-zinc-800 dark:text-zinc-200">
                      p={spoofResult.analysis.dmarc.policy}
                    </span>
                  </div>
                  <div className="p-2.5 bg-white dark:bg-zinc-900 rounded-lg border border-zinc-200/70 dark:border-zinc-800">
                    <span className="text-[10px] text-zinc-400 block uppercase font-medium">Disposition</span>
                    <span
                      className={`font-mono font-bold ${
                        spoofResult.analysis.dmarc.disposition === 'reject'
                          ? 'text-red-600 dark:text-red-400'
                          : spoofResult.analysis.dmarc.disposition === 'quarantine'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-zinc-800 dark:text-zinc-200'
                      }`}
                    >
                      dis={spoofResult.analysis.dmarc.disposition}
                    </span>
                  </div>
                </div>

                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed pt-1">
                  {spoofResult.analysis.dmarc.details}
                </p>
              </div>

              {/* Alignment Rule Summary Box */}
              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 text-xs space-y-2">
                <span className="font-semibold text-[11px] text-zinc-500 block uppercase">
                  DMARC Pass Condition Check
                </span>
                <div className="space-y-1 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span>SPF (Pass & Aligned):</span>
                    <span className={spoofResult.analysis.spf.aligned && spoofResult.analysis.spf.status === 'pass' ? 'text-emerald-500 font-bold' : 'text-red-500 font-bold'}>
                      {spoofResult.analysis.spf.aligned && spoofResult.analysis.spf.status === 'pass' ? 'TRUE' : 'FALSE'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span>DKIM (Pass & Aligned):</span>
                    <span className={spoofResult.analysis.dkim.aligned && spoofResult.analysis.dkim.status === 'pass' ? 'text-emerald-500 font-bold' : 'text-red-500 font-bold'}>
                      {spoofResult.analysis.dkim.aligned && spoofResult.analysis.dkim.status === 'pass' ? 'TRUE' : 'FALSE'}
                    </span>
                  </div>
                </div>
                <div className="text-[10px] text-zinc-400 pt-1 border-t border-zinc-200 dark:border-zinc-800">
                  DMARC succeeds if <span className="underline">either</span> SPF or DKIM passes alignment.
                </div>
              </div>
            </div>
          </div>

          {/* MIME HEADERS & GATEWAY FILTERING EVALUATION */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-2.5">
                <SlidersHorizontal size={18} className="text-purple-600 dark:text-purple-400" />
                <div>
                  <h4 className="font-semibold text-base text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    MIME Headers & Gateway Filtering Evaluation
                  </h4>
                  <p className="text-xs text-zinc-500">
                    Analysis of Return-Path, Reply-To response redirection, and custom X-Headers against mail gateway perimeter defenses.
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const mime = spoofResult.rawMimeHeaders || generateLiveMimePreview();
                    navigator.clipboard.writeText(mime);
                    setCopiedMimeHeaders(true);
                    setTimeout(() => setCopiedMimeHeaders(false), 2000);
                  }}
                  className="text-xs px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors flex items-center gap-1.5"
                >
                  {copiedMimeHeaders ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                  <span>{copiedMimeHeaders ? 'Copied MIME Headers' : 'Copy MIME Headers'}</span>
                </button>
              </div>
            </div>

            {/* Header Comparison & Routing Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {/* Card 1: Return-Path Analysis */}
              <div className="p-4 rounded-xl border bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-zinc-500">
                    Return-Path Routing
                  </span>
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-semibold uppercase ${
                      (spoofResult.returnPath || spoofResult.envelopeFrom).toLowerCase() === spoofResult.envelopeFrom.toLowerCase()
                        ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                        : 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                    }`}
                  >
                    {(spoofResult.returnPath || spoofResult.envelopeFrom).toLowerCase() === spoofResult.envelopeFrom.toLowerCase()
                      ? 'Envelope Aligned'
                      : 'Rewritten by MTA'}
                  </span>
                </div>

                <div className="font-mono text-xs text-zinc-800 dark:text-zinc-200 break-all font-semibold">
                  &lt;{spoofResult.returnPath || spoofResult.envelopeFrom}&gt;
                </div>

                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-snug">
                  {(spoofResult.returnPath || spoofResult.envelopeFrom).toLowerCase() === spoofResult.envelopeFrom.toLowerCase()
                    ? 'Header Return-Path matches RFC 5321 MAIL FROM. Bounce DSNs will route reliably to the sender origin.'
                    : 'Header Return-Path diverges from SMTP envelope. Modern receiving MTAs overwrite this header with RFC 5321 MAIL FROM upon delivery.'}
                </p>
              </div>

              {/* Card 2: Reply-To Analysis */}
              <div className="p-4 rounded-xl border bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-zinc-500">
                    Reply-To Redirection
                  </span>
                  {spoofResult.replyTo ? (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-semibold uppercase ${
                        spoofResult.replyTo.includes('@') && spoofResult.replyTo.split('@')[1].toLowerCase() === spoofResult.analysis.headerFromDomain
                          ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                          : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                      }`}
                    >
                      {spoofResult.replyTo.includes('@') && spoofResult.replyTo.split('@')[1].toLowerCase() === spoofResult.analysis.headerFromDomain
                        ? 'Domain Aligned'
                        : 'BEC Divergence'}
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-zinc-200 dark:bg-zinc-800 text-zinc-500">
                      Default to From
                    </span>
                  )}
                </div>

                <div className="font-mono text-xs text-zinc-800 dark:text-zinc-200 break-all font-semibold">
                  {spoofResult.replyTo ? `<${spoofResult.replyTo}>` : `<${spoofResult.headerFrom}> (Implicit)`}
                </div>

                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-snug">
                  {spoofResult.replyTo ? (
                    spoofResult.replyTo.includes('@') && spoofResult.replyTo.split('@')[1].toLowerCase() === spoofResult.analysis.headerFromDomain
                      ? 'Reply responses stay within the authorized corporate domain.'
                      : `User responses redirect to external destination <${spoofResult.replyTo}>. Gateway BEC heuristic flag triggered.`
                  ) : (
                    'No custom Reply-To specified. User replies will naturally address the Header From sender.'
                  )}
                </p>
              </div>

              {/* Card 3: Custom X-Headers Count */}
              <div className="p-4 rounded-xl border bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-zinc-500">
                    Custom X-Headers Injected
                  </span>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-purple-100 dark:bg-purple-950 text-purple-700 dark:text-purple-300 font-semibold">
                    {spoofResult.customHeaders?.length || 0} Headers
                  </span>
                </div>

                <div className="space-y-1 max-h-20 overflow-y-auto">
                  {spoofResult.customHeaders && spoofResult.customHeaders.length > 0 ? (
                    spoofResult.customHeaders.map((h, idx) => (
                      <div key={idx} className="text-[11px] font-mono truncate text-zinc-700 dark:text-zinc-300">
                        <span className="font-bold text-purple-600 dark:text-purple-400">{h.name}:</span> {h.value}
                      </div>
                    ))
                  ) : (
                    <span className="text-xs text-zinc-400 italic">No custom X-headers present in payload.</span>
                  )}
                </div>

                <p className="text-[10px] text-zinc-400 pt-1 border-t border-zinc-200 dark:border-zinc-800">
                  Gateways enforce perimeter header sanitization rules to prevent trust spoofing.
                </p>
              </div>
            </div>

            {/* Gateway Filtering Insights Callouts */}
            {spoofResult.gatewayFilteringInsights && spoofResult.gatewayFilteringInsights.length > 0 && (
              <div className="space-y-2.5 pt-1">
                <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300 uppercase tracking-wider block">
                  Perimeter Filtering Insights & Policy Heuristics
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {spoofResult.gatewayFilteringInsights.map((insight, idx) => (
                    <div
                      key={idx}
                      className={`p-3.5 rounded-xl border space-y-1 ${
                        insight.type === 'critical'
                          ? 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                          : insight.type === 'warning'
                          ? 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300'
                          : 'bg-blue-500/10 border-blue-500/30 text-blue-700 dark:text-blue-300'
                      }`}
                    >
                      <div className="flex items-center gap-1.5 font-semibold text-xs">
                        {insight.type === 'critical' ? (
                          <AlertOctagon size={14} className="text-red-500" />
                        ) : insight.type === 'warning' ? (
                          <AlertTriangle size={14} className="text-amber-500" />
                        ) : (
                          <ShieldCheck size={14} className="text-blue-500" />
                        )}
                        <span>{insight.title}</span>
                      </div>
                      <p className="text-[11px] leading-relaxed opacity-90">
                        {insight.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* EMAIL CLIENT SUSCEPTIBILITY ASSESSMENT CARD */}
            <div className="p-4 bg-purple-500/5 border border-purple-500/20 rounded-xl space-y-3 pt-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-purple-700 dark:text-purple-300 uppercase tracking-wider flex items-center gap-1.5">
                  <ShieldAlert size={14} className="text-purple-500" />
                  Email Client (MUA) Security Header Susceptibility Assessment
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-purple-500/10 text-purple-600 dark:text-purple-400 font-bold">
                  Target: Outlook / Thunderbird / Apple Mail / Webmail
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                {/* Vector 1: Urgency Flags */}
                <div className="p-3 bg-white dark:bg-zinc-950 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="text-[10px] font-bold text-zinc-400 uppercase">Urgency Indicators</div>
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    {spoofResult.customHeaders?.some(h => /priority|importance/i.test(h.name)) ? (
                      <span className="text-amber-600 dark:text-amber-400 flex items-center gap-1">
                        <AlertTriangle size={12} /> High Priority Flag
                      </span>
                    ) : (
                      <span className="text-zinc-500 flex items-center gap-1">
                        <CheckCircle size={12} className="text-emerald-500" /> Standard Priority
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] text-zinc-500 leading-tight">
                    {spoofResult.customHeaders?.some(h => /priority|importance/i.test(h.name))
                      ? 'Injected priority headers force MUAs to display urgent red markers without DMARC validation.'
                      : 'No urgency headers injected.'}
                  </p>
                </div>

                {/* Vector 2: Response Routing */}
                <div className="p-3 bg-white dark:bg-zinc-950 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="text-[10px] font-bold text-zinc-400 uppercase">Response Redirection</div>
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    {spoofResult.replyTo ? (
                      <span className="text-red-600 dark:text-red-400 flex items-center gap-1">
                        <AlertOctagon size={12} /> Diverged Reply-To
                      </span>
                    ) : (
                      <span className="text-zinc-500 flex items-center gap-1">
                        <CheckCircle size={12} className="text-emerald-500" /> Default Mailbox
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] text-zinc-500 leading-tight">
                    {spoofResult.replyTo
                      ? `User replies redirect away from visible From address to <${spoofResult.replyTo}>.`
                      : 'Replies route directly to visible From address.'}
                  </p>
                </div>

                {/* Vector 3: Provenance Metadata */}
                <div className="p-3 bg-white dark:bg-zinc-950 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="text-[10px] font-bold text-zinc-400 uppercase">Provenance Metadata</div>
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    {spoofResult.customHeaders?.some(h => /mailer|organization|original-sender/i.test(h.name)) ? (
                      <span className="text-blue-600 dark:text-blue-400 flex items-center gap-1">
                        <ShieldAlert size={12} /> Custom Client Spoofed
                      </span>
                    ) : (
                      <span className="text-zinc-500 flex items-center gap-1">
                        <CheckCircle size={12} className="text-emerald-500" /> Unmodified Client
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] text-zinc-500 leading-tight">
                    {spoofResult.customHeaders?.some(h => /mailer|organization|original-sender/i.test(h.name))
                      ? 'Injected corporate metadata displayed in MUA message properties.'
                      : 'No custom provenance headers provided.'}
                  </p>
                </div>

                {/* Vector 4: Perimeter Trust Bypass */}
                <div className="p-3 bg-white dark:bg-zinc-950 rounded-lg border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <div className="text-[10px] font-bold text-zinc-400 uppercase">Perimeter Trust Vector</div>
                  <div className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1">
                    {spoofResult.customHeaders?.some(h => /bypass|whitelist|spam|auth/i.test(h.name)) ? (
                      <span className="text-red-600 dark:text-red-400 flex items-center gap-1">
                        <AlertOctagon size={12} /> Whitelist Probe Injected
                      </span>
                    ) : (
                      <span className="text-zinc-500 flex items-center gap-1">
                        <CheckCircle size={12} className="text-emerald-500" /> Standard Ingress
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] text-zinc-500 leading-tight">
                    {spoofResult.customHeaders?.some(h => /bypass|whitelist|spam|auth/i.test(h.name))
                      ? 'Perimeter filters must sanitize untrusted X-headers on ingress.'
                      : 'No perimeter bypass headers injected.'}
                  </p>
                </div>
              </div>
            </div>

            {/* Raw MIME Data Stream Code Block */}
            <div className="space-y-1.5 pt-2 border-t border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-500">RFC 5322 MIME Header Payload</span>
                <span className="text-[10px] text-zinc-400 font-mono">Transmitted at SMTP DATA phase</span>
              </div>
              <pre className="p-3.5 bg-zinc-950 border border-zinc-800 rounded-xl text-xs font-mono text-zinc-300 overflow-x-auto whitespace-pre-wrap leading-relaxed select-all max-h-48">
                {spoofResult.rawMimeHeaders || generateLiveMimePreview()}
              </pre>
            </div>
          </div>

          {/* PARSED AUTHENTICATION-RESULTS HEADER VIEWER */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-2">
                <FileText size={18} className="text-purple-500" />
                <h4 className="font-semibold text-base">
                  RFC 8601 Authentication-Results Header Inspector
                </h4>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopyAuthHeader}
                  className="text-xs px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors flex items-center gap-1.5"
                >
                  {copiedAuthHeader ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                  <span>{copiedAuthHeader ? 'Copied' : 'Copy Header Text'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopySpoofJson}
                  className="text-xs px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors flex items-center gap-1.5"
                >
                  {copiedSpoofJson ? <Check size={13} className="text-emerald-500" /> : <Download size={13} />}
                  <span>{copiedSpoofJson ? 'Copied JSON' : 'Export Full Run'}</span>
                </button>
              </div>
            </div>

            {/* Syntax Breakdown Token Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-[10px] text-zinc-400 font-mono uppercase block">authserv-id</span>
                <span className="text-xs font-mono font-semibold text-zinc-800 dark:text-zinc-200 break-all">
                  {spoofResult.gatewayAuthservId}
                </span>
                <span className="text-[10px] text-zinc-400 block mt-1">Gateway Auth Serv Instance</span>
              </div>

              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-[10px] text-zinc-400 font-mono uppercase block">spf token</span>
                <span
                  className={`text-xs font-mono font-semibold uppercase ${
                    spoofResult.analysis.spf.aligned ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-500'
                  }`}
                >
                  spf={spoofResult.analysis.spf.status}
                </span>
                <span className="text-[10px] text-zinc-400 block mt-1 truncate">
                  mailfrom={spoofResult.analysis.envelopeDomain}
                </span>
              </div>

              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-[10px] text-zinc-400 font-mono uppercase block">dkim token</span>
                <span
                  className={`text-xs font-mono font-semibold uppercase ${
                    spoofResult.analysis.dkim.aligned ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-500'
                  }`}
                >
                  dkim={spoofResult.analysis.dkim.status}
                </span>
                <span className="text-[10px] text-zinc-400 block mt-1 truncate">
                  d={spoofResult.analysis.dkimSigningDomain}
                </span>
              </div>

              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-[10px] text-zinc-400 font-mono uppercase block">dmarc token</span>
                <span
                  className={`text-xs font-mono font-semibold uppercase ${
                    spoofResult.analysis.dmarc.status === 'pass'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  dmarc={spoofResult.analysis.dmarc.status}
                </span>
                <span className="text-[10px] text-zinc-400 block mt-1 truncate">
                  from={spoofResult.analysis.headerFromDomain}
                </span>
              </div>
            </div>

            {/* Raw Header Code Block with Syntax Highlighting */}
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500 block">Raw Header Value</span>
              <pre className="p-4 bg-zinc-950 border border-zinc-800 rounded-xl text-xs font-mono text-zinc-300 overflow-x-auto whitespace-pre-wrap leading-relaxed select-all">
                {spoofResult.rawAuthResultsHeader}
              </pre>
            </div>
          </div>

          {/* TRANSCRIPT & DEFENSIVE HARDENING GUIDELINES */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* SMTP Protocol Transcript */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <Terminal size={16} className="text-zinc-500" />
                  <span className="font-semibold text-sm">SMTP Session Transcript</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-400">
                  {spoofResult.transcript?.length || 0} protocol steps
                </span>
              </div>

              <div className="bg-zinc-950 border border-zinc-800 rounded-xl p-4 font-mono text-xs space-y-2 max-h-72 overflow-y-auto">
                {spoofResult.transcript && spoofResult.transcript.length > 0 ? (
                  spoofResult.transcript.map((step, idx) => (
                    <div
                      key={idx}
                      className={`flex items-start gap-2 ${
                        step.direction === 'client'
                          ? 'text-blue-400'
                          : step.direction === 'gateway'
                          ? (step.code && step.code >= 500 ? 'text-red-400' : 'text-emerald-400')
                          : 'text-zinc-500 italic'
                      }`}
                    >
                      <span className="font-bold select-none text-zinc-600 shrink-0">
                        {step.direction === 'client' ? '>>' : step.direction === 'gateway' ? '<<' : '[*]'}
                      </span>
                      <span className="whitespace-pre-wrap break-all">{step.message}</span>
                    </div>
                  ))
                ) : (
                  <div className="text-zinc-500 italic">No transcript recorded for this run.</div>
                )}
              </div>
            </div>

            {/* Defensive Mail Gateway Hardening Checklist */}
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <ShieldCheck size={16} className="text-emerald-500" />
                  <span className="font-semibold text-sm">Gateway Defense Checklist</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-400">Postfix & OpenDMARC</span>
              </div>

              <div className="space-y-2.5 text-xs">
                <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                    1. Enforce DMARC Rejections in Postfix / Milter
                  </span>
                  <p className="text-zinc-500">
                    Configure <code className="font-mono text-zinc-700 dark:text-zinc-300">RejectFailures true</code> in <code className="font-mono">opendmarc.conf</code> to reject alignment mismatches at the <code className="font-mono">DATA</code> phase with code <code className="font-mono text-amber-500">550 5.7.1</code>.
                  </p>
                </div>

                <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                    2. Mitigate Display Name Spoofing
                  </span>
                  <p className="text-zinc-500">
                    DMARC validates domain alignment, not display name strings. Implement content filters or regex rules to block VIP name impersonation from external freemail relays.
                  </p>
                </div>

                <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                    3. Enable Strict Alignment (<code className="font-mono text-purple-500">aspf=s, adkim=s</code>)
                  </span>
                  <p className="text-zinc-500">
                    For high-risk executive domains, publish strict DMARC mode to prevent unauthorized sibling subdomain relays from passing relaxed alignment.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* OPEN RELAY AUDIT RESULTS VIEW */}
      {activeView === 'relay' && relayResult && (
        <div className="space-y-6">
          {/* High-Level Verdict & Gateway Status Code Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-6 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-3">
                <div
                  className={`p-3 rounded-2xl ${
                    relayResult.vulnerable
                      ? 'bg-red-500/10 text-red-600 dark:text-red-400'
                      : relayResult.verdict === 'WARNING'
                      ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                      : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {relayResult.vulnerable ? (
                    <AlertOctagon size={28} />
                  ) : relayResult.verdict === 'WARNING' ? (
                    <AlertTriangle size={28} />
                  ) : (
                    <ShieldCheck size={28} />
                  )}
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h4 className="text-xl font-semibold">
                      {relayResult.vulnerable
                        ? 'VULNERABLE: Open Relay Detected'
                        : relayResult.verdict === 'WARNING'
                        ? 'WARNING: Indeterminate Deferral'
                        : 'PROTECTED: Open Relay Denied'}
                    </h4>
                    <span
                      className={`text-xs px-2.5 py-0.5 rounded-full font-semibold uppercase tracking-wider ${
                        relayResult.vulnerable
                          ? 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                          : relayResult.verdict === 'WARNING'
                          ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                          : 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                      }`}
                    >
                      {relayResult.verdict}
                    </span>
                  </div>
                  <p className="text-sm text-zinc-500 mt-0.5">
                    Target Gateway: <span className="font-mono text-zinc-700 dark:text-zinc-300">{relayResult.host}:{relayResult.port}</span>
                  </p>
                </div>
              </div>

              {/* Status Code Primary Badge */}
              <div className="flex flex-col items-start md:items-end justify-center bg-zinc-50 dark:bg-zinc-950 px-5 py-3 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-[11px] font-semibold tracking-wider uppercase text-zinc-400">
                  Gateway Status Code
                </span>
                <div className="flex items-baseline gap-2">
                  <span
                    className={`text-3xl font-bold font-mono ${
                      relayResult.vulnerable
                        ? 'text-red-600 dark:text-red-400'
                        : relayResult.recipientStatusCode === 550 || relayResult.recipientStatusCode === 554
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-zinc-800 dark:text-zinc-200'
                    }`}
                  >
                    {relayResult.recipientStatusCode !== null ? relayResult.recipientStatusCode : 'N/A'}
                  </span>
                  <span className="text-xs font-mono text-zinc-500">
                    {relayResult.recipientStatusCode === 250
                      ? '250 OK (Accepted)'
                      : relayResult.recipientStatusCode === 550
                      ? '550 Relaying Denied'
                      : relayResult.recipientStatusCode === 554
                      ? '554 Transaction Failed'
                      : relayResult.recipientStatusCode === 451
                      ? '451 Greylisted / Deferred'
                      : 'SMTP Reply'}
                  </span>
                </div>
              </div>
            </div>

            {/* Response Message Banner */}
            <div className="mt-4 p-4 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-500">Gateway Status Response Message:</span>
                <span className="text-xs text-zinc-400 font-mono">Latency: {relayResult.latency}ms</span>
              </div>
              <code className="block text-xs font-mono text-zinc-800 dark:text-zinc-200 break-all p-2 bg-white dark:bg-zinc-900 rounded border border-zinc-200/80 dark:border-zinc-800">
                {relayResult.recipientResponse || 'No specific response string recorded'}
              </code>
              <p className="text-sm text-zinc-600 dark:text-zinc-400 pt-1">
                {relayResult.summary}
              </p>
              {relayResult.recommendation && (
                <div className="mt-2 text-xs bg-blue-500/10 border border-blue-500/20 text-blue-700 dark:text-blue-300 p-2.5 rounded-lg flex items-start gap-2">
                  <Shield size={14} className="mt-0.5 shrink-0" />
                  <span><strong>Defensive Guidance:</strong> {relayResult.recommendation}</span>
                </div>
              )}
            </div>

            {/* Test Transaction Details */}
            <div className="mt-5 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">MAIL FROM (Sender)</span>
                <span className="font-mono font-medium text-zinc-700 dark:text-zinc-300 break-all">
                  {relayResult.from}
                </span>
              </div>
              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">RCPT TO (Target Probe)</span>
                <span className="font-mono font-medium text-zinc-700 dark:text-zinc-300 break-all">
                  {relayResult.rcpt}
                </span>
              </div>
              <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">Gateway Greeting Banner</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-300 truncate block" title={relayResult.banner}>
                  {relayResult.banner || 'None'}
                </span>
              </div>
            </div>
          </div>

          {/* Command & Response Transcript */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Terminal size={18} className="text-zinc-500" />
                <h4 className="text-sm font-medium uppercase tracking-wider text-zinc-500">
                  SMTP Dialog Transcript
                </h4>
              </div>
              <button
                type="button"
                onClick={handleCopyTranscript}
                className="text-xs px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5 transition-colors"
              >
                {copiedTranscript ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
                <span>{copiedTranscript ? 'Copied' : 'Copy Transcript'}</span>
              </button>
            </div>

            <div className="bg-zinc-950 text-zinc-200 font-mono text-xs rounded-xl p-4 overflow-x-auto space-y-2 border border-zinc-800 max-h-96">
              {relayResult.transcript.map((step, idx) => {
                if (step.direction === 'client') {
                  return (
                    <div key={idx} className="flex items-start gap-2 text-blue-400">
                      <span className="font-bold select-none text-blue-500 shrink-0">CLIENT &gt;&gt;</span>
                      <span className="break-all">{step.message}</span>
                    </div>
                  );
                }

                if (step.direction === 'gateway') {
                  const isSuccess = step.code && step.code < 400;
                  const isFail = step.code && step.code >= 500;
                  const isWarn = step.code && step.code >= 400 && step.code < 500;

                  return (
                    <div
                      key={idx}
                      className={`flex items-start gap-2 ${
                        isFail
                          ? 'text-amber-300'
                          : isSuccess
                          ? 'text-emerald-400'
                          : isWarn
                          ? 'text-yellow-400'
                          : 'text-zinc-300'
                      }`}
                    >
                      <span className="font-bold select-none text-zinc-500 shrink-0">GATEWAY &lt;&lt;</span>
                      <pre className="whitespace-pre-wrap break-all font-mono m-0">{step.message}</pre>
                    </div>
                  );
                }

                return (
                  <div key={idx} className="text-zinc-500 italic select-none">
                    [*] {step.message}
                  </div>
                );
              })}
            </div>

            {/* Protocol Explanation Footer */}
            <div className="mt-4 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 flex flex-wrap gap-4 text-xs text-zinc-500">
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span>Code 550 / 554: Protected (Relay Access Denied)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500"></span>
                <span>Code 250: Vulnerable (Open Relay Accepted)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-amber-500"></span>
                <span>Code 451: Greylisted / Rate Limited</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* RATE LIMITING TEST RESULTS VIEW */}
      {activeView === 'rate-limit' && rateLimitResult && (
        <div className="space-y-6">
          {/* High-Level Rate Limiting Summary & Metrics */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-6 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-3">
                <div
                  className={`p-3 rounded-2xl ${
                    rateLimitResult.thresholdDetected
                      ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                      : rateLimitResult.rejectedCount === rateLimitResult.totalAttempts
                      ? 'bg-red-500/10 text-red-600 dark:text-red-400'
                      : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  <Gauge size={28} />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h4 className="text-xl font-semibold">
                      {rateLimitResult.thresholdDetected
                        ? `Rate Limiting Enforced (Triggered @ Attempt #${rateLimitResult.throttledAt})`
                        : rateLimitResult.rejectedCount === rateLimitResult.totalAttempts
                        ? 'All Connection Attempts Dropped / Refused'
                        : `No Throttling Detected (${rateLimitResult.acceptedCount}/${rateLimitResult.totalAttempts} Accepted)`}
                    </h4>
                    <span
                      className={`text-xs px-2.5 py-0.5 rounded-full font-semibold uppercase tracking-wider ${
                        rateLimitResult.thresholdDetected
                          ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                          : rateLimitResult.rejectedCount === rateLimitResult.totalAttempts
                          ? 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                          : 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                      }`}
                    >
                      {rateLimitResult.thresholdDetected
                        ? 'Throttled'
                        : rateLimitResult.rejectedCount === rateLimitResult.totalAttempts
                        ? 'Blocked'
                        : 'Unrestricted'}
                    </span>
                  </div>
                  <p className="text-sm text-zinc-500 mt-0.5">
                    Target Gateway: <span className="font-mono text-zinc-700 dark:text-zinc-300">{rateLimitResult.host}:{rateLimitResult.port}</span> • Burst Size: <span className="font-semibold text-zinc-700 dark:text-zinc-300">{rateLimitResult.totalAttempts} attempts</span> • Delay: <span className="font-semibold text-zinc-700 dark:text-zinc-300">{rateLimitResult.delayMs}ms</span>
                  </p>
                </div>
              </div>

              {/* Action: Copy JSON Report */}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopyRateLimitReport}
                  className="bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-800 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 text-xs px-3.5 py-2 rounded-xl transition-colors flex items-center gap-1.5 font-medium"
                >
                  {copiedRateLimit ? (
                    <>
                      <Check size={14} className="text-emerald-500" />
                      <span>Copied JSON</span>
                    </>
                  ) : (
                    <>
                      <Copy size={14} />
                      <span>Export JSON</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* 4 Metric KPI Cards */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mt-6">
              <div className="bg-zinc-50 dark:bg-zinc-950 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="text-xs text-zinc-500 font-medium mb-1">Total Burst Attempts</div>
                <div className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {rateLimitResult.totalAttempts}
                </div>
                <div className="text-[11px] text-zinc-400 mt-1">Conducted in sequence</div>
              </div>

              <div className="bg-zinc-50 dark:bg-zinc-950 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="text-xs text-zinc-500 font-medium mb-1">Accepted Requests</div>
                <div className="text-2xl font-bold font-mono text-emerald-600 dark:text-emerald-400 flex items-center gap-2">
                  {rateLimitResult.acceptedCount}
                  <span className="text-xs font-normal text-zinc-400">
                    ({Math.round((rateLimitResult.acceptedCount / rateLimitResult.totalAttempts) * 100)}%)
                  </span>
                </div>
                <div className="text-[11px] text-zinc-400 mt-1">220 Service Ready</div>
              </div>

              <div className="bg-zinc-50 dark:bg-zinc-950 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="text-xs text-zinc-500 font-medium mb-1">Rejected / Throttled</div>
                <div className="text-2xl font-bold font-mono text-amber-600 dark:text-amber-400 flex items-center gap-2">
                  {rateLimitResult.rejectedCount}
                  <span className="text-xs font-normal text-zinc-400">
                    ({Math.round((rateLimitResult.rejectedCount / rateLimitResult.totalAttempts) * 100)}%)
                  </span>
                </div>
                <div className="text-[11px] text-zinc-400 mt-1">421 / 451 / Dropped</div>
              </div>

              <div className="bg-zinc-50 dark:bg-zinc-950 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="text-xs text-zinc-500 font-medium mb-1">Throttling Threshold</div>
                <div className="text-2xl font-bold font-mono text-indigo-600 dark:text-indigo-400">
                  {rateLimitResult.throttledAt !== null ? `#${rateLimitResult.throttledAt}` : 'None'}
                </div>
                <div className="text-[11px] text-zinc-400 mt-1">
                  {rateLimitResult.throttledAt !== null
                    ? 'First throttled attempt'
                    : 'Within tested threshold'}
                </div>
              </div>
            </div>

            {/* Visual Distribution Progress Bar */}
            <div className="mt-6 pt-6 border-t border-zinc-100 dark:border-zinc-800">
              <div className="flex justify-between items-center text-xs text-zinc-500 mb-2">
                <span className="font-medium">Connection Acceptance Distribution</span>
                <div className="flex items-center gap-4">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block"></span>
                    <span>Accepted ({rateLimitResult.acceptedCount})</span>
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block"></span>
                    <span>Rejected/Throttled ({rateLimitResult.rejectedCount})</span>
                  </span>
                </div>
              </div>

              <div className="w-full h-3 bg-zinc-200 dark:bg-zinc-800 rounded-full overflow-hidden flex">
                <div
                  style={{
                    width: `${(rateLimitResult.acceptedCount / rateLimitResult.totalAttempts) * 100}%`
                  }}
                  className="bg-emerald-500 h-full transition-all duration-500"
                ></div>
                <div
                  style={{
                    width: `${(rateLimitResult.rejectedCount / rateLimitResult.totalAttempts) * 100}%`
                  }}
                  className="bg-amber-500 h-full transition-all duration-500"
                ></div>
              </div>
            </div>

            {/* Summary & Recommendation Card */}
            <div className="mt-6 p-4 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-2">
              <div className="flex items-start gap-2.5">
                <Shield className="w-4 h-4 text-blue-500 mt-0.5 shrink-0" />
                <div className="space-y-1">
                  <p className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                    {rateLimitResult.summary}
                  </p>
                  <p className="text-xs text-zinc-500">
                    {rateLimitResult.recommendation}
                  </p>
                </div>
              </div>

              {/* Postfix & MTA Rate Limiting Hardening Config Reference */}
              <div className="mt-3 pt-3 border-t border-zinc-200/60 dark:border-zinc-800/60">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400 mb-2">
                  Defensive MTA Configuration Reference (Postfix / anvil)
                </div>
                <pre className="text-xs font-mono bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 p-3 rounded-lg overflow-x-auto text-zinc-700 dark:text-zinc-300">
{`# /etc/postfix/main.cf - Anvil connection rate throttling
smtpd_client_connection_rate_limit = 10     # Max connections per client IP per time unit
smtpd_client_connection_count_limit = 20    # Max simultaneous connections from one client
smtpd_client_message_rate_limit = 50        # Max messages per time unit
anvil_rate_time_unit = 60s                  # Sliding measurement window
# When exceeded, Postfix replies: 421 4.7.0 Error: too many connections from <IP>`}
                </pre>
              </div>
            </div>
          </div>

          {/* Connection Attempts Waterfall Table */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Activity size={16} className="text-indigo-500" />
                  Connection Attempts Log & Status Codes
                </h4>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Detailed timeline of each burst connection attempt, response codes, and round-trip latency.
                </p>
              </div>
              <span className="text-xs text-zinc-400 font-mono">
                {rateLimitResult.attempts.length} records
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-zinc-100 dark:border-zinc-800 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    <th className="py-2.5 px-3">#</th>
                    <th className="py-2.5 px-3">Verdict</th>
                    <th className="py-2.5 px-3">Status Code</th>
                    <th className="py-2.5 px-3">Gateway Response / Banner</th>
                    <th className="py-2.5 px-3 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono text-xs">
                  {rateLimitResult.attempts.map((attempt) => {
                    const isAccepted = attempt.status === 'accepted';
                    const isThrottled = attempt.status === 'throttled';
                    const isDrop = attempt.status === 'rejected' || attempt.status === 'timeout' || attempt.status === 'error';

                    return (
                      <tr
                        key={attempt.attemptNumber}
                        className={`hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors ${
                          rateLimitResult.throttledAt === attempt.attemptNumber
                            ? 'bg-amber-50/50 dark:bg-amber-950/20'
                            : ''
                        }`}
                      >
                        <td className="py-2.5 px-3 font-semibold text-zinc-700 dark:text-zinc-300">
                          #{attempt.attemptNumber}
                          {rateLimitResult.throttledAt === attempt.attemptNumber && (
                            <span className="ml-1 text-[10px] font-sans px-1.5 py-0.2 bg-amber-500 text-white rounded font-bold">
                              Threshold
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-sans font-medium ${
                              isAccepted
                                ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                                : isThrottled
                                ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                                : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                            }`}
                          >
                            {isAccepted ? (
                              <CheckCircle size={12} />
                            ) : isThrottled ? (
                              <AlertTriangle size={12} />
                            ) : (
                              <XCircle size={12} />
                            )}
                            <span className="capitalize">{attempt.status}</span>
                          </span>
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`font-bold ${
                              attempt.statusCode === 220
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : attempt.statusCode === 421 || attempt.statusCode === 451
                                ? 'text-amber-600 dark:text-amber-400'
                                : attempt.statusCode && attempt.statusCode >= 500
                                ? 'text-red-600 dark:text-red-400'
                                : 'text-zinc-400'
                            }`}
                          >
                            {attempt.statusCode !== null ? attempt.statusCode : 'N/A'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-zinc-600 dark:text-zinc-400 max-w-md truncate">
                          {attempt.response || 'No response data'}
                        </td>
                        <td className="py-2.5 px-3 text-right text-zinc-500">
                          <span className="font-mono">{attempt.latency}ms</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Protocol Explanation Footer */}
            <div className="mt-4 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 flex flex-wrap gap-4 text-xs text-zinc-500">
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span>Code 220: Connection Accepted (Service Ready)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-amber-500"></span>
                <span>Code 421: Rate Limited / Connection Throttled (Too many connections)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-red-500"></span>
                <span>TCP Drop / ECONNREFUSED: Connection Firewall Filtered</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* STANDARD SERVER TEST RESULTS VIEW */}
      {activeView === 'server' && result && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Connection Status */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <h4 className="text-sm font-medium text-zinc-500 uppercase tracking-wider mb-4">Connection Status</h4>
            <div className="flex items-center gap-3 mb-4">
              {result.connected ? (
                <div className="p-2 bg-emerald-500/10 rounded-full text-emerald-600 dark:text-emerald-400">
                  <CheckCircle size={24} />
                </div>
              ) : (
                <div className="p-2 bg-red-500/10 rounded-full text-red-600 dark:text-red-400">
                  <XCircle size={24} />
                </div>
              )}
              <div>
                <div className="font-medium text-lg">{result.connected ? 'Connected Successfully' : 'Connection Failed'}</div>
                <div className="text-sm text-zinc-500">{result.latency ? `${result.latency}ms latency` : 'No response'}</div>
              </div>
            </div>
            
            {result.banner && (
              <div className="mt-4">
                <div className="text-xs text-zinc-500 mb-1">Server Banner</div>
                <code className="block bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg p-3 text-xs font-mono text-zinc-700 dark:text-zinc-300 break-all">
                  {result.banner}
                </code>
              </div>
            )}
          </div>

          {/* Security Features */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
            <h4 className="text-sm font-medium text-zinc-500 uppercase tracking-wider mb-4">Security & Capabilities</h4>
            
            <div className="space-y-3">
              <div className="flex items-center justify-between p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="flex items-center gap-3">
                  <Lock size={18} className={result.secure ? "text-emerald-500" : "text-zinc-400"} />
                  <span className="text-sm font-medium">TLS/SSL Support</span>
                </div>
                <span className={`text-xs px-2 py-1 rounded-full font-medium ${result.secure ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-400' : 'bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400'}`}>
                  {result.secure ? 'Supported' : 'Not Detected'}
                </span>
              </div>

              <div className="flex items-center justify-between p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <div className="flex items-center gap-3">
                  <Shield size={18} className={result.auth ? "text-blue-500" : "text-zinc-400"} />
                  <span className="text-sm font-medium">Authentication</span>
                </div>
                <span className={`text-xs px-2 py-1 rounded-full font-medium ${result.auth ? 'bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-400' : 'bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400'}`}>
                  {result.auth ? 'Available' : 'None'}
                </span>
              </div>

              {result.capabilities && result.capabilities.length > 0 && (
                <div className="mt-4">
                  <div className="text-xs text-zinc-500 mb-2">Advertised Capabilities</div>
                  <div className="flex flex-wrap gap-2">
                    {result.capabilities.map((cap: string, idx: number) => (
                      <span key={idx} className="text-xs font-mono px-2 py-1 bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded text-zinc-600 dark:text-zinc-400">
                        {cap}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* RAW EMAIL HEADER AUTHENTICITY ANALYZER VIEW */}
      {activeView === 'header-parser' && (
        <div className="space-y-6">
          {/* Workstation Header & Input Form */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 bg-blue-500/10 text-blue-600 dark:text-blue-400 rounded-xl">
                  <FileText size={22} />
                </div>
                <div>
                  <h4 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">
                    Raw Email Header Authenticity Analyzer
                  </h4>
                  <p className="text-xs text-zinc-500">
                    Paste raw MIME email headers from Gmail, Outlook, Apple Mail, or Postfix logs to analyze SPF, DKIM, DMARC, ARC, and sender identity alignment.
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs text-zinc-400 mr-1">Load Sample Headers:</span>
                <button
                  type="button"
                  onClick={() => {
                    setRawInputHeaders(SAMPLE_HEADER_ALIGNED);
                    handleParseRawEmailHeaders(SAMPLE_HEADER_ALIGNED);
                  }}
                  className="text-xs px-2.5 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30 transition-colors"
                >
                  Authentic Aligned Mail
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRawInputHeaders(SAMPLE_HEADER_BEC_SPOOF);
                    handleParseRawEmailHeaders(SAMPLE_HEADER_BEC_SPOOF);
                  }}
                  className="text-xs px-2.5 py-1 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 text-amber-600 dark:text-amber-400 border border-amber-500/30 transition-colors"
                >
                  BEC Display Spoof
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRawInputHeaders(SAMPLE_HEADER_FAILED_SPOOF);
                    handleParseRawEmailHeaders(SAMPLE_HEADER_FAILED_SPOOF);
                  }}
                  className="text-xs px-2.5 py-1 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30 transition-colors"
                >
                  Failed Phishing Mail
                </button>
              </div>
            </div>

            {/* Input Textarea */}
            <div className="space-y-2">
              <label className="block text-xs font-medium text-zinc-600 dark:text-zinc-400">
                Paste Raw Email Headers (<code className="font-mono">Authentication-Results</code>, <code className="font-mono">Received-SPF</code>, <code className="font-mono">From</code>, <code className="font-mono">DKIM-Signature</code>)
              </label>
              <textarea
                rows={7}
                value={rawInputHeaders}
                onChange={(e) => setRawInputHeaders(e.target.value)}
                placeholder="Paste raw headers here... (e.g. Authentication-Results: mx.google.com; spf=pass...)"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5 text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-blue-500 leading-relaxed"
              />
            </div>

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => setRawInputHeaders('')}
                className="text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
              >
                Clear Textarea
              </button>

              <button
                type="button"
                onClick={() => handleParseRawEmailHeaders()}
                disabled={parseLoading}
                className="bg-blue-600 hover:bg-blue-700 text-white font-medium text-xs px-4 py-2 rounded-xl transition-colors flex items-center gap-2 shadow-sm disabled:opacity-50"
              >
                {parseLoading ? <Loader2 size={14} className="animate-spin" /> : <Zap size={14} />}
                <span>Analyze Email Authenticity</span>
              </button>
            </div>
          </div>

          {/* SIMPLIFIED AUTHENTICITY SUMMARY & REPORT CARD */}
          {parsedHeaderResult && (
            <div className="space-y-6">
              {/* Authenticity Summary Banner & Dashboard Panel */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="flex items-center gap-3">
                    <div
                      className={`p-3.5 rounded-2xl ${
                        parsedHeaderResult.summary.verdict === 'VERIFIED_AUTHENTIC'
                          ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                          : parsedHeaderResult.summary.verdict === 'SUSPICIOUS_ALIGNMENT_FAILURE'
                          ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                          : 'bg-red-500/10 text-red-600 dark:text-red-400'
                      }`}
                    >
                      {parsedHeaderResult.summary.verdict === 'VERIFIED_AUTHENTIC' ? (
                        <ShieldCheck size={32} />
                      ) : parsedHeaderResult.summary.verdict === 'SUSPICIOUS_ALIGNMENT_FAILURE' ? (
                        <AlertTriangle size={32} />
                      ) : (
                        <ShieldAlert size={32} />
                      )}
                    </div>
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-xl font-bold">
                          {parsedHeaderResult.summary.verdict === 'VERIFIED_AUTHENTIC'
                            ? 'VERIFIED AUTHENTIC: Email Authenticity Confirmed'
                            : parsedHeaderResult.summary.verdict === 'SUSPICIOUS_ALIGNMENT_FAILURE'
                            ? 'SUSPICIOUS: DMARC Identifier Alignment Failure'
                            : 'AUTHENTICATION FAILED: Spoofed / Untrusted Email'}
                        </h3>
                        <span
                          className={`text-xs px-2.5 py-0.5 rounded-full font-bold uppercase tracking-wider ${
                            parsedHeaderResult.summary.verdict === 'VERIFIED_AUTHENTIC'
                              ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                              : parsedHeaderResult.summary.verdict === 'SUSPICIOUS_ALIGNMENT_FAILURE'
                              ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                              : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                          }`}
                        >
                          {parsedHeaderResult.summary.verdict.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-500 mt-1">
                        Header Analysis Time: <span className="font-mono">{new Date(parsedHeaderResult.parsedAt).toLocaleTimeString()}</span>
                      </p>
                    </div>
                  </div>

                  {/* Actions & Authenticity Score Meter Panel */}
                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                    <button
                      type="button"
                      onClick={handleDownloadJsonReport}
                      className="px-4 py-2.5 bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-zinc-200 text-white dark:text-zinc-900 font-semibold text-xs rounded-xl transition-all shadow-sm flex items-center justify-center gap-2 shrink-0 border border-zinc-700 dark:border-zinc-300"
                    >
                      <Download size={15} />
                      <span>Download Report (.json)</span>
                    </button>

                    <div className="flex flex-col items-start sm:items-end justify-center bg-zinc-50 dark:bg-zinc-950 px-5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-800 min-w-[180px]">
                      <span className="text-[10px] font-semibold tracking-wider uppercase text-zinc-400">
                        Authenticity Score
                      </span>
                      <div className="flex items-baseline gap-2 mt-0.5">
                        <span
                          className={`text-2xl font-bold font-mono ${
                            parsedHeaderResult.summary.score >= 80
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : parsedHeaderResult.summary.score >= 40
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          {parsedHeaderResult.summary.score}/100
                        </span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Status-Color-Coded Dashboard Matrix Cards (SPF, DKIM, DMARC, ARC) */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-6">
                  {/* Card 1: SPF */}
                  <div
                    className={`p-4 rounded-xl border space-y-2.5 transition-colors ${
                      parsedHeaderResult.authentication.spf.status === 'pass' && parsedHeaderResult.authentication.spf.aligned
                        ? 'bg-emerald-500/5 dark:bg-emerald-950/20 border-emerald-500/30'
                        : parsedHeaderResult.authentication.spf.status === 'pass' && !parsedHeaderResult.authentication.spf.aligned
                        ? 'bg-amber-500/5 dark:bg-amber-950/20 border-amber-500/30'
                        : 'bg-red-500/5 dark:bg-red-950/20 border-red-500/30'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
                        SPF Authentication
                      </span>
                      <span
                        className={`text-xs px-2.5 py-0.5 rounded-full font-extrabold font-mono uppercase ${
                          parsedHeaderResult.authentication.spf.status === 'pass'
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-400'
                            : parsedHeaderResult.authentication.spf.status === 'softfail' || parsedHeaderResult.authentication.spf.status === 'neutral'
                            ? 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-400'
                            : 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-400'
                        }`}
                      >
                        {parsedHeaderResult.authentication.spf.status}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-zinc-800 dark:text-zinc-200 truncate">
                      Envelope: <span className="font-semibold">{parsedHeaderResult.authentication.spf.envelopeDomain || 'N/A'}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500 flex items-center justify-between pt-1.5 border-t border-zinc-200/60 dark:border-zinc-800/60">
                      <span>Identifier Aligned:</span>
                      <span className={parsedHeaderResult.authentication.spf.aligned ? 'text-emerald-600 dark:text-emerald-400 font-bold' : 'text-red-600 dark:text-red-400 font-bold'}>
                        {parsedHeaderResult.authentication.spf.aligned ? '✓ ALIGNED' : '✕ UNALIGNED'}
                      </span>
                    </div>
                  </div>

                  {/* Card 2: DKIM */}
                  <div
                    className={`p-4 rounded-xl border space-y-2.5 transition-colors ${
                      parsedHeaderResult.authentication.dkim.status === 'pass' && parsedHeaderResult.authentication.dkim.aligned
                        ? 'bg-emerald-500/5 dark:bg-emerald-950/20 border-emerald-500/30'
                        : parsedHeaderResult.authentication.dkim.status === 'pass' && !parsedHeaderResult.authentication.dkim.aligned
                        ? 'bg-amber-500/5 dark:bg-amber-950/20 border-amber-500/30'
                        : 'bg-red-500/5 dark:bg-red-950/20 border-red-500/30'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
                        DKIM Signature
                      </span>
                      <span
                        className={`text-xs px-2.5 py-0.5 rounded-full font-extrabold font-mono uppercase ${
                          parsedHeaderResult.authentication.dkim.status === 'pass'
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-400'
                            : 'bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-400'
                        }`}
                      >
                        {parsedHeaderResult.authentication.dkim.status}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-zinc-800 dark:text-zinc-200 truncate">
                      Signing: <span className="font-semibold">d={parsedHeaderResult.authentication.dkim.signingDomain || 'none'}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500 flex items-center justify-between pt-1.5 border-t border-zinc-200/60 dark:border-zinc-800/60">
                      <span>Identifier Aligned:</span>
                      <span className={parsedHeaderResult.authentication.dkim.aligned ? 'text-emerald-600 dark:text-emerald-400 font-bold' : 'text-red-600 dark:text-red-400 font-bold'}>
                        {parsedHeaderResult.authentication.dkim.aligned ? '✓ ALIGNED' : '✕ UNALIGNED'}
                      </span>
                    </div>
                  </div>

                  {/* Card 3: DMARC */}
                  <div
                    className={`p-4 rounded-xl border space-y-2.5 transition-colors ${
                      parsedHeaderResult.authentication.dmarc.status === 'pass'
                        ? 'bg-emerald-500/5 dark:bg-emerald-950/20 border-emerald-500/30'
                        : 'bg-red-500/5 dark:bg-red-950/20 border-red-500/30'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
                        DMARC Policy
                      </span>
                      <span
                        className={`text-xs px-2.5 py-0.5 rounded-full font-extrabold font-mono uppercase ${
                          parsedHeaderResult.authentication.dmarc.status === 'pass'
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-400'
                            : 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-400'
                        }`}
                      >
                        {parsedHeaderResult.authentication.dmarc.status}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-zinc-800 dark:text-zinc-200 truncate">
                      Enforcement: <span className="font-semibold">p={parsedHeaderResult.authentication.dmarc.policy || 'none'}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500 flex items-center justify-between pt-1.5 border-t border-zinc-200/60 dark:border-zinc-800/60">
                      <span>Header From:</span>
                      <span className="font-mono text-zinc-800 dark:text-zinc-200 font-bold truncate max-w-[120px]">
                        {parsedHeaderResult.headers.headerFromDomain || 'N/A'}
                      </span>
                    </div>
                  </div>

                  {/* Card 4: ARC */}
                  <div
                    className={`p-4 rounded-xl border space-y-2.5 transition-colors ${
                      parsedHeaderResult.authentication.arc.status === 'pass'
                        ? 'bg-emerald-500/5 dark:bg-emerald-950/20 border-emerald-500/30'
                        : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
                        ARC Relay Chain
                      </span>
                      <span
                        className={`text-xs px-2.5 py-0.5 rounded-full font-extrabold font-mono uppercase ${
                          parsedHeaderResult.authentication.arc.status === 'pass'
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-400'
                            : 'bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-400'
                        }`}
                      >
                        {parsedHeaderResult.authentication.arc.status}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-zinc-800 dark:text-zinc-200 truncate">
                      Verification: <span className="font-semibold">{parsedHeaderResult.authentication.arc.status === 'pass' ? 'Valid Intermediary' : 'Direct Mail'}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500 flex items-center justify-between pt-1.5 border-t border-zinc-200/60 dark:border-zinc-800/60">
                      <span>Forward Trust:</span>
                      <span className="font-medium text-zinc-700 dark:text-zinc-300">
                        {parsedHeaderResult.authentication.arc.status === 'pass' ? 'Preserved' : 'Direct'}
                      </span>
                    </div>
                </div>
              </div>
            </div>

              {/* Extracted Header Metadata & Security Anomalies */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Extracted Identity Fields */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                    <div className="flex items-center gap-2">
                      <Mail size={16} className="text-blue-500" />
                      <span className="font-semibold text-sm">Extracted Email Identity Metadata</span>
                    </div>
                  </div>

                  <div className="space-y-2 text-xs">
                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                      <span className="text-[10px] text-zinc-400 uppercase font-semibold block">Visible From Header</span>
                      <div className="font-mono text-zinc-800 dark:text-zinc-200 font-bold break-all">
                        {parsedHeaderResult.headers.from || 'Not found'}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                        <span className="text-[10px] text-zinc-400 uppercase font-semibold block">Return-Path (Envelope)</span>
                        <div className="font-mono text-zinc-800 dark:text-zinc-200 truncate">
                          {parsedHeaderResult.headers.returnPath || 'Not found'}
                        </div>
                      </div>

                      <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                        <span className="text-[10px] text-zinc-400 uppercase font-semibold block">Reply-To (MUA Redirect)</span>
                        <div className="font-mono text-zinc-800 dark:text-zinc-200 truncate">
                          {parsedHeaderResult.headers.replyTo || 'None (Defaults to From)'}
                        </div>
                      </div>
                    </div>

                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 space-y-1">
                      <span className="text-[10px] text-zinc-400 uppercase font-semibold block">Subject & Client Software</span>
                      <div className="text-zinc-800 dark:text-zinc-200 font-medium truncate">
                        {parsedHeaderResult.headers.subject || 'No Subject'}
                      </div>
                      {parsedHeaderResult.headers.xMailer && (
                        <div className="text-[11px] font-mono text-purple-600 dark:text-purple-400">
                          X-Mailer: {parsedHeaderResult.headers.xMailer}
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                {/* Security Anomalies & Risks */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                    <div className="flex items-center gap-2">
                      <ShieldAlert size={16} className="text-amber-500" />
                      <span className="font-semibold text-sm">Security Anomalies & Risk Analysis</span>
                    </div>
                    <span className="text-[11px] font-mono text-zinc-400">
                      {parsedHeaderResult.anomalies.length} Flag(s)
                    </span>
                  </div>

                  {parsedHeaderResult.anomalies.length > 0 ? (
                    <div className="space-y-2.5">
                      {parsedHeaderResult.anomalies.map((anom: any, idx: number) => (
                        <div
                          key={idx}
                          className={`p-3 rounded-xl border space-y-1 text-xs ${
                            anom.type === 'critical'
                              ? 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                              : anom.type === 'warning'
                              ? 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300'
                              : 'bg-blue-500/10 border-blue-500/30 text-blue-700 dark:text-blue-300'
                          }`}
                        >
                          <div className="flex items-center gap-1.5 font-bold">
                            {anom.type === 'critical' ? (
                              <AlertOctagon size={13} className="text-red-500" />
                            ) : (
                              <AlertTriangle size={13} className="text-amber-500" />
                            )}
                            <span>{anom.title}</span>
                          </div>
                          <p className="text-[11px] opacity-90 leading-relaxed">
                            {anom.detail}
                          </p>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="p-4 bg-emerald-500/10 border border-emerald-500/20 text-emerald-700 dark:text-emerald-400 rounded-xl text-xs flex items-center gap-2">
                      <CheckCircle size={16} className="shrink-0" />
                      <span>No suspicious header anomalies or routing redirects detected in parsed headers.</span>
                    </div>
                  )}
                </div>
              </div>

              {/* LIVE PUBLISHED DOMAIN DNS POLICY (SPF & DMARC) LOOKUP & COMPARISON WIDGET */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 bg-purple-500/10 text-purple-600 dark:text-purple-400 rounded-lg">
                      <Sparkles size={18} />
                    </div>
                    <div>
                      <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                        Live DNS Published Policy Lookup & Comparison
                      </h5>
                      <p className="text-xs text-zinc-500">
                        Fetch real-time SPF & DMARC TXT records directly from public DNS for target domain and compare against analyzed header results.
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    {parsedHeaderResult.headers.headerFromDomain && (
                      <button
                        type="button"
                        onClick={() => {
                          setDnsPolicyDomain(parsedHeaderResult.headers.headerFromDomain);
                          handleFetchDnsPolicy(parsedHeaderResult.headers.headerFromDomain);
                        }}
                        className="px-3 py-1.5 bg-purple-600 hover:bg-purple-700 text-white rounded-lg text-xs font-medium transition-colors flex items-center gap-1.5"
                      >
                        <Search size={13} />
                        Fetch Policy for {parsedHeaderResult.headers.headerFromDomain}
                      </button>
                    )}
                  </div>
                </div>

                {/* Custom Search Form for DNS Policy */}
                <div className="flex flex-col sm:flex-row gap-3 pt-1">
                  <div className="relative flex-1">
                    <input
                      type="text"
                      value={dnsPolicyDomain}
                      onChange={(e) => setDnsPolicyDomain(e.target.value)}
                      placeholder="Enter domain (e.g. google.com or github.com)"
                      className="w-full pl-9 pr-3 py-2 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl focus:outline-none focus:ring-2 focus:ring-purple-500 font-mono"
                    />
                    <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
                  </div>
                  <div className="w-full sm:w-44">
                    <input
                      type="text"
                      value={dnsPolicySelector}
                      onChange={(e) => setDnsPolicySelector(e.target.value)}
                      placeholder="Optional DKIM Selector"
                      className="w-full px-3 py-2 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl focus:outline-none focus:ring-2 focus:ring-purple-500 font-mono"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => handleFetchDnsPolicy()}
                    disabled={dnsPolicyLoading || !dnsPolicyDomain.trim()}
                    className="px-4 py-2 bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 hover:bg-zinc-800 dark:hover:bg-zinc-200 rounded-xl font-medium text-xs transition-colors flex items-center justify-center gap-1.5 shrink-0 disabled:opacity-50"
                  >
                    {dnsPolicyLoading ? <Loader2 size={14} className="animate-spin" /> : <Search size={14} />}
                    Lookup Live DNS
                  </button>
                </div>

                {/* DNS Policy Result Display */}
                {dnsPolicyResult && (
                  <div className="space-y-4 pt-2">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {/* SPF TXT Card */}
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                            Published Live SPF Record (TXT)
                          </span>
                          <span
                            className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold ${
                              dnsPolicyResult.spf.exists
                                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                : 'bg-red-500/10 text-red-600 dark:text-red-400'
                            }`}
                          >
                            {dnsPolicyResult.spf.exists ? 'SPF Found' : 'No SPF Record'}
                          </span>
                        </div>
                        {dnsPolicyResult.spf.exists ? (
                          <div className="space-y-2">
                            <code className="block p-2.5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs font-mono text-zinc-800 dark:text-zinc-200 break-all">
                              {dnsPolicyResult.spf.record}
                            </code>
                            <div className="grid grid-cols-2 gap-2 text-[11px] text-zinc-500">
                              <div>Mechanism: <span className="font-mono text-zinc-800 dark:text-zinc-200 font-semibold">{dnsPolicyResult.spf.allMechanism}</span></div>
                              <div>Strictness: <span className="font-semibold text-purple-600 dark:text-purple-400">{dnsPolicyResult.spf.strictness}</span></div>
                              {dnsPolicyResult.spf.includes.length > 0 && (
                                <div className="col-span-2 truncate">Includes: <span className="font-mono text-zinc-700 dark:text-zinc-300">{dnsPolicyResult.spf.includes.join(', ')}</span></div>
                              )}
                            </div>
                          </div>
                        ) : (
                          <p className="text-xs text-zinc-400 italic">No published TXT record starting with &quot;v=spf1&quot; was found for {dnsPolicyResult.domain}.</p>
                        )}
                      </div>

                      {/* DMARC TXT Card */}
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                            Published Live DMARC Record (_dmarc)
                          </span>
                          <span
                            className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold ${
                              dnsPolicyResult.dmarc.exists
                                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                : 'bg-red-500/10 text-red-600 dark:text-red-400'
                            }`}
                          >
                            {dnsPolicyResult.dmarc.exists ? `p=${dnsPolicyResult.dmarc.policy.toUpperCase()}` : 'No DMARC Record'}
                          </span>
                        </div>
                        {dnsPolicyResult.dmarc.exists ? (
                          <div className="space-y-2">
                            <code className="block p-2.5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs font-mono text-zinc-800 dark:text-zinc-200 break-all">
                              {dnsPolicyResult.dmarc.record}
                            </code>
                            <div className="grid grid-cols-2 gap-2 text-[11px] text-zinc-500">
                              <div>Alignment (SPF/DKIM): <span className="font-mono text-zinc-800 dark:text-zinc-200 font-semibold">{dnsPolicyResult.dmarc.aspf} / {dnsPolicyResult.dmarc.adkim}</span></div>
                              <div>Enforcement: <span className="font-semibold text-blue-600 dark:text-blue-400">{dnsPolicyResult.dmarc.enforcementRating}</span></div>
                              {dnsPolicyResult.dmarc.rua && (
                                <div className="col-span-2 truncate">RUA Reporting: <span className="font-mono text-zinc-700 dark:text-zinc-300">{dnsPolicyResult.dmarc.rua}</span></div>
                              )}
                            </div>
                          </div>
                        ) : (
                          <p className="text-xs text-zinc-400 italic">No published TXT record starting with &quot;v=DMARC1&quot; was found at _dmarc.{dnsPolicyResult.domain}.</p>
                        )}
                      </div>
                    </div>

                    {/* Comparison Banner */}
                    <div className="p-3 bg-purple-500/10 border border-purple-500/20 text-purple-900 dark:text-purple-200 rounded-xl text-xs flex items-center justify-between flex-wrap gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldCheck size={16} className="text-purple-500 shrink-0" />
                        <span>
                          <strong>Header vs Live Policy Comparison:</strong> Analyzed header evaluated for domain <code className="font-mono font-bold">{dnsPolicyResult.domain}</code> against published live DNS policies.
                        </span>
                      </div>
                      <span className="font-mono text-[11px] px-2 py-0.5 bg-purple-500 text-white rounded font-bold">
                        Policy Rating: {dnsPolicyResult.policyHealthScore}/100
                      </span>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* REVERSE DNS (PTR) & FCrDNS LOOKUP VIEW */}
      {activeView === 'ptr-lookup' && (
        <div className="space-y-6">
          {/* Workstation Header & Input Form */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-zinc-100 dark:border-zinc-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 bg-teal-500/10 text-teal-600 dark:text-teal-400 rounded-xl">
                  <Globe size={22} />
                </div>
                <div>
                  <h4 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">
                    Reverse DNS (PTR) & FCrDNS Audit
                  </h4>
                  <p className="text-xs text-zinc-500">
                    Verify mail gateway pointer records (PTR) and Forward-Confirmed Reverse DNS (FCrDNS) alignment required for major email receiver deliverability.
                  </p>
                </div>
              </div>

              {/* Sample Target Presets */}
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-[11px] text-zinc-400 font-medium mr-1">Presets:</span>
                <button
                  type="button"
                  onClick={() => {
                    setPtrTarget('209.85.220.41');
                    handlePtrLookup('209.85.220.41');
                  }}
                  className="px-2.5 py-1 text-xs bg-zinc-100 dark:bg-zinc-800 hover:bg-teal-500/10 hover:text-teal-600 dark:hover:text-teal-400 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 font-mono"
                >
                  Google MX
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPtrTarget('40.107.220.41');
                    handlePtrLookup('40.107.220.41');
                  }}
                  className="px-2.5 py-1 text-xs bg-zinc-100 dark:bg-zinc-800 hover:bg-teal-500/10 hover:text-teal-600 dark:hover:text-teal-400 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 font-mono"
                >
                  Microsoft MX
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPtrTarget('1.1.1.1');
                    handlePtrLookup('1.1.1.1');
                  }}
                  className="px-2.5 py-1 text-xs bg-zinc-100 dark:bg-zinc-800 hover:bg-teal-500/10 hover:text-teal-600 dark:hover:text-teal-400 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 font-mono"
                >
                  Cloudflare
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPtrTarget('123.45.67.89');
                    handlePtrLookup('123.45.67.89');
                  }}
                  className="px-2.5 py-1 text-xs bg-zinc-100 dark:bg-zinc-800 hover:bg-teal-500/10 hover:text-teal-600 dark:hover:text-teal-400 rounded-lg transition-colors border border-zinc-200 dark:border-zinc-700 font-mono"
                >
                  Dynamic ISP IP
                </button>
              </div>
            </div>

            {/* Input bar */}
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <input
                  type="text"
                  value={ptrTarget}
                  onChange={(e) => setPtrTarget(e.target.value)}
                  placeholder="e.g. 209.85.220.41 or mail.google.com"
                  className="w-full pl-9 pr-4 py-2.5 text-sm bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl focus:outline-none focus:ring-2 focus:ring-teal-500 font-mono"
                />
                <Search size={16} className="absolute left-3 top-3 text-zinc-400" />
              </div>
              <button
                type="button"
                onClick={() => handlePtrLookup()}
                disabled={ptrLoading || !ptrTarget.trim()}
                className="px-6 py-2.5 bg-teal-600 hover:bg-teal-700 text-white rounded-xl font-medium text-sm transition-colors flex items-center justify-center gap-2 shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {ptrLoading ? (
                  <>
                    <Loader2 size={16} className="animate-spin" />
                    Checking Reverse DNS...
                  </>
                ) : (
                  <>
                    <Globe size={16} />
                    Run PTR Lookup
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Results Block */}
          {ptrResult && (
            <div className="space-y-6">
              {/* Score & Verdict Banner */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs uppercase font-semibold tracking-wider text-zinc-400">
                        PTR Reputation Assessment
                      </span>
                      <span className="font-mono text-xs px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                        {ptrResult.evaluatedIp}
                      </span>
                      {ptrResult.resolvedFromHostname && (
                        <span className="text-xs text-zinc-500 italic">
                          (Resolved from {ptrResult.resolvedFromHostname})
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-3 pt-1">
                      {ptrResult.fcrdnsValid && !ptrResult.isGenericOrDynamic ? (
                        <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400 font-bold text-xl">
                          <CheckCircle size={26} />
                          <span>Forward-Confirmed Reverse DNS (FCrDNS) Verified</span>
                        </div>
                      ) : ptrResult.details.hasPtr && !ptrResult.fcrdnsValid ? (
                        <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400 font-bold text-xl">
                          <AlertTriangle size={26} />
                          <span>FCrDNS Mismatch / Forward Lookup Failure</span>
                        </div>
                      ) : ptrResult.isGenericOrDynamic ? (
                        <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400 font-bold text-xl">
                          <AlertTriangle size={26} />
                          <span>Dynamic / Generic ISP Hostname (Spam Penalty Risk)</span>
                        </div>
                      ) : (
                        <div className="flex items-center gap-2 text-red-600 dark:text-red-400 font-bold text-xl">
                          <XCircle size={26} />
                          <span>No Reverse DNS (PTR) Record Found</span>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Reputation Gauge / Score Badge */}
                  <div className="flex items-center gap-4 bg-zinc-50 dark:bg-zinc-950 p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 shrink-0">
                    <div className="text-center">
                      <div className="text-[10px] text-zinc-400 uppercase font-semibold">Reputation Score</div>
                      <div
                        className={`text-3xl font-extrabold font-mono ${
                          ptrResult.reputationScore >= 80
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : ptrResult.reputationScore >= 50
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-red-600 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.reputationScore}
                        <span className="text-xs font-normal text-zinc-400">/100</span>
                      </div>
                    </div>
                    <div className="w-24 bg-zinc-200 dark:bg-zinc-800 rounded-full h-2.5 overflow-hidden">
                      <div
                        className={`h-full transition-all duration-500 ${
                          ptrResult.reputationScore >= 80
                            ? 'bg-emerald-500'
                            : ptrResult.reputationScore >= 50
                            ? 'bg-amber-500'
                            : 'bg-red-500'
                        }`}
                        style={{ width: `${ptrResult.reputationScore}%` }}
                      ></div>
                    </div>
                  </div>
                </div>

                {/* Pipeline Diagnostics Grid */}
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4 pt-2">
                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                    <span className="text-[10px] text-zinc-400 uppercase font-semibold">Step 1: PTR Record</span>
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Pointer Query</span>
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-mono font-semibold ${
                          ptrResult.details.hasPtr
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                            : 'bg-red-500/10 text-red-600 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.details.hasPtr ? 'PTR Found' : 'Missing PTR'}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-zinc-800 dark:text-zinc-200 truncate">
                      {ptrResult.ptrRecords.length > 0 ? ptrResult.ptrRecords.join(', ') : 'ENOTFOUND'}
                    </div>
                  </div>

                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                    <span className="text-[10px] text-zinc-400 uppercase font-semibold">Step 2: Forward A/AAAA</span>
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">A Record Resolution</span>
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-mono font-semibold ${
                          ptrResult.fcrdnsResolvedIps.length > 0
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                            : 'bg-red-500/10 text-red-600 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.fcrdnsResolvedIps.length > 0 ? 'Resolved' : 'No A Record'}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-zinc-800 dark:text-zinc-200 truncate">
                      {ptrResult.fcrdnsResolvedIps.length > 0 ? ptrResult.fcrdnsResolvedIps.join(', ') : 'None'}
                    </div>
                  </div>

                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                    <span className="text-[10px] text-zinc-400 uppercase font-semibold">Step 3: FCrDNS Match</span>
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">2-Way Alignment</span>
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-mono font-semibold ${
                          ptrResult.fcrdnsValid
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                            : 'bg-red-500/10 text-red-600 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.fcrdnsValid ? 'FCrDNS Pass' : 'FCrDNS Fail'}
                      </span>
                    </div>
                    <div className="text-xs text-zinc-500">
                      {ptrResult.fcrdnsValid
                        ? 'IP matches forward lookup of PTR hostname'
                        : 'Resolved IP does not match evaluated IP'}
                    </div>
                  </div>

                  <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2">
                    <span className="text-[10px] text-zinc-400 uppercase font-semibold">Step 4: Host Quality</span>
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">ISP Profile</span>
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded font-mono font-semibold ${
                          ptrResult.isGenericOrDynamic
                            ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                            : ptrResult.details.hasPtr
                            ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400'
                            : 'bg-zinc-500/10 text-zinc-400'
                        }`}
                      >
                        {ptrResult.details.ispHostType}
                      </span>
                    </div>
                    <div className="text-xs text-zinc-500">
                      {ptrResult.isGenericOrDynamic
                        ? 'Dynamic pattern detected'
                        : ptrResult.details.hasPtr
                        ? 'Dedicated mail gateway format'
                        : 'Unassigned PTR zone'}
                    </div>
                  </div>
                </div>
              </div>

              {/* Major Mail Provider Deliverability Stance & Remediation */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* Major Mail Providers Acceptance */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                    <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                      Major Email Provider Receiver Stance
                    </h5>
                    <span className="text-xs text-zinc-400">PTR Policy Stricteness</span>
                  </div>

                  <div className="space-y-3">
                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                      <div>
                        <div className="font-semibold text-xs text-zinc-800 dark:text-zinc-200">Google Gmail</div>
                        <div className="text-[11px] text-zinc-500">Requires FCrDNS & non-generic PTR</div>
                      </div>
                      <span
                        className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                          ptrResult.details.gmailDeliverability === 'Optimal'
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                            : ptrResult.details.gmailDeliverability === 'Degraded'
                            ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                            : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.details.gmailDeliverability}
                      </span>
                    </div>

                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                      <div>
                        <div className="font-semibold text-xs text-zinc-800 dark:text-zinc-200">Microsoft Outlook / M365</div>
                        <div className="text-[11px] text-zinc-500">Strictly blocks IPs missing valid PTR</div>
                      </div>
                      <span
                        className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                          ptrResult.details.outlookDeliverability === 'Optimal'
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                            : ptrResult.details.outlookDeliverability === 'Degraded'
                            ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                            : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.details.outlookDeliverability}
                      </span>
                    </div>

                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
                      <div>
                        <div className="font-semibold text-xs text-zinc-800 dark:text-zinc-200">Yahoo Mail / AOL</div>
                        <div className="text-[11px] text-zinc-500">Defers SMTP connections without PTR</div>
                      </div>
                      <span
                        className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                          ptrResult.details.yahooDeliverability === 'Optimal'
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
                            : ptrResult.details.yahooDeliverability === 'Degraded'
                            ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
                            : 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-400'
                        }`}
                      >
                        {ptrResult.details.yahooDeliverability}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Actionable Recommendations */}
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-zinc-100 dark:border-zinc-800">
                    <h5 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100">
                      Actionable Remediation Guidance
                    </h5>
                    <ShieldCheck size={16} className="text-teal-500" />
                  </div>

                  <div className="space-y-2.5">
                    {ptrResult.recommendations.map((rec, idx) => (
                      <div
                        key={idx}
                        className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed flex items-start gap-2"
                      >
                        <ArrowRight size={14} className="shrink-0 mt-0.5 text-teal-500" />
                        <span>{rec}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Audit Query Log */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-100 dark:border-zinc-800">
                  <div className="flex items-center gap-2">
                    <Terminal size={16} className="text-teal-500" />
                    <span className="font-semibold text-sm">Reverse DNS Audit Execution Transcript</span>
                  </div>
                  <span className="text-xs font-mono text-zinc-400">{ptrResult.auditLog.length} Step(s)</span>
                </div>

                <div className="bg-zinc-950 text-zinc-200 font-mono text-xs rounded-xl p-4 space-y-1.5 overflow-x-auto max-h-60 overflow-y-auto">
                  {ptrResult.auditLog.map((logLine, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <span className="text-teal-400 shrink-0">[{idx + 1}]</span>
                      <span className="break-all">{logLine}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
