import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  Paperclip,
  Send,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Loader2,
  Plus,
  Trash2,
  Play,
  Pause,
  RefreshCw,
  Upload,
  FileWarning,
  FileCheck2,
  Sliders,
  Terminal,
  ExternalLink,
  History,
  Download,
  ChevronDown,
  ChevronUp,
  MailCheck,
  KeyRound,
  Sparkles,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

// ============================================================================
// TYPES
// ============================================================================

type AclGateMode = 'enforce' | 'audit';
type AclDefaultAction = 'allow' | 'deny';
type AclRuleEffect = 'allow' | 'deny' | 'no_attachments' | 'require_tls';
type AclRuleScope = 'recipient' | 'sender' | 'both';
type SmtpSecurityMode = 'starttls' | 'implicit' | 'none';

interface SmtpAclGlobalPolicy {
  mode: AclGateMode;
  defaultTargetAction: AclDefaultAction;
  requireMxValidation: boolean;
  requireSmtpReachability: boolean;
  requireStarttlsForAttachments: boolean;
  maxAttachmentCount: number;
  maxAttachmentSizeMb: number;
  maxTotalAttachmentSizeMb: number;
  blockedExtensions: string[];
  blockDoubleExtensions: boolean;
  inspectMagicBytes: boolean;
  blockExecutableMagicBytes: boolean;
  blockEicarAndScriptMarkers: boolean;
  updatedAt: number;
}

interface SmtpAclRule {
  id: string;
  name: string;
  targetPattern: string;
  scope: AclRuleScope;
  effect: AclRuleEffect;
  allowAttachments: boolean;
  maxAttachmentSizeMb: number | null;
  allowedExtensions: string[];
  priority: number;
  enabled: boolean;
  notes: string;
  createdAt: number;
  updatedAt: number;
}

interface StagedAttachment {
  id: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  contentBase64?: string;
  textContent?: string;
}

interface SmtpTranscriptStep {
  timestamp: string;
  direction: 'client' | 'server' | 'tls' | 'info';
  code?: number;
  message: string;
}

interface TargetAddressVerificationItem {
  email: string;
  normalizedEmail: string;
  domain: string;
  syntaxValid: boolean;
  syntaxError?: string;
  aclDecision: 'ALLOW' | 'DENY' | 'NO_ATTACHMENTS' | 'REQUIRE_TLS';
  aclReason: string;
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  attachmentsPermitted: boolean;
  allowedExtensionsOverride: string[];
  maxAttachmentSizeOverrideMb: number | null;
  dnsMxValid: boolean;
  mxRecords: Array<{ exchange: string; priority: number }>;
  dnsLatencyMs: number;
  dnsError?: string;
  smtpProbed: boolean;
  smtpHostUsed: string | null;
  smtpPortUsed: number | null;
  smtpReachable: boolean;
  smtpTlsActive: boolean;
  smtpTlsCipher?: string;
  smtpBanner?: string;
  smtpCapabilities: string[];
  smtpMaxSizeBytes: number | null;
  rcptAccepted: boolean | null;
  rcptCode: number | null;
  rcptMessage: string | null;
  overallStatus: 'VERIFIED' | 'BLOCKED' | 'WARNING';
  issues: string[];
  transcript: SmtpTranscriptStep[];
  durationMs: number;
}

interface AttachmentGateEvaluationItem {
  filename: string;
  extension: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string | null;
  detectedSignature: string;
  doubleExtensionDetected: boolean;
  magicByteMismatch: boolean;
  suspiciousContentHits: string[];
  status: 'PERMITTED' | 'BLOCKED' | 'WARNING';
  reasons: string[];
}

interface PreAttachmentGateResult {
  auditId: string;
  verdict: 'PERMITTED' | 'BLOCKED' | 'WARNING';
  gateMode: AclGateMode;
  wouldBlockInEnforce: boolean;
  policySummary: string;
  sender: string;
  targetsEvaluated: Array<{
    email: string;
    aclDecision: TargetAddressVerificationItem['aclDecision'];
    attachmentsPermitted: boolean;
    reason: string;
  }>;
  attachments: AttachmentGateEvaluationItem[];
  totalAttachmentBytes: number;
  blockedCount: number;
  warningCount: number;
  permittedCount: number;
  blockingReasons: string[];
  warnings: string[];
  createdAt: number;
}

interface ValidatedSmtpSendResult {
  auditId: string;
  mode: 'verify_only' | 'live_send';
  usedEtherealSandbox: boolean;
  verdict: 'SENT' | 'VALIDATED_DRY_RUN' | 'BLOCKED_BY_ACL' | 'BLOCKED_BY_PRE_ATTACHMENT' | 'SMTP_ERROR';
  sent: boolean;
  smtpHost: string;
  smtpPort: number;
  security: SmtpSecurityMode;
  sender: string;
  recipients: string[];
  subject: string;
  messageId: string | null;
  smtpResponse: string | null;
  acceptedRecipients: string[];
  rejectedRecipients: string[];
  etherealPreviewUrl: string | null;
  targetVerifications: TargetAddressVerificationItem[];
  preAttachmentGate: PreAttachmentGateResult;
  blockingReasons: string[];
  warnings: string[];
  durationMs: number;
  createdAt: number;
}

interface SmtpAclAuditRecord {
  id: string;
  actionType: 'target_verify' | 'pre_attachment_check' | 'send_dry_run' | 'send_live';
  verdict: string;
  sender: string;
  recipients: string[];
  smtpHost: string;
  smtpPort: number;
  attachmentCount: number;
  blockedAttachmentCount: number;
  summary: string;
  durationMs: number;
  createdAt: number;
}

interface SmtpAclOverview {
  policy: SmtpAclGlobalPolicy;
  rules: SmtpAclRule[];
  recentAudits: SmtpAclAuditRecord[];
  stats: {
    totalRules: number;
    enabledRules: number;
    totalAudits: number;
    verifiedTargetsPassed: number;
    blockedByAclOrGate: number;
    preAttachmentBlocks: number;
    validatedSends: number;
  };
}

export interface SmtpAccessControlPanelProps {
  defaultHost: string;
  defaultPort: number;
  defaultSecurity: SmtpSecurityMode;
  defaultRecipient: string;
}

// ============================================================================
// HELPERS
// ============================================================================

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatRelTime(ts: number): string {
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

function parseRecipientList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  );
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpAccessControlPanel({
  defaultHost,
  defaultPort,
  defaultSecurity,
  defaultRecipient,
}: SmtpAccessControlPanelProps) {
  const { showToast } = useToast();

  const [overview, setOverview] = useState<SmtpAclOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeSubTab, setActiveSubTab] = useState<'tester' | 'policy' | 'audits'>('tester');

  // SMTP Test & Target Verification inputs
  const [sender, setSender] = useState<string>('secops-validator@company.com');
  const [recipientsText, setRecipientsText] = useState<string>(defaultRecipient || 'secops@example.com');
  const [smtpUsername, setSmtpUsername] = useState<string>('');
  const [smtpPassword, setSmtpPassword] = useState<string>('');
  const [probeSmtp, setProbeSmtp] = useState<boolean>(true);
  const [useEtherealSandbox, setUseEtherealSandbox] = useState<boolean>(false);
  const [subject, setSubject] = useState<string>('SMTP Access Control & Pre-Attachment Validation Test');
  const [textBody, setTextBody] = useState<string>(
    'This message verifies target address access control, pre-attachment inspection, and authenticated SMTP delivery.'
  );

  // Staged Attachments & Gate Results
  const [stagedAttachments, setStagedAttachments] = useState<StagedAttachment[]>([]);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [verifyingTargets, setVerifyingTargets] = useState(false);
  const [verificationResults, setVerificationResults] = useState<TargetAddressVerificationItem[]>([]);
  const [expandedTranscriptEmail, setExpandedTranscriptEmail] = useState<string | null>(null);

  const [checkingGate, setCheckingGate] = useState(false);
  const [gateResult, setGateResult] = useState<PreAttachmentGateResult | null>(null);

  const [runningSendMode, setRunningSendMode] = useState<'verify_only' | 'live_send' | null>(null);
  const [sendResult, setSendResult] = useState<ValidatedSmtpSendResult | null>(null);

  // Policy Editor state
  const [policyDraft, setPolicyDraft] = useState<SmtpAclGlobalPolicy | null>(null);
  const [blockedExtsText, setBlockedExtsText] = useState<string>('');
  const [savingPolicy, setSavingPolicy] = useState(false);

  // New ACL Rule Form state
  const [ruleName, setRuleName] = useState('');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleScope, setRuleScope] = useState<AclRuleScope>('recipient');
  const [ruleEffect, setRuleEffect] = useState<AclRuleEffect>('allow');
  const [ruleAllowAttachments, setRuleAllowAttachments] = useState(true);
  const [ruleMaxSizeMb, setRuleMaxSizeMb] = useState<string>('');
  const [ruleAllowedExts, setRuleAllowedExts] = useState<string>('');
  const [rulePriority, setRulePriority] = useState<number>(50);
  const [ruleNotes, setRuleNotes] = useState('');
  const [creatingRule, setCreatingRule] = useState(false);

  const syncPolicyDraft = (p: SmtpAclGlobalPolicy) => {
    setPolicyDraft(p);
    setBlockedExtsText(p.blockedExtensions.join(', '));
  };

  const fetchOverview = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/smtp/access-control/overview');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load SMTP access control data.');
      setOverview(data);
      syncPolicyDraft(data.policy);
    } catch (err: any) {
      showToast(err?.message || 'Failed to load SMTP access control overview.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    fetchOverview();
  }, [fetchOverview]);

  // Keep recipient synced if user didn't edit away from initial empty state
  useEffect(() => {
    if (defaultRecipient && !recipientsText.trim()) {
      setRecipientsText(defaultRecipient);
    }
  }, [defaultRecipient, recipientsText]);

  // ============================================================================
  // STEP 1: TARGET ADDRESS VERIFICATION
  // ============================================================================
  const handleVerifyTargets = async () => {
    const recipients = parseRecipientList(recipientsText);
    if (recipients.length === 0) {
      showToast('Enter at least one target recipient email address.', 'warning');
      return;
    }
    setVerifyingTargets(true);
    try {
      const res = await fetch('/api/smtp/access-control/verify-targets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          recipients,
          sender,
          host: defaultHost.trim() || undefined,
          port: defaultPort,
          security: defaultSecurity,
          username: smtpUsername.trim() || undefined,
          password: smtpPassword.trim() || undefined,
          probeSmtp,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Target verification failed.');

      setVerificationResults(data.results || []);
      if (data.overview) setOverview(data.overview);

      const s = data.summary;
      showToast(
        `Target check complete: ${s.verified} verified, ${s.warning} warning, ${s.blocked} blocked.`,
        s.blocked > 0 ? 'error' : s.warning > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Target verification error.', 'error');
    } finally {
      setVerifyingTargets(false);
    }
  };

  // ============================================================================
  // STEP 2: PRE-ATTACHMENT ACCESS CONTROL GATE
  // ============================================================================
  const runPreAttachmentCheck = useCallback(
    async (attachmentsList: StagedAttachment[], silentToast = false) => {
      const recipients = parseRecipientList(recipientsText);
      setCheckingGate(true);
      try {
        const discoveredMaxSize = verificationResults.find((r) => r.smtpMaxSizeBytes)?.smtpMaxSizeBytes || null;
        const res = await fetch('/api/smtp/access-control/pre-attachment-check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sender,
            recipients,
            security: defaultSecurity,
            smtpMaxSizeBytes: discoveredMaxSize,
            attachments: attachmentsList.map((a) => ({
              filename: a.filename,
              mimeType: a.mimeType,
              sizeBytes: a.sizeBytes,
              contentBase64: a.contentBase64,
              textContent: a.textContent,
            })),
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Pre-attachment check failed.');
        setGateResult(data.gateResult);
        if (data.overview) setOverview(data.overview);

        if (!silentToast) {
          const v = data.gateResult.verdict;
          showToast(
            data.gateResult.policySummary,
            v === 'BLOCKED' ? 'error' : v === 'WARNING' ? 'warning' : 'success'
          );
        }
      } catch (err: any) {
        showToast(err?.message || 'Pre-attachment gate error.', 'error');
      } finally {
        setCheckingGate(false);
      }
    },
    [recipientsText, sender, defaultSecurity, verificationResults, showToast]
  );

  const handleFilesSelected = async (files: FileList | File[]) => {
    const fileArray = Array.from(files);
    if (fileArray.length === 0) return;

    const newlyRead: StagedAttachment[] = [];
    for (const file of fileArray) {
      if (file.size > 15 * 1024 * 1024) {
        showToast(`"${file.name}" exceeds the 15 MB browser inspection cap.`, 'warning');
        continue;
      }
      const b64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ''));
        reader.onerror = () => reject(new Error(`Failed to read ${file.name}`));
        reader.readAsDataURL(file);
      });
      newlyRead.push({
        id: `att_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        filename: file.name,
        mimeType: file.type || 'application/octet-stream',
        sizeBytes: file.size,
        contentBase64: b64,
      });
    }

    if (newlyRead.length > 0) {
      const nextList = [...stagedAttachments, ...newlyRead];
      setStagedAttachments(nextList);
      await runPreAttachmentCheck(nextList);
    }
  };

  const handleAddQuickTestAttachment = async (kind: 'clean_pdf' | 'spoofed_exe' | 'eicar') => {
    let att: StagedAttachment;
    if (kind === 'clean_pdf') {
      const pdfBytes = '%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n% Valid PDF header test document\n%%EOF\n';
      att = {
        id: `att_${Date.now()}_pdf`,
        filename: 'quarterly-security-summary.pdf',
        mimeType: 'application/pdf',
        sizeBytes: pdfBytes.length,
        contentBase64: btoa(pdfBytes),
      };
    } else if (kind === 'spoofed_exe') {
      // Real PE header magic bytes "MZ\x90\x00" disguised as invoice.pdf.exe
      const mzBytes = 'MZ\x90\x00\x03\x00\x00\x00Simulated-PE-Header-PreAttach-Test';
      att = {
        id: `att_${Date.now()}_exe`,
        filename: 'invoice-2026.pdf.exe',
        mimeType: 'application/pdf',
        sizeBytes: mzBytes.length,
        contentBase64: btoa(mzBytes),
      };
    } else {
      const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
      att = {
        id: `att_${Date.now()}_eicar`,
        filename: 'eicar-av-gate-check.txt',
        mimeType: 'text/plain',
        sizeBytes: eicar.length,
        textContent: eicar,
      };
    }
    const nextList = [...stagedAttachments, att];
    setStagedAttachments(nextList);
    await runPreAttachmentCheck(nextList);
  };

  const handleRemoveAttachment = async (attId: string) => {
    const nextList = stagedAttachments.filter((a) => a.id !== attId);
    setStagedAttachments(nextList);
    if (nextList.length > 0) {
      await runPreAttachmentCheck(nextList, true);
    } else {
      setGateResult(null);
    }
  };

  // ============================================================================
  // STEP 3: VALIDATED SMTP SEND / DRY-RUN
  // ============================================================================
  const handleRunSendTest = async (mode: 'verify_only' | 'live_send') => {
    const recipients = parseRecipientList(recipientsText);
    if (recipients.length === 0) {
      showToast('Enter at least one target recipient email address.', 'warning');
      return;
    }
    if (mode === 'live_send' && !useEtherealSandbox && !defaultHost.trim()) {
      showToast(
        'Enter a Target Mail Gateway host in the bar above, or enable the Ethereal SMTP Sandbox to send a real test email.',
        'warning'
      );
      return;
    }

    setRunningSendMode(mode);
    try {
      const res = await fetch('/api/smtp/access-control/send-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          useEtherealSandbox,
          host: defaultHost.trim() || undefined,
          port: defaultPort,
          security: defaultSecurity,
          username: smtpUsername.trim() || undefined,
          password: smtpPassword.trim() || undefined,
          sender,
          recipients,
          subject,
          textBody,
          attachments: stagedAttachments.map((a) => ({
            filename: a.filename,
            mimeType: a.mimeType,
            sizeBytes: a.sizeBytes,
            contentBase64: a.contentBase64,
            textContent: a.textContent,
          })),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'SMTP send validation failed.');

      const sr: ValidatedSmtpSendResult = data.sendResult;
      setSendResult(sr);
      setVerificationResults(sr.targetVerifications || []);
      setGateResult(sr.preAttachmentGate || null);
      if (data.overview) setOverview(data.overview);

      if (sr.verdict === 'SENT') {
        showToast(`Validated email sent to ${sr.acceptedRecipients.length} recipient(s).`, 'success');
      } else if (sr.verdict === 'VALIDATED_DRY_RUN') {
        showToast('SMTP dry-run validation passed all ACL & pre-attachment checks.', 'success');
      } else {
        showToast(`${sr.verdict}: ${sr.blockingReasons[0] || sr.smtpResponse || 'Check failed.'}`, 'error');
      }
    } catch (err: any) {
      showToast(err?.message || 'SMTP send test error.', 'error');
    } finally {
      setRunningSendMode(null);
    }
  };

  // ============================================================================
  // POLICY & RULES ACTIONS
  // ============================================================================
  const handleSavePolicy = async () => {
    if (!policyDraft) return;
    setSavingPolicy(true);
    try {
      const blockedExtensions = blockedExtsText
        .split(/[\s,;]+/)
        .map((e) => e.trim().toLowerCase().replace(/^\./, ''))
        .filter(Boolean);

      const res = await fetch('/api/smtp/access-control/policy', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...policyDraft,
          blockedExtensions,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to save policy.');
      if (data.overview) {
        setOverview(data.overview);
        syncPolicyDraft(data.overview.policy);
      }
      showToast('Pre-attachment & access control policy saved.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save policy.', 'error');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim() || !rulePattern.trim()) {
      showToast('Rule name and target address/domain pattern are required.', 'warning');
      return;
    }
    setCreatingRule(true);
    try {
      const allowedExtensions = ruleAllowedExts
        .split(/[\s,;]+/)
        .map((x) => x.trim().toLowerCase().replace(/^\./, ''))
        .filter(Boolean);

      const res = await fetch('/api/smtp/access-control/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: ruleName.trim(),
          targetPattern: rulePattern.trim(),
          scope: ruleScope,
          effect: ruleEffect,
          allowAttachments: ruleEffect === 'deny' || ruleEffect === 'no_attachments' ? false : ruleAllowAttachments,
          maxAttachmentSizeMb: ruleMaxSizeMb.trim() ? Number(ruleMaxSizeMb) : null,
          allowedExtensions,
          priority: rulePriority,
          notes: ruleNotes.trim(),
          enabled: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to create ACL rule.');
      setRuleName('');
      setRulePattern('');
      setRuleMaxSizeMb('');
      setRuleAllowedExts('');
      setRuleNotes('');
      if (data.overview) setOverview(data.overview);
      showToast(`Created target ACL rule "${data.rule.name}".`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create rule.', 'error');
    } finally {
      setCreatingRule(false);
    }
  };

  const handleToggleRule = async (rule: SmtpAclRule) => {
    try {
      const res = await fetch(`/api/smtp/access-control/rules/${encodeURIComponent(rule.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to toggle rule.');
      if (data.overview) setOverview(data.overview);
      showToast(`Rule "${rule.name}" ${!rule.enabled ? 'enabled' : 'paused'}.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update rule.', 'error');
    }
  };

  const handleDeleteRule = async (rule: SmtpAclRule) => {
    try {
      const res = await fetch(`/api/smtp/access-control/rules/${encodeURIComponent(rule.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to delete rule.');
      if (data.overview) setOverview(data.overview);
      showToast(`Deleted ACL rule "${rule.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to delete rule.', 'error');
    }
  };

  const handleClearAudits = async () => {
    try {
      const res = await fetch('/api/smtp/access-control/audits', { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to clear audit history.');
      if (data.overview) setOverview(data.overview);
      showToast(`Cleared ${data.deleted} audit record(s).`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to clear audits.', 'error');
    }
  };

  const handleExportAuditsJson = () => {
    if (!overview) return;
    const blob = new Blob([JSON.stringify(overview, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `smtp-access-control-audit-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported SMTP Access Control audit log as JSON.', 'info');
  };

  const policy = overview?.policy;
  const stats = overview?.stats;

  return (
    <div className="space-y-4">
      {/* Header & KPI Strip */}
      <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="inline-flex items-center justify-center w-8 h-8 ui-radius-md bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20">
                <MailCheck size={17} />
              </span>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                SMTP Access Test, Pre-Attachment Access Control & Send Validator
              </h3>
              {policy && (
                <span
                  className={clsx(
                    'px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ui-radius-sm border',
                    policy.mode === 'enforce'
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30'
                  )}
                >
                  Gate: {policy.mode}
                </span>
              )}
              {policy && (
                <span
                  className={clsx(
                    'px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ui-radius-sm border',
                    policy.defaultTargetAction === 'deny'
                      ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30'
                      : 'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/30'
                  )}
                >
                  Default Target: {policy.defaultTargetAction === 'deny' ? 'Zero-Trust Deny' : 'Allow'}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Verify target address permissions (ACL rules, live DNS MX, and SMTP STARTTLS/RCPT TO access), inspect attachments with magic-byte &amp; policy controls before attaching, and validate outbound email delivery.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 ui-radius-sm border border-slate-200/80 dark:border-slate-800 self-start">
            {[
              { id: 'tester' as const, label: 'SMTP Test & Pre-Attach Gate', icon: Send },
              { id: 'policy' as const, label: `ACL Rules & Policy (${stats?.enabledRules || 0})`, icon: Sliders },
              { id: 'audits' as const, label: `Audit Log (${stats?.totalAudits || 0})`, icon: History },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = activeSubTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`acl-subtab-${tab.id}`}
                  onClick={() => setActiveSubTab(tab.id)}
                  className={clsx(
                    'px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                    active
                      ? 'ui-accent-solid font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  )}
                >
                  <Icon size={13} />
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* KPI Cards */}
        <div className="mt-4 grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Active ACL Rules</span>
              <Lock size={13} className="text-blue-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.enabledRules || 0}
              <span className="text-xs font-normal text-slate-400"> / {stats?.totalRules || 0}</span>
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Target &amp; sender controls</div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Passed Verifications</span>
              <CheckCircle2 size={13} className="text-emerald-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.verifiedTargetsPassed || 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{stats?.validatedSends || 0} validated send/dry-run(s)</div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>ACL / Gate Blocks</span>
              <ShieldAlert size={13} className="text-rose-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.blockedByAclOrGate || 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Halted before SMTP delivery</div>
          </div>

          <div className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/50">
            <div className="text-[11px] text-slate-500 flex items-center justify-between">
              <span>Blocked Attachments</span>
              <FileWarning size={13} className="text-amber-500" />
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {stats?.preAttachmentBlocks || 0}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Stopped at pre-attach gate</div>
          </div>
        </div>
      </div>

      {/* ===================================================================== */}
      {/* SUB-TAB 1: SMTP ACCESS TEST, PRE-ATTACHMENT GATE & SEND VALIDATOR     */}
      {/* ===================================================================== */}
      {activeSubTab === 'tester' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left Column: 3-Step Validation Pipeline */}
          <div className="xl:col-span-7 space-y-4">
            {/* STEP 1: TARGET ADDRESS ACCESS VERIFICATION */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="w-5 h-5 rounded-full bg-blue-600 text-white text-[11px] font-bold inline-flex items-center justify-center">
                    1
                  </span>
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Target Address Access Verification (ACL + DNS MX + SMTP RCPT Probe)
                  </h4>
                </div>
                <span className="text-[10px] font-mono text-slate-400">
                  Gateway: {useEtherealSandbox ? 'Ethereal Sandbox' : defaultHost ? `${defaultHost}:${defaultPort} (${defaultSecurity})` : 'Auto MX :25'}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Sender Address (MAIL FROM)</label>
                  <input
                    type="email"
                    data-testid="acl-sender-input"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder="secops@your-company.com"
                    className="w-full px-3 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">
                    Target Address(es) (comma or space separated)
                  </label>
                  <input
                    type="text"
                    data-testid="acl-recipients-input"
                    value={recipientsText}
                    onChange={(e) => setRecipientsText(e.target.value)}
                    placeholder="target@company.com, audit@partner.org"
                    className="w-full px-3 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1 flex items-center gap-1">
                    <KeyRound size={11} /> SMTP Auth Username (Optional)
                  </label>
                  <input
                    type="text"
                    value={smtpUsername}
                    onChange={(e) => setSmtpUsername(e.target.value)}
                    disabled={useEtherealSandbox}
                    placeholder="smtp-user@your-gateway.com"
                    className="w-full px-3 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-50"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">SMTP Auth Password (Optional)</label>
                  <input
                    type="password"
                    value={smtpPassword}
                    onChange={(e) => setSmtpPassword(e.target.value)}
                    disabled={useEtherealSandbox}
                    placeholder="••••••••••••"
                    className="w-full px-3 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-50"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-4 text-xs">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
                    <input
                      type="checkbox"
                      checked={probeSmtp}
                      onChange={(e) => setProbeSmtp(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Live SMTP Handshake &amp; RCPT Probe</span>
                  </label>

                  <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
                    <input
                      type="checkbox"
                      checked={useEtherealSandbox}
                      onChange={(e) => setUseEtherealSandbox(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Use Ethereal SMTP Sandbox (Safe Real Delivery)</span>
                  </label>
                </div>

                <button
                  type="button"
                  data-testid="acl-verify-targets-btn"
                  onClick={handleVerifyTargets}
                  disabled={verifyingTargets}
                  className="px-3.5 py-1.5 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {verifyingTargets ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
                  Verify Target Access
                </button>
              </div>
            </div>

            {/* STEP 2: PRE-ATTACHMENT ACCESS CONTROL GATE */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="w-5 h-5 rounded-full bg-amber-500 text-white text-[11px] font-bold inline-flex items-center justify-center">
                    2
                  </span>
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Pre-Attachment Access Control Gate
                  </h4>
                </div>
                <div className="flex items-center gap-1.5 flex-wrap">
                  <button
                    type="button"
                    data-testid="acl-quick-clean-pdf"
                    onClick={() => handleAddQuickTestAttachment('clean_pdf')}
                    disabled={checkingGate}
                    className="px-2 py-1 ui-radius-sm text-[11px] font-medium border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 inline-flex items-center gap-1"
                  >
                    <Sparkles size={11} /> + Clean PDF
                  </button>
                  <button
                    type="button"
                    data-testid="acl-quick-spoofed-exe"
                    onClick={() => handleAddQuickTestAttachment('spoofed_exe')}
                    disabled={checkingGate}
                    className="px-2 py-1 ui-radius-sm text-[11px] font-medium border border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 inline-flex items-center gap-1"
                  >
                    <FileWarning size={11} /> + Spoofed .pdf.exe
                  </button>
                  <button
                    type="button"
                    data-testid="acl-quick-eicar"
                    onClick={() => handleAddQuickTestAttachment('eicar')}
                    disabled={checkingGate}
                    className="px-2 py-1 ui-radius-sm text-[11px] font-medium border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 inline-flex items-center gap-1"
                  >
                    <ShieldAlert size={11} /> + EICAR Test
                  </button>
                </div>
              </div>

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(true);
                }}
                onDragLeave={() => setIsDraggingFile(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(false);
                  if (e.dataTransfer.files?.length) handleFilesSelected(e.dataTransfer.files);
                }}
                className={clsx(
                  'p-3.5 ui-radius-md border-2 border-dashed transition-colors flex flex-col sm:flex-row items-center justify-between gap-3',
                  isDraggingFile
                    ? 'border-blue-500 bg-blue-500/10'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-50/50 dark:bg-slate-900/40'
                )}
              >
                <div className="flex items-center gap-2.5 text-xs">
                  <Paperclip size={16} className="text-amber-500 shrink-0" />
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      Drop files here to run Pre-Attachment Inspection before attaching
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Verifies target attachment ACLs, blocked/allowed extensions, double-extensions, magic-byte signatures, SHA-256, and EICAR/script markers.
                    </div>
                  </div>
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files?.length) handleFilesSelected(e.target.files);
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={checkingGate}
                  className="px-3 py-1.5 ui-radius-sm text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 shrink-0 inline-flex items-center gap-1.5"
                >
                  <Upload size={12} /> Select File(s)
                </button>
              </div>

              {/* Staged Attachments List with Gate Verdicts */}
              {stagedAttachments.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-700 dark:text-slate-300">
                      Candidate Attachments ({stagedAttachments.length})
                    </span>
                    <button
                      type="button"
                      onClick={() => runPreAttachmentCheck(stagedAttachments)}
                      disabled={checkingGate}
                      className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                    >
                      {checkingGate ? <Loader2 size={11} className="animate-spin" /> : <RefreshCw size={11} />}
                      Re-Evaluate Gate
                    </button>
                  </div>

                  {stagedAttachments.map((att, idx) => {
                    const evalItem = gateResult?.attachments[idx];
                    const status = evalItem?.status || 'PERMITTED';
                    return (
                      <div
                        key={att.id}
                        className={clsx(
                          'p-2.5 ui-radius-sm border text-xs flex flex-col gap-1',
                          status === 'BLOCKED'
                            ? 'border-rose-500/40 bg-rose-500/10'
                            : status === 'WARNING'
                            ? 'border-amber-500/40 bg-amber-500/10'
                            : 'border-emerald-500/30 bg-emerald-500/5'
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            {status === 'BLOCKED' ? (
                              <XCircle size={14} className="text-rose-500 shrink-0" />
                            ) : status === 'WARNING' ? (
                              <AlertTriangle size={14} className="text-amber-500 shrink-0" />
                            ) : (
                              <FileCheck2 size={14} className="text-emerald-500 shrink-0" />
                            )}
                            <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {att.filename}
                            </span>
                            <span className="text-[10px] font-mono text-slate-500 shrink-0">
                              {formatBytes(att.sizeBytes)}
                            </span>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <span
                              className={clsx(
                                'px-1.5 py-0.5 rounded text-[10px] font-bold uppercase',
                                status === 'BLOCKED'
                                  ? 'bg-rose-500/20 text-rose-700 dark:text-rose-200'
                                  : status === 'WARNING'
                                  ? 'bg-amber-500/20 text-amber-700 dark:text-amber-200'
                                  : 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-200'
                              )}
                            >
                              {status === 'PERMITTED' ? 'CLEARED' : status}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleRemoveAttachment(att.id)}
                              className="text-slate-400 hover:text-rose-500"
                              title="Remove attachment"
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </div>

                        {evalItem && (
                          <div className="text-[10px] text-slate-600 dark:text-slate-400 flex flex-wrap gap-x-3 gap-y-0.5 font-mono">
                            <span>Sig: {evalItem.detectedSignature}</span>
                            {evalItem.sha256 && <span>SHA256: {evalItem.sha256.slice(0, 16)}…</span>}
                          </div>
                        )}

                        {evalItem && evalItem.reasons.length > 0 && (
                          <div className="text-[11px] text-rose-700 dark:text-rose-300 space-y-0.5">
                            {evalItem.reasons.map((r, i) => (
                              <div key={i}>• {r}</div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* STEP 3: VALIDATE & SEND EMAIL */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3">
              <div className="flex items-center gap-2">
                <span className="w-5 h-5 rounded-full bg-emerald-600 text-white text-[11px] font-bold inline-flex items-center justify-center">
                  3
                </span>
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Validate &amp; Send Test Email (Gated by Target ACL &amp; Pre-Attachment Controls)
                </h4>
              </div>

              <div className="space-y-2 text-xs">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Test Email Subject</label>
                  <input
                    type="text"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    className="w-full px-3 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Message Body</label>
                  <textarea
                    rows={3}
                    value={textBody}
                    onChange={(e) => setTextBody(e.target.value)}
                    className="w-full px-3 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  data-testid="acl-dry-run-btn"
                  onClick={() => handleRunSendTest('verify_only')}
                  disabled={runningSendMode !== null}
                  className="px-3.5 py-2 ui-radius-sm text-xs font-semibold border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {runningSendMode === 'verify_only' ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <ShieldCheck size={13} />
                  )}
                  Validate Send (Protocol Dry-Run)
                </button>

                <button
                  type="button"
                  data-testid="acl-live-send-btn"
                  onClick={() => handleRunSendTest('live_send')}
                  disabled={runningSendMode !== null}
                  className="px-4 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {runningSendMode === 'live_send' ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <Send size={13} />
                  )}
                  {useEtherealSandbox ? 'Send via Ethereal SMTP Sandbox' : 'Send Validated Test Email'}
                </button>
              </div>
            </div>
          </div>

          {/* Right Column: Live Verification & Send Verdict Console */}
          <div className="xl:col-span-5 space-y-4">
            {/* Send / Dry-Run Verdict Card */}
            {sendResult && (
              <div
                className={clsx(
                  'ui-panel ui-radius-lg border p-4 space-y-2.5 text-xs',
                  sendResult.verdict === 'SENT' || sendResult.verdict === 'VALIDATED_DRY_RUN'
                    ? 'border-emerald-500/40 bg-emerald-500/5'
                    : 'border-rose-500/40 bg-rose-500/5'
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                    {sendResult.verdict === 'SENT' || sendResult.verdict === 'VALIDATED_DRY_RUN' ? (
                      <CheckCircle2 size={16} className="text-emerald-500" />
                    ) : (
                      <XCircle size={16} className="text-rose-500" />
                    )}
                    <span>{sendResult.verdict.replace(/_/g, ' ')}</span>
                  </div>
                  <span className="font-mono text-[10px] text-slate-500">{sendResult.durationMs} ms</span>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                  <div>Relay: {sendResult.smtpHost}:{sendResult.smtpPort}</div>
                  <div>TLS Mode: {sendResult.security}</div>
                  {sendResult.messageId && (
                    <div className="col-span-2 truncate">Message-ID: {sendResult.messageId}</div>
                  )}
                </div>

                {sendResult.smtpResponse && (
                  <div className="p-2 ui-radius-sm bg-slate-950 text-emerald-300 font-mono text-[10px] break-all">
                    {sendResult.smtpResponse}
                  </div>
                )}

                {sendResult.blockingReasons.length > 0 && (
                  <div className="space-y-1 text-[11px] text-rose-700 dark:text-rose-300">
                    <div className="font-semibold">Blocked Reasons:</div>
                    {sendResult.blockingReasons.map((r, i) => (
                      <div key={i}>• {r}</div>
                    ))}
                  </div>
                )}

                {sendResult.etherealPreviewUrl && (
                  <a
                    href={sendResult.etherealPreviewUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 ui-radius-sm bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs"
                  >
                    <ExternalLink size={12} />
                    Open Ethereal Delivered Email Preview
                  </a>
                )}
              </div>
            )}

            {/* Pre-Attachment Gate Summary Card */}
            {gateResult && (
              <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <Paperclip size={13} className="text-amber-500" />
                    Pre-Attachment Gate Verdict
                  </span>
                  <span
                    className={clsx(
                      'px-2 py-0.5 ui-radius-sm text-[10px] font-bold uppercase',
                      gateResult.verdict === 'BLOCKED'
                        ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                        : gateResult.verdict === 'WARNING'
                        ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                        : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                    )}
                  >
                    {gateResult.verdict}
                  </span>
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-400">{gateResult.policySummary}</p>
                <div className="flex items-center gap-3 text-[11px] font-mono text-slate-500">
                  <span>Cleared: {gateResult.permittedCount}</span>
                  <span>Warn: {gateResult.warningCount}</span>
                  <span className="text-rose-500">Blocked: {gateResult.blockedCount}</span>
                  <span>Total: {formatBytes(gateResult.totalAttachmentBytes)}</span>
                </div>
              </div>
            )}

            {/* Per-Target Verification Breakdown */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Terminal size={14} className="text-blue-500" />
                  Target Address Verification Results
                </h4>
                <span className="text-[10px] text-slate-400">
                  {verificationResults.length} address(es)
                </span>
              </div>

              {verificationResults.length > 0 ? (
                <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
                  {verificationResults.map((item) => {
                    const expanded = expandedTranscriptEmail === item.email;
                    return (
                      <div
                        key={item.email}
                        className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-900/50 space-y-2 text-xs"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {item.email}
                            </div>
                            <div className="text-[10px] text-slate-500 mt-0.5">{item.aclReason}</div>
                          </div>
                          <span
                            className={clsx(
                              'px-2 py-0.5 ui-radius-sm text-[10px] font-bold uppercase shrink-0',
                              item.overallStatus === 'VERIFIED'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                                : item.overallStatus === 'BLOCKED'
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                                : 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                            )}
                          >
                            {item.overallStatus}
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-1.5 text-[10px] font-mono">
                          <div className="px-2 py-1 ui-radius-sm bg-white/70 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800">
                            ACL: <strong className="text-slate-900 dark:text-slate-100">{item.aclDecision}</strong>
                          </div>
                          <div className="px-2 py-1 ui-radius-sm bg-white/70 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800">
                            Attachments:{' '}
                            <strong className={item.attachmentsPermitted ? 'text-emerald-500' : 'text-rose-500'}>
                              {item.attachmentsPermitted ? 'ALLOWED' : 'DENIED'}
                            </strong>
                          </div>
                          <div className="px-2 py-1 ui-radius-sm bg-white/70 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800">
                            DNS MX:{' '}
                            <strong className={item.dnsMxValid ? 'text-emerald-500' : 'text-rose-500'}>
                              {item.dnsMxValid ? `${item.mxRecords.length} host(s) · ${item.dnsLatencyMs}ms` : 'MISSING'}
                            </strong>
                          </div>
                          <div className="px-2 py-1 ui-radius-sm bg-white/70 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800">
                            SMTP RCPT:{' '}
                            <strong
                              className={
                                item.rcptAccepted === true
                                  ? 'text-emerald-500'
                                  : item.rcptAccepted === false
                                  ? 'text-rose-500'
                                  : 'text-slate-400'
                              }
                            >
                              {!item.smtpProbed
                                ? 'Skipped'
                                : !item.smtpReachable
                                ? 'Unreachable'
                                : item.rcptCode
                                ? `${item.rcptCode} (${item.rcptAccepted ? 'OK' : 'REJ'})`
                                : 'Probed'}
                            </strong>
                          </div>
                        </div>

                        {item.smtpTlsActive && (
                          <div className="text-[10px] font-mono text-emerald-600 dark:text-emerald-400">
                            TLS Negotiated: {item.smtpTlsCipher || 'STARTTLS'}
                            {item.smtpMaxSizeBytes ? ` · Max SIZE ${formatBytes(item.smtpMaxSizeBytes)}` : ''}
                          </div>
                        )}

                        {item.issues.length > 0 && (
                          <div className="text-[11px] text-rose-600 dark:text-rose-300 space-y-0.5">
                            {item.issues.map((iss, idx) => (
                              <div key={idx}>• {iss}</div>
                            ))}
                          </div>
                        )}

                        {item.transcript.length > 0 && (
                          <div>
                            <button
                              type="button"
                              onClick={() => setExpandedTranscriptEmail(expanded ? null : item.email)}
                              className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                            >
                              {expanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                              {expanded ? 'Hide' : 'Inspect'} Raw SMTP Transcript ({item.transcript.length} lines)
                            </button>
                            {expanded && (
                              <div className="mt-1.5 p-2 ui-radius-sm bg-slate-950 text-[10px] font-mono space-y-0.5 max-h-48 overflow-y-auto">
                                {item.transcript.map((step, i) => (
                                  <div
                                    key={i}
                                    className={clsx(
                                      step.direction === 'client'
                                        ? 'text-sky-300'
                                        : step.direction === 'tls'
                                        ? 'text-emerald-300'
                                        : step.direction === 'server'
                                        ? 'text-amber-200'
                                        : 'text-slate-400'
                                    )}
                                  >
                                    [{step.direction.toUpperCase()}] {step.message}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="py-10 text-center text-xs text-slate-400 space-y-1">
                  <ShieldCheck size={24} className="mx-auto text-slate-400" />
                  <p>Run Target Access Verification or Validate Send to inspect ACL decisions, DNS MX, and live SMTP responses.</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-TAB 2: TARGET ACL RULES & PRE-ATTACHMENT POLICY                   */}
      {/* ===================================================================== */}
      {activeSubTab === 'policy' && policyDraft && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Global Pre-Attachment & Access Control Policy */}
          <div className="xl:col-span-5 ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h4 className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Sliders size={14} className="text-blue-500" />
                Global Pre-Attachment Gate Policy
              </h4>
              <button
                type="button"
                data-testid="acl-save-policy-btn"
                onClick={handleSavePolicy}
                disabled={savingPolicy}
                className="px-3 py-1.5 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
              >
                {savingPolicy ? <Loader2 size={12} className="animate-spin" /> : <CheckCircle2 size={12} />}
                Save Policy
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Gate Enforcement Mode</label>
                <select
                  value={policyDraft.mode}
                  onChange={(e) => setPolicyDraft({ ...policyDraft, mode: e.target.value as AclGateMode })}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="enforce">Enforce (Block Violations)</option>
                  <option value="audit">Audit Only (Warn Only)</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Default Target Access</label>
                <select
                  value={policyDraft.defaultTargetAction}
                  onChange={(e) =>
                    setPolicyDraft({ ...policyDraft, defaultTargetAction: e.target.value as AclDefaultAction })
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="allow">Allow Unless Denied</option>
                  <option value="deny">Zero-Trust Deny (Allowlist Only)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Max Files</label>
                <input
                  type="number"
                  min={0}
                  max={50}
                  value={policyDraft.maxAttachmentCount}
                  onChange={(e) => setPolicyDraft({ ...policyDraft, maxAttachmentCount: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Max File (MB)</label>
                <input
                  type="number"
                  step="0.5"
                  min={0.1}
                  max={100}
                  value={policyDraft.maxAttachmentSizeMb}
                  onChange={(e) => setPolicyDraft({ ...policyDraft, maxAttachmentSizeMb: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Max Total (MB)</label>
                <input
                  type="number"
                  step="1"
                  min={0.5}
                  max={250}
                  value={policyDraft.maxTotalAttachmentSizeMb}
                  onChange={(e) =>
                    setPolicyDraft({ ...policyDraft, maxTotalAttachmentSizeMb: Number(e.target.value) })
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            <div className="space-y-2 pt-1">
              {[
                { key: 'requireMxValidation' as const, label: 'Require valid DNS MX / A record for target address' },
                { key: 'requireSmtpReachability' as const, label: 'Require live SMTP reachability & RCPT acceptance' },
                { key: 'requireStarttlsForAttachments' as const, label: 'Require STARTTLS / Implicit TLS when attaching files' },
                { key: 'blockDoubleExtensions' as const, label: 'Block disguised double extensions (e.g. .pdf.exe)' },
                { key: 'inspectMagicBytes' as const, label: 'Inspect actual file magic bytes against declared extension' },
                { key: 'blockExecutableMagicBytes' as const, label: 'Block PE (MZ), ELF, Mach-O, and script shebang binaries' },
                { key: 'blockEicarAndScriptMarkers' as const, label: 'Block EICAR test signatures & active macro/script triggers' },
              ].map((toggle) => (
                <label key={toggle.key} className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={policyDraft[toggle.key]}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, [toggle.key]: e.target.checked })}
                    className="rounded border-slate-300"
                  />
                  <span>{toggle.label}</span>
                </label>
              ))}
            </div>

            <div>
              <label className="block text-[11px] text-slate-500 mb-1">
                Blocked High-Risk Extensions (comma separated)
              </label>
              <textarea
                rows={3}
                value={blockedExtsText}
                onChange={(e) => setBlockedExtsText(e.target.value)}
                className="w-full px-2.5 py-1.5 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>
          </div>

          {/* Target Address ACL Rules Manager */}
          <div className="xl:col-span-7 space-y-4">
            <form
              onSubmit={handleCreateRule}
              className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-3 text-xs"
            >
              <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Plus size={14} className="text-blue-500" />
                Add Target Address Access Control Rule
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Rule Name</label>
                  <input
                    type="text"
                    data-testid="acl-rule-name-input"
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    placeholder="e.g. Finance PDF-Only"
                    className="w-full px-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Target Pattern (Email / Domain / Wildcard)</label>
                  <input
                    type="text"
                    data-testid="acl-rule-pattern-input"
                    value={rulePattern}
                    onChange={(e) => setRulePattern(e.target.value)}
                    placeholder="*@partner.com or ceo@corp.com"
                    className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Rule Effect</label>
                  <select
                    value={ruleEffect}
                    onChange={(e) => setRuleEffect(e.target.value as AclRuleEffect)}
                    className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                  >
                    <option value="allow">Allow Target</option>
                    <option value="deny">Deny Target</option>
                    <option value="no_attachments">Allow Mail, Block Attachments</option>
                    <option value="require_tls">Require Encrypted TLS</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Scope</label>
                  <select
                    value={ruleScope}
                    onChange={(e) => setRuleScope(e.target.value as AclRuleScope)}
                    className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                  >
                    <option value="recipient">Recipient</option>
                    <option value="sender">Sender</option>
                    <option value="both">Both</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Priority (1 = first)</label>
                  <input
                    type="number"
                    min={1}
                    max={9999}
                    value={rulePriority}
                    onChange={(e) => setRulePriority(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Max Size Override (MB)</label>
                  <input
                    type="number"
                    step="0.5"
                    min={0.1}
                    value={ruleMaxSizeMb}
                    onChange={(e) => setRuleMaxSizeMb(e.target.value)}
                    placeholder="Global"
                    className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Allowed Exts Only</label>
                  <input
                    type="text"
                    value={ruleAllowedExts}
                    onChange={(e) => setRuleAllowedExts(e.target.value)}
                    placeholder="pdf, csv"
                    className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={ruleEffect === 'deny' || ruleEffect === 'no_attachments' ? false : ruleAllowAttachments}
                    disabled={ruleEffect === 'deny' || ruleEffect === 'no_attachments'}
                    onChange={(e) => setRuleAllowAttachments(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Permit attachments for matched addresses</span>
                </label>

                <button
                  type="submit"
                  data-testid="acl-create-rule-btn"
                  disabled={creatingRule}
                  className="px-3.5 py-1.5 ui-radius-sm text-xs font-semibold ui-accent-solid disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {creatingRule ? <Loader2 size={12} className="animate-spin" /> : <Plus size={12} />}
                  Add ACL Rule
                </button>
              </div>
            </form>

            {/* Ordered Rules List */}
            <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <h4 className="font-semibold text-slate-900 dark:text-slate-100">
                  Ordered Target Access Rules ({overview?.rules.length || 0})
                </h4>
                <span className="text-[11px] text-slate-400">Evaluated top-to-bottom by priority</span>
              </div>

              {overview && overview.rules.length > 0 ? (
                <div className="space-y-2">
                  {overview.rules.map((rule) => (
                    <div
                      key={rule.id}
                      className="p-3 ui-radius-md border border-slate-200/80 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                    >
                      <div className="space-y-0.5 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                            P{rule.priority}
                          </span>
                          <span className="font-semibold text-slate-900 dark:text-slate-100">{rule.name}</span>
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 rounded text-[10px] font-bold uppercase',
                              rule.effect === 'deny'
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                                : rule.effect === 'no_attachments'
                                ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                                : rule.effect === 'require_tls'
                                ? 'bg-sky-500/15 text-sky-600 dark:text-sky-300'
                                : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                            )}
                          >
                            {rule.effect.replace('_', ' ')}
                          </span>
                          {!rule.enabled && (
                            <span className="text-[10px] uppercase text-slate-400">(Paused)</span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          Pattern: <strong>{rule.targetPattern}</strong> · Scope: {rule.scope} · Attachments:{' '}
                          {rule.allowAttachments ? 'Yes' : 'No'}
                          {rule.allowedExtensions.length > 0 ? ` · Only: .${rule.allowedExtensions.join(', .')}` : ''}
                          {rule.maxAttachmentSizeMb ? ` · Max ${rule.maxAttachmentSizeMb} MB` : ''}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleToggleRule(rule)}
                          className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          title={rule.enabled ? 'Pause rule' : 'Enable rule'}
                        >
                          {rule.enabled ? <Pause size={12} /> : <Play size={12} />}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(rule)}
                          className="p-1.5 ui-radius-sm border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10"
                          title="Delete rule"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="p-6 ui-radius-md border border-dashed border-slate-300 dark:border-slate-800 text-center text-xs text-slate-400">
                  No custom target address ACL rules yet. Add rules above to allowlist/denylist addresses, restrict attachments to specific file extensions, or enforce TLS for sensitive recipients.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-TAB 3: VALIDATION & GATE AUDIT LOG                                */}
      {/* ===================================================================== */}
      {activeSubTab === 'audits' && (
        <div className="ui-panel ui-radius-lg border border-slate-200/80 dark:border-slate-800 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              SMTP Access Control &amp; Pre-Attachment Audit Ledger
            </h4>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleExportAuditsJson}
                disabled={!overview || overview.recentAudits.length === 0}
                className="px-2.5 py-1 ui-radius-sm text-xs border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <Download size={12} /> Export JSON
              </button>
              <button
                type="button"
                onClick={handleClearAudits}
                disabled={!overview || overview.recentAudits.length === 0}
                className="px-2.5 py-1 ui-radius-sm text-xs border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <Trash2 size={12} /> Clear
              </button>
            </div>
          </div>

          {loading && !overview ? (
            <div className="p-8 text-center text-xs text-slate-400">Loading audit history...</div>
          ) : overview && overview.recentAudits.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50/80 dark:bg-slate-900/70 text-[11px] text-slate-500 uppercase tracking-wider border-b border-slate-200/80 dark:border-slate-800">
                  <tr>
                    <th className="px-4 py-2.5">Action</th>
                    <th className="px-3 py-2.5">Verdict</th>
                    <th className="px-3 py-2.5">Target Recipients</th>
                    <th className="px-3 py-2.5">Attachments</th>
                    <th className="px-3 py-2.5">Summary</th>
                    <th className="px-3 py-2.5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {overview.recentAudits.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/40">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {a.actionType}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <span
                          className={clsx(
                            'px-2 py-0.5 ui-radius-sm text-[10px] font-bold uppercase',
                            a.verdict === 'SENT' || a.verdict === 'VERIFIED' || a.verdict === 'PERMITTED' || a.verdict === 'VALIDATED_DRY_RUN'
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300'
                              : a.verdict === 'WARNING'
                              ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                              : 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                          )}
                        >
                          {a.verdict}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 max-w-[200px] truncate">
                        {a.recipients.join(', ')}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] whitespace-nowrap">
                        {a.attachmentCount} ({a.blockedAttachmentCount} blocked)
                      </td>
                      <td className="px-3 py-2.5 text-slate-600 dark:text-slate-400 max-w-[300px] truncate">
                        {a.summary}
                      </td>
                      <td className="px-3 py-2.5 text-right text-[11px] text-slate-500 whitespace-nowrap">
                        {formatRelTime(a.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-8 text-center text-xs text-slate-400">
              No access control or pre-attachment validation runs recorded yet.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
