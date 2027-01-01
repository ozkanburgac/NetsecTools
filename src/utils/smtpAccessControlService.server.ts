import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import Database from 'better-sqlite3';
import nodemailer from 'nodemailer';
import { recordSmtpEventLog } from './smtpEventLogService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type AclGateMode = 'enforce' | 'audit';
export type AclDefaultAction = 'allow' | 'deny';
export type AclRuleEffect = 'allow' | 'deny' | 'no_attachments' | 'require_tls';
export type AclRuleScope = 'recipient' | 'sender' | 'both';
export type SmtpSecurityMode = 'starttls' | 'implicit' | 'none';

export interface SmtpAclGlobalPolicy {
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

export interface SmtpAclRule {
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

export interface CandidateAttachmentInput {
  filename: string;
  mimeType?: string;
  sizeBytes?: number;
  contentBase64?: string;
  textContent?: string;
}

export interface SmtpTranscriptStep {
  timestamp: string;
  direction: 'client' | 'server' | 'tls' | 'info';
  code?: number;
  message: string;
}

export interface TargetAddressVerificationItem {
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

export interface AttachmentGateEvaluationItem {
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

export interface PreAttachmentGateResult {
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

export interface ValidatedSmtpSendResult {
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

export interface SmtpAclAuditRecord {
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
  details: any;
  durationMs: number;
  createdAt: number;
}

export interface SmtpAclOverview {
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

// ============================================================================
// CONSTANTS & SQLITE INITIALIZATION
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp_access_control.db');

const DEFAULT_BLOCKED_EXTENSIONS = [
  'exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
  'hta', 'iso', 'img', 'msi', 'msp', 'lnk', 'jar', 'docm', 'xlsm', 'pptm',
  'cab', 'com', 'pif', 'reg', 'sh',
];

const EXECUTABLE_EXTENSIONS = new Set([
  'exe', 'dll', 'scr', 'com', 'msi', 'elf', 'bin', 'so', 'dylib', 'app', 'bat', 'cmd', 'ps1', 'sh', 'vbs', 'js', 'hta',
]);

const EICAR_SIGNATURE = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

let dbInstance: InstanceType<typeof Database> | null = null;

function getDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_acl_policy (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      mode TEXT NOT NULL DEFAULT 'enforce',
      default_target_action TEXT NOT NULL DEFAULT 'allow',
      require_mx_validation INTEGER NOT NULL DEFAULT 1,
      require_smtp_reachability INTEGER NOT NULL DEFAULT 0,
      require_starttls_for_attachments INTEGER NOT NULL DEFAULT 1,
      max_attachment_count INTEGER NOT NULL DEFAULT 5,
      max_attachment_size_mb REAL NOT NULL DEFAULT 10,
      max_total_attachment_size_mb REAL NOT NULL DEFAULT 25,
      blocked_extensions_json TEXT NOT NULL,
      block_double_extensions INTEGER NOT NULL DEFAULT 1,
      inspect_magic_bytes INTEGER NOT NULL DEFAULT 1,
      block_executable_magic_bytes INTEGER NOT NULL DEFAULT 1,
      block_eicar_and_script_markers INTEGER NOT NULL DEFAULT 1,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_acl_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target_pattern TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'recipient',
      effect TEXT NOT NULL DEFAULT 'allow',
      allow_attachments INTEGER NOT NULL DEFAULT 1,
      max_attachment_size_mb REAL,
      allowed_extensions_json TEXT NOT NULL DEFAULT '[]',
      priority INTEGER NOT NULL DEFAULT 100,
      enabled INTEGER NOT NULL DEFAULT 1,
      notes TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_acl_audits (
      id TEXT PRIMARY KEY,
      action_type TEXT NOT NULL,
      verdict TEXT NOT NULL,
      sender TEXT NOT NULL,
      recipients_json TEXT NOT NULL,
      smtp_host TEXT NOT NULL,
      smtp_port INTEGER NOT NULL,
      attachment_count INTEGER NOT NULL DEFAULT 0,
      blocked_attachment_count INTEGER NOT NULL DEFAULT 0,
      summary TEXT NOT NULL,
      details_json TEXT NOT NULL,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_acl_rules_priority ON smtp_acl_rules(priority ASC, created_at ASC);
    CREATE INDEX IF NOT EXISTS idx_acl_audits_created ON smtp_acl_audits(created_at DESC);
  `);

  const existingPolicy = db.prepare('SELECT id FROM smtp_acl_policy WHERE id = 1').get();
  if (!existingPolicy) {
    db.prepare(`
      INSERT INTO smtp_acl_policy (
        id, mode, default_target_action, require_mx_validation, require_smtp_reachability,
        require_starttls_for_attachments, max_attachment_count, max_attachment_size_mb,
        max_total_attachment_size_mb, blocked_extensions_json, block_double_extensions,
        inspect_magic_bytes, block_executable_magic_bytes, block_eicar_and_script_markers,
        updated_at
      ) VALUES (1, 'enforce', 'allow', 1, 0, 1, 5, 10, 25, ?, 1, 1, 1, 1, ?)
    `).run(JSON.stringify(DEFAULT_BLOCKED_EXTENSIONS), Date.now());
  }

  dbInstance = db;
  return db;
}

// ============================================================================
// POLICY & RULE CRUD
// ============================================================================

function mapPolicyRow(row: any): SmtpAclGlobalPolicy {
  let blockedExtensions = DEFAULT_BLOCKED_EXTENSIONS;
  try {
    const parsed = JSON.parse(String(row.blocked_extensions_json || '[]'));
    if (Array.isArray(parsed)) {
      blockedExtensions = parsed.map((x) => String(x).trim().toLowerCase().replace(/^\./, '')).filter(Boolean);
    }
  } catch {
    blockedExtensions = DEFAULT_BLOCKED_EXTENSIONS;
  }

  return {
    mode: row.mode === 'audit' ? 'audit' : 'enforce',
    defaultTargetAction: row.default_target_action === 'deny' ? 'deny' : 'allow',
    requireMxValidation: Boolean(row.require_mx_validation),
    requireSmtpReachability: Boolean(row.require_smtp_reachability),
    requireStarttlsForAttachments: Boolean(row.require_starttls_for_attachments),
    maxAttachmentCount: Number(row.max_attachment_count ?? 5),
    maxAttachmentSizeMb: Number(row.max_attachment_size_mb ?? 10),
    maxTotalAttachmentSizeMb: Number(row.max_total_attachment_size_mb ?? 25),
    blockedExtensions,
    blockDoubleExtensions: Boolean(row.block_double_extensions),
    inspectMagicBytes: Boolean(row.inspect_magic_bytes),
    blockExecutableMagicBytes: Boolean(row.block_executable_magic_bytes),
    blockEicarAndScriptMarkers: Boolean(row.block_eicar_and_script_markers),
    updatedAt: Number(row.updated_at || Date.now()),
  };
}

function mapRuleRow(row: any): SmtpAclRule {
  let allowedExtensions: string[] = [];
  try {
    const parsed = JSON.parse(String(row.allowed_extensions_json || '[]'));
    if (Array.isArray(parsed)) {
      allowedExtensions = parsed.map((x) => String(x).trim().toLowerCase().replace(/^\./, '')).filter(Boolean);
    }
  } catch {
    allowedExtensions = [];
  }

  return {
    id: String(row.id),
    name: String(row.name),
    targetPattern: String(row.target_pattern),
    scope: (['recipient', 'sender', 'both'].includes(row.scope) ? row.scope : 'recipient') as AclRuleScope,
    effect: (['allow', 'deny', 'no_attachments', 'require_tls'].includes(row.effect)
      ? row.effect
      : 'allow') as AclRuleEffect,
    allowAttachments: Boolean(row.allow_attachments),
    maxAttachmentSizeMb: row.max_attachment_size_mb != null ? Number(row.max_attachment_size_mb) : null,
    allowedExtensions,
    priority: Number(row.priority ?? 100),
    enabled: Boolean(row.enabled),
    notes: String(row.notes || ''),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

export function getSmtpAclPolicy(): SmtpAclGlobalPolicy {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_acl_policy WHERE id = 1').get();
  return mapPolicyRow(row);
}

export function updateSmtpAclPolicy(patch: Partial<SmtpAclGlobalPolicy>): SmtpAclGlobalPolicy {
  const db = getDb();
  const current = getSmtpAclPolicy();

  const next: SmtpAclGlobalPolicy = {
    mode: patch.mode === 'audit' ? 'audit' : patch.mode === 'enforce' ? 'enforce' : current.mode,
    defaultTargetAction:
      patch.defaultTargetAction === 'deny'
        ? 'deny'
        : patch.defaultTargetAction === 'allow'
        ? 'allow'
        : current.defaultTargetAction,
    requireMxValidation:
      typeof patch.requireMxValidation === 'boolean' ? patch.requireMxValidation : current.requireMxValidation,
    requireSmtpReachability:
      typeof patch.requireSmtpReachability === 'boolean'
        ? patch.requireSmtpReachability
        : current.requireSmtpReachability,
    requireStarttlsForAttachments:
      typeof patch.requireStarttlsForAttachments === 'boolean'
        ? patch.requireStarttlsForAttachments
        : current.requireStarttlsForAttachments,
    maxAttachmentCount:
      patch.maxAttachmentCount !== undefined
        ? Math.min(50, Math.max(0, Math.round(Number(patch.maxAttachmentCount))))
        : current.maxAttachmentCount,
    maxAttachmentSizeMb:
      patch.maxAttachmentSizeMb !== undefined
        ? Math.min(100, Math.max(0.1, Number(patch.maxAttachmentSizeMb)))
        : current.maxAttachmentSizeMb,
    maxTotalAttachmentSizeMb:
      patch.maxTotalAttachmentSizeMb !== undefined
        ? Math.min(250, Math.max(0.1, Number(patch.maxTotalAttachmentSizeMb)))
        : current.maxTotalAttachmentSizeMb,
    blockedExtensions: Array.isArray(patch.blockedExtensions)
      ? Array.from(
          new Set(
            patch.blockedExtensions
              .map((e) => String(e).trim().toLowerCase().replace(/^\./, ''))
              .filter((e) => e.length > 0 && e.length <= 20)
          )
        )
      : current.blockedExtensions,
    blockDoubleExtensions:
      typeof patch.blockDoubleExtensions === 'boolean'
        ? patch.blockDoubleExtensions
        : current.blockDoubleExtensions,
    inspectMagicBytes:
      typeof patch.inspectMagicBytes === 'boolean' ? patch.inspectMagicBytes : current.inspectMagicBytes,
    blockExecutableMagicBytes:
      typeof patch.blockExecutableMagicBytes === 'boolean'
        ? patch.blockExecutableMagicBytes
        : current.blockExecutableMagicBytes,
    blockEicarAndScriptMarkers:
      typeof patch.blockEicarAndScriptMarkers === 'boolean'
        ? patch.blockEicarAndScriptMarkers
        : current.blockEicarAndScriptMarkers,
    updatedAt: Date.now(),
  };

  db.prepare(`
    UPDATE smtp_acl_policy
    SET mode = ?, default_target_action = ?, require_mx_validation = ?, require_smtp_reachability = ?,
        require_starttls_for_attachments = ?, max_attachment_count = ?, max_attachment_size_mb = ?,
        max_total_attachment_size_mb = ?, blocked_extensions_json = ?, block_double_extensions = ?,
        inspect_magic_bytes = ?, block_executable_magic_bytes = ?, block_eicar_and_script_markers = ?,
        updated_at = ?
    WHERE id = 1
  `).run(
    next.mode,
    next.defaultTargetAction,
    next.requireMxValidation ? 1 : 0,
    next.requireSmtpReachability ? 1 : 0,
    next.requireStarttlsForAttachments ? 1 : 0,
    next.maxAttachmentCount,
    next.maxAttachmentSizeMb,
    next.maxTotalAttachmentSizeMb,
    JSON.stringify(next.blockedExtensions),
    next.blockDoubleExtensions ? 1 : 0,
    next.inspectMagicBytes ? 1 : 0,
    next.blockExecutableMagicBytes ? 1 : 0,
    next.blockEicarAndScriptMarkers ? 1 : 0,
    next.updatedAt
  );

  return next;
}

export function listSmtpAclRules(): SmtpAclRule[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM smtp_acl_rules ORDER BY priority ASC, created_at ASC').all();
  return rows.map(mapRuleRow);
}

export function createSmtpAclRule(input: {
  name: string;
  targetPattern: string;
  scope?: AclRuleScope;
  effect?: AclRuleEffect;
  allowAttachments?: boolean;
  maxAttachmentSizeMb?: number | null;
  allowedExtensions?: string[];
  priority?: number;
  enabled?: boolean;
  notes?: string;
}): SmtpAclRule {
  const db = getDb();
  const name = String(input.name || '').trim().slice(0, 120);
  const targetPattern = String(input.targetPattern || '').trim().toLowerCase().slice(0, 200);
  if (!name) throw new Error('Rule name is required.');
  if (!targetPattern) throw new Error('Target address or domain pattern is required (e.g. *@corp.com, finance@corp.com).');

  const scope: AclRuleScope =
    input.scope === 'sender' || input.scope === 'both' ? input.scope : 'recipient';
  const effect: AclRuleEffect =
    input.effect === 'deny' || input.effect === 'no_attachments' || input.effect === 'require_tls'
      ? input.effect
      : 'allow';
  const allowAttachments =
    effect === 'deny' || effect === 'no_attachments' ? false : input.allowAttachments !== false;
  const maxSize =
    input.maxAttachmentSizeMb !== undefined && input.maxAttachmentSizeMb !== null && Number.isFinite(Number(input.maxAttachmentSizeMb))
      ? Math.min(100, Math.max(0.1, Number(input.maxAttachmentSizeMb)))
      : null;
  const allowedExts = Array.isArray(input.allowedExtensions)
    ? Array.from(
        new Set(
          input.allowedExtensions
            .map((e) => String(e).trim().toLowerCase().replace(/^\./, ''))
            .filter((e) => e.length > 0 && e.length <= 20)
        )
      )
    : [];
  const priority = Math.min(9999, Math.max(1, Math.round(Number(input.priority) || 100)));
  const enabled = input.enabled !== false ? 1 : 0;
  const notes = String(input.notes || '').trim().slice(0, 300);

  const id = `acl_${crypto.randomBytes(6).toString('hex')}`;
  const now = Date.now();

  db.prepare(`
    INSERT INTO smtp_acl_rules (
      id, name, target_pattern, scope, effect, allow_attachments,
      max_attachment_size_mb, allowed_extensions_json, priority, enabled, notes,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    name,
    targetPattern,
    scope,
    effect,
    allowAttachments ? 1 : 0,
    maxSize,
    JSON.stringify(allowedExts),
    priority,
    enabled,
    notes,
    now,
    now
  );

  const row = db.prepare('SELECT * FROM smtp_acl_rules WHERE id = ?').get(id);
  return mapRuleRow(row);
}

export function updateSmtpAclRule(
  id: string,
  patch: Partial<{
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
  }>
): SmtpAclRule {
  const db = getDb();
  const existingRow: any = db.prepare('SELECT * FROM smtp_acl_rules WHERE id = ?').get(id);
  if (!existingRow) throw new Error('ACL rule not found.');
  const existing = mapRuleRow(existingRow);

  const nextEffect: AclRuleEffect =
    patch.effect && ['allow', 'deny', 'no_attachments', 'require_tls'].includes(patch.effect)
      ? patch.effect
      : existing.effect;
  const nextAllowAttachments =
    nextEffect === 'deny' || nextEffect === 'no_attachments'
      ? false
      : patch.allowAttachments !== undefined
      ? patch.allowAttachments
      : existing.allowAttachments;

  const nextName = patch.name !== undefined ? String(patch.name).trim().slice(0, 120) : existing.name;
  const nextPattern =
    patch.targetPattern !== undefined
      ? String(patch.targetPattern).trim().toLowerCase().slice(0, 200)
      : existing.targetPattern;
  if (!nextName || !nextPattern) throw new Error('Rule name and target pattern cannot be empty.');

  const nextScope: AclRuleScope =
    patch.scope && ['recipient', 'sender', 'both'].includes(patch.scope) ? patch.scope : existing.scope;
  const nextMaxSize =
    patch.maxAttachmentSizeMb === undefined
      ? existing.maxAttachmentSizeMb
      : patch.maxAttachmentSizeMb === null
      ? null
      : Math.min(100, Math.max(0.1, Number(patch.maxAttachmentSizeMb)));
  const nextAllowedExts = Array.isArray(patch.allowedExtensions)
    ? Array.from(
        new Set(
          patch.allowedExtensions
            .map((e) => String(e).trim().toLowerCase().replace(/^\./, ''))
            .filter((e) => e.length > 0 && e.length <= 20)
        )
      )
    : existing.allowedExtensions;
  const nextPriority =
    patch.priority !== undefined
      ? Math.min(9999, Math.max(1, Math.round(Number(patch.priority))))
      : existing.priority;
  const nextEnabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
  const nextNotes = patch.notes !== undefined ? String(patch.notes).trim().slice(0, 300) : existing.notes;

  db.prepare(`
    UPDATE smtp_acl_rules
    SET name = ?, target_pattern = ?, scope = ?, effect = ?, allow_attachments = ?,
        max_attachment_size_mb = ?, allowed_extensions_json = ?, priority = ?, enabled = ?,
        notes = ?, updated_at = ?
    WHERE id = ?
  `).run(
    nextName,
    nextPattern,
    nextScope,
    nextEffect,
    nextAllowAttachments ? 1 : 0,
    nextMaxSize,
    JSON.stringify(nextAllowedExts),
    nextPriority,
    nextEnabled,
    nextNotes,
    Date.now(),
    id
  );

  const row = db.prepare('SELECT * FROM smtp_acl_rules WHERE id = ?').get(id);
  return mapRuleRow(row);
}

export function deleteSmtpAclRule(id: string): { deleted: boolean } {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_acl_rules WHERE id = ?').run(id);
  return { deleted: info.changes > 0 };
}

// ============================================================================
// PATTERN MATCHING & EMAIL VALIDATION HELPERS
// ============================================================================

function validateEmailSyntax(raw: string): { valid: boolean; normalized: string; domain: string; error?: string } {
  const cleaned = String(raw || '').trim().replace(/^<|>$/g, '');
  if (!cleaned) {
    return { valid: false, normalized: '', domain: '', error: 'Empty email address.' };
  }
  if (/[\r\n]/.test(cleaned)) {
    return { valid: false, normalized: cleaned, domain: '', error: 'CRLF header injection characters detected.' };
  }
  if (cleaned.length > 254) {
    return { valid: false, normalized: cleaned, domain: '', error: 'Email exceeds RFC 5321 254-character limit.' };
  }
  const atIdx = cleaned.lastIndexOf('@');
  if (atIdx <= 0 || atIdx === cleaned.length - 1) {
    return { valid: false, normalized: cleaned, domain: '', error: 'Missing local-part or domain after "@".' };
  }
  const local = cleaned.slice(0, atIdx);
  const domain = cleaned.slice(atIdx + 1).toLowerCase();
  if (local.length > 64) {
    return { valid: false, normalized: cleaned, domain, error: 'Local-part exceeds 64 characters.' };
  }
  if (!/^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local) || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return { valid: false, normalized: cleaned, domain, error: 'Invalid characters or dot placement in local-part.' };
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain)) {
    return { valid: false, normalized: cleaned, domain, error: `Invalid target domain "${domain}".` };
  }

  return { valid: true, normalized: `${local.toLowerCase()}@${domain}`, domain };
}

export function matchesTargetPattern(emailOrDomain: string, pattern: string): boolean {
  const target = emailOrDomain.trim().toLowerCase();
  const pat = pattern.trim().toLowerCase();
  if (!target || !pat) return false;
  if (pat === '*' || pat === '*@*') return true;

  const targetDomain = target.includes('@') ? target.split('@')[1] : target;

  // Bare domain match (e.g. "corp.com" matches "user@corp.com")
  if (!pat.includes('@') && !pat.includes('*')) {
    return targetDomain === pat;
  }

  // Wildcard subdomain match (e.g. "*.corp.com" matches "user@sub.corp.com" and "user@corp.com")
  if (!pat.includes('@') && pat.startsWith('*.')) {
    const suffix = pat.slice(2);
    return targetDomain === suffix || targetDomain.endsWith(`.${suffix}`);
  }

  // Glob pattern to safe regex
  const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  const re = new RegExp(`^${escaped}$`, 'i');
  return re.test(target) || (!pat.includes('@') && re.test(targetDomain));
}

function evaluateEmailAgainstAcl(
  email: string,
  role: 'recipient' | 'sender',
  rules: SmtpAclRule[],
  policy: SmtpAclGlobalPolicy
): {
  decision: 'ALLOW' | 'DENY' | 'NO_ATTACHMENTS' | 'REQUIRE_TLS';
  reason: string;
  matchedRule: SmtpAclRule | null;
  attachmentsPermitted: boolean;
  allowedExtensionsOverride: string[];
  maxAttachmentSizeOverrideMb: number | null;
} {
  const activeRules = rules.filter(
    (r) => r.enabled && (r.scope === 'both' || r.scope === role)
  );

  for (const rule of activeRules) {
    if (matchesTargetPattern(email, rule.targetPattern)) {
      if (rule.effect === 'deny') {
        return {
          decision: 'DENY',
          reason: `Blocked by ACL rule "${rule.name}" (${rule.targetPattern})`,
          matchedRule: rule,
          attachmentsPermitted: false,
          allowedExtensionsOverride: [],
          maxAttachmentSizeOverrideMb: null,
        };
      }
      if (rule.effect === 'no_attachments') {
        return {
          decision: 'NO_ATTACHMENTS',
          reason: `Attachments disabled by ACL rule "${rule.name}" (${rule.targetPattern})`,
          matchedRule: rule,
          attachmentsPermitted: false,
          allowedExtensionsOverride: [],
          maxAttachmentSizeOverrideMb: null,
        };
      }
      if (rule.effect === 'require_tls') {
        return {
          decision: 'REQUIRE_TLS',
          reason: `TLS required by ACL rule "${rule.name}" (${rule.targetPattern})`,
          matchedRule: rule,
          attachmentsPermitted: rule.allowAttachments,
          allowedExtensionsOverride: rule.allowedExtensions,
          maxAttachmentSizeOverrideMb: rule.maxAttachmentSizeMb,
        };
      }
      return {
        decision: 'ALLOW',
        reason: `Explicitly permitted by ACL rule "${rule.name}" (${rule.targetPattern})`,
        matchedRule: rule,
        attachmentsPermitted: rule.allowAttachments,
        allowedExtensionsOverride: rule.allowedExtensions,
        maxAttachmentSizeOverrideMb: rule.maxAttachmentSizeMb,
      };
    }
  }

  if (policy.defaultTargetAction === 'deny') {
    return {
      decision: 'DENY',
      reason: 'No matching allowlist rule (Zero-Trust Default Deny active).',
      matchedRule: null,
      attachmentsPermitted: false,
      allowedExtensionsOverride: [],
      maxAttachmentSizeOverrideMb: null,
    };
  }

  return {
    decision: 'ALLOW',
    reason: 'Permitted by global Default Allow policy (no restricting rule matched).',
    matchedRule: null,
    attachmentsPermitted: true,
    allowedExtensionsOverride: [],
    maxAttachmentSizeOverrideMb: null,
  };
}

// ============================================================================
// REAL LIVE SMTP HANDSHAKE & RCPT ACCESS PROBE (RAW SOCKET / TLS)
// ============================================================================

async function runLiveSmtpRcptProbe(params: {
  host: string;
  port: number;
  security: SmtpSecurityMode;
  sender: string;
  recipient: string;
  username?: string;
  password?: string;
  timeoutMs?: number;
}): Promise<{
  reachable: boolean;
  tlsActive: boolean;
  tlsCipher?: string;
  banner?: string;
  capabilities: string[];
  maxSizeBytes: number | null;
  rcptAccepted: boolean | null;
  rcptCode: number | null;
  rcptMessage: string | null;
  transcript: SmtpTranscriptStep[];
  error?: string;
}> {
  const timeoutMs = params.timeoutMs ?? 7500;
  const transcript: SmtpTranscriptStep[] = [];
  const capabilities: string[] = [];
  let maxSizeBytes: number | null = null;
  let banner = '';
  let tlsActive = params.security === 'implicit';
  let tlsCipher: string | undefined;
  let rcptAccepted: boolean | null = null;
  let rcptCode: number | null = null;
  let rcptMessage: string | null = null;

  const logStep = (direction: SmtpTranscriptStep['direction'], message: string, code?: number) => {
    transcript.push({
      timestamp: new Date().toISOString(),
      direction,
      code,
      message: message.slice(0, 400),
    });
  };

  return new Promise((resolve) => {
    let settled = false;
    let socket: net.Socket | tls.TLSSocket | null = null;

    const finish = (err?: string) => {
      if (settled) return;
      settled = true;
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve({
        reachable: Boolean(banner),
        tlsActive,
        tlsCipher,
        banner: banner || undefined,
        capabilities,
        maxSizeBytes,
        rcptAccepted,
        rcptCode,
        rcptMessage,
        transcript,
        error: err,
      });
    };

    const timer = setTimeout(() => {
      logStep('info', `SMTP connection timed out after ${timeoutMs}ms`);
      finish(`SMTP probe timed out after ${timeoutMs}ms (${params.host}:${params.port}).`);
    }, timeoutMs);

    const safeFinish = (err?: string) => {
      clearTimeout(timer);
      finish(err);
    };

    // Helper to read one full SMTP multiline response
    const readResponse = (sock: net.Socket | tls.TLSSocket): Promise<{ code: number; lines: string[] }> =>
      new Promise((resResp, rejResp) => {
        let buf = '';
        const lines: string[] = [];
        const onData = (chunk: Buffer) => {
          buf += chunk.toString('utf8');
          const parts = buf.split(/\r?\n/);
          buf = parts.pop() || '';
          for (const line of parts) {
            if (!line) continue;
            lines.push(line);
            const m = line.match(/^(\d{3})([ -])(.*)$/);
            if (m && m[2] === ' ') {
              cleanup();
              resResp({ code: Number(m[1]), lines });
              return;
            }
          }
        };
        const onErr = (e: Error) => {
          cleanup();
          rejResp(e);
        };
        const onClose = () => {
          cleanup();
          rejResp(new Error('SMTP connection closed prematurely.'));
        };
        const cleanup = () => {
          sock.off('data', onData);
          sock.off('error', onErr);
          sock.off('close', onClose);
        };
        sock.on('data', onData);
        sock.on('error', onErr);
        sock.on('close', onClose);
      });

    const sendCmd = async (
      sock: net.Socket | tls.TLSSocket,
      cmd: string,
      redactDisplay?: string
    ): Promise<{ code: number; lines: string[] }> => {
      logStep('client', redactDisplay || cmd);
      sock.write(`${cmd}\r\n`);
      const resp = await readResponse(sock);
      logStep('server', resp.lines.join(' | '), resp.code);
      return resp;
    };

    const parseEhloCaps = (lines: string[]) => {
      capabilities.length = 0;
      for (const l of lines.slice(1)) {
        const cap = l.replace(/^\d{3}[ -]/, '').trim();
        if (!cap) continue;
        capabilities.push(cap);
        const sizeMatch = cap.match(/^SIZE\s+(\d+)$/i);
        if (sizeMatch) {
          const sz = Number(sizeMatch[1]);
          if (Number.isFinite(sz) && sz > 0) maxSizeBytes = sz;
        }
      }
    };

    const runProtocol = async (initialSock: net.Socket | tls.TLSSocket) => {
      let activeSock: net.Socket | tls.TLSSocket = initialSock;
      try {
        if (activeSock instanceof tls.TLSSocket) {
          tlsActive = true;
          const cipher = activeSock.getCipher();
          tlsCipher = cipher ? `${cipher.name} (${cipher.version})` : 'TLS';
          logStep('tls', `Implicit TLS established: ${tlsCipher}`);
        }

        const bannerResp = await readResponse(activeSock);
        banner = bannerResp.lines.join(' ');
        logStep('server', banner, bannerResp.code);
        if (bannerResp.code >= 400) {
          safeFinish(`Server rejected connection with banner code ${bannerResp.code}.`);
          return;
        }

        const ehloResp = await sendCmd(activeSock, 'EHLO netsec-validator.local');
        if (ehloResp.code >= 200 && ehloResp.code < 300) {
          parseEhloCaps(ehloResp.lines);
        }

        const supportsStarttls = capabilities.some((c) => c.toUpperCase().startsWith('STARTTLS'));
        if (params.security === 'starttls' && supportsStarttls && !tlsActive) {
          const stlsResp = await sendCmd(activeSock, 'STARTTLS');
          if (stlsResp.code === 220) {
            const upgradedTls = await new Promise<tls.TLSSocket>((resTls, rejTls) => {
              const upgraded = tls.connect(
                {
                  socket: activeSock as net.Socket,
                  servername: net.isIP(params.host) ? undefined : params.host,
                  rejectUnauthorized: false,
                },
                () => resTls(upgraded)
              );
              upgraded.once('error', rejTls);
            });
            activeSock = upgradedTls;
            socket = upgradedTls;
            tlsActive = true;
            const cipher = upgradedTls.getCipher();
            tlsCipher = cipher ? `${cipher.name} (${cipher.version})` : 'STARTTLS';
            logStep('tls', `STARTTLS upgraded: ${tlsCipher}`);
            const ehlo2 = await sendCmd(activeSock, 'EHLO netsec-validator.local');
            if (ehlo2.code >= 200 && ehlo2.code < 300) {
              parseEhloCaps(ehlo2.lines);
            }
          }
        }

        // Optional AUTH PLAIN if credentials supplied
        if (params.username && params.password) {
          const authToken = Buffer.from(`\u0000${params.username}\u0000${params.password}`, 'utf8').toString('base64');
          const authResp = await sendCmd(activeSock, `AUTH PLAIN ${authToken}`, `AUTH PLAIN <redacted:${params.username}>`);
          if (authResp.code >= 400) {
            safeFinish(`SMTP AUTH failed (${authResp.code}): ${authResp.lines.join(' ')}`);
            return;
          }
        }

        const safeSender = params.sender.replace(/[\r\n<>]/g, '');
        const safeRcpt = params.recipient.replace(/[\r\n<>]/g, '');

        const mailResp = await sendCmd(activeSock, `MAIL FROM:<${safeSender}>`);
        if (mailResp.code >= 400) {
          rcptAccepted = false;
          rcptCode = mailResp.code;
          rcptMessage = `MAIL FROM rejected: ${mailResp.lines.join(' ')}`;
        } else {
          const rcptResp = await sendCmd(activeSock, `RCPT TO:<${safeRcpt}>`);
          rcptCode = rcptResp.code;
          rcptMessage = rcptResp.lines.join(' ');
          rcptAccepted = rcptResp.code >= 200 && rcptResp.code < 300;
        }

        try {
          await sendCmd(activeSock, 'RSET');
          await sendCmd(activeSock, 'QUIT');
        } catch {
          // ignore quit errors
        }
        safeFinish();
      } catch (err: any) {
        logStep('info', `SMTP error: ${err?.message || String(err)}`);
        safeFinish(err?.message || String(err));
      }
    };

    try {
      logStep('info', `Connecting to ${params.host}:${params.port} (${params.security})...`);
      if (params.security === 'implicit') {
        socket = tls.connect(
          {
            host: params.host,
            port: params.port,
            servername: net.isIP(params.host) ? undefined : params.host,
            rejectUnauthorized: false,
          },
          () => {
            if (socket) runProtocol(socket);
          }
        );
      } else {
        socket = net.createConnection({ host: params.host, port: params.port }, () => {
          if (socket) runProtocol(socket);
        });
      }
      socket.on('error', (err) => {
        logStep('info', `Socket error: ${err.message}`);
        safeFinish(err.message);
      });
    } catch (err: any) {
      safeFinish(err?.message || String(err));
    }
  });
}

// ============================================================================
// TARGET ADDRESS VERIFICATION PIPELINE
// ============================================================================

export async function verifyTargetAddresses(input: {
  recipients: string[];
  sender?: string;
  host?: string;
  port?: number;
  security?: SmtpSecurityMode;
  username?: string;
  password?: string;
  probeSmtp?: boolean;
  recordAudit?: boolean;
}): Promise<{
  auditId: string;
  policyMode: AclGateMode;
  results: TargetAddressVerificationItem[];
  summary: {
    total: number;
    verified: number;
    warning: number;
    blocked: number;
  };
}> {
  const startedAt = Date.now();
  const policy = getSmtpAclPolicy();
  const rules = listSmtpAclRules();
  const sender = (input.sender || 'security-audit@local.test').trim();
  const customHost = (input.host || '').trim();
  const customPort = Number(input.port) > 0 ? Number(input.port) : 25;
  const security: SmtpSecurityMode =
    input.security === 'implicit' || input.security === 'none' ? input.security : 'starttls';
  const shouldProbeSmtp = input.probeSmtp !== false;

  const uniqueRecipients = Array.from(
    new Set(
      (Array.isArray(input.recipients) ? input.recipients : [])
        .map((r) => String(r || '').trim())
        .filter(Boolean)
    )
  ).slice(0, 25);

  if (uniqueRecipients.length === 0) {
    throw new Error('At least one target recipient email address is required.');
  }

  const results: TargetAddressVerificationItem[] = [];

  for (const rawEmail of uniqueRecipients) {
    const itemStart = Date.now();
    const syntax = validateEmailSyntax(rawEmail);
    const issues: string[] = [];

    if (!syntax.valid) {
      results.push({
        email: rawEmail,
        normalizedEmail: syntax.normalized,
        domain: syntax.domain,
        syntaxValid: false,
        syntaxError: syntax.error,
        aclDecision: 'DENY',
        aclReason: syntax.error || 'Invalid target email syntax.',
        matchedRuleId: null,
        matchedRuleName: null,
        attachmentsPermitted: false,
        allowedExtensionsOverride: [],
        maxAttachmentSizeOverrideMb: null,
        dnsMxValid: false,
        mxRecords: [],
        dnsLatencyMs: 0,
        smtpProbed: false,
        smtpHostUsed: null,
        smtpPortUsed: null,
        smtpReachable: false,
        smtpTlsActive: false,
        smtpCapabilities: [],
        smtpMaxSizeBytes: null,
        rcptAccepted: null,
        rcptCode: null,
        rcptMessage: null,
        overallStatus: 'BLOCKED',
        issues: [syntax.error || 'Invalid email syntax.'],
        transcript: [],
        durationMs: Date.now() - itemStart,
      });
      continue;
    }

    // 1. ACL Rule Evaluation
    const acl = evaluateEmailAgainstAcl(syntax.normalized, 'recipient', rules, policy);
    if (acl.decision === 'DENY') {
      issues.push(acl.reason);
    } else if (acl.decision === 'NO_ATTACHMENTS') {
      issues.push(acl.reason);
    } else if (acl.decision === 'REQUIRE_TLS' && security === 'none') {
      issues.push(`${acl.reason} — plaintext SMTP mode selected.`);
    }

    // 2. Real DNS MX Resolution
    const dnsStart = Date.now();
    let mxRecords: Array<{ exchange: string; priority: number }> = [];
    let dnsMxValid = false;
    let dnsError: string | undefined;

    try {
      const resolvedMx = await dns.resolveMx(syntax.domain);
      mxRecords = resolvedMx
        .filter((m) => m.exchange && m.exchange !== '.')
        .sort((a, b) => a.priority - b.priority)
        .map((m) => ({ exchange: m.exchange.toLowerCase(), priority: m.priority }));
      if (mxRecords.length > 0) {
        dnsMxValid = true;
      } else {
        // RFC 7505 Null MX check vs A-record fallback
        const hasNullMx = resolvedMx.some((m) => m.exchange === '.' || m.exchange === '');
        if (hasNullMx) {
          dnsError = 'Domain publishes Null MX (RFC 7505) — does not accept mail.';
        } else {
          const aRecs = await dns.resolve4(syntax.domain).catch(() => []);
          if (aRecs.length > 0) {
            dnsMxValid = true;
            mxRecords = [{ exchange: syntax.domain, priority: 10 }];
          } else {
            dnsError = `No MX or A mail records found for "${syntax.domain}".`;
          }
        }
      }
    } catch (err: any) {
      // Fallback to A record if MX lookup returns ENODATA
      try {
        const aRecs = await dns.resolve4(syntax.domain);
        if (aRecs.length > 0) {
          dnsMxValid = true;
          mxRecords = [{ exchange: syntax.domain, priority: 10 }];
        } else {
          dnsError = `DNS MX lookup failed: ${err?.code || err?.message || 'NXDOMAIN'}`;
        }
      } catch {
        dnsError = `DNS MX lookup failed: ${err?.code || err?.message || 'NXDOMAIN'}`;
      }
    }
    const dnsLatencyMs = Date.now() - dnsStart;

    if (!dnsMxValid && dnsError) {
      issues.push(dnsError);
    }

    // 3. Live SMTP Probe (only if not denied by ACL and requested)
    let smtpProbed = false;
    let smtpHostUsed: string | null = null;
    let smtpPortUsed: number | null = null;
    let smtpReachable = false;
    let smtpTlsActive = false;
    let smtpTlsCipher: string | undefined;
    let smtpBanner: string | undefined;
    let smtpCapabilities: string[] = [];
    let smtpMaxSizeBytes: number | null = null;
    let rcptAccepted: boolean | null = null;
    let rcptCode: number | null = null;
    let rcptMessage: string | null = null;
    let transcript: SmtpTranscriptStep[] = [];

    const effectiveProbeHost = customHost || mxRecords[0]?.exchange || '';
    const effectiveProbePort = customHost ? customPort : 25;

    if (shouldProbeSmtp && acl.decision !== 'DENY' && effectiveProbeHost) {
      smtpProbed = true;
      smtpHostUsed = effectiveProbeHost;
      smtpPortUsed = effectiveProbePort;

      const probe = await runLiveSmtpRcptProbe({
        host: effectiveProbeHost,
        port: effectiveProbePort,
        security: customHost ? security : 'starttls',
        sender,
        recipient: syntax.normalized,
        username: input.username,
        password: input.password,
      });

      smtpReachable = probe.reachable;
      smtpTlsActive = probe.tlsActive;
      smtpTlsCipher = probe.tlsCipher;
      smtpBanner = probe.banner;
      smtpCapabilities = probe.capabilities;
      smtpMaxSizeBytes = probe.maxSizeBytes;
      rcptAccepted = probe.rcptAccepted;
      rcptCode = probe.rcptCode;
      rcptMessage = probe.rcptMessage || probe.error || null;
      transcript = probe.transcript;

      if (!probe.reachable) {
        issues.push(probe.error || `SMTP server ${effectiveProbeHost}:${effectiveProbePort} unreachable.`);
      } else if (probe.rcptAccepted === false) {
        issues.push(`SMTP server rejected RCPT TO (${probe.rcptCode || 'ERR'}): ${probe.rcptMessage || 'Rejected'}`);
      }
      if (acl.decision === 'REQUIRE_TLS' && probe.reachable && !probe.tlsActive) {
        issues.push('ACL requires TLS, but STARTTLS/TLS was not negotiated on SMTP server.');
      }
    }

    // 4. Overall Status Calculation
    let overallStatus: 'VERIFIED' | 'BLOCKED' | 'WARNING' = 'VERIFIED';
    if (acl.decision === 'DENY') {
      overallStatus = 'BLOCKED';
    } else if (acl.decision === 'REQUIRE_TLS' && (security === 'none' || (smtpProbed && smtpReachable && !smtpTlsActive))) {
      overallStatus = 'BLOCKED';
    } else if (policy.requireMxValidation && !dnsMxValid) {
      overallStatus = 'BLOCKED';
    } else if (policy.requireSmtpReachability && (!smtpReachable || rcptAccepted === false)) {
      overallStatus = 'BLOCKED';
    } else if (rcptAccepted === false && rcptCode && rcptCode >= 500) {
      overallStatus = 'BLOCKED';
    } else if (issues.length > 0) {
      overallStatus = 'WARNING';
    }

    results.push({
      email: rawEmail,
      normalizedEmail: syntax.normalized,
      domain: syntax.domain,
      syntaxValid: true,
      aclDecision: acl.decision,
      aclReason: acl.reason,
      matchedRuleId: acl.matchedRule?.id || null,
      matchedRuleName: acl.matchedRule?.name || null,
      attachmentsPermitted: acl.attachmentsPermitted,
      allowedExtensionsOverride: acl.allowedExtensionsOverride,
      maxAttachmentSizeOverrideMb: acl.maxAttachmentSizeOverrideMb,
      dnsMxValid,
      mxRecords,
      dnsLatencyMs,
      dnsError,
      smtpProbed,
      smtpHostUsed,
      smtpPortUsed,
      smtpReachable,
      smtpTlsActive,
      smtpTlsCipher,
      smtpBanner,
      smtpCapabilities,
      smtpMaxSizeBytes,
      rcptAccepted,
      rcptCode,
      rcptMessage,
      overallStatus,
      issues,
      transcript,
      durationMs: Date.now() - itemStart,
    });
  }

  const summary = {
    total: results.length,
    verified: results.filter((r) => r.overallStatus === 'VERIFIED').length,
    warning: results.filter((r) => r.overallStatus === 'WARNING').length,
    blocked: results.filter((r) => r.overallStatus === 'BLOCKED').length,
  };

  const auditId = `aclaud_${crypto.randomBytes(6).toString('hex')}`;
  if (input.recordAudit !== false) {
    saveAclAudit({
      id: auditId,
      actionType: 'target_verify',
      verdict: summary.blocked > 0 ? 'BLOCKED' : summary.warning > 0 ? 'WARNING' : 'VERIFIED',
      sender,
      recipients: uniqueRecipients,
      smtpHost: customHost || results[0]?.smtpHostUsed || 'mx-auto',
      smtpPort: customHost ? customPort : 25,
      attachmentCount: 0,
      blockedAttachmentCount: 0,
      summary: `Verified ${summary.total} target(s): ${summary.verified} verified, ${summary.warning} warn, ${summary.blocked} blocked`,
      details: { results, summary },
      durationMs: Date.now() - startedAt,
    });

    try {
      recordSmtpEventLog({
        eventType: 'smtp_access_verify',
        polarity: summary.blocked === 0 ? 'positive' : 'negative',
        testClass: 'diagnostic',
        classification: 'Access Control',
        severity: summary.blocked > 0 ? 'High' : summary.warning > 0 ? 'Medium' : 'Info',
        outcome: summary.blocked > 0 ? 'FAIL' : summary.warning > 0 ? 'WARN' : 'PASS',
        source: 'smtp_access_control',
        targetHost: customHost || results[0]?.smtpHostUsed || 'mx-auto',
        targetPort: customHost ? customPort : 25,
        domain: results[0]?.domain || '',
        templateName: 'Target Address Access Verification',
        expectedAction: 'ALLOW',
        actualAction: summary.blocked > 0 ? 'BLOCK' : 'ALLOW',
        latencyMs: Date.now() - startedAt,
        summary: `Target Address Access Check: ${summary.verified}/${summary.total} verified (${summary.blocked} blocked)`,
        details: { auditId, recipients: uniqueRecipients, summary },
      });
    } catch {
      // non-fatal
    }
  }

  return { auditId, policyMode: policy.mode, results, summary };
}

// ============================================================================
// PRE-ATTACHMENT ACCESS CONTROL & DEEP CONTENT INSPECTION GATE
// ============================================================================

function inspectFileBuffer(buf: Buffer | null, filename: string): {
  sha256: string | null;
  detectedSignature: string;
  isExecutableBinary: boolean;
  magicByteMismatch: boolean;
  suspiciousContentHits: string[];
} {
  if (!buf || buf.length === 0) {
    return {
      sha256: null,
      detectedSignature: 'metadata-only (no file bytes supplied)',
      isExecutableBinary: false,
      magicByteMismatch: false,
      suspiciousContentHits: [],
    };
  }

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const ext = path.extname(filename).replace(/^\./, '').toLowerCase();

  let detectedSignature = 'plain-text / generic';
  let isExecutableBinary = false;
  let magicByteMismatch = false;

  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    detectedSignature = 'Windows PE Executable (MZ)';
    isExecutableBinary = true;
    if (!['exe', 'dll', 'scr', 'sys', 'com'].includes(ext)) magicByteMismatch = true;
  } else if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    detectedSignature = 'Linux ELF Binary';
    isExecutableBinary = true;
    if (!['elf', 'so', 'bin', 'out'].includes(ext)) magicByteMismatch = true;
  } else if (
    buf.length >= 4 &&
    ((buf[0] === 0xfe && buf[1] === 0xed && buf[2] === 0xfa && (buf[3] === 0xce || buf[3] === 0xcf)) ||
      (buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe))
  ) {
    detectedSignature = 'macOS Mach-O Executable';
    isExecutableBinary = true;
    magicByteMismatch = true;
  } else if (buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    detectedSignature = 'PDF Document (%PDF)';
    if (ext && ext !== 'pdf') magicByteMismatch = true;
  } else if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    detectedSignature = 'ZIP / OOXML Archive (PK)';
    if (ext && !['zip', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'jar', 'odt', 'ods', 'apk'].includes(ext)) {
      magicByteMismatch = true;
    }
  } else if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    detectedSignature = 'PNG Image';
    if (ext && ext !== 'png') magicByteMismatch = true;
  } else if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    detectedSignature = 'JPEG Image';
    if (ext && !['jpg', 'jpeg'].includes(ext)) magicByteMismatch = true;
  } else if (buf.length >= 2 && buf.subarray(0, 2).toString('ascii') === '#!') {
    detectedSignature = 'Unix Shebang Script (#!)';
    isExecutableBinary = true;
    if (!['sh', 'bash', 'py', 'pl', 'rb'].includes(ext)) magicByteMismatch = true;
  }

  // Scan text representation (capped to first 512 KB) for EICAR and active script/macro indicators
  const sampleText = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString('utf8');
  const suspiciousContentHits: string[] = [];
  if (sampleText.includes(EICAR_SIGNATURE)) {
    suspiciousContentHits.push('EICAR Antivirus Test Signature detected');
  }
  if (/powershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop|w\s+hidden)/i.test(sampleText)) {
    suspiciousContentHits.push('Obfuscated PowerShell command payload detected');
  }
  if (/WScript\.Shell|CreateObject\s*\(\s*["']WScript|AutoOpen\s*\(|Document_Open\s*\(/i.test(sampleText)) {
    suspiciousContentHits.push('Active macro / WScript execution trigger detected');
  }
  if (/<script[\s>][\s\S]{0,400}(?:eval\(|atob\(|document\.cookie|window\.location)/i.test(sampleText)) {
    suspiciousContentHits.push('Active HTML/JavaScript script execution marker detected');
  }

  return {
    sha256,
    detectedSignature,
    isExecutableBinary,
    magicByteMismatch,
    suspiciousContentHits,
  };
}

function decodeAttachmentBytes(att: CandidateAttachmentInput): Buffer | null {
  if (typeof att.contentBase64 === 'string' && att.contentBase64.trim().length > 0) {
    const raw = att.contentBase64.includes(',')
      ? att.contentBase64.slice(att.contentBase64.indexOf(',') + 1)
      : att.contentBase64;
    return Buffer.from(raw.trim(), 'base64');
  }
  if (typeof att.textContent === 'string' && att.textContent.length > 0) {
    return Buffer.from(att.textContent, 'utf8');
  }
  return null;
}

export function evaluatePreAttachmentGate(input: {
  sender?: string;
  recipients: string[];
  security?: SmtpSecurityMode;
  smtpMaxSizeBytes?: number | null;
  attachments: CandidateAttachmentInput[];
  recordAudit?: boolean;
}): PreAttachmentGateResult {
  const startedAt = Date.now();
  const policy = getSmtpAclPolicy();
  const rules = listSmtpAclRules();

  const sender = (input.sender || 'security-audit@local.test').trim();
  const security: SmtpSecurityMode =
    input.security === 'implicit' || input.security === 'none' ? input.security : 'starttls';
  const recipients = Array.from(
    new Set((Array.isArray(input.recipients) ? input.recipients : []).map((r) => String(r || '').trim()).filter(Boolean))
  );
  const candidateAttachments = Array.isArray(input.attachments) ? input.attachments : [];

  const blockingReasons: string[] = [];
  const warnings: string[] = [];

  // 1. Evaluate Sender ACL
  const senderSyntax = validateEmailSyntax(sender);
  if (senderSyntax.valid) {
    const senderAcl = evaluateEmailAgainstAcl(senderSyntax.normalized, 'sender', rules, policy);
    if (senderAcl.decision === 'DENY') {
      blockingReasons.push(`Sender ${senderSyntax.normalized}: ${senderAcl.reason}`);
    } else if (!senderAcl.attachmentsPermitted && candidateAttachments.length > 0) {
      blockingReasons.push(`Sender ${senderSyntax.normalized} is prohibited from sending attachments (${senderAcl.reason}).`);
    }
  }

  // 2. Evaluate Target Recipients ACL & collect strictest attachment constraints
  const targetsEvaluated: PreAttachmentGateResult['targetsEvaluated'] = [];
  let effectiveMaxSingleMb = policy.maxAttachmentSizeMb;
  let intersectedAllowedExts: Set<string> | null = null;
  let anyTargetDeniesAttachments = false;

  for (const rcpt of recipients) {
    const syn = validateEmailSyntax(rcpt);
    if (!syn.valid) {
      targetsEvaluated.push({
        email: rcpt,
        aclDecision: 'DENY',
        attachmentsPermitted: false,
        reason: syn.error || 'Invalid recipient email syntax.',
      });
      blockingReasons.push(`Recipient "${rcpt}": ${syn.error || 'Invalid syntax.'}`);
      continue;
    }

    const acl = evaluateEmailAgainstAcl(syn.normalized, 'recipient', rules, policy);
    targetsEvaluated.push({
      email: syn.normalized,
      aclDecision: acl.decision,
      attachmentsPermitted: acl.attachmentsPermitted,
      reason: acl.reason,
    });

    if (acl.decision === 'DENY') {
      blockingReasons.push(`Target ${syn.normalized}: ${acl.reason}`);
    }
    if (acl.decision === 'REQUIRE_TLS' && security === 'none') {
      blockingReasons.push(`Target ${syn.normalized} requires encrypted SMTP (STARTTLS/Implicit TLS).`);
    }
    if (!acl.attachmentsPermitted && candidateAttachments.length > 0) {
      anyTargetDeniesAttachments = true;
      blockingReasons.push(`Target ${syn.normalized} does not permit attachments (${acl.reason}).`);
    }
    if (acl.maxAttachmentSizeOverrideMb !== null && acl.maxAttachmentSizeOverrideMb < effectiveMaxSingleMb) {
      effectiveMaxSingleMb = acl.maxAttachmentSizeOverrideMb;
    }
    if (acl.allowedExtensionsOverride.length > 0) {
      const ruleSet = new Set(acl.allowedExtensionsOverride);
      if (intersectedAllowedExts === null) {
        intersectedAllowedExts = ruleSet;
      } else {
        intersectedAllowedExts = new Set([...intersectedAllowedExts].filter((x) => ruleSet.has(x)));
      }
    }
  }

  // 3. Transport TLS requirement for attachments
  if (candidateAttachments.length > 0 && policy.requireStarttlsForAttachments && security === 'none') {
    blockingReasons.push('Pre-attachment policy requires STARTTLS or Implicit TLS when transmitting attachments.');
  }

  // 4. Attachment Count Limit
  if (candidateAttachments.length > policy.maxAttachmentCount) {
    blockingReasons.push(
      `Attachment count (${candidateAttachments.length}) exceeds policy maximum (${policy.maxAttachmentCount}).`
    );
  }

  // 5. Per-attachment Pre-Attach Inspection
  const blockedExtSet = new Set(policy.blockedExtensions.map((e) => e.toLowerCase()));
  const evaluatedAttachments: AttachmentGateEvaluationItem[] = [];
  let totalAttachmentBytes = 0;

  for (const att of candidateAttachments) {
    const filename = String(att.filename || 'unnamed').trim();
    const mimeType = String(att.mimeType || 'application/octet-stream').trim().toLowerCase();
    const buf = decodeAttachmentBytes(att);
    const sizeBytes = buf ? buf.length : Math.max(0, Number(att.sizeBytes) || 0);
    totalAttachmentBytes += sizeBytes;

    const parts = filename.toLowerCase().split('.').filter(Boolean);
    const extension = parts.length >= 2 ? parts[parts.length - 1] : '';
    const doubleExtensionDetected =
      parts.length >= 3 && (EXECUTABLE_EXTENSIONS.has(extension) || blockedExtSet.has(extension));

    const inspection = policy.inspectMagicBytes
      ? inspectFileBuffer(buf, filename)
      : {
          sha256: buf ? crypto.createHash('sha256').update(buf).digest('hex') : null,
          detectedSignature: 'magic-byte inspection disabled',
          isExecutableBinary: false,
          magicByteMismatch: false,
          suspiciousContentHits: [],
        };

    const fileReasons: string[] = [];
    let fileStatus: 'PERMITTED' | 'BLOCKED' | 'WARNING' = 'PERMITTED';

    if (anyTargetDeniesAttachments) {
      fileStatus = 'BLOCKED';
      fileReasons.push('Blocked by target address no-attachments access control policy.');
    }

    if (extension && blockedExtSet.has(extension)) {
      fileStatus = 'BLOCKED';
      fileReasons.push(`Extension ".${extension}" is on the blocked high-risk extension list.`);
    }

    if (intersectedAllowedExts && (!extension || !intersectedAllowedExts.has(extension))) {
      fileStatus = 'BLOCKED';
      fileReasons.push(
        `Extension ".${extension || 'none'}" is not in target rule's allowed list (${Array.from(intersectedAllowedExts).join(', ')}).`
      );
    }

    if (policy.blockDoubleExtensions && doubleExtensionDetected) {
      fileStatus = 'BLOCKED';
      fileReasons.push(`Disguised double-extension masquerading detected in "${filename}".`);
    }

    const maxSingleBytes = Math.round(effectiveMaxSingleMb * 1024 * 1024);
    if (sizeBytes > maxSingleBytes) {
      fileStatus = 'BLOCKED';
      fileReasons.push(
        `File size (${(sizeBytes / (1024 * 1024)).toFixed(2)} MB) exceeds max allowed (${effectiveMaxSingleMb} MB).`
      );
    }

    if (policy.blockExecutableMagicBytes && inspection.isExecutableBinary) {
      fileStatus = 'BLOCKED';
      fileReasons.push(`Executable binary signature detected (${inspection.detectedSignature}).`);
    }

    if (policy.inspectMagicBytes && inspection.magicByteMismatch) {
      if (inspection.isExecutableBinary) {
        fileStatus = 'BLOCKED';
        fileReasons.push(`Extension spoofing detected: "${filename}" contains ${inspection.detectedSignature}.`);
      } else {
        if (fileStatus === 'PERMITTED') fileStatus = 'WARNING';
        fileReasons.push(`File content signature (${inspection.detectedSignature}) does not match extension ".${extension}".`);
      }
    }

    if (policy.blockEicarAndScriptMarkers && inspection.suspiciousContentHits.length > 0) {
      fileStatus = 'BLOCKED';
      fileReasons.push(...inspection.suspiciousContentHits);
    }

    if (fileStatus === 'BLOCKED') {
      blockingReasons.push(`Attachment "${filename}": ${fileReasons[0]}`);
    } else if (fileStatus === 'WARNING') {
      warnings.push(`Attachment "${filename}": ${fileReasons[0]}`);
    }

    evaluatedAttachments.push({
      filename,
      extension: extension || 'none',
      mimeType,
      sizeBytes,
      sha256: inspection.sha256,
      detectedSignature: inspection.detectedSignature,
      doubleExtensionDetected,
      magicByteMismatch: inspection.magicByteMismatch,
      suspiciousContentHits: inspection.suspiciousContentHits,
      status: fileStatus,
      reasons: fileReasons,
    });
  }

  // 6. Total Attachment Size Limit + SMTP SIZE capability check
  const maxTotalBytes = Math.round(policy.maxTotalAttachmentSizeMb * 1024 * 1024);
  if (totalAttachmentBytes > maxTotalBytes) {
    blockingReasons.push(
      `Combined attachments (${(totalAttachmentBytes / (1024 * 1024)).toFixed(2)} MB) exceed policy total limit (${policy.maxTotalAttachmentSizeMb} MB).`
    );
  }
  if (input.smtpMaxSizeBytes && totalAttachmentBytes * 1.37 > input.smtpMaxSizeBytes) {
    blockingReasons.push(
      `MIME-encoded payload (~${((totalAttachmentBytes * 1.37) / (1024 * 1024)).toFixed(2)} MB) exceeds target SMTP server SIZE limit (${(input.smtpMaxSizeBytes / (1024 * 1024)).toFixed(2)} MB).`
    );
  }

  const blockedCount = evaluatedAttachments.filter((a) => a.status === 'BLOCKED').length;
  const warningCount = evaluatedAttachments.filter((a) => a.status === 'WARNING').length;
  const permittedCount = evaluatedAttachments.filter((a) => a.status === 'PERMITTED').length;

  const wouldBlockInEnforce = blockingReasons.length > 0;
  const verdict: 'PERMITTED' | 'BLOCKED' | 'WARNING' =
    wouldBlockInEnforce && policy.mode === 'enforce'
      ? 'BLOCKED'
      : wouldBlockInEnforce || warningCount > 0 || warnings.length > 0
      ? 'WARNING'
      : 'PERMITTED';

  const policySummary =
    verdict === 'BLOCKED'
      ? `Pre-attachment gate BLOCKED (${blockingReasons.length} policy violation${blockingReasons.length === 1 ? '' : 's'}).`
      : verdict === 'WARNING'
      ? `Pre-attachment gate WARNING (${policy.mode === 'audit' && wouldBlockInEnforce ? 'audit-only mode — would block in enforce mode' : `${warnings.length} warning(s)`}).`
      : `Pre-attachment gate CLEARED (${evaluatedAttachments.length} attachment(s) validated for ${recipients.length || 1} target(s)).`;

  const auditId = `aclgate_${crypto.randomBytes(6).toString('hex')}`;
  const result: PreAttachmentGateResult = {
    auditId,
    verdict,
    gateMode: policy.mode,
    wouldBlockInEnforce,
    policySummary,
    sender,
    targetsEvaluated,
    attachments: evaluatedAttachments,
    totalAttachmentBytes,
    blockedCount,
    warningCount,
    permittedCount,
    blockingReasons,
    warnings,
    createdAt: Date.now(),
  };

  if (input.recordAudit !== false) {
    saveAclAudit({
      id: auditId,
      actionType: 'pre_attachment_check',
      verdict,
      sender,
      recipients,
      smtpHost: 'pre-attachment-gate',
      smtpPort: 0,
      attachmentCount: evaluatedAttachments.length,
      blockedAttachmentCount: blockedCount,
      summary: policySummary,
      details: result,
      durationMs: Date.now() - startedAt,
    });

    try {
      recordSmtpEventLog({
        eventType: 'pre_attachment_acl',
        polarity: verdict === 'BLOCKED' ? 'negative' : 'positive',
        testClass: verdict === 'BLOCKED' ? 'negative_test' : 'positive_test',
        classification: 'Attachment Policy',
        severity: verdict === 'BLOCKED' ? 'High' : verdict === 'WARNING' ? 'Medium' : 'Info',
        outcome: verdict === 'BLOCKED' ? 'FAIL' : verdict === 'WARNING' ? 'WARN' : 'PASS',
        source: 'smtp_pre_attachment_gate',
        targetHost: 'pre-attachment-gate',
        targetPort: 0,
        domain: recipients[0]?.split('@')[1] || '',
        templateName: 'Pre-Attachment Access Control Gate',
        expectedAction: 'ALLOW',
        actualAction: verdict === 'BLOCKED' ? 'BLOCK' : 'ALLOW',
        latencyMs: Date.now() - startedAt,
        summary: policySummary,
        details: { auditId, recipients, blockedCount, permittedCount, blockingReasons },
      });
    } catch {
      // non-fatal
    }
  }

  return result;
}

// ============================================================================
// VALIDATED SMTP EMAIL SEND & DELIVERY TEST (GATED)
// ============================================================================

export async function runValidatedSmtpSendTest(input: {
  mode: 'verify_only' | 'live_send';
  useEtherealSandbox?: boolean;
  host?: string;
  port?: number;
  security?: SmtpSecurityMode;
  username?: string;
  password?: string;
  sender: string;
  recipients: string[];
  subject?: string;
  textBody?: string;
  attachments?: CandidateAttachmentInput[];
}): Promise<ValidatedSmtpSendResult> {
  const startedAt = Date.now();
  const auditId = `aclsend_${crypto.randomBytes(6).toString('hex')}`;
  const policy = getSmtpAclPolicy();

  const sender = (input.sender || 'security-test@local.test').trim();
  const recipients = Array.from(
    new Set((Array.isArray(input.recipients) ? input.recipients : []).map((r) => String(r || '').trim()).filter(Boolean))
  );
  if (recipients.length === 0) {
    throw new Error('At least one recipient email address is required.');
  }

  const subject = (input.subject || 'SMTP Access & Pre-Attachment Validation Test').trim().slice(0, 200);
  const textBody =
    (input.textBody || '').trim() ||
    `Automated SMTP access verification and pre-attachment validation test generated at ${new Date().toISOString()}.`;
  const attachments = Array.isArray(input.attachments) ? input.attachments : [];
  const useEtherealSandbox = Boolean(input.useEtherealSandbox);

  let effectiveHost = (input.host || '').trim();
  let effectivePort = Number(input.port) > 0 ? Number(input.port) : 587;
  let effectiveSecurity: SmtpSecurityMode =
    input.security === 'implicit' || input.security === 'none' ? input.security : 'starttls';
  let effectiveUser = (input.username || '').trim();
  let effectivePass = (input.password || '').trim();

  // If Ethereal SMTP sandbox is requested, create a real temporary SMTP test account
  if (useEtherealSandbox) {
    const testAccount = await nodemailer.createTestAccount();
    effectiveHost = testAccount.smtp.host;
    effectivePort = testAccount.smtp.port;
    effectiveSecurity = testAccount.smtp.secure ? 'implicit' : 'starttls';
    effectiveUser = testAccount.user;
    effectivePass = testAccount.pass;
  }

  // Step 1: Verify Target Addresses (ACL + MX + optional SMTP RCPT probe)
  const verification = await verifyTargetAddresses({
    recipients,
    sender,
    host: effectiveHost || undefined,
    port: effectivePort,
    security: effectiveSecurity,
    username: effectiveUser || undefined,
    password: effectivePass || undefined,
    probeSmtp: Boolean(effectiveHost),
    recordAudit: false,
  });

  const discoveredMaxSize = verification.results.find((r) => r.smtpMaxSizeBytes)?.smtpMaxSizeBytes || null;

  // Step 2: Run Pre-Attachment Access Control Gate
  const preAttachmentGate = evaluatePreAttachmentGate({
    sender,
    recipients,
    security: effectiveSecurity,
    smtpMaxSizeBytes: discoveredMaxSize,
    attachments,
    recordAudit: false,
  });

  const blockingReasons: string[] = [];
  const warnings: string[] = [];

  for (const r of verification.results) {
    if (r.overallStatus === 'BLOCKED') {
      blockingReasons.push(`Target ${r.email}: ${r.issues[0] || r.aclReason}`);
    } else if (r.overallStatus === 'WARNING') {
      warnings.push(`Target ${r.email}: ${r.issues[0] || r.aclReason}`);
    }
  }
  blockingReasons.push(...preAttachmentGate.blockingReasons);
  warnings.push(...preAttachmentGate.warnings);

  const uniqueBlocking = Array.from(new Set(blockingReasons));
  const uniqueWarnings = Array.from(new Set(warnings));

  // Enforce Gate: Stop before sending if any ACL or pre-attachment rule blocked
  if (policy.mode === 'enforce' && (verification.summary.blocked > 0 || preAttachmentGate.verdict === 'BLOCKED')) {
    const verdict =
      preAttachmentGate.blockedCount > 0 || preAttachmentGate.verdict === 'BLOCKED'
        ? 'BLOCKED_BY_PRE_ATTACHMENT'
        : 'BLOCKED_BY_ACL';

    const blockedResult: ValidatedSmtpSendResult = {
      auditId,
      mode: input.mode,
      usedEtherealSandbox: useEtherealSandbox,
      verdict,
      sent: false,
      smtpHost: effectiveHost || verification.results[0]?.smtpHostUsed || 'not-configured',
      smtpPort: effectivePort,
      security: effectiveSecurity,
      sender,
      recipients,
      subject,
      messageId: null,
      smtpResponse: null,
      acceptedRecipients: [],
      rejectedRecipients: recipients,
      etherealPreviewUrl: null,
      targetVerifications: verification.results,
      preAttachmentGate,
      blockingReasons: uniqueBlocking,
      warnings: uniqueWarnings,
      durationMs: Date.now() - startedAt,
      createdAt: Date.now(),
    };

    persistSendAudit(blockedResult);
    return blockedResult;
  }

  // Step 3: Dry-run validation OR Live SMTP send via Nodemailer
  if (input.mode === 'verify_only') {
    const smtpFailed =
      Boolean(effectiveHost) &&
      verification.results.some((r) => r.smtpProbed && (!r.smtpReachable || r.rcptAccepted === false));

    const dryResult: ValidatedSmtpSendResult = {
      auditId,
      mode: 'verify_only',
      usedEtherealSandbox: useEtherealSandbox,
      verdict: smtpFailed ? 'SMTP_ERROR' : 'VALIDATED_DRY_RUN',
      sent: false,
      smtpHost: effectiveHost || verification.results[0]?.smtpHostUsed || 'mx-auto',
      smtpPort: effectivePort,
      security: effectiveSecurity,
      sender,
      recipients,
      subject,
      messageId: null,
      smtpResponse:
        verification.results[0]?.rcptMessage ||
        (effectiveHost ? 'SMTP transport & RCPT TO validated (dry-run; no message transmitted).' : 'ACL, MX & Pre-Attachment validated (no SMTP host configured).'),
      acceptedRecipients: verification.results.filter((r) => r.rcptAccepted !== false).map((r) => r.normalizedEmail),
      rejectedRecipients: verification.results.filter((r) => r.rcptAccepted === false).map((r) => r.normalizedEmail),
      etherealPreviewUrl: null,
      targetVerifications: verification.results,
      preAttachmentGate,
      blockingReasons: uniqueBlocking,
      warnings: uniqueWarnings,
      durationMs: Date.now() - startedAt,
      createdAt: Date.now(),
    };

    persistSendAudit(dryResult);
    return dryResult;
  }

  // Live Send requires an SMTP relay host (or Ethereal Sandbox)
  if (!effectiveHost) {
    throw new Error('Configure a Target Mail Gateway host or enable the Ethereal SMTP Sandbox to send a live validation email.');
  }

  const transporter = nodemailer.createTransport({
    host: effectiveHost,
    port: effectivePort,
    secure: effectiveSecurity === 'implicit',
    requireTLS: effectiveSecurity === 'starttls' && policy.requireStarttlsForAttachments && attachments.length > 0,
    ignoreTLS: effectiveSecurity === 'none',
    auth: effectiveUser ? { user: effectiveUser, pass: effectivePass } : undefined,
    tls: { rejectUnauthorized: false },
    connectionTimeout: 10000,
    greetingTimeout: 8000,
    socketTimeout: 12000,
  });

  const nodemailerAttachments = attachments.map((att) => {
    const buf = decodeAttachmentBytes(att);
    return {
      filename: att.filename,
      content: buf || Buffer.from(att.textContent || '', 'utf8'),
      contentType: att.mimeType || 'application/octet-stream',
    };
  });

  try {
    const info = await transporter.sendMail({
      from: sender,
      to: recipients.join(', '),
      subject,
      text: textBody,
      attachments: nodemailerAttachments,
      headers: {
        'X-NetSec-PreAttachment-Gate': preAttachmentGate.verdict,
        'X-NetSec-ACL-Audit-Id': auditId,
      },
    });

    const previewUrl = useEtherealSandbox ? nodemailer.getTestMessageUrl(info) || null : null;
    const sendResult: ValidatedSmtpSendResult = {
      auditId,
      mode: 'live_send',
      usedEtherealSandbox: useEtherealSandbox,
      verdict: 'SENT',
      sent: true,
      smtpHost: effectiveHost,
      smtpPort: effectivePort,
      security: effectiveSecurity,
      sender,
      recipients,
      subject,
      messageId: info.messageId || null,
      smtpResponse: info.response || '250 OK',
      acceptedRecipients: Array.isArray(info.accepted) ? info.accepted.map(String) : recipients,
      rejectedRecipients: Array.isArray(info.rejected) ? info.rejected.map(String) : [],
      etherealPreviewUrl: typeof previewUrl === 'string' ? previewUrl : null,
      targetVerifications: verification.results,
      preAttachmentGate,
      blockingReasons: uniqueBlocking,
      warnings: uniqueWarnings,
      durationMs: Date.now() - startedAt,
      createdAt: Date.now(),
    };

    persistSendAudit(sendResult);
    return sendResult;
  } catch (err: any) {
    const errorMsg = err?.message || String(err);
    const failResult: ValidatedSmtpSendResult = {
      auditId,
      mode: 'live_send',
      usedEtherealSandbox: useEtherealSandbox,
      verdict: 'SMTP_ERROR',
      sent: false,
      smtpHost: effectiveHost,
      smtpPort: effectivePort,
      security: effectiveSecurity,
      sender,
      recipients,
      subject,
      messageId: null,
      smtpResponse: errorMsg,
      acceptedRecipients: [],
      rejectedRecipients: recipients,
      etherealPreviewUrl: null,
      targetVerifications: verification.results,
      preAttachmentGate,
      blockingReasons: [...uniqueBlocking, `SMTP delivery failed: ${errorMsg}`],
      warnings: uniqueWarnings,
      durationMs: Date.now() - startedAt,
      createdAt: Date.now(),
    };

    persistSendAudit(failResult);
    return failResult;
  }
}

function persistSendAudit(result: ValidatedSmtpSendResult) {
  saveAclAudit({
    id: result.auditId,
    actionType: result.mode === 'live_send' ? 'send_live' : 'send_dry_run',
    verdict: result.verdict,
    sender: result.sender,
    recipients: result.recipients,
    smtpHost: result.smtpHost,
    smtpPort: result.smtpPort,
    attachmentCount: result.preAttachmentGate.attachments.length,
    blockedAttachmentCount: result.preAttachmentGate.blockedCount,
    summary:
      result.verdict === 'SENT'
        ? `Validated SMTP send succeeded to ${result.acceptedRecipients.length} recipient(s) (${result.smtpHost}:${result.smtpPort})`
        : result.verdict === 'VALIDATED_DRY_RUN'
        ? `SMTP dry-run validated for ${result.recipients.length} recipient(s) (${result.preAttachmentGate.attachments.length} attachment(s) cleared)`
        : `${result.verdict}: ${result.blockingReasons[0] || result.smtpResponse || 'Blocked'}`,
    details: result,
    durationMs: result.durationMs,
  });

  try {
    const isPositive = result.verdict === 'SENT' || result.verdict === 'VALIDATED_DRY_RUN';
    recordSmtpEventLog({
      eventType: result.mode === 'live_send' ? 'smtp_validated_send' : 'smtp_dry_run_validate',
      polarity: isPositive ? 'positive' : 'negative',
      testClass: isPositive ? 'positive_test' : 'negative_test',
      classification: 'Access Control & Send Validation',
      severity: isPositive ? 'Info' : result.verdict === 'SMTP_ERROR' ? 'Medium' : 'High',
      outcome: isPositive ? 'PASS' : 'FAIL',
      source: 'smtp_send_validator',
      targetHost: result.smtpHost,
      targetPort: result.smtpPort,
      domain: result.recipients[0]?.split('@')[1] || '',
      templateName: result.mode === 'live_send' ? 'Validated SMTP Send' : 'SMTP Send Protocol Dry-Run',
      expectedAction: 'ALLOW',
      actualAction: isPositive ? 'ALLOW' : 'BLOCK',
      latencyMs: result.durationMs,
      summary: `${result.verdict}: ${result.subject} (${result.preAttachmentGate.attachments.length} attachment(s))`,
      details: {
        auditId: result.auditId,
        recipients: result.recipients,
        messageId: result.messageId,
        smtpResponse: result.smtpResponse,
        blockingReasons: result.blockingReasons,
      },
    });
  } catch {
    // non-fatal
  }
}

// ============================================================================
// AUDIT HISTORY & OVERVIEW
// ============================================================================

function saveAclAudit(input: {
  id: string;
  actionType: SmtpAclAuditRecord['actionType'];
  verdict: string;
  sender: string;
  recipients: string[];
  smtpHost: string;
  smtpPort: number;
  attachmentCount: number;
  blockedAttachmentCount: number;
  summary: string;
  details: any;
  durationMs: number;
}) {
  const db = getDb();
  db.prepare(`
    INSERT INTO smtp_acl_audits (
      id, action_type, verdict, sender, recipients_json, smtp_host, smtp_port,
      attachment_count, blocked_attachment_count, summary, details_json, duration_ms, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    input.id,
    input.actionType,
    input.verdict,
    input.sender,
    JSON.stringify(input.recipients),
    input.smtpHost,
    input.smtpPort,
    input.attachmentCount,
    input.blockedAttachmentCount,
    input.summary.slice(0, 400),
    JSON.stringify(input.details),
    Math.max(0, Math.round(input.durationMs)),
    Date.now()
  );
}

function mapAuditRow(row: any): SmtpAclAuditRecord {
  let recipients: string[] = [];
  let details: any = {};
  try {
    recipients = JSON.parse(String(row.recipients_json || '[]'));
  } catch {
    recipients = [];
  }
  try {
    details = JSON.parse(String(row.details_json || '{}'));
  } catch {
    details = {};
  }
  return {
    id: String(row.id),
    actionType: row.action_type as SmtpAclAuditRecord['actionType'],
    verdict: String(row.verdict),
    sender: String(row.sender),
    recipients,
    smtpHost: String(row.smtp_host),
    smtpPort: Number(row.smtp_port || 0),
    attachmentCount: Number(row.attachment_count || 0),
    blockedAttachmentCount: Number(row.blocked_attachment_count || 0),
    summary: String(row.summary),
    details,
    durationMs: Number(row.duration_ms || 0),
    createdAt: Number(row.created_at),
  };
}

export function getSmtpAclOverview(): SmtpAclOverview {
  const db = getDb();
  const policy = getSmtpAclPolicy();
  const rules = listSmtpAclRules();
  const auditRows = db.prepare('SELECT * FROM smtp_acl_audits ORDER BY created_at DESC LIMIT 60').all();
  const recentAudits = auditRows.map(mapAuditRow);

  const totalRow: any = db.prepare('SELECT COUNT(*) as c FROM smtp_acl_audits').get();
  const verifiedRow: any = db
    .prepare("SELECT COUNT(*) as c FROM smtp_acl_audits WHERE verdict IN ('VERIFIED', 'PERMITTED', 'VALIDATED_DRY_RUN', 'SENT')")
    .get();
  const blockedRow: any = db
    .prepare("SELECT COUNT(*) as c FROM smtp_acl_audits WHERE verdict LIKE 'BLOCKED%'")
    .get();
  const preAttachBlockRow: any = db
    .prepare('SELECT COALESCE(SUM(blocked_attachment_count), 0) as c FROM smtp_acl_audits')
    .get();
  const sentRow: any = db
    .prepare("SELECT COUNT(*) as c FROM smtp_acl_audits WHERE verdict IN ('SENT', 'VALIDATED_DRY_RUN')")
    .get();

  return {
    policy,
    rules,
    recentAudits,
    stats: {
      totalRules: rules.length,
      enabledRules: rules.filter((r) => r.enabled).length,
      totalAudits: Number(totalRow?.c || 0),
      verifiedTargetsPassed: Number(verifiedRow?.c || 0),
      blockedByAclOrGate: Number(blockedRow?.c || 0),
      preAttachmentBlocks: Number(preAttachBlockRow?.c || 0),
      validatedSends: Number(sentRow?.c || 0),
    },
  };
}

export function clearSmtpAclAudits(): { deleted: number } {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_acl_audits').run();
  return { deleted: info.changes };
}
