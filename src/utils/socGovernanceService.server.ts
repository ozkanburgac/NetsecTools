import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import net from "net";
import path from "path";
import axios from "axios";
import {
  upsertIocRecordsBatch,
  type IocRecord,
} from "./iocDatabaseService.server.ts";
import { invalidateIocMatchCache } from "./syslogResponseAutomation.server.ts";

export type SocRole = "viewer" | "analyst" | "admin";
export type SocCaseStatus = "open" | "investigating" | "contained" | "closed";
export type SocCaseSeverity = "Critical" | "High" | "Medium" | "Low";
export type SocCaseNoteType = "note" | "status_change" | "containment" | "evidence";

export interface SocUserPublic {
  id: string;
  username: string;
  displayName: string;
  role: SocRole;
  createdAt: string;
  lastLoginAt: string | null;
  isEnvAdmin?: boolean;
}

export interface SocAuthStatus {
  initialized: boolean;
  envAdminConfigured: boolean;
  protectionEnabled: boolean;
  usersCount: number;
  authenticated: boolean;
  user: SocUserPublic | null;
}

export interface SocAuditLogEntry {
  id: string;
  chainSeq: number;
  prevHash: string;
  entryHash: string;
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  details: Record<string, unknown>;
  ipAddress: string;
  createdAt: string;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  totalChecked: number;
  brokenCount: number;
  genesisHash: string;
  headHash: string;
  verifiedAt: string;
  brokenEntries: Array<{
    id: string;
    chainSeq: number;
    reason: string;
  }>;
}

export type SocSlaStatus = "healthy" | "at_risk" | "breached" | "met";
export type SocCaseChecklistPhase =
  | "identification"
  | "containment"
  | "eradication"
  | "recovery"
  | "lessons_learned";
export type SocEvidenceArtifactType =
  | "pcap"
  | "log_bundle"
  | "memory_dump"
  | "file_hash"
  | "screenshot"
  | "ioc_snapshot"
  | "firewall_rule"
  | "other";
export type SocApprovalActionType = "close_critical" | "escalate_critical";
export type SocApprovalStatus = "pending" | "approved" | "rejected";

export interface SocCaseSlaSummary {
  ackTargetMinutes: number;
  resolveTargetMinutes: number;
  ackDeadlineAt: string;
  resolveDeadlineAt: string;
  ackElapsedMinutes: number;
  resolveElapsedMinutes: number;
  ackRemainingMinutes: number;
  resolveRemainingMinutes: number;
  ackStatus: SocSlaStatus;
  resolveStatus: SocSlaStatus;
  overallStatus: SocSlaStatus;
}

export interface SocCaseChecklistItem {
  id: string;
  caseId: string;
  phase: SocCaseChecklistPhase;
  title: string;
  completed: boolean;
  completedBy: string | null;
  completedAt: string | null;
  sortOrder: number;
  createdAt: string;
}

export interface SocCaseEvidenceItem {
  id: string;
  caseId: string;
  artifactType: SocEvidenceArtifactType;
  title: string;
  source: string;
  sha256: string;
  notes: string;
  collectedBy: string;
  collectedAt: string;
}

export interface SocCaseApproval {
  id: string;
  caseId: string;
  caseNumber?: string;
  caseTitle?: string;
  caseSeverity?: SocCaseSeverity;
  caseStatus?: SocCaseStatus;
  actionType: SocApprovalActionType;
  status: SocApprovalStatus;
  reason: string;
  requestedBy: string;
  requestedAt: string;
  reviewedBy: string | null;
  reviewNote: string | null;
  reviewedAt: string | null;
}

export interface SocShiftHandoff {
  id: string;
  shiftName: string;
  outgoingAnalyst: string;
  incomingAnalyst: string;
  summaryText: string;
  openCasesCount: number;
  breachedSlaCount: number;
  pendingApprovalsCount: number;
  createdAt: string;
}

export interface SocAnalystWorkload {
  analyst: string;
  openCount: number;
  investigatingCount: number;
  containedCount: number;
  closedCount: number;
  activeCount: number;
  criticalCount: number;
  breachedSlaCount: number;
  atRiskSlaCount: number;
  avgMttdMinutes: number | null;
  avgMttrMinutes: number | null;
}

export interface SocCaseNote {
  id: string;
  caseId: string;
  author: string;
  noteType: SocCaseNoteType;
  content: string;
  createdAt: string;
}

export interface SocCaseRecord {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  severity: SocCaseSeverity;
  status: SocCaseStatus;
  assignee: string;
  mitreTactic: string;
  sourceType: "alert" | "correlation" | "manual" | "ioc";
  sourceId: string | null;
  sourceIps: string[];
  affectedHosts: string[];
  tags: string[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  acknowledgedAt: string | null;
  mttdMinutes: number | null;
  closedAt: string | null;
  mttrMinutes: number | null;
  escalationLevel: number;
  escalatedAt: string | null;
  sla: SocCaseSlaSummary;
  noteCount?: number;
  checklistProgress?: { completed: number; total: number };
  evidenceCount?: number;
  pendingApprovalsCount?: number;
  notes?: SocCaseNote[];
  checklist?: SocCaseChecklistItem[];
  evidence?: SocCaseEvidenceItem[];
  approvals?: SocCaseApproval[];
}

export interface ThreatFeedDefinition {
  id: string;
  name: string;
  provider: string;
  description: string;
  url: string;
  severity: "Critical" | "High" | "Medium";
  malwareFamily: string;
  threatActor: string;
  tags: string[];
  maxIndicators: number;
}

export interface FeedSyncConfig {
  enabled: boolean;
  intervalHours: 6 | 12 | 24;
  selectedFeeds: string[];
  lastSyncedAt: string | null;
  lastSyncedCount: number;
  lastError: string | null;
}

export interface FeedSyncRunRecord {
  id: string;
  triggerType: "manual" | "scheduled";
  status: "success" | "partial" | "failed";
  feeds: Array<{
    id: string;
    name: string;
    status: "ok" | "error";
    parsedCount: number;
    importedCount: number;
    error?: string;
  }>;
  totalImported: number;
  startedAt: string;
  completedAt: string;
  durationMs: number;
}

export const OFFICIAL_THREAT_FEEDS: ThreatFeedDefinition[] = [
  {
    id: "feodo_c2",
    name: "Abuse.ch Feodo Tracker Botnet C2",
    provider: "Abuse.ch",
    description: "Active Emotet, QakBot, Pikabot, and Dridex botnet Command & Control server IPv4 addresses.",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    severity: "Critical",
    malwareFamily: "Feodo / Botnet C2",
    threatActor: "Botnet C2 Operators",
    tags: ["threat-feed", "feodo", "botnet-c2", "abuse-ch"],
    maxIndicators: 120,
  },
  {
    id: "blocklist_de",
    name: "Blocklist.de Active Attackers",
    provider: "Blocklist.de",
    description: "Live fail2ban-reported SSH, mail, FTP, and Apache brute-force attacker IPs from the last 48 hours.",
    url: "https://lists.blocklist.de/lists/all.txt",
    severity: "High",
    malwareFamily: "Brute-Force / Scanner Swarm",
    threatActor: "Automated Internet Scanners",
    tags: ["threat-feed", "blocklist-de", "brute-force", "ssh-attack"],
    maxIndicators: 120,
  },
  {
    id: "cins_army",
    name: "CINS Army Threat Intelligence",
    provider: "CINS Score",
    description: "High-confidence rogue IP addresses observed actively attacking Sentinel IPS sensors worldwide.",
    url: "https://cinsscore.com/list/ci-badguys.txt",
    severity: "High",
    malwareFamily: "Sentinel IPS Confirmed Attacker",
    threatActor: "Malicious Scanning Infrastructure",
    tags: ["threat-feed", "cins-army", "ips-blocklist"],
    maxIndicators: 120,
  },
  {
    id: "emerging_threats",
    name: "Emerging Threats Compromised IPs",
    provider: "Proofpoint ET Open",
    description: "Known compromised hosts participating in exploit delivery, C2 traffic, and credential stuffing.",
    url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    severity: "High",
    malwareFamily: "Compromised Host / Bot",
    threatActor: "Compromised Infrastructure",
    tags: ["threat-feed", "emerging-threats", "compromised-ip"],
    maxIndicators: 120,
  },
];

const ROLE_RANK: Record<SocRole, number> = {
  viewer: 1,
  analyst: 2,
  admin: 3,
};

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const FEED_CONFIG_KEY = "ioc_feed_sync_config_v1";

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "soc-governance.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS soc_users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );

  CREATE TABLE IF NOT EXISTS soc_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    is_env_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_soc_sessions_expires ON soc_sessions(expires_at);

  CREATE TABLE IF NOT EXISTS soc_audit_log (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_soc_audit_created ON soc_audit_log(created_at DESC);

  CREATE TABLE IF NOT EXISTS soc_cases (
    id TEXT PRIMARY KEY,
    case_number TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT NOT NULL DEFAULT 'Unassigned',
    mitre_tactic TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'manual',
    source_id TEXT,
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    affected_hosts_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT NOT NULL DEFAULT 'SOC Analyst',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT,
    mttr_minutes INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_soc_cases_status ON soc_cases(status);
  CREATE INDEX IF NOT EXISTS idx_soc_cases_updated ON soc_cases(updated_at DESC);

  CREATE TABLE IF NOT EXISTS soc_case_notes (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    author TEXT NOT NULL,
    note_type TEXT NOT NULL DEFAULT 'note',
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES soc_cases(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_soc_case_notes_case ON soc_case_notes(case_id, created_at ASC);

  CREATE TABLE IF NOT EXISTS soc_case_checklist (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    title TEXT NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    completed_by TEXT,
    completed_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES soc_cases(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_soc_case_checklist_case ON soc_case_checklist(case_id, sort_order ASC);

  CREATE TABLE IF NOT EXISTS soc_case_evidence (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    title TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    collected_by TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES soc_cases(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_soc_case_evidence_case ON soc_case_evidence(case_id, collected_at DESC);

  CREATE TABLE IF NOT EXISTS soc_case_approvals (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reason TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    reviewed_by TEXT,
    review_note TEXT,
    reviewed_at TEXT,
    FOREIGN KEY(case_id) REFERENCES soc_cases(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_soc_case_approvals_case ON soc_case_approvals(case_id, requested_at DESC);
  CREATE INDEX IF NOT EXISTS idx_soc_case_approvals_status ON soc_case_approvals(status, requested_at DESC);

  CREATE TABLE IF NOT EXISTS soc_shift_handoffs (
    id TEXT PRIMARY KEY,
    shift_name TEXT NOT NULL,
    outgoing_analyst TEXT NOT NULL,
    incoming_analyst TEXT NOT NULL,
    summary_text TEXT NOT NULL,
    open_cases_count INTEGER NOT NULL DEFAULT 0,
    breached_sla_count INTEGER NOT NULL DEFAULT 0,
    pending_approvals_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_soc_shift_handoffs_created ON soc_shift_handoffs(created_at DESC);

  CREATE TABLE IF NOT EXISTS soc_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS soc_feed_sync_runs (
    id TEXT PRIMARY KEY,
    trigger_type TEXT NOT NULL,
    status TEXT NOT NULL,
    feeds_json TEXT NOT NULL DEFAULT '[]',
    total_imported INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS idx_soc_feed_runs_started ON soc_feed_sync_runs(started_at DESC);
`);

const AUDIT_GENESIS_HASH = "0".repeat(64);

function computeAuditEntryHash(parts: {
  chainSeq: number;
  id: string;
  prevHash: string;
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  detailsJson: string;
  ipAddress: string;
  createdAt: string;
}): string {
  const payload = [
    String(parts.chainSeq),
    parts.id,
    parts.prevHash,
    parts.actor,
    parts.actorRole,
    parts.action,
    parts.resource,
    parts.detailsJson,
    parts.ipAddress,
    parts.createdAt,
  ].join("|");
  return crypto.createHash("sha256").update(payload).digest("hex");
}

// Safely migrate soc_audit_log for cryptographic hash chaining and backfill legacy entries
(() => {
  const cols = db.prepare("PRAGMA table_info(soc_audit_log)").all() as Array<{ name: string }>;
  const colNames = new Set(cols.map((c) => c.name));
  if (!colNames.has("chain_seq")) {
    db.exec("ALTER TABLE soc_audit_log ADD COLUMN chain_seq INTEGER NOT NULL DEFAULT 0");
  }
  if (!colNames.has("prev_hash")) {
    db.exec("ALTER TABLE soc_audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''");
  }
  if (!colNames.has("entry_hash")) {
    db.exec("ALTER TABLE soc_audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''");
  }
  db.exec("CREATE INDEX IF NOT EXISTS idx_soc_audit_chain_seq ON soc_audit_log(chain_seq DESC)");

  const unchained = db
    .prepare("SELECT COUNT(*) as c FROM soc_audit_log WHERE entry_hash = '' OR chain_seq = 0")
    .get() as { c: number };

  if (unchained.c > 0) {
    const allRows = db
      .prepare(
        `SELECT rowid, id, actor, actor_role, action, resource, details_json, ip_address, created_at
         FROM soc_audit_log
         ORDER BY created_at ASC, rowid ASC`
      )
      .all() as Array<{
      rowid: number;
      id: string;
      actor: string;
      actor_role: string;
      action: string;
      resource: string;
      details_json: string;
      ip_address: string;
      created_at: string;
    }>;

    const updateStmt = db.prepare(
      "UPDATE soc_audit_log SET chain_seq = ?, prev_hash = ?, entry_hash = ? WHERE id = ?"
    );
    const backfillTx = db.transaction(() => {
      let prevHash = AUDIT_GENESIS_HASH;
      let seq = 1;
      for (const row of allRows) {
        const entryHash = computeAuditEntryHash({
          chainSeq: seq,
          id: row.id,
          prevHash,
          actor: row.actor,
          actorRole: row.actor_role,
          action: row.action,
          resource: row.resource,
          detailsJson: row.details_json || "{}",
          ipAddress: row.ip_address || "",
          createdAt: row.created_at,
        });
        updateStmt.run(seq, prevHash, entryHash, row.id);
        prevHash = entryHash;
        seq += 1;
      }
    });
    backfillTx();
  }
})();

function sanitizeEnv(raw: string | undefined): string {
  if (!raw) return "";
  let val = raw.trim();
  while (
    val.length >= 2 &&
    ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))
  ) {
    val = val.slice(1, -1).trim();
  }
  return val;
}

function getEnvAdminPassword(): string {
  return sanitizeEnv(process.env.SOC_ADMIN_PASSWORD);
}

export function isEnvAdminPasswordConfigured(): boolean {
  return getEnvAdminPassword().length >= 8;
}

function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function hashPassword(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash: derived };
}

function verifyPassword(password: string, salt: string, expectedHex: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function timingSafeStringMatch(a: string, b: string): boolean {
  const digestA = crypto.createHash("sha256").update(a).digest();
  const digestB = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function pruneExpiredSessions(): void {
  const nowIso = new Date().toISOString();
  db.prepare("DELETE FROM soc_sessions WHERE expires_at <= ?").run(nowIso);
}

function getUsersCount(): number {
  const row = db.prepare("SELECT COUNT(*) as c FROM soc_users").get() as { c: number };
  return row.c;
}

export function isSocProtectionEnabled(): boolean {
  return isEnvAdminPasswordConfigured() || getUsersCount() > 0;
}

export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader || typeof authHeader !== "string") return null;
  const match = authHeader.match(/^Bearer\s+([a-f0-9]{32,128})$/i);
  return match ? match[1] : null;
}

export function authenticateBearerToken(authHeader: string | undefined): SocUserPublic | null {
  const token = extractBearerToken(authHeader);
  if (!token) return null;
  pruneExpiredSessions();
  const tokenHash = hashToken(token);
  const row = db
    .prepare(
      `SELECT user_id, username, display_name, role, is_env_admin, created_at
       FROM soc_sessions
       WHERE token_hash = ? AND expires_at > ?`
    )
    .get(tokenHash, new Date().toISOString()) as
    | {
        user_id: string;
        username: string;
        display_name: string;
        role: SocRole;
        is_env_admin: number;
        created_at: string;
      }
    | undefined;
  if (!row) return null;
  return {
    id: row.user_id,
    username: row.username,
    displayName: row.display_name,
    role: row.role,
    createdAt: row.created_at,
    lastLoginAt: row.created_at,
    isEnvAdmin: row.is_env_admin === 1,
  };
}

export function getSocAuthStatus(authHeader?: string): SocAuthStatus {
  const usersCount = getUsersCount();
  const envAdminConfigured = isEnvAdminPasswordConfigured();
  const initialized = usersCount > 0 || envAdminConfigured;
  const user = authenticateBearerToken(authHeader);
  return {
    initialized,
    envAdminConfigured,
    protectionEnabled: initialized,
    usersCount,
    authenticated: Boolean(user),
    user,
  };
}

function createSessionForUser(user: SocUserPublic): string {
  pruneExpiredSessions();
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(rawToken);
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_TTL_MS);
  db.prepare(
    `INSERT INTO soc_sessions (token_hash, user_id, username, display_name, role, is_env_admin, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    tokenHash,
    user.id,
    user.username,
    user.displayName,
    user.role,
    user.isEnvAdmin ? 1 : 0,
    now.toISOString(),
    expires.toISOString()
  );
  return rawToken;
}

export function bootstrapFirstAdmin(input: {
  username: string;
  displayName?: string;
  password: string;
}): { ok: boolean; statusCode?: number; error?: string; token?: string; user?: SocUserPublic } {
  const username = String(input.username || "").trim().toLowerCase();
  const displayName = String(input.displayName || username).trim().slice(0, 64) || "SOC Administrator";
  const password = String(input.password || "");

  if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
    return {
      ok: false,
      statusCode: 400,
      error: "Username must be 3-32 characters (letters, numbers, ., _, -).",
    };
  }
  if (password.length < 8 || password.length > 128) {
    return {
      ok: false,
      statusCode: 400,
      error: "Password must be between 8 and 128 characters.",
    };
  }
  if (isEnvAdminPasswordConfigured()) {
    return {
      ok: false,
      statusCode: 409,
      error: "An administrator password is already configured via SOC_ADMIN_PASSWORD. Sign in as 'admin' instead.",
    };
  }

  const tx = db.transaction(() => {
    const existingCount = getUsersCount();
    if (existingCount > 0) {
      return {
        ok: false,
        statusCode: 409,
        error: "An administrator account has already been claimed. Please sign in.",
      };
    }

    const id = `usr-${crypto.randomBytes(8).toString("hex")}`;
    const nowIso = new Date().toISOString();
    const { salt, hash } = hashPassword(password);

    db.prepare(
      `INSERT INTO soc_users (id, username, display_name, role, password_salt, password_hash, created_at, last_login_at)
       VALUES (?, ?, ?, 'admin', ?, ?, ?, ?)`
    ).run(id, username, displayName, salt, hash, nowIso, nowIso);

    const user: SocUserPublic = {
      id,
      username,
      displayName,
      role: "admin",
      createdAt: nowIso,
      lastLoginAt: nowIso,
    };
    const token = createSessionForUser(user);
    return { ok: true, token, user };
  });

  return tx();
}

export function loginSocUser(input: {
  username: string;
  password: string;
}): { ok: boolean; statusCode?: number; error?: string; token?: string; user?: SocUserPublic } {
  const username = String(input.username || "").trim().toLowerCase();
  const password = String(input.password || "");

  if (!username || !password) {
    return { ok: false, statusCode: 400, error: "Username and password are required." };
  }

  // Check SOC_ADMIN_PASSWORD override first for 'admin'
  const envPass = getEnvAdminPassword();
  if (envPass.length >= 8 && username === "admin" && timingSafeStringMatch(password, envPass)) {
    const nowIso = new Date().toISOString();
    const user: SocUserPublic = {
      id: "env-admin",
      username: "admin",
      displayName: "Environment Administrator",
      role: "admin",
      createdAt: nowIso,
      lastLoginAt: nowIso,
      isEnvAdmin: true,
    };
    const token = createSessionForUser(user);
    return { ok: true, token, user };
  }

  const row = db
    .prepare(
      `SELECT id, username, display_name, role, password_salt, password_hash, created_at
       FROM soc_users
       WHERE username = ?`
    )
    .get(username) as
    | {
        id: string;
        username: string;
        display_name: string;
        role: SocRole;
        password_salt: string;
        password_hash: string;
        created_at: string;
      }
    | undefined;

  if (!row || !verifyPassword(password, row.password_salt, row.password_hash)) {
    return { ok: false, statusCode: 401, error: "Invalid username or password." };
  }

  const nowIso = new Date().toISOString();
  db.prepare("UPDATE soc_users SET last_login_at = ? WHERE id = ?").run(nowIso, row.id);

  const user: SocUserPublic = {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    role: row.role,
    createdAt: row.created_at,
    lastLoginAt: nowIso,
  };
  const token = createSessionForUser(user);
  return { ok: true, token, user };
}

export function logoutSocToken(authHeader: string | undefined): boolean {
  const token = extractBearerToken(authHeader);
  if (!token) return false;
  const result = db.prepare("DELETE FROM soc_sessions WHERE token_hash = ?").run(hashToken(token));
  return result.changes > 0;
}

export function listSocUsers(): SocUserPublic[] {
  const rows = db
    .prepare(
      `SELECT id, username, display_name, role, created_at, last_login_at
       FROM soc_users
       ORDER BY created_at ASC`
    )
    .all() as Array<{
    id: string;
    username: string;
    display_name: string;
    role: SocRole;
    created_at: string;
    last_login_at: string | null;
  }>;

  return rows.map((r) => ({
    id: r.id,
    username: r.username,
    displayName: r.display_name,
    role: r.role,
    createdAt: r.created_at,
    lastLoginAt: r.last_login_at,
  }));
}

export function createSocUser(input: {
  username: string;
  displayName?: string;
  password: string;
  role: SocRole;
}): { ok: boolean; statusCode?: number; error?: string; user?: SocUserPublic } {
  const username = String(input.username || "").trim().toLowerCase();
  const displayName = String(input.displayName || username).trim().slice(0, 64) || username;
  const password = String(input.password || "");
  const role: SocRole =
    input.role === "admin" || input.role === "analyst" || input.role === "viewer"
      ? input.role
      : "analyst";

  if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
    return { ok: false, statusCode: 400, error: "Username must be 3-32 characters (letters, numbers, ., _, -)." };
  }
  if (password.length < 8 || password.length > 128) {
    return { ok: false, statusCode: 400, error: "Password must be 8-128 characters." };
  }

  const existing = db.prepare("SELECT id FROM soc_users WHERE username = ?").get(username);
  if (existing) {
    return { ok: false, statusCode: 409, error: `Username '${username}' already exists.` };
  }

  const id = `usr-${crypto.randomBytes(8).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const { salt, hash } = hashPassword(password);

  db.prepare(
    `INSERT INTO soc_users (id, username, display_name, role, password_salt, password_hash, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
  ).run(id, username, displayName, role, salt, hash, nowIso);

  return {
    ok: true,
    user: {
      id,
      username,
      displayName,
      role,
      createdAt: nowIso,
      lastLoginAt: null,
    },
  };
}

export function updateSocUserRole(
  userId: string,
  role: SocRole
): { ok: boolean; statusCode?: number; error?: string; user?: SocUserPublic } {
  if (role !== "admin" && role !== "analyst" && role !== "viewer") {
    return { ok: false, statusCode: 400, error: "Role must be admin, analyst, or viewer." };
  }
  const existing = db
    .prepare("SELECT id, username, display_name, role, created_at, last_login_at FROM soc_users WHERE id = ?")
    .get(userId) as
    | {
        id: string;
        username: string;
        display_name: string;
        role: SocRole;
        created_at: string;
        last_login_at: string | null;
      }
    | undefined;

  if (!existing) {
    return { ok: false, statusCode: 404, error: "User not found." };
  }

  if (existing.role === "admin" && role !== "admin" && !isEnvAdminPasswordConfigured()) {
    const adminCount = (
      db.prepare("SELECT COUNT(*) as c FROM soc_users WHERE role = 'admin'").get() as { c: number }
    ).c;
    if (adminCount <= 1) {
      return { ok: false, statusCode: 400, error: "Cannot demote the last remaining administrator." };
    }
  }

  db.prepare("UPDATE soc_users SET role = ? WHERE id = ?").run(role, userId);
  db.prepare("UPDATE soc_sessions SET role = ? WHERE user_id = ?").run(role, userId);

  return {
    ok: true,
    user: {
      id: existing.id,
      username: existing.username,
      displayName: existing.display_name,
      role,
      createdAt: existing.created_at,
      lastLoginAt: existing.last_login_at,
    },
  };
}

export function deleteSocUser(userId: string): { ok: boolean; statusCode?: number; error?: string } {
  const existing = db.prepare("SELECT id, role FROM soc_users WHERE id = ?").get(userId) as
    | { id: string; role: SocRole }
    | undefined;
  if (!existing) {
    return { ok: false, statusCode: 404, error: "User not found." };
  }
  if (existing.role === "admin" && !isEnvAdminPasswordConfigured()) {
    const adminCount = (
      db.prepare("SELECT COUNT(*) as c FROM soc_users WHERE role = 'admin'").get() as { c: number }
    ).c;
    if (adminCount <= 1) {
      return { ok: false, statusCode: 400, error: "Cannot delete the last remaining administrator." };
    }
  }
  db.prepare("DELETE FROM soc_sessions WHERE user_id = ?").run(userId);
  db.prepare("DELETE FROM soc_users WHERE id = ?").run(userId);
  return { ok: true };
}

export function checkSocAccess(
  authHeader: string | undefined,
  minRole: SocRole
): {
  allowed: boolean;
  statusCode?: number;
  error?: string;
  actor: string;
  actorRole: SocRole | "unclaimed-local";
  user: SocUserPublic | null;
} {
  if (!isSocProtectionEnabled()) {
    return {
      allowed: true,
      actor: "local-unclaimed",
      actorRole: "unclaimed-local",
      user: null,
    };
  }

  const user = authenticateBearerToken(authHeader);
  if (!user) {
    return {
      allowed: false,
      statusCode: 401,
      error: "Authentication required. Sign in with your SOC account to perform this action.",
      actor: "anonymous",
      actorRole: "viewer",
      user: null,
    };
  }

  if (ROLE_RANK[user.role] < ROLE_RANK[minRole]) {
    return {
      allowed: false,
      statusCode: 403,
      error: `Insufficient permissions. Requires '${minRole}' role (your role: '${user.role}').`,
      actor: user.username,
      actorRole: user.role,
      user,
    };
  }

  return {
    allowed: true,
    actor: user.username,
    actorRole: user.role,
    user,
  };
}

// ============================================================
// IMMUTABLE AUDIT LOG
// ============================================================

export function recordAuditEvent(input: {
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  details?: Record<string, unknown>;
  ipAddress?: string;
}): SocAuditLogEntry {
  const id = `aud-${crypto.randomBytes(8).toString("hex")}`;
  const createdAt = new Date().toISOString();
  const detailsObj = input.details || {};
  const actor = String(input.actor || "system").slice(0, 64);
  const actorRole = String(input.actorRole || "system").slice(0, 32);
  const action = String(input.action || "event").slice(0, 80);
  const resource = String(input.resource || "").slice(0, 140);
  const detailsJson = JSON.stringify(detailsObj).slice(0, 4000);
  const ipAddress = String(input.ipAddress || "").slice(0, 64);

  let chainSeq = 1;
  let prevHash = AUDIT_GENESIS_HASH;
  let entryHash = "";

  const insertTx = db.transaction(() => {
    const latest = db
      .prepare(
        `SELECT chain_seq, entry_hash
         FROM soc_audit_log
         ORDER BY chain_seq DESC, rowid DESC
         LIMIT 1`
      )
      .get() as { chain_seq: number; entry_hash: string } | undefined;

    chainSeq = latest ? Number(latest.chain_seq || 0) + 1 : 1;
    prevHash = latest && latest.entry_hash ? latest.entry_hash : AUDIT_GENESIS_HASH;
    entryHash = computeAuditEntryHash({
      chainSeq,
      id,
      prevHash,
      actor,
      actorRole,
      action,
      resource,
      detailsJson,
      ipAddress,
      createdAt,
    });

    db.prepare(
      `INSERT INTO soc_audit_log (
        id, chain_seq, prev_hash, entry_hash, actor, actor_role, action, resource, details_json, ip_address, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, chainSeq, prevHash, entryHash, actor, actorRole, action, resource, detailsJson, ipAddress, createdAt);
  });
  insertTx();

  return {
    id,
    chainSeq,
    prevHash,
    entryHash,
    actor,
    actorRole,
    action,
    resource,
    details: detailsObj,
    ipAddress,
    createdAt,
  };
}

export function listAuditLogs(options?: {
  limit?: number;
  action?: string;
  actor?: string;
  search?: string;
}): { entries: SocAuditLogEntry[]; total: number; headHash: string } {
  const limit = Math.max(1, Math.min(500, Number(options?.limit) || 150));
  const clauses: string[] = [];
  const params: unknown[] = [];

  if (options?.action && options.action !== "all") {
    clauses.push("action = ?");
    params.push(options.action);
  }
  if (options?.actor && options.actor.trim()) {
    clauses.push("LOWER(actor) LIKE ?");
    params.push(`%${options.actor.trim().toLowerCase()}%`);
  }
  if (options?.search && options.search.trim()) {
    const q = `%${options.search.trim().toLowerCase()}%`;
    clauses.push(
      "(LOWER(actor) LIKE ? OR LOWER(action) LIKE ? OR LOWER(resource) LIKE ? OR LOWER(details_json) LIKE ? OR LOWER(entry_hash) LIKE ?)"
    );
    params.push(q, q, q, q, q);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const totalRow = db.prepare(`SELECT COUNT(*) as c FROM soc_audit_log ${whereSql}`).get(...params) as { c: number };
  const headRow = db
    .prepare("SELECT entry_hash FROM soc_audit_log ORDER BY chain_seq DESC, rowid DESC LIMIT 1")
    .get() as { entry_hash: string } | undefined;

  const rows = db
    .prepare(
      `SELECT id, chain_seq, prev_hash, entry_hash, actor, actor_role, action, resource, details_json, ip_address, created_at
       FROM soc_audit_log ${whereSql}
       ORDER BY chain_seq DESC, created_at DESC
       LIMIT ?`
    )
    .all(...params, limit) as Array<{
    id: string;
    chain_seq: number;
    prev_hash: string;
    entry_hash: string;
    actor: string;
    actor_role: string;
    action: string;
    resource: string;
    details_json: string;
    ip_address: string;
    created_at: string;
  }>;

  const entries: SocAuditLogEntry[] = rows.map((r) => {
    let details: Record<string, unknown> = {};
    try {
      details = JSON.parse(r.details_json || "{}");
    } catch {
      details = {};
    }
    return {
      id: r.id,
      chainSeq: Number(r.chain_seq || 0),
      prevHash: r.prev_hash || AUDIT_GENESIS_HASH,
      entryHash: r.entry_hash || "",
      actor: r.actor,
      actorRole: r.actor_role,
      action: r.action,
      resource: r.resource,
      details,
      ipAddress: r.ip_address,
      createdAt: r.created_at,
    };
  });

  return {
    entries,
    total: totalRow.c,
    headHash: headRow?.entry_hash || AUDIT_GENESIS_HASH,
  };
}

export function verifyAuditLogIntegrity(): AuditChainVerificationResult {
  const rows = db
    .prepare(
      `SELECT id, chain_seq, prev_hash, entry_hash, actor, actor_role, action, resource, details_json, ip_address, created_at
       FROM soc_audit_log
       ORDER BY chain_seq ASC, rowid ASC`
    )
    .all() as Array<{
    id: string;
    chain_seq: number;
    prev_hash: string;
    entry_hash: string;
    actor: string;
    actor_role: string;
    action: string;
    resource: string;
    details_json: string;
    ip_address: string;
    created_at: string;
  }>;

  const brokenEntries: Array<{ id: string; chainSeq: number; reason: string }> = [];
  let expectedPrevHash = AUDIT_GENESIS_HASH;
  let expectedSeq = 1;
  let headHash = AUDIT_GENESIS_HASH;

  for (const row of rows) {
    const seq = Number(row.chain_seq || 0);
    if (seq !== expectedSeq) {
      brokenEntries.push({
        id: row.id,
        chainSeq: seq,
        reason: `Sequence gap detected: expected #${expectedSeq}, found #${seq}`,
      });
    }
    if (row.prev_hash !== expectedPrevHash) {
      brokenEntries.push({
        id: row.id,
        chainSeq: seq,
        reason: "Previous hash link mismatch (possible insertion or deletion)",
      });
    }
    const recomputed = computeAuditEntryHash({
      chainSeq: seq,
      id: row.id,
      prevHash: row.prev_hash,
      actor: row.actor,
      actorRole: row.actor_role,
      action: row.action,
      resource: row.resource,
      detailsJson: row.details_json || "{}",
      ipAddress: row.ip_address || "",
      createdAt: row.created_at,
    });
    if (recomputed !== row.entry_hash) {
      brokenEntries.push({
        id: row.id,
        chainSeq: seq,
        reason: "SHA-256 payload digest mismatch (entry content modified)",
      });
    }
    expectedPrevHash = row.entry_hash || recomputed;
    headHash = row.entry_hash || recomputed;
    expectedSeq = seq + 1;
  }

  return {
    valid: brokenEntries.length === 0,
    totalChecked: rows.length,
    brokenCount: brokenEntries.length,
    genesisHash: AUDIT_GENESIS_HASH,
    headHash,
    verifiedAt: new Date().toISOString(),
    brokenEntries: brokenEntries.slice(0, 25),
  };
}

// ============================================================
// SOC INCIDENT CASE MANAGER — SLA, CHECKLISTS, EVIDENCE, GOVERNANCE
// ============================================================

// Safe idempotent column migrations for existing SQLite databases
(function ensureSocCaseSlaColumns() {
  const existingCols = new Set(
    (db.prepare("PRAGMA table_info(soc_cases)").all() as Array<{ name: string }>).map((c) => c.name)
  );
  const migrations: Array<[string, string]> = [
    ["acknowledged_at", "ALTER TABLE soc_cases ADD COLUMN acknowledged_at TEXT"],
    ["mttd_minutes", "ALTER TABLE soc_cases ADD COLUMN mttd_minutes INTEGER"],
    ["escalation_level", "ALTER TABLE soc_cases ADD COLUMN escalation_level INTEGER NOT NULL DEFAULT 0"],
    ["escalated_at", "ALTER TABLE soc_cases ADD COLUMN escalated_at TEXT"],
    ["sla_ack_target_minutes", "ALTER TABLE soc_cases ADD COLUMN sla_ack_target_minutes INTEGER"],
    ["sla_resolve_target_minutes", "ALTER TABLE soc_cases ADD COLUMN sla_resolve_target_minutes INTEGER"],
  ];
  for (const [col, sql] of migrations) {
    if (!existingCols.has(col)) {
      db.exec(sql);
    }
  }
})();

export const SLA_POLICY_MINUTES: Record<SocCaseSeverity, { ack: number; resolve: number }> = {
  Critical: { ack: 15, resolve: 240 },
  High: { ack: 30, resolve: 480 },
  Medium: { ack: 120, resolve: 1440 },
  Low: { ack: 480, resolve: 4320 },
};

const DEFAULT_IR_CHECKLIST_TEMPLATE: Array<{ phase: SocCaseChecklistPhase; title: string }> = [
  {
    phase: "identification",
    title: "Validate alert fidelity, correlate source IPs, and confirm scope of affected hosts",
  },
  {
    phase: "identification",
    title: "Cross-check local IOC database and SIEM logs for lateral movement or prior access",
  },
  {
    phase: "containment",
    title: "Isolate impacted endpoint/account or deploy perimeter firewall block commands",
  },
  {
    phase: "eradication",
    title: "Remove malicious persistence, revoke compromised credentials, and patch exposed service",
  },
  {
    phase: "recovery",
    title: "Verify clean baseline telemetry and return affected assets to production monitoring",
  },
  {
    phase: "lessons_learned",
    title: "Document root cause, update SIEM/SOAR detection rules, and archive signed audit package",
  },
];

export function computeCaseSla(row: {
  severity: SocCaseSeverity;
  status: SocCaseStatus;
  created_at: string;
  acknowledged_at?: string | null;
  closed_at?: string | null;
  sla_ack_target_minutes?: number | null;
  sla_resolve_target_minutes?: number | null;
}): SocCaseSlaSummary {
  const policy = SLA_POLICY_MINUTES[row.severity] || SLA_POLICY_MINUTES.High;
  const ackTargetMinutes =
    typeof row.sla_ack_target_minutes === "number" && row.sla_ack_target_minutes > 0
      ? row.sla_ack_target_minutes
      : policy.ack;
  const resolveTargetMinutes =
    typeof row.sla_resolve_target_minutes === "number" && row.sla_resolve_target_minutes > 0
      ? row.sla_resolve_target_minutes
      : policy.resolve;

  const createdMs = new Date(row.created_at).getTime();
  const nowMs = Date.now();
  const ackDeadlineMs = createdMs + ackTargetMinutes * 60_000;
  const resolveDeadlineMs = createdMs + resolveTargetMinutes * 60_000;

  // Acknowledge SLA (MTTD)
  const effectiveAckMs = row.acknowledged_at
    ? new Date(row.acknowledged_at).getTime()
    : row.status !== "open"
    ? (row.closed_at ? new Date(row.closed_at).getTime() : nowMs)
    : null;

  const ackElapsedMinutes = Math.max(
    0,
    Math.round(((effectiveAckMs ?? nowMs) - createdMs) / 60_000)
  );
  const ackRemainingMinutes = Math.round((ackDeadlineMs - (effectiveAckMs ?? nowMs)) / 60_000);

  let ackStatus: SocSlaStatus;
  if (effectiveAckMs !== null) {
    ackStatus = effectiveAckMs <= ackDeadlineMs ? "met" : "breached";
  } else if (ackRemainingMinutes <= 0) {
    ackStatus = "breached";
  } else if (ackRemainingMinutes <= Math.max(5, Math.round(ackTargetMinutes * 0.25))) {
    ackStatus = "at_risk";
  } else {
    ackStatus = "healthy";
  }

  // Resolution SLA (MTTR)
  const effectiveResolveMs = row.closed_at ? new Date(row.closed_at).getTime() : null;
  const resolveElapsedMinutes = Math.max(
    0,
    Math.round(((effectiveResolveMs ?? nowMs) - createdMs) / 60_000)
  );
  const resolveRemainingMinutes = Math.round(
    (resolveDeadlineMs - (effectiveResolveMs ?? nowMs)) / 60_000
  );

  let resolveStatus: SocSlaStatus;
  if (effectiveResolveMs !== null) {
    resolveStatus = effectiveResolveMs <= resolveDeadlineMs ? "met" : "breached";
  } else if (resolveRemainingMinutes <= 0) {
    resolveStatus = "breached";
  } else if (resolveRemainingMinutes <= Math.max(15, Math.round(resolveTargetMinutes * 0.25))) {
    resolveStatus = "at_risk";
  } else {
    resolveStatus = "healthy";
  }

  let overallStatus: SocSlaStatus = "healthy";
  if (ackStatus === "breached" || resolveStatus === "breached") {
    overallStatus = "breached";
  } else if (ackStatus === "at_risk" || resolveStatus === "at_risk") {
    overallStatus = "at_risk";
  } else if (row.status === "closed" && resolveStatus === "met") {
    overallStatus = "met";
  }

  return {
    ackTargetMinutes,
    resolveTargetMinutes,
    ackDeadlineAt: new Date(ackDeadlineMs).toISOString(),
    resolveDeadlineAt: new Date(resolveDeadlineMs).toISOString(),
    ackElapsedMinutes,
    resolveElapsedMinutes,
    ackRemainingMinutes,
    resolveRemainingMinutes,
    ackStatus,
    resolveStatus,
    overallStatus,
  };
}

function seedDefaultChecklistForCase(caseId: string, nowIso: string): void {
  const existingCount = db
    .prepare("SELECT COUNT(*) as c FROM soc_case_checklist WHERE case_id = ?")
    .get(caseId) as { c: number };
  if (existingCount.c > 0) return;

  const insertStmt = db.prepare(
    `INSERT INTO soc_case_checklist (id, case_id, phase, title, completed, completed_by, completed_at, sort_order, created_at)
     VALUES (?, ?, ?, ?, 0, NULL, NULL, ?, ?)`
  );
  DEFAULT_IR_CHECKLIST_TEMPLATE.forEach((step, idx) => {
    insertStmt.run(
      `chk-${crypto.randomBytes(6).toString("hex")}`,
      caseId,
      step.phase,
      step.title,
      idx + 1,
      nowIso
    );
  });
}

function mapCaseRow(row: any): SocCaseRecord {
  const safeParseArray = (raw: string | null | undefined): string[] => {
    try {
      const parsed = JSON.parse(raw || "[]");
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  };
  const sla = computeCaseSla({
    severity: row.severity,
    status: row.status,
    created_at: row.created_at,
    acknowledged_at: row.acknowledged_at,
    closed_at: row.closed_at,
    sla_ack_target_minutes: row.sla_ack_target_minutes,
    sla_resolve_target_minutes: row.sla_resolve_target_minutes,
  });

  const checklistTotal = typeof row.checklist_total === "number" ? row.checklist_total : undefined;
  const checklistDone = typeof row.checklist_done === "number" ? row.checklist_done : undefined;

  return {
    id: row.id,
    caseNumber: row.case_number,
    title: row.title,
    description: row.description || "",
    severity: row.severity,
    status: row.status,
    assignee: row.assignee || "Unassigned",
    mitreTactic: row.mitre_tactic || "",
    sourceType: row.source_type || "manual",
    sourceId: row.source_id || null,
    sourceIps: safeParseArray(row.source_ips_json),
    affectedHosts: safeParseArray(row.affected_hosts_json),
    tags: safeParseArray(row.tags_json),
    createdBy: row.created_by || "SOC Analyst",
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    acknowledgedAt: row.acknowledged_at || null,
    mttdMinutes: typeof row.mttd_minutes === "number" ? row.mttd_minutes : null,
    closedAt: row.closed_at || null,
    mttrMinutes: typeof row.mttr_minutes === "number" ? row.mttr_minutes : null,
    escalationLevel: typeof row.escalation_level === "number" ? row.escalation_level : 0,
    escalatedAt: row.escalated_at || null,
    sla,
    noteCount: typeof row.note_count === "number" ? row.note_count : undefined,
    checklistProgress:
      checklistTotal !== undefined && checklistDone !== undefined
        ? { completed: checklistDone, total: checklistTotal }
        : undefined,
    evidenceCount: typeof row.evidence_count === "number" ? row.evidence_count : undefined,
    pendingApprovalsCount:
      typeof row.pending_approvals_count === "number" ? row.pending_approvals_count : undefined,
  };
}

function generateCaseNumber(): string {
  const year = new Date().getUTCFullYear();
  const countRow = db.prepare("SELECT COUNT(*) as c FROM soc_cases").get() as { c: number };
  const seq = String(countRow.c + 1).padStart(4, "0");
  const suffix = crypto.randomBytes(2).toString("hex").toUpperCase();
  return `INC-${year}-${seq}-${suffix}`;
}

export function listSocCases(filters?: {
  status?: string;
  severity?: string;
  search?: string;
}): {
  cases: SocCaseRecord[];
  stats: {
    total: number;
    open: number;
    investigating: number;
    contained: number;
    closed: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    slaBreachedCount: number;
    slaAtRiskCount: number;
    pendingApprovalsCount: number;
  };
} {
  const clauses: string[] = [];
  const params: unknown[] = [];

  if (filters?.status && filters.status !== "all") {
    clauses.push("c.status = ?");
    params.push(filters.status);
  }
  if (filters?.severity && filters.severity !== "all") {
    clauses.push("c.severity = ?");
    params.push(filters.severity);
  }
  if (filters?.search && filters.search.trim()) {
    const q = `%${filters.search.trim().toLowerCase()}%`;
    clauses.push(
      "(LOWER(c.case_number) LIKE ? OR LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ? OR LOWER(c.assignee) LIKE ? OR LOWER(c.source_ips_json) LIKE ? OR LOWER(c.affected_hosts_json) LIKE ?)"
    );
    params.push(q, q, q, q, q, q);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = db
    .prepare(
      `SELECT c.*,
              (SELECT COUNT(*) FROM soc_case_notes n WHERE n.case_id = c.id) as note_count,
              (SELECT COUNT(*) FROM soc_case_checklist ch WHERE ch.case_id = c.id) as checklist_total,
              (SELECT COUNT(*) FROM soc_case_checklist ch WHERE ch.case_id = c.id AND ch.completed = 1) as checklist_done,
              (SELECT COUNT(*) FROM soc_case_evidence ev WHERE ev.case_id = c.id) as evidence_count,
              (SELECT COUNT(*) FROM soc_case_approvals ap WHERE ap.case_id = c.id AND ap.status = 'pending') as pending_approvals_count
       FROM soc_cases c
       ${whereSql}
       ORDER BY
         CASE c.status WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 WHEN 'contained' THEN 3 ELSE 4 END,
         CASE c.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
         c.updated_at DESC
       LIMIT 250`
    )
    .all(...params);

  const allStatsRows = db
    .prepare(
      `SELECT status, severity, created_at, acknowledged_at, closed_at, mttd_minutes, mttr_minutes,
              sla_ack_target_minutes, sla_resolve_target_minutes
       FROM soc_cases`
    )
    .all() as Array<{
    status: SocCaseStatus;
    severity: SocCaseSeverity;
    created_at: string;
    acknowledged_at: string | null;
    closed_at: string | null;
    mttd_minutes: number | null;
    mttr_minutes: number | null;
    sla_ack_target_minutes: number | null;
    sla_resolve_target_minutes: number | null;
  }>;

  let open = 0;
  let investigating = 0;
  let contained = 0;
  let closed = 0;
  let slaBreachedCount = 0;
  let slaAtRiskCount = 0;
  const mttds: number[] = [];
  const mttrs: number[] = [];

  for (const r of allStatsRows) {
    if (r.status === "open") open++;
    else if (r.status === "investigating") investigating++;
    else if (r.status === "contained") contained++;
    else if (r.status === "closed") closed++;
    if (typeof r.mttd_minutes === "number" && r.mttd_minutes >= 0) {
      mttds.push(r.mttd_minutes);
    }
    if (typeof r.mttr_minutes === "number" && r.mttr_minutes >= 0) {
      mttrs.push(r.mttr_minutes);
    }
    if (r.status !== "closed") {
      const sla = computeCaseSla(r);
      if (sla.overallStatus === "breached") slaBreachedCount++;
      else if (sla.overallStatus === "at_risk") slaAtRiskCount++;
    }
  }

  const pendingApprovalsRow = db
    .prepare("SELECT COUNT(*) as c FROM soc_case_approvals WHERE status = 'pending'")
    .get() as { c: number };

  const avgMttdMinutes =
    mttds.length > 0 ? Math.round(mttds.reduce((acc, v) => acc + v, 0) / mttds.length) : null;
  const avgMttrMinutes =
    mttrs.length > 0 ? Math.round(mttrs.reduce((acc, v) => acc + v, 0) / mttrs.length) : null;

  return {
    cases: rows.map(mapCaseRow),
    stats: {
      total: allStatsRows.length,
      open,
      investigating,
      contained,
      closed,
      avgMttdMinutes,
      avgMttrMinutes,
      slaBreachedCount,
      slaAtRiskCount,
      pendingApprovalsCount: pendingApprovalsRow.c,
    },
  };
}

export function getSocCaseById(caseId: string): SocCaseRecord | null {
  const row = db.prepare("SELECT * FROM soc_cases WHERE id = ?").get(caseId) as any;
  if (!row) return null;

  // Lazily seed default NIST IR checklist for legacy cases
  seedDefaultChecklistForCase(caseId, row.created_at || new Date().toISOString());

  const notesRows = db
    .prepare(
      `SELECT id, case_id, author, note_type, content, created_at
       FROM soc_case_notes
       WHERE case_id = ?
       ORDER BY created_at ASC`
    )
    .all(caseId) as Array<{
    id: string;
    case_id: string;
    author: string;
    note_type: SocCaseNoteType;
    content: string;
    created_at: string;
  }>;

  const checklistRows = db
    .prepare(
      `SELECT id, case_id, phase, title, completed, completed_by, completed_at, sort_order, created_at
       FROM soc_case_checklist
       WHERE case_id = ?
       ORDER BY sort_order ASC, created_at ASC`
    )
    .all(caseId) as Array<{
    id: string;
    case_id: string;
    phase: SocCaseChecklistPhase;
    title: string;
    completed: number;
    completed_by: string | null;
    completed_at: string | null;
    sort_order: number;
    created_at: string;
  }>;

  const evidenceRows = db
    .prepare(
      `SELECT id, case_id, artifact_type, title, source, sha256, notes, collected_by, collected_at
       FROM soc_case_evidence
       WHERE case_id = ?
       ORDER BY collected_at DESC`
    )
    .all(caseId) as Array<{
    id: string;
    case_id: string;
    artifact_type: SocEvidenceArtifactType;
    title: string;
    source: string;
    sha256: string;
    notes: string;
    collected_by: string;
    collected_at: string;
  }>;

  const approvalRows = db
    .prepare(
      `SELECT id, case_id, action_type, status, reason, requested_by, requested_at, reviewed_by, review_note, reviewed_at
       FROM soc_case_approvals
       WHERE case_id = ?
       ORDER BY requested_at DESC`
    )
    .all(caseId) as Array<{
    id: string;
    case_id: string;
    action_type: SocApprovalActionType;
    status: SocApprovalStatus;
    reason: string;
    requested_by: string;
    requested_at: string;
    reviewed_by: string | null;
    review_note: string | null;
    reviewed_at: string | null;
  }>;

  const mapped = mapCaseRow(row);
  mapped.notes = notesRows.map((n) => ({
    id: n.id,
    caseId: n.case_id,
    author: n.author,
    noteType: n.note_type,
    content: n.content,
    createdAt: n.created_at,
  }));
  mapped.noteCount = mapped.notes.length;

  mapped.checklist = checklistRows.map((ch) => ({
    id: ch.id,
    caseId: ch.case_id,
    phase: ch.phase,
    title: ch.title,
    completed: ch.completed === 1,
    completedBy: ch.completed_by,
    completedAt: ch.completed_at,
    sortOrder: ch.sort_order,
    createdAt: ch.created_at,
  }));
  mapped.checklistProgress = {
    completed: mapped.checklist.filter((i) => i.completed).length,
    total: mapped.checklist.length,
  };

  mapped.evidence = evidenceRows.map((ev) => ({
    id: ev.id,
    caseId: ev.case_id,
    artifactType: ev.artifact_type,
    title: ev.title,
    source: ev.source,
    sha256: ev.sha256,
    notes: ev.notes,
    collectedBy: ev.collected_by,
    collectedAt: ev.collected_at,
  }));
  mapped.evidenceCount = mapped.evidence.length;

  mapped.approvals = approvalRows.map((ap) => ({
    id: ap.id,
    caseId: ap.case_id,
    actionType: ap.action_type,
    status: ap.status,
    reason: ap.reason,
    requestedBy: ap.requested_by,
    requestedAt: ap.requested_at,
    reviewedBy: ap.reviewed_by,
    reviewNote: ap.review_note,
    reviewedAt: ap.reviewed_at,
  }));
  mapped.pendingApprovalsCount = mapped.approvals.filter((a) => a.status === "pending").length;

  return mapped;
}

export function createSocCase(input: {
  title: string;
  description?: string;
  severity?: SocCaseSeverity;
  assignee?: string;
  mitreTactic?: string;
  sourceType?: "alert" | "correlation" | "manual" | "ioc";
  sourceId?: string | null;
  sourceIps?: string[];
  affectedHosts?: string[];
  tags?: string[];
  createdBy?: string;
  initialNote?: string;
}): { ok: boolean; error?: string; caseRecord?: SocCaseRecord } {
  const title = String(input.title || "").trim().slice(0, 180);
  if (!title) {
    return { ok: false, error: "Case title is required." };
  }

  const severity: SocCaseSeverity =
    input.severity === "Critical" ||
    input.severity === "High" ||
    input.severity === "Medium" ||
    input.severity === "Low"
      ? input.severity
      : "High";

  const sourceType =
    input.sourceType === "alert" ||
    input.sourceType === "correlation" ||
    input.sourceType === "ioc" ||
    input.sourceType === "manual"
      ? input.sourceType
      : "manual";

  const cleanList = (arr?: string[]) =>
    Array.from(
      new Set(
        (Array.isArray(arr) ? arr : [])
          .map((s) => String(s || "").trim())
          .filter(Boolean)
          .slice(0, 25)
      )
    );

  const id = `case-${crypto.randomBytes(8).toString("hex")}`;
  const caseNumber = generateCaseNumber();
  const nowIso = new Date().toISOString();
  const createdBy = String(input.createdBy || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";
  const slaPolicy = SLA_POLICY_MINUTES[severity];

  db.prepare(
    `INSERT INTO soc_cases (
      id, case_number, title, description, severity, status, assignee,
      mitre_tactic, source_type, source_id, source_ips_json, affected_hosts_json,
      tags_json, created_by, created_at, updated_at, acknowledged_at, mttd_minutes,
      closed_at, mttr_minutes, escalation_level, escalated_at,
      sla_ack_target_minutes, sla_resolve_target_minutes
    ) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, 0, NULL, ?, ?)`
  ).run(
    id,
    caseNumber,
    title,
    String(input.description || "").trim().slice(0, 4000),
    severity,
    String(input.assignee || "Unassigned").trim().slice(0, 64) || "Unassigned",
    String(input.mitreTactic || "").trim().slice(0, 100),
    sourceType,
    input.sourceId ? String(input.sourceId).slice(0, 100) : null,
    JSON.stringify(cleanList(input.sourceIps)),
    JSON.stringify(cleanList(input.affectedHosts)),
    JSON.stringify(cleanList(input.tags)),
    createdBy,
    nowIso,
    nowIso,
    slaPolicy.ack,
    slaPolicy.resolve
  );

  seedDefaultChecklistForCase(id, nowIso);

  const noteContent =
    String(input.initialNote || "").trim() ||
    `Case ${caseNumber} opened from ${sourceType} source by ${createdBy}. SLA policy: MTTD ${slaPolicy.ack}m / MTTR ${slaPolicy.resolve}m.`;
  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'status_change', ?, ?)`
  ).run(`note-${crypto.randomBytes(6).toString("hex")}`, id, createdBy, noteContent.slice(0, 2000), nowIso);

  const created = getSocCaseById(id);
  return { ok: true, caseRecord: created || undefined };
}

export function acknowledgeSocCase(
  caseId: string,
  actor: string
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
  const existing = getSocCaseById(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }
  const nowIso = new Date().toISOString();
  const actorName = String(actor || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";

  let acknowledgedAt = existing.acknowledgedAt;
  let mttdMinutes = existing.mttdMinutes;
  if (!acknowledgedAt) {
    acknowledgedAt = nowIso;
    const diffMs = Math.max(0, new Date(nowIso).getTime() - new Date(existing.createdAt).getTime());
    mttdMinutes = Math.max(1, Math.round(diffMs / 60_000));
  }
  const nextStatus: SocCaseStatus = existing.status === "open" ? "investigating" : existing.status;

  db.prepare(
    `UPDATE soc_cases
     SET acknowledged_at = ?, mttd_minutes = ?, status = ?, updated_at = ?
     WHERE id = ?`
  ).run(acknowledgedAt, mttdMinutes, nextStatus, nowIso, caseId);

  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'status_change', ?, ?)`
  ).run(
    `note-${crypto.randomBytes(6).toString("hex")}`,
    caseId,
    actorName,
    `Incident acknowledged by ${actorName} (MTTD: ${mttdMinutes}m). Status set to ${nextStatus.toUpperCase()}.`,
    nowIso
  );

  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

export function updateSocCase(
  caseId: string,
  updates: {
    title?: string;
    description?: string;
    severity?: SocCaseSeverity;
    status?: SocCaseStatus;
    assignee?: string;
    mitreTactic?: string;
    sourceIps?: string[];
    affectedHosts?: string[];
    tags?: string[];
    updatedBy?: string;
    bypassApprovalGate?: boolean;
  }
): {
  ok: boolean;
  statusCode?: number;
  approvalRequired?: boolean;
  error?: string;
  caseRecord?: SocCaseRecord;
} {
  const existing = getSocCaseById(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }

  const nextTitle =
    updates.title !== undefined ? String(updates.title).trim().slice(0, 180) || existing.title : existing.title;
  const nextDescription =
    updates.description !== undefined ? String(updates.description).trim().slice(0, 4000) : existing.description;
  const nextSeverity: SocCaseSeverity =
    updates.severity === "Critical" ||
    updates.severity === "High" ||
    updates.severity === "Medium" ||
    updates.severity === "Low"
      ? updates.severity
      : existing.severity;
  const nextStatus: SocCaseStatus =
    updates.status === "open" ||
    updates.status === "investigating" ||
    updates.status === "contained" ||
    updates.status === "closed"
      ? updates.status
      : existing.status;

  // Enforce Critical Incident Closure Governance Gate
  if (
    !updates.bypassApprovalGate &&
    existing.severity === "Critical" &&
    nextStatus === "closed" &&
    existing.status !== "closed"
  ) {
    const approvedRow = db
      .prepare(
        `SELECT id FROM soc_case_approvals
         WHERE case_id = ? AND action_type = 'close_critical' AND status = 'approved'
         LIMIT 1`
      )
      .get(caseId) as { id: string } | undefined;

    if (!approvedRow) {
      return {
        ok: false,
        statusCode: 409,
        approvalRequired: true,
        error:
          "Governance policy requires an approved Critical Closure sign-off before closing this Critical incident.",
      };
    }
  }

  const nextAssignee =
    updates.assignee !== undefined
      ? String(updates.assignee).trim().slice(0, 64) || "Unassigned"
      : existing.assignee;
  const nextMitre =
    updates.mitreTactic !== undefined ? String(updates.mitreTactic).trim().slice(0, 100) : existing.mitreTactic;
  const nextSourceIps = Array.isArray(updates.sourceIps)
    ? Array.from(new Set(updates.sourceIps.map((s) => String(s).trim()).filter(Boolean).slice(0, 25)))
    : existing.sourceIps;
  const nextAffectedHosts = Array.isArray(updates.affectedHosts)
    ? Array.from(new Set(updates.affectedHosts.map((s) => String(s).trim()).filter(Boolean).slice(0, 25)))
    : existing.affectedHosts;
  const nextTags = Array.isArray(updates.tags)
    ? Array.from(new Set(updates.tags.map((s) => String(s).trim()).filter(Boolean).slice(0, 25)))
    : existing.tags;

  const nowIso = new Date().toISOString();
  let acknowledgedAt = existing.acknowledgedAt;
  let mttdMinutes = existing.mttdMinutes;
  let closedAt = existing.closedAt;
  let mttrMinutes = existing.mttrMinutes;

  // Auto-record MTTD when transitioning out of 'open'
  if (nextStatus !== "open" && !acknowledgedAt) {
    acknowledgedAt = nowIso;
    const diffMs = Math.max(0, new Date(nowIso).getTime() - new Date(existing.createdAt).getTime());
    mttdMinutes = Math.max(1, Math.round(diffMs / 60_000));
  }

  if (nextStatus === "closed" && existing.status !== "closed") {
    closedAt = nowIso;
    const diffMs = Math.max(0, new Date(nowIso).getTime() - new Date(existing.createdAt).getTime());
    mttrMinutes = Math.max(1, Math.round(diffMs / 60_000));
  } else if (nextStatus !== "closed" && existing.status === "closed") {
    closedAt = null;
    mttrMinutes = null;
  }

  const nextPolicy = SLA_POLICY_MINUTES[nextSeverity];

  db.prepare(
    `UPDATE soc_cases
     SET title = ?, description = ?, severity = ?, status = ?, assignee = ?, mitre_tactic = ?,
         source_ips_json = ?, affected_hosts_json = ?, tags_json = ?,
         updated_at = ?, acknowledged_at = ?, mttd_minutes = ?,
         closed_at = ?, mttr_minutes = ?,
         sla_ack_target_minutes = ?, sla_resolve_target_minutes = ?
     WHERE id = ?`
  ).run(
    nextTitle,
    nextDescription,
    nextSeverity,
    nextStatus,
    nextAssignee,
    nextMitre,
    JSON.stringify(nextSourceIps),
    JSON.stringify(nextAffectedHosts),
    JSON.stringify(nextTags),
    nowIso,
    acknowledgedAt,
    mttdMinutes,
    closedAt,
    mttrMinutes,
    nextPolicy.ack,
    nextPolicy.resolve,
    caseId
  );

  if (nextStatus !== existing.status || nextAssignee !== existing.assignee || nextSeverity !== existing.severity) {
    const changes: string[] = [];
    if (nextStatus !== existing.status) {
      changes.push(`Status changed from ${existing.status.toUpperCase()} to ${nextStatus.toUpperCase()}`);
    }
    if (nextSeverity !== existing.severity) {
      changes.push(`Severity changed from ${existing.severity} to ${nextSeverity}`);
    }
    if (nextAssignee !== existing.assignee) {
      changes.push(`Assignee updated to ${nextAssignee}`);
    }
    db.prepare(
      `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
       VALUES (?, ?, ?, 'status_change', ?, ?)`
    ).run(
      `note-${crypto.randomBytes(6).toString("hex")}`,
      caseId,
      String(updates.updatedBy || "SOC Analyst").slice(0, 64),
      changes.join(" · "),
      nowIso
    );
  }

  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

export function addSocCaseNote(
  caseId: string,
  input: { author: string; content: string; noteType?: SocCaseNoteType }
): { ok: boolean; statusCode?: number; error?: string; note?: SocCaseNote; caseRecord?: SocCaseRecord } {
  const existing = getSocCaseById(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }
  const content = String(input.content || "").trim().slice(0, 3000);
  if (!content) {
    return { ok: false, statusCode: 400, error: "Note content cannot be empty." };
  }
  const noteType: SocCaseNoteType =
    input.noteType === "containment" ||
    input.noteType === "evidence" ||
    input.noteType === "status_change" ||
    input.noteType === "note"
      ? input.noteType
      : "note";

  const id = `note-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const author = String(input.author || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";

  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(id, caseId, author, noteType, content, nowIso);

  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);

  return {
    ok: true,
    note: { id, caseId, author, noteType, content, createdAt: nowIso },
    caseRecord: getSocCaseById(caseId) || undefined,
  };
}

export function deleteSocCase(caseId: string): boolean {
  const res = db.prepare("DELETE FROM soc_cases WHERE id = ?").run(caseId);
  return res.changes > 0;
}

// ---------- IR RESPONSE CHECKLISTS ----------

const VALID_CHECKLIST_PHASES = new Set<SocCaseChecklistPhase>([
  "identification",
  "containment",
  "eradication",
  "recovery",
  "lessons_learned",
]);

export function addSocCaseChecklistItem(
  caseId: string,
  input: { phase?: string; title: string }
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
  const existing = db.prepare("SELECT id FROM soc_cases WHERE id = ?").get(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }
  const title = String(input.title || "").trim().slice(0, 260);
  if (!title) {
    return { ok: false, statusCode: 400, error: "Checklist step title is required." };
  }
  const phase: SocCaseChecklistPhase = VALID_CHECKLIST_PHASES.has(input.phase as SocCaseChecklistPhase)
    ? (input.phase as SocCaseChecklistPhase)
    : "containment";

  const maxOrderRow = db
    .prepare("SELECT COALESCE(MAX(sort_order), 0) as m FROM soc_case_checklist WHERE case_id = ?")
    .get(caseId) as { m: number };
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO soc_case_checklist (id, case_id, phase, title, completed, completed_by, completed_at, sort_order, created_at)
     VALUES (?, ?, ?, ?, 0, NULL, NULL, ?, ?)`
  ).run(`chk-${crypto.randomBytes(6).toString("hex")}`, caseId, phase, title, maxOrderRow.m + 1, nowIso);

  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);
  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

export function toggleSocCaseChecklistItem(
  caseId: string,
  itemId: string,
  input: { completed: boolean; actor: string }
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
  const item = db
    .prepare("SELECT id, title FROM soc_case_checklist WHERE id = ? AND case_id = ?")
    .get(itemId, caseId) as { id: string; title: string } | undefined;
  if (!item) {
    return { ok: false, statusCode: 404, error: "Checklist item not found." };
  }

  const nowIso = new Date().toISOString();
  const actor = String(input.actor || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";
  const completedInt = input.completed ? 1 : 0;

  db.prepare(
    `UPDATE soc_case_checklist
     SET completed = ?, completed_by = ?, completed_at = ?
     WHERE id = ? AND case_id = ?`
  ).run(completedInt, input.completed ? actor : null, input.completed ? nowIso : null, itemId, caseId);

  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);
  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

export function deleteSocCaseChecklistItem(
  caseId: string,
  itemId: string
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
  const res = db
    .prepare("DELETE FROM soc_case_checklist WHERE id = ? AND case_id = ?")
    .run(itemId, caseId);
  if (res.changes === 0) {
    return { ok: false, statusCode: 404, error: "Checklist item not found." };
  }
  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(new Date().toISOString(), caseId);
  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

// ---------- FORENSIC EVIDENCE LOCKER ----------

const VALID_EVIDENCE_TYPES = new Set<SocEvidenceArtifactType>([
  "pcap",
  "log_bundle",
  "memory_dump",
  "file_hash",
  "screenshot",
  "ioc_snapshot",
  "firewall_rule",
  "other",
]);

export function addSocCaseEvidence(
  caseId: string,
  input: {
    artifactType?: string;
    title: string;
    source?: string;
    sha256?: string;
    notes?: string;
    collectedBy: string;
  }
): {
  ok: boolean;
  statusCode?: number;
  error?: string;
  evidence?: SocCaseEvidenceItem;
  caseRecord?: SocCaseRecord;
} {
  const existing = db.prepare("SELECT id FROM soc_cases WHERE id = ?").get(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }
  const title = String(input.title || "").trim().slice(0, 180);
  if (!title) {
    return { ok: false, statusCode: 400, error: "Evidence artifact title is required." };
  }
  const artifactType: SocEvidenceArtifactType = VALID_EVIDENCE_TYPES.has(
    input.artifactType as SocEvidenceArtifactType
  )
    ? (input.artifactType as SocEvidenceArtifactType)
    : "other";
  const source = String(input.source || "").trim().slice(0, 200);
  const notes = String(input.notes || "").trim().slice(0, 2000);
  const collectedBy = String(input.collectedBy || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";
  const nowIso = new Date().toISOString();

  const rawHash = String(input.sha256 || "").trim().toLowerCase();
  let sha256: string;
  if (rawHash) {
    if (!/^[a-f0-9]{64}$/.test(rawHash)) {
      return {
        ok: false,
        statusCode: 400,
        error: "SHA-256 digest must be 64 hexadecimal characters (or leave blank to auto-compute).",
      };
    }
    sha256 = rawHash;
  } else {
    sha256 = crypto
      .createHash("sha256")
      .update(JSON.stringify({ caseId, artifactType, title, source, notes, collectedBy, collectedAt: nowIso }))
      .digest("hex");
  }

  const id = `evd-${crypto.randomBytes(6).toString("hex")}`;
  db.prepare(
    `INSERT INTO soc_case_evidence (id, case_id, artifact_type, title, source, sha256, notes, collected_by, collected_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, caseId, artifactType, title, source, sha256, notes, collectedBy, nowIso);

  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'evidence', ?, ?)`
  ).run(
    `note-${crypto.randomBytes(6).toString("hex")}`,
    caseId,
    collectedBy,
    `Evidence logged [${artifactType.toUpperCase()}]: ${title} (SHA-256: ${sha256.slice(0, 16)}...)`,
    nowIso
  );

  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);

  return {
    ok: true,
    evidence: { id, caseId, artifactType, title, source, sha256, notes, collectedBy, collectedAt: nowIso },
    caseRecord: getSocCaseById(caseId) || undefined,
  };
}

export function deleteSocCaseEvidence(
  caseId: string,
  evidenceId: string
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
  const res = db
    .prepare("DELETE FROM soc_case_evidence WHERE id = ? AND case_id = ?")
    .run(evidenceId, caseId);
  if (res.changes === 0) {
    return { ok: false, statusCode: 404, error: "Evidence record not found." };
  }
  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(new Date().toISOString(), caseId);
  return { ok: true, caseRecord: getSocCaseById(caseId) || undefined };
}

// ---------- CRITICAL GOVERNANCE APPROVAL GATES ----------

export function requestSocCaseApproval(
  caseId: string,
  input: {
    actionType: SocApprovalActionType;
    reason: string;
    requestedBy: string;
  }
): {
  ok: boolean;
  statusCode?: number;
  error?: string;
  approval?: SocCaseApproval;
  caseRecord?: SocCaseRecord;
} {
  const existing = getSocCaseById(caseId);
  if (!existing) {
    return { ok: false, statusCode: 404, error: "Incident case not found." };
  }
  if (input.actionType !== "close_critical" && input.actionType !== "escalate_critical") {
    return { ok: false, statusCode: 400, error: "Invalid approval action type." };
  }
  const reason = String(input.reason || "").trim().slice(0, 1000);
  if (!reason) {
    return { ok: false, statusCode: 400, error: "Justification reason is required for governance sign-off." };
  }

  const duplicatePending = db
    .prepare(
      `SELECT id FROM soc_case_approvals
       WHERE case_id = ? AND action_type = ? AND status = 'pending'
       LIMIT 1`
    )
    .get(caseId, input.actionType);
  if (duplicatePending) {
    return {
      ok: false,
      statusCode: 409,
      error: `A pending ${input.actionType === "close_critical" ? "Critical Closure" : "Escalation"} approval request already exists for this case.`,
    };
  }

  const id = `apr-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const requestedBy = String(input.requestedBy || "SOC Analyst").trim().slice(0, 64) || "SOC Analyst";

  db.prepare(
    `INSERT INTO soc_case_approvals (
      id, case_id, action_type, status, reason, requested_by, requested_at, reviewed_by, review_note, reviewed_at
    ) VALUES (?, ?, ?, 'pending', ?, ?, ?, NULL, NULL, NULL)`
  ).run(id, caseId, input.actionType, reason, requestedBy, nowIso);

  const label = input.actionType === "close_critical" ? "Critical Closure" : "Critical Escalation";
  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'status_change', ?, ?)`
  ).run(
    `note-${crypto.randomBytes(6).toString("hex")}`,
    caseId,
    requestedBy,
    `Governance Gate: ${label} approval requested by ${requestedBy}. Justification: ${reason}`,
    nowIso
  );

  db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);

  return {
    ok: true,
    approval: {
      id,
      caseId,
      actionType: input.actionType,
      status: "pending",
      reason,
      requestedBy,
      requestedAt: nowIso,
      reviewedBy: null,
      reviewNote: null,
      reviewedAt: null,
    },
    caseRecord: getSocCaseById(caseId) || undefined,
  };
}

export function decideSocCaseApproval(
  caseId: string,
  approvalId: string,
  input: {
    decision: "approved" | "rejected";
    reviewedBy: string;
    reviewNote?: string;
  }
): {
  ok: boolean;
  statusCode?: number;
  error?: string;
  approval?: SocCaseApproval;
  caseRecord?: SocCaseRecord;
} {
  if (input.decision !== "approved" && input.decision !== "rejected") {
    return { ok: false, statusCode: 400, error: "Decision must be 'approved' or 'rejected'." };
  }
  const row = db
    .prepare(
      `SELECT id, case_id, action_type, status, reason, requested_by, requested_at
       FROM soc_case_approvals
       WHERE id = ? AND case_id = ?`
    )
    .get(approvalId, caseId) as
    | {
        id: string;
        case_id: string;
        action_type: SocApprovalActionType;
        status: SocApprovalStatus;
        reason: string;
        requested_by: string;
        requested_at: string;
      }
    | undefined;

  if (!row) {
    return { ok: false, statusCode: 404, error: "Approval request not found." };
  }
  if (row.status !== "pending") {
    return { ok: false, statusCode: 409, error: `Approval request is already ${row.status}.` };
  }

  const nowIso = new Date().toISOString();
  const reviewedBy = String(input.reviewedBy || "SOC Lead").trim().slice(0, 64) || "SOC Lead";
  const reviewNote = String(input.reviewNote || "").trim().slice(0, 600);

  db.prepare(
    `UPDATE soc_case_approvals
     SET status = ?, reviewed_by = ?, review_note = ?, reviewed_at = ?
     WHERE id = ?`
  ).run(input.decision, reviewedBy, reviewNote || null, nowIso, approvalId);

  const label = row.action_type === "close_critical" ? "Critical Closure" : "Critical Escalation";
  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'status_change', ?, ?)`
  ).run(
    `note-${crypto.randomBytes(6).toString("hex")}`,
    caseId,
    reviewedBy,
    `Governance Gate: ${label} ${input.decision.toUpperCase()} by ${reviewedBy}${reviewNote ? ` — "${reviewNote}"` : ""}.`,
    nowIso
  );

  // Execute approved action automatically
  if (input.decision === "approved") {
    if (row.action_type === "close_critical") {
      updateSocCase(caseId, {
        status: "closed",
        updatedBy: reviewedBy,
        bypassApprovalGate: true,
      });
    } else if (row.action_type === "escalate_critical") {
      const current = getSocCaseById(caseId);
      if (current) {
        const nextLevel = (current.escalationLevel || 0) + 1;
        const critPolicy = SLA_POLICY_MINUTES.Critical;
        db.prepare(
          `UPDATE soc_cases
           SET escalation_level = ?, escalated_at = ?, severity = 'Critical',
               sla_ack_target_minutes = ?, sla_resolve_target_minutes = ?, updated_at = ?
           WHERE id = ?`
        ).run(nextLevel, nowIso, critPolicy.ack, critPolicy.resolve, nowIso, caseId);

        db.prepare(
          `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
           VALUES (?, ?, ?, 'status_change', ?, ?)`
        ).run(
          `note-${crypto.randomBytes(6).toString("hex")}`,
          caseId,
          reviewedBy,
          `Incident escalated to Tier-${nextLevel + 1} (Escalation Level ${nextLevel}) with Critical SLA targets (15m MTTD / 4h MTTR).`,
          nowIso
        );
      }
    }
  } else {
    db.prepare("UPDATE soc_cases SET updated_at = ? WHERE id = ?").run(nowIso, caseId);
  }

  return {
    ok: true,
    approval: {
      id: row.id,
      caseId: row.case_id,
      actionType: row.action_type,
      status: input.decision,
      reason: row.reason,
      requestedBy: row.requested_by,
      requestedAt: row.requested_at,
      reviewedBy,
      reviewNote: reviewNote || null,
      reviewedAt: nowIso,
    },
    caseRecord: getSocCaseById(caseId) || undefined,
  };
}

export function listPendingSocApprovals(): SocCaseApproval[] {
  const rows = db
    .prepare(
      `SELECT a.id, a.case_id, a.action_type, a.status, a.reason, a.requested_by, a.requested_at,
              a.reviewed_by, a.review_note, a.reviewed_at,
              c.case_number, c.title AS case_title, c.severity AS case_severity, c.status AS case_status
       FROM soc_case_approvals a
       INNER JOIN soc_cases c ON c.id = a.case_id
       WHERE a.status = 'pending'
       ORDER BY a.requested_at DESC`
    )
    .all() as Array<{
    id: string;
    case_id: string;
    action_type: SocApprovalActionType;
    status: SocApprovalStatus;
    reason: string;
    requested_by: string;
    requested_at: string;
    reviewed_by: string | null;
    review_note: string | null;
    reviewed_at: string | null;
    case_number: string;
    case_title: string;
    case_severity: SocCaseSeverity;
    case_status: SocCaseStatus;
  }>;

  return rows.map((r) => ({
    id: r.id,
    caseId: r.case_id,
    caseNumber: r.case_number,
    caseTitle: r.case_title,
    caseSeverity: r.case_severity,
    caseStatus: r.case_status,
    actionType: r.action_type,
    status: r.status,
    reason: r.reason,
    requestedBy: r.requested_by,
    requestedAt: r.requested_at,
    reviewedBy: r.reviewed_by,
    reviewNote: r.review_note,
    reviewedAt: r.reviewed_at,
  }));
}

// ---------- ANALYST WORKLOAD, SHIFT HANDOFFS & AUDIT PACKAGE ----------

export function getSocWorkloadAndHandoffs(): {
  slaOverview: {
    totalCases: number;
    activeCases: number;
    breachedCount: number;
    atRiskCount: number;
    healthyCount: number;
    complianceRatePct: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    pendingApprovalsCount: number;
  };
  analysts: SocAnalystWorkload[];
  pendingApprovals: SocCaseApproval[];
  handoffs: SocShiftHandoff[];
} {
  const allRows = db.prepare("SELECT * FROM soc_cases ORDER BY updated_at DESC").all() as any[];
  const mappedCases = allRows.map(mapCaseRow);

  const byAnalyst = new Map<
    string,
    {
      openCount: number;
      investigatingCount: number;
      containedCount: number;
      closedCount: number;
      criticalCount: number;
      breachedSlaCount: number;
      atRiskSlaCount: number;
      mttds: number[];
      mttrs: number[];
    }
  >();

  let activeCases = 0;
  let breachedCount = 0;
  let atRiskCount = 0;
  let healthyCount = 0;
  const globalMttds: number[] = [];
  const globalMttrs: number[] = [];

  for (const c of mappedCases) {
    const key = c.assignee || "Unassigned";
    if (!byAnalyst.has(key)) {
      byAnalyst.set(key, {
        openCount: 0,
        investigatingCount: 0,
        containedCount: 0,
        closedCount: 0,
        criticalCount: 0,
        breachedSlaCount: 0,
        atRiskSlaCount: 0,
        mttds: [],
        mttrs: [],
      });
    }
    const bucket = byAnalyst.get(key)!;
    if (c.status === "open") bucket.openCount++;
    else if (c.status === "investigating") bucket.investigatingCount++;
    else if (c.status === "contained") bucket.containedCount++;
    else if (c.status === "closed") bucket.closedCount++;

    if (c.status !== "closed") {
      activeCases++;
      if (c.severity === "Critical") bucket.criticalCount++;
      if (c.sla.overallStatus === "breached") {
        breachedCount++;
        bucket.breachedSlaCount++;
      } else if (c.sla.overallStatus === "at_risk") {
        atRiskCount++;
        bucket.atRiskSlaCount++;
      } else {
        healthyCount++;
      }
    }

    if (typeof c.mttdMinutes === "number") {
      bucket.mttds.push(c.mttdMinutes);
      globalMttds.push(c.mttdMinutes);
    }
    if (typeof c.mttrMinutes === "number") {
      bucket.mttrs.push(c.mttrMinutes);
      globalMttrs.push(c.mttrMinutes);
    }
  }

  const analysts: SocAnalystWorkload[] = Array.from(byAnalyst.entries())
    .map(([analyst, b]) => ({
      analyst,
      openCount: b.openCount,
      investigatingCount: b.investigatingCount,
      containedCount: b.containedCount,
      closedCount: b.closedCount,
      activeCount: b.openCount + b.investigatingCount + b.containedCount,
      criticalCount: b.criticalCount,
      breachedSlaCount: b.breachedSlaCount,
      atRiskSlaCount: b.atRiskSlaCount,
      avgMttdMinutes:
        b.mttds.length > 0 ? Math.round(b.mttds.reduce((a, v) => a + v, 0) / b.mttds.length) : null,
      avgMttrMinutes:
        b.mttrs.length > 0 ? Math.round(b.mttrs.reduce((a, v) => a + v, 0) / b.mttrs.length) : null,
    }))
    .sort((a, b) => b.breachedSlaCount - a.breachedSlaCount || b.activeCount - a.activeCount);

  const pendingApprovalRows = db
    .prepare(
      `SELECT ap.*, c.case_number, c.title as case_title, c.severity as case_severity, c.status as case_status
       FROM soc_case_approvals ap
       JOIN soc_cases c ON c.id = ap.case_id
       WHERE ap.status = 'pending'
       ORDER BY ap.requested_at DESC
       LIMIT 50`
    )
    .all() as any[];

  const pendingApprovals: SocCaseApproval[] = pendingApprovalRows.map((ap) => ({
    id: ap.id,
    caseId: ap.case_id,
    caseNumber: ap.case_number,
    caseTitle: ap.case_title,
    caseSeverity: ap.case_severity,
    caseStatus: ap.case_status,
    actionType: ap.action_type,
    status: ap.status,
    reason: ap.reason,
    requestedBy: ap.requested_by,
    requestedAt: ap.requested_at,
    reviewedBy: ap.reviewed_by,
    reviewNote: ap.review_note,
    reviewedAt: ap.reviewed_at,
  }));

  const handoffRows = db
    .prepare(
      `SELECT id, shift_name, outgoing_analyst, incoming_analyst, summary_text,
              open_cases_count, breached_sla_count, pending_approvals_count, created_at
       FROM soc_shift_handoffs
       ORDER BY created_at DESC
       LIMIT 20`
    )
    .all() as any[];

  const handoffs: SocShiftHandoff[] = handoffRows.map((h) => ({
    id: h.id,
    shiftName: h.shift_name,
    outgoingAnalyst: h.outgoing_analyst,
    incomingAnalyst: h.incoming_analyst,
    summaryText: h.summary_text,
    openCasesCount: h.open_cases_count,
    breachedSlaCount: h.breached_sla_count,
    pendingApprovalsCount: h.pending_approvals_count,
    createdAt: h.created_at,
  }));

  const totalEvaluated = mappedCases.length;
  const totalBreachedAll = mappedCases.filter((c) => c.sla.overallStatus === "breached").length;
  const complianceRatePct =
    totalEvaluated > 0
      ? Math.round(((totalEvaluated - totalBreachedAll) / totalEvaluated) * 100)
      : 100;

  return {
    slaOverview: {
      totalCases: mappedCases.length,
      activeCases,
      breachedCount,
      atRiskCount,
      healthyCount,
      complianceRatePct,
      avgMttdMinutes:
        globalMttds.length > 0
          ? Math.round(globalMttds.reduce((a, v) => a + v, 0) / globalMttds.length)
          : null,
      avgMttrMinutes:
        globalMttrs.length > 0
          ? Math.round(globalMttrs.reduce((a, v) => a + v, 0) / globalMttrs.length)
          : null,
      pendingApprovalsCount: pendingApprovals.length,
    },
    analysts,
    pendingApprovals,
    handoffs,
  };
}

export function createSocShiftHandoff(input: {
  shiftName: string;
  outgoingAnalyst: string;
  incomingAnalyst: string;
  summaryText: string;
}): { ok: boolean; error?: string; handoff?: SocShiftHandoff } {
  const shiftName = String(input.shiftName || "").trim().slice(0, 80);
  const outgoingAnalyst = String(input.outgoingAnalyst || "").trim().slice(0, 64);
  const incomingAnalyst = String(input.incomingAnalyst || "").trim().slice(0, 64);
  const summaryText = String(input.summaryText || "").trim().slice(0, 6000);

  if (!shiftName || !outgoingAnalyst || !incomingAnalyst || !summaryText) {
    return {
      ok: false,
      error: "Shift name, outgoing analyst, incoming analyst, and handoff summary are required.",
    };
  }

  const snapshot = getSocWorkloadAndHandoffs();
  const id = `shf-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO soc_shift_handoffs (
      id, shift_name, outgoing_analyst, incoming_analyst, summary_text,
      open_cases_count, breached_sla_count, pending_approvals_count, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    shiftName,
    outgoingAnalyst,
    incomingAnalyst,
    summaryText,
    snapshot.slaOverview.activeCases,
    snapshot.slaOverview.breachedCount,
    snapshot.slaOverview.pendingApprovalsCount,
    nowIso
  );

  return {
    ok: true,
    handoff: {
      id,
      shiftName,
      outgoingAnalyst,
      incomingAnalyst,
      summaryText,
      openCasesCount: snapshot.slaOverview.activeCases,
      breachedSlaCount: snapshot.slaOverview.breachedCount,
      pendingApprovalsCount: snapshot.slaOverview.pendingApprovalsCount,
      createdAt: nowIso,
    },
  };
}

export function buildSocAuditPackage(caseId?: string): {
  schemaVersion: string;
  generatedAt: string;
  scope: "single_case" | "full_soc_posture";
  payload: Record<string, unknown>;
  integrity: {
    algorithm: "SHA-256";
    sha256Digest: string;
    byteLength: number;
  };
} | null {
  const generatedAt = new Date().toISOString();
  let payload: Record<string, unknown>;
  let scope: "single_case" | "full_soc_posture";

  if (caseId) {
    const caseRecord = getSocCaseById(caseId);
    if (!caseRecord) return null;
    scope = "single_case";
    const { entries: auditEntries } = listAuditLogs({
      search: caseRecord.caseNumber,
      limit: 200,
    });
    payload = {
      generatedAt,
      slaPolicyMinutes: SLA_POLICY_MINUTES,
      caseRecord,
      relatedAuditTrail: auditEntries,
    };
  } else {
    scope = "full_soc_posture";
    const { cases, stats } = listSocCases();
    const workload = getSocWorkloadAndHandoffs();
    const { entries: auditEntries, total: auditTotal } = listAuditLogs({ limit: 250 });
    const detailedCases = cases.slice(0, 50).map((c) => getSocCaseById(c.id) || c);
    payload = {
      generatedAt,
      slaPolicyMinutes: SLA_POLICY_MINUTES,
      caseStats: stats,
      slaOverview: workload.slaOverview,
      analystWorkload: workload.analysts,
      pendingApprovals: workload.pendingApprovals,
      recentShiftHandoffs: workload.handoffs,
      cases: detailedCases,
      auditTrailSample: auditEntries,
      auditTrailTotalCount: auditTotal,
    };
  }

  const canonical = JSON.stringify(payload);
  const sha256Digest = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");

  return {
    schemaVersion: "netsec-soc-audit-package/v2.0",
    generatedAt,
    scope,
    payload,
    integrity: {
      algorithm: "SHA-256",
      sha256Digest,
      byteLength: Buffer.byteLength(canonical, "utf8"),
    },
  };
}

// ============================================================
// PUBLIC THREAT FEED AUTO-SYNC INTO LOCAL IOC DATABASE
// ============================================================

const DEFAULT_FEED_SYNC_CONFIG: FeedSyncConfig = {
  enabled: false,
  intervalHours: 12,
  selectedFeeds: OFFICIAL_THREAT_FEEDS.map((f) => f.id),
  lastSyncedAt: null,
  lastSyncedCount: 0,
  lastError: null,
};

let feedSyncTimer: ReturnType<typeof setInterval> | null = null;
let feedSyncInProgress = false;

export function getFeedSyncConfig(): FeedSyncConfig {
  const row = db
    .prepare("SELECT value_json FROM soc_settings WHERE key = ?")
    .get(FEED_CONFIG_KEY) as { value_json: string } | undefined;
  if (!row) return { ...DEFAULT_FEED_SYNC_CONFIG };
  try {
    const parsed = JSON.parse(row.value_json);
    const validFeedIds = new Set(OFFICIAL_THREAT_FEEDS.map((f) => f.id));
    const selected = Array.isArray(parsed.selectedFeeds)
      ? parsed.selectedFeeds.filter((id: string) => validFeedIds.has(id))
      : DEFAULT_FEED_SYNC_CONFIG.selectedFeeds;
    return {
      enabled: Boolean(parsed.enabled),
      intervalHours: parsed.intervalHours === 6 || parsed.intervalHours === 24 ? parsed.intervalHours : 12,
      selectedFeeds: selected.length > 0 ? selected : DEFAULT_FEED_SYNC_CONFIG.selectedFeeds,
      lastSyncedAt: typeof parsed.lastSyncedAt === "string" ? parsed.lastSyncedAt : null,
      lastSyncedCount: Number(parsed.lastSyncedCount) || 0,
      lastError: typeof parsed.lastError === "string" ? parsed.lastError : null,
    };
  } catch {
    return { ...DEFAULT_FEED_SYNC_CONFIG };
  }
}

function saveFeedSyncConfig(config: FeedSyncConfig): void {
  db.prepare(
    `INSERT INTO soc_settings (key, value_json, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
  ).run(FEED_CONFIG_KEY, JSON.stringify(config), new Date().toISOString());
}

export function updateFeedSyncConfig(partial: Partial<FeedSyncConfig>): FeedSyncConfig {
  const current = getFeedSyncConfig();
  const validFeedIds = new Set(OFFICIAL_THREAT_FEEDS.map((f) => f.id));
  const next: FeedSyncConfig = {
    enabled: partial.enabled !== undefined ? Boolean(partial.enabled) : current.enabled,
    intervalHours:
      partial.intervalHours === 6 || partial.intervalHours === 12 || partial.intervalHours === 24
        ? partial.intervalHours
        : current.intervalHours,
    selectedFeeds: Array.isArray(partial.selectedFeeds)
      ? partial.selectedFeeds.filter((id) => validFeedIds.has(id))
      : current.selectedFeeds,
    lastSyncedAt: current.lastSyncedAt,
    lastSyncedCount: current.lastSyncedCount,
    lastError: current.lastError,
  };
  if (next.selectedFeeds.length === 0) {
    next.selectedFeeds = [OFFICIAL_THREAT_FEEDS[0].id];
  }
  saveFeedSyncConfig(next);
  restartFeedSyncScheduler();
  return next;
}

function isPublicRoutableIpv4(ip: string): boolean {
  if (net.isIP(ip) !== 4) return false;
  const [a, b] = ip.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  return true;
}

function extractPublicIpv4sFromFeedText(rawText: string, maxCount: number): string[] {
  const unique = new Set<string>();
  const lines = rawText.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;
    const match = trimmed.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (!match) continue;
    const ip = match[1];
    if (isPublicRoutableIpv4(ip)) {
      unique.add(ip);
      if (unique.size >= maxCount) break;
    }
  }
  return Array.from(unique);
}

export async function runThreatFeedSync(options?: {
  triggerType?: "manual" | "scheduled";
  feedIds?: string[];
}): Promise<{ ok: boolean; error?: string; run?: FeedSyncRunRecord; config: FeedSyncConfig }> {
  if (feedSyncInProgress) {
    return {
      ok: false,
      error: "A threat feed synchronization is already in progress.",
      config: getFeedSyncConfig(),
    };
  }

  feedSyncInProgress = true;
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const currentConfig = getFeedSyncConfig();
  const targetFeedIds =
    Array.isArray(options?.feedIds) && options.feedIds.length > 0
      ? options.feedIds
      : currentConfig.selectedFeeds;
  const feedsToRun = OFFICIAL_THREAT_FEEDS.filter((f) => targetFeedIds.includes(f.id));
  const triggerType = options?.triggerType || "manual";

  const feedResults: FeedSyncRunRecord["feeds"] = [];
  let totalImported = 0;

  try {
    for (const feed of feedsToRun) {
      try {
        const resp = await axios.get<string>(feed.url, {
          timeout: 12_000,
          responseType: "text",
          maxContentLength: 4 * 1024 * 1024,
          headers: {
            "User-Agent": "NetSec-SIEM-ThreatFeedSync/1.0",
            Accept: "text/plain,*/*",
          },
          validateStatus: (s) => s >= 200 && s < 300,
        });

        const body = typeof resp.data === "string" ? resp.data : String(resp.data || "");
        const ips = extractPublicIpv4sFromFeedText(body, feed.maxIndicators);
        const nowIso = new Date().toISOString();

        if (ips.length > 0) {
          const batchPayload: Array<Partial<IocRecord> & { indicator: string }> = ips.map((ip) => ({
            indicator: ip,
            type: "ip",
            verdict: "Malicious",
            severity: feed.severity,
            confidence: feed.severity === "Critical" ? 95 : 88,
            malwareFamily: feed.malwareFamily,
            threatActor: feed.threatActor,
            tags: feed.tags,
            summary: `Auto-synced from ${feed.name} (${feed.provider}). Flagged for immediate SIEM syslog IP correlation and firewall containment.`,
            technicalDetails: {
              "Feed Source": feed.name,
              Provider: feed.provider,
              "Synced At": nowIso,
            },
            sources: [
              {
                name: feed.name,
                channel: "Internet",
                status: "hit",
                summary: `Listed in ${feed.name} active IP blocklist.`,
                url: feed.url,
              },
            ],
            recommendations: [
              "Block this IP at perimeter firewall or router ACLs if observed in SIEM logs.",
              "Promote matching SIEM alerts to an incident case and verify no internal hosts established outbound sessions.",
            ],
            notes: `Auto-synced threat feed indicator (${feed.id}).`,
          }));

          const saved = upsertIocRecordsBatch(batchPayload);
          totalImported += saved.length;
          feedResults.push({
            id: feed.id,
            name: feed.name,
            status: "ok",
            parsedCount: ips.length,
            importedCount: saved.length,
          });
        } else {
          feedResults.push({
            id: feed.id,
            name: feed.name,
            status: "ok",
            parsedCount: 0,
            importedCount: 0,
          });
        }
      } catch (err: any) {
        feedResults.push({
          id: feed.id,
          name: feed.name,
          status: "error",
          parsedCount: 0,
          importedCount: 0,
          error: err?.message || "Failed to fetch threat feed",
        });
      }
    }

    // Immediately invalidate the SIEM syslog IOC match cache so fresh IPs match right away
    invalidateIocMatchCache();

    const completedMs = Date.now();
    const completedAt = new Date(completedMs).toISOString();
    const okCount = feedResults.filter((f) => f.status === "ok").length;
    const status: FeedSyncRunRecord["status"] =
      okCount === feedResults.length ? "success" : okCount > 0 ? "partial" : "failed";

    const runRecord: FeedSyncRunRecord = {
      id: `sync-${crypto.randomBytes(6).toString("hex")}`,
      triggerType,
      status,
      feeds: feedResults,
      totalImported,
      startedAt,
      completedAt,
      durationMs: Math.max(1, completedMs - startedMs),
    };

    db.prepare(
      `INSERT INTO soc_feed_sync_runs (id, trigger_type, status, feeds_json, total_imported, started_at, completed_at, duration_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      runRecord.id,
      runRecord.triggerType,
      runRecord.status,
      JSON.stringify(runRecord.feeds),
      runRecord.totalImported,
      runRecord.startedAt,
      runRecord.completedAt,
      runRecord.durationMs
    );

    // Keep last 40 sync runs
    db.prepare(
      `DELETE FROM soc_feed_sync_runs
       WHERE id NOT IN (SELECT id FROM soc_feed_sync_runs ORDER BY started_at DESC LIMIT 40)`
    ).run();

    const updatedConfig: FeedSyncConfig = {
      ...currentConfig,
      lastSyncedAt: completedAt,
      lastSyncedCount: totalImported,
      lastError:
        status === "failed"
          ? feedResults.map((f) => f.error).filter(Boolean).join("; ") || "All selected feeds failed."
          : null,
    };
    saveFeedSyncConfig(updatedConfig);

    return { ok: status !== "failed", run: runRecord, config: updatedConfig };
  } finally {
    feedSyncInProgress = false;
  }
}

export function getThreatFeedSyncStatus(): {
  config: FeedSyncConfig;
  isSyncing: boolean;
  availableFeeds: ThreatFeedDefinition[];
  recentRuns: FeedSyncRunRecord[];
} {
  const rows = db
    .prepare(
      `SELECT id, trigger_type, status, feeds_json, total_imported, started_at, completed_at, duration_ms
       FROM soc_feed_sync_runs
       ORDER BY started_at DESC
       LIMIT 10`
    )
    .all() as Array<{
    id: string;
    trigger_type: "manual" | "scheduled";
    status: "success" | "partial" | "failed";
    feeds_json: string;
    total_imported: number;
    started_at: string;
    completed_at: string;
    duration_ms: number;
  }>;

  const recentRuns: FeedSyncRunRecord[] = rows.map((r) => {
    let feeds: FeedSyncRunRecord["feeds"] = [];
    try {
      feeds = JSON.parse(r.feeds_json || "[]");
    } catch {
      feeds = [];
    }
    return {
      id: r.id,
      triggerType: r.trigger_type,
      status: r.status,
      feeds,
      totalImported: r.total_imported,
      startedAt: r.started_at,
      completedAt: r.completed_at,
      durationMs: r.duration_ms,
    };
  });

  return {
    config: getFeedSyncConfig(),
    isSyncing: feedSyncInProgress,
    availableFeeds: OFFICIAL_THREAT_FEEDS,
    recentRuns,
  };
}

export function restartFeedSyncScheduler(): void {
  if (feedSyncTimer) {
    clearInterval(feedSyncTimer);
    feedSyncTimer = null;
  }
  const config = getFeedSyncConfig();
  if (!config.enabled) return;

  const intervalMs = config.intervalHours * 60 * 60 * 1000;
  feedSyncTimer = setInterval(() => {
    runThreatFeedSync({ triggerType: "scheduled" }).catch(() => {
      // Errors are persisted into soc_feed_sync_runs
    });
  }, intervalMs);
  if (typeof feedSyncTimer.unref === "function") {
    feedSyncTimer.unref();
  }
}

// Start scheduler if enabled on boot
restartFeedSyncScheduler();
