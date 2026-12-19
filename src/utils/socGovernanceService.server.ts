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
  actor: string;
  actorRole: string;
  action: string;
  resource: string;
  details: Record<string, unknown>;
  ipAddress: string;
  createdAt: string;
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
  closedAt: string | null;
  mttrMinutes: number | null;
  noteCount?: number;
  notes?: SocCaseNote[];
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
  db.prepare(
    `INSERT INTO soc_audit_log (id, actor, actor_role, action, resource, details_json, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    String(input.actor || "system").slice(0, 64),
    String(input.actorRole || "system").slice(0, 32),
    String(input.action || "event").slice(0, 80),
    String(input.resource || "").slice(0, 140),
    JSON.stringify(detailsObj).slice(0, 4000),
    String(input.ipAddress || "").slice(0, 64),
    createdAt
  );

  return {
    id,
    actor: input.actor,
    actorRole: input.actorRole,
    action: input.action,
    resource: input.resource,
    details: detailsObj,
    ipAddress: input.ipAddress || "",
    createdAt,
  };
}

export function listAuditLogs(options?: {
  limit?: number;
  action?: string;
  actor?: string;
  search?: string;
}): { entries: SocAuditLogEntry[]; total: number } {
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
    clauses.push("(LOWER(actor) LIKE ? OR LOWER(action) LIKE ? OR LOWER(resource) LIKE ? OR LOWER(details_json) LIKE ?)");
    params.push(q, q, q, q);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const totalRow = db.prepare(`SELECT COUNT(*) as c FROM soc_audit_log ${whereSql}`).get(...params) as { c: number };
  const rows = db
    .prepare(
      `SELECT id, actor, actor_role, action, resource, details_json, ip_address, created_at
       FROM soc_audit_log ${whereSql}
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(...params, limit) as Array<{
    id: string;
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
      actor: r.actor,
      actorRole: r.actor_role,
      action: r.action,
      resource: r.resource,
      details,
      ipAddress: r.ip_address,
      createdAt: r.created_at,
    };
  });

  return { entries, total: totalRow.c };
}

// ============================================================
// SOC INCIDENT CASE MANAGER
// ============================================================

function mapCaseRow(row: any): SocCaseRecord {
  const safeParseArray = (raw: string | null | undefined): string[] => {
    try {
      const parsed = JSON.parse(raw || "[]");
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  };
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
    closedAt: row.closed_at || null,
    mttrMinutes: typeof row.mttr_minutes === "number" ? row.mttr_minutes : null,
    noteCount: typeof row.note_count === "number" ? row.note_count : undefined,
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
    avgMttrMinutes: number | null;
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
      `SELECT c.*, (SELECT COUNT(*) FROM soc_case_notes n WHERE n.case_id = c.id) as note_count
       FROM soc_cases c
       ${whereSql}
       ORDER BY
         CASE c.status WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 WHEN 'contained' THEN 3 ELSE 4 END,
         c.updated_at DESC
       LIMIT 250`
    )
    .all(...params);

  const allStatsRows = db
    .prepare("SELECT status, mttr_minutes FROM soc_cases")
    .all() as Array<{ status: SocCaseStatus; mttr_minutes: number | null }>;

  let open = 0;
  let investigating = 0;
  let contained = 0;
  let closed = 0;
  const mttrs: number[] = [];

  for (const r of allStatsRows) {
    if (r.status === "open") open++;
    else if (r.status === "investigating") investigating++;
    else if (r.status === "contained") contained++;
    else if (r.status === "closed") closed++;
    if (typeof r.mttr_minutes === "number" && r.mttr_minutes >= 0) {
      mttrs.push(r.mttr_minutes);
    }
  }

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
      avgMttrMinutes,
    },
  };
}

export function getSocCaseById(caseId: string): SocCaseRecord | null {
  const row = db.prepare("SELECT * FROM soc_cases WHERE id = ?").get(caseId);
  if (!row) return null;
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

  db.prepare(
    `INSERT INTO soc_cases (
      id, case_number, title, description, severity, status, assignee,
      mitre_tactic, source_type, source_id, source_ips_json, affected_hosts_json,
      tags_json, created_by, created_at, updated_at, closed_at, mttr_minutes
    ) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`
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
    nowIso
  );

  const noteContent =
    String(input.initialNote || "").trim() ||
    `Case ${caseNumber} opened from ${sourceType} source by ${createdBy}.`;
  db.prepare(
    `INSERT INTO soc_case_notes (id, case_id, author, note_type, content, created_at)
     VALUES (?, ?, ?, 'status_change', ?, ?)`
  ).run(`note-${crypto.randomBytes(6).toString("hex")}`, id, createdBy, noteContent.slice(0, 2000), nowIso);

  const created = getSocCaseById(id);
  return { ok: true, caseRecord: created || undefined };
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
  }
): { ok: boolean; statusCode?: number; error?: string; caseRecord?: SocCaseRecord } {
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
  let closedAt = existing.closedAt;
  let mttrMinutes = existing.mttrMinutes;

  if (nextStatus === "closed" && existing.status !== "closed") {
    closedAt = nowIso;
    const diffMs = Math.max(0, new Date(nowIso).getTime() - new Date(existing.createdAt).getTime());
    mttrMinutes = Math.max(1, Math.round(diffMs / 60_000));
  } else if (nextStatus !== "closed" && existing.status === "closed") {
    closedAt = null;
    mttrMinutes = null;
  }

  db.prepare(
    `UPDATE soc_cases
     SET title = ?, description = ?, severity = ?, status = ?, assignee = ?, mitre_tactic = ?,
         source_ips_json = ?, affected_hosts_json = ?, tags_json = ?,
         updated_at = ?, closed_at = ?, mttr_minutes = ?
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
    closedAt,
    mttrMinutes,
    caseId
  );

  if (nextStatus !== existing.status || nextAssignee !== existing.assignee) {
    const changes: string[] = [];
    if (nextStatus !== existing.status) {
      changes.push(`Status changed from ${existing.status.toUpperCase()} to ${nextStatus.toUpperCase()}`);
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
