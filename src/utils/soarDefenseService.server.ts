import Database from "better-sqlite3";
import crypto from "crypto";
import dns from "dns";
import fs from "fs";
import net from "net";
import path from "path";
import geoip from "geoip-lite";
import nodemailer from "nodemailer";
import {
  listIocRecords,
  upsertIocRecord,
} from "./iocDatabaseService.server.ts";
import {
  dispatchSiemNotification,
  getRetentionPolicy,
  getSiemExecutiveSummary,
  getSmtpConfigStatus,
  invalidateIocMatchCache,
  listMonitoredDevices,
  listSavedLogQueries,
  listWebhookChannels,
} from "./syslogResponseAutomation.server.ts";
import {
  createSocCase,
  listAuditLogs,
  listSocCases,
  recordAuditEvent,
  getSocCaseById,
} from "./socGovernanceService.server.ts";

export type SoarSeverity = "Low" | "Medium" | "High" | "Critical";
export type SoarTriggerType = "any" | "alert" | "correlation" | "ioc_match";
export type SoarActionType = "add_to_edl" | "create_case" | "enrich_ioc" | "notify_webhooks";
export type SoarQueueStatus = "pending" | "executed" | "rejected" | "failed";

export interface EdlEntryRecord {
  id: string;
  ip: string;
  reason: string;
  source: string;
  severity: SoarSeverity;
  status: "active" | "revoked";
  addedBy: string;
  createdAt: string;
  expiresAt: string | null;
}

export interface EdlAllowlistRecord {
  id: string;
  cidrOrIp: string;
  label: string;
  createdBy: string;
  createdAt: string;
}

export interface EdlFeedConfig {
  tokenRequired: boolean;
  feedToken: string;
  defaultTtlHours: number;
  includeComments: boolean;
  lastFetchedAt: string | null;
  fetchCount: number;
}

export type SoarConditionLogic = "ALL" | "ANY";
export type SoarConditionField = "title" | "summary" | "mitreTactic" | "targetHost" | "targetIp" | "geoCountry";
export type SoarConditionOperator =
  | "contains"
  | "not_contains"
  | "equals"
  | "not_equals"
  | "starts_with"
  | "in_cidr"
  | "matches_regex";

export interface SoarConditionRule {
  id: string;
  field: SoarConditionField;
  operator: SoarConditionOperator;
  value: string;
}

export interface SoarActionConfig {
  caseTitleTemplate?: string;
  caseAssignee?: string;
  caseSeverity?: "match_event" | SoarSeverity;
  caseTags?: string[];
  enrichVerdict?: "Malicious" | "Suspicious";
  enrichConfidence?: number;
  enrichTags?: string[];
  enrichPerformRdns?: boolean;
  edlTtlHours?: number;
}

export interface SoarPlaybookRecord {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  triggerType: SoarTriggerType;
  minSeverity: SoarSeverity;
  keywordFilter: string;
  publicIpOnly: boolean;
  requireApproval: boolean;
  conditionLogic: SoarConditionLogic;
  conditions: SoarConditionRule[];
  actionConfig: SoarActionConfig;
  actions: SoarActionType[];
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
}

export interface SoarActionOutcome {
  action: SoarActionType;
  status: "ok" | "skipped" | "error";
  detail: string;
}

export interface SoarQueueItemRecord {
  id: string;
  playbookId: string;
  playbookName: string;
  status: SoarQueueStatus;
  triggerType: string;
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string | null;
  mitreTactic: string;
  actions: SoarActionType[];
  executionResults: SoarActionOutcome[];
  createdAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
}

export interface ExecutiveDigestConfig {
  enabled: boolean;
  cadence: "daily" | "weekly";
  dayOfWeek: number; // 0=Sun .. 6=Sat
  utcHour: number; // 0..23
  recipients: string[];
  lastSentAt: string | null;
  lastStatus: string | null;
  lastError: string | null;
}

export interface MitreTechniqueCoverage {
  id: string;
  name: string;
  tactic: string;
  tacticOrder: number;
  description: string;
  status: "active_hit" | "covered" | "gap";
  matchedRules: Array<{ id: string; name: string; hitCount: number }>;
  alertHits: number;
  correlationHits: number;
  caseHits: number;
  recommendedRule: {
    name: string;
    description: string;
    pattern: string;
    alertSeverity: SoarSeverity;
    category: string;
    thresholdCount: number;
    windowSeconds: number;
  };
}

export interface MitreMatrixSnapshot {
  generatedAt: string;
  summary: {
    totalTechniques: number;
    coveredCount: number;
    activeHitCount: number;
    gapCount: number;
    coveragePercent: number;
  };
  tactics: Array<{
    name: string;
    order: number;
    covered: number;
    activeHits: number;
    total: number;
    techniques: MitreTechniqueCoverage[];
  }>;
}

export interface UnifiedIpInspectResult {
  ip: string;
  ipVersion: 4 | 6;
  isPrivate: boolean;
  inspectedAt: string;
  geo: {
    resolved: boolean;
    country: string;
    countryCode: string;
    city: string;
    region: string;
    lat: number | null;
    lon: number | null;
    timezone: string;
  };
  iocRecord: {
    id: string;
    verdict: string;
    severity: string;
    confidence: number;
    malwareFamily: string;
    threatActor: string;
    tags: string[];
    summary: string;
    updatedAt: string;
  } | null;
  edl: {
    blocked: boolean;
    allowlisted: boolean;
    allowlistMatch: string | null;
    entry: EdlEntryRecord | null;
  };
  siem: {
    eventCount: number;
    alertCount: number;
    correlationCount: number;
    recentEvents: Array<{
      id: number;
      receivedAt: string;
      hostname: string;
      vendor: string;
      severityName: string;
      action: string;
      message: string;
    }>;
    recentAlerts: Array<{
      id: string;
      createdAt: string;
      ruleName: string;
      severity: string;
      hostname: string;
      status: string;
      summary: string;
    }>;
    recentCorrelations: Array<{
      id: string;
      createdAt: string;
      playbookName: string;
      mitreTactic: string;
      severity: string;
      status: string;
      stageSummary: string;
    }>;
  };
  cases: Array<{
    id: string;
    caseNumber: string;
    title: string;
    severity: string;
    status: string;
    assignee: string;
    updatedAt: string;
  }>;
}

const SEV_RANK: Record<SoarSeverity, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

const EDL_CONFIG_KEY = "edl_feed_config_v1";
const DIGEST_CONFIG_KEY = "executive_digest_config_v1";

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "soar-defense.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS edl_entries (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'Manual',
    severity TEXT NOT NULL DEFAULT 'High',
    status TEXT NOT NULL DEFAULT 'active',
    added_by TEXT NOT NULL DEFAULT 'SOC Analyst',
    created_at TEXT NOT NULL,
    expires_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_edl_status ON edl_entries(status, created_at DESC);

  CREATE TABLE IF NOT EXISTS edl_allowlist (
    id TEXT PRIMARY KEY,
    cidr_or_ip TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS soar_playbooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    trigger_type TEXT NOT NULL DEFAULT 'any',
    min_severity TEXT NOT NULL DEFAULT 'High',
    keyword_filter TEXT NOT NULL DEFAULT '',
    public_ip_only INTEGER NOT NULL DEFAULT 1,
    require_approval INTEGER NOT NULL DEFAULT 1,
    actions_json TEXT NOT NULL DEFAULT '[]',
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS soar_action_queue (
    id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    playbook_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    trigger_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    target_ip TEXT,
    target_host TEXT,
    mitre_tactic TEXT NOT NULL DEFAULT '',
    actions_json TEXT NOT NULL DEFAULT '[]',
    execution_results_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_soar_queue_status ON soar_action_queue(status, created_at DESC);

  CREATE TABLE IF NOT EXISTS soar_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

// Safe additive migrations for custom criteria & per-action configuration columns
{
  const cols = new Set(
    (db.prepare("PRAGMA table_info(soar_playbooks)").all() as Array<{ name: string }>).map((c) => c.name)
  );
  if (!cols.has("condition_logic")) {
    db.exec("ALTER TABLE soar_playbooks ADD COLUMN condition_logic TEXT NOT NULL DEFAULT 'ALL'");
  }
  if (!cols.has("conditions_json")) {
    db.exec("ALTER TABLE soar_playbooks ADD COLUMN conditions_json TEXT NOT NULL DEFAULT '[]'");
  }
  if (!cols.has("action_config_json")) {
    db.exec("ALTER TABLE soar_playbooks ADD COLUMN action_config_json TEXT NOT NULL DEFAULT '{}'");
  }
}

// Seed safety allowlist so LAN/management networks can never be accidentally pushed into the Firewall EDL
const SEED_ALLOWLIST: Array<{ id: string; cidr: string; label: string }> = [
  { id: "allow-loopback", cidr: "127.0.0.0/8", label: "Localhost Loopback Safety Guard" },
  { id: "allow-rfc1918-10", cidr: "10.0.0.0/8", label: "RFC1918 Private Network (10.0.0.0/8)" },
  { id: "allow-rfc1918-172", cidr: "172.16.0.0/12", label: "RFC1918 Private Network (172.16.0.0/12)" },
  { id: "allow-rfc1918-192", cidr: "192.168.0.0/16", label: "RFC1918 Private Network (192.168.0.0/16)" },
];

const allowlistCount = (db.prepare("SELECT COUNT(*) as c FROM edl_allowlist").get() as { c: number }).c;
if (allowlistCount === 0) {
  const nowIso = new Date().toISOString();
  const stmt = db.prepare(
    "INSERT OR IGNORE INTO edl_allowlist (id, cidr_or_ip, label, created_by, created_at) VALUES (?, ?, ?, 'system', ?)"
  );
  for (const item of SEED_ALLOWLIST) {
    stmt.run(item.id, item.cidr, item.label, nowIso);
  }
}

// Seed 3 practical approve-first SOAR playbooks
const playbookCount = (db.prepare("SELECT COUNT(*) as c FROM soar_playbooks").get() as { c: number }).c;
if (playbookCount === 0) {
  const nowIso = new Date().toISOString();
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO soar_playbooks (
      id, name, description, enabled, trigger_type, min_severity, keyword_filter,
      public_ip_only, require_approval, actions_json, hit_count, last_triggered_at, created_at
    ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, 1, ?, 0, NULL, ?)
  `);
  stmt.run(
    "pb-bruteforce-edl",
    "External Brute-Force & Intrusion Containment",
    "When a High or Critical alert fires from a public IP, propose adding the IP to the Firewall EDL blocklist, saving it to the IOC Database, and opening an Incident Case.",
    "alert",
    "High",
    "",
    1,
    JSON.stringify(["add_to_edl", "enrich_ioc", "create_case"]),
    nowIso
  );
  stmt.run(
    "pb-ioc-hit-escalate",
    "Known Malicious IOC Immediate Containment",
    "When incoming syslog traffic matches an existing Malicious IOC, propose immediate Firewall EDL blocking, SOC case creation, and outbound webhook notification.",
    "ioc_match",
    "High",
    "",
    1,
    JSON.stringify(["add_to_edl", "create_case", "notify_webhooks"]),
    nowIso
  );
  stmt.run(
    "pb-corr-chain-response",
    "Multi-Stage Correlated Attack Escalation",
    "When a multi-stage correlation chain triggers across devices, queue a SOC Incident Case and perimeter EDL block for one-click analyst approval.",
    "correlation",
    "High",
    "",
    0,
    JSON.stringify(["create_case", "add_to_edl", "notify_webhooks"]),
    nowIso
  );
}

// =========================================================================
// IP & CIDR SAFETY HELPERS
// =========================================================================

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + (parts[3] >>> 0)) >>> 0;
}

function isIpInCidr(ip: string, cidrOrIp: string): boolean {
  const cleanIp = ip.trim().toLowerCase();
  const cleanTarget = cidrOrIp.trim().toLowerCase();
  if (!cleanIp || !cleanTarget) return false;
  if (cleanIp === cleanTarget) return true;
  if (net.isIP(cleanIp) === 4 && cleanTarget.includes("/")) {
    const [baseIp, prefixStr] = cleanTarget.split("/");
    const prefix = Number(prefixStr);
    if (net.isIP(baseIp) !== 4 || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false;
    }
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return ((ipv4ToInt(cleanIp) & mask) >>> 0) === ((ipv4ToInt(baseIp) & mask) >>> 0);
  }
  return false;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = String(rawIp || "").trim().toLowerCase();
  const ver = net.isIP(ip);
  if (ver === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ver === 6) {
    if (ip === "::1" || ip === "::") return true;
    if (ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("ff")) return true;
    return false;
  }
  return true;
}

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

function timingSafeStringMatch(a: string, b: string): boolean {
  const d1 = crypto.createHash("sha256").update(a).digest();
  const d2 = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(d1, d2);
}

// =========================================================================
// FIREWALL EDL (EXTERNAL DYNAMIC LIST) ENGINE
// =========================================================================

export function getEdlFeedConfig(): EdlFeedConfig {
  const row = db
    .prepare("SELECT value_json FROM soar_settings WHERE key = ?")
    .get(EDL_CONFIG_KEY) as { value_json: string } | undefined;

  if (!row) {
    const initial: EdlFeedConfig = {
      tokenRequired: false,
      feedToken: crypto.randomBytes(20).toString("hex"),
      defaultTtlHours: 72,
      includeComments: true,
      lastFetchedAt: null,
      fetchCount: 0,
    };
    saveEdlFeedConfig(initial);
    return initial;
  }

  try {
    const parsed = JSON.parse(row.value_json);
    return {
      tokenRequired: Boolean(parsed.tokenRequired),
      feedToken:
        typeof parsed.feedToken === "string" && parsed.feedToken.length >= 16
          ? parsed.feedToken
          : crypto.randomBytes(20).toString("hex"),
      defaultTtlHours: Math.max(0, Math.min(8760, Number(parsed.defaultTtlHours) || 72)),
      includeComments: parsed.includeComments !== false,
      lastFetchedAt: typeof parsed.lastFetchedAt === "string" ? parsed.lastFetchedAt : null,
      fetchCount: Number(parsed.fetchCount) || 0,
    };
  } catch {
    const fallback: EdlFeedConfig = {
      tokenRequired: false,
      feedToken: crypto.randomBytes(20).toString("hex"),
      defaultTtlHours: 72,
      includeComments: true,
      lastFetchedAt: null,
      fetchCount: 0,
    };
    saveEdlFeedConfig(fallback);
    return fallback;
  }
}

function saveEdlFeedConfig(cfg: EdlFeedConfig): void {
  db.prepare(
    `INSERT INTO soar_settings (key, value_json, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
  ).run(EDL_CONFIG_KEY, JSON.stringify(cfg), new Date().toISOString());
}

export function updateEdlFeedConfig(partial: Partial<EdlFeedConfig> & { rotateToken?: boolean }): EdlFeedConfig {
  const current = getEdlFeedConfig();
  const next: EdlFeedConfig = {
    ...current,
    tokenRequired: partial.tokenRequired !== undefined ? Boolean(partial.tokenRequired) : current.tokenRequired,
    defaultTtlHours:
      partial.defaultTtlHours !== undefined
        ? Math.max(0, Math.min(8760, Math.round(Number(partial.defaultTtlHours) || 0)))
        : current.defaultTtlHours,
    includeComments:
      partial.includeComments !== undefined ? Boolean(partial.includeComments) : current.includeComments,
    feedToken: partial.rotateToken ? crypto.randomBytes(20).toString("hex") : current.feedToken,
  };
  saveEdlFeedConfig(next);
  return next;
}

export function verifyEdlAccessToken(providedToken: string | undefined): boolean {
  const cfg = getEdlFeedConfig();
  if (!cfg.tokenRequired) return true;
  if (!providedToken || !providedToken.trim()) return false;
  return timingSafeStringMatch(providedToken.trim(), cfg.feedToken);
}

export function listEdlAllowlist(): EdlAllowlistRecord[] {
  const rows = db
    .prepare("SELECT id, cidr_or_ip, label, created_by, created_at FROM edl_allowlist ORDER BY created_at ASC")
    .all() as Array<{
    id: string;
    cidr_or_ip: string;
    label: string;
    created_by: string;
    created_at: string;
  }>;
  return rows.map((r) => ({
    id: r.id,
    cidrOrIp: r.cidr_or_ip,
    label: r.label,
    createdBy: r.created_by,
    createdAt: r.created_at,
  }));
}

export function checkEdlAllowlist(ip: string): { allowlisted: boolean; matchedRule: string | null } {
  const rules = listEdlAllowlist();
  for (const r of rules) {
    if (isIpInCidr(ip, r.cidrOrIp)) {
      return { allowlisted: true, matchedRule: `${r.cidrOrIp} (${r.label || "Protected"})` };
    }
  }
  return { allowlisted: false, matchedRule: null };
}

export function addEdlAllowlistRule(input: {
  cidrOrIp: string;
  label?: string;
  createdBy?: string;
}): { ok: boolean; error?: string; rule?: EdlAllowlistRecord } {
  const raw = String(input.cidrOrIp || "").trim();
  if (!raw) return { ok: false, error: "IP or CIDR is required." };

  if (raw.includes("/")) {
    const [base, prefixStr] = raw.split("/");
    const prefix = Number(prefixStr);
    if (net.isIP(base) !== 4 || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) {
      return { ok: false, error: "Provide a valid IPv4 CIDR (e.g. 203.0.113.0/24 with prefix /8 to /32)." };
    }
  } else if (net.isIP(raw) === 0) {
    return { ok: false, error: "Provide a valid IPv4/IPv6 address or IPv4 CIDR." };
  }

  const id = `allow-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const label = String(input.label || "Protected Subnet").trim().slice(0, 100);
  const createdBy = String(input.createdBy || "SOC Admin").trim().slice(0, 64);

  try {
    db.prepare(
      "INSERT INTO edl_allowlist (id, cidr_or_ip, label, created_by, created_at) VALUES (?, ?, ?, ?, ?)"
    ).run(id, raw, label, createdBy, nowIso);
  } catch {
    return { ok: false, error: `Allowlist rule '${raw}' already exists.` };
  }

  return {
    ok: true,
    rule: { id, cidrOrIp: raw, label, createdBy, createdAt: nowIso },
  };
}

export function deleteEdlAllowlistRule(id: string): boolean {
  const res = db.prepare("DELETE FROM edl_allowlist WHERE id = ?").run(id);
  return res.changes > 0;
}

function pruneExpiredEdlEntries(): void {
  const nowIso = new Date().toISOString();
  db.prepare(
    "UPDATE edl_entries SET status = 'revoked' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?"
  ).run(nowIso);
}

function mapEdlRow(r: any): EdlEntryRecord {
  return {
    id: r.id,
    ip: r.ip,
    reason: r.reason || "",
    source: r.source || "Manual",
    severity: r.severity || "High",
    status: r.status === "revoked" ? "revoked" : "active",
    addedBy: r.added_by || "SOC Analyst",
    createdAt: r.created_at,
    expiresAt: r.expires_at || null,
  };
}

export function listEdlEntries(includeRevoked = true): EdlEntryRecord[] {
  pruneExpiredEdlEntries();
  const sql = includeRevoked
    ? "SELECT * FROM edl_entries ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, created_at DESC LIMIT 500"
    : "SELECT * FROM edl_entries WHERE status = 'active' ORDER BY created_at DESC LIMIT 1000";
  const rows = db.prepare(sql).all();
  return rows.map(mapEdlRow);
}

export function addEdlEntry(input: {
  ip: string;
  reason?: string;
  source?: string;
  severity?: SoarSeverity;
  ttlHours?: number;
  addedBy?: string;
}): { ok: boolean; error?: string; entry?: EdlEntryRecord } {
  const ip = String(input.ip || "").trim();
  if (net.isIP(ip) === 0) {
    return { ok: false, error: `Invalid IP address: '${ip}'.` };
  }
  const allowCheck = checkEdlAllowlist(ip);
  if (allowCheck.allowlisted) {
    return {
      ok: false,
      error: `Refused: ${ip} matches EDL safety allowlist (${allowCheck.matchedRule}). Remove or adjust allowlist only if intentional.`,
    };
  }

  const cfg = getEdlFeedConfig();
  const ttlHours =
    input.ttlHours !== undefined ? Math.max(0, Math.min(8760, Number(input.ttlHours))) : cfg.defaultTtlHours;
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = ttlHours > 0 ? new Date(now.getTime() + ttlHours * 3600_000).toISOString() : null;
  const severity: SoarSeverity =
    input.severity === "Critical" || input.severity === "High" || input.severity === "Medium" || input.severity === "Low"
      ? input.severity
      : "High";
  const reason = String(input.reason || "SIEM Perimeter Block").trim().slice(0, 240);
  const source = String(input.source || "Manual").trim().slice(0, 64);
  const addedBy = String(input.addedBy || "SOC Analyst").trim().slice(0, 64);

  const existing = db.prepare("SELECT id FROM edl_entries WHERE ip = ?").get(ip) as { id: string } | undefined;
  const id = existing ? existing.id : `edl-${crypto.randomBytes(6).toString("hex")}`;

  db.prepare(
    `INSERT INTO edl_entries (id, ip, reason, source, severity, status, added_by, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
     ON CONFLICT(ip) DO UPDATE SET
       reason = excluded.reason,
       source = excluded.source,
       severity = excluded.severity,
       status = 'active',
       added_by = excluded.added_by,
       created_at = excluded.created_at,
       expires_at = excluded.expires_at`
  ).run(id, ip, reason, source, severity, addedBy, nowIso, expiresAt);

  const row = db.prepare("SELECT * FROM edl_entries WHERE ip = ?").get(ip);
  return { ok: true, entry: mapEdlRow(row) };
}

export function setEdlEntryStatus(id: string, status: "active" | "revoked"): EdlEntryRecord | null {
  const existing = db.prepare("SELECT * FROM edl_entries WHERE id = ?").get(id);
  if (!existing) return null;
  db.prepare("UPDATE edl_entries SET status = ? WHERE id = ?").run(status, id);
  const updated = db.prepare("SELECT * FROM edl_entries WHERE id = ?").get(id);
  return updated ? mapEdlRow(updated) : null;
}

export function deleteEdlEntry(id: string): boolean {
  const res = db.prepare("DELETE FROM edl_entries WHERE id = ?").run(id);
  return res.changes > 0;
}

export function renderEdlPlaintextFeed(format: "plain" | "mikrotik" = "plain"): string {
  pruneExpiredEdlEntries();
  const cfg = getEdlFeedConfig();
  const active = listEdlEntries(false);

  // Track firewall poll stats
  saveEdlFeedConfig({
    ...cfg,
    lastFetchedAt: new Date().toISOString(),
    fetchCount: cfg.fetchCount + 1,
  });

  if (format === "mikrotik") {
    const lines = [
      `# NetSec SIEM Firewall EDL Feed (MikroTik RouterOS)`,
      `# Generated: ${new Date().toISOString()} | Active Entries: ${active.length}`,
      `/ip firewall address-list remove [find list=siem_edl_blocklist]`,
    ];
    for (const e of active) {
      if (net.isIP(e.ip) === 4) {
        const safeComment = e.reason.replace(/["\r\n]/g, " ").slice(0, 80);
        lines.push(`/ip firewall address-list add list=siem_edl_blocklist address=${e.ip} comment="${safeComment}"`);
      }
    }
    return lines.join("\n") + "\n";
  }

  const lines: string[] = [];
  if (cfg.includeComments) {
    lines.push(`# NetSec On-Premise SIEM External Dynamic List (EDL)`);
    lines.push(`# Compatible with FortiGate, Palo Alto PAN-OS, pfSense/OPNsense, Suricata`);
    lines.push(`# Updated: ${new Date().toISOString()} | Active Blocked IPs: ${active.length}`);
  }
  for (const e of active) {
    lines.push(e.ip);
  }
  return lines.join("\n") + "\n";
}

// =========================================================================
// VISUAL IF-THEN SOAR PLAYBOOKS & APPROVE-FIRST QUEUE
// =========================================================================

const VALID_COND_FIELDS: SoarConditionField[] = [
  "title",
  "summary",
  "mitreTactic",
  "targetHost",
  "targetIp",
  "geoCountry",
];
const VALID_COND_OPS: SoarConditionOperator[] = [
  "contains",
  "not_contains",
  "equals",
  "not_equals",
  "starts_with",
  "in_cidr",
  "matches_regex",
];

function sanitizeConditions(raw: unknown): SoarConditionRule[] {
  if (!Array.isArray(raw)) return [];
  const out: SoarConditionRule[] = [];
  for (const item of raw.slice(0, 12)) {
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    const field = VALID_COND_FIELDS.includes(obj.field as SoarConditionField)
      ? (obj.field as SoarConditionField)
      : null;
    const operator = VALID_COND_OPS.includes(obj.operator as SoarConditionOperator)
      ? (obj.operator as SoarConditionOperator)
      : null;
    const value = String(obj.value ?? "").trim().slice(0, 160);
    if (!field || !operator || !value) continue;
    out.push({
      id: typeof obj.id === "string" && obj.id.trim() ? obj.id.trim().slice(0, 48) : `cond-${crypto.randomBytes(4).toString("hex")}`,
      field,
      operator,
      value,
    });
  }
  return out;
}

function sanitizeActionConfig(raw: unknown): SoarActionConfig {
  if (!raw || typeof raw !== "object") return {};
  const o = raw as Record<string, unknown>;
  const cfg: SoarActionConfig = {};
  if (typeof o.caseTitleTemplate === "string" && o.caseTitleTemplate.trim()) {
    cfg.caseTitleTemplate = o.caseTitleTemplate.trim().slice(0, 160);
  }
  if (typeof o.caseAssignee === "string" && o.caseAssignee.trim()) {
    cfg.caseAssignee = o.caseAssignee.trim().slice(0, 80);
  }
  if (
    o.caseSeverity === "match_event" ||
    o.caseSeverity === "Critical" ||
    o.caseSeverity === "High" ||
    o.caseSeverity === "Medium" ||
    o.caseSeverity === "Low"
  ) {
    cfg.caseSeverity = o.caseSeverity;
  }
  if (Array.isArray(o.caseTags)) {
    cfg.caseTags = o.caseTags
      .map((t) => String(t).trim().slice(0, 32))
      .filter(Boolean)
      .slice(0, 8);
  }
  if (o.enrichVerdict === "Malicious" || o.enrichVerdict === "Suspicious") {
    cfg.enrichVerdict = o.enrichVerdict;
  }
  if (typeof o.enrichConfidence === "number" && Number.isFinite(o.enrichConfidence)) {
    cfg.enrichConfidence = Math.max(10, Math.min(100, Math.round(o.enrichConfidence)));
  }
  if (Array.isArray(o.enrichTags)) {
    cfg.enrichTags = o.enrichTags
      .map((t) => String(t).trim().slice(0, 32))
      .filter(Boolean)
      .slice(0, 8);
  }
  if (typeof o.enrichPerformRdns === "boolean") {
    cfg.enrichPerformRdns = o.enrichPerformRdns;
  }
  if (typeof o.edlTtlHours === "number" && Number.isFinite(o.edlTtlHours)) {
    cfg.edlTtlHours = Math.max(0, Math.min(8760, Math.round(o.edlTtlHours)));
  }
  return cfg;
}

function mapPlaybookRow(r: any): SoarPlaybookRecord {
  let actions: SoarActionType[] = [];
  try {
    const parsed = JSON.parse(r.actions_json || "[]");
    if (Array.isArray(parsed)) actions = parsed;
  } catch {
    actions = [];
  }
  let conditions: SoarConditionRule[] = [];
  try {
    conditions = sanitizeConditions(JSON.parse(r.conditions_json || "[]"));
  } catch {
    conditions = [];
  }
  let actionConfig: SoarActionConfig = {};
  try {
    actionConfig = sanitizeActionConfig(JSON.parse(r.action_config_json || "{}"));
  } catch {
    actionConfig = {};
  }
  return {
    id: r.id,
    name: r.name,
    description: r.description || "",
    enabled: r.enabled === 1,
    triggerType: r.trigger_type,
    minSeverity: r.min_severity,
    keywordFilter: r.keyword_filter || "",
    publicIpOnly: r.public_ip_only === 1,
    requireApproval: r.require_approval === 1,
    conditionLogic: r.condition_logic === "ANY" ? "ANY" : "ALL",
    conditions,
    actionConfig,
    actions,
    hitCount: Number(r.hit_count) || 0,
    lastTriggeredAt: r.last_triggered_at || null,
    createdAt: r.created_at,
  };
}

function mapQueueRow(r: any): SoarQueueItemRecord {
  let actions: SoarActionType[] = [];
  let executionResults: SoarActionOutcome[] = [];
  try {
    actions = JSON.parse(r.actions_json || "[]");
  } catch {
    actions = [];
  }
  try {
    executionResults = JSON.parse(r.execution_results_json || "[]");
  } catch {
    executionResults = [];
  }
  return {
    id: r.id,
    playbookId: r.playbook_id,
    playbookName: r.playbook_name,
    status: r.status,
    triggerType: r.trigger_type,
    severity: r.severity,
    title: r.title,
    summary: r.summary || "",
    targetIp: r.target_ip || null,
    targetHost: r.target_host || null,
    mitreTactic: r.mitre_tactic || "",
    actions,
    executionResults,
    createdAt: r.created_at,
    decidedBy: r.decided_by || null,
    decidedAt: r.decided_at || null,
  };
}

export function listSoarPlaybooks(): SoarPlaybookRecord[] {
  const rows = db.prepare("SELECT * FROM soar_playbooks ORDER BY created_at ASC").all();
  return rows.map(mapPlaybookRow);
}

export function createSoarPlaybook(input: {
  name: string;
  description?: string;
  enabled?: boolean;
  triggerType?: SoarTriggerType;
  minSeverity?: SoarSeverity;
  keywordFilter?: string;
  publicIpOnly?: boolean;
  requireApproval?: boolean;
  conditionLogic?: SoarConditionLogic;
  conditions?: SoarConditionRule[];
  actionConfig?: SoarActionConfig;
  actions?: SoarActionType[];
}): { ok: boolean; error?: string; playbook?: SoarPlaybookRecord } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Playbook name is required." };

  const validActions: SoarActionType[] = ["add_to_edl", "create_case", "enrich_ioc", "notify_webhooks"];
  const actions = Array.from(
    new Set((Array.isArray(input.actions) ? input.actions : []).filter((a): a is SoarActionType => validActions.includes(a)))
  );
  if (actions.length === 0) {
    return { ok: false, error: "Select at least one response action for this playbook." };
  }

  const triggerType: SoarTriggerType =
    input.triggerType === "alert" ||
    input.triggerType === "correlation" ||
    input.triggerType === "ioc_match" ||
    input.triggerType === "any"
      ? input.triggerType
      : "any";
  const minSeverity: SoarSeverity =
    input.minSeverity === "Critical" ||
    input.minSeverity === "High" ||
    input.minSeverity === "Medium" ||
    input.minSeverity === "Low"
      ? input.minSeverity
      : "High";

  const conditionLogic: SoarConditionLogic = input.conditionLogic === "ANY" ? "ANY" : "ALL";
  const conditions = sanitizeConditions(input.conditions);
  const actionConfig = sanitizeActionConfig(input.actionConfig);

  const id = `pb-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();

  db.prepare(`
    INSERT INTO soar_playbooks (
      id, name, description, enabled, trigger_type, min_severity, keyword_filter,
      public_ip_only, require_approval, condition_logic, conditions_json, action_config_json,
      actions_json, hit_count, last_triggered_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
  `).run(
    id,
    name,
    String(input.description || "").trim().slice(0, 400),
    input.enabled === false ? 0 : 1,
    triggerType,
    minSeverity,
    String(input.keywordFilter || "").trim().slice(0, 120),
    input.publicIpOnly === false ? 0 : 1,
    input.requireApproval === false ? 0 : 1,
    conditionLogic,
    JSON.stringify(conditions),
    JSON.stringify(actionConfig),
    JSON.stringify(actions),
    nowIso
  );

  const created = db.prepare("SELECT * FROM soar_playbooks WHERE id = ?").get(id);
  return { ok: true, playbook: mapPlaybookRow(created) };
}

export function updateSoarPlaybook(
  id: string,
  updates: Partial<{
    name: string;
    description: string;
    enabled: boolean;
    triggerType: SoarTriggerType;
    minSeverity: SoarSeverity;
    keywordFilter: string;
    publicIpOnly: boolean;
    requireApproval: boolean;
    conditionLogic: SoarConditionLogic;
    conditions: SoarConditionRule[];
    actionConfig: SoarActionConfig;
    actions: SoarActionType[];
  }>
): SoarPlaybookRecord | null {
  const existing = db.prepare("SELECT * FROM soar_playbooks WHERE id = ?").get(id);
  if (!existing) return null;
  const cur = mapPlaybookRow(existing);

  const validActions: SoarActionType[] = ["add_to_edl", "create_case", "enrich_ioc", "notify_webhooks"];
  const nextActions = Array.isArray(updates.actions)
    ? Array.from(new Set(updates.actions.filter((a): a is SoarActionType => validActions.includes(a))))
    : cur.actions;
  const nextConditions = updates.conditions !== undefined ? sanitizeConditions(updates.conditions) : cur.conditions;
  const nextActionConfig =
    updates.actionConfig !== undefined ? sanitizeActionConfig(updates.actionConfig) : cur.actionConfig;
  const nextLogic: SoarConditionLogic =
    updates.conditionLogic === "ANY" || updates.conditionLogic === "ALL"
      ? updates.conditionLogic
      : cur.conditionLogic;

  db.prepare(`
    UPDATE soar_playbooks
    SET name = ?, description = ?, enabled = ?, trigger_type = ?, min_severity = ?,
        keyword_filter = ?, public_ip_only = ?, require_approval = ?,
        condition_logic = ?, conditions_json = ?, action_config_json = ?, actions_json = ?
    WHERE id = ?
  `).run(
    updates.name !== undefined ? String(updates.name).trim().slice(0, 120) || cur.name : cur.name,
    updates.description !== undefined ? String(updates.description).trim().slice(0, 400) : cur.description,
    updates.enabled !== undefined ? (updates.enabled ? 1 : 0) : cur.enabled ? 1 : 0,
    updates.triggerType || cur.triggerType,
    updates.minSeverity || cur.minSeverity,
    updates.keywordFilter !== undefined ? String(updates.keywordFilter).trim().slice(0, 120) : cur.keywordFilter,
    updates.publicIpOnly !== undefined ? (updates.publicIpOnly ? 1 : 0) : cur.publicIpOnly ? 1 : 0,
    updates.requireApproval !== undefined ? (updates.requireApproval ? 1 : 0) : cur.requireApproval ? 1 : 0,
    nextLogic,
    JSON.stringify(nextConditions),
    JSON.stringify(nextActionConfig),
    JSON.stringify(nextActions.length > 0 ? nextActions : cur.actions),
    id
  );

  const updated = db.prepare("SELECT * FROM soar_playbooks WHERE id = ?").get(id);
  return updated ? mapPlaybookRow(updated) : null;
}

export function deleteSoarPlaybook(id: string): boolean {
  const res = db.prepare("DELETE FROM soar_playbooks WHERE id = ?").run(id);
  return res.changes > 0;
}

export function listSoarActionQueue(statusFilter?: string): {
  items: SoarQueueItemRecord[];
  counts: { pending: number; executed: number; rejected: number; failed: number };
} {
  const where = statusFilter && statusFilter !== "all" ? "WHERE status = ?" : "";
  const rows = where
    ? db.prepare(`SELECT * FROM soar_action_queue ${where} ORDER BY created_at DESC LIMIT 120`).all(statusFilter)
    : db.prepare("SELECT * FROM soar_action_queue ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 120").all();

  const countRows = db
    .prepare("SELECT status, COUNT(*) as c FROM soar_action_queue GROUP BY status")
    .all() as Array<{ status: SoarQueueStatus; c: number }>;

  const counts = { pending: 0, executed: 0, rejected: 0, failed: 0 };
  for (const r of countRows) {
    if (r.status in counts) counts[r.status] = r.c;
  }

  return { items: rows.map(mapQueueRow), counts };
}

async function lookupReverseDnsSafe(ip: string, timeoutMs = 1200): Promise<string | null> {
  if (!net.isIP(ip) || isPrivateOrReservedIp(ip)) return null;
  try {
    const res = await Promise.race<string[] | null>([
      dns.promises.reverse(ip).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
    ]);
    return Array.isArray(res) && res.length > 0 ? String(res[0]).slice(0, 120) : null;
  } catch {
    return null;
  }
}

function interpolateCaseTemplate(
  template: string,
  vars: { title: string; ip: string; host: string; severity: string; country: string }
): string {
  return template
    .replace(/\{title\}/gi, vars.title)
    .replace(/\{ip\}/gi, vars.ip || "N/A")
    .replace(/\{host\}/gi, vars.host || "unknown-host")
    .replace(/\{severity\}/gi, vars.severity)
    .replace(/\{country\}/gi, vars.country || "Unknown")
    .slice(0, 180);
}

function evaluateSingleCondition(
  cond: SoarConditionRule,
  evt: {
    title: string;
    summary: string;
    mitreTactic?: string;
    targetHost?: string | null;
    targetIp?: string | null;
  },
  geoCountry: string
): { passed: boolean; actual: string } {
  const fieldVal = (() => {
    switch (cond.field) {
      case "title":
        return evt.title || "";
      case "summary":
        return evt.summary || "";
      case "mitreTactic":
        return evt.mitreTactic || "";
      case "targetHost":
        return evt.targetHost || "";
      case "targetIp":
        return evt.targetIp || "";
      case "geoCountry":
        return geoCountry || "";
      default:
        return "";
    }
  })();

  const actualLower = fieldVal.toLowerCase();
  const expected = cond.value.trim();
  const expectedLower = expected.toLowerCase();

  let passed = false;
  switch (cond.operator) {
    case "contains":
      passed = actualLower.includes(expectedLower);
      break;
    case "not_contains":
      passed = !actualLower.includes(expectedLower);
      break;
    case "equals":
      passed = actualLower === expectedLower;
      break;
    case "not_equals":
      passed = actualLower !== expectedLower;
      break;
    case "starts_with":
      passed = actualLower.startsWith(expectedLower);
      break;
    case "in_cidr":
      passed = Boolean(fieldVal && net.isIP(fieldVal) && isIpInCidr(fieldVal, expected));
      break;
    case "matches_regex":
      try {
        if (expected.length <= 100) {
          passed = new RegExp(expected, "i").test(fieldVal);
        }
      } catch {
        passed = false;
      }
      break;
  }

  return { passed, actual: fieldVal || "(empty)" };
}

export function evaluatePlaybookCriteriaCheck(
  pb: Pick<
    SoarPlaybookRecord,
    "triggerType" | "minSeverity" | "publicIpOnly" | "keywordFilter" | "conditionLogic" | "conditions"
  >,
  evt: {
    triggerType: "alert" | "correlation" | "ioc_match";
    severity: SoarSeverity;
    title: string;
    summary: string;
    targetIp?: string | null;
    targetHost?: string | null;
    mitreTactic?: string;
  }
): {
  matched: boolean;
  geo: { country: string; city: string; lat: number | null; lon: number | null } | null;
  checks: Array<{ label: string; passed: boolean; actual: string }>;
} {
  const targetIp = evt.targetIp && net.isIP(evt.targetIp.trim()) ? evt.targetIp.trim() : null;
  const geoLookup = targetIp && !isPrivateOrReservedIp(targetIp) ? geoip.lookup(targetIp) : null;
  const geoCountry = geoLookup?.country || "";
  const geo = geoLookup
    ? {
        country: geoLookup.country || "Unknown",
        city: geoLookup.city || "",
        lat: Array.isArray(geoLookup.ll) && typeof geoLookup.ll[0] === "number" ? geoLookup.ll[0] : null,
        lon: Array.isArray(geoLookup.ll) && typeof geoLookup.ll[1] === "number" ? geoLookup.ll[1] : null,
      }
    : null;

  const checks: Array<{ label: string; passed: boolean; actual: string }> = [];

  const triggerOk = pb.triggerType === "any" || pb.triggerType === evt.triggerType;
  checks.push({
    label: `Trigger is ${pb.triggerType}`,
    passed: triggerOk,
    actual: evt.triggerType,
  });

  const sevOk = SEV_RANK[evt.severity] >= SEV_RANK[pb.minSeverity];
  checks.push({
    label: `Severity >= ${pb.minSeverity}`,
    passed: sevOk,
    actual: evt.severity,
  });

  if (pb.publicIpOnly) {
    const pubOk = Boolean(targetIp && !isPrivateOrReservedIp(targetIp));
    checks.push({
      label: "Target IP is external / public",
      passed: pubOk,
      actual: targetIp || "(no valid IP)",
    });
  }

  if (pb.keywordFilter.trim()) {
    const hay = `${evt.title} ${evt.summary} ${evt.mitreTactic || ""}`.toLowerCase();
    const kwOk = hay.includes(pb.keywordFilter.trim().toLowerCase());
    checks.push({
      label: `Keyword contains "${pb.keywordFilter.trim()}"`,
      passed: kwOk,
      actual: evt.title.slice(0, 60),
    });
  }

  let customConditionsOk = true;
  if (pb.conditions.length > 0) {
    const customResults = pb.conditions.map((cond) => {
      const res = evaluateSingleCondition(cond, { ...evt, targetIp }, geoCountry);
      checks.push({
        label: `${cond.field} ${cond.operator.replace(/_/g, " ")} "${cond.value}"`,
        passed: res.passed,
        actual: res.actual,
      });
      return res.passed;
    });
    customConditionsOk =
      pb.conditionLogic === "ANY" ? customResults.some(Boolean) : customResults.every(Boolean);
  }

  const baseOk = checks
    .slice(0, checks.length - pb.conditions.length)
    .every((c) => c.passed);

  return {
    matched: baseOk && customConditionsOk,
    geo,
    checks,
  };
}

export function testSoarPlaybookCriteria(
  draft: {
    name?: string;
    triggerType?: SoarTriggerType;
    minSeverity?: SoarSeverity;
    keywordFilter?: string;
    publicIpOnly?: boolean;
    conditionLogic?: SoarConditionLogic;
    conditions?: SoarConditionRule[];
    actions?: SoarActionType[];
    actionConfig?: SoarActionConfig;
  },
  sampleEvent: {
    triggerType?: "alert" | "correlation" | "ioc_match";
    severity?: SoarSeverity;
    title?: string;
    summary?: string;
    targetIp?: string | null;
    targetHost?: string | null;
    mitreTactic?: string;
  }
) {
  const normalizedPb = {
    triggerType: (draft.triggerType || "any") as SoarTriggerType,
    minSeverity: (draft.minSeverity || "High") as SoarSeverity,
    keywordFilter: String(draft.keywordFilter || ""),
    publicIpOnly: draft.publicIpOnly !== false,
    conditionLogic: (draft.conditionLogic === "ANY" ? "ANY" : "ALL") as SoarConditionLogic,
    conditions: sanitizeConditions(draft.conditions),
  };
  const normalizedEvt = {
    triggerType: (sampleEvent.triggerType || "alert") as "alert" | "correlation" | "ioc_match",
    severity: (sampleEvent.severity || "High") as SoarSeverity,
    title: String(sampleEvent.title || "Sample Detection Event"),
    summary: String(sampleEvent.summary || "Sample SIEM alert payload."),
    targetIp: sampleEvent.targetIp || null,
    targetHost: sampleEvent.targetHost || null,
    mitreTactic: String(sampleEvent.mitreTactic || ""),
  };

  const evalRes = evaluatePlaybookCriteriaCheck(normalizedPb, normalizedEvt);
  const cfg = sanitizeActionConfig(draft.actionConfig);
  const previewCaseTitle = interpolateCaseTemplate(cfg.caseTitleTemplate || "[SOAR] {title}", {
    title: normalizedEvt.title,
    ip: normalizedEvt.targetIp || "",
    host: normalizedEvt.targetHost || "",
    severity: normalizedEvt.severity,
    country: evalRes.geo?.country || "Unknown",
  });

  return {
    matched: evalRes.matched,
    geo: evalRes.geo,
    checks: evalRes.checks,
    previewCaseTitle,
    previewActions: Array.isArray(draft.actions) ? draft.actions : [],
  };
}

export interface SoarSimulatedActionPreview {
  action: SoarActionType;
  order: number;
  status: "would_execute" | "would_skip" | "blocked_by_guardrail";
  summary: string;
  details: Record<string, string | number | boolean | string[] | null>;
}

export interface SoarPlaybookSimulationResult {
  playbookId: string;
  playbookName: string;
  description: string;
  enabled: boolean;
  requireApproval: boolean;
  triggerType: SoarTriggerType;
  minSeverity: SoarSeverity;
  conditionLogic: SoarConditionLogic;
  conditionsCount: number;
  matched: boolean;
  wouldTriggerLive: boolean;
  executionMode: "would_auto_execute" | "would_queue_approval" | "disabled_match" | "no_match";
  checks: Array<{ label: string; passed: boolean; actual: string }>;
  simulatedActions: SoarSimulatedActionPreview[];
}

export interface SoarSandboxSimulationResponse {
  evaluatedAt: string;
  durationMs: number;
  dryRun: true;
  normalizedPayload: {
    triggerType: "alert" | "correlation" | "ioc_match";
    severity: SoarSeverity;
    title: string;
    summary: string;
    targetIp: string | null;
    targetHost: string | null;
    mitreTactic: string;
  };
  context: {
    ipValid: boolean;
    isPrivateIp: boolean;
    geo: { country: string; city: string; region: string; lat: number | null; lon: number | null; timezone: string } | null;
    rdns: string | null;
    allowlistBlocked: boolean;
    allowlistRule: string | null;
    alreadyInEdl: boolean;
    existingIocVerdict: string | null;
    enabledWebhookChannels: Array<{ name: string; type: string; minSeverity: string }>;
  };
  summary: {
    totalEvaluated: number;
    matchedCount: number;
    wouldAutoExecuteCount: number;
    wouldQueueCount: number;
    disabledMatchedCount: number;
    noMatchCount: number;
  };
  results: SoarPlaybookSimulationResult[];
}

function normalizeIncomingAlertPayload(raw: Record<string, unknown>): {
  triggerType: "alert" | "correlation" | "ioc_match";
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string | null;
  mitreTactic: string;
} {
  const rawTrigger = String(raw.triggerType ?? raw.eventType ?? raw.event_type ?? "alert")
    .trim()
    .toLowerCase();
  const triggerType: "alert" | "correlation" | "ioc_match" =
    rawTrigger === "correlation" || rawTrigger === "correlated"
      ? "correlation"
      : rawTrigger === "ioc_match" || rawTrigger === "ioc"
      ? "ioc_match"
      : "alert";

  const rawSev = String(raw.severity ?? raw.level ?? "High").trim().toLowerCase();
  const severity: SoarSeverity =
    rawSev === "critical" || rawSev === "crit" || rawSev === "emerg"
      ? "Critical"
      : rawSev === "high" || rawSev === "err" || rawSev === "error"
      ? "High"
      : rawSev === "medium" || rawSev === "med" || rawSev === "warn" || rawSev === "warning"
      ? "Medium"
      : rawSev === "low" || rawSev === "info" || rawSev === "notice"
      ? "Low"
      : "High";

  const title = String(raw.title ?? raw.ruleName ?? raw.rule_name ?? raw.alert ?? raw.signature ?? "Simulated SIEM Alert")
    .trim()
    .slice(0, 200) || "Simulated SIEM Alert";

  const summary = String(raw.summary ?? raw.message ?? raw.description ?? raw.details ?? "Simulated incoming alert payload.")
    .trim()
    .slice(0, 1000) || "Simulated incoming alert payload.";

  const candidateIp = String(raw.targetIp ?? raw.srcIp ?? raw.src_ip ?? raw.sourceIp ?? raw.source_ip ?? raw.ip ?? "").trim();
  const targetIp = candidateIp && net.isIP(candidateIp) !== 0 ? candidateIp : null;

  const candidateHost = String(raw.targetHost ?? raw.hostname ?? raw.host ?? raw.device ?? raw.sensor ?? "").trim();
  const targetHost = candidateHost ? candidateHost.slice(0, 120) : null;

  const mitreTactic = String(raw.mitreTactic ?? raw.mitre_tactic ?? raw.mitre ?? raw.tactic ?? raw.category ?? "")
    .trim()
    .slice(0, 120);

  return {
    triggerType,
    severity,
    title,
    summary,
    targetIp,
    targetHost,
    mitreTactic,
  };
}

export async function simulateAlertAgainstPlaybooks(input: {
  payload: Record<string, unknown>;
  playbookIds?: string[];
  includeDisabled?: boolean;
  performLiveRdns?: boolean;
}): Promise<SoarSandboxSimulationResponse> {
  const startedAt = Date.now();
  const normalizedPayload = normalizeIncomingAlertPayload(input.payload || {});
  const targetIp = normalizedPayload.targetIp;
  const ipValid = Boolean(targetIp && net.isIP(targetIp) !== 0);
  const isPrivateIp = ipValid && targetIp ? isPrivateOrReservedIp(targetIp) : false;

  const geoLookup = ipValid && !isPrivateIp && targetIp ? geoip.lookup(targetIp) : null;
  const geo = geoLookup
    ? {
        country: geoLookup.country || "Unknown",
        city: geoLookup.city || "",
        region: geoLookup.region || "",
        lat: Array.isArray(geoLookup.ll) && typeof geoLookup.ll[0] === "number" ? geoLookup.ll[0] : null,
        lon: Array.isArray(geoLookup.ll) && typeof geoLookup.ll[1] === "number" ? geoLookup.ll[1] : null,
        timezone: geoLookup.timezone || "Unknown",
      }
    : null;

  const rdns =
    input.performLiveRdns && ipValid && !isPrivateIp && targetIp
      ? await lookupReverseDnsSafe(targetIp, 1200)
      : null;

  const allowCheck = ipValid && targetIp ? checkEdlAllowlist(targetIp) : { allowlisted: false, matchedRule: null };
  const activeEdlRow =
    ipValid && targetIp
      ? (db.prepare("SELECT id FROM edl_entries WHERE ip = ? AND status = 'active'").get(targetIp) as { id: string } | undefined)
      : undefined;
  const alreadyInEdl = Boolean(activeEdlRow);

  const existingIoc =
    ipValid && targetIp
      ? listIocRecords({ q: targetIp, type: "ip" }).find((r) => r.indicator.toLowerCase() === targetIp.toLowerCase()) || null
      : null;

  const allWebhooks = listWebhookChannels();
  const enabledWebhooks = allWebhooks
    .filter((w) => w.enabled)
    .map((w) => ({ name: w.name, type: w.type, minSeverity: w.minSeverity }));

  const edlCfg = getEdlFeedConfig();
  const includeDisabled = input.includeDisabled !== false;
  const selectedIdSet =
    Array.isArray(input.playbookIds) && input.playbookIds.length > 0
      ? new Set(input.playbookIds.map((id) => String(id)))
      : null;

  const playbooks = listSoarPlaybooks().filter((pb) => {
    if (selectedIdSet) return selectedIdSet.has(pb.id);
    return includeDisabled ? true : pb.enabled;
  });

  const locationStr = [geo?.city, geo?.region, geo?.country].filter(Boolean).join(", ") || "Unknown";

  const results: SoarPlaybookSimulationResult[] = playbooks.map((pb) => {
    const evalRes = evaluatePlaybookCriteriaCheck(pb, normalizedPayload);
    const orderedActions = [...pb.actions].sort((a, b) => {
      const rank = (x: SoarActionType) => (x === "enrich_ioc" ? 0 : x === "create_case" ? 1 : x === "add_to_edl" ? 2 : 3);
      return rank(a) - rank(b);
    });

    const cfg = pb.actionConfig || {};
    const simulatedActions: SoarSimulatedActionPreview[] = orderedActions.map((action, idx) => {
      const order = idx + 1;
      if (action === "enrich_ioc") {
        if (!ipValid || !targetIp) {
          return {
            action,
            order,
            status: "would_skip",
            summary: "Would skip: no valid IP address present in payload.",
            details: { targetIp: null },
          };
        }
        if (isPrivateIp) {
          return {
            action,
            order,
            status: "blocked_by_guardrail",
            summary: `Would skip private/internal IP ${targetIp} (RFC1918 / reserved guard).`,
            details: { targetIp, isPrivateIp: true },
          };
        }
        const verdict =
          cfg.enrichVerdict ||
          (normalizedPayload.severity === "Critical" || normalizedPayload.severity === "High" ? "Malicious" : "Suspicious");
        const confidence = cfg.enrichConfidence ?? (normalizedPayload.severity === "Critical" ? 92 : 82);
        const tags = Array.from(
          new Set([
            "soar-enriched",
            "siem-attacker",
            ...(geo?.country ? [geo.country.toLowerCase()] : []),
            ...(Array.isArray(cfg.enrichTags) ? cfg.enrichTags : []),
          ])
        );
        return {
          action,
          order,
          status: "would_execute",
          summary: `${existingIoc ? "Would update existing" : "Would create"} IOC record for ${targetIp} as ${verdict} (${confidence}% confidence).`,
          details: {
            indicator: targetIp,
            operation: existingIoc ? `Update (current: ${existingIoc.verdict})` : "Insert New IOC",
            verdict,
            confidence,
            geoLocation: locationStr,
            reverseDns: rdns || (cfg.enrichPerformRdns === false ? "Disabled" : "Resolved on execution"),
            tags,
          },
        };
      }

      if (action === "create_case") {
        const caseTitle = interpolateCaseTemplate(cfg.caseTitleTemplate || "[SOAR] {title}", {
          title: normalizedPayload.title,
          ip: targetIp || "",
          host: normalizedPayload.targetHost || "",
          severity: normalizedPayload.severity,
          country: geo?.country || "Unknown",
        });
        const caseSeverity: SoarSeverity =
          cfg.caseSeverity && cfg.caseSeverity !== "match_event" ? cfg.caseSeverity : normalizedPayload.severity;
        const tags = Array.from(
          new Set(["soar-playbook", normalizedPayload.triggerType, ...(Array.isArray(cfg.caseTags) ? cfg.caseTags : [])])
        );
        return {
          action,
          order,
          status: "would_execute",
          summary: `Would open ${caseSeverity} SOC Incident Case: "${caseTitle}"`,
          details: {
            caseTitle,
            severity: caseSeverity,
            assignee: cfg.caseAssignee || "Unassigned",
            mitreTactic: normalizedPayload.mitreTactic || "Unspecified",
            attachedIp: targetIp,
            affectedHost: normalizedPayload.targetHost,
            tags,
          },
        };
      }

      if (action === "add_to_edl") {
        if (!ipValid || !targetIp) {
          return {
            action,
            order,
            status: "would_skip",
            summary: "Would skip: no valid IP address present to add to Firewall EDL.",
            details: { targetIp: null },
          };
        }
        if (allowCheck.allowlisted) {
          return {
            action,
            order,
            status: "blocked_by_guardrail",
            summary: `Blocked by EDL Safety Allowlist: ${allowCheck.matchedRule}`,
            details: {
              targetIp,
              allowlistRule: allowCheck.matchedRule,
            },
          };
        }
        const ttlHours = cfg.edlTtlHours !== undefined ? cfg.edlTtlHours : edlCfg.defaultTtlHours;
        return {
          action,
          order,
          status: "would_execute",
          summary: alreadyInEdl
            ? `Would refresh existing active Firewall EDL entry for ${targetIp} (TTL: ${ttlHours === 0 ? "Permanent" : `${ttlHours}h`}).`
            : `Would push ${targetIp} to live Firewall EDL blocklist (TTL: ${ttlHours === 0 ? "Permanent" : `${ttlHours}h`}).`,
          details: {
            ip: targetIp,
            status: alreadyInEdl ? "Refresh Active Entry" : "Add New Blocklist Entry",
            ttlHours: ttlHours === 0 ? "Permanent" : `${ttlHours}h`,
            reason: `SOAR [${pb.name}]: ${normalizedPayload.title}`.slice(0, 160),
          },
        };
      }

      // notify_webhooks
      if (enabledWebhooks.length === 0) {
        return {
          action,
          order,
          status: "would_skip",
          summary: "Would skip: no enabled outbound webhook channels are configured.",
          details: { activeChannels: 0 },
        };
      }
      return {
        action,
        order,
        status: "would_execute",
        summary: `Would dispatch outbound alert to ${enabledWebhooks.length} enabled webhook channel(s).`,
        details: {
          activeChannels: enabledWebhooks.length,
          channels: enabledWebhooks.map((w) => `${w.name} (${w.type})`),
          headline: `[SOAR Executed] ${normalizedPayload.title}`.slice(0, 140),
        },
      };
    });

    const executionMode: SoarPlaybookSimulationResult["executionMode"] = !evalRes.matched
      ? "no_match"
      : !pb.enabled
      ? "disabled_match"
      : pb.requireApproval
      ? "would_queue_approval"
      : "would_auto_execute";

    return {
      playbookId: pb.id,
      playbookName: pb.name,
      description: pb.description,
      enabled: pb.enabled,
      requireApproval: pb.requireApproval,
      triggerType: pb.triggerType,
      minSeverity: pb.minSeverity,
      conditionLogic: pb.conditionLogic,
      conditionsCount: pb.conditions.length,
      matched: evalRes.matched,
      wouldTriggerLive: evalRes.matched && pb.enabled,
      executionMode,
      checks: evalRes.checks,
      simulatedActions,
    };
  });

  // Sort matched playbooks first (auto-execute -> approval queue -> disabled match -> no match)
  const modeWeight: Record<SoarPlaybookSimulationResult["executionMode"], number> = {
    would_auto_execute: 0,
    would_queue_approval: 1,
    disabled_match: 2,
    no_match: 3,
  };
  results.sort((a, b) => modeWeight[a.executionMode] - modeWeight[b.executionMode]);

  const matchedCount = results.filter((r) => r.matched).length;
  const wouldAutoExecuteCount = results.filter((r) => r.executionMode === "would_auto_execute").length;
  const wouldQueueCount = results.filter((r) => r.executionMode === "would_queue_approval").length;
  const disabledMatchedCount = results.filter((r) => r.executionMode === "disabled_match").length;

  return {
    evaluatedAt: new Date().toISOString(),
    durationMs: Math.max(1, Date.now() - startedAt),
    dryRun: true,
    normalizedPayload,
    context: {
      ipValid,
      isPrivateIp,
      geo,
      rdns,
      allowlistBlocked: allowCheck.allowlisted,
      allowlistRule: allowCheck.matchedRule,
      alreadyInEdl,
      existingIocVerdict: existingIoc ? `${existingIoc.verdict} (${existingIoc.confidence}%)` : null,
      enabledWebhookChannels: enabledWebhooks,
    },
    summary: {
      totalEvaluated: results.length,
      matchedCount,
      wouldAutoExecuteCount,
      wouldQueueCount,
      disabledMatchedCount,
      noMatchCount: results.length - matchedCount,
    },
    results,
  };
}

async function executeActionsForQueueItem(item: SoarQueueItemRecord, actor: string): Promise<SoarActionOutcome[]> {
  const results: SoarActionOutcome[] = [];
  const pbRow = db.prepare("SELECT * FROM soar_playbooks WHERE id = ?").get(item.playbookId);
  const pb = pbRow ? mapPlaybookRow(pbRow) : null;
  const actionCfg: SoarActionConfig = pb?.actionConfig || {};

  // Ensure enrich_ioc runs before create_case so enriched IP dossier is attached directly into the new SOC case
  const orderedActions = [...item.actions].sort((a, b) => {
    const rank = (x: SoarActionType) => (x === "enrich_ioc" ? 0 : x === "create_case" ? 1 : x === "add_to_edl" ? 2 : 3);
    return rank(a) - rank(b);
  });

  let enrichmentSummaryBlock = "";
  let enrichedCountry = "Unknown";

  for (const action of orderedActions) {
    try {
      if (action === "enrich_ioc") {
        if (!item.targetIp || net.isIP(item.targetIp) === 0) {
          results.push({ action, status: "skipped", detail: "No valid IP to enrich." });
        } else if (isPrivateOrReservedIp(item.targetIp)) {
          results.push({ action, status: "skipped", detail: `Skipped private/internal IP ${item.targetIp}.` });
        } else {
          const lookup = geoip.lookup(item.targetIp);
          enrichedCountry = lookup?.country || "Unknown";
          const rdns = actionCfg.enrichPerformRdns !== false ? await lookupReverseDnsSafe(item.targetIp) : null;
          const verdict = actionCfg.enrichVerdict || (item.severity === "Critical" || item.severity === "High" ? "Malicious" : "Suspicious");
          const confidence = actionCfg.enrichConfidence ?? (item.severity === "Critical" ? 92 : 82);
          const customTags = Array.isArray(actionCfg.enrichTags) ? actionCfg.enrichTags : [];

          const locationStr = [lookup?.city, lookup?.region, lookup?.country].filter(Boolean).join(", ") || "Unknown";
          const hasCoords =
            Array.isArray(lookup?.ll) &&
            typeof lookup.ll[0] === "number" &&
            typeof lookup.ll[1] === "number" &&
            Number.isFinite(lookup.ll[0]) &&
            Number.isFinite(lookup.ll[1]);
          const coordsStr = hasCoords ? `${lookup!.ll[0].toFixed(2)}, ${lookup!.ll[1].toFixed(2)}` : "N/A";

          upsertIocRecord({
            indicator: item.targetIp,
            type: "ip",
            verdict,
            severity: item.severity,
            confidence,
            malwareFamily: item.playbookName,
            threatActor: "SIEM Detected Attacker",
            tags: Array.from(
              new Set([
                "soar-enriched",
                "siem-attacker",
                ...(lookup?.country ? [lookup.country.toLowerCase()] : []),
                ...customTags,
              ])
            ),
            summary: `Auto-enriched by SOAR Playbook "${item.playbookName}": ${item.summary}`,
            technicalDetails: {
              Location: locationStr,
              Country: lookup?.country || "Unknown",
              Coordinates: coordsStr,
              Timezone: lookup?.timezone || "Unknown",
              "Reverse DNS": rdns || "None",
              "Target Host": item.targetHost || "Unknown",
            },
            notes: `Auto-enriched by SOAR execution (${actor}).`,
          });
          invalidateIocMatchCache();

          enrichmentSummaryBlock =
            `\n\n--- Automated IP Enrichment (${item.targetIp}) ---\n` +
            `• GeoIP Location: ${locationStr} (Coords: ${coordsStr}, TZ: ${lookup?.timezone || "N/A"})\n` +
            `• Reverse DNS (PTR): ${rdns || "Unresolved"}\n` +
            `• IOC Database Verdict: ${verdict} (${confidence}% confidence)`;

          results.push({
            action,
            status: "ok",
            detail: `Enriched ${item.targetIp} (${locationStr}${rdns ? `, PTR: ${rdns}` : ""}) & saved to IOC DB (${verdict}, ${confidence}%).`,
          });
        }
      } else if (action === "create_case") {
        const lookup = item.targetIp && !isPrivateOrReservedIp(item.targetIp) ? geoip.lookup(item.targetIp) : null;
        const countryForTitle = enrichedCountry !== "Unknown" ? enrichedCountry : lookup?.country || "Unknown";
        const caseTitle = interpolateCaseTemplate(actionCfg.caseTitleTemplate || "[SOAR] {title}", {
          title: item.title,
          ip: item.targetIp || "",
          host: item.targetHost || "",
          severity: item.severity,
          country: countryForTitle,
        });
        const caseSeverity: SoarSeverity =
          actionCfg.caseSeverity && actionCfg.caseSeverity !== "match_event" ? actionCfg.caseSeverity : item.severity;
        const customCaseTags = Array.isArray(actionCfg.caseTags) ? actionCfg.caseTags : [];

        const c = createSocCase({
          title: caseTitle,
          description:
            `${item.summary}\n\nTriggered by SOAR Playbook: ${item.playbookName}\nExecuted by: ${actor}` +
            enrichmentSummaryBlock,
          severity: caseSeverity,
          assignee: actionCfg.caseAssignee || undefined,
          mitreTactic: item.mitreTactic,
          sourceType: item.triggerType === "correlation" ? "correlation" : "alert",
          sourceIps: item.targetIp ? [item.targetIp] : [],
          affectedHosts: item.targetHost ? [item.targetHost] : [],
          tags: Array.from(new Set(["soar-playbook", item.triggerType, ...customCaseTags])),
          createdBy: actor,
        });
        if (c.ok && c.caseRecord) {
          results.push({
            action,
            status: "ok",
            detail: `Opened Incident Case ${c.caseRecord.caseNumber}${actionCfg.caseAssignee ? ` (Assigned: ${actionCfg.caseAssignee})` : ""}${enrichmentSummaryBlock ? " with attached IP enrichment" : ""}.`,
          });
        } else {
          results.push({ action, status: "error", detail: c.error || "Failed to open SOC case." });
        }
      } else if (action === "add_to_edl") {
        if (!item.targetIp || net.isIP(item.targetIp) === 0) {
          results.push({ action, status: "skipped", detail: "No valid target IP attached to event." });
        } else {
          const added = addEdlEntry({
            ip: item.targetIp,
            reason: `SOAR [${item.playbookName}]: ${item.title}`,
            source: `SOAR:${item.playbookName}`,
            severity: item.severity,
            ttlHours: actionCfg.edlTtlHours,
            addedBy: actor,
          });
          if (added.ok) {
            results.push({ action, status: "ok", detail: `Added ${item.targetIp} to active Firewall EDL blocklist.` });
          } else {
            results.push({ action, status: "skipped", detail: added.error || "Skipped by EDL guardrail." });
          }
        }
      } else if (action === "notify_webhooks") {
        await dispatchSiemNotification({
          eventType: item.triggerType === "correlation" ? "correlation" : "alert",
          severity: item.severity,
          title: `[SOAR Executed] ${item.title}`,
          summary: `${item.summary} (Playbook: ${item.playbookName}, Executed by: ${actor})`,
          sourceHost: item.targetHost || undefined,
          sourceIp: item.targetIp || undefined,
          category: item.mitreTactic || "SOAR Response",
        });
        results.push({ action, status: "ok", detail: "Dispatched outbound notification to configured SIEM webhooks." });
      }
    } catch (err: any) {
      results.push({ action, status: "error", detail: err?.message || "Action execution failed." });
    }
  }

  return results;
}

const recentSoarDedupe = new Map<string, number>();

export async function evaluateSoarPlaybooksForEvent(evt: {
  triggerType: "alert" | "correlation" | "ioc_match";
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp?: string | null;
  targetHost?: string | null;
  mitreTactic?: string;
  bypassDedupe?: boolean;
}): Promise<SoarQueueItemRecord[]> {
  const playbooks = listSoarPlaybooks().filter((p) => p.enabled);
  const createdItems: SoarQueueItemRecord[] = [];
  const targetIp = evt.targetIp && net.isIP(evt.targetIp.trim()) ? evt.targetIp.trim() : null;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  for (const pb of playbooks) {
    const evalRes = evaluatePlaybookCriteriaCheck(pb, { ...evt, targetIp });
    if (!evalRes.matched) continue;

    const dedupeKey = `${pb.id}:${evt.triggerType}:${targetIp || evt.targetHost || evt.title}`;
    const lastMs = recentSoarDedupe.get(dedupeKey) || 0;
    if (!evt.bypassDedupe && nowMs - lastMs < 120_000) continue;
    recentSoarDedupe.set(dedupeKey, nowMs);

    const id = `soar-${crypto.randomBytes(6).toString("hex")}`;
    const initialStatus: SoarQueueStatus = pb.requireApproval ? "pending" : "executed";

    db.prepare(`
      INSERT INTO soar_action_queue (
        id, playbook_id, playbook_name, status, trigger_type, severity, title, summary,
        target_ip, target_host, mitre_tactic, actions_json, execution_results_json, created_at, decided_by, decided_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)
    `).run(
      id,
      pb.id,
      pb.name,
      initialStatus,
      evt.triggerType,
      evt.severity,
      evt.title.slice(0, 180),
      evt.summary.slice(0, 1000),
      targetIp,
      evt.targetHost ? String(evt.targetHost).slice(0, 120) : null,
      String(evt.mitreTactic || "").slice(0, 100),
      JSON.stringify(pb.actions),
      nowIso,
      pb.requireApproval ? null : "SOAR Auto-Engine",
      pb.requireApproval ? null : nowIso
    );

    db.prepare("UPDATE soar_playbooks SET hit_count = hit_count + 1, last_triggered_at = ? WHERE id = ?").run(
      nowIso,
      pb.id
    );

    let item = mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id));

    if (!pb.requireApproval) {
      const outcomes = await executeActionsForQueueItem(item, "SOAR Auto-Engine");
      const anyErr = outcomes.some((o) => o.status === "error");
      const finalStatus: SoarQueueStatus = anyErr && outcomes.every((o) => o.status === "error") ? "failed" : "executed";
      db.prepare("UPDATE soar_action_queue SET status = ?, execution_results_json = ? WHERE id = ?").run(
        finalStatus,
        JSON.stringify(outcomes),
        id
      );
      recordAuditEvent({
        actor: "soar-engine",
        actorRole: "automation",
        action: "soar.playbook.auto_execute",
        resource: pb.name,
        details: { queueId: id, targetIp, outcomes },
      });
      item = mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id));
    }

    createdItems.push(item);
  }

  // Prune old completed queue entries beyond 250
  db.prepare(
    `DELETE FROM soar_action_queue
     WHERE status != 'pending' AND id NOT IN (SELECT id FROM soar_action_queue ORDER BY created_at DESC LIMIT 250)`
  ).run();

  return createdItems;
}

export async function triggerSpecificSoarPlaybookForEvent(input: {
  playbookId: string;
  triggerType: "alert" | "correlation" | "ioc_match";
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp?: string | null;
  targetHost?: string | null;
  mitreTactic?: string;
  executionMode?: "respect_playbook" | "force_approval" | "auto_execute";
  excludeActions?: SoarActionType[];
  actor?: string;
}): Promise<SoarQueueItemRecord | null> {
  const pbRow = db.prepare("SELECT * FROM soar_playbooks WHERE id = ?").get(input.playbookId);
  if (!pbRow) return null;
  const pb = mapPlaybookRow(pbRow);

  const excluded = new Set(input.excludeActions || []);
  const actionsToRun = pb.actions.filter((a) => !excluded.has(a));
  if (actionsToRun.length === 0) return null;

  const targetIp = input.targetIp && net.isIP(input.targetIp.trim()) ? input.targetIp.trim() : null;
  const nowIso = new Date().toISOString();
  const mode = input.executionMode || "respect_playbook";
  const requireApproval =
    mode === "force_approval" ? true : mode === "auto_execute" ? false : pb.requireApproval;

  const id = `soar-${crypto.randomBytes(6).toString("hex")}`;
  const initialStatus: SoarQueueStatus = requireApproval ? "pending" : "executed";
  const actorLabel = String(input.actor || "Drift-Rule-Engine").slice(0, 64);

  db.prepare(`
    INSERT INTO soar_action_queue (
      id, playbook_id, playbook_name, status, trigger_type, severity, title, summary,
      target_ip, target_host, mitre_tactic, actions_json, execution_results_json, created_at, decided_by, decided_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)
  `).run(
    id,
    pb.id,
    pb.name,
    initialStatus,
    input.triggerType,
    input.severity,
    input.title.slice(0, 180),
    input.summary.slice(0, 1000),
    targetIp,
    input.targetHost ? String(input.targetHost).slice(0, 120) : null,
    String(input.mitreTactic || "").slice(0, 100),
    JSON.stringify(actionsToRun),
    nowIso,
    requireApproval ? null : actorLabel,
    requireApproval ? null : nowIso
  );

  db.prepare("UPDATE soar_playbooks SET hit_count = hit_count + 1, last_triggered_at = ? WHERE id = ?").run(
    nowIso,
    pb.id
  );

  let item = mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id));

  if (!requireApproval) {
    const outcomes = await executeActionsForQueueItem(item, actorLabel);
    const anyErr = outcomes.some((o) => o.status === "error");
    const finalStatus: SoarQueueStatus = anyErr && outcomes.every((o) => o.status === "error") ? "failed" : "executed";
    db.prepare("UPDATE soar_action_queue SET status = ?, execution_results_json = ? WHERE id = ?").run(
      finalStatus,
      JSON.stringify(outcomes),
      id
    );
    recordAuditEvent({
      actor: actorLabel,
      actorRole: "automation",
      action: "soar.drift_rule.playbook_auto_execute",
      resource: pb.name,
      details: { queueId: id, targetIp, outcomes },
    });
    item = mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id));
  }

  return item;
}

export async function approveSoarQueueItem(
  id: string,
  actor: string
): Promise<{ ok: boolean; statusCode?: number; error?: string; item?: SoarQueueItemRecord }> {
  const row = db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id);
  if (!row) return { ok: false, statusCode: 404, error: "Queued SOAR action not found." };
  const item = mapQueueRow(row);
  if (item.status !== "pending") {
    return { ok: false, statusCode: 400, error: `Action is already ${item.status}.` };
  }

  const outcomes = await executeActionsForQueueItem(item, actor);
  const nowIso = new Date().toISOString();
  const finalStatus: SoarQueueStatus =
    outcomes.length > 0 && outcomes.every((o) => o.status === "error") ? "failed" : "executed";

  db.prepare(
    "UPDATE soar_action_queue SET status = ?, execution_results_json = ?, decided_by = ?, decided_at = ? WHERE id = ?"
  ).run(finalStatus, JSON.stringify(outcomes), actor, nowIso, id);

  const updated = mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id));
  return { ok: true, item: updated };
}

export function rejectSoarQueueItem(
  id: string,
  actor: string
): { ok: boolean; statusCode?: number; error?: string; item?: SoarQueueItemRecord } {
  const row = db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id);
  if (!row) return { ok: false, statusCode: 404, error: "Queued SOAR action not found." };
  const item = mapQueueRow(row);
  if (item.status !== "pending") {
    return { ok: false, statusCode: 400, error: `Action is already ${item.status}.` };
  }

  const nowIso = new Date().toISOString();
  db.prepare("UPDATE soar_action_queue SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ?").run(
    actor,
    nowIso,
    id
  );
  return { ok: true, item: mapQueueRow(db.prepare("SELECT * FROM soar_action_queue WHERE id = ?").get(id)) };
}

// =========================================================================
// LIVE MITRE ATT&CK COVERAGE MATRIX
// =========================================================================

interface MitreCatalogItem {
  id: string;
  name: string;
  tactic: string;
  tacticOrder: number;
  description: string;
  matchKeywords: string[];
  recommendedRule: MitreTechniqueCoverage["recommendedRule"];
}

const MITRE_CATALOG: MitreCatalogItem[] = [
  {
    id: "T1190",
    name: "Exploit Public-Facing Application",
    tactic: "Initial Access",
    tacticOrder: 1,
    description: "SQLi, RCE, web shell upload, Log4Shell, or WAF exploitation attempts against exposed web services.",
    matchKeywords: ["sql", "injection", "xss", "waf", "exploit", "log4", "jndi", "webshell", "rce", "t1190"],
    recommendedRule: {
      name: "Web Application Exploit Attempt (T1190)",
      description: "Detects SQLi, path traversal, JNDI/Log4Shell, or WAF exploit signatures in web/firewall logs.",
      pattern: "(?:union\\s+select|\\.\\./\\.\\./|\\$\\{jndi:|/etc/passwd|sql\\s*injection|waf.*block|exploit)",
      alertSeverity: "Critical",
      category: "Initial Access (T1190)",
      thresholdCount: 2,
      windowSeconds: 120,
    },
  },
  {
    id: "T1133",
    name: "External Remote Services",
    tactic: "Initial Access",
    tacticOrder: 1,
    description: "Unauthorized VPN, SSL-VPN, RDP, or remote gateway login anomalies.",
    matchKeywords: ["vpn", "rdp", "sslvpn", "ipsec", "remote", "t1133"],
    recommendedRule: {
      name: "Suspicious External VPN/RDP Access (T1133)",
      description: "Detects repeated VPN or RDP authentication failures on edge firewalls and gateways.",
      pattern: "(?:sslvpn|ipsec|openvpn|rdp|wireguard).*(?:fail|denied|invalid|reject)",
      alertSeverity: "High",
      category: "Initial Access (T1133)",
      thresholdCount: 3,
      windowSeconds: 180,
    },
  },
  {
    id: "T1059",
    name: "Command & Scripting Interpreter",
    tactic: "Execution",
    tacticOrder: 2,
    description: "Suspicious shell, PowerShell, bash, curl/wget pipe-to-shell, or reverse shell execution.",
    matchKeywords: ["powershell", "bash", "reverse shell", "cmd.exe", "curl", "wget", "execution", "t1059"],
    recommendedRule: {
      name: "Suspicious Shell / Script Execution (T1059)",
      description: "Flags encoded PowerShell, curl/wget piped to sh/bash, or netcat reverse shell commands.",
      pattern: "(?:encodedcommand|curl.*\\|.*sh|wget.*\\|.*bash|/dev/tcp/|nc\\s+-e|bash\\s+-i)",
      alertSeverity: "Critical",
      category: "Execution (T1059)",
      thresholdCount: 1,
      windowSeconds: 60,
    },
  },
  {
    id: "T1136",
    name: "Create Account",
    tactic: "Persistence",
    tacticOrder: 3,
    description: "New local user or privileged account creation on Linux/Windows hosts or network appliances.",
    matchKeywords: ["useradd", "adduser", "new user", "account created", "persistence", "t1136"],
    recommendedRule: {
      name: "Unauthorized Account Creation (T1136)",
      description: "Alerts when a new OS or appliance user account is created via useradd, adduser, or Event 4720.",
      pattern: "(?:useradd|adduser|new user:|event\\s*4720|account\\s+created)",
      alertSeverity: "High",
      category: "Persistence (T1136)",
      thresholdCount: 1,
      windowSeconds: 60,
    },
  },
  {
    id: "T1053",
    name: "Scheduled Task / Cron Job",
    tactic: "Persistence",
    tacticOrder: 3,
    description: "Attackers installing crontab entries or systemd timers to maintain foothold.",
    matchKeywords: ["cron", "crontab", "schtasks", "systemd", "t1053"],
    recommendedRule: {
      name: "Cron / Scheduled Task Modification (T1053)",
      description: "Detects crontab edits or scheduled task registration in Linux/Windows syslog feeds.",
      pattern: "(?:crontab.*(?:replace|edit)|schtasks\\s+/create|/etc/cron\\.)",
      alertSeverity: "Medium",
      category: "Persistence (T1053)",
      thresholdCount: 1,
      windowSeconds: 120,
    },
  },
  {
    id: "T1548",
    name: "Abuse Elevation Control (sudo/su)",
    tactic: "Privilege Escalation",
    tacticOrder: 4,
    description: "Unauthorized sudo attempts, su to root, or privilege escalation failures.",
    matchKeywords: ["sudo", "privilege", "escalation", "root", "su:", "t1548"],
    recommendedRule: {
      name: "Privilege Escalation / Sudo Abuse (T1548)",
      description: "Triggers on unauthorized sudoers violations or root escalation events.",
      pattern: "(?:user NOT in sudoers|sudo:.*authentication failure|su\\[.*FAILED|privilege\\s+escalat)",
      alertSeverity: "Critical",
      category: "Privilege Escalation (T1548)",
      thresholdCount: 2,
      windowSeconds: 120,
    },
  },
  {
    id: "T1562",
    name: "Impair Defenses / Clear Logs",
    tactic: "Defense Evasion",
    tacticOrder: 5,
    description: "Disabling firewalls, stopping syslog/auditd, or clearing security event logs.",
    matchKeywords: ["firewall", "disabled", "auditd", "cleared", "defense evasion", "tamper", "t1562"],
    recommendedRule: {
      name: "Security Control Tampering / Log Clearing (T1562)",
      description: "Alerts if firewall rules are flushed, auditd/rsyslog is stopped, or logs are wiped.",
      pattern: "(?:iptables\\s+-F|ufw\\s+disable|auditd.*stop|log\\s+cleared|event\\s*1102)",
      alertSeverity: "Critical",
      category: "Defense Evasion (T1562)",
      thresholdCount: 1,
      windowSeconds: 60,
    },
  },
  {
    id: "T1110",
    name: "Brute Force (SSH / Auth)",
    tactic: "Credential Access",
    tacticOrder: 6,
    description: "High-velocity failed password or invalid user attempts against SSH, firewalls, or portals.",
    matchKeywords: ["brute", "ssh", "failed password", "authentication fail", "invalid user", "credential", "t1110"],
    recommendedRule: {
      name: "SSH / Auth Brute-Force Attack (T1110)",
      description: "Detects repeated authentication failures from the same attacker IP.",
      pattern: "(?:Failed password|Invalid user|authentication failure|login failed)",
      alertSeverity: "High",
      category: "Credential Access (T1110)",
      thresholdCount: 5,
      windowSeconds: 60,
    },
  },
  {
    id: "T1078",
    name: "Valid Accounts Compromise",
    tactic: "Credential Access",
    tacticOrder: 6,
    description: "Successful login immediately following brute-force attempts or from anomalous external IPs.",
    matchKeywords: ["compromise", "accepted password", "valid account", "account takeover", "t1078"],
    recommendedRule: {
      name: "Suspicious Privileged Root Login (T1078)",
      description: "Alerts on direct root SSH or admin console logins from external addresses.",
      pattern: "(?:Accepted\\s+(?:password|publickey)\\s+for\\s+root|admin\\s+login\\s+succeeded)",
      alertSeverity: "High",
      category: "Credential Access (T1078)",
      thresholdCount: 1,
      windowSeconds: 60,
    },
  },
  {
    id: "T1046",
    name: "Network Service Discovery / Port Scan",
    tactic: "Discovery",
    tacticOrder: 7,
    description: "Port sweeps, SYN scans, or firewall deny bursts across multiple destination ports.",
    matchKeywords: ["port scan", "recon", "sweep", "discovery", "nmap", "denied", "drop", "t1046"],
    recommendedRule: {
      name: "Perimeter Port Sweep / Scan (T1046)",
      description: "Detects rapid firewall deny/drop hits from one source across multiple ports.",
      pattern: "(?:port\\s*scan|SYN\\s+flood|action=(?:deny|drop)|BLOCK|UFW\\s+BLOCK)",
      alertSeverity: "Medium",
      category: "Discovery (T1046)",
      thresholdCount: 8,
      windowSeconds: 60,
    },
  },
  {
    id: "T1021",
    name: "Remote Services Lateral Movement",
    tactic: "Lateral Movement",
    tacticOrder: 8,
    description: "East-west SSH, SMB, WinRM, or RDP pivoting across multiple internal hosts.",
    matchKeywords: ["lateral", "pivot", "smb", "winrm", "multi-host", "east-west", "t1021"],
    recommendedRule: {
      name: "East-West Lateral Movement (T1021)",
      description: "Detects internal SMB/WinRM/SSH auth failures or denials indicating host-to-host pivoting.",
      pattern: "(?:dst_port=(?:445|3389|5985|22)|smb.*denied|lateral\\s+movement)",
      alertSeverity: "High",
      category: "Lateral Movement (T1021)",
      thresholdCount: 4,
      windowSeconds: 120,
    },
  },
  {
    id: "T1071",
    name: "Application Layer C2 / Malicious IOC",
    tactic: "Command & Control",
    tacticOrder: 9,
    description: "Beaconing or connections to known botnet C2 servers flagged in Threat Intelligence / IOC DB.",
    matchKeywords: ["ioc", "c2", "command and control", "botnet", "beacon", "feodo", "malicious", "t1071"],
    recommendedRule: {
      name: "Command & Control Beacon / DNS Tunnel (T1071)",
      description: "Detects outbound connections to suspicious C2 ports or known botnet signatures.",
      pattern: "(?:botnet|c2\\s+callback|cobalt\\s*strike|tor\\s+exit|ioc\\s+match)",
      alertSeverity: "Critical",
      category: "Command & Control (T1071)",
      thresholdCount: 1,
      windowSeconds: 60,
    },
  },
  {
    id: "T1048",
    name: "Exfiltration Over Alternative Protocol",
    tactic: "Exfiltration",
    tacticOrder: 10,
    description: "Large outbound data transfers, DNS tunneling, or unusual outbound firewall sessions.",
    matchKeywords: ["exfil", "dns tunnel", "data transfer", "upload spike", "t1048"],
    recommendedRule: {
      name: "Suspected Data Exfiltration / Large Outbound (T1048)",
      description: "Flags DNS tunneling alerts, DLP triggers, or anomalous outbound bulk transfer logs.",
      pattern: "(?:exfiltrat|dlp\\s+alert|dns\\s+tunnel|large\\s+outbound|bytes_sent=[0-9]{8,})",
      alertSeverity: "Critical",
      category: "Exfiltration (T1048)",
      thresholdCount: 1,
      windowSeconds: 120,
    },
  },
  {
    id: "T1498",
    name: "Network Denial of Service (DDoS)",
    tactic: "Impact",
    tacticOrder: 11,
    description: "SYN/UDP floods, connection table exhaustion, or router BGP/interface flapping under attack.",
    matchKeywords: ["ddos", "dos", "flood", "bgp", "interface down", "silent", "impact", "t1498"],
    recommendedRule: {
      name: "DDoS / Flood or BGP Flap Impact (T1498)",
      description: "Detects firewall flood protection triggers, SYN floods, or router BGP session drops.",
      pattern: "(?:syn\\s*flood|udp\\s*flood|ddos|rate[- ]limit\\s+exceeded|BGP.*DOWN|LINEPROTO-5-UPDOWN)",
      alertSeverity: "High",
      category: "Impact (T1498)",
      thresholdCount: 3,
      windowSeconds: 60,
    },
  },
];

function openSyslogDbReadonly(): InstanceType<typeof Database> | null {
  const syslogPath = path.join(DATA_DIR, "syslog-siem.db");
  if (!fs.existsSync(syslogPath)) return null;
  try {
    return new Database(syslogPath, { readonly: true });
  } catch {
    return null;
  }
}

export function computeMitreAttackMatrix(): MitreMatrixSnapshot {
  const generatedAt = new Date().toISOString();
  const sdb = openSyslogDbReadonly();

  let rules: Array<{ id: string; name: string; description: string; pattern: string; category: string; enabled: number; hit_count: number }> = [];
  let alerts: Array<{ rule_name: string; category: string; summary: string }> = [];
  let correlations: Array<{ playbook_name: string; mitre_tactic: string; stage_summary: string }> = [];

  if (sdb) {
    try {
      rules = sdb.prepare("SELECT id, name, description, pattern, category, enabled, hit_count FROM syslog_rules").all() as any[];
      alerts = sdb.prepare("SELECT rule_name, category, summary FROM syslog_alerts ORDER BY created_at_ms DESC LIMIT 500").all() as any[];
      correlations = sdb.prepare("SELECT playbook_name, mitre_tactic, stage_summary FROM syslog_correlations ORDER BY created_at_ms DESC LIMIT 200").all() as any[];
    } catch {
      // tables may not exist yet
    } finally {
      sdb.close();
    }
  }

  const { cases } = listSocCases();

  const matchesAny = (haystack: string, keywords: string[]) => {
    const lower = haystack.toLowerCase();
    return keywords.some((kw) => lower.includes(kw));
  };

  const techniqueResults: MitreTechniqueCoverage[] = MITRE_CATALOG.map((tech) => {
    const matchedRules = rules
      .filter((r) => r.enabled === 1 && matchesAny(`${r.name} ${r.description} ${r.category} ${r.pattern}`, tech.matchKeywords))
      .map((r) => ({ id: r.id, name: r.name, hitCount: Number(r.hit_count) || 0 }));

    const alertHits = alerts.filter((a) =>
      matchesAny(`${a.rule_name} ${a.category} ${a.summary}`, tech.matchKeywords)
    ).length;

    const correlationHits = correlations.filter((c) =>
      matchesAny(`${c.playbook_name} ${c.mitre_tactic} ${c.stage_summary}`, tech.matchKeywords)
    ).length;

    const caseHits = cases.filter((c) =>
      matchesAny(`${c.title} ${c.mitreTactic} ${c.tags.join(" ")}`, tech.matchKeywords)
    ).length;

    const totalHits = alertHits + correlationHits + caseHits + matchedRules.reduce((acc, r) => acc + r.hitCount, 0);
    const status: MitreTechniqueCoverage["status"] =
      totalHits > 0 ? "active_hit" : matchedRules.length > 0 ? "covered" : "gap";

    return {
      id: tech.id,
      name: tech.name,
      tactic: tech.tactic,
      tacticOrder: tech.tacticOrder,
      description: tech.description,
      status,
      matchedRules,
      alertHits,
      correlationHits,
      caseHits,
      recommendedRule: tech.recommendedRule,
    };
  });

  const tacticMap = new Map<string, { name: string; order: number; techniques: MitreTechniqueCoverage[] }>();
  for (const t of techniqueResults) {
    const existing = tacticMap.get(t.tactic) || { name: t.tactic, order: t.tacticOrder, techniques: [] };
    existing.techniques.push(t);
    tacticMap.set(t.tactic, existing);
  }

  const tactics = Array.from(tacticMap.values())
    .sort((a, b) => a.order - b.order)
    .map((tac) => ({
      name: tac.name,
      order: tac.order,
      total: tac.techniques.length,
      covered: tac.techniques.filter((t) => t.status !== "gap").length,
      activeHits: tac.techniques.filter((t) => t.status === "active_hit").length,
      techniques: tac.techniques,
    }));

  const coveredCount = techniqueResults.filter((t) => t.status !== "gap").length;
  const activeHitCount = techniqueResults.filter((t) => t.status === "active_hit").length;
  const gapCount = techniqueResults.length - coveredCount;

  return {
    generatedAt,
    summary: {
      totalTechniques: techniqueResults.length,
      coveredCount,
      activeHitCount,
      gapCount,
      coveragePercent: Math.round((coveredCount / Math.max(1, techniqueResults.length)) * 100),
    },
    tactics,
  };
}

// =========================================================================
// UNIFIED IP QUICK-INSPECT AGGREGATOR
// =========================================================================

function getCountryName(code: string): string {
  if (!code) return "Unknown";
  try {
    const dn = new Intl.DisplayNames(["en"], { type: "region" });
    return dn.of(code.toUpperCase()) || code.toUpperCase();
  } catch {
    return code.toUpperCase();
  }
}

export function inspectIpUnified(rawIp: string): { ok: boolean; error?: string; data?: UnifiedIpInspectResult } {
  const ip = String(rawIp || "").trim();
  const ver = net.isIP(ip);
  if (ver !== 4 && ver !== 6) {
    return { ok: false, error: `Invalid IP address: '${ip}'.` };
  }

  const isPrivate = isPrivateOrReservedIp(ip);
  const geoLookup = !isPrivate ? geoip.lookup(ip) : null;
  const geo = {
    resolved: Boolean(geoLookup && Array.isArray(geoLookup.ll)),
    country: geoLookup?.country ? getCountryName(geoLookup.country) : isPrivate ? "Private / LAN" : "Unknown",
    countryCode: geoLookup?.country || "",
    city: geoLookup?.city || (isPrivate ? "Internal Network" : "Unknown"),
    region: geoLookup?.region || "",
    lat: geoLookup?.ll?.[0] ?? null,
    lon: geoLookup?.ll?.[1] ?? null,
    timezone: geoLookup?.timezone || "UTC",
  };

  // IOC DB match
  const iocMatches = listIocRecords({ q: ip, type: "ip" });
  const exactIoc = iocMatches.find((r) => r.indicator.trim().toLowerCase() === ip.toLowerCase()) || null;

  // EDL & allowlist
  pruneExpiredEdlEntries();
  const edlRow = db.prepare("SELECT * FROM edl_entries WHERE ip = ?").get(ip);
  const edlEntry = edlRow ? mapEdlRow(edlRow) : null;
  const allowCheck = checkEdlAllowlist(ip);

  // SIEM events/alerts/correlations involving this IP
  const sdb = openSyslogDbReadonly();
  let recentEvents: UnifiedIpInspectResult["siem"]["recentEvents"] = [];
  let recentAlerts: UnifiedIpInspectResult["siem"]["recentAlerts"] = [];
  let recentCorrelations: UnifiedIpInspectResult["siem"]["recentCorrelations"] = [];
  let eventCount = 0;
  let alertCount = 0;
  let correlationCount = 0;

  if (sdb) {
    try {
      const likePattern = `%${ip}%`;
      eventCount = (
        sdb
          .prepare(
            "SELECT COUNT(*) as c FROM syslog_events WHERE source_ip = ? OR src_ip = ? OR dst_ip = ? OR extracted_ips LIKE ?"
          )
          .get(ip, ip, ip, likePattern) as { c: number }
      ).c;

      recentEvents = (
        sdb
          .prepare(
            `SELECT id, received_at, hostname, vendor, severity_name, action, message
             FROM syslog_events
             WHERE source_ip = ? OR src_ip = ? OR dst_ip = ? OR extracted_ips LIKE ?
             ORDER BY received_at_ms DESC LIMIT 12`
          )
          .all(ip, ip, ip, likePattern) as any[]
      ).map((e) => ({
        id: e.id,
        receivedAt: e.received_at,
        hostname: e.hostname,
        vendor: e.vendor,
        severityName: e.severity_name,
        action: e.action,
        message: e.message,
      }));

      alertCount = (
        sdb
          .prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE source_ip = ? OR group_key = ?")
          .get(ip, ip) as { c: number }
      ).c;

      recentAlerts = (
        sdb
          .prepare(
            `SELECT id, created_at, rule_name, alert_severity, hostname, status, summary
             FROM syslog_alerts
             WHERE source_ip = ? OR group_key = ?
             ORDER BY created_at_ms DESC LIMIT 8`
          )
          .all(ip, ip) as any[]
      ).map((a) => ({
        id: a.id,
        createdAt: a.created_at,
        ruleName: a.rule_name,
        severity: a.alert_severity,
        hostname: a.hostname,
        status: a.status,
        summary: a.summary,
      }));

      correlationCount = (
        sdb.prepare("SELECT COUNT(*) as c FROM syslog_correlations WHERE entity_key = ?").get(ip) as { c: number }
      ).c;

      recentCorrelations = (
        sdb
          .prepare(
            `SELECT id, created_at, playbook_name, mitre_tactic, severity, status, stage_summary
             FROM syslog_correlations
             WHERE entity_key = ?
             ORDER BY created_at_ms DESC LIMIT 6`
          )
          .all(ip) as any[]
      ).map((c) => ({
        id: c.id,
        createdAt: c.created_at,
        playbookName: c.playbook_name,
        mitreTactic: c.mitre_tactic,
        severity: c.severity,
        status: c.status,
        stageSummary: c.stage_summary,
      }));
    } catch {
      // ignore if tables empty
    } finally {
      sdb.close();
    }
  }

  // SOC Cases mentioning this IP
  const { cases: matchingCases } = listSocCases({ search: ip });

  return {
    ok: true,
    data: {
      ip,
      ipVersion: ver as 4 | 6,
      isPrivate,
      inspectedAt: new Date().toISOString(),
      geo,
      iocRecord: exactIoc
        ? {
            id: exactIoc.id,
            verdict: exactIoc.verdict,
            severity: exactIoc.severity,
            confidence: exactIoc.confidence,
            malwareFamily: exactIoc.malwareFamily,
            threatActor: exactIoc.threatActor,
            tags: exactIoc.tags,
            summary: exactIoc.summary,
            updatedAt: exactIoc.updatedAt,
          }
        : null,
      edl: {
        blocked: edlEntry?.status === "active",
        allowlisted: allowCheck.allowlisted,
        allowlistMatch: allowCheck.matchedRule,
        entry: edlEntry,
      },
      siem: {
        eventCount,
        alertCount,
        correlationCount,
        recentEvents,
        recentAlerts,
        recentCorrelations,
      },
      cases: matchingCases.slice(0, 8).map((c) => ({
        id: c.id,
        caseNumber: c.caseNumber,
        title: c.title,
        severity: c.severity,
        status: c.status,
        assignee: c.assignee,
        updatedAt: c.updatedAt,
      })),
    },
  };
}

// =========================================================================
// SCHEDULED EXECUTIVE DIGEST EMAILS & ON-PREMISE BACKUP EXPORT
// =========================================================================

const DEFAULT_DIGEST_CONFIG: ExecutiveDigestConfig = {
  enabled: false,
  cadence: "weekly",
  dayOfWeek: 1, // Monday
  utcHour: 8,
  recipients: [],
  lastSentAt: null,
  lastStatus: null,
  lastError: null,
};

let digestTimer: ReturnType<typeof setInterval> | null = null;

export function getExecutiveDigestConfig(): ExecutiveDigestConfig {
  const row = db
    .prepare("SELECT value_json FROM soar_settings WHERE key = ?")
    .get(DIGEST_CONFIG_KEY) as { value_json: string } | undefined;
  if (!row) return { ...DEFAULT_DIGEST_CONFIG };
  try {
    const p = JSON.parse(row.value_json);
    return {
      enabled: Boolean(p.enabled),
      cadence: p.cadence === "daily" ? "daily" : "weekly",
      dayOfWeek: Number.isInteger(p.dayOfWeek) && p.dayOfWeek >= 0 && p.dayOfWeek <= 6 ? p.dayOfWeek : 1,
      utcHour: Number.isInteger(p.utcHour) && p.utcHour >= 0 && p.utcHour <= 23 ? p.utcHour : 8,
      recipients: Array.isArray(p.recipients) ? p.recipients.map(String) : [],
      lastSentAt: typeof p.lastSentAt === "string" ? p.lastSentAt : null,
      lastStatus: typeof p.lastStatus === "string" ? p.lastStatus : null,
      lastError: typeof p.lastError === "string" ? p.lastError : null,
    };
  } catch {
    return { ...DEFAULT_DIGEST_CONFIG };
  }
}

function saveExecutiveDigestConfig(cfg: ExecutiveDigestConfig): void {
  db.prepare(
    `INSERT INTO soar_settings (key, value_json, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
  ).run(DIGEST_CONFIG_KEY, JSON.stringify(cfg), new Date().toISOString());
}

export function updateExecutiveDigestConfig(input: {
  enabled?: boolean;
  cadence?: "daily" | "weekly";
  dayOfWeek?: number;
  utcHour?: number;
  recipients?: string[] | string;
}): { ok: boolean; error?: string; config?: ExecutiveDigestConfig } {
  const cur = getExecutiveDigestConfig();
  let recipients = cur.recipients;

  if (input.recipients !== undefined) {
    const rawList = Array.isArray(input.recipients)
      ? input.recipients
      : String(input.recipients)
          .split(/[,;\s]+/)
          .map((s) => s.trim())
          .filter(Boolean);
    const emailRe = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
    const cleaned: string[] = [];
    for (const email of rawList) {
      const lower = email.toLowerCase();
      if (!emailRe.test(lower) || lower.length > 160) {
        return { ok: false, error: `Invalid recipient email address: ${email}` };
      }
      if (!cleaned.includes(lower)) cleaned.push(lower);
    }
    if (cleaned.length > 15) {
      return { ok: false, error: "Maximum 15 digest recipient email addresses allowed." };
    }
    recipients = cleaned;
  }

  const next: ExecutiveDigestConfig = {
    ...cur,
    enabled: input.enabled !== undefined ? Boolean(input.enabled) : cur.enabled,
    cadence: input.cadence === "daily" ? "daily" : input.cadence === "weekly" ? "weekly" : cur.cadence,
    dayOfWeek:
      input.dayOfWeek !== undefined && Number.isInteger(Number(input.dayOfWeek))
        ? Math.max(0, Math.min(6, Number(input.dayOfWeek)))
        : cur.dayOfWeek,
    utcHour:
      input.utcHour !== undefined && Number.isInteger(Number(input.utcHour))
        ? Math.max(0, Math.min(23, Number(input.utcHour)))
        : cur.utcHour,
    recipients,
  };

  saveExecutiveDigestConfig(next);
  return { ok: true, config: next };
}

function escapeHtml(raw: string): string {
  return String(raw || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function sendExecutiveDigestEmailNow(overrideRecipients?: string[]): Promise<{
  ok: boolean;
  error?: string;
  config: ExecutiveDigestConfig;
}> {
  const cfg = getExecutiveDigestConfig();
  const recipients = overrideRecipients && overrideRecipients.length > 0 ? overrideRecipients : cfg.recipients;
  if (recipients.length === 0) {
    return { ok: false, error: "Add at least one recipient email address before sending a digest.", config: cfg };
  }

  const smtp = getSmtpConfigStatus();
  if (!smtp.configured || !smtp.host) {
    const errMsg = "SMTP server is not configured. Set SIEM_SMTP_HOST (and credentials) in your server environment.";
    saveExecutiveDigestConfig({ ...cfg, lastStatus: "failed", lastError: errMsg });
    return { ok: false, error: errMsg, config: getExecutiveDigestConfig() };
  }

  const summary = getSiemExecutiveSummary();
  const cases = listSocCases();
  const mitre = computeMitreAttackMatrix();
  const activeEdl = listEdlEntries(false).length;
  const pendingSoar = listSoarActionQueue("pending").counts.pending;

  const subject = `[SIEM Executive Digest] ${summary.totals.openAlerts} Open Alerts · ${cases.stats.open} Open Cases · ${mitre.summary.coveragePercent}% ATT&CK Coverage`;

  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;margin:0 auto;color:#18181b;border:1px solid #e4e4e7;border-radius:12px;overflow:hidden;">
      <div style="background:#0f172a;color:#fff;padding:20px 24px;border-bottom:3px solid #10b981;">
        <h2 style="margin:0;font-size:18px;">On-Premise SIEM Executive Security Digest</h2>
        <p style="margin:6px 0 0;font-size:12px;color:#94a3b8;">Generated ${escapeHtml(new Date().toUTCString())}</p>
      </div>
      <div style="padding:20px 24px;">
        <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
          <tr>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>24h Events:</strong> ${summary.totals.eventsLast24h}</td>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>Open Alerts:</strong> ${summary.totals.openAlerts}</td>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>Correlations:</strong> ${summary.totals.openCorrelations}</td>
          </tr>
          <tr>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>Open SOC Cases:</strong> ${cases.stats.open}</td>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>Active Firewall EDL IPs:</strong> ${activeEdl}</td>
            <td style="padding:8px;border:1px solid #e4e4e7;"><strong>ATT&amp;CK Coverage:</strong> ${mitre.summary.coveragePercent}%</td>
          </tr>
        </table>
        <p style="font-size:13px;"><strong>Pending SOAR Approvals:</strong> ${pendingSoar} · <strong>IOC Hits:</strong> ${summary.totals.iocMatches} · <strong>Silent Devices:</strong> ${summary.totals.silentDevices}</p>
        ${
          summary.topAttackers.length > 0
            ? `<h3 style="font-size:14px;margin-top:18px;">Top Public Attacking IPs</h3><ul>${summary.topAttackers
                .slice(0, 8)
                .map(
                  (a) =>
                    `<li style="font-size:12px;"><code>${escapeHtml(a.ip)}</code> (${escapeHtml(a.country)}) — ${a.eventCount} events, ${a.alertCount} alerts (${escapeHtml(a.severity)})</li>`
                )
                .join("")}</ul>`
            : `<p style="font-size:12px;color:#52525b;">No public attacker IPs recorded in the current window.</p>`
        }
      </div>
    </div>
  `;

  try {
    const port = Number(sanitizeEnv(process.env.SIEM_SMTP_PORT)) || 587;
    const secure = sanitizeEnv(process.env.SIEM_SMTP_SECURE).toLowerCase() === "true" || port === 465;
    const user = sanitizeEnv(process.env.SIEM_SMTP_USER);
    const pass = sanitizeEnv(process.env.SIEM_SMTP_PASS);
    const transporter = nodemailer.createTransport({
      host: smtp.host,
      port,
      secure,
      auth: user ? { user, pass } : undefined,
      connectionTimeout: 10_000,
    });

    await transporter.sendMail({
      from: smtp.from || "siem-digest@localhost",
      to: recipients.join(", "),
      subject,
      html,
      text: `SIEM Executive Digest | 24h Events: ${summary.totals.eventsLast24h} | Open Alerts: ${summary.totals.openAlerts} | Open Cases: ${cases.stats.open} | Active EDL IPs: ${activeEdl} | ATT&CK Coverage: ${mitre.summary.coveragePercent}%`,
    });

    const nowIso = new Date().toISOString();
    const updated: ExecutiveDigestConfig = {
      ...cfg,
      lastSentAt: nowIso,
      lastStatus: "sent",
      lastError: null,
    };
    saveExecutiveDigestConfig(updated);
    return { ok: true, config: updated };
  } catch (err: any) {
    const errMsg = err?.message || "SMTP send failed.";
    const updated: ExecutiveDigestConfig = {
      ...cfg,
      lastStatus: "failed",
      lastError: errMsg,
    };
    saveExecutiveDigestConfig(updated);
    return { ok: false, error: errMsg, config: updated };
  }
}

function startDigestScheduler(): void {
  if (digestTimer) return;
  digestTimer = setInterval(() => {
    const cfg = getExecutiveDigestConfig();
    if (!cfg.enabled || cfg.recipients.length === 0) return;
    const now = new Date();
    if (now.getUTCHours() !== cfg.utcHour) return;
    if (cfg.cadence === "weekly" && now.getUTCDay() !== cfg.dayOfWeek) return;
    if (cfg.lastSentAt) {
      const elapsedHours = (now.getTime() - new Date(cfg.lastSentAt).getTime()) / 3600_000;
      if (elapsedHours < 20) return;
    }
    sendExecutiveDigestEmailNow().catch(() => {
      // recorded in digest config
    });
  }, 15 * 60_000);
  if (typeof digestTimer.unref === "function") {
    digestTimer.unref();
  }
}
startDigestScheduler();

export function buildFullSocBackupSnapshot(): Record<string, unknown> {
  const sdb = openSyslogDbReadonly();
  let siemRules: any[] = [];
  let customParsers: any[] = [];
  if (sdb) {
    try {
      siemRules = sdb.prepare("SELECT * FROM syslog_rules").all();
      customParsers = sdb.prepare("SELECT * FROM syslog_custom_parsers").all();
    } catch {
      // ignore
    } finally {
      sdb.close();
    }
  }

  const casesMeta = listSocCases();
  const fullCases = casesMeta.cases.map((c) => getSocCaseById(c.id) || c);
  const edlCfg = getEdlFeedConfig();

  return {
    schemaVersion: "netsec-soc-backup-v1",
    exportedAt: new Date().toISOString(),
    siem: {
      rules: siemRules,
      customParsers,
      savedQueries: listSavedLogQueries(),
      retentionPolicy: getRetentionPolicy(),
      monitoredDevices: listMonitoredDevices().devices,
      webhookChannelsMasked: listWebhookChannels(),
    },
    soar: {
      playbooks: listSoarPlaybooks(),
      actionQueue: listSoarActionQueue("all").items,
      edlEntries: listEdlEntries(true),
      edlAllowlist: listEdlAllowlist(),
      edlConfig: {
        tokenRequired: edlCfg.tokenRequired,
        defaultTtlHours: edlCfg.defaultTtlHours,
        includeComments: edlCfg.includeComments,
        fetchCount: edlCfg.fetchCount,
      },
      digestConfig: getExecutiveDigestConfig(),
    },
    iocDatabase: {
      count: listIocRecords({}).length,
      records: listIocRecords({}),
    },
    governance: {
      cases: fullCases,
      auditLog: listAuditLogs({ limit: 500 }).entries,
    },
    mitreCoverage: computeMitreAttackMatrix().summary,
  };
}
