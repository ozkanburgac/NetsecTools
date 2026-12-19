import type Database from "better-sqlite3";
import crypto from "crypto";
import dns from "dns/promises";
import net from "net";
import nodemailer from "nodemailer";
import geoip from "geoip-lite";
import { listIocRecords, type IocRecord } from "./iocDatabaseService.server.ts";

export type WebhookChannelType = "slack" | "teams" | "discord" | "webhook" | "email";
export type AutomationSeverity = "Critical" | "High" | "Medium" | "Low";
export type NotificationEventType = "alert" | "correlation" | "silent_device" | "ioc_match" | "test";

export interface IocMatchSummary {
  indicator: string;
  recordId: string;
  verdict: "Malicious" | "Suspicious" | "Benign" | "Unknown";
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  confidence: number;
  malwareFamily: string;
  threatActor: string;
  tags: string[];
}

export interface WebhookChannelRecord {
  id: string;
  name: string;
  type: WebhookChannelType;
  maskedTarget: string;
  enabled: boolean;
  minSeverity: AutomationSeverity;
  onAlert: boolean;
  onCorrelation: boolean;
  onSilentDevice: boolean;
  onIocMatch: boolean;
  cooldownSeconds: number;
  quietHoursStartUtc: number | null;
  quietHoursEndUtc: number | null;
  lastSentAt: string | null;
  lastStatus: string | null;
  sentCount: number;
  failureCount: number;
  createdAt: string;
}

interface InternalWebhookChannel extends WebhookChannelRecord {
  target: string;
}

export interface WebhookDeliveryLog {
  id: string;
  channelId: string;
  channelName: string;
  channelType: WebhookChannelType;
  eventType: NotificationEventType;
  severity: AutomationSeverity;
  title: string;
  status: "sent" | "failed" | "skipped";
  httpStatus: number | null;
  latencyMs: number;
  error: string | null;
  createdAt: string;
}

export interface MonitoredDeviceRecord {
  id: string;
  hostname: string;
  sourceIp: string;
  vendor: string;
  deviceType: string;
  protocol: string;
  firstSeenAt: string;
  lastSeenAt: string;
  lastSeenMs: number;
  eventCount: number;
  monitorEnabled: boolean;
  expectedIntervalMinutes: number;
  status: "online" | "silent" | "unmonitored";
  silentForSeconds: number;
  lastSilentAlertAt: string | null;
}

export interface SavedLogQueryFilters {
  search?: string;
  regex?: string;
  regexField?: "all" | "message" | "raw" | "hostname" | "app" | "ip";
  regexCaseSensitive?: boolean;
  regexNegate?: boolean;
  severity?: string;
  severities?: number[];
  timePreset?: string;
  fromIso?: string;
  toIso?: string;
  facility?: string;
  protocol?: string;
  deviceType?: string;
  host?: string;
  appName?: string;
  action?: string;
  alertsOnly?: boolean;
  iocOnly?: boolean;
}

export interface SavedLogQueryRecord {
  id: string;
  name: string;
  description: string;
  filters: SavedLogQueryFilters;
  createdAt: string;
}

export interface RetentionPolicyConfig {
  retentionDays: number;
  maxEvents: number;
  autoPruneEnabled: boolean;
  lastPrunedAt: string | null;
  lastPrunedCount: number;
}

export interface FirewallBlockVendorCommand {
  id: string;
  label: string;
  platform: string;
  blockCommand: string;
  unblockCommand: string;
  notes: string;
}

export interface FirewallBlockBundle {
  ip: string;
  ipVersion: 4 | 6;
  reason: string;
  generatedAt: string;
  vendors: FirewallBlockVendorCommand[];
}

export interface NotificationDispatchPayload {
  eventType: NotificationEventType;
  severity: AutomationSeverity;
  title: string;
  summary: string;
  sourceHost?: string;
  sourceIp?: string;
  category?: string;
  details?: Record<string, string | number>;
}

interface AutomationCallbacks {
  onSilentDeviceDetected?: (device: MonitoredDeviceRecord) => void;
}

const SEVERITY_RANK: Record<AutomationSeverity, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

const RETENTION_SETTING_KEY = "log_retention_policy_v1";
const MAX_WEBHOOK_CHANNELS = 30;
const MAX_SAVED_QUERIES = 50;
const MAX_DELIVERY_LOGS = 200;

let sharedDb: InstanceType<typeof Database> | null = null;
let automationCallbacks: AutomationCallbacks = {};
let heartbeatInterval: ReturnType<typeof setInterval> | null = null;
let retentionInterval: ReturnType<typeof setInterval> | null = null;
const channelCooldownMap = new Map<string, number>();

// Fast in-memory cache of IOC IP indicators (refreshed every 10 seconds)
let iocIpCache = new Map<string, IocMatchSummary>();
let iocCacheLoadedAtMs = 0;
const IOC_CACHE_TTL_MS = 10_000;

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

export function getSmtpConfigStatus(): {
  configured: boolean;
  host: string | null;
  port: number;
  from: string | null;
} {
  const host = sanitizeEnv(process.env.SIEM_SMTP_HOST);
  const port = Number(sanitizeEnv(process.env.SIEM_SMTP_PORT)) || 587;
  const from = sanitizeEnv(process.env.SIEM_SMTP_FROM) || sanitizeEnv(process.env.SIEM_SMTP_USER) || null;
  return {
    configured: Boolean(host),
    host: host || null,
    port,
    from,
  };
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().toLowerCase();
  if (!cleaned) return true;
  if (cleaned.startsWith("::ffff:")) {
    return isPrivateOrReservedIpv4(cleaned.slice(7));
  }
  const ipVer = net.isIP(cleaned);
  if (ipVer === 4) {
    return isPrivateOrReservedIpv4(cleaned);
  }
  if (ipVer === 6) {
    if (cleaned === "::1" || cleaned === "::") return true;
    if (cleaned.startsWith("fe80:") || cleaned.startsWith("fc") || cleaned.startsWith("fd") || cleaned.startsWith("ff")) {
      return true;
    }
    return false;
  }
  return true;
}

export function validateWebhookTarget(
  type: WebhookChannelType,
  rawTarget: string
): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return { valid: false, error: type === "email" ? "Recipient email address is required." : "Webhook URL is required." };
  }

  if (type === "email") {
    const emails = trimmed
      .split(/[,;\s]+/)
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean);
    if (emails.length === 0 || emails.length > 10) {
      return { valid: false, error: "Provide between 1 and 10 valid recipient email addresses." };
    }
    const emailRe = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
    for (const email of emails) {
      if (!emailRe.test(email) || email.length > 160) {
        return { valid: false, error: `Invalid email address: ${email}` };
      }
    }
    return { valid: true, normalized: emails.join(", ") };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: "Invalid webhook URL format. Must start with https:// or http://." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { valid: false, error: "Webhook URL must use https:// or http:// protocol." };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: "Webhook URL must not embed credentials." };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname === "metadata.google.internal"
  ) {
    return { valid: false, error: "Webhook target cannot point to localhost or internal metadata hosts." };
  }

  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
    return { valid: false, error: "Webhook target cannot point to private, loopback, or link-local IP addresses." };
  }

  if (type === "slack" && !hostname.endsWith("hooks.slack.com") && !hostname.endsWith("hooks.slack-gov.com")) {
    return { valid: false, error: "Slack webhook URL must use hooks.slack.com (use Generic Webhook for custom URLs)." };
  }
  if (type === "discord" && !hostname.endsWith("discord.com") && !hostname.endsWith("discordapp.com")) {
    return { valid: false, error: "Discord webhook URL must use discord.com or discordapp.com." };
  }

  return { valid: true, normalized: parsed.toString() };
}

async function assertSafeOutboundUrl(urlStr: string): Promise<void> {
  const parsed = new URL(urlStr);
  const host = parsed.hostname.toLowerCase();
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error("Blocked outbound delivery to private or reserved IP address.");
    }
    return;
  }
  const records = await dns.lookup(host, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`Unable to resolve webhook host "${host}".`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Blocked outbound delivery: "${host}" resolved to private/reserved IP.`);
    }
  }
}

export function maskWebhookTarget(type: WebhookChannelType, target: string): string {
  if (type === "email") {
    return target;
  }
  try {
    const parsed = new URL(target);
    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length <= 1) {
      return `${parsed.origin}${parsed.pathname}`;
    }
    const visible = segments[0];
    return `${parsed.origin}/${visible}/•••${segments[segments.length - 1].slice(-4)}`;
  } catch {
    return "•••";
  }
}

function normalizeSeverity(val: unknown, fallback: AutomationSeverity = "High"): AutomationSeverity {
  if (val === "Critical" || val === "High" || val === "Medium" || val === "Low") {
    return val;
  }
  return fallback;
}

function getAutomationDb(): InstanceType<typeof Database> {
  if (!sharedDb) {
    throw new Error("Syslog response automation not initialized yet.");
  }
  return sharedDb;
}

const STARTER_SAVED_QUERIES: Array<{ id: string; name: string; description: string; filters: SavedLogQueryFilters }> = [
  {
    id: "q-starter-ioc-hits",
    name: "IOC Database Matches",
    description: "All syslog events involving IPs flagged in the local Threat IOC Database.",
    filters: { iocOnly: true },
  },
  {
    id: "q-starter-fw-denies",
    name: "Firewall Denies & Drops",
    description: "Perimeter firewall reject, deny, and drop telemetry.",
    filters: { deviceType: "firewall", search: "deny" },
  },
  {
    id: "q-starter-auth-alerts",
    name: "Critical & Auth Alerts",
    description: "Triggered SIEM alerts across authentication and privilege escalation events.",
    filters: { alertsOnly: true },
  },
];

export function initSyslogResponseAutomation(
  db: InstanceType<typeof Database>,
  callbacks: AutomationCallbacks = {}
): void {
  sharedDb = db;
  automationCallbacks = callbacks;

  db.exec(`
    CREATE TABLE IF NOT EXISTS syslog_webhooks (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      type TEXT NOT NULL,
      target TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      min_severity TEXT NOT NULL DEFAULT 'High',
      on_alert INTEGER NOT NULL DEFAULT 1,
      on_correlation INTEGER NOT NULL DEFAULT 1,
      on_silent_device INTEGER NOT NULL DEFAULT 1,
      on_ioc_match INTEGER NOT NULL DEFAULT 1,
      cooldown_seconds INTEGER NOT NULL DEFAULT 30,
      quiet_hours_start_utc INTEGER,
      quiet_hours_end_utc INTEGER,
      last_sent_at TEXT,
      last_status TEXT,
      sent_count INTEGER NOT NULL DEFAULT 0,
      failure_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS syslog_webhook_deliveries (
      id TEXT PRIMARY KEY,
      channel_id TEXT NOT NULL,
      channel_name TEXT NOT NULL,
      channel_type TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      status TEXT NOT NULL,
      http_status INTEGER,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      error TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_syslog_wh_del_created ON syslog_webhook_deliveries(created_at DESC);

    CREATE TABLE IF NOT EXISTS syslog_monitored_devices (
      id TEXT PRIMARY KEY,
      hostname TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      vendor TEXT NOT NULL DEFAULT 'Generic',
      device_type TEXT NOT NULL DEFAULT 'unknown',
      protocol TEXT NOT NULL DEFAULT 'UDP',
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      last_seen_ms INTEGER NOT NULL,
      event_count INTEGER NOT NULL DEFAULT 1,
      monitor_enabled INTEGER NOT NULL DEFAULT 1,
      expected_interval_minutes INTEGER NOT NULL DEFAULT 15,
      status TEXT NOT NULL DEFAULT 'online',
      last_silent_alert_at TEXT,
      UNIQUE(hostname, source_ip)
    );
    CREATE INDEX IF NOT EXISTS idx_syslog_devices_last_seen ON syslog_monitored_devices(last_seen_ms DESC);

    CREATE TABLE IF NOT EXISTS syslog_saved_queries (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      filters_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  const existingQueriesCount = (db.prepare("SELECT COUNT(*) as c FROM syslog_saved_queries").get() as { c: number }).c;
  if (existingQueriesCount === 0) {
    const insertQ = db.prepare(`
      INSERT OR IGNORE INTO syslog_saved_queries (id, name, description, filters_json, created_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    const now = new Date().toISOString();
    for (const q of STARTER_SAVED_QUERIES) {
      insertQ.run(q.id, q.name, q.description, JSON.stringify(q.filters), now);
    }
  }

  if (!heartbeatInterval) {
    heartbeatInterval = setInterval(() => {
      try {
        checkSilentDevices();
      } catch (err) {
        console.error("[Syslog SIEM] Heartbeat check error:", err);
      }
    }, 60_000);
    heartbeatInterval.unref?.();
  }

  if (!retentionInterval) {
    retentionInterval = setInterval(() => {
      try {
        const policy = getRetentionPolicy();
        if (policy.autoPruneEnabled) {
          runRetentionCleanup();
        }
      } catch (err) {
        console.error("[Syslog SIEM] Retention cleanup error:", err);
      }
    }, 60 * 60 * 1000);
    retentionInterval.unref?.();
  }
}

/* ============================
 * 1. IOC Database Auto-Matching
 * ============================ */

export function invalidateIocMatchCache(): void {
  iocCacheLoadedAtMs = 0;
}

function getIocIpMap(): Map<string, IocMatchSummary> {
  const now = Date.now();
  if (now - iocCacheLoadedAtMs < IOC_CACHE_TTL_MS && iocCacheLoadedAtMs > 0) {
    return iocIpCache;
  }
  const next = new Map<string, IocMatchSummary>();
  try {
    const records: IocRecord[] = listIocRecords({ type: "ip" });
    for (const rec of records) {
      if (rec.verdict === "Malicious" || rec.verdict === "Suspicious") {
        next.set(rec.indicator.trim().toLowerCase(), {
          indicator: rec.indicator.trim(),
          recordId: rec.id,
          verdict: rec.verdict,
          severity: rec.severity,
          confidence: rec.confidence,
          malwareFamily: rec.malwareFamily || "",
          threatActor: rec.threatActor || "",
          tags: Array.isArray(rec.tags) ? rec.tags.slice(0, 6) : [],
        });
      }
    }
  } catch (err) {
    console.error("[Syslog SIEM] IOC cache refresh error:", err);
  }
  iocIpCache = next;
  iocCacheLoadedAtMs = now;
  return iocIpCache;
}

export function matchIpsAgainstIocDatabase(candidateIps: Array<string | null | undefined>): IocMatchSummary | null {
  const map = getIocIpMap();
  if (map.size === 0) return null;

  let best: IocMatchSummary | null = null;
  const rank = (s: IocMatchSummary): number => {
    const verdictScore = s.verdict === "Malicious" ? 100 : 50;
    const sevScore =
      s.severity === "Critical" ? 40 : s.severity === "High" ? 30 : s.severity === "Medium" ? 20 : 10;
    return verdictScore + sevScore + (s.confidence || 0) / 100;
  };

  const seen = new Set<string>();
  for (const raw of candidateIps) {
    if (!raw) continue;
    const cleaned = raw.trim().toLowerCase();
    if (!cleaned || cleaned === "127.0.0.1" || cleaned === "0.0.0.0" || cleaned === "::1" || seen.has(cleaned)) {
      continue;
    }
    seen.add(cleaned);
    const hit = map.get(cleaned);
    if (hit && (!best || rank(hit) > rank(best))) {
      best = hit;
    }
  }
  return best;
}

/* ==========================================
 * 2. Monitored Device Inventory & Heartbeats
 * ========================================== */

function mapDeviceRow(row: any, nowMs: number): MonitoredDeviceRecord {
  const monitorEnabled = Boolean(row.monitor_enabled);
  const expectedMin = Math.max(1, Number(row.expected_interval_minutes) || 15);
  const silentMs = Math.max(0, nowMs - Number(row.last_seen_ms || nowMs));
  const isSilent = monitorEnabled && silentMs > expectedMin * 60 * 1000;
  const computedStatus: "online" | "silent" | "unmonitored" = !monitorEnabled
    ? "unmonitored"
    : isSilent
      ? "silent"
      : "online";

  return {
    id: row.id,
    hostname: row.hostname,
    sourceIp: row.source_ip,
    vendor: row.vendor || "Generic",
    deviceType: row.device_type || "unknown",
    protocol: row.protocol || "UDP",
    firstSeenAt: row.first_seen_at,
    lastSeenAt: row.last_seen_at,
    lastSeenMs: Number(row.last_seen_ms),
    eventCount: Number(row.event_count || 0),
    monitorEnabled,
    expectedIntervalMinutes: expectedMin,
    status: computedStatus,
    silentForSeconds: Math.floor(silentMs / 1000),
    lastSilentAlertAt: row.last_silent_alert_at || null,
  };
}

export function recordDeviceHeartbeat(params: {
  hostname: string;
  sourceIp: string;
  vendor: string;
  deviceType: string;
  protocol: string;
  receivedAt: string;
  receivedAtMs: number;
}): void {
  if (!sharedDb) return;
  const host = (params.hostname || "unknown-host").trim().slice(0, 128);
  const ip = (params.sourceIp || "127.0.0.1").trim().slice(0, 64);
  const id = `dev-${crypto.createHash("sha1").update(`${host}|${ip}`).digest("hex").slice(0, 12)}`;

  sharedDb
    .prepare(`
      INSERT INTO syslog_monitored_devices (
        id, hostname, source_ip, vendor, device_type, protocol,
        first_seen_at, last_seen_at, last_seen_ms, event_count,
        monitor_enabled, expected_interval_minutes, status, last_silent_alert_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 15, 'online', NULL)
      ON CONFLICT(hostname, source_ip) DO UPDATE SET
        vendor = CASE WHEN excluded.vendor != 'Generic' THEN excluded.vendor ELSE syslog_monitored_devices.vendor END,
        device_type = CASE WHEN excluded.device_type != 'unknown' THEN excluded.device_type ELSE syslog_monitored_devices.device_type END,
        protocol = excluded.protocol,
        last_seen_at = excluded.last_seen_at,
        last_seen_ms = excluded.last_seen_ms,
        event_count = syslog_monitored_devices.event_count + 1,
        status = CASE WHEN syslog_monitored_devices.monitor_enabled = 1 THEN 'online' ELSE 'unmonitored' END
    `)
    .run(id, host, ip, params.vendor || "Generic", params.deviceType || "unknown", params.protocol || "UDP", params.receivedAt, params.receivedAt, params.receivedAtMs);
}

export function listMonitoredDevices(): {
  devices: MonitoredDeviceRecord[];
  counts: { total: number; online: number; silent: number; unmonitored: number };
} {
  const db = getAutomationDb();
  const nowMs = Date.now();
  const rows = db
    .prepare("SELECT * FROM syslog_monitored_devices ORDER BY last_seen_ms DESC LIMIT 250")
    .all();

  const devices = rows.map((r) => mapDeviceRow(r, nowMs));
  const counts = {
    total: devices.length,
    online: devices.filter((d) => d.status === "online").length,
    silent: devices.filter((d) => d.status === "silent").length,
    unmonitored: devices.filter((d) => d.status === "unmonitored").length,
  };
  return { devices, counts };
}

export function updateMonitoredDevice(
  id: string,
  updates: { monitorEnabled?: boolean; expectedIntervalMinutes?: number }
): MonitoredDeviceRecord | null {
  const db = getAutomationDb();
  const existing = db.prepare("SELECT * FROM syslog_monitored_devices WHERE id = ?").get(id) as any;
  if (!existing) return null;

  const monitorEnabled =
    typeof updates.monitorEnabled === "boolean" ? (updates.monitorEnabled ? 1 : 0) : existing.monitor_enabled;
  const expectedMin =
    updates.expectedIntervalMinutes !== undefined
      ? Math.min(Math.max(Math.round(Number(updates.expectedIntervalMinutes) || 15), 1), 10080)
      : existing.expected_interval_minutes;

  db.prepare(`
    UPDATE syslog_monitored_devices
    SET monitor_enabled = ?, expected_interval_minutes = ?,
        status = CASE WHEN ? = 0 THEN 'unmonitored' ELSE status END
    WHERE id = ?
  `).run(monitorEnabled, expectedMin, monitorEnabled, id);

  const refreshed = db.prepare("SELECT * FROM syslog_monitored_devices WHERE id = ?").get(id);
  return mapDeviceRow(refreshed, Date.now());
}

export function deleteMonitoredDevice(id: string): boolean {
  const db = getAutomationDb();
  const res = db.prepare("DELETE FROM syslog_monitored_devices WHERE id = ?").run(id);
  return res.changes > 0;
}

export function checkSilentDevices(options?: { forceAlertDeviceId?: string }): {
  checkedCount: number;
  newlySilent: MonitoredDeviceRecord[];
} {
  const db = getAutomationDb();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const rows = db.prepare("SELECT * FROM syslog_monitored_devices WHERE monitor_enabled = 1").all() as any[];

  const newlySilent: MonitoredDeviceRecord[] = [];
  const updateStmt = db.prepare(`
    UPDATE syslog_monitored_devices
    SET status = 'silent', last_silent_alert_at = ?
    WHERE id = ?
  `);

  for (const row of rows) {
    const expectedMs = Math.max(1, Number(row.expected_interval_minutes) || 15) * 60 * 1000;
    const elapsedMs = nowMs - Number(row.last_seen_ms || 0);
    const forced = Boolean(options?.forceAlertDeviceId && options.forceAlertDeviceId === row.id);

    if (forced || elapsedMs > expectedMs) {
      const lastAlertMs = row.last_silent_alert_at ? Date.parse(row.last_silent_alert_at) : 0;
      const shouldAlert = forced || row.status !== "silent" || (lastAlertMs > 0 && nowMs - lastAlertMs > Math.max(expectedMs, 30 * 60 * 1000));

      if (shouldAlert) {
        updateStmt.run(nowIso, row.id);
        const mapped = mapDeviceRow({ ...row, status: "silent", last_silent_alert_at: nowIso }, nowMs);
        newlySilent.push(mapped);

        if (automationCallbacks.onSilentDeviceDetected) {
          try {
            automationCallbacks.onSilentDeviceDetected(mapped);
          } catch (err) {
            console.error("[Syslog SIEM] Silent device callback error:", err);
          }
        }

        void dispatchSiemNotification({
          eventType: "silent_device",
          severity: "High",
          title: `Silent Syslog Source Detected: ${mapped.hostname}`,
          summary: `Monitored ${mapped.vendor} (${mapped.deviceType}) at ${mapped.sourceIp} has not sent syslog telemetry for ${Math.max(1, Math.floor(mapped.silentForSeconds / 60))} minute(s) (threshold: ${mapped.expectedIntervalMinutes}m).`,
          sourceHost: mapped.hostname,
          sourceIp: mapped.sourceIp,
          category: "Silent Device",
          details: {
            Device: `${mapped.hostname} (${mapped.sourceIp})`,
            Vendor: mapped.vendor,
            "Last Seen": mapped.lastSeenAt,
            "Expected Heartbeat": `${mapped.expectedIntervalMinutes}m`,
          },
        });
      }
    }
  }

  return { checkedCount: rows.length, newlySilent };
}

/* ======================================
 * 3. Outbound Alert Webhooks & SMTP Mail
 * ====================================== */

function mapWebhookRow(row: any): InternalWebhookChannel {
  return {
    id: row.id,
    name: row.name,
    type: row.type as WebhookChannelType,
    target: row.target,
    maskedTarget: maskWebhookTarget(row.type as WebhookChannelType, row.target),
    enabled: Boolean(row.enabled),
    minSeverity: normalizeSeverity(row.min_severity, "High"),
    onAlert: Boolean(row.on_alert),
    onCorrelation: Boolean(row.on_correlation),
    onSilentDevice: Boolean(row.on_silent_device),
    onIocMatch: Boolean(row.on_ioc_match),
    cooldownSeconds: Number(row.cooldown_seconds || 30),
    quietHoursStartUtc: row.quiet_hours_start_utc === null || row.quiet_hours_start_utc === undefined ? null : Number(row.quiet_hours_start_utc),
    quietHoursEndUtc: row.quiet_hours_end_utc === null || row.quiet_hours_end_utc === undefined ? null : Number(row.quiet_hours_end_utc),
    lastSentAt: row.last_sent_at || null,
    lastStatus: row.last_status || null,
    sentCount: Number(row.sent_count || 0),
    failureCount: Number(row.failure_count || 0),
    createdAt: row.created_at,
  };
}

function toPublicWebhook(ch: InternalWebhookChannel): WebhookChannelRecord {
  const { target: _hidden, ...pub } = ch;
  return pub;
}

export function listWebhookChannels(): WebhookChannelRecord[] {
  const db = getAutomationDb();
  const rows = db.prepare("SELECT * FROM syslog_webhooks ORDER BY created_at DESC").all();
  return rows.map((r) => toPublicWebhook(mapWebhookRow(r)));
}

export function createWebhookChannel(input: {
  name: string;
  type: WebhookChannelType;
  target: string;
  enabled?: boolean;
  minSeverity?: AutomationSeverity;
  onAlert?: boolean;
  onCorrelation?: boolean;
  onSilentDevice?: boolean;
  onIocMatch?: boolean;
  cooldownSeconds?: number;
  quietHoursStartUtc?: number | null;
  quietHoursEndUtc?: number | null;
}): WebhookChannelRecord {
  const db = getAutomationDb();
  const count = (db.prepare("SELECT COUNT(*) as c FROM syslog_webhooks").get() as { c: number }).c;
  if (count >= MAX_WEBHOOK_CHANNELS) {
    throw new Error(`Maximum of ${MAX_WEBHOOK_CHANNELS} notification channels reached.`);
  }

  const name = String(input.name || "").trim().slice(0, 80);
  if (!name) throw new Error("Channel name is required.");

  const validTypes: WebhookChannelType[] = ["slack", "teams", "discord", "webhook", "email"];
  if (!validTypes.includes(input.type)) {
    throw new Error("Unsupported notification channel type.");
  }

  const targetCheck = validateWebhookTarget(input.type, String(input.target || ""));
  if (!targetCheck.valid || !targetCheck.normalized) {
    throw new Error(targetCheck.error || "Invalid webhook target.");
  }

  const id = `wh-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const now = new Date().toISOString();
  const minSev = normalizeSeverity(input.minSeverity, "High");
  const cooldown = Math.min(Math.max(Math.round(Number(input.cooldownSeconds ?? 30)), 0), 3600);
  const qStart =
    input.quietHoursStartUtc !== null && input.quietHoursStartUtc !== undefined && Number.isInteger(Number(input.quietHoursStartUtc))
      ? Math.min(Math.max(Number(input.quietHoursStartUtc), 0), 23)
      : null;
  const qEnd =
    input.quietHoursEndUtc !== null && input.quietHoursEndUtc !== undefined && Number.isInteger(Number(input.quietHoursEndUtc))
      ? Math.min(Math.max(Number(input.quietHoursEndUtc), 0), 23)
      : null;

  db.prepare(`
    INSERT INTO syslog_webhooks (
      id, name, type, target, enabled, min_severity,
      on_alert, on_correlation, on_silent_device, on_ioc_match,
      cooldown_seconds, quiet_hours_start_utc, quiet_hours_end_utc, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    name,
    input.type,
    targetCheck.normalized,
    input.enabled === false ? 0 : 1,
    minSev,
    input.onAlert === false ? 0 : 1,
    input.onCorrelation === false ? 0 : 1,
    input.onSilentDevice === false ? 0 : 1,
    input.onIocMatch === false ? 0 : 1,
    cooldown,
    qStart,
    qEnd,
    now
  );

  const row = db.prepare("SELECT * FROM syslog_webhooks WHERE id = ?").get(id);
  return toPublicWebhook(mapWebhookRow(row));
}

export function updateWebhookChannel(
  id: string,
  updates: Partial<{
    name: string;
    target: string;
    enabled: boolean;
    minSeverity: AutomationSeverity;
    onAlert: boolean;
    onCorrelation: boolean;
    onSilentDevice: boolean;
    onIocMatch: boolean;
    cooldownSeconds: number;
    quietHoursStartUtc: number | null;
    quietHoursEndUtc: number | null;
  }>
): WebhookChannelRecord | null {
  const db = getAutomationDb();
  const row = db.prepare("SELECT * FROM syslog_webhooks WHERE id = ?").get(id) as any;
  if (!row) return null;
  const existing = mapWebhookRow(row);

  let nextTarget = existing.target;
  if (typeof updates.target === "string" && updates.target.trim()) {
    const targetCheck = validateWebhookTarget(existing.type, updates.target);
    if (!targetCheck.valid || !targetCheck.normalized) {
      throw new Error(targetCheck.error || "Invalid webhook target.");
    }
    nextTarget = targetCheck.normalized;
  }

  const nextName = typeof updates.name === "string" && updates.name.trim() ? updates.name.trim().slice(0, 80) : existing.name;
  const nextEnabled = typeof updates.enabled === "boolean" ? updates.enabled : existing.enabled;
  const nextMinSev = updates.minSeverity ? normalizeSeverity(updates.minSeverity, existing.minSeverity) : existing.minSeverity;
  const nextOnAlert = typeof updates.onAlert === "boolean" ? updates.onAlert : existing.onAlert;
  const nextOnCorr = typeof updates.onCorrelation === "boolean" ? updates.onCorrelation : existing.onCorrelation;
  const nextOnSilent = typeof updates.onSilentDevice === "boolean" ? updates.onSilentDevice : existing.onSilentDevice;
  const nextOnIoc = typeof updates.onIocMatch === "boolean" ? updates.onIocMatch : existing.onIocMatch;
  const nextCooldown =
    updates.cooldownSeconds !== undefined
      ? Math.min(Math.max(Math.round(Number(updates.cooldownSeconds)), 0), 3600)
      : existing.cooldownSeconds;
  const nextQStart =
    updates.quietHoursStartUtc === null
      ? null
      : updates.quietHoursStartUtc !== undefined
        ? Math.min(Math.max(Math.round(Number(updates.quietHoursStartUtc)), 0), 23)
        : existing.quietHoursStartUtc;
  const nextQEnd =
    updates.quietHoursEndUtc === null
      ? null
      : updates.quietHoursEndUtc !== undefined
        ? Math.min(Math.max(Math.round(Number(updates.quietHoursEndUtc)), 0), 23)
        : existing.quietHoursEndUtc;

  db.prepare(`
    UPDATE syslog_webhooks
    SET name = ?, target = ?, enabled = ?, min_severity = ?,
        on_alert = ?, on_correlation = ?, on_silent_device = ?, on_ioc_match = ?,
        cooldown_seconds = ?, quiet_hours_start_utc = ?, quiet_hours_end_utc = ?
    WHERE id = ?
  `).run(
    nextName,
    nextTarget,
    nextEnabled ? 1 : 0,
    nextMinSev,
    nextOnAlert ? 1 : 0,
    nextOnCorr ? 1 : 0,
    nextOnSilent ? 1 : 0,
    nextOnIoc ? 1 : 0,
    nextCooldown,
    nextQStart,
    nextQEnd,
    id
  );

  const updated = db.prepare("SELECT * FROM syslog_webhooks WHERE id = ?").get(id);
  return toPublicWebhook(mapWebhookRow(updated));
}

export function deleteWebhookChannel(id: string): boolean {
  const db = getAutomationDb();
  const res = db.prepare("DELETE FROM syslog_webhooks WHERE id = ?").run(id);
  return res.changes > 0;
}

export function listWebhookDeliveries(limit = 60): WebhookDeliveryLog[] {
  const db = getAutomationDb();
  const safeLimit = Math.min(Math.max(Number(limit) || 60, 1), 200);
  const rows = db
    .prepare("SELECT * FROM syslog_webhook_deliveries ORDER BY created_at DESC LIMIT ?")
    .all(safeLimit) as any[];
  return rows.map((r) => ({
    id: r.id,
    channelId: r.channel_id,
    channelName: r.channel_name,
    channelType: r.channel_type as WebhookChannelType,
    eventType: r.event_type as NotificationEventType,
    severity: normalizeSeverity(r.severity, "Medium"),
    title: r.title,
    status: r.status as "sent" | "failed" | "skipped",
    httpStatus: r.http_status ?? null,
    latencyMs: Number(r.latency_ms || 0),
    error: r.error || null,
    createdAt: r.created_at,
  }));
}

function isWithinQuietHoursUtc(startHour: number | null, endHour: number | null, now = new Date()): boolean {
  if (startHour === null || endHour === null) return false;
  const hour = now.getUTCHours();
  if (startHour === endHour) return false;
  if (startHour < endHour) {
    return hour >= startHour && hour < endHour;
  }
  // Wraps across midnight UTC (e.g., 22 -> 06)
  return hour >= startHour || hour < endHour;
}

function formatChannelPayload(channel: InternalWebhookChannel, payload: NotificationDispatchPayload): Record<string, any> {
  const detailLines = Object.entries(payload.details || {})
    .slice(0, 8)
    .map(([k, v]) => `• ${k}: ${v}`)
    .join("\n");

  const severityEmoji =
    payload.severity === "Critical"
      ? "[CRITICAL]"
      : payload.severity === "High"
        ? "[HIGH]"
        : payload.severity === "Medium"
          ? "[MEDIUM]"
          : "[LOW]";

  if (channel.type === "slack") {
    return {
      text: `${severityEmoji} ${payload.title}`,
      blocks: [
        {
          type: "header",
          text: { type: "plain_text", text: `${severityEmoji} ${payload.title}`.slice(0, 145) },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${payload.summary}${detailLines ? `\n\n${detailLines}` : ""}`,
          },
        },
      ],
    };
  }

  if (channel.type === "discord") {
    const colorMap: Record<AutomationSeverity, number> = {
      Critical: 0xef4444,
      High: 0xf97316,
      Medium: 0xeab308,
      Low: 0x38bdf8,
    };
    return {
      username: "NetSec SIEM",
      embeds: [
        {
          title: `${severityEmoji} ${payload.title}`.slice(0, 250),
          description: payload.summary.slice(0, 1800),
          color: colorMap[payload.severity] || 0x38bdf8,
          fields: Object.entries(payload.details || {})
            .slice(0, 8)
            .map(([name, value]) => ({ name, value: String(value).slice(0, 200), inline: true })),
          timestamp: new Date().toISOString(),
        },
      ],
    };
  }

  if (channel.type === "teams") {
    const themeColor =
      payload.severity === "Critical"
        ? "DC2626"
        : payload.severity === "High"
          ? "EA580C"
          : payload.severity === "Medium"
            ? "CA8A04"
            : "0284C7";
    return {
      "@type": "MessageCard",
      "@context": "https://schema.org/extensions",
      themeColor,
      summary: `${severityEmoji} ${payload.title}`,
      title: `${severityEmoji} ${payload.title}`,
      sections: [
        {
          activityTitle: `NetSec SIEM (${payload.category || payload.eventType})`,
          text: payload.summary,
          facts: Object.entries(payload.details || {})
            .slice(0, 8)
            .map(([name, value]) => ({ name, value: String(value) })),
        },
      ],
    };
  }

  return {
    source: "netsec-siem",
    timestamp: new Date().toISOString(),
    eventType: payload.eventType,
    severity: payload.severity,
    title: payload.title,
    summary: payload.summary,
    sourceHost: payload.sourceHost || null,
    sourceIp: payload.sourceIp || null,
    category: payload.category || null,
    details: payload.details || {},
  };
}

async function deliverToSingleChannel(
  channel: InternalWebhookChannel,
  payload: NotificationDispatchPayload
): Promise<WebhookDeliveryLog> {
  const db = getAutomationDb();
  const startedMs = Date.now();
  const deliveryId = `del-${startedMs}-${crypto.randomBytes(4).toString("hex")}`;
  const createdAt = new Date(startedMs).toISOString();

  let status: "sent" | "failed" = "failed";
  let httpStatus: number | null = null;
  let errorMsg: string | null = null;

  try {
    if (channel.type === "email") {
      const smtpHost = sanitizeEnv(process.env.SIEM_SMTP_HOST);
      if (!smtpHost) {
        throw new Error("SMTP is not configured on the server (set SIEM_SMTP_HOST, SIEM_SMTP_PORT, SIEM_SMTP_USER, SIEM_SMTP_PASS in .env).");
      }
      const smtpPort = Number(sanitizeEnv(process.env.SIEM_SMTP_PORT)) || 587;
      const smtpUser = sanitizeEnv(process.env.SIEM_SMTP_USER);
      const smtpPass = sanitizeEnv(process.env.SIEM_SMTP_PASS);
      const smtpSecure = sanitizeEnv(process.env.SIEM_SMTP_SECURE).toLowerCase() === "true" || smtpPort === 465;
      const smtpFrom = sanitizeEnv(process.env.SIEM_SMTP_FROM) || smtpUser || "siem-alerts@localhost";

      const transporter = nodemailer.createTransport({
        host: smtpHost,
        port: smtpPort,
        secure: smtpSecure,
        auth: smtpUser ? { user: smtpUser, pass: smtpPass } : undefined,
        connectionTimeout: 8000,
        greetingTimeout: 8000,
        socketTimeout: 8000,
      });

      const detailsText = Object.entries(payload.details || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n");

      await transporter.sendMail({
        from: smtpFrom,
        to: channel.target,
        subject: `[NetSec SIEM][${payload.severity}] ${payload.title}`,
        text: `${payload.summary}\n\n${detailsText}\n\nGenerated by NetSec SIEM at ${createdAt}`,
      });
      status = "sent";
      httpStatus = 250;
    } else {
      await assertSafeOutboundUrl(channel.target);
      const body = JSON.stringify(formatChannelPayload(channel, payload));
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const resp = await fetch(channel.target, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "NetSec-SIEM-AlertDispatcher/1.0",
          },
          body,
          signal: controller.signal,
          redirect: "error",
        });
        httpStatus = resp.status;
        if (resp.ok) {
          status = "sent";
        } else {
          const text = (await resp.text().catch(() => "")).slice(0, 220);
          errorMsg = `HTTP ${resp.status}${text ? `: ${text}` : ""}`;
        }
      } finally {
        clearTimeout(timeout);
      }
    }
  } catch (err: any) {
    errorMsg = err?.name === "AbortError" ? "Request timed out after 8s." : err?.message || "Delivery failed.";
  }

  const latencyMs = Date.now() - startedMs;

  db.prepare(`
    INSERT INTO syslog_webhook_deliveries (
      id, channel_id, channel_name, channel_type, event_type, severity,
      title, status, http_status, latency_ms, error, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    deliveryId,
    channel.id,
    channel.name,
    channel.type,
    payload.eventType,
    payload.severity,
    payload.title.slice(0, 200),
    status,
    httpStatus,
    latencyMs,
    errorMsg,
    createdAt
  );

  db.prepare(`
    UPDATE syslog_webhooks
    SET last_sent_at = ?, last_status = ?,
        sent_count = sent_count + ?,
        failure_count = failure_count + ?
    WHERE id = ?
  `).run(
    createdAt,
    status === "sent" ? `OK (${httpStatus ?? 200})` : `ERR: ${(errorMsg || "Failed").slice(0, 80)}`,
    status === "sent" ? 1 : 0,
    status === "failed" ? 1 : 0,
    channel.id
  );

  db.prepare(`
    DELETE FROM syslog_webhook_deliveries
    WHERE id NOT IN (SELECT id FROM syslog_webhook_deliveries ORDER BY created_at DESC LIMIT ?)
  `).run(MAX_DELIVERY_LOGS);

  return {
    id: deliveryId,
    channelId: channel.id,
    channelName: channel.name,
    channelType: channel.type,
    eventType: payload.eventType,
    severity: payload.severity,
    title: payload.title,
    status,
    httpStatus,
    latencyMs,
    error: errorMsg,
    createdAt,
  };
}

export async function sendTestWebhookChannel(channelId: string): Promise<WebhookDeliveryLog> {
  const db = getAutomationDb();
  const row = db.prepare("SELECT * FROM syslog_webhooks WHERE id = ?").get(channelId);
  if (!row) {
    throw new Error("Notification channel not found.");
  }
  const channel = mapWebhookRow(row);
  return deliverToSingleChannel(channel, {
    eventType: "test",
    severity: "Medium",
    title: "NetSec SIEM Test Notification",
    summary: `Connectivity verification from NetSec SIEM to "${channel.name}" (${channel.type.toUpperCase()}).`,
    category: "Verification",
    details: {
      Channel: channel.name,
      Type: channel.type.toUpperCase(),
      Timestamp: new Date().toISOString(),
    },
  });
}

export async function dispatchSiemNotification(payload: NotificationDispatchPayload): Promise<void> {
  if (!sharedDb) return;
  const rows = sharedDb.prepare("SELECT * FROM syslog_webhooks WHERE enabled = 1").all();
  if (rows.length === 0) return;

  const nowMs = Date.now();
  const nowDate = new Date(nowMs);

  for (const row of rows) {
    const ch = mapWebhookRow(row);

    // Filter by trigger type
    if (payload.eventType === "alert" && !ch.onAlert) continue;
    if (payload.eventType === "correlation" && !ch.onCorrelation) continue;
    if (payload.eventType === "silent_device" && !ch.onSilentDevice) continue;
    if (payload.eventType === "ioc_match" && !ch.onIocMatch) continue;

    // Filter by severity threshold
    if (SEVERITY_RANK[payload.severity] < SEVERITY_RANK[ch.minSeverity]) continue;

    // Quiet hours check (never suppress Critical)
    if (payload.severity !== "Critical" && isWithinQuietHoursUtc(ch.quietHoursStartUtc, ch.quietHoursEndUtc, nowDate)) {
      continue;
    }

    // Per-channel cooldown
    const lastKey = `${ch.id}|${payload.eventType}|${payload.sourceIp || payload.sourceHost || payload.title}`;
    const prevMs = channelCooldownMap.get(lastKey) || 0;
    if (ch.cooldownSeconds > 0 && nowMs - prevMs < ch.cooldownSeconds * 1000) {
      continue;
    }
    channelCooldownMap.set(lastKey, nowMs);

    void deliverToSingleChannel(ch, payload).catch((err) => {
      console.error("[Syslog SIEM] Outbound notification error:", err);
    });
  }
}

/* ===========================
 * 4. Saved Log Filter Queries
 * =========================== */

export function listSavedLogQueries(): SavedLogQueryRecord[] {
  const db = getAutomationDb();
  const rows = db.prepare("SELECT * FROM syslog_saved_queries ORDER BY created_at DESC").all() as any[];
  return rows.map((r) => {
    let filters: SavedLogQueryFilters = {};
    try {
      filters = JSON.parse(r.filters_json || "{}");
    } catch {
      filters = {};
    }
    return {
      id: r.id,
      name: r.name,
      description: r.description || "",
      filters,
      createdAt: r.created_at,
    };
  });
}

export function createSavedLogQuery(input: {
  name: string;
  description?: string;
  filters: SavedLogQueryFilters;
}): SavedLogQueryRecord {
  const db = getAutomationDb();
  const count = (db.prepare("SELECT COUNT(*) as c FROM syslog_saved_queries").get() as { c: number }).c;
  if (count >= MAX_SAVED_QUERIES) {
    throw new Error(`Maximum of ${MAX_SAVED_QUERIES} saved queries reached.`);
  }
  const name = String(input.name || "").trim().slice(0, 80);
  if (!name) throw new Error("Saved query name is required.");

  const description = String(input.description || "").trim().slice(0, 200);
  const validRegexFields = new Set(["all", "message", "raw", "hostname", "app", "ip"]);
  const rawRegexField = typeof input.filters?.regexField === "string" ? input.filters.regexField : "all";
  const safeSeverities = Array.isArray(input.filters?.severities)
    ? Array.from(
        new Set(
          input.filters.severities
            .map((n) => Number(n))
            .filter((n) => Number.isInteger(n) && n >= 0 && n <= 7)
        )
      ).sort((a, b) => a - b)
    : [];

  const safeFilters: SavedLogQueryFilters = {
    search: typeof input.filters?.search === "string" ? input.filters.search.slice(0, 200) : "",
    regex: typeof input.filters?.regex === "string" ? input.filters.regex.slice(0, 250) : "",
    regexField: (validRegexFields.has(rawRegexField) ? rawRegexField : "all") as SavedLogQueryFilters["regexField"],
    regexCaseSensitive: Boolean(input.filters?.regexCaseSensitive),
    regexNegate: Boolean(input.filters?.regexNegate),
    severity: typeof input.filters?.severity === "string" ? input.filters.severity.slice(0, 20) : "all",
    severities: safeSeverities,
    timePreset: typeof input.filters?.timePreset === "string" ? input.filters.timePreset.slice(0, 24) : "all",
    fromIso: typeof input.filters?.fromIso === "string" ? input.filters.fromIso.slice(0, 40) : "",
    toIso: typeof input.filters?.toIso === "string" ? input.filters.toIso.slice(0, 40) : "",
    facility: typeof input.filters?.facility === "string" ? input.filters.facility.slice(0, 40) : "all",
    protocol: typeof input.filters?.protocol === "string" ? input.filters.protocol.slice(0, 20) : "all",
    deviceType: typeof input.filters?.deviceType === "string" ? input.filters.deviceType.slice(0, 30) : "all",
    host: typeof input.filters?.host === "string" ? input.filters.host.slice(0, 128) : "",
    appName: typeof input.filters?.appName === "string" ? input.filters.appName.slice(0, 80) : "",
    action: typeof input.filters?.action === "string" ? input.filters.action.slice(0, 30) : "all",
    alertsOnly: Boolean(input.filters?.alertsOnly),
    iocOnly: Boolean(input.filters?.iocOnly),
  };

  const id = `query-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const createdAt = new Date().toISOString();

  db.prepare(`
    INSERT INTO syslog_saved_queries (id, name, description, filters_json, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, name, description, JSON.stringify(safeFilters), createdAt);

  return { id, name, description, filters: safeFilters, createdAt };
}

export function deleteSavedLogQuery(id: string): boolean {
  const db = getAutomationDb();
  const res = db.prepare("DELETE FROM syslog_saved_queries WHERE id = ?").run(id);
  return res.changes > 0;
}

/* ================================
 * 5. Scheduled Retention & Pruning
 * ================================ */

const DEFAULT_RETENTION_POLICY: RetentionPolicyConfig = {
  retentionDays: 30,
  maxEvents: 25000,
  autoPruneEnabled: true,
  lastPrunedAt: null,
  lastPrunedCount: 0,
};

export function getRetentionPolicy(): RetentionPolicyConfig {
  const db = getAutomationDb();
  const row = db
    .prepare("SELECT value FROM syslog_collector_settings WHERE key = ?")
    .get(RETENTION_SETTING_KEY) as { value: string } | undefined;

  if (!row) return { ...DEFAULT_RETENTION_POLICY };
  try {
    const parsed = JSON.parse(row.value);
    return {
      retentionDays: Math.min(Math.max(Number(parsed.retentionDays) || 30, 1), 365),
      maxEvents: Math.min(Math.max(Number(parsed.maxEvents) || 25000, 500), 250000),
      autoPruneEnabled: typeof parsed.autoPruneEnabled === "boolean" ? parsed.autoPruneEnabled : true,
      lastPrunedAt: typeof parsed.lastPrunedAt === "string" ? parsed.lastPrunedAt : null,
      lastPrunedCount: Number(parsed.lastPrunedCount || 0),
    };
  } catch {
    return { ...DEFAULT_RETENTION_POLICY };
  }
}

export function updateRetentionPolicy(
  updates: Partial<{ retentionDays: number; maxEvents: number; autoPruneEnabled: boolean }>
): RetentionPolicyConfig {
  const db = getAutomationDb();
  const current = getRetentionPolicy();
  const next: RetentionPolicyConfig = {
    retentionDays:
      updates.retentionDays !== undefined
        ? Math.min(Math.max(Math.round(Number(updates.retentionDays) || 30), 1), 365)
        : current.retentionDays,
    maxEvents:
      updates.maxEvents !== undefined
        ? Math.min(Math.max(Math.round(Number(updates.maxEvents) || 25000), 500), 250000)
        : current.maxEvents,
    autoPruneEnabled:
      typeof updates.autoPruneEnabled === "boolean" ? updates.autoPruneEnabled : current.autoPruneEnabled,
    lastPrunedAt: current.lastPrunedAt,
    lastPrunedCount: current.lastPrunedCount,
  };

  db.prepare(`
    INSERT INTO syslog_collector_settings (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(RETENTION_SETTING_KEY, JSON.stringify(next), new Date().toISOString());

  return next;
}

export function runRetentionCleanup(): {
  deletedEvents: number;
  deletedAlerts: number;
  deletedDeliveries: number;
  policy: RetentionPolicyConfig;
} {
  const db = getAutomationDb();
  const policy = getRetentionPolicy();
  const cutoffMs = Date.now() - policy.retentionDays * 24 * 60 * 60 * 1000;

  const byAge = db.prepare("DELETE FROM syslog_events WHERE received_at_ms < ?").run(cutoffMs).changes;
  const byCap = db
    .prepare(`
      DELETE FROM syslog_events
      WHERE id NOT IN (SELECT id FROM syslog_events ORDER BY id DESC LIMIT ?)
    `)
    .run(policy.maxEvents).changes;

  const deletedAlerts = db
    .prepare("DELETE FROM syslog_alerts WHERE created_at_ms < ? AND status = 'resolved'")
    .run(cutoffMs).changes;

  const deletedDeliveries = db
    .prepare(`
      DELETE FROM syslog_webhook_deliveries
      WHERE id NOT IN (SELECT id FROM syslog_webhook_deliveries ORDER BY created_at DESC LIMIT ?)
    `)
    .run(MAX_DELIVERY_LOGS).changes;

  const deletedEvents = byAge + byCap;
  const updatedPolicy: RetentionPolicyConfig = {
    ...policy,
    lastPrunedAt: new Date().toISOString(),
    lastPrunedCount: deletedEvents + deletedAlerts,
  };

  db.prepare(`
    INSERT INTO syslog_collector_settings (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(RETENTION_SETTING_KEY, JSON.stringify(updatedPolicy), updatedPolicy.lastPrunedAt!);

  return { deletedEvents, deletedAlerts, deletedDeliveries, policy: updatedPolicy };
}

/* ==========================================
 * 6. One-Click Firewall Block Rule Generator
 * ========================================== */

export function generateFirewallBlockCommands(rawIp: string, rawReason?: string): FirewallBlockBundle {
  const ip = String(rawIp || "").trim();
  const ipVersion = net.isIP(ip);
  if (ipVersion !== 4 && ipVersion !== 6) {
    throw new Error("A valid IPv4 or IPv6 address is required to generate firewall block rules.");
  }

  const safeReason = String(rawReason || "NetSec SIEM containment")
    .replace(/[^a-zA-Z0-9 .:_/-]/g, "")
    .trim()
    .slice(0, 72) || "NetSec SIEM containment";
  const objSuffix = ip.replace(/[^a-zA-Z0-9]/g, "_").slice(0, 36);
  const objName = `SIEM_BLK_${objSuffix}`;
  const cidr = ipVersion === 4 ? `${ip}/32` : `${ip}/128`;
  const nowIso = new Date().toISOString();

  const vendors: FirewallBlockVendorCommand[] = [
    {
      id: "fortigate",
      label: "FortiGate (FortiOS)",
      platform: "Firewall",
      blockCommand:
        ipVersion === 4
          ? `# Block ${ip} in FortiGate address group & deny policy\nconfig firewall address\n  edit "${objName}"\n    set subnet ${ip} 255.255.255.255\n    set comment "${safeReason}"\n  next\nend\nconfig firewall addrgrp\n  edit "SIEM_BLOCKLIST"\n    append member "${objName}"\n  next\nend\n# Immediate session quarantine:\ndiagnose user banned-ip add src4 ${ip} 86400 admin`
          : `# Block IPv6 ${ip} on FortiGate\nconfig firewall address6\n  edit "${objName}"\n    set ip6 ${cidr}\n    set comment "${safeReason}"\n  next\nend\nconfig firewall addrgrp6\n  edit "SIEM_BLOCKLIST_V6"\n    append member "${objName}"\n  next\nend`,
      unblockCommand:
        ipVersion === 4
          ? `diagnose user banned-ip delete src4 ${ip}\nconfig firewall addrgrp\n  edit "SIEM_BLOCKLIST"\n    unselect member "${objName}"\n  next\nend\nconfig firewall address\n  delete "${objName}"\nend`
          : `config firewall addrgrp6\n  edit "SIEM_BLOCKLIST_V6"\n    unselect member "${objName}"\n  next\nend\nconfig firewall address6\n  delete "${objName}"\nend`,
      notes: "Ensure an inbound/outbound DENY policy referencing SIEM_BLOCKLIST is placed at the top of your policy table.",
    },
    {
      id: "cisco_asa",
      label: "Cisco ASA / FTD",
      platform: "Firewall",
      blockCommand: `! Immediate shun (drops active & new connections)\nshun ${ip}\n! Persistent object-group block:\nconfigure terminal\n  object-group network SIEM_BLOCKLIST\n    network-object host ${ip}\n  exit\nend\nwrite memory`,
      unblockCommand: `no shun ${ip}\nconfigure terminal\n  object-group network SIEM_BLOCKLIST\n    no network-object host ${ip}\n  exit\nend\nwrite memory`,
      notes: "Shun takes effect immediately; persistent blocking requires an outside_in ACL denying object-group SIEM_BLOCKLIST.",
    },
    {
      id: "cisco_ios",
      label: "Cisco IOS / IOS-XE",
      platform: "Router",
      blockCommand:
        ipVersion === 4
          ? `configure terminal\n  ip access-list extended SIEM_BLOCK_IN\n    5 deny ip host ${ip} any log\n  exit\nend\nwrite memory`
          : `configure terminal\n  ipv6 access-list SIEM_BLOCK_IN_V6\n    sequence 5 deny ipv6 host ${ip} any log\n  exit\nend\nwrite memory`,
      unblockCommand:
        ipVersion === 4
          ? `configure terminal\n  ip access-list extended SIEM_BLOCK_IN\n    no deny ip host ${ip} any log\n  exit\nend\nwrite memory`
          : `configure terminal\n  ipv6 access-list SIEM_BLOCK_IN_V6\n    no deny ipv6 host ${ip} any log\n  exit\nend\nwrite memory`,
      notes: "Apply SIEM_BLOCK_IN inbound on your WAN interface (`ip access-group SIEM_BLOCK_IN in`).",
    },
    {
      id: "palo_alto",
      label: "Palo Alto (PAN-OS)",
      platform: "Firewall",
      blockCommand: `configure\nset address ${objName} ip-netmask ${cidr} description "${safeReason}"\nset address-group SIEM_BLOCKLIST static [ ${objName} ]\ncommit`,
      unblockCommand: `configure\ndelete address-group SIEM_BLOCKLIST static ${objName}\ndelete address ${objName}\ncommit`,
      notes: "Attach address-group SIEM_BLOCKLIST to a top-priority Deny security rule.",
    },
    {
      id: "pfsense",
      label: "pfSense / OPNsense",
      platform: "Firewall",
      blockCommand: `# Add to pf table immediately (via SSH shell):\npfctl -t siem_blocklist -T add ${ip}\n# Kill active states from attacker IP:\npfctl -k ${ip}`,
      unblockCommand: `pfctl -t siem_blocklist -T delete ${ip}`,
      notes: "Create a Firewall Alias named siem_blocklist and attach a Floating Block rule for persistence across reboots.",
    },
    {
      id: "mikrotik",
      label: "MikroTik RouterOS",
      platform: "Router",
      blockCommand:
        ipVersion === 4
          ? `/ip firewall address-list add list=siem_blocklist address=${ip} timeout=24h comment="${safeReason}"`
          : `/ipv6 firewall address-list add list=siem_blocklist address=${cidr} timeout=24h comment="${safeReason}"`,
      unblockCommand:
        ipVersion === 4
          ? `/ip firewall address-list remove [find list=siem_blocklist address=${ip}]`
          : `/ipv6 firewall address-list remove [find list=siem_blocklist address=${cidr}]`,
      notes: "Pair with a top raw/filter drop rule matching src-address-list=siem_blocklist.",
    },
    {
      id: "linux_fw",
      label: "Linux (UFW / iptables / nftables)",
      platform: "Host Firewall",
      blockCommand:
        ipVersion === 4
          ? `# UFW:\nsudo ufw insert 1 deny from ${ip} to any comment "${safeReason}"\n\n# iptables:\nsudo iptables -I INPUT 1 -s ${ip} -j DROP -m comment --comment "${safeReason}"\nsudo iptables -I FORWARD 1 -s ${ip} -j DROP\n\n# nftables:\nsudo nft add rule inet filter input ip saddr ${ip} drop`
          : `# UFW:\nsudo ufw insert 1 deny from ${ip} to any comment "${safeReason}"\n\n# ip6tables:\nsudo ip6tables -I INPUT 1 -s ${ip} -j DROP -m comment --comment "${safeReason}"\n\n# nftables:\nsudo nft add rule inet filter input ip6 saddr ${ip} drop`,
      unblockCommand:
        ipVersion === 4
          ? `# UFW:\nsudo ufw delete deny from ${ip} to any\n\n# iptables:\nsudo iptables -D INPUT -s ${ip} -j DROP -m comment --comment "${safeReason}"`
          : `# UFW:\nsudo ufw delete deny from ${ip} to any\n\n# ip6tables:\nsudo ip6tables -D INPUT -s ${ip} -j DROP -m comment --comment "${safeReason}"`,
      notes: "Verify rules with `sudo ufw status numbered` or `sudo iptables -L INPUT -n --line-numbers`.",
    },
  ];

  return {
    ip,
    ipVersion,
    reason: safeReason,
    generatedAt: nowIso,
    vendors,
  };
}

export function getAutomationSummaryCounts(): {
  activeWebhookChannelsCount: number;
  totalWebhookChannelsCount: number;
  silentDevicesCount: number;
  monitoredDevicesCount: number;
  iocMatchesCount: number;
  savedQueriesCount: number;
} {
  if (!sharedDb) {
    return {
      activeWebhookChannelsCount: 0,
      totalWebhookChannelsCount: 0,
      silentDevicesCount: 0,
      monitoredDevicesCount: 0,
      iocMatchesCount: 0,
      savedQueriesCount: 0,
    };
  }
  const activeWebhookChannelsCount = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_webhooks WHERE enabled = 1").get() as { c: number }
  ).c;
  const totalWebhookChannelsCount = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_webhooks").get() as { c: number }
  ).c;
  const savedQueriesCount = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_saved_queries").get() as { c: number }
  ).c;
  const iocMatchesCount = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_events WHERE ioc_match_json IS NOT NULL AND ioc_match_json != ''").get() as { c: number }
  ).c;
  const { counts } = listMonitoredDevices();

  return {
    activeWebhookChannelsCount,
    totalWebhookChannelsCount,
    silentDevicesCount: counts.silent,
    monitoredDevicesCount: counts.total,
    iocMatchesCount,
    savedQueriesCount,
  };
}

export interface SiemAttackerGeoPoint {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  region: string;
  lat: number;
  lon: number;
  timezone: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  eventCount: number;
  alertCount: number;
  correlationCount: number;
  iocMatched: boolean;
  iocLabel: string | null;
  signatures: string[];
  targetHosts: string[];
  targetPorts: number[];
  lastSeen: string;
}

const GEO_SEV_RANK: Record<SiemAttackerGeoPoint["severity"], number> = {
  Info: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

function mapSyslogSevToOrigin(sev: string | number | null | undefined): SiemAttackerGeoPoint["severity"] {
  if (typeof sev === "string") {
    const lower = sev.toLowerCase();
    if (lower === "critical" || lower === "emergency" || lower === "alert") return "Critical";
    if (lower === "high" || lower === "error") return "High";
    if (lower === "medium" || lower === "warning") return "Medium";
    if (lower === "low" || lower === "notice") return "Low";
    return "Info";
  }
  if (typeof sev === "number") {
    if (sev <= 2) return "Critical";
    if (sev === 3) return "High";
    if (sev === 4) return "Medium";
    if (sev === 5) return "Low";
    return "Info";
  }
  return "Info";
}

function getCountryNameFromCode(code: string): string {
  if (!code) return "Unknown";
  try {
    const dn = new Intl.DisplayNames(["en"], { type: "region" });
    return dn.of(code.toUpperCase()) || code.toUpperCase();
  } catch {
    return code.toUpperCase();
  }
}

export function getSiemAttackerGeoPoints(limit = 60): {
  points: SiemAttackerGeoPoint[];
  totalPublicIps: number;
  totalPrivateSkipped: number;
  generatedAt: string;
} {
  const generatedAt = new Date().toISOString();
  if (!sharedDb) {
    return { points: [], totalPublicIps: 0, totalPrivateSkipped: 0, generatedAt };
  }

  interface Agg {
    ip: string;
    severity: SiemAttackerGeoPoint["severity"];
    eventCount: number;
    alertCount: number;
    correlationCount: number;
    iocMatched: boolean;
    iocLabel: string | null;
    signatures: Set<string>;
    targetHosts: Set<string>;
    targetPorts: Set<number>;
    lastSeen: string;
  }

  const byIp = new Map<string, Agg>();
  const privateSkipped = new Set<string>();

  const ensureAgg = (rawIp: string | null | undefined, ts: string): Agg | null => {
    const ip = String(rawIp || "").trim();
    if (!ip || net.isIP(ip) !== 4) return null;
    if (isPrivateOrReservedIp(ip)) {
      privateSkipped.add(ip);
      return null;
    }
    let agg = byIp.get(ip);
    if (!agg) {
      agg = {
        ip,
        severity: "Info",
        eventCount: 0,
        alertCount: 0,
        correlationCount: 0,
        iocMatched: false,
        iocLabel: null,
        signatures: new Set<string>(),
        targetHosts: new Set<string>(),
        targetPorts: new Set<number>(),
        lastSeen: ts || generatedAt,
      };
      byIp.set(ip, agg);
    } else if (ts && ts > agg.lastSeen) {
      agg.lastSeen = ts;
    }
    return agg;
  };

  const bumpSev = (agg: Agg, sev: SiemAttackerGeoPoint["severity"]) => {
    if (GEO_SEV_RANK[sev] > GEO_SEV_RANK[agg.severity]) {
      agg.severity = sev;
    }
  };

  // 1. Recent syslog events (src_ip, source_ip, extracted_ips)
  const eventRows = sharedDb
    .prepare(
      `SELECT received_at, source_ip, src_ip, extracted_ips, hostname, dst_port,
              severity, alert_severity, matched_rule_name, ioc_match_json, action
       FROM syslog_events
       ORDER BY received_at_ms DESC
       LIMIT 1200`
    )
    .all() as Array<{
    received_at: string;
    source_ip: string;
    src_ip: string | null;
    extracted_ips: string;
    hostname: string;
    dst_port: number | null;
    severity: number;
    alert_severity: string | null;
    matched_rule_name: string | null;
    ioc_match_json: string | null;
    action: string;
  }>;

  for (const row of eventRows) {
    const candidateIps = new Set<string>();
    if (row.src_ip) candidateIps.add(row.src_ip);
    if (row.source_ip) candidateIps.add(row.source_ip);
    try {
      const parsed = JSON.parse(row.extracted_ips || "[]");
      if (Array.isArray(parsed)) {
        for (const ip of parsed.slice(0, 4)) candidateIps.add(String(ip));
      }
    } catch {
      // ignore
    }

    let iocMatch: IocMatchSummary | null = null;
    if (row.ioc_match_json) {
      try {
        iocMatch = JSON.parse(row.ioc_match_json) as IocMatchSummary;
      } catch {
        iocMatch = null;
      }
    }

    const sev = row.alert_severity
      ? mapSyslogSevToOrigin(row.alert_severity)
      : row.action === "deny" || row.action === "block" || row.action === "drop"
      ? "Medium"
      : mapSyslogSevToOrigin(row.severity);

    for (const ip of candidateIps) {
      const agg = ensureAgg(ip, row.received_at);
      if (!agg) continue;
      agg.eventCount += 1;
      bumpSev(agg, sev);
      if (row.hostname) agg.targetHosts.add(row.hostname);
      if (row.dst_port && row.dst_port > 0) agg.targetPorts.add(row.dst_port);
      if (row.matched_rule_name) agg.signatures.add(row.matched_rule_name);
      if (iocMatch && iocMatch.indicator === ip) {
        agg.iocMatched = true;
        agg.iocLabel = `${iocMatch.verdict}: ${iocMatch.malwareFamily || "IOC Match"}`;
        bumpSev(agg, mapSyslogSevToOrigin(iocMatch.severity));
        agg.signatures.add(`IOC Match (${iocMatch.malwareFamily || iocMatch.verdict})`);
      }
    }
  }

  // 2. Syslog alerts
  const alertRows = sharedDb
    .prepare(
      `SELECT created_at, rule_name, alert_severity, group_key, source_ip, hostname, match_count
       FROM syslog_alerts
       ORDER BY created_at_ms DESC
       LIMIT 300`
    )
    .all() as Array<{
    created_at: string;
    rule_name: string;
    alert_severity: string;
    group_key: string;
    source_ip: string;
    hostname: string;
    match_count: number;
  }>;

  for (const a of alertRows) {
    const ip = net.isIP(a.group_key || "") === 4 ? a.group_key : a.source_ip;
    const agg = ensureAgg(ip, a.created_at);
    if (!agg) continue;
    agg.alertCount += 1;
    bumpSev(agg, mapSyslogSevToOrigin(a.alert_severity));
    if (a.rule_name) agg.signatures.add(a.rule_name);
    if (a.hostname) agg.targetHosts.add(a.hostname);
  }

  // 3. Correlated incidents
  const corrRows = sharedDb
    .prepare(
      `SELECT created_at, playbook_name, severity, entity_key, distinct_hosts, distinct_ports
       FROM syslog_correlations
       ORDER BY created_at_ms DESC
       LIMIT 150`
    )
    .all() as Array<{
    created_at: string;
    playbook_name: string;
    severity: string;
    entity_key: string;
    distinct_hosts: string;
    distinct_ports: string;
  }>;

  for (const c of corrRows) {
    const agg = ensureAgg(c.entity_key, c.created_at);
    if (!agg) continue;
    agg.correlationCount += 1;
    bumpSev(agg, mapSyslogSevToOrigin(c.severity));
    if (c.playbook_name) agg.signatures.add(`Correlation: ${c.playbook_name}`);
    try {
      const hosts = JSON.parse(c.distinct_hosts || "[]");
      if (Array.isArray(hosts)) hosts.forEach((h) => agg.targetHosts.add(String(h)));
    } catch {
      // ignore
    }
    try {
      const ports = JSON.parse(c.distinct_ports || "[]");
      if (Array.isArray(ports)) ports.forEach((p) => { const n = Number(p); if (n > 0) agg.targetPorts.add(n); });
    } catch {
      // ignore
    }
  }

  const points: SiemAttackerGeoPoint[] = [];
  for (const agg of byIp.values()) {
    const lookup = geoip.lookup(agg.ip);
    if (!lookup || !Array.isArray(lookup.ll) || lookup.ll.length < 2) continue;
    const [lat, lon] = lookup.ll;
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
    points.push({
      ip: agg.ip,
      country: getCountryNameFromCode(lookup.country || ""),
      countryCode: lookup.country || "",
      city: lookup.city || "Regional Hub",
      region: lookup.region || "",
      lat,
      lon,
      timezone: lookup.timezone || "UTC",
      severity: agg.severity,
      eventCount: agg.eventCount,
      alertCount: agg.alertCount,
      correlationCount: agg.correlationCount,
      iocMatched: agg.iocMatched,
      iocLabel: agg.iocLabel,
      signatures: Array.from(agg.signatures).slice(0, 6),
      targetHosts: Array.from(agg.targetHosts).slice(0, 6),
      targetPorts: Array.from(agg.targetPorts).slice(0, 8),
      lastSeen: agg.lastSeen,
    });
  }

  points.sort(
    (a, b) =>
      (b.iocMatched ? 1 : 0) - (a.iocMatched ? 1 : 0) ||
      GEO_SEV_RANK[b.severity] - GEO_SEV_RANK[a.severity] ||
      b.alertCount + b.correlationCount * 2 - (a.alertCount + a.correlationCount * 2) ||
      b.eventCount - a.eventCount
  );

  return {
    points: points.slice(0, Math.max(1, Math.min(120, limit))),
    totalPublicIps: byIp.size,
    totalPrivateSkipped: privateSkipped.size,
    generatedAt,
  };
}

export interface SiemExecutiveSummaryData {
  generatedAt: string;
  totals: {
    totalEvents: number;
    eventsLast24h: number;
    openAlerts: number;
    totalAlerts: number;
    openCorrelations: number;
    totalCorrelations: number;
    iocMatches: number;
    monitoredDevices: number;
    silentDevices: number;
    activeWebhooks: number;
  };
  severityBreakdown: Array<{ severity: string; count: number }>;
  topAttackers: Array<{
    ip: string;
    country: string;
    severity: string;
    eventCount: number;
    alertCount: number;
    iocMatched: boolean;
  }>;
  recentCriticalAlerts: Array<{
    id: string;
    ruleName: string;
    severity: string;
    sourceIp: string;
    hostname: string;
    matchCount: number;
    status: string;
    createdAt: string;
    summary: string;
  }>;
  recentCorrelations: Array<{
    id: string;
    playbookName: string;
    mitreTactic: string;
    severity: string;
    entityKey: string;
    eventCount: number;
    status: string;
    createdAt: string;
    stageSummary: string;
  }>;
  silentDeviceList: Array<{
    hostname: string;
    sourceIp: string;
    vendor: string;
    lastSeenAt: string;
    silentForSeconds: number;
  }>;
}

export function getSiemExecutiveSummary(): SiemExecutiveSummaryData {
  const generatedAt = new Date().toISOString();
  if (!sharedDb) {
    return {
      generatedAt,
      totals: {
        totalEvents: 0,
        eventsLast24h: 0,
        openAlerts: 0,
        totalAlerts: 0,
        openCorrelations: 0,
        totalCorrelations: 0,
        iocMatches: 0,
        monitoredDevices: 0,
        silentDevices: 0,
        activeWebhooks: 0,
      },
      severityBreakdown: [],
      topAttackers: [],
      recentCriticalAlerts: [],
      recentCorrelations: [],
      silentDeviceList: [],
    };
  }

  const cutoff24h = Date.now() - 24 * 60 * 60 * 1000;
  const totalEvents = (sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_events").get() as { c: number }).c;
  const eventsLast24h = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_events WHERE received_at_ms >= ?").get(cutoff24h) as { c: number }
  ).c;
  const totalAlerts = (sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_alerts").get() as { c: number }).c;
  const openAlerts = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE status = 'open'").get() as { c: number }
  ).c;
  const totalCorrelations = (sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_correlations").get() as { c: number }).c;
  const openCorrelations = (
    sharedDb.prepare("SELECT COUNT(*) as c FROM syslog_correlations WHERE status = 'open'").get() as { c: number }
  ).c;
  const autoCounts = getAutomationSummaryCounts();

  const severityBreakdown = sharedDb
    .prepare(
      `SELECT alert_severity as severity, COUNT(*) as count
       FROM syslog_alerts
       GROUP BY alert_severity
       ORDER BY count DESC`
    )
    .all() as Array<{ severity: string; count: number }>;

  const geo = getSiemAttackerGeoPoints(12);
  const topAttackers = geo.points.map((p) => ({
    ip: p.ip,
    country: p.country,
    severity: p.severity,
    eventCount: p.eventCount,
    alertCount: p.alertCount,
    iocMatched: p.iocMatched,
  }));

  const recentCriticalAlerts = (
    sharedDb
      .prepare(
        `SELECT id, rule_name, alert_severity, source_ip, hostname, match_count, status, created_at, summary
         FROM syslog_alerts
         ORDER BY created_at_ms DESC
         LIMIT 15`
      )
      .all() as any[]
  ).map((a) => ({
    id: a.id,
    ruleName: a.rule_name,
    severity: a.alert_severity,
    sourceIp: a.source_ip,
    hostname: a.hostname,
    matchCount: a.match_count,
    status: a.status,
    createdAt: a.created_at,
    summary: a.summary,
  }));

  const recentCorrelations = (
    sharedDb
      .prepare(
        `SELECT id, playbook_name, mitre_tactic, severity, entity_key, event_count, status, created_at, stage_summary
         FROM syslog_correlations
         ORDER BY created_at_ms DESC
         LIMIT 10`
      )
      .all() as any[]
  ).map((c) => ({
    id: c.id,
    playbookName: c.playbook_name,
    mitreTactic: c.mitre_tactic,
    severity: c.severity,
    entityKey: c.entity_key,
    eventCount: c.event_count,
    status: c.status,
    createdAt: c.created_at,
    stageSummary: c.stage_summary,
  }));

  const { devices } = listMonitoredDevices();
  const silentDeviceList = devices
    .filter((d) => d.status === "silent")
    .slice(0, 10)
    .map((d) => ({
      hostname: d.hostname,
      sourceIp: d.sourceIp,
      vendor: d.vendor,
      lastSeenAt: d.lastSeenAt,
      silentForSeconds: d.silentForSeconds,
    }));

  return {
    generatedAt,
    totals: {
      totalEvents,
      eventsLast24h,
      openAlerts,
      totalAlerts,
      openCorrelations,
      totalCorrelations,
      iocMatches: autoCounts.iocMatchesCount,
      monitoredDevices: autoCounts.monitoredDevicesCount,
      silentDevices: autoCounts.silentDevicesCount,
      activeWebhooks: autoCounts.activeWebhookChannelsCount,
    },
    severityBreakdown,
    topAttackers,
    recentCriticalAlerts,
    recentCorrelations,
    silentDeviceList,
  };
}
