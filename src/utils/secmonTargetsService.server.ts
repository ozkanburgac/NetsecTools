import Database from "better-sqlite3";
import crypto from "crypto";
import dns from "dns";
import { EventEmitter } from "events";
import fs from "fs";
import net from "net";
import path from "path";
import tls from "tls";
import {
  deleteTargetDriftAndBaseline,
  evaluateTargetScanForDrift,
} from "./secmonDriftService.server.ts";

export type MonitorTargetType = "ip" | "url";
export type MonitorMode = "realtime" | "interval";
export type PortScanMode = "common" | "custom" | "all";
export type FindingSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type ScanStepId = "resolve" | "ports" | "http_tls" | "cve" | "finalize";
export type ScanStepStatus = "pending" | "running" | "completed" | "skipped" | "failed";

export interface ScanStepProgress {
  id: ScanStepId;
  label: string;
  status: ScanStepStatus;
  detail: string;
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
}

export interface TargetScanProgress {
  targetId: string;
  scanId: string;
  phase: "running" | "completed" | "failed" | "cancelled";
  percent: number;
  currentStepId: ScanStepId | null;
  message: string;
  startedAt: string;
  updatedAt: string;
  portScanMode: PortScanMode;
  portsScanned: number;
  totalPorts: number;
  openPortsFound: number;
  recentOpenPorts: number[];
  portsPerSec: number;
  steps: ScanStepProgress[];
}

export interface ActivePortFinding {
  port: number;
  service: string;
  status: "open" | "closed" | "filtered";
  latencyMs: number;
  risk: "Critical" | "High" | "Medium" | "Low";
  banner: string | null;
}

export interface DefensiveVulnerabilityFinding {
  id: string;
  title: string;
  severity: FindingSeverity;
  category: string;
  description: string;
  evidence: string;
  remediation: string;
}

export interface CveAdvisoryFinding {
  cveId: string;
  product: string;
  severity: FindingSeverity;
  cvssScore: number | null;
  published: string | null;
  summary: string;
  remediation: string;
  referenceUrl: string;
}

export interface TargetTlsSummary {
  enabled: boolean;
  protocol: string | null;
  authorized: boolean;
  subjectCn: string | null;
  issuer: string | null;
  validTo: string | null;
  daysRemaining: number | null;
}

export interface TargetHttpSummary {
  url: string;
  statusCode: number | null;
  responseTimeMs: number | null;
  serverHeader: string | null;
  poweredByHeader: string | null;
  redirectLocation: string | null;
}

export interface TargetScanResult {
  scanId: string;
  targetId: string;
  scannedAt: string;
  durationMs: number;
  resolvedIp: string | null;
  reachable: boolean;
  error: string | null;
  portScanMode?: PortScanMode;
  portsScannedCount?: number;
  cancelled?: boolean;
  stepsSummary?: ScanStepProgress[];
  activePorts: ActivePortFinding[];
  vulnerabilities: DefensiveVulnerabilityFinding[];
  cves: CveAdvisoryFinding[];
  detectedTechnologies: string[];
  httpSummary: TargetHttpSummary | null;
  tlsSummary: TargetTlsSummary | null;
  counts: {
    openPorts: number;
    highRiskPorts: number;
    vulnerabilities: number;
    criticalOrHighVulns: number;
    cves: number;
  };
}

export interface MonitoredTargetRecord {
  id: string;
  targetType: MonitorTargetType;
  value: string;
  hostname: string;
  label: string;
  enabled: boolean;
  monitorMode: MonitorMode;
  intervalSeconds: number;
  portScanMode: PortScanMode;
  ports: number[];
  enablePortScan: boolean;
  enableVulnScan: boolean;
  enableCveScan: boolean;
  createdAt: string;
  lastScannedAt: string | null;
  nextScanAt: string | null;
  lastStatus: "idle" | "scanning" | "ok" | "warning" | "critical" | "error";
  latestResult: TargetScanResult | null;
  scanProgress: TargetScanProgress | null;
}

export const secmonTargetsEventBus = new EventEmitter();
secmonTargetsEventBus.setMaxListeners(50);

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "secmon-targets.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS monitored_targets (
    id TEXT PRIMARY KEY,
    target_type TEXT NOT NULL,
    value TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    label TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    monitor_mode TEXT NOT NULL DEFAULT 'interval',
    interval_seconds INTEGER NOT NULL DEFAULT 300,
    port_scan_mode TEXT NOT NULL DEFAULT 'common',
    ports_json TEXT NOT NULL,
    enable_port_scan INTEGER NOT NULL DEFAULT 1,
    enable_vuln_scan INTEGER NOT NULL DEFAULT 1,
    enable_cve_scan INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_scanned_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'idle',
    latest_result_json TEXT
  );

  CREATE TABLE IF NOT EXISTS target_scan_runs (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    open_ports_count INTEGER NOT NULL DEFAULT 0,
    vulns_count INTEGER NOT NULL DEFAULT 0,
    cves_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_target_runs_target ON target_scan_runs (target_id, scanned_at DESC);
`);

// Safe additive migration for existing SQLite databases created prior to port_scan_mode
const targetCols = db.prepare("PRAGMA table_info(monitored_targets)").all() as Array<{ name: string }>;
if (!targetCols.some((c) => c.name === "port_scan_mode")) {
  db.exec("ALTER TABLE monitored_targets ADD COLUMN port_scan_mode TEXT NOT NULL DEFAULT 'common'");
}

export const DEFAULT_MONITOR_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443];
export const TOTAL_TCP_PORTS = 65535;
const REALTIME_CADENCE_SECONDS = 20;
const ALL_PORTS_MIN_CADENCE_SECONDS = 600;
const MIN_INTERVAL_SECONDS = 30;
const MAX_INTERVAL_SECONDS = 86400;
const MAX_TARGETS = 50;
const MAX_PORTS_PER_TARGET = 24;
const ALL_PORTS_CONCURRENCY = 180;
const ALL_PORTS_SOCKET_TIMEOUT_MS = 240;

// Pre-build prioritized 1..65535 order once (common ports first, then 1..1024, then 1025..65535)
const ALL_PORTS_ORDERED = (() => {
  const arr = new Uint16Array(TOTAL_TCP_PORTS);
  const seen = new Uint8Array(TOTAL_TCP_PORTS + 1);
  let cursor = 0;
  for (const p of DEFAULT_MONITOR_PORTS) {
    if (p >= 1 && p <= TOTAL_TCP_PORTS && !seen[p]) {
      seen[p] = 1;
      arr[cursor++] = p;
    }
  }
  for (let p = 1; p <= TOTAL_TCP_PORTS; p++) {
    if (!seen[p]) {
      seen[p] = 1;
      arr[cursor++] = p;
    }
  }
  return arr;
})();

const KNOWN_PORTS: Record<number, { service: string; risk: "Critical" | "High" | "Medium" | "Low"; bannerProbe?: boolean }> = {
  21: { service: "FTP", risk: "High", bannerProbe: true },
  22: { service: "SSH", risk: "High", bannerProbe: true },
  23: { service: "Telnet", risk: "Critical" },
  25: { service: "SMTP", risk: "Medium", bannerProbe: true },
  53: { service: "DNS", risk: "Medium" },
  80: { service: "HTTP", risk: "Low" },
  110: { service: "POP3", risk: "Medium", bannerProbe: true },
  143: { service: "IMAP", risk: "Medium", bannerProbe: true },
  443: { service: "HTTPS", risk: "Low" },
  445: { service: "SMB", risk: "Critical" },
  1433: { service: "MSSQL", risk: "High" },
  3306: { service: "MySQL", risk: "High" },
  3389: { service: "RDP", risk: "Critical" },
  5432: { service: "PostgreSQL", risk: "High" },
  5900: { service: "VNC", risk: "High" },
  6379: { service: "Redis", risk: "Critical" },
  8080: { service: "HTTP-Alt", risk: "Medium" },
  8443: { service: "HTTPS-Alt", risk: "Low" },
  9200: { service: "Elasticsearch", risk: "Critical" },
  27017: { service: "MongoDB", risk: "Critical" },
};

// In-memory NVD CVE cache (30 min TTL) to stay polite to NVD API
const cveCache = new Map<string, { fetchedAt: number; items: CveAdvisoryFinding[] }>();
const CVE_CACHE_TTL_MS = 30 * 60 * 1000;

// Track in-flight scans, live progress snapshots, and AbortControllers
const scanningTargetIds = new Set<string>();
const activeScanProgressMap = new Map<string, TargetScanProgress>();
const activeScanControllers = new Map<string, AbortController>();

export function getTargetScanProgress(targetId: string): TargetScanProgress | null {
  return activeScanProgressMap.get(targetId) || null;
}

export function cancelScanForTarget(targetId: string): boolean {
  const controller = activeScanControllers.get(targetId);
  if (!controller) return false;
  controller.abort();
  const current = activeScanProgressMap.get(targetId);
  if (current) {
    const updated: TargetScanProgress = {
      ...current,
      message: "Cancelling active scan and preserving discovered findings...",
      updatedAt: new Date().toISOString(),
    };
    activeScanProgressMap.set(targetId, updated);
    secmonTargetsEventBus.emit("target_scan_progress", updated);
  }
  return true;
}

function normalizePortScanMode(mode: unknown, hasCustomPorts = false): PortScanMode {
  if (mode === "all") return "all";
  if (mode === "custom") return "custom";
  if (mode === "common") return "common";
  return hasCustomPorts ? "custom" : "common";
}

function isDisallowedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8 unspecified
    if (a === 10) return true; // 10.0.0.0/8 private
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (ver === 6) {
    if (ip === "::1" || ip === "::") return true;
    if (ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) return true;
    if (ip.startsWith("::ffff:")) {
      return isDisallowedIpAddress(ip.slice(7));
    }
    return false;
  }
  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

export function parseAndValidateTargetInput(rawInput: string): {
  ok: boolean;
  error?: string;
  targetType?: MonitorTargetType;
  value?: string;
  hostname?: string;
} {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, error: "Target must be a non-empty IP address or HTTP/HTTPS URL." };
  }

  // Case 1: Direct IPv4 or IPv6
  if (net.isIP(trimmed)) {
    if (isDisallowedIpAddress(trimmed)) {
      return {
        ok: false,
        error: `IP '${trimmed}' is in a restricted loopback, private, or cloud metadata range and cannot be scanned.`,
      };
    }
    return {
      ok: true,
      targetType: "ip",
      value: trimmed,
      hostname: trimmed,
    };
  }

  // Case 2: URL or hostname -> normalize to http(s) URL
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (hasScheme && !/^https?:\/\//i.test(trimmed)) {
    return { ok: false, error: "Only http:// and https:// URLs or public IP addresses are supported." };
  }

  const candidateUrl = hasScheme ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return { ok: false, error: `Invalid IP address or URL: '${trimmed}'.` };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// schemes are permitted." };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || BLOCKED_HOSTNAMES.has(host) || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, error: `Host '${host || trimmed}' is restricted and cannot be monitored.` };
  }

  if (net.isIP(host)) {
    if (isDisallowedIpAddress(host)) {
      return { ok: false, error: `Target host '${host}' resolves to a restricted internal or metadata address.` };
    }
  } else if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) {
    return { ok: false, error: `Invalid hostname '${host}'.` };
  }

  // Strip credentials from URL if any were supplied
  parsed.username = "";
  parsed.password = "";
  parsed.hash = "";

  return {
    ok: true,
    targetType: "url",
    value: parsed.toString().replace(/\/$/, ""),
    hostname: host,
  };
}

async function resolveAndGuardHostname(hostname: string): Promise<{ ok: boolean; ip?: string; error?: string }> {
  if (net.isIP(hostname)) {
    if (isDisallowedIpAddress(hostname)) {
      return { ok: false, error: "Target IP is in a restricted internal or metadata range." };
    }
    return { ok: true, ip: hostname };
  }

  try {
    const records = await dns.promises.lookup(hostname, { all: true });
    if (!records || records.length === 0) {
      return { ok: false, error: `DNS lookup returned no addresses for '${hostname}'.` };
    }
    for (const rec of records) {
      if (isDisallowedIpAddress(rec.address)) {
        return {
          ok: false,
          error: `Blocked: '${hostname}' resolved to restricted internal/metadata IP (${rec.address}).`,
        };
      }
    }
    const ipv4 = records.find((r) => r.family === 4);
    return { ok: true, ip: (ipv4 || records[0]).address };
  } catch (err: any) {
    return { ok: false, error: `DNS resolution failed for '${hostname}': ${err?.code || err?.message || "unknown"}` };
  }
}

function sanitizePorts(input?: unknown): number[] {
  if (!Array.isArray(input) || input.length === 0) {
    return [...DEFAULT_MONITOR_PORTS];
  }
  const clean = Array.from(
    new Set(
      input
        .map((p) => Number(p))
        .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
    )
  )
    .sort((a, b) => a - b)
    .slice(0, MAX_PORTS_PER_TARGET);
  return clean.length > 0 ? clean : [...DEFAULT_MONITOR_PORTS];
}

function computeNextScanAt(row: {
  enabled: number;
  monitor_mode: string;
  interval_seconds: number;
  port_scan_mode?: string;
  last_scanned_at: string | null;
}): string | null {
  if (!row.enabled) return null;
  let cadenceSec =
    row.monitor_mode === "realtime"
      ? REALTIME_CADENCE_SECONDS
      : Math.max(MIN_INTERVAL_SECONDS, Math.min(MAX_INTERVAL_SECONDS, Number(row.interval_seconds) || 300));
  if (row.port_scan_mode === "all") {
    cadenceSec = Math.max(cadenceSec, ALL_PORTS_MIN_CADENCE_SECONDS);
  }
  const baseMs = row.last_scanned_at ? new Date(row.last_scanned_at).getTime() : Date.now();
  const nextMs = Number.isNaN(baseMs) ? Date.now() + cadenceSec * 1000 : baseMs + cadenceSec * 1000;
  return new Date(nextMs).toISOString();
}

function rowToTarget(row: any): MonitoredTargetRecord {
  let ports: number[] = [...DEFAULT_MONITOR_PORTS];
  try {
    const parsed = JSON.parse(row.ports_json);
    if (Array.isArray(parsed)) ports = sanitizePorts(parsed);
  } catch {
    // keep defaults
  }

  let latestResult: TargetScanResult | null = null;
  if (row.latest_result_json) {
    try {
      latestResult = JSON.parse(row.latest_result_json);
    } catch {
      latestResult = null;
    }
  }

  const isScanning = scanningTargetIds.has(row.id);
  const portScanMode = normalizePortScanMode(row.port_scan_mode);

  return {
    id: row.id,
    targetType: row.target_type === "url" ? "url" : "ip",
    value: row.value,
    hostname: row.hostname,
    label: row.label,
    enabled: Boolean(row.enabled),
    monitorMode: row.monitor_mode === "realtime" ? "realtime" : "interval",
    intervalSeconds: Number(row.interval_seconds) || 300,
    portScanMode,
    ports,
    enablePortScan: Boolean(row.enable_port_scan),
    enableVulnScan: Boolean(row.enable_vuln_scan),
    enableCveScan: Boolean(row.enable_cve_scan),
    createdAt: row.created_at,
    lastScannedAt: row.last_scanned_at || null,
    nextScanAt: computeNextScanAt(row),
    lastStatus: isScanning ? "scanning" : (row.last_status || "idle"),
    latestResult,
    scanProgress: activeScanProgressMap.get(row.id) || null,
  };
}

export function listMonitoredTargets(): MonitoredTargetRecord[] {
  const rows = db.prepare("SELECT * FROM monitored_targets ORDER BY created_at DESC").all();
  return rows.map(rowToTarget);
}

export function getMonitoredTargetById(id: string): MonitoredTargetRecord | null {
  const row = db.prepare("SELECT * FROM monitored_targets WHERE id = ?").get(id);
  return row ? rowToTarget(row) : null;
}

export function addMonitoredTargets(input: {
  targets: string[];
  label?: string;
  monitorMode?: MonitorMode;
  intervalSeconds?: number;
  portScanMode?: PortScanMode;
  ports?: number[];
  enablePortScan?: boolean;
  enableVulnScan?: boolean;
  enableCveScan?: boolean;
}): {
  added: MonitoredTargetRecord[];
  skipped: Array<{ input: string; reason: string }>;
} {
  const currentCountRow = db.prepare("SELECT COUNT(*) as c FROM monitored_targets").get() as { c: number };
  let currentCount = currentCountRow?.c || 0;

  const mode: MonitorMode = input.monitorMode === "realtime" ? "realtime" : "interval";
  const intervalSeconds = Math.max(
    MIN_INTERVAL_SECONDS,
    Math.min(MAX_INTERVAL_SECONDS, Math.round(Number(input.intervalSeconds) || 300))
  );
  const hasExplicitPorts = Array.isArray(input.ports) && input.ports.length > 0;
  const portScanMode = normalizePortScanMode(input.portScanMode, hasExplicitPorts);
  const ports = portScanMode === "custom" ? sanitizePorts(input.ports) : [...DEFAULT_MONITOR_PORTS];
  const enablePortScan = input.enablePortScan !== false ? 1 : 0;
  const enableVulnScan = input.enableVulnScan !== false ? 1 : 0;
  const enableCveScan = input.enableCveScan !== false ? 1 : 0;

  const added: MonitoredTargetRecord[] = [];
  const skipped: Array<{ input: string; reason: string }> = [];

  const insertStmt = db.prepare(`
    INSERT INTO monitored_targets (
      id, target_type, value, hostname, label, enabled, monitor_mode, interval_seconds,
      port_scan_mode, ports_json, enable_port_scan, enable_vuln_scan, enable_cve_scan, created_at, last_status
    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 'idle')
  `);
  const existsStmt = db.prepare("SELECT id FROM monitored_targets WHERE value = ?");

  for (const raw of (input.targets || []).slice(0, MAX_TARGETS)) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) continue;

    if (currentCount >= MAX_TARGETS) {
      skipped.push({ input: trimmed, reason: `Maximum limit of ${MAX_TARGETS} monitored targets reached.` });
      continue;
    }

    const parsed = parseAndValidateTargetInput(trimmed);
    if (!parsed.ok || !parsed.value || !parsed.targetType || !parsed.hostname) {
      skipped.push({ input: trimmed, reason: parsed.error || "Invalid target." });
      continue;
    }

    if (existsStmt.get(parsed.value)) {
      skipped.push({ input: trimmed, reason: "Target is already in the monitoring list." });
      continue;
    }

    const id = `tgt-${crypto.randomBytes(6).toString("hex")}`;
    const createdAt = new Date().toISOString();
    const label =
      input.targets.length === 1 && input.label?.trim()
        ? input.label.trim().slice(0, 80)
        : parsed.hostname;

    insertStmt.run(
      id,
      parsed.targetType,
      parsed.value,
      parsed.hostname,
      label,
      mode,
      intervalSeconds,
      portScanMode,
      JSON.stringify(ports),
      enablePortScan,
      enableVulnScan,
      enableCveScan,
      createdAt
    );
    currentCount += 1;
    const rec = getMonitoredTargetById(id);
    if (rec) added.push(rec);
  }

  if (added.length > 0) {
    secmonTargetsEventBus.emit("targets_updated", { type: "added", count: added.length });
  }

  return { added, skipped };
}

export function updateMonitoredTarget(
  id: string,
  patch: {
    label?: string;
    enabled?: boolean;
    monitorMode?: MonitorMode;
    intervalSeconds?: number;
    portScanMode?: PortScanMode;
    ports?: number[];
    enablePortScan?: boolean;
    enableVulnScan?: boolean;
    enableCveScan?: boolean;
  }
): MonitoredTargetRecord | null {
  const existing = getMonitoredTargetById(id);
  if (!existing) return null;

  const label = typeof patch.label === "string" && patch.label.trim() ? patch.label.trim().slice(0, 80) : existing.label;
  const enabled = typeof patch.enabled === "boolean" ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
  const monitorMode: MonitorMode =
    patch.monitorMode === "realtime" || patch.monitorMode === "interval"
      ? patch.monitorMode
      : existing.monitorMode;
  const intervalSeconds =
    typeof patch.intervalSeconds === "number" && Number.isFinite(patch.intervalSeconds)
      ? Math.max(MIN_INTERVAL_SECONDS, Math.min(MAX_INTERVAL_SECONDS, Math.round(patch.intervalSeconds)))
      : existing.intervalSeconds;
  const portScanMode: PortScanMode =
    patch.portScanMode === "common" || patch.portScanMode === "custom" || patch.portScanMode === "all"
      ? patch.portScanMode
      : existing.portScanMode;
  const ports = Array.isArray(patch.ports) ? sanitizePorts(patch.ports) : existing.ports;
  const enablePortScan =
    typeof patch.enablePortScan === "boolean" ? (patch.enablePortScan ? 1 : 0) : existing.enablePortScan ? 1 : 0;
  const enableVulnScan =
    typeof patch.enableVulnScan === "boolean" ? (patch.enableVulnScan ? 1 : 0) : existing.enableVulnScan ? 1 : 0;
  const enableCveScan =
    typeof patch.enableCveScan === "boolean" ? (patch.enableCveScan ? 1 : 0) : existing.enableCveScan ? 1 : 0;

  db.prepare(`
    UPDATE monitored_targets
    SET label = ?, enabled = ?, monitor_mode = ?, interval_seconds = ?,
        port_scan_mode = ?, ports_json = ?, enable_port_scan = ?, enable_vuln_scan = ?, enable_cve_scan = ?
    WHERE id = ?
  `).run(
    label,
    enabled,
    monitorMode,
    intervalSeconds,
    portScanMode,
    JSON.stringify(ports),
    enablePortScan,
    enableVulnScan,
    enableCveScan,
    id
  );

  const updated = getMonitoredTargetById(id);
  if (updated) {
    secmonTargetsEventBus.emit("targets_updated", { type: "updated", targetId: id });
  }
  return updated;
}

export function deleteMonitoredTarget(id: string): boolean {
  cancelScanForTarget(id);
  const info = db.prepare("DELETE FROM monitored_targets WHERE id = ?").run(id);
  db.prepare("DELETE FROM target_scan_runs WHERE target_id = ?").run(id);
  deleteTargetDriftAndBaseline(id);
  if (info.changes > 0) {
    activeScanProgressMap.delete(id);
    secmonTargetsEventBus.emit("targets_updated", { type: "deleted", targetId: id });
    return true;
  }
  return false;
}

export function listTargetScanHistory(targetId: string, limit = 10): TargetScanResult[] {
  const safeLimit = Math.max(1, Math.min(20, Number(limit) || 10));
  const rows = db
    .prepare("SELECT result_json FROM target_scan_runs WHERE target_id = ? ORDER BY scanned_at DESC LIMIT ?")
    .all(targetId, safeLimit) as Array<{ result_json: string }>;
  const results: TargetScanResult[] = [];
  for (const r of rows) {
    try {
      results.push(JSON.parse(r.result_json));
    } catch {
      // skip malformed row
    }
  }
  return results;
}

// ============================================================================
// SAFE PASSIVE PROBES: TCP PORT + BANNER, HTTP HEADERS/TLS AUDIT, NVD CVE MATCH
// ============================================================================

function probeTcpPortSafe(
  ip: string,
  port: number,
  timeoutMs = 1000,
  signal?: AbortSignal
): Promise<ActivePortFinding> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const meta = KNOWN_PORTS[port] || { service: `TCP/${port}`, risk: "Medium" as const, bannerProbe: false };

    if (signal?.aborted) {
      resolve({
        port,
        service: meta.service,
        status: "filtered",
        latencyMs: 1,
        risk: meta.risk,
        banner: null,
      });
      return;
    }

    const socket = new net.Socket();
    let settled = false;
    let banner: string | null = null;
    let bannerTimer: ReturnType<typeof setTimeout> | null = null;

    const onAbort = () => finish("filtered");

    const finish = (status: "open" | "closed" | "filtered") => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      signal?.removeEventListener("abort", onAbort);
      socket.removeAllListeners();
      socket.destroy();
      resolve({
        port,
        service: meta.service,
        status,
        latencyMs: Math.max(1, Date.now() - t0),
        risk: meta.risk,
        banner,
      });
    };

    signal?.addEventListener("abort", onAbort, { once: true });
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => {
      if (!meta.bannerProbe) {
        finish("open");
        return;
      }
      // Passive read-only banner wait (350ms max, never sends exploit payloads)
      bannerTimer = setTimeout(() => finish("open"), 350);
      socket.once("data", (chunk) => {
        if (bannerTimer) clearTimeout(bannerTimer);
        const text = chunk
          .toString("utf8")
          .replace(/[^\x20-\x7E]/g, " ")
          .trim()
          .slice(0, 140);
        if (text) banner = text;
        finish("open");
      });
    });
    socket.once("timeout", () => finish("filtered"));
    socket.once("error", (err: any) => {
      if (err?.code === "ECONNREFUSED") {
        finish("closed");
      } else {
        finish("filtered");
      }
    });
    socket.connect(port, ip);
  });
}

async function sweepAllPortsSafe(
  ip: string,
  signal: AbortSignal,
  onProgress: (stats: {
    portsScanned: number;
    totalPorts: number;
    openPortsFound: number;
    recentOpenPorts: number[];
    portsPerSec: number;
  }) => void
): Promise<{ openFindings: ActivePortFinding[]; portsScanned: number; cancelled: boolean }> {
  const totalPorts = ALL_PORTS_ORDERED.length;
  const openFindings: ActivePortFinding[] = [];
  const recentOpenPorts: number[] = [];
  let cursor = 0;
  let scannedCount = 0;
  const sweepStartMs = Date.now();
  let lastEmitMs = 0;

  const emitNow = (force = false) => {
    const now = Date.now();
    if (!force && now - lastEmitMs < 320) return;
    lastEmitMs = now;
    const elapsedSec = Math.max(0.2, (now - sweepStartMs) / 1000);
    onProgress({
      portsScanned: scannedCount,
      totalPorts,
      openPortsFound: openFindings.length,
      recentOpenPorts: recentOpenPorts.slice(-8),
      portsPerSec: Math.round(scannedCount / elapsedSec),
    });
  };

  emitNow(true);

  const worker = async () => {
    while (!signal.aborted) {
      const idx = cursor++;
      if (idx >= totalPorts) break;
      const port = ALL_PORTS_ORDERED[idx];
      const finding = await probeTcpPortSafe(ip, port, ALL_PORTS_SOCKET_TIMEOUT_MS, signal);
      if (signal.aborted) break;
      scannedCount++;
      if (finding.status === "open") {
        openFindings.push(finding);
        recentOpenPorts.push(port);
        emitNow(true);
      } else if (scannedCount % 64 === 0) {
        emitNow(false);
      }
    }
  };

  const workers = Array.from({ length: ALL_PORTS_CONCURRENCY }, () => worker());
  await Promise.all(workers);
  emitNow(true);
  openFindings.sort((a, b) => a.port - b.port);
  return { openFindings, portsScanned: scannedCount, cancelled: signal.aborted };
}

function inspectTlsCertificateSafe(host: string, ip: string, port = 443): Promise<TargetTlsSummary | null> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val: TargetTlsSummary | null) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };

    const socket = tls.connect(
      {
        host: ip,
        port,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized: false,
        timeout: 2500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() || null;
          const authorized = socket.authorized;
          const validTo = cert?.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const daysRemaining = validTo
            ? Math.floor((new Date(validTo).getTime() - Date.now()) / (24 * 60 * 60 * 1000))
            : null;
          socket.end();
          done({
            enabled: true,
            protocol,
            authorized,
            subjectCn: typeof cert?.subject?.CN === "string" ? cert.subject.CN : null,
            issuer: typeof cert?.issuer?.O === "string" ? cert.issuer.O : typeof cert?.issuer?.CN === "string" ? cert.issuer.CN : null,
            validTo,
            daysRemaining,
          });
        } catch {
          socket.destroy();
          done(null);
        }
      }
    );

    socket.once("timeout", () => {
      socket.destroy();
      done(null);
    });
    socket.once("error", () => {
      socket.destroy();
      done(null);
    });
  });
}

async function inspectHttpPostureSafe(
  targetUrl: string
): Promise<{
  httpSummary: TargetHttpSummary | null;
  findings: DefensiveVulnerabilityFinding[];
  techTokens: string[];
}> {
  const findings: DefensiveVulnerabilityFinding[] = [];
  const techTokens: string[] = [];
  const t0 = Date.now();

  try {
    const parsed = new URL(targetUrl);
    // Strict passive read-only GET with redirect: "manual" to prevent SSRF redirect bypass
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(parsed.toString(), {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": "NetSec-Defensive-Monitor/1.0 (Passive-Posture-Audit)",
        Accept: "text/html,application/json;q=0.9,*/*;q=0.5",
      },
    });
    clearTimeout(timer);

    const responseTimeMs = Math.max(1, Date.now() - t0);
    const serverHeader = resp.headers.get("server");
    const poweredByHeader = resp.headers.get("x-powered-by");
    const redirectLocation = resp.headers.get("location");

    const httpSummary: TargetHttpSummary = {
      url: parsed.toString(),
      statusCode: resp.status,
      responseTimeMs,
      serverHeader,
      poweredByHeader,
      redirectLocation,
    };

    // Extract passive technology/version tokens for CVE advisory lookup
    if (serverHeader) {
      for (const tok of serverHeader.split(/\s+/)) {
        const clean = tok.replace(/[();,]/g, "").trim();
        if (/^[A-Za-z][A-Za-z0-9._-]{1,30}\/\d+(?:\.\d+){0,3}/.test(clean)) {
          techTokens.push(clean);
        }
      }
    }
    if (poweredByHeader) {
      const clean = poweredByHeader.trim().slice(0, 60);
      if (/^[A-Za-z][A-Za-z0-9._-]{1,30}(?:\/\d+(?:\.\d+){0,3})?/.test(clean)) {
        techTokens.push(clean);
      }
    }

    // 1. Cleartext HTTP check
    if (parsed.protocol === "http:") {
      const redirectsToHttps = Boolean(redirectLocation && redirectLocation.toLowerCase().startsWith("https://"));
      if (!redirectsToHttps) {
        findings.push({
          id: "vuln-http-cleartext",
          title: "Unencrypted HTTP Endpoint Without HTTPS Redirect",
          severity: "High",
          category: "Transport Security",
          description: "The monitored URL serves traffic over plaintext HTTP without redirecting clients to HTTPS.",
          evidence: `HTTP ${resp.status} served on ${parsed.origin}${redirectLocation ? ` (Location: ${redirectLocation})` : ""}`,
          remediation: "Configure a permanent 301 redirect from HTTP to HTTPS and enable TLS 1.2/1.3 with valid certificates.",
        });
      }
    }

    // 2. HSTS check (for HTTPS)
    const hsts = resp.headers.get("strict-transport-security");
    if (parsed.protocol === "https:" && !hsts) {
      findings.push({
        id: "vuln-missing-hsts",
        title: "Missing Strict-Transport-Security (HSTS) Header",
        severity: "Medium",
        category: "HTTP Security Headers",
        description: "Clients are not instructed to enforce HTTPS-only connections, leaving first-visit requests exposed to downgrade risks.",
        evidence: "Header 'Strict-Transport-Security' absent in HTTPS response.",
        remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
      });
    }

    // 3. Content-Security-Policy
    if (!resp.headers.get("content-security-policy")) {
      findings.push({
        id: "vuln-missing-csp",
        title: "Missing Content-Security-Policy (CSP) Header",
        severity: "Medium",
        category: "HTTP Security Headers",
        description: "No Content-Security-Policy header was returned to restrict unauthorized script, style, or frame origins.",
        evidence: "Header 'Content-Security-Policy' absent.",
        remediation: "Define a strict Content-Security-Policy tailored to trusted asset origins and disallow unsafe inline scripts where feasible.",
      });
    }

    // 4. Clickjacking protection
    const xfo = resp.headers.get("x-frame-options");
    const csp = resp.headers.get("content-security-policy") || "";
    if (!xfo && !csp.toLowerCase().includes("frame-ancestors")) {
      findings.push({
        id: "vuln-missing-xfo",
        title: "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        severity: "Low",
        category: "HTTP Security Headers",
        description: "Neither X-Frame-Options nor CSP frame-ancestors is configured, permitting third-party iframe embedding.",
        evidence: "Headers 'X-Frame-Options' and CSP 'frame-ancestors' absent.",
        remediation: "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and include CSP 'frame-ancestors' policy.",
      });
    }

    // 5. MIME Sniffing protection
    if ((resp.headers.get("x-content-type-options") || "").toLowerCase() !== "nosniff") {
      findings.push({
        id: "vuln-missing-xcto",
        title: "Missing X-Content-Type-Options: nosniff",
        severity: "Low",
        category: "HTTP Security Headers",
        description: "Browsers may MIME-sniff responses away from the declared Content-Type.",
        evidence: `X-Content-Type-Options: ${resp.headers.get("x-content-type-options") || "(not set)"}`,
        remediation: "Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
      });
    }

    // 6. CORS Wildcard + Credentials check
    const acao = resp.headers.get("access-control-allow-origin");
    const acac = resp.headers.get("access-control-allow-credentials");
    if (acao === "*" && (acac || "").toLowerCase() === "true") {
      findings.push({
        id: "vuln-cors-wildcard-creds",
        title: "Overly Permissive CORS Policy with Credentials",
        severity: "High",
        category: "Access Control",
        description: "Access-Control-Allow-Origin is set to '*' while Access-Control-Allow-Credentials is true.",
        evidence: `Access-Control-Allow-Origin: ${acao}, Access-Control-Allow-Credentials: ${acac}`,
        remediation: "Replace wildcard CORS with an explicit allowlist of trusted origins.",
      });
    }

    // 7. Server / Framework version disclosure
    if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
      findings.push({
        id: "vuln-server-version-banner",
        title: "Web Server Version Disclosure in Banner",
        severity: "Low",
        category: "Information Disclosure",
        description: "Exact web server software version is exposed in HTTP headers, simplifying targeted reconnaissance.",
        evidence: `Server: ${serverHeader}`,
        remediation: "Disable server version tokens (e.g., 'server_tokens off;' in nginx or 'ServerTokens Prod' in Apache).",
      });
    }
    if (poweredByHeader) {
      findings.push({
        id: "vuln-powered-by-banner",
        title: "Application Stack Disclosure (X-Powered-By)",
        severity: "Low",
        category: "Information Disclosure",
        description: "X-Powered-By header exposes backend framework or runtime details.",
        evidence: `X-Powered-By: ${poweredByHeader}`,
        remediation: "Remove the X-Powered-By header at the application framework or reverse proxy layer.",
      });
    }

    // 8. Cookie flags audit
    const setCookie = resp.headers.get("set-cookie");
    if (setCookie) {
      const lower = setCookie.toLowerCase();
      const missingFlags: string[] = [];
      if (parsed.protocol === "https:" && !lower.includes("secure")) missingFlags.push("Secure");
      if (!lower.includes("httponly")) missingFlags.push("HttpOnly");
      if (!lower.includes("samesite")) missingFlags.push("SameSite");
      if (missingFlags.length > 0) {
        findings.push({
          id: "vuln-cookie-flags",
          title: `Cookie Missing Hardening Attribute(s): ${missingFlags.join(", ")}`,
          severity: "Medium",
          category: "Session Security",
          description: "A response Set-Cookie header omits recommended defensive browser cookie attributes.",
          evidence: `Missing cookie attributes: ${missingFlags.join(", ")}`,
          remediation: "Configure session cookies with Secure, HttpOnly, and SameSite=Lax (or Strict) flags.",
        });
      }
    }

    // Drain body cleanly to free socket
    try {
      await resp.arrayBuffer();
    } catch {
      // ignore body read errors
    }

    return { httpSummary, findings, techTokens };
  } catch (err: any) {
    return {
      httpSummary: null,
      findings: [],
      techTokens: [],
    };
  }
}

function extractTechTokensFromBanners(ports: ActivePortFinding[]): string[] {
  const tokens: string[] = [];
  for (const p of ports) {
    if (!p.banner) continue;
    // OpenSSH_8.9p1 -> OpenSSH 8.9
    const sshMatch = p.banner.match(/OpenSSH[_-]([0-9]+\.[0-9]+(?:p\d+)?)/i);
    if (sshMatch) tokens.push(`OpenSSH ${sshMatch[1]}`);
    // vsFTPd 3.0.3 / ProFTPD 1.3.5 / Exim 4.94 / Postfix
    const svcMatch = p.banner.match(/(vsFTPd|ProFTPD|Pure-FTPd|Exim|Postfix|Dovecot|Sendmail)[\s/_-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
    if (svcMatch) tokens.push(`${svcMatch[1]} ${svcMatch[2]}`);
  }
  return tokens;
}

function normalizeCveQueryToken(raw: string): string {
  return raw.replace(/\//g, " ").replace(/[_]+/g, " ").trim().slice(0, 64);
}

async function queryNvdAdvisoriesForProduct(productToken: string): Promise<CveAdvisoryFinding[]> {
  const query = normalizeCveQueryToken(productToken);
  if (!query || query.length < 3) return [];

  const cached = cveCache.get(query.toLowerCase());
  if (cached && Date.now() - cached.fetchedAt < CVE_CACHE_TTL_MS) {
    return cached.items;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=6`;
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": "NetSec-Defensive-Monitor/1.0",
    };
    if (process.env.NVD_API_KEY) {
      headers.apiKey = process.env.NVD_API_KEY;
    }

    const resp = await fetch(url, { signal: controller.signal, headers });
    clearTimeout(timer);
    if (!resp.ok) {
      return [];
    }
    const data = (await resp.json()) as any;
    const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    const mapped: CveAdvisoryFinding[] = vulns.slice(0, 5).map((entry: any) => {
      const cve = entry?.cve || {};
      const cveId = String(cve.id || "CVE-UNKNOWN");
      const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
      const enDesc = descriptions.find((d: any) => d.lang === "en")?.value || descriptions[0]?.value || "See NVD advisory for details.";
      const metrics = cve.metrics || {};
      const m31 = metrics.cvssMetricV31?.[0]?.cvssData;
      const m30 = metrics.cvssMetricV30?.[0]?.cvssData;
      const m2 = metrics.cvssMetricV2?.[0]?.cvssData;
      const score = typeof m31?.baseScore === "number"
        ? m31.baseScore
        : typeof m30?.baseScore === "number"
        ? m30.baseScore
        : typeof m2?.baseScore === "number"
        ? m2.baseScore
        : null;
      let severity: FindingSeverity = "Medium";
      if (score !== null) {
        if (score >= 9.0) severity = "Critical";
        else if (score >= 7.0) severity = "High";
        else if (score >= 4.0) severity = "Medium";
        else severity = "Low";
      }
      return {
        cveId,
        product: productToken,
        severity,
        cvssScore: score,
        published: typeof cve.published === "string" ? cve.published.slice(0, 10) : null,
        summary: String(enDesc).slice(0, 320),
        remediation: `Verify exact installed patch level for ${productToken} and upgrade to a vendor-patched release addressing ${cveId}.`,
        referenceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`,
      };
    });

    cveCache.set(query.toLowerCase(), { fetchedAt: Date.now(), items: mapped });
    return mapped;
  } catch {
    return [];
  }
}

function createInitialSteps(target: MonitoredTargetRecord): ScanStepProgress[] {
  const portScopeLabel =
    target.portScanMode === "all"
      ? "All 65,535 TCP ports"
      : target.portScanMode === "custom"
      ? `${target.ports.length} custom ports`
      : `${DEFAULT_MONITOR_PORTS.length} common ports`;
  return [
    {
      id: "resolve",
      label: "Resolve & Guard",
      status: "pending",
      detail: "DNS lookup & SSRF range validation",
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: "ports",
      label: "Active Ports",
      status: target.enablePortScan ? "pending" : "skipped",
      detail: target.enablePortScan ? `Queued: ${portScopeLabel}` : "Disabled for this target",
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: "http_tls",
      label: "Posture & TLS",
      status: target.enableVulnScan ? "pending" : "skipped",
      detail: target.enableVulnScan ? "HTTP headers & TLS certificate checks" : "Disabled for this target",
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: "cve",
      label: "CVE Advisories",
      status: target.enableCveScan ? "pending" : "skipped",
      detail: target.enableCveScan ? "Passive banner-to-NVD correlation" : "Disabled for this target",
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: "finalize",
      label: "Snapshot & Score",
      status: "pending",
      detail: "Compute risk posture & persist snapshot",
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
  ];
}

export async function runDefensiveScanForTarget(targetId: string): Promise<{
  ok: boolean;
  error?: string;
  target?: MonitoredTargetRecord;
  result?: TargetScanResult;
}> {
  const target = getMonitoredTargetById(targetId);
  if (!target) {
    return { ok: false, error: "Monitored target not found." };
  }

  if (scanningTargetIds.has(target.id)) {
    return { ok: false, error: "A scan is already in progress for this target." };
  }

  scanningTargetIds.add(target.id);
  const controller = new AbortController();
  activeScanControllers.set(target.id, controller);

  const startedAt = Date.now();
  const startedAtIso = new Date(startedAt).toISOString();
  const scanId = `tscan-${crypto.randomBytes(6).toString("hex")}`;
  const plannedPorts =
    !target.enablePortScan
      ? 0
      : target.portScanMode === "all"
      ? TOTAL_TCP_PORTS
      : target.portScanMode === "custom"
      ? target.ports.length
      : DEFAULT_MONITOR_PORTS.length;

  const progress: TargetScanProgress = {
    targetId: target.id,
    scanId,
    phase: "running",
    percent: 2,
    currentStepId: "resolve",
    message: `Initializing defensive scan for ${target.hostname}...`,
    startedAt: startedAtIso,
    updatedAt: startedAtIso,
    portScanMode: target.portScanMode,
    portsScanned: 0,
    totalPorts: plannedPorts,
    openPortsFound: 0,
    recentOpenPorts: [],
    portsPerSec: 0,
    steps: createInitialSteps(target),
  };

  const stepStartTimes = new Map<ScanStepId, number>();

  const emitProgress = () => {
    progress.updatedAt = new Date().toISOString();
    const snapshot: TargetScanProgress = {
      ...progress,
      recentOpenPorts: [...progress.recentOpenPorts],
      steps: progress.steps.map((s) => ({ ...s })),
    };
    activeScanProgressMap.set(target.id, snapshot);
    secmonTargetsEventBus.emit("target_scan_progress", snapshot);
  };

  const startStep = (id: ScanStepId, detail: string, percent: number, message: string) => {
    const step = progress.steps.find((s) => s.id === id);
    const nowMs = Date.now();
    stepStartTimes.set(id, nowMs);
    if (step) {
      step.status = "running";
      step.detail = detail;
      step.startedAt = new Date(nowMs).toISOString();
    }
    progress.currentStepId = id;
    progress.percent = Math.max(progress.percent, percent);
    progress.message = message;
    emitProgress();
  };

  const finishStep = (id: ScanStepId, status: ScanStepStatus, detail: string, percent: number, message?: string) => {
    const step = progress.steps.find((s) => s.id === id);
    const nowMs = Date.now();
    const startMs = stepStartTimes.get(id) ?? nowMs;
    if (step) {
      step.status = status;
      step.detail = detail;
      step.completedAt = new Date(nowMs).toISOString();
      step.durationMs = Math.max(1, nowMs - startMs);
    }
    progress.percent = Math.max(progress.percent, percent);
    if (message) progress.message = message;
    emitProgress();
  };

  try {
    secmonTargetsEventBus.emit("target_scan_started", {
      targetId: target.id,
      value: target.value,
      portScanMode: target.portScanMode,
      totalPorts: plannedPorts,
    });
    emitProgress();

    // Step 1: DNS Resolution + SSRF Protection Guard
    startStep("resolve", `Resolving ${target.hostname} & verifying public IP guard`, 6, `Resolving ${target.hostname}...`);
    const resolved = await resolveAndGuardHostname(target.hostname);
    if (!resolved.ok || !resolved.ip) {
      finishStep("resolve", "failed", resolved.error || "Unable to resolve target.", 100, resolved.error || "Resolution failed.");
      for (const s of progress.steps) {
        if (s.status === "pending") s.status = "skipped";
      }
      progress.phase = "failed";
      progress.currentStepId = null;
      emitProgress();

      const errResult: TargetScanResult = {
        scanId,
        targetId: target.id,
        scannedAt: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - startedAt),
        resolvedIp: null,
        reachable: false,
        error: resolved.error || "Unable to resolve target.",
        portScanMode: target.portScanMode,
        portsScannedCount: 0,
        stepsSummary: progress.steps.map((s) => ({ ...s })),
        activePorts: [],
        vulnerabilities: [],
        cves: [],
        detectedTechnologies: [],
        httpSummary: null,
        tlsSummary: null,
        counts: { openPorts: 0, highRiskPorts: 0, vulnerabilities: 0, criticalOrHighVulns: 0, cves: 0 },
      };
      persistTargetScanResult(target.id, errResult, "error");
      const updatedTarget = getMonitoredTargetById(target.id)!;
      secmonTargetsEventBus.emit("target_scan_complete", { target: updatedTarget, result: errResult });
      return { ok: true, target: updatedTarget, result: errResult };
    }

    const resolvedIp = resolved.ip;
    finishStep("resolve", "completed", `Resolved ${resolvedIp} (public route verified)`, 14, `Resolved ${target.hostname} → ${resolvedIp}`);

    const activePorts: ActivePortFinding[] = [];
    const vulnerabilities: DefensiveVulnerabilityFinding[] = [];
    const techTokenSet = new Set<string>();
    let httpSummary: TargetHttpSummary | null = null;
    let tlsSummary: TargetTlsSummary | null = null;
    let portsScannedCount = 0;
    let wasCancelled = false;

    // Step 2: Active TCP Ports Exposure Check
    if (target.enablePortScan) {
      if (target.portScanMode === "all") {
        startStep(
          "ports",
          `Sweeping 0 / 65,535 TCP ports (${ALL_PORTS_CONCURRENCY} workers)`,
          16,
          `Sweeping all 65,535 TCP ports on ${resolvedIp}...`
        );
        const sweep = await sweepAllPortsSafe(resolvedIp, controller.signal, (stats) => {
          progress.portsScanned = stats.portsScanned;
          progress.totalPorts = stats.totalPorts;
          progress.openPortsFound = stats.openPortsFound;
          progress.recentOpenPorts = stats.recentOpenPorts;
          progress.portsPerSec = stats.portsPerSec;
          const pct = 16 + Math.round((stats.portsScanned / Math.max(1, stats.totalPorts)) * 56);
          progress.percent = Math.min(72, Math.max(16, pct));
          const step = progress.steps.find((s) => s.id === "ports");
          if (step) {
            step.detail = `${stats.portsScanned.toLocaleString()} / ${stats.totalPorts.toLocaleString()} ports · ${stats.openPortsFound} open (${stats.portsPerSec.toLocaleString()}/s)`;
          }
          progress.message = `All-Ports sweep: ${stats.portsScanned.toLocaleString()} / 65,535 scanned (${stats.openPortsFound} open)`;
          emitProgress();
        });
        activePorts.push(...sweep.openFindings);
        portsScannedCount = sweep.portsScanned;
        wasCancelled = sweep.cancelled;
        finishStep(
          "ports",
          wasCancelled ? "failed" : "completed",
          wasCancelled
            ? `Stopped at ${portsScannedCount.toLocaleString()} / 65,535 ports (${activePorts.length} open preserved)`
            : `Scanned all ${portsScannedCount.toLocaleString()} TCP ports · ${activePorts.length} open`,
          72,
          wasCancelled
            ? `Port sweep cancelled at ${portsScannedCount.toLocaleString()} ports`
            : `Completed full 65,535-port sweep (${activePorts.length} open)`
        );
      } else {
        const portsToScan = target.portScanMode === "custom" ? target.ports : DEFAULT_MONITOR_PORTS;
        const batchStartMs = Date.now();
        startStep(
          "ports",
          `Probing 0 / ${portsToScan.length} TCP ports`,
          18,
          `Probing ${portsToScan.length} TCP ports on ${resolvedIp}...`
        );
        for (let i = 0; i < portsToScan.length; i += 6) {
          if (controller.signal.aborted) {
            wasCancelled = true;
            break;
          }
          const batch = portsToScan.slice(i, i + 6);
          const batchResults = await Promise.all(
            batch.map((p) => probeTcpPortSafe(resolvedIp, p, 950, controller.signal))
          );
          if (controller.signal.aborted) {
            wasCancelled = true;
            break;
          }
          activePorts.push(...batchResults);
          portsScannedCount += batchResults.length;
          const openNow = activePorts.filter((p) => p.status === "open");
          progress.portsScanned = portsScannedCount;
          progress.totalPorts = portsToScan.length;
          progress.openPortsFound = openNow.length;
          progress.recentOpenPorts = openNow.map((p) => p.port).slice(-8);
          progress.portsPerSec = Math.round(portsScannedCount / Math.max(0.2, (Date.now() - batchStartMs) / 1000));
          progress.percent = 18 + Math.round((portsScannedCount / Math.max(1, portsToScan.length)) * 54);
          const step = progress.steps.find((s) => s.id === "ports");
          if (step) {
            step.detail = `${portsScannedCount} / ${portsToScan.length} ports · ${openNow.length} open`;
          }
          progress.message = `Port scan: ${portsScannedCount} / ${portsToScan.length} probed (${openNow.length} open)`;
          emitProgress();
        }
        activePorts.sort((a, b) => a.port - b.port);
        const openCount = activePorts.filter((p) => p.status === "open").length;
        finishStep(
          "ports",
          wasCancelled ? "failed" : "completed",
          wasCancelled
            ? `Stopped at ${portsScannedCount} / ${portsToScan.length} ports`
            : `Probed ${portsScannedCount} ports · ${openCount} open`,
          72,
          `Active port scan complete (${openCount} open)`
        );
      }

      for (const tok of extractTechTokensFromBanners(activePorts)) {
        techTokenSet.add(tok);
      }

      // Flag risky exposed management/cleartext/database ports defensively
      for (const p of activePorts) {
        if (p.status !== "open") continue;
        if (p.risk === "Critical" || p.port === 21 || p.port === 3306 || p.port === 5432 || p.port === 1433) {
          vulnerabilities.push({
            id: `vuln-open-port-${p.port}`,
            title: `Exposed ${p.service} Service on TCP/${p.port}`,
            severity: p.risk === "Critical" ? "Critical" : "High",
            category: "Network Exposure",
            description: `Port ${p.port} (${p.service}) accepted a TCP connection from the monitoring host.`,
            evidence: `TCP/${p.port} open (${p.latencyMs}ms)${p.banner ? ` · Banner: ${p.banner}` : ""}`,
            remediation: `Restrict TCP/${p.port} (${p.service}) via firewall ACLs or VPN so it is not exposed to untrusted networks, and disable legacy cleartext protocols.`,
          });
        }
      }
    } else {
      progress.percent = Math.max(progress.percent, 72);
      emitProgress();
    }

    // Step 3: Passive HTTP Security Posture & TLS Certificate Inspection
    if (target.enableVulnScan && !wasCancelled && !controller.signal.aborted) {
      const hasOpenHttps = activePorts.some((p) => p.port === 443 && p.status === "open");
      const hasOpenHttp = activePorts.some((p) => p.port === 80 && p.status === "open");
      const inspectUrl =
        target.targetType === "url"
          ? target.value
          : hasOpenHttps
          ? `https://${resolvedIp}`
          : hasOpenHttp
          ? `http://${resolvedIp}`
          : null;

      if (inspectUrl) {
        startStep("http_tls", `Auditing HTTP headers & TLS posture for ${inspectUrl}`, 76, "Auditing HTTP security headers & TLS...");
        const httpAudit = await inspectHttpPostureSafe(inspectUrl);
        httpSummary = httpAudit.httpSummary;
        vulnerabilities.push(...httpAudit.findings);
        for (const t of httpAudit.techTokens) techTokenSet.add(t);

        const parsedUrl = new URL(inspectUrl);
        if (parsedUrl.protocol === "https:") {
          const tlsPort = parsedUrl.port ? Number(parsedUrl.port) : 443;
          tlsSummary = await inspectTlsCertificateSafe(target.hostname, resolvedIp, tlsPort);
          if (tlsSummary) {
            if (!tlsSummary.authorized) {
              vulnerabilities.push({
                id: "vuln-tls-untrusted",
                title: "TLS Certificate Trust Chain Validation Failed",
                severity: "High",
                category: "TLS / PKI",
                description: "The presented TLS certificate is self-signed, mismatched for the hostname, or missing intermediate CA certificates.",
                evidence: `Subject CN: ${tlsSummary.subjectCn || "Unknown"} · Issuer: ${tlsSummary.issuer || "Unknown"} · Protocol: ${tlsSummary.protocol || "Unknown"}`,
                remediation: "Install a valid CA-signed certificate matching the exact hostname and include the full intermediate certificate chain.",
              });
            }
            if (tlsSummary.daysRemaining !== null && tlsSummary.daysRemaining <= 14) {
              vulnerabilities.push({
                id: "vuln-tls-expiry",
                title:
                  tlsSummary.daysRemaining < 0
                    ? "TLS Certificate Has Expired"
                    : `TLS Certificate Expiring Soon (${tlsSummary.daysRemaining} days left)`,
                severity: tlsSummary.daysRemaining < 0 ? "Critical" : "Medium",
                category: "TLS / PKI",
                description: "An expired or soon-to-expire certificate causes client connection failures and trust warnings.",
                evidence: `Certificate valid until ${tlsSummary.validTo} (${tlsSummary.daysRemaining} days remaining)`,
                remediation: "Renew and deploy a fresh TLS certificate immediately and automate renewal (e.g., ACME/certbot).",
              });
            }
            if (tlsSummary.protocol && (tlsSummary.protocol === "TLSv1" || tlsSummary.protocol === "TLSv1.1")) {
              vulnerabilities.push({
                id: "vuln-tls-legacy",
                title: `Deprecated TLS Protocol Negotiated (${tlsSummary.protocol})`,
                severity: "High",
                category: "TLS / PKI",
                description: "Legacy TLS 1.0/1.1 protocols have known cryptographic weaknesses and fail modern compliance standards.",
                evidence: `Negotiated protocol: ${tlsSummary.protocol}`,
                remediation: "Disable TLS 1.0 and TLS 1.1 on your web server or load balancer; enforce TLS 1.2 and TLS 1.3.",
              });
            }
          }
        }
        finishStep(
          "http_tls",
          "completed",
          `HTTP ${httpSummary?.statusCode ?? "N/A"} · ${tlsSummary?.protocol || "No TLS"} · ${vulnerabilities.length} findings`,
          86,
          "HTTP & TLS security audit complete"
        );
      } else {
        finishStep("http_tls", "skipped", "No HTTP/HTTPS endpoint exposed on this target", 86);
      }
    } else if (wasCancelled || controller.signal.aborted) {
      finishStep("http_tls", "skipped", "Skipped (scan cancelled)", 86);
    }

    // Step 4: Passive Banner-to-CVE Advisory Correlation (NVD 2.0 API, defensive patching only)
    const detectedTechnologies = Array.from(techTokenSet).slice(0, 4);
    const cves: CveAdvisoryFinding[] = [];
    if (target.enableCveScan && !wasCancelled && !controller.signal.aborted) {
      if (detectedTechnologies.length > 0) {
        startStep(
          "cve",
          `Correlating ${detectedTechnologies.join(", ")} with NVD 2.0`,
          90,
          `Checking NVD CVE advisories for ${detectedTechnologies.length} service banner(s)...`
        );
        const seenCveIds = new Set<string>();
        for (const tech of detectedTechnologies.slice(0, 3)) {
          if (controller.signal.aborted) {
            wasCancelled = true;
            break;
          }
          const matched = await queryNvdAdvisoriesForProduct(tech);
          for (const item of matched) {
            if (!seenCveIds.has(item.cveId)) {
              seenCveIds.add(item.cveId);
              cves.push(item);
            }
          }
        }
        finishStep(
          "cve",
          wasCancelled ? "skipped" : "completed",
          `${cves.length} CVE advisory match(es) across ${detectedTechnologies.length} technology token(s)`,
          96,
          `CVE correlation complete (${cves.length} matched)`
        );
      } else {
        finishStep("cve", "completed", "No versioned server banners exposed (0 CVE matches)", 96);
      }
    } else if (wasCancelled || controller.signal.aborted) {
      finishStep("cve", "skipped", "Skipped (scan cancelled)", 96);
    }

    // Step 5: Finalize & Persist Snapshot
    startStep("finalize", "Scoring posture and saving scan snapshot", 98, "Finalizing report...");

    const openPorts = activePorts.filter((p) => p.status === "open");
    const highRiskPorts = openPorts.filter((p) => p.risk === "Critical" || p.risk === "High");
    const critOrHighVulns = vulnerabilities.filter((v) => v.severity === "Critical" || v.severity === "High");
    const critOrHighCves = cves.filter((c) => c.severity === "Critical" || c.severity === "High");

    const reachable = openPorts.length > 0 || Boolean(httpSummary && httpSummary.statusCode !== null);

    const status: MonitoredTargetRecord["lastStatus"] =
      critOrHighVulns.some((v) => v.severity === "Critical") || critOrHighCves.some((c) => c.severity === "Critical")
        ? "critical"
        : critOrHighVulns.length > 0 || critOrHighCves.length > 0 || highRiskPorts.length > 0
        ? "warning"
        : "ok";

    finishStep(
      "finalize",
      "completed",
      wasCancelled
        ? `Partial snapshot saved (${openPorts.length} open ports discovered before stop)`
        : `Posture: ${status.toUpperCase()} · ${openPorts.length} open, ${vulnerabilities.length} vulns, ${cves.length} CVEs`,
      100,
      wasCancelled ? "Scan stopped by analyst (partial results saved)" : "Scan completed"
    );

    progress.phase = wasCancelled ? "cancelled" : "completed";
    progress.currentStepId = null;
    progress.percent = 100;
    emitProgress();

    const result: TargetScanResult = {
      scanId,
      targetId: target.id,
      scannedAt: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - startedAt),
      resolvedIp,
      reachable,
      error: wasCancelled ? `Scan cancelled after checking ${portsScannedCount.toLocaleString()} ports (partial findings saved).` : null,
      portScanMode: target.portScanMode,
      portsScannedCount,
      cancelled: wasCancelled,
      stepsSummary: progress.steps.map((s) => ({ ...s })),
      activePorts,
      vulnerabilities,
      cves,
      detectedTechnologies,
      httpSummary,
      tlsSummary,
      counts: {
        openPorts: openPorts.length,
        highRiskPorts: highRiskPorts.length,
        vulnerabilities: vulnerabilities.length,
        criticalOrHighVulns: critOrHighVulns.length,
        cves: cves.length,
      },
    };

    persistTargetScanResult(target.id, result, status);
    // Clear in-flight progress before emitting complete so target.lastStatus reflects persisted status
    scanningTargetIds.delete(target.id);
    activeScanControllers.delete(target.id);
    activeScanProgressMap.delete(target.id);

    const updatedTarget = getMonitoredTargetById(target.id)!;
    // Automatically capture initial baseline or detect attack surface drift (auto-feeds SIEM & SOAR)
    try {
      const driftEval = await evaluateTargetScanForDrift(updatedTarget, result);
      if (driftEval.driftEvent) {
        secmonTargetsEventBus.emit("target_drift_detected", {
          target: updatedTarget,
          drift: driftEval.driftEvent,
          baseline: driftEval.baseline,
        });
      } else if (driftEval.baselineInitialized && driftEval.baseline) {
        secmonTargetsEventBus.emit("targets_updated", {
          type: "baseline_initialized",
          targetId: updatedTarget.id,
        });
      }
    } catch (driftErr) {
      console.error(`[SecMon] Drift evaluation error for ${updatedTarget.value}:`, driftErr);
    }

    secmonTargetsEventBus.emit("target_scan_complete", { target: updatedTarget, result });
    return { ok: true, target: updatedTarget, result };
  } catch (err: any) {
    progress.phase = "failed";
    progress.currentStepId = null;
    progress.message = err?.message || "Scan failed unexpectedly.";
    emitProgress();

    const errResult: TargetScanResult = {
      scanId,
      targetId: target.id,
      scannedAt: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - startedAt),
      resolvedIp: null,
      reachable: false,
      error: err?.message || "Scan failed unexpectedly.",
      portScanMode: target.portScanMode,
      portsScannedCount: progress.portsScanned,
      stepsSummary: progress.steps.map((s) => ({ ...s })),
      activePorts: [],
      vulnerabilities: [],
      cves: [],
      detectedTechnologies: [],
      httpSummary: null,
      tlsSummary: null,
      counts: { openPorts: 0, highRiskPorts: 0, vulnerabilities: 0, criticalOrHighVulns: 0, cves: 0 },
    };
    persistTargetScanResult(target.id, errResult, "error");
    scanningTargetIds.delete(target.id);
    activeScanControllers.delete(target.id);
    activeScanProgressMap.delete(target.id);
    const updatedTarget = getMonitoredTargetById(target.id) || undefined;
    if (updatedTarget) {
      secmonTargetsEventBus.emit("target_scan_complete", { target: updatedTarget, result: errResult });
    }
    return { ok: false, error: errResult.error || "Scan failed.", target: updatedTarget, result: errResult };
  } finally {
    scanningTargetIds.delete(target.id);
    activeScanControllers.delete(target.id);
  }
}

function persistTargetScanResult(
  targetId: string,
  result: TargetScanResult,
  status: MonitoredTargetRecord["lastStatus"]
) {
  const serialized = JSON.stringify(result);
  db.prepare(`
    UPDATE monitored_targets
    SET last_scanned_at = ?, last_status = ?, latest_result_json = ?
    WHERE id = ?
  `).run(result.scannedAt, status, serialized, targetId);

  db.prepare(`
    INSERT INTO target_scan_runs (
      id, target_id, scanned_at, duration_ms, open_ports_count, vulns_count, cves_count, status, result_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    result.scanId,
    targetId,
    result.scannedAt,
    result.durationMs,
    result.counts.openPorts,
    result.counts.vulnerabilities,
    result.counts.cves,
    status,
    serialized
  );

  // Retain latest 20 scan snapshots per target
  db.prepare(`
    DELETE FROM target_scan_runs
    WHERE target_id = ? AND id NOT IN (
      SELECT id FROM target_scan_runs WHERE target_id = ? ORDER BY scanned_at DESC LIMIT 20
    )
  `).run(targetId, targetId);
}

export async function runDefensiveScanForAllEnabled(): Promise<{
  scannedCount: number;
  results: Array<{ targetId: string; ok: boolean; error?: string; async?: boolean }>;
}> {
  const enabled = listMonitoredTargets().filter((t) => t.enabled);
  const results: Array<{ targetId: string; ok: boolean; error?: string; async?: boolean }> = [];
  const fastTargets = enabled.filter((t) => t.portScanMode !== "all");
  const fullSweepTargets = enabled.filter((t) => t.portScanMode === "all");

  // Launch full 65,535-port sweeps asynchronously so SSE streams their progress without blocking
  for (const t of fullSweepTargets) {
    if (!scanningTargetIds.has(t.id)) {
      void runDefensiveScanForTarget(t.id).catch((err) => {
        console.error(`[SecMon] Async All-Ports scan error for ${t.value}:`, err);
      });
    }
    results.push({ targetId: t.id, ok: true, async: true });
  }

  for (let i = 0; i < fastTargets.length; i += 3) {
    const batch = fastTargets.slice(i, i + 3);
    const batchRes = await Promise.all(
      batch.map(async (t) => {
        const res = await runDefensiveScanForTarget(t.id);
        return { targetId: t.id, ok: res.ok, error: res.error };
      })
    );
    results.push(...batchRes);
  }
  return { scannedCount: results.length, results };
}

// ============================================================================
// REAL-TIME & USER-DEFINED INTERVAL BACKGROUND SCHEDULER
// ============================================================================

let schedulerTimer: ReturnType<typeof setInterval> | null = null;
let schedulerRunningTick = false;

export function startTargetMonitorScheduler() {
  if (schedulerTimer) return;
  schedulerTimer = setInterval(async () => {
    if (schedulerRunningTick) return;
    schedulerRunningTick = true;
    try {
      const now = Date.now();
      const targets = listMonitoredTargets().filter((t) => t.enabled && !scanningTargetIds.has(t.id));
      const due = targets.filter((t) => {
        if (!t.lastScannedAt) return true;
        let cadenceSec =
          t.monitorMode === "realtime" ? REALTIME_CADENCE_SECONDS : Math.max(MIN_INTERVAL_SECONDS, t.intervalSeconds);
        if (t.portScanMode === "all") {
          cadenceSec = Math.max(cadenceSec, ALL_PORTS_MIN_CADENCE_SECONDS);
        }
        const cadenceMs = cadenceSec * 1000;
        const lastMs = new Date(t.lastScannedAt).getTime();
        return Number.isNaN(lastMs) || now - lastMs >= cadenceMs;
      });

      // Run up to 2 due targets per 5s tick to keep resource footprint low
      for (const t of due.slice(0, 2)) {
        if (t.portScanMode === "all") {
          void runDefensiveScanForTarget(t.id).catch((err) => {
            console.error("[SecMon Targets Scheduler] All-ports scan error:", err);
          });
        } else {
          await runDefensiveScanForTarget(t.id);
        }
      }
    } catch (err) {
      console.error("[SecMon Targets Scheduler] Error:", err);
    } finally {
      schedulerRunningTick = false;
    }
  }, 5000);
}

startTargetMonitorScheduler();
