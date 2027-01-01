import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import type { NmapVulnAuditReport } from "./nmapVulnAudit.server.ts";

export type ExposureSeverity = "Critical" | "High" | "Medium" | "Low";
export type ExploitedVectorStatus = "active" | "investigating" | "contained" | "false_positive";

export interface RegisteredIpRangeRecord {
  id: string;
  cidr: string;
  label: string;
  environment: string;
  owner: string;
  createdAt: string;
}

export interface StoredVulnFindingRecord {
  id: string;
  fingerprint: string;
  host: string;
  ip: string | null;
  port: number;
  protocol: string;
  service: string;
  endpointUrl: string | null;
  severity: ExposureSeverity;
  category: string;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  cve: string | null;
  cwe: string | null;
  source: string;
  status: "open" | "mitigated";
  discoveredAt: string;
  lastSeenAt: string;
}

export interface FwVulnCorrelationRuleRecord {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  builtIn: boolean;
  severity: ExposureSeverity;
  mitreTechnique: string;
  deviceTypes: string[]; // e.g. ["firewall", "ids_waf", "router", "server"]
  firewallActions: string[]; // e.g. ["allow", "deny", "drop", "block", "alert", "auth_fail"]
  minVulnSeverity: ExposureSeverity;
  targetPorts: number[]; // empty = match any port present on active vuln finding
  requirePortMatch: boolean;
  payloadRegex: string | null; // optional regex against syslog message
  cooldownSeconds: number;
  autoCreateSocCase: boolean;
  autoRaiseSiemAlert: boolean;
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ExploitedVectorAlertRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  lastSeenAt: string;
  lastSeenAtMs: number;
  ruleId: string;
  ruleName: string;
  severity: ExposureSeverity;
  confidence: number;
  mitreTechnique: string;
  attackerIp: string;
  targetHost: string;
  targetIp: string | null;
  targetPort: number | null;
  protocol: string | null;
  service: string | null;
  firewallHost: string;
  firewallVendor: string;
  firewallAction: string;
  syslogEventId: number | null;
  syslogMessage: string;
  matchedVulnId: string;
  matchedVulnTitle: string;
  matchedCve: string | null;
  matchedVulnSeverity: ExposureSeverity;
  vulnSource: string;
  status: ExploitedVectorStatus;
  hitCount: number;
  socCaseNumber: string | null;
  edlBlocked: boolean;
  notes: string | null;
}

const DATA_DIR = path.join(process.cwd(), "data");
const DB_PATH = path.join(DATA_DIR, "attack_surface_exposure.db");

let dbInstance: InstanceType<typeof Database> | null = null;

export function normalizeExposureSeverity(raw: unknown): ExposureSeverity {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "critical") return "Critical";
  if (s === "high") return "High";
  if (s === "medium" || s === "moderate") return "Medium";
  return "Low";
}

export const SEVERITY_WEIGHT: Record<ExposureSeverity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

function safeJsonParseArray<T>(raw: string | null | undefined, fallback: T[] = []): T[] {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : fallback;
  } catch {
    return fallback;
  }
}

const BUILTIN_RULES: Array<
  Omit<FwVulnCorrelationRuleRecord, "hitCount" | "lastTriggeredAt" | "createdAt" | "updatedAt">
> = [
  {
    id: "fw-vuln-allowed-cve-port",
    name: "Firewall Allowed/Alert Traffic to Active CVE Port",
    description:
      "Flags instant exploitation risk when perimeter firewall or WAF permits or alerts traffic directly reaching a host and port with an active Critical or High vulnerability/CVE.",
    enabled: true,
    builtIn: true,
    severity: "Critical",
    mitreTechnique: "T1190 Exploit Public-Facing Application",
    deviceTypes: ["firewall", "ids_waf", "router"],
    firewallActions: ["allow", "alert"],
    minVulnSeverity: "High",
    targetPorts: [],
    requirePortMatch: true,
    payloadRegex: null,
    cooldownSeconds: 60,
    autoCreateSocCase: true,
    autoRaiseSiemAlert: true,
  },
  {
    id: "fw-vuln-exploit-payload",
    name: "Exploit Signature Targeting Known Vulnerable Asset",
    description:
      "Correlates firewall, WAF, or IDS exploit payloads (SQLi, path traversal, JNDI/Log4j, RCE, command injection, CVE probes) hitting an asset with active vulnerability scan findings.",
    enabled: true,
    builtIn: true,
    severity: "Critical",
    mitreTechnique: "T1190 / T1059 Command & Scripting Exploitation",
    deviceTypes: ["firewall", "ids_waf", "router", "server"],
    firewallActions: ["allow", "deny", "drop", "block", "alert", "other"],
    minVulnSeverity: "Medium",
    targetPorts: [],
    requirePortMatch: false,
    payloadRegex:
      "(union\\s+select|\\.\\.\\/|jndi:|cmd=|xp_cmdshell|shellshock|log4j|cve-\\d{4}-\\d+|sql\\s*injection|remote\\s*code|exploit|overflow|passwd|eval\\()",
    cooldownSeconds: 45,
    autoCreateSocCase: true,
    autoRaiseSiemAlert: true,
  },
  {
    id: "fw-vuln-db-cache-exposure",
    name: "Inbound Firewall Hit on Exposed Database / Cache Service",
    description:
      "Detects perimeter traffic targeting a host with exposed database or in-memory cache ports (MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, MSSQL, Memcached) flagged in vulnerability scans.",
    enabled: true,
    builtIn: true,
    severity: "Critical",
    mitreTechnique: "T1190 / T1046 Exposed Data Store Targeting",
    deviceTypes: ["firewall", "router", "ids_waf"],
    firewallActions: ["allow", "deny", "drop", "block", "alert"],
    minVulnSeverity: "Medium",
    targetPorts: [1433, 3306, 5432, 6379, 9200, 11211, 27017],
    requirePortMatch: true,
    payloadRegex: null,
    cooldownSeconds: 60,
    autoCreateSocCase: false,
    autoRaiseSiemAlert: true,
  },
  {
    id: "fw-vuln-admin-cleartext-attack",
    name: "Remote Admin / Cleartext Service Attack on Scanned Host",
    description:
      "Flags active targeting when firewall denies, blocks, or auth-fail logs hit exposed remote management or cleartext ports (FTP 21, SSH 22, Telnet 23, SMB 445, RDP 3389, VNC 5900) discovered by scans.",
    enabled: true,
    builtIn: true,
    severity: "High",
    mitreTechnique: "T1021 Remote Services / T1110 Brute Force",
    deviceTypes: ["firewall", "router", "ids_waf", "server"],
    firewallActions: ["allow", "deny", "drop", "block", "alert", "auth_fail"],
    minVulnSeverity: "Medium",
    targetPorts: [21, 22, 23, 445, 3389, 5900],
    requirePortMatch: true,
    payloadRegex: null,
    cooldownSeconds: 60,
    autoCreateSocCase: false,
    autoRaiseSiemAlert: true,
  },
  {
    id: "fw-vuln-web-tls-weakness",
    name: "Perimeter Traffic Targeting Vulnerable Web / TLS Endpoint",
    description:
      "Correlates firewall or WAF alerts and suspicious hits directed at discovered HTTP/HTTPS endpoints that carry active TLS, header, or web application vulnerability findings.",
    enabled: true,
    builtIn: true,
    severity: "High",
    mitreTechnique: "T1190 / T1557 Web & TLS Exposure Abuse",
    deviceTypes: ["firewall", "ids_waf", "router"],
    firewallActions: ["allow", "alert", "deny", "block"],
    minVulnSeverity: "Medium",
    targetPorts: [80, 443, 8000, 8080, 8443, 8888, 9000],
    requirePortMatch: true,
    payloadRegex: null,
    cooldownSeconds: 90,
    autoCreateSocCase: false,
    autoRaiseSiemAlert: true,
  },
  {
    id: "fw-vuln-perimeter-probe-critical",
    name: "Perimeter Firewall Probe Against Critical-Risk Asset",
    description:
      "Flags any external firewall deny/drop/block event probing a destination port that matches an open Critical vulnerability scan finding on the target asset.",
    enabled: true,
    builtIn: true,
    severity: "High",
    mitreTechnique: "TA0043 Active Reconnaissance → Vulnerable Surface",
    deviceTypes: ["firewall", "router", "ids_waf"],
    firewallActions: ["deny", "drop", "block"],
    minVulnSeverity: "Critical",
    targetPorts: [],
    requirePortMatch: true,
    payloadRegex: null,
    cooldownSeconds: 90,
    autoCreateSocCase: false,
    autoRaiseSiemAlert: false,
  },
];

export function getAttackSurfaceDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  db.pragma("busy_timeout = 4000");

  db.exec(`
    CREATE TABLE IF NOT EXISTS easm_ip_ranges (
      id TEXT PRIMARY KEY,
      cidr TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL,
      environment TEXT NOT NULL DEFAULT 'External Perimeter',
      owner TEXT NOT NULL DEFAULT 'NetSec Ops',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS easm_vuln_findings (
      id TEXT PRIMARY KEY,
      fingerprint TEXT NOT NULL UNIQUE,
      host TEXT NOT NULL,
      ip TEXT,
      port INTEGER NOT NULL,
      protocol TEXT NOT NULL DEFAULT 'tcp',
      service TEXT NOT NULL DEFAULT 'unknown',
      endpoint_url TEXT,
      severity TEXT NOT NULL,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      evidence TEXT NOT NULL,
      remediation TEXT NOT NULL,
      cve TEXT,
      cwe TEXT,
      source TEXT NOT NULL DEFAULT 'Nmap Vuln Audit',
      status TEXT NOT NULL DEFAULT 'open',
      discovered_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS fw_vuln_correlation_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      built_in INTEGER NOT NULL DEFAULT 0,
      severity TEXT NOT NULL,
      mitre_technique TEXT NOT NULL,
      device_types_json TEXT NOT NULL,
      firewall_actions_json TEXT NOT NULL,
      min_vuln_severity TEXT NOT NULL,
      target_ports_json TEXT NOT NULL,
      require_port_match INTEGER NOT NULL DEFAULT 1,
      payload_regex TEXT,
      cooldown_seconds INTEGER NOT NULL DEFAULT 60,
      auto_create_soc_case INTEGER NOT NULL DEFAULT 0,
      auto_raise_siem_alert INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_triggered_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS exploited_vector_alerts (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      last_seen_at TEXT NOT NULL,
      last_seen_at_ms INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      rule_name TEXT NOT NULL,
      severity TEXT NOT NULL,
      confidence INTEGER NOT NULL,
      mitre_technique TEXT NOT NULL,
      attacker_ip TEXT NOT NULL,
      target_host TEXT NOT NULL,
      target_ip TEXT,
      target_port INTEGER,
      protocol TEXT,
      service TEXT,
      firewall_host TEXT NOT NULL,
      firewall_vendor TEXT NOT NULL,
      firewall_action TEXT NOT NULL,
      syslog_event_id INTEGER,
      syslog_message TEXT NOT NULL,
      matched_vuln_id TEXT NOT NULL,
      matched_vuln_title TEXT NOT NULL,
      matched_cve TEXT,
      matched_vuln_severity TEXT NOT NULL,
      vuln_source TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      hit_count INTEGER NOT NULL DEFAULT 1,
      soc_case_number TEXT,
      edl_blocked INTEGER NOT NULL DEFAULT 0,
      notes TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_easm_vulns_ip ON easm_vuln_findings(ip);
    CREATE INDEX IF NOT EXISTS idx_easm_vulns_host ON easm_vuln_findings(host);
    CREATE INDEX IF NOT EXISTS idx_easm_vulns_port ON easm_vuln_findings(port);
    CREATE INDEX IF NOT EXISTS idx_exploited_vectors_ms ON exploited_vector_alerts(last_seen_at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_exploited_vectors_status ON exploited_vector_alerts(status);
  `);

  const nowIso = new Date().toISOString();
  const insertRule = db.prepare(`
    INSERT OR IGNORE INTO fw_vuln_correlation_rules (
      id, name, description, enabled, built_in, severity, mitre_technique,
      device_types_json, firewall_actions_json, min_vuln_severity, target_ports_json,
      require_port_match, payload_regex, cooldown_seconds, auto_create_soc_case,
      auto_raise_siem_alert, hit_count, last_triggered_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
  `);

  for (const r of BUILTIN_RULES) {
    insertRule.run(
      r.id,
      r.name,
      r.description,
      r.enabled ? 1 : 0,
      1,
      r.severity,
      r.mitreTechnique,
      JSON.stringify(r.deviceTypes),
      JSON.stringify(r.firewallActions),
      r.minVulnSeverity,
      JSON.stringify(r.targetPorts),
      r.requirePortMatch ? 1 : 0,
      r.payloadRegex,
      r.cooldownSeconds,
      r.autoCreateSocCase ? 1 : 0,
      r.autoRaiseSiemAlert ? 1 : 0,
      nowIso,
      nowIso
    );
  }

  dbInstance = db;
  return db;
}

// ============================================================================
// IP RANGES CRUD
// ============================================================================

export function listRegisteredIpRanges(): RegisteredIpRangeRecord[] {
  const db = getAttackSurfaceDb();
  const rows = db
    .prepare("SELECT * FROM easm_ip_ranges ORDER BY created_at DESC")
    .all() as any[];
  return rows.map((r) => ({
    id: r.id,
    cidr: r.cidr,
    label: r.label,
    environment: r.environment,
    owner: r.owner,
    createdAt: r.created_at,
  }));
}

export function addRegisteredIpRange(input: {
  cidr: string;
  label?: string;
  environment?: string;
  owner?: string;
}): RegisteredIpRangeRecord {
  const cidr = String(input.cidr || "").trim();
  const match = cidr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!match) {
    throw new Error("CIDR must be a valid IPv4 block such as 203.0.113.0/24.");
  }
  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  const prefix = Number(match[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 8 || prefix > 32) {
    throw new Error("Invalid IPv4 octets or CIDR prefix (/8 to /32 supported).");
  }

  const db = getAttackSurfaceDb();
  const nowIso = new Date().toISOString();
  const id = `cidr-${crypto.randomBytes(5).toString("hex")}`;
  const label = String(input.label || `Perimeter ${cidr}`).trim().slice(0, 100);
  const environment = String(input.environment || "External Perimeter").trim().slice(0, 60);
  const owner = String(input.owner || "NetSec Ops").trim().slice(0, 60);

  db.prepare(`
    INSERT INTO easm_ip_ranges (id, cidr, label, environment, owner, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(cidr) DO UPDATE SET
      label = excluded.label,
      environment = excluded.environment,
      owner = excluded.owner
  `).run(id, cidr, label, environment, owner, nowIso);

  const row = db.prepare("SELECT * FROM easm_ip_ranges WHERE cidr = ?").get(cidr) as any;
  return {
    id: row.id,
    cidr: row.cidr,
    label: row.label,
    environment: row.environment,
    owner: row.owner,
    createdAt: row.created_at,
  };
}

export function deleteRegisteredIpRange(id: string): boolean {
  const db = getAttackSurfaceDb();
  const info = db.prepare("DELETE FROM easm_ip_ranges WHERE id = ?").run(id);
  return info.changes > 0;
}

// ============================================================================
// STORED VULNERABILITY FINDINGS CRUD
// ============================================================================

export function upsertEasmVulnFinding(input: {
  host: string;
  ip?: string | null;
  port: number;
  protocol?: string;
  service?: string;
  endpointUrl?: string | null;
  severity: string;
  category?: string;
  title: string;
  description?: string;
  evidence?: string;
  remediation?: string;
  cve?: string | null;
  cwe?: string | null;
  source?: string;
}): StoredVulnFindingRecord {
  const host = String(input.host || "").trim().toLowerCase().slice(0, 180);
  const ip = input.ip ? String(input.ip).trim().slice(0, 64) : (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? host : null);
  const port = Number(input.port);
  if (!host) throw new Error("Target host or IP is required.");
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Port must be between 1 and 65535.");
  }

  const protocol = String(input.protocol || "tcp").trim().toLowerCase().slice(0, 12);
  const service = String(input.service || "unknown").trim().slice(0, 60);
  const severity = normalizeExposureSeverity(input.severity);
  const title = String(input.title || "Exposed Service Vulnerability").trim().slice(0, 200);
  const category = String(input.category || "Vulnerability Scan").trim().slice(0, 80);
  const cve = input.cve ? String(input.cve).trim().toUpperCase().slice(0, 40) : null;
  const cwe = input.cwe ? String(input.cwe).trim().toUpperCase().slice(0, 40) : null;
  const endpointUrl = input.endpointUrl ? String(input.endpointUrl).trim().slice(0, 260) : null;
  const source = String(input.source || "Active Vulnerability Scan").trim().slice(0, 80);
  const description = String(input.description || title).trim().slice(0, 1000);
  const evidence = String(input.evidence || `${host}:${port}/${protocol} (${service})`).trim().slice(0, 600);
  const remediation = String(input.remediation || "Patch service and restrict perimeter firewall exposure.").trim().slice(0, 600);

  const fingerprint = crypto
    .createHash("sha1")
    .update(`${ip || host}|${port}|${cve || title.toLowerCase()}`)
    .digest("hex")
    .slice(0, 20);

  const nowIso = new Date().toISOString();
  const id = `easm-vuln-${fingerprint.slice(0, 12)}`;
  const db = getAttackSurfaceDb();

  db.prepare(`
    INSERT INTO easm_vuln_findings (
      id, fingerprint, host, ip, port, protocol, service, endpoint_url,
      severity, category, title, description, evidence, remediation,
      cve, cwe, source, status, discovered_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
    ON CONFLICT(fingerprint) DO UPDATE SET
      ip = COALESCE(excluded.ip, easm_vuln_findings.ip),
      service = excluded.service,
      endpoint_url = COALESCE(excluded.endpoint_url, easm_vuln_findings.endpoint_url),
      severity = excluded.severity,
      evidence = excluded.evidence,
      cve = COALESCE(excluded.cve, easm_vuln_findings.cve),
      source = excluded.source,
      status = 'open',
      last_seen_at = excluded.last_seen_at
  `).run(
    id,
    fingerprint,
    host,
    ip,
    port,
    protocol,
    service,
    endpointUrl,
    severity,
    category,
    title,
    description,
    evidence,
    remediation,
    cve,
    cwe,
    source,
    nowIso,
    nowIso
  );

  const row = db.prepare("SELECT * FROM easm_vuln_findings WHERE fingerprint = ?").get(fingerprint) as any;
  return mapVulnRow(row);
}

export function recordNmapVulnAuditReport(report: NmapVulnAuditReport): number {
  if (!report || !Array.isArray(report.findings)) return 0;
  let saved = 0;
  for (const f of report.findings) {
    if (f.severity === "info") continue;
    try {
      const isWeb = [80, 443, 8000, 8080, 8443, 8888, 9000, 3000].includes(f.port);
      const scheme = [443, 8443, 9443].includes(f.port) ? "https" : "http";
      upsertEasmVulnFinding({
        host: f.host,
        ip: f.ip || null,
        port: f.port,
        protocol: f.protocol,
        service: f.service,
        endpointUrl: isWeb ? `${scheme}://${f.host}${f.port === 80 || f.port === 443 ? "" : `:${f.port}`}` : null,
        severity: f.severity,
        category: f.category,
        title: f.title,
        description: f.description,
        evidence: f.evidence,
        remediation: f.remediation,
        cve: f.cve || null,
        cwe: f.cwe || null,
        source: "Nmap Passive Vuln Audit",
      });
      saved += 1;
    } catch {
      // ignore malformed single finding
    }
  }
  return saved;
}

function mapVulnRow(r: any): StoredVulnFindingRecord {
  return {
    id: r.id,
    fingerprint: r.fingerprint,
    host: r.host,
    ip: r.ip || null,
    port: Number(r.port),
    protocol: r.protocol || "tcp",
    service: r.service || "unknown",
    endpointUrl: r.endpoint_url || null,
    severity: normalizeExposureSeverity(r.severity),
    category: r.category,
    title: r.title,
    description: r.description,
    evidence: r.evidence,
    remediation: r.remediation,
    cve: r.cve || null,
    cwe: r.cwe || null,
    source: r.source,
    status: r.status === "mitigated" ? "mitigated" : "open",
    discoveredAt: r.discovered_at,
    lastSeenAt: r.last_seen_at,
  };
}

export function listStoredVulnFindings(includeMitigated = false): StoredVulnFindingRecord[] {
  const db = getAttackSurfaceDb();
  const rows = (
    includeMitigated
      ? db.prepare("SELECT * FROM easm_vuln_findings ORDER BY last_seen_at DESC").all()
      : db.prepare("SELECT * FROM easm_vuln_findings WHERE status = 'open' ORDER BY last_seen_at DESC").all()
  ) as any[];
  return rows.map(mapVulnRow);
}

export function deleteStoredVulnFinding(id: string): boolean {
  const db = getAttackSurfaceDb();
  const info = db.prepare("DELETE FROM easm_vuln_findings WHERE id = ?").run(id);
  return info.changes > 0;
}

// ============================================================================
// CORRELATION RULES CRUD
// ============================================================================

function mapRuleRow(r: any): FwVulnCorrelationRuleRecord {
  return {
    id: r.id,
    name: r.name,
    description: r.description,
    enabled: Boolean(r.enabled),
    builtIn: Boolean(r.built_in),
    severity: normalizeExposureSeverity(r.severity),
    mitreTechnique: r.mitre_technique,
    deviceTypes: safeJsonParseArray<string>(r.device_types_json, ["firewall"]),
    firewallActions: safeJsonParseArray<string>(r.firewall_actions_json, ["allow", "deny", "alert"]),
    minVulnSeverity: normalizeExposureSeverity(r.min_vuln_severity),
    targetPorts: safeJsonParseArray<number>(r.target_ports_json, []).filter((p) => Number.isInteger(p)),
    requirePortMatch: Boolean(r.require_port_match),
    payloadRegex: r.payload_regex || null,
    cooldownSeconds: Number(r.cooldown_seconds || 60),
    autoCreateSocCase: Boolean(r.auto_create_soc_case),
    autoRaiseSiemAlert: Boolean(r.auto_raise_siem_alert),
    hitCount: Number(r.hit_count || 0),
    lastTriggeredAt: r.last_triggered_at || null,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export function listCorrelationRules(): FwVulnCorrelationRuleRecord[] {
  const db = getAttackSurfaceDb();
  const rows = db
    .prepare("SELECT * FROM fw_vuln_correlation_rules ORDER BY built_in DESC, created_at ASC")
    .all() as any[];
  return rows.map(mapRuleRow);
}

export function createCorrelationRule(input: {
  name: string;
  description?: string;
  severity?: string;
  mitreTechnique?: string;
  deviceTypes?: string[];
  firewallActions?: string[];
  minVulnSeverity?: string;
  targetPorts?: number[];
  requirePortMatch?: boolean;
  payloadRegex?: string | null;
  cooldownSeconds?: number;
  autoCreateSocCase?: boolean;
  autoRaiseSiemAlert?: boolean;
}): FwVulnCorrelationRuleRecord {
  const name = String(input.name || "").trim().slice(0, 140);
  if (!name) throw new Error("Rule name is required.");

  const payloadRegex = input.payloadRegex ? String(input.payloadRegex).trim().slice(0, 300) : null;
  if (payloadRegex) {
    try {
      new RegExp(payloadRegex, "i");
    } catch {
      throw new Error("Invalid payload regex pattern.");
    }
  }

  const db = getAttackSurfaceDb();
  const nowIso = new Date().toISOString();
  const id = `fw-vuln-custom-${crypto.randomBytes(5).toString("hex")}`;
  const deviceTypes = (input.deviceTypes && input.deviceTypes.length > 0 ? input.deviceTypes : ["firewall", "ids_waf", "router"]).map(
    (s) => String(s).trim().toLowerCase()
  );
  const firewallActions = (
    input.firewallActions && input.firewallActions.length > 0 ? input.firewallActions : ["allow", "deny", "drop", "block", "alert"]
  ).map((s) => String(s).trim().toLowerCase());
  const targetPorts = (input.targetPorts || [])
    .map((p) => Number(p))
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);

  db.prepare(`
    INSERT INTO fw_vuln_correlation_rules (
      id, name, description, enabled, built_in, severity, mitre_technique,
      device_types_json, firewall_actions_json, min_vuln_severity, target_ports_json,
      require_port_match, payload_regex, cooldown_seconds, auto_create_soc_case,
      auto_raise_siem_alert, hit_count, last_triggered_at, created_at, updated_at
    ) VALUES (?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
  `).run(
    id,
    name,
    String(input.description || "Custom firewall-to-vulnerability exploit correlation rule.").trim().slice(0, 500),
    normalizeExposureSeverity(input.severity || "High"),
    String(input.mitreTechnique || "T1190 Exploit Public-Facing Application").trim().slice(0, 120),
    JSON.stringify(deviceTypes),
    JSON.stringify(firewallActions),
    normalizeExposureSeverity(input.minVulnSeverity || "Medium"),
    JSON.stringify(targetPorts),
    input.requirePortMatch === false ? 0 : 1,
    payloadRegex,
    Math.max(10, Math.min(3600, Number(input.cooldownSeconds || 60))),
    input.autoCreateSocCase ? 1 : 0,
    input.autoRaiseSiemAlert === false ? 0 : 1,
    nowIso,
    nowIso
  );

  const row = db.prepare("SELECT * FROM fw_vuln_correlation_rules WHERE id = ?").get(id) as any;
  return mapRuleRow(row);
}

export function updateCorrelationRule(
  id: string,
  patch: Partial<{
    enabled: boolean;
    severity: string;
    minVulnSeverity: string;
    autoCreateSocCase: boolean;
    autoRaiseSiemAlert: boolean;
    cooldownSeconds: number;
    payloadRegex: string | null;
    targetPorts: number[];
    firewallActions: string[];
    requirePortMatch: boolean;
    name: string;
    description: string;
  }>
): FwVulnCorrelationRuleRecord | null {
  const db = getAttackSurfaceDb();
  const existing = db.prepare("SELECT * FROM fw_vuln_correlation_rules WHERE id = ?").get(id) as any;
  if (!existing) return null;

  const current = mapRuleRow(existing);
  const nextRegex = patch.payloadRegex !== undefined ? (patch.payloadRegex ? patch.payloadRegex.trim() : null) : current.payloadRegex;
  if (nextRegex) {
    try {
      new RegExp(nextRegex, "i");
    } catch {
      throw new Error("Invalid payload regex pattern.");
    }
  }

  const nowIso = new Date().toISOString();
  db.prepare(`
    UPDATE fw_vuln_correlation_rules SET
      name = ?,
      description = ?,
      enabled = ?,
      severity = ?,
      min_vuln_severity = ?,
      firewall_actions_json = ?,
      target_ports_json = ?,
      require_port_match = ?,
      payload_regex = ?,
      cooldown_seconds = ?,
      auto_create_soc_case = ?,
      auto_raise_siem_alert = ?,
      updated_at = ?
    WHERE id = ?
  `).run(
    patch.name ? patch.name.trim().slice(0, 140) : current.name,
    patch.description !== undefined ? patch.description.trim().slice(0, 500) : current.description,
    patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : current.enabled ? 1 : 0,
    patch.severity ? normalizeExposureSeverity(patch.severity) : current.severity,
    patch.minVulnSeverity ? normalizeExposureSeverity(patch.minVulnSeverity) : current.minVulnSeverity,
    JSON.stringify(patch.firewallActions ?? current.firewallActions),
    JSON.stringify(patch.targetPorts ?? current.targetPorts),
    patch.requirePortMatch !== undefined ? (patch.requirePortMatch ? 1 : 0) : current.requirePortMatch ? 1 : 0,
    nextRegex,
    patch.cooldownSeconds !== undefined
      ? Math.max(10, Math.min(3600, Number(patch.cooldownSeconds)))
      : current.cooldownSeconds,
    patch.autoCreateSocCase !== undefined ? (patch.autoCreateSocCase ? 1 : 0) : current.autoCreateSocCase ? 1 : 0,
    patch.autoRaiseSiemAlert !== undefined ? (patch.autoRaiseSiemAlert ? 1 : 0) : current.autoRaiseSiemAlert ? 1 : 0,
    nowIso,
    id
  );

  const updated = db.prepare("SELECT * FROM fw_vuln_correlation_rules WHERE id = ?").get(id) as any;
  return mapRuleRow(updated);
}

export function deleteCorrelationRule(id: string): { deleted: boolean; error?: string } {
  const db = getAttackSurfaceDb();
  const row = db.prepare("SELECT built_in FROM fw_vuln_correlation_rules WHERE id = ?").get(id) as any;
  if (!row) return { deleted: false, error: "Rule not found." };
  if (row.built_in) return { deleted: false, error: "Built-in rules can be disabled but not deleted." };
  db.prepare("DELETE FROM fw_vuln_correlation_rules WHERE id = ?").run(id);
  return { deleted: true };
}

// ============================================================================
// EXPLOITED VECTOR ALERTS CRUD
// ============================================================================

function mapExploitedRow(r: any): ExploitedVectorAlertRecord {
  return {
    id: r.id,
    createdAt: r.created_at,
    createdAtMs: Number(r.created_at_ms),
    lastSeenAt: r.last_seen_at,
    lastSeenAtMs: Number(r.last_seen_at_ms),
    ruleId: r.rule_id,
    ruleName: r.rule_name,
    severity: normalizeExposureSeverity(r.severity),
    confidence: Number(r.confidence || 85),
    mitreTechnique: r.mitre_technique,
    attackerIp: r.attacker_ip,
    targetHost: r.target_host,
    targetIp: r.target_ip || null,
    targetPort: r.target_port !== null && r.target_port !== undefined ? Number(r.target_port) : null,
    protocol: r.protocol || null,
    service: r.service || null,
    firewallHost: r.firewall_host,
    firewallVendor: r.firewall_vendor,
    firewallAction: r.firewall_action,
    syslogEventId: r.syslog_event_id !== null && r.syslog_event_id !== undefined ? Number(r.syslog_event_id) : null,
    syslogMessage: r.syslog_message,
    matchedVulnId: r.matched_vuln_id,
    matchedVulnTitle: r.matched_vuln_title,
    matchedCve: r.matched_cve || null,
    matchedVulnSeverity: normalizeExposureSeverity(r.matched_vuln_severity),
    vulnSource: r.vuln_source,
    status: (r.status || "active") as ExploitedVectorStatus,
    hitCount: Number(r.hit_count || 1),
    socCaseNumber: r.soc_case_number || null,
    edlBlocked: Boolean(r.edl_blocked),
    notes: r.notes || null,
  };
}

export function listExploitedVectorAlerts(params?: {
  status?: string;
  severity?: string;
  limit?: number;
}): ExploitedVectorAlertRecord[] {
  const db = getAttackSurfaceDb();
  const clauses: string[] = [];
  const binds: any[] = [];
  if (params?.status && params.status !== "all") {
    clauses.push("status = ?");
    binds.push(params.status);
  }
  if (params?.severity && params.severity !== "all") {
    clauses.push("severity = ?");
    binds.push(normalizeExposureSeverity(params.severity));
  }
  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const limit = Math.max(1, Math.min(300, Number(params?.limit || 120)));
  const rows = db
    .prepare(`SELECT * FROM exploited_vector_alerts ${where} ORDER BY last_seen_at_ms DESC LIMIT ?`)
    .all(...binds, limit) as any[];
  return rows.map(mapExploitedRow);
}

export function recordOrBumpExploitedVectorAlert(input: {
  rule: FwVulnCorrelationRuleRecord;
  confidence: number;
  attackerIp: string;
  targetHost: string;
  targetIp: string | null;
  targetPort: number | null;
  protocol: string | null;
  service: string | null;
  firewallHost: string;
  firewallVendor: string;
  firewallAction: string;
  syslogEventId: number | null;
  syslogMessage: string;
  matchedVulnId: string;
  matchedVulnTitle: string;
  matchedCve: string | null;
  matchedVulnSeverity: ExposureSeverity;
  vulnSource: string;
  eventMs: number;
}): { alert: ExploitedVectorAlertRecord; isNew: boolean } {
  const db = getAttackSurfaceDb();
  const cooldownMs = Math.max(10, input.rule.cooldownSeconds) * 1000;
  const nowIso = new Date(input.eventMs).toISOString();

  // Check for existing active/investigating alert within cooldown for same rule + attacker + target + port
  const existing = db
    .prepare(`
      SELECT * FROM exploited_vector_alerts
      WHERE rule_id = ?
        AND attacker_ip = ?
        AND COALESCE(target_ip, target_host) = ?
        AND COALESCE(target_port, -1) = ?
        AND status IN ('active', 'investigating')
        AND last_seen_at_ms >= ?
      ORDER BY last_seen_at_ms DESC
      LIMIT 1
    `)
    .get(
      input.rule.id,
      input.attackerIp,
      input.targetIp || input.targetHost,
      input.targetPort ?? -1,
      input.eventMs - cooldownMs
    ) as any;

  db.prepare(`
    UPDATE fw_vuln_correlation_rules
    SET hit_count = hit_count + 1, last_triggered_at = ?
    WHERE id = ?
  `).run(nowIso, input.rule.id);

  if (existing) {
    db.prepare(`
      UPDATE exploited_vector_alerts
      SET hit_count = hit_count + 1,
          last_seen_at = ?,
          last_seen_at_ms = ?,
          confidence = MAX(confidence, ?),
          syslog_event_id = COALESCE(?, syslog_event_id),
          syslog_message = ?
      WHERE id = ?
    `).run(
      nowIso,
      input.eventMs,
      input.confidence,
      input.syslogEventId,
      input.syslogMessage.slice(0, 600),
      existing.id
    );
    const updated = db.prepare("SELECT * FROM exploited_vector_alerts WHERE id = ?").get(existing.id) as any;
    return { alert: mapExploitedRow(updated), isNew: false };
  }

  const id = `expvec-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  db.prepare(`
    INSERT INTO exploited_vector_alerts (
      id, created_at, created_at_ms, last_seen_at, last_seen_at_ms,
      rule_id, rule_name, severity, confidence, mitre_technique,
      attacker_ip, target_host, target_ip, target_port, protocol, service,
      firewall_host, firewall_vendor, firewall_action, syslog_event_id, syslog_message,
      matched_vuln_id, matched_vuln_title, matched_cve, matched_vuln_severity, vuln_source,
      status, hit_count, soc_case_number, edl_blocked, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, NULL, 0, NULL)
  `).run(
    id,
    nowIso,
    input.eventMs,
    nowIso,
    input.eventMs,
    input.rule.id,
    input.rule.name,
    input.rule.severity,
    input.confidence,
    input.rule.mitreTechnique,
    input.attackerIp,
    input.targetHost,
    input.targetIp,
    input.targetPort,
    input.protocol,
    input.service,
    input.firewallHost,
    input.firewallVendor,
    input.firewallAction,
    input.syslogEventId,
    input.syslogMessage.slice(0, 600),
    input.matchedVulnId,
    input.matchedVulnTitle,
    input.matchedCve,
    input.matchedVulnSeverity,
    input.vulnSource
  );

  const created = db.prepare("SELECT * FROM exploited_vector_alerts WHERE id = ?").get(id) as any;
  return { alert: mapExploitedRow(created), isNew: true };
}

export function updateExploitedVectorAlert(
  id: string,
  patch: Partial<{
    status: ExploitedVectorStatus;
    socCaseNumber: string | null;
    edlBlocked: boolean;
    notes: string | null;
  }>
): ExploitedVectorAlertRecord | null {
  const db = getAttackSurfaceDb();
  const row = db.prepare("SELECT * FROM exploited_vector_alerts WHERE id = ?").get(id) as any;
  if (!row) return null;
  const cur = mapExploitedRow(row);
  db.prepare(`
    UPDATE exploited_vector_alerts
    SET status = ?, soc_case_number = ?, edl_blocked = ?, notes = ?
    WHERE id = ?
  `).run(
    patch.status ?? cur.status,
    patch.socCaseNumber !== undefined ? patch.socCaseNumber : cur.socCaseNumber,
    patch.edlBlocked !== undefined ? (patch.edlBlocked ? 1 : 0) : cur.edlBlocked ? 1 : 0,
    patch.notes !== undefined ? patch.notes : cur.notes,
    id
  );
  const updated = db.prepare("SELECT * FROM exploited_vector_alerts WHERE id = ?").get(id) as any;
  return mapExploitedRow(updated);
}
