import dgram from "dgram";
import net from "net";
import tls from "tls";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { EventEmitter } from "events";
import Database from "better-sqlite3";
import {
  normalizeDeviceTelemetry,
  CORRELATION_PLAYBOOKS,
  type SyslogDeviceType,
  type NormalizedSecurityAction,
  type NormalizedDeviceTelemetry,
  type CorrelationPlaybookDef,
  type CorrelationTimelineEntry,
  type SyslogCorrelationRecord,
} from "./syslogCorrelationEngine.server.ts";
import {
  GROK_PATTERNS,
  DEFAULT_CUSTOM_PARSERS,
  CUSTOM_PARSER_TEMPLATES,
  VALID_DEVICE_TYPES,
  VALID_ACTIONS,
  compileParserPattern,
  compileCustomParserList,
  evaluateCustomParsers,
  testCustomParserPattern,
  sanitizeFieldMappings,
  type CustomParserSyntax,
  type CustomParserFieldMappings,
  type SyslogCustomParser,
  type CustomParserDraftInput,
  type CustomParserTestResult,
  type CompiledCustomParser,
  type GrokTokenDefinition,
  type CustomParserTemplate,
} from "./syslogCustomParser.server.ts";
import {
  initSyslogResponseAutomation,
  matchIpsAgainstIocDatabase,
  invalidateIocMatchCache,
  recordDeviceHeartbeat,
  listMonitoredDevices,
  updateMonitoredDevice,
  deleteMonitoredDevice,
  checkSilentDevices,
  listWebhookChannels,
  createWebhookChannel,
  updateWebhookChannel,
  deleteWebhookChannel,
  listWebhookDeliveries,
  sendTestWebhookChannel,
  dispatchSiemNotification,
  getSmtpConfigStatus,
  listSavedLogQueries,
  createSavedLogQuery,
  deleteSavedLogQuery,
  getRetentionPolicy,
  updateRetentionPolicy,
  runRetentionCleanup,
  generateFirewallBlockCommands,
  getAutomationSummaryCounts,
  type IocMatchSummary,
  type WebhookChannelType,
  type WebhookChannelRecord,
  type WebhookDeliveryLog,
  type MonitoredDeviceRecord,
  type SavedLogQueryFilters,
  type SavedLogQueryRecord,
  type RetentionPolicyConfig,
  type FirewallBlockVendorCommand,
  type FirewallBlockBundle,
} from "./syslogResponseAutomation.server.ts";

export {
  CORRELATION_PLAYBOOKS,
  GROK_PATTERNS,
  CUSTOM_PARSER_TEMPLATES,
  invalidateIocMatchCache,
  listMonitoredDevices,
  updateMonitoredDevice,
  deleteMonitoredDevice,
  checkSilentDevices,
  listWebhookChannels,
  createWebhookChannel,
  updateWebhookChannel,
  deleteWebhookChannel,
  listWebhookDeliveries,
  sendTestWebhookChannel,
  getSmtpConfigStatus,
  listSavedLogQueries,
  createSavedLogQuery,
  deleteSavedLogQuery,
  getRetentionPolicy,
  updateRetentionPolicy,
  runRetentionCleanup,
  generateFirewallBlockCommands,
  type IocMatchSummary,
  type WebhookChannelType,
  type WebhookChannelRecord,
  type WebhookDeliveryLog,
  type MonitoredDeviceRecord,
  type SavedLogQueryFilters,
  type SavedLogQueryRecord,
  type RetentionPolicyConfig,
  type FirewallBlockVendorCommand,
  type FirewallBlockBundle,
  type SyslogDeviceType,
  type NormalizedSecurityAction,
  type NormalizedDeviceTelemetry,
  type CorrelationPlaybookDef,
  type CorrelationTimelineEntry,
  type SyslogCorrelationRecord,
  type CustomParserSyntax,
  type CustomParserFieldMappings,
  type SyslogCustomParser,
  type CustomParserDraftInput,
  type CustomParserTestResult,
  type GrokTokenDefinition,
  type CustomParserTemplate,
};

export type SyslogProtocol = "UDP" | "TCP" | "TLS" | "HTTP";
export type SiemAlertSeverity = "Critical" | "High" | "Medium" | "Low";
export type SyslogRuleGroupBy = "extracted_ip" | "source_ip" | "hostname" | "global";
export type SyslogAlertStatus = "open" | "acknowledged" | "resolved";
export type SyslogCorrelationStatus = "open" | "investigating" | "resolved";

export interface SyslogEventRecord {
  id: number;
  receivedAt: string;
  receivedAtMs: number;
  timestamp: string;
  sourceIp: string;
  sourcePort: number;
  protocol: SyslogProtocol;
  rfcVersion: "RFC5424" | "RFC3164" | "RAW";
  facility: number;
  facilityName: string;
  severity: number;
  severityName: string;
  hostname: string;
  appName: string;
  procId: string;
  msgId: string;
  structuredData: string;
  message: string;
  rawMessage: string;
  extractedIps: string[];
  deviceType: SyslogDeviceType;
  vendor: string;
  action: NormalizedSecurityAction;
  srcIp: string | null;
  dstIp: string | null;
  srcPort: number | null;
  dstPort: number | null;
  netProto: string | null;
  matchedParserId: string | null;
  matchedParserName: string | null;
  parsedFields: Record<string, string>;
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  alertSeverity: SiemAlertSeverity | null;
  iocMatch: IocMatchSummary | null;
}

export interface SyslogDetectionRule {
  id: string;
  name: string;
  description: string;
  pattern: string;
  isRegex: boolean;
  minSeverity: number;
  facilityFilter: string;
  alertSeverity: SiemAlertSeverity;
  category: string;
  thresholdCount: number;
  windowSeconds: number;
  cooldownSeconds: number;
  groupBy: SyslogRuleGroupBy;
  escalateToThreatHistory: boolean;
  enabled: boolean;
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
}

export interface SyslogAlertRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  ruleId: string;
  ruleName: string;
  category: string;
  alertSeverity: SiemAlertSeverity;
  groupBy: SyslogRuleGroupBy;
  groupKey: string;
  sourceIp: string;
  hostname: string;
  appName: string;
  matchCount: number;
  thresholdCount: number;
  windowSeconds: number;
  status: SyslogAlertStatus;
  acknowledgedAt: string | null;
  summary: string;
  sampleMessage: string;
  eventIds: number[];
}

export interface ThresholdProgressRecord {
  key: string;
  ruleId: string;
  ruleName: string;
  category: string;
  alertSeverity: SiemAlertSeverity;
  groupBy: SyslogRuleGroupBy;
  groupKey: string;
  currentCount: number;
  thresholdCount: number;
  windowSeconds: number;
  remainingSeconds: number;
  lastEventAt: string;
  sampleHostname: string;
}

export interface SyslogAlertPayload {
  alert: SyslogAlertRecord;
  rule: SyslogDetectionRule;
  event: SyslogEventRecord;
  matchCountInWindow: number;
}

export interface SyslogCollectorStatus {
  bindHost: string;
  udpPort: number;
  tcpPort: number;
  tlsPort: number;
  udpRunning: boolean;
  tcpRunning: boolean;
  tlsRunning: boolean;
  tlsConfigured: boolean;
  udpError: string | null;
  tcpError: string | null;
  tlsError: string | null;
  startedAt: string | null;
  activeTcpClients: number;
  ingestTokenConfigured: boolean;
  httpIngestAuthEnabled: boolean;
  totalStoredEvents: number;
  totalAlertsTriggered: number;
  openAlertsCount: number;
  openCorrelationsCount: number;
  totalCorrelationsCount: number;
  activeRulesCount: number;
  activeParsersCount: number;
  totalParsersCount: number;
  activeThresholdTrackersCount: number;
  eventsLastMinute: number;
  eventsPerSecond: number;
  uniqueSourcesCount: number;
  activeWebhookChannelsCount: number;
  totalWebhookChannelsCount: number;
  silentDevicesCount: number;
  monitoredDevicesCount: number;
  iocMatchesCount: number;
  savedQueriesCount: number;
  dbPath: string;
}

export type SyslogRegexField = "all" | "message" | "raw" | "hostname" | "app" | "ip";

export interface SyslogQueryParams {
  limit?: number;
  offset?: number;
  search?: string;
  regex?: string;
  regexField?: SyslogRegexField;
  regexCaseSensitive?: boolean;
  regexNegate?: boolean;
  severity?: number | null;
  maxSeverity?: number | null;
  severities?: number[];
  fromMs?: number | null;
  toMs?: number | null;
  facility?: string;
  protocol?: string;
  sourceHost?: string;
  deviceType?: string;
  appName?: string;
  action?: string;
  alertsOnly?: boolean;
  iocOnly?: boolean;
}

export interface SyslogAlertQueryParams {
  limit?: number;
  status?: string;
  severity?: string;
  category?: string;
}

export interface SyslogCorrelationQueryParams {
  limit?: number;
  status?: string;
  severity?: string;
  playbookId?: string;
}

export const SYSLOG_FACILITIES: Record<number, string> = {
  0: "kern",
  1: "user",
  2: "mail",
  3: "daemon",
  4: "auth",
  5: "syslog",
  6: "lpr",
  7: "news",
  8: "uucp",
  9: "cron",
  10: "authpriv",
  11: "ftp",
  12: "ntp",
  13: "audit",
  14: "alert",
  15: "clock",
  16: "local0",
  17: "local1",
  18: "local2",
  19: "local3",
  20: "local4",
  21: "local5",
  22: "local6",
  23: "local7",
};

export const SYSLOG_SEVERITIES: Record<number, string> = {
  0: "Emergency",
  1: "Alert",
  2: "Critical",
  3: "Error",
  4: "Warning",
  5: "Notice",
  6: "Informational",
  7: "Debug",
};

const MAX_STORED_EVENTS = 25000;
const MAX_STORED_ALERTS = 5000;
const MAX_MESSAGE_BYTES = 16384;
const MAX_TCP_CLIENTS = 128;
const MAX_TCP_BUFFER_BYTES = 256 * 1024;
const MAX_PATTERN_LENGTH = 240;
const MAX_WINDOW_BUCKETS = 4000;

const DATA_DIR = path.join(process.cwd(), "data");
const DB_PATH = path.join(DATA_DIR, "syslog-siem.db");

export const syslogEventBus = new EventEmitter();
syslogEventBus.setMaxListeners(100);

let dbInstance: InstanceType<typeof Database> | null = null;
let udpServer: dgram.Socket | null = null;
let tcpServer: net.Server | null = null;
const tcpClients = new Set<net.Socket>();

function sanitizeEnvValue(raw: string | undefined): string {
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

function sanitizeBindHost(raw: string | undefined, fallback = "0.0.0.0"): string {
  const cleaned = sanitizeEnvValue(raw).replace(/^["']+|["']+$/g, "").trim();
  if (!cleaned) return fallback;
  if (net.isIP(cleaned) || /^[a-zA-Z0-9._-]+$/.test(cleaned)) {
    return cleaned;
  }
  return fallback;
}

export function getConfiguredSyslogIngestToken(): string {
  return sanitizeEnvValue(process.env.SYSLOG_INGEST_TOKEN);
}

let currentBindHost = sanitizeBindHost(process.env.SYSLOG_BIND_HOST, "0.0.0.0");
let currentUdpPort = parseValidPort(process.env.SYSLOG_UDP_PORT, 1514);
let currentTcpPort = parseValidPort(process.env.SYSLOG_TCP_PORT, 1514);
let currentTlsPort = parseValidPort(process.env.SYSLOG_TLS_PORT, 6514);
let tlsServer: tls.Server | null = null;
const tlsClients = new Set<tls.TLSSocket>();
let udpRunning = false;
let tcpRunning = false;
let tlsRunning = false;
let udpError: string | null = null;
let tcpError: string | null = null;
let tlsError: string | null = null;
let startedAt: string | null = null;

interface SlidingWindowBucket {
  ruleId: string;
  ruleName: string;
  category: string;
  alertSeverity: SiemAlertSeverity;
  groupBy: SyslogRuleGroupBy;
  groupKey: string;
  thresholdCount: number;
  windowSeconds: number;
  sampleHostname: string;
  entries: Array<{ ts: number; eventId: number }>;
}

const ruleWindowMap = new Map<string, SlidingWindowBucket>();
const ruleCooldownMap = new Map<string, number>();
const correlationCooldownMap = new Map<string, number>();
const MAX_STORED_CORRELATIONS = 3000;
const MAX_CUSTOM_PARSERS = 100;
let compiledCustomParsersCache: CompiledCustomParser[] | null = null;
const recentIngestTimestamps: number[] = [];

type AlertCallback = (alert: SyslogAlertPayload) => void;
let alertCallback: AlertCallback | null = null;

export function setSyslogAlertCallback(cb: AlertCallback | null): void {
  alertCallback = cb;
}

type CorrelationCallback = (correlation: SyslogCorrelationRecord) => void;
let correlationCallback: CorrelationCallback | null = null;

export function setSyslogCorrelationCallback(cb: CorrelationCallback | null): void {
  correlationCallback = cb;
}

type EventIngestHook = (event: SyslogEventRecord) => void;
let eventIngestHook: EventIngestHook | null = null;

export function setSyslogEventIngestHook(cb: EventIngestHook | null): void {
  eventIngestHook = cb;
}

function parseValidPort(raw: string | undefined, fallback: number): number {
  const cleaned = sanitizeEnvValue(raw);
  if (!cleaned) return fallback;
  const n = Number(cleaned);
  if (Number.isInteger(n) && n >= 1 && n <= 65535) return n;
  return fallback;
}

function normalizeRemoteIp(ip: string | undefined): string {
  if (!ip) return "127.0.0.1";
  if (ip.startsWith("::ffff:")) return ip.slice(7);
  if (ip === "::1") return "127.0.0.1";
  return ip;
}

function sanitizeControlChars(input: string, maxLen = MAX_MESSAGE_BYTES): string {
  const sliced = input.length > maxLen ? input.slice(0, maxLen) : input;
  return sliced.replace(/[\x00-\x08\x0B-\x1F\x7F]/g, " ").trim();
}

function extractIpv4Addresses(text: string): string[] {
  const matches = text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g);
  if (!matches) return [];
  return Array.from(new Set(matches)).slice(0, 10);
}

function normalizeGroupBy(value: unknown, fallback: SyslogRuleGroupBy = "extracted_ip"): SyslogRuleGroupBy {
  const valid: SyslogRuleGroupBy[] = ["extracted_ip", "source_ip", "hostname", "global"];
  if (typeof value === "string" && valid.includes(value as SyslogRuleGroupBy)) {
    return value as SyslogRuleGroupBy;
  }
  return fallback;
}

function severityRank(sev: SiemAlertSeverity): number {
  switch (sev) {
    case "Critical":
      return 4;
    case "High":
      return 3;
    case "Medium":
      return 2;
    case "Low":
      return 1;
    default:
      return 0;
  }
}

export function validateRulePattern(pattern: string, isRegex: boolean): { valid: boolean; error?: string } {
  const trimmed = pattern.trim();
  if (!trimmed) {
    return { valid: false, error: "Rule pattern cannot be empty." };
  }
  if (trimmed.length > MAX_PATTERN_LENGTH) {
    return { valid: false, error: `Pattern must be at most ${MAX_PATTERN_LENGTH} characters.` };
  }
  if (!isRegex) return { valid: true };

  const nestedQuantifierPattern = /\([^)]*[+*?][^)]*\)\s*[+*?{]/;
  if (nestedQuantifierPattern.test(trimmed)) {
    return { valid: false, error: "Regex contains unsafe nested quantifiers. Simplify the expression." };
  }
  try {
    new RegExp(trimmed, "i");
    return { valid: true };
  } catch (err: any) {
    return { valid: false, error: `Invalid regular expression: ${err?.message || "syntax error"}` };
  }
}

const DEFAULT_DETECTION_RULES: Array<Omit<SyslogDetectionRule, "hitCount" | "lastTriggeredAt" | "createdAt">> = [
  {
    id: "rule-ssh-bruteforce",
    name: "SSH Brute-Force / Repeated Auth Failure",
    description: "Flags automated SSH credential brute-force attacks when 5+ failed login attempts occur from the same IP within 60 seconds.",
    pattern: "(failed password|authentication failure|invalid user|too many authentication failures|disconnected from authenticating user)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "High",
    category: "Brute Force / Credential Access",
    thresholdCount: 5,
    windowSeconds: 60,
    cooldownSeconds: 30,
    groupBy: "extracted_ip",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-web-login-bruteforce",
    name: "Web / VPN / API Login Brute-Force Burst",
    description: "Detects credential stuffing or repeated 401/login failures targeting on-premise web portals, VPN gateways, or APIs.",
    pattern: "(401 unauthorized|invalid credentials|login failed|vpn auth failed|pam_authenticate.*failed|rdp.*failed logon)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "High",
    category: "Brute Force / Credential Access",
    thresholdCount: 5,
    windowSeconds: 60,
    cooldownSeconds: 30,
    groupBy: "extracted_ip",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-sudo-privesc",
    name: "Privilege Escalation / Sudoers & Root Elevation",
    description: "Immediately flags unauthorized sudoers violations, root shell elevations, sudo group modifications, or SUID permission changes.",
    pattern: "(user not in sudoers|session opened for user root|usermod.*sudo|visudo|chmod\\s+[u+s47]|su:.*root)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "Critical",
    category: "Privilege Escalation",
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 15,
    groupBy: "hostname",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-privesc-burst",
    name: "Repeated Sudo / Su Password Failure Burst",
    description: "Triggers a critical privilege escalation alert when 3+ sudo, su, or polkit authentication failures occur on a host within 90 seconds.",
    pattern: "(sudo:.*incorrect password|pam_unix\\(sudo:auth\\): authentication failure|su: authentication failure|polkit.*not authorized)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "Critical",
    category: "Privilege Escalation",
    thresholdCount: 3,
    windowSeconds: 90,
    cooldownSeconds: 30,
    groupBy: "hostname",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-firewall-drop-burst",
    name: "Firewall / IPTables / UFW Drop Burst",
    description: "Correlates rapid inbound packet drops or blocked port scans reported by perimeter firewalls.",
    pattern: "(ufw block|iptables|nftables|fw-drop|denied inbound|action=deny|action=drop)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "Medium",
    category: "Perimeter Defense / Port Scan",
    thresholdCount: 5,
    windowSeconds: 60,
    cooldownSeconds: 30,
    groupBy: "extracted_ip",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-docker-container-anomaly",
    name: "Docker Container Crash / Privileged Start",
    description: "Flags container OOM kills, unexpected daemon errors, or privileged container launches.",
    pattern: "(oom-kill|out of memory|container died|privileged=true|dockerd.*error)",
    isRegex: true,
    minSeverity: 6,
    facilityFilter: "",
    alertSeverity: "High",
    category: "Container & Runtime Security",
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 20,
    groupBy: "hostname",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-web-attack-signature",
    name: "Web Application Attack Signature (SQLi / Traversal / RCE)",
    description: "Detects SQL injection, path traversal, or command injection payloads in reverse-proxy/WAF syslogs.",
    pattern: "(union\\s+select|\\.\\./\\.\\./|/etc/passwd|cmd\\.exe|<script|modsecurity.*access denied)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "Critical",
    category: "Web Application Attack",
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 15,
    groupBy: "extracted_ip",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-malware-ids-alert",
    name: "IDS / Antivirus / EDR Malware Detection",
    description: "Captures alerts forwarded by Suricata, Snort, ClamAV, Wazuh, or Zeek sensors.",
    pattern: "(suricata|snort|clamav.*found|trojan|ransomware|malware|et malware|c2 beacon)",
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: "Critical",
    category: "Malware / IDS Detection",
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 15,
    groupBy: "extracted_ip",
    escalateToThreatHistory: true,
    enabled: true,
  },
  {
    id: "rule-critical-kernel-system",
    name: "Critical / Emergency System Facility Event",
    description: "Catch-all alert for any RFC syslog event with Emergency (0), Alert (1), or Critical (2) severity not matched by a more specific rule.",
    pattern: ".*",
    isRegex: true,
    minSeverity: 2,
    facilityFilter: "",
    alertSeverity: "High",
    category: "System Integrity & Availability",
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 20,
    groupBy: "hostname",
    escalateToThreatHistory: true,
    enabled: true,
  },
];

function getDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;

  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  const db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  db.pragma("synchronous = NORMAL");

  db.exec(`
    CREATE TABLE IF NOT EXISTS syslog_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      received_at TEXT NOT NULL,
      received_at_ms INTEGER NOT NULL,
      timestamp TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      source_port INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      rfc_version TEXT NOT NULL,
      facility INTEGER NOT NULL,
      facility_name TEXT NOT NULL,
      severity INTEGER NOT NULL,
      severity_name TEXT NOT NULL,
      hostname TEXT NOT NULL,
      app_name TEXT NOT NULL,
      proc_id TEXT NOT NULL,
      msg_id TEXT NOT NULL,
      structured_data TEXT NOT NULL,
      message TEXT NOT NULL,
      raw_message TEXT NOT NULL,
      extracted_ips TEXT NOT NULL,
      matched_rule_id TEXT,
      matched_rule_name TEXT,
      alert_severity TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_syslog_received_ms ON syslog_events(received_at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_syslog_severity ON syslog_events(severity);
    CREATE INDEX IF NOT EXISTS idx_syslog_facility ON syslog_events(facility_name);
    CREATE INDEX IF NOT EXISTS idx_syslog_hostname ON syslog_events(hostname);
    CREATE INDEX IF NOT EXISTS idx_syslog_alert ON syslog_events(alert_severity);

    CREATE TABLE IF NOT EXISTS syslog_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      pattern TEXT NOT NULL,
      is_regex INTEGER NOT NULL DEFAULT 1,
      min_severity INTEGER NOT NULL DEFAULT 7,
      facility_filter TEXT NOT NULL DEFAULT '',
      alert_severity TEXT NOT NULL DEFAULT 'High',
      category TEXT NOT NULL DEFAULT 'SIEM Correlation',
      threshold_count INTEGER NOT NULL DEFAULT 1,
      window_seconds INTEGER NOT NULL DEFAULT 60,
      cooldown_seconds INTEGER NOT NULL DEFAULT 30,
      group_by TEXT NOT NULL DEFAULT 'extracted_ip',
      escalate_to_threat_history INTEGER NOT NULL DEFAULT 1,
      enabled INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      last_triggered_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS syslog_alerts (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      rule_name TEXT NOT NULL,
      category TEXT NOT NULL,
      alert_severity TEXT NOT NULL,
      group_by TEXT NOT NULL,
      group_key TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      hostname TEXT NOT NULL,
      app_name TEXT NOT NULL,
      match_count INTEGER NOT NULL,
      threshold_count INTEGER NOT NULL,
      window_seconds INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      acknowledged_at TEXT,
      summary TEXT NOT NULL,
      sample_message TEXT NOT NULL,
      event_ids TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_syslog_alerts_created_ms ON syslog_alerts(created_at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_syslog_alerts_status ON syslog_alerts(status);
    CREATE INDEX IF NOT EXISTS idx_syslog_alerts_severity ON syslog_alerts(alert_severity);

    CREATE TABLE IF NOT EXISTS syslog_correlations (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      playbook_id TEXT NOT NULL,
      playbook_name TEXT NOT NULL,
      mitre_tactic TEXT NOT NULL,
      severity TEXT NOT NULL,
      entity_key TEXT NOT NULL,
      distinct_hosts TEXT NOT NULL,
      distinct_device_types TEXT NOT NULL,
      distinct_ports TEXT NOT NULL,
      event_count INTEGER NOT NULL,
      stage_summary TEXT NOT NULL,
      timeline_json TEXT NOT NULL,
      event_ids TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      updated_at TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_syslog_corr_created_ms ON syslog_correlations(created_at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_syslog_corr_status ON syslog_correlations(status);
    CREATE INDEX IF NOT EXISTS idx_syslog_corr_playbook ON syslog_correlations(playbook_id);

    CREATE TABLE IF NOT EXISTS syslog_custom_parsers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      vendor TEXT NOT NULL,
      device_type TEXT NOT NULL DEFAULT 'firewall',
      syntax TEXT NOT NULL DEFAULT 'grok',
      pattern TEXT NOT NULL,
      match_filter TEXT NOT NULL DEFAULT '',
      default_action TEXT NOT NULL DEFAULT 'deny',
      field_mappings_json TEXT NOT NULL DEFAULT '{}',
      sample_log TEXT NOT NULL DEFAULT '',
      priority INTEGER NOT NULL DEFAULT 100,
      enabled INTEGER NOT NULL DEFAULT 1,
      match_count INTEGER NOT NULL DEFAULT 0,
      last_matched_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_syslog_parsers_priority ON syslog_custom_parsers(priority ASC);

    CREATE TABLE IF NOT EXISTS syslog_collector_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  const existingRuleCols = (db.prepare("PRAGMA table_info(syslog_rules)").all() as Array<{ name: string }>).map(
    (c) => c.name
  );
  if (!existingRuleCols.includes("cooldown_seconds")) {
    db.exec("ALTER TABLE syslog_rules ADD COLUMN cooldown_seconds INTEGER NOT NULL DEFAULT 30");
  }
  if (!existingRuleCols.includes("group_by")) {
    db.exec("ALTER TABLE syslog_rules ADD COLUMN group_by TEXT NOT NULL DEFAULT 'extracted_ip'");
  }

  const existingEventCols = (db.prepare("PRAGMA table_info(syslog_events)").all() as Array<{ name: string }>).map(
    (c) => c.name
  );
  if (!existingEventCols.includes("device_type")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN device_type TEXT NOT NULL DEFAULT 'unknown'");
  }
  if (!existingEventCols.includes("vendor")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN vendor TEXT NOT NULL DEFAULT 'Generic Syslog'");
  }
  if (!existingEventCols.includes("action")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN action TEXT NOT NULL DEFAULT 'other'");
  }
  if (!existingEventCols.includes("src_ip")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN src_ip TEXT");
  }
  if (!existingEventCols.includes("dst_ip")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN dst_ip TEXT");
  }
  if (!existingEventCols.includes("src_port")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN src_port INTEGER");
  }
  if (!existingEventCols.includes("dst_port")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN dst_port INTEGER");
  }
  if (!existingEventCols.includes("net_proto")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN net_proto TEXT");
  }
  if (!existingEventCols.includes("matched_parser_id")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN matched_parser_id TEXT");
  }
  if (!existingEventCols.includes("matched_parser_name")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN matched_parser_name TEXT");
  }
  if (!existingEventCols.includes("parsed_fields_json")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN parsed_fields_json TEXT NOT NULL DEFAULT '{}'");
  }
  if (!existingEventCols.includes("ioc_match_json")) {
    db.exec("ALTER TABLE syslog_events ADD COLUMN ioc_match_json TEXT");
  }

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_syslog_device_type ON syslog_events(device_type);
    CREATE INDEX IF NOT EXISTS idx_syslog_src_ip ON syslog_events(src_ip);
    CREATE INDEX IF NOT EXISTS idx_syslog_action ON syslog_events(action);
  `);

  const insertRule = db.prepare(`
    INSERT OR IGNORE INTO syslog_rules (
      id, name, description, pattern, is_regex, min_severity, facility_filter,
      alert_severity, category, threshold_count, window_seconds, cooldown_seconds, group_by,
      escalate_to_threat_history, enabled, hit_count, last_triggered_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
  `);
  const now = new Date().toISOString();
  const tx = db.transaction(() => {
    for (const r of DEFAULT_DETECTION_RULES) {
      insertRule.run(
        r.id,
        r.name,
        r.description,
        r.pattern,
        r.isRegex ? 1 : 0,
        r.minSeverity,
        r.facilityFilter,
        r.alertSeverity,
        r.category,
        r.thresholdCount,
        r.windowSeconds,
        r.cooldownSeconds,
        r.groupBy,
        r.escalateToThreatHistory ? 1 : 0,
        r.enabled ? 1 : 0,
        now
      );
    }
  });
  tx();

  const insertParser = db.prepare(`
    INSERT OR IGNORE INTO syslog_custom_parsers (
      id, name, description, vendor, device_type, syntax, pattern, match_filter,
      default_action, field_mappings_json, sample_log, priority, enabled,
      match_count, last_matched_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
  `);
  const seedParsersTx = db.transaction(() => {
    for (const p of DEFAULT_CUSTOM_PARSERS) {
      insertParser.run(
        p.id,
        p.name,
        p.description,
        p.vendor,
        p.deviceType,
        p.syntax,
        p.pattern,
        p.matchFilter,
        p.defaultAction,
        JSON.stringify(p.fieldMappings),
        p.sampleLog,
        p.priority,
        p.enabled ? 1 : 0,
        now
      );
    }
  });
  seedParsersTx();

  dbInstance = db;
  compiledCustomParsersCache = null;

  initSyslogResponseAutomation(db, {
    onSilentDeviceDetected: (device) => {
      const nowIso = new Date().toISOString();
      const nowMs = Date.now();
      const alertId = `alert-silent-${nowMs}-${crypto.randomBytes(4).toString("hex")}`;
      const summary = `Monitored ${device.vendor} (${device.deviceType}) "${device.hostname}" (${device.sourceIp}) has stopped sending syslog telemetry for ${Math.max(1, Math.floor(device.silentForSeconds / 60))}m (threshold: ${device.expectedIntervalMinutes}m).`;
      const alertRecord: SyslogAlertRecord = {
        id: alertId,
        createdAt: nowIso,
        createdAtMs: nowMs,
        ruleId: "auto-silent-device",
        ruleName: "Silent Syslog Source Watchdog",
        category: "Silent Device",
        alertSeverity: "High",
        groupBy: "hostname",
        groupKey: device.hostname,
        sourceIp: device.sourceIp,
        hostname: device.hostname,
        appName: "heartbeat-watchdog",
        matchCount: 1,
        thresholdCount: 1,
        windowSeconds: device.expectedIntervalMinutes * 60,
        status: "open",
        acknowledgedAt: null,
        summary,
        sampleMessage: `Last syslog telemetry received at ${device.lastSeenAt} via ${device.protocol}`,
        eventIds: [],
      };
      db.prepare(`
        INSERT INTO syslog_alerts (
          id, created_at, created_at_ms, rule_id, rule_name, category, alert_severity,
          group_by, group_key, source_ip, hostname, app_name, match_count, threshold_count,
          window_seconds, status, acknowledged_at, summary, sample_message, event_ids
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, ?, ?, ?)
      `).run(
        alertRecord.id,
        alertRecord.createdAt,
        alertRecord.createdAtMs,
        alertRecord.ruleId,
        alertRecord.ruleName,
        alertRecord.category,
        alertRecord.alertSeverity,
        alertRecord.groupBy,
        alertRecord.groupKey,
        alertRecord.sourceIp,
        alertRecord.hostname,
        alertRecord.appName,
        alertRecord.matchCount,
        alertRecord.thresholdCount,
        alertRecord.windowSeconds,
        alertRecord.summary,
        alertRecord.sampleMessage,
        JSON.stringify(alertRecord.eventIds)
      );
      syslogEventBus.emit("alert", {
        alert: alertRecord,
        rule: {
          id: "auto-silent-device",
          name: "Silent Syslog Source Watchdog",
          description: "Detects when a monitored firewall, router, or server stops sending syslog logs.",
          pattern: "",
          isRegex: false,
          minSeverity: 7,
          facilityFilter: "all",
          alertSeverity: "High",
          category: "Silent Device",
          thresholdCount: 1,
          windowSeconds: device.expectedIntervalMinutes * 60,
          cooldownSeconds: 1800,
          groupBy: "hostname",
          escalateToThreatHistory: true,
          enabled: true,
          hitCount: 1,
          lastTriggeredAt: nowIso,
          createdAt: nowIso,
        },
        event: {
          id: 0,
          receivedAt: nowIso,
          receivedAtMs: nowMs,
          timestamp: nowIso,
          sourceIp: device.sourceIp,
          sourcePort: 0,
          protocol: (device.protocol as SyslogProtocol) || "UDP",
          rfcVersion: "RAW",
          facility: 5,
          facilityName: "syslog",
          severity: 3,
          severityName: "Error",
          hostname: device.hostname,
          appName: "heartbeat-watchdog",
          procId: "-",
          msgId: "-",
          structuredData: "-",
          message: summary,
          rawMessage: summary,
          extractedIps: [device.sourceIp],
          deviceType: (device.deviceType as SyslogDeviceType) || "unknown",
          vendor: device.vendor,
          action: "alert",
          srcIp: device.sourceIp,
          dstIp: null,
          srcPort: null,
          dstPort: null,
          netProto: null,
          matchedParserId: null,
          matchedParserName: null,
          parsedFields: {},
          matchedRuleId: "auto-silent-device",
          matchedRuleName: "Silent Syslog Source Watchdog",
          alertSeverity: "High",
          iocMatch: null,
        },
        matchCountInWindow: 1,
      });
    },
  });

  return db;
}

function mapRowToEvent(row: any): SyslogEventRecord {
  let extractedIps: string[] = [];
  try {
    extractedIps = JSON.parse(row.extracted_ips || "[]");
  } catch {
    extractedIps = [];
  }
  let parsedFields: Record<string, string> = {};
  try {
    const parsed = JSON.parse(row.parsed_fields_json || "{}");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      parsedFields = parsed;
    }
  } catch {
    parsedFields = {};
  }
  let iocMatch: IocMatchSummary | null = null;
  if (row.ioc_match_json) {
    try {
      const parsedIoc = JSON.parse(row.ioc_match_json);
      if (parsedIoc && typeof parsedIoc === "object" && typeof parsedIoc.indicator === "string") {
        iocMatch = parsedIoc as IocMatchSummary;
      }
    } catch {
      iocMatch = null;
    }
  }
  return {
    id: row.id,
    receivedAt: row.received_at,
    receivedAtMs: row.received_at_ms,
    timestamp: row.timestamp,
    sourceIp: row.source_ip,
    sourcePort: row.source_port,
    protocol: row.protocol as SyslogProtocol,
    rfcVersion: row.rfc_version as "RFC5424" | "RFC3164" | "RAW",
    facility: row.facility,
    facilityName: row.facility_name,
    severity: row.severity,
    severityName: row.severity_name,
    hostname: row.hostname,
    appName: row.app_name,
    procId: row.proc_id,
    msgId: row.msg_id,
    structuredData: row.structured_data,
    message: row.message,
    rawMessage: row.raw_message,
    extractedIps,
    deviceType: (row.device_type as SyslogDeviceType) || "unknown",
    vendor: row.vendor || "Generic Syslog",
    action: (row.action as NormalizedSecurityAction) || "other",
    srcIp: row.src_ip ?? null,
    dstIp: row.dst_ip ?? null,
    srcPort: typeof row.src_port === "number" ? row.src_port : null,
    dstPort: typeof row.dst_port === "number" ? row.dst_port : null,
    netProto: row.net_proto ?? null,
    matchedParserId: row.matched_parser_id ?? null,
    matchedParserName: row.matched_parser_name ?? null,
    parsedFields,
    matchedRuleId: row.matched_rule_id ?? null,
    matchedRuleName: row.matched_rule_name ?? null,
    alertSeverity: (row.alert_severity as SiemAlertSeverity) ?? null,
    iocMatch,
  };
}

function mapRowToCustomParser(row: any): SyslogCustomParser {
  let fieldMappings: CustomParserFieldMappings = {};
  try {
    fieldMappings = sanitizeFieldMappings(JSON.parse(row.field_mappings_json || "{}"));
  } catch {
    fieldMappings = {};
  }
  return {
    id: String(row.id),
    name: String(row.name),
    description: String(row.description || ""),
    vendor: String(row.vendor || "Custom Appliance"),
    deviceType: VALID_DEVICE_TYPES.includes(row.device_type) ? (row.device_type as SyslogDeviceType) : "firewall",
    syntax: row.syntax === "regex" ? "regex" : "grok",
    pattern: String(row.pattern || ""),
    matchFilter: String(row.match_filter || ""),
    defaultAction: VALID_ACTIONS.includes(row.default_action)
      ? (row.default_action as NormalizedSecurityAction)
      : "deny",
    fieldMappings,
    sampleLog: String(row.sample_log || ""),
    priority: Number.isFinite(Number(row.priority)) ? Number(row.priority) : 100,
    enabled: Boolean(row.enabled),
    matchCount: Number(row.match_count) || 0,
    lastMatchedAt: row.last_matched_at ?? null,
    createdAt: String(row.created_at || new Date().toISOString()),
  };
}

function getCompiledCustomParsers(): CompiledCustomParser[] {
  if (compiledCustomParsersCache) return compiledCustomParsersCache;
  const parsers = listCustomParsers();
  compiledCustomParsersCache = compileCustomParserList(parsers);
  return compiledCustomParsersCache;
}

function invalidateCustomParsersCache(): void {
  compiledCustomParsersCache = null;
}

function mapRowToCorrelation(row: any): SyslogCorrelationRecord {
  const safeParse = <T,>(raw: string | null | undefined, fallback: T): T => {
    try {
      return JSON.parse(raw || "null") ?? fallback;
    } catch {
      return fallback;
    }
  };
  return {
    id: row.id,
    createdAt: row.created_at,
    createdAtMs: row.created_at_ms,
    playbookId: row.playbook_id,
    playbookName: row.playbook_name,
    mitreTactic: row.mitre_tactic,
    severity: (row.severity as SiemAlertSeverity) || "High",
    entityKey: row.entity_key,
    distinctHosts: safeParse<string[]>(row.distinct_hosts, []),
    distinctDeviceTypes: safeParse<SyslogDeviceType[]>(row.distinct_device_types, []),
    distinctPorts: safeParse<number[]>(row.distinct_ports, []),
    eventCount: Number(row.event_count) || 0,
    stageSummary: row.stage_summary || "",
    timeline: safeParse<CorrelationTimelineEntry[]>(row.timeline_json, []),
    eventIds: safeParse<number[]>(row.event_ids, []),
    status: (row.status as SyslogCorrelationStatus) || "open",
    updatedAt: row.updated_at ?? null,
  };
}

function mapRowToRule(row: any): SyslogDetectionRule {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    pattern: row.pattern,
    isRegex: Boolean(row.is_regex),
    minSeverity: row.min_severity,
    facilityFilter: row.facility_filter || "",
    alertSeverity: row.alert_severity as SiemAlertSeverity,
    category: row.category,
    thresholdCount: row.threshold_count,
    windowSeconds: row.window_seconds,
    cooldownSeconds: Number.isFinite(Number(row.cooldown_seconds)) ? Number(row.cooldown_seconds) : 30,
    groupBy: normalizeGroupBy(row.group_by, "extracted_ip"),
    escalateToThreatHistory: Boolean(row.escalate_to_threat_history),
    enabled: Boolean(row.enabled),
    hitCount: row.hit_count,
    lastTriggeredAt: row.last_triggered_at ?? null,
    createdAt: row.created_at,
  };
}

function mapRowToAlert(row: any): SyslogAlertRecord {
  let eventIds: number[] = [];
  try {
    eventIds = JSON.parse(row.event_ids || "[]");
  } catch {
    eventIds = [];
  }
  return {
    id: row.id,
    createdAt: row.created_at,
    createdAtMs: row.created_at_ms,
    ruleId: row.rule_id,
    ruleName: row.rule_name,
    category: row.category,
    alertSeverity: row.alert_severity as SiemAlertSeverity,
    groupBy: normalizeGroupBy(row.group_by, "extracted_ip"),
    groupKey: row.group_key,
    sourceIp: row.source_ip,
    hostname: row.hostname,
    appName: row.app_name,
    matchCount: row.match_count,
    thresholdCount: row.threshold_count,
    windowSeconds: row.window_seconds,
    status: (row.status as SyslogAlertStatus) || "open",
    acknowledgedAt: row.acknowledged_at ?? null,
    summary: row.summary,
    sampleMessage: row.sample_message,
    eventIds,
  };
}

export function parseSyslogMessage(
  rawInput: string,
  sourceIp: string,
  sourcePort: number,
  protocol: SyslogProtocol
): Omit<SyslogEventRecord, "id" | "matchedRuleId" | "matchedRuleName" | "alertSeverity" | "iocMatch"> {
  const nowMs = Date.now();
  const receivedAt = new Date(nowMs).toISOString();
  const cleanSourceIp = normalizeRemoteIp(sourceIp);
  const cleanedRaw = sanitizeControlChars(rawInput, MAX_MESSAGE_BYTES);

  let working = cleanedRaw;
  const octetPrefix = working.match(/^(\d{1,6})\s+(<\d{1,3}>.*)$/);
  if (octetPrefix) {
    working = octetPrefix[2];
  }

  let facility = 1;
  let severity = 6;
  let body = working;

  const priMatch = working.match(/^<(\d{1,3})>(.*)$/);
  if (priMatch) {
    const pri = Number(priMatch[1]);
    if (Number.isInteger(pri) && pri >= 0 && pri <= 191) {
      facility = Math.floor(pri / 8);
      severity = pri % 8;
      body = priMatch[2];
    }
  }

  let rfcVersion: "RFC5424" | "RFC3164" | "RAW" = "RAW";
  let timestamp = receivedAt;
  let hostname = cleanSourceIp;
  let appName = "unknown";
  let procId = "-";
  let msgId = "-";
  let structuredData = "-";
  let message = body.trim();

  const rfc5424Match = body.match(
    /^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(-|(?:\[[^\]]*\])+)\s*(.*)$/
  );
  if (rfc5424Match && rfc5424Match[1] === "1") {
    rfcVersion = "RFC5424";
    const tsToken = rfc5424Match[2];
    if (tsToken !== "-") {
      const parsedDate = Date.parse(tsToken);
      timestamp = Number.isNaN(parsedDate) ? receivedAt : new Date(parsedDate).toISOString();
    }
    hostname = rfc5424Match[3] !== "-" ? rfc5424Match[3] : cleanSourceIp;
    appName = rfc5424Match[4] !== "-" ? rfc5424Match[4] : "syslog";
    procId = rfc5424Match[5] || "-";
    msgId = rfc5424Match[6] || "-";
    structuredData = rfc5424Match[7] || "-";
    message = (rfc5424Match[8] || "").replace(/^\uFEFF/, "").trim();
  } else {
    const rfc3164Match = body.match(
      /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[([^\]]+)\])?:\s*(.*)$/
    );
    if (rfc3164Match) {
      rfcVersion = "RFC3164";
      const year = new Date(nowMs).getUTCFullYear();
      const parsedDate = Date.parse(`${rfc3164Match[1]} ${year} UTC`);
      timestamp = Number.isNaN(parsedDate) ? receivedAt : new Date(parsedDate).toISOString();
      hostname = rfc3164Match[2] || cleanSourceIp;
      appName = rfc3164Match[3] || "syslog";
      procId = rfc3164Match[4] || "-";
      message = (rfc3164Match[5] || "").trim();
    } else {
      const isoPrefixMatch = body.match(
        /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:\[]+)(?:\[([^\]]+)\])?:\s*(.*)$/
      );
      if (isoPrefixMatch) {
        rfcVersion = "RFC3164";
        const parsedDate = Date.parse(isoPrefixMatch[1]);
        timestamp = Number.isNaN(parsedDate) ? receivedAt : new Date(parsedDate).toISOString();
        hostname = isoPrefixMatch[2] || cleanSourceIp;
        appName = isoPrefixMatch[3] || "syslog";
        procId = isoPrefixMatch[4] || "-";
        message = (isoPrefixMatch[5] || "").trim();
      }
    }
  }

  // Vendor-specific hostname/app enrichment for raw appliance packets (e.g., FortiGate key=value)
  if (rfcVersion === "RAW") {
    const devnameMatch = message.match(/\bdevname="?([a-zA-Z0-9._-]+)"?/i);
    if (devnameMatch && hostname === cleanSourceIp) {
      hostname = devnameMatch[1];
      if (appName === "unknown") appName = "fortigate";
    }
  }

  const facilityName = SYSLOG_FACILITIES[facility] ?? `facility${facility}`;
  const severityName = SYSLOG_SEVERITIES[severity] ?? "Informational";
  const finalMessage = message || cleanedRaw;
  let extractedIps = extractIpv4Addresses(`${finalMessage} ${hostname} ${cleanSourceIp}`);

  const customMatch = evaluateCustomParsers(getCompiledCustomParsers(), finalMessage, cleanedRaw);
  let finalHostname = hostname.slice(0, 128);
  let finalAppName = appName.slice(0, 96);
  let normalized: NormalizedDeviceTelemetry;
  let matchedParserId: string | null = null;
  let matchedParserName: string | null = null;
  let parsedFields: Record<string, string> = {};

  if (customMatch) {
    matchedParserId = customMatch.parserId;
    matchedParserName = customMatch.parserName;
    parsedFields = customMatch.parsedFields;
    if (customMatch.hostnameOverride) finalHostname = customMatch.hostnameOverride;
    if (customMatch.appNameOverride) finalAppName = customMatch.appNameOverride;

    const builtinFallback = normalizeDeviceTelemetry({
      hostname: finalHostname,
      appName: finalAppName,
      message: finalMessage,
      rawMessage: cleanedRaw,
      extractedIps,
    });

    normalized = {
      deviceType: customMatch.telemetry.deviceType,
      vendor: customMatch.telemetry.vendor,
      action: customMatch.telemetry.action,
      srcIp: customMatch.telemetry.srcIp ?? builtinFallback.srcIp,
      dstIp: customMatch.telemetry.dstIp ?? builtinFallback.dstIp,
      srcPort: customMatch.telemetry.srcPort ?? builtinFallback.srcPort,
      dstPort: customMatch.telemetry.dstPort ?? builtinFallback.dstPort,
      netProto: customMatch.telemetry.netProto ?? builtinFallback.netProto,
    };

    const ipSet = new Set(extractedIps);
    if (normalized.srcIp) ipSet.add(normalized.srcIp);
    if (normalized.dstIp) ipSet.add(normalized.dstIp);
    extractedIps = Array.from(ipSet).slice(0, 10);
  } else {
    normalized = normalizeDeviceTelemetry({
      hostname: finalHostname,
      appName: finalAppName,
      message: finalMessage,
      rawMessage: cleanedRaw,
      extractedIps,
    });
  }

  return {
    receivedAt,
    receivedAtMs: nowMs,
    timestamp,
    sourceIp: cleanSourceIp,
    sourcePort,
    protocol,
    rfcVersion,
    facility,
    facilityName,
    severity,
    severityName,
    hostname: finalHostname,
    appName: finalAppName,
    procId: procId.slice(0, 32),
    msgId: msgId.slice(0, 64),
    structuredData: structuredData.slice(0, 512),
    message: finalMessage,
    rawMessage: cleanedRaw,
    extractedIps,
    deviceType: normalized.deviceType,
    vendor: normalized.vendor,
    action: normalized.action,
    srcIp: normalized.srcIp,
    dstIp: normalized.dstIp,
    srcPort: normalized.srcPort,
    dstPort: normalized.dstPort,
    netProto: normalized.netProto,
    matchedParserId,
    matchedParserName,
    parsedFields,
  };
}

function resolveGroupKey(
  rule: SyslogDetectionRule,
  event: Pick<SyslogEventRecord, "extractedIps" | "sourceIp" | "hostname">
): string {
  if (rule.groupBy === "global") return "global";
  if (rule.groupBy === "hostname") return event.hostname || event.sourceIp;
  if (rule.groupBy === "source_ip") return event.sourceIp;
  const nonLoopback = event.extractedIps.find((ip) => ip !== "127.0.0.1" && ip !== "0.0.0.0");
  return nonLoopback || event.sourceIp || event.hostname;
}

function pruneStaleWindowBuckets(nowMs: number): void {
  for (const [key, bucket] of ruleWindowMap.entries()) {
    const windowMs = Math.max(1, bucket.windowSeconds) * 1000;
    bucket.entries = bucket.entries.filter((e) => nowMs - e.ts <= windowMs);
    if (bucket.entries.length === 0) {
      ruleWindowMap.delete(key);
    }
  }
  if (ruleWindowMap.size > MAX_WINDOW_BUCKETS) {
    const excess = ruleWindowMap.size - MAX_WINDOW_BUCKETS;
    const keys = ruleWindowMap.keys();
    for (let i = 0; i < excess; i++) {
      const next = keys.next();
      if (next.done) break;
      ruleWindowMap.delete(next.value);
    }
  }
  if (ruleCooldownMap.size > MAX_WINDOW_BUCKETS) {
    for (const [key, ts] of ruleCooldownMap.entries()) {
      if (nowMs - ts > 3600000) ruleCooldownMap.delete(key);
    }
  }
}

interface TriggeredRuleMatch {
  rule: SyslogDetectionRule;
  groupKey: string;
  matchCountInWindow: number;
  correlatedEventIds: number[];
}

function evaluateRulesForEvent(
  event: SyslogEventRecord
): { triggered: TriggeredRuleMatch[]; progressUpdates: ThresholdProgressRecord[] } {
  const allEnabled = listSyslogRules().filter((r) => r.enabled);
  const sortedRules = [...allEnabled].sort((a, b) => {
    const aCatchAll = a.pattern.trim() === ".*" ? 1 : 0;
    const bCatchAll = b.pattern.trim() === ".*" ? 1 : 0;
    if (aCatchAll !== bCatchAll) return aCatchAll - bCatchAll;
    const sevDiff = severityRank(b.alertSeverity) - severityRank(a.alertSeverity);
    if (sevDiff !== 0) return sevDiff;
    return a.name.localeCompare(b.name);
  });

  const haystack = `${event.appName} ${event.hostname} ${event.msgId} ${event.structuredData} ${event.message}`;
  const nowMs = event.receivedAtMs;
  pruneStaleWindowBuckets(nowMs);

  const triggered: TriggeredRuleMatch[] = [];
  const progressUpdates: ThresholdProgressRecord[] = [];
  let matchedSpecificRule = false;

  for (const rule of sortedRules) {
    const isCatchAll = rule.pattern.trim() === ".*";
    if (isCatchAll && matchedSpecificRule) continue;

    if (event.severity > rule.minSeverity) continue;
    if (rule.facilityFilter && rule.facilityFilter.toLowerCase() !== event.facilityName.toLowerCase()) {
      continue;
    }

    let matched = false;
    if (rule.isRegex) {
      const check = validateRulePattern(rule.pattern, true);
      if (!check.valid) continue;
      try {
        matched = new RegExp(rule.pattern, "i").test(haystack);
      } catch {
        matched = false;
      }
    } else {
      matched = haystack.toLowerCase().includes(rule.pattern.toLowerCase());
    }

    if (!matched) continue;
    if (!isCatchAll) matchedSpecificRule = true;

    const groupKey = resolveGroupKey(rule, event);
    const bucketKey = `${rule.id}::${groupKey}`;
    const windowMs = Math.max(1, rule.windowSeconds) * 1000;
    const threshold = Math.max(1, rule.thresholdCount);

    const existing = ruleWindowMap.get(bucketKey);
    const freshEntries = existing
      ? existing.entries.filter((e) => nowMs - e.ts <= windowMs)
      : [];
    freshEntries.push({ ts: nowMs, eventId: event.id });

    const bucket: SlidingWindowBucket = {
      ruleId: rule.id,
      ruleName: rule.name,
      category: rule.category,
      alertSeverity: rule.alertSeverity,
      groupBy: rule.groupBy,
      groupKey,
      thresholdCount: threshold,
      windowSeconds: rule.windowSeconds,
      sampleHostname: event.hostname,
      entries: freshEntries,
    };

    if (freshEntries.length >= threshold) {
      const cooldownMs = Math.max(0, rule.cooldownSeconds) * 1000;
      const lastFiredAt = ruleCooldownMap.get(bucketKey) || 0;
      const inCooldown = cooldownMs > 0 && nowMs - lastFiredAt < cooldownMs;

      ruleWindowMap.delete(bucketKey);

      if (!inCooldown) {
        ruleCooldownMap.set(bucketKey, nowMs);
        triggered.push({
          rule,
          groupKey,
          matchCountInWindow: freshEntries.length,
          correlatedEventIds: freshEntries.map((e) => e.eventId).slice(-50),
        });
      }
    } else {
      ruleWindowMap.set(bucketKey, bucket);
      const oldestTs = freshEntries[0]?.ts ?? nowMs;
      const remainingSeconds = Math.max(1, Math.ceil((windowMs - (nowMs - oldestTs)) / 1000));
      progressUpdates.push({
        key: bucketKey,
        ruleId: rule.id,
        ruleName: rule.name,
        category: rule.category,
        alertSeverity: rule.alertSeverity,
        groupBy: rule.groupBy,
        groupKey,
        currentCount: freshEntries.length,
        thresholdCount: threshold,
        windowSeconds: rule.windowSeconds,
        remainingSeconds,
        lastEventAt: event.receivedAt,
        sampleHostname: event.hostname,
      });
    }
  }

  return { triggered, progressUpdates };
}

export function getActiveThresholdTrackers(): ThresholdProgressRecord[] {
  const nowMs = Date.now();
  pruneStaleWindowBuckets(nowMs);
  const result: ThresholdProgressRecord[] = [];
  for (const [key, bucket] of ruleWindowMap.entries()) {
    if (bucket.entries.length === 0) continue;
    const windowMs = Math.max(1, bucket.windowSeconds) * 1000;
    const oldestTs = bucket.entries[0].ts;
    const latestTs = bucket.entries[bucket.entries.length - 1].ts;
    const remainingSeconds = Math.max(1, Math.ceil((windowMs - (nowMs - oldestTs)) / 1000));
    result.push({
      key,
      ruleId: bucket.ruleId,
      ruleName: bucket.ruleName,
      category: bucket.category,
      alertSeverity: bucket.alertSeverity,
      groupBy: bucket.groupBy,
      groupKey: bucket.groupKey,
      currentCount: bucket.entries.length,
      thresholdCount: bucket.thresholdCount,
      windowSeconds: bucket.windowSeconds,
      remainingSeconds,
      lastEventAt: new Date(latestTs).toISOString(),
      sampleHostname: bucket.sampleHostname,
    });
  }
  return result.sort((a, b) => b.currentCount / b.thresholdCount - a.currentCount / a.thresholdCount);
}

function toTimelineEntry(row: any, stageLabel: string): CorrelationTimelineEntry {
  return {
    eventId: Number(row.id),
    receivedAt: String(row.received_at),
    hostname: String(row.hostname || "unknown"),
    vendor: String(row.vendor || "Generic Syslog"),
    deviceType: (row.device_type as SyslogDeviceType) || "unknown",
    appName: String(row.app_name || "syslog"),
    action: (row.action as NormalizedSecurityAction) || "other",
    srcIp: row.src_ip ?? null,
    dstIp: row.dst_ip ?? null,
    dstPort: typeof row.dst_port === "number" ? row.dst_port : null,
    stageLabel,
    message: String(row.message || "").slice(0, 260),
  };
}

function persistCorrelationIfNotCooling(params: {
  playbook: CorrelationPlaybookDef;
  entityKey: string;
  stageSummary: string;
  timeline: CorrelationTimelineEntry[];
  nowMs: number;
}): SyslogCorrelationRecord | null {
  const { playbook, entityKey, stageSummary, timeline, nowMs } = params;
  const cooldownKey = `${playbook.id}::${entityKey}`;
  const lastFired = correlationCooldownMap.get(cooldownKey) || 0;
  if (nowMs - lastFired < playbook.cooldownSeconds * 1000) {
    return null;
  }

  correlationCooldownMap.set(cooldownKey, nowMs);
  if (correlationCooldownMap.size > 2000) {
    const cutoff = nowMs - 15 * 60 * 1000;
    for (const [k, ts] of correlationCooldownMap.entries()) {
      if (ts < cutoff) correlationCooldownMap.delete(k);
    }
  }

  const distinctHosts = Array.from(new Set(timeline.map((t) => t.hostname).filter(Boolean)));
  const distinctDeviceTypes = Array.from(new Set(timeline.map((t) => t.deviceType)));
  const distinctPorts = Array.from(
    new Set(timeline.map((t) => t.dstPort).filter((p): p is number => typeof p === "number" && p > 0))
  ).sort((a, b) => a - b);
  const eventIds = Array.from(new Set(timeline.map((t) => t.eventId)));
  const id = `corr-${nowMs}-${crypto.randomBytes(4).toString("hex")}`;
  const createdAt = new Date(nowMs).toISOString();

  const record: SyslogCorrelationRecord = {
    id,
    createdAt,
    createdAtMs: nowMs,
    playbookId: playbook.id,
    playbookName: playbook.name,
    mitreTactic: playbook.mitreTactic,
    severity: playbook.severity,
    entityKey,
    distinctHosts,
    distinctDeviceTypes,
    distinctPorts,
    eventCount: timeline.length,
    stageSummary,
    timeline: timeline.slice(-16),
    eventIds: eventIds.slice(-30),
    status: "open",
    updatedAt: null,
  };

  const db = getDb();
  db.prepare(`
    INSERT INTO syslog_correlations (
      id, created_at, created_at_ms, playbook_id, playbook_name, mitre_tactic,
      severity, entity_key, distinct_hosts, distinct_device_types, distinct_ports,
      event_count, stage_summary, timeline_json, event_ids, status, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL)
  `).run(
    record.id,
    record.createdAt,
    record.createdAtMs,
    record.playbookId,
    record.playbookName,
    record.mitreTactic,
    record.severity,
    record.entityKey,
    JSON.stringify(record.distinctHosts),
    JSON.stringify(record.distinctDeviceTypes),
    JSON.stringify(record.distinctPorts),
    record.eventCount,
    record.stageSummary,
    JSON.stringify(record.timeline),
    JSON.stringify(record.eventIds)
  );

  syslogEventBus.emit("correlation", record);
  if (correlationCallback) {
    try {
      correlationCallback(record);
    } catch (err) {
      console.error("[Syslog SIEM] Correlation callback error:", err);
    }
  }

  return record;
}

function evaluateCrossSourceCorrelations(record: SyslogEventRecord): SyslogCorrelationRecord[] {
  const db = getDb();
  const nowMs = record.receivedAtMs;
  const triggered: SyslogCorrelationRecord[] = [];
  const srcIp =
    record.srcIp && record.srcIp !== "127.0.0.1" && record.srcIp !== "0.0.0.0" ? record.srcIp : null;

  const isPerimeterDevice =
    record.deviceType === "firewall" ||
    record.deviceType === "router" ||
    record.deviceType === "switch" ||
    record.deviceType === "ids_waf";
  const isDenyOrAlert =
    record.action === "deny" ||
    record.action === "drop" ||
    record.action === "block" ||
    record.action === "alert";

  const playbookMap = new Map(CORRELATION_PLAYBOOKS.map((p) => [p.id, p]));

  // Playbook 1: Perimeter Firewall/Router Deny -> Internal Host Auth Failure (same source IP across 2+ hosts)
  if (srcIp && (record.action === "auth_fail" || (isPerimeterDevice && isDenyOrAlert))) {
    const pb = playbookMap.get("corr-fw-to-auth")!;
    const cutoff = nowMs - pb.windowSeconds * 1000;
    const rows = db
      .prepare(
        `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
         FROM syslog_events
         WHERE src_ip = ? AND received_at_ms >= ?
         ORDER BY received_at_ms ASC LIMIT 80`
      )
      .all(srcIp, cutoff) as any[];

    const fwRows = rows.filter(
      (r) =>
        ["firewall", "router", "ids_waf"].includes(r.device_type) &&
        ["deny", "drop", "block", "alert"].includes(r.action)
    );
    const authRows = rows.filter((r) => r.action === "auth_fail");
    const distinctHosts = new Set([...fwRows, ...authRows].map((r) => r.hostname));

    if (fwRows.length >= 1 && authRows.length >= 1 && distinctHosts.size >= 2) {
      const timeline = [
        ...fwRows.slice(-6).map((r) => toTimelineEntry(r, "Stage 1: Perimeter Block/Alert")),
        ...authRows.slice(-6).map((r) => toTimelineEntry(r, "Stage 2: Internal Auth Attack")),
      ].sort((a, b) => a.eventId - b.eventId);

      const corr = persistCorrelationIfNotCooling({
        playbook: pb,
        entityKey: srcIp,
        stageSummary: `Source IP ${srcIp} triggered ${fwRows.length} perimeter block(s) across ${
          Array.from(new Set(fwRows.map((r) => r.vendor))).join(", ")
        } followed by ${authRows.length} authentication failure(s) on ${
          Array.from(new Set(authRows.map((r) => r.hostname))).join(", ")
        }.`,
        timeline,
        nowMs,
      });
      if (corr) triggered.push(corr);
    }
  }

  // Playbook 2: External Perimeter Attack / Auth Attack -> Internal Privilege Escalation
  if (record.action === "privesc" || (isPerimeterDevice && isDenyOrAlert)) {
    const pb = playbookMap.get("corr-perimeter-to-privesc")!;
    const cutoff = nowMs - pb.windowSeconds * 1000;
    const entityKey = srcIp || record.hostname;
    const rows = srcIp
      ? (db
          .prepare(
            `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
             FROM syslog_events
             WHERE src_ip = ? AND received_at_ms >= ?
             ORDER BY received_at_ms ASC LIMIT 80`
          )
          .all(srcIp, cutoff) as any[])
      : (db
          .prepare(
            `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
             FROM syslog_events
             WHERE hostname = ? AND received_at_ms >= ?
             ORDER BY received_at_ms ASC LIMIT 80`
          )
          .all(record.hostname, cutoff) as any[]);

    const initialRows = rows.filter(
      (r) =>
        (["firewall", "router", "ids_waf"].includes(r.device_type) &&
          ["deny", "drop", "block", "alert"].includes(r.action)) ||
        r.action === "auth_fail"
    );
    const privescRows = rows.filter((r) => r.action === "privesc");

    if (initialRows.length >= 1 && privescRows.length >= 1) {
      const timeline = [
        ...initialRows.slice(-6).map((r) => toTimelineEntry(r, "Stage 1: Perimeter / Initial Access")),
        ...privescRows.slice(-6).map((r) => toTimelineEntry(r, "Stage 2: Privilege Escalation")),
      ].sort((a, b) => a.eventId - b.eventId);

      const corr = persistCorrelationIfNotCooling({
        playbook: pb,
        entityKey,
        stageSummary: `Entity ${entityKey} linked across ${initialRows.length} perimeter/auth event(s) and ${privescRows.length} privilege escalation event(s) on ${
          Array.from(new Set(privescRows.map((r) => r.hostname))).join(", ")
        }.`,
        timeline,
        nowMs,
      });
      if (corr) triggered.push(corr);
    }
  }

  // Playbook 3: Cross-Appliance Lateral Sweep (2+ distinct firewalls / routers / gateways)
  if (srcIp && isPerimeterDevice && isDenyOrAlert) {
    const pb = playbookMap.get("corr-multi-device-sweep")!;
    const cutoff = nowMs - pb.windowSeconds * 1000;
    const rows = db
      .prepare(
        `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
         FROM syslog_events
         WHERE src_ip = ?
           AND received_at_ms >= ?
           AND device_type IN ('firewall', 'router', 'switch', 'ids_waf')
           AND action IN ('deny', 'drop', 'block', 'alert')
         ORDER BY received_at_ms ASC LIMIT 80`
      )
      .all(srcIp, cutoff) as any[];

    const distinctAppliances = Array.from(new Set(rows.map((r) => r.hostname)));
    if (distinctAppliances.length >= 2) {
      const timeline = rows.slice(-12).map((r) => toTimelineEntry(r, `Blocked by ${r.vendor}`));
      const corr = persistCorrelationIfNotCooling({
        playbook: pb,
        entityKey: srcIp,
        stageSummary: `Source IP ${srcIp} probed and was blocked across ${distinctAppliances.length} distinct network appliances (${distinctAppliances.join(", ")}) within ${pb.windowSeconds}s.`,
        timeline,
        nowMs,
      });
      if (corr) triggered.push(corr);
    }
  }

  // Playbook 4: Network Device Auth Failure -> Router / Firewall Config Change
  if (
    ["router", "firewall", "switch"].includes(record.deviceType) &&
    (record.action === "config_change" || record.action === "auth_fail")
  ) {
    const pb = playbookMap.get("corr-auth-to-netconfig")!;
    const cutoff = nowMs - pb.windowSeconds * 1000;
    const rows = db
      .prepare(
        `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
         FROM syslog_events
         WHERE hostname = ?
           AND received_at_ms >= ?
           AND action IN ('auth_fail', 'config_change')
         ORDER BY received_at_ms ASC LIMIT 50`
      )
      .all(record.hostname, cutoff) as any[];

    const authRows = rows.filter((r) => r.action === "auth_fail");
    const cfgRows = rows.filter((r) => r.action === "config_change");

    if (authRows.length >= 1 && cfgRows.length >= 1) {
      const timeline = [
        ...authRows.slice(-5).map((r) => toTimelineEntry(r, "Stage 1: Admin Auth Failure")),
        ...cfgRows.slice(-5).map((r) => toTimelineEntry(r, "Stage 2: Device Config Modified")),
      ].sort((a, b) => a.eventId - b.eventId);

      const corr = persistCorrelationIfNotCooling({
        playbook: pb,
        entityKey: record.hostname,
        stageSummary: `${record.vendor} appliance "${record.hostname}" recorded ${authRows.length} failed login(s) followed by ${cfgRows.length} configuration/ACL modification event(s).`,
        timeline,
        nowMs,
      });
      if (corr) triggered.push(corr);
    }
  }

  // Playbook 5: Perimeter Multi-Port Enumeration Scan (4+ distinct destination ports)
  if (
    srcIp &&
    ["firewall", "router", "ids_waf"].includes(record.deviceType) &&
    ["deny", "drop", "block"].includes(record.action) &&
    record.dstPort !== null
  ) {
    const pb = playbookMap.get("corr-port-sweep")!;
    const cutoff = nowMs - pb.windowSeconds * 1000;
    const rows = db
      .prepare(
        `SELECT id, received_at, hostname, vendor, device_type, app_name, action, src_ip, dst_ip, dst_port, message
         FROM syslog_events
         WHERE src_ip = ?
           AND received_at_ms >= ?
           AND device_type IN ('firewall', 'router', 'ids_waf')
           AND action IN ('deny', 'drop', 'block')
           AND dst_port IS NOT NULL
         ORDER BY received_at_ms ASC LIMIT 100`
      )
      .all(srcIp, cutoff) as any[];

    const distinctPorts = Array.from(
      new Set(rows.map((r) => Number(r.dst_port)).filter((p) => Number.isInteger(p) && p > 0))
    ).sort((a, b) => a - b);

    if (distinctPorts.length >= 4) {
      const seenPort = new Set<number>();
      const sampleRows = rows.filter((r) => {
        const p = Number(r.dst_port);
        if (seenPort.has(p)) return false;
        seenPort.add(p);
        return true;
      });
      const timeline = sampleRows
        .slice(-12)
        .map((r) => toTimelineEntry(r, `Port ${r.dst_port}/${r.net_proto || "TCP"} Drop`));

      const corr = persistCorrelationIfNotCooling({
        playbook: pb,
        entityKey: srcIp,
        stageSummary: `Source IP ${srcIp} probed ${distinctPorts.length} distinct destination ports (${distinctPorts
          .slice(0, 8)
          .join(", ")}) blocked at the network perimeter within ${pb.windowSeconds}s.`,
        timeline,
        nowMs,
      });
      if (corr) triggered.push(corr);
    }
  }

  return triggered;
}

let ingestInsertCounter = 0;

export function ingestRawSyslog(
  rawMessage: string,
  sourceIp: string,
  sourcePort: number,
  protocol: SyslogProtocol
): {
  event: SyslogEventRecord;
  alertTriggered: boolean;
  triggeredAlerts: SyslogAlertRecord[];
  triggeredCorrelations: SyslogCorrelationRecord[];
} {
  const trimmed = rawMessage.trim();
  const parsed = parseSyslogMessage(trimmed || "<14>empty-syslog-packet", sourceIp, sourcePort, protocol);

  const db = getDb();
  const iocMatch = matchIpsAgainstIocDatabase([parsed.srcIp, parsed.dstIp, parsed.sourceIp, ...parsed.extractedIps]);

  const insertEventStmt = db.prepare(`
    INSERT INTO syslog_events (
      received_at, received_at_ms, timestamp, source_ip, source_port, protocol,
      rfc_version, facility, facility_name, severity, severity_name, hostname,
      app_name, proc_id, msg_id, structured_data, message, raw_message,
      extracted_ips, device_type, vendor, action, src_ip, dst_ip, src_port, dst_port, net_proto,
      matched_parser_id, matched_parser_name, parsed_fields_json, ioc_match_json,
      matched_rule_id, matched_rule_name, alert_severity
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
  `);

  const info = insertEventStmt.run(
    parsed.receivedAt,
    parsed.receivedAtMs,
    parsed.timestamp,
    parsed.sourceIp,
    parsed.sourcePort,
    parsed.protocol,
    parsed.rfcVersion,
    parsed.facility,
    parsed.facilityName,
    parsed.severity,
    parsed.severityName,
    parsed.hostname,
    parsed.appName,
    parsed.procId,
    parsed.msgId,
    parsed.structuredData,
    parsed.message,
    parsed.rawMessage,
    JSON.stringify(parsed.extractedIps),
    parsed.deviceType,
    parsed.vendor,
    parsed.action,
    parsed.srcIp,
    parsed.dstIp,
    parsed.srcPort,
    parsed.dstPort,
    parsed.netProto,
    parsed.matchedParserId,
    parsed.matchedParserName,
    JSON.stringify(parsed.parsedFields || {}),
    iocMatch ? JSON.stringify(iocMatch) : null
  );

  recordDeviceHeartbeat({
    hostname: parsed.hostname,
    sourceIp: parsed.sourceIp,
    vendor: parsed.vendor,
    deviceType: parsed.deviceType,
    protocol: parsed.protocol,
    receivedAt: parsed.receivedAt,
    receivedAtMs: parsed.receivedAtMs,
  });

  if (parsed.matchedParserId) {
    db.prepare(`
      UPDATE syslog_custom_parsers
      SET match_count = match_count + 1, last_matched_at = ?
      WHERE id = ?
    `).run(parsed.receivedAt, parsed.matchedParserId);
  }

  const record: SyslogEventRecord = {
    id: Number(info.lastInsertRowid),
    ...parsed,
    matchedRuleId: null,
    matchedRuleName: null,
    alertSeverity: null,
    iocMatch,
  };

  const { triggered, progressUpdates } = evaluateRulesForEvent(record);
  const triggeredAlerts: SyslogAlertRecord[] = [];

  if (triggered.length > 0) {
    const primary = triggered[0];
    record.matchedRuleId = primary.rule.id;
    record.matchedRuleName = primary.rule.name;
    record.alertSeverity = primary.rule.alertSeverity;

    db.prepare(`
      UPDATE syslog_events
      SET matched_rule_id = ?, matched_rule_name = ?, alert_severity = ?
      WHERE id = ?
    `).run(record.matchedRuleId, record.matchedRuleName, record.alertSeverity, record.id);

    const insertAlertStmt = db.prepare(`
      INSERT INTO syslog_alerts (
        id, created_at, created_at_ms, rule_id, rule_name, category, alert_severity,
        group_by, group_key, source_ip, hostname, app_name, match_count, threshold_count,
        window_seconds, status, acknowledged_at, summary, sample_message, event_ids
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, ?, ?, ?)
    `);

    const updateRuleStmt = db.prepare(`
      UPDATE syslog_rules
      SET hit_count = hit_count + 1, last_triggered_at = ?
      WHERE id = ?
    `);

    for (const match of triggered) {
      const alertId = `alert-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
      const triggerSummary =
        match.rule.thresholdCount > 1
          ? `Threshold reached (${match.matchCountInWindow}/${match.rule.thresholdCount} events in ${match.rule.windowSeconds}s) for ${match.rule.groupBy.replace("_", " ")} "${match.groupKey}" on ${record.hostname} (${record.appName})`
          : `Real-time match on ${record.hostname} (${record.appName}) for "${match.groupKey}"`;

      const alertRecord: SyslogAlertRecord = {
        id: alertId,
        createdAt: record.receivedAt,
        createdAtMs: record.receivedAtMs,
        ruleId: match.rule.id,
        ruleName: match.rule.name,
        category: match.rule.category,
        alertSeverity: match.rule.alertSeverity,
        groupBy: match.rule.groupBy,
        groupKey: match.groupKey,
        sourceIp:
          record.extractedIps.find((ip) => ip !== "127.0.0.1" && ip !== "0.0.0.0") || record.sourceIp,
        hostname: record.hostname,
        appName: record.appName,
        matchCount: match.matchCountInWindow,
        thresholdCount: match.rule.thresholdCount,
        windowSeconds: match.rule.windowSeconds,
        status: "open",
        acknowledgedAt: null,
        summary: triggerSummary,
        sampleMessage: record.message.slice(0, 500),
        eventIds: match.correlatedEventIds,
      };

      insertAlertStmt.run(
        alertRecord.id,
        alertRecord.createdAt,
        alertRecord.createdAtMs,
        alertRecord.ruleId,
        alertRecord.ruleName,
        alertRecord.category,
        alertRecord.alertSeverity,
        alertRecord.groupBy,
        alertRecord.groupKey,
        alertRecord.sourceIp,
        alertRecord.hostname,
        alertRecord.appName,
        alertRecord.matchCount,
        alertRecord.thresholdCount,
        alertRecord.windowSeconds,
        alertRecord.summary,
        alertRecord.sampleMessage,
        JSON.stringify(alertRecord.eventIds)
      );

      updateRuleStmt.run(record.receivedAt, match.rule.id);
      triggeredAlerts.push(alertRecord);

      const updatedRule: SyslogDetectionRule = {
        ...match.rule,
        hitCount: match.rule.hitCount + 1,
        lastTriggeredAt: record.receivedAt,
      };

      const alertPayload: SyslogAlertPayload = {
        alert: alertRecord,
        rule: updatedRule,
        event: record,
        matchCountInWindow: match.matchCountInWindow,
      };

      syslogEventBus.emit("alert", alertPayload);

      void dispatchSiemNotification({
        eventType: "alert",
        severity: alertRecord.alertSeverity,
        title: `${alertRecord.ruleName} (${alertRecord.groupKey})`,
        summary: alertRecord.summary,
        sourceHost: alertRecord.hostname,
        sourceIp: alertRecord.sourceIp,
        category: alertRecord.category,
        details: {
          Host: alertRecord.hostname,
          "Source IP": alertRecord.sourceIp,
          Category: alertRecord.category,
          Count: `${alertRecord.matchCount}/${alertRecord.thresholdCount}`,
        },
      });

      if (match.rule.escalateToThreatHistory && alertCallback) {
        try {
          alertCallback(alertPayload);
        } catch (err) {
          console.error("[Syslog SIEM] Alert callback error:", err);
        }
      }
    }
  }

  // Auto-raise SIEM alert & outbound notification on IOC Database IP hit
  if (iocMatch) {
    const iocAlertSev: SiemAlertSeverity =
      iocMatch.severity === "Critical"
        ? "Critical"
        : iocMatch.severity === "High" || iocMatch.verdict === "Malicious"
          ? "High"
          : "Medium";

    const iocCooldownKey = `ioc|${iocMatch.indicator}|${record.hostname}`;
    const lastIocAlertMs = ruleCooldownMap.get(iocCooldownKey) || 0;
    if (record.receivedAtMs - lastIocAlertMs >= 30_000) {
      ruleCooldownMap.set(iocCooldownKey, record.receivedAtMs);
      const iocAlertId = `alert-ioc-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
      const iocSummary = `Known ${iocMatch.verdict} IOC IP ${iocMatch.indicator} (${iocMatch.malwareFamily || iocMatch.threatActor || "Threat IOC"}, ${iocMatch.confidence}% confidence) observed on ${record.hostname} (${record.appName}).`;
      const iocAlert: SyslogAlertRecord = {
        id: iocAlertId,
        createdAt: record.receivedAt,
        createdAtMs: record.receivedAtMs,
        ruleId: "auto-ioc-match",
        ruleName: `IOC Database Match (${iocMatch.verdict})`,
        category: "IOC Match",
        alertSeverity: iocAlertSev,
        groupBy: "extracted_ip",
        groupKey: iocMatch.indicator,
        sourceIp: iocMatch.indicator,
        hostname: record.hostname,
        appName: record.appName,
        matchCount: 1,
        thresholdCount: 1,
        windowSeconds: 60,
        status: "open",
        acknowledgedAt: null,
        summary: iocSummary,
        sampleMessage: record.message.slice(0, 500),
        eventIds: [record.id],
      };

      db.prepare(`
        INSERT INTO syslog_alerts (
          id, created_at, created_at_ms, rule_id, rule_name, category, alert_severity,
          group_by, group_key, source_ip, hostname, app_name, match_count, threshold_count,
          window_seconds, status, acknowledged_at, summary, sample_message, event_ids
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, ?, ?, ?)
      `).run(
        iocAlert.id,
        iocAlert.createdAt,
        iocAlert.createdAtMs,
        iocAlert.ruleId,
        iocAlert.ruleName,
        iocAlert.category,
        iocAlert.alertSeverity,
        iocAlert.groupBy,
        iocAlert.groupKey,
        iocAlert.sourceIp,
        iocAlert.hostname,
        iocAlert.appName,
        iocAlert.matchCount,
        iocAlert.thresholdCount,
        iocAlert.windowSeconds,
        iocAlert.summary,
        iocAlert.sampleMessage,
        JSON.stringify(iocAlert.eventIds)
      );

      if (!record.alertSeverity) {
        record.matchedRuleId = "auto-ioc-match";
        record.matchedRuleName = iocAlert.ruleName;
        record.alertSeverity = iocAlertSev;
        db.prepare(`
          UPDATE syslog_events
          SET matched_rule_id = ?, matched_rule_name = ?, alert_severity = ?
          WHERE id = ?
        `).run(record.matchedRuleId, record.matchedRuleName, record.alertSeverity, record.id);
      }

      triggeredAlerts.push(iocAlert);
      syslogEventBus.emit("alert", {
        alert: iocAlert,
        rule: {
          id: "auto-ioc-match",
          name: iocAlert.ruleName,
          description: "Automatic IOC Database IP match during live syslog ingestion.",
          pattern: iocMatch.indicator,
          isRegex: false,
          minSeverity: 7,
          facilityFilter: "all",
          alertSeverity: iocAlertSev,
          category: "IOC Match",
          thresholdCount: 1,
          windowSeconds: 60,
          cooldownSeconds: 30,
          groupBy: "extracted_ip",
          escalateToThreatHistory: true,
          enabled: true,
          hitCount: 1,
          lastTriggeredAt: record.receivedAt,
          createdAt: record.receivedAt,
        },
        event: record,
        matchCountInWindow: 1,
      });

      void dispatchSiemNotification({
        eventType: "ioc_match",
        severity: iocAlertSev,
        title: `IOC Match: ${iocMatch.indicator} on ${record.hostname}`,
        summary: iocSummary,
        sourceHost: record.hostname,
        sourceIp: iocMatch.indicator,
        category: "IOC Match",
        details: {
          Indicator: iocMatch.indicator,
          Verdict: `${iocMatch.verdict} (${iocMatch.confidence}%)`,
          Threat: iocMatch.malwareFamily || iocMatch.threatActor || "Flagged IP",
          Host: record.hostname,
        },
      });
    }
  }

  for (const progress of progressUpdates) {
    syslogEventBus.emit("threshold-progress", progress);
  }

  const triggeredCorrelations = evaluateCrossSourceCorrelations(record);
  for (const corr of triggeredCorrelations) {
    void dispatchSiemNotification({
      eventType: "correlation",
      severity: corr.severity,
      title: `Correlated Attack: ${corr.playbookName} (${corr.entityKey})`,
      summary: corr.stageSummary,
      sourceHost: corr.distinctHosts.join(", "),
      sourceIp: corr.entityKey,
      category: corr.mitreTactic,
      details: {
        Playbook: corr.playbookName,
        "MITRE Tactic": corr.mitreTactic,
        Entity: corr.entityKey,
        Hosts: corr.distinctHosts.join(", "),
      },
    });
  }

  const nowMs = Date.now();
  recentIngestTimestamps.push(nowMs);
  while (recentIngestTimestamps.length > 0 && nowMs - recentIngestTimestamps[0] > 60000) {
    recentIngestTimestamps.shift();
  }

  ingestInsertCounter += 1;
  if (ingestInsertCounter % 250 === 0) {
    const retentionCap = getRetentionPolicy().maxEvents || MAX_STORED_EVENTS;
    db.prepare(`
      DELETE FROM syslog_events
      WHERE id NOT IN (SELECT id FROM syslog_events ORDER BY id DESC LIMIT ?)
    `).run(retentionCap);
    db.prepare(`
      DELETE FROM syslog_alerts
      WHERE id NOT IN (SELECT id FROM syslog_alerts ORDER BY created_at_ms DESC LIMIT ?)
    `).run(MAX_STORED_ALERTS);
    db.prepare(`
      DELETE FROM syslog_correlations
      WHERE id NOT IN (SELECT id FROM syslog_correlations ORDER BY created_at_ms DESC LIMIT ?)
    `).run(MAX_STORED_CORRELATIONS);
  }

  if (eventIngestHook) {
    try {
      eventIngestHook(record);
    } catch (err) {
      console.error("[Syslog SIEM] Event ingest hook error:", err);
    }
  }

  syslogEventBus.emit("event", record);
  return {
    event: record,
    alertTriggered: triggeredAlerts.length > 0,
    triggeredAlerts,
    triggeredCorrelations,
  };
}

function drainTcpFrames(buffer: string): { frames: string[]; remainder: string } {
  const frames: string[] = [];
  let cursor = buffer;

  while (cursor.length > 0) {
    cursor = cursor.replace(/^[\r\n]+/, "");
    if (!cursor.length) break;

    const octetHeader = cursor.match(/^(\d{1,6}) (?=<)/);
    if (octetHeader) {
      const byteLen = Number(octetHeader[1]);
      const headerLen = octetHeader[0].length;
      if (byteLen <= 0 || byteLen > MAX_MESSAGE_BYTES) {
        const nl = cursor.indexOf("\n");
        if (nl === -1) break;
        frames.push(cursor.slice(0, nl));
        cursor = cursor.slice(nl + 1);
        continue;
      }
      const totalNeeded = headerLen + byteLen;
      if (Buffer.byteLength(cursor, "utf8") < totalNeeded) {
        break;
      }
      const frame = cursor.slice(headerLen, headerLen + byteLen);
      frames.push(frame);
      cursor = cursor.slice(headerLen + byteLen);
      continue;
    }

    const nlIdx = cursor.indexOf("\n");
    if (nlIdx === -1) break;
    const line = cursor.slice(0, nlIdx).replace(/\r$/, "");
    if (line.trim().length > 0) {
      frames.push(line);
    }
    cursor = cursor.slice(nlIdx + 1);
  }

  return { frames, remainder: cursor };
}

export async function startSyslogCollector(options?: {
  bindHost?: string;
  udpPort?: number;
  tcpPort?: number;
  tlsPort?: number;
}): Promise<SyslogCollectorStatus> {
  getDb();

  if (options?.bindHost && options.bindHost.trim()) {
    currentBindHost = sanitizeBindHost(options.bindHost, currentBindHost);
  } else {
    currentBindHost = sanitizeBindHost(currentBindHost, "0.0.0.0");
  }
  if (options?.udpPort !== undefined) {
    currentUdpPort = parseValidPort(String(options.udpPort), currentUdpPort);
  }
  if (options?.tcpPort !== undefined) {
    currentTcpPort = parseValidPort(String(options.tcpPort), currentTcpPort);
  }
  if (options?.tlsPort !== undefined) {
    currentTlsPort = parseValidPort(String(options.tlsPort), currentTlsPort);
  }

  await stopSyslogCollector();

  udpError = null;
  tcpError = null;
  tlsError = null;

  const udpPromise = new Promise<void>((resolve) => {
    const sock = dgram.createSocket({ type: "udp4", reuseAddr: true });
    let settled = false;

    sock.on("message", (msg, rinfo) => {
      const text = msg.toString("utf8", 0, Math.min(msg.length, MAX_MESSAGE_BYTES));
      if (text.trim()) {
        ingestRawSyslog(text, rinfo.address, rinfo.port, "UDP");
      }
    });

    sock.on("error", (err: NodeJS.ErrnoException) => {
      udpError = err.message || "UDP listener failed";
      udpRunning = false;
      try {
        sock.close();
      } catch {}
      if (!settled) {
        settled = true;
        resolve();
      }
    });

    sock.bind(currentUdpPort, currentBindHost, () => {
      udpServer = sock;
      udpRunning = true;
      udpError = null;
      if (!settled) {
        settled = true;
        resolve();
      }
    });
  });

  const tcpPromise = new Promise<void>((resolve) => {
    const server = net.createServer((socket) => {
      if (tcpClients.size >= MAX_TCP_CLIENTS) {
        socket.end();
        return;
      }
      tcpClients.add(socket);
      socket.setEncoding("utf8");
      socket.setTimeout(120000);

      let buffer = "";
      const remoteAddr = normalizeRemoteIp(socket.remoteAddress);
      const remotePort = socket.remotePort || 0;

      socket.on("data", (chunk: string) => {
        buffer += chunk;
        if (buffer.length > MAX_TCP_BUFFER_BYTES) {
          buffer = buffer.slice(-MAX_TCP_BUFFER_BYTES);
        }
        const { frames, remainder } = drainTcpFrames(buffer);
        buffer = remainder;
        for (const frame of frames) {
          if (frame.trim()) {
            ingestRawSyslog(frame, remoteAddr, remotePort, "TCP");
          }
        }
      });

      socket.on("end", () => {
        if (buffer.trim()) {
          ingestRawSyslog(buffer.trim(), remoteAddr, remotePort, "TCP");
          buffer = "";
        }
        tcpClients.delete(socket);
      });

      socket.on("timeout", () => {
        socket.end();
        tcpClients.delete(socket);
      });

      socket.on("error", () => {
        tcpClients.delete(socket);
      });

      socket.on("close", () => {
        tcpClients.delete(socket);
      });
    });

    let settled = false;

    server.on("error", (err: NodeJS.ErrnoException) => {
      tcpError = err.message || "TCP listener failed";
      tcpRunning = false;
      if (!settled) {
        settled = true;
        resolve();
      }
    });

    server.listen(currentTcpPort, currentBindHost, () => {
      tcpServer = server;
      tcpRunning = true;
      tcpError = null;
      if (!settled) {
        settled = true;
        resolve();
      }
    });
  });

  const tlsPromise = new Promise<void>((resolve) => {
    const certPath = sanitizeEnvValue(process.env.SYSLOG_TLS_CERT_PATH);
    const keyPath = sanitizeEnvValue(process.env.SYSLOG_TLS_KEY_PATH);
    const caPath = sanitizeEnvValue(process.env.SYSLOG_TLS_CA_PATH);
    if (!certPath || !keyPath || !fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
      tlsRunning = false;
      tlsError = null;
      resolve();
      return;
    }

    try {
      const tlsOpts: tls.TlsOptions = {
        cert: fs.readFileSync(certPath),
        key: fs.readFileSync(keyPath),
        minVersion: "TLSv1.2",
        ...(caPath && fs.existsSync(caPath)
          ? { ca: fs.readFileSync(caPath), requestCert: true, rejectUnauthorized: true }
          : {}),
      };

      const server = tls.createServer(tlsOpts, (socket) => {
        if (tlsClients.size >= MAX_TCP_CLIENTS) {
          socket.end();
          return;
        }
        tlsClients.add(socket);
        socket.setEncoding("utf8");
        socket.setTimeout(120000);

        let buffer = "";
        const remoteAddr = normalizeRemoteIp(socket.remoteAddress);
        const remotePort = socket.remotePort || 0;

        socket.on("data", (chunk: string) => {
          buffer += chunk;
          if (buffer.length > MAX_TCP_BUFFER_BYTES) {
            buffer = buffer.slice(-MAX_TCP_BUFFER_BYTES);
          }
          const { frames, remainder } = drainTcpFrames(buffer);
          buffer = remainder;
          for (const frame of frames) {
            if (frame.trim()) {
              ingestRawSyslog(frame, remoteAddr, remotePort, "TLS");
            }
          }
        });

        socket.on("end", () => {
          if (buffer.trim()) {
            ingestRawSyslog(buffer.trim(), remoteAddr, remotePort, "TLS");
            buffer = "";
          }
          tlsClients.delete(socket);
        });
        socket.on("timeout", () => {
          socket.end();
          tlsClients.delete(socket);
        });
        socket.on("error", () => {
          tlsClients.delete(socket);
        });
        socket.on("close", () => {
          tlsClients.delete(socket);
        });
      });

      let settled = false;
      server.on("error", (err: NodeJS.ErrnoException) => {
        tlsError = err.message || "TLS 6514 listener failed";
        tlsRunning = false;
        if (!settled) {
          settled = true;
          resolve();
        }
      });

      server.listen(currentTlsPort, currentBindHost, () => {
        tlsServer = server;
        tlsRunning = true;
        tlsError = null;
        if (!settled) {
          settled = true;
          resolve();
        }
      });
    } catch (err: any) {
      tlsError = err?.message || "Invalid TLS certificate configuration";
      tlsRunning = false;
      resolve();
    }
  });

  await Promise.all([udpPromise, tcpPromise, tlsPromise]);
  if (udpRunning || tcpRunning || tlsRunning) {
    startedAt = new Date().toISOString();
  }
  return getSyslogCollectorStatus();
}

export async function stopSyslogCollector(): Promise<SyslogCollectorStatus> {
  const closePromises: Promise<void>[] = [];

  if (udpServer) {
    const sock = udpServer;
    udpServer = null;
    closePromises.push(
      new Promise<void>((resolve) => {
        try {
          sock.close(() => resolve());
        } catch {
          resolve();
        }
      })
    );
  }
  udpRunning = false;

  for (const client of tcpClients) {
    try {
      client.destroy();
    } catch {}
  }
  tcpClients.clear();

  if (tcpServer) {
    const srv = tcpServer;
    tcpServer = null;
    closePromises.push(
      new Promise<void>((resolve) => {
        try {
          srv.close(() => resolve());
        } catch {
          resolve();
        }
      })
    );
  }
  tcpRunning = false;

  for (const client of tlsClients) {
    try {
      client.destroy();
    } catch {}
  }
  tlsClients.clear();

  if (tlsServer) {
    const srv = tlsServer;
    tlsServer = null;
    closePromises.push(
      new Promise<void>((resolve) => {
        try {
          srv.close(() => resolve());
        } catch {
          resolve();
        }
      })
    );
  }
  tlsRunning = false;

  await Promise.all(closePromises);
  startedAt = null;
  return getSyslogCollectorStatus();
}

export function getSyslogCollectorStatus(): SyslogCollectorStatus {
  const db = getDb();
  const totalStoredEvents = (db.prepare("SELECT COUNT(*) as c FROM syslog_events").get() as { c: number }).c;
  const totalAlertsTriggered = (db.prepare("SELECT COUNT(*) as c FROM syslog_alerts").get() as { c: number }).c;
  const openAlertsCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE status = 'open'").get() as { c: number }
  ).c;
  const totalCorrelationsCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_correlations").get() as { c: number }
  ).c;
  const openCorrelationsCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_correlations WHERE status = 'open'").get() as { c: number }
  ).c;
  const activeRulesCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_rules WHERE enabled = 1").get() as { c: number }
  ).c;
  const activeParsersCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_custom_parsers WHERE enabled = 1").get() as { c: number }
  ).c;
  const totalParsersCount = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_custom_parsers").get() as { c: number }
  ).c;
  const uniqueSourcesCount = (
    db.prepare("SELECT COUNT(DISTINCT hostname || '|' || source_ip) as c FROM syslog_events").get() as { c: number }
  ).c;

  const nowMs = Date.now();
  pruneStaleWindowBuckets(nowMs);
  while (recentIngestTimestamps.length > 0 && nowMs - recentIngestTimestamps[0] > 60000) {
    recentIngestTimestamps.shift();
  }
  const eventsLastMinute = recentIngestTimestamps.length;
  const eventsPerSecond = Number((eventsLastMinute / 60).toFixed(2));

  const autoSummary = getAutomationSummaryCounts();
  const tlsConfigured = Boolean(
    sanitizeEnvValue(process.env.SYSLOG_TLS_CERT_PATH) && sanitizeEnvValue(process.env.SYSLOG_TLS_KEY_PATH)
  );
  return {
    bindHost: currentBindHost,
    udpPort: currentUdpPort,
    tcpPort: currentTcpPort,
    tlsPort: currentTlsPort,
    udpRunning,
    tcpRunning,
    tlsRunning,
    tlsConfigured,
    udpError,
    tcpError,
    tlsError,
    startedAt,
    activeTcpClients: tcpClients.size + tlsClients.size,
    ingestTokenConfigured: Boolean(getConfiguredSyslogIngestToken()),
    httpIngestAuthEnabled: isHttpIngestAuthEnabled(),
    totalStoredEvents,
    totalAlertsTriggered,
    openAlertsCount,
    openCorrelationsCount,
    totalCorrelationsCount,
    activeRulesCount,
    activeParsersCount,
    totalParsersCount,
    activeThresholdTrackersCount: ruleWindowMap.size,
    eventsLastMinute,
    eventsPerSecond,
    uniqueSourcesCount,
    activeWebhookChannelsCount: autoSummary.activeWebhookChannelsCount,
    totalWebhookChannelsCount: autoSummary.totalWebhookChannelsCount,
    silentDevicesCount: autoSummary.silentDevicesCount,
    monitoredDevicesCount: autoSummary.monitoredDevicesCount,
    iocMatchesCount: autoSummary.iocMatchesCount,
    savedQueriesCount: autoSummary.savedQueriesCount,
    dbPath: DB_PATH,
  };
}

const MAX_QUERY_REGEX_LEN = 250;
const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*?{]/;

export function compileSafeQueryRegex(
  pattern: string,
  caseSensitive = false
): { ok: true; regex: RegExp } | { ok: false; error: string } {
  const trimmed = pattern.trim();
  if (!trimmed) return { ok: false, error: "Empty regex pattern." };
  if (trimmed.length > MAX_QUERY_REGEX_LEN) {
    return { ok: false, error: `Regex pattern exceeds maximum length of ${MAX_QUERY_REGEX_LEN} characters.` };
  }
  if (NESTED_QUANTIFIER_RE.test(trimmed)) {
    return {
      ok: false,
      error: "Unsafe nested quantifier detected in regex pattern (e.g. (a+)+). Simplify the expression.",
    };
  }
  try {
    return { ok: true, regex: new RegExp(trimmed, caseSensitive ? "" : "i") };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Invalid regular expression syntax." };
  }
}

function getRegexTargetText(row: any, field: SyslogRegexField): string {
  switch (field) {
    case "message":
      return String(row.message || "");
    case "raw":
      return String(row.raw_message || "");
    case "hostname":
      return String(row.hostname || "");
    case "app":
      return String(row.app_name || "");
    case "ip":
      return [row.source_ip, row.src_ip, row.dst_ip, row.extracted_ips].filter(Boolean).join(" ");
    case "all":
    default:
      return [
        row.message,
        row.hostname,
        row.app_name,
        row.source_ip,
        row.src_ip,
        row.dst_ip,
        row.vendor,
        row.matched_rule_name,
        row.raw_message,
      ]
        .filter(Boolean)
        .join(" ");
  }
}

function buildHistogramBuckets(
  rows: Array<{ received_at_ms: number; alert_severity?: string | null }>,
  fromMs?: number | null,
  toMs?: number | null,
  bucketCount = 24
): Array<{ startMs: number; endMs: number; count: number; alertCount: number }> {
  if (rows.length === 0) return [];
  let minMs = typeof fromMs === "number" && Number.isFinite(fromMs) ? fromMs : Number.POSITIVE_INFINITY;
  let maxMs = typeof toMs === "number" && Number.isFinite(toMs) ? toMs : Number.NEGATIVE_INFINITY;
  for (const r of rows) {
    const t = Number(r.received_at_ms) || 0;
    if (t > 0) {
      if (!(typeof fromMs === "number" && Number.isFinite(fromMs)) && t < minMs) minMs = t;
      if (!(typeof toMs === "number" && Number.isFinite(toMs)) && t > maxMs) maxMs = t;
    }
  }
  if (!Number.isFinite(minMs) || !Number.isFinite(maxMs)) return [];
  if (maxMs <= minMs) {
    minMs = maxMs - 60_000;
  }
  const span = Math.max(maxMs - minMs, 1000);
  const step = span / bucketCount;
  const buckets = Array.from({ length: bucketCount }, (_, i) => ({
    startMs: Math.round(minMs + i * step),
    endMs: Math.round(minMs + (i + 1) * step),
    count: 0,
    alertCount: 0,
  }));

  for (const r of rows) {
    const t = Number(r.received_at_ms) || 0;
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((t - minMs) / step)));
    buckets[idx].count += 1;
    if (r.alert_severity) buckets[idx].alertCount += 1;
  }
  return buckets;
}

export function querySyslogEvents(params: SyslogQueryParams = {}): {
  events: SyslogEventRecord[];
  total: number;
  histogram: Array<{ startMs: number; endMs: number; count: number; alertCount: number }>;
  analytics: {
    bySeverity: Array<{ severity: number; name: string; count: number }>;
    byFacility: Array<{ facility: string; count: number }>;
    byProtocol: Array<{ protocol: string; count: number }>;
    byDeviceType: Array<{ deviceType: string; count: number }>;
    topSources: Array<{
      hostname: string;
      sourceIp: string;
      protocol: string;
      vendor: string;
      deviceType: string;
      eventCount: number;
      alertCount: number;
      lastSeen: string;
    }>;
  };
} {
  const db = getDb();
  const whereClauses: string[] = [];
  const bindValues: any[] = [];

  if (params.search && params.search.trim()) {
    const q = `%${params.search.trim()}%`;
    whereClauses.push(
      `(message LIKE ? OR hostname LIKE ? OR app_name LIKE ? OR source_ip LIKE ? OR matched_rule_name LIKE ? OR raw_message LIKE ? OR vendor LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)`
    );
    bindValues.push(q, q, q, q, q, q, q, q, q);
  }

  const validSeverities = Array.isArray(params.severities)
    ? Array.from(
        new Set(
          params.severities
            .map((s) => Number(s))
            .filter((s) => Number.isInteger(s) && s >= 0 && s <= 7)
        )
      )
    : [];

  if (validSeverities.length > 0 && validSeverities.length < 8) {
    whereClauses.push(`severity IN (${validSeverities.map(() => "?").join(", ")})`);
    bindValues.push(...validSeverities);
  } else if (params.severity !== undefined && params.severity !== null && Number.isInteger(params.severity)) {
    whereClauses.push("severity = ?");
    bindValues.push(params.severity);
  } else if (params.maxSeverity !== undefined && params.maxSeverity !== null && Number.isInteger(params.maxSeverity)) {
    whereClauses.push("severity <= ?");
    bindValues.push(params.maxSeverity);
  }

  if (typeof params.fromMs === "number" && Number.isFinite(params.fromMs) && params.fromMs > 0) {
    whereClauses.push("received_at_ms >= ?");
    bindValues.push(Math.floor(params.fromMs));
  }

  if (typeof params.toMs === "number" && Number.isFinite(params.toMs) && params.toMs > 0) {
    whereClauses.push("received_at_ms <= ?");
    bindValues.push(Math.floor(params.toMs));
  }

  if (params.facility && params.facility.trim() && params.facility !== "all") {
    whereClauses.push("facility_name = ?");
    bindValues.push(params.facility.trim());
  }

  if (params.protocol && params.protocol.trim() && params.protocol !== "all") {
    whereClauses.push("protocol = ?");
    bindValues.push(params.protocol.trim().toUpperCase());
  }

  if (params.sourceHost && params.sourceHost.trim()) {
    const hostVal = params.sourceHost.trim();
    const hostLike = `%${hostVal}%`;
    whereClauses.push("(hostname LIKE ? OR source_ip LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)");
    bindValues.push(hostLike, hostLike, hostLike, hostLike);
  }

  if (params.appName && params.appName.trim()) {
    whereClauses.push("app_name LIKE ?");
    bindValues.push(`%${params.appName.trim()}%`);
  }

  if (params.action && params.action.trim() && params.action !== "all") {
    whereClauses.push("action = ?");
    bindValues.push(params.action.trim().toLowerCase());
  }

  if (params.deviceType && params.deviceType.trim() && params.deviceType !== "all") {
    whereClauses.push("device_type = ?");
    bindValues.push(params.deviceType.trim().toLowerCase());
  }

  if (params.alertsOnly) {
    whereClauses.push("alert_severity IS NOT NULL");
  }

  if (params.iocOnly) {
    whereClauses.push("ioc_match_json IS NOT NULL AND ioc_match_json != ''");
  }

  const regexPattern = typeof params.regex === "string" ? params.regex.trim() : "";
  let compiledRegex: RegExp | null = null;
  if (regexPattern) {
    const compiled = compileSafeQueryRegex(regexPattern, Boolean(params.regexCaseSensitive));
    if (compiled.ok === false) {
      throw new Error(`Invalid regex: ${compiled.error}`);
    }
    compiledRegex = compiled.regex;
  }
  const regexField: SyslogRegexField = params.regexField || "all";
  const regexNegate = Boolean(params.regexNegate);

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(Number(params.limit) || 150, 1), 1000);
  const offset = Math.max(Number(params.offset) || 0, 0);

  let rows: any[] = [];
  let total = 0;
  let histogramSourceRows: Array<{ received_at_ms: number; alert_severity?: string | null }> = [];

  if (compiledRegex) {
    // Bounded scan of most recent matching SQL rows to evaluate regex safely
    const candidateRows = db
      .prepare(`SELECT * FROM syslog_events ${whereSql} ORDER BY id DESC LIMIT 5000`)
      .all(...bindValues) as any[];
    const matchedRows = candidateRows.filter((row) => {
      const targetText = getRegexTargetText(row, regexField);
      const isMatch = compiledRegex!.test(targetText);
      return regexNegate ? !isMatch : isMatch;
    });
    total = matchedRows.length;
    rows = matchedRows.slice(offset, offset + limit);
    histogramSourceRows = matchedRows;
  } else {
    const totalRow = db
      .prepare(`SELECT COUNT(*) as c FROM syslog_events ${whereSql}`)
      .get(...bindValues) as { c: number };
    total = totalRow.c;

    rows = db
      .prepare(`SELECT * FROM syslog_events ${whereSql} ORDER BY id DESC LIMIT ? OFFSET ?`)
      .all(...bindValues, limit, offset);

    histogramSourceRows = db
      .prepare(
        `SELECT received_at_ms, alert_severity FROM syslog_events ${whereSql} ORDER BY id DESC LIMIT 2000`
      )
      .all(...bindValues) as Array<{ received_at_ms: number; alert_severity?: string | null }>;
  }

  const histogram = buildHistogramBuckets(histogramSourceRows, params.fromMs, params.toMs, 24);

  const sevRows = db
    .prepare(
      `SELECT severity, severity_name as name, COUNT(*) as count FROM syslog_events GROUP BY severity ORDER BY severity ASC`
    )
    .all() as Array<{ severity: number; name: string; count: number }>;

  const facRows = db
    .prepare(
      `SELECT facility_name as facility, COUNT(*) as count FROM syslog_events GROUP BY facility_name ORDER BY count DESC LIMIT 12`
    )
    .all() as Array<{ facility: string; count: number }>;

  const protoRows = db
    .prepare(`SELECT protocol, COUNT(*) as count FROM syslog_events GROUP BY protocol ORDER BY count DESC`)
    .all() as Array<{ protocol: string; count: number }>;

  const deviceTypeRows = db
    .prepare(`SELECT device_type as deviceType, COUNT(*) as count FROM syslog_events GROUP BY device_type ORDER BY count DESC`)
    .all() as Array<{ deviceType: string; count: number }>;

  const topSources = db
    .prepare(`
      SELECT
        hostname,
        source_ip as sourceIp,
        MAX(protocol) as protocol,
        MAX(vendor) as vendor,
        MAX(device_type) as deviceType,
        COUNT(*) as eventCount,
        SUM(CASE WHEN alert_severity IS NOT NULL THEN 1 ELSE 0 END) as alertCount,
        MAX(received_at) as lastSeen
      FROM syslog_events
      GROUP BY hostname, source_ip
      ORDER BY eventCount DESC
      LIMIT 20
    `)
    .all() as Array<{
      hostname: string;
      sourceIp: string;
      protocol: string;
      vendor: string;
      deviceType: string;
      eventCount: number;
      alertCount: number;
      lastSeen: string;
    }>;

  return {
    events: rows.map(mapRowToEvent),
    total,
    histogram,
    analytics: {
      bySeverity: sevRows,
      byFacility: facRows,
      byProtocol: protoRows,
      byDeviceType: deviceTypeRows,
      topSources,
    },
  };
}

export function clearSyslogEvents(): number {
  const db = getDb();
  const res = db.prepare("DELETE FROM syslog_events").run();
  ruleWindowMap.clear();
  ruleCooldownMap.clear();
  correlationCooldownMap.clear();
  recentIngestTimestamps.length = 0;
  return res.changes;
}

export function querySyslogCorrelations(params: SyslogCorrelationQueryParams = {}): {
  correlations: SyslogCorrelationRecord[];
  counts: { open: number; investigating: number; resolved: number; total: number };
  playbooks: Array<CorrelationPlaybookDef & { hitCount: number }>;
} {
  const db = getDb();
  const whereClauses: string[] = [];
  const bindValues: any[] = [];

  if (params.status && params.status !== "all") {
    whereClauses.push("status = ?");
    bindValues.push(params.status);
  }
  if (params.severity && params.severity !== "all") {
    whereClauses.push("severity = ?");
    bindValues.push(params.severity);
  }
  if (params.playbookId && params.playbookId !== "all") {
    whereClauses.push("playbook_id = ?");
    bindValues.push(params.playbookId);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(Number(params.limit) || 100, 1), 500);

  const rows = db
    .prepare(`SELECT * FROM syslog_correlations ${whereSql} ORDER BY created_at_ms DESC LIMIT ?`)
    .all(...bindValues, limit);

  const statusRows = db
    .prepare("SELECT status, COUNT(*) as c FROM syslog_correlations GROUP BY status")
    .all() as Array<{ status: string; c: number }>;

  const counts = { open: 0, investigating: 0, resolved: 0, total: 0 };
  for (const r of statusRows) {
    if (r.status === "open") counts.open = r.c;
    else if (r.status === "investigating") counts.investigating = r.c;
    else if (r.status === "resolved") counts.resolved = r.c;
    counts.total += r.c;
  }

  const hitRows = db
    .prepare("SELECT playbook_id, COUNT(*) as c FROM syslog_correlations GROUP BY playbook_id")
    .all() as Array<{ playbook_id: string; c: number }>;
  const hitMap = new Map(hitRows.map((h) => [h.playbook_id, h.c]));

  const playbooks = CORRELATION_PLAYBOOKS.map((pb) => ({
    ...pb,
    hitCount: hitMap.get(pb.id) || 0,
  }));

  return {
    correlations: rows.map(mapRowToCorrelation),
    counts,
    playbooks,
  };
}

export function updateSyslogCorrelationStatus(
  id: string,
  status: SyslogCorrelationStatus
): SyslogCorrelationRecord | null {
  const db = getDb();
  const existing = db.prepare("SELECT * FROM syslog_correlations WHERE id = ?").get(id);
  if (!existing) return null;

  const updatedAt = new Date().toISOString();
  db.prepare("UPDATE syslog_correlations SET status = ?, updated_at = ? WHERE id = ?").run(
    status,
    updatedAt,
    id
  );
  const updated = db.prepare("SELECT * FROM syslog_correlations WHERE id = ?").get(id);
  return updated ? mapRowToCorrelation(updated) : null;
}

export function clearSyslogCorrelations(): number {
  const db = getDb();
  const res = db.prepare("DELETE FROM syslog_correlations").run();
  correlationCooldownMap.clear();
  return res.changes;
}

export function querySyslogAlerts(params: SyslogAlertQueryParams = {}): {
  alerts: SyslogAlertRecord[];
  counts: { open: number; acknowledged: number; resolved: number; total: number };
  activeTrackers: ThresholdProgressRecord[];
} {
  const db = getDb();
  const whereClauses: string[] = [];
  const bindValues: any[] = [];

  if (params.status && params.status !== "all") {
    whereClauses.push("status = ?");
    bindValues.push(params.status);
  }
  if (params.severity && params.severity !== "all") {
    whereClauses.push("alert_severity = ?");
    bindValues.push(params.severity);
  }
  if (params.category && params.category !== "all") {
    whereClauses.push("category LIKE ?");
    bindValues.push(`%${params.category}%`);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(Number(params.limit) || 100, 1), 500);

  const rows = db
    .prepare(`SELECT * FROM syslog_alerts ${whereSql} ORDER BY created_at_ms DESC LIMIT ?`)
    .all(...bindValues, limit);

  const open = (db.prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE status = 'open'").get() as { c: number }).c;
  const acknowledged = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE status = 'acknowledged'").get() as { c: number }
  ).c;
  const resolved = (
    db.prepare("SELECT COUNT(*) as c FROM syslog_alerts WHERE status = 'resolved'").get() as { c: number }
  ).c;

  return {
    alerts: rows.map(mapRowToAlert),
    counts: { open, acknowledged, resolved, total: open + acknowledged + resolved },
    activeTrackers: getActiveThresholdTrackers(),
  };
}

export function updateSyslogAlertStatus(id: string, status: SyslogAlertStatus): SyslogAlertRecord | null {
  const valid: SyslogAlertStatus[] = ["open", "acknowledged", "resolved"];
  if (!valid.includes(status)) {
    throw new Error("Invalid alert status. Use open, acknowledged, or resolved.");
  }
  const db = getDb();
  const existing = db.prepare("SELECT * FROM syslog_alerts WHERE id = ?").get(id);
  if (!existing) return null;

  const ackAt = status === "open" ? null : new Date().toISOString();
  db.prepare("UPDATE syslog_alerts SET status = ?, acknowledged_at = ? WHERE id = ?").run(status, ackAt, id);
  const updated = db.prepare("SELECT * FROM syslog_alerts WHERE id = ?").get(id);
  return mapRowToAlert(updated);
}

export function acknowledgeAllSyslogAlerts(): number {
  const db = getDb();
  const now = new Date().toISOString();
  const res = db
    .prepare("UPDATE syslog_alerts SET status = 'acknowledged', acknowledged_at = ? WHERE status = 'open'")
    .run(now);
  return res.changes;
}

export function clearSyslogAlerts(): number {
  const db = getDb();
  const res = db.prepare("DELETE FROM syslog_alerts").run();
  ruleCooldownMap.clear();
  return res.changes;
}

export function listSyslogRules(): SyslogDetectionRule[] {
  const db = getDb();
  const rows = db.prepare("SELECT * FROM syslog_rules ORDER BY created_at ASC, name ASC").all();
  return rows.map(mapRowToRule);
}

export function createSyslogRule(input: {
  name: string;
  description?: string;
  pattern: string;
  isRegex?: boolean;
  minSeverity?: number;
  facilityFilter?: string;
  alertSeverity?: SiemAlertSeverity;
  category?: string;
  thresholdCount?: number;
  windowSeconds?: number;
  cooldownSeconds?: number;
  groupBy?: SyslogRuleGroupBy;
  escalateToThreatHistory?: boolean;
  enabled?: boolean;
}): SyslogDetectionRule {
  const name = input.name?.trim();
  if (!name || name.length > 120) {
    throw new Error("Rule name is required and must be under 120 characters.");
  }

  const isRegex = input.isRegex !== false;
  const patternCheck = validateRulePattern(input.pattern || "", isRegex);
  if (!patternCheck.valid) {
    throw new Error(patternCheck.error || "Invalid rule pattern.");
  }

  const validSeverities: SiemAlertSeverity[] = ["Critical", "High", "Medium", "Low"];
  const alertSeverity: SiemAlertSeverity = validSeverities.includes(input.alertSeverity as SiemAlertSeverity)
    ? (input.alertSeverity as SiemAlertSeverity)
    : "High";

  const minSeverity = Math.min(Math.max(Number(input.minSeverity ?? 7), 0), 7);
  const thresholdCount = Math.min(Math.max(Math.floor(Number(input.thresholdCount ?? 1)), 1), 1000);
  const windowSeconds = Math.min(Math.max(Math.floor(Number(input.windowSeconds ?? 60)), 5), 86400);
  const cooldownSeconds = Math.min(Math.max(Math.floor(Number(input.cooldownSeconds ?? 30)), 0), 86400);
  const groupBy = normalizeGroupBy(input.groupBy, "extracted_ip");

  const id = `rule-${crypto.randomBytes(6).toString("hex")}`;
  const now = new Date().toISOString();

  const db = getDb();
  db.prepare(`
    INSERT INTO syslog_rules (
      id, name, description, pattern, is_regex, min_severity, facility_filter,
      alert_severity, category, threshold_count, window_seconds, cooldown_seconds, group_by,
      escalate_to_threat_history, enabled, hit_count, last_triggered_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
  `).run(
    id,
    name,
    (input.description || "").trim().slice(0, 300),
    input.pattern.trim(),
    isRegex ? 1 : 0,
    minSeverity,
    (input.facilityFilter || "").trim().slice(0, 32),
    alertSeverity,
    (input.category || "SIEM Correlation").trim().slice(0, 80),
    thresholdCount,
    windowSeconds,
    cooldownSeconds,
    groupBy,
    input.escalateToThreatHistory !== false ? 1 : 0,
    input.enabled !== false ? 1 : 0,
    now
  );

  const row = db.prepare("SELECT * FROM syslog_rules WHERE id = ?").get(id);
  return mapRowToRule(row);
}

export function updateSyslogRule(
  id: string,
  patch: Partial<{
    name: string;
    description: string;
    pattern: string;
    isRegex: boolean;
    minSeverity: number;
    facilityFilter: string;
    alertSeverity: SiemAlertSeverity;
    category: string;
    thresholdCount: number;
    windowSeconds: number;
    cooldownSeconds: number;
    groupBy: SyslogRuleGroupBy;
    escalateToThreatHistory: boolean;
    enabled: boolean;
  }>
): SyslogDetectionRule | null {
  const db = getDb();
  const existing = db.prepare("SELECT * FROM syslog_rules WHERE id = ?").get(id);
  if (!existing) return null;

  const current = mapRowToRule(existing);
  const nextIsRegex = patch.isRegex !== undefined ? Boolean(patch.isRegex) : current.isRegex;
  const nextPattern = patch.pattern !== undefined ? patch.pattern.trim() : current.pattern;

  const check = validateRulePattern(nextPattern, nextIsRegex);
  if (!check.valid) {
    throw new Error(check.error || "Invalid rule pattern.");
  }

  const validSeverities: SiemAlertSeverity[] = ["Critical", "High", "Medium", "Low"];
  const nextAlertSeverity =
    patch.alertSeverity && validSeverities.includes(patch.alertSeverity)
      ? patch.alertSeverity
      : current.alertSeverity;

  const nextName = patch.name !== undefined ? patch.name.trim() : current.name;
  if (!nextName || nextName.length > 120) {
    throw new Error("Rule name is required and must be under 120 characters.");
  }

  db.prepare(`
    UPDATE syslog_rules SET
      name = ?,
      description = ?,
      pattern = ?,
      is_regex = ?,
      min_severity = ?,
      facility_filter = ?,
      alert_severity = ?,
      category = ?,
      threshold_count = ?,
      window_seconds = ?,
      cooldown_seconds = ?,
      group_by = ?,
      escalate_to_threat_history = ?,
      enabled = ?
    WHERE id = ?
  `).run(
    nextName,
    patch.description !== undefined ? patch.description.trim().slice(0, 300) : current.description,
    nextPattern,
    nextIsRegex ? 1 : 0,
    patch.minSeverity !== undefined ? Math.min(Math.max(Number(patch.minSeverity), 0), 7) : current.minSeverity,
    patch.facilityFilter !== undefined ? patch.facilityFilter.trim().slice(0, 32) : current.facilityFilter,
    nextAlertSeverity,
    patch.category !== undefined ? patch.category.trim().slice(0, 80) : current.category,
    patch.thresholdCount !== undefined
      ? Math.min(Math.max(Math.floor(Number(patch.thresholdCount)), 1), 1000)
      : current.thresholdCount,
    patch.windowSeconds !== undefined
      ? Math.min(Math.max(Math.floor(Number(patch.windowSeconds)), 5), 86400)
      : current.windowSeconds,
    patch.cooldownSeconds !== undefined
      ? Math.min(Math.max(Math.floor(Number(patch.cooldownSeconds)), 0), 86400)
      : current.cooldownSeconds,
    patch.groupBy !== undefined ? normalizeGroupBy(patch.groupBy, current.groupBy) : current.groupBy,
    patch.escalateToThreatHistory !== undefined
      ? patch.escalateToThreatHistory
        ? 1
        : 0
      : current.escalateToThreatHistory
        ? 1
        : 0,
    patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : current.enabled ? 1 : 0,
    id
  );

  for (const key of ruleCooldownMap.keys()) {
    if (key.startsWith(`${id}::`)) ruleCooldownMap.delete(key);
  }

  const row = db.prepare("SELECT * FROM syslog_rules WHERE id = ?").get(id);
  return mapRowToRule(row);
}

export function deleteSyslogRule(id: string): boolean {
  const db = getDb();
  const res = db.prepare("DELETE FROM syslog_rules WHERE id = ?").run(id);
  for (const key of ruleWindowMap.keys()) {
    if (key.startsWith(`${id}::`)) ruleWindowMap.delete(key);
  }
  for (const key of ruleCooldownMap.keys()) {
    if (key.startsWith(`${id}::`)) ruleCooldownMap.delete(key);
  }
  return res.changes > 0;
}

export function listCustomParsers(): SyslogCustomParser[] {
  const db = getDb();
  const rows = db
    .prepare("SELECT * FROM syslog_custom_parsers ORDER BY priority ASC, name ASC")
    .all();
  return rows.map(mapRowToCustomParser);
}

export function createCustomParser(input: CustomParserDraftInput): SyslogCustomParser {
  const db = getDb();
  const countRow = db.prepare("SELECT COUNT(*) as c FROM syslog_custom_parsers").get() as { c: number };
  if (countRow.c >= MAX_CUSTOM_PARSERS) {
    throw new Error(`Maximum of ${MAX_CUSTOM_PARSERS} custom parsers reached. Delete unused parsers first.`);
  }

  const name = (input.name || "").trim();
  if (!name || name.length > 120) {
    throw new Error("Parser name is required and must be under 120 characters.");
  }

  const vendor = (input.vendor || "").trim();
  if (!vendor || vendor.length > 80) {
    throw new Error("Vendor name is required and must be under 80 characters.");
  }

  const syntax: CustomParserSyntax = input.syntax === "regex" ? "regex" : "grok";
  const pattern = (input.pattern || "").trim();
  const compileCheck = compileParserPattern(pattern, syntax);
  if (!compileCheck.valid) {
    throw new Error(compileCheck.error || "Invalid parser pattern.");
  }

  const deviceType: SyslogDeviceType = VALID_DEVICE_TYPES.includes(input.deviceType as SyslogDeviceType)
    ? (input.deviceType as SyslogDeviceType)
    : "firewall";
  const defaultAction: NormalizedSecurityAction = VALID_ACTIONS.includes(
    input.defaultAction as NormalizedSecurityAction
  )
    ? (input.defaultAction as NormalizedSecurityAction)
    : "deny";
  const priority = Math.min(Math.max(Math.floor(Number(input.priority ?? 100)), 1), 1000);
  const fieldMappings = sanitizeFieldMappings(input.fieldMappings);
  const matchFilter = (input.matchFilter || "").trim().slice(0, 120);
  const sampleLog = sanitizeControlChars(input.sampleLog || "", 2048);
  const description = (input.description || "").trim().slice(0, 300);

  const id = `parser-${crypto.randomBytes(6).toString("hex")}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO syslog_custom_parsers (
      id, name, description, vendor, device_type, syntax, pattern, match_filter,
      default_action, field_mappings_json, sample_log, priority, enabled,
      match_count, last_matched_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
  `).run(
    id,
    name,
    description,
    vendor,
    deviceType,
    syntax,
    pattern,
    matchFilter,
    defaultAction,
    JSON.stringify(fieldMappings),
    sampleLog,
    priority,
    input.enabled !== false ? 1 : 0,
    now
  );

  invalidateCustomParsersCache();
  const row = db.prepare("SELECT * FROM syslog_custom_parsers WHERE id = ?").get(id);
  return mapRowToCustomParser(row);
}

export function updateCustomParser(
  id: string,
  patch: Partial<CustomParserDraftInput>
): SyslogCustomParser | null {
  const db = getDb();
  const existing = db.prepare("SELECT * FROM syslog_custom_parsers WHERE id = ?").get(id);
  if (!existing) return null;

  const current = mapRowToCustomParser(existing);
  const nextName = patch.name !== undefined ? patch.name.trim() : current.name;
  if (!nextName || nextName.length > 120) {
    throw new Error("Parser name is required and must be under 120 characters.");
  }

  const nextVendor = patch.vendor !== undefined ? patch.vendor.trim() : current.vendor;
  if (!nextVendor || nextVendor.length > 80) {
    throw new Error("Vendor name is required and must be under 80 characters.");
  }

  const nextSyntax: CustomParserSyntax =
    patch.syntax !== undefined ? (patch.syntax === "regex" ? "regex" : "grok") : current.syntax;
  const nextPattern = patch.pattern !== undefined ? patch.pattern.trim() : current.pattern;

  const compileCheck = compileParserPattern(nextPattern, nextSyntax);
  if (!compileCheck.valid) {
    throw new Error(compileCheck.error || "Invalid parser pattern.");
  }

  const nextDeviceType: SyslogDeviceType =
    patch.deviceType !== undefined && VALID_DEVICE_TYPES.includes(patch.deviceType)
      ? patch.deviceType
      : current.deviceType;
  const nextDefaultAction: NormalizedSecurityAction =
    patch.defaultAction !== undefined && VALID_ACTIONS.includes(patch.defaultAction)
      ? patch.defaultAction
      : current.defaultAction;
  const nextPriority =
    patch.priority !== undefined
      ? Math.min(Math.max(Math.floor(Number(patch.priority)), 1), 1000)
      : current.priority;
  const nextFieldMappings =
    patch.fieldMappings !== undefined ? sanitizeFieldMappings(patch.fieldMappings) : current.fieldMappings;
  const nextMatchFilter =
    patch.matchFilter !== undefined ? patch.matchFilter.trim().slice(0, 120) : current.matchFilter;
  const nextSampleLog =
    patch.sampleLog !== undefined ? sanitizeControlChars(patch.sampleLog, 2048) : current.sampleLog;
  const nextDescription =
    patch.description !== undefined ? patch.description.trim().slice(0, 300) : current.description;
  const nextEnabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : current.enabled ? 1 : 0;

  db.prepare(`
    UPDATE syslog_custom_parsers SET
      name = ?,
      description = ?,
      vendor = ?,
      device_type = ?,
      syntax = ?,
      pattern = ?,
      match_filter = ?,
      default_action = ?,
      field_mappings_json = ?,
      sample_log = ?,
      priority = ?,
      enabled = ?
    WHERE id = ?
  `).run(
    nextName,
    nextDescription,
    nextVendor,
    nextDeviceType,
    nextSyntax,
    nextPattern,
    nextMatchFilter,
    nextDefaultAction,
    JSON.stringify(nextFieldMappings),
    nextSampleLog,
    nextPriority,
    nextEnabled,
    id
  );

  invalidateCustomParsersCache();
  const updated = db.prepare("SELECT * FROM syslog_custom_parsers WHERE id = ?").get(id);
  return updated ? mapRowToCustomParser(updated) : null;
}

export function deleteCustomParser(id: string): boolean {
  const db = getDb();
  const res = db.prepare("DELETE FROM syslog_custom_parsers WHERE id = ?").run(id);
  if (res.changes > 0) {
    invalidateCustomParsersCache();
    return true;
  }
  return false;
}

export function testCustomParserDraft(params: {
  syntax?: CustomParserSyntax;
  pattern: string;
  matchFilter?: string;
  vendor?: string;
  deviceType?: SyslogDeviceType;
  defaultAction?: NormalizedSecurityAction;
  fieldMappings?: CustomParserFieldMappings;
  sampleLog: string;
}): CustomParserTestResult {
  return testCustomParserPattern({
    syntax: params.syntax === "regex" ? "regex" : "grok",
    pattern: params.pattern || "",
    matchFilter: params.matchFilter,
    vendor: params.vendor,
    deviceType: params.deviceType,
    defaultAction: params.defaultAction,
    fieldMappings: params.fieldMappings,
    sampleLog: params.sampleLog || "",
  });
}

const HTTP_INGEST_AUTH_SETTING_KEY = "http_ingest_auth_enabled";

export function isHttpIngestAuthEnabled(): boolean {
  const db = getDb();
  const row = db
    .prepare("SELECT value FROM syslog_collector_settings WHERE key = ?")
    .get(HTTP_INGEST_AUTH_SETTING_KEY) as { value: string } | undefined;

  if (row) {
    return row.value === "1" || row.value.toLowerCase() === "true";
  }

  const envFlag = sanitizeEnvValue(process.env.SYSLOG_HTTP_AUTH_ENABLED).toLowerCase();
  if (envFlag === "false" || envFlag === "0") return false;
  if (envFlag === "true" || envFlag === "1") return true;

  return Boolean(getConfiguredSyslogIngestToken());
}

export function setHttpIngestAuthEnabled(enabled: boolean): boolean {
  const db = getDb();
  const normalized = enabled ? "1" : "0";
  const nowIso = new Date().toISOString();
  db.prepare(
    `INSERT INTO syslog_collector_settings (key, value, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
  ).run(HTTP_INGEST_AUTH_SETTING_KEY, normalized, nowIso);
  return enabled;
}

export function verifySyslogIngestToken(authHeader?: string, tokenHeader?: string): boolean {
  if (!isHttpIngestAuthEnabled()) {
    return true;
  }

  const expected = getConfiguredSyslogIngestToken();
  if (!expected) {
    // Fail closed when HTTP ingest auth is explicitly enabled without a server-side token configured
    return false;
  }

  let provided = "";
  if (tokenHeader && tokenHeader.trim()) {
    provided = tokenHeader.trim();
  } else if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    provided = authHeader.slice(7).trim();
  }

  if (!provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export async function sendSelfTestSyslog(options: {
  protocol: SyslogProtocol;
  rawPacket: string;
}): Promise<{ delivered: boolean; protocol: SyslogProtocol; targetPort: number; packet: string }> {
  const packet = sanitizeControlChars(options.rawPacket, 4096);
  const proto = options.protocol;

  if (proto === "HTTP") {
    ingestRawSyslog(packet, "127.0.0.1", 0, "HTTP");
    return { delivered: true, protocol: "HTTP", targetPort: 3000, packet };
  }

  if (proto === "UDP") {
    if (!udpRunning) {
      throw new Error("UDP syslog listener is currently stopped. Start the collector first.");
    }
    await new Promise<void>((resolve, reject) => {
      const client = dgram.createSocket("udp4");
      const payload = Buffer.from(packet, "utf8");
      client.send(payload, currentUdpPort, "127.0.0.1", (err) => {
        client.close();
        if (err) reject(err);
        else resolve();
      });
    });
    return { delivered: true, protocol: "UDP", targetPort: currentUdpPort, packet };
  }

  if (proto === "TCP") {
    if (!tcpRunning) {
      throw new Error("TCP syslog listener is currently stopped. Start the collector first.");
    }
    await new Promise<void>((resolve, reject) => {
      const socket = net.createConnection({ host: "127.0.0.1", port: currentTcpPort }, () => {
        socket.end(`${packet}\n`, "utf8", () => resolve());
      });
      socket.on("error", (err) => reject(err));
      socket.setTimeout(3000, () => {
        socket.destroy(new Error("TCP syslog self-test timed out"));
      });
    });
    return { delivered: true, protocol: "TCP", targetPort: currentTcpPort, packet };
  }

  throw new Error("Unsupported protocol. Use UDP, TCP, or HTTP.");
}

export type BurstScenarioId = "ssh-bruteforce" | "sudo-privesc" | "sudo-burst" | "web-bruteforce";

export async function simulateSyslogBurst(scenario: BurstScenarioId): Promise<{
  scenario: BurstScenarioId;
  protocol: SyslogProtocol;
  packetsSent: number;
  targetHost: string;
  attackerIp: string;
}> {
  const randOctet = Math.floor(20 + Math.random() * 200);
  const attackerIp = `198.51.100.${randOctet}`;
  const nowIso = () => new Date().toISOString();

  if (scenario === "ssh-bruteforce") {
    const host = "bastion-ssh-01";
    const users = ["root", "admin", "ubuntu", "deploy", "oracle"];
    for (let i = 0; i < 5; i++) {
      const pkt = `<38>1 ${nowIso()} ${host} sshd ${14200 + i} - - Failed password for invalid user ${users[i]} from ${attackerIp} port ${51200 + i} ssh2`;
      await sendSelfTestSyslog({ protocol: "UDP", rawPacket: pkt });
      await new Promise((r) => setTimeout(r, 40));
    }
    return { scenario, protocol: "UDP", packetsSent: 5, targetHost: host, attackerIp };
  }

  if (scenario === "web-bruteforce") {
    const host = "vpn-portal-01";
    for (let i = 0; i < 5; i++) {
      const pkt = `<132>1 ${nowIso()} ${host} nginx ${8200 + i} AUTH-FAIL - 401 Unauthorized login failed for user=svc-backup src=${attackerIp} path=/api/auth/login`;
      await sendSelfTestSyslog({ protocol: "TCP", rawPacket: pkt });
      await new Promise((r) => setTimeout(r, 40));
    }
    return { scenario, protocol: "TCP", packetsSent: 5, targetHost: host, attackerIp };
  }

  if (scenario === "sudo-burst") {
    const host = `db-prod-0${(randOctet % 4) + 1}`;
    for (let i = 0; i < 3; i++) {
      const pkt = `<82>1 ${nowIso()} ${host} sudo ${6100 + i} - - pam_unix(sudo:auth): authentication failure; logname=www-data uid=33 euid=0 tty=/dev/pts/1 ruser=www-data src=${attackerIp}`;
      await sendSelfTestSyslog({ protocol: "TCP", rawPacket: pkt });
      await new Promise((r) => setTimeout(r, 45));
    }
    return { scenario, protocol: "TCP", packetsSent: 3, targetHost: host, attackerIp };
  }

  const host = `app-prod-0${(randOctet % 5) + 1}`;
  const pkt = `<81>1 ${nowIso()} ${host} sudo 4821 PRIVESC - www-data : user not in sudoers ; TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash (src=${attackerIp})`;
  await sendSelfTestSyslog({ protocol: "UDP", rawPacket: pkt });
  return { scenario: "sudo-privesc", protocol: "UDP", packetsSent: 1, targetHost: host, attackerIp };
}

export type CorrelationScenarioId =
  | "fw-to-ssh-chain"
  | "multi-fw-sweep"
  | "perimeter-to-privesc"
  | "router-config-tamper";

export async function simulateCorrelationChain(scenario: CorrelationScenarioId): Promise<{
  scenario: CorrelationScenarioId;
  packetsSent: number;
  devicesInvolved: string[];
  entityKey: string;
}> {
  const randOctet = Math.floor(30 + Math.random() * 190);
  const attackerIp = `203.0.113.${randOctet}`;
  const nowIso = () => new Date().toISOString();
  const rfc3164Ts = () => {
    const d = new Date();
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${months[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  };

  if (scenario === "fw-to-ssh-chain") {
    const packets: Array<{ protocol: SyslogProtocol; rawPacket: string }> = [
      {
        protocol: "UDP",
        rawPacket: `<164>${rfc3164Ts()} cisco-asa-edge-01 %ASA-4-106023: Deny tcp src outside:${attackerIp}/54321 dst dmz:10.0.10.22/22 by access-group "OUTSIDE_IN" [0x0, 0x0]`,
      },
      {
        protocol: "UDP",
        rawPacket: `<164>${rfc3164Ts()} cisco-asa-edge-01 %ASA-4-106023: Deny tcp src outside:${attackerIp}/54322 dst dmz:10.0.10.22/445 by access-group "OUTSIDE_IN" [0x0, 0x0]`,
      },
      {
        protocol: "TCP",
        rawPacket: `<38>1 ${nowIso()} bastion-ssh-01 sshd 19401 - - Failed password for invalid user admin from ${attackerIp} port 54390 ssh2`,
      },
      {
        protocol: "TCP",
        rawPacket: `<38>1 ${nowIso()} bastion-ssh-01 sshd 19402 - - Failed password for root from ${attackerIp} port 54391 ssh2`,
      },
    ];
    for (const p of packets) {
      await sendSelfTestSyslog(p);
      await new Promise((r) => setTimeout(r, 45));
    }
    return {
      scenario,
      packetsSent: packets.length,
      devicesInvolved: ["cisco-asa-edge-01 (Cisco ASA/FTD)", "bastion-ssh-01 (Linux/Unix Host)"],
      entityKey: attackerIp,
    };
  }

  if (scenario === "multi-fw-sweep") {
    const packets: Array<{ protocol: SyslogProtocol; rawPacket: string }> = [
      {
        protocol: "UDP",
        rawPacket: `<189>date=2026-12-17 time=10:42:01 devname="fw-fortigate-dc1" logid="0000000013" type="traffic" subtype="forward" action="deny" srcip=${attackerIp} srcport=48100 dstip=10.10.1.5 dstport=445 proto=6`,
      },
      {
        protocol: "UDP",
        rawPacket: `<132>${rfc3164Ts()} rtr-mikrotik-branch2 firewall: input-drop in:ether1 out:(unknown 0), src-mac 00:11:22:33:44:55, proto TCP (SYN), ${attackerIp}:48102->10.20.4.12:3389, len 60`,
      },
      {
        protocol: "TCP",
        rawPacket: `<134>${rfc3164Ts()} fw-pfsense-dmz filterlog: 5,,,1000000103,igb0,match,block,in,4,0x0,,55,14210,0,DF,6,tcp,60,${attackerIp},10.30.0.8,48104,22,0,S,12345,,64240,,mss`,
      },
      {
        protocol: "TCP",
        rawPacket: `<134>${rfc3164Ts()} fw-pfsense-dmz filterlog: 5,,,1000000103,igb0,match,block,in,4,0x0,,55,14211,0,DF,6,tcp,60,${attackerIp},10.30.0.8,48105,8080,0,S,12346,,64240,,mss`,
      },
      {
        protocol: "TCP",
        rawPacket: `<134>${rfc3164Ts()} fw-pfsense-dmz filterlog: 5,,,1000000103,igb0,match,block,in,4,0x0,,55,14212,0,DF,6,tcp,60,${attackerIp},10.30.0.8,48106,3306,0,S,12347,,64240,,mss`,
      },
    ];
    for (const p of packets) {
      await sendSelfTestSyslog(p);
      await new Promise((r) => setTimeout(r, 45));
    }
    return {
      scenario,
      packetsSent: packets.length,
      devicesInvolved: [
        "fw-fortigate-dc1 (Fortinet FortiGate)",
        "rtr-mikrotik-branch2 (MikroTik RouterOS)",
        "fw-pfsense-dmz (pfSense)",
      ],
      entityKey: attackerIp,
    };
  }

  if (scenario === "perimeter-to-privesc") {
    const packets: Array<{ protocol: SyslogProtocol; rawPacket: string }> = [
      {
        protocol: "UDP",
        rawPacket: `<130>1 ${nowIso()} pan-fw-edge-01 pan-os - - - 1,2026/12/17 10:45:01,001801001,THREAT,vulnerability,1,2026/12/17 10:45:01,${attackerIp},10.0.20.14,0.0.0.0,0.0.0.0,allow-web,,,web-browsing,vsys1,untrust,trust,eth1/1,eth1/2,syslog,2026/12/17,9911,1,51920,443,0,0,0x0,tcp,alert,"SQL Injection UNION SELECT"`,
      },
      {
        protocol: "TCP",
        rawPacket: `<81>1 ${nowIso()} app-prod-02 sudo 7742 PRIVESC - www-data : user not in sudoers ; TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/bin/sh (src=${attackerIp})`,
      },
    ];
    for (const p of packets) {
      await sendSelfTestSyslog(p);
      await new Promise((r) => setTimeout(r, 50));
    }
    return {
      scenario,
      packetsSent: packets.length,
      devicesInvolved: ["pan-fw-edge-01 (Palo Alto PAN-OS)", "app-prod-02 (Linux/Unix Host)"],
      entityKey: attackerIp,
    };
  }

  const routerHost = `cisco-rtr-core-0${(randOctet % 3) + 1}`;
  const packets: Array<{ protocol: SyslogProtocol; rawPacket: string }> = [
    {
      protocol: "UDP",
      rawPacket: `<188>${rfc3164Ts()} ${routerHost} %SSH-4-LOGIN_FAILED: Login failed for user netadmin from ${attackerIp} port 49210`,
    },
    {
      protocol: "UDP",
      rawPacket: `<188>${rfc3164Ts()} ${routerHost} %SSH-4-LOGIN_FAILED: Login failed for user enable_admin from ${attackerIp} port 49211`,
    },
    {
      protocol: "TCP",
      rawPacket: `<189>${rfc3164Ts()} ${routerHost} %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (${attackerIp})`,
    },
  ];
  for (const p of packets) {
    await sendSelfTestSyslog(p);
    await new Promise((r) => setTimeout(r, 50));
  }
  return {
    scenario: "router-config-tamper",
    packetsSent: packets.length,
    devicesInvolved: [`${routerHost} (Cisco IOS/NX-OS)`],
    entityKey: routerHost,
  };
}
