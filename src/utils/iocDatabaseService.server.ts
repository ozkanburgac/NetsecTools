import Database from "better-sqlite3";
import dns from "dns/promises";
import geoip from "geoip-lite";
import axios from "axios";
import fs from "fs";
import path from "path";
import net from "net";
import { GoogleGenAI, ThinkingLevel } from "@google/genai";

export type IocType = "ip" | "domain" | "url" | "hash" | "cve" | "email";
export type IocVerdict = "Malicious" | "Suspicious" | "Benign" | "Unknown";
export type IocSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";

export interface IocSourceFinding {
  name: string;
  channel: "Internet" | "Google" | "AI" | "Local DB";
  status: "hit" | "clean" | "info" | "unavailable" | "error";
  summary: string;
  url?: string | null;
  details?: Record<string, string | number | boolean>;
}

export interface IocGroundingLink {
  title: string;
  uri: string;
  domain: string;
}

export interface IocRecord {
  id: string;
  indicator: string;
  type: IocType;
  verdict: IocVerdict;
  severity: IocSeverity;
  confidence: number;
  malwareFamily: string;
  threatActor: string;
  mitreTechniques: string[];
  tags: string[];
  summary: string;
  technicalDetails: Record<string, string>;
  sources: IocSourceFinding[];
  groundingLinks: IocGroundingLink[];
  recommendations: string[];
  relatedIndicators: string[];
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
  notes: string;
}

export interface IocQueryModes {
  internet: boolean;
  google: boolean;
  ai: boolean;
}

export interface IocLookupResponse {
  indicator: string;
  normalizedIndicator: string;
  type: IocType;
  queriedAt: string;
  modesExecuted: IocQueryModes;
  matchedInDatabase: boolean;
  databaseRecordId: string | null;
  result: IocRecord;
  searchQueries: string[];
  aiModel: string | null;
  aiError: string | null;
}

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "ioc-database.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS ioc_records (
    id TEXT PRIMARY KEY,
    indicator TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    malware_family TEXT NOT NULL DEFAULT '',
    threat_actor TEXT NOT NULL DEFAULT '',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '',
    technical_details_json TEXT NOT NULL DEFAULT '{}',
    sources_json TEXT NOT NULL DEFAULT '[]',
    grounding_links_json TEXT NOT NULL DEFAULT '[]',
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    related_indicators_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
  );
  CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc_records(type);
  CREATE INDEX IF NOT EXISTS idx_ioc_verdict ON ioc_records(verdict);
  CREATE INDEX IF NOT EXISTS idx_ioc_severity ON ioc_records(severity);
`);

const SEED_IOC_RECORDS: IocRecord[] = [
  {
    id: "ioc-seed-eicar-sha256",
    indicator: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    type: "hash",
    verdict: "Suspicious",
    severity: "Low",
    confidence: 100,
    malwareFamily: "EICAR-Test-File",
    threatActor: "Standard Anti-Malware Test String",
    mitreTechniques: ["T1027 Obfuscated Files or Information"],
    tags: ["eicar", "av-test", "sha256", "validation"],
    summary:
      "Standard EICAR anti-malware test file SHA-256 hash. Used worldwide to verify endpoint AV, CDR, and email security detection pipelines without introducing real malicious code.",
    technicalDetails: {
      Algorithm: "SHA-256",
      "File Size": "68 bytes",
      Classification: "Industry Standard Test Artifact",
    },
    sources: [
      {
        name: "EICAR Standard Reference",
        channel: "Local DB",
        status: "hit",
        summary: "Matches official EICAR anti-malware test signature.",
        url: "https://www.eicar.org/download-anti-malware-testfile/",
      },
    ],
    groundingLinks: [
      {
        title: "EICAR Anti-Malware Testfile",
        uri: "https://www.eicar.org/download-anti-malware-testfile/",
        domain: "eicar.org",
      },
    ],
    recommendations: [
      "Confirm whether this artifact originated from an authorized SOC/EDR validation exercise.",
      "Do not escalate as an active breach unless paired with unauthorized lateral movement.",
    ],
    relatedIndicators: ["44d88612fea8a8f36de82e1278abb02f"],
    firstSeen: "2024-01-15T00:00:00.000Z",
    lastSeen: "2026-12-09T18:00:00.000Z",
    updatedAt: "2026-12-09T18:00:00.000Z",
    notes: "Baseline verification hash for sandbox & endpoint detection health checks.",
  },
  {
    id: "ioc-seed-log4shell-cve",
    indicator: "CVE-2021-44228",
    type: "cve",
    verdict: "Malicious",
    severity: "Critical",
    confidence: 100,
    malwareFamily: "Log4Shell / JNDI Exploit Campaigns",
    threatActor: "Multiple APT & Opportunistic Botnets",
    mitreTechniques: [
      "T1190 Exploit Public-Facing Application",
      "T1059 Command and Scripting Interpreter",
    ],
    tags: ["cisa-kev", "rce", "apache-log4j", "jndi", "cvss-10"],
    summary:
      "Critical remote code execution vulnerability (CVSS 10.0) in Apache Log4j2 JNDI lookup handling. Listed in CISA Known Exploited Vulnerabilities (KEV) and actively scanned across internet-facing Java services.",
    technicalDetails: {
      CVSS: "10.0 (Critical)",
      "CISA KEV": "Yes — Actively Exploited",
      "Affected Software": "Apache Log4j2 2.0-beta9 through 2.14.1",
      Vector: "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    },
    sources: [
      {
        name: "NVD / CISA KEV Catalog",
        channel: "Local DB",
        status: "hit",
        summary: "Confirmed Critical KEV vulnerability with widespread exploitation.",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
      },
    ],
    groundingLinks: [
      {
        title: "NVD - CVE-2021-44228",
        uri: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        domain: "nvd.nist.gov",
      },
    ],
    recommendations: [
      "Upgrade Apache Log4j2 to 2.17.1+ (Java 8+) across all applications and third-party appliances.",
      "Inspect WAF and proxy logs for ${jndi:ldap:// or obfuscated lookup patterns.",
      "Restrict outbound LDAP, RMI, and DNS egress from application servers.",
    ],
    relatedIndicators: ["CVE-2021-45046", "CVE-2021-45105"],
    firstSeen: "2021-12-10T00:00:00.000Z",
    lastSeen: "2026-12-09T12:00:00.000Z",
    updatedAt: "2026-12-09T12:00:00.000Z",
    notes: "Permanent watchlist item for external attack surface scanning.",
  },
  {
    id: "ioc-seed-tor-exit-ip",
    indicator: "185.220.101.5",
    type: "ip",
    verdict: "Malicious",
    severity: "High",
    confidence: 91,
    malwareFamily: "Credential Stuffing & Automated Recon",
    threatActor: "Tor Exit Anonymization Infrastructure",
    mitreTechniques: [
      "T1090.003 Multi-hop Proxy",
      "T1110 Brute Force",
      "T1595 Active Scanning",
    ],
    tags: ["tor-exit", "brute-force", "scanner", "anonymizer"],
    summary:
      "Frequently reported Tor exit relay IP address observed in SSH brute-force attempts, web application vulnerability scanning, and credential stuffing traffic.",
    technicalDetails: {
      ASN: "AS205100 (F3 Netze e.V.)",
      Role: "Public Tor Exit Node",
      "Observed Ports": "22/TCP, 80/TCP, 443/TCP",
    },
    sources: [
      {
        name: "Internal Threat Feed & Tor Exit List",
        channel: "Local DB",
        status: "hit",
        summary: "Flagged for high-volume automated scanning and login abuse.",
      },
    ],
    groundingLinks: [],
    recommendations: [
      "Apply adaptive rate-limiting or MFA challenges on authentication portals for Tor exit traffic.",
      "Block direct SSH/RDP exposure and correlate against SIEM authentication failure spikes.",
    ],
    relatedIndicators: ["185.220.101.1", "185.220.101.4"],
    firstSeen: "2025-03-10T00:00:00.000Z",
    lastSeen: "2026-12-09T21:15:00.000Z",
    updatedAt: "2026-12-09T21:15:00.000Z",
    notes: "Correlated with SIEM Threat History brute-force alerts.",
  },
  {
    id: "ioc-seed-phish-domain",
    indicator: "verify-secure-account-login.xyz",
    type: "domain",
    verdict: "Malicious",
    severity: "High",
    confidence: 88,
    malwareFamily: "AiTM Credential Phishing Kit",
    threatActor: "Financially Motivated Phishing Cluster",
    mitreTechniques: [
      "T1566.002 Spearphishing Link",
      "T1539 Steal Web Session Cookie",
    ],
    tags: ["phishing", "aitm", "credential-harvest", "newly-registered"],
    summary:
      "Lookalike credential-harvesting domain targeting corporate SSO portals using adversary-in-the-middle reverse-proxy templates to capture session cookies.",
    technicalDetails: {
      TLD: ".xyz",
      Category: "Credential Phishing / Brand Impersonation",
      "DNS Risk": "High-risk newly observed domain pattern",
    },
    sources: [
      {
        name: "Internal Phishing Watchlist",
        channel: "Local DB",
        status: "hit",
        summary: "Matched credential-harvesting domain pattern and phishing telemetry.",
      },
    ],
    groundingLinks: [],
    recommendations: [
      "Sinkhole domain in corporate DNS resolvers and block in secure web gateway.",
      "Search mail gateway logs for delivered links and revoke sessions for impacted users.",
    ],
    relatedIndicators: ["http://verify-secure-account-login.xyz/auth"],
    firstSeen: "2026-11-02T00:00:00.000Z",
    lastSeen: "2026-12-08T14:30:00.000Z",
    updatedAt: "2026-12-08T14:30:00.000Z",
    notes: "Blocked on perimeter DNS RPZ.",
  },
  {
    id: "ioc-seed-fortinet-cve",
    indicator: "CVE-2024-21762",
    type: "cve",
    verdict: "Malicious",
    severity: "Critical",
    confidence: 99,
    malwareFamily: "Edge Appliance Exploitation",
    threatActor: "State-Sponsored & Ransomware Initial Access Brokers",
    mitreTechniques: [
      "T1190 Exploit Public-Facing Application",
      "T1133 External Remote Services",
    ],
    tags: ["cisa-kev", "fortios", "ssl-vpn", "out-of-bounds-write"],
    summary:
      "Out-of-bounds write vulnerability in Fortinet FortiOS SSL VPN allowing unauthenticated remote code execution via specially crafted HTTP requests. Confirmed in CISA KEV.",
    technicalDetails: {
      CVSS: "9.8 (Critical)",
      "CISA KEV": "Yes — Actively Exploited",
      "Affected Product": "Fortinet FortiOS SSL VPN",
    },
    sources: [
      {
        name: "CISA KEV & NVD",
        channel: "Local DB",
        status: "hit",
        summary: "High-priority perimeter SSL VPN RCE actively exploited in the wild.",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
      },
    ],
    groundingLinks: [
      {
        title: "NVD - CVE-2024-21762",
        uri: "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
        domain: "nvd.nist.gov",
      },
    ],
    recommendations: [
      "Immediately patch FortiOS appliances to vendor-remediated firmware versions.",
      "Disable SSL VPN if unused and audit firewall configurations for unauthorized admin accounts.",
    ],
    relatedIndicators: ["CVE-2023-27997"],
    firstSeen: "2024-02-09T00:00:00.000Z",
    lastSeen: "2026-12-07T09:00:00.000Z",
    updatedAt: "2026-12-07T09:00:00.000Z",
    notes: "Verify perimeter VPN inventory weekly.",
  },
  {
    id: "ioc-seed-c2-url",
    indicator: "http://update-cdn-telemetry.top/stage2/loader.bin",
    type: "url",
    verdict: "Malicious",
    severity: "Critical",
    confidence: 93,
    malwareFamily: "Lumma / InfoStealer Dropper Pattern",
    threatActor: "Commodity MaaS Distribution Network",
    mitreTechniques: [
      "T1105 Ingress Tool Transfer",
      "T1071.001 Web Protocols",
    ],
    tags: ["dropper", "stage2", "infostealer", "c2-url"],
    summary:
      "Suspicious HTTP binary staging URL pattern associated with commodity stealer payloads delivered via malvertising and fake browser update lures.",
    technicalDetails: {
      Protocol: "Unencrypted HTTP",
      "Payload Path": "/stage2/loader.bin",
      Risk: "Direct binary dropper pattern",
    },
    sources: [
      {
        name: "Internal Malware Distribution Watchlist",
        channel: "Local DB",
        status: "hit",
        summary: "Matched stage-2 dropper URL signature.",
      },
    ],
    groundingLinks: [],
    recommendations: [
      "Block URL and parent domain at web proxy and firewall.",
      "Hunt EDR telemetry for curl, PowerShell, or mshta child processes fetching .bin payloads.",
    ],
    relatedIndicators: ["update-cdn-telemetry.top"],
    firstSeen: "2026-10-18T00:00:00.000Z",
    lastSeen: "2026-12-06T16:40:00.000Z",
    updatedAt: "2026-12-06T16:40:00.000Z",
    notes: "Added from phishing sandbox triage.",
  },
  {
    id: "ioc-seed-bec-email",
    indicator: "billing-urgent@invoices-verify-portal.net",
    type: "email",
    verdict: "Suspicious",
    severity: "Medium",
    confidence: 82,
    malwareFamily: "Business Email Compromise (BEC)",
    threatActor: "Invoice Fraud Campaign",
    mitreTechniques: ["T1566.001 Spearphishing Attachment", "T1598 Phishing for Information"],
    tags: ["bec", "invoice-fraud", "spoofing", "email-ioc"],
    summary:
      "Sender address linked to fraudulent wire-transfer and invoice-redirection lures targeting finance teams with newly provisioned lookalike domains.",
    technicalDetails: {
      Domain: "invoices-verify-portal.net",
      Pattern: "Urgent billing impersonation",
    },
    sources: [
      {
        name: "Email Security Watchlist",
        channel: "Local DB",
        status: "hit",
        summary: "Reported in BEC invoice fraud telemetry.",
      },
    ],
    groundingLinks: [],
    recommendations: [
      "Enforce strict DMARC reject policies and external sender warning banners.",
      "Quarantine matching messages and verify vendor bank-detail changes out-of-band.",
    ],
    relatedIndicators: ["invoices-verify-portal.net"],
    firstSeen: "2026-09-24T00:00:00.000Z",
    lastSeen: "2026-12-05T11:20:00.000Z",
    updatedAt: "2026-12-05T11:20:00.000Z",
    notes: "Flagged during quarterly phishing audit.",
  },
  {
    id: "ioc-seed-google-dns",
    indicator: "8.8.8.8",
    type: "ip",
    verdict: "Benign",
    severity: "Info",
    confidence: 100,
    malwareFamily: "None",
    threatActor: "Google LLC Public DNS",
    mitreTechniques: [],
    tags: ["allowlisted", "dns-resolver", "google", "benign-baseline"],
    summary:
      "Trusted Google Public DNS anycast resolver (AS15169). Safe baseline indicator used to validate false-positive suppression in SIEM and DNS tunneling rules.",
    technicalDetails: {
      ASN: "AS15169 (Google LLC)",
      Hostname: "dns.google",
      Service: "Public Recursive DNS (UDP/TCP 53, DoH, DoT)",
    },
    sources: [
      {
        name: "Verified Infrastructure Allowlist",
        channel: "Local DB",
        status: "clean",
        summary: "Confirmed benign global anycast resolver.",
      },
    ],
    groundingLinks: [],
    recommendations: [
      "Keep allowlisted for diagnostic reachability, while monitoring unexpected DNS bypass if corporate policy mandates internal resolvers only.",
    ],
    relatedIndicators: ["8.8.4.4", "dns.google"],
    firstSeen: "2023-01-01T00:00:00.000Z",
    lastSeen: "2026-12-10T00:00:00.000Z",
    updatedAt: "2026-12-10T00:00:00.000Z",
    notes: "Known benign reference IP.",
  },
];

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function rowToRecord(row: any): IocRecord {
  return {
    id: String(row.id),
    indicator: String(row.indicator),
    type: normalizeIocType(row.type),
    verdict: normalizeVerdict(row.verdict),
    severity: normalizeSeverity(row.severity),
    confidence: Math.max(0, Math.min(100, Number(row.confidence) || 0)),
    malwareFamily: String(row.malware_family || ""),
    threatActor: String(row.threat_actor || ""),
    mitreTechniques: safeJsonParse<string[]>(row.mitre_techniques_json, []),
    tags: safeJsonParse<string[]>(row.tags_json, []),
    summary: String(row.summary || ""),
    technicalDetails: safeJsonParse<Record<string, string>>(row.technical_details_json, {}),
    sources: safeJsonParse<IocSourceFinding[]>(row.sources_json, []),
    groundingLinks: safeJsonParse<IocGroundingLink[]>(row.grounding_links_json, []),
    recommendations: safeJsonParse<string[]>(row.recommendations_json, []),
    relatedIndicators: safeJsonParse<string[]>(row.related_indicators_json, []),
    firstSeen: String(row.first_seen || new Date().toISOString()),
    lastSeen: String(row.last_seen || new Date().toISOString()),
    updatedAt: String(row.updated_at || new Date().toISOString()),
    notes: String(row.notes || ""),
  };
}

const insertStmt = db.prepare(`
  INSERT INTO ioc_records (
    id, indicator, type, verdict, severity, confidence,
    malware_family, threat_actor, mitre_techniques_json, tags_json,
    summary, technical_details_json, sources_json, grounding_links_json,
    recommendations_json, related_indicators_json, first_seen, last_seen,
    updated_at, notes
  ) VALUES (
    @id, @indicator, @type, @verdict, @severity, @confidence,
    @malware_family, @threat_actor, @mitre_techniques_json, @tags_json,
    @summary, @technical_details_json, @sources_json, @grounding_links_json,
    @recommendations_json, @related_indicators_json, @first_seen, @last_seen,
    @updated_at, @notes
  )
  ON CONFLICT(indicator) DO UPDATE SET
    type = excluded.type,
    verdict = excluded.verdict,
    severity = excluded.severity,
    confidence = excluded.confidence,
    malware_family = excluded.malware_family,
    threat_actor = excluded.threat_actor,
    mitre_techniques_json = excluded.mitre_techniques_json,
    tags_json = excluded.tags_json,
    summary = excluded.summary,
    technical_details_json = excluded.technical_details_json,
    sources_json = excluded.sources_json,
    grounding_links_json = excluded.grounding_links_json,
    recommendations_json = excluded.recommendations_json,
    related_indicators_json = excluded.related_indicators_json,
    last_seen = excluded.last_seen,
    updated_at = excluded.updated_at,
    notes = CASE WHEN excluded.notes <> '' THEN excluded.notes ELSE ioc_records.notes END
`);

function seedInitialRecordsIfEmpty() {
  const row = db.prepare("SELECT COUNT(*) as cnt FROM ioc_records").get() as { cnt: number };
  if (row && row.cnt === 0) {
    const tx = db.transaction((items: IocRecord[]) => {
      for (const item of items) {
        saveIocRecordInternal(item);
      }
    });
    tx(SEED_IOC_RECORDS);
  }
}

function saveIocRecordInternal(record: IocRecord): IocRecord {
  insertStmt.run({
    id: record.id,
    indicator: record.indicator,
    type: record.type,
    verdict: record.verdict,
    severity: record.severity,
    confidence: Math.max(0, Math.min(100, Math.round(record.confidence))),
    malware_family: record.malwareFamily.slice(0, 120),
    threat_actor: record.threatActor.slice(0, 120),
    mitre_techniques_json: JSON.stringify(record.mitreTechniques.slice(0, 16)),
    tags_json: JSON.stringify(record.tags.slice(0, 20)),
    summary: record.summary.slice(0, 2500),
    technical_details_json: JSON.stringify(record.technicalDetails),
    sources_json: JSON.stringify(record.sources.slice(0, 20)),
    grounding_links_json: JSON.stringify(record.groundingLinks.slice(0, 20)),
    recommendations_json: JSON.stringify(record.recommendations.slice(0, 12)),
    related_indicators_json: JSON.stringify(record.relatedIndicators.slice(0, 20)),
    first_seen: record.firstSeen,
    last_seen: record.lastSeen,
    updated_at: record.updatedAt,
    notes: record.notes.slice(0, 2000),
  });
  const stored = db
    .prepare("SELECT * FROM ioc_records WHERE indicator = ?")
    .get(record.indicator);
  return rowToRecord(stored);
}

seedInitialRecordsIfEmpty();

export function refangIndicator(raw: string): string {
  return String(raw || "")
    .trim()
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().startsWith("hxxps") ? "https://" : "http://"))
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, ".")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]/g, "@")
    .trim();
}

export function detectIocType(rawInput: string): IocType {
  const val = refangIndicator(rawInput);
  if (/^CVE-\d{4}-\d{4,7}$/i.test(val)) return "cve";
  if (/^[a-fA-F0-9]{32}$/.test(val) || /^[a-fA-F0-9]{40}$/.test(val) || /^[a-fA-F0-9]{64}$/.test(val)) {
    return "hash";
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val)) return "email";
  if (/^https?:\/\//i.test(val)) return "url";
  if (net.isIP(val) !== 0) return "ip";
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}$/.test(val)) return "domain";
  if (val.includes("/") && val.includes(".")) return "url";
  return "domain";
}

function normalizeIocType(raw: unknown): IocType {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "ip" || s === "domain" || s === "url" || s === "hash" || s === "cve" || s === "email") {
    return s;
  }
  return "domain";
}

function normalizeVerdict(raw: unknown): IocVerdict {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "malicious") return "Malicious";
  if (s === "suspicious") return "Suspicious";
  if (s === "benign" || s === "clean" || s === "safe") return "Benign";
  return "Unknown";
}

function normalizeSeverity(raw: unknown): IocSeverity {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "critical" || s === "crit") return "Critical";
  if (s === "high") return "High";
  if (s === "medium" || s === "med") return "Medium";
  if (s === "low") return "Low";
  return "Info";
}

export function sanitizeIocTags(rawTags: unknown): string[] {
  if (!Array.isArray(rawTags)) return [];
  const unique = new Set<string>();
  for (const raw of rawTags) {
    if (typeof raw !== "string") continue;
    const cleaned = raw
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._:/ -]/g, "")
      .replace(/\s+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32);
    if (cleaned) {
      unique.add(cleaned);
      if (unique.size >= 20) break;
    }
  }
  return Array.from(unique);
}

function sanitizeHttpUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function extractDomainFromUri(uri: string): string {
  try {
    return new URL(uri).hostname.replace(/^www\./i, "");
  } catch {
    return "web";
  }
}

function isPrivateOrReservedIp(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
    return true;
  }
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function normalizeIndicatorKey(indicator: string, type: IocType): string {
  const refanged = refangIndicator(indicator);
  if (type === "cve") return refanged.toUpperCase();
  if (type === "hash" || type === "domain" || type === "email") return refanged.toLowerCase();
  return refanged;
}

export function listIocRecords(filters?: {
  q?: string;
  type?: string;
  verdict?: string;
  severity?: string;
  tag?: string;
}): IocRecord[] {
  const conditions: string[] = [];
  const params: Record<string, string> = {};

  if (filters?.type && filters.type !== "all") {
    conditions.push("type = @type");
    params.type = normalizeIocType(filters.type);
  }
  if (filters?.verdict && filters.verdict !== "all") {
    conditions.push("verdict = @verdict");
    params.verdict = normalizeVerdict(filters.verdict);
  }
  if (filters?.severity && filters.severity !== "all") {
    conditions.push("severity = @severity");
    params.severity = normalizeSeverity(filters.severity);
  }
  if (filters?.tag && filters.tag !== "all" && filters.tag.trim()) {
    const cleanTag = sanitizeIocTags([filters.tag])[0];
    if (cleanTag) {
      conditions.push("LOWER(tags_json) LIKE @tag");
      params.tag = `%"${cleanTag}"%`;
    }
  }
  if (filters?.q && filters.q.trim()) {
    conditions.push(
      "(LOWER(indicator) LIKE @q OR LOWER(malware_family) LIKE @q OR LOWER(threat_actor) LIKE @q OR LOWER(summary) LIKE @q OR LOWER(tags_json) LIKE @q OR LOWER(notes) LIKE @q)"
    );
    params.q = `%${filters.q.trim().toLowerCase()}%`;
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
  const sql = `SELECT * FROM ioc_records ${whereClause} ORDER BY updated_at DESC LIMIT 250`;
  const rows = db.prepare(sql).all(params);
  return rows.map(rowToRecord);
}

export function getIocRecordByIndicator(indicator: string): IocRecord | null {
  const refanged = refangIndicator(indicator);
  const type = detectIocType(refanged);
  const key = normalizeIndicatorKey(refanged, type);
  const row = db
    .prepare("SELECT * FROM ioc_records WHERE LOWER(indicator) = LOWER(?) LIMIT 1")
    .get(key);
  return row ? rowToRecord(row) : null;
}

export function upsertIocRecord(input: Partial<IocRecord> & { indicator: string }): IocRecord {
  const refanged = refangIndicator(input.indicator);
  if (!refanged || refanged.length > 512) {
    throw new Error("Indicator must be between 1 and 512 characters.");
  }
  const type = input.type ? normalizeIocType(input.type) : detectIocType(refanged);
  const normalized = normalizeIndicatorKey(refanged, type);
  const existing = getIocRecordByIndicator(normalized);
  const nowIso = new Date().toISOString();

  const record: IocRecord = {
    id: existing?.id || input.id || `ioc-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    indicator: normalized,
    type,
    verdict: input.verdict ? normalizeVerdict(input.verdict) : existing?.verdict || "Unknown",
    severity: input.severity ? normalizeSeverity(input.severity) : existing?.severity || "Info",
    confidence:
      typeof input.confidence === "number" && Number.isFinite(input.confidence)
        ? Math.max(0, Math.min(100, Math.round(input.confidence)))
        : existing?.confidence ?? 50,
    malwareFamily: String(input.malwareFamily ?? existing?.malwareFamily ?? "").trim(),
    threatActor: String(input.threatActor ?? existing?.threatActor ?? "").trim(),
    mitreTechniques: Array.isArray(input.mitreTechniques)
      ? input.mitreTechniques.map((s) => String(s).trim()).filter(Boolean)
      : existing?.mitreTechniques || [],
    tags: Array.isArray(input.tags) ? sanitizeIocTags(input.tags) : existing?.tags || [],
    summary: String(input.summary ?? existing?.summary ?? "").trim(),
    technicalDetails:
      input.technicalDetails && typeof input.technicalDetails === "object"
        ? Object.fromEntries(
            Object.entries(input.technicalDetails).map(([k, v]) => [String(k).slice(0, 60), String(v).slice(0, 300)])
          )
        : existing?.technicalDetails || {},
    sources: Array.isArray(input.sources) ? input.sources : existing?.sources || [],
    groundingLinks: Array.isArray(input.groundingLinks)
      ? input.groundingLinks
          .map((l) => {
            const uri = sanitizeHttpUrl(l?.uri);
            if (!uri) return null;
            return {
              title: String(l?.title || extractDomainFromUri(uri)).slice(0, 140),
              uri,
              domain: extractDomainFromUri(uri),
            };
          })
          .filter((l): l is IocGroundingLink => Boolean(l))
      : existing?.groundingLinks || [],
    recommendations: Array.isArray(input.recommendations)
      ? input.recommendations.map((s) => String(s).trim()).filter(Boolean)
      : existing?.recommendations || [],
    relatedIndicators: Array.isArray(input.relatedIndicators)
      ? input.relatedIndicators.map((s) => String(s).trim()).filter(Boolean)
      : existing?.relatedIndicators || [],
    firstSeen: existing?.firstSeen || input.firstSeen || nowIso,
    lastSeen: nowIso,
    updatedAt: nowIso,
    notes: String(input.notes ?? existing?.notes ?? "").trim(),
  };

  return saveIocRecordInternal(record);
}

export function updateIocRecordMeta(
  id: string,
  patch: { notes?: string; verdict?: IocVerdict; severity?: IocSeverity; tags?: string[] }
): IocRecord | null {
  const row = db.prepare("SELECT * FROM ioc_records WHERE id = ?").get(id);
  if (!row) return null;
  const current = rowToRecord(row);
  const updated: IocRecord = {
    ...current,
    notes: patch.notes !== undefined ? String(patch.notes).trim().slice(0, 2000) : current.notes,
    verdict: patch.verdict !== undefined ? normalizeVerdict(patch.verdict) : current.verdict,
    severity: patch.severity !== undefined ? normalizeSeverity(patch.severity) : current.severity,
    tags: Array.isArray(patch.tags) ? sanitizeIocTags(patch.tags) : current.tags,
    updatedAt: new Date().toISOString(),
  };
  return saveIocRecordInternal(updated);
}

export function deleteIocRecord(id: string): boolean {
  const result = db.prepare("DELETE FROM ioc_records WHERE id = ?").run(id);
  return result.changes > 0;
}

// --- Live Internet Enrichment Helpers (Allowlisted Public Endpoints Only) ---

async function runInternetEnrichment(
  indicator: string,
  type: IocType
): Promise<{
  sources: IocSourceFinding[];
  technicalDetails: Record<string, string>;
  tags: string[];
  internetVerdictHint: IocVerdict | null;
  internetSeverityHint: IocSeverity | null;
  internetConfidenceHint: number | null;
  malwareFamilyHint: string;
  relatedIndicators: string[];
}> {
  const sources: IocSourceFinding[] = [];
  const technicalDetails: Record<string, string> = {};
  const tags: string[] = [];
  const relatedIndicators: string[] = [];
  let internetVerdictHint: IocVerdict | null = null;
  let internetSeverityHint: IocSeverity | null = null;
  let internetConfidenceHint: number | null = null;
  let malwareFamilyHint = "";

  const tasks: Array<Promise<void>> = [];

  if (type === "ip") {
    if (isPrivateOrReservedIp(indicator)) {
      technicalDetails["IP Scope"] = "Private / Loopback / Reserved (RFC 1918 / RFC 6890)";
      sources.push({
        name: "IP Scope Validator",
        channel: "Internet",
        status: "info",
        summary: "Private or reserved internal network address — external public feed lookup skipped.",
      });
      return {
        sources,
        technicalDetails,
        tags: ["private-ip", "internal"],
        internetVerdictHint: "Unknown",
        internetSeverityHint: "Info",
        internetConfidenceHint: 80,
        malwareFamilyHint: "",
        relatedIndicators: [],
      };
    }

    const geo = geoip.lookup(indicator);
    if (geo) {
      const location = [geo.city, geo.region, geo.country].filter(Boolean).join(", ");
      technicalDetails["Geolocation"] = location || geo.country || "Unknown";
      if (geo.timezone) technicalDetails["Timezone"] = geo.timezone;
      sources.push({
        name: "GeoIP Registry",
        channel: "Internet",
        status: "info",
        summary: `Located in ${location || geo.country || "Unknown"} (${geo.ll ? geo.ll.join(", ") : "N/A"}).`,
      });
    }

    tasks.push(
      dns
        .reverse(indicator)
        .then((hosts) => {
          if (hosts.length > 0) {
            technicalDetails["Reverse DNS (PTR)"] = hosts.slice(0, 3).join(", ");
            relatedIndicators.push(...hosts.slice(0, 3));
            sources.push({
              name: "Reverse DNS (PTR)",
              channel: "Internet",
              status: "info",
              summary: `PTR resolves to ${hosts.slice(0, 2).join(", ")}.`,
            });
          }
        })
        .catch(() => {
          sources.push({
            name: "Reverse DNS (PTR)",
            channel: "Internet",
            status: "info",
            summary: "No PTR reverse DNS record published.",
          });
        })
    );

    tasks.push(
      axios
        .get(`https://rdap.arin.net/registry/ip/${encodeURIComponent(indicator)}`, {
          timeout: 4500,
          headers: { Accept: "application/rdap+json", "User-Agent": "NetSecTool-IOC/1.0" },
        })
        .then((resp) => {
          const d = resp.data || {};
          const netName = d.name || d.handle || "";
          const cidr = Array.isArray(d.cidr0_cidrs) && d.cidr0_cidrs[0]
            ? `${d.cidr0_cidrs[0].v4prefix || d.cidr0_cidrs[0].v6prefix}/${d.cidr0_cidrs[0].length}`
            : "";
          if (netName) technicalDetails["RDAP Network"] = String(netName);
          if (cidr) technicalDetails["CIDR Block"] = cidr;
          if (d.country) technicalDetails["Registry Country"] = String(d.country);
          sources.push({
            name: "RDAP IP Registry",
            channel: "Internet",
            status: "info",
            summary: netName
              ? `Registered block ${netName}${cidr ? ` (${cidr})` : ""}.`
              : "RDAP registry metadata retrieved.",
            url: `https://rdap.arin.net/registry/ip/${encodeURIComponent(indicator)}`,
          });
        })
        .catch(() => {
          sources.push({
            name: "RDAP IP Registry",
            channel: "Internet",
            status: "unavailable",
            summary: "RDAP upstream did not return registry details within timeout.",
          });
        })
    );

    tasks.push(
      axios
        .post(
          "https://urlhaus-api.abuse.ch/v1/host/",
          new URLSearchParams({ host: indicator }).toString(),
          {
            timeout: 4500,
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
              "User-Agent": "NetSecTool-IOC/1.0",
            },
          }
        )
        .then((resp) => {
          const d = resp.data || {};
          if (d.query_status === "ok") {
            const urlCount = Number(d.url_count) || 0;
            technicalDetails["URLhaus Malicious URLs"] = String(urlCount);
            if (urlCount > 0) {
              internetVerdictHint = "Malicious";
              internetSeverityHint = urlCount >= 5 ? "Critical" : "High";
              internetConfidenceHint = 92;
              tags.push("urlhaus", "malware-host");
              sources.push({
                name: "Abuse.ch URLhaus",
                channel: "Internet",
                status: "hit",
                summary: `Listed with ${urlCount} malicious payload URL(s) on URLhaus.`,
                url: sanitizeHttpUrl(d.urlhaus_reference),
              });
            } else {
              sources.push({
                name: "Abuse.ch URLhaus",
                channel: "Internet",
                status: "clean",
                summary: "No active malicious URLs reported for this host.",
              });
            }
          } else {
            sources.push({
              name: "Abuse.ch URLhaus",
              channel: "Internet",
              status: "clean",
              summary: "Not listed in URLhaus malware distribution database.",
            });
          }
        })
        .catch(() => {
          sources.push({
            name: "Abuse.ch URLhaus",
            channel: "Internet",
            status: "unavailable",
            summary: "URLhaus API unavailable or rate-limited.",
          });
        })
    );
  }

  if (type === "domain" || type === "url" || type === "email") {
    let host = indicator;
    if (type === "url") {
      try {
        host = new URL(indicator.startsWith("http") ? indicator : `https://${indicator}`).hostname;
      } catch {
        host = indicator.split("/")[0];
      }
    } else if (type === "email") {
      host = indicator.split("@")[1] || "";
    }

    if (host && /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}$/.test(host)) {
      technicalDetails["Host Domain"] = host;
      tasks.push(
        Promise.allSettled([
          dns.resolve4(host),
          dns.resolveMx(host),
          dns.resolveTxt(host),
        ]).then(([aRes, mxRes, txtRes]) => {
          const ips = aRes.status === "fulfilled" ? aRes.value : [];
          const mx = mxRes.status === "fulfilled" ? mxRes.value.map((m) => m.exchange) : [];
          const txt = txtRes.status === "fulfilled" ? txtRes.value.map((t) => t.join("")) : [];
          if (ips.length > 0) {
            technicalDetails["DNS A Records"] = ips.slice(0, 4).join(", ");
            relatedIndicators.push(...ips.slice(0, 3));
          }
          if (mx.length > 0) {
            technicalDetails["DNS MX Records"] = mx.slice(0, 3).join(", ");
          }
          const spf = txt.find((t) => t.toLowerCase().startsWith("v=spf1"));
          if (spf) technicalDetails["SPF Policy"] = spf.slice(0, 120);
          sources.push({
            name: "Live DNS Resolution",
            channel: "Internet",
            status: ips.length > 0 || mx.length > 0 ? "info" : "unavailable",
            summary:
              ips.length > 0
                ? `Resolved A records: ${ips.slice(0, 3).join(", ")}${mx.length ? ` · MX: ${mx[0]}` : ""}.`
                : mx.length > 0
                ? `Resolved MX: ${mx.slice(0, 2).join(", ")}.`
                : "Domain did not resolve active A or MX records (NXDOMAIN or parked).",
          });
        })
      );

      tasks.push(
        axios
          .post(
            type === "url"
              ? "https://urlhaus-api.abuse.ch/v1/url/"
              : "https://urlhaus-api.abuse.ch/v1/host/",
            new URLSearchParams(type === "url" ? { url: indicator } : { host }).toString(),
            {
              timeout: 4500,
              headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "NetSecTool-IOC/1.0",
              },
            }
          )
          .then((resp) => {
            const d = resp.data || {};
            if (d.query_status === "ok" && (d.url_status || Number(d.url_count) > 0)) {
              internetVerdictHint = "Malicious";
              internetSeverityHint = "High";
              internetConfidenceHint = 93;
              if (d.threat) malwareFamilyHint = String(d.threat);
              if (Array.isArray(d.tags)) {
                tags.push(...d.tags.map((t: unknown) => String(t).toLowerCase()));
              }
              tags.push("urlhaus");
              sources.push({
                name: "Abuse.ch URLhaus",
                channel: "Internet",
                status: "hit",
                summary:
                  type === "url"
                    ? `Active URLhaus match (${d.url_status || "listed"} · threat: ${d.threat || "malware"}).`
                    : `Host listed with ${d.url_count || 1} malicious URL(s).`,
                url: sanitizeHttpUrl(d.urlhaus_reference),
              });
            } else {
              sources.push({
                name: "Abuse.ch URLhaus",
                channel: "Internet",
                status: "clean",
                summary: "No malicious entries found in URLhaus.",
              });
            }
          })
          .catch(() => {
            sources.push({
              name: "Abuse.ch URLhaus",
              channel: "Internet",
              status: "unavailable",
              summary: "URLhaus query timed out or rate-limited.",
            });
          })
      );
    }
  }

  if (type === "hash") {
    const alg = indicator.length === 64 ? "SHA-256" : indicator.length === 40 ? "SHA-1" : "MD5";
    technicalDetails["Hash Algorithm"] = alg;
    if (
      indicator.toLowerCase() ===
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" ||
      indicator.toLowerCase() === "44d88612fea8a8f36de82e1278abb02f"
    ) {
      internetVerdictHint = "Suspicious";
      internetSeverityHint = "Low";
      internetConfidenceHint = 100;
      malwareFamilyHint = "EICAR-Test-File";
      tags.push("eicar", "test-signature");
    }

    if (alg === "SHA-256" || alg === "MD5") {
      const payloadParam = alg === "SHA-256" ? { sha256_hash: indicator } : { md5_hash: indicator };
      tasks.push(
        axios
          .post(
            "https://urlhaus-api.abuse.ch/v1/payload/",
            new URLSearchParams(payloadParam).toString(),
            {
              timeout: 4500,
              headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "NetSecTool-IOC/1.0",
              },
            }
          )
          .then((resp) => {
            const d = resp.data || {};
            if (d.query_status === "ok" && d.md5_hash) {
              internetVerdictHint = "Malicious";
              internetSeverityHint = "Critical";
              internetConfidenceHint = 95;
              if (d.signature) malwareFamilyHint = String(d.signature);
              if (d.file_type) technicalDetails["File Type"] = String(d.file_type);
              if (d.file_size) technicalDetails["File Size"] = `${d.file_size} bytes`;
              tags.push("urlhaus-payload", "malware-binary");
              sources.push({
                name: "Abuse.ch URLhaus Payload",
                channel: "Internet",
                status: "hit",
                summary: `Known malware payload${d.signature ? ` (${d.signature})` : ""} observed in ${d.url_count || 1} distribution URL(s).`,
                url: sanitizeHttpUrl(d.urlhaus_download),
              });
            } else {
              sources.push({
                name: "Abuse.ch URLhaus Payload",
                channel: "Internet",
                status: "clean",
                summary: "Hash not present in URLhaus payload repository.",
              });
            }
          })
          .catch(() => {
            sources.push({
              name: "Abuse.ch URLhaus Payload",
              channel: "Internet",
              status: "unavailable",
              summary: "URLhaus payload API unavailable.",
            });
          })
      );
    }
  }

  if (type === "cve") {
    const cveId = indicator.toUpperCase();
    tasks.push(
      axios
        .get(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`, {
          timeout: 5500,
          headers: { "User-Agent": "NetSecTool-IOC/1.0" },
        })
        .then((resp) => {
          const vuln = resp.data?.vulnerabilities?.[0]?.cve;
          if (vuln) {
            const desc =
              vuln.descriptions?.find((x: any) => x.lang === "en")?.value || "";
            const metricsV31 = vuln.metrics?.cvssMetricV31?.[0]?.cvssData;
            const metricsV30 = vuln.metrics?.cvssMetricV30?.[0]?.cvssData;
            const cvss = metricsV31 || metricsV30;
            const baseScore = cvss?.baseScore;
            if (baseScore !== undefined) {
              technicalDetails["CVSS Score"] = `${baseScore} (${cvss.baseSeverity || "Scored"})`;
              if (cvss.vectorString) technicalDetails["CVSS Vector"] = String(cvss.vectorString);
              internetVerdictHint = baseScore >= 7 ? "Malicious" : "Suspicious";
              internetSeverityHint =
                baseScore >= 9 ? "Critical" : baseScore >= 7 ? "High" : baseScore >= 4 ? "Medium" : "Low";
              internetConfidenceHint = 98;
            }
            if (vuln.published) technicalDetails["NVD Published"] = String(vuln.published).slice(0, 10);
            if (vuln.cisaExploitAdd) {
              technicalDetails["CISA KEV Added"] = String(vuln.cisaExploitAdd);
              tags.push("cisa-kev");
            }
            tags.push("nvd", "cve");
            sources.push({
              name: "NIST NVD 2.0 API",
              channel: "Internet",
              status: "hit",
              summary: desc ? desc.slice(0, 220) : `Official NVD record retrieved for ${cveId}.`,
              url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`,
            });
          } else {
            sources.push({
              name: "NIST NVD 2.0 API",
              channel: "Internet",
              status: "info",
              summary: `No published NVD record found for ${cveId}.`,
            });
          }
        })
        .catch(() => {
          sources.push({
            name: "NIST NVD 2.0 API",
            channel: "Internet",
            status: "unavailable",
            summary: "NVD API timed out or rate-limited.",
          });
        })
    );
  }

  // ThreatFox query for IP, domain, URL, hash
  if (type === "ip" || type === "domain" || type === "url" || type === "hash") {
    tasks.push(
      axios
        .post(
          "https://threatfox-api.abuse.ch/api/v1/",
          { query: "search_ioc", search_term: indicator },
          {
            timeout: 4000,
            headers: {
              "Content-Type": "application/json",
              "User-Agent": "NetSecTool-IOC/1.0",
            },
          }
        )
        .then((resp) => {
          const d = resp.data || {};
          if (d.query_status === "ok" && Array.isArray(d.data) && d.data.length > 0) {
            const top = d.data[0];
            internetVerdictHint = "Malicious";
            internetSeverityHint = (Number(top.confidence_level) || 0) >= 80 ? "Critical" : "High";
            internetConfidenceHint = Math.max(internetConfidenceHint || 0, Number(top.confidence_level) || 90);
            if (top.malware_printable) malwareFamilyHint = String(top.malware_printable);
            if (Array.isArray(top.tags)) {
              tags.push(...top.tags.map((t: unknown) => String(t).toLowerCase()));
            }
            tags.push("threatfox");
            sources.push({
              name: "Abuse.ch ThreatFox",
              channel: "Internet",
              status: "hit",
              summary: `Matched ${d.data.length} ThreatFox IOC record(s): ${top.malware_printable || top.threat_type || "Malware"} (confidence ${top.confidence_level || 90}%).`,
              url: sanitizeHttpUrl(top.reference) || "https://threatfox.abuse.ch/",
            });
          } else if (d.query_status === "no_result") {
            sources.push({
              name: "Abuse.ch ThreatFox",
              channel: "Internet",
              status: "clean",
              summary: "No matching records in ThreatFox IOC feed.",
            });
          }
        })
        .catch(() => {
          // ThreatFox may require auth key or rate limit; report cleanly without failing
          sources.push({
            name: "Abuse.ch ThreatFox",
            channel: "Internet",
            status: "unavailable",
            summary: "ThreatFox public endpoint unavailable or requires API auth.",
          });
        })
    );
  }

  await Promise.allSettled(tasks);

  return {
    sources,
    technicalDetails,
    tags: Array.from(new Set(tags)),
    internetVerdictHint,
    internetSeverityHint,
    internetConfidenceHint,
    malwareFamilyHint,
    relatedIndicators: Array.from(new Set(relatedIndicators)),
  };
}

// --- Server-Side Gemini AI + Google Search Grounding ---

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || !apiKey.trim()) {
    const err: any = new Error(
      "GEMINI_API_KEY is not configured. Please check your Gemini API key in Settings > Secrets."
    );
    err.statusCode = 400;
    throw err;
  }

  return new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

function extractJsonObject(raw: string): any | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    return JSON.parse(candidate);
  } catch {
    const first = candidate.indexOf("{");
    const last = candidate.lastIndexOf("}");
    if (first !== -1 && last > first) {
      try {
        return JSON.parse(candidate.slice(first, last + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function extractGroundingMetadata(response: any): {
  links: IocGroundingLink[];
  searchQueries: string[];
} {
  const meta = response?.candidates?.[0]?.groundingMetadata;
  const chunks = Array.isArray(meta?.groundingChunks) ? meta.groundingChunks : [];
  const seen = new Set<string>();
  const links: IocGroundingLink[] = [];

  for (const chunk of chunks) {
    const uri = sanitizeHttpUrl(chunk?.web?.uri);
    if (!uri || seen.has(uri)) continue;
    seen.add(uri);
    links.push({
      title: String(chunk?.web?.title || extractDomainFromUri(uri)).trim().slice(0, 140),
      uri,
      domain: extractDomainFromUri(uri),
    });
  }

  const searchQueries = Array.isArray(meta?.webSearchQueries)
    ? meta.webSearchQueries.map((q: unknown) => String(q).trim()).filter(Boolean)
    : [];

  return { links, searchQueries };
}

async function runGoogleAndAiAnalysis(params: {
  indicator: string;
  type: IocType;
  useGoogle: boolean;
  useAi: boolean;
  localRecord: IocRecord | null;
  internetContext: {
    sources: IocSourceFinding[];
    technicalDetails: Record<string, string>;
  };
}): Promise<{
  parsed: any | null;
  groundingLinks: IocGroundingLink[];
  searchQueries: string[];
  model: string;
  rawSummaryFallback: string;
}> {
  const ai = getGeminiClient();
  const model = "gemini-4-hydrogen";

  const evidenceSummary = JSON.stringify(
    {
      indicator: params.indicator,
      type: params.type,
      localDatabaseMatch: params.localRecord
        ? {
            verdict: params.localRecord.verdict,
            severity: params.localRecord.severity,
            malwareFamily: params.localRecord.malwareFamily,
            summary: params.localRecord.summary,
          }
        : null,
      internetFeeds: params.internetContext.sources.map((s) => ({
        name: s.name,
        status: s.status,
        summary: s.summary,
      })),
      technicalDetails: params.internetContext.technicalDetails,
    },
    null,
    2
  );

  const systemInstruction = `You are a Senior Cyber Threat Intelligence (CTI) Analyst powering an enterprise IOC Database.
${
  params.useGoogle
    ? "You MUST use Google Search grounding to investigate public threat intelligence reports, abuse databases, malware analyses, CVE advisories, and reputation records for this Indicator of Compromise (IOC)."
    : "Analyze the indicator and provided telemetry using your threat intelligence expertise."
}

Return ONLY a single valid JSON object (no surrounding prose) with this exact schema:
{
  "verdict": "Malicious" | "Suspicious" | "Benign" | "Unknown",
  "severity": "Critical" | "High" | "Medium" | "Low" | "Info",
  "confidence": 0-100,
  "malwareFamily": "Malware family name or None",
  "threatActor": "Attributed actor, infrastructure operator, or Unknown",
  "summary": "2-3 concise, factual technical sentences explaining what is known about this IOC and why it received this verdict.",
  "mitreTechniques": ["T1190 Exploit Public-Facing Application"],
  "tags": ["short-tag-1", "short-tag-2"],
  "recommendations": ["Specific defensive/containment step 1", "Step 2", "Step 3"],
  "relatedIndicators": ["related IP, domain, CVE, or hash if verified in sources"],
  "googleFindingsSummary": "1-2 sentences summarizing what Google web intelligence revealed (or stating that no public abuse reports were found)."
}

Rules:
- Never fabricate abuse reports, CVEs, or threat actors. If an indicator appears benign (like 8.8.8.8 or 1.1.1.1) or has no malicious reports, clearly mark it Benign or Unknown with low severity.
- Keep recommendations actionable for SOC analysts (firewall, DNS, SIEM hunting, patching, EDR).`;

  const prompt = `Investigate this IOC (${params.type.toUpperCase()}): "${params.indicator}"

Existing local & live internet enrichment evidence:
${evidenceSummary}

Produce the JSON threat intelligence assessment.`;

  const config: any = {
    systemInstruction,
    thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
  };
  if (params.useGoogle) {
    config.tools = [{ googleSearch: {} }];
  }

  const response = await ai.models.generateContent({
    model,
    contents: prompt,
    config,
  });

  const rawText = (response.text ?? "").trim();
  const { links: groundingLinks, searchQueries } = extractGroundingMetadata(response);
  const parsed = extractJsonObject(rawText);

  return {
    parsed,
    groundingLinks,
    searchQueries,
    model,
    rawSummaryFallback: rawText.slice(0, 1200),
  };
}

export async function executeIocLookup(params: {
  indicator: string;
  type?: string;
  modes?: Partial<IocQueryModes>;
  saveToDatabase?: boolean;
}): Promise<IocLookupResponse> {
  const refanged = refangIndicator(params.indicator);
  if (!refanged || refanged.length > 512) {
    const err: any = new Error("Please enter a valid IOC (IP, domain, URL, hash, CVE, or email).");
    err.statusCode = 400;
    throw err;
  }

  const type = params.type && params.type !== "auto" ? normalizeIocType(params.type) : detectIocType(refanged);
  const normalizedIndicator = normalizeIndicatorKey(refanged, type);
  const modes: IocQueryModes = {
    internet: params.modes?.internet !== false,
    google: params.modes?.google !== false,
    ai: params.modes?.ai !== false,
  };

  const localRecord = getIocRecordByIndicator(normalizedIndicator);
  const allSources: IocSourceFinding[] = [];
  const mergedTechDetails: Record<string, string> = {
    ...(localRecord?.technicalDetails || {}),
  };
  const mergedTags = new Set<string>(localRecord?.tags || []);
  const mergedRelated = new Set<string>(localRecord?.relatedIndicators || []);
  const mergedGrounding: IocGroundingLink[] = [...(localRecord?.groundingLinks || [])];

  if (localRecord) {
    allSources.push({
      name: "Known IOC Database",
      channel: "Local DB",
      status: localRecord.verdict === "Benign" ? "clean" : "hit",
      summary: `Existing local record (${localRecord.verdict} · ${localRecord.severity} · ${localRecord.confidence}% confidence).`,
    });
  } else {
    allSources.push({
      name: "Known IOC Database",
      channel: "Local DB",
      status: "info",
      summary: "Not yet stored in local IOC Database.",
    });
  }

  let internetRes: Awaited<ReturnType<typeof runInternetEnrichment>> | null = null;
  if (modes.internet) {
    internetRes = await runInternetEnrichment(normalizedIndicator, type);
    allSources.push(...internetRes.sources);
    Object.assign(mergedTechDetails, internetRes.technicalDetails);
    internetRes.tags.forEach((t) => mergedTags.add(t));
    internetRes.relatedIndicators.forEach((r) => mergedRelated.add(r));
  }

  let aiParsed: any | null = null;
  let aiModel: string | null = null;
  let aiError: string | null = null;
  let searchQueries: string[] = [];
  let aiFallbackSummary = "";

  if (modes.google || modes.ai) {
    try {
      const aiRes = await runGoogleAndAiAnalysis({
        indicator: normalizedIndicator,
        type,
        useGoogle: modes.google,
        useAi: modes.ai,
        localRecord,
        internetContext: {
          sources: internetRes?.sources || [],
          technicalDetails: mergedTechDetails,
        },
      });
      aiParsed = aiRes.parsed;
      aiModel = aiRes.model;
      searchQueries = aiRes.searchQueries;
      aiFallbackSummary = aiRes.rawSummaryFallback;

      const existingUris = new Set(mergedGrounding.map((g) => g.uri));
      for (const link of aiRes.groundingLinks) {
        if (!existingUris.has(link.uri)) {
          existingUris.add(link.uri);
          mergedGrounding.push(link);
        }
      }

      if (modes.google) {
        allSources.push({
          name: "Google Search Grounding",
          channel: "Google",
          status: aiRes.groundingLinks.length > 0 ? "hit" : "info",
          summary:
            (aiParsed?.googleFindingsSummary && String(aiParsed.googleFindingsSummary).trim()) ||
            (aiRes.groundingLinks.length > 0
              ? `Retrieved ${aiRes.groundingLinks.length} grounded web source(s) via Google Search.`
              : "Google Search grounding completed with no external abuse reports."),
          url: aiRes.groundingLinks[0]?.uri || null,
        });
      }

      if (modes.ai) {
        allSources.push({
          name: "AI Threat Intelligence Engine",
          channel: "AI",
          status: aiParsed ? "info" : "info",
          summary: aiParsed
            ? `AI verdict: ${normalizeVerdict(aiParsed.verdict)} (${normalizeSeverity(aiParsed.severity)} · ${Math.round(Number(aiParsed.confidence) || 65)}% confidence).`
            : "AI synthesis completed.",
        });
      }
    } catch (err: any) {
      const rawMsg = String(err?.message || "AI/Google intelligence query failed.");
      let cleanMsg = rawMsg;
      try {
        const parsedErr = JSON.parse(rawMsg);
        if (parsedErr?.error?.message) {
          cleanMsg = String(parsedErr.error.message);
        }
      } catch {
        // Keep rawMsg if not JSON
      }
      if (rawMsg.includes("403") || rawMsg.includes("API_KEY_INVALID") || rawMsg.includes("PERMISSION_DENIED")) {
        aiError = "Gemini API authentication failed. Please verify your GEMINI_API_KEY configuration.";
      } else if (rawMsg.includes("429") || rawMsg.includes("RESOURCE_EXHAUSTED") || rawMsg.toLowerCase().includes("quota")) {
        aiError = "AI/Google Search rate limit or quota exceeded (429). Local IOC Database and Internet feed results are shown below.";
      } else {
        aiError = cleanMsg.length > 220 ? `${cleanMsg.slice(0, 217)}...` : cleanMsg;
      }
      allSources.push({
        name: modes.google ? "Google Search & AI Analysis" : "AI Threat Intelligence Engine",
        channel: modes.google ? "Google" : "AI",
        status: "error",
        summary: aiError,
      });
    }
  }

  // Synthesize consolidated IOC record
  const nowIso = new Date().toISOString();
  const verdict: IocVerdict =
    (aiParsed?.verdict && normalizeVerdict(aiParsed.verdict)) ||
    (internetRes?.internetVerdictHint && normalizeVerdict(internetRes.internetVerdictHint)) ||
    localRecord?.verdict ||
    "Unknown";

  const severity: IocSeverity =
    (aiParsed?.severity && normalizeSeverity(aiParsed.severity)) ||
    internetRes?.internetSeverityHint ||
    localRecord?.severity ||
    (verdict === "Malicious" ? "High" : verdict === "Suspicious" ? "Medium" : "Info");

  const confidence =
    typeof aiParsed?.confidence === "number" && Number.isFinite(aiParsed.confidence)
      ? Math.max(0, Math.min(100, Math.round(aiParsed.confidence)))
      : internetRes?.internetConfidenceHint ?? localRecord?.confidence ?? 50;

  const malwareFamily =
    String(aiParsed?.malwareFamily || internetRes?.malwareFamilyHint || localRecord?.malwareFamily || "None").trim();
  const threatActor =
    String(aiParsed?.threatActor || localRecord?.threatActor || "Unknown").trim();

  if (Array.isArray(aiParsed?.tags)) {
    aiParsed.tags.forEach((t: unknown) => {
      const clean = String(t || "").trim().toLowerCase();
      if (clean) mergedTags.add(clean);
    });
  }
  if (Array.isArray(aiParsed?.relatedIndicators)) {
    aiParsed.relatedIndicators.forEach((r: unknown) => {
      const clean = String(r || "").trim();
      if (clean && clean.toLowerCase() !== normalizedIndicator.toLowerCase()) {
        mergedRelated.add(clean);
      }
    });
  }

  const mitreTechniques: string[] = Array.isArray(aiParsed?.mitreTechniques)
    ? aiParsed.mitreTechniques.map((t: unknown) => String(t).trim()).filter(Boolean)
    : localRecord?.mitreTechniques || [];

  const recommendations: string[] = Array.isArray(aiParsed?.recommendations) && aiParsed.recommendations.length > 0
    ? aiParsed.recommendations.map((r: unknown) => String(r).trim()).filter(Boolean)
    : localRecord?.recommendations || [
        "Correlate this indicator against SIEM firewall, DNS, and proxy logs.",
        "Validate business context before applying permanent perimeter blocks.",
      ];

  const summary =
    String(aiParsed?.summary || "").trim() ||
    localRecord?.summary ||
    aiFallbackSummary ||
    `Live enrichment completed for ${type.toUpperCase()} indicator ${normalizedIndicator} across ${allSources.length} source(s).`;

  const synthesized: IocRecord = {
    id: localRecord?.id || `ioc-live-${Date.now().toString(36)}`,
    indicator: normalizedIndicator,
    type,
    verdict,
    severity,
    confidence,
    malwareFamily,
    threatActor,
    mitreTechniques,
    tags: Array.from(mergedTags).slice(0, 18),
    summary,
    technicalDetails: mergedTechDetails,
    sources: allSources,
    groundingLinks: mergedGrounding.slice(0, 15),
    recommendations,
    relatedIndicators: Array.from(mergedRelated).slice(0, 12),
    firstSeen: localRecord?.firstSeen || nowIso,
    lastSeen: nowIso,
    updatedAt: nowIso,
    notes: localRecord?.notes || "",
  };

  let finalRecord = synthesized;
  let savedId: string | null = localRecord?.id || null;

  if (params.saveToDatabase) {
    finalRecord = saveIocRecordInternal(synthesized);
    savedId = finalRecord.id;
  }

  return {
    indicator: params.indicator.trim(),
    normalizedIndicator,
    type,
    queriedAt: nowIso,
    modesExecuted: modes,
    matchedInDatabase: Boolean(localRecord),
    databaseRecordId: savedId,
    result: finalRecord,
    searchQueries,
    aiModel,
    aiError,
  };
}

export const MAX_BATCH_INDICATORS = 25;
const BATCH_LOOKUP_CONCURRENCY = 3;

export interface IocBatchItemResult {
  input: string;
  normalizedIndicator: string;
  status: "ok" | "error";
  lookup?: IocLookupResponse;
  error?: string;
}

export interface IocBatchLookupResponse {
  queriedAt: string;
  durationMs: number;
  modesExecuted: IocQueryModes;
  totalRequested: number;
  totalProcessed: number;
  duplicatesRemoved: number;
  truncatedCount: number;
  summary: {
    succeeded: number;
    failed: number;
    malicious: number;
    suspicious: number;
    benign: number;
    unknown: number;
  };
  results: IocBatchItemResult[];
}

export async function executeBatchIocLookup(params: {
  indicators: string[];
  modes?: Partial<IocQueryModes>;
  saveToDatabase?: boolean;
}): Promise<IocBatchLookupResponse> {
  const startedAt = Date.now();
  const rawList = Array.isArray(params.indicators) ? params.indicators : [];

  const modes: IocQueryModes = {
    internet: params.modes?.internet !== false,
    google: params.modes?.google !== false,
    ai: params.modes?.ai !== false,
  };

  if (!modes.internet && !modes.google && !modes.ai) {
    const err: any = new Error("Enable at least one query source (Internet, Google Search, or AI).");
    err.statusCode = 400;
    throw err;
  }

  // Normalize, refang, and deduplicate while preserving input order
  const uniqueItems: Array<{ raw: string; normalizedKey: string }> = [];
  const seenKeys = new Set<string>();
  let duplicatesRemoved = 0;

  for (const item of rawList) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    const refanged = refangIndicator(trimmed);
    if (!refanged) continue;
    const detectedType = detectIocType(refanged);
    const key = normalizeIndicatorKey(refanged, detectedType);
    if (seenKeys.has(key)) {
      duplicatesRemoved++;
      continue;
    }
    seenKeys.add(key);
    uniqueItems.push({ raw: trimmed, normalizedKey: key });
  }

  if (uniqueItems.length === 0) {
    const err: any = new Error("Provide at least one valid indicator to query.");
    err.statusCode = 400;
    throw err;
  }

  const truncatedCount = Math.max(0, uniqueItems.length - MAX_BATCH_INDICATORS);
  const itemsToProcess = uniqueItems.slice(0, MAX_BATCH_INDICATORS);

  // Bounded concurrency worker pool preserving index order
  const results: IocBatchItemResult[] = new Array(itemsToProcess.length);
  let cursor = 0;

  const worker = async () => {
    while (cursor < itemsToProcess.length) {
      const idx = cursor++;
      const entry = itemsToProcess[idx];

      if (entry.raw.length > 512) {
        results[idx] = {
          input: entry.raw.slice(0, 120),
          normalizedIndicator: entry.normalizedKey.slice(0, 120),
          status: "error",
          error: "Indicator exceeds maximum length of 512 characters.",
        };
        continue;
      }

      try {
        const lookup = await executeIocLookup({
          indicator: entry.raw,
          type: "auto",
          modes,
          saveToDatabase: Boolean(params.saveToDatabase),
        });
        results[idx] = {
          input: entry.raw,
          normalizedIndicator: lookup.normalizedIndicator,
          status: "ok",
          lookup,
        };
      } catch (err: any) {
        results[idx] = {
          input: entry.raw,
          normalizedIndicator: entry.normalizedKey,
          status: "error",
          error: String(err?.message || "IOC lookup failed."),
        };
      }
    }
  };

  const workerCount = Math.min(BATCH_LOOKUP_CONCURRENCY, itemsToProcess.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const summary = {
    succeeded: 0,
    failed: 0,
    malicious: 0,
    suspicious: 0,
    benign: 0,
    unknown: 0,
  };

  for (const r of results) {
    if (r.status === "ok" && r.lookup) {
      summary.succeeded++;
      const v = r.lookup.result.verdict;
      if (v === "Malicious") summary.malicious++;
      else if (v === "Suspicious") summary.suspicious++;
      else if (v === "Benign") summary.benign++;
      else summary.unknown++;
    } else {
      summary.failed++;
    }
  }

  return {
    queriedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    modesExecuted: modes,
    totalRequested: rawList.length,
    totalProcessed: itemsToProcess.length,
    duplicatesRemoved,
    truncatedCount,
    summary,
    results,
  };
}

export function upsertIocRecordsBatch(recordsInput: Array<Partial<IocRecord> & { indicator: string }>): IocRecord[] {
  const limited = recordsInput.slice(0, MAX_BATCH_INDICATORS);
  const saved: IocRecord[] = [];
  const runTx = db.transaction((items: Array<Partial<IocRecord> & { indicator: string }>) => {
    for (const item of items) {
      if (typeof item?.indicator !== "string") continue;
      const refanged = refangIndicator(item.indicator);
      if (!refanged || refanged.length > 512) continue;
      saved.push(
        upsertIocRecord({
          ...item,
          indicator: refanged,
          type: item.type || detectIocType(refanged),
        })
      );
    }
  });
  runTx(limited);
  return saved;
}

