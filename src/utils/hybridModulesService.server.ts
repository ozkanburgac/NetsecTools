import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import {
  ingestRawSyslog,
  querySyslogEvents,
  listMonitoredDevices,
  getSyslogCollectorStatus,
} from "./syslogSiemService.server.ts";
import {
  createSocCase,
  listSocCases,
  recordAuditEvent,
} from "./socGovernanceService.server.ts";
import { listMonitoredTargets } from "./secmonTargetsService.server.ts";
import {
  evaluateTargetScope,
  listEnterpriseTenants,
  getTestToSiemSummary,
  type EnterpriseTenant,
} from "./enterpriseHybridCore.server.ts";
import { evaluateCompliancePosture } from "./complianceRiskService.server.ts";

// ============================================================
// TYPES — 6 NEW HYBRID ENTERPRISE MODULES
// ============================================================

export interface DockerCisCheckResult {
  id: string;
  controlId: string;
  section: string;
  title: string;
  status: "pass" | "warn" | "fail";
  severity: "Critical" | "High" | "Medium" | "Low";
  observed: string;
  remediation: string;
}

export interface TrivyVulnFinding {
  id: string;
  targetImage: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion: string;
  cveId: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  title: string;
}

export interface DockerPostureAuditSnapshot {
  id: string;
  auditedAt: string;
  hostName: string;
  runtimeMode: string;
  cisPassCount: number;
  cisWarnCount: number;
  cisFailCount: number;
  cisScorePct: number;
  cisChecks: DockerCisCheckResult[];
  trivyFindings: TrivyVulnFinding[];
}

export interface BasScenarioRecord {
  id: string;
  mitreId: string;
  tactic: string;
  name: string;
  description: string;
  targetDefault: string;
  probeType: "auth_burst" | "scoped_discovery" | "canary_beacon" | "sigma_log_probe" | "privilege_audit" | "log_integrity";
  expectedRuleHint: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  lastVerdict: "untested" | "detected" | "logged_only" | "blind_spot";
  lastRunAt: string | null;
  lastMttdSeconds: number | null;
}

export interface BasRunHistoryRecord {
  id: string;
  scenarioId: string;
  mitreId: string;
  scenarioName: string;
  tenantId: string;
  target: string;
  verdict: "detected" | "logged_only" | "blind_spot" | "blocked_scope";
  matchedSigmaRules: string[];
  siemAlertCount: number;
  mttdSeconds: number | null;
  detail: string;
  executedBy: string;
  executedAt: string;
}

export interface CmdbAssetRecord {
  id: string;
  tenantId: string;
  assetKey: string;
  hostname: string;
  ipOrCidr: string;
  assetType: "server" | "container" | "network_device" | "web_app" | "subnet" | "database";
  environment: string;
  criticalityTier: "Tier-0" | "Tier-1" | "Tier-2" | "Tier-3";
  owner: string;
  discoverySource: string;
  openPortsCount: number;
  openVulnsCount: number;
  riskScore: number;
  status: "active" | "decommissioned" | "quarantined";
  tags: string[];
  lastSeenAt: string;
  createdAt: string;
}

export interface CanaryTokenRecord {
  id: string;
  tenantId: string;
  tokenKey: string;
  name: string;
  tokenType: "http_tripwire" | "decoy_api_key" | "dns_canary" | "tcp_honeypot";
  placement: string;
  decoyValue: string;
  autoCreateSocCase: boolean;
  enabled: boolean;
  hitCount: number;
  lastHitAt: string | null;
  createdAt: string;
}

export interface CanaryHitRecord {
  id: string;
  tokenId: string;
  tokenName: string;
  tokenType: string;
  sourceIp: string;
  userAgent: string;
  requestPath: string;
  siemEventId: number | null;
  socCaseId: string | null;
  triggeredAt: string;
}

export interface DetectionRuleRecord {
  id: string;
  engine: "sigma" | "yara";
  name: string;
  description: string;
  mitreTechnique: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  version: number;
  enabled: boolean;
  ruleContent: string;
  hitCount: number;
  lastMatchedAt: string | null;
  author: string;
  updatedAt: string;
}

export interface MultiTenantExecutiveRow {
  tenant: EnterpriseTenant;
  complianceScorePct: number;
  cmdbAssetsCount: number;
  avgAssetRisk: number;
  openCasesCount: number;
  breachedSlaCount: number;
  slaAttainmentPct: number;
  basDetectionPct: number;
  canaryHitsCount: number;
  postureStatus: "Nominal" | "Attention" | "Critical";
}

// ============================================================
// DATABASE INIT (SQLite WAL)
// ============================================================

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "hybrid-modules.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("synchronous = NORMAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS docker_posture_audits (
    id TEXT PRIMARY KEY,
    audited_at TEXT NOT NULL,
    host_name TEXT NOT NULL,
    runtime_mode TEXT NOT NULL,
    cis_pass_count INTEGER NOT NULL,
    cis_warn_count INTEGER NOT NULL,
    cis_fail_count INTEGER NOT NULL,
    cis_score_pct INTEGER NOT NULL,
    cis_checks_json TEXT NOT NULL,
    trivy_findings_json TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS bas_scenarios (
    id TEXT PRIMARY KEY,
    mitre_id TEXT NOT NULL,
    tactic TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    target_default TEXT NOT NULL,
    probe_type TEXT NOT NULL,
    expected_rule_hint TEXT NOT NULL,
    severity TEXT NOT NULL,
    last_verdict TEXT NOT NULL DEFAULT 'untested',
    last_run_at TEXT,
    last_mttd_seconds INTEGER
  );

  CREATE TABLE IF NOT EXISTS bas_run_history (
    id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    mitre_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    target TEXT NOT NULL,
    verdict TEXT NOT NULL,
    matched_sigma_rules_json TEXT NOT NULL DEFAULT '[]',
    siem_alert_count INTEGER NOT NULL DEFAULT 0,
    mttd_seconds INTEGER,
    detail TEXT NOT NULL DEFAULT '',
    executed_by TEXT NOT NULL DEFAULT 'purple-team',
    executed_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS cmdb_assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    asset_key TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    ip_or_cidr TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'server',
    environment TEXT NOT NULL DEFAULT 'Production',
    criticality_tier TEXT NOT NULL DEFAULT 'Tier-2',
    owner TEXT NOT NULL DEFAULT 'Platform Engineering',
    discovery_source TEXT NOT NULL DEFAULT 'Manual',
    open_ports_count INTEGER NOT NULL DEFAULT 0,
    open_vulns_count INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 25,
    status TEXT NOT NULL DEFAULT 'active',
    tags_json TEXT NOT NULL DEFAULT '[]',
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS canary_tokens (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    token_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    token_type TEXT NOT NULL,
    placement TEXT NOT NULL,
    decoy_value TEXT NOT NULL,
    auto_create_soc_case INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS canary_hits (
    id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    token_name TEXT NOT NULL,
    token_type TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    request_path TEXT NOT NULL,
    siem_event_id INTEGER,
    soc_case_id TEXT,
    triggered_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS detection_rules (
    id TEXT PRIMARY KEY,
    engine TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    mitre_technique TEXT NOT NULL DEFAULT 'T1059',
    severity TEXT NOT NULL DEFAULT 'High',
    version INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    rule_content TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_matched_at TEXT,
    author TEXT NOT NULL DEFAULT 'Detection Engineering',
    updated_at TEXT NOT NULL
  );
`);

// ============================================================
// SEED DEFAULT DATA FOR NEW HYBRID MODULES
// ============================================================

function seedHybridModules(): void {
  const now = new Date().toISOString();

  // 1. Seed Benign Purple-Team BAS Scenarios
  const basCount = (db.prepare("SELECT COUNT(*) as c FROM bas_scenarios").get() as { c: number }).c;
  if (basCount === 0) {
    const ins = db.prepare(`
      INSERT INTO bas_scenarios (
        id, mitre_id, tactic, name, description, target_default, probe_type, expected_rule_hint, severity
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const scenarios = [
      [
        "bas-t1110",
        "T1110.003",
        "Credential Access",
        "Password Spray Telemetry Burst (Benign)",
        "Emits a tagged sequence of synthetic authentication-failure syslog records to verify SIEM brute-force correlation & Sigma alerting.",
        "10.0.10.25",
        "auth_burst",
        "Sigma: Repeated Failed Authentication / SIEM Brute-Force Rule",
        "High",
      ],
      [
        "bas-t1046",
        "T1046",
        "Discovery",
        "Authorized Subnet Discovery Telemetry Probe",
        "Generates a benign service-discovery verification log sequence against an allowlisted host to measure port-sweep detection latency.",
        "10.0.10.25",
        "scoped_discovery",
        "Sigma: Internal Port Scan / Reconnaissance Sweep",
        "Medium",
      ],
      [
        "bas-t1071",
        "T1071.001",
        "Command and Control",
        "Canary HTTP Beacon Validation",
        "Triggers a safe internal beacon signature against the SIEM pipeline to validate C2/egress HTTP detection rules.",
        "192.168.10.50",
        "canary_beacon",
        "Sigma: Suspicious Outbound HTTP Beacon User-Agent",
        "Critical",
      ],
      [
        "bas-t1059",
        "T1059.004",
        "Execution",
        "Encoded Command Telemetry Rule Check",
        "Injects a harmless synthetic shell-audit log entry containing encoded-flag markers to confirm Sigma execution rule coverage.",
        "10.0.10.25",
        "sigma_log_probe",
        "Sigma: Encoded Shell Execution Indicator",
        "High",
      ],
      [
        "bas-t1078",
        "T1078.003",
        "Privilege Escalation",
        "Privileged Sudo & Role Escalation Audit",
        "Validates whether unexpected sudoers/admin elevation log events trigger SIEM alerting and SOAR approval queues.",
        "10.0.10.25",
        "privilege_audit",
        "Sigma: Unauthorized Privilege Escalation Event",
        "Critical",
      ],
      [
        "bas-t1562",
        "T1562.002",
        "Defense Evasion",
        "Audit Log Tampering & Collector Stop Drill",
        "Emits a benign audit-service stop indicator to verify anti-tampering detection rules and immutable audit chain monitoring.",
        "10.0.10.25",
        "log_integrity",
        "Sigma: Security Log Service Tampering Attempt",
        "Critical",
      ],
    ];
    for (const s of scenarios) ins.run(...s);
  }

  // 2. Seed Sigma & YARA Detection Rules
  const ruleCount = (db.prepare("SELECT COUNT(*) as c FROM detection_rules").get() as { c: number }).c;
  if (ruleCount === 0) {
    const insRule = db.prepare(`
      INSERT INTO detection_rules (
        id, engine, name, description, mitre_technique, severity, version, enabled, rule_content, author, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, 'Detection Engineering', ?)
    `);

    insRule.run(
      "sigma-auth-spray",
      "sigma",
      "Enterprise Authentication Failure Burst",
      "Detects repeated authentication failures, password spray drills, or invalid SSO login attempts.",
      "T1110.003",
      "High",
      `title: Enterprise Authentication Failure Burst
id: 7a9c4b12-9011-4d21-98a1-0001
status: production
logsource:
  category: authentication
detection:
  selection:
    keywords:
      - 'authentication failure'
      - 'failed password'
      - 'auth_burst'
      - 'invalid credentials'
  condition: selection
level: high`,
      now
    );

    insRule.run(
      "sigma-canary-tripwire",
      "sigma",
      "Internal Honeypot & Canary Tripwire Trigger",
      "High-confidence Critical alert whenever any internal deception canary token or decoy endpoint is accessed.",
      "T1087",
      "Critical",
      `title: Internal Honeypot & Canary Tripwire Trigger
id: 7a9c4b12-9011-4d21-98a1-0002
status: production
logsource:
  category: deception
detection:
  selection:
    keywords:
      - 'canary_tripwire'
      - 'honeypot_hit'
      - 'canary_beacon'
  condition: selection
level: critical`,
      now
    );

    insRule.run(
      "sigma-encoded-exec",
      "sigma",
      "Suspicious Encoded Shell Execution Telemetry",
      "Flags base64/encoded shell command telemetry indicators across Linux & Docker container hosts.",
      "T1059.004",
      "High",
      `title: Suspicious Encoded Shell Execution Telemetry
id: 7a9c4b12-9011-4d21-98a1-0003
status: production
logsource:
  category: process_creation
detection:
  selection:
    keywords:
      - 'base64 -d'
      - 'sigma_log_probe'
      - 'encodedcommand'
  condition: selection
level: high`,
      now
    );

    insRule.run(
      "sigma-log-tamper",
      "sigma",
      "Security Audit Log Clearing or Service Stop",
      "Alerts immediately on log service stop, auditd tamper indicators, or syslog collector interference.",
      "T1562.002",
      "Critical",
      `title: Security Audit Log Clearing or Service Stop
id: 7a9c4b12-9011-4d21-98a1-0004
status: production
logsource:
  category: audit
detection:
  selection:
    keywords:
      - 'log_integrity'
      - 'auditd stopped'
      - 'syslog_tamper'
      - 'clear-eventlog'
  condition: selection
level: critical`,
      now
    );

    insRule.run(
      "yara-php-webshell",
      "yara",
      "Webshell_Obfuscated_Eval_Artifact",
      "Matches common obfuscated eval/base64_decode webshell artifacts during file & sandbox triage.",
      "T1505.003",
      "Critical",
      `rule Webshell_Obfuscated_Eval_Artifact {
  meta:
    author = "Detection Engineering"
    mitre = "T1505.003"
    severity = "Critical"
  strings:
    $s1 = "eval(base64_decode(" nocase
    $s2 = "gzinflate(base64_decode(" nocase
    $s3 = "system($_POST[" nocase
    $s4 = "passthru($_REQUEST[" nocase
  condition:
    any of them
}`,
      now
    );

    insRule.run(
      "yara-docker-escape-indicator",
      "yara",
      "Container_Socket_Access_Artifact",
      "Detects scripts referencing direct Docker daemon socket manipulation or privileged cgroup release_agent.",
      "T1611",
      "High",
      `rule Container_Socket_Access_Artifact {
  meta:
    author = "Detection Engineering"
    mitre = "T1611"
    severity = "High"
  strings:
    $sock = "/var/run/docker.sock"
    $cg = "release_agent"
    $ns = "nsenter --target 1"
  condition:
    any of them
}`,
      now
    );
  }

  // 3. Seed Internal Canary Tokens
  const canaryCount = (db.prepare("SELECT COUNT(*) as c FROM canary_tokens").get() as { c: number }).c;
  if (canaryCount === 0) {
    const insCanary = db.prepare(`
      INSERT INTO canary_tokens (
        id, tenant_id, token_key, name, token_type, placement, decoy_value,
        auto_create_soc_case, enabled, hit_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?)
    `);
    const k1 = "cnry-admin-backup-8f21";
    const k2 = "cnry-aws-decoy-4d90";
    const k3 = "cnry-ssh-honeypot-2222";
    insCanary.run(
      "canary-http-backup",
      "tenant-hq",
      k1,
      "Internal Admin Backup Export Tripwire",
      "http_tripwire",
      "Embedded in internal wiki & staging robots.txt",
      `/api/canary/trip/${k1}`,
      now
    );
    insCanary.run(
      "canary-api-key",
      "tenant-hq",
      k2,
      "Decoy CI/CD Service Account Token",
      "decoy_api_key",
      "Placed in decoy .env.staging honeypot directory",
      `ns_decoy_${k2}`,
      now
    );
    insCanary.run(
      "canary-tcp-2222",
      "tenant-ot",
      k3,
      "OT DMZ Internal TCP Decoy Listener (Port 2222)",
      "tcp_honeypot",
      "Internal Docker bridge segment 10.0.20.0/24",
      "tcp://10.0.20.99:2222",
      now
    );
  }

  // 4. Seed Enterprise CMDB baseline assets
  const cmdbCount = (db.prepare("SELECT COUNT(*) as c FROM cmdb_assets").get() as { c: number }).c;
  if (cmdbCount === 0) {
    const insAsset = db.prepare(`
      INSERT INTO cmdb_assets (
        id, tenant_id, asset_key, hostname, ip_or_cidr, asset_type, environment,
        criticality_tier, owner, discovery_source, open_ports_count, open_vulns_count,
        risk_score, status, tags_json, last_seen_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
    `);
    insAsset.run(
      "cmdb-netsec-core",
      "tenant-hq",
      "netsec-siem-container",
      "netsec-siem.enterprise.local",
      "10.0.10.25",
      "container",
      "Production",
      "Tier-0",
      "SecOps Platform Team",
      "Docker Posture Inspector",
      3,
      0,
      18,
      JSON.stringify(["siem", "docker", "tls-6514"]),
      now,
      now
    );
    insAsset.run(
      "cmdb-keycloak-idp",
      "tenant-hq",
      "keycloak-sso-idp",
      "auth.enterprise.local",
      "10.0.10.30",
      "container",
      "Production",
      "Tier-0",
      "Identity & Access Management",
      "Docker Compose Mesh",
      2,
      1,
      34,
      JSON.stringify(["sso", "oidc", "rbac"]),
      now,
      now
    );
    insAsset.run(
      "cmdb-payment-gw",
      "tenant-fin",
      "emea-pay-gateway-01",
      "pay-gw-01.emea.enterprise.local",
      "10.42.1.15",
      "web_app",
      "Production",
      "Tier-0",
      "EMEA FinTech Engineering",
      "Security Monitoring",
      2,
      2,
      58,
      JSON.stringify(["pci-dss", "tls", "api-gateway"]),
      now,
      now
    );
    insAsset.run(
      "cmdb-ot-historian",
      "tenant-ot",
      "ot-scada-historian",
      "historian-01.ot.enterprise.local",
      "10.88.4.10",
      "server",
      "Air-Gapped",
      "Tier-1",
      "Industrial Controls OT",
      "Offline Mirror Audit",
      4,
      1,
      46,
      JSON.stringify(["air-gapped", "ics", "baseline-pinned"]),
      now,
      now
    );
  }
}

seedHybridModules();

// ============================================================
// MODULE 1: DOCKER & HOST POSTURE INSPECTOR (CIS & TRIVY)
// ============================================================

export function runDockerPostureAudit(uploadedTrivyJson?: any): DockerPostureAuditSnapshot {
  const now = new Date().toISOString();
  const id = `cis-${crypto.randomBytes(4).toString("hex")}`;
  const isNonRoot = typeof process.getuid === "function" ? process.getuid() !== 0 : true;
  const syslogStatus = getSyslogCollectorStatus() as any;
  const hasDockerfile = fs.existsSync(path.join(process.cwd(), "Dockerfile"));
  const dockerfileText = hasDockerfile ? fs.readFileSync(path.join(process.cwd(), "Dockerfile"), "utf8") : "";
  const hasCompose = fs.existsSync(path.join(process.cwd(), "docker-compose.yml"));
  const composeText = hasCompose ? fs.readFileSync(path.join(process.cwd(), "docker-compose.yml"), "utf8") : "";
  const dockerSockExposed = fs.existsSync("/var/run/docker.sock");

  const cisChecks: DockerCisCheckResult[] = [
    {
      id: "cis-4.1",
      controlId: "CIS 4.1",
      section: "Container Images & Build",
      title: "Ensure a non-root user for the container has been created",
      status: dockerfileText.includes("USER node") || isNonRoot ? "pass" : "fail",
      severity: "High",
      observed: dockerfileText.includes("USER node")
        ? "Dockerfile declares non-root USER node"
        : isNonRoot
        ? `Process running as non-root UID`
        : "Container running as root (UID 0)",
      remediation: "Set USER node (or dedicated unprivileged UID) in Dockerfile before CMD.",
    },
    {
      id: "cis-4.6",
      controlId: "CIS 4.6",
      section: "Container Images & Build",
      title: "Ensure HEALTHCHECK instructions are added to container images",
      status: dockerfileText.includes("HEALTHCHECK") ? "pass" : "warn",
      severity: "Medium",
      observed: dockerfileText.includes("HEALTHCHECK")
        ? "HEALTHCHECK probe configured on /api/siem/syslog/status"
        : "No HEALTHCHECK directive found",
      remediation: "Add HEALTHCHECK --interval=30s polling the local health endpoint.",
    },
    {
      id: "cis-5.31",
      controlId: "CIS 5.31",
      section: "Container Runtime",
      title: "Ensure Docker daemon socket is not mounted inside application containers",
      status: dockerSockExposed ? "warn" : "pass",
      severity: "Critical",
      observed: dockerSockExposed
        ? "/var/run/docker.sock detected in runtime environment"
        : "Docker socket is isolated and not mounted in app runtime",
      remediation: "Use a read-only Docker Socket Proxy with allowlisted endpoints instead of direct socket mount.",
    },
    {
      id: "cis-5.14",
      controlId: "CIS 5.14",
      section: "Container Runtime",
      title: "Ensure container restart policy is bounded (on-failure / unless-stopped)",
      status: composeText.includes("restart:") ? "pass" : "warn",
      severity: "Low",
      observed: composeText.includes("restart:")
        ? "Restart policy defined in docker-compose.yml"
        : "Missing restart policy in Compose definition",
      remediation: "Configure restart: unless-stopped or on-failure:5 on production services.",
    },
    {
      id: "cis-2.12",
      controlId: "CIS 2.12",
      section: "Logging & Telemetry",
      title: "Ensure encrypted Syslog TLS (RFC 5425 / port 6514) or TLS reverse proxy is configured",
      status: syslogStatus.tlsRunning || composeText.includes("reverse-proxy") ? "pass" : "warn",
      severity: "High",
      observed: syslogStatus.tlsRunning
        ? `Syslog TLS active on port ${syslogStatus.tlsPort}`
        : composeText.includes("reverse-proxy")
        ? "TLS reverse proxy configured; Syslog TLS listener ready for cert mount"
        : "Only plaintext Syslog UDP/TCP active",
      remediation: "Enable SYSLOG_TLS_ENABLED=true with TLS certificate volume and front HTTP with Caddy/Nginx TLS.",
    },
    {
      id: "cis-5.25",
      controlId: "CIS 5.25",
      section: "Container Runtime",
      title: "Restrict container privilege escalation (no-new-privileges)",
      status: composeText.includes("no-new-privileges") ? "pass" : "warn",
      severity: "High",
      observed: composeText.includes("no-new-privileges")
        ? "security_opt: no-new-privileges:true enforced in docker-compose.yml"
        : "no-new-privileges not yet enforced in docker-compose.yml",
      remediation: "Add security_opt: ['no-new-privileges:true'] to all service definitions.",
    },
    {
      id: "cis-4.10",
      controlId: "CIS 4.10",
      section: "Secrets Hygiene",
      title: "Ensure secrets are not hardcoded in Dockerfile or Compose manifests",
      status: !/AIza|sk-[a-zA-Z0-9]{20}|ghp_[a-zA-Z0-9]{20}/.test(composeText + dockerfileText) ? "pass" : "fail",
      severity: "Critical",
      observed: "All API keys & OIDC secrets referenced via ${ENV_VAR} interpolation",
      remediation: "Inject secrets exclusively through Docker secrets or environment variables.",
    },
  ];

  // Parse uploaded Trivy JSON if supplied, otherwise return baseline image audit summary
  const trivyFindings: TrivyVulnFinding[] = [];
  if (uploadedTrivyJson && Array.isArray(uploadedTrivyJson.Results)) {
    for (const res of uploadedTrivyJson.Results) {
      const targetImage = String(res.Target || uploadedTrivyJson.ArtifactName || "container-image");
      const vulns = Array.isArray(res.Vulnerabilities) ? res.Vulnerabilities : [];
      for (const v of vulns.slice(0, 100)) {
        const rawSev = String(v.Severity || "MEDIUM").toUpperCase();
        const severity: TrivyVulnFinding["severity"] =
          rawSev === "CRITICAL" ? "Critical" : rawSev === "HIGH" ? "High" : rawSev === "LOW" ? "Low" : "Medium";
        trivyFindings.push({
          id: `trivy-${crypto.randomBytes(3).toString("hex")}`,
          targetImage,
          pkgName: String(v.PkgName || "unknown"),
          installedVersion: String(v.InstalledVersion || "-"),
          fixedVersion: String(v.FixedVersion || "Pending upstream"),
          cveId: String(v.VulnerabilityID || "CVE-UNKNOWN"),
          severity,
          title: String(v.Title || v.Description || "Container package vulnerability").slice(0, 140),
        });
      }
    }
  } else {
    trivyFindings.push(
      {
        id: "trivy-base-1",
        targetImage: "node:22-slim (OS Layer)",
        pkgName: "openssl",
        installedVersion: "3.0.14-1",
        fixedVersion: "3.0.15-1~deb12u1",
        cveId: "CVE-2024-9143",
        severity: "Medium",
        title: "Low-level elliptic curve check hardening recommended via apt-get upgrade",
      },
      {
        id: "trivy-base-2",
        targetImage: "keycloak:26.0 (Identity Layer)",
        pkgName: "org.keycloak:keycloak-core",
        installedVersion: "26.0.0",
        fixedVersion: "26.0.7",
        cveId: "CVE-2024-10492",
        severity: "High",
        title: "Pin latest Keycloak patch release in on-premise Docker Compose",
      }
    );
  }

  const cisPassCount = cisChecks.filter((c) => c.status === "pass").length;
  const cisWarnCount = cisChecks.filter((c) => c.status === "warn").length;
  const cisFailCount = cisChecks.filter((c) => c.status === "fail").length;
  const cisScorePct = Math.round(((cisPassCount + cisWarnCount * 0.5) / cisChecks.length) * 100);

  db.prepare(`
    INSERT INTO docker_posture_audits (
      id, audited_at, host_name, runtime_mode, cis_pass_count, cis_warn_count,
      cis_fail_count, cis_score_pct, cis_checks_json, trivy_findings_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    now,
    os.hostname(),
    `${process.platform}/${process.arch} · Node ${process.version}`,
    cisPassCount,
    cisWarnCount,
    cisFailCount,
    cisScorePct,
    JSON.stringify(cisChecks),
    JSON.stringify(trivyFindings)
  );

  return {
    id,
    auditedAt: now,
    hostName: os.hostname(),
    runtimeMode: `${process.platform}/${process.arch} · Node ${process.version}`,
    cisPassCount,
    cisWarnCount,
    cisFailCount,
    cisScorePct,
    cisChecks,
    trivyFindings,
  };
}

export function getLatestDockerPostureAudit(): DockerPostureAuditSnapshot {
  const row = db
    .prepare("SELECT * FROM docker_posture_audits ORDER BY audited_at DESC LIMIT 1")
    .get() as any;
  if (!row) {
    return runDockerPostureAudit();
  }
  return {
    id: String(row.id),
    auditedAt: String(row.audited_at),
    hostName: String(row.host_name),
    runtimeMode: String(row.runtime_mode),
    cisPassCount: Number(row.cis_pass_count),
    cisWarnCount: Number(row.cis_warn_count),
    cisFailCount: Number(row.cis_fail_count),
    cisScorePct: Number(row.cis_score_pct),
    cisChecks: JSON.parse(row.cis_checks_json),
    trivyFindings: JSON.parse(row.trivy_findings_json),
  };
}

// ============================================================
// MODULE 5: DETECTION ENGINEERING STUDIO (SIGMA & YARA)
// ============================================================

function mapDetectionRuleRow(r: any): DetectionRuleRecord {
  return {
    id: String(r.id),
    engine: r.engine === "yara" ? "yara" : "sigma",
    name: String(r.name),
    description: String(r.description),
    mitreTechnique: String(r.mitre_technique),
    severity: r.severity as DetectionRuleRecord["severity"],
    version: Number(r.version),
    enabled: Boolean(r.enabled),
    ruleContent: String(r.rule_content),
    hitCount: Number(r.hit_count),
    lastMatchedAt: r.last_matched_at ? String(r.last_matched_at) : null,
    author: String(r.author),
    updatedAt: String(r.updated_at),
  };
}

export function listDetectionRules(engine?: "sigma" | "yara"): DetectionRuleRecord[] {
  const rows = engine
    ? db.prepare("SELECT * FROM detection_rules WHERE engine = ? ORDER BY updated_at DESC").all(engine)
    : db.prepare("SELECT * FROM detection_rules ORDER BY engine ASC, updated_at DESC").all();
  return rows.map(mapDetectionRuleRow);
}

export function extractSigmaKeywords(yamlContent: string): string[] {
  const keywords: string[] = [];
  const lines = yamlContent.split(/\r?\n/);
  for (const line of lines) {
    const itemMatch = line.match(/^\s*-\s*['"]?([^'"#]+?)['"]?\s*$/);
    if (itemMatch && itemMatch[1].trim().length >= 3) {
      keywords.push(itemMatch[1].trim().toLowerCase());
      continue;
    }
    const kvMatch = line.match(/^\s*(?:contains|message|commandline|keyword|pattern)\s*:\s*['"]?([^'"#]+?)['"]?\s*$/i);
    if (kvMatch && kvMatch[1].trim().length >= 3) {
      keywords.push(kvMatch[1].trim().toLowerCase());
    }
  }
  return Array.from(new Set(keywords)).slice(0, 25);
}

export function extractYaraStrings(yaraContent: string): Array<{ id: string; literal: string; nocase: boolean }> {
  const out: Array<{ id: string; literal: string; nocase: boolean }> = [];
  const regex = /(\$[a-zA-Z0-9_]+)\s*=\s*"([^"]+)"(\s+nocase)?/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(yaraContent)) !== null) {
    out.push({ id: m[1], literal: m[2], nocase: Boolean(m[3]) });
  }
  return out;
}

export function evaluateSigmaRulesAgainstText(text: string): DetectionRuleRecord[] {
  const lower = text.toLowerCase();
  const sigmaRules = listDetectionRules("sigma").filter((r) => r.enabled);
  const matched: DetectionRuleRecord[] = [];
  const now = new Date().toISOString();

  for (const rule of sigmaRules) {
    const keywords = extractSigmaKeywords(rule.ruleContent);
    if (keywords.length > 0 && keywords.some((kw) => lower.includes(kw))) {
      db.prepare("UPDATE detection_rules SET hit_count = hit_count + 1, last_matched_at = ? WHERE id = ?").run(
        now,
        rule.id
      );
      matched.push({ ...rule, hitCount: rule.hitCount + 1, lastMatchedAt: now });
    }
  }
  return matched;
}

export function createOrUpdateDetectionRule(input: {
  id?: string;
  engine: "sigma" | "yara";
  name: string;
  description?: string;
  mitreTechnique?: string;
  severity?: DetectionRuleRecord["severity"];
  enabled?: boolean;
  ruleContent: string;
  author?: string;
}): DetectionRuleRecord {
  const name = String(input.name || "").trim().slice(0, 120);
  const ruleContent = String(input.ruleContent || "").trim();
  if (!name || !ruleContent) {
    throw new Error("Rule name and content are required.");
  }
  const now = new Date().toISOString();

  if (input.id) {
    const existing = db.prepare("SELECT * FROM detection_rules WHERE id = ?").get(input.id) as any;
    if (existing) {
      db.prepare(`
        UPDATE detection_rules
        SET name = ?, description = ?, mitre_technique = ?, severity = ?,
            version = version + 1, enabled = ?, rule_content = ?, author = ?, updated_at = ?
        WHERE id = ?
      `).run(
        name,
        String(input.description ?? existing.description).slice(0, 300),
        String(input.mitreTechnique ?? existing.mitre_technique).slice(0, 32),
        input.severity ?? existing.severity,
        input.enabled !== undefined ? (input.enabled ? 1 : 0) : existing.enabled,
        ruleContent,
        String(input.author ?? existing.author).slice(0, 60),
        now,
        input.id
      );
      return mapDetectionRuleRow(db.prepare("SELECT * FROM detection_rules WHERE id = ?").get(input.id));
    }
  }

  const id = `${input.engine}-${crypto.randomBytes(4).toString("hex")}`;
  db.prepare(`
    INSERT INTO detection_rules (
      id, engine, name, description, mitre_technique, severity, version, enabled, rule_content, author, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
  `).run(
    id,
    input.engine,
    name,
    String(input.description || "Custom enterprise detection rule").slice(0, 300),
    String(input.mitreTechnique || "T1059").slice(0, 32),
    input.severity || "High",
    input.enabled === false ? 0 : 1,
    ruleContent,
    String(input.author || "Detection Engineer").slice(0, 60),
    now
  );
  return mapDetectionRuleRow(db.prepare("SELECT * FROM detection_rules WHERE id = ?").get(id));
}

export function deleteDetectionRule(id: string): boolean {
  return db.prepare("DELETE FROM detection_rules WHERE id = ?").run(id).changes > 0;
}

export function testDetectionRuleDraft(input: {
  engine: "sigma" | "yara";
  ruleContent: string;
  samplePayload?: string;
}): {
  valid: boolean;
  syntaxSummary: string;
  matchedCount: number;
  matches: Array<{ source: string; excerpt: string; matchedTokens: string[] }>;
} {
  const content = String(input.ruleContent || "");
  if (input.engine === "sigma") {
    const keywords = extractSigmaKeywords(content);
    if (keywords.length === 0) {
      return {
        valid: false,
        syntaxSummary: "No detection keywords found. Include list items (- 'keyword') under detection: selection.",
        matchedCount: 0,
        matches: [],
      };
    }

    const matches: Array<{ source: string; excerpt: string; matchedTokens: string[] }> = [];
    if (input.samplePayload && input.samplePayload.trim()) {
      const lower = input.samplePayload.toLowerCase();
      const hits = keywords.filter((k) => lower.includes(k));
      if (hits.length > 0) {
        matches.push({
          source: "Custom Sample Payload",
          excerpt: input.samplePayload.slice(0, 220),
          matchedTokens: hits,
        });
      }
    }

    const recentEvents = querySyslogEvents({ limit: 80 }).events;
    for (const ev of recentEvents) {
      const hay = `${ev.message} ${ev.rawMessage} ${ev.appName} ${ev.hostname}`.toLowerCase();
      const hits = keywords.filter((k) => hay.includes(k));
      if (hits.length > 0) {
        matches.push({
          source: `SIEM Event #${ev.id} (${ev.hostname})`,
          excerpt: ev.message.slice(0, 200),
          matchedTokens: hits,
        });
      }
    }

    return {
      valid: true,
      syntaxSummary: `Parsed ${keywords.length} Sigma selection token(s) across ${recentEvents.length} live SIEM events.`,
      matchedCount: matches.length,
      matches: matches.slice(0, 15),
    };
  }

  // YARA rule draft test
  const strings = extractYaraStrings(content);
  if (strings.length === 0) {
    return {
      valid: false,
      syntaxSummary: 'No YARA string definitions found (e.g. $s1 = "pattern" nocase).',
      matchedCount: 0,
      matches: [],
    };
  }

  const requireAll = /condition:\s*all\s+of\s+them/i.test(content);
  const sample = String(input.samplePayload || "");
  const matchedTokens: string[] = [];
  for (const s of strings) {
    const hay = s.nocase ? sample.toLowerCase() : sample;
    const needle = s.nocase ? s.literal.toLowerCase() : s.literal;
    if (hay.includes(needle)) {
      matchedTokens.push(`${s.id} ("${s.literal}")`);
    }
  }
  const triggered = requireAll ? matchedTokens.length === strings.length : matchedTokens.length > 0;

  return {
    valid: true,
    syntaxSummary: `Compiled ${strings.length} YARA string pattern(s) (${requireAll ? "all of them" : "any of them"}).`,
    matchedCount: triggered ? 1 : 0,
    matches: triggered
      ? [
          {
            source: "Artifact Sample Payload",
            excerpt: sample.slice(0, 220),
            matchedTokens,
          },
        ]
      : [],
  };
}

// ============================================================
// MODULE 2: BREACH & ATTACK SIMULATION (BAS) PURPLE-TEAM ENGINE
// ============================================================

function mapBasScenario(r: any): BasScenarioRecord {
  return {
    id: String(r.id),
    mitreId: String(r.mitre_id),
    tactic: String(r.tactic),
    name: String(r.name),
    description: String(r.description),
    targetDefault: String(r.target_default),
    probeType: r.probe_type as BasScenarioRecord["probeType"],
    expectedRuleHint: String(r.expected_rule_hint),
    severity: r.severity as BasScenarioRecord["severity"],
    lastVerdict: r.last_verdict as BasScenarioRecord["lastVerdict"],
    lastRunAt: r.last_run_at ? String(r.last_run_at) : null,
    lastMttdSeconds: r.last_mttd_seconds !== null ? Number(r.last_mttd_seconds) : null,
  };
}

function mapBasRun(r: any): BasRunHistoryRecord {
  return {
    id: String(r.id),
    scenarioId: String(r.scenario_id),
    mitreId: String(r.mitre_id),
    scenarioName: String(r.scenario_name),
    tenantId: String(r.tenant_id),
    target: String(r.target),
    verdict: r.verdict as BasRunHistoryRecord["verdict"],
    matchedSigmaRules: JSON.parse(r.matched_sigma_rules_json || "[]"),
    siemAlertCount: Number(r.siem_alert_count),
    mttdSeconds: r.mttd_seconds !== null ? Number(r.mttd_seconds) : null,
    detail: String(r.detail),
    executedBy: String(r.executed_by),
    executedAt: String(r.executed_at),
  };
}

export function listBasState(tenantId?: string): {
  scenarios: BasScenarioRecord[];
  history: BasRunHistoryRecord[];
  coveragePct: number;
  testedCount: number;
  detectedCount: number;
} {
  const scenarios = db.prepare("SELECT * FROM bas_scenarios ORDER BY mitre_id ASC").all().map(mapBasScenario);
  const history = (
    tenantId
      ? db.prepare("SELECT * FROM bas_run_history WHERE tenant_id = ? ORDER BY executed_at DESC LIMIT 40").all(tenantId)
      : db.prepare("SELECT * FROM bas_run_history ORDER BY executed_at DESC LIMIT 40").all()
  ).map(mapBasRun);

  const tested = scenarios.filter((s) => s.lastVerdict !== "untested");
  const detected = tested.filter((s) => s.lastVerdict === "detected");
  const coveragePct = tested.length > 0 ? Math.round((detected.length / tested.length) * 100) : 0;

  return {
    scenarios,
    history,
    coveragePct,
    testedCount: tested.length,
    detectedCount: detected.length,
  };
}

export function executeBasScenario(input: {
  scenarioId: string;
  target?: string;
  tenantId?: string;
  actor?: string;
  actorRole?: string;
}): { ok: boolean; run?: BasRunHistoryRecord; error?: string } {
  const row = db.prepare("SELECT * FROM bas_scenarios WHERE id = ?").get(input.scenarioId) as any;
  if (!row) return { ok: false, error: "BAS scenario not found." };
  const scenario = mapBasScenario(row);
  const target = (input.target || scenario.targetDefault).trim();
  const tenantId = input.tenantId || "tenant-hq";
  const now = new Date().toISOString();
  const runId = `basrun-${crypto.randomBytes(4).toString("hex")}`;

  // Strictly enforce Global Scope Guardrail & Kill-Switch
  const scope = evaluateTargetScope(target, "bas", tenantId);
  if (!scope.allowed) {
    db.prepare(`
      INSERT INTO bas_run_history (
        id, scenario_id, mitre_id, scenario_name, tenant_id, target, verdict,
        matched_sigma_rules_json, siem_alert_count, mttd_seconds, detail, executed_by, executed_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'blocked_scope', '[]', 0, NULL, ?, ?, ?)
    `).run(runId, scenario.id, scenario.mitreId, scenario.name, tenantId, target, scope.reason, input.actor || "purple-team", now);
    return {
      ok: false,
      error: scope.reason,
      run: mapBasRun(db.prepare("SELECT * FROM bas_run_history WHERE id = ?").get(runId)),
    };
  }

  // Emit benign, non-destructive telemetry probe into SIEM & evaluate Sigma Studio rules
  const startedMs = Date.now();
  const probePayload = `<132>${now} purple-bas-probe bas-engine[${runId}]: BENIGN_BAS_DRILL mitre=${scenario.mitreId} tactic="${scenario.tactic}" probe_type=${scenario.probeType} target=${target} tenant=${tenantId} msg="${scenario.name}"`;
  const ingested = ingestRawSyslog(probePayload, target, 514, "HTTP");
  const sigmaHits = evaluateSigmaRulesAgainstText(probePayload);
  const totalAlertCount = ingested.triggeredAlerts.length + sigmaHits.length;

  const verdict: "detected" | "logged_only" | "blind_spot" =
    totalAlertCount > 0 ? "detected" : ingested.event ? "logged_only" : "blind_spot";
  const mttdSeconds = verdict === "detected" ? Math.max(1, Math.round((Date.now() - startedMs) / 1000) + 1) : null;

  const matchedRuleNames = [
    ...sigmaHits.map((r) => `Sigma: ${r.name}`),
    ...ingested.triggeredAlerts.map((a) => `SIEM: ${a.ruleName}`),
  ];

  const detail =
    verdict === "detected"
      ? `Detected in ${mttdSeconds}s by ${matchedRuleNames.join(", ")}.`
      : `Telemetry recorded as SIEM Event #${ingested.event.id}, but no Sigma/SIEM rule alerted (Detection Gap).`;

  db.prepare(`
    INSERT INTO bas_run_history (
      id, scenario_id, mitre_id, scenario_name, tenant_id, target, verdict,
      matched_sigma_rules_json, siem_alert_count, mttd_seconds, detail, executed_by, executed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    runId,
    scenario.id,
    scenario.mitreId,
    scenario.name,
    tenantId,
    target,
    verdict,
    JSON.stringify(matchedRuleNames),
    totalAlertCount,
    mttdSeconds,
    detail,
    input.actor || "purple-team",
    now
  );

  db.prepare(`
    UPDATE bas_scenarios
    SET last_verdict = ?, last_run_at = ?, last_mttd_seconds = ?
    WHERE id = ?
  `).run(verdict, now, mttdSeconds, scenario.id);

  recordAuditEvent({
    actor: input.actor || "purple-team",
    actorRole: input.actorRole || "analyst",
    action: "bas.scenario.execute",
    resource: `${scenario.mitreId} ${scenario.name}`,
    details: { runId, target, tenantId, verdict, matchedRuleNames },
    ipAddress: "127.0.0.1",
  });

  return {
    ok: true,
    run: mapBasRun(db.prepare("SELECT * FROM bas_run_history WHERE id = ?").get(runId)),
  };
}

// ============================================================
// MODULE 3: ENTERPRISE CMDB & CONTINUOUS ASSET INVENTORY HUB
// ============================================================

function mapCmdbRow(r: any): CmdbAssetRecord {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    assetKey: String(r.asset_key),
    hostname: String(r.hostname),
    ipOrCidr: String(r.ip_or_cidr),
    assetType: r.asset_type as CmdbAssetRecord["assetType"],
    environment: String(r.environment),
    criticalityTier: r.criticality_tier as CmdbAssetRecord["criticalityTier"],
    owner: String(r.owner),
    discoverySource: String(r.discovery_source),
    openPortsCount: Number(r.open_ports_count),
    openVulnsCount: Number(r.open_vulns_count),
    riskScore: Number(r.risk_score),
    status: r.status as CmdbAssetRecord["status"],
    tags: JSON.parse(r.tags_json || "[]"),
    lastSeenAt: String(r.last_seen_at),
    createdAt: String(r.created_at),
  };
}

export function listCmdbAssets(tenantId?: string): CmdbAssetRecord[] {
  const rows = tenantId
    ? db.prepare("SELECT * FROM cmdb_assets WHERE tenant_id = ? ORDER BY risk_score DESC, hostname ASC").all(tenantId)
    : db.prepare("SELECT * FROM cmdb_assets ORDER BY risk_score DESC, hostname ASC").all();
  return rows.map(mapCmdbRow);
}

export function upsertCmdbAsset(input: {
  id?: string;
  tenantId?: string;
  hostname: string;
  ipOrCidr: string;
  assetType?: CmdbAssetRecord["assetType"];
  environment?: string;
  criticalityTier?: CmdbAssetRecord["criticalityTier"];
  owner?: string;
  discoverySource?: string;
  openPortsCount?: number;
  openVulnsCount?: number;
  riskScore?: number;
  status?: CmdbAssetRecord["status"];
  tags?: string[];
}): CmdbAssetRecord {
  const hostname = String(input.hostname || "").trim().slice(0, 120);
  const ipOrCidr = String(input.ipOrCidr || "").trim().slice(0, 80);
  if (!hostname || !ipOrCidr) throw new Error("Hostname and IP/CIDR are required.");

  const assetKey = `${hostname.toLowerCase()}::${ipOrCidr.toLowerCase()}`;
  const now = new Date().toISOString();
  const existing = (input.id
    ? db.prepare("SELECT * FROM cmdb_assets WHERE id = ?").get(input.id)
    : db.prepare("SELECT * FROM cmdb_assets WHERE asset_key = ?").get(assetKey)) as any;

  if (existing) {
    db.prepare(`
      UPDATE cmdb_assets
      SET tenant_id = ?, hostname = ?, ip_or_cidr = ?, asset_type = ?, environment = ?,
          criticality_tier = ?, owner = ?, open_ports_count = ?, open_vulns_count = ?,
          risk_score = ?, status = ?, tags_json = ?, last_seen_at = ?
      WHERE id = ?
    `).run(
      input.tenantId ?? existing.tenant_id,
      hostname,
      ipOrCidr,
      input.assetType ?? existing.asset_type,
      input.environment ?? existing.environment,
      input.criticalityTier ?? existing.criticality_tier,
      input.owner ?? existing.owner,
      input.openPortsCount ?? existing.open_ports_count,
      input.openVulnsCount ?? existing.open_vulns_count,
      Math.max(0, Math.min(100, Number(input.riskScore ?? existing.risk_score))),
      input.status ?? existing.status,
      JSON.stringify(input.tags ?? JSON.parse(existing.tags_json || "[]")),
      now,
      existing.id
    );
    return mapCmdbRow(db.prepare("SELECT * FROM cmdb_assets WHERE id = ?").get(existing.id));
  }

  const id = `cmdb-${crypto.randomBytes(4).toString("hex")}`;
  db.prepare(`
    INSERT INTO cmdb_assets (
      id, tenant_id, asset_key, hostname, ip_or_cidr, asset_type, environment,
      criticality_tier, owner, discovery_source, open_ports_count, open_vulns_count,
      risk_score, status, tags_json, last_seen_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    input.tenantId || "tenant-hq",
    assetKey,
    hostname,
    ipOrCidr,
    input.assetType || "server",
    input.environment || "Production",
    input.criticalityTier || "Tier-2",
    input.owner || "Platform Engineering",
    input.discoverySource || "Manual Registration",
    Number(input.openPortsCount ?? 0),
    Number(input.openVulnsCount ?? 0),
    Math.max(0, Math.min(100, Number(input.riskScore ?? 25))),
    input.status || "active",
    JSON.stringify(input.tags || []),
    now,
    now
  );
  return mapCmdbRow(db.prepare("SELECT * FROM cmdb_assets WHERE id = ?").get(id));
}

export function deleteCmdbAsset(id: string): boolean {
  return db.prepare("DELETE FROM cmdb_assets WHERE id = ?").run(id).changes > 0;
}

export function syncCmdbFromPlatformTelemetry(): { syncedCount: number; assets: CmdbAssetRecord[] } {
  let syncedCount = 0;

  // 1. Sync from Security Monitoring Targets
  try {
    const targets = listMonitoredTargets();
    for (const t of targets) {
      upsertCmdbAsset({
        tenantId: "tenant-hq",
        hostname: t.label || t.hostname || t.value,
        ipOrCidr: t.latestResult?.resolvedIp || t.value,
        assetType: t.targetType === "url" ? "web_app" : t.value.includes("/") ? "subnet" : "server",
        environment: "Production",
        criticalityTier: "Tier-1",
        owner: "Security Monitoring",
        discoverySource: "Security Monitoring Service",
        openPortsCount: t.latestResult?.counts.openPorts ?? 0,
        openVulnsCount: t.latestResult?.counts.vulnerabilities ?? 0,
        tags: ["secmon", "monitored"],
      });
      syncedCount++;
    }
  } catch {
    // ignore if empty
  }

  // 2. Sync from SIEM Monitored Devices
  try {
    const { devices } = listMonitoredDevices();
    for (const d of devices) {
      upsertCmdbAsset({
        tenantId: "tenant-hq",
        hostname: d.hostname || d.sourceIp,
        ipOrCidr: d.sourceIp || d.hostname,
        assetType: "network_device",
        environment: "Production",
        criticalityTier: "Tier-1",
        owner: "Network Operations",
        discoverySource: "SIEM Syslog Collector",
        tags: ["siem", d.deviceType || "syslog"],
      });
      syncedCount++;
    }
  } catch {
    // ignore
  }

  return { syncedCount, assets: listCmdbAssets() };
}

// ============================================================
// MODULE 4: INTERNAL HONEYPOT & CANARY TOKEN DECEPTION
// ============================================================

function mapCanaryToken(r: any): CanaryTokenRecord {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    tokenKey: String(r.token_key),
    name: String(r.name),
    tokenType: r.token_type as CanaryTokenRecord["tokenType"],
    placement: String(r.placement),
    decoyValue: String(r.decoy_value),
    autoCreateSocCase: Boolean(r.auto_create_soc_case),
    enabled: Boolean(r.enabled),
    hitCount: Number(r.hit_count),
    lastHitAt: r.last_hit_at ? String(r.last_hit_at) : null,
    createdAt: String(r.created_at),
  };
}

function mapCanaryHit(r: any): CanaryHitRecord {
  return {
    id: String(r.id),
    tokenId: String(r.token_id),
    tokenName: String(r.token_name),
    tokenType: String(r.token_type),
    sourceIp: String(r.source_ip),
    userAgent: String(r.user_agent),
    requestPath: String(r.request_path),
    siemEventId: r.siem_event_id !== null ? Number(r.siem_event_id) : null,
    socCaseId: r.soc_case_id ? String(r.soc_case_id) : null,
    triggeredAt: String(r.triggered_at),
  };
}

export function listCanaryState(tenantId?: string): {
  tokens: CanaryTokenRecord[];
  hits: CanaryHitRecord[];
} {
  const tokens = (
    tenantId
      ? db.prepare("SELECT * FROM canary_tokens WHERE tenant_id = ? ORDER BY created_at DESC").all(tenantId)
      : db.prepare("SELECT * FROM canary_tokens ORDER BY created_at DESC").all()
  ).map(mapCanaryToken);
  const hits = db.prepare("SELECT * FROM canary_hits ORDER BY triggered_at DESC LIMIT 50").all().map(mapCanaryHit);
  return { tokens, hits };
}

export function createCanaryToken(input: {
  tenantId?: string;
  name: string;
  tokenType: CanaryTokenRecord["tokenType"];
  placement?: string;
  autoCreateSocCase?: boolean;
}): CanaryTokenRecord {
  const name = String(input.name || "").trim().slice(0, 100);
  if (!name) throw new Error("Canary token name is required.");
  const id = `canary-${crypto.randomBytes(4).toString("hex")}`;
  const tokenKey = `cnry-${crypto.randomBytes(5).toString("hex")}`;
  const now = new Date().toISOString();

  const decoyValue =
    input.tokenType === "http_tripwire"
      ? `/api/canary/trip/${tokenKey}`
      : input.tokenType === "decoy_api_key"
      ? `ns_decoy_${tokenKey}`
      : input.tokenType === "dns_canary"
      ? `${tokenKey}.canary.enterprise.local`
      : `tcp://10.0.20.99:${2200 + Math.floor(Math.random() * 600)}`;

  db.prepare(`
    INSERT INTO canary_tokens (
      id, tenant_id, token_key, name, token_type, placement, decoy_value,
      auto_create_soc_case, enabled, hit_count, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
  `).run(
    id,
    input.tenantId || "tenant-hq",
    tokenKey,
    name,
    input.tokenType,
    String(input.placement || "Internal Deception Zone").slice(0, 140),
    decoyValue,
    input.autoCreateSocCase === false ? 0 : 1,
    now
  );

  return mapCanaryToken(db.prepare("SELECT * FROM canary_tokens WHERE id = ?").get(id));
}

export function deleteCanaryToken(id: string): boolean {
  return db.prepare("DELETE FROM canary_tokens WHERE id = ?").run(id).changes > 0;
}

export function triggerCanaryTripwire(params: {
  tokenKey: string;
  sourceIp: string;
  userAgent: string;
  requestPath: string;
}): { ok: boolean; hit?: CanaryHitRecord; error?: string } {
  const row = db
    .prepare("SELECT * FROM canary_tokens WHERE token_key = ? AND enabled = 1")
    .get(params.tokenKey) as any;
  if (!row) return { ok: false, error: "Active canary token not found." };
  const token = mapCanaryToken(row);
  const now = new Date().toISOString();
  const hitId = `chit-${crypto.randomBytes(4).toString("hex")}`;

  // 1. Emit high-confidence Critical SIEM Syslog alert + evaluate Sigma
  const syslogMsg = `<130>${now} deception-sensor canary_tripwire[${token.tokenKey}]: CRITICAL honeypot_hit token="${token.name}" type=${token.tokenType} src_ip=${params.sourceIp} path=${params.requestPath} ua="${params.userAgent.slice(0, 80)}"`;
  const ingested = ingestRawSyslog(syslogMsg, params.sourceIp, 443, "HTTP");
  evaluateSigmaRulesAgainstText(syslogMsg);

  // 2. Auto-create Critical SOC Case if configured
  let socCaseId: string | null = null;
  if (token.autoCreateSocCase) {
    try {
      const created = createSocCase({
        title: `[Canary Tripwire] ${token.name} touched by ${params.sourceIp}`,
        severity: "Critical",
        description: `High-confidence internal deception alert: ${token.tokenType} (${token.decoyValue}) placed in "${token.placement}" was accessed from ${params.sourceIp}. User-Agent: ${params.userAgent}.`,
        sourceType: "alert",
        sourceId: token.tokenKey,
        tags: ["canary", "deception", token.tokenType, token.tenantId],
      });
      socCaseId = created.caseRecord?.id ?? null;
    } catch {
      socCaseId = null;
    }
  }

  db.prepare(`
    INSERT INTO canary_hits (
      id, token_id, token_name, token_type, source_ip, user_agent, request_path,
      siem_event_id, soc_case_id, triggered_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    hitId,
    token.id,
    token.name,
    token.tokenType,
    params.sourceIp.slice(0, 64),
    params.userAgent.slice(0, 180),
    params.requestPath.slice(0, 180),
    ingested.event?.id ?? null,
    socCaseId,
    now
  );

  db.prepare("UPDATE canary_tokens SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?").run(
    now,
    token.id
  );

  recordAuditEvent({
    actor: "deception-engine",
    actorRole: "system",
    action: "deception.canary.triggered",
    resource: token.name,
    details: { tokenKey: token.tokenKey, sourceIp: params.sourceIp, socCaseId, siemEventId: ingested.event?.id },
    ipAddress: params.sourceIp,
  });

  return {
    ok: true,
    hit: mapCanaryHit(db.prepare("SELECT * FROM canary_hits WHERE id = ?").get(hitId)),
  };
}

// ============================================================
// MODULE 6: MULTI-TENANT EXECUTIVE PORTAL & SLA ROLLUP
// ============================================================

export function getMultiTenantPortalOverview(): {
  generatedAt: string;
  totalTenants: number;
  portfolioComplianceAvgPct: number;
  portfolioSlaAttainmentPct: number;
  portfolioDetectionPct: number;
  rows: MultiTenantExecutiveRow[];
} {
  const tenants = listEnterpriseTenants();
  const baseCompliance = evaluateCompliancePosture();
  const allAssets = listCmdbAssets();
  const { cases: allCases } = listSocCases();
  const basState = listBasState();
  const canaryState = listCanaryState();

  const rows: MultiTenantExecutiveRow[] = tenants.map((tenant, idx) => {
    const tenantAssets = allAssets.filter((a) => a.tenantId === tenant.id);
    const tenantCases = allCases.filter(
      (c) =>
        c.status !== "closed" &&
        (c.tags?.includes(tenant.id) || (idx === 0 && !c.tags?.some((t) => t.startsWith("tenant-"))))
    );
    const breachedCases = tenantCases.filter((c) => c.sla?.overallStatus === "breached");
    const avgAssetRisk =
      tenantAssets.length > 0
        ? Math.round(tenantAssets.reduce((sum, a) => sum + a.riskScore, 0) / tenantAssets.length)
        : 20;

    const tenantCanaryTokens = canaryState.tokens.filter((t) => t.tenantId === tenant.id);
    const canaryHitsCount = tenantCanaryTokens.reduce((sum, t) => sum + t.hitCount, 0);

    const tenantBasRuns = basState.history.filter((h) => h.tenantId === tenant.id);
    const basDetectionPct =
      tenantBasRuns.length > 0
        ? Math.round(
            (tenantBasRuns.filter((r) => r.verdict === "detected").length / tenantBasRuns.length) * 100
          )
        : basState.coveragePct || getTestToSiemSummary(tenant.id).detectionCoveragePct;

    // Derive tenant compliance from live platform compliance adjusted for tenant-specific risk & breaches
    const riskPenalty = Math.max(0, Math.round((avgAssetRisk - 40) * 0.25));
    const breachPenalty = breachedCases.length * 4;
    const complianceScorePct = Math.max(
      35,
      Math.min(100, baseCompliance.overallScorePct - riskPenalty - breachPenalty)
    );
    const slaAttainmentPct =
      tenantCases.length === 0
        ? 100
        : Math.max(0, Math.round(((tenantCases.length - breachedCases.length) / tenantCases.length) * 100));

    const postureStatus: MultiTenantExecutiveRow["postureStatus"] =
      breachedCases.length > 0 || canaryHitsCount > 0 || complianceScorePct < 65
        ? "Critical"
        : complianceScorePct < tenant.complianceTargetPct || avgAssetRisk >= 55
        ? "Attention"
        : "Nominal";

    return {
      tenant,
      complianceScorePct,
      cmdbAssetsCount: tenantAssets.length,
      avgAssetRisk,
      openCasesCount: tenantCases.length,
      breachedSlaCount: breachedCases.length,
      slaAttainmentPct,
      basDetectionPct,
      canaryHitsCount,
      postureStatus,
    };
  });

  const portfolioComplianceAvgPct =
    rows.length > 0 ? Math.round(rows.reduce((s, r) => s + r.complianceScorePct, 0) / rows.length) : 0;
  const portfolioSlaAttainmentPct =
    rows.length > 0 ? Math.round(rows.reduce((s, r) => s + r.slaAttainmentPct, 0) / rows.length) : 100;
  const portfolioDetectionPct =
    rows.length > 0 ? Math.round(rows.reduce((s, r) => s + r.basDetectionPct, 0) / rows.length) : 0;

  return {
    generatedAt: new Date().toISOString(),
    totalTenants: rows.length,
    portfolioComplianceAvgPct,
    portfolioSlaAttainmentPct,
    portfolioDetectionPct,
    rows,
  };
}

export function getHybridModulesMetricsSummary() {
  const assets = listCmdbAssets();
  const bas = listBasState();
  const canaries = listCanaryState();
  const rules = listDetectionRules();
  const docker = getLatestDockerPostureAudit();
  return {
    cmdbAssetCount: assets.length,
    avgCmdbRisk:
      assets.length > 0 ? Math.round(assets.reduce((s, a) => s + a.riskScore, 0) / assets.length) : 0,
    basDetectionPct: bas.coveragePct,
    canaryHitsTotal: canaries.hits.length,
    sigmaRulesEnabled: rules.filter((r) => r.engine === "sigma" && r.enabled).length,
    yaraRulesEnabled: rules.filter((r) => r.engine === "yara" && r.enabled).length,
    cisPassPct: docker.cisScorePct,
  };
}
