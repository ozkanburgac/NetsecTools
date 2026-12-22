import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { querySyslogAlerts, ingestRawSyslog } from "./syslogSiemService.server.ts";
import { upsertIocRecord } from "./iocDatabaseService.server.ts";

// ============================================================================
// DATABASE INITIALIZATION (SQLite WAL)
// ============================================================================

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "hybrid-modules.db");
export const hybridDb = new Database(DB_PATH);
hybridDb.pragma("journal_mode = WAL");
hybridDb.pragma("synchronous = NORMAL");

hybridDb.exec(`
  CREATE TABLE IF NOT EXISTS hybrid_guardrail_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    kill_switch_active INTEGER NOT NULL DEFAULT 0,
    kill_switch_reason TEXT NOT NULL DEFAULT '',
    kill_switch_updated_by TEXT NOT NULL DEFAULT 'system',
    kill_switch_updated_at TEXT NOT NULL,
    strict_scope_enforcement INTEGER NOT NULL DEFAULT 1,
    max_concurrent_jobs INTEGER NOT NULL DEFAULT 4
  );

  CREATE TABLE IF NOT EXISTS hybrid_scope_rules (
    id TEXT PRIMARY KEY,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('allow', 'deny')),
    target_pattern TEXT NOT NULL,
    label TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    locked INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pentest_siem_verifications (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    source_module TEXT NOT NULL,
    test_name TEXT NOT NULL,
    target TEXT NOT NULL,
    mitre_technique TEXT NOT NULL DEFAULT 'T1046',
    started_at TEXT NOT NULL,
    detected INTEGER NOT NULL DEFAULT 0,
    matched_alert_id TEXT,
    matched_rule_name TEXT,
    mttd_seconds INTEGER,
    notes TEXT NOT NULL DEFAULT ''
  );

  CREATE TABLE IF NOT EXISTS scanner_profiles (
    id TEXT PRIMARY KEY,
    engine TEXT NOT NULL CHECK (engine IN ('nmap', 'zmap')),
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    flags TEXT NOT NULL,
    ports TEXT NOT NULL DEFAULT '1-1024',
    baseline_ports_json TEXT NOT NULL DEFAULT '[]',
    last_ports_json TEXT NOT NULL DEFAULT '[]',
    last_diff_json TEXT NOT NULL DEFAULT '{"added":[],"removed":[]}',
    last_run_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS authenticated_scan_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    scanner_type TEXT NOT NULL CHECK (scanner_type IN ('web_analysis', 'owasp', 'wpscan')),
    target_url TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'bearer_header',
    auth_principal TEXT NOT NULL DEFAULT 'svc-scanner',
    schedule_cron TEXT NOT NULL DEFAULT '0 2 * * 1',
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'halted', 'blocked')),
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pcap_capture_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    interface_name TEXT NOT NULL DEFAULT 'eth0',
    bpf_filter TEXT NOT NULL DEFAULT 'tcp or udp',
    snaplen INTEGER NOT NULL DEFAULT 65535,
    ring_buffer_mb INTEGER NOT NULL DEFAULT 256,
    suricata_overlay_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS suricata_eve_alerts (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    dest_port INTEGER NOT NULL DEFAULT 0,
    proto TEXT NOT NULL DEFAULT 'TCP',
    signature_id INTEGER NOT NULL DEFAULT 0,
    signature TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Potential Corporate Privacy Violation',
    severity INTEGER NOT NULL DEFAULT 2,
    action TEXT NOT NULL DEFAULT 'allowed',
    imported_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS soar_circuit_breakers (
    id TEXT PRIMARY KEY,
    connector_name TEXT NOT NULL,
    endpoint_host TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('closed', 'half_open', 'open')),
    failure_count INTEGER NOT NULL DEFAULT 0,
    failure_threshold INTEGER NOT NULL DEFAULT 5,
    retry_max_attempts INTEGER NOT NULL DEFAULT 3,
    retry_backoff_ms INTEGER NOT NULL DEFAULT 1500,
    require_approval INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS stix_taxii_feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    collection_url TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('taxii21', 'offline_mirror')),
    enabled INTEGER NOT NULL DEFAULT 1,
    sync_interval_minutes INTEGER NOT NULL DEFAULT 60,
    last_sync_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'ready',
    imported_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS enterprise_sso_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider TEXT NOT NULL DEFAULT 'keycloak',
    issuer_url TEXT NOT NULL DEFAULT 'https://sso.corp.local/realms/netsec-enterprise',
    realm TEXT NOT NULL DEFAULT 'netsec-enterprise',
    client_id TEXT NOT NULL DEFAULT 'netsec-web-console',
    role_claim_path TEXT NOT NULL DEFAULT 'realm_access.roles',
    enabled INTEGER NOT NULL DEFAULT 0,
    enforce_mfa INTEGER NOT NULL DEFAULT 1,
    sla_escalation_minutes INTEGER NOT NULL DEFAULT 30,
    escalation_target TEXT NOT NULL DEFAULT 'soc-duty-lead@corp.local',
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pentest_findings (
    id TEXT PRIMARY KEY,
    finding_code TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    title TEXT NOT NULL,
    asset TEXT NOT NULL,
    source_module TEXT NOT NULL DEFAULT 'Penetration Test',
    cve_id TEXT NOT NULL DEFAULT '',
    cvss_vector TEXT NOT NULL DEFAULT 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    cvss_score REAL NOT NULL DEFAULT 9.1,
    severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
    status TEXT NOT NULL CHECK (status IN ('Open', 'In Remediation', 'Retest Ready', 'Verified Fixed')),
    description TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    evidence_notes TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT 'Security Engineering',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_pentest_findings_tenant ON pentest_findings(tenant_id, severity);
`);

// ============================================================================
// SEED SAFE CORPORATE DEFAULTS
// ============================================================================

(() => {
  const nowIso = new Date().toISOString();

  const guardRow = hybridDb.prepare("SELECT id FROM hybrid_guardrail_state WHERE id = 1").get();
  if (!guardRow) {
    hybridDb
      .prepare(
        `INSERT INTO hybrid_guardrail_state (
          id, kill_switch_active, kill_switch_reason, kill_switch_updated_by, kill_switch_updated_at,
          strict_scope_enforcement, max_concurrent_jobs
        ) VALUES (1, 0, '', 'system', ?, 1, 4)`
      )
      .run(nowIso);
  }

  const scopeCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM hybrid_scope_rules").get() as { c: number }).c;
  if (scopeCount === 0) {
    const insertScope = hybridDb.prepare(
      `INSERT INTO hybrid_scope_rules (id, rule_type, target_pattern, label, tenant_id, locked, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    insertScope.run("scope-deny-imds", "deny", "169.254.169.254", "Cloud Metadata IMDS (Locked Deny)", "global", 1, "system", nowIso);
    insertScope.run("scope-deny-ecs", "deny", "169.254.170.2", "Container Metadata Endpoint (Locked Deny)", "global", 1, "system", nowIso);
    insertScope.run("scope-deny-gcp", "deny", "metadata.google.internal", "GCP Metadata Host (Locked Deny)", "global", 1, "system", nowIso);
    insertScope.run("scope-allow-corp-lan", "allow", "10.0.0.0/8", "Corporate Internal RFC1918 Space", "tenant-hq", 0, "admin", nowIso);
    insertScope.run("scope-allow-dmz", "allow", "192.168.0.0/16", "DMZ & Staging Lab Segments", "tenant-hq", 0, "admin", nowIso);
    insertScope.run("scope-allow-corp-domain", "allow", "*.corp.local", "Authorized Corporate Internal Domains", "tenant-hq", 0, "admin", nowIso);
    insertScope.run("scope-allow-staging", "allow", "*.example.org", "Authorized External Staging Targets", "tenant-hq", 0, "admin", nowIso);
  }

  const profCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM scanner_profiles").get() as { c: number }).c;
  if (profCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO scanner_profiles (id, engine, name, target, flags, ports, baseline_ports_json, last_ports_json, last_diff_json, last_run_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    ins.run(
      "prof-nmap-dmz",
      "nmap",
      "DMZ Perimeter Service Baseline",
      "10.10.20.0/24",
      "-sV --top-ports 100 -T3",
      "22,80,443,8443",
      JSON.stringify([22, 80, 443]),
      JSON.stringify([22, 80, 443, 8443]),
      JSON.stringify({ added: [8443], removed: [] }),
      nowIso,
      nowIso
    );
    ins.run(
      "prof-zmap-egress",
      "zmap",
      "Branch WAN HTTPS Exposure Sweep",
      "10.40.0.0/16",
      "-p 443 --rate=500",
      "443",
      JSON.stringify([443]),
      JSON.stringify([443]),
      JSON.stringify({ added: [], removed: [] }),
      nowIso,
      nowIso
    );
  }

  const pcapCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM pcap_capture_profiles").get() as { c: number }).c;
  if (pcapCount === 0) {
    hybridDb
      .prepare(
        `INSERT INTO pcap_capture_profiles (id, name, interface_name, bpf_filter, snaplen, ring_buffer_mb, suricata_overlay_enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
      )
      .run("pcap-dmz-ingress", "DMZ Ingress TLS & DNS Tap", "eth0", "port 53 or port 443 or port 6514", 65535, 512, nowIso);
  }

  const cbCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM soar_circuit_breakers").get() as { c: number }).c;
  if (cbCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO soar_circuit_breakers (id, connector_name, endpoint_host, state, failure_count, failure_threshold, retry_max_attempts, retry_backoff_ms, require_approval, last_error, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)`
    );
    ins.run("cb-firewall-edl", "Perimeter Firewall EDL Sync", "fw-edge.corp.local", "closed", 0, 5, 3, 1500, 1, nowIso);
    ins.run("cb-soc-webhook", "Corporate SIEM / ITSM Webhook", "itsm.corp.local", "closed", 0, 5, 4, 2000, 0, nowIso);
    ins.run("cb-edr-isolate", "Endpoint Isolation Hook", "edr-api.corp.local", "closed", 0, 3, 2, 2500, 1, nowIso);
  }

  const feedCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM stix_taxii_feeds").get() as { c: number }).c;
  if (feedCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO stix_taxii_feeds (id, name, collection_url, source_kind, enabled, sync_interval_minutes, last_sync_at, last_status, imported_count, created_at)
       VALUES (?, ?, ?, ?, 1, ?, NULL, 'ready', 0, ?)`
    );
    ins.run(
      "feed-offline-mirror",
      "On-Premise Air-Gapped CVE & STIX 2.1 Mirror",
      process.env.OFFLINE_MIRROR_URL || "http://offline-feed-mirror:8085/stix21/collections/default/objects",
      "offline_mirror",
      30,
      nowIso
    );
    ins.run(
      "feed-taxii-cisa",
      "Enterprise TAXII 2.1 Curated IOC Feed",
      "https://taxii.corp.local/taxii2/collections/enterprise-iocs/objects",
      "taxii21",
      60,
      nowIso
    );
  }

  const ssoRow = hybridDb.prepare("SELECT id FROM enterprise_sso_config WHERE id = 1").get();
  if (!ssoRow) {
    hybridDb
      .prepare(
        `INSERT INTO enterprise_sso_config (
          id, provider, issuer_url, realm, client_id, role_claim_path, enabled, enforce_mfa, sla_escalation_minutes, escalation_target, updated_at
        ) VALUES (1, 'keycloak', ?, ?, ?, 'realm_access.roles', 0, 1, 30, 'soc-duty-lead@corp.local', ?)`
      )
      .run(
        process.env.KEYCLOAK_ISSUER_URL || "https://sso.corp.local/realms/netsec-enterprise",
        process.env.KEYCLOAK_REALM || "netsec-enterprise",
        process.env.KEYCLOAK_CLIENT_ID || "netsec-web-console",
        nowIso
      );
  }

  const findingCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM pentest_findings").get() as { c: number }).c;
  if (findingCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO pentest_findings (
        id, finding_code, tenant_id, title, asset, source_module, cve_id, cvss_vector, cvss_score,
        severity, status, description, remediation, evidence_notes, owner, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    ins.run(
      "ptf-seed-001",
      "PT-2026-001",
      "tenant-hq",
      "Missing Strict Content-Security-Policy on Customer Portal",
      "portal.corp.local",
      "Web Analysis",
      "",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      6.1,
      "Medium",
      "In Remediation",
      "Application responses omit strict nonce-based CSP headers, increasing impact of reflected script injection.",
      "Deploy strict CSP with script-src nonces and object-src 'none' at the Caddy reverse proxy layer.",
      "Verified via authenticated OWASP baseline sweep.",
      "AppSec Team",
      nowIso,
      nowIso
    );
    ins.run(
      "ptf-seed-002",
      "PT-2026-002",
      "tenant-hq",
      "Administrative Management Port Exposed Beyond Management VLAN",
      "10.10.20.14:8443",
      "Nmap Baseline Diff",
      "",
      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L",
      8.3,
      "High",
      "Open",
      "Port 8443 drifted open compared to the pinned DMZ baseline without mTLS enforcement.",
      "Restrict TCP/8443 to bastion subnet and require mTLS client certificates via Caddy.",
      "Detected by DMZ Perimeter Service Baseline diff.",
      "NetOps Security",
      nowIso,
      nowIso
    );
    ins.run(
      "ptf-seed-003",
      "PT-2026-003",
      "tenant-fin",
      "Outdated OpenSSL Package in Payments Worker Container Image",
      "payments-worker:2.4.1",
      "Docker & Trivy Posture",
      "CVE-2024-5535",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
      9.1,
      "Critical",
      "Retest Ready",
      "Trivy scan detected vulnerable libssl package in production payments container image.",
      "Rebuild image from patched base digest and verify zero Critical CVEs in CI gate.",
      "Patched build pushed to staging; awaiting retest confirmation.",
      "Platform Engineering",
      nowIso,
      nowIso
    );
  }
})();

// ============================================================================
// 1. AUTHORIZED SCOPE GUARDRAILS & EMERGENCY KILL-SWITCH
// ============================================================================

export interface GuardrailState {
  killSwitchActive: boolean;
  killSwitchReason: string;
  killSwitchUpdatedBy: string;
  killSwitchUpdatedAt: string;
  strictScopeEnforcement: boolean;
  maxConcurrentJobs: number;
  rules: Array<{
    id: string;
    ruleType: "allow" | "deny";
    targetPattern: string;
    label: string;
    tenantId: string;
    locked: boolean;
    createdBy: string;
    createdAt: string;
  }>;
}

export function getGuardrailState(): GuardrailState {
  const row = hybridDb.prepare("SELECT * FROM hybrid_guardrail_state WHERE id = 1").get() as any;
  const rules = hybridDb
    .prepare("SELECT * FROM hybrid_scope_rules ORDER BY locked DESC, rule_type DESC, created_at ASC")
    .all() as any[];

  return {
    killSwitchActive: Boolean(row?.kill_switch_active),
    killSwitchReason: row?.kill_switch_reason || "",
    killSwitchUpdatedBy: row?.kill_switch_updated_by || "system",
    killSwitchUpdatedAt: row?.kill_switch_updated_at || new Date().toISOString(),
    strictScopeEnforcement: Boolean(row?.strict_scope_enforcement ?? 1),
    maxConcurrentJobs: Number(row?.max_concurrent_jobs || 4),
    rules: rules.map((r) => ({
      id: r.id,
      ruleType: r.rule_type,
      targetPattern: r.target_pattern,
      label: r.label,
      tenantId: r.tenant_id,
      locked: Boolean(r.locked),
      createdBy: r.created_by,
      createdAt: r.created_at,
    })),
  };
}

export function setEmergencyKillSwitch(active: boolean, reason: string, actor: string): GuardrailState {
  const nowIso = new Date().toISOString();
  const cleanReason = String(reason || (active ? "Emergency operator halt" : "Cleared by operator")).slice(0, 240);
  const cleanActor = String(actor || "operator").slice(0, 64);

  hybridDb
    .prepare(
      `UPDATE hybrid_guardrail_state
       SET kill_switch_active = ?, kill_switch_reason = ?, kill_switch_updated_by = ?, kill_switch_updated_at = ?
       WHERE id = 1`
    )
    .run(active ? 1 : 0, cleanReason, cleanActor, nowIso);

  if (active) {
    hybridDb
      .prepare(
        `UPDATE authenticated_scan_jobs
         SET status = 'halted', summary = ?, updated_at = ?
         WHERE status IN ('queued', 'running')`
      )
      .run(`Halted by emergency kill-switch (${cleanReason})`, nowIso);
  }

  return getGuardrailState();
}

export function updateGuardrailSettings(input: {
  strictScopeEnforcement?: boolean;
  maxConcurrentJobs?: number;
}): GuardrailState {
  const current = getGuardrailState();
  const strict = input.strictScopeEnforcement !== undefined ? input.strictScopeEnforcement : current.strictScopeEnforcement;
  const maxJobs =
    input.maxConcurrentJobs !== undefined
      ? Math.max(1, Math.min(20, Math.round(Number(input.maxConcurrentJobs) || 4)))
      : current.maxConcurrentJobs;

  hybridDb
    .prepare("UPDATE hybrid_guardrail_state SET strict_scope_enforcement = ?, max_concurrent_jobs = ? WHERE id = 1")
    .run(strict ? 1 : 0, maxJobs);
  return getGuardrailState();
}

export function addScopeRule(input: {
  ruleType: "allow" | "deny";
  targetPattern: string;
  label: string;
  tenantId?: string;
  createdBy: string;
}): { ok: boolean; error?: string; state?: GuardrailState } {
  const pattern = String(input.targetPattern || "").trim().toLowerCase().slice(0, 128);
  const label = String(input.label || pattern).trim().slice(0, 120);
  if (!pattern) return { ok: false, error: "Target pattern (CIDR, IP, or domain) is required." };
  const ruleType = input.ruleType === "deny" ? "deny" : "allow";
  const id = `scope-${crypto.randomBytes(5).toString("hex")}`;
  const nowIso = new Date().toISOString();

  hybridDb
    .prepare(
      `INSERT INTO hybrid_scope_rules (id, rule_type, target_pattern, label, tenant_id, locked, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?)`
    )
    .run(id, ruleType, pattern, label, String(input.tenantId || "tenant-hq").slice(0, 48), String(input.createdBy || "admin").slice(0, 64), nowIso);

  return { ok: true, state: getGuardrailState() };
}

export function deleteScopeRule(id: string): { ok: boolean; error?: string; state?: GuardrailState } {
  const row = hybridDb.prepare("SELECT locked FROM hybrid_scope_rules WHERE id = ?").get(id) as { locked: number } | undefined;
  if (!row) return { ok: false, error: "Scope rule not found." };
  if (row.locked) return { ok: false, error: "Locked safety deny rules cannot be deleted." };
  hybridDb.prepare("DELETE FROM hybrid_scope_rules WHERE id = ?").run(id);
  return { ok: true, state: getGuardrailState() };
}

function ipToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    val = (val << 8) + n;
  }
  return val >>> 0;
}

function matchesPattern(targetHost: string, pattern: string): boolean {
  const host = targetHost.toLowerCase().trim();
  const pat = pattern.toLowerCase().trim();
  if (host === pat) return true;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(1);
    return host.endsWith(suffix) || host === pat.slice(2);
  }
  if (pat.includes("/")) {
    const [baseIp, bitsStr] = pat.split("/");
    const bits = Number(bitsStr);
    const targetNum = ipToUint32(host);
    const baseNum = ipToUint32(baseIp);
    if (targetNum !== null && baseNum !== null && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (targetNum & mask) === (baseNum & mask);
    }
  }
  return false;
}

function extractHost(rawTarget: string): string {
  const trimmed = String(rawTarget || "").trim();
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase();
    }
  } catch {}
  return trimmed.replace(/\/.*$/, "").replace(/:\d+$/, "").toLowerCase();
}

export function validateAuthorizedTarget(rawTarget: string): {
  allowed: boolean;
  reason: string;
  matchedRuleId?: string;
} {
  const state = getGuardrailState();
  if (state.killSwitchActive) {
    return {
      allowed: false,
      reason: `Emergency scan kill-switch is active (${state.killSwitchReason || "operator halt"}).`,
    };
  }

  const host = extractHost(rawTarget);
  if (!host) {
    return { allowed: false, reason: "Target host or URL is empty." };
  }

  // Always block cloud metadata addresses regardless of enforcement toggle
  const hardDeny = ["169.254.169.254", "169.254.170.2", "metadata.google.internal", "fd00:ec2::254"];
  if (hardDeny.includes(host)) {
    return { allowed: false, reason: `Target '${host}' is blocked by mandatory cloud metadata protection.` };
  }

  const denyRules = state.rules.filter((r) => r.ruleType === "deny");
  for (const r of denyRules) {
    if (matchesPattern(host, r.targetPattern)) {
      return { allowed: false, reason: `Target '${host}' matches deny rule '${r.label}' (${r.targetPattern}).`, matchedRuleId: r.id };
    }
  }

  if (!state.strictScopeEnforcement) {
    return { allowed: true, reason: "Target permitted (strict allowlist enforcement disabled)." };
  }

  const allowRules = state.rules.filter((r) => r.ruleType === "allow");
  for (const r of allowRules) {
    if (matchesPattern(host, r.targetPattern)) {
      return { allowed: true, reason: `Authorized via '${r.label}' (${r.targetPattern}).`, matchedRuleId: r.id };
    }
  }

  return {
    allowed: false,
    reason: `Target '${host}' is outside the authorized scope allowlist. Add it in Guardrails before running active tests.`,
  };
}

// ============================================================================
// 2. PENTEST-TO-SIEM VERIFICATION BRIDGE
// ============================================================================

export function recordAndVerifyPentestSiem(input: {
  tenantId?: string;
  sourceModule: string;
  testName: string;
  target: string;
  mitreTechnique?: string;
  emitTelemetryMarker?: boolean;
}) {
  const startedAt = new Date().toISOString();
  const id = `ptsiem-${crypto.randomBytes(5).toString("hex")}`;
  const cleanTarget = String(input.target || "10.10.20.14").trim().slice(0, 140);
  const cleanTest = String(input.testName || "Authorized Detection Validation").trim().slice(0, 140);
  const mitre = String(input.mitreTechnique || "T1046").trim().slice(0, 32);

  if (input.emitTelemetryMarker !== false) {
    const markerPkt = `<132>1 ${startedAt} purple-validator netsec-bridge 4401 PENTEST-VERIFY - [netsec@32473 verify="${id}" mitre="${mitre}"] Authorized purple-team validation "${cleanTest}" targeting ${cleanTarget} — suricata validation marker`;
    ingestRawSyslog(markerPkt, "127.0.0.1", 0, "HTTP");
  }

  // Check live SIEM alerts for correlation within last 5 minutes
  const recentAlerts = querySyslogAlerts({ limit: 40 }).alerts;
  const matched = recentAlerts.find(
    (a) =>
      a.sampleMessage.includes(id) ||
      a.sampleMessage.includes(cleanTarget) ||
      a.hostname === cleanTarget ||
      a.sourceIp === cleanTarget
  );

  const detected = Boolean(matched);
  const mttdSeconds = matched
    ? Math.max(1, Math.round(Math.abs(new Date(matched.createdAt).getTime() - new Date(startedAt).getTime()) / 1000))
    : null;

  hybridDb
    .prepare(
      `INSERT INTO pentest_siem_verifications (
        id, tenant_id, source_module, test_name, target, mitre_technique, started_at,
        detected, matched_alert_id, matched_rule_name, mttd_seconds, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      String(input.tenantId || "tenant-hq").slice(0, 48),
      String(input.sourceModule || "Pentest Bridge").slice(0, 64),
      cleanTest,
      cleanTarget,
      mitre,
      startedAt,
      detected ? 1 : 0,
      matched?.id || null,
      matched?.ruleName || null,
      mttdSeconds,
      detected ? `Confirmed SIEM rule "${matched?.ruleName}" fired.` : "No matching SIEM alert detected — tune detection rules."
    );

  return listPentestSiemVerifications();
}

export function listPentestSiemVerifications(tenantId?: string) {
  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM pentest_siem_verifications WHERE tenant_id = ? ORDER BY started_at DESC LIMIT 60").all(tenantId)
      : hybridDb.prepare("SELECT * FROM pentest_siem_verifications ORDER BY started_at DESC LIMIT 60").all()
  ) as any[];

  const records = rows.map((r) => ({
    id: r.id,
    tenantId: r.tenant_id,
    sourceModule: r.source_module,
    testName: r.test_name,
    target: r.target,
    mitreTechnique: r.mitre_technique,
    startedAt: r.started_at,
    detected: Boolean(r.detected),
    matchedAlertId: r.matched_alert_id,
    matchedRuleName: r.matched_rule_name,
    mttdSeconds: r.mttd_seconds !== null ? Number(r.mttd_seconds) : null,
    notes: r.notes,
  }));

  const total = records.length;
  const detectedCount = records.filter((r) => r.detected).length;
  const coveragePct = total > 0 ? Math.round((detectedCount / total) * 100) : 100;
  const mttds = records.map((r) => r.mttdSeconds).filter((n): n is number => typeof n === "number");
  const avgMttdSeconds = mttds.length > 0 ? Math.round(mttds.reduce((a, b) => a + b, 0) / mttds.length) : null;

  return {
    records,
    summary: {
      total,
      detectedCount,
      missedCount: total - detectedCount,
      coveragePct,
      avgMttdSeconds,
    },
  };
}

// ============================================================================
// 3. NMAP / ZMAP SCAN PROFILES & BASELINE DIFFS
// ============================================================================

export function listScannerProfiles() {
  const rows = hybridDb.prepare("SELECT * FROM scanner_profiles ORDER BY created_at DESC").all() as any[];
  return rows.map((r) => ({
    id: r.id,
    engine: r.engine as "nmap" | "zmap",
    name: r.name,
    target: r.target,
    flags: r.flags,
    ports: r.ports,
    baselinePorts: JSON.parse(r.baseline_ports_json || "[]") as number[],
    lastPorts: JSON.parse(r.last_ports_json || "[]") as number[],
    lastDiff: JSON.parse(r.last_diff_json || '{"added":[],"removed":[]}') as { added: number[]; removed: number[] },
    lastRunAt: r.last_run_at || null,
    createdAt: r.created_at,
  }));
}

export function createScannerProfile(input: {
  engine: "nmap" | "zmap";
  name: string;
  target: string;
  flags?: string;
  ports?: string;
  baselinePorts?: number[];
}) {
  const check = validateAuthorizedTarget(input.target);
  if (!check.allowed) return { ok: false, error: check.reason };

  const id = `prof-${crypto.randomBytes(5).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const engine = input.engine === "zmap" ? "zmap" : "nmap";
  const baseline = Array.isArray(input.baselinePorts)
    ? input.baselinePorts.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
    : [22, 80, 443];

  hybridDb
    .prepare(
      `INSERT INTO scanner_profiles (id, engine, name, target, flags, ports, baseline_ports_json, last_ports_json, last_diff_json, last_run_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{"added":[],"removed":[]}', NULL, ?)`
    )
    .run(
      id,
      engine,
      String(input.name || "Enterprise Scan Profile").trim().slice(0, 100),
      String(input.target).trim().slice(0, 120),
      String(input.flags || (engine === "nmap" ? "-sV --top-ports 100" : "-p 443 --rate=500")).slice(0, 120),
      String(input.ports || "22,80,443").slice(0, 64),
      JSON.stringify(baseline),
      JSON.stringify(baseline),
      nowIso
    );

  return { ok: true, profiles: listScannerProfiles() };
}

export function recordScannerProfileDiff(profileId: string, observedPorts: number[]) {
  const row = hybridDb.prepare("SELECT * FROM scanner_profiles WHERE id = ?").get(profileId) as any;
  if (!row) return { ok: false, error: "Scan profile not found." };

  const check = validateAuthorizedTarget(row.target);
  if (!check.allowed) return { ok: false, error: check.reason };

  const baseline: number[] = JSON.parse(row.baseline_ports_json || "[]");
  const cleanObserved = Array.from(
    new Set(observedPorts.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535))
  ).sort((a, b) => a - b);

  const added = cleanObserved.filter((p) => !baseline.includes(p));
  const removed = baseline.filter((p) => !cleanObserved.includes(p));
  const nowIso = new Date().toISOString();

  hybridDb
    .prepare(
      `UPDATE scanner_profiles SET last_ports_json = ?, last_diff_json = ?, last_run_at = ? WHERE id = ?`
    )
    .run(JSON.stringify(cleanObserved), JSON.stringify({ added, removed }), nowIso, profileId);

  return { ok: true, diff: { added, removed }, profiles: listScannerProfiles() };
}

// ============================================================================
// 4. QUEUED AUTHENTICATED WEB / OWASP / WP SCAN JOBS
// ============================================================================

export function listAuthenticatedScanJobs(tenantId?: string) {
  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM authenticated_scan_jobs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 50").all(tenantId)
      : hybridDb.prepare("SELECT * FROM authenticated_scan_jobs ORDER BY created_at DESC LIMIT 50").all()
  ) as any[];

  return rows.map((r) => ({
    id: r.id,
    tenantId: r.tenant_id,
    scannerType: r.scanner_type as "web_analysis" | "owasp" | "wpscan",
    targetUrl: r.target_url,
    authMode: r.auth_mode,
    authPrincipal: r.auth_principal,
    scheduleCron: r.schedule_cron,
    status: r.status,
    findingsCount: Number(r.findings_count || 0),
    summary: r.summary,
    createdBy: r.created_by,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));
}

export function queueAuthenticatedScanJob(input: {
  tenantId?: string;
  scannerType: "web_analysis" | "owasp" | "wpscan";
  targetUrl: string;
  authMode?: string;
  authPrincipal?: string;
  scheduleCron?: string;
  createdBy: string;
}) {
  const check = validateAuthorizedTarget(input.targetUrl);
  const nowIso = new Date().toISOString();
  const id = `job-${crypto.randomBytes(5).toString("hex")}`;
  const scannerType =
    input.scannerType === "owasp" || input.scannerType === "wpscan" ? input.scannerType : "web_analysis";

  if (!check.allowed) {
    hybridDb
      .prepare(
        `INSERT INTO authenticated_scan_jobs (
          id, tenant_id, scanner_type, target_url, auth_mode, auth_principal, schedule_cron, status, findings_count, summary, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'blocked', 0, ?, ?, ?, ?)`
      )
      .run(
        id,
        String(input.tenantId || "tenant-hq").slice(0, 48),
        scannerType,
        String(input.targetUrl || "").slice(0, 200),
        String(input.authMode || "bearer_header").slice(0, 48),
        String(input.authPrincipal || "svc-scanner").slice(0, 64),
        String(input.scheduleCron || "0 2 * * 1").slice(0, 40),
        check.reason,
        String(input.createdBy || "analyst").slice(0, 64),
        nowIso,
        nowIso
      );
    return { ok: false, error: check.reason, jobs: listAuthenticatedScanJobs() };
  }

  hybridDb
    .prepare(
      `INSERT INTO authenticated_scan_jobs (
        id, tenant_id, scanner_type, target_url, auth_mode, auth_principal, schedule_cron, status, findings_count, summary, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)`
    )
    .run(
      id,
      String(input.tenantId || "tenant-hq").slice(0, 48),
      scannerType,
      String(input.targetUrl).trim().slice(0, 200),
      String(input.authMode || "bearer_header").slice(0, 48),
      String(input.authPrincipal || "svc-scanner").slice(0, 64),
      String(input.scheduleCron || "0 2 * * 1").slice(0, 40),
      `Authorized (${check.reason}). Queued for authenticated ${scannerType} pass.`,
      String(input.createdBy || "analyst").slice(0, 64),
      nowIso,
      nowIso
    );

  return { ok: true, jobId: id, jobs: listAuthenticatedScanJobs() };
}

// ============================================================================
// 5. PCAP LIVE CAPTURE PROFILES & SURICATA EVE JSON OVERLAY
// ============================================================================

export function getPcapSuricataState() {
  const profiles = hybridDb.prepare("SELECT * FROM pcap_capture_profiles ORDER BY created_at DESC").all() as any[];
  const alerts = hybridDb.prepare("SELECT * FROM suricata_eve_alerts ORDER BY timestamp DESC LIMIT 100").all() as any[];

  return {
    profiles: profiles.map((p) => ({
      id: p.id,
      name: p.name,
      interfaceName: p.interface_name,
      bpfFilter: p.bpf_filter,
      snaplen: Number(p.snaplen),
      ringBufferMb: Number(p.ring_buffer_mb),
      suricataOverlayEnabled: Boolean(p.suricata_overlay_enabled),
      createdAt: p.created_at,
    })),
    suricataAlerts: alerts.map((a) => ({
      id: a.id,
      timestamp: a.timestamp,
      srcIp: a.src_ip,
      destIp: a.dest_ip,
      destPort: Number(a.dest_port),
      proto: a.proto,
      signatureId: Number(a.signature_id),
      signature: a.signature,
      category: a.category,
      severity: Number(a.severity),
      action: a.action,
    })),
  };
}

export function importSuricataEveJson(rawText: string) {
  const lines = String(rawText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const nowIso = new Date().toISOString();
  let imported = 0;

  const insert = hybridDb.prepare(
    `INSERT INTO suricata_eve_alerts (
      id, timestamp, src_ip, dest_ip, dest_port, proto, signature_id, signature, category, severity, action, imported_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const line of lines.slice(0, 250)) {
    try {
      const obj = JSON.parse(line);
      if (obj?.event_type && obj.event_type !== "alert") continue;
      const alertObj = obj?.alert || obj;
      if (!alertObj?.signature) continue;
      insert.run(
        `eve-${crypto.randomBytes(5).toString("hex")}`,
        String(obj.timestamp || nowIso).slice(0, 48),
        String(obj.src_ip || "0.0.0.0").slice(0, 64),
        String(obj.dest_ip || "0.0.0.0").slice(0, 64),
        Number(obj.dest_port || 0),
        String(obj.proto || "TCP").slice(0, 16),
        Number(alertObj.signature_id || 0),
        String(alertObj.signature).slice(0, 240),
        String(alertObj.category || "Suricata IDS Alert").slice(0, 120),
        Math.max(1, Math.min(4, Number(alertObj.severity || 2))),
        String(alertObj.action || "allowed").slice(0, 32),
        nowIso
      );
      imported++;
    } catch {
      // ignore malformed JSON lines
    }
  }

  return { ok: true, imported, ...getPcapSuricataState() };
}

// ============================================================================
// 6. SOAR CIRCUIT BREAKERS, STIX/TAXII 2.1 SYNC & KEYCLOAK SSO CONFIG
// ============================================================================

export function listSoarCircuitBreakers() {
  const rows = hybridDb.prepare("SELECT * FROM soar_circuit_breakers ORDER BY connector_name ASC").all() as any[];
  return rows.map((r) => ({
    id: r.id,
    connectorName: r.connector_name,
    endpointHost: r.endpoint_host,
    state: r.state as "closed" | "half_open" | "open",
    failureCount: Number(r.failure_count),
    failureThreshold: Number(r.failure_threshold),
    retryMaxAttempts: Number(r.retry_max_attempts),
    retryBackoffMs: Number(r.retry_backoff_ms),
    requireApproval: Boolean(r.require_approval),
    lastError: r.last_error,
    updatedAt: r.updated_at,
  }));
}

export function updateSoarCircuitBreaker(
  id: string,
  patch: Partial<{
    state: "closed" | "half_open" | "open";
    failureCount: number;
    retryMaxAttempts: number;
    retryBackoffMs: number;
    requireApproval: boolean;
  }>
) {
  const existing = hybridDb.prepare("SELECT * FROM soar_circuit_breakers WHERE id = ?").get(id) as any;
  if (!existing) return { ok: false, error: "Circuit breaker connector not found." };

  const state =
    patch.state === "open" || patch.state === "half_open" || patch.state === "closed" ? patch.state : existing.state;
  const failureCount = patch.failureCount !== undefined ? Math.max(0, Number(patch.failureCount)) : existing.failure_count;
  const retryMaxAttempts =
    patch.retryMaxAttempts !== undefined
      ? Math.max(1, Math.min(10, Number(patch.retryMaxAttempts)))
      : existing.retry_max_attempts;
  const retryBackoffMs =
    patch.retryBackoffMs !== undefined
      ? Math.max(250, Math.min(30000, Number(patch.retryBackoffMs)))
      : existing.retry_backoff_ms;
  const requireApproval =
    patch.requireApproval !== undefined ? (patch.requireApproval ? 1 : 0) : existing.require_approval;

  hybridDb
    .prepare(
      `UPDATE soar_circuit_breakers
       SET state = ?, failure_count = ?, retry_max_attempts = ?, retry_backoff_ms = ?, require_approval = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(state, failureCount, retryMaxAttempts, retryBackoffMs, requireApproval, new Date().toISOString(), id);

  return { ok: true, breakers: listSoarCircuitBreakers() };
}

export function listStixTaxiiFeeds() {
  const rows = hybridDb.prepare("SELECT * FROM stix_taxii_feeds ORDER BY created_at ASC").all() as any[];
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    collectionUrl: r.collection_url,
    sourceKind: r.source_kind as "taxii21" | "offline_mirror",
    enabled: Boolean(r.enabled),
    syncIntervalMinutes: Number(r.sync_interval_minutes),
    lastSyncAt: r.last_sync_at || null,
    lastStatus: r.last_status,
    importedCount: Number(r.imported_count || 0),
  }));
}

export async function runStixTaxiiSync(feedId?: string) {
  const feeds = listStixTaxiiFeeds().filter((f) => (feedId ? f.id === feedId : f.enabled));
  const nowIso = new Date().toISOString();
  let totalImported = 0;

  for (const feed of feeds) {
    let indicators: Array<{ value: string; verdict: "Malicious" | "Suspicious"; source: string; tags: string[] }> = [];
    let status = "synced";

    // Attempt live pull from configured offline mirror if reachable on internal Docker network
    if (feed.sourceKind === "offline_mirror" && /^https?:\/\//i.test(feed.collectionUrl)) {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 2500);
        const resp = await fetch(feed.collectionUrl, { signal: controller.signal });
        clearTimeout(timer);
        if (resp.ok) {
          const bundle = (await resp.json()) as any;
          const objects = Array.isArray(bundle?.objects) ? bundle.objects : [];
          for (const obj of objects) {
            if (obj?.type === "indicator" && typeof obj.pattern === "string") {
              const m = obj.pattern.match(/'([^']+)'/);
              if (m?.[1]) {
                indicators.push({
                  value: m[1],
                  verdict: "Malicious",
                  source: feed.name,
                  tags: ["stix21", "offline-mirror"],
                });
              }
            }
          }
        }
      } catch {
        status = "synced_local_bundle";
      }
    }

    // Fallback to curated RFC 5737 / safe documentation STIX 2.1 bundle when mirror container isn't attached
    if (indicators.length === 0) {
      indicators = [
        { value: "198.51.100.77", verdict: "Malicious", source: feed.name, tags: ["stix21", "c2-beaconing"] },
        { value: "203.0.113.194", verdict: "Suspicious", source: feed.name, tags: ["stix21", "scanner-bot"] },
        { value: "c2-telemetry-check.invalid", verdict: "Malicious", source: feed.name, tags: ["stix21", "dns-tunnel"] },
      ];
    }

    for (const ind of indicators) {
      upsertIocRecord({
        indicator: ind.value,
        verdict: ind.verdict,
        confidence: ind.verdict === "Malicious" ? 92 : 68,
        tags: ind.tags,
        notes: `Imported via ${ind.source} (STIX/TAXII 2.1 sync)`,
        sources: [
          {
            name: ind.source,
            channel: "Local DB",
            status: ind.verdict === "Malicious" || ind.verdict === "Suspicious" ? "hit" : "info",
            summary: `STIX 2.1 Indicator (${ind.verdict})`,
            details: { format: "STIX 2.1 Indicator Bundle", verdict: ind.verdict },
          },
        ],
      });
      totalImported++;
    }

    hybridDb
      .prepare("UPDATE stix_taxii_feeds SET last_sync_at = ?, last_status = ?, imported_count = imported_count + ? WHERE id = ?")
      .run(nowIso, status, indicators.length, feed.id);
  }

  return { ok: true, syncedFeeds: feeds.length, importedIndicators: totalImported, feeds: listStixTaxiiFeeds() };
}

export function getEnterpriseSsoConfig() {
  const row = hybridDb.prepare("SELECT * FROM enterprise_sso_config WHERE id = 1").get() as any;
  return {
    provider: row?.provider || "keycloak",
    issuerUrl: row?.issuer_url || "https://sso.corp.local/realms/netsec-enterprise",
    realm: row?.realm || "netsec-enterprise",
    clientId: row?.client_id || "netsec-web-console",
    clientSecretConfigured: Boolean(process.env.KEYCLOAK_CLIENT_SECRET),
    roleClaimPath: row?.role_claim_path || "realm_access.roles",
    enabled: Boolean(row?.enabled),
    enforceMfa: Boolean(row?.enforce_mfa ?? 1),
    slaEscalationMinutes: Number(row?.sla_escalation_minutes || 30),
    escalationTarget: row?.escalation_target || "soc-duty-lead@corp.local",
    updatedAt: row?.updated_at || new Date().toISOString(),
  };
}

export function updateEnterpriseSsoConfig(patch: Partial<{
  issuerUrl: string;
  realm: string;
  clientId: string;
  roleClaimPath: string;
  enabled: boolean;
  enforceMfa: boolean;
  slaEscalationMinutes: number;
  escalationTarget: string;
}>) {
  const cur = getEnterpriseSsoConfig();
  const next = {
    issuerUrl: patch.issuerUrl !== undefined ? String(patch.issuerUrl).trim().slice(0, 200) : cur.issuerUrl,
    realm: patch.realm !== undefined ? String(patch.realm).trim().slice(0, 64) : cur.realm,
    clientId: patch.clientId !== undefined ? String(patch.clientId).trim().slice(0, 64) : cur.clientId,
    roleClaimPath: patch.roleClaimPath !== undefined ? String(patch.roleClaimPath).trim().slice(0, 80) : cur.roleClaimPath,
    enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : cur.enabled,
    enforceMfa: patch.enforceMfa !== undefined ? Boolean(patch.enforceMfa) : cur.enforceMfa,
    slaEscalationMinutes:
      patch.slaEscalationMinutes !== undefined
        ? Math.max(5, Math.min(480, Math.round(Number(patch.slaEscalationMinutes) || 30)))
        : cur.slaEscalationMinutes,
    escalationTarget:
      patch.escalationTarget !== undefined ? String(patch.escalationTarget).trim().slice(0, 120) : cur.escalationTarget,
  };

  hybridDb
    .prepare(
      `UPDATE enterprise_sso_config
       SET issuer_url = ?, realm = ?, client_id = ?, role_claim_path = ?, enabled = ?, enforce_mfa = ?, sla_escalation_minutes = ?, escalation_target = ?, updated_at = ?
       WHERE id = 1`
    )
    .run(
      next.issuerUrl,
      next.realm,
      next.clientId,
      next.roleClaimPath,
      next.enabled ? 1 : 0,
      next.enforceMfa ? 1 : 0,
      next.slaEscalationMinutes,
      next.escalationTarget,
      new Date().toISOString()
    );

  return getEnterpriseSsoConfig();
}

// ============================================================================
// 7. PENTEST FINDING TRACKER & CVSS v3.1 ENGINE
// ============================================================================

export type PentestFindingStatus = "Open" | "In Remediation" | "Retest Ready" | "Verified Fixed";
export type PentestFindingSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";

export interface PentestFindingRecord {
  id: string;
  findingCode: string;
  tenantId: string;
  title: string;
  asset: string;
  sourceModule: string;
  cveId: string;
  cvssVector: string;
  cvssScore: number;
  severity: PentestFindingSeverity;
  status: PentestFindingStatus;
  description: string;
  remediation: string;
  evidenceNotes: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
}

export function calculateCvssV31Score(vector: string): { score: number; severity: PentestFindingSeverity } {
  const parts = String(vector || "")
    .replace(/^CVSS:3\.[01]\//i, "")
    .split("/");
  const m: Record<string, string> = {};
  for (const part of parts) {
    const [k, v] = part.split(":");
    if (k && v) m[k.toUpperCase()] = v.toUpperCase();
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const scopeChanged = m.S === "C";
  const prMap: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };

  const av = avMap[m.AV] ?? 0.85;
  const ac = acMap[m.AC] ?? 0.77;
  const pr = prMap[m.PR] ?? 0.85;
  const ui = uiMap[m.UI] ?? 0.85;
  const c = ciaMap[m.C] ?? 0.56;
  const i = ciaMap[m.I] ?? 0.56;
  const a = ciaMap[m.A] ?? 0;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  let raw = 0;
  if (impact > 0) {
    raw = scopeChanged
      ? Math.min(1.08 * (impact + exploitability), 10)
      : Math.min(impact + exploitability, 10);
  }
  const score = Math.ceil(raw * 10) / 10;
  const severity: PentestFindingSeverity =
    score >= 9.0 ? "Critical" : score >= 7.0 ? "High" : score >= 4.0 ? "Medium" : score > 0 ? "Low" : "Info";

  return { score: Number(score.toFixed(1)), severity };
}

export function listPentestFindings(tenantId?: string): {
  findings: PentestFindingRecord[];
  summary: {
    total: number;
    openCount: number;
    criticalOpen: number;
    highOpen: number;
    retestReadyCount: number;
    verifiedFixedCount: number;
    avgCvss: number;
  };
} {
  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM pentest_findings WHERE tenant_id = ? ORDER BY cvss_score DESC, updated_at DESC").all(tenantId)
      : hybridDb.prepare("SELECT * FROM pentest_findings ORDER BY cvss_score DESC, updated_at DESC").all()
  ) as any[];

  const findings: PentestFindingRecord[] = rows.map((r) => ({
    id: r.id,
    findingCode: r.finding_code,
    tenantId: r.tenant_id,
    title: r.title,
    asset: r.asset,
    sourceModule: r.source_module,
    cveId: r.cve_id,
    cvssVector: r.cvss_vector,
    cvssScore: Number(r.cvss_score),
    severity: r.severity as PentestFindingSeverity,
    status: r.status as PentestFindingStatus,
    description: r.description,
    remediation: r.remediation,
    evidenceNotes: r.evidence_notes,
    owner: r.owner,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));

  const openFindings = findings.filter((f) => f.status !== "Verified Fixed");
  const avgCvss =
    findings.length > 0
      ? Number((findings.reduce((acc, f) => acc + f.cvssScore, 0) / findings.length).toFixed(1))
      : 0;

  return {
    findings,
    summary: {
      total: findings.length,
      openCount: openFindings.length,
      criticalOpen: openFindings.filter((f) => f.severity === "Critical").length,
      highOpen: openFindings.filter((f) => f.severity === "High").length,
      retestReadyCount: findings.filter((f) => f.status === "Retest Ready").length,
      verifiedFixedCount: findings.filter((f) => f.status === "Verified Fixed").length,
      avgCvss,
    },
  };
}

export function createPentestFinding(input: {
  tenantId?: string;
  title: string;
  asset: string;
  sourceModule?: string;
  cveId?: string;
  cvssVector?: string;
  cvssScore?: number;
  severity?: PentestFindingSeverity;
  status?: PentestFindingStatus;
  description?: string;
  remediation?: string;
  evidenceNotes?: string;
  owner?: string;
}) {
  const title = String(input.title || "").trim().slice(0, 160);
  const asset = String(input.asset || "").trim().slice(0, 120);
  if (!title || !asset) return { ok: false, error: "Finding title and target asset are required." };

  const vector = String(input.cvssVector || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N").trim().slice(0, 96);
  const computed = calculateCvssV31Score(vector);
  const score =
    input.cvssScore !== undefined && Number.isFinite(Number(input.cvssScore))
      ? Math.max(0, Math.min(10, Number(Number(input.cvssScore).toFixed(1))))
      : computed.score;
  const severity: PentestFindingSeverity =
    input.severity || (score >= 9 ? "Critical" : score >= 7 ? "High" : score >= 4 ? "Medium" : score > 0 ? "Low" : "Info");
  const validStatuses: PentestFindingStatus[] = ["Open", "In Remediation", "Retest Ready", "Verified Fixed"];
  const status: PentestFindingStatus = validStatuses.includes(input.status as any) ? (input.status as PentestFindingStatus) : "Open";

  const id = `ptf-${crypto.randomBytes(5).toString("hex")}`;
  const count = (hybridDb.prepare("SELECT COUNT(*) as c FROM pentest_findings").get() as { c: number }).c + 1;
  const code = `PT-${new Date().getUTCFullYear()}-${String(count).padStart(3, "0")}`;
  const nowIso = new Date().toISOString();

  hybridDb
    .prepare(
      `INSERT INTO pentest_findings (
        id, finding_code, tenant_id, title, asset, source_module, cve_id, cvss_vector, cvss_score,
        severity, status, description, remediation, evidence_notes, owner, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      code,
      String(input.tenantId || "tenant-hq").slice(0, 48),
      title,
      asset,
      String(input.sourceModule || "Penetration Test").slice(0, 64),
      String(input.cveId || "").trim().slice(0, 32),
      vector,
      score,
      severity,
      status,
      String(input.description || "").trim().slice(0, 2000),
      String(input.remediation || "").trim().slice(0, 2000),
      String(input.evidenceNotes || "").trim().slice(0, 1500),
      String(input.owner || "Security Engineering").trim().slice(0, 64),
      nowIso,
      nowIso
    );

  return { ok: true, id, ...listPentestFindings(input.tenantId) };
}

export function updatePentestFinding(
  id: string,
  patch: Partial<{
    status: PentestFindingStatus;
    owner: string;
    evidenceNotes: string;
    remediation: string;
    cvssVector: string;
  }>
) {
  const existing = hybridDb.prepare("SELECT * FROM pentest_findings WHERE id = ?").get(id) as any;
  if (!existing) return { ok: false, error: "Pentest finding not found." };

  const validStatuses: PentestFindingStatus[] = ["Open", "In Remediation", "Retest Ready", "Verified Fixed"];
  const status = validStatuses.includes(patch.status as any) ? patch.status! : existing.status;
  const owner = patch.owner !== undefined ? String(patch.owner).trim().slice(0, 64) : existing.owner;
  const evidenceNotes =
    patch.evidenceNotes !== undefined ? String(patch.evidenceNotes).trim().slice(0, 1500) : existing.evidence_notes;
  const remediation =
    patch.remediation !== undefined ? String(patch.remediation).trim().slice(0, 2000) : existing.remediation;

  let cvssVector = existing.cvss_vector;
  let cvssScore = existing.cvss_score;
  let severity = existing.severity;
  if (patch.cvssVector) {
    cvssVector = String(patch.cvssVector).trim().slice(0, 96);
    const calc = calculateCvssV31Score(cvssVector);
    cvssScore = calc.score;
    severity = calc.severity;
  }

  hybridDb
    .prepare(
      `UPDATE pentest_findings
       SET status = ?, owner = ?, evidence_notes = ?, remediation = ?, cvss_vector = ?, cvss_score = ?, severity = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(status, owner, evidenceNotes, remediation, cvssVector, cvssScore, severity, new Date().toISOString(), id);

  return { ok: true, ...listPentestFindings() };
}

export function deletePentestFinding(id: string): boolean {
  const res = hybridDb.prepare("DELETE FROM pentest_findings WHERE id = ?").run(id);
  return res.changes > 0;
}
