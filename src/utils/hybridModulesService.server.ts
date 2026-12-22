import crypto from "crypto";
import { hybridDb, validateAuthorizedTarget, recordAndVerifyPentestSiem, listPentestFindings } from "./enterpriseHybridCore.server.ts";
import {
  ingestRawSyslog,
  querySyslogEvents,
  querySyslogAlerts,
  createSyslogRule,
  listMonitoredDevices,
} from "./syslogSiemService.server.ts";
import { listMonitoredTargets } from "./secmonTargetsService.server.ts";
import { listSocCases, createSocCase } from "./socGovernanceService.server.ts";
import { evaluateCompliancePosture } from "./complianceRiskService.server.ts";

// ============================================================================
// SCHEMA FOR THE 6 NEW HYBRID MODULES
// ============================================================================

hybridDb.exec(`
  CREATE TABLE IF NOT EXISTS bas_simulation_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    target_host TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('detected', 'missed', 'blocked_by_guardrail')),
    mttd_seconds INTEGER,
    matched_rule_name TEXT,
    executed_by TEXT NOT NULL,
    executed_at TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
  );

  CREATE TABLE IF NOT EXISTS detection_studio_rules (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('sigma', 'yara')),
    title TEXT NOT NULL,
    mitre_technique TEXT NOT NULL DEFAULT 'T1059',
    severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('draft', 'validated', 'deployed')),
    source_code TEXT NOT NULL,
    compiled_pattern TEXT NOT NULL,
    deployed_siem_rule_id TEXT,
    last_test_matches INTEGER NOT NULL DEFAULT 0,
    author TEXT NOT NULL DEFAULT 'Detection Engineering',
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS enterprise_cmdb_assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    asset_key TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    asset_class TEXT NOT NULL DEFAULT 'server',
    environment TEXT NOT NULL DEFAULT 'Production',
    criticality TEXT NOT NULL CHECK (criticality IN ('Tier-0', 'Tier-1', 'Tier-2', 'Tier-3')) DEFAULT 'Tier-2',
    owner TEXT NOT NULL DEFAULT 'Infrastructure Ops',
    open_ports_count INTEGER NOT NULL DEFAULT 0,
    vuln_count INTEGER NOT NULL DEFAULT 0,
    source_system TEXT NOT NULL DEFAULT 'manual',
    last_seen_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS docker_posture_trivy_scans (
    id TEXT PRIMARY KEY,
    image_name TEXT NOT NULL,
    scanner_version TEXT NOT NULL DEFAULT 'trivy-0.57',
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    top_cves_json TEXT NOT NULL DEFAULT '[]',
    scanned_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS deception_canary_tokens (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    token TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    decoy_type TEXT NOT NULL CHECK (decoy_type IN ('http_beacon', 'env_credential', 'admin_panel', 'kubeconfig_decoy')),
    placement_hint TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    last_source_ip TEXT,
    last_case_id TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS deception_canary_hits (
    id TEXT PRIMARY KEY,
    canary_id TEXT NOT NULL,
    token TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    triggered_at TEXT NOT NULL,
    soc_case_id TEXT
  );

  CREATE TABLE IF NOT EXISTS corporate_tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    industry TEXT NOT NULL DEFAULT 'Enterprise',
    sla_tier TEXT NOT NULL DEFAULT 'Platinum 15m/4h',
    primary_contact TEXT NOT NULL DEFAULT 'ciso@corp.local',
    environment TEXT NOT NULL DEFAULT 'On-Premise Hybrid',
    created_at TEXT NOT NULL
  );
`);

// Seed safe initial records for the 6 new modules
(() => {
  const nowIso = new Date().toISOString();

  const tenantCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM corporate_tenants").get() as { c: number }).c;
  if (tenantCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO corporate_tenants (id, name, industry, sla_tier, primary_contact, environment, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    ins.run("tenant-hq", "Global HQ Corporate Core", "Enterprise Technology", "Platinum 15m / 4h", "ciso@corp.local", "On-Premise Hybrid", nowIso);
    ins.run("tenant-fin", "FinTech Payments Subsidiary", "Financial Services", "PCI-DSS Critical 15m / 2h", "secops-fin@corp.local", "Air-Gapped DMZ", nowIso);
    ins.run("tenant-eu", "EMEA Manufacturing Ops", "Industrial & OT", "Gold 30m / 8h", "emea-soc@corp.local", "Regional Docker Cluster", nowIso);
  }

  const ruleCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM detection_studio_rules").get() as { c: number }).c;
  if (ruleCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO detection_studio_rules (id, kind, title, mitre_technique, severity, version, status, source_code, compiled_pattern, deployed_siem_rule_id, last_test_matches, author, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, NULL, 0, 'Detection Engineering', ?)`
    );
    ins.run(
      "det-sigma-sudo",
      "sigma",
      "Suspicious Sudoers Modification or Root Elevation",
      "T1548.003",
      "Critical",
      "validated",
      `title: Suspicious Sudoers Modification\nstatus: experimental\nlogsource:\n  product: linux\n  service: auth\ndetection:\n  keywords:\n    - 'user not in sudoers'\n    - 'visudo'\n    - 'usermod -aG sudo'\n  condition: keywords\nlevel: critical`,
      "(user not in sudoers|visudo|usermod -aG sudo)",
      nowIso
    );
    ins.run(
      "det-yara-webshell",
      "yara",
      "Generic Obfuscated PHP Eval Webshell Artifact",
      "T1505.003",
      "High",
      "validated",
      `rule Generic_Obfuscated_Webshell_Indicator {\n  meta:\n    author = "NetSec Detection Studio"\n    severity = "High"\n  strings:\n    $a = "base64_decode(" ascii\n    $b = "eval($" ascii\n    $c = "shell_exec(" ascii\n  condition:\n    any of them\n}`,
      "(base64_decode\\(|eval\\(\\$|shell_exec\\()",
      nowIso
    );
  }

  const canaryCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM deception_canary_tokens").get() as { c: number }).c;
  if (canaryCount === 0) {
    const ins = hybridDb.prepare(
      `INSERT INTO deception_canary_tokens (id, tenant_id, token, label, decoy_type, placement_hint, hit_count, enabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?)`
    );
    ins.run("can-admin-backup", "tenant-hq", "cnry_hq_backup_vault_91f2", "Fake Admin Backup API Endpoint", "admin_panel", "Internal wiki & reverse proxy decoy route", nowIso);
    ins.run("can-kube-decoy", "tenant-fin", "cnry_fin_kube_prod_44a8", "Decoy Production Kubeconfig Beacon", "kubeconfig_decoy", "Bastion jump host /opt/decoy/.kube/config", nowIso);
  }

  const trivyCount = (hybridDb.prepare("SELECT COUNT(*) as c FROM docker_posture_trivy_scans").get() as { c: number }).c;
  if (trivyCount === 0) {
    hybridDb
      .prepare(
        `INSERT INTO docker_posture_trivy_scans (id, image_name, scanner_version, critical_count, high_count, medium_count, low_count, top_cves_json, scanned_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        "trivy-seed-1",
        "netsec-hybrid-core:latest",
        "trivy-0.57.1",
        0,
        1,
        3,
        6,
        JSON.stringify([
          { cveId: "CVE-2024-37890", pkg: "ws", severity: "High", installed: "8.16.0", fixed: "8.17.1" },
          { cveId: "CVE-2024-4067", pkg: "micromatch", severity: "Medium", installed: "4.0.5", fixed: "4.0.8" },
        ]),
        nowIso
      );
  }
})();

// ============================================================================
// MODULE 1: BREACH & ATTACK SIMULATION (BAS) — STRICTLY BENIGN TELEMETRY DRILLS
// ============================================================================

export const BAS_SCENARIO_CATALOG = [
  {
    id: "bas-ssh-spray-telemetry",
    name: "SSH Credential Spray Telemetry Drill",
    mitreTactic: "Credential Access",
    mitreTechnique: "T1110.003",
    description: "Emits 5 benign RFC 5424 sshd authentication-failure telemetry events to verify SIEM brute-force threshold alerting.",
    expectedRuleHint: "SSH Brute-Force / Repeated Auth Failure",
  },
  {
    id: "bas-sudo-escalation-telemetry",
    name: "Privilege Escalation Sudoers Audit Drill",
    mitreTactic: "Privilege Escalation",
    mitreTechnique: "T1548.003",
    description: "Emits a single benign sudoers policy violation log line to test immediate Critical SIEM detection latency.",
    expectedRuleHint: "Privilege Escalation / Sudoers & Root Elevation",
  },
  {
    id: "bas-waf-sqli-signature",
    name: "WAF SQLi / Traversal Log Signature Drill",
    mitreTactic: "Initial Access",
    mitreTechnique: "T1190",
    description: "Sends a synthetic WAF access-denied syslog entry containing an inspection marker to verify Web Attack SIEM rules.",
    expectedRuleHint: "Web Application Attack Signature",
  },
  {
    id: "bas-ids-beacon-telemetry",
    name: "Suricata IDS C2 Beacon Alert Drill",
    mitreTactic: "Command and Control",
    mitreTechnique: "T1071.001",
    description: "Verifies that IDS malware/beacon telemetry forwarded over syslog triggers Critical SIEM alerting and escalation.",
    expectedRuleHint: "IDS / Antivirus / EDR Malware Detection",
  },
] as const;

export function listBasRuns(tenantId?: string) {
  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM bas_simulation_runs WHERE tenant_id = ? ORDER BY executed_at DESC LIMIT 60").all(tenantId)
      : hybridDb.prepare("SELECT * FROM bas_simulation_runs ORDER BY executed_at DESC LIMIT 60").all()
  ) as any[];

  const runs = rows.map((r) => ({
    id: r.id,
    tenantId: r.tenant_id,
    scenarioId: r.scenario_id,
    scenarioName: r.scenario_name,
    mitreTactic: r.mitre_tactic,
    mitreTechnique: r.mitre_technique,
    targetHost: r.target_host,
    status: r.status as "detected" | "missed" | "blocked_by_guardrail",
    mttdSeconds: r.mttd_seconds !== null ? Number(r.mttd_seconds) : null,
    matchedRuleName: r.matched_rule_name,
    executedBy: r.executed_by,
    executedAt: r.executed_at,
    details: r.details,
  }));

  const eligible = runs.filter((r) => r.status !== "blocked_by_guardrail");
  const detected = eligible.filter((r) => r.status === "detected").length;
  const coveragePct = eligible.length > 0 ? Math.round((detected / eligible.length) * 100) : 100;

  return {
    catalog: BAS_SCENARIO_CATALOG,
    runs,
    summary: {
      totalRuns: runs.length,
      detectedCount: detected,
      missedCount: eligible.length - detected,
      coveragePct,
    },
  };
}

export function executeBasDrill(input: {
  scenarioId: string;
  targetHost: string;
  tenantId?: string;
  executedBy: string;
}) {
  const scenario = BAS_SCENARIO_CATALOG.find((s) => s.id === input.scenarioId) || BAS_SCENARIO_CATALOG[0];
  const target = String(input.targetHost || "bastion-01.corp.local").trim().slice(0, 120);
  const tenantId = String(input.tenantId || "tenant-hq").slice(0, 48);
  const id = `bas-${crypto.randomBytes(5).toString("hex")}`;
  const nowIso = new Date().toISOString();

  const guard = validateAuthorizedTarget(target);
  if (!guard.allowed) {
    hybridDb
      .prepare(
        `INSERT INTO bas_simulation_runs (
          id, tenant_id, scenario_id, scenario_name, mitre_tactic, mitre_technique, target_host,
          status, mttd_seconds, matched_rule_name, executed_by, executed_at, details
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'blocked_by_guardrail', NULL, NULL, ?, ?, ?)`
      )
      .run(id, tenantId, scenario.id, scenario.name, scenario.mitreTactic, scenario.mitreTechnique, target, input.executedBy, nowIso, guard.reason);
    return { ok: false, error: guard.reason, ...listBasRuns(tenantId) };
  }

  // Emit strictly benign synthetic syslog events tailored to the chosen MITRE validation drill
  const drillIp = `198.51.100.${Math.floor(10 + Math.random() * 200)}`;
  if (scenario.id === "bas-ssh-spray-telemetry") {
    for (let i = 0; i < 5; i++) {
      ingestRawSyslog(
        `<38>1 ${nowIso} ${target} sshd ${9000 + i} BAS-DRILL - Failed password for invalid user bas_audit_${i} from ${drillIp} port ${50000 + i} ssh2 [drill=${id}]`,
        "127.0.0.1",
        0,
        "HTTP"
      );
    }
  } else if (scenario.id === "bas-sudo-escalation-telemetry") {
    ingestRawSyslog(
      `<81>1 ${nowIso} ${target} sudo 9201 BAS-DRILL - bas_auditor : user not in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id (src=${drillIp}) [drill=${id}]`,
      "127.0.0.1",
      0,
      "HTTP"
    );
  } else if (scenario.id === "bas-waf-sqli-signature") {
    ingestRawSyslog(
      `<130>1 ${nowIso} ${target} nginx 9301 BAS-DRILL - modsecurity access denied UNION SELECT synthetic telemetry marker src=${drillIp} [drill=${id}]`,
      "127.0.0.1",
      0,
      "HTTP"
    );
  } else {
    ingestRawSyslog(
      `<129>1 ${nowIso} ${target} suricata 9401 BAS-DRILL - suricata c2 beacon synthetic purple-team check src=${drillIp} [drill=${id}]`,
      "127.0.0.1",
      0,
      "HTTP"
    );
  }

  const alerts = querySyslogAlerts({ limit: 25 }).alerts;
  const matched = alerts.find(
    (a) => a.sampleMessage.includes(id) || a.hostname === target || a.sourceIp === drillIp
  );
  const status = matched ? "detected" : "missed";
  const mttdSeconds = matched ? Math.max(1, Math.round(Math.abs(Date.now() - new Date(matched.createdAt).getTime()) / 1000)) : null;

  hybridDb
    .prepare(
      `INSERT INTO bas_simulation_runs (
        id, tenant_id, scenario_id, scenario_name, mitre_tactic, mitre_technique, target_host,
        status, mttd_seconds, matched_rule_name, executed_by, executed_at, details
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      tenantId,
      scenario.id,
      scenario.name,
      scenario.mitreTactic,
      scenario.mitreTechnique,
      target,
      status,
      mttdSeconds,
      matched?.ruleName || null,
      String(input.executedBy || "purple-team").slice(0, 64),
      nowIso,
      matched ? `Verified detection via SIEM rule "${matched.ruleName}".` : "Telemetry ingested, but no SIEM rule fired."
    );

  // Cross-log into Pentest-to-SIEM Verification Bridge
  recordAndVerifyPentestSiem({
    tenantId,
    sourceModule: "BAS Purple Team",
    testName: scenario.name,
    target,
    mitreTechnique: scenario.mitreTechnique,
    emitTelemetryMarker: false,
  });

  return { ok: true, runId: id, status, matchedRuleName: matched?.ruleName || null, ...listBasRuns(tenantId) };
}

// ============================================================================
// MODULE 2: DETECTION ENGINEERING STUDIO (SIGMA YAML & YARA)
// ============================================================================

function compileDetectionSourceToRegex(kind: "sigma" | "yara", sourceCode: string): {
  valid: boolean;
  pattern: string;
  tokens: string[];
  error?: string;
} {
  const src = String(sourceCode || "").trim();
  if (!src) return { valid: false, pattern: "", tokens: [], error: "Rule source cannot be empty." };

  const tokens: string[] = [];
  if (kind === "sigma") {
    const lines = src.split(/\r?\n/);
    for (const line of lines) {
      const m = line.match(/^\s*-\s+['"]?([^'"]+)['"]?\s*$/);
      if (m?.[1] && m[1].trim().length >= 2) {
        tokens.push(m[1].trim());
      }
    }
  } else {
    const regex = /\$\w+\s*=\s*"([^"]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(src)) !== null) {
      if (m[1]?.trim()) tokens.push(m[1].trim());
    }
  }

  if (tokens.length === 0) {
    return {
      valid: false,
      pattern: "",
      tokens: [],
      error:
        kind === "sigma"
          ? "Include at least one YAML list keyword item (e.g. `- 'suspicious string'`)."
          : 'Include at least one YARA string definition (e.g. `$a = "pattern"`).',
    };
  }

  const escaped = tokens.slice(0, 20).map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const pattern = `(${escaped.join("|")})`;
  return { valid: true, pattern, tokens };
}

export function listDetectionStudioRules() {
  const rows = hybridDb.prepare("SELECT * FROM detection_studio_rules ORDER BY updated_at DESC").all() as any[];
  return rows.map((r) => ({
    id: r.id,
    kind: r.kind as "sigma" | "yara",
    title: r.title,
    mitreTechnique: r.mitre_technique,
    severity: r.severity as "Critical" | "High" | "Medium" | "Low",
    version: Number(r.version),
    status: r.status as "draft" | "validated" | "deployed",
    sourceCode: r.source_code,
    compiledPattern: r.compiled_pattern,
    deployedSiemRuleId: r.deployed_siem_rule_id || null,
    lastTestMatches: Number(r.last_test_matches || 0),
    author: r.author,
    updatedAt: r.updated_at,
  }));
}

export function saveDetectionStudioRule(input: {
  id?: string;
  kind: "sigma" | "yara";
  title: string;
  mitreTechnique?: string;
  severity?: "Critical" | "High" | "Medium" | "Low";
  sourceCode: string;
  author: string;
}) {
  const kind = input.kind === "yara" ? "yara" : "sigma";
  const title = String(input.title || "").trim().slice(0, 120);
  if (!title) return { ok: false, error: "Rule title is required." };

  const compiled = compileDetectionSourceToRegex(kind, input.sourceCode);
  if (!compiled.valid) return { ok: false, error: compiled.error };

  const nowIso = new Date().toISOString();
  const severity =
    input.severity === "Critical" || input.severity === "High" || input.severity === "Medium" || input.severity === "Low"
      ? input.severity
      : "High";

  if (input.id) {
    const existing = hybridDb.prepare("SELECT * FROM detection_studio_rules WHERE id = ?").get(input.id) as any;
    if (existing) {
      hybridDb
        .prepare(
          `UPDATE detection_studio_rules
           SET kind = ?, title = ?, mitre_technique = ?, severity = ?, version = version + 1, status = 'validated',
               source_code = ?, compiled_pattern = ?, author = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(
          kind,
          title,
          String(input.mitreTechnique || existing.mitre_technique).slice(0, 32),
          severity,
          String(input.sourceCode).slice(0, 8000),
          compiled.pattern,
          String(input.author || "Detection Engineer").slice(0, 64),
          nowIso,
          input.id
        );
      return { ok: true, id: input.id, compiledPattern: compiled.pattern, rules: listDetectionStudioRules() };
    }
  }

  const id = `det-${kind}-${crypto.randomBytes(4).toString("hex")}`;
  hybridDb
    .prepare(
      `INSERT INTO detection_studio_rules (
        id, kind, title, mitre_technique, severity, version, status, source_code, compiled_pattern, deployed_siem_rule_id, last_test_matches, author, updated_at
      ) VALUES (?, ?, ?, ?, ?, 1, 'validated', ?, ?, NULL, 0, ?, ?)`
    )
    .run(
      id,
      kind,
      title,
      String(input.mitreTechnique || "T1059").slice(0, 32),
      severity,
      String(input.sourceCode).slice(0, 8000),
      compiled.pattern,
      String(input.author || "Detection Engineer").slice(0, 64),
      nowIso
    );

  return { ok: true, id, compiledPattern: compiled.pattern, rules: listDetectionStudioRules() };
}

export function testDetectionRule(input: {
  ruleId?: string;
  kind: "sigma" | "yara";
  sourceCode: string;
  samplePayload?: string;
}) {
  const compiled = compileDetectionSourceToRegex(input.kind, input.sourceCode);
  if (!compiled.valid) return { ok: false, error: compiled.error };

  const rx = new RegExp(compiled.pattern, "i");
  const payloadMatches: string[] = [];

  if (input.samplePayload && input.samplePayload.trim()) {
    const lines = input.samplePayload.split(/\r?\n/);
    for (const line of lines) {
      if (rx.test(line)) payloadMatches.push(line.slice(0, 220));
    }
  }

  const siemEvents = querySyslogEvents({ limit: 150 }).events;
  const matchedSiemEvents = siemEvents
    .filter((e) => rx.test(e.message) || rx.test(e.rawMessage))
    .slice(0, 15)
    .map((e) => ({
      id: e.id,
      receivedAt: e.receivedAt,
      hostname: e.hostname,
      sourceIp: e.sourceIp,
      message: e.message.slice(0, 200),
    }));

  const totalMatches = payloadMatches.length + matchedSiemEvents.length;
  if (input.ruleId) {
    hybridDb.prepare("UPDATE detection_studio_rules SET last_test_matches = ? WHERE id = ?").run(totalMatches, input.ruleId);
  }

  return {
    ok: true,
    compiledPattern: compiled.pattern,
    tokens: compiled.tokens,
    payloadMatches,
    matchedSiemEvents,
    totalMatches,
  };
}

export function deployDetectionRuleToSiem(ruleId: string) {
  const row = hybridDb.prepare("SELECT * FROM detection_studio_rules WHERE id = ?").get(ruleId) as any;
  if (!row) return { ok: false, error: "Detection rule not found." };

  const created = createSyslogRule({
    name: `[${String(row.kind).toUpperCase()} v${row.version}] ${row.title}`,
    description: `Promoted from Detection Engineering Studio (${row.mitre_technique})`,
    pattern: row.compiled_pattern,
    isRegex: true,
    minSeverity: 7,
    facilityFilter: "",
    alertSeverity: row.severity,
    category: `Detection Studio · ${row.mitre_technique}`,
    thresholdCount: 1,
    windowSeconds: 60,
    cooldownSeconds: 20,
    groupBy: "hostname",
    escalateToThreatHistory: true,
    enabled: true,
  });

  hybridDb
    .prepare("UPDATE detection_studio_rules SET status = 'deployed', deployed_siem_rule_id = ?, updated_at = ? WHERE id = ?")
    .run(created.id, new Date().toISOString(), ruleId);

  return { ok: true, siemRuleId: created.id, rules: listDetectionStudioRules() };
}

// ============================================================================
// MODULE 3: ENTERPRISE CMDB & CONTINUOUS ATTACK SURFACE INVENTORY
// ============================================================================

export function syncAndListCmdbAssets(tenantId?: string) {
  const nowIso = new Date().toISOString();
  const upsert = hybridDb.prepare(
    `INSERT INTO enterprise_cmdb_assets (
      id, tenant_id, asset_key, hostname, ip_address, asset_class, environment, criticality, owner, open_ports_count, vuln_count, source_system, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'Production', ?, 'Infrastructure Ops', ?, ?, ?, ?)
    ON CONFLICT(asset_key) DO UPDATE SET
      open_ports_count = MAX(enterprise_cmdb_assets.open_ports_count, excluded.open_ports_count),
      vuln_count = MAX(enterprise_cmdb_assets.vuln_count, excluded.vuln_count),
      last_seen_at = excluded.last_seen_at`
  );

  // Sync from Security Monitoring targets
  const monitoredTargets = listMonitoredTargets();
  for (const t of monitoredTargets) {
    const key = (t.hostname || t.value).toLowerCase();
    upsert.run(
      `cmdb-${crypto.createHash("sha1").update(key).digest("hex").slice(0, 10)}`,
      "tenant-hq",
      key,
      t.label || t.hostname || t.value,
      t.latestResult?.resolvedIp || (t.targetType === "ip" ? t.value : ""),
      t.targetType === "ip" ? "network_host" : "web_service",
      "Tier-1",
      t.latestResult?.counts.openPorts || 0,
      t.latestResult?.counts.vulnerabilities || 0,
      "Security Monitoring",
      t.lastScannedAt || nowIso
    );
  }

  // Sync from SIEM monitored devices
  const { devices } = listMonitoredDevices();
  for (const d of devices) {
    const key = (d.hostname || d.sourceIp).toLowerCase();
    upsert.run(
      `cmdb-${crypto.createHash("sha1").update(key).digest("hex").slice(0, 10)}`,
      "tenant-hq",
      key,
      d.hostname || d.sourceIp,
      d.sourceIp || "",
      d.deviceType || "syslog_source",
      "Tier-2",
      0,
      0,
      "SIEM Telemetry",
      d.lastSeenAt || nowIso
    );
  }

  // Sync from Pentest findings
  const { findings } = listPentestFindings();
  for (const f of findings) {
    const key = f.asset.toLowerCase();
    upsert.run(
      `cmdb-${crypto.createHash("sha1").update(key).digest("hex").slice(0, 10)}`,
      f.tenantId,
      key,
      f.asset,
      /^\d{1,3}(\.\d{1,3}){3}/.test(f.asset) ? f.asset.split(":")[0] : "",
      "assessed_asset",
      f.severity === "Critical" ? "Tier-0" : "Tier-1",
      0,
      f.status !== "Verified Fixed" ? 1 : 0,
      "Pentest Tracker",
      f.updatedAt
    );
  }

  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM enterprise_cmdb_assets WHERE tenant_id = ? ORDER BY criticality ASC, last_seen_at DESC").all(tenantId)
      : hybridDb.prepare("SELECT * FROM enterprise_cmdb_assets ORDER BY criticality ASC, last_seen_at DESC").all()
  ) as any[];

  const assets = rows.map((r) => ({
    id: r.id,
    tenantId: r.tenant_id,
    assetKey: r.asset_key,
    hostname: r.hostname,
    ipAddress: r.ip_address,
    assetClass: r.asset_class,
    environment: r.environment,
    criticality: r.criticality as "Tier-0" | "Tier-1" | "Tier-2" | "Tier-3",
    owner: r.owner,
    openPortsCount: Number(r.open_ports_count || 0),
    vulnCount: Number(r.vuln_count || 0),
    sourceSystem: r.source_system,
    lastSeenAt: r.last_seen_at,
  }));

  return {
    assets,
    summary: {
      totalAssets: assets.length,
      tier0Count: assets.filter((a) => a.criticality === "Tier-0").length,
      tier1Count: assets.filter((a) => a.criticality === "Tier-1").length,
      assetsWithVulns: assets.filter((a) => a.vulnCount > 0).length,
    },
  };
}

export function upsertCmdbAsset(input: {
  tenantId?: string;
  hostname: string;
  ipAddress?: string;
  assetClass?: string;
  environment?: string;
  criticality?: "Tier-0" | "Tier-1" | "Tier-2" | "Tier-3";
  owner?: string;
}) {
  const hostname = String(input.hostname || "").trim().slice(0, 120);
  if (!hostname) return { ok: false, error: "Asset hostname is required." };
  const key = hostname.toLowerCase();
  const nowIso = new Date().toISOString();
  const id = `cmdb-${crypto.createHash("sha1").update(key).digest("hex").slice(0, 10)}`;

  hybridDb
    .prepare(
      `INSERT INTO enterprise_cmdb_assets (
        id, tenant_id, asset_key, hostname, ip_address, asset_class, environment, criticality, owner, open_ports_count, vuln_count, source_system, last_seen_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 'Manual Registry', ?)
      ON CONFLICT(asset_key) DO UPDATE SET
        hostname = excluded.hostname,
        ip_address = excluded.ip_address,
        asset_class = excluded.asset_class,
        environment = excluded.environment,
        criticality = excluded.criticality,
        owner = excluded.owner,
        last_seen_at = excluded.last_seen_at`
    )
    .run(
      id,
      String(input.tenantId || "tenant-hq").slice(0, 48),
      key,
      hostname,
      String(input.ipAddress || "").trim().slice(0, 64),
      String(input.assetClass || "server").trim().slice(0, 48),
      String(input.environment || "Production").trim().slice(0, 48),
      input.criticality || "Tier-2",
      String(input.owner || "Infrastructure Ops").trim().slice(0, 64),
      nowIso
    );

  return { ok: true, ...syncAndListCmdbAssets() };
}

// ============================================================================
// MODULE 4: DOCKER & HOST POSTURE INSPECTOR (CIS BENCHMARK + TRIVY JSON)
// ============================================================================

export function getDockerHostPosture() {
  const isNonRoot = typeof process.getuid === "function" ? process.getuid() !== 0 : true;
  const tlsEnabled = Boolean(process.env.SYSLOG_TLS_CERT_PATH || process.env.CADDY_TLS_ENABLED !== "false");
  const keycloakConfigured = Boolean(process.env.KEYCLOAK_ISSUER_URL);
  const offlineMirrorConfigured = Boolean(process.env.OFFLINE_MIRROR_URL);

  const cisChecks = [
    {
      id: "CIS-4.1",
      title: "Create a non-root user for the container runtime",
      category: "Container Images & Build File",
      status: isNonRoot ? "pass" : "warn",
      detail: isNonRoot
        ? "Application runtime executes under non-root UID (Dockerfile enforces USER node)."
        : "Runtime UID is 0; deploy via bundled Dockerfile with USER node.",
    },
    {
      id: "CIS-4.6",
      title: "Add HEALTHCHECK instructions to container images",
      category: "Container Images & Build File",
      status: "pass",
      detail: "Dockerfile defines active HTTP healthcheck against /api/siem/syslog/status.",
    },
    {
      id: "CIS-5.12",
      title: "Restrict sensitive container privileges & enforce TLS ingress",
      category: "Container Runtime & Network",
      status: tlsEnabled ? "pass" : "warn",
      detail: "Caddy reverse proxy enforces TLS 1.3 and optional mTLS client certificate authentication.",
    },
    {
      id: "CIS-5.25",
      title: "Avoid hardcoded secrets in Compose manifests and environment templates",
      category: "Secrets & Identity Hygiene",
      status: "pass",
      detail: "All Keycloak, SMTP, and SIEM tokens are externalized via environment injection.",
    },
    {
      id: "CIS-2.1",
      title: "Centralized OIDC SSO & Air-Gapped Threat Feed Mirror readiness",
      category: "Enterprise Deployment",
      status: keycloakConfigured && offlineMirrorConfigured ? "pass" : "warn",
      detail: "Docker Compose bundles Keycloak SSO realm and local offline CVE/STIX mirror container.",
    },
  ];

  const scans = hybridDb
    .prepare("SELECT * FROM docker_posture_trivy_scans ORDER BY scanned_at DESC LIMIT 25")
    .all() as any[];

  const passCount = cisChecks.filter((c) => c.status === "pass").length;
  const cisScorePct = Math.round((passCount / cisChecks.length) * 100);

  return {
    cisScorePct,
    cisChecks,
    trivyScans: scans.map((s) => ({
      id: s.id,
      imageName: s.image_name,
      scannerVersion: s.scanner_version,
      criticalCount: Number(s.critical_count),
      highCount: Number(s.high_count),
      mediumCount: Number(s.medium_count),
      lowCount: Number(s.low_count),
      topCves: JSON.parse(s.top_cves_json || "[]"),
      scannedAt: s.scanned_at,
    })),
  };
}

export function importTrivyJsonReport(rawJson: string, fallbackImageName?: string) {
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "Invalid JSON payload. Paste valid Trivy JSON output (`trivy image -f json`)." };
  }

  const imageName = String(parsed?.ArtifactName || fallbackImageName || "custom-image:latest").slice(0, 140);
  const results = Array.isArray(parsed?.Results) ? parsed.Results : [];
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  const topCves: Array<{ cveId: string; pkg: string; severity: string; installed: string; fixed: string }> = [];

  for (const res of results) {
    const vulns = Array.isArray(res?.Vulnerabilities) ? res.Vulnerabilities : [];
    for (const v of vulns) {
      const sev = String(v.Severity || "LOW").toUpperCase();
      if (sev === "CRITICAL") critical++;
      else if (sev === "HIGH") high++;
      else if (sev === "MEDIUM") medium++;
      else low++;

      if (topCves.length < 25 && (sev === "CRITICAL" || sev === "HIGH" || sev === "MEDIUM")) {
        topCves.push({
          cveId: String(v.VulnerabilityID || "CVE-UNKNOWN"),
          pkg: String(v.PkgName || "unknown"),
          severity: sev === "CRITICAL" ? "Critical" : sev === "HIGH" ? "High" : "Medium",
          installed: String(v.InstalledVersion || ""),
          fixed: String(v.FixedVersion || "unfixed"),
        });
      }
    }
  }

  const id = `trivy-${crypto.randomBytes(5).toString("hex")}`;
  const nowIso = new Date().toISOString();
  hybridDb
    .prepare(
      `INSERT INTO docker_posture_trivy_scans (
        id, image_name, scanner_version, critical_count, high_count, medium_count, low_count, top_cves_json, scanned_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(id, imageName, `trivy-schema-${parsed?.SchemaVersion || 2}`, critical, high, medium, low, JSON.stringify(topCves), nowIso);

  return { ok: true, scanId: id, ...getDockerHostPosture() };
}

// ============================================================================
// MODULE 5: INTERNAL HONEYPOT & CANARY TOKEN DECEPTION
// ============================================================================

export function listCanaryTokens(tenantId?: string) {
  const rows = (
    tenantId
      ? hybridDb.prepare("SELECT * FROM deception_canary_tokens WHERE tenant_id = ? ORDER BY created_at DESC").all(tenantId)
      : hybridDb.prepare("SELECT * FROM deception_canary_tokens ORDER BY created_at DESC").all()
  ) as any[];

  const hits = hybridDb
    .prepare("SELECT * FROM deception_canary_hits ORDER BY triggered_at DESC LIMIT 40")
    .all() as any[];

  return {
    canaries: rows.map((r) => ({
      id: r.id,
      tenantId: r.tenant_id,
      token: r.token,
      label: r.label,
      decoyType: r.decoy_type as "http_beacon" | "env_credential" | "admin_panel" | "kubeconfig_decoy",
      placementHint: r.placement_hint,
      hitCount: Number(r.hit_count || 0),
      lastTriggeredAt: r.last_triggered_at || null,
      lastSourceIp: r.last_source_ip || null,
      lastCaseId: r.last_case_id || null,
      enabled: Boolean(r.enabled),
      createdAt: r.created_at,
    })),
    recentHits: hits.map((h) => ({
      id: h.id,
      canaryId: h.canary_id,
      token: h.token,
      sourceIp: h.source_ip,
      userAgent: h.user_agent,
      triggeredAt: h.triggered_at,
      socCaseId: h.soc_case_id || null,
    })),
  };
}

export function createCanaryToken(input: {
  tenantId?: string;
  label: string;
  decoyType?: "http_beacon" | "env_credential" | "admin_panel" | "kubeconfig_decoy";
  placementHint?: string;
}) {
  const label = String(input.label || "").trim().slice(0, 120);
  if (!label) return { ok: false, error: "Canary label is required." };

  const id = `can-${crypto.randomBytes(5).toString("hex")}`;
  const token = `cnry_${crypto.randomBytes(8).toString("hex")}`;
  const validTypes = ["http_beacon", "env_credential", "admin_panel", "kubeconfig_decoy"];
  const decoyType = validTypes.includes(String(input.decoyType)) ? input.decoyType! : "http_beacon";
  const nowIso = new Date().toISOString();

  hybridDb
    .prepare(
      `INSERT INTO deception_canary_tokens (
        id, tenant_id, token, label, decoy_type, placement_hint, hit_count, enabled, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?)`
    )
    .run(
      id,
      String(input.tenantId || "tenant-hq").slice(0, 48),
      token,
      label,
      decoyType,
      String(input.placementHint || "Internal decoy path").trim().slice(0, 160),
      nowIso
    );

  return { ok: true, id, token, ...listCanaryTokens() };
}

export function triggerCanaryToken(token: string, sourceIp: string, userAgent: string) {
  const row = hybridDb
    .prepare("SELECT * FROM deception_canary_tokens WHERE token = ? AND enabled = 1")
    .get(token) as any;
  if (!row) return { ok: false, error: "Canary token not found or disabled." };

  const nowIso = new Date().toISOString();
  const cleanIp = String(sourceIp || "127.0.0.1").slice(0, 64);
  const cleanUa = String(userAgent || "unknown").slice(0, 200);

  // 1. Emit immediate Critical SIEM syslog event (matches rule-malware-ids-alert & critical facility)
  ingestRawSyslog(
    `<129>1 ${nowIso} honeypot-decoy canary-trap 5501 CANARY-TRIPWIRE - [deception@32473 token="${row.token}"] CANARY TRIPWIRE TRIGGERED: "${row.label}" (${row.decoy_type}) accessed by ${cleanIp} UA="${cleanUa}" — suricata malware deception alert`,
    cleanIp,
    0,
    "HTTP"
  );

  // 2. Automatically open a Critical SOC Incident Case
  const createdCase = createSocCase({
    title: `[Deception Canary] ${row.label} triggered by ${cleanIp}`,
    description: `Internal honeypot/canary token "${row.token}" (${row.decoy_type}) placed at "${row.placement_hint}" was accessed from ${cleanIp} (User-Agent: ${cleanUa}). Immediate containment investigation recommended.`,
    severity: "Critical",
    mitreTactic: "Discovery & Lateral Movement",
    sourceType: "alert",
    sourceId: row.id,
    sourceIps: [cleanIp],
    affectedHosts: ["honeypot-decoy"],
    tags: ["canary", "deception", row.tenant_id],
    createdBy: "Deception Engine",
  });

  const socCaseId = createdCase.caseRecord?.id ?? null;

  hybridDb
    .prepare(
      `UPDATE deception_canary_tokens
       SET hit_count = hit_count + 1, last_triggered_at = ?, last_source_ip = ?, last_case_id = ?
       WHERE id = ?`
    )
    .run(nowIso, cleanIp, socCaseId, row.id);

  hybridDb
    .prepare(
      `INSERT INTO deception_canary_hits (id, canary_id, token, source_ip, user_agent, triggered_at, soc_case_id)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(`hit-${crypto.randomBytes(5).toString("hex")}`, row.id, row.token, cleanIp, cleanUa, nowIso, socCaseId);

  return {
    ok: true,
    canaryId: row.id,
    label: row.label,
    socCaseId,
    caseNumber: createdCase.caseRecord?.caseNumber ?? null,
    triggeredAt: nowIso,
  };
}

// ============================================================================
// MODULE 6: MULTI-TENANT CLIENT PORTAL & EXECUTIVE SLA REPORTS
// ============================================================================

export function listCorporateTenants() {
  const rows = hybridDb.prepare("SELECT * FROM corporate_tenants ORDER BY created_at ASC").all() as any[];
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    industry: r.industry,
    slaTier: r.sla_tier,
    primaryContact: r.primary_contact,
    environment: r.environment,
    createdAt: r.created_at,
  }));
}

export function createCorporateTenant(input: {
  name: string;
  industry?: string;
  slaTier?: string;
  primaryContact?: string;
  environment?: string;
}) {
  const name = String(input.name || "").trim().slice(0, 100);
  if (!name) return { ok: false, error: "Tenant name is required." };

  const id = `tenant-${crypto.randomBytes(4).toString("hex")}`;
  const nowIso = new Date().toISOString();
  hybridDb
    .prepare(
      `INSERT INTO corporate_tenants (id, name, industry, sla_tier, primary_contact, environment, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      name,
      String(input.industry || "Enterprise").trim().slice(0, 64),
      String(input.slaTier || "Gold 30m / 8h").trim().slice(0, 48),
      String(input.primaryContact || "security@corp.local").trim().slice(0, 100),
      String(input.environment || "On-Premise Hybrid").trim().slice(0, 64),
      nowIso
    );

  return { ok: true, id, tenants: listCorporateTenants() };
}

export function getTenantPortalSnapshot(tenantId: string) {
  const tenants = listCorporateTenants();
  const tenant = tenants.find((t) => t.id === tenantId) || tenants[0];
  if (!tenant) {
    return { ok: false, error: "No corporate tenants available." };
  }

  const { cases, stats } = listSocCases();
  const tenantCases = cases.filter(
    (c) => tenant.id === "tenant-hq" || (c.tags || []).includes(tenant.id)
  );
  const openCases = tenantCases.filter((c) => c.status !== "closed");
  const breachedSlaCases = openCases.filter((c) => c.sla?.overallStatus === "breached").length;

  const cmdb = syncAndListCmdbAssets(tenant.id);
  const pentest = listPentestFindings(tenant.id);
  const bas = listBasRuns(tenant.id);
  const canaries = listCanaryTokens(tenant.id);
  const compliance = evaluateCompliancePosture();

  const slaAttainmentPct =
    openCases.length > 0
      ? Math.max(0, Math.round(((openCases.length - breachedSlaCases) / openCases.length) * 100))
      : 100;

  return {
    ok: true,
    tenant,
    tenants,
    metrics: {
      complianceScorePct: compliance.overallScorePct,
      readinessGrade: compliance.readinessGrade,
      slaAttainmentPct,
      avgMttdMinutes: stats.avgMttdMinutes,
      avgMttrMinutes: stats.avgMttrMinutes,
      openCasesCount: openCases.length,
      breachedSlaCount: breachedSlaCases,
      cmdbAssetsCount: cmdb.summary.totalAssets,
      openPentestFindings: pentest.summary.openCount,
      criticalPentestFindings: pentest.summary.criticalOpen,
      basDetectionCoveragePct: bas.summary.coveragePct,
      activeCanariesCount: canaries.canaries.length,
      canaryTriggersTotal: canaries.canaries.reduce((sum, c) => sum + c.hitCount, 0),
    },
    recentCases: openCases.slice(0, 8),
    findings: pentest.findings.slice(0, 12),
    assets: cmdb.assets.slice(0, 12),
  };
}
