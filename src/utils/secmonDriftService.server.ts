import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import net from "net";
import path from "path";
import type {
  ActivePortFinding,
  CveAdvisoryFinding,
  DefensiveVulnerabilityFinding,
  MonitoredTargetRecord,
  TargetScanResult,
} from "./secmonTargetsService.server.ts";
import { ingestRawSyslog } from "./syslogSiemService.server.ts";
import { evaluateSoarPlaybooksForEvent } from "./soarDefenseService.server.ts";
import { createSocCase, recordAuditEvent } from "./socGovernanceService.server.ts";
import { evaluateAndRouteDriftEvent, type DriftRoutingOutcome } from "./soarDriftRoutingService.server.ts";

export type DriftSeverity = "Critical" | "High" | "Medium" | "Low";
export type DriftStatus = "open" | "acknowledged" | "accepted_baseline" | "resolved";

export interface TargetBaselineRecord {
  targetId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  openPorts: Array<{ port: number; service: string; risk: string }>;
  cveIds: string[];
  vulnIds: string[];
  tlsAuthorized: boolean | null;
  tlsProtocol: string | null;
  sourceScanId: string | null;
  pinnedBy: string;
  updatedAt: string;
}

export interface DriftDiffDetails {
  newOpenPorts: Array<{ port: number; service: string; risk: string; banner?: string | null }>;
  closedPorts: Array<{ port: number; service: string }>;
  newCves: Array<{ cveId: string; product: string; severity: string; cvssScore: number | null; summary: string }>;
  resolvedCves: string[];
  newVulnerabilities: Array<{ id: string; title: string; severity: string; category: string; evidence: string }>;
  tlsRegressions: string[];
}

export interface DriftSoarSandboxPayload {
  triggerType: "alert";
  severity: DriftSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string;
  mitreTactic: string;
}

export interface AttackSurfaceDriftEvent {
  id: string;
  targetId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  scanId: string;
  severity: DriftSeverity;
  status: DriftStatus;
  title: string;
  summary: string;
  mitreTactic: string;
  signature: string;
  diff: DriftDiffDetails;
  siemIngested: boolean;
  siemEventId: number | null;
  soarQueueIds: string[];
  socCaseId: string | null;
  socCaseNumber: string | null;
  occurrences: number;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedBy: string | null;
  resolvedAt: string | null;
  soarPayload: DriftSoarSandboxPayload;
}

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "secmon-targets.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS secmon_target_baselines (
    target_id TEXT PRIMARY KEY,
    target_value TEXT NOT NULL,
    target_hostname TEXT NOT NULL,
    target_label TEXT NOT NULL,
    resolved_ip TEXT,
    open_ports_json TEXT NOT NULL,
    cve_ids_json TEXT NOT NULL,
    vuln_ids_json TEXT NOT NULL,
    tls_authorized INTEGER,
    tls_protocol TEXT,
    source_scan_id TEXT,
    pinned_by TEXT NOT NULL DEFAULT 'Auto-Baseline',
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS secmon_drift_events (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    target_value TEXT NOT NULL,
    target_hostname TEXT NOT NULL,
    target_label TEXT NOT NULL,
    resolved_ip TEXT,
    scan_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    signature TEXT NOT NULL,
    diff_json TEXT NOT NULL,
    siem_ingested INTEGER NOT NULL DEFAULT 0,
    siem_event_id INTEGER,
    soar_queue_ids_json TEXT NOT NULL DEFAULT '[]',
    soc_case_id TEXT,
    soc_case_number TEXT,
    occurrences INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    resolved_by TEXT,
    resolved_at TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_secmon_drift_target ON secmon_drift_events (target_id, last_seen_at DESC);
  CREATE INDEX IF NOT EXISTS idx_secmon_drift_status ON secmon_drift_events (status, last_seen_at DESC);
`);

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function rowToBaseline(row: any): TargetBaselineRecord {
  return {
    targetId: row.target_id,
    targetValue: row.target_value,
    targetHostname: row.target_hostname,
    targetLabel: row.target_label,
    resolvedIp: row.resolved_ip || null,
    openPorts: safeJsonParse(row.open_ports_json, []),
    cveIds: safeJsonParse(row.cve_ids_json, []),
    vulnIds: safeJsonParse(row.vuln_ids_json, []),
    tlsAuthorized: row.tls_authorized === null || row.tls_authorized === undefined ? null : Boolean(row.tls_authorized),
    tlsProtocol: row.tls_protocol || null,
    sourceScanId: row.source_scan_id || null,
    pinnedBy: row.pinned_by || "Auto-Baseline",
    updatedAt: row.updated_at,
  };
}

function buildSoarPayload(row: {
  severity: DriftSeverity;
  title: string;
  summary: string;
  resolvedIp: string | null;
  targetHostname: string;
  mitreTactic: string;
}): DriftSoarSandboxPayload {
  return {
    triggerType: "alert",
    severity: row.severity,
    title: row.title,
    summary: row.summary,
    targetIp: row.resolvedIp && net.isIP(row.resolvedIp) !== 0 ? row.resolvedIp : null,
    targetHost: row.targetHostname,
    mitreTactic: row.mitreTactic,
  };
}

function rowToDriftEvent(row: any): AttackSurfaceDriftEvent {
  const severity: DriftSeverity =
    row.severity === "Critical" || row.severity === "High" || row.severity === "Medium" || row.severity === "Low"
      ? row.severity
      : "Medium";
  const status: DriftStatus =
    row.status === "open" ||
    row.status === "acknowledged" ||
    row.status === "accepted_baseline" ||
    row.status === "resolved"
      ? row.status
      : "open";
  const resolvedIp = row.resolved_ip || null;

  return {
    id: row.id,
    targetId: row.target_id,
    targetValue: row.target_value,
    targetHostname: row.target_hostname,
    targetLabel: row.target_label,
    resolvedIp,
    scanId: row.scan_id,
    severity,
    status,
    title: row.title,
    summary: row.summary,
    mitreTactic: row.mitre_tactic || "Initial Access (T1190)",
    signature: row.signature,
    diff: safeJsonParse<DriftDiffDetails>(row.diff_json, {
      newOpenPorts: [],
      closedPorts: [],
      newCves: [],
      resolvedCves: [],
      newVulnerabilities: [],
      tlsRegressions: [],
    }),
    siemIngested: Boolean(row.siem_ingested),
    siemEventId: typeof row.siem_event_id === "number" ? row.siem_event_id : null,
    soarQueueIds: safeJsonParse<string[]>(row.soar_queue_ids_json, []),
    socCaseId: row.soc_case_id || null,
    socCaseNumber: row.soc_case_number || null,
    occurrences: Number(row.occurrences) || 1,
    firstSeenAt: row.first_seen_at,
    lastSeenAt: row.last_seen_at,
    resolvedBy: row.resolved_by || null,
    resolvedAt: row.resolved_at || null,
    soarPayload: buildSoarPayload({
      severity,
      title: row.title,
      summary: row.summary,
      resolvedIp,
      targetHostname: row.target_hostname,
      mitreTactic: row.mitre_tactic || "Initial Access (T1190)",
    }),
  };
}

export function getTargetBaseline(targetId: string): TargetBaselineRecord | null {
  const row = db.prepare("SELECT * FROM secmon_target_baselines WHERE target_id = ?").get(targetId);
  return row ? rowToBaseline(row) : null;
}

export function listTargetBaselines(): TargetBaselineRecord[] {
  const rows = db.prepare("SELECT * FROM secmon_target_baselines ORDER BY updated_at DESC").all();
  return rows.map(rowToBaseline);
}

export function deleteTargetDriftAndBaseline(targetId: string): void {
  db.prepare("DELETE FROM secmon_target_baselines WHERE target_id = ?").run(targetId);
  db.prepare("DELETE FROM secmon_drift_events WHERE target_id = ?").run(targetId);
}

export function pinTargetBaselineFromResult(
  target: MonitoredTargetRecord,
  result: TargetScanResult,
  pinnedBy = "Auto-Baseline"
): TargetBaselineRecord {
  const openPorts = (result.activePorts || [])
    .filter((p) => p.status === "open")
    .map((p) => ({ port: p.port, service: p.service, risk: p.risk }))
    .sort((a, b) => a.port - b.port);
  const cveIds = Array.from(new Set((result.cves || []).map((c) => c.cveId))).sort();
  const vulnIds = Array.from(new Set((result.vulnerabilities || []).map((v) => v.id))).sort();
  const tlsAuthorized = result.tlsSummary ? (result.tlsSummary.authorized ? 1 : 0) : null;
  const tlsProtocol = result.tlsSummary?.protocol || null;
  const nowIso = new Date().toISOString();

  db.prepare(`
    INSERT INTO secmon_target_baselines (
      target_id, target_value, target_hostname, target_label, resolved_ip,
      open_ports_json, cve_ids_json, vuln_ids_json, tls_authorized, tls_protocol,
      source_scan_id, pinned_by, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(target_id) DO UPDATE SET
      target_value = excluded.target_value,
      target_hostname = excluded.target_hostname,
      target_label = excluded.target_label,
      resolved_ip = excluded.resolved_ip,
      open_ports_json = excluded.open_ports_json,
      cve_ids_json = excluded.cve_ids_json,
      vuln_ids_json = excluded.vuln_ids_json,
      tls_authorized = excluded.tls_authorized,
      tls_protocol = excluded.tls_protocol,
      source_scan_id = excluded.source_scan_id,
      pinned_by = excluded.pinned_by,
      updated_at = excluded.updated_at
  `).run(
    target.id,
    target.value,
    target.hostname,
    target.label,
    result.resolvedIp || null,
    JSON.stringify(openPorts),
    JSON.stringify(cveIds),
    JSON.stringify(vulnIds),
    tlsAuthorized,
    tlsProtocol,
    result.scanId,
    pinnedBy.slice(0, 64),
    nowIso
  );

  return getTargetBaseline(target.id)!;
}

const SEV_WEIGHT: Record<DriftSeverity, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

function maxSeverity(a: DriftSeverity, b: DriftSeverity): DriftSeverity {
  return SEV_WEIGHT[b] > SEV_WEIGHT[a] ? b : a;
}

function normalizeFindingSeverity(sev: string | undefined): DriftSeverity {
  if (sev === "Critical") return "Critical";
  if (sev === "High") return "High";
  if (sev === "Medium") return "Medium";
  return "Low";
}

function computeDriftDiff(baseline: TargetBaselineRecord, result: TargetScanResult): {
  hasDrift: boolean;
  diff: DriftDiffDetails;
  severity: DriftSeverity;
  title: string;
  summary: string;
  mitreTactic: string;
  signature: string;
} {
  const basePortSet = new Set(baseline.openPorts.map((p) => p.port));
  const currentOpenPorts: ActivePortFinding[] = (result.activePorts || []).filter((p) => p.status === "open");
  const currentPortSet = new Set(currentOpenPorts.map((p) => p.port));

  const newOpenPorts = currentOpenPorts
    .filter((p) => !basePortSet.has(p.port))
    .map((p) => ({ port: p.port, service: p.service, risk: p.risk, banner: p.banner || null }))
    .sort((a, b) => a.port - b.port);

  const closedPorts = baseline.openPorts
    .filter((p) => !currentPortSet.has(p.port))
    .map((p) => ({ port: p.port, service: p.service }))
    .sort((a, b) => a.port - b.port);

  const baseCveSet = new Set(baseline.cveIds);
  const currentCves: CveAdvisoryFinding[] = result.cves || [];
  const currentCveSet = new Set(currentCves.map((c) => c.cveId));

  const newCves = currentCves
    .filter((c) => !baseCveSet.has(c.cveId))
    .map((c) => ({
      cveId: c.cveId,
      product: c.product,
      severity: c.severity,
      cvssScore: c.cvssScore,
      summary: c.summary.slice(0, 220),
    }))
    .sort((a, b) => a.cveId.localeCompare(b.cveId));

  const resolvedCves = baseline.cveIds.filter((id) => !currentCveSet.has(id)).sort();

  const baseVulnSet = new Set(baseline.vulnIds);
  const currentVulns: DefensiveVulnerabilityFinding[] = result.vulnerabilities || [];
  const newVulnerabilities = currentVulns
    .filter((v) => !baseVulnSet.has(v.id))
    .map((v) => ({
      id: v.id,
      title: v.title,
      severity: v.severity,
      category: v.category,
      evidence: v.evidence.slice(0, 220),
    }))
    .sort((a, b) => a.id.localeCompare(b.id));

  const tlsRegressions: string[] = [];
  if (result.tlsSummary) {
    if (baseline.tlsAuthorized === true && result.tlsSummary.authorized === false) {
      tlsRegressions.push(
        `TLS trust chain broke (Issuer: ${result.tlsSummary.issuer || "Unknown"}, CN: ${result.tlsSummary.subjectCn || "Unknown"})`
      );
    }
    if (
      result.tlsSummary.protocol &&
      (result.tlsSummary.protocol === "TLSv1" || result.tlsSummary.protocol === "TLSv1.1") &&
      baseline.tlsProtocol !== result.tlsSummary.protocol
    ) {
      tlsRegressions.push(`Downgraded to legacy TLS protocol (${result.tlsSummary.protocol})`);
    }
  }

  const hasRiskDrift =
    newOpenPorts.length > 0 ||
    newCves.length > 0 ||
    newVulnerabilities.length > 0 ||
    tlsRegressions.length > 0;
  const hasDrift = hasRiskDrift || closedPorts.length > 0;

  let severity: DriftSeverity = "Low";
  for (const p of newOpenPorts) {
    if (p.risk === "Critical") severity = maxSeverity(severity, "Critical");
    else if (p.risk === "High") severity = maxSeverity(severity, "High");
    else severity = maxSeverity(severity, "Medium");
  }
  for (const c of newCves) {
    const cSev =
      c.severity === "Critical" || (c.cvssScore !== null && c.cvssScore >= 9.0)
        ? "Critical"
        : c.severity === "High" || (c.cvssScore !== null && c.cvssScore >= 7.0)
        ? "High"
        : "Medium";
    severity = maxSeverity(severity, cSev);
  }
  for (const v of newVulnerabilities) {
    severity = maxSeverity(severity, normalizeFindingSeverity(v.severity));
  }
  if (tlsRegressions.length > 0) {
    severity = maxSeverity(severity, "High");
  }

  const headlineParts: string[] = [];
  if (newOpenPorts.length > 0) {
    headlineParts.push(
      `${newOpenPorts.length} new open port${newOpenPorts.length === 1 ? "" : "s"} (${newOpenPorts
        .slice(0, 4)
        .map((p) => `${p.port}/${p.service}`)
        .join(", ")})`
    );
  }
  if (newCves.length > 0) {
    headlineParts.push(
      `${newCves.length} new CVE${newCves.length === 1 ? "" : "s"} (${newCves
        .slice(0, 3)
        .map((c) => c.cveId)
        .join(", ")})`
    );
  }
  if (newVulnerabilities.length > 0) {
    headlineParts.push(
      `${newVulnerabilities.length} new exposure finding${newVulnerabilities.length === 1 ? "" : "s"}`
    );
  }
  if (tlsRegressions.length > 0) {
    headlineParts.push("TLS security regression");
  }
  if (headlineParts.length === 0 && closedPorts.length > 0) {
    headlineParts.push(
      `${closedPorts.length} baseline port${closedPorts.length === 1 ? "" : "s"} closed (${closedPorts
        .slice(0, 4)
        .map((p) => p.port)
        .join(", ")})`
    );
  }

  const title = `Attack Surface Drift on ${baseline.targetLabel}: ${headlineParts.join(" + ")}`.slice(0, 180);

  const summaryBits: string[] = [];
  if (newOpenPorts.length > 0) {
    summaryBits.push(
      `New open TCP ports detected vs pinned baseline: ${newOpenPorts
        .map((p) => `${p.port} (${p.service}, ${p.risk})`)
        .join(", ")}.`
    );
  }
  if (newCves.length > 0) {
    summaryBits.push(
      `New NVD CVE advisories correlated: ${newCves
        .map((c) => `${c.cveId} [${c.severity}${c.cvssScore !== null ? ` ${c.cvssScore}` : ""}]`)
        .join(", ")}.`
    );
  }
  if (newVulnerabilities.length > 0) {
    summaryBits.push(
      `New posture exposures: ${newVulnerabilities
        .slice(0, 4)
        .map((v) => `${v.title} (${v.severity})`)
        .join("; ")}.`
    );
  }
  if (tlsRegressions.length > 0) {
    summaryBits.push(`TLS changes: ${tlsRegressions.join("; ")}.`);
  }
  if (closedPorts.length > 0) {
    summaryBits.push(`Closed baseline ports: ${closedPorts.map((p) => `${p.port}/${p.service}`).join(", ")}.`);
  }

  const summary = summaryBits.join(" ").slice(0, 950) || "Configuration drift detected against baseline.";

  const mitreTactic =
    newCves.length > 0
      ? "Initial Access (T1190)"
      : newOpenPorts.some((p) => [22, 23, 445, 3389, 5900].includes(p.port))
      ? "Initial Access (T1133)"
      : newOpenPorts.length > 0
      ? "Reconnaissance (T1595)"
      : "Defense Evasion (T1562)";

  const sigPayload = JSON.stringify({
    np: newOpenPorts.map((p) => p.port),
    cp: closedPorts.map((p) => p.port),
    nc: newCves.map((c) => c.cveId),
    nv: newVulnerabilities.map((v) => v.id),
    tls: tlsRegressions,
  });
  const signature = crypto.createHash("sha256").update(sigPayload).digest("hex").slice(0, 16);

  return {
    hasDrift,
    diff: {
      newOpenPorts,
      closedPorts,
      newCves,
      resolvedCves,
      newVulnerabilities,
      tlsRegressions,
    },
    severity,
    title,
    summary,
    mitreTactic,
    signature,
  };
}

function syslogSeverityCode(sev: DriftSeverity): number {
  if (sev === "Critical") return 2; // crit
  if (sev === "High") return 3; // err
  if (sev === "Medium") return 4; // warning
  return 5; // notice
}

async function dispatchDriftToSiemAndSoar(params: {
  driftId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  severity: DriftSeverity;
  title: string;
  summary: string;
  mitreTactic: string;
  diff: DriftDiffDetails;
}): Promise<{
  siemIngested: boolean;
  siemEventId: number | null;
  soarQueueIds: string[];
  routedCaseId: string | null;
  routedCaseNumber: string | null;
}> {
  let siemIngested = false;
  let siemEventId: number | null = null;
  const soarQueueIds: string[] = [];
  let routedCaseId: string | null = null;
  let routedCaseNumber: string | null = null;

  // 1. Auto-feed structured alert into SIEM Syslog Collector
  try {
    const pri = 16 * 8 + syslogSeverityCode(params.severity); // local0 facility
    const ts = new Date().toISOString();
    const safeHost = params.targetHostname.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64) || "monitored-asset";
    const srcIp = params.resolvedIp && net.isIP(params.resolvedIp) !== 0 ? params.resolvedIp : "127.0.0.1";
    const portList = params.diff.newOpenPorts.map((p) => p.port).join(",") || "none";
    const cveList = params.diff.newCves.map((c) => c.cveId).join(",") || "none";
    const rawMsg = `<${pri}>1 ${ts} ${safeHost} secmon-drift - DRIFT - [secmon severity="${params.severity}" mitre="${params.mitreTactic}" new_ports="${portList}" new_cves="${cveList}"] ${params.title} | ${params.summary} src=${srcIp}`;

    const ingested = ingestRawSyslog(rawMsg, srcIp, 514, "UDP");
    siemIngested = true;
    siemEventId = ingested.event?.id ?? null;
  } catch (err) {
    console.error("[SecMon Drift] SIEM syslog auto-feed error:", err);
  }

  // 2. Run SOAR Drift Configuration Rule Engine (automatically routes matching high-severity drift into active SOC Cases + predefined playbooks)
  let handledByRoutingRules = false;
  try {
    const routing = await evaluateAndRouteDriftEvent({
      driftId: params.driftId,
      targetValue: params.targetValue,
      targetHostname: params.targetHostname,
      targetLabel: params.targetLabel,
      resolvedIp: params.resolvedIp,
      severity: params.severity,
      title: params.title,
      summary: params.summary,
      mitreTactic: params.mitreTactic,
      diff: params.diff,
    });
    if (routing.matchedRuleCount > 0) {
      handledByRoutingRules = true;
      routedCaseId = routing.routedCaseId;
      routedCaseNumber = routing.routedCaseNumber;
      for (const qid of routing.soarQueueIds) {
        if (!soarQueueIds.includes(qid)) soarQueueIds.push(qid);
      }
    }
  } catch (err) {
    console.error("[SecMon Drift] SOAR Drift Rule Engine error:", err);
  }

  // 3. Fallback: If no Drift Routing Rule matched, evaluate generic enabled SOAR Playbooks for Medium+ drift
  if (!handledByRoutingRules && SEV_WEIGHT[params.severity] >= SEV_WEIGHT.Medium) {
    try {
      const queued = await evaluateSoarPlaybooksForEvent({
        triggerType: "alert",
        severity: params.severity,
        title: params.title,
        summary: params.summary,
        targetIp: params.resolvedIp,
        targetHost: params.targetHostname,
        mitreTactic: params.mitreTactic,
      });
      for (const item of queued) {
        if (!soarQueueIds.includes(item.id)) soarQueueIds.push(item.id);
      }
    } catch (err) {
      console.error("[SecMon Drift] SOAR fallback evaluation error:", err);
    }
  }

  return { siemIngested, siemEventId, soarQueueIds, routedCaseId, routedCaseNumber };
}

export async function evaluateTargetScanForDrift(
  target: MonitoredTargetRecord,
  result: TargetScanResult
): Promise<{
  baselineInitialized: boolean;
  baseline: TargetBaselineRecord | null;
  driftEvent: AttackSurfaceDriftEvent | null;
}> {
  // Skip drift comparison if scan failed outright or was cancelled mid-sweep (avoid false closed-port alerts)
  if (result.error || result.cancelled) {
    return { baselineInitialized: false, baseline: getTargetBaseline(target.id), driftEvent: null };
  }

  const existingBaseline = getTargetBaseline(target.id);
  if (!existingBaseline) {
    const baseline = pinTargetBaselineFromResult(target, result, "Auto-Baseline (Initial Scan)");
    return { baselineInitialized: true, baseline, driftEvent: null };
  }

  const computed = computeDriftDiff(existingBaseline, result);
  if (!computed.hasDrift) {
    return { baselineInitialized: false, baseline: existingBaseline, driftEvent: null };
  }

  const nowIso = new Date().toISOString();

  // Deduplicate if an open/acknowledged drift event with the exact same signature already exists for this target
  const existingOpen = db
    .prepare(
      `SELECT * FROM secmon_drift_events
       WHERE target_id = ? AND signature = ? AND status IN ('open', 'acknowledged')
       ORDER BY last_seen_at DESC LIMIT 1`
    )
    .get(target.id, computed.signature) as any;

  if (existingOpen) {
    db.prepare(
      `UPDATE secmon_drift_events
       SET occurrences = occurrences + 1, last_seen_at = ?, scan_id = ?, resolved_ip = ?
       WHERE id = ?`
    ).run(nowIso, result.scanId, result.resolvedIp || existingOpen.resolved_ip, existingOpen.id);

    const updated = db.prepare("SELECT * FROM secmon_drift_events WHERE id = ?").get(existingOpen.id);
    return { baselineInitialized: false, baseline: existingBaseline, driftEvent: rowToDriftEvent(updated) };
  }

  const driftId = `drift-${crypto.randomBytes(6).toString("hex")}`;
  const dispatch = await dispatchDriftToSiemAndSoar({
    driftId,
    targetValue: target.value,
    targetHostname: target.hostname,
    targetLabel: target.label,
    resolvedIp: result.resolvedIp || existingBaseline.resolvedIp,
    severity: computed.severity,
    title: computed.title,
    summary: computed.summary,
    mitreTactic: computed.mitreTactic,
    diff: computed.diff,
  });

  db.prepare(`
    INSERT INTO secmon_drift_events (
      id, target_id, target_value, target_hostname, target_label, resolved_ip,
      scan_id, severity, status, title, summary, mitre_tactic, signature, diff_json,
      siem_ingested, siem_event_id, soar_queue_ids_json, soc_case_id, soc_case_number,
      occurrences, first_seen_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    driftId,
    target.id,
    target.value,
    target.hostname,
    target.label,
    result.resolvedIp || existingBaseline.resolvedIp || null,
    result.scanId,
    computed.severity,
    computed.title,
    computed.summary,
    computed.mitreTactic,
    computed.signature,
    JSON.stringify(computed.diff),
    dispatch.siemIngested ? 1 : 0,
    dispatch.siemEventId,
    JSON.stringify(dispatch.soarQueueIds),
    dispatch.routedCaseId,
    dispatch.routedCaseNumber,
    nowIso,
    nowIso
  );

  const inserted = db.prepare("SELECT * FROM secmon_drift_events WHERE id = ?").get(driftId);
  return {
    baselineInitialized: false,
    baseline: existingBaseline,
    driftEvent: rowToDriftEvent(inserted),
  };
}

export async function createSimulatedDriftEvent(params: {
  target?: MonitoredTargetRecord | null;
  scenario?: "new_rdp_cve" | "exposed_db_port" | "tls_regression";
  actor: string;
}): Promise<AttackSurfaceDriftEvent> {
  const scenario = params.scenario || "new_rdp_cve";
  const targetId = params.target?.id || "sim-edge-gw";
  const targetValue = params.target?.value || "https://edge-gateway.example.org";
  const targetHostname = params.target?.hostname || "edge-gateway.example.org";
  const targetLabel = params.target?.label || "Edge Gateway (Simulated)";
  const resolvedIp = params.target?.latestResult?.resolvedIp || "203.0.113.45";

  let diff: DriftDiffDetails;
  let severity: DriftSeverity;
  let title: string;
  let summary: string;
  let mitreTactic: string;

  if (scenario === "exposed_db_port") {
    diff = {
      newOpenPorts: [
        { port: 6379, service: "Redis", risk: "Critical", banner: "Redis 6.2.6 (unauthenticated)" },
        { port: 5432, service: "PostgreSQL", risk: "High", banner: "PostgreSQL 14.2" },
      ],
      closedPorts: [],
      newCves: [
        {
          cveId: "CVE-2022-0543",
          product: "redis",
          severity: "Critical",
          cvssScore: 10.0,
          summary: "Lua sandbox escape in Redis allowing arbitrary remote code execution.",
        },
      ],
      resolvedCves: [],
      newVulnerabilities: [
        {
          id: "vuln-open-port-6379",
          title: "Exposed Redis Service on TCP/6379",
          severity: "Critical",
          category: "Network Exposure",
          evidence: "TCP/6379 open (11ms) · Banner: Redis 6.2.6 (unauthenticated)",
        },
      ],
      tlsRegressions: [],
    };
    severity = "Critical";
    title = `Attack Surface Drift on ${targetLabel}: 2 new open ports (6379/Redis, 5432/PostgreSQL) + 1 new CVE (CVE-2022-0543)`;
    summary = `New open TCP ports detected vs pinned baseline: 6379 (Redis, Critical), 5432 (PostgreSQL, High). New NVD CVE advisory correlated: CVE-2022-0543 [Critical 10.0].`;
    mitreTactic = "Initial Access (T1190)";
  } else if (scenario === "tls_regression") {
    diff = {
      newOpenPorts: [{ port: 8080, service: "HTTP-Alt", risk: "Medium", banner: "nginx/1.18.0" }],
      closedPorts: [],
      newCves: [],
      resolvedCves: [],
      newVulnerabilities: [
        {
          id: "vuln-tls-untrusted",
          title: "TLS Certificate Trust Chain Validation Failed",
          severity: "High",
          category: "TLS / PKI",
          evidence: "Self-signed certificate presented on TCP/443 with TLSv1.1 negotiated",
        },
      ],
      tlsRegressions: [
        "TLS trust chain broke (self-signed fallback cert detected)",
        "Downgraded to legacy TLS protocol (TLSv1.1)",
      ],
    };
    severity = "High";
    title = `Attack Surface Drift on ${targetLabel}: 1 new open port (8080/HTTP-Alt) + TLS security regression`;
    summary = `New open TCP port 8080 (HTTP-Alt) and TLS certificate trust failure with legacy TLSv1.1 downgrade detected against baseline.`;
    mitreTactic = "Defense Evasion (T1562)";
  } else {
    diff = {
      newOpenPorts: [
        { port: 3389, service: "RDP", risk: "Critical", banner: "Microsoft Terminal Services" },
        { port: 22, service: "SSH", risk: "High", banner: "OpenSSH_8.4p1" },
      ],
      closedPorts: [],
      newCves: [
        {
          cveId: "CVE-2024-6387",
          product: "openssh",
          severity: "High",
          cvssScore: 8.1,
          summary: "OpenSSH server signal handler race condition (regreSSHion) permitting unauthenticated remote code execution.",
        },
      ],
      resolvedCves: [],
      newVulnerabilities: [
        {
          id: "vuln-open-port-3389",
          title: "Exposed RDP Service on TCP/3389",
          severity: "Critical",
          category: "Network Exposure",
          evidence: "TCP/3389 open (14ms) · Banner: Microsoft Terminal Services",
        },
      ],
      tlsRegressions: [],
    };
    severity = "Critical";
    title = `Attack Surface Drift on ${targetLabel}: 2 new open ports (3389/RDP, 22/SSH) + 1 new CVE (CVE-2024-6387)`;
    summary = `New open TCP ports detected vs pinned baseline: 3389 (RDP, Critical), 22 (SSH, High). New NVD CVE advisory correlated: CVE-2024-6387 [High 8.1].`;
    mitreTactic = "Initial Access (T1190)";
  }

  const nowIso = new Date().toISOString();
  const driftId = `drift-${crypto.randomBytes(6).toString("hex")}`;
  const signature = `sim-${crypto.randomBytes(5).toString("hex")}`;

  const dispatch = await dispatchDriftToSiemAndSoar({
    driftId,
    targetValue,
    targetHostname,
    targetLabel,
    resolvedIp,
    severity,
    title,
    summary,
    mitreTactic,
    diff,
  });

  db.prepare(`
    INSERT INTO secmon_drift_events (
      id, target_id, target_value, target_hostname, target_label, resolved_ip,
      scan_id, severity, status, title, summary, mitre_tactic, signature, diff_json,
      siem_ingested, siem_event_id, soar_queue_ids_json, soc_case_id, soc_case_number,
      occurrences, first_seen_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    driftId,
    targetId,
    targetValue,
    targetHostname,
    targetLabel,
    resolvedIp,
    `sim-scan-${Date.now()}`,
    severity,
    title,
    summary,
    mitreTactic,
    signature,
    JSON.stringify(diff),
    dispatch.siemIngested ? 1 : 0,
    dispatch.siemEventId,
    JSON.stringify(dispatch.soarQueueIds),
    dispatch.routedCaseId,
    dispatch.routedCaseNumber,
    nowIso,
    nowIso
  );

  recordAuditEvent({
    actor: params.actor,
    actorRole: "analyst",
    action: "secmon.drift.simulate",
    resource: targetValue,
    details: { driftId, scenario, severity, siemIngested: dispatch.siemIngested, soarQueued: dispatch.soarQueueIds.length },
  });

  const inserted = db.prepare("SELECT * FROM secmon_drift_events WHERE id = ?").get(driftId);
  return rowToDriftEvent(inserted);
}

export function listDriftEvents(filters?: {
  status?: string;
  severity?: string;
  targetId?: string;
  limit?: number;
}): {
  events: AttackSurfaceDriftEvent[];
  counts: {
    open: number;
    criticalOpen: number;
    acknowledged: number;
    acceptedBaseline: number;
    resolved: number;
    total: number;
  };
} {
  const where: string[] = [];
  const params: unknown[] = [];

  if (filters?.status && filters.status !== "all") {
    where.push("status = ?");
    params.push(filters.status);
  }
  if (filters?.severity && filters.severity !== "all") {
    where.push("severity = ?");
    params.push(filters.severity);
  }
  if (filters?.targetId) {
    where.push("target_id = ?");
    params.push(filters.targetId);
  }

  const limit = Math.max(1, Math.min(200, Number(filters?.limit) || 60));
  const sql = `
    SELECT * FROM secmon_drift_events
    ${where.length > 0 ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY last_seen_at DESC
    LIMIT ?
  `;
  const rows = db.prepare(sql).all(...params, limit);

  const countRow = db
    .prepare(
      `SELECT
        COUNT(*) AS total,
        SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_cnt,
        SUM(CASE WHEN status = 'open' AND severity = 'Critical' THEN 1 ELSE 0 END) AS crit_open_cnt,
        SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS ack_cnt,
        SUM(CASE WHEN status = 'accepted_baseline' THEN 1 ELSE 0 END) AS accepted_cnt,
        SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) AS resolved_cnt
       FROM secmon_drift_events`
    )
    .get() as any;

  return {
    events: rows.map(rowToDriftEvent),
    counts: {
      total: Number(countRow?.total) || 0,
      open: Number(countRow?.open_cnt) || 0,
      criticalOpen: Number(countRow?.crit_open_cnt) || 0,
      acknowledged: Number(countRow?.ack_cnt) || 0,
      acceptedBaseline: Number(countRow?.accepted_cnt) || 0,
      resolved: Number(countRow?.resolved_cnt) || 0,
    },
  };
}

export function getDriftEventById(id: string): AttackSurfaceDriftEvent | null {
  const row = db.prepare("SELECT * FROM secmon_drift_events WHERE id = ?").get(id);
  return row ? rowToDriftEvent(row) : null;
}

export function updateDriftEventStatus(
  id: string,
  status: DriftStatus,
  actor: string,
  latestTarget?: MonitoredTargetRecord | null
): { ok: boolean; error?: string; event?: AttackSurfaceDriftEvent; baseline?: TargetBaselineRecord | null } {
  const existing = getDriftEventById(id);
  if (!existing) {
    return { ok: false, error: "Drift event not found." };
  }

  const nowIso = new Date().toISOString();
  const isTerminal = status === "accepted_baseline" || status === "resolved";
  let updatedBaseline: TargetBaselineRecord | null = null;

  if (status === "accepted_baseline" && latestTarget?.latestResult) {
    updatedBaseline = pinTargetBaselineFromResult(
      latestTarget,
      latestTarget.latestResult,
      `Accepted Drift (${actor})`
    );
  }

  db.prepare(`
    UPDATE secmon_drift_events
    SET status = ?, resolved_by = ?, resolved_at = ?
    WHERE id = ?
  `).run(status, isTerminal || status === "acknowledged" ? actor.slice(0, 64) : null, isTerminal ? nowIso : null, id);

  return {
    ok: true,
    event: getDriftEventById(id)!,
    baseline: updatedBaseline,
  };
}

export function promoteDriftEventToSocCase(
  driftId: string,
  actor: string
): { ok: boolean; error?: string; event?: AttackSurfaceDriftEvent; caseNumber?: string; caseId?: string; alreadyLinked?: boolean } {
  const drift = getDriftEventById(driftId);
  if (!drift) {
    return { ok: false, error: "Drift event not found." };
  }

  if (drift.socCaseId) {
    return {
      ok: true,
      event: drift,
      caseId: drift.socCaseId,
      caseNumber: drift.socCaseNumber || undefined,
      alreadyLinked: true,
    };
  }

  const evidenceLines: string[] = [
    `Monitored Target: ${drift.targetLabel} (${drift.targetValue})`,
    `Resolved IP: ${drift.resolvedIp || "N/A"}`,
    `MITRE ATT&CK: ${drift.mitreTactic}`,
  ];
  if (drift.diff.newOpenPorts.length > 0) {
    evidenceLines.push(
      `New Open Ports: ${drift.diff.newOpenPorts.map((p) => `${p.port}/${p.service} (${p.risk})`).join(", ")}`
    );
  }
  if (drift.diff.newCves.length > 0) {
    evidenceLines.push(
      `New CVEs: ${drift.diff.newCves.map((c) => `${c.cveId} (${c.severity}${c.cvssScore ? ` CVSS ${c.cvssScore}` : ""})`).join(", ")}`
    );
  }
  if (drift.diff.newVulnerabilities.length > 0) {
    evidenceLines.push(
      `New Exposure Findings: ${drift.diff.newVulnerabilities.map((v) => `${v.title} [${v.severity}]`).join("; ")}`
    );
  }
  if (drift.diff.tlsRegressions.length > 0) {
    evidenceLines.push(`TLS Regressions: ${drift.diff.tlsRegressions.join("; ")}`);
  }

  const created = createSocCase({
    title: `[Attack Surface Drift] ${drift.title}`.slice(0, 180),
    description: `${drift.summary}\n\n${evidenceLines.join("\n")}`,
    severity: drift.severity,
    mitreTactic: drift.mitreTactic,
    sourceType: "alert",
    sourceId: drift.id,
    sourceIps: drift.resolvedIp ? [drift.resolvedIp] : [],
    affectedHosts: [drift.targetHostname],
    tags: [
      "attack-surface-drift",
      ...(drift.diff.newOpenPorts.length > 0 ? ["new-open-port"] : []),
      ...(drift.diff.newCves.length > 0 ? ["new-cve"] : []),
      ...(drift.diff.tlsRegressions.length > 0 ? ["tls-regression"] : []),
    ],
    createdBy: actor,
    initialNote: `Promoted from Security Monitoring Attack Surface Drift event ${drift.id}. SIEM ingested: ${drift.siemIngested ? "Yes" : "No"}. SOAR queue items linked: ${drift.soarQueueIds.length}.`,
  });

  if (!created.ok || !created.caseRecord) {
    return { ok: false, error: created.error || "Failed to create SOC case." };
  }

  db.prepare(`
    UPDATE secmon_drift_events
    SET soc_case_id = ?, soc_case_number = ?, status = CASE WHEN status = 'open' THEN 'acknowledged' ELSE status END
    WHERE id = ?
  `).run(created.caseRecord.id, created.caseRecord.caseNumber, drift.id);

  return {
    ok: true,
    event: getDriftEventById(drift.id)!,
    caseId: created.caseRecord.id,
    caseNumber: created.caseRecord.caseNumber,
  };
}

export function deleteDriftEvent(id: string): boolean {
  const info = db.prepare("DELETE FROM secmon_drift_events WHERE id = ?").run(id);
  return info.changes > 0;
}

export async function ingestUnroutedDriftEvents(params?: {
  driftId?: string;
  actor?: string;
}): Promise<{
  evaluatedCount: number;
  routedCount: number;
  outcomes: Array<{ driftId: string; driftTitle: string; outcome: DriftRoutingOutcome }>;
}> {
  const actor = params?.actor || "SOAR Drift Rule Engine";
  const candidates: AttackSurfaceDriftEvent[] = [];

  if (params?.driftId) {
    const single = getDriftEventById(params.driftId);
    if (single) candidates.push(single);
  } else {
    const rows = db
      .prepare(
        `SELECT * FROM secmon_drift_events
         WHERE status IN ('open', 'acknowledged') AND soc_case_id IS NULL
         ORDER BY last_seen_at DESC LIMIT 25`
      )
      .all();
    for (const r of rows) candidates.push(rowToDriftEvent(r));
  }

  const outcomes: Array<{ driftId: string; driftTitle: string; outcome: DriftRoutingOutcome }> = [];
  let routedCount = 0;

  for (const ev of candidates) {
    const outcome = await evaluateAndRouteDriftEvent(
      {
        driftId: ev.id,
        targetValue: ev.targetValue,
        targetHostname: ev.targetHostname,
        targetLabel: ev.targetLabel,
        resolvedIp: ev.resolvedIp,
        severity: ev.severity,
        title: ev.title,
        summary: ev.summary,
        mitreTactic: ev.mitreTactic,
        diff: ev.diff,
      },
      { dryRun: false, actor }
    );

    outcomes.push({ driftId: ev.id, driftTitle: ev.title, outcome });

    if (outcome.matchedRuleCount > 0) {
      routedCount += 1;
      const mergedQueueIds = Array.from(new Set([...ev.soarQueueIds, ...outcome.soarQueueIds]));
      db.prepare(`
        UPDATE secmon_drift_events
        SET soc_case_id = COALESCE(?, soc_case_id),
            soc_case_number = COALESCE(?, soc_case_number),
            soar_queue_ids_json = ?
        WHERE id = ?
      `).run(outcome.routedCaseId, outcome.routedCaseNumber, JSON.stringify(mergedQueueIds), ev.id);
    }
  }

  return {
    evaluatedCount: candidates.length,
    routedCount,
    outcomes,
  };
}

