import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import {
  listSoarPlaybooks,
  triggerSpecificSoarPlaybookForEvent,
  type SoarSeverity,
} from "./soarDefenseService.server.ts";
import {
  addSocCaseNote,
  createSocCase,
  getSocCaseById,
  listSocCases,
  recordAuditEvent,
  updateSocCase,
  type SocCaseRecord,
  type SocCaseSeverity,
} from "./socGovernanceService.server.ts";

export type DriftCategoryType = "new_port" | "new_cve" | "new_vuln" | "tls_regression" | "closed_port";
export type CaseRoutingMode = "append_or_create" | "always_create" | "specific_case" | "none";
export type PlaybookExecutionMode = "respect_playbook" | "force_approval" | "auto_execute";

export interface DriftRoutingRuleRecord {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  minSeverity: SoarSeverity;
  driftTypes: DriftCategoryType[];
  portsFilter: number[];
  minCvss: number | null;
  hostPattern: string;
  caseRoutingMode: CaseRoutingMode;
  targetCaseId: string | null;
  caseTitleTemplate: string;
  caseAssignee: string;
  caseTags: string[];
  escalateCaseSeverity: boolean;
  playbookIds: string[];
  playbookExecutionMode: PlaybookExecutionMode;
  stopOnMatch: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DriftRoutingTriggeredPlaybook {
  playbookId: string;
  playbookName: string;
  queueId: string | null;
  status: string;
}

export interface DriftRoutingRunRecord {
  id: string;
  driftId: string;
  driftTitle: string;
  driftSeverity: SoarSeverity;
  targetHost: string;
  targetIp: string | null;
  matchedRules: Array<{ ruleId: string; ruleName: string; priority: number }>;
  routedCaseId: string | null;
  routedCaseNumber: string | null;
  caseAction: "created" | "appended" | "skipped";
  triggeredPlaybooks: DriftRoutingTriggeredPlaybook[];
  dryRun: boolean;
  createdAt: string;
}

export interface DriftRoutingEvaluationInput {
  driftId: string;
  targetValue: string;
  targetHostname: string;
  targetLabel: string;
  resolvedIp: string | null;
  severity: SoarSeverity;
  title: string;
  summary: string;
  mitreTactic: string;
  diff: {
    newOpenPorts: Array<{ port: number; service: string; risk: string; banner?: string | null }>;
    closedPorts: Array<{ port: number; service: string }>;
    newCves: Array<{ cveId: string; product: string; severity: string; cvssScore: number | null; summary: string }>;
    resolvedCves?: string[];
    newVulnerabilities: Array<{ id: string; title: string; severity: string; category: string; evidence: string }>;
    tlsRegressions: string[];
  };
}

export interface DriftRuleCheckTrace {
  ruleId: string;
  ruleName: string;
  priority: number;
  enabled: boolean;
  matched: boolean;
  checks: Array<{ label: string; passed: boolean; actual: string }>;
  plannedCaseAction: string;
  plannedPlaybooks: Array<{ id: string; name: string; executionMode: PlaybookExecutionMode }>;
}

export interface DriftRoutingOutcome {
  matchedRuleCount: number;
  matchedRules: Array<{ ruleId: string; ruleName: string; priority: number }>;
  routedCaseId: string | null;
  routedCaseNumber: string | null;
  caseAction: "created" | "appended" | "skipped";
  triggeredPlaybooks: DriftRoutingTriggeredPlaybook[];
  soarQueueIds: string[];
  ruleTraces: DriftRuleCheckTrace[];
  runId: string | null;
}

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "soar-defense.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS soar_drift_routing_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 50,
    min_severity TEXT NOT NULL DEFAULT 'High',
    drift_types_json TEXT NOT NULL DEFAULT '[]',
    ports_filter_json TEXT NOT NULL DEFAULT '[]',
    min_cvss REAL,
    host_pattern TEXT NOT NULL DEFAULT '',
    case_routing_mode TEXT NOT NULL DEFAULT 'append_or_create',
    target_case_id TEXT,
    case_title_template TEXT NOT NULL DEFAULT '[Drift-SOAR] {severity} Exposure on {host}',
    case_assignee TEXT NOT NULL DEFAULT 'Tier-2 IR',
    case_tags_json TEXT NOT NULL DEFAULT '[]',
    escalate_case_severity INTEGER NOT NULL DEFAULT 1,
    playbook_ids_json TEXT NOT NULL DEFAULT '[]',
    playbook_execution_mode TEXT NOT NULL DEFAULT 'respect_playbook',
    stop_on_match INTEGER NOT NULL DEFAULT 0,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_matched_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS soar_drift_routing_runs (
    id TEXT PRIMARY KEY,
    drift_id TEXT NOT NULL,
    drift_title TEXT NOT NULL,
    drift_severity TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_ip TEXT,
    matched_rules_json TEXT NOT NULL DEFAULT '[]',
    routed_case_id TEXT,
    routed_case_number TEXT,
    case_action TEXT NOT NULL DEFAULT 'skipped',
    triggered_playbooks_json TEXT NOT NULL DEFAULT '[]',
    dry_run INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_drift_routing_rules_prio ON soar_drift_routing_rules (priority ASC, created_at ASC);
  CREATE INDEX IF NOT EXISTS idx_drift_routing_runs_time ON soar_drift_routing_runs (created_at DESC);
`);

const SEV_RANK: Record<SoarSeverity, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

const VALID_DRIFT_TYPES = new Set<DriftCategoryType>([
  "new_port",
  "new_cve",
  "new_vuln",
  "tls_regression",
  "closed_port",
]);

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function normalizeSeverity(val: unknown, fallback: SoarSeverity = "High"): SoarSeverity {
  if (val === "Critical" || val === "High" || val === "Medium" || val === "Low") return val;
  return fallback;
}

function normalizeCaseRoutingMode(val: unknown): CaseRoutingMode {
  if (val === "append_or_create" || val === "always_create" || val === "specific_case" || val === "none") {
    return val;
  }
  return "append_or_create";
}

function normalizePlaybookExecMode(val: unknown): PlaybookExecutionMode {
  if (val === "respect_playbook" || val === "force_approval" || val === "auto_execute") {
    return val;
  }
  return "respect_playbook";
}

function sanitizePortsFilter(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  return Array.from(
    new Set(
      raw
        .map((n) => Number(n))
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
    )
  )
    .sort((a, b) => a - b)
    .slice(0, 40);
}

function sanitizeDriftTypes(raw: unknown): DriftCategoryType[] {
  if (!Array.isArray(raw)) return [];
  return Array.from(
    new Set(
      raw
        .map((v) => String(v || "").trim() as DriftCategoryType)
        .filter((v) => VALID_DRIFT_TYPES.has(v))
    )
  );
}

function sanitizeStringList(raw: unknown, maxLen = 40, maxItems = 15): string[] {
  if (!Array.isArray(raw)) return [];
  return Array.from(
    new Set(
      raw
        .map((s) => String(s || "").trim().slice(0, maxLen))
        .filter(Boolean)
    )
  ).slice(0, maxItems);
}

function rowToRule(row: any): DriftRoutingRuleRecord {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    enabled: Boolean(row.enabled),
    priority: Number(row.priority) || 50,
    minSeverity: normalizeSeverity(row.min_severity, "High"),
    driftTypes: sanitizeDriftTypes(safeJsonParse(row.drift_types_json, [])),
    portsFilter: sanitizePortsFilter(safeJsonParse(row.ports_filter_json, [])),
    minCvss: typeof row.min_cvss === "number" && Number.isFinite(row.min_cvss) ? row.min_cvss : null,
    hostPattern: String(row.host_pattern || ""),
    caseRoutingMode: normalizeCaseRoutingMode(row.case_routing_mode),
    targetCaseId: row.target_case_id || null,
    caseTitleTemplate: row.case_title_template || "[Drift-SOAR] {severity} Exposure on {host}",
    caseAssignee: row.case_assignee || "Tier-2 IR",
    caseTags: sanitizeStringList(safeJsonParse(row.case_tags_json, []), 40, 15),
    escalateCaseSeverity: Boolean(row.escalate_case_severity),
    playbookIds: sanitizeStringList(safeJsonParse(row.playbook_ids_json, []), 64, 10),
    playbookExecutionMode: normalizePlaybookExecMode(row.playbook_execution_mode),
    stopOnMatch: Boolean(row.stop_on_match),
    hitCount: Number(row.hit_count) || 0,
    lastMatchedAt: row.last_matched_at || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function rowToRun(row: any): DriftRoutingRunRecord {
  return {
    id: row.id,
    driftId: row.drift_id,
    driftTitle: row.drift_title,
    driftSeverity: normalizeSeverity(row.drift_severity, "High"),
    targetHost: row.target_host,
    targetIp: row.target_ip || null,
    matchedRules: safeJsonParse(row.matched_rules_json, []),
    routedCaseId: row.routed_case_id || null,
    routedCaseNumber: row.routed_case_number || null,
    caseAction:
      row.case_action === "created" || row.case_action === "appended" || row.case_action === "skipped"
        ? row.case_action
        : "skipped",
    triggeredPlaybooks: safeJsonParse(row.triggered_playbooks_json, []),
    dryRun: Boolean(row.dry_run),
    createdAt: row.created_at,
  };
}

function seedDefaultDriftRoutingRulesIfEmpty() {
  const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM soar_drift_routing_rules").get() as { cnt: number };
  if (countRow && countRow.cnt > 0) return;

  const existingPlaybooks = listSoarPlaybooks();
  const primaryIds = existingPlaybooks.slice(0, 2).map((p) => p.id);
  const firstId = existingPlaybooks[0] ? [existingPlaybooks[0].id] : [];
  const nowIso = new Date().toISOString();

  const defaults = [
    {
      id: "drule-critical-cve-port",
      name: "Critical Drift & High-CVSS CVE Escalation",
      description:
        "Routes Critical attack surface drift (newly exposed ports or CVSS >= 7.0 CVEs) into an active SOC Case and triggers predefined containment & enrichment playbooks.",
      enabled: 1,
      priority: 10,
      minSeverity: "Critical",
      driftTypes: ["new_port", "new_cve"],
      portsFilter: [],
      minCvss: 7.0,
      hostPattern: "",
      caseRoutingMode: "append_or_create",
      targetCaseId: null,
      caseTitleTemplate: "[Drift-Rule] Critical Exposure on {host} ({ip})",
      caseAssignee: "Tier-2 IR",
      caseTags: ["drift-routed", "critical-exposure", "cve-alert"],
      escalateCaseSeverity: 1,
      playbookIds: primaryIds,
      playbookExecutionMode: "respect_playbook",
      stopOnMatch: 0,
    },
    {
      id: "drule-high-risk-ports",
      name: "Exposed Remote Admin & Database Port Guard",
      description:
        "Detects High or Critical drift opening SSH, RDP, SMB, Telnet, Redis, MySQL, PostgreSQL, or Elasticsearch ports and routes into an active perimeter case.",
      enabled: 1,
      priority: 20,
      minSeverity: "High",
      driftTypes: ["new_port"],
      portsFilter: [22, 23, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017],
      minCvss: null,
      hostPattern: "",
      caseRoutingMode: "append_or_create",
      targetCaseId: null,
      caseTitleTemplate: "[Drift-Rule] High-Risk Port Exposure on {host}",
      caseAssignee: "SecOps Perimeter",
      caseTags: ["drift-routed", "high-risk-port", "perimeter"],
      escalateCaseSeverity: 1,
      playbookIds: firstId,
      playbookExecutionMode: "force_approval",
      stopOnMatch: 0,
    },
    {
      id: "drule-tls-regression",
      name: "TLS & Certificate Posture Regression",
      description:
        "Escalates High or Critical TLS certificate trust breaks or legacy TLS 1.0/1.1 downgrades to an active SOC Case for NetOps PKI remediation.",
      enabled: 1,
      priority: 30,
      minSeverity: "High",
      driftTypes: ["tls_regression", "new_vuln"],
      portsFilter: [],
      minCvss: null,
      hostPattern: "",
      caseRoutingMode: "append_or_create",
      targetCaseId: null,
      caseTitleTemplate: "[Drift-Rule] TLS/Posture Regression on {host}",
      caseAssignee: "NetOps PKI",
      caseTags: ["drift-routed", "tls-regression"],
      escalateCaseSeverity: 1,
      playbookIds: firstId,
      playbookExecutionMode: "respect_playbook",
      stopOnMatch: 0,
    },
  ];

  const stmt = db.prepare(`
    INSERT INTO soar_drift_routing_rules (
      id, name, description, enabled, priority, min_severity, drift_types_json, ports_filter_json,
      min_cvss, host_pattern, case_routing_mode, target_case_id, case_title_template, case_assignee,
      case_tags_json, escalate_case_severity, playbook_ids_json, playbook_execution_mode, stop_on_match,
      hit_count, last_matched_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
  `);

  for (const r of defaults) {
    stmt.run(
      r.id,
      r.name,
      r.description,
      r.enabled,
      r.priority,
      r.minSeverity,
      JSON.stringify(r.driftTypes),
      JSON.stringify(r.portsFilter),
      r.minCvss,
      r.hostPattern,
      r.caseRoutingMode,
      r.targetCaseId,
      r.caseTitleTemplate,
      r.caseAssignee,
      JSON.stringify(r.caseTags),
      r.escalateCaseSeverity,
      JSON.stringify(r.playbookIds),
      r.playbookExecutionMode,
      r.stopOnMatch,
      nowIso,
      nowIso
    );
  }
}

seedDefaultDriftRoutingRulesIfEmpty();

export function listDriftRoutingRules(): DriftRoutingRuleRecord[] {
  const rows = db
    .prepare("SELECT * FROM soar_drift_routing_rules ORDER BY priority ASC, created_at ASC")
    .all();
  return rows.map(rowToRule);
}

export function getDriftRoutingRuleById(id: string): DriftRoutingRuleRecord | null {
  const row = db.prepare("SELECT * FROM soar_drift_routing_rules WHERE id = ?").get(id);
  return row ? rowToRule(row) : null;
}

export function listDriftRoutingRuns(limit = 40): DriftRoutingRunRecord[] {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 40));
  const rows = db
    .prepare("SELECT * FROM soar_drift_routing_runs ORDER BY created_at DESC LIMIT ?")
    .all(safeLimit);
  return rows.map(rowToRun);
}

export function createDriftRoutingRule(input: {
  name: string;
  description?: string;
  enabled?: boolean;
  priority?: number;
  minSeverity?: SoarSeverity;
  driftTypes?: DriftCategoryType[];
  portsFilter?: number[];
  minCvss?: number | null;
  hostPattern?: string;
  caseRoutingMode?: CaseRoutingMode;
  targetCaseId?: string | null;
  caseTitleTemplate?: string;
  caseAssignee?: string;
  caseTags?: string[];
  escalateCaseSeverity?: boolean;
  playbookIds?: string[];
  playbookExecutionMode?: PlaybookExecutionMode;
  stopOnMatch?: boolean;
}): { ok: boolean; error?: string; rule?: DriftRoutingRuleRecord } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Rule name is required." };

  const id = `drule-${crypto.randomBytes(6).toString("hex")}`;
  const nowIso = new Date().toISOString();
  const priority = Math.max(1, Math.min(999, Math.round(Number(input.priority) || 50)));
  const minSeverity = normalizeSeverity(input.minSeverity, "High");
  const driftTypes = sanitizeDriftTypes(input.driftTypes);
  const portsFilter = sanitizePortsFilter(input.portsFilter);
  const minCvss =
    input.minCvss !== null && input.minCvss !== undefined && Number.isFinite(Number(input.minCvss))
      ? Math.max(0, Math.min(10, Number(input.minCvss)))
      : null;
  const hostPattern = String(input.hostPattern || "").trim().slice(0, 120);
  const caseRoutingMode = normalizeCaseRoutingMode(input.caseRoutingMode);
  const targetCaseId =
    caseRoutingMode === "specific_case" && input.targetCaseId
      ? String(input.targetCaseId).trim().slice(0, 64)
      : null;
  if (caseRoutingMode === "specific_case" && !targetCaseId) {
    return { ok: false, error: "Select an active SOC Case when using 'Route to Specific Case' mode." };
  }

  const caseTitleTemplate =
    String(input.caseTitleTemplate || "[Drift-Rule] {severity} Exposure on {host}").trim().slice(0, 160) ||
    "[Drift-Rule] {severity} Exposure on {host}";
  const caseAssignee = String(input.caseAssignee || "Tier-2 IR").trim().slice(0, 64) || "Tier-2 IR";
  const caseTags = sanitizeStringList(input.caseTags, 40, 15);
  const playbookIds = sanitizeStringList(input.playbookIds, 64, 10);
  const playbookExecutionMode = normalizePlaybookExecMode(input.playbookExecutionMode);

  db.prepare(`
    INSERT INTO soar_drift_routing_rules (
      id, name, description, enabled, priority, min_severity, drift_types_json, ports_filter_json,
      min_cvss, host_pattern, case_routing_mode, target_case_id, case_title_template, case_assignee,
      case_tags_json, escalate_case_severity, playbook_ids_json, playbook_execution_mode, stop_on_match,
      hit_count, last_matched_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
  `).run(
    id,
    name,
    String(input.description || "").trim().slice(0, 400),
    input.enabled === false ? 0 : 1,
    priority,
    minSeverity,
    JSON.stringify(driftTypes),
    JSON.stringify(portsFilter),
    minCvss,
    hostPattern,
    caseRoutingMode,
    targetCaseId,
    caseTitleTemplate,
    caseAssignee,
    JSON.stringify(caseTags),
    input.escalateCaseSeverity === false ? 0 : 1,
    JSON.stringify(playbookIds),
    playbookExecutionMode,
    input.stopOnMatch === true ? 1 : 0,
    nowIso,
    nowIso
  );

  return { ok: true, rule: getDriftRoutingRuleById(id)! };
}

export function updateDriftRoutingRule(
  id: string,
  patch: Partial<{
    name: string;
    description: string;
    enabled: boolean;
    priority: number;
    minSeverity: SoarSeverity;
    driftTypes: DriftCategoryType[];
    portsFilter: number[];
    minCvss: number | null;
    hostPattern: string;
    caseRoutingMode: CaseRoutingMode;
    targetCaseId: string | null;
    caseTitleTemplate: string;
    caseAssignee: string;
    caseTags: string[];
    escalateCaseSeverity: boolean;
    playbookIds: string[];
    playbookExecutionMode: PlaybookExecutionMode;
    stopOnMatch: boolean;
  }>
): { ok: boolean; error?: string; rule?: DriftRoutingRuleRecord } {
  const existing = getDriftRoutingRuleById(id);
  if (!existing) return { ok: false, error: "Drift routing rule not found." };

  const name =
    patch.name !== undefined ? String(patch.name).trim().slice(0, 120) || existing.name : existing.name;
  const description =
    patch.description !== undefined ? String(patch.description).trim().slice(0, 400) : existing.description;
  const enabled = typeof patch.enabled === "boolean" ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
  const priority =
    patch.priority !== undefined && Number.isFinite(Number(patch.priority))
      ? Math.max(1, Math.min(999, Math.round(Number(patch.priority))))
      : existing.priority;
  const minSeverity = patch.minSeverity !== undefined ? normalizeSeverity(patch.minSeverity, existing.minSeverity) : existing.minSeverity;
  const driftTypes = patch.driftTypes !== undefined ? sanitizeDriftTypes(patch.driftTypes) : existing.driftTypes;
  const portsFilter = patch.portsFilter !== undefined ? sanitizePortsFilter(patch.portsFilter) : existing.portsFilter;
  const minCvss =
    patch.minCvss === null
      ? null
      : patch.minCvss !== undefined && Number.isFinite(Number(patch.minCvss))
      ? Math.max(0, Math.min(10, Number(patch.minCvss)))
      : existing.minCvss;
  const hostPattern =
    patch.hostPattern !== undefined ? String(patch.hostPattern).trim().slice(0, 120) : existing.hostPattern;
  const caseRoutingMode =
    patch.caseRoutingMode !== undefined ? normalizeCaseRoutingMode(patch.caseRoutingMode) : existing.caseRoutingMode;
  const targetCaseId =
    caseRoutingMode === "specific_case"
      ? patch.targetCaseId !== undefined
        ? patch.targetCaseId
          ? String(patch.targetCaseId).trim().slice(0, 64)
          : null
        : existing.targetCaseId
      : null;
  if (caseRoutingMode === "specific_case" && !targetCaseId) {
    return { ok: false, error: "Select an active SOC Case when using 'Route to Specific Case' mode." };
  }

  const caseTitleTemplate =
    patch.caseTitleTemplate !== undefined
      ? String(patch.caseTitleTemplate).trim().slice(0, 160) || existing.caseTitleTemplate
      : existing.caseTitleTemplate;
  const caseAssignee =
    patch.caseAssignee !== undefined
      ? String(patch.caseAssignee).trim().slice(0, 64) || existing.caseAssignee
      : existing.caseAssignee;
  const caseTags = patch.caseTags !== undefined ? sanitizeStringList(patch.caseTags, 40, 15) : existing.caseTags;
  const escalateCaseSeverity =
    typeof patch.escalateCaseSeverity === "boolean"
      ? patch.escalateCaseSeverity
        ? 1
        : 0
      : existing.escalateCaseSeverity
      ? 1
      : 0;
  const playbookIds =
    patch.playbookIds !== undefined ? sanitizeStringList(patch.playbookIds, 64, 10) : existing.playbookIds;
  const playbookExecutionMode =
    patch.playbookExecutionMode !== undefined
      ? normalizePlaybookExecMode(patch.playbookExecutionMode)
      : existing.playbookExecutionMode;
  const stopOnMatch =
    typeof patch.stopOnMatch === "boolean" ? (patch.stopOnMatch ? 1 : 0) : existing.stopOnMatch ? 1 : 0;

  const nowIso = new Date().toISOString();
  db.prepare(`
    UPDATE soar_drift_routing_rules
    SET name = ?, description = ?, enabled = ?, priority = ?, min_severity = ?, drift_types_json = ?,
        ports_filter_json = ?, min_cvss = ?, host_pattern = ?, case_routing_mode = ?, target_case_id = ?,
        case_title_template = ?, case_assignee = ?, case_tags_json = ?, escalate_case_severity = ?,
        playbook_ids_json = ?, playbook_execution_mode = ?, stop_on_match = ?, updated_at = ?
    WHERE id = ?
  `).run(
    name,
    description,
    enabled,
    priority,
    minSeverity,
    JSON.stringify(driftTypes),
    JSON.stringify(portsFilter),
    minCvss,
    hostPattern,
    caseRoutingMode,
    targetCaseId,
    caseTitleTemplate,
    caseAssignee,
    JSON.stringify(caseTags),
    escalateCaseSeverity,
    JSON.stringify(playbookIds),
    playbookExecutionMode,
    stopOnMatch,
    nowIso,
    id
  );

  return { ok: true, rule: getDriftRoutingRuleById(id)! };
}

export function deleteDriftRoutingRule(id: string): boolean {
  const info = db.prepare("DELETE FROM soar_drift_routing_rules WHERE id = ?").run(id);
  return info.changes > 0;
}

// ReDoS-safe wildcard/substring host matcher (* matches any sequence without backtracking regex)
function matchesHostPatternSafe(host: string, pattern: string): boolean {
  const cleanPat = pattern.trim().toLowerCase();
  if (!cleanPat || cleanPat === "*") return true;
  const target = host.trim().toLowerCase();
  if (!cleanPat.includes("*")) {
    return target.includes(cleanPat);
  }
  const parts = cleanPat.split("*").filter((p) => p.length > 0);
  if (parts.length === 0) return true;
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (i === 0 && !cleanPat.startsWith("*")) {
      if (!target.startsWith(seg)) return false;
      pos = seg.length;
    } else {
      const idx = target.indexOf(seg, pos);
      if (idx === -1) return false;
      pos = idx + seg.length;
    }
  }
  if (!cleanPat.endsWith("*")) {
    const lastSeg = parts[parts.length - 1];
    if (!target.endsWith(lastSeg)) return false;
  }
  return true;
}

function extractDriftCategories(diff: DriftRoutingEvaluationInput["diff"]): DriftCategoryType[] {
  const cats: DriftCategoryType[] = [];
  if (diff.newOpenPorts.length > 0) cats.push("new_port");
  if (diff.newCves.length > 0) cats.push("new_cve");
  if (diff.newVulnerabilities.length > 0) cats.push("new_vuln");
  if (diff.tlsRegressions.length > 0) cats.push("tls_regression");
  if (diff.closedPorts.length > 0) cats.push("closed_port");
  return cats;
}

function interpolateTemplate(
  tpl: string,
  vars: { severity: string; host: string; ip: string; summary: string; title: string }
): string {
  return tpl
    .replace(/\{severity\}/gi, vars.severity)
    .replace(/\{host\}/gi, vars.host)
    .replace(/\{ip\}/gi, vars.ip || "N/A")
    .replace(/\{summary\}/gi, vars.summary.slice(0, 90))
    .replace(/\{title\}/gi, vars.title.slice(0, 90))
    .slice(0, 180);
}

function evaluateSingleRule(
  rule: DriftRoutingRuleRecord,
  drift: DriftRoutingEvaluationInput,
  playbookMap: Map<string, { id: string; name: string }>
): DriftRuleCheckTrace {
  const checks: Array<{ label: string; passed: boolean; actual: string }> = [];

  // 1. Severity floor
  const sevOk = SEV_RANK[drift.severity] >= SEV_RANK[rule.minSeverity];
  checks.push({
    label: `Severity >= ${rule.minSeverity}`,
    passed: sevOk,
    actual: drift.severity,
  });

  // 2. Drift types
  const presentCats = extractDriftCategories(drift.diff);
  if (rule.driftTypes.length > 0) {
    const catOk = rule.driftTypes.some((t) => presentCats.includes(t));
    checks.push({
      label: `Drift type in [${rule.driftTypes.join(", ")}]`,
      passed: catOk,
      actual: presentCats.length > 0 ? presentCats.join(", ") : "none",
    });
  }

  // 3. Specific TCP ports filter
  const newPorts = drift.diff.newOpenPorts.map((p) => p.port);
  if (rule.portsFilter.length > 0) {
    const matchedPorts = newPorts.filter((p) => rule.portsFilter.includes(p));
    const portOk = matchedPorts.length > 0;
    checks.push({
      label: `New open port in [${rule.portsFilter.slice(0, 8).join(", ")}${rule.portsFilter.length > 8 ? "..." : ""}]`,
      passed: portOk,
      actual: newPorts.length > 0 ? newPorts.join(", ") : "none",
    });
  }

  // 4. Min CVSS score (applies if configured; passes if any new CVE meets threshold OR if drift has new_port without CVEs when driftTypes includes new_port? No — strict: requires max CVSS >= minCvss if minCvss set!)
  if (rule.minCvss !== null) {
    const scores = drift.diff.newCves
      .map((c) => c.cvssScore)
      .filter((s): s is number => typeof s === "number" && Number.isFinite(s));
    const maxCvss = scores.length > 0 ? Math.max(...scores) : 0;
    const cvssOk = scores.length > 0 && maxCvss >= rule.minCvss;
    checks.push({
      label: `Max CVE CVSS >= ${rule.minCvss.toFixed(1)}`,
      passed: cvssOk,
      actual: scores.length > 0 ? maxCvss.toFixed(1) : "0 CVEs",
    });
  }

  // 5. Host wildcard pattern
  if (rule.hostPattern.trim()) {
    const hostOk =
      matchesHostPatternSafe(drift.targetHostname, rule.hostPattern) ||
      matchesHostPatternSafe(drift.targetLabel, rule.hostPattern);
    checks.push({
      label: `Host matches "${rule.hostPattern}"`,
      passed: hostOk,
      actual: drift.targetHostname,
    });
  }

  const matched = checks.every((c) => c.passed);
  const plannedPlaybooks = rule.playbookIds
    .map((pid) => playbookMap.get(pid))
    .filter((p): p is { id: string; name: string } => Boolean(p))
    .map((p) => ({
      id: p.id,
      name: p.name,
      executionMode: rule.playbookExecutionMode,
    }));

  const plannedCaseAction =
    rule.caseRoutingMode === "none"
      ? "Playbooks only (no SOC case)"
      : rule.caseRoutingMode === "specific_case"
      ? `Route into pinned active case (${rule.targetCaseId || "unset"})`
      : rule.caseRoutingMode === "always_create"
      ? `Open new ${drift.severity} SOC Case (${rule.caseAssignee})`
      : `Append to matching active SOC Case for ${drift.targetHostname}, or open new (${rule.caseAssignee})`;

  return {
    ruleId: rule.id,
    ruleName: rule.name,
    priority: rule.priority,
    enabled: rule.enabled,
    matched,
    checks,
    plannedCaseAction,
    plannedPlaybooks,
  };
}

function findMatchingActiveSocCase(drift: DriftRoutingEvaluationInput): SocCaseRecord | null {
  const activeCases = listSocCases({}).cases.filter(
    (c) => c.status === "open" || c.status === "investigating"
  );
  const hostLower = drift.targetHostname.toLowerCase();
  const ipLower = (drift.resolvedIp || "").toLowerCase();

  for (const c of activeCases) {
    const hostsMatch = c.affectedHosts.some((h) => h.toLowerCase() === hostLower);
    const ipMatch = ipLower ? c.sourceIps.some((ip) => ip.toLowerCase() === ipLower) : false;
    if (hostsMatch || ipMatch) return c;
  }
  return null;
}

function buildEvidenceBlock(drift: DriftRoutingEvaluationInput, ruleNames: string[]): string {
  const lines: string[] = [
    `Auto-Routed by SOAR Drift Rule Engine (${ruleNames.join(", ")})`,
    `Target Asset: ${drift.targetLabel} (${drift.targetValue})`,
    `Resolved IP: ${drift.resolvedIp || "N/A"} | MITRE ATT&CK: ${drift.mitreTactic}`,
  ];
  if (drift.diff.newOpenPorts.length > 0) {
    lines.push(
      `New Open Ports: ${drift.diff.newOpenPorts.map((p) => `TCP/${p.port} ${p.service} (${p.risk})`).join(", ")}`
    );
  }
  if (drift.diff.newCves.length > 0) {
    lines.push(
      `New CVEs: ${drift.diff.newCves
        .map((c) => `${c.cveId} [${c.severity}${c.cvssScore !== null ? ` CVSS ${c.cvssScore.toFixed(1)}` : ""}]`)
        .join(", ")}`
    );
  }
  if (drift.diff.newVulnerabilities.length > 0) {
    lines.push(
      `New Exposure Findings: ${drift.diff.newVulnerabilities.map((v) => `${v.title} (${v.severity})`).join("; ")}`
    );
  }
  if (drift.diff.tlsRegressions.length > 0) {
    lines.push(`TLS Regressions: ${drift.diff.tlsRegressions.join("; ")}`);
  }
  return lines.join("\n");
}

export async function evaluateAndRouteDriftEvent(
  drift: DriftRoutingEvaluationInput,
  options?: { dryRun?: boolean; actor?: string }
): Promise<DriftRoutingOutcome> {
  const dryRun = Boolean(options?.dryRun);
  const actor = String(options?.actor || "SOAR Drift Rule Engine").slice(0, 64);
  const rules = listDriftRoutingRules();
  const playbooks = listSoarPlaybooks();
  const playbookMap = new Map(playbooks.map((p) => [p.id, { id: p.id, name: p.name }]));

  const ruleTraces: DriftRuleCheckTrace[] = [];
  const matchedRules: DriftRoutingRuleRecord[] = [];

  for (const rule of rules) {
    const trace = evaluateSingleRule(rule, drift, playbookMap);
    ruleTraces.push(trace);
    if (rule.enabled && trace.matched) {
      matchedRules.push(rule);
      if (rule.stopOnMatch) break;
    }
  }

  if (matchedRules.length === 0) {
    return {
      matchedRuleCount: 0,
      matchedRules: [],
      routedCaseId: null,
      routedCaseNumber: null,
      caseAction: "skipped",
      triggeredPlaybooks: [],
      soarQueueIds: [],
      ruleTraces,
      runId: null,
    };
  }

  // Primary rule (highest priority / lowest priority number) governs SOC Case routing
  const primaryCaseRule = matchedRules.find((r) => r.caseRoutingMode !== "none") || null;

  // Collect deduplicated predefined playbooks across all matched rules (preserving highest-priority executionMode)
  const playbookPlan = new Map<string, PlaybookExecutionMode>();
  for (const r of matchedRules) {
    for (const pid of r.playbookIds) {
      if (!playbookPlan.has(pid) && playbookMap.has(pid)) {
        playbookPlan.set(pid, r.playbookExecutionMode);
      }
    }
  }

  if (dryRun) {
    let previewCaseId: string | null = null;
    let previewCaseNumber: string | null = null;
    let previewCaseAction: "created" | "appended" | "skipped" = "skipped";

    if (primaryCaseRule) {
      if (primaryCaseRule.caseRoutingMode === "specific_case" && primaryCaseRule.targetCaseId) {
        const pinned = getSocCaseById(primaryCaseRule.targetCaseId);
        if (pinned && pinned.status !== "closed") {
          previewCaseId = pinned.id;
          previewCaseNumber = pinned.caseNumber;
          previewCaseAction = "appended";
        } else {
          previewCaseAction = "created";
        }
      } else if (primaryCaseRule.caseRoutingMode === "append_or_create") {
        const activeMatch = findMatchingActiveSocCase(drift);
        if (activeMatch) {
          previewCaseId = activeMatch.id;
          previewCaseNumber = activeMatch.caseNumber;
          previewCaseAction = "appended";
        } else {
          previewCaseAction = "created";
        }
      } else if (primaryCaseRule.caseRoutingMode === "always_create") {
        previewCaseAction = "created";
      }
    }

    const previewPlaybooks: DriftRoutingTriggeredPlaybook[] = Array.from(playbookPlan.entries()).map(
      ([pid, mode]) => ({
        playbookId: pid,
        playbookName: playbookMap.get(pid)?.name || pid,
        queueId: null,
        status: `dry_run:${mode}`,
      })
    );

    return {
      matchedRuleCount: matchedRules.length,
      matchedRules: matchedRules.map((r) => ({ ruleId: r.id, ruleName: r.name, priority: r.priority })),
      routedCaseId: previewCaseId,
      routedCaseNumber: previewCaseNumber,
      caseAction: previewCaseAction,
      triggeredPlaybooks: previewPlaybooks,
      soarQueueIds: [],
      ruleTraces,
      runId: null,
    };
  }

  // LIVE ROUTING EXECUTION
  const nowIso = new Date().toISOString();
  const matchedRuleNames = matchedRules.map((r) => r.name);
  const evidenceText = buildEvidenceBlock(drift, matchedRuleNames);
  const mergedTags = Array.from(
    new Set([
      "attack-surface-drift",
      "soar-drift-routed",
      ...matchedRules.flatMap((r) => r.caseTags),
    ])
  ).slice(0, 20);

  let routedCaseId: string | null = null;
  let routedCaseNumber: string | null = null;
  let caseAction: "created" | "appended" | "skipped" = "skipped";

  if (primaryCaseRule) {
    let targetExistingCase: SocCaseRecord | null = null;

    if (primaryCaseRule.caseRoutingMode === "specific_case" && primaryCaseRule.targetCaseId) {
      const pinned = getSocCaseById(primaryCaseRule.targetCaseId);
      if (pinned && pinned.status !== "closed") {
        targetExistingCase = pinned;
      }
    } else if (primaryCaseRule.caseRoutingMode === "append_or_create") {
      targetExistingCase = findMatchingActiveSocCase(drift);
    }

    if (targetExistingCase) {
      const shouldEscalate =
        primaryCaseRule.escalateCaseSeverity &&
        SEV_RANK[drift.severity] > SEV_RANK[targetExistingCase.severity];
      const nextSeverity: SocCaseSeverity = shouldEscalate ? drift.severity : targetExistingCase.severity;

      updateSocCase(targetExistingCase.id, {
        severity: nextSeverity,
        sourceIps: Array.from(
          new Set([...targetExistingCase.sourceIps, ...(drift.resolvedIp ? [drift.resolvedIp] : [])])
        ),
        affectedHosts: Array.from(new Set([...targetExistingCase.affectedHosts, drift.targetHostname])),
        tags: Array.from(new Set([...targetExistingCase.tags, ...mergedTags])),
        updatedBy: actor,
      });

      addSocCaseNote(targetExistingCase.id, {
        author: actor,
        noteType: "evidence",
        content: `[Drift Alert ${drift.driftId}] ${drift.title}\n${evidenceText}${
          shouldEscalate ? `\nSeverity escalated to ${nextSeverity}.` : ""
        }`,
      });

      routedCaseId = targetExistingCase.id;
      routedCaseNumber = targetExistingCase.caseNumber;
      caseAction = "appended";
    } else {
      const caseTitle = interpolateTemplate(primaryCaseRule.caseTitleTemplate, {
        severity: drift.severity,
        host: drift.targetHostname,
        ip: drift.resolvedIp || "",
        summary: drift.summary,
        title: drift.title,
      });

      const created = createSocCase({
        title: caseTitle,
        description: `${drift.summary}\n\n${evidenceText}`,
        severity: drift.severity,
        assignee: primaryCaseRule.caseAssignee,
        mitreTactic: drift.mitreTactic,
        sourceType: "alert",
        sourceId: drift.driftId,
        sourceIps: drift.resolvedIp ? [drift.resolvedIp] : [],
        affectedHosts: [drift.targetHostname],
        tags: mergedTags,
        createdBy: actor,
        initialNote: `Automatically opened by SOAR Drift Routing Rule "${primaryCaseRule.name}".\n${evidenceText}`,
      });

      if (created.ok && created.caseRecord) {
        routedCaseId = created.caseRecord.id;
        routedCaseNumber = created.caseRecord.caseNumber;
        caseAction = "created";
      }
    }
  }

  // Trigger predefined playbooks configured on matched rules
  // Exclude duplicate create_case inside playbooks if the routing rule already routed into an active SOC Case
  const triggeredPlaybooks: DriftRoutingTriggeredPlaybook[] = [];
  const soarQueueIds: string[] = [];

  for (const [playbookId, execMode] of playbookPlan.entries()) {
    const queueItem = await triggerSpecificSoarPlaybookForEvent({
      playbookId,
      triggerType: "alert",
      severity: drift.severity,
      title: drift.title,
      summary: `${drift.summary}${routedCaseNumber ? ` [Linked Active Case: ${routedCaseNumber}]` : ""}`,
      targetIp: drift.resolvedIp,
      targetHost: drift.targetHostname,
      mitreTactic: drift.mitreTactic,
      executionMode: execMode,
      excludeActions: routedCaseId ? ["create_case"] : [],
      actor,
    });

    if (queueItem) {
      soarQueueIds.push(queueItem.id);
      triggeredPlaybooks.push({
        playbookId: queueItem.playbookId,
        playbookName: queueItem.playbookName,
        queueId: queueItem.id,
        status: queueItem.status,
      });
    }
  }

  // Increment hit counts on matched rules
  const updateHitStmt = db.prepare(
    "UPDATE soar_drift_routing_rules SET hit_count = hit_count + 1, last_matched_at = ? WHERE id = ?"
  );
  for (const r of matchedRules) {
    updateHitStmt.run(nowIso, r.id);
  }

  // Record routing run audit entry
  const runId = `drun-${crypto.randomBytes(6).toString("hex")}`;
  db.prepare(`
    INSERT INTO soar_drift_routing_runs (
      id, drift_id, drift_title, drift_severity, target_host, target_ip,
      matched_rules_json, routed_case_id, routed_case_number, case_action,
      triggered_playbooks_json, dry_run, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).run(
    runId,
    drift.driftId,
    drift.title.slice(0, 180),
    drift.severity,
    drift.targetHostname.slice(0, 120),
    drift.resolvedIp || null,
    JSON.stringify(matchedRules.map((r) => ({ ruleId: r.id, ruleName: r.name, priority: r.priority }))),
    routedCaseId,
    routedCaseNumber,
    caseAction,
    JSON.stringify(triggeredPlaybooks),
    nowIso
  );

  // Retain latest 100 routing runs
  db.prepare(`
    DELETE FROM soar_drift_routing_runs
    WHERE id NOT IN (SELECT id FROM soar_drift_routing_runs ORDER BY created_at DESC LIMIT 100)
  `).run();

  recordAuditEvent({
    actor,
    actorRole: "automation",
    action: "soar.drift_routing.routed",
    resource: routedCaseNumber || drift.targetHostname,
    details: {
      driftId: drift.driftId,
      matchedRules: matchedRuleNames,
      caseAction,
      routedCaseNumber,
      triggeredPlaybooks: triggeredPlaybooks.length,
    },
  });

  return {
    matchedRuleCount: matchedRules.length,
    matchedRules: matchedRules.map((r) => ({ ruleId: r.id, ruleName: r.name, priority: r.priority })),
    routedCaseId,
    routedCaseNumber,
    caseAction,
    triggeredPlaybooks,
    soarQueueIds,
    ruleTraces,
    runId,
  };
}
