import Database from "better-sqlite3";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import {
  listSocCases,
  listPendingSocApprovals,
  getSocAuthStatus,
  getSocWorkloadAndHandoffs,
  verifyAuditLogIntegrity,
  type SocCaseRecord,
  type SocCaseApproval,
  type AuditChainVerificationResult,
} from "./socGovernanceService.server.ts";
import {
  getSyslogCollectorStatus,
  querySyslogEvents,
  querySyslogCorrelations,
} from "./syslogSiemService.server.ts";
import {
  listDriftRoutingRules,
  listDriftRoutingRuns,
} from "./soarDriftRoutingService.server.ts";
import {
  listSoarPlaybooks,
  listEdlEntries,
} from "./soarDefenseService.server.ts";
import {
  listMonitoredTargets,
  type MonitoredTargetRecord,
} from "./secmonTargetsService.server.ts";
import {
  listDriftEvents,
  listTargetBaselines,
  type AttackSurfaceDriftEvent,
} from "./secmonDriftService.server.ts";
import { listIocRecords } from "./iocDatabaseService.server.ts";

// ============================================================
// TYPES
// ============================================================

export type ComplianceFrameworkId = "SOC2" | "ISO27001" | "NIST_CSF" | "PCI_DSS";
export type ControlStatus = "pass" | "warn" | "fail";
export type AssetCriticalityTier = "Tier-0" | "Tier-1" | "Tier-2" | "Tier-3";
export type AssetRiskLevel = "Critical" | "High" | "Medium" | "Low";
export type BriefingCadence = "daily" | "weekly" | "monthly";

export interface ComplianceControlEvaluation {
  id: string;
  framework: ComplianceFrameworkId;
  frameworkName: string;
  code: string;
  title: string;
  category: string;
  description: string;
  autoStatus: ControlStatus;
  effectiveStatus: ControlStatus;
  statusOverride: ControlStatus | null;
  score: number;
  liveMetricLabel: string;
  liveEvidenceSummary: string;
  remediationAction: string;
  pivotTab: string;
  owner: string;
  evidenceNote: string;
  lastReviewedBy: string | null;
  lastReviewedAt: string | null;
  linkedCaseId: string | null;
}

export interface ComplianceFrameworkSummary {
  id: ComplianceFrameworkId;
  name: string;
  edition: string;
  scorePct: number;
  totalControls: number;
  passCount: number;
  warnCount: number;
  failCount: number;
}

export interface CompliancePostureSnapshot {
  evaluatedAt: string;
  overallScorePct: number;
  readinessGrade: "Audit Ready" | "Conditional" | "At Risk";
  totalControls: number;
  passCount: number;
  warnCount: number;
  failCount: number;
  frameworks: ComplianceFrameworkSummary[];
  controls: ComplianceControlEvaluation[];
  telemetrySummary: {
    activeCases: number;
    breachedSlaCount: number;
    pendingApprovalsCount: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    collectorHealthy: boolean;
    openSiemAlerts: number;
    activePlaybooks: number;
    activeDriftRules: number;
    monitoredTargets: number;
    pinnedBaselines: number;
    openDriftEvents: number;
    iocCount: number;
    auditChainValid: boolean;
    auditChainCount: number;
  };
}

export interface UnifiedAssetRiskProfile {
  assetKey: string;
  displayName: string;
  assetType: "host" | "ip" | "domain" | "service" | "cidr";
  criticalityTier: AssetCriticalityTier;
  businessOwner: string;
  department: string;
  environment: string;
  notes: string;
  riskScore: number;
  riskLevel: AssetRiskLevel;
  sources: string[];
  signals: {
    openSocCases: number;
    criticalSocCases: number;
    breachedSlaCases: number;
    openDriftEvents: number;
    criticalDriftEvents: number;
    vulnFindings: number;
    cveFindings: number;
    openPortsCount: number;
    highSeveritySiemEvents: number;
    iocHits: number;
    baselinePinned: boolean;
  };
  linkedCaseIds: string[];
  monitoredTargetId: string | null;
  lastSeenAt: string;
  updatedAt: string | null;
}

export interface GlobalAlertItem {
  id: string;
  category: "sla_breach" | "approval" | "drift" | "compliance" | "audit_integrity";
  severity: "Critical" | "High" | "Medium";
  title: string;
  detail: string;
  createdAt: string;
  acknowledged: boolean;
  acknowledgedBy: string | null;
  acknowledgedAt: string | null;
  pivotTab: string;
  pivotTarget?: string;
  meta?: {
    caseId?: string;
    caseNumber?: string;
    approvalId?: string;
    actionType?: "close_critical" | "escalate_critical";
    requestedBy?: string;
    controlId?: string;
    driftId?: string;
  };
}

export interface GlobalAlertFeedResponse {
  generatedAt: string;
  unreadCount: number;
  criticalUnreadCount: number;
  countsByCategory: {
    sla_breach: number;
    approval: number;
    drift: number;
    compliance: number;
    audit_integrity: number;
  };
  alerts: GlobalAlertItem[];
}

export interface ExecutiveBriefingSchedule {
  id: string;
  name: string;
  cadence: BriefingCadence;
  cronExpression: string;
  timezone: string;
  audience: string;
  recipients: string[];
  sections: string[];
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  createdAt: string;
}

export interface ComplianceEvidenceLink {
  id: string;
  controlId: string;
  evidenceType: "cmdb_asset" | "bas_run" | "docker_cis" | "scan_job" | "audit_hash" | "document";
  title: string;
  referenceId: string;
  summary: string;
  linkedBy: string;
  createdAt: string;
}

export interface ExecutiveBriefingRecord {
  id: string;
  scheduleId: string | null;
  title: string;
  cadence: BriefingCadence | "ad_hoc";
  audience: string;
  generatedBy: string;
  generatedAt: string;
  overallComplianceScore: number;
  avgAssetRiskScore: number;
  slaBreachedCount: number;
  openCriticalCases: number;
  auditChainValid: boolean;
  signatureSha256: string;
  payload: Record<string, unknown>;
}

// ============================================================
// SQLITE INITIALIZATION
// ============================================================

const DATA_DIR = path.join(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "compliance-risk.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS compliance_control_attestations (
    control_id TEXT PRIMARY KEY,
    status_override TEXT,
    owner TEXT NOT NULL DEFAULT 'Security Governance',
    evidence_note TEXT NOT NULL DEFAULT '',
    last_reviewed_by TEXT,
    last_reviewed_at TEXT,
    linked_case_id TEXT
  );

  CREATE TABLE IF NOT EXISTS corporate_asset_metadata (
    asset_key TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'host',
    criticality_tier TEXT NOT NULL DEFAULT 'Tier-2',
    business_owner TEXT NOT NULL DEFAULT 'Infrastructure Ops',
    department TEXT NOT NULL DEFAULT 'Engineering',
    environment TEXT NOT NULL DEFAULT 'Production',
    notes TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS executive_briefing_schedules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    cadence TEXT NOT NULL,
    cron_expression TEXT NOT NULL DEFAULT '0 8 * * 1',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    audience TEXT NOT NULL,
    recipients_json TEXT NOT NULL DEFAULT '[]',
    sections_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS compliance_evidence_links (
    id TEXT PRIMARY KEY,
    control_id TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    title TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    linked_by TEXT NOT NULL DEFAULT 'Compliance Officer',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS executive_briefing_history (
    id TEXT PRIMARY KEY,
    schedule_id TEXT,
    title TEXT NOT NULL,
    cadence TEXT NOT NULL,
    audience TEXT NOT NULL DEFAULT 'Executive Leadership',
    generated_by TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    overall_compliance_score INTEGER NOT NULL DEFAULT 0,
    avg_asset_risk_score INTEGER NOT NULL DEFAULT 0,
    sla_breached_count INTEGER NOT NULL DEFAULT 0,
    open_critical_cases INTEGER NOT NULL DEFAULT 0,
    audit_chain_valid INTEGER NOT NULL DEFAULT 1,
    signature_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_briefing_history_gen ON executive_briefing_history(generated_at DESC);

  CREATE TABLE IF NOT EXISTS global_alert_acknowledgments (
    alert_id TEXT PRIMARY KEY,
    acknowledged_by TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL
  );
`);

function computeNextRunIso(cadence: BriefingCadence, fromDate = new Date()): string {
  const next = new Date(fromDate.getTime());
  if (cadence === "daily") {
    next.setUTCDate(next.getUTCDate() + 1);
    next.setUTCHours(7, 0, 0, 0);
  } else if (cadence === "weekly") {
    next.setUTCDate(next.getUTCDate() + 7);
    next.setUTCHours(8, 0, 0, 0);
  } else {
    next.setUTCMonth(next.getUTCMonth() + 1, 1);
    next.setUTCHours(8, 0, 0, 0);
  }
  return next.toISOString();
}

// Seed 3 corporate briefing schedules if empty
(() => {
  const row = db
    .prepare("SELECT COUNT(*) as c FROM executive_briefing_schedules")
    .get() as { c: number };
  if (row.c === 0) {
    const nowIso = new Date().toISOString();
    const defaults: Array<{
      id: string;
      name: string;
      cadence: BriefingCadence;
      audience: string;
      recipients: string[];
      sections: string[];
    }> = [
      {
        id: "sched-daily-soc",
        name: "Daily SOC Operations & SLA Pulse",
        cadence: "daily",
        audience: "SOC Management & Shift Leads",
        recipients: ["soc-leads@enterprise.local", "ir-duty@enterprise.local"],
        sections: ["sla_timers", "active_cases", "siem_alerts", "drift_exposure"],
      },
      {
        id: "sched-weekly-ciso",
        name: "Weekly CISO Risk & Exposure Briefing",
        cadence: "weekly",
        audience: "CISO & Security Architecture",
        recipients: ["ciso@enterprise.local", "sec-arch@enterprise.local"],
        sections: ["compliance_posture", "asset_risk", "sla_timers", "soar_automation", "audit_chain"],
      },
      {
        id: "sched-monthly-board",
        name: "Monthly Board Audit & Compliance Packet",
        cadence: "monthly",
        audience: "Audit Committee & Executive Board",
        recipients: ["audit-committee@enterprise.local", "compliance@enterprise.local"],
        sections: ["compliance_posture", "asset_risk", "sla_timers", "audit_chain", "handoffs"],
      },
    ];
    const insert = db.prepare(
      `INSERT INTO executive_briefing_schedules (
        id, name, cadence, audience, recipients_json, sections_json, enabled, last_run_at, next_run_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)`
    );
    for (const s of defaults) {
      insert.run(
        s.id,
        s.name,
        s.cadence,
        s.audience,
        JSON.stringify(s.recipients),
        JSON.stringify(s.sections),
        computeNextRunIso(s.cadence),
        nowIso
      );
    }
  }
})();

// ============================================================
// 1. LIVE COMPLIANCE POSTURE ENGINE
// ============================================================

const FRAMEWORK_META: Record<ComplianceFrameworkId, { name: string; edition: string }> = {
  SOC2: { name: "SOC 2 Type II", edition: "AICPA Trust Services Criteria" },
  ISO27001: { name: "ISO/IEC 27001", edition: "2022 Annex A Controls" },
  NIST_CSF: { name: "NIST CSF", edition: "Version 2.0 Core" },
  PCI_DSS: { name: "PCI-DSS", edition: "Version 4.0 Security Standard" },
};

function statusToScore(status: ControlStatus): number {
  if (status === "pass") return 100;
  if (status === "warn") return 60;
  return 15;
}

export function evaluateCompliancePosture(): CompliancePostureSnapshot {
  const evaluatedAt = new Date().toISOString();

  // Pull real live telemetry from every core subsystem
  const socData = listSocCases();
  const cases = socData.cases;
  const activeCases = cases.filter((c) => c.status !== "closed");
  const authStatus = getSocAuthStatus();
  const workload = getSocWorkloadAndHandoffs();
  const pendingApprovals = listPendingSocApprovals();
  const auditVerification: AuditChainVerificationResult = verifyAuditLogIntegrity();

  const siemStatus = getSyslogCollectorStatus();
  const siemCorrelations = querySyslogCorrelations({ limit: 50 });
  const driftRules = listDriftRoutingRules();
  const driftRuns = listDriftRoutingRuns(50);
  const playbooks = listSoarPlaybooks();
  const edlEntries = listEdlEntries(false);
  const monitoredTargets = listMonitoredTargets();
  const baselines = listTargetBaselines();
  const driftData = listDriftEvents({ limit: 150 });
  const iocList = listIocRecords();

  const enabledPlaybooks = playbooks.filter((p) => p.enabled).length;
  const enabledDriftRules = driftRules.filter((r) => r.enabled).length;
  const activeTargets = monitoredTargets.filter((t) => t.enabled).length;
  const collectorHealthy = Boolean(siemStatus.udpRunning || siemStatus.tcpRunning);
  const casesWithChecklist = activeCases.filter(
    (c) => (c.checklistProgress?.total || 0) > 0
  ).length;
  const casesWithEvidence = cases.filter((c) => (c.evidenceCount || 0) > 0).length;
  const breachedSlaCount = Number(socData.stats.slaBreachedCount || 0);
  const atRiskSlaCount = Number(socData.stats.slaAtRiskCount || 0);
  const criticalOpenDrift = driftData.counts.criticalOpen;
  const openDriftCount = driftData.counts.open;

  // Load saved attestations
  const attRows = db
    .prepare(
      `SELECT control_id, status_override, owner, evidence_note, last_reviewed_by, last_reviewed_at, linked_case_id
       FROM compliance_control_attestations`
    )
    .all() as Array<{
    control_id: string;
    status_override: string | null;
    owner: string;
    evidence_note: string;
    last_reviewed_by: string | null;
    last_reviewed_at: string | null;
    linked_case_id: string | null;
  }>;
  const attMap = new Map(attRows.map((r) => [r.control_id, r]));

  interface RawControlSpec {
    id: string;
    framework: ComplianceFrameworkId;
    code: string;
    title: string;
    category: string;
    description: string;
    autoStatus: ControlStatus;
    liveMetricLabel: string;
    liveEvidenceSummary: string;
    remediationAction: string;
    pivotTab: string;
    defaultOwner: string;
  }

  const rawControls: RawControlSpec[] = [
    // SOC 2 Type II
    {
      id: "soc2-cc6-1",
      framework: "SOC2",
      code: "CC6.1",
      title: "Logical Access & Operator RBAC Enforcement",
      category: "Access Governance",
      description: "Require authenticated operator roles (Admin/Analyst/Viewer) for privileged SOC & SOAR changes.",
      autoStatus: authStatus.initialized && authStatus.protectionEnabled
        ? "pass"
        : authStatus.initialized
        ? "warn"
        : "fail",
      liveMetricLabel: authStatus.protectionEnabled
        ? `${authStatus.usersCount} RBAC operator(s) · Enforced`
        : authStatus.initialized
        ? `${authStatus.usersCount} operator(s) · Open Mode`
        : "Admin Not Initialized",
      liveEvidenceSummary: authStatus.protectionEnabled
        ? "SOC RBAC protection is initialized and enforcing operator session authentication."
        : "Initialize an Admin account and enable RBAC protection in SOC Cases & Governance.",
      remediationAction: "Initialize SOC Admin and enforce RBAC sessions for write routes.",
      pivotTab: "soccases",
      defaultOwner: "IAM & Security Governance",
    },
    {
      id: "soc2-cc7-1",
      framework: "SOC2",
      code: "CC7.1",
      title: "Continuous Infrastructure & Attack Surface Monitoring",
      category: "System Operations",
      description: "Continuously probe production endpoints for exposed ports, TLS issues, and drift against baselines.",
      autoStatus: activeTargets > 0 && baselines.length > 0
        ? "pass"
        : activeTargets > 0
        ? "warn"
        : "warn",
      liveMetricLabel: `${activeTargets} active target(s) · ${baselines.length} baseline(s)`,
      liveEvidenceSummary:
        activeTargets > 0
          ? `${activeTargets} monitored target(s) tracked in Security Monitoring with ${baselines.length} pinned baseline(s).`
          : "No active monitoring targets configured yet. Register production targets in Security Monitoring.",
      remediationAction: "Add production assets to Security Monitoring and pin known-good port baselines.",
      pivotTab: "secmon",
      defaultOwner: "NetSec Operations",
    },
    {
      id: "soc2-cc7-2",
      framework: "SOC2",
      code: "CC7.2",
      title: "SIEM Telemetry Ingestion & Multi-Stage Correlation",
      category: "Threat Detection",
      description: "Maintain active syslog collection and automated correlation of anomalous security signals.",
      autoStatus: collectorHealthy
        ? siemStatus.openAlertsCount > 15
          ? "warn"
          : "pass"
        : "warn",
      liveMetricLabel: `${collectorHealthy ? "Collector Live" : "Standby"} · ${siemStatus.openAlertsCount} open alerts`,
      liveEvidenceSummary: `SIEM collector reports ${siemStatus.totalStoredEvents || 0} ingested event(s), ${siemStatus.openAlertsCount} open alert(s), and ${siemCorrelations.counts.total} correlation chain(s).`,
      remediationAction: "Verify UDP/TCP syslog collectors are active and triage open SIEM alerts.",
      pivotTab: "syslogsiem",
      defaultOwner: "SIEM Engineering",
    },
    {
      id: "soc2-cc7-3",
      framework: "SOC2",
      code: "CC7.3",
      title: "Incident Response SLA Adherence (MTTD & MTTR)",
      category: "Incident Management",
      description: "Acknowledge Critical incidents within 15m (MTTD) and contain/resolve within 4h (MTTR).",
      autoStatus: breachedSlaCount > 0 ? "fail" : atRiskSlaCount > 0 ? "warn" : "pass",
      liveMetricLabel: `${breachedSlaCount} breached · ${atRiskSlaCount} at risk · ${workload.slaOverview.complianceRatePct}% met`,
      liveEvidenceSummary: `SLA compliance rate is ${workload.slaOverview.complianceRatePct}% across ${cases.length} tracked case(s) with ${breachedSlaCount} active breach(es).`,
      remediationAction: "Acknowledge overdue incidents and escalate breached SLA timers immediately.",
      pivotTab: "soccases",
      defaultOwner: "SOC Duty Manager",
    },
    {
      id: "soc2-cc7-4",
      framework: "SOC2",
      code: "CC7.4",
      title: "Cryptographic Evidence Locker & Hash-Chained Audit Log",
      category: "Forensic Integrity",
      description: "Preserve SHA-256 forensic artifacts and maintain an unbroken hash-chained operator audit log.",
      autoStatus: !auditVerification.valid
        ? "fail"
        : auditVerification.totalChecked > 0
        ? "pass"
        : "warn",
      liveMetricLabel: auditVerification.valid
        ? `Chain Verified (${auditVerification.totalChecked} links)`
        : `${auditVerification.brokenCount} Chain Break(s)`,
      liveEvidenceSummary: `SHA-256 audit chain verified across ${auditVerification.totalChecked} operator event(s); ${casesWithEvidence} incident case(s) have hashed evidence artifacts.`,
      remediationAction: "Run cryptographic audit verification and attach SHA-256 evidence artifacts to active cases.",
      pivotTab: "compliance",
      defaultOwner: "Forensics & Compliance",
    },

    // ISO/IEC 27001:2022
    {
      id: "iso-a5-24",
      framework: "ISO27001",
      code: "A.5.24",
      title: "Incident Management Planning & NIST Response Checklists",
      category: "Organizational Controls",
      description: "Ensure every active security incident follows standardized NIST IR checklist phases.",
      autoStatus: activeCases.length === 0 || casesWithChecklist === activeCases.length
        ? "pass"
        : "warn",
      liveMetricLabel: `${casesWithChecklist}/${activeCases.length} active cases with checklists`,
      liveEvidenceSummary: `${casesWithChecklist} of ${activeCases.length} active SOC case(s) maintain structured Identification/Containment/Eradication/Recovery steps.`,
      remediationAction: "Attach NIST IR checklist tasks to every open incident case.",
      pivotTab: "soccases",
      defaultOwner: "Incident Response Lead",
    },
    {
      id: "iso-a5-25",
      framework: "ISO27001",
      code: "A.5.25",
      title: "Threat Intelligence & Curated IOC Repository",
      category: "Threat Intelligence",
      description: "Maintain live Indicator of Compromise (IOC) enrichment and automated active firewall blocklists.",
      autoStatus: iocList.length > 0 || edlEntries.length > 0 ? "pass" : "warn",
      liveMetricLabel: `${iocList.length} IOCs · ${edlEntries.length} active EDL blocks`,
      liveEvidenceSummary: `IOC database holds ${iocList.length} curated indicator(s) alongside ${edlEntries.length} active External Dynamic List firewall block entries.`,
      remediationAction: "Sync official threat feeds or enrich high-risk indicators in the IOC Database.",
      pivotTab: "iocdb",
      defaultOwner: "Threat Intelligence",
    },
    {
      id: "iso-a8-15",
      framework: "ISO27001",
      code: "A.8.15",
      title: "Tamper-Evident Security Logging & Change Attribution",
      category: "Technological Controls",
      description: "Record operator identity, role, source IP, and SHA-256 hash chain for all security mutations.",
      autoStatus: !auditVerification.valid ? "fail" : "pass",
      liveMetricLabel: auditVerification.valid
        ? `Head ${auditVerification.headHash.slice(0, 10)}…`
        : "Integrity Alert",
      liveEvidenceSummary: auditVerification.valid
        ? `All ${auditVerification.totalChecked} immutable audit entries passed sequential SHA-256 hash-chain verification.`
        : `Detected ${auditVerification.brokenCount} hash-chain anomaly(ies) requiring immediate forensic review.`,
      remediationAction: "Inspect broken audit chain links and export signed forensic snapshots.",
      pivotTab: "compliance",
      defaultOwner: "Security Operations",
    },
    {
      id: "iso-a8-16",
      framework: "ISO27001",
      code: "A.8.16",
      title: "Continuous Network & Attack Surface Drift Detection",
      category: "Monitoring Activities",
      description: "Detect unauthorized service/port drift and remediate critical exposure events promptly.",
      autoStatus: criticalOpenDrift > 0 ? "fail" : openDriftCount > 3 ? "warn" : "pass",
      liveMetricLabel: `${openDriftCount} open drift · ${criticalOpenDrift} critical`,
      liveEvidenceSummary: `Attack surface drift monitor tracks ${driftData.counts.total} total drift event(s), with ${openDriftCount} currently open (${criticalOpenDrift} Critical).`,
      remediationAction: "Review open Critical/High attack surface drift events and promote or baseline them.",
      pivotTab: "secmon",
      defaultOwner: "Infrastructure Security",
    },

    // NIST CSF 2.0
    {
      id: "nist-gv-oc",
      framework: "NIST_CSF",
      code: "GV.OC",
      title: "Dual-Control Approval Gates for Critical Incidents",
      category: "Govern",
      description: "Enforce secondary leadership sign-off before closing or escalating Critical severity incidents.",
      autoStatus: pendingApprovals.length > 2 ? "warn" : "pass",
      liveMetricLabel: `${pendingApprovals.length} pending approval gate(s)`,
      liveEvidenceSummary:
        pendingApprovals.length > 0
          ? `${pendingApprovals.length} Critical governance approval request(s) awaiting review in SOC Governance.`
          : "Dual-control approval gates are enforced with zero overdue sign-off bottlenecks.",
      remediationAction: "Review and decide pending Critical closure/escalation approval gates.",
      pivotTab: "soccases",
      defaultOwner: "SOC Governance Board",
    },
    {
      id: "nist-id-am",
      framework: "NIST_CSF",
      code: "ID.AM",
      title: "Enterprise Asset Inventory & Baseline Configuration",
      category: "Identify",
      description: "Catalog monitored network assets with assigned criticality tiers, owners, and baselines.",
      autoStatus: monitoredTargets.length > 0 && baselines.length > 0 ? "pass" : "warn",
      liveMetricLabel: `${monitoredTargets.length} targets · ${baselines.length} baselines`,
      liveEvidenceSummary: `${monitoredTargets.length} external/internal asset(s) discovered and ${baselines.length} baseline configuration snapshot(s) pinned.`,
      remediationAction: "Assign business owners and criticality tiers in the Unified Asset Risk tab.",
      pivotTab: "compliance",
      defaultOwner: "Asset Management",
    },
    {
      id: "nist-de-cm",
      framework: "NIST_CSF",
      code: "DE.CM",
      title: "Automated SOAR Drift Ingestion & Case Routing",
      category: "Detect",
      description: "Automatically evaluate drift telemetry against routing rules to open SOC cases with playbooks.",
      autoStatus: enabledDriftRules > 0 ? "pass" : "fail",
      liveMetricLabel: `${enabledDriftRules} active rule(s) · ${driftRuns.length} routed run(s)`,
      liveEvidenceSummary: `${enabledDriftRules} enabled SOAR drift routing rule(s) have executed ${driftRuns.length} automated case routing run(s).`,
      remediationAction: "Enable at least one high-severity drift routing rule in SOAR & Defense Hub.",
      pivotTab: "soarhub",
      defaultOwner: "SOAR Engineering",
    },
    {
      id: "nist-rs-an",
      framework: "NIST_CSF",
      code: "RS.AN",
      title: "Automated Containment Playbooks & Active Defense",
      category: "Respond",
      description: "Maintain tested SOAR response playbooks capable of automated IP containment and alerting.",
      autoStatus: enabledPlaybooks > 0 ? "pass" : "fail",
      liveMetricLabel: `${enabledPlaybooks}/${playbooks.length} playbooks enabled`,
      liveEvidenceSummary: `${enabledPlaybooks} active SOAR playbook(s) are armed for automated or human-in-the-loop containment.`,
      remediationAction: "Enable and test automated containment playbooks in SOAR & Defense Hub.",
      pivotTab: "soarhub",
      defaultOwner: "Cyber Defense Automation",
    },
    {
      id: "nist-rc-rp",
      framework: "NIST_CSF",
      code: "RC.RP",
      title: "Shift Continuity Handoffs & Executive Reporting",
      category: "Recover",
      description: "Document formal SOC shift handoffs and produce signed executive audit packages.",
      autoStatus: workload.handoffs.length > 0 ? "pass" : "warn",
      liveMetricLabel: `${workload.handoffs.length} shift handoff(s) logged`,
      liveEvidenceSummary: `${workload.handoffs.length} structured SOC shift handoff log(s) recorded for operational continuity.`,
      remediationAction: "Record a shift handoff summary at the end of each SOC rotation.",
      pivotTab: "soccases",
      defaultOwner: "SOC Shift Leads",
    },

    // PCI-DSS 4.0
    {
      id: "pci-10-2",
      framework: "PCI_DSS",
      code: "Req 10.2",
      title: "Cryptographic Audit Log Integrity & Non-Repudiation",
      category: "Log & Monitor",
      description: "Protect audit logs against unauthorized modification using cryptographic hash chaining.",
      autoStatus: auditVerification.valid ? "pass" : "fail",
      liveMetricLabel: auditVerification.valid
        ? `SHA-256 Valid · ${auditVerification.totalChecked} records`
        : `${auditVerification.brokenCount} tampered link(s)`,
      liveEvidenceSummary: auditVerification.valid
        ? `Continuous SHA-256 hash chain verified with zero tamper anomalies across ${auditVerification.totalChecked} entries.`
        : "Audit trail integrity check failed; investigate modified log rows immediately.",
      remediationAction: "Verify cryptographic chain integrity and preserve forensic snapshot.",
      pivotTab: "compliance",
      defaultOwner: "Compliance Engineering",
    },
    {
      id: "pci-11-5",
      framework: "PCI_DSS",
      code: "Req 11.5",
      title: "Unauthorized Network Change & Drift Containment",
      category: "Security Testing",
      description: "Detect unauthorized exposed services and route critical drift findings into incident response.",
      autoStatus:
        criticalOpenDrift > 0
          ? "fail"
          : enabledDriftRules > 0
          ? "pass"
          : "warn",
      liveMetricLabel: `${criticalOpenDrift} critical drift · ${enabledDriftRules} auto-rules`,
      liveEvidenceSummary: `${enabledDriftRules} automated routing rule(s) active; ${criticalOpenDrift} unresolved Critical drift event(s) currently require containment.`,
      remediationAction: "Contain open Critical drift exposures and route them through SOAR playbooks.",
      pivotTab: "soarhub",
      defaultOwner: "Network Defense",
    },
  ];

  const controls: ComplianceControlEvaluation[] = rawControls.map((spec) => {
    const att = attMap.get(spec.id);
    const override =
      att?.status_override === "pass" ||
      att?.status_override === "warn" ||
      att?.status_override === "fail"
        ? (att.status_override as ControlStatus)
        : null;
    const effectiveStatus = override || spec.autoStatus;
    return {
      id: spec.id,
      framework: spec.framework,
      frameworkName: FRAMEWORK_META[spec.framework].name,
      code: spec.code,
      title: spec.title,
      category: spec.category,
      description: spec.description,
      autoStatus: spec.autoStatus,
      effectiveStatus,
      statusOverride: override,
      score: statusToScore(effectiveStatus),
      liveMetricLabel: spec.liveMetricLabel,
      liveEvidenceSummary: spec.liveEvidenceSummary,
      remediationAction: spec.remediationAction,
      pivotTab: spec.pivotTab,
      owner: att?.owner || spec.defaultOwner,
      evidenceNote: att?.evidence_note || "",
      lastReviewedBy: att?.last_reviewed_by || null,
      lastReviewedAt: att?.last_reviewed_at || null,
      linkedCaseId: att?.linked_case_id || null,
    };
  });

  const frameworkIds: ComplianceFrameworkId[] = ["SOC2", "ISO27001", "NIST_CSF", "PCI_DSS"];
  const frameworks: ComplianceFrameworkSummary[] = frameworkIds.map((fwId) => {
    const fwControls = controls.filter((c) => c.framework === fwId);
    const passCount = fwControls.filter((c) => c.effectiveStatus === "pass").length;
    const warnCount = fwControls.filter((c) => c.effectiveStatus === "warn").length;
    const failCount = fwControls.filter((c) => c.effectiveStatus === "fail").length;
    const scorePct =
      fwControls.length > 0
        ? Math.round(fwControls.reduce((acc, c) => acc + c.score, 0) / fwControls.length)
        : 100;
    return {
      id: fwId,
      name: FRAMEWORK_META[fwId].name,
      edition: FRAMEWORK_META[fwId].edition,
      scorePct,
      totalControls: fwControls.length,
      passCount,
      warnCount,
      failCount,
    };
  });

  const passCount = controls.filter((c) => c.effectiveStatus === "pass").length;
  const warnCount = controls.filter((c) => c.effectiveStatus === "warn").length;
  const failCount = controls.filter((c) => c.effectiveStatus === "fail").length;
  const overallScorePct =
    controls.length > 0
      ? Math.round(controls.reduce((acc, c) => acc + c.score, 0) / controls.length)
      : 100;

  const readinessGrade: CompliancePostureSnapshot["readinessGrade"] =
    overallScorePct >= 82 && failCount === 0
      ? "Audit Ready"
      : overallScorePct >= 65
      ? "Conditional"
      : "At Risk";

  return {
    evaluatedAt,
    overallScorePct,
    readinessGrade,
    totalControls: controls.length,
    passCount,
    warnCount,
    failCount,
    frameworks,
    controls,
    telemetrySummary: {
      activeCases: activeCases.length,
      breachedSlaCount,
      pendingApprovalsCount: pendingApprovals.length,
      avgMttdMinutes: socData.stats.avgMttdMinutes,
      avgMttrMinutes: socData.stats.avgMttrMinutes,
      collectorHealthy,
      openSiemAlerts: siemStatus.openAlertsCount,
      activePlaybooks: enabledPlaybooks,
      activeDriftRules: enabledDriftRules,
      monitoredTargets: monitoredTargets.length,
      pinnedBaselines: baselines.length,
      openDriftEvents: openDriftCount,
      iocCount: iocList.length,
      auditChainValid: auditVerification.valid,
      auditChainCount: auditVerification.totalChecked,
    },
  };
}

export function attestComplianceControl(
  controlId: string,
  input: {
    statusOverride?: ControlStatus | "auto" | null;
    owner?: string;
    evidenceNote?: string;
    reviewedBy: string;
    linkedCaseId?: string | null;
  }
): CompliancePostureSnapshot {
  const existing = db
    .prepare("SELECT * FROM compliance_control_attestations WHERE control_id = ?")
    .get(controlId) as any;

  const nextOverride =
    input.statusOverride === "auto" || input.statusOverride === null
      ? null
      : input.statusOverride === "pass" ||
        input.statusOverride === "warn" ||
        input.statusOverride === "fail"
      ? input.statusOverride
      : existing?.status_override ?? null;

  const owner =
    input.owner !== undefined
      ? String(input.owner).trim().slice(0, 80) || "Security Governance"
      : existing?.owner || "Security Governance";
  const evidenceNote =
    input.evidenceNote !== undefined
      ? String(input.evidenceNote).trim().slice(0, 1200)
      : existing?.evidence_note || "";
  const linkedCaseId =
    input.linkedCaseId !== undefined ? input.linkedCaseId : existing?.linked_case_id || null;
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO compliance_control_attestations (
      control_id, status_override, owner, evidence_note, last_reviewed_by, last_reviewed_at, linked_case_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(control_id) DO UPDATE SET
      status_override = excluded.status_override,
      owner = excluded.owner,
      evidence_note = excluded.evidence_note,
      last_reviewed_by = excluded.last_reviewed_by,
      last_reviewed_at = excluded.last_reviewed_at,
      linked_case_id = excluded.linked_case_id`
  ).run(
    controlId,
    nextOverride,
    owner,
    evidenceNote,
    String(input.reviewedBy || "Compliance Officer").slice(0, 64),
    nowIso,
    linkedCaseId
  );

  return evaluateCompliancePosture();
}

// ============================================================
// 2. UNIFIED CORPORATE ASSET RISK ENGINE
// ============================================================

function normalizeAssetKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
}

function inferAssetType(key: string): UnifiedAssetRiskProfile["assetType"] {
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(key)) return "cidr";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(key)) return "ip";
  if (key.includes(".")) return "domain";
  return "host";
}

function tierMultiplier(tier: AssetCriticalityTier): number {
  if (tier === "Tier-0") return 1.25;
  if (tier === "Tier-1") return 1.12;
  if (tier === "Tier-2") return 1.0;
  return 0.85;
}

export function listUnifiedAssetRiskProfiles(): {
  profiles: UnifiedAssetRiskProfile[];
  summary: {
    totalAssets: number;
    criticalRiskCount: number;
    highRiskCount: number;
    mediumRiskCount: number;
    lowRiskCount: number;
    avgRiskScore: number;
    tier0Count: number;
  };
} {
  const monitoredTargets: MonitoredTargetRecord[] = listMonitoredTargets();
  const baselines = listTargetBaselines();
  const baselineTargetIds = new Set(baselines.map((b) => b.targetId));
  const driftEvents: AttackSurfaceDriftEvent[] = listDriftEvents({ limit: 200 }).events;
  const socCases: SocCaseRecord[] = listSocCases().cases;
  const syslogEvents = querySyslogEvents({ limit: 300 }).events;
  const iocRecords = listIocRecords();

  const metaRows = db
    .prepare("SELECT * FROM corporate_asset_metadata ORDER BY updated_at DESC")
    .all() as Array<{
    asset_key: string;
    display_name: string;
    asset_type: string;
    criticality_tier: AssetCriticalityTier;
    business_owner: string;
    department: string;
    environment: string;
    notes: string;
    updated_at: string;
  }>;
  const metaMap = new Map(metaRows.map((r) => [normalizeAssetKey(r.asset_key), r]));

  interface AssetAcc {
    assetKey: string;
    displayName: string;
    assetType: UnifiedAssetRiskProfile["assetType"];
    sources: Set<string>;
    openSocCases: number;
    criticalSocCases: number;
    breachedSlaCases: number;
    openDriftEvents: number;
    criticalDriftEvents: number;
    vulnFindings: number;
    cveFindings: number;
    openPortsCount: number;
    highSeveritySiemEvents: number;
    iocHits: number;
    baselinePinned: boolean;
    linkedCaseIds: Set<string>;
    monitoredTargetId: string | null;
    lastSeenAt: string;
  }

  const accMap = new Map<string, AssetAcc>();

  const ensureAsset = (
    rawKey: string,
    displayName?: string,
    typeHint?: UnifiedAssetRiskProfile["assetType"],
    seenAt?: string
  ): AssetAcc | null => {
    const key = normalizeAssetKey(rawKey);
    if (!key || key === "unknown" || key === "localhost" || key === "-") return null;
    let entry = accMap.get(key);
    if (!entry) {
      entry = {
        assetKey: key,
        displayName: displayName || rawKey.trim(),
        assetType: typeHint || inferAssetType(key),
        sources: new Set<string>(),
        openSocCases: 0,
        criticalSocCases: 0,
        breachedSlaCases: 0,
        openDriftEvents: 0,
        criticalDriftEvents: 0,
        vulnFindings: 0,
        cveFindings: 0,
        openPortsCount: 0,
        highSeveritySiemEvents: 0,
        iocHits: 0,
        baselinePinned: false,
        linkedCaseIds: new Set<string>(),
        monitoredTargetId: null,
        lastSeenAt: seenAt || new Date().toISOString(),
      };
      accMap.set(key, entry);
    } else if (seenAt && seenAt > entry.lastSeenAt) {
      entry.lastSeenAt = seenAt;
    }
    return entry;
  };

  // Seed manually registered corporate assets
  for (const m of metaRows) {
    const a = ensureAsset(
      m.asset_key,
      m.display_name,
      m.asset_type as UnifiedAssetRiskProfile["assetType"],
      m.updated_at
    );
    if (a) a.sources.add("CMDB Registry");
  }

  // 1. Monitored targets
  for (const t of monitoredTargets) {
    const key = t.hostname || t.value;
    const a = ensureAsset(
      key,
      t.label || t.hostname || t.value,
      t.targetType === "ip" ? "ip" : "domain",
      t.lastScannedAt || t.createdAt
    );
    if (!a) continue;
    a.sources.add("Security Monitor");
    a.monitoredTargetId = t.id;
    if (baselineTargetIds.has(t.id)) a.baselinePinned = true;
    if (t.latestResult) {
      a.openPortsCount = Math.max(a.openPortsCount, t.latestResult.activePorts?.length || 0);
      a.vulnFindings += t.latestResult.vulnerabilities?.length || 0;
      a.cveFindings += t.latestResult.cves?.length || 0;
    }
  }

  // 2. Drift events
  for (const d of driftEvents) {
    const a = ensureAsset(d.targetHostname || d.targetValue, d.targetLabel || d.targetValue, undefined, d.lastSeenAt);
    if (!a) continue;
    a.sources.add("Drift Monitor");
    if (d.status === "open") {
      a.openDriftEvents += 1;
      if (d.severity === "Critical" || d.severity === "High") {
        a.criticalDriftEvents += 1;
      }
    }
  }

  // 3. SOC Incident Cases
  for (const c of socCases) {
    const targets = [...(c.affectedHosts || []), ...(c.sourceIps || [])];
    for (const host of targets) {
      const a = ensureAsset(host, host, undefined, c.updatedAt);
      if (!a) continue;
      a.sources.add("SOC Cases");
      a.linkedCaseIds.add(c.caseNumber);
      if (c.status !== "closed") {
        a.openSocCases += 1;
        if (c.severity === "Critical") a.criticalSocCases += 1;
        if (c.sla?.overallStatus === "breached") a.breachedSlaCases += 1;
      }
    }
  }

  // 4. SIEM Syslog Events (high severity hosts/IPs)
  for (const ev of syslogEvents) {
    const candidate = ev.hostname && ev.hostname !== "unknown" ? ev.hostname : ev.sourceIp;
    if (!candidate) continue;
    const a = ensureAsset(candidate, candidate, undefined, ev.receivedAt);
    if (!a) continue;
    a.sources.add("SIEM Telemetry");
    if (ev.severity <= 3) {
      a.highSeveritySiemEvents += 1;
    }
  }

  // 5. IOC Database matches
  const iocByKey = new Map<string, number>();
  for (const ioc of iocRecords) {
    const verdict = String(ioc.verdict || "").toLowerCase();
    if (verdict === "malicious" || verdict === "suspicious") {
      const k = normalizeAssetKey(ioc.indicator);
      iocByKey.set(k, (iocByKey.get(k) || 0) + 1);
    }
  }
  for (const [k, a] of accMap.entries()) {
    if (iocByKey.has(k)) {
      a.iocHits += iocByKey.get(k) || 0;
      a.sources.add("IOC Intel");
    }
  }

  const profiles: UnifiedAssetRiskProfile[] = Array.from(accMap.values()).map((a) => {
    const meta = metaMap.get(a.assetKey);
    const criticalityTier: AssetCriticalityTier =
      meta?.criticality_tier ||
      (a.criticalSocCases > 0 || a.criticalDriftEvents > 0
        ? "Tier-1"
        : a.monitoredTargetId
        ? "Tier-2"
        : "Tier-2");

    // Deterministic transparent risk score (0 - 100)
    let rawPoints = 8; // baseline exposure
    rawPoints += Math.min(35, a.openSocCases * 14 + a.criticalSocCases * 12);
    rawPoints += Math.min(18, a.breachedSlaCases * 15);
    rawPoints += Math.min(24, a.openDriftEvents * 8 + a.criticalDriftEvents * 10);
    rawPoints += Math.min(20, a.cveFindings * 6 + a.vulnFindings * 4);
    rawPoints += Math.min(15, a.highSeveritySiemEvents * 3);
    rawPoints += Math.min(25, a.iocHits * 20);
    if (a.monitoredTargetId && !a.baselinePinned) rawPoints += 6;

    const riskScore = Math.min(100, Math.round(rawPoints * tierMultiplier(criticalityTier)));
    const riskLevel: AssetRiskLevel =
      riskScore >= 75
        ? "Critical"
        : riskScore >= 50
        ? "High"
        : riskScore >= 25
        ? "Medium"
        : "Low";

    return {
      assetKey: a.assetKey,
      displayName: meta?.display_name || a.displayName,
      assetType: (meta?.asset_type as UnifiedAssetRiskProfile["assetType"]) || a.assetType,
      criticalityTier,
      businessOwner: meta?.business_owner || "Unassigned Owner",
      department: meta?.department || "Core Infrastructure",
      environment: meta?.environment || "Production",
      notes: meta?.notes || "",
      riskScore,
      riskLevel,
      sources: Array.from(a.sources),
      signals: {
        openSocCases: a.openSocCases,
        criticalSocCases: a.criticalSocCases,
        breachedSlaCases: a.breachedSlaCases,
        openDriftEvents: a.openDriftEvents,
        criticalDriftEvents: a.criticalDriftEvents,
        vulnFindings: a.vulnFindings,
        cveFindings: a.cveFindings,
        openPortsCount: a.openPortsCount,
        highSeveritySiemEvents: a.highSeveritySiemEvents,
        iocHits: a.iocHits,
        baselinePinned: a.baselinePinned,
      },
      linkedCaseIds: Array.from(a.linkedCaseIds),
      monitoredTargetId: a.monitoredTargetId,
      lastSeenAt: a.lastSeenAt,
      updatedAt: meta?.updated_at || null,
    };
  });

  profiles.sort((a, b) => b.riskScore - a.riskScore || a.displayName.localeCompare(b.displayName));

  const totalAssets = profiles.length;
  const criticalRiskCount = profiles.filter((p) => p.riskLevel === "Critical").length;
  const highRiskCount = profiles.filter((p) => p.riskLevel === "High").length;
  const mediumRiskCount = profiles.filter((p) => p.riskLevel === "Medium").length;
  const lowRiskCount = profiles.filter((p) => p.riskLevel === "Low").length;
  const avgRiskScore =
    totalAssets > 0
      ? Math.round(profiles.reduce((acc, p) => acc + p.riskScore, 0) / totalAssets)
      : 0;
  const tier0Count = profiles.filter((p) => p.criticalityTier === "Tier-0").length;

  return {
    profiles,
    summary: {
      totalAssets,
      criticalRiskCount,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      avgRiskScore,
      tier0Count,
    },
  };
}

export function upsertCorporateAssetMetadata(input: {
  assetKey: string;
  displayName?: string;
  assetType?: UnifiedAssetRiskProfile["assetType"];
  criticalityTier?: AssetCriticalityTier;
  businessOwner?: string;
  department?: string;
  environment?: string;
  notes?: string;
}): { ok: boolean; error?: string; data?: ReturnType<typeof listUnifiedAssetRiskProfiles> } {
  const key = normalizeAssetKey(String(input.assetKey || ""));
  if (!key) {
    return { ok: false, error: "Asset key (hostname, domain, or IP) is required." };
  }
  const existing = db
    .prepare("SELECT * FROM corporate_asset_metadata WHERE asset_key = ?")
    .get(key) as any;

  const displayName =
    String(input.displayName || existing?.display_name || key).trim().slice(0, 120) || key;
  const assetType = input.assetType || existing?.asset_type || inferAssetType(key);
  const validTiers: AssetCriticalityTier[] = ["Tier-0", "Tier-1", "Tier-2", "Tier-3"];
  const criticalityTier: AssetCriticalityTier = validTiers.includes(input.criticalityTier as any)
    ? (input.criticalityTier as AssetCriticalityTier)
    : existing?.criticality_tier || "Tier-2";
  const businessOwner =
    String(input.businessOwner ?? existing?.business_owner ?? "Infrastructure Ops")
      .trim()
      .slice(0, 80) || "Infrastructure Ops";
  const department =
    String(input.department ?? existing?.department ?? "Engineering")
      .trim()
      .slice(0, 80) || "Engineering";
  const environment =
    String(input.environment ?? existing?.environment ?? "Production")
      .trim()
      .slice(0, 40) || "Production";
  const notes = String(input.notes ?? existing?.notes ?? "").trim().slice(0, 1000);
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO corporate_asset_metadata (
      asset_key, display_name, asset_type, criticality_tier, business_owner, department, environment, notes, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(asset_key) DO UPDATE SET
      display_name = excluded.display_name,
      asset_type = excluded.asset_type,
      criticality_tier = excluded.criticality_tier,
      business_owner = excluded.business_owner,
      department = excluded.department,
      environment = excluded.environment,
      notes = excluded.notes,
      updated_at = excluded.updated_at`
  ).run(key, displayName, assetType, criticalityTier, businessOwner, department, environment, notes, nowIso);

  return { ok: true, data: listUnifiedAssetRiskProfiles() };
}

// ============================================================
// 3. GLOBAL ALERT & ESCALATION DRAWER FEED
// ============================================================

export function getGlobalAlertFeed(): GlobalAlertFeedResponse {
  const generatedAt = new Date().toISOString();
  const ackRows = db
    .prepare("SELECT alert_id, acknowledged_by, acknowledged_at FROM global_alert_acknowledgments")
    .all() as Array<{ alert_id: string; acknowledged_by: string; acknowledged_at: string }>;
  const ackMap = new Map(ackRows.map((r) => [r.alert_id, r]));

  const rawAlerts: Array<Omit<GlobalAlertItem, "acknowledged" | "acknowledgedBy" | "acknowledgedAt">> = [];

  // 1. Audit Integrity Failure (highest priority)
  const auditCheck = verifyAuditLogIntegrity();
  if (!auditCheck.valid) {
    rawAlerts.push({
      id: `audit-integrity-${auditCheck.brokenCount}`,
      category: "audit_integrity",
      severity: "Critical",
      title: `Audit Hash Chain Broken (${auditCheck.brokenCount} anomaly)`,
      detail: `Cryptographic SHA-256 verification detected ${auditCheck.brokenCount} tampered or missing audit link(s).`,
      createdAt: auditCheck.verifiedAt,
      pivotTab: "compliance",
    });
  }

  // 2. Pending Critical Governance Approvals
  const pendingApprovals: SocCaseApproval[] = listPendingSocApprovals();
  for (const apr of pendingApprovals) {
    const label = apr.actionType === "close_critical" ? "Critical Closure" : "Critical Escalation";
    rawAlerts.push({
      id: `approval-${apr.id}`,
      category: "approval",
      severity: "Critical",
      title: `${label} Approval Needed · ${apr.caseNumber || apr.caseId}`,
      detail: `${apr.requestedBy} requested sign-off on "${apr.caseTitle || "Incident"}": ${apr.reason}`,
      createdAt: apr.requestedAt,
      pivotTab: "soccases",
      meta: {
        caseId: apr.caseId,
        caseNumber: apr.caseNumber,
        approvalId: apr.id,
        actionType: apr.actionType,
        requestedBy: apr.requestedBy,
      },
    });
  }

  // 3. Breached & At-Risk SOC Case SLA Timers
  const cases = listSocCases().cases.filter((c) => c.status !== "closed");
  for (const c of cases) {
    if (!c.sla) continue;
    if (c.sla.overallStatus === "breached" || c.sla.overallStatus === "at_risk") {
      const isBreach = c.sla.overallStatus === "breached";
      const metricKind =
        c.sla.ackStatus === "breached" || (!c.acknowledgedAt && c.sla.ackStatus === "at_risk")
          ? "MTTD"
          : "MTTR";
      rawAlerts.push({
        id: `sla-${c.id}-${c.sla.overallStatus}-${metricKind}`,
        category: "sla_breach",
        severity: isBreach ? "Critical" : "High",
        title: `${metricKind} SLA ${isBreach ? "Breached" : "At Risk"} · ${c.caseNumber}`,
        detail: `[${c.severity}] ${c.title} (Assignee: ${c.assignee || "Unassigned"})`,
        createdAt: c.updatedAt || c.createdAt,
        pivotTab: "soccases",
        meta: {
          caseId: c.id,
          caseNumber: c.caseNumber,
        },
      });
    }
  }

  // 4. Open Critical/High Attack Surface Drift Events
  const openDrifts = listDriftEvents({ status: "open", limit: 30 }).events.filter(
    (d) => d.severity === "Critical" || d.severity === "High"
  );
  for (const d of openDrifts.slice(0, 12)) {
    rawAlerts.push({
      id: `drift-${d.id}`,
      category: "drift",
      severity: d.severity === "Critical" ? "Critical" : "High",
      title: `${d.severity} Surface Drift · ${d.targetLabel || d.targetValue}`,
      detail: d.summary || `${d.title} detected on ${d.targetValue}`,
      createdAt: d.lastSeenAt,
      pivotTab: "secmon",
      pivotTarget: d.targetValue,
      meta: { driftId: d.id },
    });
  }

  // 5. Failing Compliance Controls
  const compliance = evaluateCompliancePosture();
  for (const ctrl of compliance.controls.filter((c) => c.effectiveStatus === "fail")) {
    rawAlerts.push({
      id: `compliance-fail-${ctrl.id}`,
      category: "compliance",
      severity: "High",
      title: `${ctrl.frameworkName} ${ctrl.code} Failing`,
      detail: `${ctrl.title} — ${ctrl.liveMetricLabel}`,
      createdAt: compliance.evaluatedAt,
      pivotTab: "compliance",
      meta: { controlId: ctrl.id },
    });
  }

  const alerts: GlobalAlertItem[] = rawAlerts.map((item) => {
    const ack = ackMap.get(item.id);
    return {
      ...item,
      acknowledged: Boolean(ack),
      acknowledgedBy: ack?.acknowledged_by || null,
      acknowledgedAt: ack?.acknowledged_at || null,
    };
  });

  const severityRank: Record<string, number> = { Critical: 0, High: 1, Medium: 2 };
  alerts.sort((a, b) => {
    if (a.acknowledged !== b.acknowledged) return Number(a.acknowledged) - Number(b.acknowledged);
    if (severityRank[a.severity] !== severityRank[b.severity]) {
      return severityRank[a.severity] - severityRank[b.severity];
    }
    return b.createdAt.localeCompare(a.createdAt);
  });

  const unreadAlerts = alerts.filter((a) => !a.acknowledged);
  const countsByCategory = {
    sla_breach: unreadAlerts.filter((a) => a.category === "sla_breach").length,
    approval: unreadAlerts.filter((a) => a.category === "approval").length,
    drift: unreadAlerts.filter((a) => a.category === "drift").length,
    compliance: unreadAlerts.filter((a) => a.category === "compliance").length,
    audit_integrity: unreadAlerts.filter((a) => a.category === "audit_integrity").length,
  };

  return {
    generatedAt,
    unreadCount: unreadAlerts.length,
    criticalUnreadCount: unreadAlerts.filter((a) => a.severity === "Critical").length,
    countsByCategory,
    alerts,
  };
}

export function acknowledgeGlobalAlert(alertId: string, actor: string): GlobalAlertFeedResponse {
  const cleanId = String(alertId || "").trim().slice(0, 140);
  if (cleanId) {
    db.prepare(
      `INSERT INTO global_alert_acknowledgments (alert_id, acknowledged_by, acknowledged_at)
       VALUES (?, ?, ?)
       ON CONFLICT(alert_id) DO UPDATE SET
         acknowledged_by = excluded.acknowledged_by,
         acknowledged_at = excluded.acknowledged_at`
    ).run(cleanId, String(actor || "SOC Operator").slice(0, 64), new Date().toISOString());
  }
  return getGlobalAlertFeed();
}

export function acknowledgeAllGlobalAlerts(actor: string): GlobalAlertFeedResponse {
  const feed = getGlobalAlertFeed();
  const nowIso = new Date().toISOString();
  const cleanActor = String(actor || "SOC Operator").slice(0, 64);
  const stmt = db.prepare(
    `INSERT INTO global_alert_acknowledgments (alert_id, acknowledged_by, acknowledged_at)
     VALUES (?, ?, ?)
     ON CONFLICT(alert_id) DO UPDATE SET
       acknowledged_by = excluded.acknowledged_by,
       acknowledged_at = excluded.acknowledged_at`
  );
  const tx = db.transaction(() => {
    for (const item of feed.alerts) {
      if (!item.acknowledged && item.category !== "approval") {
        stmt.run(item.id, cleanActor, nowIso);
      }
    }
  });
  tx();
  return getGlobalAlertFeed();
}

// ============================================================
// 4. SCHEDULED & ON-DEMAND EXECUTIVE BRIEFING GENERATOR
// ============================================================

export function listBriefingSchedules(): ExecutiveBriefingSchedule[] {
  const rows = db
    .prepare("SELECT * FROM executive_briefing_schedules ORDER BY created_at ASC")
    .all() as Array<any>;

  return rows.map((r) => {
    let recipients: string[] = [];
    let sections: string[] = [];
    try {
      recipients = JSON.parse(r.recipients_json || "[]");
    } catch {}
    try {
      sections = JSON.parse(r.sections_json || "[]");
    } catch {}
    return {
      id: r.id,
      name: r.name,
      cadence: r.cadence as BriefingCadence,
      audience: r.audience,
      recipients,
      sections,
      enabled: Boolean(r.enabled),
      lastRunAt: r.last_run_at || null,
      nextRunAt: r.next_run_at,
      createdAt: r.created_at,
      cronExpression:
        r.cron_expression ||
        (r.cadence === "daily" ? "0 7 * * *" : r.cadence === "monthly" ? "0 8 1 * *" : "0 8 * * 1"),
      timezone: r.timezone || "UTC",
    };
  });
}

// Ensure cron_expression & timezone columns exist on pre-existing SQLite databases
try {
  const cols = db.prepare("PRAGMA table_info(executive_briefing_schedules)").all() as Array<{ name: string }>;
  const colNames = new Set(cols.map((c) => c.name));
  if (!colNames.has("cron_expression")) {
    db.exec("ALTER TABLE executive_briefing_schedules ADD COLUMN cron_expression TEXT NOT NULL DEFAULT '0 8 * * 1'");
    db.exec("UPDATE executive_briefing_schedules SET cron_expression = '0 7 * * *' WHERE cadence = 'daily'");
    db.exec("UPDATE executive_briefing_schedules SET cron_expression = '0 8 1 * *' WHERE cadence = 'monthly'");
  }
  if (!colNames.has("timezone")) {
    db.exec("ALTER TABLE executive_briefing_schedules ADD COLUMN timezone TEXT NOT NULL DEFAULT 'UTC'");
  }
} catch {
  // ignore migration check failure
}

function parseCronFieldSet(field: string, min: number, max: number, allowSevenAsZero = false): Set<number> | null {
  const result = new Set<number>();
  const parts = field.split(",");
  for (const part of parts) {
    if (!part) return null;
    const [rangePart, stepPart] = part.split("/");
    const step = stepPart !== undefined ? Number(stepPart) : 1;
    if (!Number.isInteger(step) || step <= 0) return null;

    let start = min;
    let end = max;
    if (rangePart !== "*") {
      if (rangePart.includes("-")) {
        const [aRaw, bRaw] = rangePart.split("-");
        const a = Number(aRaw);
        const b = Number(bRaw);
        if (!Number.isInteger(a) || !Number.isInteger(b) || a > b) return null;
        start = a;
        end = b;
      } else {
        const val = Number(rangePart);
        if (!Number.isInteger(val)) return null;
        start = val;
        end = stepPart !== undefined ? max : val;
      }
    }

    const upperBound = allowSevenAsZero ? max + 1 : max;
    if (start < min || end > upperBound) return null;
    for (let v = start; v <= end; v += step) {
      result.add(allowSevenAsZero && v === 7 ? 0 : v);
    }
  }
  return result.size > 0 ? result : null;
}

export function validateCronExpression(expr: string): { valid: boolean; normalized: string; error?: string } {
  const normalized = String(expr || "").trim().replace(/\s+/g, " ");
  const fields = normalized.split(" ");
  if (fields.length !== 5) {
    return { valid: false, normalized, error: "Expected 5-field POSIX cron expression (min hour dom month dow)." };
  }
  if (!parseCronFieldSet(fields[0], 0, 59)) return { valid: false, normalized, error: "Invalid minute field (0-59)." };
  if (!parseCronFieldSet(fields[1], 0, 23)) return { valid: false, normalized, error: "Invalid hour field (0-23)." };
  if (!parseCronFieldSet(fields[2], 1, 31)) return { valid: false, normalized, error: "Invalid day-of-month field (1-31)." };
  if (!parseCronFieldSet(fields[3], 1, 12)) return { valid: false, normalized, error: "Invalid month field (1-12)." };
  if (!parseCronFieldSet(fields[4], 0, 6, true)) return { valid: false, normalized, error: "Invalid day-of-week field (0-7)." };
  return { valid: true, normalized };
}

export function computeNextCronRunIso(
  cronExpression: string,
  cadenceFallback: BriefingCadence = "weekly",
  fromDate: Date = new Date()
): string {
  const check = validateCronExpression(cronExpression);
  if (!check.valid) return computeNextRunIso(cadenceFallback);
  const [mF, hF, domF, monF, dowF] = check.normalized.split(" ");
  const mins = parseCronFieldSet(mF, 0, 59)!;
  const hours = parseCronFieldSet(hF, 0, 23)!;
  const doms = parseCronFieldSet(domF, 1, 31)!;
  const mons = parseCronFieldSet(monF, 1, 12)!;
  const dows = parseCronFieldSet(dowF, 0, 6, true)!;
  const domWild = domF === "*";
  const dowWild = dowF === "*";

  const cursor = new Date(fromDate.getTime());
  cursor.setUTCSeconds(0, 0);
  cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);

  const maxIterations = 60 * 24 * 366;
  for (let i = 0; i < maxIterations; i++) {
    const mon = cursor.getUTCMonth() + 1;
    if (!mons.has(mon)) {
      cursor.setUTCMonth(cursor.getUTCMonth() + 1, 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }
    const dom = cursor.getUTCDate();
    const dow = cursor.getUTCDay();
    const dayMatches =
      domWild && dowWild
        ? true
        : domWild
        ? dows.has(dow)
        : dowWild
        ? doms.has(dom)
        : doms.has(dom) || dows.has(dow);
    if (!dayMatches) {
      cursor.setUTCDate(cursor.getUTCDate() + 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }
    const hour = cursor.getUTCHours();
    if (!hours.has(hour)) {
      cursor.setUTCHours(hour + 1, 0, 0, 0);
      continue;
    }
    const min = cursor.getUTCMinutes();
    if (mins.has(min)) {
      return cursor.toISOString();
    }
    cursor.setUTCMinutes(min + 1, 0, 0);
  }
  return computeNextRunIso(cadenceFallback);
}

export function createBriefingSchedule(input: {
  name: string;
  cadence: BriefingCadence;
  cronExpression?: string;
  timezone?: string;
  audience: string;
  recipients?: string[];
  sections?: string[];
}): { ok: boolean; error?: string; schedule?: ExecutiveBriefingSchedule } {
  const name = String(input.name || "").trim().slice(0, 100);
  if (!name) return { ok: false, error: "Schedule name is required." };
  const cadence: BriefingCadence =
    input.cadence === "daily" || input.cadence === "weekly" || input.cadence === "monthly"
      ? input.cadence
      : "weekly";
  const defaultCron = cadence === "daily" ? "0 7 * * *" : cadence === "monthly" ? "0 8 1 * *" : "0 8 * * 1";
  const cronCheck = validateCronExpression(input.cronExpression || defaultCron);
  if (!cronCheck.valid) return { ok: false, error: cronCheck.error || "Invalid cron expression." };

  const timezone = String(input.timezone || "UTC").trim().slice(0, 40) || "UTC";
  const audience = String(input.audience || "Executive Leadership").trim().slice(0, 100);
  const recipients = Array.isArray(input.recipients)
    ? input.recipients.map((r) => String(r).trim()).filter(Boolean).slice(0, 15)
    : [];
  const sections =
    Array.isArray(input.sections) && input.sections.length > 0
      ? input.sections.map((s) => String(s).trim()).filter(Boolean)
      : ["compliance_posture", "asset_risk", "sla_timers", "audit_chain"];

  const id = `sched-${crypto.randomBytes(5).toString("hex")}`;
  const createdAt = new Date().toISOString();
  const nextRunAt = computeNextCronRunIso(cronCheck.normalized, cadence);

  db.prepare(
    `INSERT INTO executive_briefing_schedules (
      id, name, cadence, cron_expression, timezone, audience, recipients_json, sections_json, enabled, last_run_at, next_run_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)`
  ).run(
    id,
    name,
    cadence,
    cronCheck.normalized,
    timezone,
    audience,
    JSON.stringify(recipients),
    JSON.stringify(sections),
    nextRunAt,
    createdAt
  );

  return {
    ok: true,
    schedule: {
      id,
      name,
      cadence,
      cronExpression: cronCheck.normalized,
      timezone,
      audience,
      recipients,
      sections,
      enabled: true,
      lastRunAt: null,
      nextRunAt,
      createdAt,
    },
  };
}

export function updateBriefingSchedule(
  id: string,
  patch: Partial<{
    name: string;
    cadence: BriefingCadence;
    cronExpression: string;
    timezone: string;
    audience: string;
    recipients: string[];
    sections: string[];
    enabled: boolean;
  }>
): { ok: boolean; error?: string; schedule?: ExecutiveBriefingSchedule } {
  const existing = listBriefingSchedules().find((s) => s.id === id);
  if (!existing) return { ok: false, error: "Briefing schedule not found." };

  const name = patch.name !== undefined ? String(patch.name).trim().slice(0, 100) || existing.name : existing.name;
  const cadence: BriefingCadence =
    patch.cadence === "daily" || patch.cadence === "weekly" || patch.cadence === "monthly"
      ? patch.cadence
      : existing.cadence;
  let cronExpression = existing.cronExpression;
  if (patch.cronExpression !== undefined) {
    const check = validateCronExpression(patch.cronExpression);
    if (!check.valid) return { ok: false, error: check.error || "Invalid cron expression." };
    cronExpression = check.normalized;
  } else if (patch.cadence && patch.cadence !== existing.cadence) {
    cronExpression = cadence === "daily" ? "0 7 * * *" : cadence === "monthly" ? "0 8 1 * *" : "0 8 * * 1";
  }

  const timezone = patch.timezone !== undefined ? String(patch.timezone).trim().slice(0, 40) || "UTC" : existing.timezone;
  const audience =
    patch.audience !== undefined ? String(patch.audience).trim().slice(0, 100) || existing.audience : existing.audience;
  const recipients = Array.isArray(patch.recipients) ? patch.recipients : existing.recipients;
  const sections = Array.isArray(patch.sections) && patch.sections.length > 0 ? patch.sections : existing.sections;
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  const nextRunAt =
    patch.cronExpression !== undefined || patch.cadence !== undefined
      ? computeNextCronRunIso(cronExpression, cadence)
      : existing.nextRunAt;

  db.prepare(
    `UPDATE executive_briefing_schedules
     SET name = ?, cadence = ?, cron_expression = ?, timezone = ?, audience = ?, recipients_json = ?, sections_json = ?, enabled = ?, next_run_at = ?
     WHERE id = ?`
  ).run(
    name,
    cadence,
    cronExpression,
    timezone,
    audience,
    JSON.stringify(recipients),
    JSON.stringify(sections),
    enabled ? 1 : 0,
    nextRunAt,
    id
  );

  return {
    ok: true,
    schedule: {
      ...existing,
      name,
      cadence,
      cronExpression,
      timezone,
      audience,
      recipients,
      sections,
      enabled,
      nextRunAt,
    },
  };
}

export function deleteBriefingSchedule(id: string): boolean {
  const res = db.prepare("DELETE FROM executive_briefing_schedules WHERE id = ?").run(id);
  return res.changes > 0;
}

export function listControlEvidenceLinks(controlId?: string): ComplianceEvidenceLink[] {
  const rows = (
    controlId
      ? db.prepare("SELECT * FROM compliance_evidence_links WHERE control_id = ? ORDER BY created_at DESC").all(controlId)
      : db.prepare("SELECT * FROM compliance_evidence_links ORDER BY created_at DESC LIMIT 120").all()
  ) as Array<any>;
  return rows.map((r) => ({
    id: String(r.id),
    controlId: String(r.control_id),
    evidenceType: r.evidence_type as ComplianceEvidenceLink["evidenceType"],
    title: String(r.title),
    referenceId: String(r.reference_id),
    summary: String(r.summary || ""),
    linkedBy: String(r.linked_by || "Compliance Officer"),
    createdAt: String(r.created_at),
  }));
}

export function addControlEvidenceLink(input: {
  controlId: string;
  evidenceType: ComplianceEvidenceLink["evidenceType"];
  title: string;
  referenceId: string;
  summary?: string;
  linkedBy?: string;
}): ComplianceEvidenceLink {
  const id = `ev-${crypto.randomBytes(4).toString("hex")}`;
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO compliance_evidence_links (id, control_id, evidence_type, title, reference_id, summary, linked_by, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    String(input.controlId).trim(),
    input.evidenceType || "audit_hash",
    String(input.title || "Compliance Evidence").trim().slice(0, 120),
    String(input.referenceId || "REF-AUTO").trim().slice(0, 100),
    String(input.summary || "").trim().slice(0, 300),
    String(input.linkedBy || "Compliance Officer").trim().slice(0, 60),
    now
  );
  return listControlEvidenceLinks(input.controlId).find((e) => e.id === id)!;
}

export function deleteControlEvidenceLink(id: string): boolean {
  return db.prepare("DELETE FROM compliance_evidence_links WHERE id = ?").run(id).changes > 0;
}

let briefingSchedulerTimer: ReturnType<typeof setInterval> | null = null;
export function startExecutiveBriefingScheduler(): void {
  if (briefingSchedulerTimer) return;
  briefingSchedulerTimer = setInterval(() => {
    try {
      const nowIso = new Date().toISOString();
      const due = listBriefingSchedules().filter((s) => s.enabled && s.nextRunAt <= nowIso);
      for (const sched of due) {
        generateExecutiveBriefing({
          scheduleId: sched.id,
          generatedBy: "Cron Briefing Scheduler",
        });
      }
    } catch {
      // keep background daemon resilient
    }
  }, 60_000);
}

export function generateExecutiveBriefing(input: {
  scheduleId?: string | null;
  title?: string;
  audience?: string;
  organizationName?: string;
  generatedBy: string;
}): ExecutiveBriefingRecord {
  const schedule = input.scheduleId
    ? listBriefingSchedules().find((s) => s.id === input.scheduleId) || null
    : null;

  const compliance = evaluateCompliancePosture();
  const assetData = listUnifiedAssetRiskProfiles();
  const socData = listSocCases();
  const workload = getSocWorkloadAndHandoffs();
  const auditVerification = verifyAuditLogIntegrity();
  const alertFeed = getGlobalAlertFeed();

  const generatedAt = new Date().toISOString();
  const id = `brief-${crypto.randomBytes(6).toString("hex")}`;
  const title =
    String(input.title || schedule?.name || "Executive Security & Compliance Briefing")
      .trim()
      .slice(0, 140);
  const audience = String(input.audience || schedule?.audience || "Executive Leadership & Audit Committee")
    .trim()
    .slice(0, 100);
  const cadence: ExecutiveBriefingRecord["cadence"] = schedule?.cadence || "ad_hoc";
  const openCriticalCases = socData.cases.filter(
    (c) => c.status !== "closed" && c.severity === "Critical"
  ).length;

  const payload: Record<string, unknown> = {
    briefingId: id,
    title,
    audience,
    organizationName: input.organizationName || "Enterprise Security Operations",
    cadence,
    generatedBy: input.generatedBy,
    generatedAt,
    executiveSummary: {
      overallComplianceScorePct: compliance.overallScorePct,
      readinessGrade: compliance.readinessGrade,
      avgAssetRiskScore: assetData.summary.avgRiskScore,
      totalAssetsTracked: assetData.summary.totalAssets,
      criticalRiskAssets: assetData.summary.criticalRiskCount,
      activeCases: compliance.telemetrySummary.activeCases,
      openCriticalCases,
      slaBreachedCount: compliance.telemetrySummary.breachedSlaCount,
      slaComplianceRatePct: workload.slaOverview.complianceRatePct,
      avgMttdMinutes: workload.slaOverview.avgMttdMinutes,
      avgMttrMinutes: workload.slaOverview.avgMttrMinutes,
      pendingApprovalsCount: compliance.telemetrySummary.pendingApprovalsCount,
      unreadAlertsCount: alertFeed.unreadCount,
      auditChainValid: auditVerification.valid,
      auditChainCount: auditVerification.totalChecked,
      auditHeadHash: auditVerification.headHash,
    },
    frameworks: compliance.frameworks,
    failingControls: compliance.controls.filter((c) => c.effectiveStatus !== "pass"),
    topRiskAssets: assetData.profiles.slice(0, 10),
    activeIncidents: socData.cases
      .filter((c) => c.status !== "closed")
      .slice(0, 12)
      .map((c) => ({
        caseNumber: c.caseNumber,
        title: c.title,
        severity: c.severity,
        status: c.status,
        assignee: c.assignee,
        slaStatus: c.sla?.overallStatus || "healthy",
        createdAt: c.createdAt,
      })),
    recentHandoffs: workload.handoffs.slice(0, 5),
    auditIntegrity: auditVerification,
  };

  const payloadJson = JSON.stringify(payload);
  const signatureSha256 = crypto.createHash("sha256").update(payloadJson).digest("hex");

  db.prepare(
    `INSERT INTO executive_briefing_history (
      id, schedule_id, title, cadence, audience, generated_by, generated_at,
      overall_compliance_score, avg_asset_risk_score, sla_breached_count,
      open_critical_cases, audit_chain_valid, signature_sha256, payload_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    schedule?.id || null,
    title,
    cadence,
    audience,
    String(input.generatedBy || "SOC Lead").slice(0, 64),
    generatedAt,
    compliance.overallScorePct,
    assetData.summary.avgRiskScore,
    compliance.telemetrySummary.breachedSlaCount,
    openCriticalCases,
    auditVerification.valid ? 1 : 0,
    signatureSha256,
    payloadJson
  );

  if (schedule) {
    db.prepare(
      "UPDATE executive_briefing_schedules SET last_run_at = ?, next_run_at = ? WHERE id = ?"
    ).run(generatedAt, computeNextCronRunIso(schedule.cronExpression, schedule.cadence), schedule.id);
  }

  return {
    id,
    scheduleId: schedule?.id || null,
    title,
    cadence,
    audience,
    generatedBy: input.generatedBy,
    generatedAt,
    overallComplianceScore: compliance.overallScorePct,
    avgAssetRiskScore: assetData.summary.avgRiskScore,
    slaBreachedCount: compliance.telemetrySummary.breachedSlaCount,
    openCriticalCases,
    auditChainValid: auditVerification.valid,
    signatureSha256,
    payload,
  };
}

export function listBriefingHistory(limit = 20): ExecutiveBriefingRecord[] {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 20));
  const rows = db
    .prepare(
      `SELECT * FROM executive_briefing_history
       ORDER BY generated_at DESC
       LIMIT ?`
    )
    .all(safeLimit) as Array<any>;

  return rows.map((r) => {
    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(r.payload_json || "{}");
    } catch {}
    return {
      id: r.id,
      scheduleId: r.schedule_id || null,
      title: r.title,
      cadence: r.cadence,
      audience: r.audience,
      generatedBy: r.generated_by,
      generatedAt: r.generated_at,
      overallComplianceScore: Number(r.overall_compliance_score || 0),
      avgAssetRiskScore: Number(r.avg_asset_risk_score || 0),
      slaBreachedCount: Number(r.sla_breached_count || 0),
      openCriticalCases: Number(r.open_critical_cases || 0),
      auditChainValid: Boolean(r.audit_chain_valid),
      signatureSha256: r.signature_sha256,
      payload,
    };
  });
}
