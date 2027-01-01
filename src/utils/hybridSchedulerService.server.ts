import crypto from "crypto";
import { hybridDb, runStixTaxiiSync } from "./enterpriseHybridCore.server.ts";
import {
  executeBasDrill,
  syncAndListCmdbAssets,
  getDockerHostPosture,
  BAS_SCENARIO_CATALOG,
} from "./hybridModulesService.server.ts";
import { createSocCase } from "./socGovernanceService.server.ts";
import { dispatchSchedulerRunWebhooks } from "./hybridWebhookService.server.ts";

export type HybridJobType = "bas_drill" | "stix_sync" | "cmdb_sync" | "posture_audit";

export interface HybridScheduledJob {
  id: string;
  name: string;
  jobType: HybridJobType;
  tenantId: string;
  targetHost: string;
  scenarioId: string;
  intervalMinutes: number;
  autoCreateCase: boolean;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  lastStatus: "idle" | "ok" | "alert" | "error";
  lastSummary: string;
}

export interface HybridJobRun {
  id: string;
  jobId: string;
  jobName: string;
  jobType: HybridJobType;
  tenantId: string;
  status: "ok" | "alert" | "error";
  summary: string;
  createdCaseNumber: string | null;
  executedBy: string;
  executedAt: string;
}

// ============================================================================
// SCHEMA & SEEDING (SQLite WAL inside hybrid-modules.db)
// ============================================================================

hybridDb.exec(`
  CREATE TABLE IF NOT EXISTS hybrid_scheduled_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    job_type TEXT NOT NULL CHECK (job_type IN ('bas_drill', 'stix_sync', 'cmdb_sync', 'posture_audit')),
    tenant_id TEXT NOT NULL DEFAULT 'tenant-hq',
    target_host TEXT NOT NULL DEFAULT 'bastion-01.corp.local',
    scenario_id TEXT NOT NULL DEFAULT 'bas-sudo-escalation-telemetry',
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    auto_create_case INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'idle' CHECK (last_status IN ('idle', 'ok', 'alert', 'error')),
    last_summary TEXT NOT NULL DEFAULT 'Ready for scheduled or manual execution.'
  );

  CREATE TABLE IF NOT EXISTS hybrid_job_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    job_name TEXT NOT NULL,
    job_type TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'alert', 'error')),
    summary TEXT NOT NULL,
    created_case_number TEXT,
    executed_by TEXT NOT NULL,
    executed_at TEXT NOT NULL
  );
`);

(() => {
  const count = (hybridDb.prepare("SELECT COUNT(*) as c FROM hybrid_scheduled_jobs").get() as { c: number }).c;
  if (count === 0) {
    const now = Date.now();
    const ins = hybridDb.prepare(
      `INSERT INTO hybrid_scheduled_jobs (
        id, name, job_type, tenant_id, target_host, scenario_id, interval_minutes,
        auto_create_case, enabled, last_run_at, next_run_at, last_status, last_summary
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'idle', ?)`
    );
    ins.run(
      "job-bas-sudo",
      "Hourly Purple-Team Sudoers SIEM Verification",
      "bas_drill",
      "tenant-hq",
      "bastion-01.corp.local",
      "bas-sudo-escalation-telemetry",
      60,
      1,
      1,
      new Date(now + 60 * 60_000).toISOString(),
      "Validates Critical sudoers SIEM rule latency and opens a SOC Case if missed."
    );
    ins.run(
      "job-stix-sync",
      "STIX/TAXII 2.1 Threat Feed Sync",
      "stix_sync",
      "tenant-hq",
      "taxii.corp.local",
      "",
      120,
      0,
      1,
      new Date(now + 120 * 60_000).toISOString(),
      "Synchronizes external and air-gapped offline STIX IOC bundles."
    );
    ins.run(
      "job-cmdb-sync",
      "Continuous CMDB Attack Surface Reconciliation",
      "cmdb_sync",
      "tenant-fin",
      "fin-core.corp.local",
      "",
      30,
      0,
      1,
      new Date(now + 30 * 60_000).toISOString(),
      "Reconciles SIEM hosts and SecMon targets into the corporate CMDB."
    );
    ins.run(
      "job-cis-posture",
      "CIS Docker & Container Posture Drift Audit",
      "posture_audit",
      "tenant-eu",
      "docker-eu-01.corp.local",
      "",
      240,
      1,
      1,
      new Date(now + 240 * 60_000).toISOString(),
      "Evaluates CIS Docker benchmarks and escalates drift below 75% to SOC Cases."
    );
  }
})();

function mapJobRow(r: any): HybridScheduledJob {
  return {
    id: r.id,
    name: r.name,
    jobType: r.job_type as HybridJobType,
    tenantId: r.tenant_id,
    targetHost: r.target_host,
    scenarioId: r.scenario_id,
    intervalMinutes: Number(r.interval_minutes),
    autoCreateCase: Number(r.auto_create_case) === 1,
    enabled: Number(r.enabled) === 1,
    lastRunAt: r.last_run_at || null,
    nextRunAt: r.next_run_at || null,
    lastStatus: r.last_status || "idle",
    lastSummary: r.last_summary || "",
  };
}

function mapRunRow(r: any): HybridJobRun {
  return {
    id: r.id,
    jobId: r.job_id,
    jobName: r.job_name,
    jobType: r.job_type as HybridJobType,
    tenantId: r.tenant_id,
    status: r.status,
    summary: r.summary,
    createdCaseNumber: r.created_case_number || null,
    executedBy: r.executed_by,
    executedAt: r.executed_at,
  };
}

export function listScheduledJobs(tenantId?: string) {
  const cleanTenant = tenantId && tenantId !== "all" ? tenantId : undefined;
  const jobs = (
    cleanTenant
      ? hybridDb.prepare("SELECT * FROM hybrid_scheduled_jobs WHERE tenant_id = ? ORDER BY enabled DESC, name ASC").all(cleanTenant)
      : hybridDb.prepare("SELECT * FROM hybrid_scheduled_jobs ORDER BY enabled DESC, name ASC").all()
  ).map(mapJobRow);

  const runs = (
    cleanTenant
      ? hybridDb.prepare("SELECT * FROM hybrid_job_runs WHERE tenant_id = ? ORDER BY executed_at DESC LIMIT 30").all(cleanTenant)
      : hybridDb.prepare("SELECT * FROM hybrid_job_runs ORDER BY executed_at DESC LIMIT 30").all()
  ).map(mapRunRow);

  return {
    jobs,
    runs,
    summary: {
      totalJobs: jobs.length,
      enabledJobs: jobs.filter((j) => j.enabled).length,
      autoCaseJobs: jobs.filter((j) => j.autoCreateCase).length,
      recentAlerts: runs.filter((r) => r.status === "alert").length,
    },
  };
}

export function createScheduledJob(input: {
  name?: string;
  jobType?: string;
  tenantId?: string;
  targetHost?: string;
  scenarioId?: string;
  intervalMinutes?: number;
  autoCreateCase?: boolean;
}) {
  const name = String(input.name || "").trim().slice(0, 96);
  if (!name) return { ok: false, error: "Job name is required." };

  const validTypes: HybridJobType[] = ["bas_drill", "stix_sync", "cmdb_sync", "posture_audit"];
  const jobType: HybridJobType = validTypes.includes(input.jobType as HybridJobType)
    ? (input.jobType as HybridJobType)
    : "bas_drill";

  const tenantId = String(input.tenantId || "tenant-hq").trim().slice(0, 48) || "tenant-hq";
  const targetHost = String(input.targetHost || "bastion-01.corp.local").trim().slice(0, 120) || "bastion-01.corp.local";
  const scenarioId =
    jobType === "bas_drill"
      ? BAS_SCENARIO_CATALOG.some((s) => s.id === input.scenarioId)
        ? String(input.scenarioId)
        : BAS_SCENARIO_CATALOG[0].id
      : "";
  const intervalMinutes = Math.max(5, Math.min(10080, Math.round(Number(input.intervalMinutes) || 60)));
  const autoCreateCase = input.autoCreateCase !== false ? 1 : 0;
  const id = `job-${crypto.randomBytes(4).toString("hex")}`;
  const nextRunAt = new Date(Date.now() + intervalMinutes * 60_000).toISOString();

  hybridDb
    .prepare(
      `INSERT INTO hybrid_scheduled_jobs (
        id, name, job_type, tenant_id, target_host, scenario_id, interval_minutes,
        auto_create_case, enabled, last_run_at, next_run_at, last_status, last_summary
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, 'idle', 'Scheduled and awaiting first run.')`
    )
    .run(id, name, jobType, tenantId, targetHost, scenarioId, intervalMinutes, autoCreateCase, nextRunAt);

  return { ok: true, id, ...listScheduledJobs() };
}

export function updateScheduledJob(
  id: string,
  patch: { enabled?: boolean; autoCreateCase?: boolean; intervalMinutes?: number }
) {
  const existing = hybridDb.prepare("SELECT * FROM hybrid_scheduled_jobs WHERE id = ?").get(id) as any;
  if (!existing) return { ok: false, error: "Scheduled job not found." };

  const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : Number(existing.enabled);
  const autoCreateCase =
    patch.autoCreateCase !== undefined ? (patch.autoCreateCase ? 1 : 0) : Number(existing.auto_create_case);
  const intervalMinutes =
    patch.intervalMinutes !== undefined
      ? Math.max(5, Math.min(10080, Math.round(Number(patch.intervalMinutes) || 60)))
      : Number(existing.interval_minutes);
  const nextRunAt = enabled ? new Date(Date.now() + intervalMinutes * 60_000).toISOString() : null;

  hybridDb
    .prepare(
      `UPDATE hybrid_scheduled_jobs
       SET enabled = ?, auto_create_case = ?, interval_minutes = ?, next_run_at = ?
       WHERE id = ?`
    )
    .run(enabled, autoCreateCase, intervalMinutes, nextRunAt, id);

  return { ok: true, ...listScheduledJobs() };
}

export function deleteScheduledJob(id: string) {
  const res = hybridDb.prepare("DELETE FROM hybrid_scheduled_jobs WHERE id = ?").run(id);
  return res.changes > 0;
}

export async function runScheduledJobNow(id: string, executedBy = "scheduler") {
  const row = hybridDb.prepare("SELECT * FROM hybrid_scheduled_jobs WHERE id = ?").get(id) as any;
  if (!row) return { ok: false, error: "Scheduled job not found." };

  const job = mapJobRow(row);
  const nowIso = new Date().toISOString();
  const nextRunAt = job.enabled ? new Date(Date.now() + job.intervalMinutes * 60_000).toISOString() : null;

  let status: "ok" | "alert" | "error" = "ok";
  let summary = "";
  let createdCaseNumber: string | null = null;

  try {
    if (job.jobType === "bas_drill") {
      const res: any = executeBasDrill({
        scenarioId: job.scenarioId || BAS_SCENARIO_CATALOG[0].id,
        targetHost: job.targetHost,
        tenantId: job.tenantId,
        executedBy,
      });
      if (!res.ok) {
        status = "alert";
        summary = `Guardrail blocked drill on ${job.targetHost}: ${res.error || "Scope violation"}`;
      } else {
        const latestRun = Array.isArray(res.runs) ? res.runs[0] : null;
        if (latestRun?.status === "missed") {
          status = "alert";
          summary = `Detection gap: "${latestRun.scenarioName}" on ${job.targetHost} was NOT detected by SIEM.`;
          if (job.autoCreateCase) {
            const caseRes = createSocCase({
              title: `[Auto-BAS] Detection Gap: ${latestRun.scenarioName} (${latestRun.mitreTechnique})`,
              description: `Scheduled purple-team verification job "${job.name}" executed against ${job.targetHost} for tenant ${job.tenantId}, but no SIEM alert fired. Review Detection Engineering Studio rules.`,
              severity: "High",
              mitreTactic: latestRun.mitreTactic,
              sourceType: "alert",
              sourceId: latestRun.id,
              affectedHosts: [job.targetHost],
              tags: ["auto-scheduler", "bas-gap", job.tenantId, latestRun.mitreTechnique],
              createdBy: executedBy,
            });
            createdCaseNumber = caseRes.caseRecord?.caseNumber || null;
          }
        } else {
          status = "ok";
          summary = `Verified detection (${latestRun?.mttdSeconds ?? 1}s MTTD) via "${latestRun?.matchedRuleName || "SIEM Rule"}".`;
        }
      }
    } else if (job.jobType === "stix_sync") {
      const res: any = await runStixTaxiiSync();
      const imported = Number(res?.importedCount ?? res?.syncedCount ?? 0);
      status = "ok";
      summary = `STIX/TAXII sync completed (${imported} IOCs processed across configured feeds).`;
    } else if (job.jobType === "cmdb_sync") {
      const res = syncAndListCmdbAssets(job.tenantId);
      status = "ok";
      summary = `CMDB reconciled ${res.summary.totalAssets} tracked assets (${res.summary.tier0Count} Tier-0) for ${job.tenantId}.`;
    } else if (job.jobType === "posture_audit") {
      const posture = getDockerHostPosture();
      const critCount = posture.trivyScans.reduce((acc, s) => acc + s.criticalCount, 0);
      if (posture.cisScorePct < 75 || critCount > 0) {
        status = "alert";
        summary = `Posture drift detected: CIS score ${posture.cisScorePct}%, ${critCount} Critical container CVEs.`;
        if (job.autoCreateCase) {
          const caseRes = createSocCase({
            title: `[Auto-Posture] CIS Drift (${posture.cisScorePct}%) / ${critCount} Critical CVEs`,
            description: `Scheduled Docker & Host Posture audit "${job.name}" flagged CIS score ${posture.cisScorePct}% and ${critCount} critical image vulnerabilities for tenant ${job.tenantId}.`,
            severity: critCount > 0 ? "Critical" : "High",
            mitreTactic: "Initial Access",
            sourceType: "alert",
            sourceId: job.id,
            affectedHosts: [job.targetHost],
            tags: ["auto-scheduler", "cis-drift", job.tenantId],
            createdBy: executedBy,
          });
          createdCaseNumber = caseRes.caseRecord?.caseNumber || null;
        }
      } else {
        status = "ok";
        summary = `CIS Docker posture healthy at ${posture.cisScorePct}% with 0 critical Trivy CVEs.`;
      }
    }
  } catch (err: any) {
    status = "error";
    summary = err?.message || "Job execution error.";
  }

  const runId = `jrun-${crypto.randomBytes(5).toString("hex")}`;
  hybridDb
    .prepare(
      `INSERT INTO hybrid_job_runs (
        id, job_id, job_name, job_type, tenant_id, status, summary, created_case_number, executed_by, executed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(runId, job.id, job.name, job.jobType, job.tenantId, status, summary, createdCaseNumber, executedBy, nowIso);

  hybridDb
    .prepare(
      `UPDATE hybrid_scheduled_jobs
       SET last_run_at = ?, next_run_at = ?, last_status = ?, last_summary = ?
       WHERE id = ?`
    )
    .run(nowIso, nextRunAt, status, summary, job.id);

  const runRecord: HybridJobRun = {
    id: runId,
    jobId: job.id,
    jobName: job.name,
    jobType: job.jobType,
    tenantId: job.tenantId,
    status,
    summary,
    createdCaseNumber,
    executedBy,
    executedAt: nowIso,
  };

  let webhookDispatch = { attempted: 0, sent: 0, failed: 0 };
  try {
    const dispatchRes = await dispatchSchedulerRunWebhooks(runRecord, job.targetHost);
    webhookDispatch = {
      attempted: dispatchRes.attempted,
      sent: dispatchRes.sent,
      failed: dispatchRes.failed,
    };
  } catch {
    // Do not fail job completion if outbound webhook network fails
  }

  return {
    ok: true,
    run: runRecord,
    webhookDispatch,
    ...listScheduledJobs(),
  };
}

// Lightweight background tick (every 60s) to run due enabled jobs automatically
let schedulerStarted = false;
export function startHybridSchedulerLoop() {
  if (schedulerStarted) return;
  schedulerStarted = true;
  const timer = setInterval(() => {
    const nowIso = new Date().toISOString();
    const dueRows = hybridDb
      .prepare("SELECT id FROM hybrid_scheduled_jobs WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?")
      .all(nowIso) as { id: string }[];
    for (const row of dueRows) {
      void runScheduledJobNow(row.id, "auto-scheduler");
    }
  }, 60_000);
  if (typeof timer.unref === "function") timer.unref();
}
