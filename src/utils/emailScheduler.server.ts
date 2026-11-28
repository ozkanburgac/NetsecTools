import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import Database from 'better-sqlite3';
import {
  runBulkEmailAudit,
  type BulkBatchItemResult,
} from './emailAnalysisService.server.ts';

export type ScheduledJobStatus = 'active' | 'paused';
export type TriggerType = 'scheduled' | 'manual' | 'initial';

export interface ScheduledEmailJob {
  id: string;
  name: string;
  domains: string[];
  dkimSelectors: string[];
  intervalMinutes: number;
  status: ScheduledJobStatus;
  running: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  lastScore: number | null;
  lastStatusTier: 'pass' | 'partial' | 'fail' | null;
  lastSummary: string | null;
  runCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ScheduledEmailRunSummary {
  id: string;
  jobId: string;
  jobName: string;
  domains: string[];
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  triggerType: TriggerType;
  totalDomains: number;
  passedCount: number;
  partialCount: number;
  failedCount: number;
  averageScore: number;
  scoreDelta: number | null;
  regressionDetected: boolean;
  riskFlags: string[];
}

export interface ScheduledEmailRunDetail extends ScheduledEmailRunSummary {
  results: BulkBatchItemResult[];
}

export interface SchedulerStateSnapshot {
  jobs: ScheduledEmailJob[];
  recentRuns: ScheduledEmailRunSummary[];
  stats: {
    totalJobs: number;
    activeJobs: number;
    pausedJobs: number;
    totalRuns: number;
    regressionsDetected: number;
  };
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'email-scheduler.db');

let dbInstance: Database | null = null;
let daemonStarted = false;
let tickInFlight = false;

function getDb(): Database {
  if (dbInstance) return dbInstance;

  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS email_scheduled_jobs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domains_json TEXT NOT NULL,
      dkim_selectors_json TEXT NOT NULL,
      interval_minutes INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      running INTEGER NOT NULL DEFAULT 0,
      last_run_at TEXT,
      next_run_at TEXT NOT NULL,
      last_score INTEGER,
      last_status_tier TEXT,
      last_summary TEXT,
      run_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS email_scheduler_runs (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      trigger_type TEXT NOT NULL,
      total_domains INTEGER NOT NULL,
      passed_count INTEGER NOT NULL,
      partial_count INTEGER NOT NULL,
      failed_count INTEGER NOT NULL,
      average_score INTEGER NOT NULL,
      score_delta INTEGER,
      regression_detected INTEGER NOT NULL DEFAULT 0,
      risk_flags_json TEXT NOT NULL,
      results_json TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES email_scheduled_jobs(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_email_scheduler_runs_job_finished
      ON email_scheduler_runs(job_id, finished_at DESC);
    CREATE INDEX IF NOT EXISTS idx_email_scheduler_runs_finished
      ON email_scheduler_runs(finished_at DESC);
  `);

  // Clear any stale locks from a prior abrupt process shutdown
  db.prepare(`UPDATE email_scheduled_jobs SET running = 0 WHERE running != 0`).run();

  dbInstance = db;
  return db;
}

export function normalizeDomainToken(raw: string): string | null {
  let candidate = raw.trim().toLowerCase();
  if (!candidate) return null;

  if (candidate.includes('@')) {
    const parts = candidate.split('@');
    candidate = parts[parts.length - 1] || '';
  }

  candidate = candidate
    .replace(/^[a-z]+:\/\//i, '')
    .split('/')[0]
    .split('?')[0]
    .split(':')[0]
    .replace(/\.$/, '')
    .trim();

  if (
    !candidate ||
    candidate.length > 253 ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(
      candidate
    )
  ) {
    return null;
  }

  return candidate;
}

export function parseAndNormalizeDomains(input: string | string[]): {
  validDomains: string[];
  invalidEntries: string[];
} {
  const rawTokens = Array.isArray(input)
    ? input.flatMap((entry) => String(entry).split(/[\s,;]+/))
    : String(input || '').split(/[\s,;]+/);

  const validSet = new Set<string>();
  const invalidEntries: string[] = [];

  for (const token of rawTokens) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    const normalized = normalizeDomainToken(trimmed);
    if (normalized) {
      validSet.add(normalized);
    } else {
      invalidEntries.push(trimmed);
    }
  }

  return {
    validDomains: Array.from(validSet).slice(0, 25),
    invalidEntries,
  };
}

function mapJobRow(row: any): ScheduledEmailJob {
  let domains: string[] = [];
  let dkimSelectors: string[] = [];
  try {
    domains = JSON.parse(row.domains_json || '[]');
  } catch {
    domains = [];
  }
  try {
    dkimSelectors = JSON.parse(row.dkim_selectors_json || '[]');
  } catch {
    dkimSelectors = [];
  }

  return {
    id: row.id,
    name: row.name,
    domains,
    dkimSelectors,
    intervalMinutes: Number(row.interval_minutes) || 60,
    status: row.status === 'paused' ? 'paused' : 'active',
    running: Boolean(row.running),
    lastRunAt: row.last_run_at || null,
    nextRunAt: row.next_run_at,
    lastScore: row.last_score === null || row.last_score === undefined ? null : Number(row.last_score),
    lastStatusTier: row.last_status_tier || null,
    lastSummary: row.last_summary || null,
    runCount: Number(row.run_count) || 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapRunSummaryRow(row: any): ScheduledEmailRunSummary {
  let domains: string[] = [];
  let riskFlags: string[] = [];
  try {
    domains = JSON.parse(row.domains_json || '[]');
  } catch {
    domains = [];
  }
  try {
    riskFlags = JSON.parse(row.risk_flags_json || '[]');
  } catch {
    riskFlags = [];
  }

  return {
    id: row.id,
    jobId: row.job_id,
    jobName: row.job_name || domains.join(', '),
    domains,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    durationMs: Number(row.duration_ms) || 0,
    triggerType: (row.trigger_type as TriggerType) || 'scheduled',
    totalDomains: Number(row.total_domains) || 0,
    passedCount: Number(row.passed_count) || 0,
    partialCount: Number(row.partial_count) || 0,
    failedCount: Number(row.failed_count) || 0,
    averageScore: Number(row.average_score) || 0,
    scoreDelta: row.score_delta === null || row.score_delta === undefined ? null : Number(row.score_delta),
    regressionDetected: Boolean(row.regression_detected),
    riskFlags,
  };
}

function extractRiskFlags(results: BulkBatchItemResult[]): string[] {
  const flags = new Set<string>();
  for (const r of results) {
    if (r.authResults.spf.status !== 'pass') {
      flags.add(r.spfRecord ? 'SPF Misconfigured' : 'SPF Missing');
    }
    if (r.authResults.dmarc.status !== 'pass') {
      flags.add(r.dmarcRecord ? 'DMARC Weak (p=none)' : 'DMARC Missing');
    }
    if (r.authResults.dkim.status !== 'pass') {
      flags.add('DKIM Unverified');
    }
    if (Array.isArray(r.blacklistedOn) && r.blacklistedOn.length > 0) {
      flags.add('DNSBL Blacklisted');
    }
    if (Array.isArray(r.mxRecords) && r.mxRecords.length === 0) {
      flags.add('Missing MX');
    }
  }
  return Array.from(flags);
}

export async function executeScheduledEmailJob(
  jobId: string,
  triggerType: TriggerType = 'scheduled'
): Promise<{ job: ScheduledEmailJob; run: ScheduledEmailRunDetail } | null> {
  const db = getDb();
  const nowStart = new Date();

  const existingRow = db.prepare(`SELECT * FROM email_scheduled_jobs WHERE id = ?`).get(jobId);
  if (!existingRow) {
    return null;
  }

  // Atomically claim job execution lock so overlapping ticks or clicks don't double-run
  const claim = db
    .prepare(
      `UPDATE email_scheduled_jobs SET running = 1, updated_at = ? WHERE id = ? AND running = 0`
    )
    .run(nowStart.toISOString(), jobId);

  if (claim.changes === 0) {
    throw new Error('This scheduled scan job is already running.');
  }

  const job = mapJobRow(existingRow);

  try {
    const auditItems = job.domains.map((domain) => ({
      type: 'address' as const,
      content: domain,
    }));

    const report = await runBulkEmailAudit(auditItems, job.dkimSelectors);
    const finishedDate = new Date();
    const finishedIso = finishedDate.toISOString();

    // Check prior run to detect regressions / score drift
    const prevRunRow = db
      .prepare(
        `SELECT average_score, failed_count FROM email_scheduler_runs WHERE job_id = ? ORDER BY finished_at DESC LIMIT 1`
      )
      .get(jobId);

    const scoreDelta =
      prevRunRow && typeof prevRunRow.average_score === 'number'
        ? report.summary.averageScore - Number(prevRunRow.average_score)
        : null;

    const regressionDetected =
      prevRunRow !== undefined &&
      ((scoreDelta !== null && scoreDelta <= -5) ||
        report.summary.failed > Number(prevRunRow.failed_count));

    const riskFlags = extractRiskFlags(report.results);
    const runId = `esrun-${crypto.randomUUID().slice(0, 12)}`;
    const nextRunIso = new Date(
      finishedDate.getTime() + Math.max(1, job.intervalMinutes) * 60_000
    ).toISOString();

    const overallTier: 'pass' | 'partial' | 'fail' =
      report.summary.averageScore >= 70
        ? 'pass'
        : report.summary.averageScore >= 35
        ? 'partial'
        : 'fail';

    const lastSummary = `${report.summary.passed}/${report.summary.total} passed • Avg ${report.summary.averageScore}/100${
      riskFlags.length > 0 ? ` • Flags: ${riskFlags.slice(0, 3).join(', ')}` : ' • Healthy posture'
    }`;

    const insertRun = db.transaction(() => {
      db.prepare(
        `INSERT INTO email_scheduler_runs (
          id, job_id, started_at, finished_at, duration_ms, trigger_type,
          total_domains, passed_count, partial_count, failed_count,
          average_score, score_delta, regression_detected, risk_flags_json, results_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        runId,
        jobId,
        nowStart.toISOString(),
        finishedIso,
        report.summary.totalDurationMs,
        triggerType,
        report.summary.total,
        report.summary.passed,
        report.summary.partial,
        report.summary.failed,
        report.summary.averageScore,
        scoreDelta,
        regressionDetected ? 1 : 0,
        JSON.stringify(riskFlags),
        JSON.stringify(report.results)
      );

      db.prepare(
        `UPDATE email_scheduled_jobs
         SET running = 0,
             last_run_at = ?,
             next_run_at = ?,
             last_score = ?,
             last_status_tier = ?,
             last_summary = ?,
             run_count = run_count + 1,
             updated_at = ?
         WHERE id = ?`
      ).run(
        finishedIso,
        nextRunIso,
        report.summary.averageScore,
        overallTier,
        lastSummary,
        finishedIso,
        jobId
      );

      // Retain latest 50 runs per job to keep DB lean
      db.prepare(
        `DELETE FROM email_scheduler_runs
         WHERE job_id = ?
           AND id NOT IN (
             SELECT id FROM email_scheduler_runs
             WHERE job_id = ?
             ORDER BY finished_at DESC
             LIMIT 50
           )`
      ).run(jobId, jobId);
    });

    insertRun();

    const updatedJobRow = db.prepare(`SELECT * FROM email_scheduled_jobs WHERE id = ?`).get(jobId);
    const updatedJob = mapJobRow(updatedJobRow);

    const runDetail: ScheduledEmailRunDetail = {
      id: runId,
      jobId,
      jobName: updatedJob.name,
      domains: updatedJob.domains,
      startedAt: nowStart.toISOString(),
      finishedAt: finishedIso,
      durationMs: report.summary.totalDurationMs,
      triggerType,
      totalDomains: report.summary.total,
      passedCount: report.summary.passed,
      partialCount: report.summary.partial,
      failedCount: report.summary.failed,
      averageScore: report.summary.averageScore,
      scoreDelta,
      regressionDetected,
      riskFlags,
      results: report.results,
    };

    return { job: updatedJob, run: runDetail };
  } catch (err) {
    db.prepare(`UPDATE email_scheduled_jobs SET running = 0, updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      jobId
    );
    throw err;
  }
}

export async function createScheduledEmailJob(options: {
  name?: string;
  domainsInput: string | string[];
  dkimSelectors?: string[];
  intervalMinutes: number;
  runImmediately?: boolean;
}): Promise<{
  job: ScheduledEmailJob;
  initialRun: ScheduledEmailRunDetail | null;
  invalidEntries: string[];
}> {
  const db = getDb();
  const { validDomains, invalidEntries } = parseAndNormalizeDomains(options.domainsInput);

  if (validDomains.length === 0) {
    throw new Error(
      'Please provide at least one valid domain name (e.g. example.com or security@example.com).'
    );
  }

  const intervalMinutes = Math.min(43_200, Math.max(1, Math.round(Number(options.intervalMinutes) || 60)));
  const cleanSelectors = Array.isArray(options.dkimSelectors)
    ? options.dkimSelectors.map((s) => String(s).trim()).filter(Boolean).slice(0, 8)
    : [];

  const label =
    (options.name || '').trim() ||
    (validDomains.length === 1
      ? validDomains[0]
      : `${validDomains[0]} (+${validDomains.length - 1} more)`);

  const now = new Date();
  const nowIso = now.toISOString();
  const nextRunIso = new Date(now.getTime() + intervalMinutes * 60_000).toISOString();
  const id = `esjob-${crypto.randomUUID().slice(0, 10)}`;

  db.prepare(
    `INSERT INTO email_scheduled_jobs (
      id, name, domains_json, dkim_selectors_json, interval_minutes,
      status, running, last_run_at, next_run_at, last_score,
      last_status_tier, last_summary, run_count, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 'active', 0, NULL, ?, NULL, NULL, NULL, 0, ?, ?)`
  ).run(
    id,
    label,
    JSON.stringify(validDomains),
    JSON.stringify(cleanSelectors),
    intervalMinutes,
    nextRunIso,
    nowIso,
    nowIso
  );

  let createdJob = mapJobRow(db.prepare(`SELECT * FROM email_scheduled_jobs WHERE id = ?`).get(id));
  let initialRun: ScheduledEmailRunDetail | null = null;

  if (options.runImmediately !== false) {
    const executed = await executeScheduledEmailJob(id, 'initial');
    if (executed) {
      createdJob = executed.job;
      initialRun = executed.run;
    }
  }

  return { job: createdJob, initialRun, invalidEntries };
}

export function updateScheduledEmailJob(
  jobId: string,
  patch: {
    name?: string;
    status?: ScheduledJobStatus;
    intervalMinutes?: number;
    domainsInput?: string | string[];
    dkimSelectors?: string[];
  }
): ScheduledEmailJob | null {
  const db = getDb();
  const existing = db.prepare(`SELECT * FROM email_scheduled_jobs WHERE id = ?`).get(jobId);
  if (!existing) return null;

  const current = mapJobRow(existing);
  const now = new Date();
  const nowIso = now.toISOString();

  let nextDomains = current.domains;
  if (patch.domainsInput !== undefined) {
    const { validDomains } = parseAndNormalizeDomains(patch.domainsInput);
    if (validDomains.length === 0) {
      throw new Error('At least one valid domain is required.');
    }
    nextDomains = validDomains;
  }

  const nextSelectors =
    patch.dkimSelectors !== undefined
      ? patch.dkimSelectors.map((s) => String(s).trim()).filter(Boolean).slice(0, 8)
      : current.dkimSelectors;

  const nextInterval =
    patch.intervalMinutes !== undefined
      ? Math.min(43_200, Math.max(1, Math.round(Number(patch.intervalMinutes) || current.intervalMinutes)))
      : current.intervalMinutes;

  const nextStatus: ScheduledJobStatus =
    patch.status === 'paused' || patch.status === 'active' ? patch.status : current.status;

  const nextName =
    patch.name !== undefined && patch.name.trim() ? patch.name.trim() : current.name;

  // Recalculate next_run_at if interval changed or resuming an overdue job
  let nextRunAt = current.nextRunAt;
  if (patch.intervalMinutes !== undefined || (current.status === 'paused' && nextStatus === 'active')) {
    const baseTime = current.lastRunAt ? new Date(current.lastRunAt).getTime() : now.getTime();
    const candidate = baseTime + nextInterval * 60_000;
    nextRunAt = new Date(Math.max(now.getTime() + 60_000, candidate)).toISOString();
  }

  db.prepare(
    `UPDATE email_scheduled_jobs
     SET name = ?,
         domains_json = ?,
         dkim_selectors_json = ?,
         interval_minutes = ?,
         status = ?,
         next_run_at = ?,
         updated_at = ?
     WHERE id = ?`
  ).run(
    nextName,
    JSON.stringify(nextDomains),
    JSON.stringify(nextSelectors),
    nextInterval,
    nextStatus,
    nextRunAt,
    nowIso,
    jobId
  );

  const updated = db.prepare(`SELECT * FROM email_scheduled_jobs WHERE id = ?`).get(jobId);
  return updated ? mapJobRow(updated) : null;
}

export function deleteScheduledEmailJob(jobId: string): boolean {
  const db = getDb();
  const res = db.prepare(`DELETE FROM email_scheduled_jobs WHERE id = ?`).run(jobId);
  return res.changes > 0;
}

export function deleteScheduledRunRecord(runId: string): boolean {
  const db = getDb();
  const res = db.prepare(`DELETE FROM email_scheduler_runs WHERE id = ?`).run(runId);
  return res.changes > 0;
}

export function getScheduledRunDetail(runId: string): ScheduledEmailRunDetail | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT r.*, j.name AS job_name, j.domains_json AS domains_json
       FROM email_scheduler_runs r
       LEFT JOIN email_scheduled_jobs j ON j.id = r.job_id
       WHERE r.id = ?`
    )
    .get(runId);
  if (!row) return null;

  const summary = mapRunSummaryRow(row);
  let results: BulkBatchItemResult[] = [];
  try {
    results = JSON.parse(row.results_json || '[]');
  } catch {
    results = [];
  }

  return {
    ...summary,
    results,
  };
}

export function getSchedulerSnapshot(limitRuns = 50): SchedulerStateSnapshot {
  const db = getDb();

  const jobRows = db
    .prepare(`SELECT * FROM email_scheduled_jobs ORDER BY created_at DESC`)
    .all();
  const jobs = jobRows.map(mapJobRow);

  const runRows = db
    .prepare(
      `SELECT r.id, r.job_id, r.started_at, r.finished_at, r.duration_ms, r.trigger_type,
              r.total_domains, r.passed_count, r.partial_count, r.failed_count,
              r.average_score, r.score_delta, r.regression_detected, r.risk_flags_json,
              j.name AS job_name, j.domains_json AS domains_json
       FROM email_scheduler_runs r
       LEFT JOIN email_scheduled_jobs j ON j.id = r.job_id
       ORDER BY r.finished_at DESC
       LIMIT ?`
    )
    .all(limitRuns);

  const recentRuns = runRows.map(mapRunSummaryRow);

  const statsRow = db
    .prepare(
      `SELECT COUNT(*) AS total_runs,
              COALESCE(SUM(CASE WHEN regression_detected = 1 THEN 1 ELSE 0 END), 0) AS regressions
       FROM email_scheduler_runs`
    )
    .get();

  return {
    jobs,
    recentRuns,
    stats: {
      totalJobs: jobs.length,
      activeJobs: jobs.filter((j) => j.status === 'active').length,
      pausedJobs: jobs.filter((j) => j.status === 'paused').length,
      totalRuns: Number(statsRow?.total_runs || 0),
      regressionsDetected: Number(statsRow?.regressions || 0),
    },
  };
}

async function processDueJobsTick(): Promise<void> {
  if (tickInFlight) return;
  tickInFlight = true;
  try {
    const db = getDb();
    const nowIso = new Date().toISOString();
    const dueRows = db
      .prepare(
        `SELECT id FROM email_scheduled_jobs
         WHERE status = 'active' AND running = 0 AND next_run_at <= ?
         ORDER BY next_run_at ASC
         LIMIT 5`
      )
      .all(nowIso);

    for (const row of dueRows) {
      try {
        await executeScheduledEmailJob(row.id, 'scheduled');
      } catch (err: any) {
        console.error(`[EmailScheduler] Scheduled execution failed for ${row.id}:`, err?.message || err);
      }
    }
  } catch (err: any) {
    console.error('[EmailScheduler] Tick error:', err?.message || err);
  } finally {
    tickInFlight = false;
  }
}

export function startEmailSchedulerDaemon(): void {
  if (daemonStarted) return;
  daemonStarted = true;
  getDb();

  const timer = setInterval(() => {
    void processDueJobsTick();
  }, 15_000);

  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  // Catch any overdue jobs shortly after boot
  setTimeout(() => {
    void processDueJobsTick();
  }, 3000);

  console.log('[EmailScheduler] Background domain security scan daemon active (15s tick, SQLite persisted).');
}
