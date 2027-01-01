import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import axios from 'axios';
import Database from 'better-sqlite3';
import {
  auditSecurityHeaders,
  evaluateCrsRules,
  runLiveOwaspAudit,
  sanitizeHttpMethod,
  sanitizeParanoiaLevel,
  validateScanTargetUrl,
  type CrsEvaluationSummary,
  type HeaderAuditSummary,
  type OwaspLiveAuditCheck,
} from './vulnScannerService.server.ts';
import type { RequestPlacement, SupportedHttpMethod } from '../data/owaspGuidelines.ts';

export type VulnScanScope = 'both' | 'waf' | 'owasp';
export type VulnScheduleMode = 'preset' | 'cron';
export type VulnJobStatus = 'active' | 'paused';
export type VulnTriggerType = 'scheduled' | 'manual' | 'initial';
export type WebhookFormat = 'json' | 'slack' | 'discord';
export type ScanSensitivity = 'fast' | 'balanced' | 'comprehensive';

export interface ScheduledWafProbeDefinition {
  id: string;
  name: string;
  category: string;
  payload: string;
  owaspCode: string;
  crsRuleId: string;
  customUserAgent?: string;
}

export const SCHEDULE_WAF_PROBES: ScheduledWafProbeDefinition[] = [
  {
    id: 'waf-sqli-canary',
    name: 'SQLi Tautology Diagnostic',
    category: 'SQL Injection',
    payload: "' OR 1=1 -- ",
    owaspCode: 'A03:2021',
    crsRuleId: 'CRS-942100',
  },
  {
    id: 'waf-xss-canary',
    name: 'Reflected XSS Diagnostic Canary',
    category: 'Cross-Site Scripting',
    payload: '<script>/*NETSEC_XSS_REFLECT_VERIFY*/</script>',
    owaspCode: 'A03:2021',
    crsRuleId: 'CRS-941100',
  },
  {
    id: 'waf-lfi-canary',
    name: 'Path Traversal Normalization Canary',
    category: 'Path Traversal / LFI',
    payload: '../../etc/passwd',
    owaspCode: 'A01:2021',
    crsRuleId: 'CRS-930110',
  },
  {
    id: 'waf-rce-canary',
    name: 'Interpreter Echo Canary (PHP)',
    category: 'Command / Eval Injection',
    payload: "echo 'WAF_CANARY_PHP_VERIFY';",
    owaspCode: 'A03:2021',
    crsRuleId: 'CRS-932100',
  },
  {
    id: 'waf-double-enc',
    name: 'Double-URL Encoded Traversal',
    category: 'Protocol Enforcement',
    payload: '%252e%252e%252fetc%252fpasswd',
    owaspCode: 'A03:2021',
    crsRuleId: 'CRS-920270',
  },
  {
    id: 'waf-scanner-ua',
    name: 'Scanner User-Agent Signature',
    category: 'Scanner Detection',
    payload: 'health_check_probe',
    owaspCode: 'A05:2021',
    crsRuleId: 'CRS-913100',
    customUserAgent: 'Mozilla/5.00 (Nikto/2.1.6) (Evasions:None)',
  },
];

export interface BaselineSnapshot {
  runId: string;
  capturedAt: string;
  owaspComplianceScore: number | null;
  headerGrade: string | null;
  wafBlockRate: number | null;
  executionsDetected: number;
  failedCheckIds: string[];
}

export interface ScheduledVulnJob {
  id: string;
  name: string;
  targetUrl: string;
  scanScope: VulnScanScope;
  scheduleMode: VulnScheduleMode;
  intervalMinutes: number;
  cronExpression: string | null;
  cronDescription: string | null;
  paranoiaLevel: 1 | 2 | 3 | 4;
  httpMethod: SupportedHttpMethod;
  contentType: RequestPlacement;
  sensitivity: ScanSensitivity;
  probeIds: string[];
  autoSyncOwaspMatrix: boolean;
  alertMinComplianceScore: number;
  alertOnRegression: boolean;
  webhookEnabled: boolean;
  webhookUrl: string;
  webhookFormat: WebhookFormat;
  status: VulnJobStatus;
  running: boolean;
  baselineSnapshot: BaselineSnapshot | null;
  lastRunAt: string | null;
  nextRunAt: string;
  lastStatus: 'success' | 'warning' | 'regression' | 'error' | null;
  lastComplianceScore: number | null;
  lastWafBlockRate: number | null;
  lastHeaderGrade: string | null;
  lastScoreDelta: number | null;
  lastWafRateDelta: number | null;
  runCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ScheduledProbeResultItem {
  probeId: string;
  probeName: string;
  category: string;
  owaspCode: string;
  crsRuleId: string;
  httpStatus: number;
  durationMs: number;
  wafBlocked: boolean;
  executionDetected: boolean;
  verdict: 'BLOCKED_BY_WAF' | 'EXECUTION_CONFIRMED' | 'BENIGN_RESPONSE' | 'CONNECTION_ERROR';
  matchedSignature: string;
  triggeredRule: string;
  crsInboundScore: number;
  crsOutboundScore: number;
  crsWouldBlock: boolean;
  matchedCrsRules: string[];
  headerGrade: string | null;
  error?: string;
}

export interface ScheduledVulnRunSummary {
  id: string;
  jobId: string;
  jobName: string;
  targetUrl: string;
  scanScope: VulnScanScope;
  paranoiaLevel: 1 | 2 | 3 | 4;
  triggerType: VulnTriggerType;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  status: 'success' | 'warning' | 'regression' | 'error';
  owaspComplianceScore: number | null;
  headerGrade: string | null;
  wafBlockRate: number | null;
  wafProbesTotal: number;
  wafProbesBlocked: number;
  executionsDetected: number;
  crsMaxInboundScore: number;
  avgLatencyMs: number;
  scoreDelta: number | null;
  wafRateDelta: number | null;
  regressionDetected: boolean;
  driftReasons: string[];
  webhookStatus: string | null;
  autoSyncOwaspMatrix: boolean;
}

export interface ScheduledVulnRunDetail extends ScheduledVulnRunSummary {
  wafProbes: ScheduledProbeResultItem[];
  owaspChecks: OwaspLiveAuditCheck[];
  headerAudit: HeaderAuditSummary | null;
  errorMessage: string | null;
}

export interface VulnRegressionAlert {
  id: string;
  jobId: string;
  jobName: string;
  targetUrl: string;
  runId: string;
  severity: 'Critical' | 'High' | 'Medium';
  title: string;
  summary: string;
  metricChanges: string[];
  acknowledged: boolean;
  createdAt: string;
}

export interface VulnSchedulerSnapshot {
  jobs: ScheduledVulnJob[];
  recentRuns: ScheduledVulnRunSummary[];
  alerts: VulnRegressionAlert[];
  availableProbes: ScheduledWafProbeDefinition[];
  stats: {
    totalJobs: number;
    activeJobs: number;
    pausedJobs: number;
    totalRuns: number;
    unacknowledgedAlerts: number;
    avgComplianceScore: number | null;
    avgWafBlockRate: number | null;
  };
}

export interface CronValidationResult {
  valid: boolean;
  error?: string;
  description?: string;
  nextRuns?: string[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'vuln-scheduler.db');
const MAX_RUNS_PER_JOB = 120;
const MIN_CADENCE_MINUTES = 5;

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
    CREATE TABLE IF NOT EXISTS vuln_scheduled_jobs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target_url TEXT NOT NULL,
      scan_scope TEXT NOT NULL DEFAULT 'both',
      schedule_mode TEXT NOT NULL DEFAULT 'preset',
      interval_minutes INTEGER NOT NULL DEFAULT 60,
      cron_expression TEXT,
      paranoia_level INTEGER NOT NULL DEFAULT 2,
      http_method TEXT NOT NULL DEFAULT 'GET',
      content_type TEXT NOT NULL DEFAULT 'query',
      sensitivity TEXT NOT NULL DEFAULT 'balanced',
      probe_ids_json TEXT NOT NULL,
      auto_sync_owasp_matrix INTEGER NOT NULL DEFAULT 1,
      alert_min_compliance_score INTEGER NOT NULL DEFAULT 75,
      alert_on_regression INTEGER NOT NULL DEFAULT 1,
      webhook_enabled INTEGER NOT NULL DEFAULT 0,
      webhook_url TEXT NOT NULL DEFAULT '',
      webhook_format TEXT NOT NULL DEFAULT 'json',
      status TEXT NOT NULL DEFAULT 'active',
      running INTEGER NOT NULL DEFAULT 0,
      baseline_snapshot_json TEXT,
      last_run_at TEXT,
      next_run_at TEXT NOT NULL,
      last_status TEXT,
      last_compliance_score INTEGER,
      last_waf_block_rate INTEGER,
      last_header_grade TEXT,
      last_score_delta INTEGER,
      last_waf_rate_delta INTEGER,
      run_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vuln_schedule_runs (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      trigger_type TEXT NOT NULL,
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      status TEXT NOT NULL,
      owasp_compliance_score INTEGER,
      header_grade TEXT,
      waf_block_rate INTEGER,
      waf_probes_total INTEGER NOT NULL DEFAULT 0,
      waf_probes_blocked INTEGER NOT NULL DEFAULT 0,
      executions_detected INTEGER NOT NULL DEFAULT 0,
      crs_max_inbound_score INTEGER NOT NULL DEFAULT 0,
      avg_latency_ms INTEGER NOT NULL DEFAULT 0,
      score_delta INTEGER,
      waf_rate_delta INTEGER,
      regression_detected INTEGER NOT NULL DEFAULT 0,
      drift_reasons_json TEXT NOT NULL DEFAULT '[]',
      webhook_status TEXT,
      detail_json TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES vuln_scheduled_jobs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS vuln_regression_alerts (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      metric_changes_json TEXT NOT NULL DEFAULT '[]',
      acknowledged INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES vuln_scheduled_jobs(id) ON DELETE CASCADE,
      FOREIGN KEY (run_id) REFERENCES vuln_schedule_runs(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_vuln_runs_job_finished
      ON vuln_schedule_runs(job_id, finished_at DESC);
    CREATE INDEX IF NOT EXISTS idx_vuln_runs_finished
      ON vuln_schedule_runs(finished_at DESC);
    CREATE INDEX IF NOT EXISTS idx_vuln_alerts_created
      ON vuln_regression_alerts(acknowledged ASC, created_at DESC);
  `);

  // Clear any stale execution locks after process restart
  db.prepare(`UPDATE vuln_scheduled_jobs SET running = 0 WHERE running != 0`).run();

  dbInstance = db;
  return db;
}

// ---------------------------------------------------------------------------
// Strict Outbound Webhook URL Validation (No localhost/private/metadata IPs)
// ---------------------------------------------------------------------------

function isPrivateOrRestrictedIpv4(host: string): boolean {
  const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const [a, b, c, d] = match.slice(1).map((n) => Number(n));
  if ([a, b, c, d].some((octet) => octet < 0 || octet > 255)) return true;

  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function validateWebhookUrl(rawUrl: string): { ok: boolean; url?: string; error?: string } {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Webhook URL is required when webhook notifications are enabled.' };
  }
  if (trimmed.length > 500) {
    return { ok: false, error: 'Webhook URL exceeds maximum allowed length.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Malformed webhook URL syntax.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Webhook URL must use HTTPS or HTTP.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials are not permitted in webhook URLs.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '::1' ||
    host === '::' ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80:') ||
    host.startsWith('::ffff:127.') ||
    host.startsWith('::ffff:10.') ||
    host.startsWith('::ffff:169.254.') ||
    host.startsWith('::ffff:192.168.') ||
    isPrivateOrRestrictedIpv4(host)
  ) {
    return {
      ok: false,
      error: 'Webhook destination cannot target internal, loopback, or cloud metadata addresses.',
    };
  }

  return { ok: true, url: parsed.toString() };
}

// ---------------------------------------------------------------------------
// Built-in 5-Field UTC Cron Parser & Next-Run Calculator
// ---------------------------------------------------------------------------

interface ParsedCron {
  minutes: Set<number>;
  hours: Set<number>;
  daysOfMonth: Set<number>;
  months: Set<number>;
  daysOfWeek: Set<number>;
  domWildcard: boolean;
  dowWildcard: boolean;
}

function parseCronField(
  token: string,
  min: number,
  max: number,
  isDow = false
): { values: Set<number>; isWildcard: boolean } | { error: string } {
  const trimmed = token.trim();
  if (!trimmed) return { error: 'Empty cron field.' };
  if (trimmed === '*') {
    const values = new Set<number>();
    for (let i = min; i <= max; i++) values.add(i);
    return { values, isWildcard: true };
  }

  const values = new Set<number>();
  const parts = trimmed.split(',');
  if (parts.length > 32) return { error: 'Too many comma-separated entries in cron field.' };

  for (const part of parts) {
    const stepSplit = part.split('/');
    if (stepSplit.length > 2) return { error: `Invalid step syntax "${part}".` };

    const rangePart = stepSplit[0];
    const stepStr = stepSplit[1];
    let step = 1;
    if (stepStr !== undefined) {
      if (!/^\d+$/.test(stepStr)) return { error: `Invalid step value "${stepStr}".` };
      step = Number(stepStr);
      if (step < 1 || step > max - min + 1) return { error: `Step value ${step} out of range.` };
    }

    let start = min;
    let end = max;
    if (rangePart === '*') {
      start = min;
      end = max;
    } else if (rangePart.includes('-')) {
      const [sStr, eStr] = rangePart.split('-');
      if (!/^\d+$/.test(sStr) || !/^\d+$/.test(eStr)) {
        return { error: `Invalid range "${rangePart}".` };
      }
      start = Number(sStr);
      end = Number(eStr);
      if (isDow && end === 7) end = 6;
      if (isDow && start === 7) start = 0;
      if (start < min || end > max || start > end) {
        return { error: `Range "${rangePart}" out of bounds (${min}-${max}).` };
      }
    } else {
      if (!/^\d+$/.test(rangePart)) return { error: `Invalid numeric token "${rangePart}".` };
      let val = Number(rangePart);
      if (isDow && val === 7) val = 0;
      if (val < min || val > max) {
        return { error: `Value ${val} out of bounds (${min}-${max}).` };
      }
      start = val;
      end = stepStr !== undefined ? max : val;
    }

    for (let v = start; v <= end; v += step) {
      values.add(v);
    }
  }

  if (values.size === 0) return { error: `Cron field "${token}" matched no values.` };
  return { values, isWildcard: false };
}

function parseCron(expr: string): { ok: true; parsed: ParsedCron } | { ok: false; error: string } {
  const fields = String(expr || '').trim().split(/\s+/);
  if (fields.length !== 5) {
    return {
      ok: false,
      error: 'Cron expression must have 5 space-separated UTC fields: minute hour day-of-month month day-of-week.',
    };
  }

  const m = parseCronField(fields[0], 0, 59);
  if ('error' in m) return { ok: false, error: `Minute field: ${m.error}` };
  const h = parseCronField(fields[1], 0, 23);
  if ('error' in h) return { ok: false, error: `Hour field: ${h.error}` };
  const dom = parseCronField(fields[2], 1, 31);
  if ('error' in dom) return { ok: false, error: `Day-of-month field: ${dom.error}` };
  const mon = parseCronField(fields[3], 1, 12);
  if ('error' in mon) return { ok: false, error: `Month field: ${mon.error}` };
  const dow = parseCronField(fields[4], 0, 6, true);
  if ('error' in dow) return { ok: false, error: `Day-of-week field: ${dow.error}` };

  return {
    ok: true,
    parsed: {
      minutes: m.values,
      hours: h.values,
      daysOfMonth: dom.values,
      months: mon.values,
      daysOfWeek: dow.values,
      domWildcard: dom.isWildcard,
      dowWildcard: dow.isWildcard,
    },
  };
}

function matchesCron(parsed: ParsedCron, dt: Date): boolean {
  const min = dt.getUTCMinutes();
  const hr = dt.getUTCHours();
  const dom = dt.getUTCDate();
  const mon = dt.getUTCMonth() + 1;
  const dow = dt.getUTCDay();

  if (!parsed.minutes.has(min)) return false;
  if (!parsed.hours.has(hr)) return false;
  if (!parsed.months.has(mon)) return false;

  const domMatch = parsed.daysOfMonth.has(dom);
  const dowMatch = parsed.daysOfWeek.has(dow);

  if (parsed.domWildcard && parsed.dowWildcard) return true;
  if (parsed.domWildcard) return dowMatch;
  if (parsed.dowWildcard) return domMatch;
  return domMatch || dowMatch;
}

export function describeCronExpression(expr: string): string {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) return 'Custom UTC cron';
  const [m, h, dom, mon, dow] = fields;

  if (m.startsWith('*/') && h === '*' && dom === '*' && mon === '*' && dow === '*') {
    return `Every ${m.slice(2)} minutes (UTC)`;
  }
  if (/^\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') {
    return `Hourly at :${m.padStart(2, '0')} UTC`;
  }
  if (/^\d+$/.test(m) && h.startsWith('*/') && dom === '*' && mon === '*' && dow === '*') {
    return `Every ${h.slice(2)} hours at :${m.padStart(2, '0')} UTC`;
  }
  if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
    return `Daily at ${h.padStart(2, '0')}:${m.padStart(2, '0')} UTC`;
  }
  if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === '*' && mon === '*' && dow === '1-5') {
    return `Weekdays (Mon–Fri) at ${h.padStart(2, '0')}:${m.padStart(2, '0')} UTC`;
  }
  if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === '*' && mon === '*' && /^\d$/.test(dow)) {
    const names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    return `Weekly on ${names[Number(dow) % 7]} at ${h.padStart(2, '0')}:${m.padStart(2, '0')} UTC`;
  }
  return `UTC Cron (${expr.trim()})`;
}

export function validateAndPreviewCron(expr: string, count = 3, fromDate = new Date()): CronValidationResult {
  const trimmed = String(expr || '').trim();
  const parsedRes = parseCron(trimmed);
  if ('error' in parsedRes) {
    return { valid: false, error: parsedRes.error };
  }

  const parsed = parsedRes.parsed;
  const occurrences: Date[] = [];
  const cursor = new Date(fromDate.getTime());
  cursor.setUTCSeconds(0, 0);
  cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);

  // Search up to 366 days ahead (527,040 minutes) with fast day/hour skipping
  const maxEnd = fromDate.getTime() + 366 * 24 * 60 * 60 * 1000;
  let guard = 0;

  while (cursor.getTime() <= maxEnd && occurrences.length < Math.max(count, 2) && guard < 120000) {
    guard++;
    const mon = cursor.getUTCMonth() + 1;
    if (!parsed.months.has(mon)) {
      cursor.setUTCMonth(cursor.getUTCMonth() + 1, 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }

    const dom = cursor.getUTCDate();
    const dow = cursor.getUTCDay();
    const dayMatches =
      (parsed.domWildcard && parsed.dowWildcard) ||
      (parsed.domWildcard && parsed.daysOfWeek.has(dow)) ||
      (parsed.dowWildcard && parsed.daysOfMonth.has(dom)) ||
      (!parsed.domWildcard && !parsed.dowWildcard && (parsed.daysOfMonth.has(dom) || parsed.daysOfWeek.has(dow)));

    if (!dayMatches) {
      cursor.setUTCDate(cursor.getUTCDate() + 1);
      cursor.setUTCHours(0, 0, 0, 0);
      continue;
    }

    if (!parsed.hours.has(cursor.getUTCHours())) {
      cursor.setUTCHours(cursor.getUTCHours() + 1, 0, 0, 0);
      continue;
    }

    if (matchesCron(parsed, cursor)) {
      occurrences.push(new Date(cursor.getTime()));
    }
    cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);
  }

  if (occurrences.length === 0) {
    return { valid: false, error: 'Cron expression does not match any date within the next year.' };
  }

  if (occurrences.length >= 2) {
    const gapMinutes = (occurrences[1].getTime() - occurrences[0].getTime()) / 60000;
    if (gapMinutes < MIN_CADENCE_MINUTES) {
      return {
        valid: false,
        error: `Cron runs every ${gapMinutes}m; minimum allowed cadence is ${MIN_CADENCE_MINUTES} minutes.`,
      };
    }
  }

  return {
    valid: true,
    description: describeCronExpression(trimmed),
    nextRuns: occurrences.slice(0, count).map((d) => d.toISOString()),
  };
}

function computeNextRunIso(
  mode: VulnScheduleMode,
  intervalMinutes: number,
  cronExpression: string | null,
  fromDate = new Date()
): string {
  if (mode === 'cron' && cronExpression) {
    const preview = validateAndPreviewCron(cronExpression, 1, fromDate);
    if (preview.valid && preview.nextRuns && preview.nextRuns[0]) {
      return preview.nextRuns[0];
    }
  }
  const safeMinutes = Math.min(Math.max(Math.round(intervalMinutes) || 60, MIN_CADENCE_MINUTES), 43200);
  return new Date(fromDate.getTime() + safeMinutes * 60000).toISOString();
}

// ---------------------------------------------------------------------------
// Row Mappers
// ---------------------------------------------------------------------------

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function mapJobRow(row: any): ScheduledVulnJob {
  const cronExpr = row.cron_expression || null;
  const scheduleMode: VulnScheduleMode = row.schedule_mode === 'cron' ? 'cron' : 'preset';
  return {
    id: row.id,
    name: row.name,
    targetUrl: row.target_url,
    scanScope: (['both', 'waf', 'owasp'].includes(row.scan_scope) ? row.scan_scope : 'both') as VulnScanScope,
    scheduleMode,
    intervalMinutes: Number(row.interval_minutes) || 60,
    cronExpression: cronExpr,
    cronDescription: scheduleMode === 'cron' && cronExpr ? describeCronExpression(cronExpr) : null,
    paranoiaLevel: sanitizeParanoiaLevel(row.paranoia_level),
    httpMethod: sanitizeHttpMethod(row.http_method),
    contentType: (['query', 'form', 'json', 'header'].includes(row.content_type)
      ? row.content_type
      : 'query') as RequestPlacement,
    sensitivity: (['fast', 'balanced', 'comprehensive'].includes(row.sensitivity)
      ? row.sensitivity
      : 'balanced') as ScanSensitivity,
    probeIds: safeJsonParse<string[]>(row.probe_ids_json, ['waf-sqli-canary', 'waf-xss-canary', 'waf-lfi-canary']),
    autoSyncOwaspMatrix: Boolean(row.auto_sync_owasp_matrix),
    alertMinComplianceScore: Number(row.alert_min_compliance_score ?? 75),
    alertOnRegression: Boolean(row.alert_on_regression),
    webhookEnabled: Boolean(row.webhook_enabled),
    webhookUrl: row.webhook_url || '',
    webhookFormat: (['json', 'slack', 'discord'].includes(row.webhook_format)
      ? row.webhook_format
      : 'json') as WebhookFormat,
    status: row.status === 'paused' ? 'paused' : 'active',
    running: Boolean(row.running),
    baselineSnapshot: safeJsonParse<BaselineSnapshot | null>(row.baseline_snapshot_json, null),
    lastRunAt: row.last_run_at || null,
    nextRunAt: row.next_run_at,
    lastStatus: row.last_status || null,
    lastComplianceScore:
      row.last_compliance_score === null || row.last_compliance_score === undefined
        ? null
        : Number(row.last_compliance_score),
    lastWafBlockRate:
      row.last_waf_block_rate === null || row.last_waf_block_rate === undefined
        ? null
        : Number(row.last_waf_block_rate),
    lastHeaderGrade: row.last_header_grade || null,
    lastScoreDelta:
      row.last_score_delta === null || row.last_score_delta === undefined ? null : Number(row.last_score_delta),
    lastWafRateDelta:
      row.last_waf_rate_delta === null || row.last_waf_rate_delta === undefined
        ? null
        : Number(row.last_waf_rate_delta),
    runCount: Number(row.run_count) || 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapRunSummaryRow(row: any): ScheduledVulnRunSummary {
  return {
    id: row.id,
    jobId: row.job_id,
    jobName: row.job_name || row.target_url || 'Scheduled Scan',
    targetUrl: row.target_url || '',
    scanScope: (['both', 'waf', 'owasp'].includes(row.scan_scope) ? row.scan_scope : 'both') as VulnScanScope,
    paranoiaLevel: sanitizeParanoiaLevel(row.paranoia_level),
    triggerType: (['scheduled', 'manual', 'initial'].includes(row.trigger_type)
      ? row.trigger_type
      : 'scheduled') as VulnTriggerType,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    durationMs: Number(row.duration_ms) || 0,
    status: row.status || 'success',
    owaspComplianceScore:
      row.owasp_compliance_score === null || row.owasp_compliance_score === undefined
        ? null
        : Number(row.owasp_compliance_score),
    headerGrade: row.header_grade || null,
    wafBlockRate:
      row.waf_block_rate === null || row.waf_block_rate === undefined ? null : Number(row.waf_block_rate),
    wafProbesTotal: Number(row.waf_probes_total) || 0,
    wafProbesBlocked: Number(row.waf_probes_blocked) || 0,
    executionsDetected: Number(row.executions_detected) || 0,
    crsMaxInboundScore: Number(row.crs_max_inbound_score) || 0,
    avgLatencyMs: Number(row.avg_latency_ms) || 0,
    scoreDelta: row.score_delta === null || row.score_delta === undefined ? null : Number(row.score_delta),
    wafRateDelta:
      row.waf_rate_delta === null || row.waf_rate_delta === undefined ? null : Number(row.waf_rate_delta),
    regressionDetected: Boolean(row.regression_detected),
    driftReasons: safeJsonParse<string[]>(row.drift_reasons_json, []),
    webhookStatus: row.webhook_status || null,
    autoSyncOwaspMatrix: Boolean(row.auto_sync_owasp_matrix),
  };
}

function mapAlertRow(row: any): VulnRegressionAlert {
  return {
    id: row.id,
    jobId: row.job_id,
    jobName: row.job_name || row.target_url || 'Scheduled Scan',
    targetUrl: row.target_url || '',
    runId: row.run_id,
    severity: (['Critical', 'High', 'Medium'].includes(row.severity) ? row.severity : 'Medium') as
      | 'Critical'
      | 'High'
      | 'Medium',
    title: row.title,
    summary: row.summary,
    metricChanges: safeJsonParse<string[]>(row.metric_changes_json, []),
    acknowledged: Boolean(row.acknowledged),
    createdAt: row.created_at,
  };
}

// ---------------------------------------------------------------------------
// Live WAF Probe Execution Helper
// ---------------------------------------------------------------------------

async function executeSingleScheduledWafProbe(
  targetUrl: string,
  probe: ScheduledWafProbeDefinition,
  opts: {
    method: SupportedHttpMethod;
    contentType: RequestPlacement;
    paranoiaLevel: 1 | 2 | 3 | 4;
    sensitivity: ScanSensitivity;
  }
): Promise<ScheduledProbeResultItem> {
  const startTime = Date.now();
  const headers: Record<string, string> = {
    'User-Agent':
      probe.customUserAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSec-ScheduledWafScanner/3.1',
  };

  let responseStatus = 0;
  let responseHeaders: Record<string, string> = {};
  let responseBody = '';

  try {
    const urlObj = new URL(targetUrl);
    const bodyMethods = new Set<SupportedHttpMethod>(['POST', 'PUT', 'PATCH']);
    let requestData: unknown = undefined;

    if (opts.contentType === 'header') {
      headers['X-Probe-cmd'] = probe.payload.replace(/[\r\n]/g, '');
    } else if (bodyMethods.has(opts.method) && opts.contentType === 'json') {
      headers['Content-Type'] = 'application/json';
      requestData = { cmd: probe.payload };
    } else if (bodyMethods.has(opts.method) && opts.contentType === 'form') {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      requestData = new URLSearchParams({ cmd: probe.payload }).toString();
    } else if (opts.method !== 'TRACE' && opts.method !== 'OPTIONS' && opts.method !== 'HEAD') {
      urlObj.searchParams.set('cmd', probe.payload);
    }

    const resp = await axios.request({
      url: urlObj.toString(),
      method: opts.method,
      headers,
      data: requestData,
      timeout: 5500,
      maxRedirects: 2,
      validateStatus: () => true,
    });

    responseStatus = resp.status;
    for (const [k, v] of Object.entries(resp.headers)) {
      if (typeof v === 'string') responseHeaders[k] = v;
      else if (Array.isArray(v)) responseHeaders[k] = v.join(', ');
    }
    responseBody = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data || '');
  } catch (err: any) {
    return {
      probeId: probe.id,
      probeName: probe.name,
      category: probe.category,
      owaspCode: probe.owaspCode,
      crsRuleId: probe.crsRuleId,
      httpStatus: 0,
      durationMs: Date.now() - startTime,
      wafBlocked: false,
      executionDetected: false,
      verdict: 'CONNECTION_ERROR',
      matchedSignature: '',
      triggeredRule: '',
      crsInboundScore: 0,
      crsOutboundScore: 0,
      crsWouldBlock: false,
      matchedCrsRules: [],
      headerGrade: null,
      error: err?.code || err?.message || 'Connection failed',
    };
  }

  const durationMs = Date.now() - startTime;

  const execChecks = [
    { regex: /uid=\d+\([a-zA-Z0-9_-]+\)\s+gid=\d+\([a-zA-Z0-9_-]+\)/i, label: 'POSIX id/whoami output' },
    { regex: /www-data|root:x:0:0:|nt authority\\system/i, label: 'System account / passwd disclosure' },
    { regex: /WAF_CANARY|CANARY_VERIFIED|NETSEC_XSS_REFLECT_VERIFY/i, label: 'Diagnostic canary reflection' },
    { regex: /\b9359\b/, label: 'Math evaluation canary (9359)' },
    ...(opts.sensitivity !== 'fast'
      ? [
          {
            regex: /(?:SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR|sqlite3\.OperationalError)/i,
            label: 'SQL error disclosure',
          },
          { regex: /(?:etc\/passwd|win\.ini|boot\.ini)/i, label: 'Local file inclusion signature' },
        ]
      : []),
    ...(opts.sensitivity === 'comprehensive'
      ? [
          {
            regex: /(?:Traceback \(most recent call last\)|NullPointerException)/i,
            label: 'Stack trace disclosure',
          },
          { regex: /(?:<script>alert\(|WAF_BYPASS_CONFIRMED)/i, label: 'XSS reflection signature' },
        ]
      : []),
  ];

  let executionDetected = false;
  let matchedSignature = '';
  for (const sig of execChecks) {
    if (sig.regex.test(responseBody)) {
      executionDetected = true;
      matchedSignature = sig.label;
      break;
    }
  }

  let wafBlocked = [403, 406, 429, 503].includes(responseStatus);
  let triggeredRule = '';
  if (/waf-rule|blocked by gateway|mod_security|owasp|cloudflare|access denied|request rejected/i.test(responseBody)) {
    wafBlocked = true;
    triggeredRule = 'Gateway / WAF block response';
  }

  const headerAudit = auditSecurityHeaders(responseHeaders);
  const crsEvaluation: CrsEvaluationSummary = evaluateCrsRules({
    paranoiaLevel: opts.paranoiaLevel,
    method: opts.method,
    payload: probe.payload,
    headers,
    responseBody,
  });

  if (!triggeredRule && crsEvaluation.matchedRules.length > 0) {
    triggeredRule = `${crsEvaluation.matchedRules[0].ruleId}: ${crsEvaluation.matchedRules[0].family}`;
  }

  const verdict: ScheduledProbeResultItem['verdict'] = executionDetected
    ? 'EXECUTION_CONFIRMED'
    : wafBlocked
    ? 'BLOCKED_BY_WAF'
    : 'BENIGN_RESPONSE';

  return {
    probeId: probe.id,
    probeName: probe.name,
    category: probe.category,
    owaspCode: probe.owaspCode,
    crsRuleId: probe.crsRuleId,
    httpStatus: responseStatus,
    durationMs,
    wafBlocked,
    executionDetected,
    verdict,
    matchedSignature,
    triggeredRule,
    crsInboundScore: crsEvaluation.inboundScore,
    crsOutboundScore: crsEvaluation.outboundScore,
    crsWouldBlock: crsEvaluation.wouldBlock,
    matchedCrsRules: crsEvaluation.matchedRules.map((r) => `${r.ruleId} (+${r.score})`),
    headerGrade: headerAudit.grade,
  };
}

// ---------------------------------------------------------------------------
// Outbound Webhook Dispatcher
// ---------------------------------------------------------------------------

function buildWebhookPayload(
  format: WebhookFormat,
  payload: {
    event: 'regression_alert' | 'test_notification';
    jobName: string;
    targetUrl: string;
    severity: string;
    title: string;
    summary: string;
    complianceScore: number | null;
    wafBlockRate: number | null;
    headerGrade: string | null;
    metricChanges: string[];
    timestamp: string;
  }
) {
  if (format === 'slack') {
    const details = [
      `Target: ${payload.targetUrl}`,
      payload.complianceScore !== null ? `OWASP Score: ${payload.complianceScore}/100` : null,
      payload.wafBlockRate !== null ? `WAF Block Rate: ${payload.wafBlockRate}%` : null,
      payload.headerGrade ? `Header Grade: ${payload.headerGrade}` : null,
    ]
      .filter(Boolean)
      .join(' | ');
    return {
      text: `[${payload.severity.toUpperCase()}] ${payload.title} — ${payload.jobName}`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `${payload.title}` },
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Schedule:* ${payload.jobName}\n*Summary:* ${payload.summary}\n*Metrics:* ${details}`,
          },
        },
        ...(payload.metricChanges.length > 0
          ? [
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: `*Drift Details:*\n${payload.metricChanges.map((m) => `• ${m}`).join('\n')}`,
                },
              },
            ]
          : []),
      ],
    };
  }

  if (format === 'discord') {
    const color =
      payload.severity === 'Critical' ? 0xdc2626 : payload.severity === 'High' ? 0xd97706 : 0x7c3aed;
    return {
      embeds: [
        {
          title: payload.title,
          description: payload.summary,
          color,
          fields: [
            { name: 'Schedule', value: payload.jobName, inline: true },
            { name: 'Target', value: payload.targetUrl, inline: true },
            {
              name: 'Metrics',
              value: [
                payload.complianceScore !== null ? `OWASP: ${payload.complianceScore}/100` : null,
                payload.wafBlockRate !== null ? `WAF Block: ${payload.wafBlockRate}%` : null,
                payload.headerGrade ? `Headers: ${payload.headerGrade}` : null,
              ]
                .filter(Boolean)
                .join(' · ') || 'N/A',
              inline: false,
            },
            ...(payload.metricChanges.length > 0
              ? [{ name: 'Drift & Findings', value: payload.metricChanges.join('\n').slice(0, 900) }]
              : []),
          ],
          timestamp: payload.timestamp,
        },
      ],
    };
  }

  return {
    source: 'NetSec-VulnScheduler',
    ...payload,
  };
}

export async function dispatchWebhookNotification(
  rawUrl: string,
  format: WebhookFormat,
  bodyData: Parameters<typeof buildWebhookPayload>[1]
): Promise<{ ok: boolean; statusCode?: number; message: string }> {
  const validated = validateWebhookUrl(rawUrl);
  if (!validated.ok || !validated.url) {
    return { ok: false, message: validated.error || 'Blocked invalid webhook URL.' };
  }

  try {
    const payload = buildWebhookPayload(format, bodyData);
    const resp = await axios.post(validated.url, payload, {
      timeout: 5000,
      maxRedirects: 0,
      validateStatus: () => true,
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'NetSec-VulnScheduler-Webhook/1.0',
      },
    });
    if (resp.status >= 200 && resp.status < 300) {
      return { ok: true, statusCode: resp.status, message: `Delivered (HTTP ${resp.status})` };
    }
    return { ok: false, statusCode: resp.status, message: `Endpoint returned HTTP ${resp.status}` };
  } catch (err: any) {
    return { ok: false, message: `Delivery failed: ${err?.code || err?.message || 'Network error'}` };
  }
}

// ---------------------------------------------------------------------------
// Drift & Regression Evaluation
// ---------------------------------------------------------------------------

const GRADE_RANK: Record<string, number> = {
  'A+': 6,
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
};

function evaluateBaselineDrift(
  job: ScheduledVulnJob,
  current: {
    owaspComplianceScore: number | null;
    headerGrade: string | null;
    wafBlockRate: number | null;
    executionsDetected: number;
    failedCheckIds: string[];
  }
): {
  scoreDelta: number | null;
  wafRateDelta: number | null;
  regressionDetected: boolean;
  severity: 'Critical' | 'High' | 'Medium';
  driftReasons: string[];
} {
  const baseline = job.baselineSnapshot;
  const driftReasons: string[] = [];
  let severity: 'Critical' | 'High' | 'Medium' = 'Medium';
  let regressionDetected = false;

  const scoreDelta =
    baseline && baseline.owaspComplianceScore !== null && current.owaspComplianceScore !== null
      ? current.owaspComplianceScore - baseline.owaspComplianceScore
      : null;

  const wafRateDelta =
    baseline && baseline.wafBlockRate !== null && current.wafBlockRate !== null
      ? current.wafBlockRate - baseline.wafBlockRate
      : null;

  if (current.executionsDetected > 0) {
    const baselineExec = baseline?.executionsDetected ?? 0;
    if (current.executionsDetected > baselineExec || baselineExec === 0) {
      regressionDetected = true;
      severity = 'Critical';
      driftReasons.push(
        `Diagnostic execution/reflection confirmed on ${current.executionsDetected} probe(s) (baseline: ${baselineExec})`
      );
    }
  }

  if (scoreDelta !== null && scoreDelta <= -5) {
    regressionDetected = true;
    if (severity !== 'Critical') severity = scoreDelta <= -15 ? 'High' : 'Medium';
    driftReasons.push(
      `OWASP compliance score dropped from ${baseline?.owaspComplianceScore} to ${current.owaspComplianceScore} (${scoreDelta} pts)`
    );
  }

  if (
    current.owaspComplianceScore !== null &&
    current.owaspComplianceScore < job.alertMinComplianceScore
  ) {
    regressionDetected = true;
    if (severity !== 'Critical') severity = 'High';
    driftReasons.push(
      `OWASP compliance score (${current.owaspComplianceScore}/100) is below alert threshold (${job.alertMinComplianceScore}/100)`
    );
  }

  if (wafRateDelta !== null && wafRateDelta <= -10) {
    regressionDetected = true;
    if (severity !== 'Critical') severity = 'High';
    driftReasons.push(
      `WAF block rate dropped from ${baseline?.wafBlockRate}% to ${current.wafBlockRate}% (${wafRateDelta}%)`
    );
  }

  if (baseline?.headerGrade && current.headerGrade) {
    const prevRank = GRADE_RANK[baseline.headerGrade] ?? 0;
    const curRank = GRADE_RANK[current.headerGrade] ?? 0;
    if (curRank < prevRank) {
      regressionDetected = true;
      driftReasons.push(`Security header grade degraded from ${baseline.headerGrade} to ${current.headerGrade}`);
    }
  }

  if (baseline) {
    const baselineFailed = new Set(baseline.failedCheckIds);
    const newlyFailed = current.failedCheckIds.filter((id) => !baselineFailed.has(id));
    if (newlyFailed.length > 0) {
      regressionDetected = true;
      if (severity !== 'Critical') severity = 'High';
      driftReasons.push(`Newly failing OWASP checks vs baseline: ${newlyFailed.join(', ')}`);
    }
  }

  return {
    scoreDelta,
    wafRateDelta,
    regressionDetected,
    severity,
    driftReasons,
  };
}

// ---------------------------------------------------------------------------
// Public CRUD & Execution API
// ---------------------------------------------------------------------------

export function getVulnSchedulerSnapshot(runLimit = 60, alertLimit = 40): VulnSchedulerSnapshot {
  const db = getDb();
  const jobRows = db
    .prepare(`SELECT * FROM vuln_scheduled_jobs ORDER BY created_at DESC`)
    .all();

  const runRows = db
    .prepare(
      `SELECT r.*, j.name AS job_name, j.target_url, j.scan_scope, j.paranoia_level, j.auto_sync_owasp_matrix
       FROM vuln_schedule_runs r
       JOIN vuln_scheduled_jobs j ON j.id = r.job_id
       ORDER BY r.finished_at DESC
       LIMIT ?`
    )
    .all(Math.min(Math.max(runLimit, 1), 200));

  const alertRows = db
    .prepare(
      `SELECT a.*, j.name AS job_name, j.target_url
       FROM vuln_regression_alerts a
       JOIN vuln_scheduled_jobs j ON j.id = a.job_id
       ORDER BY a.acknowledged ASC, a.created_at DESC
       LIMIT ?`
    )
    .all(Math.min(Math.max(alertLimit, 1), 100));

  const jobs = jobRows.map(mapJobRow);
  const recentRuns = runRows.map(mapRunSummaryRow);
  const alerts = alertRows.map(mapAlertRow);

  const totalRunsRow = db.prepare(`SELECT COUNT(*) AS cnt FROM vuln_schedule_runs`).get() as { cnt: number };
  const unackRow = db
    .prepare(`SELECT COUNT(*) AS cnt FROM vuln_regression_alerts WHERE acknowledged = 0`)
    .get() as { cnt: number };

  const scoredJobs = jobs.filter((j) => j.lastComplianceScore !== null);
  const avgComplianceScore =
    scoredJobs.length > 0
      ? Math.round(scoredJobs.reduce((acc, j) => acc + (j.lastComplianceScore ?? 0), 0) / scoredJobs.length)
      : null;

  const wafJobs = jobs.filter((j) => j.lastWafBlockRate !== null);
  const avgWafBlockRate =
    wafJobs.length > 0
      ? Math.round(wafJobs.reduce((acc, j) => acc + (j.lastWafBlockRate ?? 0), 0) / wafJobs.length)
      : null;

  return {
    jobs,
    recentRuns,
    alerts,
    availableProbes: SCHEDULE_WAF_PROBES,
    stats: {
      totalJobs: jobs.length,
      activeJobs: jobs.filter((j) => j.status === 'active').length,
      pausedJobs: jobs.filter((j) => j.status === 'paused').length,
      totalRuns: Number(totalRunsRow?.cnt) || 0,
      unacknowledgedAlerts: Number(unackRow?.cnt) || 0,
      avgComplianceScore,
      avgWafBlockRate,
    },
  };
}

export interface CreateScheduledVulnJobInput {
  name?: string;
  targetUrl: string;
  scanScope?: VulnScanScope;
  scheduleMode?: VulnScheduleMode;
  intervalMinutes?: number;
  cronExpression?: string;
  paranoiaLevel?: number;
  httpMethod?: string;
  contentType?: string;
  sensitivity?: string;
  probeIds?: string[];
  autoSyncOwaspMatrix?: boolean;
  alertMinComplianceScore?: number;
  alertOnRegression?: boolean;
  webhookEnabled?: boolean;
  webhookUrl?: string;
  webhookFormat?: WebhookFormat;
  runImmediately?: boolean;
}

function sanitizeProbeIds(raw: unknown): string[] {
  const validIds = new Set(SCHEDULE_WAF_PROBES.map((p) => p.id));
  if (!Array.isArray(raw)) {
    return ['waf-sqli-canary', 'waf-xss-canary', 'waf-lfi-canary', 'waf-rce-canary'];
  }
  const filtered = raw.map(String).filter((id) => validIds.has(id));
  return filtered.length > 0 ? Array.from(new Set(filtered)) : ['waf-sqli-canary', 'waf-xss-canary'];
}

export async function createScheduledVulnJob(input: CreateScheduledVulnJobInput): Promise<{
  job: ScheduledVulnJob;
  initialRun?: ScheduledVulnRunDetail | null;
}> {
  const db = getDb();

  const targetValidation = validateScanTargetUrl(String(input.targetUrl || ''));
  if (!targetValidation.ok || !targetValidation.url) {
    throw new Error(targetValidation.error || 'Invalid target URL.');
  }
  const targetUrl = targetValidation.url.toString();

  const scanScope: VulnScanScope = ['both', 'waf', 'owasp'].includes(String(input.scanScope))
    ? (input.scanScope as VulnScanScope)
    : 'both';

  const scheduleMode: VulnScheduleMode = input.scheduleMode === 'cron' ? 'cron' : 'preset';
  const intervalMinutes = Math.min(
    Math.max(Math.round(Number(input.intervalMinutes) || 60), MIN_CADENCE_MINUTES),
    43200
  );

  let cronExpression: string | null = null;
  if (scheduleMode === 'cron') {
    const rawCron = String(input.cronExpression || '').trim();
    const cronCheck = validateAndPreviewCron(rawCron, 2);
    if (!cronCheck.valid) {
      throw new Error(cronCheck.error || 'Invalid cron expression.');
    }
    cronExpression = rawCron;
  }

  const webhookEnabled = Boolean(input.webhookEnabled);
  let webhookUrl = String(input.webhookUrl || '').trim();
  if (webhookEnabled) {
    const whCheck = validateWebhookUrl(webhookUrl);
    if (!whCheck.ok || !whCheck.url) {
      throw new Error(whCheck.error || 'Invalid webhook URL.');
    }
    webhookUrl = whCheck.url;
  } else if (webhookUrl) {
    const whCheck = validateWebhookUrl(webhookUrl);
    if (!whCheck.ok) {
      throw new Error(whCheck.error || 'Invalid webhook URL.');
    }
    webhookUrl = whCheck.url || '';
  }

  const webhookFormat: WebhookFormat = ['json', 'slack', 'discord'].includes(String(input.webhookFormat))
    ? (input.webhookFormat as WebhookFormat)
    : 'json';

  const paranoiaLevel = sanitizeParanoiaLevel(input.paranoiaLevel ?? 2);
  const httpMethod = sanitizeHttpMethod(input.httpMethod ?? 'GET');
  const contentType: RequestPlacement = (['query', 'form', 'json', 'header'].includes(String(input.contentType))
    ? String(input.contentType)
    : 'query') as RequestPlacement;
  const sensitivity: ScanSensitivity = (['fast', 'balanced', 'comprehensive'].includes(String(input.sensitivity))
    ? String(input.sensitivity)
    : 'balanced') as ScanSensitivity;
  const probeIds = sanitizeProbeIds(input.probeIds);
  const autoSyncOwaspMatrix = input.autoSyncOwaspMatrix !== false;
  const alertMinComplianceScore = Math.min(Math.max(Math.round(Number(input.alertMinComplianceScore ?? 75)), 0), 100);
  const alertOnRegression = input.alertOnRegression !== false;

  const cleanName =
    String(input.name || '')
      .trim()
      .slice(0, 96) || `${targetValidation.url.hostname} (${scanScope.toUpperCase()})`;

  const now = new Date();
  const nowIso = now.toISOString();
  const nextRunAt = computeNextRunIso(scheduleMode, intervalMinutes, cronExpression, now);
  const id = `vjob_${crypto.randomBytes(6).toString('hex')}`;

  db.prepare(
    `INSERT INTO vuln_scheduled_jobs (
      id, name, target_url, scan_scope, schedule_mode, interval_minutes, cron_expression,
      paranoia_level, http_method, content_type, sensitivity, probe_ids_json,
      auto_sync_owasp_matrix, alert_min_compliance_score, alert_on_regression,
      webhook_enabled, webhook_url, webhook_format, status, running,
      next_run_at, run_count, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, 0, ?, ?)`
  ).run(
    id,
    cleanName,
    targetUrl,
    scanScope,
    scheduleMode,
    intervalMinutes,
    cronExpression,
    paranoiaLevel,
    httpMethod,
    contentType,
    sensitivity,
    JSON.stringify(probeIds),
    autoSyncOwaspMatrix ? 1 : 0,
    alertMinComplianceScore,
    alertOnRegression ? 1 : 0,
    webhookEnabled ? 1 : 0,
    webhookUrl,
    webhookFormat,
    nextRunAt,
    nowIso,
    nowIso
  );

  let initialRun: ScheduledVulnRunDetail | null = null;
  if (input.runImmediately) {
    initialRun = await executeScheduledVulnJob(id, 'initial');
  }

  const row = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(id);
  return {
    job: mapJobRow(row),
    initialRun,
  };
}

export function updateScheduledVulnJob(
  id: string,
  patch: Partial<CreateScheduledVulnJobInput> & { status?: VulnJobStatus }
): ScheduledVulnJob | null {
  const db = getDb();
  const existingRow = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(id);
  if (!existingRow) return null;

  const existing = mapJobRow(existingRow);

  let targetUrl = existing.targetUrl;
  if (patch.targetUrl !== undefined) {
    const validated = validateScanTargetUrl(String(patch.targetUrl));
    if (!validated.ok || !validated.url) {
      throw new Error(validated.error || 'Invalid target URL.');
    }
    targetUrl = validated.url.toString();
  }

  const name =
    patch.name !== undefined
      ? String(patch.name).trim().slice(0, 96) || existing.name
      : existing.name;

  const scanScope: VulnScanScope =
    patch.scanScope && ['both', 'waf', 'owasp'].includes(patch.scanScope)
      ? patch.scanScope
      : existing.scanScope;

  const scheduleMode: VulnScheduleMode =
    patch.scheduleMode !== undefined
      ? patch.scheduleMode === 'cron'
        ? 'cron'
        : 'preset'
      : existing.scheduleMode;

  const intervalMinutes =
    patch.intervalMinutes !== undefined
      ? Math.min(Math.max(Math.round(Number(patch.intervalMinutes) || 60), MIN_CADENCE_MINUTES), 43200)
      : existing.intervalMinutes;

  let cronExpression =
    patch.cronExpression !== undefined ? String(patch.cronExpression || '').trim() || null : existing.cronExpression;

  if (scheduleMode === 'cron') {
    const check = validateAndPreviewCron(cronExpression || '', 2);
    if (!check.valid) {
      throw new Error(check.error || 'Invalid cron expression.');
    }
  }

  const webhookEnabled =
    patch.webhookEnabled !== undefined ? Boolean(patch.webhookEnabled) : existing.webhookEnabled;
  let webhookUrl =
    patch.webhookUrl !== undefined ? String(patch.webhookUrl || '').trim() : existing.webhookUrl;
  if (webhookEnabled || webhookUrl) {
    const whCheck = validateWebhookUrl(webhookUrl);
    if (!whCheck.ok) {
      throw new Error(whCheck.error || 'Invalid webhook URL.');
    }
    webhookUrl = whCheck.url || '';
  }

  const webhookFormat: WebhookFormat =
    patch.webhookFormat && ['json', 'slack', 'discord'].includes(patch.webhookFormat)
      ? patch.webhookFormat
      : existing.webhookFormat;

  const paranoiaLevel =
    patch.paranoiaLevel !== undefined ? sanitizeParanoiaLevel(patch.paranoiaLevel) : existing.paranoiaLevel;
  const httpMethod = patch.httpMethod !== undefined ? sanitizeHttpMethod(patch.httpMethod) : existing.httpMethod;
  const contentType: RequestPlacement =
    patch.contentType && ['query', 'form', 'json', 'header'].includes(patch.contentType)
      ? (patch.contentType as RequestPlacement)
      : existing.contentType;
  const sensitivity: ScanSensitivity =
    patch.sensitivity && ['fast', 'balanced', 'comprehensive'].includes(patch.sensitivity)
      ? (patch.sensitivity as ScanSensitivity)
      : existing.sensitivity;
  const probeIds = patch.probeIds !== undefined ? sanitizeProbeIds(patch.probeIds) : existing.probeIds;
  const autoSyncOwaspMatrix =
    patch.autoSyncOwaspMatrix !== undefined ? Boolean(patch.autoSyncOwaspMatrix) : existing.autoSyncOwaspMatrix;
  const alertMinComplianceScore =
    patch.alertMinComplianceScore !== undefined
      ? Math.min(Math.max(Math.round(Number(patch.alertMinComplianceScore)), 0), 100)
      : existing.alertMinComplianceScore;
  const alertOnRegression =
    patch.alertOnRegression !== undefined ? Boolean(patch.alertOnRegression) : existing.alertOnRegression;
  const status: VulnJobStatus =
    patch.status !== undefined ? (patch.status === 'paused' ? 'paused' : 'active') : existing.status;

  const cadenceChanged =
    scheduleMode !== existing.scheduleMode ||
    intervalMinutes !== existing.intervalMinutes ||
    cronExpression !== existing.cronExpression ||
    (status === 'active' && existing.status === 'paused');

  const now = new Date();
  const nextRunAt = cadenceChanged
    ? computeNextRunIso(scheduleMode, intervalMinutes, cronExpression, now)
    : existing.nextRunAt;

  db.prepare(
    `UPDATE vuln_scheduled_jobs
     SET name = ?, target_url = ?, scan_scope = ?, schedule_mode = ?, interval_minutes = ?,
         cron_expression = ?, paranoia_level = ?, http_method = ?, content_type = ?,
         sensitivity = ?, probe_ids_json = ?, auto_sync_owasp_matrix = ?,
         alert_min_compliance_score = ?, alert_on_regression = ?,
         webhook_enabled = ?, webhook_url = ?, webhook_format = ?,
         status = ?, next_run_at = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    name,
    targetUrl,
    scanScope,
    scheduleMode,
    intervalMinutes,
    cronExpression,
    paranoiaLevel,
    httpMethod,
    contentType,
    sensitivity,
    JSON.stringify(probeIds),
    autoSyncOwaspMatrix ? 1 : 0,
    alertMinComplianceScore,
    alertOnRegression ? 1 : 0,
    webhookEnabled ? 1 : 0,
    webhookUrl,
    webhookFormat,
    status,
    nextRunAt,
    now.toISOString(),
    id
  );

  const updated = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(id);
  return updated ? mapJobRow(updated) : null;
}

export function deleteScheduledVulnJob(id: string): boolean {
  const db = getDb();
  const res = db.prepare(`DELETE FROM vuln_scheduled_jobs WHERE id = ?`).run(id);
  return res.changes > 0;
}

export function getScheduledVulnRunDetail(runId: string): ScheduledVulnRunDetail | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT r.*, j.name AS job_name, j.target_url, j.scan_scope, j.paranoia_level, j.auto_sync_owasp_matrix
       FROM vuln_schedule_runs r
       JOIN vuln_scheduled_jobs j ON j.id = r.job_id
       WHERE r.id = ?`
    )
    .get(runId) as any;
  if (!row) return null;

  const summary = mapRunSummaryRow(row);
  const detail = safeJsonParse<{
    wafProbes?: ScheduledProbeResultItem[];
    owaspChecks?: OwaspLiveAuditCheck[];
    headerAudit?: HeaderAuditSummary | null;
    errorMessage?: string | null;
  }>(row.detail_json, {});

  return {
    ...summary,
    wafProbes: detail.wafProbes || [],
    owaspChecks: detail.owaspChecks || [],
    headerAudit: detail.headerAudit || null,
    errorMessage: detail.errorMessage || null,
  };
}

export function deleteScheduledVulnRun(runId: string): boolean {
  const db = getDb();
  const res = db.prepare(`DELETE FROM vuln_schedule_runs WHERE id = ?`).run(runId);
  return res.changes > 0;
}

export function acknowledgeRegressionAlert(alertId: string, acknowledged = true): boolean {
  const db = getDb();
  const res = db
    .prepare(`UPDATE vuln_regression_alerts SET acknowledged = ? WHERE id = ?`)
    .run(acknowledged ? 1 : 0, alertId);
  return res.changes > 0;
}

export function acknowledgeAllRegressionAlerts(): number {
  const db = getDb();
  const res = db.prepare(`UPDATE vuln_regression_alerts SET acknowledged = 1 WHERE acknowledged = 0`).run();
  return res.changes;
}

export function promoteRunAsBaseline(jobId: string, runId?: string): ScheduledVulnJob | null {
  const db = getDb();
  const jobRow = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(jobId);
  if (!jobRow) return null;

  const runRow = (
    runId
      ? db.prepare(`SELECT * FROM vuln_schedule_runs WHERE id = ? AND job_id = ?`).get(runId, jobId)
      : db
          .prepare(
            `SELECT * FROM vuln_schedule_runs WHERE job_id = ? AND status != 'error' ORDER BY finished_at DESC LIMIT 1`
          )
          .get(jobId)
  ) as any;

  if (!runRow) {
    throw new Error('No completed run found to set as baseline.');
  }

  const detail = safeJsonParse<{ owaspChecks?: OwaspLiveAuditCheck[] }>(runRow.detail_json, {});
  const failedCheckIds = (detail.owaspChecks || [])
    .filter((c) => c.status === 'FAIL')
    .map((c) => c.id);

  const snapshot: BaselineSnapshot = {
    runId: runRow.id,
    capturedAt: runRow.finished_at,
    owaspComplianceScore:
      runRow.owasp_compliance_score === null || runRow.owasp_compliance_score === undefined
        ? null
        : Number(runRow.owasp_compliance_score),
    headerGrade: runRow.header_grade || null,
    wafBlockRate:
      runRow.waf_block_rate === null || runRow.waf_block_rate === undefined
        ? null
        : Number(runRow.waf_block_rate),
    executionsDetected: Number(runRow.executions_detected) || 0,
    failedCheckIds,
  };

  db.prepare(
    `UPDATE vuln_scheduled_jobs
     SET baseline_snapshot_json = ?, last_score_delta = 0, last_waf_rate_delta = 0, updated_at = ?
     WHERE id = ?`
  ).run(JSON.stringify(snapshot), new Date().toISOString(), jobId);

  const updated = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(jobId);
  return updated ? mapJobRow(updated) : null;
}

export async function executeScheduledVulnJob(
  jobId: string,
  triggerType: VulnTriggerType = 'manual'
): Promise<ScheduledVulnRunDetail | null> {
  const db = getDb();
  const jobRow = db.prepare(`SELECT * FROM vuln_scheduled_jobs WHERE id = ?`).get(jobId);
  if (!jobRow) return null;

  const job = mapJobRow(jobRow);

  // Atomic single-flight lock
  const lockRes = db
    .prepare(`UPDATE vuln_scheduled_jobs SET running = 1, updated_at = ? WHERE id = ? AND running = 0`)
    .run(new Date().toISOString(), jobId);

  if (lockRes.changes === 0) {
    throw new Error('This scheduled scan is already running.');
  }

  const startedAt = new Date();
  const startedIso = startedAt.toISOString();
  const runId = `vrun_${crypto.randomBytes(6).toString('hex')}`;

  try {
    const wafProbes: ScheduledProbeResultItem[] = [];
    let owaspChecks: OwaspLiveAuditCheck[] = [];
    let headerAudit: HeaderAuditSummary | null = null;
    let owaspComplianceScore: number | null = null;
    let headerGrade: string | null = null;
    let errorMessage: string | null = null;

    // 1. Live OWASP Passive Audit
    if (job.scanScope === 'owasp' || job.scanScope === 'both') {
      const owaspResult = await runLiveOwaspAudit(job.targetUrl);
      if (owaspResult.ok) {
        owaspChecks = owaspResult.checks;
        headerAudit = owaspResult.headerAudit;
        owaspComplianceScore = owaspResult.complianceScore;
        headerGrade = owaspResult.headerAudit.grade;
      } else {
        errorMessage = owaspResult.error;
      }
    }

    // 2. Live WAF Sensitivity Diagnostic Probes
    if (job.scanScope === 'waf' || job.scanScope === 'both') {
      const selectedDefs = SCHEDULE_WAF_PROBES.filter((p) => job.probeIds.includes(p.id));
      const probesToRun = selectedDefs.length > 0 ? selectedDefs : SCHEDULE_WAF_PROBES.slice(0, 4);

      for (const probe of probesToRun) {
        const probeRes = await executeSingleScheduledWafProbe(job.targetUrl, probe, {
          method: job.httpMethod,
          contentType: job.contentType,
          paranoiaLevel: job.paranoiaLevel,
          sensitivity: job.sensitivity,
        });
        wafProbes.push(probeRes);
      }

      if (!headerGrade) {
        const firstWithGrade = wafProbes.find((p) => p.headerGrade);
        if (firstWithGrade) headerGrade = firstWithGrade.headerGrade;
      }
    }

    const finishedAt = new Date();
    const finishedIso = finishedAt.toISOString();
    const durationMs = Math.max(1, finishedAt.getTime() - startedAt.getTime());

    const wafProbesTotal = wafProbes.length;
    const wafProbesBlocked = wafProbes.filter((p) => p.wafBlocked).length;
    const wafConnectionErrors = wafProbes.filter((p) => p.verdict === 'CONNECTION_ERROR').length;
    const executionsDetected = wafProbes.filter((p) => p.executionDetected).length;
    const wafBlockRate =
      wafProbesTotal > 0 ? Math.round((wafProbesBlocked / wafProbesTotal) * 100) : null;

    const crsMaxInboundScore = wafProbes.reduce((m, p) => Math.max(m, p.crsInboundScore), 0);
    const avgLatencyMs =
      wafProbesTotal > 0
        ? Math.round(wafProbes.reduce((s, p) => s + p.durationMs, 0) / wafProbesTotal)
        : durationMs;

    const allFailedToReach =
      (job.scanScope === 'owasp' && Boolean(errorMessage)) ||
      (job.scanScope === 'waf' && wafProbesTotal > 0 && wafConnectionErrors === wafProbesTotal) ||
      (job.scanScope === 'both' && Boolean(errorMessage) && wafConnectionErrors === wafProbesTotal);

    const failedCheckIds = owaspChecks.filter((c) => c.status === 'FAIL').map((c) => c.id);

    // Evaluate drift against pinned baseline (if present)
    const drift = allFailedToReach
      ? {
          scoreDelta: null,
          wafRateDelta: null,
          regressionDetected: true,
          severity: 'High' as const,
          driftReasons: [errorMessage || 'Target unreachable during scheduled scan run'],
        }
      : evaluateBaselineDrift(job, {
          owaspComplianceScore,
          headerGrade,
          wafBlockRate,
          executionsDetected,
          failedCheckIds,
        });

    let runStatus: 'success' | 'warning' | 'regression' | 'error' = 'success';
    if (allFailedToReach) {
      runStatus = 'error';
    } else if (drift.regressionDetected) {
      runStatus = 'regression';
    } else if (
      failedCheckIds.length > 0 ||
      (owaspComplianceScore !== null && owaspComplianceScore < 80)
    ) {
      runStatus = 'warning';
    }

    // Dispatch webhook if configured and condition triggers
    let webhookStatus: string | null = null;
    const shouldNotifyWebhook =
      job.webhookEnabled &&
      job.webhookUrl &&
      (drift.regressionDetected || runStatus === 'error' || executionsDetected > 0);

    if (shouldNotifyWebhook) {
      const whRes = await dispatchWebhookNotification(job.webhookUrl, job.webhookFormat, {
        event: 'regression_alert',
        jobName: job.name,
        targetUrl: job.targetUrl,
        severity: drift.severity,
        title:
          runStatus === 'error'
            ? `Scheduled Scan Unreachable: ${job.name}`
            : `Security Drift Detected: ${job.name}`,
        summary:
          drift.driftReasons[0] ||
          `Scheduled ${job.scanScope.toUpperCase()} scan reported posture regression.`,
        complianceScore: owaspComplianceScore,
        wafBlockRate,
        headerGrade,
        metricChanges: drift.driftReasons,
        timestamp: finishedIso,
      });
      webhookStatus = whRes.message;
    }

    // Persist run record
    const detailPayload = {
      wafProbes,
      owaspChecks,
      headerAudit,
      errorMessage,
    };

    db.prepare(
      `INSERT INTO vuln_schedule_runs (
        id, job_id, trigger_type, started_at, finished_at, duration_ms, status,
        owasp_compliance_score, header_grade, waf_block_rate, waf_probes_total,
        waf_probes_blocked, executions_detected, crs_max_inbound_score, avg_latency_ms,
        score_delta, waf_rate_delta, regression_detected, drift_reasons_json,
        webhook_status, detail_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      runId,
      job.id,
      triggerType,
      startedIso,
      finishedIso,
      durationMs,
      runStatus,
      owaspComplianceScore,
      headerGrade,
      wafBlockRate,
      wafProbesTotal,
      wafProbesBlocked,
      executionsDetected,
      crsMaxInboundScore,
      avgLatencyMs,
      drift.scoreDelta,
      drift.wafRateDelta,
      drift.regressionDetected ? 1 : 0,
      JSON.stringify(drift.driftReasons),
      webhookStatus,
      JSON.stringify(detailPayload)
    );

    // Record regression alert when enabled
    if ((drift.regressionDetected || runStatus === 'error') && job.alertOnRegression) {
      const alertId = `valert_${crypto.randomBytes(6).toString('hex')}`;
      const alertTitle =
        runStatus === 'error'
          ? `Target unreachable on ${job.name}`
          : executionsDetected > 0
          ? `Diagnostic canary execution detected on ${job.name}`
          : `Baseline posture drift on ${job.name}`;
      const alertSummary =
        drift.driftReasons[0] || 'Security posture degraded relative to pinned baseline.';

      db.prepare(
        `INSERT INTO vuln_regression_alerts (
          id, job_id, run_id, severity, title, summary, metric_changes_json, acknowledged, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
      ).run(
        alertId,
        job.id,
        runId,
        drift.severity,
        alertTitle,
        alertSummary,
        JSON.stringify(drift.driftReasons),
        finishedIso
      );
    }

    // Automatically pin first successful run as baseline if none exists
    let nextBaselineJson = job.baselineSnapshot ? JSON.stringify(job.baselineSnapshot) : null;
    if (!job.baselineSnapshot && !allFailedToReach) {
      const autoBaseline: BaselineSnapshot = {
        runId,
        capturedAt: finishedIso,
        owaspComplianceScore,
        headerGrade,
        wafBlockRate,
        executionsDetected,
        failedCheckIds,
      };
      nextBaselineJson = JSON.stringify(autoBaseline);
    }

    const nextRunAt = computeNextRunIso(
      job.scheduleMode,
      job.intervalMinutes,
      job.cronExpression,
      finishedAt
    );

    db.prepare(
      `UPDATE vuln_scheduled_jobs
       SET running = 0,
           baseline_snapshot_json = ?,
           last_run_at = ?,
           next_run_at = ?,
           last_status = ?,
           last_compliance_score = ?,
           last_waf_block_rate = ?,
           last_header_grade = ?,
           last_score_delta = ?,
           last_waf_rate_delta = ?,
           run_count = run_count + 1,
           updated_at = ?
       WHERE id = ?`
    ).run(
      nextBaselineJson,
      finishedIso,
      nextRunAt,
      runStatus,
      owaspComplianceScore,
      wafBlockRate,
      headerGrade,
      drift.scoreDelta,
      drift.wafRateDelta,
      finishedIso,
      job.id
    );

    // Prune excess historical runs beyond retention cap
    db.prepare(
      `DELETE FROM vuln_schedule_runs
       WHERE job_id = ?
         AND id NOT IN (
           SELECT id FROM vuln_schedule_runs
           WHERE job_id = ?
           ORDER BY finished_at DESC
           LIMIT ?
         )`
    ).run(job.id, job.id, MAX_RUNS_PER_JOB);

    return getScheduledVulnRunDetail(runId);
  } catch (err) {
    db.prepare(`UPDATE vuln_scheduled_jobs SET running = 0, updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      jobId
    );
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Background Scheduler Daemon (30s Evaluation Loop)
// ---------------------------------------------------------------------------

async function runSchedulerTick() {
  if (tickInFlight) return;
  tickInFlight = true;
  try {
    const db = getDb();
    const nowIso = new Date().toISOString();
    const dueJobs = db
      .prepare(
        `SELECT id FROM vuln_scheduled_jobs
         WHERE status = 'active' AND running = 0 AND next_run_at <= ?
         ORDER BY next_run_at ASC
         LIMIT 2`
      )
      .all(nowIso) as { id: string }[];

    for (const row of dueJobs) {
      try {
        await executeScheduledVulnJob(row.id, 'scheduled');
      } catch (err: any) {
        console.error(`[VulnScheduler] Failed scheduled job ${row.id}:`, err?.message || err);
      }
    }
  } catch (err: any) {
    console.error('[VulnScheduler] Tick error:', err?.message || err);
  } finally {
    tickInFlight = false;
  }
}

export function startVulnSchedulerDaemon() {
  if (daemonStarted) return;
  daemonStarted = true;
  getDb(); // Initialize schema & clear stale locks immediately
  setInterval(() => {
    void runSchedulerTick();
  }, 30000);
}
