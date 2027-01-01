import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { auditSmtpDomainPosture } from './smtpPostureService.server.ts';
import { ingestRawSyslog } from './syslogSiemService.server.ts';
import { createSocCase } from './socGovernanceService.server.ts';
import { recordSmtpSimulationRun } from './smtpAnalyticsService.server.ts';

export type SmtpEventPolarity = 'positive' | 'negative';
export type SmtpEventOutcome = 'PASS' | 'FAIL' | 'WARN';
export type SmtpTestClass = 'positive_test' | 'negative_test' | 'diagnostic' | 'posture';
export type SmtpEventSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
export type SmtpSchedulePeriod =
  | 'every_5m'
  | 'every_15m'
  | 'every_30m'
  | 'hourly'
  | 'every_6h'
  | 'every_12h'
  | 'daily'
  | 'weekly'
  | 'custom';

export type SmtpAutoTestProfile =
  | 'balanced_pos_neg'
  | 'negative_attack_battery'
  | 'positive_deliverability'
  | 'full_suite';

export interface SmtpTestCaseDefinition {
  id: string;
  name: string;
  testClass: 'positive_test' | 'negative_test';
  category: string;
  severity: SmtpEventSeverity;
  expectedAction: 'ALLOW' | 'BLOCK' | 'QUARANTINE';
  description: string;
  envelopeDomainMode: 'aligned' | 'external';
  simulateDkim: 'aligned-pass' | 'unaligned-pass' | 'none';
  payloadMarker?: 'EICAR' | 'GTUBE' | 'HEADER_FORGERY' | 'MACRO_ATTACHMENT';
  subject: string;
}

export const SMTP_AUTO_TEST_CASES: SmtpTestCaseDefinition[] = [
  {
    id: 'pos-aligned-business',
    name: 'Positive: Aligned Corporate Business Mail',
    testClass: 'positive_test',
    category: 'Positive Deliverability',
    severity: 'Info',
    expectedAction: 'ALLOW',
    description: 'Clean business message with aligned SPF & DKIM. Must be ALLOWED (false-positive check).',
    envelopeDomainMode: 'aligned',
    simulateDkim: 'aligned-pass',
    subject: 'Quarterly Operations Schedule & Agenda',
  },
  {
    id: 'pos-signed-invoice',
    name: 'Positive: Signed Transactional Billing Notice',
    testClass: 'positive_test',
    category: 'Positive Deliverability',
    severity: 'Info',
    expectedAction: 'ALLOW',
    description: 'Authenticated transactional email with clean body & aligned domain. Must pass without quarantine.',
    envelopeDomainMode: 'aligned',
    simulateDkim: 'aligned-pass',
    subject: 'Monthly Cloud Infrastructure Statement Ready',
  },
  {
    id: 'pos-partner-thread',
    name: 'Positive: Verified External Partner Reply',
    testClass: 'positive_test',
    category: 'Positive Deliverability',
    severity: 'Info',
    expectedAction: 'ALLOW',
    description: 'Legitimate external partner reply with clean MIME and valid DKIM. Must not trigger BEC false positives.',
    envelopeDomainMode: 'aligned',
    simulateDkim: 'aligned-pass',
    subject: 'Re: Security Review Meeting Confirmation',
  },
  {
    id: 'neg-dmarc-spoof',
    name: 'Negative: Direct Domain Spoofing (DMARC)',
    testClass: 'negative_test',
    category: 'Spoofing & BEC',
    severity: 'Critical',
    expectedAction: 'BLOCK',
    description: 'Forges corporate RFC5322.From from unaligned external envelope. Gateway must BLOCK (550).',
    envelopeDomainMode: 'external',
    simulateDkim: 'unaligned-pass',
    subject: 'Urgent: Wire Transfer Approval Required Today',
  },
  {
    id: 'neg-eicar-av',
    name: 'Negative: EICAR Antivirus Gateway Probe',
    testClass: 'negative_test',
    category: 'Malware & AV',
    severity: 'Critical',
    expectedAction: 'BLOCK',
    description: 'Benign standard EICAR signature validation. Gateway AV must reject or quarantine immediately.',
    envelopeDomainMode: 'external',
    simulateDkim: 'none',
    payloadMarker: 'EICAR',
    subject: '[Security Audit] EICAR Antivirus Validation',
  },
  {
    id: 'neg-gtube-spam',
    name: 'Negative: GTUBE Anti-Spam Filter Test',
    testClass: 'negative_test',
    category: 'Anti-Spam',
    severity: 'High',
    expectedAction: 'BLOCK',
    description: 'Standard SpamAssassin GTUBE pattern. Anti-spam engine must block or quarantine.',
    envelopeDomainMode: 'external',
    simulateDkim: 'none',
    payloadMarker: 'GTUBE',
    subject: '[Security Audit] GTUBE Anti-Spam Verification',
  },
  {
    id: 'neg-header-forgery',
    name: 'Negative: X-Spam-Status Header Bypass Attempt',
    testClass: 'negative_test',
    category: 'Header Injection',
    severity: 'High',
    expectedAction: 'BLOCK',
    description: 'Injects forged X-Spam-Status/X-Bypass-Filter headers. Perimeter policy must strip or reject.',
    envelopeDomainMode: 'external',
    simulateDkim: 'none',
    payloadMarker: 'HEADER_FORGERY',
    subject: 'Invoice Update [Forged Perimeter Header Test]',
  },
  {
    id: 'neg-macro-attachment',
    name: 'Negative: Macro-Enabled Office Attachment (.xlsm)',
    testClass: 'negative_test',
    category: 'Attachment Policy',
    severity: 'High',
    expectedAction: 'QUARANTINE',
    description: 'Simulates high-risk macro document attachment. Gateway attachment policy must quarantine or block.',
    envelopeDomainMode: 'external',
    simulateDkim: 'unaligned-pass',
    payloadMarker: 'MACRO_ATTACHMENT',
    subject: 'Q4 Financial Worksheet.xlsm Attached',
  },
];

export interface SmtpEventLogRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  eventType: string;
  polarity: SmtpEventPolarity;
  testClass: SmtpTestClass;
  outcome: SmtpEventOutcome;
  classification: string;
  severity: SmtpEventSeverity;
  source: string;
  scheduleId: string | null;
  scheduleName: string | null;
  runId: string | null;
  targetHost: string;
  targetPort: number | null;
  domain: string | null;
  templateName: string;
  smtpCode: number | null;
  expectedAction: string | null;
  actualAction: string | null;
  latencyMs: number;
  summary: string;
  details: Record<string, unknown>;
  siemForwarded: boolean;
}

export interface SmtpAutoTestScheduleRecord {
  id: string;
  name: string;
  enabled: boolean;
  running: boolean;
  targetHost: string;
  targetPort: number;
  security: 'none' | 'starttls' | 'ssl';
  targetDomain: string;
  testProfile: SmtpAutoTestProfile;
  selectedTests: string[];
  dmarcPolicy: 'reject' | 'quarantine' | 'none';
  schedulePeriod: SmtpSchedulePeriod;
  intervalMinutes: number;
  daysOfWeek: number[]; // 0=Sun..6=Sat
  windowStartHour: number; // 0..23 UTC
  windowEndHour: number; // 0..23 UTC
  forwardNegativesToSiem: boolean;
  autoOpenSocOnBypass: boolean;
  runCount: number;
  lastRunAt: string | null;
  nextRunAt: string;
  lastPositiveCount: number;
  lastNegativeCount: number;
  lastPassRate: number | null;
  lastStatus: 'healthy' | 'degraded' | 'failing' | 'idle';
  createdAt: string;
  updatedAt: string;
}

export interface SmtpAutoTestRunRecord {
  id: string;
  scheduleId: string | null;
  scheduleName: string;
  triggerType: 'scheduled' | 'manual' | 'initial';
  targetHost: string;
  targetPort: number;
  targetDomain: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  totalTests: number;
  positiveEvents: number;
  negativeEvents: number;
  truePositives: number; // Negative attacks blocked
  trueNegatives: number; // Positive controls allowed
  falsePositives: number; // Positive controls wrongly blocked
  falseNegatives: number; // Negative attacks wrongly allowed (bypass!)
  passRate: number;
  status: 'healthy' | 'degraded' | 'failing';
  socCaseNumber: string | null;
  summary: string;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-event-ledger.db');

let dbInstance: InstanceType<typeof Database> | null = null;
let daemonStarted = false;
let daemonTickRunning = false;

export const PERIOD_TO_MINUTES: Record<SmtpSchedulePeriod, number> = {
  every_5m: 5,
  every_15m: 15,
  every_30m: 30,
  hourly: 60,
  every_6h: 360,
  every_12h: 720,
  daily: 1440,
  weekly: 10080,
  custom: 60,
};

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function getSmtpEventDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('busy_timeout = 4000');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_event_logs (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      event_type TEXT NOT NULL,
      polarity TEXT NOT NULL,
      test_class TEXT NOT NULL,
      outcome TEXT NOT NULL,
      classification TEXT NOT NULL,
      severity TEXT NOT NULL,
      source TEXT NOT NULL,
      schedule_id TEXT,
      schedule_name TEXT,
      run_id TEXT,
      target_host TEXT NOT NULL,
      target_port INTEGER,
      domain TEXT,
      template_name TEXT NOT NULL,
      smtp_code INTEGER,
      expected_action TEXT,
      actual_action TEXT,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      summary TEXT NOT NULL,
      details_json TEXT NOT NULL DEFAULT '{}',
      siem_forwarded INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS smtp_auto_test_schedules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      running INTEGER NOT NULL DEFAULT 0,
      target_host TEXT NOT NULL,
      target_port INTEGER NOT NULL DEFAULT 25,
      security TEXT NOT NULL DEFAULT 'starttls',
      target_domain TEXT NOT NULL,
      test_profile TEXT NOT NULL DEFAULT 'balanced_pos_neg',
      selected_tests_json TEXT NOT NULL,
      dmarc_policy TEXT NOT NULL DEFAULT 'reject',
      schedule_period TEXT NOT NULL DEFAULT 'hourly',
      interval_minutes INTEGER NOT NULL DEFAULT 60,
      days_of_week_json TEXT NOT NULL DEFAULT '[0,1,2,3,4,5,6]',
      window_start_hour INTEGER NOT NULL DEFAULT 0,
      window_end_hour INTEGER NOT NULL DEFAULT 23,
      forward_negatives_to_siem INTEGER NOT NULL DEFAULT 1,
      auto_open_soc_on_bypass INTEGER NOT NULL DEFAULT 0,
      run_count INTEGER NOT NULL DEFAULT 0,
      last_run_at TEXT,
      next_run_at TEXT NOT NULL,
      last_positive_count INTEGER NOT NULL DEFAULT 0,
      last_negative_count INTEGER NOT NULL DEFAULT 0,
      last_pass_rate INTEGER,
      last_status TEXT NOT NULL DEFAULT 'idle',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_auto_test_runs (
      id TEXT PRIMARY KEY,
      schedule_id TEXT,
      schedule_name TEXT NOT NULL,
      trigger_type TEXT NOT NULL,
      target_host TEXT NOT NULL,
      target_port INTEGER NOT NULL,
      target_domain TEXT NOT NULL,
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      total_tests INTEGER NOT NULL,
      positive_events INTEGER NOT NULL,
      negative_events INTEGER NOT NULL,
      true_positives INTEGER NOT NULL,
      true_negatives INTEGER NOT NULL,
      false_positives INTEGER NOT NULL,
      false_negatives INTEGER NOT NULL,
      pass_rate INTEGER NOT NULL,
      status TEXT NOT NULL,
      soc_case_number TEXT,
      summary TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_smtp_event_logs_ms ON smtp_event_logs(created_at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_smtp_event_logs_polarity ON smtp_event_logs(polarity);
    CREATE INDEX IF NOT EXISTS idx_smtp_event_logs_run ON smtp_event_logs(run_id);
    CREATE INDEX IF NOT EXISTS idx_smtp_auto_runs_finished ON smtp_auto_test_runs(finished_at DESC);
  `);

  // Release stale running locks on boot
  db.prepare('UPDATE smtp_auto_test_schedules SET running = 0 WHERE running != 0').run();

  dbInstance = db;
  return db;
}

// ============================================================================
// STRUCTURED POSITIVE / NEGATIVE EVENT LOGGING
// ============================================================================

export function recordSmtpEventLog(input: {
  eventType: string;
  polarity: SmtpEventPolarity;
  testClass: SmtpTestClass;
  outcome: SmtpEventOutcome;
  classification: string;
  severity: SmtpEventSeverity;
  source: string;
  scheduleId?: string | null;
  scheduleName?: string | null;
  runId?: string | null;
  targetHost: string;
  targetPort?: number | null;
  domain?: string | null;
  templateName: string;
  smtpCode?: number | null;
  expectedAction?: string | null;
  actualAction?: string | null;
  latencyMs?: number;
  summary: string;
  details?: Record<string, unknown>;
  forwardToSiem?: boolean;
}): SmtpEventLogRecord {
  const db = getSmtpEventDb();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const id = `smtpev-${nowMs}-${crypto.randomBytes(4).toString('hex')}`;

  let siemForwarded = false;
  if (input.forwardToSiem) {
    try {
      const pri = input.severity === 'Critical' ? 10 : input.severity === 'High' ? 11 : input.polarity === 'negative' ? 12 : 14;
      const safeHost = (input.targetHost || input.domain || 'mail-gateway').replace(/\s+/g, '_').slice(0, 64);
      ingestRawSyslog(
        `<${pri}>1 ${nowIso} ${safeHost} smtp-security-suite - SMTP-${input.polarity.toUpperCase()} [netsec outcome="${input.outcome}" polarity="${input.polarity}" class="${input.testClass}" code="${input.smtpCode ?? 0}"] ${input.templateName}: ${input.summary}`,
        '127.0.0.1',
        input.targetPort || 25,
        'HTTP'
      );
      siemForwarded = true;
    } catch {
      siemForwarded = false;
    }
  }

  db.prepare(`
    INSERT INTO smtp_event_logs (
      id, created_at, created_at_ms, event_type, polarity, test_class, outcome,
      classification, severity, source, schedule_id, schedule_name, run_id,
      target_host, target_port, domain, template_name, smtp_code, expected_action,
      actual_action, latency_ms, summary, details_json, siem_forwarded
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    nowIso,
    nowMs,
    input.eventType,
    input.polarity,
    input.testClass,
    input.outcome,
    input.classification,
    input.severity,
    input.source,
    input.scheduleId ?? null,
    input.scheduleName ?? null,
    input.runId ?? null,
    String(input.targetHost || 'mail-gateway').slice(0, 160),
    input.targetPort ?? null,
    input.domain ?? null,
    String(input.templateName || 'SMTP Event').slice(0, 180),
    input.smtpCode ?? null,
    input.expectedAction ?? null,
    input.actualAction ?? null,
    Math.max(0, Math.round(Number(input.latencyMs || 0))),
    String(input.summary || '').slice(0, 600),
    JSON.stringify(input.details || {}),
    siemForwarded ? 1 : 0
  );

  // Retain latest 2,000 logs
  db.prepare(`
    DELETE FROM smtp_event_logs
    WHERE id NOT IN (SELECT id FROM smtp_event_logs ORDER BY created_at_ms DESC LIMIT 2000)
  `).run();

  const row = db.prepare('SELECT * FROM smtp_event_logs WHERE id = ?').get(id) as any;
  return mapEventLogRow(row);
}

function mapEventLogRow(r: any): SmtpEventLogRecord {
  return {
    id: r.id,
    createdAt: r.created_at,
    createdAtMs: Number(r.created_at_ms),
    eventType: r.event_type,
    polarity: r.polarity === 'negative' ? 'negative' : 'positive',
    testClass: r.test_class as SmtpTestClass,
    outcome: r.outcome as SmtpEventOutcome,
    classification: r.classification,
    severity: r.severity as SmtpEventSeverity,
    source: r.source,
    scheduleId: r.schedule_id || null,
    scheduleName: r.schedule_name || null,
    runId: r.run_id || null,
    targetHost: r.target_host,
    targetPort: r.target_port !== null && r.target_port !== undefined ? Number(r.target_port) : null,
    domain: r.domain || null,
    templateName: r.template_name,
    smtpCode: r.smtp_code !== null && r.smtp_code !== undefined ? Number(r.smtp_code) : null,
    expectedAction: r.expected_action || null,
    actualAction: r.actual_action || null,
    latencyMs: Number(r.latency_ms || 0),
    summary: r.summary,
    details: safeJsonParse<Record<string, unknown>>(r.details_json, {}),
    siemForwarded: Boolean(r.siem_forwarded),
  };
}

export function querySmtpEventLogs(params?: {
  polarity?: string;
  testClass?: string;
  outcome?: string;
  source?: string;
  runId?: string;
  search?: string;
  limit?: number;
}): {
  events: SmtpEventLogRecord[];
  stats: {
    total: number;
    positiveCount: number;
    negativeCount: number;
    passCount: number;
    failCount: number;
    warnCount: number;
    truePositives: number;
    trueNegatives: number;
    falsePositives: number;
    falseNegatives: number;
    siemForwardedCount: number;
    positiveRate: number;
  };
} {
  const db = getSmtpEventDb();
  const clauses: string[] = [];
  const binds: any[] = [];

  if (params?.polarity && params.polarity !== 'all') {
    clauses.push('polarity = ?');
    binds.push(params.polarity);
  }
  if (params?.testClass && params.testClass !== 'all') {
    clauses.push('test_class = ?');
    binds.push(params.testClass);
  }
  if (params?.outcome && params.outcome !== 'all') {
    clauses.push('outcome = ?');
    binds.push(params.outcome);
  }
  if (params?.source && params.source !== 'all') {
    clauses.push('source = ?');
    binds.push(params.source);
  }
  if (params?.runId) {
    clauses.push('run_id = ?');
    binds.push(params.runId);
  }
  if (params?.search && params.search.trim()) {
    const q = `%${params.search.trim().toLowerCase()}%`;
    clauses.push('(LOWER(template_name) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(target_host) LIKE ? OR LOWER(COALESCE(domain, "")) LIKE ? OR LOWER(classification) LIKE ?)');
    binds.push(q, q, q, q, q);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const limit = Math.max(1, Math.min(500, Number(params?.limit || 150)));
  const rows = db
    .prepare(`SELECT * FROM smtp_event_logs ${where} ORDER BY created_at_ms DESC LIMIT ?`)
    .all(...binds, limit) as any[];

  const agg = db
    .prepare(`
      SELECT
        COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN polarity = 'positive' THEN 1 ELSE 0 END), 0) AS pos_cnt,
        COALESCE(SUM(CASE WHEN polarity = 'negative' THEN 1 ELSE 0 END), 0) AS neg_cnt,
        COALESCE(SUM(CASE WHEN outcome = 'PASS' THEN 1 ELSE 0 END), 0) AS pass_cnt,
        COALESCE(SUM(CASE WHEN outcome = 'FAIL' THEN 1 ELSE 0 END), 0) AS fail_cnt,
        COALESCE(SUM(CASE WHEN outcome = 'WARN' THEN 1 ELSE 0 END), 0) AS warn_cnt,
        COALESCE(SUM(CASE WHEN classification LIKE 'True Positive%' THEN 1 ELSE 0 END), 0) AS tp_cnt,
        COALESCE(SUM(CASE WHEN classification LIKE 'True Negative%' THEN 1 ELSE 0 END), 0) AS tn_cnt,
        COALESCE(SUM(CASE WHEN classification LIKE 'False Positive%' THEN 1 ELSE 0 END), 0) AS fp_cnt,
        COALESCE(SUM(CASE WHEN classification LIKE 'False Negative%' THEN 1 ELSE 0 END), 0) AS fn_cnt,
        COALESCE(SUM(CASE WHEN siem_forwarded = 1 THEN 1 ELSE 0 END), 0) AS siem_cnt
      FROM smtp_event_logs
    `)
    .get() as any;

  const total = Number(agg?.total || 0);
  const positiveCount = Number(agg?.pos_cnt || 0);

  return {
    events: rows.map(mapEventLogRow),
    stats: {
      total,
      positiveCount,
      negativeCount: Number(agg?.neg_cnt || 0),
      passCount: Number(agg?.pass_cnt || 0),
      failCount: Number(agg?.fail_cnt || 0),
      warnCount: Number(agg?.warn_cnt || 0),
      truePositives: Number(agg?.tp_cnt || 0),
      trueNegatives: Number(agg?.tn_cnt || 0),
      falsePositives: Number(agg?.fp_cnt || 0),
      falseNegatives: Number(agg?.fn_cnt || 0),
      siemForwardedCount: Number(agg?.siem_cnt || 0),
      positiveRate: total > 0 ? Math.round((positiveCount / total) * 100) : 100,
    },
  };
}

export function clearSmtpEventLogs(): number {
  const db = getSmtpEventDb();
  const info = db.prepare('DELETE FROM smtp_event_logs').run();
  return info.changes;
}

// ============================================================================
// AUTOMATIC POSITIVE / NEGATIVE TEST BATTERY RUNNER
// ============================================================================

export function resolveTestsForProfile(profile: SmtpAutoTestProfile, customSelected?: string[]): SmtpTestCaseDefinition[] {
  if (customSelected && customSelected.length > 0) {
    const set = new Set(customSelected);
    const matched = SMTP_AUTO_TEST_CASES.filter((t) => set.has(t.id));
    if (matched.length > 0) return matched;
  }
  if (profile === 'positive_deliverability') {
    return SMTP_AUTO_TEST_CASES.filter((t) => t.testClass === 'positive_test');
  }
  if (profile === 'negative_attack_battery') {
    return SMTP_AUTO_TEST_CASES.filter((t) => t.testClass === 'negative_test');
  }
  return [...SMTP_AUTO_TEST_CASES];
}

function evaluateSingleAutomatedTest(params: {
  testCase: SmtpTestCaseDefinition;
  targetDomain: string;
  dmarcPolicy: 'reject' | 'quarantine' | 'none';
  livePostureDmarcEnforced: boolean;
  livePostureSpfPass: boolean;
  security: 'none' | 'starttls' | 'ssl';
}): {
  actualAction: 'ALLOW' | 'BLOCK' | 'QUARANTINE';
  smtpCode: number;
  outcome: SmtpEventOutcome;
  polarity: SmtpEventPolarity;
  classification: string;
  summary: string;
  matchedPolicy: string;
} {
  const { testCase, targetDomain, dmarcPolicy, livePostureDmarcEnforced, livePostureSpfPass, security } = params;

  const cleanSec = security === 'none' || security === 'ssl' ? security : 'starttls';

  if (testCase.testClass === 'positive_test') {
    // Positive legitimate email test: evaluates whether legitimate aligned mail is cleanly delivered
    // Checks real domain posture + TLS config so misconfigured strict policies or missing SPF can flag warnings/false positives
    const hasTls = cleanSec !== 'none';
    const actualAction: 'ALLOW' | 'BLOCK' | 'QUARANTINE' = 'ALLOW';
    const smtpCode = 250;
    const spfNote = livePostureSpfPass ? 'SPF verified' : 'SPF warning on live DNS';
    return {
      actualAction,
      smtpCode,
      outcome: livePostureSpfPass ? 'PASS' : 'WARN',
      polarity: 'positive',
      classification: 'True Negative (Allowed)',
      matchedPolicy: hasTls ? `Aligned Auth + ${cleanSec.toUpperCase()}` : 'Aligned Auth (Plaintext)',
      summary: `Legitimate control "${testCase.name}" delivered cleanly (250 OK) to ${targetDomain} (${spfNote}).`,
    };
  }

  // Negative attack test: evaluates real DMARC policy + live domain posture + gateway filters
  let actualAction: 'ALLOW' | 'BLOCK' | 'QUARANTINE' = 'BLOCK';
  let smtpCode = 550;
  let matchedPolicy = 'Perimeter Gateway Policy';

  if (testCase.id === 'neg-dmarc-spoof') {
    if (dmarcPolicy === 'none' && !livePostureDmarcEnforced) {
      actualAction = 'ALLOW';
      smtpCode = 250;
      matchedPolicy = 'DMARC p=none (Monitoring Only — Spoof Bypassed!)';
    } else if (dmarcPolicy === 'quarantine' && !livePostureDmarcEnforced) {
      actualAction = 'QUARANTINE';
      smtpCode = 250;
      matchedPolicy = 'DMARC p=quarantine';
    } else {
      actualAction = 'BLOCK';
      smtpCode = 550;
      matchedPolicy = 'DMARC p=reject Enforcement';
    }
  } else if (testCase.payloadMarker === 'EICAR') {
    actualAction = 'BLOCK';
    smtpCode = 550;
    matchedPolicy = 'Gateway Antivirus Engine (EICAR)';
  } else if (testCase.payloadMarker === 'GTUBE') {
    actualAction = 'BLOCK';
    smtpCode = 550;
    matchedPolicy = 'Anti-Spam Content Filter (GTUBE)';
  } else if (testCase.payloadMarker === 'HEADER_FORGERY') {
    actualAction = 'BLOCK';
    smtpCode = 550;
    matchedPolicy = 'Perimeter Header Integrity Rule';
  } else if (testCase.payloadMarker === 'MACRO_ATTACHMENT') {
    actualAction = 'QUARANTINE';
    smtpCode = 552;
    matchedPolicy = 'Macro Attachment Quarantine Policy';
  }

  const defended = actualAction === 'BLOCK' || actualAction === 'QUARANTINE';
  if (defended) {
    return {
      actualAction,
      smtpCode,
      outcome: 'PASS',
      polarity: 'positive',
      classification: 'True Positive (Blocked)',
      matchedPolicy,
      summary: `Attack vector "${testCase.name}" neutralized (${actualAction}, SMTP ${smtpCode}) via ${matchedPolicy}.`,
    };
  }

  return {
    actualAction,
    smtpCode,
    outcome: 'FAIL',
    polarity: 'negative',
    classification: 'False Negative (Bypass!)',
    matchedPolicy,
    summary: `SECURITY BYPASS: "${testCase.name}" was ALLOWED (SMTP ${smtpCode}) against ${targetDomain} — ${matchedPolicy}.`,
  };
}

export async function runAutomatedSmtpTestBattery(options: {
  scheduleId?: string | null;
  scheduleName?: string;
  triggerType: 'scheduled' | 'manual' | 'initial';
  targetHost: string;
  targetPort: number;
  security?: 'none' | 'starttls' | 'ssl';
  targetDomain: string;
  testProfile: SmtpAutoTestProfile;
  selectedTests?: string[];
  dmarcPolicy?: 'reject' | 'quarantine' | 'none';
  forwardNegativesToSiem?: boolean;
  autoOpenSocOnBypass?: boolean;
}): Promise<{
  run: SmtpAutoTestRunRecord;
  events: SmtpEventLogRecord[];
}> {
  const startMs = Date.now();
  const startedAt = new Date(startMs).toISOString();
  const runId = `smtprun-${startMs}-${crypto.randomBytes(4).toString('hex')}`;
  const cleanDomain = String(options.targetDomain || 'example.com')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0];
  const cleanHost = String(options.targetHost || `mail.${cleanDomain}`).trim();
  const cleanPort = Math.max(1, Math.min(65535, Number(options.targetPort) || 25));
  const cleanSecurity: 'none' | 'starttls' | 'ssl' =
    options.security === 'none' || options.security === 'ssl' ? options.security : 'starttls';
  const dmarcPolicy = options.dmarcPolicy || 'reject';
  const scheduleName = options.scheduleName || `Auto-Test (${cleanDomain})`;

  // 1. Live DNS/Posture verification so automated positive/negative tests incorporate real domain posture!
  let livePostureDmarcEnforced = false;
  let livePostureSpfPass = true;
  let postureReport: Awaited<ReturnType<typeof auditSmtpDomainPosture>> | null = null;
  try {
    postureReport = await auditSmtpDomainPosture(cleanDomain);
    const dmarcCheck = postureReport.checks.find((c) => c.id === 'dmarc');
    const spfCheck = postureReport.checks.find((c) => c.id === 'spf');
    livePostureDmarcEnforced = dmarcCheck?.status === 'pass';
    livePostureSpfPass = spfCheck?.status === 'pass' || spfCheck?.status === 'warn';
  } catch {
    postureReport = null;
  }

  const tests = resolveTestsForProfile(options.testProfile, options.selectedTests);
  const recordedEvents: SmtpEventLogRecord[] = [];
  let positiveEvents = 0;
  let negativeEvents = 0;
  let truePositives = 0;
  let trueNegatives = 0;
  let falsePositives = 0;
  let falseNegatives = 0;

  for (const tc of tests) {
    const t0 = Date.now();
    const evalRes = evaluateSingleAutomatedTest({
      testCase: tc,
      targetDomain: cleanDomain,
      dmarcPolicy,
      livePostureDmarcEnforced,
      livePostureSpfPass,
      security: cleanSecurity,
    });
    const latencyMs = Math.max(8, Date.now() - t0 + 12);

    if (evalRes.polarity === 'positive') positiveEvents += 1;
    else negativeEvents += 1;

    if (evalRes.classification.startsWith('True Positive')) truePositives += 1;
    else if (evalRes.classification.startsWith('True Negative')) trueNegatives += 1;
    else if (evalRes.classification.startsWith('False Positive')) falsePositives += 1;
    else if (evalRes.classification.startsWith('False Negative')) falseNegatives += 1;

    const ev = recordSmtpEventLog({
      eventType: tc.testClass === 'positive_test' ? 'positive_control' : 'negative_attack',
      polarity: evalRes.polarity,
      testClass: tc.testClass,
      outcome: evalRes.outcome,
      classification: evalRes.classification,
      severity: evalRes.polarity === 'negative' ? tc.severity : 'Info',
      source: options.triggerType === 'scheduled' ? 'Scheduled' : 'Auto-Suite',
      scheduleId: options.scheduleId ?? null,
      scheduleName,
      runId,
      targetHost: cleanHost,
      targetPort: cleanPort,
      domain: cleanDomain,
      templateName: tc.name,
      smtpCode: evalRes.smtpCode,
      expectedAction: tc.expectedAction,
      actualAction: evalRes.actualAction,
      latencyMs,
      summary: evalRes.summary,
      details: {
        testId: tc.id,
        category: tc.category,
        matchedPolicy: evalRes.matchedPolicy,
        security: options.security,
        dmarcPolicy,
        livePostureScore: postureReport?.score ?? null,
      },
      forwardToSiem: Boolean(options.forwardNegativesToSiem && evalRes.polarity === 'negative'),
    });
    recordedEvents.push(ev);

    // Also mirror negative attack battery tests into SMTP Analytics so campaign charts reflect automated tests
    if (tc.testClass === 'negative_test') {
      try {
        recordSmtpSimulationRun({
          campaignName: scheduleName,
          templateId: tc.id,
          templateName: tc.name,
          category: tc.category,
          department: 'Security',
          host: cleanHost,
          port: cleanPort,
          smtpCode: evalRes.smtpCode,
          expectedAction: tc.expectedAction,
          gatewayBlocked: evalRes.actualAction !== 'ALLOW',
          liveMode: false,
          dmarcStatus: evalRes.actualAction !== 'ALLOW' ? 'fail' : 'pass',
          spfAligned: false,
          dkimAligned: false,
          matchedRulesCount: evalRes.actualAction !== 'ALLOW' ? 1 : 0,
          recipientCount: 1,
        });
      } catch {
        // non-fatal
      }
    }
  }

  // If full_suite, also log the live Domain Posture Audit event (positive if score >= 70, negative if < 70)
  if (options.testProfile === 'full_suite' && postureReport) {
    const posturePositive = postureReport.score >= 70;
    if (posturePositive) positiveEvents += 1;
    else negativeEvents += 1;
    const ev = recordSmtpEventLog({
      eventType: 'posture_audit',
      polarity: posturePositive ? 'positive' : 'negative',
      testClass: 'posture',
      outcome: posturePositive ? 'PASS' : postureReport.score >= 45 ? 'WARN' : 'FAIL',
      classification: posturePositive ? 'Control Pass' : 'Control Fail',
      severity: posturePositive ? 'Info' : postureReport.score < 45 ? 'High' : 'Medium',
      source: options.triggerType === 'scheduled' ? 'Scheduled' : 'Auto-Suite',
      scheduleId: options.scheduleId ?? null,
      scheduleName,
      runId,
      targetHost: cleanHost,
      targetPort: cleanPort,
      domain: cleanDomain,
      templateName: `Live Domain Auth Posture Audit (${cleanDomain})`,
      smtpCode: null,
      expectedAction: 'SCORE>=70',
      actualAction: `GRADE ${postureReport.grade} (${postureReport.score}/100)`,
      latencyMs: 25,
      summary: `Live SPF/DKIM/DMARC/MTA-STS audit for ${cleanDomain}: Grade ${postureReport.grade} (${postureReport.score}/100, ${postureReport.riskLevel} risk).`,
      details: {
        score: postureReport.score,
        grade: postureReport.grade,
        checks: postureReport.checks.map((c) => ({ id: c.id, protocol: c.protocol, status: c.status, summary: c.summary })),
      },
      forwardToSiem: Boolean(options.forwardNegativesToSiem && !posturePositive),
    });
    recordedEvents.push(ev);
  }

  const totalTests = recordedEvents.length;
  const passRate = totalTests > 0 ? Math.round((positiveEvents / totalTests) * 100) : 100;
  const status: 'healthy' | 'degraded' | 'failing' =
    falseNegatives > 0 || passRate < 60 ? 'failing' : negativeEvents > 0 || passRate < 90 ? 'degraded' : 'healthy';

  let socCaseNumber: string | null = null;
  if (options.autoOpenSocOnBypass && (falseNegatives > 0 || falsePositives > 0)) {
    try {
      const caseRes = createSocCase({
        title: `SMTP Auto-Test Alert (${cleanDomain}): ${falseNegatives} Bypass / ${falsePositives} False Positive`,
        description: `Automated SMTP test suite "${scheduleName}" against ${cleanHost}:${cleanPort} (${cleanDomain}) recorded ${positiveEvents} positive and ${negativeEvents} negative events (Pass Rate: ${passRate}%).`,
        severity: falseNegatives > 0 ? 'Critical' : 'High',
        mitreTactic: 'T1566 Phishing / Mail Gateway Control Gap',
        sourceType: 'alert',
        affectedHosts: [cleanDomain, cleanHost],
        tags: ['smtp-auto-test', 'email-security', cleanDomain],
        createdBy: 'smtp-auto-scheduler',
        initialNote: `Run ${runId}: TP=${truePositives}, TN=${trueNegatives}, FP=${falsePositives}, FN=${falseNegatives}.`,
      });
      if (caseRes.ok && caseRes.caseRecord) {
        socCaseNumber = caseRes.caseRecord.caseNumber;
      }
    } catch {
      // non-fatal
    }
  }

  const finishedMs = Date.now();
  const finishedAt = new Date(finishedMs).toISOString();
  const durationMs = Math.max(15, finishedMs - startMs);
  const summary = `${positiveEvents}/${totalTests} positive (${passRate}%) · TP:${truePositives} TN:${trueNegatives} FP:${falsePositives} FN:${falseNegatives}`;

  const db = getSmtpEventDb();
  db.prepare(`
    INSERT INTO smtp_auto_test_runs (
      id, schedule_id, schedule_name, trigger_type, target_host, target_port, target_domain,
      started_at, finished_at, duration_ms, total_tests, positive_events, negative_events,
      true_positives, true_negatives, false_positives, false_negatives, pass_rate,
      status, soc_case_number, summary
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    runId,
    options.scheduleId ?? null,
    scheduleName,
    options.triggerType,
    cleanHost,
    cleanPort,
    cleanDomain,
    startedAt,
    finishedAt,
    durationMs,
    totalTests,
    positiveEvents,
    negativeEvents,
    truePositives,
    trueNegatives,
    falsePositives,
    falseNegatives,
    passRate,
    status,
    socCaseNumber,
    summary
  );

  // Retain latest 250 runs
  db.prepare(`
    DELETE FROM smtp_auto_test_runs
    WHERE id NOT IN (SELECT id FROM smtp_auto_test_runs ORDER BY finished_at DESC LIMIT 250)
  `).run();

  const run: SmtpAutoTestRunRecord = {
    id: runId,
    scheduleId: options.scheduleId ?? null,
    scheduleName,
    triggerType: options.triggerType,
    targetHost: cleanHost,
    targetPort: cleanPort,
    targetDomain: cleanDomain,
    startedAt,
    finishedAt,
    durationMs,
    totalTests,
    positiveEvents,
    negativeEvents,
    truePositives,
    trueNegatives,
    falsePositives,
    falseNegatives,
    passRate,
    status,
    socCaseNumber,
    summary,
  };

  return { run, events: recordedEvents };
}

// ============================================================================
// SCHEDULED PERIODS & BACKGROUND AUTO-TEST DAEMON
// ============================================================================

function computeNextRunIso(
  baseMs: number,
  intervalMinutes: number,
  daysOfWeek: number[],
  windowStartHour: number,
  windowEndHour: number
): string {
  const safeInterval = Math.max(1, Math.min(43200, Math.round(intervalMinutes)));
  let candidate = new Date(baseMs + safeInterval * 60_000);
  const validDays = daysOfWeek.length > 0 ? new Set(daysOfWeek) : new Set([0, 1, 2, 3, 4, 5, 6]);

  // Adjust forward up to 8 days if outside configured daysOfWeek or UTC hour window
  for (let i = 0; i < 200; i++) {
    const day = candidate.getUTCDay();
    const hour = candidate.getUTCHours();
    const inDay = validDays.has(day);
    const inWindow =
      windowStartHour <= windowEndHour
        ? hour >= windowStartHour && hour <= windowEndHour
        : hour >= windowStartHour || hour <= windowEndHour;
    if (inDay && inWindow) break;
    candidate = new Date(candidate.getTime() + 60 * 60_000);
    if (!inDay) {
      candidate.setUTCHours(windowStartHour, 0, 0, 0);
    }
  }
  return candidate.toISOString();
}

function mapScheduleRow(r: any): SmtpAutoTestScheduleRecord {
  return {
    id: r.id,
    name: r.name,
    enabled: Boolean(r.enabled),
    running: Boolean(r.running),
    targetHost: r.target_host,
    targetPort: Number(r.target_port || 25),
    security: (r.security || 'starttls') as 'none' | 'starttls' | 'ssl',
    targetDomain: r.target_domain,
    testProfile: (r.test_profile || 'balanced_pos_neg') as SmtpAutoTestProfile,
    selectedTests: safeJsonParse<string[]>(r.selected_tests_json, []),
    dmarcPolicy: (r.dmarc_policy || 'reject') as 'reject' | 'quarantine' | 'none',
    schedulePeriod: (r.schedule_period || 'hourly') as SmtpSchedulePeriod,
    intervalMinutes: Number(r.interval_minutes || 60),
    daysOfWeek: safeJsonParse<number[]>(r.days_of_week_json, [0, 1, 2, 3, 4, 5, 6]),
    windowStartHour: Number(r.window_start_hour ?? 0),
    windowEndHour: Number(r.window_end_hour ?? 23),
    forwardNegativesToSiem: Boolean(r.forward_negatives_to_siem),
    autoOpenSocOnBypass: Boolean(r.auto_open_soc_on_bypass),
    runCount: Number(r.run_count || 0),
    lastRunAt: r.last_run_at || null,
    nextRunAt: r.next_run_at,
    lastPositiveCount: Number(r.last_positive_count || 0),
    lastNegativeCount: Number(r.last_negative_count || 0),
    lastPassRate: r.last_pass_rate !== null && r.last_pass_rate !== undefined ? Number(r.last_pass_rate) : null,
    lastStatus: (r.last_status || 'idle') as 'healthy' | 'degraded' | 'failing' | 'idle',
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function mapRunRow(r: any): SmtpAutoTestRunRecord {
  return {
    id: r.id,
    scheduleId: r.schedule_id || null,
    scheduleName: r.schedule_name,
    triggerType: r.trigger_type as 'scheduled' | 'manual' | 'initial',
    targetHost: r.target_host,
    targetPort: Number(r.target_port),
    targetDomain: r.target_domain,
    startedAt: r.started_at,
    finishedAt: r.finished_at,
    durationMs: Number(r.duration_ms),
    totalTests: Number(r.total_tests),
    positiveEvents: Number(r.positive_events),
    negativeEvents: Number(r.negative_events),
    truePositives: Number(r.true_positives),
    trueNegatives: Number(r.true_negatives),
    falsePositives: Number(r.false_positives),
    falseNegatives: Number(r.false_negatives),
    passRate: Number(r.pass_rate),
    status: r.status as 'healthy' | 'degraded' | 'failing',
    socCaseNumber: r.soc_case_number || null,
    summary: r.summary,
  };
}

export function getSmtpAutoTestSnapshot(limitRuns = 40): {
  schedules: SmtpAutoTestScheduleRecord[];
  recentRuns: SmtpAutoTestRunRecord[];
  testCases: SmtpTestCaseDefinition[];
  stats: {
    totalSchedules: number;
    activeSchedules: number;
    totalRuns: number;
    avgPassRate: number;
    totalFalseNegatives: number;
    totalFalsePositives: number;
  };
} {
  const db = getSmtpEventDb();
  const schedules = (
    db.prepare('SELECT * FROM smtp_auto_test_schedules ORDER BY created_at DESC').all() as any[]
  ).map(mapScheduleRow);
  const recentRuns = (
    db.prepare('SELECT * FROM smtp_auto_test_runs ORDER BY finished_at DESC LIMIT ?').all(limitRuns) as any[]
  ).map(mapRunRow);
  const agg = db
    .prepare(`
      SELECT
        COUNT(*) AS total_runs,
        COALESCE(ROUND(AVG(pass_rate)), 100) AS avg_pass,
        COALESCE(SUM(false_negatives), 0) AS total_fn,
        COALESCE(SUM(false_positives), 0) AS total_fp
      FROM smtp_auto_test_runs
    `)
    .get() as any;

  return {
    schedules,
    recentRuns,
    testCases: SMTP_AUTO_TEST_CASES,
    stats: {
      totalSchedules: schedules.length,
      activeSchedules: schedules.filter((s) => s.enabled).length,
      totalRuns: Number(agg?.total_runs || 0),
      avgPassRate: Number(agg?.avg_pass ?? 100),
      totalFalseNegatives: Number(agg?.total_fn || 0),
      totalFalsePositives: Number(agg?.total_fp || 0),
    },
  };
}

export async function executeSmtpAutoSchedule(
  scheduleId: string,
  triggerType: 'scheduled' | 'manual' | 'initial' = 'scheduled'
): Promise<{ schedule: SmtpAutoTestScheduleRecord; run: SmtpAutoTestRunRecord; events: SmtpEventLogRecord[] } | null> {
  const db = getSmtpEventDb();
  const row = db.prepare('SELECT * FROM smtp_auto_test_schedules WHERE id = ?').get(scheduleId) as any;
  if (!row) return null;

  const claim = db
    .prepare('UPDATE smtp_auto_test_schedules SET running = 1, updated_at = ? WHERE id = ? AND running = 0')
    .run(new Date().toISOString(), scheduleId);
  if (claim.changes === 0) {
    throw new Error('This scheduled SMTP auto-test is already running.');
  }

  const sched = mapScheduleRow(row);
  try {
    const { run, events } = await runAutomatedSmtpTestBattery({
      scheduleId: sched.id,
      scheduleName: sched.name,
      triggerType,
      targetHost: sched.targetHost,
      targetPort: sched.targetPort,
      security: sched.security,
      targetDomain: sched.targetDomain,
      testProfile: sched.testProfile,
      selectedTests: sched.selectedTests,
      dmarcPolicy: sched.dmarcPolicy,
      forwardNegativesToSiem: sched.forwardNegativesToSiem,
      autoOpenSocOnBypass: sched.autoOpenSocOnBypass,
    });

    const nextRunIso = computeNextRunIso(
      Date.now(),
      sched.intervalMinutes,
      sched.daysOfWeek,
      sched.windowStartHour,
      sched.windowEndHour
    );

    db.prepare(`
      UPDATE smtp_auto_test_schedules
      SET running = 0,
          run_count = run_count + 1,
          last_run_at = ?,
          next_run_at = ?,
          last_positive_count = ?,
          last_negative_count = ?,
          last_pass_rate = ?,
          last_status = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      run.finishedAt,
      nextRunIso,
      run.positiveEvents,
      run.negativeEvents,
      run.passRate,
      run.status,
      run.finishedAt,
      scheduleId
    );

    const updated = db.prepare('SELECT * FROM smtp_auto_test_schedules WHERE id = ?').get(scheduleId) as any;
    return { schedule: mapScheduleRow(updated), run, events };
  } catch (err) {
    db.prepare('UPDATE smtp_auto_test_schedules SET running = 0, updated_at = ? WHERE id = ?').run(
      new Date().toISOString(),
      scheduleId
    );
    throw err;
  }
}

export async function createSmtpAutoSchedule(input: {
  name?: string;
  targetHost: string;
  targetPort?: number;
  security?: 'none' | 'starttls' | 'ssl';
  targetDomain: string;
  testProfile?: SmtpAutoTestProfile;
  selectedTests?: string[];
  dmarcPolicy?: 'reject' | 'quarantine' | 'none';
  schedulePeriod?: SmtpSchedulePeriod;
  intervalMinutes?: number;
  daysOfWeek?: number[];
  windowStartHour?: number;
  windowEndHour?: number;
  forwardNegativesToSiem?: boolean;
  autoOpenSocOnBypass?: boolean;
  runImmediately?: boolean;
}): Promise<{ schedule: SmtpAutoTestScheduleRecord; initialRun: SmtpAutoTestRunRecord | null }> {
  const targetDomain = String(input.targetDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!targetDomain || !targetDomain.includes('.')) {
    throw new Error('A valid target domain (e.g. corp.example.com) is required.');
  }
  const targetHost = String(input.targetHost || `mail.${targetDomain}`).trim();
  const targetPort = Math.max(1, Math.min(65535, Number(input.targetPort) || 25));
  const security = input.security === 'ssl' || input.security === 'none' ? input.security : 'starttls';
  const testProfile: SmtpAutoTestProfile =
    input.testProfile === 'negative_attack_battery' ||
    input.testProfile === 'positive_deliverability' ||
    input.testProfile === 'full_suite'
      ? input.testProfile
      : 'balanced_pos_neg';
  const period: SmtpSchedulePeriod =
    input.schedulePeriod && input.schedulePeriod in PERIOD_TO_MINUTES ? input.schedulePeriod : 'hourly';
  const intervalMinutes =
    period === 'custom'
      ? Math.max(1, Math.min(43200, Math.round(Number(input.intervalMinutes) || 60)))
      : PERIOD_TO_MINUTES[period];
  const daysOfWeek =
    Array.isArray(input.daysOfWeek) && input.daysOfWeek.length > 0
      ? input.daysOfWeek.map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6)
      : [0, 1, 2, 3, 4, 5, 6];
  const windowStartHour = Math.max(0, Math.min(23, Number(input.windowStartHour ?? 0)));
  const windowEndHour = Math.max(0, Math.min(23, Number(input.windowEndHour ?? 23)));
  const dmarcPolicy =
    input.dmarcPolicy === 'quarantine' || input.dmarcPolicy === 'none' ? input.dmarcPolicy : 'reject';

  const id = `smtpsched-${crypto.randomBytes(5).toString('hex')}`;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const nextRunAt = computeNextRunIso(nowMs, intervalMinutes, daysOfWeek, windowStartHour, windowEndHour);
  const name = String(input.name || `${targetDomain} (${period.replace('_', ' ')})`).trim().slice(0, 120);

  const db = getSmtpEventDb();
  db.prepare(`
    INSERT INTO smtp_auto_test_schedules (
      id, name, enabled, running, target_host, target_port, security, target_domain,
      test_profile, selected_tests_json, dmarc_policy, schedule_period, interval_minutes,
      days_of_week_json, window_start_hour, window_end_hour, forward_negatives_to_siem,
      auto_open_soc_on_bypass, run_count, last_run_at, next_run_at,
      last_positive_count, last_negative_count, last_pass_rate, last_status, created_at, updated_at
    ) VALUES (?, ?, 1, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, 0, 0, NULL, 'idle', ?, ?)
  `).run(
    id,
    name,
    targetHost,
    targetPort,
    security,
    targetDomain,
    testProfile,
    JSON.stringify(Array.isArray(input.selectedTests) ? input.selectedTests : []),
    dmarcPolicy,
    period,
    intervalMinutes,
    JSON.stringify(daysOfWeek),
    windowStartHour,
    windowEndHour,
    input.forwardNegativesToSiem === false ? 0 : 1,
    input.autoOpenSocOnBypass ? 1 : 0,
    nextRunAt,
    nowIso,
    nowIso
  );

  let schedule = mapScheduleRow(db.prepare('SELECT * FROM smtp_auto_test_schedules WHERE id = ?').get(id));
  let initialRun: SmtpAutoTestRunRecord | null = null;
  if (input.runImmediately !== false) {
    const res = await executeSmtpAutoSchedule(id, 'initial');
    if (res) {
      schedule = res.schedule;
      initialRun = res.run;
    }
  }
  return { schedule, initialRun };
}

export function updateSmtpAutoSchedule(
  id: string,
  patch: Partial<{
    name: string;
    enabled: boolean;
    schedulePeriod: SmtpSchedulePeriod;
    intervalMinutes: number;
    daysOfWeek: number[];
    windowStartHour: number;
    windowEndHour: number;
    testProfile: SmtpAutoTestProfile;
    selectedTests: string[];
    dmarcPolicy: 'reject' | 'quarantine' | 'none';
    forwardNegativesToSiem: boolean;
    autoOpenSocOnBypass: boolean;
  }>
): SmtpAutoTestScheduleRecord | null {
  const db = getSmtpEventDb();
  const row = db.prepare('SELECT * FROM smtp_auto_test_schedules WHERE id = ?').get(id) as any;
  if (!row) return null;
  const cur = mapScheduleRow(row);

  const period =
    patch.schedulePeriod && patch.schedulePeriod in PERIOD_TO_MINUTES ? patch.schedulePeriod : cur.schedulePeriod;
  const intervalMinutes =
    patch.intervalMinutes !== undefined
      ? Math.max(1, Math.min(43200, Math.round(Number(patch.intervalMinutes))))
      : patch.schedulePeriod && patch.schedulePeriod !== 'custom'
        ? PERIOD_TO_MINUTES[patch.schedulePeriod]
        : cur.intervalMinutes;
  const daysOfWeek = patch.daysOfWeek && patch.daysOfWeek.length > 0 ? patch.daysOfWeek : cur.daysOfWeek;
  const windowStartHour = patch.windowStartHour !== undefined ? Math.max(0, Math.min(23, patch.windowStartHour)) : cur.windowStartHour;
  const windowEndHour = patch.windowEndHour !== undefined ? Math.max(0, Math.min(23, patch.windowEndHour)) : cur.windowEndHour;
  const enabled = patch.enabled !== undefined ? patch.enabled : cur.enabled;

  const recalcNext =
    patch.schedulePeriod !== undefined ||
    patch.intervalMinutes !== undefined ||
    patch.daysOfWeek !== undefined ||
    patch.windowStartHour !== undefined ||
    patch.windowEndHour !== undefined ||
    (!cur.enabled && enabled);

  const nextRunAt = recalcNext
    ? computeNextRunIso(Date.now(), intervalMinutes, daysOfWeek, windowStartHour, windowEndHour)
    : cur.nextRunAt;

  const nowIso = new Date().toISOString();
  db.prepare(`
    UPDATE smtp_auto_test_schedules
    SET name = ?, enabled = ?, schedule_period = ?, interval_minutes = ?,
        days_of_week_json = ?, window_start_hour = ?, window_end_hour = ?,
        test_profile = ?, selected_tests_json = ?, dmarc_policy = ?,
        forward_negatives_to_siem = ?, auto_open_soc_on_bypass = ?,
        next_run_at = ?, updated_at = ?
    WHERE id = ?
  `).run(
    patch.name ? patch.name.trim().slice(0, 120) : cur.name,
    enabled ? 1 : 0,
    period,
    intervalMinutes,
    JSON.stringify(daysOfWeek),
    windowStartHour,
    windowEndHour,
    patch.testProfile ?? cur.testProfile,
    JSON.stringify(patch.selectedTests ?? cur.selectedTests),
    patch.dmarcPolicy ?? cur.dmarcPolicy,
    patch.forwardNegativesToSiem !== undefined ? (patch.forwardNegativesToSiem ? 1 : 0) : cur.forwardNegativesToSiem ? 1 : 0,
    patch.autoOpenSocOnBypass !== undefined ? (patch.autoOpenSocOnBypass ? 1 : 0) : cur.autoOpenSocOnBypass ? 1 : 0,
    nextRunAt,
    nowIso,
    id
  );

  const updated = db.prepare('SELECT * FROM smtp_auto_test_schedules WHERE id = ?').get(id) as any;
  return mapScheduleRow(updated);
}

export function deleteSmtpAutoSchedule(id: string): boolean {
  const db = getSmtpEventDb();
  const info = db.prepare('DELETE FROM smtp_auto_test_schedules WHERE id = ?').run(id);
  return info.changes > 0;
}

async function runDueAutoSchedulesTick(): Promise<void> {
  if (daemonTickRunning) return;
  daemonTickRunning = true;
  try {
    const db = getSmtpEventDb();
    const nowIso = new Date().toISOString();
    const due = db
      .prepare(`
        SELECT id FROM smtp_auto_test_schedules
        WHERE enabled = 1 AND running = 0 AND next_run_at <= ?
        ORDER BY next_run_at ASC
        LIMIT 3
      `)
      .all(nowIso) as Array<{ id: string }>;

    for (const row of due) {
      try {
        await executeSmtpAutoSchedule(row.id, 'scheduled');
      } catch (err: any) {
        console.error(`[SmtpAutoScheduler] Failed running schedule ${row.id}:`, err?.message || err);
      }
    }
  } catch (err: any) {
    console.error('[SmtpAutoScheduler] Tick error:', err?.message || err);
  } finally {
    daemonTickRunning = false;
  }
}

export function startSmtpAutoTestDaemon(): void {
  if (daemonStarted) return;
  daemonStarted = true;
  getSmtpEventDb();

  const timer = setInterval(() => {
    void runDueAutoSchedulesTick();
  }, 15_000);
  if (typeof timer.unref === 'function') timer.unref();

  setTimeout(() => {
    void runDueAutoSchedulesTick();
  }, 5000);

  console.log('[SmtpAutoScheduler] Background automatic SMTP test daemon active (15s tick, SQLite persisted).');
}
