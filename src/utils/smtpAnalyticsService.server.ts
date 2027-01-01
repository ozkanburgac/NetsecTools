import Database from 'better-sqlite3';
import { EventEmitter } from 'events';
import fs from 'fs';
import path from 'path';

export interface SmtpAnalyticsUpdateEvent {
  type: 'run_recorded' | 'outcomes_updated' | 'engagement_event' | 'run_deleted' | 'baseline_cleared' | 'reset';
  runId?: number;
  campaignName?: string;
  eventType?: 'opened' | 'clicked' | 'submitted' | 'reported';
  timestamp: number;
}

const analyticsEmitter = new EventEmitter();
analyticsEmitter.setMaxListeners(50);

export function subscribeSmtpAnalytics(
  listener: (event: SmtpAnalyticsUpdateEvent) => void
): () => void {
  analyticsEmitter.on('update', listener);
  return () => {
    analyticsEmitter.off('update', listener);
  };
}

function emitAnalyticsUpdate(event: Omit<SmtpAnalyticsUpdateEvent, 'timestamp'>) {
  analyticsEmitter.emit('update', {
    ...event,
    timestamp: Date.now(),
  });
}

export interface SmtpSimulationRunRow {
  id: number;
  campaign_name: string;
  template_id: string;
  template_name: string;
  category: string;
  department: string;
  host: string;
  port: number;
  smtp_code: number;
  expected_action: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
  gateway_blocked: number;
  live_mode: number;
  dmarc_status: string;
  spf_aligned: number;
  dkim_aligned: number;
  matched_rules_count: number;
  recipient_count: number;
  opened_count: number;
  clicked_count: number;
  submitted_count: number;
  reported_count: number;
  is_baseline: number;
  created_at: number;
}

export interface RecordRunInput {
  campaignName?: string;
  templateId?: string;
  templateName?: string;
  category?: string;
  department?: string;
  host?: string;
  port?: number;
  smtpCode?: number;
  expectedAction?: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
  gatewayBlocked?: boolean;
  liveMode?: boolean;
  dmarcStatus?: string;
  spfAligned?: boolean;
  dkimAligned?: boolean;
  matchedRulesCount?: number;
  recipientCount?: number;
  openedCount?: number;
  clickedCount?: number;
  submittedCount?: number;
  reportedCount?: number;
  createdAt?: number;
  isBaseline?: boolean;
}

export const DEFAULT_DEPARTMENTS = [
  'Finance',
  'Sales',
  'Engineering',
  'HR',
  'Operations',
  'Executive',
  'IT Support',
  'Security',
];

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-analytics.db');

type SqliteDb = InstanceType<typeof Database>;
let dbInstance: SqliteDb | null = null;

function clampInt(val: unknown, min: number, max: number, fallback = 0): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function getDb(): SqliteDb {
  if (dbInstance) return dbInstance;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_simulation_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      campaign_name TEXT NOT NULL DEFAULT 'Mail Gateway Test',
      template_id TEXT NOT NULL DEFAULT 'custom',
      template_name TEXT NOT NULL DEFAULT 'Custom Simulation',
      category TEXT NOT NULL DEFAULT 'Spoofing & BEC',
      department TEXT NOT NULL DEFAULT 'Security',
      host TEXT NOT NULL DEFAULT 'mailgw.corp.local',
      port INTEGER NOT NULL DEFAULT 25,
      smtp_code INTEGER NOT NULL DEFAULT 250,
      expected_action TEXT NOT NULL DEFAULT 'ALLOW',
      gateway_blocked INTEGER NOT NULL DEFAULT 0,
      live_mode INTEGER NOT NULL DEFAULT 0,
      dmarc_status TEXT NOT NULL DEFAULT 'fail',
      spf_aligned INTEGER NOT NULL DEFAULT 0,
      dkim_aligned INTEGER NOT NULL DEFAULT 0,
      matched_rules_count INTEGER NOT NULL DEFAULT 0,
      recipient_count INTEGER NOT NULL DEFAULT 1,
      opened_count INTEGER NOT NULL DEFAULT 0,
      clicked_count INTEGER NOT NULL DEFAULT 0,
      submitted_count INTEGER NOT NULL DEFAULT 0,
      reported_count INTEGER NOT NULL DEFAULT 0,
      is_baseline INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_smtp_runs_created_at ON smtp_simulation_runs(created_at);
    CREATE INDEX IF NOT EXISTS idx_smtp_runs_department ON smtp_simulation_runs(department);
    CREATE INDEX IF NOT EXISTS idx_smtp_runs_category ON smtp_simulation_runs(category);
  `);

  dbInstance = db;
  seedBaselineIfEmpty(db);
  return db;
}

function seedBaselineIfEmpty(db: SqliteDb) {
  const row = db.prepare('SELECT COUNT(*) AS cnt FROM smtp_simulation_runs').get() as { cnt: number };
  if (row && row.cnt > 0) return;

  const now = Date.now();
  const hour = 3600 * 1000;
  const day = 24 * hour;

  const baselineDrills: Array<{
    offsetMs: number;
    campaign: string;
    templateId: string;
    templateName: string;
    category: string;
    department: string;
    smtpCode: number;
    action: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
    blocked: number;
    dmarc: string;
    spf: number;
    dkim: number;
    recipients: number;
    opened: number;
    clicked: number;
    submitted: number;
    reported: number;
  }> = [
    // 12–13 days ago
    { offsetMs: 13 * day + 4 * hour, campaign: 'Q4 Awareness Baseline', templateId: 'dmarc-direct-spoof', templateName: 'Direct Domain Spoofing (DMARC)', category: 'Spoofing & BEC', department: 'Finance', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 42, opened: 14, clicked: 6, submitted: 3, reported: 9 },
    { offsetMs: 12 * day + 6 * hour, campaign: 'Q4 Awareness Baseline', templateId: 'bec-display-replyto', templateName: 'CEO Display-Name BEC & Reply-To Hijack', category: 'Spoofing & BEC', department: 'Sales', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'pass', spf: 0, dkim: 1, recipients: 64, opened: 39, clicked: 18, submitted: 7, reported: 11 },
    { offsetMs: 11 * day + 3 * hour, campaign: 'Gateway AV Verification', templateId: 'eicar-av-test', templateName: 'EICAR Antivirus Gateway Test', category: 'Malware & AV', department: 'Engineering', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'pass', spf: 1, dkim: 1, recipients: 28, opened: 2, clicked: 0, submitted: 0, reported: 6 },
    { offsetMs: 10 * day + 5 * hour, campaign: 'HR Policy Drill', templateId: 'macro-invoice-xlsm', templateName: 'Macro-Enabled Invoice Lure (.xlsm)', category: 'Attachment Policy', department: 'HR', smtpCode: 250, action: 'QUARANTINE', blocked: 0, dmarc: 'fail', spf: 0, dkim: 0, recipients: 35, opened: 19, clicked: 8, submitted: 3, reported: 8 },
    // 7–9 days ago
    { offsetMs: 9 * day + 2 * hour, campaign: 'Exec Impersonation Drill', templateId: 'bec-display-replyto', templateName: 'CEO Display-Name BEC & Reply-To Hijack', category: 'Spoofing & BEC', department: 'Executive', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'pass', spf: 1, dkim: 1, recipients: 18, opened: 12, clicked: 4, submitted: 2, reported: 5 },
    { offsetMs: 8 * day + 7 * hour, campaign: 'Spam Filter Sweep', templateId: 'gtube-spam-test', templateName: 'GTUBE Anti-Spam Filter Test', category: 'Anti-Spam', department: 'Operations', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'pass', spf: 1, dkim: 1, recipients: 50, opened: 6, clicked: 1, submitted: 0, reported: 12 },
    { offsetMs: 7 * day + 4 * hour, campaign: 'HTML Attachment Check', templateId: 'html-smuggling-lure', templateName: 'HTML Smuggling Credential Trap (.html)', category: 'Attachment Policy', department: 'Finance', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'fail', spf: 0, dkim: 0, recipients: 44, opened: 29, clicked: 12, submitted: 5, reported: 13 },
    // 4–6 days ago
    { offsetMs: 6 * day + 5 * hour, campaign: 'Perimeter Header Audit', templateId: 'header-trust-bypass', templateName: 'Perimeter Trust Header Forgery', category: 'Header Injection', department: 'IT Support', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 24, opened: 5, clicked: 1, submitted: 0, reported: 14 },
    { offsetMs: 5 * day + 3 * hour, campaign: 'Invoice Simulation #2', templateId: 'macro-invoice-xlsm', templateName: 'Macro-Enabled Invoice Lure (.xlsm)', category: 'Attachment Policy', department: 'Sales', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'fail', spf: 0, dkim: 0, recipients: 68, opened: 44, clicked: 16, submitted: 6, reported: 17 },
    { offsetMs: 4 * day + 6 * hour, campaign: 'Security Culture Drill', templateId: 'dmarc-direct-spoof', templateName: 'Direct Domain Spoofing (DMARC)', category: 'Spoofing & BEC', department: 'Engineering', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 86, opened: 31, clicked: 7, submitted: 2, reported: 48 },
    // Last 72h
    { offsetMs: 3 * day + 2 * hour, campaign: 'Double-Ext Perimeter Check', templateId: 'double-ext-exe', templateName: 'Double-Extension Executable (.pdf.exe)', category: 'Attachment Policy', department: 'Operations', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 52, opened: 11, clicked: 3, submitted: 1, reported: 19 },
    { offsetMs: 2 * day + 5 * hour, campaign: 'Payroll Verification Drill', templateId: 'bec-display-replyto', templateName: 'CEO Display-Name BEC & Reply-To Hijack', category: 'Spoofing & BEC', department: 'HR', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'pass', spf: 0, dkim: 1, recipients: 38, opened: 26, clicked: 9, submitted: 3, reported: 16 },
    { offsetMs: 36 * hour, campaign: 'Portal Reset Exercise', templateId: 'html-smuggling-lure', templateName: 'HTML Smuggling Credential Trap (.html)', category: 'Attachment Policy', department: 'Finance', smtpCode: 250, action: 'QUARANTINE', blocked: 0, dmarc: 'fail', spf: 0, dkim: 0, recipients: 46, opened: 21, clicked: 7, submitted: 2, reported: 18 },
    { offsetMs: 20 * hour, campaign: 'MFA Notice Simulation', templateId: 'bec-display-replyto', templateName: 'CEO Display-Name BEC & Reply-To Hijack', category: 'Spoofing & BEC', department: 'Sales', smtpCode: 250, action: 'ALLOW', blocked: 0, dmarc: 'pass', spf: 1, dkim: 1, recipients: 58, opened: 34, clicked: 12, submitted: 4, reported: 21 },
    { offsetMs: 11 * hour, campaign: 'DMARC Hardening Verification', templateId: 'dmarc-direct-spoof', templateName: 'Direct Domain Spoofing (DMARC)', category: 'Spoofing & BEC', department: 'Security', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 20, opened: 4, clicked: 0, submitted: 0, reported: 16 },
    { offsetMs: 5 * hour, campaign: 'Vendor Wire Drill', templateId: 'macro-invoice-xlsm', templateName: 'Macro-Enabled Invoice Lure (.xlsm)', category: 'Attachment Policy', department: 'Executive', smtpCode: 250, action: 'QUARANTINE', blocked: 0, dmarc: 'fail', spf: 0, dkim: 0, recipients: 16, opened: 9, clicked: 3, submitted: 1, reported: 7 },
    { offsetMs: 2 * hour, campaign: 'Header Forgery Regression', templateId: 'header-trust-bypass', templateName: 'Perimeter Trust Header Forgery', category: 'Header Injection', department: 'IT Support', smtpCode: 550, action: 'BLOCK', blocked: 1, dmarc: 'fail', spf: 0, dkim: 0, recipients: 26, opened: 7, clicked: 2, submitted: 0, reported: 18 },
  ];

  const insertStmt = db.prepare(`
    INSERT INTO smtp_simulation_runs (
      campaign_name, template_id, template_name, category, department,
      host, port, smtp_code, expected_action, gateway_blocked, live_mode,
      dmarc_status, spf_aligned, dkim_aligned, matched_rules_count,
      recipient_count, opened_count, clicked_count, submitted_count, reported_count,
      is_baseline, created_at
    ) VALUES (
      @campaignName, @templateId, @templateName, @category, @department,
      @host, @port, @smtpCode, @expectedAction, @gatewayBlocked, @liveMode,
      @dmarcStatus, @spfAligned, @dkimAligned, @matchedRulesCount,
      @recipientCount, @openedCount, @clickedCount, @submittedCount, @reportedCount,
      1, @createdAt
    )
  `);

  const tx = db.transaction(() => {
    for (const d of baselineDrills) {
      insertStmt.run({
        campaignName: d.campaign,
        templateId: d.templateId,
        templateName: d.templateName,
        category: d.category,
        department: d.department,
        host: 'mailgw.corp.local',
        port: 25,
        smtpCode: d.smtpCode,
        expectedAction: d.action,
        gatewayBlocked: d.blocked,
        liveMode: 0,
        dmarcStatus: d.dmarc,
        spfAligned: d.spf,
        dkimAligned: d.dkim,
        matchedRulesCount: d.blocked ? 2 : 1,
        recipientCount: d.recipients,
        openedCount: d.opened,
        clickedCount: d.clicked,
        submittedCount: d.submitted,
        reportedCount: d.reported,
        createdAt: now - d.offsetMs,
      });
    }
  });
  tx();
}

export function recordSmtpSimulationRun(input: RecordRunInput): SmtpSimulationRunRow {
  const db = getDb();
  const recipientCount = clampInt(input.recipientCount, 1, 100000, 1);
  const openedCount = clampInt(input.openedCount, 0, recipientCount, 0);
  const clickedCount = clampInt(input.clickedCount, 0, recipientCount, 0);
  const submittedCount = clampInt(input.submittedCount, 0, recipientCount, 0);
  const reportedCount = clampInt(input.reportedCount, 0, recipientCount, 0);

  const action: 'BLOCK' | 'QUARANTINE' | 'ALLOW' =
    input.expectedAction === 'BLOCK' || input.expectedAction === 'QUARANTINE' ? input.expectedAction : 'ALLOW';

  const result = db.prepare(`
    INSERT INTO smtp_simulation_runs (
      campaign_name, template_id, template_name, category, department,
      host, port, smtp_code, expected_action, gateway_blocked, live_mode,
      dmarc_status, spf_aligned, dkim_aligned, matched_rules_count,
      recipient_count, opened_count, clicked_count, submitted_count, reported_count,
      is_baseline, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    String(input.campaignName || 'Mail Gateway Test').trim().slice(0, 120) || 'Mail Gateway Test',
    String(input.templateId || 'custom').trim().slice(0, 80) || 'custom',
    String(input.templateName || 'Custom Simulation').trim().slice(0, 140) || 'Custom Simulation',
    String(input.category || 'Custom').trim().slice(0, 60) || 'Custom',
    String(input.department || 'Security').trim().slice(0, 60) || 'Security',
    String(input.host || 'mailgw.corp.local').trim().slice(0, 120) || 'mailgw.corp.local',
    clampInt(input.port, 1, 65535, 25),
    clampInt(input.smtpCode, 100, 599, 250),
    action,
    input.gatewayBlocked ? 1 : 0,
    input.liveMode ? 1 : 0,
    String(input.dmarcStatus || 'fail').trim().slice(0, 20) || 'fail',
    input.spfAligned ? 1 : 0,
    input.dkimAligned ? 1 : 0,
    clampInt(input.matchedRulesCount, 0, 100, 0),
    recipientCount,
    openedCount,
    clickedCount,
    submittedCount,
    reportedCount,
    input.isBaseline ? 1 : 0,
    typeof input.createdAt === 'number' && Number.isFinite(input.createdAt) ? input.createdAt : Date.now()
  );

  const created = db
    .prepare('SELECT * FROM smtp_simulation_runs WHERE id = ?')
    .get(Number(result.lastInsertRowid)) as SmtpSimulationRunRow;
  emitAnalyticsUpdate({
    type: 'run_recorded',
    runId: created.id,
    campaignName: created.campaign_name,
  });
  return created;
}

export function updateRunAwarenessOutcomes(
  id: number,
  patch: {
    recipientCount?: number;
    openedCount?: number;
    clickedCount?: number;
    submittedCount?: number;
    reportedCount?: number;
    department?: string;
    expectedAction?: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
  }
): SmtpSimulationRunRow | null {
  const db = getDb();
  const existing = db.prepare('SELECT * FROM smtp_simulation_runs WHERE id = ?').get(id) as SmtpSimulationRunRow | undefined;
  if (!existing) return null;

  const recipientCount =
    patch.recipientCount !== undefined ? clampInt(patch.recipientCount, 1, 100000, existing.recipient_count) : existing.recipient_count;
  const openedCount =
    patch.openedCount !== undefined ? clampInt(patch.openedCount, 0, recipientCount, existing.opened_count) : existing.opened_count;
  const clickedCount =
    patch.clickedCount !== undefined ? clampInt(patch.clickedCount, 0, recipientCount, existing.clicked_count) : existing.clicked_count;
  const submittedCount =
    patch.submittedCount !== undefined ? clampInt(patch.submittedCount, 0, recipientCount, existing.submitted_count) : existing.submitted_count;
  const reportedCount =
    patch.reportedCount !== undefined ? clampInt(patch.reportedCount, 0, recipientCount, existing.reported_count) : existing.reported_count;
  const department =
    typeof patch.department === 'string' && patch.department.trim() ? patch.department.trim().slice(0, 60) : existing.department;
  const expectedAction =
    patch.expectedAction === 'BLOCK' || patch.expectedAction === 'QUARANTINE' || patch.expectedAction === 'ALLOW'
      ? patch.expectedAction
      : existing.expected_action;
  const gatewayBlocked = expectedAction === 'BLOCK' ? 1 : existing.gateway_blocked;

  db.prepare(`
    UPDATE smtp_simulation_runs
    SET recipient_count = ?, opened_count = ?, clicked_count = ?, submitted_count = ?, reported_count = ?,
        department = ?, expected_action = ?, gateway_blocked = ?
    WHERE id = ?
  `).run(recipientCount, openedCount, clickedCount, submittedCount, reportedCount, department, expectedAction, gatewayBlocked, id);

  const updated = db.prepare('SELECT * FROM smtp_simulation_runs WHERE id = ?').get(id) as SmtpSimulationRunRow;
  emitAnalyticsUpdate({
    type: 'outcomes_updated',
    runId: updated.id,
    campaignName: updated.campaign_name,
  });
  return updated;
}

export function recordRecipientEngagementEvent(
  id: number,
  eventType: 'opened' | 'clicked' | 'submitted' | 'reported'
): SmtpSimulationRunRow | null {
  const db = getDb();
  const existing = db
    .prepare('SELECT * FROM smtp_simulation_runs WHERE id = ?')
    .get(id) as SmtpSimulationRunRow | undefined;
  if (!existing) return null;

  let recipients = Math.max(1, existing.recipient_count);
  let opened = existing.opened_count;
  let clicked = existing.clicked_count;
  let submitted = existing.submitted_count;
  let reported = existing.reported_count;

  if (eventType === 'opened') {
    opened += 1;
    if (opened > recipients) recipients = opened;
  } else if (eventType === 'clicked') {
    clicked += 1;
    if (clicked > opened) opened = clicked;
    if (opened > recipients) recipients = opened;
  } else if (eventType === 'submitted') {
    submitted += 1;
    if (submitted > clicked) clicked = submitted;
    if (clicked > opened) opened = clicked;
    if (opened > recipients) recipients = opened;
  } else if (eventType === 'reported') {
    reported += 1;
    if (reported > recipients) recipients = reported;
  }

  db.prepare(`
    UPDATE smtp_simulation_runs
    SET recipient_count = ?, opened_count = ?, clicked_count = ?, submitted_count = ?, reported_count = ?
    WHERE id = ?
  `).run(recipients, opened, clicked, submitted, reported, id);

  const updated = db.prepare('SELECT * FROM smtp_simulation_runs WHERE id = ?').get(id) as SmtpSimulationRunRow;
  emitAnalyticsUpdate({
    type: 'engagement_event',
    runId: updated.id,
    campaignName: updated.campaign_name,
    eventType,
  });
  return updated;
}

export function deleteSmtpSimulationRun(id: number): boolean {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_simulation_runs WHERE id = ?').run(id);
  if (info.changes > 0) {
    emitAnalyticsUpdate({ type: 'run_deleted', runId: id });
  }
  return info.changes > 0;
}

export function clearBaselineRuns(): number {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_simulation_runs WHERE is_baseline = 1').run();
  if (info.changes > 0) {
    emitAnalyticsUpdate({ type: 'baseline_cleared' });
  }
  return info.changes;
}

export function resetAllSmtpAnalytics(): number {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_simulation_runs').run();
  if (info.changes > 0) {
    emitAnalyticsUpdate({ type: 'reset' });
  }
  return info.changes;
}

function pct(num: number, den: number): number {
  if (den <= 0) return 0;
  return Math.round((num / den) * 1000) / 10;
}

export function getSmtpAnalyticsSnapshot(options: {
  range?: string;
  department?: string;
  campaign?: string;
  includeBaseline?: boolean;
}) {
  const db = getDb();
  const range = options.range === '24h' || options.range === '7d' || options.range === '30d' ? options.range : 'all';
  const includeBaseline = options.includeBaseline !== false;
  const departmentFilter = options.department && options.department !== 'All' ? options.department : null;
  const campaignFilter = options.campaign && options.campaign !== 'All' ? options.campaign : null;

  const now = Date.now();
  const cutoffMs =
    range === '24h'
      ? now - 24 * 3600 * 1000
      : range === '7d'
      ? now - 7 * 24 * 3600 * 1000
      : range === '30d'
      ? now - 30 * 24 * 3600 * 1000
      : 0;

  const conditions: string[] = [];
  const params: any[] = [];

  if (cutoffMs > 0) {
    conditions.push('created_at >= ?');
    params.push(cutoffMs);
  }
  if (!includeBaseline) {
    conditions.push('is_baseline = 0');
  }
  if (departmentFilter) {
    conditions.push('department = ?');
    params.push(departmentFilter);
  }
  if (campaignFilter) {
    conditions.push('campaign_name = ?');
    params.push(campaignFilter);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM smtp_simulation_runs ${whereClause} ORDER BY created_at ASC`)
    .all(...params) as SmtpSimulationRunRow[];

  const countInfo = db
    .prepare(`
      SELECT
        COUNT(*) AS totalAll,
        SUM(CASE WHEN is_baseline = 1 THEN 1 ELSE 0 END) AS baselineAll,
        SUM(CASE WHEN is_baseline = 0 THEN 1 ELSE 0 END) AS liveAll
      FROM smtp_simulation_runs
    `)
    .get() as { totalAll: number; baselineAll: number | null; liveAll: number | null };

  const deptListRows = db
    .prepare('SELECT DISTINCT department FROM smtp_simulation_runs ORDER BY department ASC')
    .all() as Array<{ department: string }>;
  const availableDepartments = Array.from(
    new Set([...DEFAULT_DEPARTMENTS, ...deptListRows.map((d) => d.department)])
  );

  const campaignListRows = db
    .prepare(
      `SELECT campaign_name, MAX(created_at) AS last_ts
       FROM smtp_simulation_runs
       ${includeBaseline ? '' : 'WHERE is_baseline = 0'}
       GROUP BY campaign_name
       ORDER BY last_ts DESC`
    )
    .all() as Array<{ campaign_name: string; last_ts: number }>;
  const availableCampaigns = campaignListRows.map((c) => c.campaign_name);

  // Summary aggregations
  let totalRecipients = 0;
  let blockedRuns = 0;
  let quarantinedRuns = 0;
  let deliveredRuns = 0;
  let totalOpened = 0;
  let totalClicked = 0;
  let totalSubmitted = 0;
  let totalReported = 0;

  const categoryMap = new Map<
    string,
    {
      category: string;
      runs: number;
      recipients: number;
      blocked: number;
      quarantined: number;
      delivered: number;
      clicked: number;
      submitted: number;
      reported: number;
    }
  >();

  const departmentMap = new Map<
    string,
    {
      department: string;
      runs: number;
      recipients: number;
      blocked: number;
      quarantined: number;
      delivered: number;
      opened: number;
      clicked: number;
      submitted: number;
      reported: number;
    }
  >();

  const campaignMap = new Map<
    string,
    {
      campaignName: string;
      runs: number;
      recipients: number;
      blocked: number;
      quarantined: number;
      delivered: number;
      opened: number;
      clicked: number;
      submitted: number;
      reported: number;
      lastRunAt: number;
    }
  >();

  const bucketMap = new Map<
    string,
    {
      key: string;
      label: string;
      timestamp: number;
      runs: number;
      recipients: number;
      blocked: number;
      quarantined: number;
      delivered: number;
      opened: number;
      clicked: number;
      submitted: number;
      reported: number;
    }
  >();

  const bucketByHour = range === '24h';

  for (const r of rows) {
    const isBlocked = Boolean(r.gateway_blocked || r.smtp_code >= 500 || r.expected_action === 'BLOCK');
    const isQuarantined = !isBlocked && r.expected_action === 'QUARANTINE';
    const isDelivered = !isBlocked && !isQuarantined;

    totalRecipients += r.recipient_count;
    totalOpened += r.opened_count;
    totalClicked += r.clicked_count;
    totalSubmitted += r.submitted_count;
    totalReported += r.reported_count;

    if (isBlocked) blockedRuns += 1;
    else if (isQuarantined) quarantinedRuns += 1;
    else deliveredRuns += 1;

    // By Category
    const cat = categoryMap.get(r.category) || {
      category: r.category,
      runs: 0,
      recipients: 0,
      blocked: 0,
      quarantined: 0,
      delivered: 0,
      clicked: 0,
      submitted: 0,
      reported: 0,
    };
    cat.runs += 1;
    cat.recipients += r.recipient_count;
    if (isBlocked) cat.blocked += 1;
    else if (isQuarantined) cat.quarantined += 1;
    else cat.delivered += 1;
    cat.clicked += r.clicked_count;
    cat.submitted += r.submitted_count;
    cat.reported += r.reported_count;
    categoryMap.set(r.category, cat);

    // By Department
    const dept = departmentMap.get(r.department) || {
      department: r.department,
      runs: 0,
      recipients: 0,
      blocked: 0,
      quarantined: 0,
      delivered: 0,
      opened: 0,
      clicked: 0,
      submitted: 0,
      reported: 0,
    };
    dept.runs += 1;
    dept.recipients += r.recipient_count;
    if (isBlocked) dept.blocked += 1;
    else if (isQuarantined) dept.quarantined += 1;
    else dept.delivered += 1;
    dept.opened += r.opened_count;
    dept.clicked += r.clicked_count;
    dept.submitted += r.submitted_count;
    dept.reported += r.reported_count;
    departmentMap.set(r.department, dept);

    // By Active Campaign
    const campKey = (r.campaign_name || 'Mail Gateway Test').trim();
    const camp = campaignMap.get(campKey) || {
      campaignName: campKey,
      runs: 0,
      recipients: 0,
      blocked: 0,
      quarantined: 0,
      delivered: 0,
      opened: 0,
      clicked: 0,
      submitted: 0,
      reported: 0,
      lastRunAt: r.created_at,
    };
    camp.runs += 1;
    camp.recipients += r.recipient_count;
    if (isBlocked) camp.blocked += 1;
    else if (isQuarantined) camp.quarantined += 1;
    else camp.delivered += 1;
    camp.opened += r.opened_count;
    camp.clicked += r.clicked_count;
    camp.submitted += r.submitted_count;
    camp.reported += r.reported_count;
    if (r.created_at > camp.lastRunAt) camp.lastRunAt = r.created_at;
    campaignMap.set(campKey, camp);

    // Timeline Bucket
    const d = new Date(r.created_at);
    const key = bucketByHour
      ? `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')} ${String(d.getUTCHours()).padStart(2, '0')}:00`
      : `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`;
    const label = bucketByHour
      ? `${String(d.getHours()).padStart(2, '0')}:00`
      : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    const bucketTs = bucketByHour
      ? Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), d.getUTCHours())
      : Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());

    const b = bucketMap.get(key) || {
      key,
      label,
      timestamp: bucketTs,
      runs: 0,
      recipients: 0,
      blocked: 0,
      quarantined: 0,
      delivered: 0,
      opened: 0,
      clicked: 0,
      submitted: 0,
      reported: 0,
    };
    b.runs += 1;
    b.recipients += r.recipient_count;
    if (isBlocked) b.blocked += 1;
    else if (isQuarantined) b.quarantined += 1;
    else b.delivered += 1;
    b.opened += r.opened_count;
    b.clicked += r.clicked_count;
    b.submitted += r.submitted_count;
    b.reported += r.reported_count;
    bucketMap.set(key, b);
  }

  const totalRuns = rows.length;
  const defendedRuns = blockedRuns + quarantinedRuns;

  const timeline = Array.from(bucketMap.values())
    .sort((a, b) => a.timestamp - b.timestamp)
    .map((b) => ({
      ...b,
      blockRate: pct(b.blocked + b.quarantined, b.runs),
      openRate: pct(b.opened, b.recipients),
      clickRate: pct(b.clicked, b.recipients),
      captureRate: pct(b.submitted, b.recipients),
      reportRate: pct(b.reported, b.recipients),
    }));

  const departments = Array.from(departmentMap.values())
    .map((d) => ({
      ...d,
      openRate: pct(d.opened, d.recipients),
      ctr: pct(d.clicked, d.recipients),
      captureRate: pct(d.submitted, d.recipients),
      reportRate: pct(d.reported, d.recipients),
      defenseRate: pct(d.blocked + d.quarantined, d.runs),
    }))
    .sort((a, b) => b.ctr - a.ctr || b.captureRate - a.captureRate);

  const activeCampaigns = Array.from(campaignMap.values())
    .map((c) => ({
      ...c,
      openRate: pct(c.opened, c.recipients),
      ctr: pct(c.clicked, c.recipients),
      captureRate: pct(c.submitted, c.recipients),
      reportRate: pct(c.reported, c.recipients),
      defenseRate: pct(c.blocked + c.quarantined, c.runs),
    }))
    .sort((a, b) => b.lastRunAt - a.lastRunAt)
    .slice(0, 10);

  const engagementFunnel = [
    {
      stage: 'Sent',
      key: 'sent',
      count: totalRecipients,
      rateOfSent: totalRecipients > 0 ? 100 : 0,
      conversionFromPrev: totalRecipients > 0 ? 100 : 0,
    },
    {
      stage: 'Opened',
      key: 'opened',
      count: totalOpened,
      rateOfSent: pct(totalOpened, totalRecipients),
      conversionFromPrev: pct(totalOpened, totalRecipients),
    },
    {
      stage: 'Link Clicked',
      key: 'clicked',
      count: totalClicked,
      rateOfSent: pct(totalClicked, totalRecipients),
      conversionFromPrev: pct(totalClicked, totalOpened),
    },
    {
      stage: 'Credentials Submitted',
      key: 'submitted',
      count: totalSubmitted,
      rateOfSent: pct(totalSubmitted, totalRecipients),
      conversionFromPrev: pct(totalSubmitted, totalClicked),
    },
    {
      stage: 'Reported to SOC',
      key: 'reported',
      count: totalReported,
      rateOfSent: pct(totalReported, totalRecipients),
      conversionFromPrev: pct(totalReported, totalRecipients),
    },
  ];

  const byCategory = Array.from(categoryMap.values())
    .map((c) => ({
      ...c,
      blockRate: pct(c.blocked, c.runs),
      quarantineRate: pct(c.quarantined, c.runs),
      deliveryRate: pct(c.delivered, c.runs),
      defenseRate: pct(c.blocked + c.quarantined, c.runs),
      clickRate: pct(c.clicked, c.recipients),
      captureRate: pct(c.submitted, c.recipients),
    }))
    .sort((a, b) => b.runs - a.runs);

  const recentRuns = [...rows]
    .sort((a, b) => b.created_at - a.created_at)
    .slice(0, 25)
    .map((r) => ({
      id: r.id,
      campaignName: r.campaign_name,
      templateId: r.template_id,
      templateName: r.template_name,
      category: r.category,
      department: r.department,
      host: r.host,
      port: r.port,
      smtpCode: r.smtp_code,
      expectedAction: r.expected_action,
      gatewayBlocked: Boolean(r.gateway_blocked),
      liveMode: Boolean(r.live_mode),
      dmarcStatus: r.dmarc_status,
      spfAligned: Boolean(r.spf_aligned),
      dkimAligned: Boolean(r.dkim_aligned),
      matchedRulesCount: r.matched_rules_count,
      recipientCount: r.recipient_count,
      openedCount: r.opened_count,
      clickedCount: r.clicked_count,
      submittedCount: r.submitted_count,
      reportedCount: r.reported_count,
      isBaseline: Boolean(r.is_baseline),
      createdAt: r.created_at,
    }));

  return {
    summary: {
      totalRuns,
      totalRecipients,
      blockedRuns,
      quarantinedRuns,
      deliveredRuns,
      blockRate: pct(blockedRuns, totalRuns),
      quarantineRate: pct(quarantinedRuns, totalRuns),
      defenseRate: pct(defendedRuns, totalRuns),
      simulationSuccessRate: pct(deliveredRuns, totalRuns),
      totalOpened,
      totalClicked,
      totalSubmitted,
      totalReported,
      openRate: pct(totalOpened, totalRecipients),
      clickThroughRate: pct(totalClicked, totalRecipients),
      credentialCaptureRate: pct(totalSubmitted, totalRecipients),
      reportRate: pct(totalReported, totalRecipients),
      openToClickRate: pct(totalClicked, totalOpened),
      clickToSubmitRate: pct(totalSubmitted, totalClicked),
      baselineCount: Number(countInfo.baselineAll || 0),
      liveRunCount: Number(countInfo.liveAll || 0),
      lastUpdated: Date.now(),
    },
    availableDepartments,
    availableCampaigns,
    timeline,
    departments,
    activeCampaigns,
    engagementFunnel,
    byCategory,
    recentRuns,
  };
}

export interface CampaignDepartmentMetric {
  department: string;
  runs: number;
  recipients: number;
  ctr: number;
  captureRate: number;
  reportRate: number;
  defenseRate: number;
}

export interface CampaignComparisonStat {
  campaignName: string;
  runs: number;
  recipients: number;
  blocked: number;
  quarantined: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  blockRate: number;
  quarantineRate: number;
  defenseRate: number;
  deliveryRate: number;
  openRate: number;
  clickThroughRate: number;
  credentialCaptureRate: number;
  reportRate: number;
  dmarcPassRate: number;
  spfAlignRate: number;
  dkimAlignRate: number;
  riskScore: number;
  categories: string[];
  departments: string[];
  isBaselineOnly: boolean;
  firstRunAt: number;
  lastRunAt: number;
  departmentBreakdown: CampaignDepartmentMetric[];
}

export function getSmtpCampaignComparison(options: {
  range?: string;
  includeBaseline?: boolean;
}) {
  const db = getDb();
  const range =
    options.range === '24h' || options.range === '7d' || options.range === '30d'
      ? options.range
      : 'all';
  const includeBaseline = options.includeBaseline !== false;

  const now = Date.now();
  const cutoffMs =
    range === '24h'
      ? now - 24 * 3600 * 1000
      : range === '7d'
      ? now - 7 * 24 * 3600 * 1000
      : range === '30d'
      ? now - 30 * 24 * 3600 * 1000
      : 0;

  const conditions: string[] = [];
  const params: any[] = [];
  if (cutoffMs > 0) {
    conditions.push('created_at >= ?');
    params.push(cutoffMs);
  }
  if (!includeBaseline) {
    conditions.push('is_baseline = 0');
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM smtp_simulation_runs ${whereClause} ORDER BY created_at ASC`)
    .all(...params) as SmtpSimulationRunRow[];

  type DeptAcc = {
    department: string;
    runs: number;
    recipients: number;
    defended: number;
    clicked: number;
    submitted: number;
    reported: number;
  };

  type CampaignAcc = {
    campaignName: string;
    runs: number;
    recipients: number;
    blocked: number;
    quarantined: number;
    delivered: number;
    opened: number;
    clicked: number;
    submitted: number;
    reported: number;
    dmarcPass: number;
    spfAligned: number;
    dkimAligned: number;
    baselineRuns: number;
    categories: Set<string>;
    departments: Set<string>;
    firstRunAt: number;
    lastRunAt: number;
    deptMap: Map<string, DeptAcc>;
  };

  const map = new Map<string, CampaignAcc>();

  for (const r of rows) {
    const key = (r.campaign_name || 'Untitled Campaign').trim();
    let acc = map.get(key);
    if (!acc) {
      acc = {
        campaignName: key,
        runs: 0,
        recipients: 0,
        blocked: 0,
        quarantined: 0,
        delivered: 0,
        opened: 0,
        clicked: 0,
        submitted: 0,
        reported: 0,
        dmarcPass: 0,
        spfAligned: 0,
        dkimAligned: 0,
        baselineRuns: 0,
        categories: new Set<string>(),
        departments: new Set<string>(),
        firstRunAt: r.created_at,
        lastRunAt: r.created_at,
        deptMap: new Map<string, DeptAcc>(),
      };
      map.set(key, acc);
    }

    const isBlocked = Boolean(r.gateway_blocked || r.smtp_code >= 500 || r.expected_action === 'BLOCK');
    const isQuarantined = !isBlocked && r.expected_action === 'QUARANTINE';
    const isDefended = isBlocked || isQuarantined;

    acc.runs += 1;
    acc.recipients += r.recipient_count;
    if (isBlocked) acc.blocked += 1;
    else if (isQuarantined) acc.quarantined += 1;
    else acc.delivered += 1;

    acc.opened += r.opened_count;
    acc.clicked += r.clicked_count;
    acc.submitted += r.submitted_count;
    acc.reported += r.reported_count;
    if (String(r.dmarc_status).toLowerCase() === 'pass') acc.dmarcPass += 1;
    if (r.spf_aligned) acc.spfAligned += 1;
    if (r.dkim_aligned) acc.dkimAligned += 1;
    if (r.is_baseline) acc.baselineRuns += 1;

    if (r.category) acc.categories.add(r.category);
    if (r.department) acc.departments.add(r.department);
    if (r.created_at < acc.firstRunAt) acc.firstRunAt = r.created_at;
    if (r.created_at > acc.lastRunAt) acc.lastRunAt = r.created_at;

    const deptKey = r.department || 'Unassigned';
    const dAcc = acc.deptMap.get(deptKey) || {
      department: deptKey,
      runs: 0,
      recipients: 0,
      defended: 0,
      clicked: 0,
      submitted: 0,
      reported: 0,
    };
    dAcc.runs += 1;
    dAcc.recipients += r.recipient_count;
    if (isDefended) dAcc.defended += 1;
    dAcc.clicked += r.clicked_count;
    dAcc.submitted += r.submitted_count;
    dAcc.reported += r.reported_count;
    acc.deptMap.set(deptKey, dAcc);
  }

  const campaigns: CampaignComparisonStat[] = Array.from(map.values())
    .map((acc) => {
      const defenseRate = pct(acc.blocked + acc.quarantined, acc.runs);
      const deliveryRate = pct(acc.delivered, acc.runs);
      const openRate = pct(acc.opened, acc.recipients);
      const clickThroughRate = pct(acc.clicked, acc.recipients);
      const credentialCaptureRate = pct(acc.submitted, acc.recipients);
      const reportRate = pct(acc.reported, acc.recipients);

      // Composite awareness risk score (0–100): higher submission, CTR, and inbox delivery increase risk; high user reporting lowers risk.
      const rawRisk =
        credentialCaptureRate * 2.5 +
        clickThroughRate * 1.1 +
        deliveryRate * 0.25 -
        reportRate * 0.35;
      const riskScore = Math.max(0, Math.min(100, Math.round(rawRisk)));

      const departmentBreakdown: CampaignDepartmentMetric[] = Array.from(acc.deptMap.values())
        .map((d) => ({
          department: d.department,
          runs: d.runs,
          recipients: d.recipients,
          ctr: pct(d.clicked, d.recipients),
          captureRate: pct(d.submitted, d.recipients),
          reportRate: pct(d.reported, d.recipients),
          defenseRate: pct(d.defended, d.runs),
        }))
        .sort((a, b) => b.captureRate - a.captureRate || b.ctr - a.ctr);

      return {
        campaignName: acc.campaignName,
        runs: acc.runs,
        recipients: acc.recipients,
        blocked: acc.blocked,
        quarantined: acc.quarantined,
        delivered: acc.delivered,
        opened: acc.opened,
        clicked: acc.clicked,
        submitted: acc.submitted,
        reported: acc.reported,
        blockRate: pct(acc.blocked, acc.runs),
        quarantineRate: pct(acc.quarantined, acc.runs),
        defenseRate,
        deliveryRate,
        openRate,
        clickThroughRate,
        credentialCaptureRate,
        reportRate,
        dmarcPassRate: pct(acc.dmarcPass, acc.runs),
        spfAlignRate: pct(acc.spfAligned, acc.runs),
        dkimAlignRate: pct(acc.dkimAligned, acc.runs),
        riskScore,
        categories: Array.from(acc.categories),
        departments: Array.from(acc.departments),
        isBaselineOnly: acc.baselineRuns === acc.runs,
        firstRunAt: acc.firstRunAt,
        lastRunAt: acc.lastRunAt,
        departmentBreakdown,
      };
    })
    .sort((a, b) => b.lastRunAt - a.lastRunAt);

  return {
    campaigns,
    totalCampaigns: campaigns.length,
    lastUpdated: Date.now(),
  };
}

