import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';
import {
  auditSmtpDomainPosture,
  normalizeAuditDomain,
  type SmtpDomainPostureReport,
  type DomainPostureCheck,
  type CheckStatus,
} from './smtpPostureService.server.ts';

export type DriftDirection = 'regressed' | 'improved' | 'changed';
export type DriftSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface ProtocolDiffItem {
  id: DomainPostureCheck['id'];
  protocol: string;
  previousStatus: CheckStatus;
  currentStatus: CheckStatus;
  previousScore: number;
  currentScore: number;
  scoreDelta: number;
  previousRawRecord: string | null;
  currentRawRecord: string | null;
  changeType: 'regressed' | 'improved' | 'record_modified';
  summary: string;
}

export interface WatchlistDomainItem {
  id: number;
  domain: string;
  label: string;
  dkimSelectors: string[];
  checkIntervalMinutes: number;
  enabled: boolean;
  autoCreateSocCase: boolean;
  notifyWebhooks: boolean;
  lastScore: number | null;
  lastGrade: string | null;
  lastRiskLevel: string | null;
  lastCheckedAt: number | null;
  unacknowledgedDrifts: number;
  recentScores: Array<{ score: number; createdAt: number }>;
  createdAt: number;
  updatedAt: number;
}

export interface PostureSnapshotItem {
  id: number;
  watchlistId: number;
  domain: string;
  score: number;
  grade: string;
  riskLevel: string;
  latencyMs: number;
  report: SmtpDomainPostureReport;
  createdAt: number;
}

export interface PostureDriftEventItem {
  id: number;
  watchlistId: number;
  domain: string;
  previousSnapshotId: number | null;
  currentSnapshotId: number;
  severity: DriftSeverity;
  direction: DriftDirection;
  scoreDelta: number;
  previousScore: number;
  currentScore: number;
  summary: string;
  changes: ProtocolDiffItem[];
  acknowledged: boolean;
  socCaseNumber: string | null;
  siemLogged: boolean;
  webhookSentCount: number;
  createdAt: number;
}

export interface WatchlistSummaryStats {
  totalDomains: number;
  enabledDomains: number;
  averageScore: number | null;
  unacknowledgedDrifts: number;
  criticalDrifts: number;
  lastScanAt: number | null;
}

export interface DriftHookPayload {
  watchlist: WatchlistDomainItem;
  drift: PostureDriftEventItem;
  report: SmtpDomainPostureReport;
}

export interface DriftHookResult {
  siemLogged?: boolean;
  webhookSentCount?: number;
  socCaseNumber?: string | null;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-analytics.db');

type SqliteDb = InstanceType<typeof Database>;
let dbInstance: SqliteDb | null = null;

function getDb(): SqliteDb {
  if (dbInstance) return dbInstance;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_posture_watchlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL DEFAULT '',
      dkim_selectors_json TEXT NOT NULL DEFAULT '[]',
      check_interval_minutes INTEGER NOT NULL DEFAULT 360,
      enabled INTEGER NOT NULL DEFAULT 1,
      auto_create_soc_case INTEGER NOT NULL DEFAULT 1,
      notify_webhooks INTEGER NOT NULL DEFAULT 1,
      last_score INTEGER,
      last_grade TEXT,
      last_risk_level TEXT,
      last_checked_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_posture_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      watchlist_id INTEGER NOT NULL,
      domain TEXT NOT NULL,
      score INTEGER NOT NULL,
      grade TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      report_json TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (watchlist_id) REFERENCES smtp_posture_watchlist(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS smtp_posture_drift_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      watchlist_id INTEGER NOT NULL,
      domain TEXT NOT NULL,
      previous_snapshot_id INTEGER,
      current_snapshot_id INTEGER NOT NULL,
      severity TEXT NOT NULL,
      direction TEXT NOT NULL,
      score_delta INTEGER NOT NULL,
      previous_score INTEGER NOT NULL,
      current_score INTEGER NOT NULL,
      summary TEXT NOT NULL,
      changes_json TEXT NOT NULL DEFAULT '[]',
      acknowledged INTEGER NOT NULL DEFAULT 0,
      soc_case_number TEXT,
      siem_logged INTEGER NOT NULL DEFAULT 0,
      webhook_sent_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (watchlist_id) REFERENCES smtp_posture_watchlist(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_posture_snap_wl ON smtp_posture_snapshots(watchlist_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_posture_drift_created ON smtp_posture_drift_events(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_posture_drift_wl ON smtp_posture_drift_events(watchlist_id, acknowledged);
  `);

  dbInstance = db;
  return db;
}

const STATUS_RANK: Record<CheckStatus, number> = {
  fail: 0,
  warn: 1,
  info: 2,
  pass: 3,
};

function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function computePostureDiff(
  previous: SmtpDomainPostureReport,
  current: SmtpDomainPostureReport
): ProtocolDiffItem[] {
  const prevMap = new Map(previous.checks.map((c) => [c.id, c]));
  const diffs: ProtocolDiffItem[] = [];

  for (const curr of current.checks) {
    const prev = prevMap.get(curr.id);
    if (!prev) continue;

    const statusChanged = prev.status !== curr.status;
    const scoreDelta = curr.score - prev.score;
    const prevRaw = (prev.rawRecord || '').trim() || null;
    const currRaw = (curr.rawRecord || '').trim() || null;
    const rawChanged = prevRaw !== currRaw;

    if (!statusChanged && scoreDelta === 0 && !rawChanged) continue;

    const prevRank = STATUS_RANK[prev.status] ?? 1;
    const currRank = STATUS_RANK[curr.status] ?? 1;

    let changeType: ProtocolDiffItem['changeType'] = 'record_modified';
    if (currRank < prevRank || scoreDelta < 0) {
      changeType = 'regressed';
    } else if (currRank > prevRank || scoreDelta > 0) {
      changeType = 'improved';
    }

    const parts: string[] = [];
    if (statusChanged) {
      parts.push(`${curr.protocol} status shifted ${prev.status.toUpperCase()} -> ${curr.status.toUpperCase()}`);
    }
    if (scoreDelta !== 0) {
      parts.push(`score ${scoreDelta > 0 ? `+${scoreDelta}` : scoreDelta}`);
    }
    if (rawChanged) {
      parts.push(currRaw ? 'DNS record updated' : 'DNS record removed');
    }

    diffs.push({
      id: curr.id,
      protocol: curr.protocol,
      previousStatus: prev.status,
      currentStatus: curr.status,
      previousScore: prev.score,
      currentScore: curr.score,
      scoreDelta,
      previousRawRecord: prevRaw,
      currentRawRecord: currRaw,
      changeType,
      summary: parts.join(' · '),
    });
  }

  return diffs;
}

function hydrateWatchlistRow(db: SqliteDb, row: any): WatchlistDomainItem {
  const unack = db
    .prepare(
      'SELECT COUNT(*) as cnt FROM smtp_posture_drift_events WHERE watchlist_id = ? AND acknowledged = 0'
    )
    .get(row.id) as { cnt: number };

  const recentRows = db
    .prepare(
      'SELECT score, created_at FROM smtp_posture_snapshots WHERE watchlist_id = ? ORDER BY created_at DESC LIMIT 10'
    )
    .all(row.id) as Array<{ score: number; created_at: number }>;

  return {
    id: row.id,
    domain: row.domain,
    label: row.label || '',
    dkimSelectors: safeParseJson<string[]>(row.dkim_selectors_json, []),
    checkIntervalMinutes: row.check_interval_minutes || 360,
    enabled: Boolean(row.enabled),
    autoCreateSocCase: Boolean(row.auto_create_soc_case),
    notifyWebhooks: Boolean(row.notify_webhooks),
    lastScore: row.last_score !== null && row.last_score !== undefined ? Number(row.last_score) : null,
    lastGrade: row.last_grade || null,
    lastRiskLevel: row.last_risk_level || null,
    lastCheckedAt: row.last_checked_at ? Number(row.last_checked_at) : null,
    unacknowledgedDrifts: Number(unack?.cnt || 0),
    recentScores: recentRows
      .reverse()
      .map((r) => ({ score: Number(r.score), createdAt: Number(r.created_at) })),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function hydrateDriftRow(row: any): PostureDriftEventItem {
  return {
    id: row.id,
    watchlistId: row.watchlist_id,
    domain: row.domain,
    previousSnapshotId: row.previous_snapshot_id ?? null,
    currentSnapshotId: row.current_snapshot_id,
    severity: row.severity as DriftSeverity,
    direction: row.direction as DriftDirection,
    scoreDelta: Number(row.score_delta),
    previousScore: Number(row.previous_score),
    currentScore: Number(row.current_score),
    summary: row.summary,
    changes: safeParseJson<ProtocolDiffItem[]>(row.changes_json, []),
    acknowledged: Boolean(row.acknowledged),
    socCaseNumber: row.soc_case_number || null,
    siemLogged: Boolean(row.siem_logged),
    webhookSentCount: Number(row.webhook_sent_count || 0),
    createdAt: Number(row.created_at),
  };
}

export function listWatchlistDomains(): WatchlistDomainItem[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM smtp_posture_watchlist ORDER BY created_at DESC')
    .all();
  return rows.map((r) => hydrateWatchlistRow(db, r));
}

export function getWatchlistDomainById(id: number): WatchlistDomainItem | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_posture_watchlist WHERE id = ?').get(id);
  if (!row) return null;
  return hydrateWatchlistRow(db, row);
}

export function addWatchlistDomain(input: {
  domain: string;
  label?: string;
  dkimSelectors?: string[];
  checkIntervalMinutes?: number;
  enabled?: boolean;
  autoCreateSocCase?: boolean;
  notifyWebhooks?: boolean;
}): WatchlistDomainItem {
  const norm = normalizeAuditDomain(input.domain);
  if (!norm.ok) {
    throw new Error(norm.error || 'Invalid domain name');
  }

  const db = getDb();
  const now = Date.now();
  const selectors = Array.from(
    new Set(
      (input.dkimSelectors || [])
        .map((s) => String(s || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, ''))
        .filter(Boolean)
    )
  ).slice(0, 12);

  const label = String(input.label || '').trim().slice(0, 80);
  const interval = Math.max(15, Math.min(10080, Number(input.checkIntervalMinutes) || 360));
  const enabled = input.enabled === false ? 0 : 1;
  const autoSoc = input.autoCreateSocCase === false ? 0 : 1;
  const notifyWh = input.notifyWebhooks === false ? 0 : 1;

  const existing = db
    .prepare('SELECT id FROM smtp_posture_watchlist WHERE domain = ?')
    .get(norm.domain) as { id: number } | undefined;

  if (existing) {
    db.prepare(
      `UPDATE smtp_posture_watchlist
       SET label = ?, dkim_selectors_json = ?, check_interval_minutes = ?, enabled = ?,
           auto_create_soc_case = ?, notify_webhooks = ?, updated_at = ?
       WHERE id = ?`
    ).run(label, JSON.stringify(selectors), interval, enabled, autoSoc, notifyWh, now, existing.id);
    return getWatchlistDomainById(existing.id)!;
  }

  const info = db
    .prepare(
      `INSERT INTO smtp_posture_watchlist
       (domain, label, dkim_selectors_json, check_interval_minutes, enabled, auto_create_soc_case, notify_webhooks, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(norm.domain, label, JSON.stringify(selectors), interval, enabled, autoSoc, notifyWh, now, now);

  return getWatchlistDomainById(Number(info.lastInsertRowid))!;
}

export function updateWatchlistDomain(
  id: number,
  patch: Partial<{
    label: string;
    dkimSelectors: string[];
    checkIntervalMinutes: number;
    enabled: boolean;
    autoCreateSocCase: boolean;
    notifyWebhooks: boolean;
  }>
): WatchlistDomainItem | null {
  const db = getDb();
  const existing = db.prepare('SELECT * FROM smtp_posture_watchlist WHERE id = ?').get(id) as any;
  if (!existing) return null;

  const label = patch.label !== undefined ? String(patch.label).trim().slice(0, 80) : existing.label;
  const selectorsJson =
    patch.dkimSelectors !== undefined
      ? JSON.stringify(
          Array.from(
            new Set(
              patch.dkimSelectors
                .map((s) => String(s || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, ''))
                .filter(Boolean)
            )
          ).slice(0, 12)
        )
      : existing.dkim_selectors_json;
  const interval =
    patch.checkIntervalMinutes !== undefined
      ? Math.max(15, Math.min(10080, Number(patch.checkIntervalMinutes) || 360))
      : existing.check_interval_minutes;
  const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled;
  const autoSoc =
    patch.autoCreateSocCase !== undefined ? (patch.autoCreateSocCase ? 1 : 0) : existing.auto_create_soc_case;
  const notifyWh =
    patch.notifyWebhooks !== undefined ? (patch.notifyWebhooks ? 1 : 0) : existing.notify_webhooks;

  db.prepare(
    `UPDATE smtp_posture_watchlist
     SET label = ?, dkim_selectors_json = ?, check_interval_minutes = ?, enabled = ?,
         auto_create_soc_case = ?, notify_webhooks = ?, updated_at = ?
     WHERE id = ?`
  ).run(label, selectorsJson, interval, enabled, autoSoc, notifyWh, Date.now(), id);

  return getWatchlistDomainById(id);
}

export function deleteWatchlistDomain(id: number): boolean {
  const db = getDb();
  db.prepare('DELETE FROM smtp_posture_drift_events WHERE watchlist_id = ?').run(id);
  db.prepare('DELETE FROM smtp_posture_snapshots WHERE watchlist_id = ?').run(id);
  const res = db.prepare('DELETE FROM smtp_posture_watchlist WHERE id = ?').run(id);
  return res.changes > 0;
}

export function getWatchlistHistory(
  watchlistId: number,
  limit = 25
): {
  domain: WatchlistDomainItem | null;
  snapshots: PostureSnapshotItem[];
  drifts: PostureDriftEventItem[];
  latestDiff: ProtocolDiffItem[];
} {
  const db = getDb();
  const domain = getWatchlistDomainById(watchlistId);
  if (!domain) {
    return { domain: null, snapshots: [], drifts: [], latestDiff: [] };
  }

  const snapRows = db
    .prepare(
      'SELECT * FROM smtp_posture_snapshots WHERE watchlist_id = ? ORDER BY created_at DESC LIMIT ?'
    )
    .all(watchlistId, Math.max(1, Math.min(100, limit))) as any[];

  const snapshots: PostureSnapshotItem[] = snapRows.map((r) => ({
    id: r.id,
    watchlistId: r.watchlist_id,
    domain: r.domain,
    score: Number(r.score),
    grade: r.grade,
    riskLevel: r.risk_level,
    latencyMs: Number(r.latency_ms || 0),
    report: safeParseJson<SmtpDomainPostureReport>(r.report_json, {} as SmtpDomainPostureReport),
    createdAt: Number(r.created_at),
  }));

  const driftRows = db
    .prepare(
      'SELECT * FROM smtp_posture_drift_events WHERE watchlist_id = ? ORDER BY created_at DESC LIMIT 40'
    )
    .all(watchlistId) as any[];

  const drifts = driftRows.map(hydrateDriftRow);
  const latestDiff =
    snapshots.length >= 2 && snapshots[0].report?.checks && snapshots[1].report?.checks
      ? computePostureDiff(snapshots[1].report, snapshots[0].report)
      : [];

  return { domain, snapshots, drifts, latestDiff };
}

export function listDriftEvents(options?: {
  acknowledged?: boolean;
  domain?: string;
  limit?: number;
}): PostureDriftEventItem[] {
  const db = getDb();
  const clauses: string[] = [];
  const params: any[] = [];

  if (options?.acknowledged !== undefined) {
    clauses.push('acknowledged = ?');
    params.push(options.acknowledged ? 1 : 0);
  }
  if (options?.domain) {
    clauses.push('domain = ?');
    params.push(options.domain.toLowerCase().trim());
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const limit = Math.max(1, Math.min(200, options?.limit || 50));

  const rows = db
    .prepare(`SELECT * FROM smtp_posture_drift_events ${where} ORDER BY created_at DESC LIMIT ?`)
    .all(...params, limit);

  return rows.map(hydrateDriftRow);
}

export function getDriftEventById(id: number): PostureDriftEventItem | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_posture_drift_events WHERE id = ?').get(id);
  return row ? hydrateDriftRow(row) : null;
}

export function acknowledgeDriftEvent(id: number, acknowledged = true): PostureDriftEventItem | null {
  const db = getDb();
  db.prepare('UPDATE smtp_posture_drift_events SET acknowledged = ? WHERE id = ?').run(
    acknowledged ? 1 : 0,
    id
  );
  return getDriftEventById(id);
}

export function markDriftEscalated(
  id: number,
  updates: { socCaseNumber?: string | null; siemLogged?: boolean; webhookSentCount?: number }
): PostureDriftEventItem | null {
  const db = getDb();
  const current = db.prepare('SELECT * FROM smtp_posture_drift_events WHERE id = ?').get(id) as any;
  if (!current) return null;

  const socCase =
    updates.socCaseNumber !== undefined ? updates.socCaseNumber : current.soc_case_number;
  const siemLogged =
    updates.siemLogged !== undefined ? (updates.siemLogged ? 1 : 0) : current.siem_logged;
  const webhookSentCount =
    updates.webhookSentCount !== undefined
      ? updates.webhookSentCount
      : current.webhook_sent_count;

  db.prepare(
    `UPDATE smtp_posture_drift_events
     SET soc_case_number = ?, siem_logged = ?, webhook_sent_count = ?
     WHERE id = ?`
  ).run(socCase, siemLogged, webhookSentCount, id);

  return getDriftEventById(id);
}

export function getWatchlistSummaryStats(): WatchlistSummaryStats {
  const db = getDb();
  const wlRows = db
    .prepare('SELECT enabled, last_score, last_checked_at FROM smtp_posture_watchlist')
    .all() as Array<{ enabled: number; last_score: number | null; last_checked_at: number | null }>;

  const scored = wlRows.filter((r) => r.last_score !== null && r.last_score !== undefined);
  const avgScore =
    scored.length > 0
      ? Math.round(scored.reduce((acc, r) => acc + Number(r.last_score), 0) / scored.length)
      : null;

  const lastScanAt = wlRows.reduce<number | null>((max, r) => {
    if (!r.last_checked_at) return max;
    return max === null || r.last_checked_at > max ? r.last_checked_at : max;
  }, null);

  const driftCounts = db
    .prepare(
      `SELECT
        COUNT(*) as unack,
        SUM(CASE WHEN severity IN ('Critical', 'High') THEN 1 ELSE 0 END) as crit
       FROM smtp_posture_drift_events
       WHERE acknowledged = 0`
    )
    .get() as { unack: number; crit: number | null };

  return {
    totalDomains: wlRows.length,
    enabledDomains: wlRows.filter((r) => Boolean(r.enabled)).length,
    averageScore: avgScore,
    unacknowledgedDrifts: Number(driftCounts?.unack || 0),
    criticalDrifts: Number(driftCounts?.crit || 0),
    lastScanAt,
  };
}

export async function scanWatchlistDomain(
  watchlistId: number,
  onDrift?: (payload: DriftHookPayload) => Promise<DriftHookResult>
): Promise<{
  watchlist: WatchlistDomainItem;
  snapshot: PostureSnapshotItem;
  drift: PostureDriftEventItem | null;
  diff: ProtocolDiffItem[];
}> {
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM smtp_posture_watchlist WHERE id = ?')
    .get(watchlistId) as any;
  if (!row) {
    throw new Error('Watched domain not found.');
  }

  const selectors = safeParseJson<string[]>(row.dkim_selectors_json, []);
  const report = await auditSmtpDomainPosture(row.domain, selectors);
  const now = Date.now();

  const prevSnapRow = db
    .prepare(
      'SELECT * FROM smtp_posture_snapshots WHERE watchlist_id = ? ORDER BY created_at DESC LIMIT 1'
    )
    .get(watchlistId) as any | undefined;

  const insertSnap = db
    .prepare(
      `INSERT INTO smtp_posture_snapshots
       (watchlist_id, domain, score, grade, risk_level, latency_ms, report_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      watchlistId,
      report.domain,
      report.score,
      report.grade,
      report.riskLevel,
      report.latencyMs,
      JSON.stringify(report),
      now
    );

  const snapshotId = Number(insertSnap.lastInsertRowid);

  db.prepare(
    `UPDATE smtp_posture_watchlist
     SET last_score = ?, last_grade = ?, last_risk_level = ?, last_checked_at = ?, updated_at = ?
     WHERE id = ?`
  ).run(report.score, report.grade, report.riskLevel, now, now, watchlistId);

  let diff: ProtocolDiffItem[] = [];
  let drift: PostureDriftEventItem | null = null;

  if (prevSnapRow) {
    const prevReport = safeParseJson<SmtpDomainPostureReport>(
      prevSnapRow.report_json,
      {} as SmtpDomainPostureReport
    );
    if (Array.isArray(prevReport.checks)) {
      diff = computePostureDiff(prevReport, report);
      const scoreDelta = report.score - Number(prevSnapRow.score);
      const hasRegression =
        scoreDelta < 0 || diff.some((d) => d.changeType === 'regressed');
      const hasImprovement =
        !hasRegression && (scoreDelta > 0 || diff.some((d) => d.changeType === 'improved'));

      if (diff.length > 0 || scoreDelta !== 0) {
        const direction: DriftDirection = hasRegression
          ? 'regressed'
          : hasImprovement
          ? 'improved'
          : 'changed';

        const coreFailed = diff.some(
          (d) =>
            d.changeType === 'regressed' &&
            (d.id === 'dmarc' || d.id === 'spf' || d.id === 'mx') &&
            d.currentStatus === 'fail'
        );

        let severity: DriftSeverity = 'Low';
        if (direction === 'regressed') {
          if (scoreDelta <= -15 || coreFailed) {
            severity = 'Critical';
          } else if (scoreDelta <= -5 || diff.some((d) => d.currentStatus === 'fail')) {
            severity = 'High';
          } else {
            severity = 'Medium';
          }
        } else if (direction === 'changed') {
          severity = 'Low';
        }

        const changedNames = diff.map((d) => d.protocol).join(', ') || 'Posture Score';
        const summary =
          direction === 'regressed'
            ? `${report.domain} email posture degraded (${prevSnapRow.score} -> ${report.score}/100, ${scoreDelta}): ${changedNames} regressed.`
            : direction === 'improved'
            ? `${report.domain} email posture improved (${prevSnapRow.score} -> ${report.score}/100, +${scoreDelta}): ${changedNames}.`
            : `${report.domain} DNS posture records modified (${changedNames}).`;

        const driftInsert = db
          .prepare(
            `INSERT INTO smtp_posture_drift_events
             (watchlist_id, domain, previous_snapshot_id, current_snapshot_id, severity, direction, score_delta, previous_score, current_score, summary, changes_json, acknowledged, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
          )
          .run(
            watchlistId,
            report.domain,
            prevSnapRow.id,
            snapshotId,
            severity,
            direction,
            scoreDelta,
            Number(prevSnapRow.score),
            report.score,
            summary,
            JSON.stringify(diff),
            now
          );

        drift = getDriftEventById(Number(driftInsert.lastInsertRowid));

        if (drift && direction === 'regressed' && onDrift) {
          const wlHydrated = getWatchlistDomainById(watchlistId)!;
          try {
            const hookResult = await onDrift({ watchlist: wlHydrated, drift, report });
            if (hookResult) {
              drift =
                markDriftEscalated(drift.id, {
                  siemLogged: hookResult.siemLogged,
                  webhookSentCount: hookResult.webhookSentCount,
                  socCaseNumber: hookResult.socCaseNumber,
                }) || drift;
            }
          } catch (err) {
            console.error('[PostureWatchlist] onDrift hook error:', err);
          }
        }
      }
    }
  }

  const watchlist = getWatchlistDomainById(watchlistId)!;
  const snapshot: PostureSnapshotItem = {
    id: snapshotId,
    watchlistId,
    domain: report.domain,
    score: report.score,
    grade: report.grade,
    riskLevel: report.riskLevel,
    latencyMs: report.latencyMs,
    report,
    createdAt: now,
  };

  return { watchlist, snapshot, drift, diff };
}

export async function scanAllWatchlistDomains(
  onDrift?: (payload: DriftHookPayload) => Promise<DriftHookResult>
): Promise<{
  scannedCount: number;
  driftsDetected: number;
  regressionsDetected: number;
  results: Array<{
    domain: string;
    score?: number;
    grade?: string;
    driftDetected: boolean;
    error?: string;
  }>;
}> {
  const db = getDb();
  const enabledRows = db
    .prepare('SELECT id, domain FROM smtp_posture_watchlist WHERE enabled = 1 ORDER BY id ASC')
    .all() as Array<{ id: number; domain: string }>;

  const results: Array<{
    domain: string;
    score?: number;
    grade?: string;
    driftDetected: boolean;
    error?: string;
  }> = [];

  let driftsDetected = 0;
  let regressionsDetected = 0;

  for (const row of enabledRows) {
    try {
      const outcome = await scanWatchlistDomain(row.id, onDrift);
      if (outcome.drift) {
        driftsDetected += 1;
        if (outcome.drift.direction === 'regressed') {
          regressionsDetected += 1;
        }
      }
      results.push({
        domain: row.domain,
        score: outcome.snapshot.score,
        grade: outcome.snapshot.grade,
        driftDetected: Boolean(outcome.drift),
      });
    } catch (err: any) {
      results.push({
        domain: row.domain,
        driftDetected: false,
        error: err?.message || 'Audit failed',
      });
    }
  }

  return {
    scannedCount: enabledRows.length,
    driftsDetected,
    regressionsDetected,
    results,
  };
}
