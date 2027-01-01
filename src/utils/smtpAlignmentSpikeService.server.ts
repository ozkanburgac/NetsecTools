import crypto from 'node:crypto';
import {
  dispatchAlignmentSpikeWebhooks,
  getSmtpWebhookDb,
  type AlignmentSpikeMetadata,
} from './smtpWebhookService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type AlignmentSpikeProtocol = 'dmarc' | 'spf' | 'both';
export type AlignmentTelemetrySource =
  | 'record_simulator'
  | 'automated_report'
  | 'bulk_suite'
  | 'smtp_gateway'
  | 'dmarc_aggregate_ingest'
  | 'manual_probe';

export interface AlignmentSpikeRule {
  id: string;
  name: string;
  enabled: boolean;
  domainPattern: string; // '*' | '*.example.com' | 'example.com'
  protocol: AlignmentSpikeProtocol;
  windowMinutes: number;
  minSamples: number;
  failureRateThresholdPct: number;
  minFailureCount: number;
  spikeMultiplier: number; // e.g. 2.0x over previous baseline window (0 = disabled)
  cooldownMinutes: number;
  severity: 'critical' | 'warning';
  channelIds: number[]; // empty = all enabled channels with notifyOnAlignmentSpike
  dryRunOnly: boolean;
  lastTriggeredAt: number | null;
  triggerCount: number;
  createdAt: number;
  updatedAt: number;
}

export interface AlignmentTelemetryEventInput {
  domain: string;
  source: AlignmentTelemetrySource;
  headerFrom?: string;
  envelopeFrom?: string;
  sendingIp?: string;
  spfResult?: string;
  spfAligned: boolean;
  dkimAligned?: boolean;
  dmarcAligned: boolean;
  dmarcDisposition?: string;
  failureReason?: string;
  createdAt?: number;
}

export interface AlignmentTelemetryEventRow {
  id: number;
  domain: string;
  source: AlignmentTelemetrySource;
  headerFrom: string;
  envelopeFrom: string;
  sendingIp: string;
  spfResult: string;
  spfAligned: boolean;
  dkimAligned: boolean;
  dmarcAligned: boolean;
  dmarcDisposition: string;
  failureReason: string;
  createdAt: number;
}

export interface AlignmentSpikeAlertItem {
  id: string;
  ruleId: string;
  ruleName: string;
  domain: string;
  protocol: AlignmentSpikeProtocol;
  severity: 'critical' | 'warning';
  windowMinutes: number;
  totalEvents: number;
  dmarcFailures: number;
  spfFailures: number;
  failureRatePct: number;
  baselineRatePct: number;
  spikeRatio: number;
  topSources: Array<{ source: string; count: number }>;
  webhooksDispatched: number;
  webhooksSent: number;
  webhooksFailed: number;
  dryRun: boolean;
  summary: string;
  createdAt: number;
}

// ============================================================================
// SCHEMA INITIALIZATION
// ============================================================================

let initialized = false;

function ensureTables() {
  const db = getSmtpWebhookDb();
  if (initialized) return db;

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_alignment_spike_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      domain_pattern TEXT NOT NULL DEFAULT '*',
      protocol TEXT NOT NULL DEFAULT 'dmarc',
      window_minutes INTEGER NOT NULL DEFAULT 60,
      min_samples INTEGER NOT NULL DEFAULT 3,
      failure_rate_threshold_pct REAL NOT NULL DEFAULT 25,
      min_failure_count INTEGER NOT NULL DEFAULT 3,
      spike_multiplier REAL NOT NULL DEFAULT 2.0,
      cooldown_minutes INTEGER NOT NULL DEFAULT 30,
      severity TEXT NOT NULL DEFAULT 'critical',
      channel_ids_json TEXT NOT NULL DEFAULT '[]',
      dry_run_only INTEGER NOT NULL DEFAULT 0,
      last_triggered_at INTEGER,
      trigger_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_alignment_telemetry_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT NOT NULL,
      source TEXT NOT NULL,
      header_from TEXT NOT NULL DEFAULT '',
      envelope_from TEXT NOT NULL DEFAULT '',
      sending_ip TEXT NOT NULL DEFAULT '',
      spf_result TEXT NOT NULL DEFAULT 'none',
      spf_aligned INTEGER NOT NULL DEFAULT 0,
      dkim_aligned INTEGER NOT NULL DEFAULT 0,
      dmarc_aligned INTEGER NOT NULL DEFAULT 0,
      dmarc_disposition TEXT NOT NULL DEFAULT 'none',
      failure_reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_smtp_align_events_domain_time
      ON smtp_alignment_telemetry_events(domain, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_smtp_align_events_time
      ON smtp_alignment_telemetry_events(created_at DESC);

    CREATE TABLE IF NOT EXISTS smtp_alignment_spike_alerts (
      id TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL,
      rule_name TEXT NOT NULL,
      domain TEXT NOT NULL,
      protocol TEXT NOT NULL,
      severity TEXT NOT NULL,
      window_minutes INTEGER NOT NULL,
      total_events INTEGER NOT NULL,
      dmarc_failures INTEGER NOT NULL,
      spf_failures INTEGER NOT NULL,
      failure_rate_pct REAL NOT NULL,
      baseline_rate_pct REAL NOT NULL,
      spike_ratio REAL NOT NULL,
      top_sources_json TEXT NOT NULL DEFAULT '[]',
      webhooks_dispatched INTEGER NOT NULL DEFAULT 0,
      webhooks_sent INTEGER NOT NULL DEFAULT 0,
      webhooks_failed INTEGER NOT NULL DEFAULT 0,
      dry_run INTEGER NOT NULL DEFAULT 0,
      summary TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_smtp_align_alerts_time
      ON smtp_alignment_spike_alerts(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_smtp_align_alerts_rule_domain
      ON smtp_alignment_spike_alerts(rule_id, domain, created_at DESC);
  `);

  // Seed default rules if table is empty so analysts can configure/toggle right away
  const countRow = db.prepare('SELECT COUNT(*) AS c FROM smtp_alignment_spike_rules').get() as { c: number };
  if (countRow.c === 0) {
    const now = Date.now();
    const insertRule = db.prepare(
      `INSERT INTO smtp_alignment_spike_rules (
        id, name, enabled, domain_pattern, protocol, window_minutes, min_samples,
        failure_rate_threshold_pct, min_failure_count, spike_multiplier, cooldown_minutes,
        severity, channel_ids_json, dry_run_only, last_triggered_at, trigger_count, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`
    );
    insertRule.run(
      'rule_dmarc_surge_default',
      'DMARC Policy Alignment Failure Surge',
      1,
      '*',
      'dmarc',
      60,
      3,
      25,
      3,
      2.0,
      30,
      'critical',
      '[]',
      0,
      now,
      now
    );
    insertRule.run(
      'rule_spf_surge_default',
      'SPF Envelope Alignment Failure Spike',
      1,
      '*',
      'spf',
      60,
      3,
      30,
      3,
      2.0,
      30,
      'warning',
      '[]',
      0,
      now - 1000,
      now - 1000
    );
  }

  initialized = true;
  return db;
}

// ============================================================================
// HELPERS & MAPPERS
// ============================================================================

function normalizeDomain(raw: string): string {
  let clean = String(raw || '').trim().toLowerCase();
  if (clean.includes('@')) clean = clean.split('@').pop() || '';
  clean = clean.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  return clean || 'unknown.domain';
}

function domainMatchesPattern(domain: string, pattern: string): boolean {
  const d = domain.toLowerCase().trim();
  const p = pattern.toLowerCase().trim();
  if (!p || p === '*') return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // .example.com
    return d === p.slice(2) || d.endsWith(suffix);
  }
  return d === p;
}

function parseNumberArray(raw: string): number[] {
  try {
    const arr = JSON.parse(raw);
    if (Array.isArray(arr)) return arr.map(Number).filter((n) => Number.isFinite(n) && n > 0);
  } catch {}
  return [];
}

function mapRuleRow(row: any): AlignmentSpikeRule {
  return {
    id: row.id,
    name: row.name,
    enabled: Boolean(row.enabled),
    domainPattern: row.domain_pattern || '*',
    protocol: row.protocol === 'spf' || row.protocol === 'both' ? row.protocol : 'dmarc',
    windowMinutes: Number(row.window_minutes),
    minSamples: Number(row.min_samples),
    failureRateThresholdPct: Number(row.failure_rate_threshold_pct),
    minFailureCount: Number(row.min_failure_count),
    spikeMultiplier: Number(row.spike_multiplier),
    cooldownMinutes: Number(row.cooldown_minutes),
    severity: row.severity === 'warning' ? 'warning' : 'critical',
    channelIds: parseNumberArray(row.channel_ids_json),
    dryRunOnly: Boolean(row.dry_run_only),
    lastTriggeredAt: row.last_triggered_at ?? null,
    triggerCount: Number(row.trigger_count || 0),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function mapAlertRow(row: any): AlignmentSpikeAlertItem {
  let topSources: Array<{ source: string; count: number }> = [];
  try {
    const parsed = JSON.parse(row.top_sources_json || '[]');
    if (Array.isArray(parsed)) topSources = parsed;
  } catch {}
  return {
    id: row.id,
    ruleId: row.rule_id,
    ruleName: row.rule_name,
    domain: row.domain,
    protocol: row.protocol,
    severity: row.severity,
    windowMinutes: Number(row.window_minutes),
    totalEvents: Number(row.total_events),
    dmarcFailures: Number(row.dmarc_failures),
    spfFailures: Number(row.spf_failures),
    failureRatePct: Number(row.failure_rate_pct),
    baselineRatePct: Number(row.baseline_rate_pct),
    spikeRatio: Number(row.spike_ratio),
    topSources,
    webhooksDispatched: Number(row.webhooks_dispatched),
    webhooksSent: Number(row.webhooks_sent),
    webhooksFailed: Number(row.webhooks_failed),
    dryRun: Boolean(row.dry_run),
    summary: row.summary,
    createdAt: Number(row.created_at),
  };
}

function clampNum(v: unknown, min: number, max: number, fallback: number): number {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

// ============================================================================
// RULE CRUD
// ============================================================================

export function listAlignmentSpikeRules(): AlignmentSpikeRule[] {
  const db = ensureTables();
  const rows = db
    .prepare('SELECT * FROM smtp_alignment_spike_rules ORDER BY created_at DESC')
    .all();
  return rows.map(mapRuleRow);
}

export function createAlignmentSpikeRule(input: {
  name: string;
  domainPattern?: string;
  protocol?: AlignmentSpikeProtocol;
  windowMinutes?: number;
  minSamples?: number;
  failureRateThresholdPct?: number;
  minFailureCount?: number;
  spikeMultiplier?: number;
  cooldownMinutes?: number;
  severity?: 'critical' | 'warning';
  channelIds?: number[];
  dryRunOnly?: boolean;
  enabled?: boolean;
}): AlignmentSpikeRule {
  const db = ensureTables();
  const name = String(input.name || '').trim().slice(0, 90);
  if (!name) throw new Error('Spike rule name is required.');

  const domainPattern = String(input.domainPattern || '*').trim().toLowerCase() || '*';
  const protocol: AlignmentSpikeProtocol =
    input.protocol === 'spf' || input.protocol === 'both' ? input.protocol : 'dmarc';
  const windowMinutes = Math.round(clampNum(input.windowMinutes, 5, 1440, 60));
  const minSamples = Math.round(clampNum(input.minSamples, 1, 5000, 3));
  const failureRateThresholdPct = Math.round(clampNum(input.failureRateThresholdPct, 1, 100, 25) * 10) / 10;
  const minFailureCount = Math.round(clampNum(input.minFailureCount, 1, 10000, 3));
  const spikeMultiplier = Math.round(clampNum(input.spikeMultiplier, 0, 20, 2.0) * 10) / 10;
  const cooldownMinutes = Math.round(clampNum(input.cooldownMinutes, 1, 1440, 30));
  const severity = input.severity === 'warning' ? 'warning' : 'critical';
  const channelIds = Array.isArray(input.channelIds)
    ? Array.from(new Set(input.channelIds.map(Number).filter((n) => Number.isFinite(n) && n > 0)))
    : [];
  const dryRunOnly = input.dryRunOnly ? 1 : 0;
  const enabled = input.enabled === false ? 0 : 1;
  const id = `asr_${crypto.randomBytes(6).toString('hex')}`;
  const now = Date.now();

  db.prepare(
    `INSERT INTO smtp_alignment_spike_rules (
      id, name, enabled, domain_pattern, protocol, window_minutes, min_samples,
      failure_rate_threshold_pct, min_failure_count, spike_multiplier, cooldown_minutes,
      severity, channel_ids_json, dry_run_only, last_triggered_at, trigger_count, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`
  ).run(
    id,
    name,
    enabled,
    domainPattern,
    protocol,
    windowMinutes,
    minSamples,
    failureRateThresholdPct,
    minFailureCount,
    spikeMultiplier,
    cooldownMinutes,
    severity,
    JSON.stringify(channelIds),
    dryRunOnly,
    now,
    now
  );

  const row = db.prepare('SELECT * FROM smtp_alignment_spike_rules WHERE id = ?').get(id);
  return mapRuleRow(row);
}

export function updateAlignmentSpikeRule(
  id: string,
  patch: Partial<Omit<AlignmentSpikeRule, 'id' | 'createdAt' | 'updatedAt' | 'lastTriggeredAt' | 'triggerCount'>>
): AlignmentSpikeRule | null {
  const db = ensureTables();
  const existing = db.prepare('SELECT * FROM smtp_alignment_spike_rules WHERE id = ?').get(id) as any;
  if (!existing) return null;
  const cur = mapRuleRow(existing);

  const name = typeof patch.name === 'string' && patch.name.trim() ? patch.name.trim().slice(0, 90) : cur.name;
  const enabled = typeof patch.enabled === 'boolean' ? (patch.enabled ? 1 : 0) : cur.enabled ? 1 : 0;
  const domainPattern =
    typeof patch.domainPattern === 'string' && patch.domainPattern.trim()
      ? patch.domainPattern.trim().toLowerCase()
      : cur.domainPattern;
  const protocol: AlignmentSpikeProtocol =
    patch.protocol === 'dmarc' || patch.protocol === 'spf' || patch.protocol === 'both'
      ? patch.protocol
      : cur.protocol;
  const windowMinutes =
    patch.windowMinutes !== undefined ? Math.round(clampNum(patch.windowMinutes, 5, 1440, cur.windowMinutes)) : cur.windowMinutes;
  const minSamples =
    patch.minSamples !== undefined ? Math.round(clampNum(patch.minSamples, 1, 5000, cur.minSamples)) : cur.minSamples;
  const failureRateThresholdPct =
    patch.failureRateThresholdPct !== undefined
      ? Math.round(clampNum(patch.failureRateThresholdPct, 1, 100, cur.failureRateThresholdPct) * 10) / 10
      : cur.failureRateThresholdPct;
  const minFailureCount =
    patch.minFailureCount !== undefined
      ? Math.round(clampNum(patch.minFailureCount, 1, 10000, cur.minFailureCount))
      : cur.minFailureCount;
  const spikeMultiplier =
    patch.spikeMultiplier !== undefined
      ? Math.round(clampNum(patch.spikeMultiplier, 0, 20, cur.spikeMultiplier) * 10) / 10
      : cur.spikeMultiplier;
  const cooldownMinutes =
    patch.cooldownMinutes !== undefined
      ? Math.round(clampNum(patch.cooldownMinutes, 1, 1440, cur.cooldownMinutes))
      : cur.cooldownMinutes;
  const severity = patch.severity === 'warning' || patch.severity === 'critical' ? patch.severity : cur.severity;
  const channelIds = Array.isArray(patch.channelIds)
    ? Array.from(new Set(patch.channelIds.map(Number).filter((n) => Number.isFinite(n) && n > 0)))
    : cur.channelIds;
  const dryRunOnly = typeof patch.dryRunOnly === 'boolean' ? (patch.dryRunOnly ? 1 : 0) : cur.dryRunOnly ? 1 : 0;

  db.prepare(
    `UPDATE smtp_alignment_spike_rules
     SET name = ?, enabled = ?, domain_pattern = ?, protocol = ?, window_minutes = ?,
         min_samples = ?, failure_rate_threshold_pct = ?, min_failure_count = ?,
         spike_multiplier = ?, cooldown_minutes = ?, severity = ?, channel_ids_json = ?,
         dry_run_only = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    name,
    enabled,
    domainPattern,
    protocol,
    windowMinutes,
    minSamples,
    failureRateThresholdPct,
    minFailureCount,
    spikeMultiplier,
    cooldownMinutes,
    severity,
    JSON.stringify(channelIds),
    dryRunOnly,
    Date.now(),
    id
  );

  return mapRuleRow(db.prepare('SELECT * FROM smtp_alignment_spike_rules WHERE id = ?').get(id));
}

export function deleteAlignmentSpikeRule(id: string): boolean {
  const db = ensureTables();
  const info = db.prepare('DELETE FROM smtp_alignment_spike_rules WHERE id = ?').run(id);
  return info.changes > 0;
}

// ============================================================================
// TELEMETRY RECORDING & ROLLING-WINDOW SPIKE EVALUATION
// ============================================================================

function countFailuresForProtocol(
  rows: Array<{ dmarc_aligned: number; spf_aligned: number }>,
  protocol: AlignmentSpikeProtocol
): number {
  if (protocol === 'dmarc') return rows.filter((r) => r.dmarc_aligned === 0).length;
  if (protocol === 'spf') return rows.filter((r) => r.spf_aligned === 0).length;
  return rows.filter((r) => r.dmarc_aligned === 0 || r.spf_aligned === 0).length;
}

function buildRemediation(protocol: AlignmentSpikeProtocol, domain: string): string {
  if (protocol === 'spf') {
    return `Audit authorized sending IPs and Mail-From Return-Path domains for ${domain}; add missing ESP include: mechanisms or verify SRS forwarding alignment.`;
  }
  if (protocol === 'dmarc') {
    return `Investigate unaligned RFC5322.From spoof sources or misconfigured third-party senders for ${domain}; verify DKIM signing domain (d=) and SPF envelope alignment before enforcing p=reject.`;
  }
  return `Investigate simultaneous SPF and DMARC alignment failures for ${domain}; inspect top failing source IPs for active spoofing campaigns or broken DNS TXT updates.`;
}

export async function evaluateAlignmentSpikesNow(options?: {
  domains?: string[];
  dryRun?: boolean;
  forceBypassCooldown?: boolean;
}): Promise<{
  evaluatedRules: number;
  triggeredAlerts: AlignmentSpikeAlertItem[];
}> {
  const db = ensureTables();
  const rules = (
    db.prepare('SELECT * FROM smtp_alignment_spike_rules WHERE enabled = 1').all() as any[]
  ).map(mapRuleRow);

  if (rules.length === 0) {
    return { evaluatedRules: 0, triggeredAlerts: [] };
  }

  const now = Date.now();
  const maxWindowMs = Math.max(...rules.map((r) => r.windowMinutes)) * 60 * 1000;
  const candidateDomains =
    options?.domains && options.domains.length > 0
      ? Array.from(new Set(options.domains.map(normalizeDomain)))
      : (
          db
            .prepare(
              'SELECT DISTINCT domain FROM smtp_alignment_telemetry_events WHERE created_at >= ?'
            )
            .all(now - maxWindowMs) as Array<{ domain: string }>
        ).map((r) => r.domain);

  const triggeredAlerts: AlignmentSpikeAlertItem[] = [];

  for (const rule of rules) {
    const windowMs = rule.windowMinutes * 60 * 1000;
    const windowStart = now - windowMs;
    const baselineStart = windowStart - windowMs;
    const cooldownMs = rule.cooldownMinutes * 60 * 1000;

    for (const domain of candidateDomains) {
      if (!domainMatchesPattern(domain, rule.domainPattern)) continue;

      if (!options?.forceBypassCooldown) {
        const recentAlert = db
          .prepare(
            `SELECT created_at FROM smtp_alignment_spike_alerts
             WHERE rule_id = ? AND domain = ? AND created_at >= ?
             ORDER BY created_at DESC LIMIT 1`
          )
          .get(rule.id, domain, now - cooldownMs) as { created_at: number } | undefined;
        if (recentAlert) continue;
      }

      const currentRows = db
        .prepare(
          `SELECT dmarc_aligned, spf_aligned, sending_ip, envelope_from, failure_reason
           FROM smtp_alignment_telemetry_events
           WHERE domain = ? AND created_at >= ?`
        )
        .all(domain, windowStart) as Array<{
        dmarc_aligned: number;
        spf_aligned: number;
        sending_ip: string;
        envelope_from: string;
        failure_reason: string;
      }>;

      if (currentRows.length < rule.minSamples) continue;

      const dmarcFailures = currentRows.filter((r) => r.dmarc_aligned === 0).length;
      const spfFailures = currentRows.filter((r) => r.spf_aligned === 0).length;
      const relevantFailures = countFailuresForProtocol(currentRows, rule.protocol);
      const failureRatePct = Math.round((relevantFailures / currentRows.length) * 1000) / 10;

      const baselineRows = db
        .prepare(
          `SELECT dmarc_aligned, spf_aligned
           FROM smtp_alignment_telemetry_events
           WHERE domain = ? AND created_at >= ? AND created_at < ?`
        )
        .all(domain, baselineStart, windowStart) as Array<{
        dmarc_aligned: number;
        spf_aligned: number;
      }>;

      const baselineFailures = countFailuresForProtocol(baselineRows, rule.protocol);
      const baselineRatePct =
        baselineRows.length > 0
          ? Math.round((baselineFailures / baselineRows.length) * 1000) / 10
          : 0;
      const spikeRatio =
        baselineRatePct > 0
          ? Math.round((failureRatePct / baselineRatePct) * 10) / 10
          : relevantFailures > 0
          ? Math.max(1, Math.round((failureRatePct / Math.max(5, rule.failureRateThresholdPct)) * 10) / 10)
          : 0;

      const rateBreached = failureRatePct >= rule.failureRateThresholdPct;
      const countBreached = relevantFailures >= rule.minFailureCount;
      const baselineSurgeBreached =
        rule.spikeMultiplier > 0 &&
        baselineRows.length >= rule.minSamples &&
        baselineRatePct > 0 &&
        spikeRatio >= rule.spikeMultiplier &&
        relevantFailures >= 2;

      if (!((rateBreached && countBreached) || baselineSurgeBreached)) {
        continue;
      }

      // Rank top failing sources (IP or envelope sender)
      const sourceCounts = new Map<string, number>();
      for (const r of currentRows) {
        const failed =
          rule.protocol === 'dmarc'
            ? r.dmarc_aligned === 0
            : rule.protocol === 'spf'
            ? r.spf_aligned === 0
            : r.dmarc_aligned === 0 || r.spf_aligned === 0;
        if (!failed) continue;
        const key = r.sending_ip || r.envelope_from || 'unattributed';
        sourceCounts.set(key, (sourceCounts.get(key) || 0) + 1);
      }
      const topSources = Array.from(sourceCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([source, count]) => ({ source, count }));

      const eventType =
        rule.protocol === 'dmarc'
          ? 'dmarc_alignment_spike'
          : rule.protocol === 'spf'
          ? 'spf_alignment_spike'
          : 'combined_auth_spike';

      const effectiveDryRun = Boolean(options?.dryRun || rule.dryRunOnly);
      const summary = `${rule.protocol.toUpperCase()} alignment failure spike on ${domain}: ${failureRatePct.toFixed(
        1
      )}% failed (${relevantFailures}/${currentRows.length} in ${rule.windowMinutes}m, threshold ${
        rule.failureRateThresholdPct
      }%, baseline ${baselineRatePct.toFixed(1)}%).`;

      const spikeMeta: AlignmentSpikeMetadata = {
        ruleId: rule.id,
        ruleName: rule.name,
        domain,
        protocol: rule.protocol,
        windowMinutes: rule.windowMinutes,
        totalEvents: currentRows.length,
        dmarcFailures,
        spfFailures,
        failureRatePct,
        baselineRatePct,
        spikeRatio,
        thresholdPct: rule.failureRateThresholdPct,
        topSources,
        remediation: buildRemediation(rule.protocol, domain),
      };

      const deliveries = await dispatchAlignmentSpikeWebhooks({
        eventType,
        severity: rule.severity,
        summary,
        spike: spikeMeta,
        targetChannelIds: rule.channelIds,
        dryRun: effectiveDryRun,
      });

      const alertId = `asa_${crypto.randomBytes(6).toString('hex')}`;
      const webhooksSent = deliveries.filter((d) => d.status === 'sent' || d.status === 'dry_run').length;
      const webhooksFailed = deliveries.filter((d) => d.status === 'failed').length;

      db.prepare(
        `INSERT INTO smtp_alignment_spike_alerts (
          id, rule_id, rule_name, domain, protocol, severity, window_minutes,
          total_events, dmarc_failures, spf_failures, failure_rate_pct,
          baseline_rate_pct, spike_ratio, top_sources_json,
          webhooks_dispatched, webhooks_sent, webhooks_failed, dry_run, summary, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        alertId,
        rule.id,
        rule.name,
        domain,
        rule.protocol,
        rule.severity,
        rule.windowMinutes,
        currentRows.length,
        dmarcFailures,
        spfFailures,
        failureRatePct,
        baselineRatePct,
        spikeRatio,
        JSON.stringify(topSources),
        deliveries.length,
        webhooksSent,
        webhooksFailed,
        effectiveDryRun ? 1 : 0,
        summary,
        now
      );

      db.prepare(
        `UPDATE smtp_alignment_spike_rules
         SET last_triggered_at = ?, trigger_count = trigger_count + 1, updated_at = ?
         WHERE id = ?`
      ).run(now, now, rule.id);

      const alertRow = db
        .prepare('SELECT * FROM smtp_alignment_spike_alerts WHERE id = ?')
        .get(alertId);
      triggeredAlerts.push(mapAlertRow(alertRow));
    }
  }

  return { evaluatedRules: rules.length, triggeredAlerts };
}

export async function recordAlignmentEvaluationAndCheckSpikes(
  events: AlignmentTelemetryEventInput[],
  options?: { dryRun?: boolean; forceBypassCooldown?: boolean }
) {
  const db = ensureTables();
  if (!Array.isArray(events) || events.length === 0) {
    return { recordedCount: 0, triggeredAlerts: [] as AlignmentSpikeAlertItem[] };
  }

  const now = Date.now();
  const insertStmt = db.prepare(
    `INSERT INTO smtp_alignment_telemetry_events (
      domain, source, header_from, envelope_from, sending_ip,
      spf_result, spf_aligned, dkim_aligned, dmarc_aligned,
      dmarc_disposition, failure_reason, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  const touchedDomains = new Set<string>();
  const tx = db.transaction(() => {
    for (const ev of events.slice(0, 500)) {
      const domain = normalizeDomain(ev.domain);
      touchedDomains.add(domain);
      insertStmt.run(
        domain,
        ev.source || 'manual_probe',
        String(ev.headerFrom || '').slice(0, 160),
        String(ev.envelopeFrom || '').slice(0, 160),
        String(ev.sendingIp || '').slice(0, 64),
        String(ev.spfResult || (ev.spfAligned ? 'pass' : 'fail')).slice(0, 24),
        ev.spfAligned ? 1 : 0,
        ev.dkimAligned ? 1 : 0,
        ev.dmarcAligned ? 1 : 0,
        String(ev.dmarcDisposition || 'none').slice(0, 24),
        String(ev.failureReason || '').slice(0, 240),
        ev.createdAt && Number.isFinite(ev.createdAt) ? Math.round(ev.createdAt) : now
      );
    }
  });
  tx();

  const evalRes = await evaluateAlignmentSpikesNow({
    domains: Array.from(touchedDomains),
    dryRun: options?.dryRun,
    forceBypassCooldown: options?.forceBypassCooldown,
  });

  return {
    recordedCount: Math.min(events.length, 500),
    triggeredAlerts: evalRes.triggeredAlerts,
  };
}

export async function testAlignmentSpikeRule(ruleId: string, dryRun = true) {
  const db = ensureTables();
  const row = db.prepare('SELECT * FROM smtp_alignment_spike_rules WHERE id = ?').get(ruleId) as any;
  if (!row) return null;
  const rule = mapRuleRow(row);
  const sampleDomain =
    rule.domainPattern === '*'
      ? 'corp.example.com'
      : rule.domainPattern.startsWith('*.')
      ? `mail.${rule.domainPattern.slice(2)}`
      : rule.domainPattern;

  const simulatedTotal = Math.max(rule.minSamples * 3, 20);
  const simulatedFailures = Math.max(
    rule.minFailureCount,
    Math.ceil((simulatedTotal * Math.min(95, rule.failureRateThresholdPct + 12)) / 100)
  );
  const simulatedRate = Math.round((simulatedFailures / simulatedTotal) * 1000) / 10;
  const baselineRate = Math.max(2.5, Math.round((rule.failureRateThresholdPct / 3) * 10) / 10);
  const spikeRatio = Math.round((simulatedRate / baselineRate) * 10) / 10;

  const eventType =
    rule.protocol === 'dmarc'
      ? 'dmarc_alignment_spike'
      : rule.protocol === 'spf'
      ? 'spf_alignment_spike'
      : 'combined_auth_spike';

  const summary = `[TEST] ${rule.protocol.toUpperCase()} alignment failure spike on ${sampleDomain}: ${simulatedRate.toFixed(
    1
  )}% failed (${simulatedFailures}/${simulatedTotal} in ${rule.windowMinutes}m, threshold ${
    rule.failureRateThresholdPct
  }%, ${spikeRatio}x baseline).`;

  const spikeMeta: AlignmentSpikeMetadata = {
    ruleId: rule.id,
    ruleName: rule.name,
    domain: sampleDomain,
    protocol: rule.protocol,
    windowMinutes: rule.windowMinutes,
    totalEvents: simulatedTotal,
    dmarcFailures: rule.protocol === 'spf' ? 0 : simulatedFailures,
    spfFailures: rule.protocol === 'dmarc' ? Math.round(simulatedFailures * 0.6) : simulatedFailures,
    failureRatePct: simulatedRate,
    baselineRatePct: baselineRate,
    spikeRatio,
    thresholdPct: rule.failureRateThresholdPct,
    topSources: [
      { source: '198.51.100.42', count: Math.ceil(simulatedFailures * 0.55) },
      { source: '203.0.113.88', count: Math.floor(simulatedFailures * 0.45) },
    ],
    remediation: buildRemediation(rule.protocol, sampleDomain),
  };

  const deliveries = await dispatchAlignmentSpikeWebhooks({
    eventType,
    severity: rule.severity,
    summary,
    spike: spikeMeta,
    targetChannelIds: rule.channelIds,
    dryRun,
  });

  return { rule, summary, deliveries };
}

// ============================================================================
// DASHBOARD OVERVIEW & TIME-SERIES TELEMETRY
// ============================================================================

export function getAlignmentSpikeOverview(windowMinutes = 60) {
  const db = ensureTables();
  const safeWindow = Math.round(clampNum(windowMinutes, 15, 1440, 60));
  const now = Date.now();
  const since = now - safeWindow * 60 * 1000;

  const events = db
    .prepare(
      `SELECT * FROM smtp_alignment_telemetry_events
       WHERE created_at >= ?
       ORDER BY created_at DESC`
    )
    .all(since) as any[];

  const totalEvents = events.length;
  const dmarcFailures = events.filter((e) => e.dmarc_aligned === 0).length;
  const spfFailures = events.filter((e) => e.spf_aligned === 0).length;
  const dmarcFailRatePct = totalEvents > 0 ? Math.round((dmarcFailures / totalEvents) * 1000) / 10 : 0;
  const spfFailRatePct = totalEvents > 0 ? Math.round((spfFailures / totalEvents) * 1000) / 10 : 0;

  // Build 12 time buckets across the selected rolling window
  const bucketCount = 12;
  const bucketMs = Math.max(60_000, Math.floor((safeWindow * 60 * 1000) / bucketCount));
  const trendBuckets = Array.from({ length: bucketCount }, (_, idx) => {
    const start = since + idx * bucketMs;
    const end = idx === bucketCount - 1 ? now + 1 : start + bucketMs;
    const inBucket = events.filter((e) => e.created_at >= start && e.created_at < end);
    const dFail = inBucket.filter((e) => e.dmarc_aligned === 0).length;
    const sFail = inBucket.filter((e) => e.spf_aligned === 0).length;
    const label = new Date(start).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
    return {
      label,
      total: inBucket.length,
      dmarcFailures: dFail,
      spfFailures: sFail,
      dmarcFailPct: inBucket.length > 0 ? Math.round((dFail / inBucket.length) * 100) : 0,
      spfFailPct: inBucket.length > 0 ? Math.round((sFail / inBucket.length) * 100) : 0,
    };
  });

  // Per-domain alignment failure breakdown
  const byDomainMap = new Map<
    string,
    { domain: string; total: number; dmarcFailures: number; spfFailures: number }
  >();
  for (const e of events) {
    const cur = byDomainMap.get(e.domain) || {
      domain: e.domain,
      total: 0,
      dmarcFailures: 0,
      spfFailures: 0,
    };
    cur.total += 1;
    if (e.dmarc_aligned === 0) cur.dmarcFailures += 1;
    if (e.spf_aligned === 0) cur.spfFailures += 1;
    byDomainMap.set(e.domain, cur);
  }
  const domainBreakdown = Array.from(byDomainMap.values())
    .map((d) => ({
      ...d,
      dmarcFailRatePct: Math.round((d.dmarcFailures / Math.max(1, d.total)) * 1000) / 10,
      spfFailRatePct: Math.round((d.spfFailures / Math.max(1, d.total)) * 1000) / 10,
    }))
    .sort((a, b) => b.dmarcFailures + b.spfFailures - (a.dmarcFailures + a.spfFailures))
    .slice(0, 12);

  const rules = listAlignmentSpikeRules();
  const alerts = (
    db
      .prepare('SELECT * FROM smtp_alignment_spike_alerts ORDER BY created_at DESC LIMIT 30')
      .all() as any[]
  ).map(mapAlertRow);

  return {
    windowMinutes: safeWindow,
    summary: {
      totalEvents,
      dmarcFailures,
      spfFailures,
      dmarcFailRatePct,
      spfFailRatePct,
      activeRulesCount: rules.filter((r) => r.enabled).length,
      totalRulesCount: rules.length,
      recentAlertsCount: alerts.filter((a) => a.createdAt >= now - 24 * 60 * 60 * 1000).length,
    },
    trendBuckets,
    domainBreakdown,
    rules,
    alerts,
  };
}

export function clearAlignmentSpikeAlerts(): number {
  const db = ensureTables();
  const info = db.prepare('DELETE FROM smtp_alignment_spike_alerts').run();
  return info.changes;
}
