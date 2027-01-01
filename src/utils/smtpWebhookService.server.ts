import crypto from 'node:crypto';
import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';
import type { SmtpSimulationRunRow } from './smtpAnalyticsService.server.ts';

export type WebhookProvider = 'slack' | 'teams' | 'pagerduty' | 'custom';
export type WebhookEventType =
  | 'high_capture_rate'
  | 'high_click_through'
  | 'gateway_bypass'
  | 'posture_drift'
  | 'dmarc_alignment_spike'
  | 'spf_alignment_spike'
  | 'combined_auth_spike'
  | 'test_notification';

export interface SmtpWebhookChannelRow {
  id: number;
  name: string;
  provider: WebhookProvider;
  webhook_url: string;
  routing_key: string;
  signing_secret: string;
  enabled: number;
  ctr_threshold: number;
  capture_threshold: number;
  notify_on_bypass: number;
  notify_on_alignment_spike: number;
  dmarc_spike_threshold: number;
  spf_spike_threshold: number;
  departments_json: string;
  created_at: number;
  updated_at: number;
}

export interface SmtpWebhookDeliveryRow {
  id: number;
  channel_id: number;
  channel_name: string;
  provider: WebhookProvider;
  event_type: WebhookEventType;
  severity: 'critical' | 'warning' | 'info';
  department: string;
  campaign_name: string;
  summary: string;
  status: 'sent' | 'failed' | 'dry_run';
  http_status: number | null;
  latency_ms: number;
  error_message: string | null;
  payload_preview: string;
  created_at: number;
}

export interface MaskedWebhookChannel {
  id: number;
  name: string;
  provider: WebhookProvider;
  webhookUrlMasked: string;
  hasRoutingKey: boolean;
  routingKeyMasked: string;
  hasSigningSecret: boolean;
  signingSecretMasked: string;
  enabled: boolean;
  ctrThreshold: number;
  captureThreshold: number;
  notifyOnBypass: boolean;
  notifyOnAlignmentSpike: boolean;
  dmarcSpikeThreshold: number;
  spfSpikeThreshold: number;
  departments: string[];
  createdAt: number;
  updatedAt: number;
}

export interface AlignmentSpikeMetadata {
  ruleId: string;
  ruleName: string;
  domain: string;
  protocol: 'dmarc' | 'spf' | 'both';
  windowMinutes: number;
  totalEvents: number;
  dmarcFailures: number;
  spfFailures: number;
  failureRatePct: number;
  baselineRatePct: number;
  spikeRatio: number;
  thresholdPct: number;
  topSources: Array<{ source: string; count: number }>;
  remediation: string;
}

export interface WebhookAlertContext {
  eventType: WebhookEventType;
  severity: 'critical' | 'warning' | 'info';
  campaignName: string;
  templateName: string;
  category: string;
  department: string;
  host: string;
  smtpCode: number;
  recipientCount: number;
  clickedCount: number;
  submittedCount: number;
  reportedCount: number;
  ctrPercent: number;
  capturePercent: number;
  ctrThreshold: number;
  captureThreshold: number;
  summary: string;
  alignmentSpike?: AlignmentSpikeMetadata;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-analytics.db');
const PAGERDUTY_ENQUEUE_URL = 'https://events.pagerduty.com/v2/enqueue';

type SqliteDb = InstanceType<typeof Database>;
let dbInstance: SqliteDb | null = null;

function ensureColumn(db: SqliteDb, table: string, column: string, definition: string) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

export function getSmtpWebhookDb(): SqliteDb {
  if (dbInstance) return dbInstance;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_webhook_channels (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      webhook_url TEXT NOT NULL,
      routing_key TEXT NOT NULL DEFAULT '',
      signing_secret TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      ctr_threshold REAL NOT NULL DEFAULT 15,
      capture_threshold REAL NOT NULL DEFAULT 5,
      notify_on_bypass INTEGER NOT NULL DEFAULT 0,
      notify_on_alignment_spike INTEGER NOT NULL DEFAULT 1,
      dmarc_spike_threshold REAL NOT NULL DEFAULT 20,
      spf_spike_threshold REAL NOT NULL DEFAULT 25,
      departments_json TEXT NOT NULL DEFAULT '[]',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_webhook_deliveries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      channel_id INTEGER NOT NULL,
      channel_name TEXT NOT NULL,
      provider TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      department TEXT NOT NULL,
      campaign_name TEXT NOT NULL,
      summary TEXT NOT NULL,
      status TEXT NOT NULL,
      http_status INTEGER,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      error_message TEXT,
      payload_preview TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_smtp_wh_deliveries_created ON smtp_webhook_deliveries(created_at);
  `);

  // Safe schema upgrades for pre-existing databases
  ensureColumn(db, 'smtp_webhook_channels', 'signing_secret', "TEXT NOT NULL DEFAULT ''");
  ensureColumn(db, 'smtp_webhook_channels', 'notify_on_alignment_spike', 'INTEGER NOT NULL DEFAULT 1');
  ensureColumn(db, 'smtp_webhook_channels', 'dmarc_spike_threshold', 'REAL NOT NULL DEFAULT 20');
  ensureColumn(db, 'smtp_webhook_channels', 'spf_spike_threshold', 'REAL NOT NULL DEFAULT 25');

  dbInstance = db;
  return db;
}

function isPrivateOrBlockedHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h === '0.0.0.0' ||
    h === '::1' ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h === 'metadata.google.internal'
  ) {
    return true;
  }
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80')) {
    return true;
  }
  return false;
}

export function validateWebhookUrl(rawUrl: string, provider: WebhookProvider): { ok: boolean; url: string; error?: string } {
  const candidate =
    provider === 'pagerduty' && !String(rawUrl || '').trim()
      ? PAGERDUTY_ENQUEUE_URL
      : String(rawUrl || '').trim();

  if (!candidate) {
    return { ok: false, url: '', error: 'Webhook URL is required.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, url: '', error: 'Webhook URL must be a valid HTTPS URL.' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, url: '', error: 'Webhook URL must use HTTPS for secure alert delivery.' };
  }

  if (isPrivateOrBlockedHost(parsed.hostname)) {
    return { ok: false, url: '', error: 'Webhook URL cannot target localhost, private networks, or cloud metadata hosts.' };
  }

  return { ok: true, url: parsed.toString() };
}

export function maskSecret(value: string): string {
  const v = String(value || '').trim();
  if (!v) return '';
  if (v.length <= 8) return '••••••••';
  return `${v.slice(0, 4)}••••${v.slice(-4)}`;
}

export function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts.length <= 1) return `${u.origin}${u.pathname}`;
    const tail = parts[parts.length - 1];
    const maskedTail = tail.length > 6 ? `${tail.slice(0, 3)}••••${tail.slice(-3)}` : '••••';
    return `${u.origin}/${parts[0]}/…/${maskedTail}`;
  } catch {
    return 'https://••••';
  }
}

function clampThreshold(val: unknown, fallback: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0.1, Math.min(100, Math.round(n * 10) / 10));
}

function parseDepartmentsJson(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.map((d) => String(d).trim()).filter(Boolean).slice(0, 20);
    }
  } catch {}
  return [];
}

function toMaskedChannel(row: SmtpWebhookChannelRow): MaskedWebhookChannel {
  const secret = String(row.signing_secret || '');
  return {
    id: row.id,
    name: row.name,
    provider: row.provider,
    webhookUrlMasked: maskWebhookUrl(row.webhook_url),
    hasRoutingKey: row.routing_key.length > 0,
    routingKeyMasked: maskSecret(row.routing_key),
    hasSigningSecret: secret.length > 0,
    signingSecretMasked: maskSecret(secret),
    enabled: Boolean(row.enabled),
    ctrThreshold: row.ctr_threshold,
    captureThreshold: row.capture_threshold,
    notifyOnBypass: Boolean(row.notify_on_bypass),
    notifyOnAlignmentSpike: row.notify_on_alignment_spike !== 0,
    dmarcSpikeThreshold: Number(row.dmarc_spike_threshold ?? 20),
    spfSpikeThreshold: Number(row.spf_spike_threshold ?? 25),
    departments: parseDepartmentsJson(row.departments_json),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listSmtpWebhookChannels(): MaskedWebhookChannel[] {
  const db = getSmtpWebhookDb();
  const rows = db
    .prepare('SELECT * FROM smtp_webhook_channels ORDER BY created_at DESC')
    .all() as SmtpWebhookChannelRow[];
  return rows.map(toMaskedChannel);
}

export function listSmtpWebhookDeliveries(limit = 30) {
  const db = getSmtpWebhookDb();
  const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
  const rows = db
    .prepare('SELECT * FROM smtp_webhook_deliveries ORDER BY created_at DESC LIMIT ?')
    .all(safeLimit) as SmtpWebhookDeliveryRow[];
  return rows.map((r) => ({
    id: r.id,
    channelId: r.channel_id,
    channelName: r.channel_name,
    provider: r.provider,
    eventType: r.event_type,
    severity: r.severity,
    department: r.department,
    campaignName: r.campaign_name,
    summary: r.summary,
    status: r.status,
    httpStatus: r.http_status,
    latencyMs: r.latency_ms,
    errorMessage: r.error_message,
    payloadPreview: r.payload_preview,
    createdAt: r.created_at,
  }));
}

export function createSmtpWebhookChannel(input: {
  name: string;
  provider: WebhookProvider;
  webhookUrl?: string;
  routingKey?: string;
  signingSecret?: string;
  enabled?: boolean;
  ctrThreshold?: number;
  captureThreshold?: number;
  notifyOnBypass?: boolean;
  notifyOnAlignmentSpike?: boolean;
  dmarcSpikeThreshold?: number;
  spfSpikeThreshold?: number;
  departments?: string[];
}): MaskedWebhookChannel {
  const db = getSmtpWebhookDb();
  const provider: WebhookProvider =
    input.provider === 'teams' || input.provider === 'pagerduty' || input.provider === 'custom'
      ? input.provider
      : 'slack';

  const name = String(input.name || '').trim().slice(0, 80);
  if (!name) {
    throw new Error('Channel name is required.');
  }

  const urlCheck = validateWebhookUrl(input.webhookUrl || '', provider);
  if (!urlCheck.ok) {
    throw new Error(urlCheck.error || 'Invalid webhook URL.');
  }

  const routingKey = String(input.routingKey || '').trim().slice(0, 128);
  if (provider === 'pagerduty' && routingKey.length < 8) {
    throw new Error('PagerDuty requires a valid Events API v2 Routing / Integration Key.');
  }

  const signingSecret = String(input.signingSecret || '').trim().slice(0, 128);
  const ctrThreshold = clampThreshold(input.ctrThreshold, 15);
  const captureThreshold = clampThreshold(input.captureThreshold, 5);
  const notifyOnBypass = input.notifyOnBypass ? 1 : 0;
  const notifyOnAlignmentSpike = input.notifyOnAlignmentSpike === false ? 0 : 1;
  const dmarcSpikeThreshold = clampThreshold(input.dmarcSpikeThreshold, 20);
  const spfSpikeThreshold = clampThreshold(input.spfSpikeThreshold, 25);
  const enabled = input.enabled === false ? 0 : 1;
  const departments = Array.isArray(input.departments)
    ? Array.from(new Set(input.departments.map((d) => String(d).trim()).filter(Boolean))).slice(0, 20)
    : [];

  const now = Date.now();
  const res = db
    .prepare(
      `INSERT INTO smtp_webhook_channels (
        name, provider, webhook_url, routing_key, signing_secret, enabled,
        ctr_threshold, capture_threshold, notify_on_bypass,
        notify_on_alignment_spike, dmarc_spike_threshold, spf_spike_threshold,
        departments_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      name,
      provider,
      urlCheck.url,
      routingKey,
      signingSecret,
      enabled,
      ctrThreshold,
      captureThreshold,
      notifyOnBypass,
      notifyOnAlignmentSpike,
      dmarcSpikeThreshold,
      spfSpikeThreshold,
      JSON.stringify(departments),
      now,
      now
    );

  const created = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE id = ?')
    .get(Number(res.lastInsertRowid)) as SmtpWebhookChannelRow;
  return toMaskedChannel(created);
}

export function updateSmtpWebhookChannel(
  id: number,
  patch: {
    name?: string;
    webhookUrl?: string;
    routingKey?: string;
    signingSecret?: string;
    enabled?: boolean;
    ctrThreshold?: number;
    captureThreshold?: number;
    notifyOnBypass?: boolean;
    notifyOnAlignmentSpike?: boolean;
    dmarcSpikeThreshold?: number;
    spfSpikeThreshold?: number;
    departments?: string[];
  }
): MaskedWebhookChannel | null {
  const db = getSmtpWebhookDb();
  const existing = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE id = ?')
    .get(id) as SmtpWebhookChannelRow | undefined;
  if (!existing) return null;

  const name =
    typeof patch.name === 'string' && patch.name.trim()
      ? patch.name.trim().slice(0, 80)
      : existing.name;

  let webhookUrl = existing.webhook_url;
  if (typeof patch.webhookUrl === 'string' && patch.webhookUrl.trim()) {
    const check = validateWebhookUrl(patch.webhookUrl, existing.provider);
    if (!check.ok) throw new Error(check.error || 'Invalid webhook URL.');
    webhookUrl = check.url;
  }

  const routingKey =
    typeof patch.routingKey === 'string' && patch.routingKey.trim()
      ? patch.routingKey.trim().slice(0, 128)
      : existing.routing_key;

  const signingSecret =
    typeof patch.signingSecret === 'string'
      ? patch.signingSecret.trim().slice(0, 128)
      : existing.signing_secret || '';

  const enabled = typeof patch.enabled === 'boolean' ? (patch.enabled ? 1 : 0) : existing.enabled;
  const ctrThreshold =
    patch.ctrThreshold !== undefined ? clampThreshold(patch.ctrThreshold, existing.ctr_threshold) : existing.ctr_threshold;
  const captureThreshold =
    patch.captureThreshold !== undefined
      ? clampThreshold(patch.captureThreshold, existing.capture_threshold)
      : existing.capture_threshold;
  const notifyOnBypass =
    typeof patch.notifyOnBypass === 'boolean' ? (patch.notifyOnBypass ? 1 : 0) : existing.notify_on_bypass;
  const notifyOnAlignmentSpike =
    typeof patch.notifyOnAlignmentSpike === 'boolean'
      ? patch.notifyOnAlignmentSpike
        ? 1
        : 0
      : existing.notify_on_alignment_spike;
  const dmarcSpikeThreshold =
    patch.dmarcSpikeThreshold !== undefined
      ? clampThreshold(patch.dmarcSpikeThreshold, existing.dmarc_spike_threshold)
      : existing.dmarc_spike_threshold;
  const spfSpikeThreshold =
    patch.spfSpikeThreshold !== undefined
      ? clampThreshold(patch.spfSpikeThreshold, existing.spf_spike_threshold)
      : existing.spf_spike_threshold;

  const departmentsJson = Array.isArray(patch.departments)
    ? JSON.stringify(
        Array.from(new Set(patch.departments.map((d) => String(d).trim()).filter(Boolean))).slice(0, 20)
      )
    : existing.departments_json;

  db.prepare(
    `UPDATE smtp_webhook_channels
     SET name = ?, webhook_url = ?, routing_key = ?, signing_secret = ?, enabled = ?,
         ctr_threshold = ?, capture_threshold = ?, notify_on_bypass = ?,
         notify_on_alignment_spike = ?, dmarc_spike_threshold = ?, spf_spike_threshold = ?,
         departments_json = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    name,
    webhookUrl,
    routingKey,
    signingSecret,
    enabled,
    ctrThreshold,
    captureThreshold,
    notifyOnBypass,
    notifyOnAlignmentSpike,
    dmarcSpikeThreshold,
    spfSpikeThreshold,
    departmentsJson,
    Date.now(),
    id
  );

  const updated = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE id = ?')
    .get(id) as SmtpWebhookChannelRow;
  return toMaskedChannel(updated);
}

export function deleteSmtpWebhookChannel(id: number): boolean {
  const db = getSmtpWebhookDb();
  const info = db.prepare('DELETE FROM smtp_webhook_channels WHERE id = ?').run(id);
  return info.changes > 0;
}

export function clearSmtpWebhookDeliveries(): number {
  const db = getSmtpWebhookDb();
  const info = db.prepare('DELETE FROM smtp_webhook_deliveries').run();
  return info.changes;
}

export function buildProviderWebhookPayload(
  channel: SmtpWebhookChannelRow,
  ctx: WebhookAlertContext
): Record<string, any> {
  const eventLabels: Record<WebhookEventType, string> = {
    high_capture_rate: 'High Credential Submission Rate Alert',
    high_click_through: 'High-Risk Click-Through Rate Alert',
    gateway_bypass: 'Mail Gateway Delivery / Bypass Alert',
    posture_drift: 'Email Domain Posture Drift Alert',
    dmarc_alignment_spike: 'DMARC Policy Alignment Failure Spike',
    spf_alignment_spike: 'SPF Policy Alignment Failure Spike',
    combined_auth_spike: 'Combined DMARC & SPF Alignment Failure Spike',
    test_notification: 'SMTP Security Alert Test Notification',
  };

  const headline = `[${ctx.severity.toUpperCase()}] ${eventLabels[ctx.eventType]}`;
  const isoTime = new Date().toISOString();
  const spike = ctx.alignmentSpike;

  // Custom Generic JSON Webhook (SOAR / SIEM / Splunk / Custom Receiver)
  if (channel.provider === 'custom') {
    return {
      schema: 'netsec.smtp.alert.v1',
      event_type: ctx.eventType,
      severity: ctx.severity,
      headline,
      summary: ctx.summary,
      timestamp: isoTime,
      target: {
        domain_or_host: ctx.host,
        department: ctx.department,
        campaign: ctx.campaignName,
        category: ctx.category,
      },
      ...(spike
        ? {
            alignment_spike: {
              rule_id: spike.ruleId,
              rule_name: spike.ruleName,
              domain: spike.domain,
              protocol: spike.protocol,
              window_minutes: spike.windowMinutes,
              total_events: spike.totalEvents,
              dmarc_failures: spike.dmarcFailures,
              spf_failures: spike.spfFailures,
              failure_rate_pct: spike.failureRatePct,
              baseline_rate_pct: spike.baselineRatePct,
              spike_ratio: spike.spikeRatio,
              threshold_pct: spike.thresholdPct,
              top_failing_sources: spike.topSources,
              remediation: spike.remediation,
            },
          }
        : {
            metrics: {
              recipients: ctx.recipientCount,
              clicked: ctx.clickedCount,
              submitted: ctx.submittedCount,
              reported: ctx.reportedCount,
              ctr_percent: ctx.ctrPercent,
              capture_percent: ctx.capturePercent,
              smtp_code: ctx.smtpCode,
            },
          }),
    };
  }

  if (channel.provider === 'slack') {
    const fields = spike
      ? [
          { type: 'mrkdwn', text: `*Domain:*\n\`${spike.domain}\`` },
          { type: 'mrkdwn', text: `*Protocol:*\n${spike.protocol.toUpperCase()} Alignment` },
          {
            type: 'mrkdwn',
            text: `*Failure Rate:*\n${spike.failureRatePct.toFixed(1)}% (threshold ${spike.thresholdPct}%)`,
          },
          {
            type: 'mrkdwn',
            text: `*Spike vs Baseline:*\n${spike.baselineRatePct.toFixed(1)}% baseline (${spike.spikeRatio.toFixed(1)}x)`,
          },
          {
            type: 'mrkdwn',
            text: `*Failures (${spike.windowMinutes}m):*\nDMARC: ${spike.dmarcFailures} · SPF: ${spike.spfFailures} / ${spike.totalEvents}`,
          },
          {
            type: 'mrkdwn',
            text: `*Top Failing Sources:*\n${
              spike.topSources.length > 0
                ? spike.topSources.slice(0, 3).map((s) => `${s.source} (${s.count})`).join(', ')
                : 'Multiple / Unknown'
            }`,
          },
        ]
      : [
          { type: 'mrkdwn', text: `*Department:*\n${ctx.department}` },
          { type: 'mrkdwn', text: `*Campaign:*\n${ctx.campaignName}` },
          {
            type: 'mrkdwn',
            text: `*Click-Through Rate:*\n${ctx.ctrPercent.toFixed(1)}% (threshold ${ctx.ctrThreshold}%)`,
          },
          {
            type: 'mrkdwn',
            text: `*Submission Rate:*\n${ctx.capturePercent.toFixed(1)}% (threshold ${ctx.captureThreshold}%)`,
          },
          { type: 'mrkdwn', text: `*Vector Category:*\n${ctx.category}` },
          { type: 'mrkdwn', text: `*Gateway Target:*\n${ctx.host} (SMTP ${ctx.smtpCode})` },
        ];

    return {
      text: `${headline}: ${ctx.summary}`,
      blocks: [
        {
          type: 'header',
          text: {
            type: 'plain_text',
            text: headline.slice(0, 140),
            emoji: false,
          },
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: ctx.summary,
          },
        },
        {
          type: 'section',
          fields,
        },
        ...(spike
          ? [
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: `*Recommended Action:*\n${spike.remediation}`,
                },
              },
            ]
          : []),
        {
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: spike
                ? `NetSec Email Auth Spike Detector · Rule: ${spike.ruleName} · ${isoTime}`
                : `NetSec SMTP Security Awareness Monitor · Recipients: ${ctx.recipientCount} · Reported: ${ctx.reportedCount} · ${isoTime}`,
            },
          ],
        },
      ],
    };
  }

  if (channel.provider === 'teams') {
    const themeColor = ctx.severity === 'critical' ? 'Attention' : ctx.severity === 'warning' ? 'Warning' : 'Accent';
    const facts = spike
      ? [
          { title: 'Domain', value: spike.domain },
          { title: 'Rule', value: spike.ruleName },
          { title: 'Protocol', value: `${spike.protocol.toUpperCase()} Alignment` },
          { title: 'Failure Rate', value: `${spike.failureRatePct.toFixed(1)}% (threshold ${spike.thresholdPct}%)` },
          { title: 'Window Counts', value: `DMARC fail: ${spike.dmarcFailures} | SPF fail: ${spike.spfFailures} | Total: ${spike.totalEvents} (${spike.windowMinutes}m)` },
          { title: 'Baseline Comparison', value: `${spike.baselineRatePct.toFixed(1)}% baseline (${spike.spikeRatio.toFixed(1)}x surge)` },
          {
            title: 'Top Failing Sources',
            value:
              spike.topSources.length > 0
                ? spike.topSources.slice(0, 3).map((s) => `${s.source} (${s.count})`).join(', ')
                : 'N/A',
          },
          { title: 'Remediation', value: spike.remediation },
          { title: 'Timestamp', value: isoTime },
        ]
      : [
          { title: 'Department', value: ctx.department },
          { title: 'Campaign', value: ctx.campaignName },
          { title: 'Vector Category', value: ctx.category },
          { title: 'Click-Through Rate', value: `${ctx.ctrPercent.toFixed(1)}% (${ctx.clickedCount}/${ctx.recipientCount})` },
          { title: 'Submission Rate', value: `${ctx.capturePercent.toFixed(1)}% (${ctx.submittedCount}/${ctx.recipientCount})` },
          { title: 'User Reports', value: String(ctx.reportedCount) },
          { title: 'Mail Gateway', value: `${ctx.host} (SMTP ${ctx.smtpCode})` },
          { title: 'Timestamp', value: isoTime },
        ];

    return {
      type: 'message',
      attachments: [
        {
          contentType: 'application/vnd.microsoft.card.adaptive',
          contentUrl: null,
          content: {
            $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
            type: 'AdaptiveCard',
            version: '1.4',
            body: [
              {
                type: 'TextBlock',
                size: 'Medium',
                weight: 'Bolder',
                color: themeColor,
                text: headline,
                wrap: true,
              },
              {
                type: 'TextBlock',
                text: ctx.summary,
                wrap: true,
              },
              {
                type: 'FactSet',
                facts,
              },
            ],
          },
        },
      ],
    };
  }

  // PagerDuty Events API v2
  const pdSeverity = ctx.severity === 'critical' ? 'critical' : ctx.severity === 'warning' ? 'warning' : 'info';
  return {
    routing_key: channel.routing_key,
    event_action: 'trigger',
    dedup_key: spike
      ? `netsec-auth-spike-${spike.protocol}-${spike.domain}-${spike.ruleId}`
      : `netsec-smtp-${ctx.eventType}-${ctx.department.toLowerCase().replace(/\s+/g, '-')}`,
    payload: {
      summary: `${headline} — ${spike ? spike.domain : ctx.department}: ${ctx.summary}`.slice(0, 1024),
      source: ctx.host || 'netsec-smtp-tester',
      severity: pdSeverity,
      timestamp: isoTime,
      component: spike ? 'DMARC/SPF Alignment Spike Detector' : 'SMTP Security Simulation Analytics',
      group: ctx.department,
      class: ctx.eventType,
      custom_details: spike
        ? {
            rule_id: spike.ruleId,
            rule_name: spike.ruleName,
            domain: spike.domain,
            protocol: spike.protocol,
            window_minutes: spike.windowMinutes,
            total_events: spike.totalEvents,
            dmarc_failures: spike.dmarcFailures,
            spf_failures: spike.spfFailures,
            failure_rate_pct: spike.failureRatePct,
            baseline_rate_pct: spike.baselineRatePct,
            spike_ratio: spike.spikeRatio,
            threshold_pct: spike.thresholdPct,
            top_sources: spike.topSources,
            remediation: spike.remediation,
          }
        : {
            campaign: ctx.campaignName,
            template: ctx.templateName,
            category: ctx.category,
            recipients: ctx.recipientCount,
            clicked: ctx.clickedCount,
            submitted: ctx.submittedCount,
            reported: ctx.reportedCount,
            click_through_rate_pct: ctx.ctrPercent,
            credential_capture_rate_pct: ctx.capturePercent,
            ctr_threshold_pct: ctx.ctrThreshold,
            capture_threshold_pct: ctx.captureThreshold,
            smtp_code: ctx.smtpCode,
          },
    },
  };
}

export async function dispatchToChannel(
  channel: SmtpWebhookChannelRow,
  ctx: WebhookAlertContext,
  dryRun = false
) {
  const db = getSmtpWebhookDb();
  const payload = buildProviderWebhookPayload(channel, ctx);
  const rawBody = JSON.stringify(payload);
  const signatureHeader =
    channel.signing_secret && channel.signing_secret.length > 0
      ? `sha256=${crypto.createHmac('sha256', channel.signing_secret).update(rawBody).digest('hex')}`
      : null;

  const previewObj =
    channel.provider === 'pagerduty'
      ? { ...payload, routing_key: maskSecret(channel.routing_key) }
      : signatureHeader
      ? { _headers: { 'X-NetSec-Signature': signatureHeader }, body: payload }
      : payload;
  const payloadPreview = JSON.stringify(previewObj, null, 2);

  let status: 'sent' | 'failed' | 'dry_run' = dryRun ? 'dry_run' : 'failed';
  let httpStatus: number | null = null;
  let errorMessage: string | null = null;
  const startedAt = Date.now();

  if (!dryRun) {
    const check = validateWebhookUrl(channel.webhook_url, channel.provider);
    if (!check.ok) {
      errorMessage = check.error || 'Blocked by outbound URL policy.';
    } else {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'User-Agent': 'NetSec-SMTP-Alerting/1.0',
        };
        if (signatureHeader) {
          headers['X-NetSec-Signature'] = signatureHeader;
        }
        const resp = await fetch(check.url, {
          method: 'POST',
          headers,
          body: rawBody,
          signal: controller.signal,
        });
        httpStatus = resp.status;
        if (resp.ok) {
          status = 'sent';
        } else {
          const errBody = await resp.text().catch(() => '');
          errorMessage = `HTTP ${resp.status}${errBody ? `: ${errBody.slice(0, 140)}` : ''}`;
        }
      } catch (err: any) {
        errorMessage = err?.name === 'AbortError' ? 'Request timed out (6s).' : err?.message || 'Network dispatch error.';
      } finally {
        clearTimeout(timeout);
      }
    }
  }

  const latencyMs = Math.max(1, Date.now() - startedAt);
  const insertRes = db
    .prepare(
      `INSERT INTO smtp_webhook_deliveries (
        channel_id, channel_name, provider, event_type, severity,
        department, campaign_name, summary, status, http_status,
        latency_ms, error_message, payload_preview, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      channel.id,
      channel.name,
      channel.provider,
      ctx.eventType,
      ctx.severity,
      ctx.department,
      ctx.campaignName,
      ctx.summary,
      status,
      httpStatus,
      latencyMs,
      errorMessage,
      payloadPreview,
      Date.now()
    );

  return {
    id: Number(insertRes.lastInsertRowid),
    channelId: channel.id,
    channelName: channel.name,
    provider: channel.provider,
    eventType: ctx.eventType,
    severity: ctx.severity,
    department: ctx.department,
    campaignName: ctx.campaignName,
    summary: ctx.summary,
    status,
    httpStatus,
    latencyMs,
    errorMessage,
    payloadPreview,
    createdAt: Date.now(),
  };
}

export async function testSmtpWebhookChannel(id: number, dryRun = false) {
  const db = getSmtpWebhookDb();
  const channel = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE id = ?')
    .get(id) as SmtpWebhookChannelRow | undefined;
  if (!channel) return null;

  const ctx: WebhookAlertContext = {
    eventType: 'test_notification',
    severity: 'info',
    campaignName: 'Webhook Connectivity Verification',
    templateName: 'Alert Pipeline Self-Test',
    category: 'Email Security & Alignment',
    department: 'Security',
    host: 'mailgw.corp.local',
    smtpCode: 250,
    recipientCount: 25,
    clickedCount: 5,
    submittedCount: 2,
    reportedCount: 12,
    ctrPercent: 20.0,
    capturePercent: 8.0,
    ctrThreshold: channel.ctr_threshold,
    captureThreshold: channel.capture_threshold,
    summary: `Connectivity verification for ${channel.name} (${channel.provider.toUpperCase()}). Alerts trigger on awareness drill thresholds${
      channel.notify_on_alignment_spike ? ' and DMARC/SPF alignment failure spikes' : ''
    }.`,
  };

  return dispatchToChannel(channel, ctx, dryRun);
}

export async function dispatchAlignmentSpikeWebhooks(params: {
  eventType: 'dmarc_alignment_spike' | 'spf_alignment_spike' | 'combined_auth_spike';
  severity: 'critical' | 'warning';
  summary: string;
  spike: AlignmentSpikeMetadata;
  targetChannelIds?: number[];
  dryRun?: boolean;
}) {
  const db = getSmtpWebhookDb();
  const allEnabled = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE enabled = 1')
    .all() as SmtpWebhookChannelRow[];

  const scopedIds = Array.isArray(params.targetChannelIds) && params.targetChannelIds.length > 0
    ? new Set(params.targetChannelIds)
    : null;

  const targetChannels = allEnabled.filter((ch) => {
    if (scopedIds) return scopedIds.has(ch.id);
    return ch.notify_on_alignment_spike !== 0;
  });

  if (targetChannels.length === 0) return [];

  const deliveries: Array<Awaited<ReturnType<typeof dispatchToChannel>>> = [];
  for (const ch of targetChannels) {
    const result = await dispatchToChannel(
      ch,
      {
        eventType: params.eventType,
        severity: params.severity,
        campaignName: `Alignment Spike: ${params.spike.ruleName}`,
        templateName: `${params.spike.protocol.toUpperCase()} Alignment Failure Spike`,
        category: 'DMARC & SPF Policy Alignment',
        department: 'Email Security',
        host: params.spike.domain,
        smtpCode: Math.round(params.spike.failureRatePct),
        recipientCount: params.spike.totalEvents,
        clickedCount: params.spike.spfFailures,
        submittedCount: params.spike.dmarcFailures,
        reportedCount: 0,
        ctrPercent: params.spike.baselineRatePct,
        capturePercent: params.spike.failureRatePct,
        ctrThreshold: ch.spf_spike_threshold,
        captureThreshold: ch.dmarc_spike_threshold,
        summary: params.summary,
        alignmentSpike: params.spike,
      },
      Boolean(params.dryRun)
    );
    deliveries.push(result);
  }

  return deliveries;
}

export async function evaluateAndDispatchSmtpWebhooks(run: SmtpSimulationRunRow) {
  const db = getSmtpWebhookDb();
  const channels = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE enabled = 1')
    .all() as SmtpWebhookChannelRow[];

  if (channels.length === 0) return [];

  const recipients = Math.max(1, run.recipient_count);
  const ctrPercent = Math.round((run.clicked_count / recipients) * 1000) / 10;
  const capturePercent = Math.round((run.submitted_count / recipients) * 1000) / 10;
  const bypassed = !run.gateway_blocked && run.expected_action === 'ALLOW' && run.smtp_code < 500;

  const deliveries: Array<Awaited<ReturnType<typeof dispatchToChannel>>> = [];

  for (const ch of channels) {
    const scopedDepts = parseDepartmentsJson(ch.departments_json);
    if (scopedDepts.length > 0 && !scopedDepts.includes(run.department)) {
      continue;
    }

    let eventType: WebhookEventType | null = null;
    let severity: 'critical' | 'warning' | 'info' = 'warning';
    let summary = '';

    if (run.submitted_count > 0 && capturePercent >= ch.capture_threshold) {
      eventType = 'high_capture_rate';
      severity = 'critical';
      summary = `${run.department} recorded ${capturePercent.toFixed(1)}% simulated credential submissions (${run.submitted_count}/${recipients}), exceeding the ${ch.capture_threshold}% threshold in "${run.campaign_name}".`;
    } else if (run.clicked_count > 0 && ctrPercent >= ch.ctr_threshold) {
      eventType = 'high_click_through';
      severity = 'warning';
      summary = `${run.department} recorded ${ctrPercent.toFixed(1)}% click-through rate (${run.clicked_count}/${recipients}), exceeding the ${ch.ctr_threshold}% threshold in "${run.campaign_name}".`;
    } else if (ch.notify_on_bypass && bypassed) {
      eventType = 'gateway_bypass';
      severity = 'warning';
      summary = `Simulation "${run.template_name}" (${run.category}) was delivered to ${run.department} via ${run.host} (SMTP ${run.smtp_code}) without gateway blocking.`;
    }

    if (!eventType) continue;

    const result = await dispatchToChannel(
      ch,
      {
        eventType,
        severity,
        campaignName: run.campaign_name,
        templateName: run.template_name,
        category: run.category,
        department: run.department,
        host: run.host,
        smtpCode: run.smtp_code,
        recipientCount: recipients,
        clickedCount: run.clicked_count,
        submittedCount: run.submitted_count,
        reportedCount: run.reported_count,
        ctrPercent,
        capturePercent,
        ctrThreshold: ch.ctr_threshold,
        captureThreshold: ch.capture_threshold,
        summary,
      },
      false
    );
    deliveries.push(result);
  }

  return deliveries;
}

export async function dispatchPostureDriftWebhooks(params: {
  domain: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  previousScore: number;
  currentScore: number;
  scoreDelta: number;
  summary: string;
}) {
  const db = getSmtpWebhookDb();
  const channels = db
    .prepare('SELECT * FROM smtp_webhook_channels WHERE enabled = 1')
    .all() as SmtpWebhookChannelRow[];

  if (channels.length === 0) return [];

  const severity: 'critical' | 'warning' | 'info' =
    params.severity === 'Critical' ? 'critical' : params.severity === 'High' || params.severity === 'Medium' ? 'warning' : 'info';

  const deliveries: Array<Awaited<ReturnType<typeof dispatchToChannel>>> = [];

  for (const ch of channels) {
    const result = await dispatchToChannel(
      ch,
      {
        eventType: 'posture_drift',
        severity,
        campaignName: `Domain Posture Watchlist (${params.domain})`,
        templateName: `DNS Posture Drift (${params.previousScore} -> ${params.currentScore}/100)`,
        category: 'Email Authentication Posture',
        department: 'Email Security',
        host: params.domain,
        smtpCode: params.currentScore,
        recipientCount: 1,
        clickedCount: 0,
        submittedCount: 0,
        reportedCount: 0,
        ctrPercent: 0,
        capturePercent: Math.max(0, Math.abs(params.scoreDelta)),
        ctrThreshold: ch.ctr_threshold,
        captureThreshold: ch.capture_threshold,
        summary: params.summary,
      },
      false
    );
    deliveries.push(result);
  }

  return deliveries;
}
