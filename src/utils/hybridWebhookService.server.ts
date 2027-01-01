import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { hybridDb } from "./enterpriseHybridCore.server.ts";
import type { HybridJobRun, HybridJobType } from "./hybridSchedulerService.server.ts";

export type SchedulerWebhookProvider = "slack" | "teams";
export type SchedulerNotifyTrigger = "all" | "alerts_and_errors" | "errors_only";

export interface SchedulerWebhookChannel {
  id: string;
  name: string;
  provider: SchedulerWebhookProvider;
  webhookUrlMasked: string;
  tenantScope: string;
  notifyTrigger: SchedulerNotifyTrigger;
  jobTypes: HybridJobType[];
  includeSummary: boolean;
  mentionChannelOnAlert: boolean;
  enabled: boolean;
  lastDeliveredAt: string | null;
  lastDeliveryStatus: "idle" | "sent" | "failed" | "dry_run";
  createdAt: string;
  updatedAt: string;
}

export interface SchedulerWebhookDelivery {
  id: string;
  channelId: string;
  channelName: string;
  provider: SchedulerWebhookProvider;
  jobId: string;
  jobName: string;
  jobType: string;
  runStatus: "ok" | "alert" | "error" | "test";
  deliveryStatus: "sent" | "failed" | "dry_run";
  httpStatus: number | null;
  latencyMs: number;
  errorMessage: string | null;
  payloadPreview: string;
  deliveredAt: string;
}

const VALID_PROVIDERS: SchedulerWebhookProvider[] = ["slack", "teams"];
const VALID_TRIGGERS: SchedulerNotifyTrigger[] = ["all", "alerts_and_errors", "errors_only"];
const VALID_JOB_TYPES: HybridJobType[] = ["bas_drill", "stix_sync", "cmdb_sync", "posture_audit"];
const MAX_DELIVERIES = 120;

const JOB_TYPE_LABELS: Record<string, string> = {
  bas_drill: "BAS Purple-Team Drill",
  stix_sync: "STIX/TAXII Feed Sync",
  cmdb_sync: "CMDB Surface Sync",
  posture_audit: "CIS Posture Audit",
  test: "Webhook Connectivity Verification",
};

hybridDb.exec(`
  CREATE TABLE IF NOT EXISTS hybrid_webhook_channels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('slack', 'teams')),
    webhook_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL DEFAULT 'all',
    notify_trigger TEXT NOT NULL DEFAULT 'all' CHECK (notify_trigger IN ('all', 'alerts_and_errors', 'errors_only')),
    job_types_json TEXT NOT NULL DEFAULT '[]',
    include_summary INTEGER NOT NULL DEFAULT 1,
    mention_channel_on_alert INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_delivered_at TEXT,
    last_delivery_status TEXT NOT NULL DEFAULT 'idle' CHECK (last_delivery_status IN ('idle', 'sent', 'failed', 'dry_run')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS hybrid_webhook_deliveries (
    id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    job_id TEXT NOT NULL,
    job_name TEXT NOT NULL,
    job_type TEXT NOT NULL,
    run_status TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK (delivery_status IN ('sent', 'failed', 'dry_run')),
    http_status INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    payload_preview TEXT NOT NULL DEFAULT '',
    delivered_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_hybrid_wh_deliveries_time
    ON hybrid_webhook_deliveries(delivered_at DESC);
`);

function isPrivateIpAddress(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    if (clean === "::1" || clean === "::") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe80")) return true;
    if (clean.startsWith("::ffff:")) {
      return isPrivateIpAddress(clean.slice("::ffff:".length));
    }
    return false;
  }
  return false;
}

function isBlockedHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (
    h === "localhost" ||
    h === "0.0.0.0" ||
    h === "::1" ||
    h.endsWith(".local") ||
    h.endsWith(".localhost") ||
    h.endsWith(".internal") ||
    h === "metadata.google.internal"
  ) {
    return true;
  }
  return isPrivateIpAddress(h);
}

export function validateSchedulerWebhookUrl(
  rawUrl: string,
  provider: SchedulerWebhookProvider
): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    return {
      ok: false,
      error:
        provider === "slack"
          ? "Slack Incoming Webhook URL is required (https://hooks.slack.com/services/...)."
          : "Microsoft Teams Webhook / Workflow URL is required (https://...webhook.office.com/...).",
    };
  }
  if (trimmed.length > 2048) {
    return { ok: false, error: "Webhook URL exceeds maximum length." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Enter a valid HTTPS webhook URL." };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Webhook URL must use HTTPS for secure alert delivery." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Webhook URL must not contain embedded credentials." };
  }
  if (isBlockedHostname(parsed.hostname)) {
    return {
      ok: false,
      error: "Webhook URL cannot point to localhost, private network ranges, or internal metadata hosts.",
    };
  }

  return { ok: true, url: parsed.toString() };
}

async function verifyResolvedHostNotPrivate(rawUrl: string): Promise<{ ok: true } | { ok: false; error: string }> {
  try {
    const parsed = new URL(rawUrl);
    if (isBlockedHostname(parsed.hostname)) {
      return { ok: false, error: "Blocked private or internal webhook host." };
    }
    const records = await dns.lookup(parsed.hostname, { all: true });
    for (const rec of records) {
      if (isPrivateIpAddress(rec.address)) {
        return { ok: false, error: "Webhook hostname resolved to a private or loopback IP address." };
      }
    }
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: `DNS lookup failed for webhook host: ${err?.code || err?.message || "unknown error"}` };
  }
}

export function maskSchedulerWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const segments = u.pathname.split("/").filter(Boolean);
    if (segments.length === 0) return `${u.origin}/••••`;
    if (segments.length === 1) {
      const s = segments[0];
      return `${u.origin}/${s.length > 6 ? `${s.slice(0, 3)}••••${s.slice(-2)}` : "••••"}`;
    }
    const last = segments[segments.length - 1];
    const maskedLast = last.length > 6 ? `${last.slice(0, 3)}••••${last.slice(-3)}` : "••••";
    return `${u.origin}/${segments[0]}/…/${maskedLast}`;
  } catch {
    return "https://••••";
  }
}

function parseJobTypes(raw: string): HybridJobType[] {
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((t): t is HybridJobType => VALID_JOB_TYPES.includes(t));
  } catch {
    return [];
  }
}

function mapChannelRow(r: any): SchedulerWebhookChannel {
  return {
    id: r.id,
    name: r.name,
    provider: r.provider as SchedulerWebhookProvider,
    webhookUrlMasked: maskSchedulerWebhookUrl(r.webhook_url),
    tenantScope: r.tenant_scope || "all",
    notifyTrigger: (r.notify_trigger as SchedulerNotifyTrigger) || "all",
    jobTypes: parseJobTypes(r.job_types_json),
    includeSummary: Number(r.include_summary) === 1,
    mentionChannelOnAlert: Number(r.mention_channel_on_alert) === 1,
    enabled: Number(r.enabled) === 1,
    lastDeliveredAt: r.last_delivered_at || null,
    lastDeliveryStatus: r.last_delivery_status || "idle",
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function mapDeliveryRow(r: any): SchedulerWebhookDelivery {
  return {
    id: r.id,
    channelId: r.channel_id,
    channelName: r.channel_name,
    provider: r.provider as SchedulerWebhookProvider,
    jobId: r.job_id,
    jobName: r.job_name,
    jobType: r.job_type,
    runStatus: r.run_status,
    deliveryStatus: r.delivery_status,
    httpStatus: r.http_status !== null && r.http_status !== undefined ? Number(r.http_status) : null,
    latencyMs: Number(r.latency_ms || 0),
    errorMessage: r.error_message || null,
    payloadPreview: r.payload_preview || "",
    deliveredAt: r.delivered_at,
  };
}

export function listSchedulerWebhooks(tenantScope?: string) {
  const cleanTenant = tenantScope && tenantScope !== "all" ? tenantScope : undefined;
  const channels = (
    cleanTenant
      ? hybridDb
          .prepare(
            "SELECT * FROM hybrid_webhook_channels WHERE tenant_scope = 'all' OR tenant_scope = ? ORDER BY enabled DESC, created_at DESC"
          )
          .all(cleanTenant)
      : hybridDb
          .prepare("SELECT * FROM hybrid_webhook_channels ORDER BY enabled DESC, created_at DESC")
          .all()
  ).map(mapChannelRow);

  const deliveries = (
    hybridDb
      .prepare("SELECT * FROM hybrid_webhook_deliveries ORDER BY delivered_at DESC LIMIT 40")
      .all() as any[]
  ).map(mapDeliveryRow);

  return {
    channels,
    deliveries,
    summary: {
      totalChannels: channels.length,
      activeChannels: channels.filter((c) => c.enabled).length,
      slackCount: channels.filter((c) => c.provider === "slack" && c.enabled).length,
      teamsCount: channels.filter((c) => c.provider === "teams" && c.enabled).length,
    },
  };
}

export function createSchedulerWebhook(input: {
  name?: string;
  provider?: string;
  webhookUrl?: string;
  tenantScope?: string;
  notifyTrigger?: string;
  jobTypes?: string[];
  includeSummary?: boolean;
  mentionChannelOnAlert?: boolean;
  enabled?: boolean;
}) {
  const name = String(input.name || "").trim().slice(0, 80);
  if (!name) return { ok: false as const, error: "Channel name is required." };

  const provider: SchedulerWebhookProvider = VALID_PROVIDERS.includes(input.provider as SchedulerWebhookProvider)
    ? (input.provider as SchedulerWebhookProvider)
    : "slack";

  const validated = validateSchedulerWebhookUrl(String(input.webhookUrl || ""), provider);
  if (!validated.ok) return { ok: false as const, error: "error" in validated ? validated.error : "Invalid webhook URL." };

  const notifyTrigger: SchedulerNotifyTrigger = VALID_TRIGGERS.includes(input.notifyTrigger as SchedulerNotifyTrigger)
    ? (input.notifyTrigger as SchedulerNotifyTrigger)
    : "all";

  const tenantScope = String(input.tenantScope || "all").trim().slice(0, 48) || "all";
  const jobTypes = Array.isArray(input.jobTypes)
    ? input.jobTypes.filter((t): t is HybridJobType => VALID_JOB_TYPES.includes(t as HybridJobType))
    : [];
  const includeSummary = input.includeSummary !== false ? 1 : 0;
  const mentionChannelOnAlert = input.mentionChannelOnAlert === true ? 1 : 0;
  const enabled = input.enabled !== false ? 1 : 0;

  const id = `swh-${crypto.randomBytes(4).toString("hex")}`;
  const nowIso = new Date().toISOString();

  hybridDb
    .prepare(
      `INSERT INTO hybrid_webhook_channels (
        id, name, provider, webhook_url, tenant_scope, notify_trigger, job_types_json,
        include_summary, mention_channel_on_alert, enabled, last_delivered_at,
        last_delivery_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'idle', ?, ?)`
    )
    .run(
      id,
      name,
      provider,
      validated.url,
      tenantScope,
      notifyTrigger,
      JSON.stringify(jobTypes),
      includeSummary,
      mentionChannelOnAlert,
      enabled,
      nowIso,
      nowIso
    );

  return { ok: true as const, id, ...listSchedulerWebhooks() };
}

export function updateSchedulerWebhook(
  id: string,
  patch: {
    name?: string;
    provider?: string;
    webhookUrl?: string;
    tenantScope?: string;
    notifyTrigger?: string;
    jobTypes?: string[];
    includeSummary?: boolean;
    mentionChannelOnAlert?: boolean;
    enabled?: boolean;
  }
) {
  const existing = hybridDb.prepare("SELECT * FROM hybrid_webhook_channels WHERE id = ?").get(id) as any;
  if (!existing) return { ok: false as const, error: "Webhook channel not found." };

  const provider: SchedulerWebhookProvider =
    patch.provider && VALID_PROVIDERS.includes(patch.provider as SchedulerWebhookProvider)
      ? (patch.provider as SchedulerWebhookProvider)
      : (existing.provider as SchedulerWebhookProvider);

  let webhookUrl = String(existing.webhook_url);
  if (patch.webhookUrl !== undefined && String(patch.webhookUrl).trim() !== "") {
    const validated = validateSchedulerWebhookUrl(String(patch.webhookUrl), provider);
    if (!validated.ok) return { ok: false as const, error: "error" in validated ? validated.error : "Invalid webhook URL." };
    webhookUrl = "url" in validated ? validated.url : webhookUrl;
  }

  const name = patch.name !== undefined ? String(patch.name).trim().slice(0, 80) : String(existing.name);
  if (!name) return { ok: false as const, error: "Channel name cannot be empty." };

  const tenantScope =
    patch.tenantScope !== undefined
      ? String(patch.tenantScope).trim().slice(0, 48) || "all"
      : String(existing.tenant_scope || "all");

  const notifyTrigger: SchedulerNotifyTrigger =
    patch.notifyTrigger && VALID_TRIGGERS.includes(patch.notifyTrigger as SchedulerNotifyTrigger)
      ? (patch.notifyTrigger as SchedulerNotifyTrigger)
      : (existing.notify_trigger as SchedulerNotifyTrigger);

  const jobTypesJson =
    patch.jobTypes !== undefined
      ? JSON.stringify(
          Array.isArray(patch.jobTypes)
            ? patch.jobTypes.filter((t): t is HybridJobType => VALID_JOB_TYPES.includes(t as HybridJobType))
            : []
        )
      : String(existing.job_types_json || "[]");

  const includeSummary =
    patch.includeSummary !== undefined ? (patch.includeSummary ? 1 : 0) : Number(existing.include_summary);
  const mentionChannelOnAlert =
    patch.mentionChannelOnAlert !== undefined
      ? patch.mentionChannelOnAlert
        ? 1
        : 0
      : Number(existing.mention_channel_on_alert);
  const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : Number(existing.enabled);
  const updatedAt = new Date().toISOString();

  hybridDb
    .prepare(
      `UPDATE hybrid_webhook_channels
       SET name = ?, provider = ?, webhook_url = ?, tenant_scope = ?, notify_trigger = ?,
           job_types_json = ?, include_summary = ?, mention_channel_on_alert = ?,
           enabled = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(
      name,
      provider,
      webhookUrl,
      tenantScope,
      notifyTrigger,
      jobTypesJson,
      includeSummary,
      mentionChannelOnAlert,
      enabled,
      updatedAt,
      id
    );

  return { ok: true as const, ...listSchedulerWebhooks() };
}

export function deleteSchedulerWebhook(id: string): boolean {
  const res = hybridDb.prepare("DELETE FROM hybrid_webhook_channels WHERE id = ?").run(id);
  return res.changes > 0;
}

export function clearSchedulerWebhookDeliveries(): void {
  hybridDb.prepare("DELETE FROM hybrid_webhook_deliveries").run();
}

interface AlertPayloadInput {
  jobId: string;
  jobName: string;
  jobType: string;
  tenantId: string;
  targetHost: string;
  status: "ok" | "alert" | "error" | "test";
  summary: string;
  createdCaseNumber: string | null;
  executedBy: string;
  executedAt: string;
  includeSummary: boolean;
  mentionChannelOnAlert: boolean;
}

function buildSlackPayload(ctx: AlertPayloadInput) {
  const statusLabel =
    ctx.status === "ok"
      ? "PASSED"
      : ctx.status === "alert"
      ? "ALERT DETECTED"
      : ctx.status === "error"
      ? "SCAN ERROR"
      : "TEST NOTIFICATION";

  const color =
    ctx.status === "ok"
      ? "#10b981"
      : ctx.status === "alert"
      ? "#f59e0b"
      : ctx.status === "error"
      ? "#ef4444"
      : "#3b82f6";

  const mentionPrefix =
    ctx.mentionChannelOnAlert && (ctx.status === "alert" || ctx.status === "error") ? "<!channel> " : "";

  const headerText = `[${statusLabel}] ${ctx.jobName}`;
  const blocks: any[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: headerText.slice(0, 148),
        emoji: false,
      },
    },
    {
      type: "section",
      fields: [
        { type: "mrkdwn", text: `*Scan Type:*\n${JOB_TYPE_LABELS[ctx.jobType] || ctx.jobType}` },
        { type: "mrkdwn", text: `*Outcome:*\n${statusLabel}` },
        { type: "mrkdwn", text: `*Tenant Scope:*\n\`${ctx.tenantId}\`` },
        { type: "mrkdwn", text: `*Target Host:*\n\`${ctx.targetHost}\`` },
      ],
    },
  ];

  if (ctx.includeSummary && ctx.summary) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `${mentionPrefix}*Execution Summary:*\n${ctx.summary}`,
      },
    });
  }

  if (ctx.createdCaseNumber) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*SOC Escalation:* Automatically opened Case \`${ctx.createdCaseNumber}\``,
      },
    });
  }

  blocks.push({
    type: "context",
    elements: [
      {
        type: "mrkdwn",
        text: `Automated Job Scheduler · Triggered by \`${ctx.executedBy}\` · ${ctx.executedAt}`,
      },
    ],
  });

  return {
    text: `${mentionPrefix}${headerText} — ${ctx.summary}`,
    attachments: [{ color, blocks }],
  };
}

function buildTeamsAdaptiveCardPayload(ctx: AlertPayloadInput) {
  const statusLabel =
    ctx.status === "ok"
      ? "PASSED"
      : ctx.status === "alert"
      ? "ALERT DETECTED"
      : ctx.status === "error"
      ? "SCAN ERROR"
      : "TEST NOTIFICATION";

  const accentColor =
    ctx.status === "ok"
      ? "Good"
      : ctx.status === "alert"
      ? "Warning"
      : ctx.status === "error"
      ? "Attention"
      : "Accent";

  const facts: Array<{ title: string; value: string }> = [
    { title: "Scan Type", value: JOB_TYPE_LABELS[ctx.jobType] || ctx.jobType },
    { title: "Outcome", value: statusLabel },
    { title: "Tenant", value: ctx.tenantId },
    { title: "Target Host", value: ctx.targetHost },
    { title: "Executed By", value: ctx.executedBy },
    { title: "Timestamp", value: ctx.executedAt },
  ];

  if (ctx.createdCaseNumber) {
    facts.push({ title: "SOC Case Opened", value: ctx.createdCaseNumber });
  }

  const body: any[] = [
    {
      type: "TextBlock",
      size: "Medium",
      weight: "Bolder",
      color: accentColor,
      text: `[${statusLabel}] ${ctx.jobName}`,
      wrap: true,
    },
    {
      type: "FactSet",
      facts,
    },
  ];

  if (ctx.includeSummary && ctx.summary) {
    body.push({
      type: "TextBlock",
      text: ctx.summary,
      wrap: true,
      spacing: "Medium",
    });
  }

  return {
    type: "message",
    text: `[${statusLabel}] ${ctx.jobName} — ${ctx.summary}`,
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        contentUrl: null,
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body,
        },
      },
    ],
  };
}

function recordDelivery(entry: Omit<SchedulerWebhookDelivery, "id">): SchedulerWebhookDelivery {
  const id = `swhd-${crypto.randomBytes(5).toString("hex")}`;
  hybridDb
    .prepare(
      `INSERT INTO hybrid_webhook_deliveries (
        id, channel_id, channel_name, provider, job_id, job_name, job_type,
        run_status, delivery_status, http_status, latency_ms, error_message,
        payload_preview, delivered_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      entry.channelId,
      entry.channelName,
      entry.provider,
      entry.jobId,
      entry.jobName,
      entry.jobType,
      entry.runStatus,
      entry.deliveryStatus,
      entry.httpStatus,
      entry.latencyMs,
      entry.errorMessage,
      entry.payloadPreview.slice(0, 4000),
      entry.deliveredAt
    );

  hybridDb
    .prepare(
      `UPDATE hybrid_webhook_channels
       SET last_delivered_at = ?, last_delivery_status = ?
       WHERE id = ?`
    )
    .run(entry.deliveredAt, entry.deliveryStatus, entry.channelId);

  hybridDb
    .prepare(
      `DELETE FROM hybrid_webhook_deliveries
       WHERE id NOT IN (
         SELECT id FROM hybrid_webhook_deliveries ORDER BY delivered_at DESC LIMIT ?
       )`
    )
    .run(MAX_DELIVERIES);

  return { id, ...entry };
}

async function deliverToChannelRow(
  channelRow: any,
  ctx: AlertPayloadInput,
  dryRun = false
): Promise<SchedulerWebhookDelivery> {
  const provider = channelRow.provider as SchedulerWebhookProvider;
  const payload =
    provider === "slack" ? buildSlackPayload(ctx) : buildTeamsAdaptiveCardPayload(ctx);
  const payloadJson = JSON.stringify(payload, null, 2);
  const nowIso = new Date().toISOString();

  if (dryRun) {
    return recordDelivery({
      channelId: channelRow.id,
      channelName: channelRow.name,
      provider,
      jobId: ctx.jobId,
      jobName: ctx.jobName,
      jobType: ctx.jobType,
      runStatus: ctx.status,
      deliveryStatus: "dry_run",
      httpStatus: 200,
      latencyMs: 0,
      errorMessage: null,
      payloadPreview: payloadJson,
      deliveredAt: nowIso,
    });
  }

  const started = Date.now();
  const dnsGuard = await verifyResolvedHostNotPrivate(channelRow.webhook_url);
  if (!dnsGuard.ok) {
    return recordDelivery({
      channelId: channelRow.id,
      channelName: channelRow.name,
      provider,
      jobId: ctx.jobId,
      jobName: ctx.jobName,
      jobType: ctx.jobType,
      runStatus: ctx.status,
      deliveryStatus: "failed",
      httpStatus: null,
      latencyMs: Date.now() - started,
      errorMessage: "error" in dnsGuard ? dnsGuard.error : "Blocked webhook destination.",
      payloadPreview: payloadJson,
      deliveredAt: nowIso,
    });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(channelRow.webhook_url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "NetSec-Automated-Scheduler/1.0",
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: controller.signal,
    });
    const latencyMs = Date.now() - started;
    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      return recordDelivery({
        channelId: channelRow.id,
        channelName: channelRow.name,
        provider,
        jobId: ctx.jobId,
        jobName: ctx.jobName,
        jobType: ctx.jobType,
        runStatus: ctx.status,
        deliveryStatus: "failed",
        httpStatus: res.status,
        latencyMs,
        errorMessage: `HTTP ${res.status}${errBody ? `: ${errBody.slice(0, 140)}` : ""}`,
        payloadPreview: payloadJson,
        deliveredAt: nowIso,
      });
    }

    return recordDelivery({
      channelId: channelRow.id,
      channelName: channelRow.name,
      provider,
      jobId: ctx.jobId,
      jobName: ctx.jobName,
      jobType: ctx.jobType,
      runStatus: ctx.status,
      deliveryStatus: "sent",
      httpStatus: res.status,
      latencyMs,
      errorMessage: null,
      payloadPreview: payloadJson,
      deliveredAt: nowIso,
    });
  } catch (err: any) {
    return recordDelivery({
      channelId: channelRow.id,
      channelName: channelRow.name,
      provider,
      jobId: ctx.jobId,
      jobName: ctx.jobName,
      jobType: ctx.jobType,
      runStatus: ctx.status,
      deliveryStatus: "failed",
      httpStatus: null,
      latencyMs: Date.now() - started,
      errorMessage:
        err?.name === "AbortError"
          ? "Webhook request timed out after 8s."
          : err?.message || "Outbound webhook request failed.",
      payloadPreview: payloadJson,
      deliveredAt: nowIso,
    });
  } finally {
    clearTimeout(timeout);
  }
}

function shouldNotifyChannel(channelRow: any, run: HybridJobRun): boolean {
  if (Number(channelRow.enabled) !== 1) return false;
  const scope = String(channelRow.tenant_scope || "all");
  if (scope !== "all" && scope !== run.tenantId) return false;

  const trigger = String(channelRow.notify_trigger || "all") as SchedulerNotifyTrigger;
  if (trigger === "alerts_and_errors" && run.status === "ok") return false;
  if (trigger === "errors_only" && run.status !== "error") return false;

  const jobTypes = parseJobTypes(String(channelRow.job_types_json || "[]"));
  if (jobTypes.length > 0 && !jobTypes.includes(run.jobType)) return false;

  return true;
}

export async function dispatchSchedulerRunWebhooks(
  run: HybridJobRun,
  targetHost: string
): Promise<{ attempted: number; sent: number; failed: number; deliveries: SchedulerWebhookDelivery[] }> {
  const rows = hybridDb
    .prepare("SELECT * FROM hybrid_webhook_channels WHERE enabled = 1")
    .all() as any[];

  const matching = rows.filter((row) => shouldNotifyChannel(row, run));
  if (matching.length === 0) {
    return { attempted: 0, sent: 0, failed: 0, deliveries: [] };
  }

  const deliveries = await Promise.all(
    matching.map((row) =>
      deliverToChannelRow(
        row,
        {
          jobId: run.jobId,
          jobName: run.jobName,
          jobType: run.jobType,
          tenantId: run.tenantId,
          targetHost,
          status: run.status,
          summary: run.summary,
          createdCaseNumber: run.createdCaseNumber,
          executedBy: run.executedBy,
          executedAt: run.executedAt,
          includeSummary: Number(row.include_summary) === 1,
          mentionChannelOnAlert: Number(row.mention_channel_on_alert) === 1,
        },
        false
      )
    )
  );

  return {
    attempted: deliveries.length,
    sent: deliveries.filter((d) => d.deliveryStatus === "sent").length,
    failed: deliveries.filter((d) => d.deliveryStatus === "failed").length,
    deliveries,
  };
}

export async function testSchedulerWebhookChannel(
  id: string,
  options: { dryRun?: boolean; actor?: string } = {}
) {
  const row = hybridDb.prepare("SELECT * FROM hybrid_webhook_channels WHERE id = ?").get(id) as any;
  if (!row) return { ok: false as const, error: "Webhook channel not found." };

  const delivery = await deliverToChannelRow(
    row,
    {
      jobId: "test-connectivity",
      jobName: `Webhook Test — ${row.name}`,
      jobType: "test",
      tenantId: row.tenant_scope || "all",
      targetHost: "scheduler.corp.local",
      status: "test",
      summary:
        "Connectivity verification from Automated Job Scheduler. Real-time Slack and Microsoft Teams scan alerts are active.",
      createdCaseNumber: null,
      executedBy: options.actor || "analyst",
      executedAt: new Date().toISOString(),
      includeSummary: Number(row.include_summary) === 1,
      mentionChannelOnAlert: false,
    },
    Boolean(options.dryRun)
  );

  return {
    ok: true as const,
    delivery,
    ...listSchedulerWebhooks(),
  };
}
