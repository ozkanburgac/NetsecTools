import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import zlib from 'node:zlib';
import Database from 'better-sqlite3';
import geoip from 'geoip-lite';
import {
  recordAlignmentEvaluationAndCheckSpikes,
  type AlignmentSpikeAlertItem,
  type AlignmentTelemetryEventInput,
} from './smtpAlignmentSpikeService.server.ts';
import { createSocCase } from './socGovernanceService.server.ts';
import { ingestRawSyslog } from './syslogSiemService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type RufSourceType = 'manual_xml' | 'file_upload' | 'webhook_push' | 'auto_feed';
export type RufReportType = 'ruf_forensic' | 'dmarc_feedback';
export type RufDisposition = 'reject' | 'quarantine' | 'none';

export interface RufFeedRecord {
  id: string;
  name: string;
  url: string;
  hasAuthHeader: boolean;
  authHeaderPreview: string | null;
  pollIntervalMinutes: number;
  enabled: boolean;
  lastSyncedAt: number | null;
  lastStatus: 'idle' | 'ok' | 'error';
  lastError: string | null;
  lastIngestedCount: number;
  totalIngestedCount: number;
  createdAt: number;
  updatedAt: number;
}

export interface RufBatchRecord {
  id: string;
  feedId: string | null;
  feedName: string;
  sourceType: RufSourceType;
  orgName: string;
  reportId: string;
  policyDomain: string;
  recordCount: number;
  newRecordCount: number;
  duplicateCount: number;
  failureMessageCount: number;
  xmlBytes: number;
  createdAt: number;
}

export interface RufFailureRecord {
  id: string;
  batchId: string;
  fingerprint: string;
  reportType: RufReportType;
  reportId: string;
  orgName: string;
  policyDomain: string;
  policyP: string;
  sourceIp: string;
  msgCount: number;
  disposition: RufDisposition;
  dkimResult: string;
  spfResult: string;
  dmarcAligned: boolean;
  spfAligned: boolean;
  dkimAligned: boolean;
  headerFrom: string;
  envelopeFrom: string;
  dkimDomain: string;
  spfDomain: string;
  subject: string;
  messageId: string;
  failureReason: string;
  country: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  geoSource: 'geoip-lite' | 'unmapped';
  eventTimestamp: number;
  createdAt: number;
}

export interface OffendingIpCluster {
  ip: string;
  country: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  geoSource: 'geoip-lite' | 'unmapped';
  totalMessages: number;
  failureRecords: number;
  rejectCount: number;
  quarantineCount: number;
  noneCount: number;
  spfFailMessages: number;
  dkimFailMessages: number;
  dualFailMessages: number;
  dominantDisposition: RufDisposition;
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  targetedDomains: string[];
  reportingOrgs: string[];
  sampleReasons: string[];
  sampleSubjects: string[];
  firstSeenAt: number;
  lastSeenAt: number;
}

export interface CountryOffenderSummary {
  country: string;
  uniqueIps: number;
  totalMessages: number;
  rejectMessages: number;
  quarantineMessages: number;
  sharePct: number;
}

export interface DmarcRufOverview {
  stats: {
    totalFailureMessages: number;
    totalFailureRecords: number;
    uniqueOffendingIps: number;
    geolocatedIps: number;
    unmappedIps: number;
    uniqueCountries: number;
    uniqueTargetedDomains: number;
    rejectMessages: number;
    quarantineMessages: number;
    noneMessages: number;
    enforcementRatePct: number;
    dualAuthFailureRatePct: number;
    activeFeeds: number;
    totalFeeds: number;
    totalBatches: number;
  };
  availableDomains: string[];
  clusters: OffendingIpCluster[];
  countries: CountryOffenderSummary[];
  recentRecords: RufFailureRecord[];
  feeds: RufFeedRecord[];
  recentBatches: RufBatchRecord[];
  generatedAt: number;
}

export interface ParsedDmarcRecordCandidate {
  reportType: RufReportType;
  reportId: string;
  orgName: string;
  policyDomain: string;
  policyP: string;
  sourceIp: string;
  msgCount: number;
  disposition: RufDisposition;
  dkimResult: string;
  spfResult: string;
  dmarcAligned: boolean;
  spfAligned: boolean;
  dkimAligned: boolean;
  headerFrom: string;
  envelopeFrom: string;
  dkimDomain: string;
  spfDomain: string;
  subject: string;
  messageId: string;
  failureReason: string;
  eventTimestamp: number;
  isFailure: boolean;
}

export interface RufIngestResult {
  ok: boolean;
  batchId: string;
  parsedRecords: number;
  failureRecordsParsed: number;
  newFailureRecordsStored: number;
  duplicatesSkipped: number;
  failureMessageVolume: number;
  geolocatedIps: number;
  unmappedIps: number;
  triggeredSpikeAlerts: AlignmentSpikeAlertItem[];
  orgNames: string[];
  domains: string[];
  warnings: string[];
}

// ============================================================================
// SQLITE INITIALIZATION
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp_dmarc_ruf.db');

const MAX_XML_BYTES = 2 * 1024 * 1024; // 2 MB raw XML safety cap
const MAX_GUNZIP_BYTES = 4 * 1024 * 1024; // 4 MB decompressed safety cap

let dbInstance: InstanceType<typeof Database> | null = null;
let daemonTimer: ReturnType<typeof setInterval> | null = null;
let daemonRunning = false;

function getDb(): InstanceType<typeof Database> {
  if (dbInstance) return dbInstance;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_ruf_feeds (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      auth_header TEXT,
      poll_interval_minutes INTEGER NOT NULL DEFAULT 60,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_synced_at INTEGER,
      last_status TEXT NOT NULL DEFAULT 'idle',
      last_error TEXT,
      last_ingested_count INTEGER NOT NULL DEFAULT 0,
      total_ingested_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_ruf_batches (
      id TEXT PRIMARY KEY,
      feed_id TEXT,
      feed_name TEXT NOT NULL,
      source_type TEXT NOT NULL,
      org_name TEXT NOT NULL,
      report_id TEXT NOT NULL,
      policy_domain TEXT NOT NULL,
      record_count INTEGER NOT NULL DEFAULT 0,
      new_record_count INTEGER NOT NULL DEFAULT 0,
      duplicate_count INTEGER NOT NULL DEFAULT 0,
      failure_message_count INTEGER NOT NULL DEFAULT 0,
      xml_bytes INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS smtp_ruf_records (
      id TEXT PRIMARY KEY,
      batch_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL UNIQUE,
      report_type TEXT NOT NULL,
      report_id TEXT NOT NULL,
      org_name TEXT NOT NULL,
      policy_domain TEXT NOT NULL,
      policy_p TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      msg_count INTEGER NOT NULL DEFAULT 1,
      disposition TEXT NOT NULL,
      dkim_result TEXT NOT NULL,
      spf_result TEXT NOT NULL,
      dmarc_aligned INTEGER NOT NULL DEFAULT 0,
      spf_aligned INTEGER NOT NULL DEFAULT 0,
      dkim_aligned INTEGER NOT NULL DEFAULT 0,
      header_from TEXT NOT NULL,
      envelope_from TEXT NOT NULL,
      dkim_domain TEXT NOT NULL,
      spf_domain TEXT NOT NULL,
      subject TEXT NOT NULL,
      message_id TEXT NOT NULL,
      failure_reason TEXT NOT NULL,
      country TEXT NOT NULL,
      region TEXT NOT NULL,
      city TEXT NOT NULL,
      lat REAL,
      lon REAL,
      timezone TEXT NOT NULL,
      geo_source TEXT NOT NULL,
      event_timestamp INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_ruf_records_ip ON smtp_ruf_records(source_ip);
    CREATE INDEX IF NOT EXISTS idx_ruf_records_domain ON smtp_ruf_records(policy_domain);
    CREATE INDEX IF NOT EXISTS idx_ruf_records_ts ON smtp_ruf_records(event_timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_ruf_records_disp ON smtp_ruf_records(disposition);
    CREATE INDEX IF NOT EXISTS idx_ruf_batches_created ON smtp_ruf_batches(created_at DESC);
  `);

  dbInstance = db;
  return db;
}

// ============================================================================
// SAFE XML PARSER (XXE-IMMUNE, ZERO-DEPENDENCY, RFC 7489 + FORENSIC RUF)
// ============================================================================

function decodeXmlEntities(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number(dec);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    });
}

function sanitizeXmlInput(rawXml: string): { sanitized: string; warnings: string[] } {
  const warnings: string[] = [];
  let xml = rawXml.replace(/^\uFEFF/, '').trim();

  if (Buffer.byteLength(xml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`XML payload exceeds maximum allowed size of ${MAX_XML_BYTES / (1024 * 1024)} MB.`);
  }

  // Strip XML comments
  xml = xml.replace(/<!--[\s\S]*?-->/g, '');

  // Security: Strip DOCTYPE and ENTITY declarations to prevent XXE / entity expansion
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xml)) {
    warnings.push('Stripped XML DOCTYPE/ENTITY declarations for XXE protection.');
    xml = xml
      .replace(/<!\s*DOCTYPE[\s\S]*?(?:\[[\s\S]*?\])?\s*>/gi, '')
      .replace(/<!\s*ENTITY[\s\S]*?>/gi, '');
  }

  return { sanitized: xml, warnings };
}

function extractTagBlocks(xml: string, tagName: string): string[] {
  const pattern = new RegExp(
    `<(?:[a-zA-Z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[a-zA-Z0-9_-]+:)?${tagName}\\s*>`,
    'gi'
  );
  const blocks: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(xml)) !== null) {
    blocks.push(match[1]);
  }
  return blocks;
}

function extractFirstTagText(xml: string, tagNames: string[]): string {
  for (const tag of tagNames) {
    const pattern = new RegExp(
      `<(?:[a-zA-Z0-9_-]+:)?${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[a-zA-Z0-9_-]+:)?${tag}\\s*>`,
      'i'
    );
    const match = pattern.exec(xml);
    if (match && typeof match[1] === 'string') {
      const cleaned = decodeXmlEntities(match[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
      if (cleaned) return cleaned;
    }
  }
  return '';
}

function normalizeDisposition(raw: string): RufDisposition {
  const v = raw.trim().toLowerCase();
  if (v === 'reject' || v === 'blocked' || v === 'deny') return 'reject';
  if (v === 'quarantine' || v === 'spam' || v === 'junk') return 'quarantine';
  return 'none';
}

function normalizeAuthResult(raw: string, fallback = 'fail'): string {
  const v = raw.trim().toLowerCase();
  if (!v) return fallback;
  if (['pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror', 'policy'].includes(v)) {
    return v;
  }
  if (v.includes('pass')) return 'pass';
  if (v.includes('softfail')) return 'softfail';
  if (v.includes('fail')) return 'fail';
  return v.slice(0, 24);
}

function parseTimestampMs(raw: string, fallbackMs: number): number {
  const trimmed = raw.trim();
  if (!trimmed) return fallbackMs;
  if (/^\d{9,13}$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isFinite(n) && n > 0) {
      return n < 1e12 ? n * 1000 : n;
    }
  }
  const parsed = Date.parse(trimmed);
  if (Number.isFinite(parsed) && parsed > 0) return parsed;
  return fallbackMs;
}

function normalizeDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/^.*@/, '').replace(/[<>'"\s]/g, '');
  return cleaned.slice(0, 253);
}

function normalizeIp(raw: string): string {
  const trimmed = raw.trim().replace(/^\[|\]$/g, '');
  if (net.isIP(trimmed) !== 0) return trimmed;
  // Extract IPv4 if wrapped in prose
  const ipv4Match = trimmed.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  if (ipv4Match && net.isIP(ipv4Match[0]) === 4) return ipv4Match[0];
  return '';
}

export function decodeOptionalGzipXml(input: {
  xml?: string;
  base64Payload?: string;
  filename?: string;
}): string {
  if (typeof input.xml === 'string' && input.xml.trim().length > 0) {
    return input.xml;
  }
  if (typeof input.base64Payload === 'string' && input.base64Payload.trim().length > 0) {
    const b64 = input.base64Payload.includes(',')
      ? input.base64Payload.slice(input.base64Payload.indexOf(',') + 1)
      : input.base64Payload;
    const rawBuf = Buffer.from(b64.trim(), 'base64');
    if (rawBuf.length === 0) {
      throw new Error('Uploaded payload is empty.');
    }
    if (rawBuf.length > MAX_XML_BYTES) {
      throw new Error('Uploaded file exceeds 2 MB limit.');
    }

    const isGzipMagic = rawBuf.length >= 2 && rawBuf[0] === 0x1f && rawBuf[1] === 0x8b;
    const isGzipName = Boolean(input.filename && input.filename.toLowerCase().endsWith('.gz'));
    if (isGzipMagic || isGzipName) {
      const gunzipped = zlib.gunzipSync(rawBuf, { maxOutputLength: MAX_GUNZIP_BYTES });
      return gunzipped.toString('utf8');
    }
    return rawBuf.toString('utf8');
  }

  throw new Error('Provide either raw XML text or an uploaded .xml / .xml.gz file.');
}

export function parseDmarcRufXml(rawXml: string): {
  records: ParsedDmarcRecordCandidate[];
  warnings: string[];
} {
  const { sanitized, warnings } = sanitizeXmlInput(rawXml);
  if (!sanitized.includes('<')) {
    throw new Error('Input does not appear to be valid XML.');
  }

  const now = Date.now();
  const parsed: ParsedDmarcRecordCandidate[] = [];

  // 1) Parse standard RFC 7489 <feedback> blocks
  const feedbackBlocks = extractTagBlocks(sanitized, 'feedback');
  for (const fb of feedbackBlocks) {
    const metaBlock = extractTagBlocks(fb, 'report_metadata')[0] || fb;
    const policyBlock = extractTagBlocks(fb, 'policy_published')[0] || fb;

    const orgName = extractFirstTagText(metaBlock, ['org_name', 'organization', 'reporter']) || 'External Reporter';
    const reportId =
      extractFirstTagText(metaBlock, ['report_id', 'id']) ||
      `rpt-${crypto.createHash('sha1').update(fb.slice(0, 256)).digest('hex').slice(0, 10)}`;
    const dateRangeBlock = extractTagBlocks(metaBlock, 'date_range')[0] || metaBlock;
    const endTs = parseTimestampMs(
      extractFirstTagText(dateRangeBlock, ['end', 'arrival_date', 'begin']),
      now
    );

    const policyDomain = normalizeDomain(
      extractFirstTagText(policyBlock, ['domain', 'policy_domain'])
    );
    const policyP = extractFirstTagText(policyBlock, ['p', 'policy']) || 'none';

    const recordBlocks = extractTagBlocks(fb, 'record');
    for (const rec of recordBlocks) {
      const rowBlock = extractTagBlocks(rec, 'row')[0] || rec;
      const peBlock = extractTagBlocks(rowBlock, 'policy_evaluated')[0] || rowBlock;
      const idBlock = extractTagBlocks(rec, 'identifiers')[0] || rec;
      const authBlock = extractTagBlocks(rec, 'auth_results')[0] || rec;

      const sourceIp = normalizeIp(
        extractFirstTagText(rowBlock, ['source_ip', 'ip', 'sending_ip', 'client_ip'])
      );
      if (!sourceIp) {
        warnings.push('Skipped a <record> entry missing a valid IPv4/IPv6 <source_ip>.');
        continue;
      }

      const rawCount = Number(extractFirstTagText(rowBlock, ['count', 'message_count']) || '1');
      const msgCount = Number.isFinite(rawCount) && rawCount > 0 ? Math.min(Math.round(rawCount), 1_000_000) : 1;

      const disposition = normalizeDisposition(
        extractFirstTagText(peBlock, ['disposition', 'action']) || policyP
      );
      const peDkim = normalizeAuthResult(extractFirstTagText(peBlock, ['dkim']), '');
      const peSpf = normalizeAuthResult(extractFirstTagText(peBlock, ['spf']), '');

      const dkimBlocks = extractTagBlocks(authBlock, 'dkim');
      const spfBlocks = extractTagBlocks(authBlock, 'spf');
      const rawAuthDkimResult = dkimBlocks.length
        ? normalizeAuthResult(extractFirstTagText(dkimBlocks[0], ['result']), peDkim || 'none')
        : peDkim || 'none';
      const rawAuthSpfResult = spfBlocks.length
        ? normalizeAuthResult(extractFirstTagText(spfBlocks[0], ['result']), peSpf || 'none')
        : peSpf || 'none';

      const dkimDomain = normalizeDomain(
        dkimBlocks.length ? extractFirstTagText(dkimBlocks[0], ['domain']) : ''
      );
      const spfDomain = normalizeDomain(
        spfBlocks.length ? extractFirstTagText(spfBlocks[0], ['domain']) : ''
      );

      const headerFrom = normalizeDomain(
        extractFirstTagText(idBlock, ['header_from', 'from_domain', 'from']) || policyDomain
      );
      const envelopeFrom = normalizeDomain(
        extractFirstTagText(idBlock, ['envelope_from', 'mail_from']) || spfDomain || headerFrom
      );
      const effectivePolicyDomain = policyDomain || headerFrom || envelopeFrom || 'unknown.domain';

      const dkimAligned = peDkim ? peDkim === 'pass' : rawAuthDkimResult === 'pass';
      const spfAligned = peSpf ? peSpf === 'pass' : rawAuthSpfResult === 'pass';
      const dmarcAligned = dkimAligned || spfAligned;

      const reasonBlock = extractTagBlocks(peBlock, 'reason')[0] || rec;
      const reasonType = extractFirstTagText(reasonBlock, ['type', 'failure_type', 'failure_reason']);
      const reasonComment = extractFirstTagText(reasonBlock, ['comment', 'details']);
      const subject = extractFirstTagText(rec, ['subject', 'original_subject']);
      const messageId = extractFirstTagText(rec, ['message_id', 'original_message_id']);
      const recTs = parseTimestampMs(
        extractFirstTagText(rec, ['arrival_date', 'timestamp', 'date']),
        endTs
      );

      const derivedReason = [reasonType, reasonComment]
        .filter(Boolean)
        .join(': ') ||
        (!dkimAligned && !spfAligned
          ? 'Both DKIM and SPF failed DMARC alignment'
          : !dkimAligned
          ? `DKIM alignment failed (${rawAuthDkimResult})`
          : !spfAligned
          ? `SPF alignment failed (${rawAuthSpfResult})`
          : `Policy evaluated: ${disposition}`);

      const hasForensicDetails = Boolean(subject || messageId || extractFirstTagText(rec, ['failure_type', 'arrival_date']));
      const isFailure =
        !dmarcAligned ||
        !spfAligned ||
        !dkimAligned ||
        disposition === 'reject' ||
        disposition === 'quarantine' ||
        rawAuthSpfResult === 'fail' ||
        rawAuthSpfResult === 'softfail' ||
        rawAuthDkimResult === 'fail';

      parsed.push({
        reportType: hasForensicDetails ? 'ruf_forensic' : 'dmarc_feedback',
        reportId,
        orgName,
        policyDomain: effectivePolicyDomain,
        policyP,
        sourceIp,
        msgCount,
        disposition,
        dkimResult: rawAuthDkimResult || (dkimAligned ? 'pass' : 'fail'),
        spfResult: rawAuthSpfResult || (spfAligned ? 'pass' : 'fail'),
        dmarcAligned,
        spfAligned,
        dkimAligned,
        headerFrom: headerFrom || effectivePolicyDomain,
        envelopeFrom: envelopeFrom || effectivePolicyDomain,
        dkimDomain,
        spfDomain,
        subject: subject.slice(0, 200),
        messageId: messageId.slice(0, 180),
        failureReason: derivedReason.slice(0, 260),
        eventTimestamp: recTs,
        isFailure,
      });
    }
  }

  // 2) Also parse standalone forensic RUF / AFRF XML elements if present
  const forensicBlocks = [
    ...extractTagBlocks(sanitized, 'forensic_report'),
    ...extractTagBlocks(sanitized, 'failure_report'),
    ...extractTagBlocks(sanitized, 'ruf_report'),
    ...extractTagBlocks(sanitized, 'failure'),
  ];

  const rootOrg = extractFirstTagText(sanitized, ['org_name', 'reporter', 'reporting_mta']) || 'Forensic RUF Feed';
  const rootReportId = extractFirstTagText(sanitized, ['report_id', 'feed_id']) || `ruf-${Date.now().toString(36)}`;
  const rootDomain = normalizeDomain(extractFirstTagText(sanitized, ['policy_domain', 'domain']));

  for (const block of forensicBlocks) {
    const sourceIp = normalizeIp(
      extractFirstTagText(block, ['source_ip', 'source-ip', 'ip', 'sending_ip', 'client_ip'])
    );
    if (!sourceIp) continue;

    const headerFrom = normalizeDomain(
      extractFirstTagText(block, ['header_from', 'header-from', 'from_domain', 'domain', 'from']) || rootDomain
    );
    const envelopeFrom = normalizeDomain(
      extractFirstTagText(block, ['envelope_from', 'envelope-from', 'mail_from', 'spf_domain']) || headerFrom
    );
    const policyDomain = normalizeDomain(
      extractFirstTagText(block, ['policy_domain']) || headerFrom || rootDomain || 'unknown.domain'
    );

    const dkimResult = normalizeAuthResult(
      extractFirstTagText(block, ['dkim_result', 'dkim', 'dkim-result']),
      'fail'
    );
    const spfResult = normalizeAuthResult(
      extractFirstTagText(block, ['spf_result', 'spf', 'spf-result']),
      'fail'
    );
    const dmarcResultRaw = extractFirstTagText(block, ['dmarc_result', 'dmarc', 'dmarc-result']).toLowerCase();
    const dkimAligned = dkimResult === 'pass';
    const spfAligned = spfResult === 'pass';
    const dmarcAligned = dmarcResultRaw ? dmarcResultRaw === 'pass' : dkimAligned || spfAligned;

    const disposition = normalizeDisposition(
      extractFirstTagText(block, ['disposition', 'action', 'policy_applied']) || (dmarcAligned ? 'none' : 'reject')
    );
    const rawCount = Number(extractFirstTagText(block, ['count', 'message_count']) || '1');
    const msgCount = Number.isFinite(rawCount) && rawCount > 0 ? Math.min(Math.round(rawCount), 1_000_000) : 1;

    const subject = extractFirstTagText(block, ['subject', 'original_subject']);
    const messageId = extractFirstTagText(block, ['message_id', 'original_message_id', 'msg_id']);
    const failureReason =
      extractFirstTagText(block, ['failure_reason', 'failure_type', 'reason', 'auth_failure', 'details']) ||
      (!dkimAligned && !spfAligned
        ? 'Forensic DMARC failure (SPF + DKIM unaligned)'
        : !spfAligned
        ? `Forensic SPF failure (${spfResult})`
        : `Forensic DKIM failure (${dkimResult})`);
    const orgName = extractFirstTagText(block, ['org_name', 'reporter', 'reporting_mta']) || rootOrg;
    const reportId = extractFirstTagText(block, ['report_id', 'id']) || rootReportId;
    const eventTs = parseTimestampMs(
      extractFirstTagText(block, ['arrival_date', 'arrival-date', 'timestamp', 'date']),
      now
    );

    parsed.push({
      reportType: 'ruf_forensic',
      reportId,
      orgName,
      policyDomain,
      policyP: extractFirstTagText(block, ['policy_p', 'p']) || disposition,
      sourceIp,
      msgCount,
      disposition,
      dkimResult,
      spfResult,
      dmarcAligned,
      spfAligned,
      dkimAligned,
      headerFrom: headerFrom || policyDomain,
      envelopeFrom: envelopeFrom || policyDomain,
      dkimDomain: normalizeDomain(extractFirstTagText(block, ['dkim_domain'])),
      spfDomain: normalizeDomain(extractFirstTagText(block, ['spf_domain']) || envelopeFrom),
      subject: subject.slice(0, 200),
      messageId: messageId.slice(0, 180),
      failureReason: failureReason.slice(0, 260),
      eventTimestamp: eventTs,
      isFailure: true,
    });
  }

  if (parsed.length === 0) {
    throw new Error(
      'No DMARC <feedback>/<record> or forensic <forensic_report>/<failure> entries with valid source IPs were found in the XML.'
    );
  }

  return { records: parsed, warnings };
}

// ============================================================================
// REAL IP GEOLOCATION ENRICHMENT (geoip-lite)
// ============================================================================

function lookupIpGeo(ip: string): {
  country: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  geoSource: 'geoip-lite' | 'unmapped';
} {
  try {
    const result = geoip.lookup(ip);
    if (result && Array.isArray(result.ll) && result.ll.length === 2) {
      const [lat, lon] = result.ll;
      if (Number.isFinite(lat) && Number.isFinite(lon)) {
        return {
          country: result.country || 'UNKNOWN',
          region: result.region || '',
          city: result.city || '',
          lat,
          lon,
          timezone: result.timezone || '',
          geoSource: 'geoip-lite',
        };
      }
    }
  } catch {
    // Fall through to unmapped
  }

  return {
    country: 'UNMAPPED',
    region: '',
    city: '',
    lat: null,
    lon: null,
    timezone: '',
    geoSource: 'unmapped',
  };
}

// ============================================================================
// INGESTION ENGINE (PERSIST + DEDUP + SPIKE WEBHOOK FORWARDING)
// ============================================================================

export async function ingestDmarcRufXml(input: {
  xml?: string;
  base64Payload?: string;
  filename?: string;
  feedId?: string | null;
  feedName?: string;
  sourceType?: RufSourceType;
  triggerSpikeEvaluation?: boolean;
}): Promise<RufIngestResult> {
  const db = getDb();
  const xmlText = decodeOptionalGzipXml({
    xml: input.xml,
    base64Payload: input.base64Payload,
    filename: input.filename,
  });
  const xmlBytes = Buffer.byteLength(xmlText, 'utf8');
  const { records, warnings } = parseDmarcRufXml(xmlText);

  const now = Date.now();
  const batchId = `ruf_batch_${crypto.randomBytes(6).toString('hex')}`;
  const sourceType: RufSourceType = input.sourceType || 'manual_xml';
  const feedName = (input.feedName || input.filename || 'Manual XML Upload').trim().slice(0, 120);

  const insertRecordStmt = db.prepare(`
    INSERT OR IGNORE INTO smtp_ruf_records (
      id, batch_id, fingerprint, report_type, report_id, org_name,
      policy_domain, policy_p, source_ip, msg_count, disposition,
      dkim_result, spf_result, dmarc_aligned, spf_aligned, dkim_aligned,
      header_from, envelope_from, dkim_domain, spf_domain,
      subject, message_id, failure_reason,
      country, region, city, lat, lon, timezone, geo_source,
      event_timestamp, created_at
    ) VALUES (
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?
    )
  `);

  const failureCandidates = records.filter((r) => r.isFailure);
  const orgNamesSet = new Set<string>();
  const domainsSet = new Set<string>();
  const geolocatedIpSet = new Set<string>();
  const unmappedIpSet = new Set<string>();

  let newFailureRecordsStored = 0;
  let duplicatesSkipped = 0;
  let failureMessageVolume = 0;

  const alignmentEvents: AlignmentTelemetryEventInput[] = [];

  const runTx = db.transaction(() => {
    for (const rec of records) {
      orgNamesSet.add(rec.orgName);
      domainsSet.add(rec.policyDomain);

      // Push up to 150 telemetry samples to the DMARC/SPF alignment spike engine
      if (alignmentEvents.length < 150) {
        alignmentEvents.push({
          domain: rec.policyDomain,
          source: 'dmarc_aggregate_ingest',
          headerFrom: rec.headerFrom,
          envelopeFrom: rec.envelopeFrom,
          sendingIp: rec.sourceIp,
          spfResult: rec.spfResult,
          spfAligned: rec.spfAligned,
          dkimAligned: rec.dkimAligned,
          dmarcAligned: rec.dmarcAligned,
          dmarcDisposition: rec.disposition,
          failureReason: rec.failureReason,
          createdAt: now,
        });
      }

      if (!rec.isFailure) continue;

      const geo = lookupIpGeo(rec.sourceIp);
      if (geo.geoSource === 'geoip-lite') {
        geolocatedIpSet.add(rec.sourceIp);
      } else {
        unmappedIpSet.add(rec.sourceIp);
      }

      const fingerprint = crypto
        .createHash('sha256')
        .update(
          [
            rec.reportId,
            rec.orgName,
            rec.policyDomain,
            rec.sourceIp,
            rec.headerFrom,
            rec.envelopeFrom,
            rec.disposition,
            rec.dkimResult,
            rec.spfResult,
            rec.msgCount,
            rec.messageId,
            rec.subject,
            Math.floor(rec.eventTimestamp / 60000),
          ].join('|')
        )
        .digest('hex');

      const recordId = `ruf_${crypto.randomBytes(6).toString('hex')}`;
      const info = insertRecordStmt.run(
        recordId,
        batchId,
        fingerprint,
        rec.reportType,
        rec.reportId,
        rec.orgName,
        rec.policyDomain,
        rec.policyP,
        rec.sourceIp,
        rec.msgCount,
        rec.disposition,
        rec.dkimResult,
        rec.spfResult,
        rec.dmarcAligned ? 1 : 0,
        rec.spfAligned ? 1 : 0,
        rec.dkimAligned ? 1 : 0,
        rec.headerFrom,
        rec.envelopeFrom,
        rec.dkimDomain,
        rec.spfDomain,
        rec.subject,
        rec.messageId,
        rec.failureReason,
        geo.country,
        geo.region,
        geo.city,
        geo.lat,
        geo.lon,
        geo.timezone,
        geo.geoSource,
        rec.eventTimestamp,
        now
      );

      if (info.changes > 0) {
        newFailureRecordsStored += 1;
        failureMessageVolume += rec.msgCount;
      } else {
        duplicatesSkipped += 1;
      }
    }

    const firstOrg = Array.from(orgNamesSet)[0] || 'External Reporter';
    const firstDomain = Array.from(domainsSet)[0] || 'unknown.domain';
    const firstReportId = records[0]?.reportId || batchId;

    db.prepare(`
      INSERT INTO smtp_ruf_batches (
        id, feed_id, feed_name, source_type, org_name, report_id, policy_domain,
        record_count, new_record_count, duplicate_count, failure_message_count,
        xml_bytes, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      batchId,
      input.feedId || null,
      feedName,
      sourceType,
      firstOrg,
      firstReportId,
      firstDomain,
      records.length,
      newFailureRecordsStored,
      duplicatesSkipped,
      failureMessageVolume,
      xmlBytes,
      now
    );
  });

  runTx();

  // Forward parsed alignment telemetry to the DMARC/SPF alignment spike webhook engine
  let triggeredSpikeAlerts: AlignmentSpikeAlertItem[] = [];
  if (input.triggerSpikeEvaluation !== false && alignmentEvents.length > 0 && newFailureRecordsStored > 0) {
    try {
      const spikeOutcome = await recordAlignmentEvaluationAndCheckSpikes(alignmentEvents);
      triggeredSpikeAlerts = spikeOutcome.triggeredAlerts;
    } catch (err: any) {
      warnings.push(`Alignment spike evaluation warning: ${err?.message || String(err)}`);
    }
  }

  return {
    ok: true,
    batchId,
    parsedRecords: records.length,
    failureRecordsParsed: failureCandidates.length,
    newFailureRecordsStored,
    duplicatesSkipped,
    failureMessageVolume,
    geolocatedIps: geolocatedIpSet.size,
    unmappedIps: unmappedIpSet.size,
    triggeredSpikeAlerts,
    orgNames: Array.from(orgNamesSet),
    domains: Array.from(domainsSet),
    warnings,
  };
}

// ============================================================================
// SSRF-SAFE AUTOMATED RUF FEED MANAGEMENT & POLLING
// ============================================================================

function isPrivateOrBlockedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true; // Cloud metadata / link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
    if (lower.startsWith('fe80:')) return true; // Link-local
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrBlockedIp(lower.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

async function validateRufFeedUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid feed URL format.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Automated RUF feed URLs must use HTTPS.');
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Local or internal hostnames are blocked for SSRF protection.');
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateOrBlockedIp(host)) {
      throw new Error('Private or link-local IP addresses are blocked for SSRF protection.');
    }
    return parsed;
  }

  const resolved = await dns.lookup(host, { all: true });
  if (!resolved.length) {
    throw new Error(`Unable to resolve DNS for feed host "${host}".`);
  }
  for (const addr of resolved) {
    if (isPrivateOrBlockedIp(addr.address)) {
      throw new Error(`Feed host "${host}" resolves to a private/blocked IP (${addr.address}).`);
    }
  }

  return parsed;
}

function maskAuthHeader(value: string | null | undefined): string | null {
  if (!value || !value.trim()) return null;
  const trimmed = value.trim();
  if (trimmed.length <= 10) return '••••••••';
  return `${trimmed.slice(0, 6)}••••${trimmed.slice(-4)}`;
}

function mapFeedRow(row: any): RufFeedRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    url: String(row.url),
    hasAuthHeader: Boolean(row.auth_header && String(row.auth_header).trim().length > 0),
    authHeaderPreview: maskAuthHeader(row.auth_header),
    pollIntervalMinutes: Number(row.poll_interval_minutes || 60),
    enabled: Boolean(row.enabled),
    lastSyncedAt: row.last_synced_at != null ? Number(row.last_synced_at) : null,
    lastStatus: (row.last_status || 'idle') as 'idle' | 'ok' | 'error',
    lastError: row.last_error ? String(row.last_error) : null,
    lastIngestedCount: Number(row.last_ingested_count || 0),
    totalIngestedCount: Number(row.total_ingested_count || 0),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

export function listRufFeeds(): RufFeedRecord[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM smtp_ruf_feeds ORDER BY created_at DESC').all();
  return rows.map(mapFeedRow);
}

export async function createRufFeed(input: {
  name: string;
  url: string;
  authHeader?: string;
  pollIntervalMinutes?: number;
  enabled?: boolean;
}): Promise<RufFeedRecord> {
  const db = getDb();
  const name = String(input.name || '').trim().slice(0, 120);
  if (!name) throw new Error('Feed name is required.');

  const validatedUrl = await validateRufFeedUrl(String(input.url || ''));
  const pollMinutes = Math.min(Math.max(Math.round(Number(input.pollIntervalMinutes) || 60), 5), 1440);
  const enabled = input.enabled !== false ? 1 : 0;
  const authHeader = typeof input.authHeader === 'string' && input.authHeader.trim() ? input.authHeader.trim().slice(0, 512) : null;

  const id = `ruf_feed_${crypto.randomBytes(6).toString('hex')}`;
  const now = Date.now();

  db.prepare(`
    INSERT INTO smtp_ruf_feeds (
      id, name, url, auth_header, poll_interval_minutes, enabled,
      last_status, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'idle', ?, ?)
  `).run(id, name, validatedUrl.toString(), authHeader, pollMinutes, enabled, now, now);

  const row = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(id);
  return mapFeedRow(row);
}

export async function updateRufFeed(
  id: string,
  patch: {
    name?: string;
    url?: string;
    authHeader?: string | null;
    pollIntervalMinutes?: number;
    enabled?: boolean;
  }
): Promise<RufFeedRecord> {
  const db = getDb();
  const existing: any = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(id);
  if (!existing) throw new Error('RUF feed not found.');

  const nextName =
    patch.name !== undefined ? String(patch.name).trim().slice(0, 120) : String(existing.name);
  if (!nextName) throw new Error('Feed name cannot be empty.');

  const nextUrl =
    patch.url !== undefined ? (await validateRufFeedUrl(String(patch.url))).toString() : String(existing.url);
  const nextPoll =
    patch.pollIntervalMinutes !== undefined
      ? Math.min(Math.max(Math.round(Number(patch.pollIntervalMinutes) || 60), 5), 1440)
      : Number(existing.poll_interval_minutes);
  const nextEnabled =
    patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : Number(existing.enabled);
  const nextAuth =
    patch.authHeader === undefined
      ? existing.auth_header
      : patch.authHeader && patch.authHeader.trim()
      ? patch.authHeader.trim().slice(0, 512)
      : null;

  db.prepare(`
    UPDATE smtp_ruf_feeds
    SET name = ?, url = ?, auth_header = ?, poll_interval_minutes = ?, enabled = ?, updated_at = ?
    WHERE id = ?
  `).run(nextName, nextUrl, nextAuth, nextPoll, nextEnabled, Date.now(), id);

  const row = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(id);
  return mapFeedRow(row);
}

export function deleteRufFeed(id: string): { deleted: boolean } {
  const db = getDb();
  const info = db.prepare('DELETE FROM smtp_ruf_feeds WHERE id = ?').run(id);
  return { deleted: info.changes > 0 };
}

export async function syncRufFeed(feedId: string): Promise<{
  feed: RufFeedRecord;
  ingestResult?: RufIngestResult;
  error?: string;
}> {
  const db = getDb();
  const row: any = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(feedId);
  if (!row) throw new Error('RUF feed not found.');

  const now = Date.now();
  try {
    const validatedUrl = await validateRufFeedUrl(String(row.url));
    const headers: Record<string, string> = {
      Accept: 'application/xml, text/xml, application/gzip;q=0.8, */*;q=0.5',
      'User-Agent': 'NetSec-DMARC-RUF-Aggregator/1.0',
    };
    if (row.auth_header && String(row.auth_header).trim()) {
      const rawAuth = String(row.auth_header).trim();
      if (rawAuth.includes(':')) {
        const idx = rawAuth.indexOf(':');
        const k = rawAuth.slice(0, idx).trim();
        const v = rawAuth.slice(idx + 1).trim();
        if (k && v) headers[k] = v;
      } else {
        headers.Authorization = rawAuth.toLowerCase().startsWith('bearer ') ? rawAuth : `Bearer ${rawAuth}`;
      }
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    let response: Response;
    try {
      response = await fetch(validatedUrl.toString(), {
        method: 'GET',
        headers,
        redirect: 'error',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }

    if (!response.ok) {
      throw new Error(`Feed HTTP ${response.status} ${response.statusText}`);
    }

    const arrayBuf = await response.arrayBuffer();
    if (arrayBuf.byteLength > MAX_XML_BYTES) {
      throw new Error('Remote feed XML exceeds 2 MB safety limit.');
    }

    const buf = Buffer.from(arrayBuf);
    const isGzip =
      (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) ||
      validatedUrl.pathname.toLowerCase().endsWith('.gz');
    const xmlText = isGzip
      ? zlib.gunzipSync(buf, { maxOutputLength: MAX_GUNZIP_BYTES }).toString('utf8')
      : buf.toString('utf8');

    const ingestResult = await ingestDmarcRufXml({
      xml: xmlText,
      feedId: String(row.id),
      feedName: String(row.name),
      sourceType: 'auto_feed',
    });

    db.prepare(`
      UPDATE smtp_ruf_feeds
      SET last_synced_at = ?, last_status = 'ok', last_error = NULL,
          last_ingested_count = ?, total_ingested_count = total_ingested_count + ?, updated_at = ?
      WHERE id = ?
    `).run(now, ingestResult.newFailureRecordsStored, ingestResult.newFailureRecordsStored, now, feedId);

    const updated = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(feedId);
    return { feed: mapFeedRow(updated), ingestResult };
  } catch (err: any) {
    const message = err?.name === 'AbortError' ? 'Feed request timed out (12s).' : err?.message || String(err);
    db.prepare(`
      UPDATE smtp_ruf_feeds
      SET last_synced_at = ?, last_status = 'error', last_error = ?, updated_at = ?
      WHERE id = ?
    `).run(now, message.slice(0, 400), now, feedId);
    const updated = db.prepare('SELECT * FROM smtp_ruf_feeds WHERE id = ?').get(feedId);
    return { feed: mapFeedRow(updated), error: message };
  }
}

export async function syncAllEnabledRufFeeds(): Promise<{
  synced: number;
  failed: number;
  newRecords: number;
  results: Array<{ feedId: string; feedName: string; ok: boolean; newRecords: number; error?: string }>;
}> {
  const feeds = listRufFeeds().filter((f) => f.enabled);
  const results: Array<{ feedId: string; feedName: string; ok: boolean; newRecords: number; error?: string }> = [];
  let synced = 0;
  let failed = 0;
  let newRecords = 0;

  for (const feed of feeds) {
    const outcome = await syncRufFeed(feed.id);
    if (outcome.error) {
      failed += 1;
      results.push({ feedId: feed.id, feedName: feed.name, ok: false, newRecords: 0, error: outcome.error });
    } else {
      synced += 1;
      const added = outcome.ingestResult?.newFailureRecordsStored || 0;
      newRecords += added;
      results.push({ feedId: feed.id, feedName: feed.name, ok: true, newRecords: added });
    }
  }

  return { synced, failed, newRecords, results };
}

export function startDmarcRufFeedDaemon(): void {
  if (daemonTimer) return;
  daemonTimer = setInterval(async () => {
    if (daemonRunning) return;
    daemonRunning = true;
    try {
      const now = Date.now();
      const dueFeeds = listRufFeeds().filter((f) => {
        if (!f.enabled) return false;
        if (!f.lastSyncedAt) return true;
        return now - f.lastSyncedAt >= f.pollIntervalMinutes * 60_000;
      });
      for (const feed of dueFeeds) {
        await syncRufFeed(feed.id);
      }
    } catch (err) {
      console.error('[DMARC RUF Daemon] Poll cycle error:', err);
    } finally {
      daemonRunning = false;
    }
  }, 60_000);

  if (typeof daemonTimer.unref === 'function') {
    daemonTimer.unref();
  }
}

// ============================================================================
// GEO-MAP AGGREGATION & OVERVIEW QUERY
// ============================================================================

function mapRecordRow(row: any): RufFailureRecord {
  return {
    id: String(row.id),
    batchId: String(row.batch_id),
    fingerprint: String(row.fingerprint),
    reportType: (row.report_type || 'dmarc_feedback') as RufReportType,
    reportId: String(row.report_id),
    orgName: String(row.org_name),
    policyDomain: String(row.policy_domain),
    policyP: String(row.policy_p),
    sourceIp: String(row.source_ip),
    msgCount: Number(row.msg_count || 1),
    disposition: normalizeDisposition(String(row.disposition || 'none')),
    dkimResult: String(row.dkim_result || 'fail'),
    spfResult: String(row.spf_result || 'fail'),
    dmarcAligned: Boolean(row.dmarc_aligned),
    spfAligned: Boolean(row.spf_aligned),
    dkimAligned: Boolean(row.dkim_aligned),
    headerFrom: String(row.header_from || ''),
    envelopeFrom: String(row.envelope_from || ''),
    dkimDomain: String(row.dkim_domain || ''),
    spfDomain: String(row.spf_domain || ''),
    subject: String(row.subject || ''),
    messageId: String(row.message_id || ''),
    failureReason: String(row.failure_reason || ''),
    country: String(row.country || 'UNMAPPED'),
    region: String(row.region || ''),
    city: String(row.city || ''),
    lat: row.lat != null ? Number(row.lat) : null,
    lon: row.lon != null ? Number(row.lon) : null,
    timezone: String(row.timezone || ''),
    geoSource: row.geo_source === 'geoip-lite' ? 'geoip-lite' : 'unmapped',
    eventTimestamp: Number(row.event_timestamp || row.created_at),
    createdAt: Number(row.created_at),
  };
}

function mapBatchRow(row: any): RufBatchRecord {
  return {
    id: String(row.id),
    feedId: row.feed_id ? String(row.feed_id) : null,
    feedName: String(row.feed_name),
    sourceType: (row.source_type || 'manual_xml') as RufSourceType,
    orgName: String(row.org_name),
    reportId: String(row.report_id),
    policyDomain: String(row.policy_domain),
    recordCount: Number(row.record_count || 0),
    newRecordCount: Number(row.new_record_count || 0),
    duplicateCount: Number(row.duplicate_count || 0),
    failureMessageCount: Number(row.failure_message_count || 0),
    xmlBytes: Number(row.xml_bytes || 0),
    createdAt: Number(row.created_at),
  };
}

export function getDmarcRufOverview(filters?: {
  domain?: string;
  disposition?: string;
  authFailure?: string;
  search?: string;
  hours?: number;
}): DmarcRufOverview {
  const db = getDb();

  const whereClauses: string[] = [];
  const params: any[] = [];

  if (filters?.domain && filters.domain !== 'all') {
    whereClauses.push('policy_domain = ?');
    params.push(filters.domain.trim().toLowerCase());
  }

  if (filters?.disposition && ['reject', 'quarantine', 'none'].includes(filters.disposition)) {
    whereClauses.push('disposition = ?');
    params.push(filters.disposition);
  }

  if (filters?.authFailure === 'dmarc_fail') {
    whereClauses.push('dmarc_aligned = 0');
  } else if (filters?.authFailure === 'spf_fail') {
    whereClauses.push('spf_aligned = 0');
  } else if (filters?.authFailure === 'dkim_fail') {
    whereClauses.push('dkim_aligned = 0');
  } else if (filters?.authFailure === 'dual_fail') {
    whereClauses.push('spf_aligned = 0 AND dkim_aligned = 0');
  }

  if (filters?.hours && Number.isFinite(filters.hours) && filters.hours > 0) {
    whereClauses.push('event_timestamp >= ?');
    params.push(Date.now() - filters.hours * 3600_000);
  }

  if (filters?.search && filters.search.trim()) {
    const q = `%${filters.search.trim().toLowerCase()}%`;
    whereClauses.push(
      '(LOWER(source_ip) LIKE ? OR LOWER(policy_domain) LIKE ? OR LOWER(header_from) LIKE ? OR LOWER(country) LIKE ? OR LOWER(city) LIKE ? OR LOWER(subject) LIKE ? OR LOWER(failure_reason) LIKE ?)'
    );
    params.push(q, q, q, q, q, q, q);
  }

  const whereSql = whereClauses.length ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT * FROM smtp_ruf_records ${whereSql} ORDER BY event_timestamp DESC, created_at DESC LIMIT 2500`)
    .all(...params);
  const records = rows.map(mapRecordRow);

  const availableDomainRows: any[] = db
    .prepare('SELECT DISTINCT policy_domain FROM smtp_ruf_records ORDER BY policy_domain ASC')
    .all();
  const availableDomains = availableDomainRows.map((r) => String(r.policy_domain));

  const clusterMap = new Map<
    string,
    {
      ip: string;
      country: string;
      region: string;
      city: string;
      lat: number | null;
      lon: number | null;
      timezone: string;
      geoSource: 'geoip-lite' | 'unmapped';
      totalMessages: number;
      failureRecords: number;
      rejectCount: number;
      quarantineCount: number;
      noneCount: number;
      spfFailMessages: number;
      dkimFailMessages: number;
      dualFailMessages: number;
      targetedDomains: Set<string>;
      reportingOrgs: Set<string>;
      sampleReasons: Set<string>;
      sampleSubjects: Set<string>;
      firstSeenAt: number;
      lastSeenAt: number;
    }
  >();

  let totalFailureMessages = 0;
  let rejectMessages = 0;
  let quarantineMessages = 0;
  let noneMessages = 0;
  let dualFailTotal = 0;
  const targetedDomainSet = new Set<string>();

  for (const r of records) {
    totalFailureMessages += r.msgCount;
    if (r.disposition === 'reject') rejectMessages += r.msgCount;
    else if (r.disposition === 'quarantine') quarantineMessages += r.msgCount;
    else noneMessages += r.msgCount;

    const isDualFail = !r.spfAligned && !r.dkimAligned;
    if (isDualFail) dualFailTotal += r.msgCount;
    targetedDomainSet.add(r.policyDomain);

    let entry = clusterMap.get(r.sourceIp);
    if (!entry) {
      entry = {
        ip: r.sourceIp,
        country: r.country,
        region: r.region,
        city: r.city,
        lat: r.lat,
        lon: r.lon,
        timezone: r.timezone,
        geoSource: r.geoSource,
        totalMessages: 0,
        failureRecords: 0,
        rejectCount: 0,
        quarantineCount: 0,
        noneCount: 0,
        spfFailMessages: 0,
        dkimFailMessages: 0,
        dualFailMessages: 0,
        targetedDomains: new Set<string>(),
        reportingOrgs: new Set<string>(),
        sampleReasons: new Set<string>(),
        sampleSubjects: new Set<string>(),
        firstSeenAt: r.eventTimestamp,
        lastSeenAt: r.eventTimestamp,
      };
      clusterMap.set(r.sourceIp, entry);
    }

    entry.totalMessages += r.msgCount;
    entry.failureRecords += 1;
    if (r.disposition === 'reject') entry.rejectCount += r.msgCount;
    else if (r.disposition === 'quarantine') entry.quarantineCount += r.msgCount;
    else entry.noneCount += r.msgCount;
    if (!r.spfAligned) entry.spfFailMessages += r.msgCount;
    if (!r.dkimAligned) entry.dkimFailMessages += r.msgCount;
    if (isDualFail) entry.dualFailMessages += r.msgCount;
    if (r.policyDomain) entry.targetedDomains.add(r.policyDomain);
    if (r.orgName) entry.reportingOrgs.add(r.orgName);
    if (r.failureReason && entry.sampleReasons.size < 4) entry.sampleReasons.add(r.failureReason);
    if (r.subject && entry.sampleSubjects.size < 4) entry.sampleSubjects.add(r.subject);
    if (r.eventTimestamp < entry.firstSeenAt) entry.firstSeenAt = r.eventTimestamp;
    if (r.eventTimestamp > entry.lastSeenAt) entry.lastSeenAt = r.eventTimestamp;
  }

  const clusters: OffendingIpCluster[] = Array.from(clusterMap.values())
    .map((c) => {
      const dominantDisposition: RufDisposition =
        c.rejectCount >= c.quarantineCount && c.rejectCount >= c.noneCount && c.rejectCount > 0
          ? 'reject'
          : c.quarantineCount >= c.noneCount && c.quarantineCount > 0
          ? 'quarantine'
          : 'none';

      const dualRatio = c.totalMessages > 0 ? c.dualFailMessages / c.totalMessages : 0;
      const rejectRatio = c.totalMessages > 0 ? c.rejectCount / c.totalMessages : 0;
      const volumeScore = Math.min(45, Math.round(Math.log10(c.totalMessages + 1) * 18));
      const riskScore = Math.min(
        100,
        Math.round(volumeScore + dualRatio * 30 + rejectRatio * 20 + Math.min(10, c.targetedDomains.size * 3))
      );
      const riskLevel: OffendingIpCluster['riskLevel'] =
        riskScore >= 75 ? 'critical' : riskScore >= 50 ? 'high' : riskScore >= 25 ? 'medium' : 'low';

      return {
        ip: c.ip,
        country: c.country,
        region: c.region,
        city: c.city,
        lat: c.lat,
        lon: c.lon,
        timezone: c.timezone,
        geoSource: c.geoSource,
        totalMessages: c.totalMessages,
        failureRecords: c.failureRecords,
        rejectCount: c.rejectCount,
        quarantineCount: c.quarantineCount,
        noneCount: c.noneCount,
        spfFailMessages: c.spfFailMessages,
        dkimFailMessages: c.dkimFailMessages,
        dualFailMessages: c.dualFailMessages,
        dominantDisposition,
        riskScore,
        riskLevel,
        targetedDomains: Array.from(c.targetedDomains),
        reportingOrgs: Array.from(c.reportingOrgs),
        sampleReasons: Array.from(c.sampleReasons),
        sampleSubjects: Array.from(c.sampleSubjects),
        firstSeenAt: c.firstSeenAt,
        lastSeenAt: c.lastSeenAt,
      };
    })
    .sort((a, b) => b.totalMessages - a.totalMessages || b.riskScore - a.riskScore);

  const countryMap = new Map<
    string,
    { country: string; uniqueIps: number; totalMessages: number; rejectMessages: number; quarantineMessages: number }
  >();
  for (const c of clusters) {
    const cur = countryMap.get(c.country) || {
      country: c.country,
      uniqueIps: 0,
      totalMessages: 0,
      rejectMessages: 0,
      quarantineMessages: 0,
    };
    cur.uniqueIps += 1;
    cur.totalMessages += c.totalMessages;
    cur.rejectMessages += c.rejectCount;
    cur.quarantineMessages += c.quarantineCount;
    countryMap.set(c.country, cur);
  }

  const countries: CountryOffenderSummary[] = Array.from(countryMap.values())
    .map((entry) => ({
      ...entry,
      sharePct:
        totalFailureMessages > 0 ? Math.round((entry.totalMessages / totalFailureMessages) * 1000) / 10 : 0,
    }))
    .sort((a, b) => b.totalMessages - a.totalMessages);

  const feeds = listRufFeeds();
  const batchRows = db
    .prepare('SELECT * FROM smtp_ruf_batches ORDER BY created_at DESC LIMIT 25')
    .all();
  const recentBatches = batchRows.map(mapBatchRow);
  const totalBatchRow: any = db.prepare('SELECT COUNT(*) as c FROM smtp_ruf_batches').get();

  const geolocatedIps = clusters.filter((c) => c.geoSource === 'geoip-lite' && c.lat != null && c.lon != null).length;
  const unmappedIps = clusters.length - geolocatedIps;
  const uniqueCountries = countries.filter((c) => c.country !== 'UNMAPPED').length;

  return {
    stats: {
      totalFailureMessages,
      totalFailureRecords: records.length,
      uniqueOffendingIps: clusters.length,
      geolocatedIps,
      unmappedIps,
      uniqueCountries,
      uniqueTargetedDomains: targetedDomainSet.size,
      rejectMessages,
      quarantineMessages,
      noneMessages,
      enforcementRatePct:
        totalFailureMessages > 0
          ? Math.round(((rejectMessages + quarantineMessages) / totalFailureMessages) * 1000) / 10
          : 0,
      dualAuthFailureRatePct:
        totalFailureMessages > 0 ? Math.round((dualFailTotal / totalFailureMessages) * 1000) / 10 : 0,
      activeFeeds: feeds.filter((f) => f.enabled).length,
      totalFeeds: feeds.length,
      totalBatches: Number(totalBatchRow?.c || 0),
    },
    availableDomains,
    clusters,
    countries,
    recentRecords: records.slice(0, 200),
    feeds,
    recentBatches,
    generatedAt: Date.now(),
  };
}

// ============================================================================
// SOC CASE ESCALATION & SIEM EMISSION FOR OFFENDING RUF IP
// ============================================================================

export function escalateRufOffenderToSoc(ip: string): {
  ok: boolean;
  error?: string;
  caseId?: string;
  caseNumber?: string;
  syslogEmitted?: boolean;
} {
  const cleanIp = normalizeIp(ip);
  if (!cleanIp) {
    return { ok: false, error: 'Invalid IP address.' };
  }

  const overview = getDmarcRufOverview({ search: cleanIp });
  const cluster = overview.clusters.find((c) => c.ip === cleanIp);
  if (!cluster) {
    return { ok: false, error: `No DMARC RUF failure records found for IP ${cleanIp}.` };
  }

  const locationLabel = [cluster.city, cluster.region, cluster.country].filter(Boolean).join(', ') || 'Unmapped';
  const severity =
    cluster.riskLevel === 'critical'
      ? 'Critical'
      : cluster.riskLevel === 'high'
      ? 'High'
      : cluster.riskLevel === 'medium'
      ? 'Medium'
      : 'Low';

  const socResult = createSocCase({
    title: `DMARC Forensic Spoofing Source: ${cluster.ip} (${cluster.country})`,
    description: [
      `Automated DMARC RUF Aggregator detected ${cluster.totalMessages} failed authentication messages across ${cluster.failureRecords} forensic reports from ${cluster.ip} (${locationLabel}).`,
      `Targeted domains: ${cluster.targetedDomains.join(', ') || 'N/A'}.`,
      `Disposition breakdown: ${cluster.rejectCount} reject, ${cluster.quarantineCount} quarantine, ${cluster.noneCount} none.`,
      `Dual SPF+DKIM alignment failures: ${cluster.dualFailMessages} messages.`,
      cluster.sampleReasons.length ? `Observed failure reasons: ${cluster.sampleReasons.join(' | ')}` : '',
      cluster.sampleSubjects.length ? `Observed subjects: ${cluster.sampleSubjects.join(' | ')}` : '',
    ]
      .filter(Boolean)
      .join('\n'),
    severity,
    mitreTactic: 'Initial Access / Phishing (T1566)',
    sourceType: 'alert',
    sourceId: `dmarc_ruf_${cluster.ip}`,
    sourceIps: [cluster.ip],
    affectedHosts: cluster.targetedDomains,
    tags: ['dmarc-ruf', 'email-spoofing', `country:${cluster.country}`, `risk:${cluster.riskLevel}`],
    createdBy: 'DMARC RUF Aggregator',
    initialNote: `Risk score ${cluster.riskScore}/100. Recommended action: block/rate-limit ${cluster.ip} on inbound SMTP gateways and verify DMARC p=reject enforcement on ${cluster.targetedDomains.join(', ')}.`,
  });

  let syslogEmitted = false;
  try {
    const iso = new Date().toISOString();
    const pri = severity === 'Critical' ? '<18>' : '<20>';
    const rawMsg = `${pri}1 ${iso} dmarc-ruf-aggregator email-forensics - RUF_ESCALATION - action=escalate_soc src=${cluster.ip} country=${cluster.country} domains="${cluster.targetedDomains.join(',')}" failed_msgs=${cluster.totalMessages} reject=${cluster.rejectCount} quarantine=${cluster.quarantineCount} risk=${cluster.riskScore} case=${socResult.caseRecord?.caseNumber || 'N/A'}`;
    ingestRawSyslog(rawMsg, cluster.ip, 514, 'UDP');
    syslogEmitted = true;
  } catch {
    syslogEmitted = false;
  }

  if (!socResult.ok) {
    return { ok: false, error: socResult.error || 'Failed to create SOC case.', syslogEmitted };
  }

  return {
    ok: true,
    caseId: socResult.caseRecord?.id,
    caseNumber: socResult.caseRecord?.caseNumber,
    syslogEmitted,
  };
}

export function clearDmarcRufData(): { deletedRecords: number; deletedBatches: number } {
  const db = getDb();
  const r = db.prepare('DELETE FROM smtp_ruf_records').run();
  const b = db.prepare('DELETE FROM smtp_ruf_batches').run();
  return { deletedRecords: r.changes, deletedBatches: b.changes };
}
