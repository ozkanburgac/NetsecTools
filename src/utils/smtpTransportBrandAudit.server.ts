import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { performance } from 'node:perf_hooks';
import { normalizeAuditDomain } from './smtpPostureService.server.ts';
import { createSocCase } from './socGovernanceService.server.ts';
import { ingestRawSyslog } from './syslogSiemService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type TransportIncidentSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type TransportIncidentStatus = 'open' | 'acknowledged' | 'suppressed' | 'escalated';

export interface MxTlsProbeResult {
  exchange: string;
  priority: number;
  port: number;
  reachable: boolean;
  banner: string | null;
  supportsStartTls: boolean;
  tlsNegotiated: boolean;
  tlsProtocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  certAuthorized: boolean;
  certAuthError: string | null;
  certSubject: string | null;
  certIssuer: string | null;
  certSans: string[];
  sanMatchesHost: boolean | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  fingerprint256: string | null;
  latencyMs: number;
  error?: string;
}

export interface MtaStsPolicyCheck {
  dnsHost: string;
  dnsRecord: string | null;
  policyId: string | null;
  policyUrl: string;
  policyFetched: boolean;
  httpStatus: number | null;
  contentType: string | null;
  rawPolicy: string | null;
  version: string | null;
  mode: 'enforce' | 'testing' | 'none' | 'unknown' | null;
  maxAge: number | null;
  mxPatterns: string[];
  mxCoverage: Array<{ exchange: string; matched: boolean; matchedPattern: string | null }>;
  uncoveredMxHosts: string[];
  status: 'pass' | 'warn' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
  recommendedPolicyText: string;
}

export interface TlsRptCheck {
  dnsHost: string;
  dnsRecord: string | null;
  versionValid: boolean;
  ruaEndpoints: Array<{ uri: string; scheme: 'mailto' | 'https' | 'invalid'; valid: boolean }>;
  status: 'pass' | 'warn' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
}

export interface DaneTlsaRecord {
  usage: number;
  usageLabel: string;
  selector: number;
  selectorLabel: string;
  matchingType: number;
  matchingTypeLabel: string;
  certDataPreview: string;
}

export interface DaneMxCheck {
  exchange: string;
  tlsaHost: string;
  dnssecValidated: boolean;
  records: DaneTlsaRecord[];
  status: 'pass' | 'warn' | 'info';
  note: string;
}

export interface BimiVmcCheck {
  selector: string;
  dnsHost: string;
  dnsRecord: string | null;
  versionValid: boolean;
  logoUrl: string | null;
  authorityUrl: string | null;
  logoFetched: boolean;
  logoStatus: 'valid_tiny_ps' | 'svg_non_compliant' | 'fetch_failed' | 'not_configured';
  logoIssues: string[];
  logoDataUri: string | null;
  logoByteSize: number | null;
  vmcFetched: boolean;
  vmcSubject: string | null;
  vmcIssuer: string | null;
  vmcValidFrom: string | null;
  vmcValidTo: string | null;
  vmcDaysRemaining: number | null;
  vmcExpired: boolean | null;
  vmcError?: string;
  status: 'pass' | 'warn' | 'info' | 'fail';
  issues: string[];
  recommendedDnsRecord: string;
}

export interface CorrelatedTransportIncident {
  id: string;
  auditId: string;
  domain: string;
  ruleId: string;
  title: string;
  category: 'MTA-STS' | 'TLS/CERT' | 'TLS-RPT' | 'DANE' | 'BIMI/VMC';
  severity: TransportIncidentSeverity;
  status: TransportIncidentStatus;
  summary: string;
  remediation: string;
  autoEscalated: boolean;
  socCaseNumber: string | null;
  siemEventId: number | null;
  createdAt: string;
  updatedAt: string;
}

export interface TransportBrandPolicyConfig {
  autoEscalateCritical: boolean;
  emitSiemOnHigh: boolean;
  certExpiryWarnDays: number;
  requireMtaStsEnforce: boolean;
  updatedAt: string;
}

export interface SmtpTransportBrandAuditReport {
  id: string;
  domain: string;
  bimiSelector: string;
  probePort: number;
  auditedAt: string;
  durationMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: 'Low' | 'Moderate' | 'Elevated' | 'Critical';
  mxRecords: Array<{ exchange: string; priority: number }>;
  mxTlsProbes: MxTlsProbeResult[];
  mtaSts: MtaStsPolicyCheck;
  tlsRpt: TlsRptCheck;
  daneChecks: DaneMxCheck[];
  bimi: BimiVmcCheck;
  incidents: CorrelatedTransportIncident[];
}

export interface SmtpTransportBrandAuditListItem {
  id: string;
  domain: string;
  bimiSelector: string;
  auditedAt: string;
  durationMs: number;
  score: number;
  grade: string;
  riskLevel: string;
  mtaStsMode: string | null;
  bimiStatus: string;
  daneCount: number;
  tlsReachableCount: number;
  openIncidentCount: number;
}

// ============================================================================
// SQLITE PERSISTENCE
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp_transport_brand.db');

let _db: InstanceType<typeof Database> | null = null;

function getDb(): InstanceType<typeof Database> {
  if (_db) return _db;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_transport_brand_audits (
      id TEXT PRIMARY KEY,
      domain TEXT NOT NULL,
      bimi_selector TEXT NOT NULL,
      probe_port INTEGER NOT NULL,
      audited_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      score INTEGER NOT NULL,
      grade TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      mta_sts_mode TEXT,
      bimi_status TEXT NOT NULL,
      dane_count INTEGER NOT NULL DEFAULT 0,
      tls_reachable_count INTEGER NOT NULL DEFAULT 0,
      report_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_stb_audits_time ON smtp_transport_brand_audits(audited_at DESC);
    CREATE INDEX IF NOT EXISTS idx_stb_audits_domain ON smtp_transport_brand_audits(domain);

    CREATE TABLE IF NOT EXISTS smtp_transport_incidents (
      id TEXT PRIMARY KEY,
      audit_id TEXT NOT NULL,
      domain TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      summary TEXT NOT NULL,
      remediation TEXT NOT NULL,
      auto_escalated INTEGER NOT NULL DEFAULT 0,
      soc_case_number TEXT,
      siem_event_id INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_stb_inc_status ON smtp_transport_incidents(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_stb_inc_domain ON smtp_transport_incidents(domain);

    CREATE TABLE IF NOT EXISTS smtp_transport_policy_config (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      auto_escalate_critical INTEGER NOT NULL DEFAULT 1,
      emit_siem_on_high INTEGER NOT NULL DEFAULT 1,
      cert_expiry_warn_days INTEGER NOT NULL DEFAULT 30,
      require_mta_sts_enforce INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );
  `);

  const existingPolicy = db.prepare('SELECT id FROM smtp_transport_policy_config WHERE id = 1').get();
  if (!existingPolicy) {
    db.prepare(
      `INSERT INTO smtp_transport_policy_config (id, auto_escalate_critical, emit_siem_on_high, cert_expiry_warn_days, require_mta_sts_enforce, updated_at)
       VALUES (1, 1, 1, 30, 1, ?)`
    ).run(new Date().toISOString());
  }

  _db = db;
  return db;
}

export function getTransportBrandPolicyConfig(): TransportBrandPolicyConfig {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_transport_policy_config WHERE id = 1').get() as any;
  return {
    autoEscalateCritical: Boolean(row?.auto_escalate_critical ?? 1),
    emitSiemOnHigh: Boolean(row?.emit_siem_on_high ?? 1),
    certExpiryWarnDays: Number(row?.cert_expiry_warn_days ?? 30),
    requireMtaStsEnforce: Boolean(row?.require_mta_sts_enforce ?? 1),
    updatedAt: row?.updated_at || new Date().toISOString(),
  };
}

export function updateTransportBrandPolicyConfig(
  patch: Partial<Omit<TransportBrandPolicyConfig, 'updatedAt'>>
): TransportBrandPolicyConfig {
  const db = getDb();
  const cur = getTransportBrandPolicyConfig();
  const next: TransportBrandPolicyConfig = {
    autoEscalateCritical:
      typeof patch.autoEscalateCritical === 'boolean' ? patch.autoEscalateCritical : cur.autoEscalateCritical,
    emitSiemOnHigh: typeof patch.emitSiemOnHigh === 'boolean' ? patch.emitSiemOnHigh : cur.emitSiemOnHigh,
    certExpiryWarnDays:
      typeof patch.certExpiryWarnDays === 'number' && Number.isFinite(patch.certExpiryWarnDays)
        ? Math.max(7, Math.min(180, Math.round(patch.certExpiryWarnDays)))
        : cur.certExpiryWarnDays,
    requireMtaStsEnforce:
      typeof patch.requireMtaStsEnforce === 'boolean' ? patch.requireMtaStsEnforce : cur.requireMtaStsEnforce,
    updatedAt: new Date().toISOString(),
  };
  db.prepare(
    `UPDATE smtp_transport_policy_config
     SET auto_escalate_critical = ?, emit_siem_on_high = ?, cert_expiry_warn_days = ?, require_mta_sts_enforce = ?, updated_at = ?
     WHERE id = 1`
  ).run(
    next.autoEscalateCritical ? 1 : 0,
    next.emitSiemOnHigh ? 1 : 0,
    next.certExpiryWarnDays,
    next.requireMtaStsEnforce ? 1 : 0,
    next.updatedAt
  );
  return next;
}

// ============================================================================
// SAFE NETWORK / SSRF HELPERS
// ============================================================================

function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (clean === '::1' || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80:')) return true;
  const parts = clean.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

async function assertSafePublicHttpsUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Malformed URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS URLs are permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    net.isIP(host) !== 0
  ) {
    throw new Error('Target host must be a public domain name.');
  }
  const addrs = await dns.lookup(host, { all: true }).catch(() => []);
  if (addrs.length === 0) {
    throw new Error(`Could not resolve hostname ${host}.`);
  }
  for (const a of addrs) {
    if (isPrivateOrReservedIp(a.address)) {
      throw new Error(`Blocked private or reserved IP destination for ${host}.`);
    }
  }
  return parsed;
}

async function safeFetchHttpsText(
  url: string,
  maxBytes = 256 * 1024,
  timeoutMs = 5500
): Promise<{ ok: boolean; status: number; contentType: string | null; text: string; error?: string }> {
  try {
    let currentUrl = url;
    for (let hop = 0; hop < 3; hop++) {
      await assertSafePublicHttpsUrl(currentUrl);
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': 'NetSec-Email-Transport-Auditor/1.0',
          Accept: 'text/plain, image/svg+xml, application/x-pem-file, application/pkix-cert, */*',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) {
          return { ok: false, status: res.status, contentType: null, text: '', error: 'Redirect missing Location header' };
        }
        currentUrl = new URL(loc, currentUrl).toString();
        continue;
      }

      const contentType = res.headers.get('content-type');
      const buf = Buffer.from(await res.arrayBuffer());
      const sliced = buf.length > maxBytes ? buf.subarray(0, maxBytes) : buf;
      return {
        ok: res.ok,
        status: res.status,
        contentType,
        text: sliced.toString('utf8'),
        error: res.ok ? undefined : `HTTP ${res.status}`,
      };
    }
    return { ok: false, status: 0, contentType: null, text: '', error: 'Too many redirects' };
  } catch (err: any) {
    return {
      ok: false,
      status: 0,
      contentType: null,
      text: '',
      error: err?.message || 'HTTPS fetch failed',
    };
  }
}

async function resolveTxtJoined(host: string): Promise<string[]> {
  try {
    const res = await Promise.race([
      dns.resolveTxt(host),
      new Promise<string[][]>((_, reject) => setTimeout(() => reject(new Error('DNS timeout')), 3500)),
    ]);
    return res.map((chunks) => chunks.join('')).filter(Boolean);
  } catch {
    return [];
  }
}

function parseTagMap(record: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const seg of record.split(';')) {
    const idx = seg.indexOf('=');
    if (idx === -1) continue;
    const k = seg.slice(0, idx).trim().toLowerCase();
    const v = seg.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

// ============================================================================
// 1. LIVE MX STARTTLS & X.509 CERTIFICATE PROBE
// ============================================================================

function matchHostnamePattern(host: string, pattern: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  const p = pattern.toLowerCase().replace(/\.$/, '');
  if (h === p) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // .example.com
    const idx = h.indexOf('.');
    if (idx > 0 && h.slice(idx) === suffix) return true;
  }
  return false;
}

function extractCertMetadata(tlsSocket: tls.TLSSocket, targetHost: string) {
  const cert = tlsSocket.getPeerCertificate(false);
  const cipher = tlsSocket.getCipher();
  const protocol = tlsSocket.getProtocol() || null;

  const subjectCn =
    typeof cert?.subject?.CN === 'string'
      ? cert.subject.CN
      : Array.isArray(cert?.subject?.CN)
      ? cert.subject.CN[0]
      : null;
  const issuerO =
    typeof cert?.issuer?.O === 'string'
      ? cert.issuer.O
      : typeof cert?.issuer?.CN === 'string'
      ? cert.issuer.CN
      : null;

  const sans = String(cert?.subjectaltname || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.toUpperCase().startsWith('DNS:'))
    .map((s) => s.slice(4).trim().toLowerCase());

  const sanMatchesHost =
    sans.length > 0
      ? sans.some((pat) => matchHostnamePattern(targetHost, pat))
      : subjectCn
      ? matchHostnamePattern(targetHost, subjectCn)
      : null;

  let daysRemaining: number | null = null;
  if (cert?.valid_to) {
    const exp = Date.parse(cert.valid_to);
    if (!Number.isNaN(exp)) {
      daysRemaining = Math.floor((exp - Date.now()) / (1000 * 60 * 60 * 24));
    }
  }

  return {
    tlsProtocol: protocol,
    cipherName: cipher?.name || null,
    cipherVersion: cipher?.version || null,
    certAuthorized: Boolean(tlsSocket.authorized),
    certAuthError: tlsSocket.authorizationError ? String(tlsSocket.authorizationError) : null,
    certSubject: subjectCn,
    certIssuer: issuerO,
    certSans: sans.slice(0, 12),
    sanMatchesHost,
    validFrom: cert?.valid_from || null,
    validTo: cert?.valid_to || null,
    daysRemaining,
    fingerprint256: cert?.fingerprint256 || null,
  };
}

async function probeMxStartTls(exchange: string, priority: number, port: number): Promise<MxTlsProbeResult> {
  const t0 = performance.now();
  const base: MxTlsProbeResult = {
    exchange,
    priority,
    port,
    reachable: false,
    banner: null,
    supportsStartTls: false,
    tlsNegotiated: false,
    tlsProtocol: null,
    cipherName: null,
    cipherVersion: null,
    certAuthorized: false,
    certAuthError: null,
    certSubject: null,
    certIssuer: null,
    certSans: [],
    sanMatchesHost: null,
    validFrom: null,
    validTo: null,
    daysRemaining: null,
    fingerprint256: null,
    latencyMs: 0,
  };

  // Validate MX resolves to public IP before connecting
  try {
    const addrs = await dns.lookup(exchange, { all: true });
    if (addrs.some((a) => isPrivateOrReservedIp(a.address))) {
      return { ...base, latencyMs: Math.round(performance.now() - t0), error: 'Blocked private MX IP' };
    }
  } catch {
    return { ...base, latencyMs: Math.round(performance.now() - t0), error: 'MX DNS lookup failed' };
  }

  // Implicit TLS (port 465)
  if (port === 465) {
    return new Promise<MxTlsProbeResult>((resolve) => {
      let settled = false;
      const done = (res: MxTlsProbeResult) => {
        if (settled) return;
        settled = true;
        resolve({ ...res, latencyMs: Math.max(1, Math.round(performance.now() - t0)) });
      };

      const sock = tls.connect(
        { host: exchange, port: 465, servername: exchange, rejectUnauthorized: false, timeout: 3500 },
        () => {
          const meta = extractCertMetadata(sock, exchange);
          sock.end('QUIT\r\n');
          done({
            ...base,
            reachable: true,
            supportsStartTls: true,
            tlsNegotiated: true,
            ...meta,
          });
        }
      );
      sock.setTimeout(3500, () => {
        sock.destroy();
        done({ ...base, error: 'Implicit TLS handshake timed out (port 465)' });
      });
      sock.on('error', (err) => {
        done({ ...base, error: err.message || 'TLS connection failed' });
      });
    });
  }

  // Plain TCP -> SMTP EHLO -> STARTTLS -> TLS Upgrade (port 25 or 587)
  return new Promise<MxTlsProbeResult>((resolve) => {
    let settled = false;
    let stage: 'banner' | 'ehlo' | 'starttls' | 'upgrading' = 'banner';
    let buffer = '';
    const socket = net.createConnection({ host: exchange, port });

    const done = (res: MxTlsProbeResult) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {}
      resolve({ ...res, latencyMs: Math.max(1, Math.round(performance.now() - t0)) });
    };

    const timer = setTimeout(() => {
      done({
        ...base,
        error: `Connection timed out on port ${port} (egress port ${port} may be firewalled)`,
      });
    }, 3600);

    const finish = (res: MxTlsProbeResult) => {
      clearTimeout(timer);
      done(res);
    };

    socket.on('error', (err: any) => {
      finish({
        ...base,
        error: err?.code === 'ECONNREFUSED' ? `Port ${port} refused connection` : err?.message || 'TCP error',
      });
    });

    socket.on('data', (chunk) => {
      if (stage === 'upgrading') return;
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      // Check if complete SMTP multi-line response arrived (e.g. "250 " with space after 3-digit code)
      const completeLines = lines.filter((l) => l.length > 0);
      const lastLine = completeLines[completeLines.length - 1] || '';
      if (!/^\d{3} /.test(lastLine)) return;

      const fullResponse = buffer;
      buffer = '';

      if (stage === 'banner') {
        base.reachable = true;
        base.banner = lastLine.slice(0, 160);
        if (!lastLine.startsWith('220')) {
          finish({ ...base, error: `Unexpected SMTP greeting: ${lastLine.slice(0, 80)}` });
          return;
        }
        stage = 'ehlo';
        socket.write('EHLO netsec-auditor.local\r\n');
        return;
      }

      if (stage === 'ehlo') {
        const hasStartTls = /\bSTARTTLS\b/i.test(fullResponse);
        base.supportsStartTls = hasStartTls;
        if (!hasStartTls) {
          socket.write('QUIT\r\n');
          finish({ ...base, error: 'MX did not advertise STARTTLS' });
          return;
        }
        stage = 'starttls';
        socket.write('STARTTLS\r\n');
        return;
      }

      if (stage === 'starttls') {
        if (!lastLine.startsWith('220')) {
          finish({ ...base, error: `STARTTLS rejected: ${lastLine.slice(0, 80)}` });
          return;
        }
        stage = 'upgrading';
        socket.removeAllListeners('data');
        const tlsSock = tls.connect(
          {
            socket,
            servername: exchange,
            rejectUnauthorized: false,
          },
          () => {
            const meta = extractCertMetadata(tlsSock, exchange);
            try {
              tlsSock.end('QUIT\r\n');
            } catch {}
            finish({
              ...base,
              tlsNegotiated: true,
              ...meta,
            });
          }
        );
        tlsSock.on('error', (err) => {
          finish({ ...base, error: `STARTTLS TLS upgrade failed: ${err.message}` });
        });
      }
    });
  });
}

// ============================================================================
// 2. LIVE MTA-STS & TLS-RPT INSPECTORS
// ============================================================================

async function inspectMtaSts(
  domain: string,
  mxRecords: Array<{ exchange: string; priority: number }>
): Promise<MtaStsPolicyCheck> {
  const dnsHost = `_mta-sts.${domain}`;
  const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  const txtRecords = await resolveTxtJoined(dnsHost);
  const stsRecord = txtRecords.find((r) => /^v=STSv1\b/i.test(r.trim())) || null;
  const tags = stsRecord ? parseTagMap(stsRecord) : {};
  const policyId = tags.id || null;

  const mxRecommendedLines =
    mxRecords.length > 0
      ? mxRecords.slice(0, 6).map((m) => `mx: ${m.exchange}`)
      : [`mx: mail.${domain}`];
  const recommendedPolicyText = [
    'version: STSv1',
    'mode: enforce',
    ...mxRecommendedLines,
    'max_age: 604800',
  ].join('\n');
  const recommendedDnsRecord = `v=STSv1; id=${new Date().toISOString().slice(0, 10).replace(/-/g, '')}01`;

  const fetched = await safeFetchHttpsText(policyUrl, 32 * 1024, 5000);
  const issues: string[] = [];

  if (!stsRecord) {
    issues.push(`Missing DNS TXT record at ${dnsHost}.`);
  } else if (!policyId) {
    issues.push('_mta-sts TXT record is missing required id= tag.');
  }

  let version: string | null = null;
  let mode: MtaStsPolicyCheck['mode'] = null;
  let maxAge: number | null = null;
  const mxPatterns: string[] = [];

  if (!fetched.ok) {
    issues.push(`Could not fetch HTTPS MTA-STS policy (${fetched.error || `HTTP ${fetched.status}`}).`);
  } else {
    for (const rawLine of fetched.text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const idx = line.indexOf(':');
      if (idx === -1) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (key === 'version') version = val;
      else if (key === 'mode') {
        mode = val === 'enforce' || val === 'testing' || val === 'none' ? val : 'unknown';
      } else if (key === 'max_age') {
        const parsedAge = Number(val);
        if (Number.isFinite(parsedAge)) maxAge = parsedAge;
      } else if (key === 'mx') {
        mxPatterns.push(val.toLowerCase());
      }
    }

    if (version !== 'STSv1') {
      issues.push(`Invalid or missing policy version (expected STSv1, got ${version || 'none'}).`);
    }
    if (mode === 'testing') {
      issues.push('MTA-STS policy is in testing mode — TLS downgrade attacks are not blocked.');
    } else if (mode === 'none' || mode === 'unknown' || !mode) {
      issues.push(`MTA-STS mode is "${mode || 'missing'}" — policy does not enforce TLS.`);
    }
    if (maxAge === null || maxAge < 86400) {
      issues.push(`max_age (${maxAge ?? 'missing'}) is below the recommended 86400s (1 day) minimum.`);
    }
    if (mxPatterns.length === 0) {
      issues.push('MTA-STS policy declares zero mx: host patterns.');
    }
  }

  const mxCoverage = mxRecords.map((m) => {
    const matchedPattern = mxPatterns.find((p) => matchHostnamePattern(m.exchange, p)) || null;
    return {
      exchange: m.exchange,
      matched: Boolean(matchedPattern),
      matchedPattern,
    };
  });
  const uncoveredMxHosts = mxCoverage.filter((c) => !c.matched).map((c) => c.exchange);
  if (fetched.ok && mxRecords.length > 0 && uncoveredMxHosts.length > 0) {
    issues.push(`Live MX host(s) not covered by MTA-STS policy: ${uncoveredMxHosts.join(', ')}.`);
  }

  let status: 'pass' | 'warn' | 'fail' = 'pass';
  if (!stsRecord || !fetched.ok || mode === 'none' || mode === 'unknown' || !mode || uncoveredMxHosts.length > 0) {
    status = 'fail';
  } else if (mode === 'testing' || issues.length > 0) {
    status = 'warn';
  }

  return {
    dnsHost,
    dnsRecord: stsRecord,
    policyId,
    policyUrl,
    policyFetched: fetched.ok,
    httpStatus: fetched.status || null,
    contentType: fetched.contentType,
    rawPolicy: fetched.ok ? fetched.text.slice(0, 4000) : null,
    version,
    mode,
    maxAge,
    mxPatterns,
    mxCoverage,
    uncoveredMxHosts,
    status,
    issues,
    recommendedDnsRecord,
    recommendedPolicyText,
  };
}

async function inspectTlsRpt(domain: string): Promise<TlsRptCheck> {
  const dnsHost = `_smtp._tls.${domain}`;
  const txtRecords = await resolveTxtJoined(dnsHost);
  const rec = txtRecords.find((r) => /^v=TLSRPTv1\b/i.test(r.trim())) || null;
  const recommendedDnsRecord = `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`;
  const issues: string[] = [];

  if (!rec) {
    return {
      dnsHost,
      dnsRecord: null,
      versionValid: false,
      ruaEndpoints: [],
      status: 'fail',
      issues: [`Missing TLS-RPT record at ${dnsHost}. Delivery TLS failures will go unreported.`],
      recommendedDnsRecord,
    };
  }

  const tags = parseTagMap(rec);
  const rawRua = tags.rua || '';
  const ruaEndpoints = rawRua
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean)
    .map((uri) => {
      if (/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+$/i.test(uri)) {
        return { uri, scheme: 'mailto' as const, valid: true };
      }
      if (/^https:\/\/[^\s]+$/i.test(uri)) {
        return { uri, scheme: 'https' as const, valid: true };
      }
      return { uri, scheme: 'invalid' as const, valid: false };
    });

  if (ruaEndpoints.length === 0) {
    issues.push('TLS-RPT record has no rua= reporting destinations.');
  } else if (ruaEndpoints.some((e) => !e.valid)) {
    issues.push('One or more TLS-RPT rua= URIs are malformed.');
  }

  return {
    dnsHost,
    dnsRecord: rec,
    versionValid: true,
    ruaEndpoints,
    status: issues.length === 0 ? 'pass' : 'warn',
    issues,
    recommendedDnsRecord,
  };
}

// ============================================================================
// 3. LIVE DANE / TLSA & DNSSEC CHECK VIA DOH
// ============================================================================

const TLSA_USAGE_LABELS: Record<number, string> = {
  0: 'PKIX-TA (0)',
  1: 'PKIX-EE (1)',
  2: 'DANE-TA (2)',
  3: 'DANE-EE (3)',
};
const TLSA_SELECTOR_LABELS: Record<number, string> = {
  0: 'Cert (0)',
  1: 'SPKI (1)',
};
const TLSA_MATCHING_LABELS: Record<number, string> = {
  0: 'Full (0)',
  1: 'SHA-256 (1)',
  2: 'SHA-512 (2)',
};

async function inspectDaneForMx(exchange: string): Promise<DaneMxCheck> {
  const tlsaHost = `_25._tcp.${exchange}`;
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(tlsaHost)}&type=TLSA&do=1`;
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
    const data = (await res.json()) as {
      AD?: boolean;
      Answer?: Array<{ type: number; data: string }>;
    };
    const dnssecValidated = Boolean(data.AD);
    const tlsaAnswers = (data.Answer || []).filter((a) => a.type === 52);

    const records: DaneTlsaRecord[] = tlsaAnswers.map((a) => {
      const parts = String(a.data || '').trim().split(/\s+/);
      const usage = Number(parts[0]);
      const selector = Number(parts[1]);
      const matchingType = Number(parts[2]);
      const hex = parts.slice(3).join('');
      return {
        usage: Number.isFinite(usage) ? usage : -1,
        usageLabel: TLSA_USAGE_LABELS[usage] || `Usage ${parts[0] || '?'}`,
        selector: Number.isFinite(selector) ? selector : -1,
        selectorLabel: TLSA_SELECTOR_LABELS[selector] || `Selector ${parts[1] || '?'}`,
        matchingType: Number.isFinite(matchingType) ? matchingType : -1,
        matchingTypeLabel: TLSA_MATCHING_LABELS[matchingType] || `Match ${parts[2] || '?'}`,
        certDataPreview: hex ? `${hex.slice(0, 24)}…` : String(a.data || '').slice(0, 32),
      };
    });

    if (records.length > 0 && dnssecValidated) {
      return {
        exchange,
        tlsaHost,
        dnssecValidated: true,
        records,
        status: 'pass',
        note: `Verified ${records.length} DNSSEC-signed TLSA record(s) (AD=1).`,
      };
    }
    if (records.length > 0 && !dnssecValidated) {
      return {
        exchange,
        tlsaHost,
        dnssecValidated: false,
        records,
        status: 'warn',
        note: 'TLSA records exist but DNSSEC Authenticated Data (AD) bit is false — DANE is inactive.',
      };
    }
    return {
      exchange,
      tlsaHost,
      dnssecValidated,
      records: [],
      status: 'info',
      note: 'No TLSA records published for this MX host.',
    };
  } catch (err: any) {
    return {
      exchange,
      tlsaHost,
      dnssecValidated: false,
      records: [],
      status: 'info',
      note: `TLSA lookup unavailable (${err?.message || 'timeout'}).`,
    };
  }
}

// ============================================================================
// 4. LIVE BIMI SVG TINY-PS & VMC CERTIFICATE INSPECTOR
// ============================================================================

async function inspectBimiAndVmc(domain: string, selector = 'default'): Promise<BimiVmcCheck> {
  const cleanSel = String(selector || 'default')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '') || 'default';
  const dnsHost = `${cleanSel}._bimi.${domain}`;
  const recommendedDnsRecord = `v=BIMI1; l=https://${domain}/bimi-logo.svg; a=https://${domain}/vmc.pem`;
  const txtRecords = await resolveTxtJoined(dnsHost);
  const rec = txtRecords.find((r) => /^v=BIMI1\b/i.test(r.trim())) || null;

  if (!rec) {
    return {
      selector: cleanSel,
      dnsHost,
      dnsRecord: null,
      versionValid: false,
      logoUrl: null,
      authorityUrl: null,
      logoFetched: false,
      logoStatus: 'not_configured',
      logoIssues: [],
      logoDataUri: null,
      logoByteSize: null,
      vmcFetched: false,
      vmcSubject: null,
      vmcIssuer: null,
      vmcValidFrom: null,
      vmcValidTo: null,
      vmcDaysRemaining: null,
      vmcExpired: null,
      status: 'info',
      issues: [`No BIMI record published at ${dnsHost}.`],
      recommendedDnsRecord,
    };
  }

  const tags = parseTagMap(rec);
  const logoUrl = tags.l || null;
  const authorityUrl = tags.a || null;
  const issues: string[] = [];
  const logoIssues: string[] = [];

  let logoFetched = false;
  let logoStatus: BimiVmcCheck['logoStatus'] = 'not_configured';
  let logoDataUri: string | null = null;
  let logoByteSize: number | null = null;

  if (logoUrl) {
    const res = await safeFetchHttpsText(logoUrl, 128 * 1024, 5000);
    if (!res.ok) {
      logoStatus = 'fetch_failed';
      logoIssues.push(`Could not fetch BIMI SVG logo (${res.error || `HTTP ${res.status}`}).`);
    } else {
      logoFetched = true;
      const svgText = res.text.trim();
      logoByteSize = Buffer.byteLength(svgText, 'utf8');
      const hasSvgTag = /<svg\b/i.test(svgText);
      const hasTinyPs = /baseProfile\s*=\s*["']tiny-ps["']/i.test(svgText);
      const hasVer12 = /version\s*=\s*["']1\.2["']/i.test(svgText);
      const hasScript = /<script\b|javascript:|on\w+\s*=/i.test(svgText);

      if (!hasSvgTag) logoIssues.push('Downloaded asset does not contain an <svg> root element.');
      if (!hasTinyPs) logoIssues.push('Missing baseProfile="tiny-ps" required by BIMI SVG Tiny-PS specification.');
      if (!hasVer12) logoIssues.push('Missing version="1.2" attribute.');
      if (hasScript) logoIssues.push('Disallowed script or event handler detected inside SVG.');
      if (logoByteSize > 32768) logoIssues.push(`SVG size (${Math.round(logoByteSize / 1024)}KB) exceeds 32KB BIMI guideline.`);

      logoStatus = logoIssues.length === 0 ? 'valid_tiny_ps' : 'svg_non_compliant';
      if (hasSvgTag && !hasScript) {
        logoDataUri = `data:image/svg+xml;base64,${Buffer.from(svgText, 'utf8').toString('base64')}`;
      }
    }
  } else {
    issues.push('BIMI record has empty l= logo URI.');
  }

  let vmcFetched = false;
  let vmcSubject: string | null = null;
  let vmcIssuer: string | null = null;
  let vmcValidFrom: string | null = null;
  let vmcValidTo: string | null = null;
  let vmcDaysRemaining: number | null = null;
  let vmcExpired: boolean | null = null;
  let vmcError: string | undefined;

  if (authorityUrl) {
    const res = await safeFetchHttpsText(authorityUrl, 128 * 1024, 5000);
    if (!res.ok) {
      vmcError = res.error || `HTTP ${res.status}`;
      issues.push(`Could not fetch BIMI VMC/CMC certificate (${vmcError}).`);
    } else {
      try {
        const pemMatch = res.text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/);
        if (!pemMatch) {
          throw new Error('Response does not contain a valid PEM X.509 certificate.');
        }
        const x509 = new crypto.X509Certificate(pemMatch[0]);
        vmcFetched = true;
        vmcSubject = x509.subject.replace(/\n/g, ', ');
        vmcIssuer = x509.issuer.replace(/\n/g, ', ');
        vmcValidFrom = x509.validFrom;
        vmcValidTo = x509.validTo;
        const expMs = Date.parse(x509.validTo);
        if (!Number.isNaN(expMs)) {
          vmcDaysRemaining = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
          vmcExpired = vmcDaysRemaining < 0;
          if (vmcExpired) {
            issues.push(`BIMI Verified Mark Certificate expired ${Math.abs(vmcDaysRemaining)} day(s) ago.`);
          }
        }
      } catch (err: any) {
        vmcError = err?.message || 'Could not parse PEM certificate';
        issues.push(`BIMI VMC certificate parse failed: ${vmcError}`);
      }
    }
  } else {
    issues.push('No a= VMC/CMC authority certificate URL configured (required by Gmail & Apple Mail).');
  }

  const allIssues = [...issues, ...logoIssues];
  let status: BimiVmcCheck['status'] = 'pass';
  if (vmcExpired || logoStatus === 'fetch_failed') {
    status = 'fail';
  } else if (allIssues.length > 0) {
    status = 'warn';
  }

  return {
    selector: cleanSel,
    dnsHost,
    dnsRecord: rec,
    versionValid: true,
    logoUrl,
    authorityUrl,
    logoFetched,
    logoStatus,
    logoIssues,
    logoDataUri,
    logoByteSize,
    vmcFetched,
    vmcSubject,
    vmcIssuer,
    vmcValidFrom,
    vmcValidTo,
    vmcDaysRemaining,
    vmcExpired,
    vmcError,
    status,
    issues: allIssues,
    recommendedDnsRecord,
  };
}

// ============================================================================
// 5. SCORING, CORRELATION RULES & AUTOMATED SOC/SIEM ESCALATION
// ============================================================================

function computeTransportBrandScore(params: {
  mtaSts: MtaStsPolicyCheck;
  tlsRpt: TlsRptCheck;
  mxTlsProbes: MxTlsProbeResult[];
  daneChecks: DaneMxCheck[];
  bimi: BimiVmcCheck;
}): { score: number; grade: SmtpTransportBrandAuditReport['grade']; riskLevel: SmtpTransportBrandAuditReport['riskLevel'] } {
  let score = 0;

  // MTA-STS (35 pts)
  if (params.mtaSts.policyFetched && params.mtaSts.mode === 'enforce' && params.mtaSts.uncoveredMxHosts.length === 0) {
    score += 35;
  } else if (params.mtaSts.policyFetched && params.mtaSts.mode === 'testing') {
    score += 20;
  } else if (params.mtaSts.dnsRecord) {
    score += 10;
  }

  // TLS-RPT (15 pts)
  if (params.tlsRpt.status === 'pass') score += 15;
  else if (params.tlsRpt.status === 'warn') score += 8;

  // Live MX STARTTLS & Certs (30 pts)
  const reachable = params.mxTlsProbes.filter((p) => p.reachable);
  if (reachable.length > 0) {
    const tlsOk = reachable.filter(
      (p) =>
        p.tlsNegotiated &&
        (p.tlsProtocol === 'TLSv1.3' || p.tlsProtocol === 'TLSv1.2') &&
        (p.daysRemaining === null || p.daysRemaining > 0)
    );
    const ratio = tlsOk.length / reachable.length;
    score += Math.round(30 * ratio);
  } else if (params.mtaSts.policyFetched && params.mtaSts.mode === 'enforce') {
    // Cloud egress port 25 blocked: grant neutral baseline credit when MTA-STS is enforced
    score += 18;
  } else {
    score += 12;
  }

  // DANE / DNSSEC (10 pts)
  const daneVerified = params.daneChecks.some((d) => d.status === 'pass');
  if (daneVerified) score += 10;
  else if (params.daneChecks.some((d) => d.records.length > 0)) score += 5;

  // BIMI / VMC (10 pts)
  if (params.bimi.status === 'pass') score += 10;
  else if (params.bimi.status === 'warn') score += 6;
  else if (params.bimi.dnsRecord) score += 3;

  const clamped = Math.max(0, Math.min(100, score));
  const grade: SmtpTransportBrandAuditReport['grade'] =
    clamped >= 93 ? 'A+' : clamped >= 84 ? 'A' : clamped >= 72 ? 'B' : clamped >= 58 ? 'C' : clamped >= 42 ? 'D' : 'F';
  const riskLevel: SmtpTransportBrandAuditReport['riskLevel'] =
    clamped >= 80 ? 'Low' : clamped >= 60 ? 'Moderate' : clamped >= 40 ? 'Elevated' : 'Critical';

  return { score: clamped, grade, riskLevel };
}

function escalateIncidentToSocAndSiem(incident: CorrelatedTransportIncident, reasonLabel: string): {
  socCaseNumber: string | null;
  siemEventId: number | null;
} {
  let socCaseNumber: string | null = incident.socCaseNumber;
  let siemEventId: number | null = incident.siemEventId;

  try {
    const caseRes = createSocCase({
      title: `[Email Transport] ${incident.title} (${incident.domain})`,
      description: `${incident.summary}\n\nRecommended Remediation:\n${incident.remediation}`,
      severity: incident.severity,
      mitreTactic: 'Credential Access',
      sourceType: 'alert',
      affectedHosts: [incident.domain],
      tags: ['smtp-transport', incident.category.toLowerCase().replace(/[^a-z0-9]/g, '-'), incident.ruleId.toLowerCase()],
      createdBy: 'smtp-transport-correlator',
      initialNote: `${reasonLabel} for ${incident.domain} (Rule ${incident.ruleId}).`,
    });
    if (caseRes.ok && caseRes.caseRecord) {
      socCaseNumber = caseRes.caseRecord.caseNumber;
    }
  } catch {
    // Non-fatal if SOC governance table is unavailable
  }

  try {
    const pri = incident.severity === 'Critical' ? 10 : incident.severity === 'High' ? 11 : 12;
    const rawSyslog = `<${pri}>1 ${new Date().toISOString()} ${incident.domain} smtp-transport-auditor - ${incident.ruleId} [netsec severity="${incident.severity}" category="${incident.category}" case="${socCaseNumber || 'none'}"] ${incident.title}: ${incident.summary.slice(0, 220)}`;
    const ingested = ingestRawSyslog(rawSyslog, '127.0.0.1', 0, 'HTTP');
    siemEventId = ingested.event?.id ?? siemEventId;
  } catch {
    // Non-fatal
  }

  return { socCaseNumber, siemEventId };
}

function emitSiemOnly(incident: CorrelatedTransportIncident): number | null {
  try {
    const pri = incident.severity === 'Critical' ? 10 : incident.severity === 'High' ? 11 : 12;
    const rawSyslog = `<${pri}>1 ${new Date().toISOString()} ${incident.domain} smtp-transport-auditor - ${incident.ruleId} [netsec severity="${incident.severity}" category="${incident.category}"] ${incident.title}: ${incident.summary.slice(0, 220)}`;
    const ingested = ingestRawSyslog(rawSyslog, '127.0.0.1', 0, 'HTTP');
    return ingested.event?.id ?? null;
  } catch {
    return null;
  }
}

export async function runSmtpTransportBrandAudit(options: {
  domain: string;
  bimiSelector?: string;
  probePort?: number;
}): Promise<SmtpTransportBrandAuditReport> {
  const t0 = performance.now();
  const norm = normalizeAuditDomain(options.domain);
  if (!norm.ok) {
    throw new Error(norm.error || 'Enter a valid public domain (e.g. google.com, cloudflare.com).');
  }
  const domain = norm.domain;
  const bimiSelector = String(options.bimiSelector || 'default').trim() || 'default';
  const probePort = [25, 587, 465].includes(Number(options.probePort)) ? Number(options.probePort) : 25;

  const mxRaw = await dns.resolveMx(domain).catch(() => [] as Array<{ exchange: string; priority: number }>);
  const mxRecords = [...mxRaw]
    .map((m) => ({ exchange: m.exchange.toLowerCase().replace(/\.$/, ''), priority: m.priority }))
    .sort((a, b) => a.priority - b.priority);

  const topMx = mxRecords.slice(0, 3);

  const [mtaSts, tlsRpt, bimi, mxTlsProbes, daneChecks] = await Promise.all([
    inspectMtaSts(domain, mxRecords),
    inspectTlsRpt(domain),
    inspectBimiAndVmc(domain, bimiSelector),
    Promise.all(topMx.map((m) => probeMxStartTls(m.exchange, m.priority, probePort))),
    Promise.all(topMx.map((m) => inspectDaneForMx(m.exchange))),
  ]);

  const { score, grade, riskLevel } = computeTransportBrandScore({
    mtaSts,
    tlsRpt,
    mxTlsProbes,
    daneChecks,
    bimi,
  });

  const auditId = `stb_${crypto.randomBytes(6).toString('hex')}`;
  const auditedAt = new Date().toISOString();
  const policy = getTransportBrandPolicyConfig();

  // Evaluate correlation rules
  const rawFindings: Array<{
    ruleId: string;
    title: string;
    category: CorrelatedTransportIncident['category'];
    severity: TransportIncidentSeverity;
    summary: string;
    remediation: string;
  }> = [];

  // Rule 1: Uncovered MX hosts in active MTA-STS policy (High / Critical delivery breakage & downgrade risk)
  if (mtaSts.policyFetched && mtaSts.uncoveredMxHosts.length > 0) {
    rawFindings.push({
      ruleId: 'MTA_STS_MX_MISMATCH',
      title: 'MTA-STS Policy Does Not Cover Active MX Hosts',
      category: 'MTA-STS',
      severity: mtaSts.mode === 'enforce' ? 'Critical' : 'High',
      summary: `Live MX host(s) ${mtaSts.uncoveredMxHosts.join(', ')} are missing from ${mtaSts.policyUrl}, causing strict senders to bounce or downgrade mail.`,
      remediation: `Add mx: entries for ${mtaSts.uncoveredMxHosts.join(', ')} to /.well-known/mta-sts.txt and increment _mta-sts id=.`,
    });
  } else if (!mtaSts.dnsRecord || !mtaSts.policyFetched) {
    rawFindings.push({
      ruleId: 'MTA_STS_MISSING',
      title: 'MTA-STS Transport Enforcement Missing',
      category: 'MTA-STS',
      severity: policy.requireMtaStsEnforce ? 'High' : 'Medium',
      summary: `No valid HTTPS MTA-STS policy was retrieved for ${domain}. Inbound SMTP sessions are vulnerable to active STARTTLS stripping (MITM downgrade).`,
      remediation: `Publish _mta-sts.${domain} TXT and host /.well-known/mta-sts.txt over HTTPS with mode: enforce.`,
    });
  } else if (mtaSts.mode === 'testing' && policy.requireMtaStsEnforce) {
    rawFindings.push({
      ruleId: 'MTA_STS_TESTING_MODE',
      title: 'MTA-STS Stuck in Testing Mode',
      category: 'MTA-STS',
      severity: 'Medium',
      summary: `${domain} publishes MTA-STS in testing mode, which logs failures but does not block plaintext downgrade attacks.`,
      remediation: 'Review TLS-RPT reports for 7 days and switch mode: testing to mode: enforce.',
    });
  }

  // Rule 2: Live MX TLS Certificate Expiration / Plaintext / Weak TLS
  for (const probe of mxTlsProbes) {
    if (!probe.reachable) continue;
    if (!probe.supportsStartTls || !probe.tlsNegotiated) {
      rawFindings.push({
        ruleId: 'MX_PLAINTEXT_NO_STARTTLS',
        title: `MX Server Lacks STARTTLS (${probe.exchange})`,
        category: 'TLS/CERT',
        severity: 'Critical',
        summary: `Mail exchanger ${probe.exchange}:${probe.port} accepted SMTP connection without negotiating TLS encryption.`,
        remediation: `Enable TLS 1.2/1.3 with a valid CA-signed certificate on ${probe.exchange}.`,
      });
    } else {
      if (probe.tlsProtocol && !['TLSv1.3', 'TLSv1.2'].includes(probe.tlsProtocol)) {
        rawFindings.push({
          ruleId: 'MX_DEPRECATED_TLS_VERSION',
          title: `Deprecated TLS Protocol on MX (${probe.tlsProtocol})`,
          category: 'TLS/CERT',
          severity: 'High',
          summary: `${probe.exchange} negotiated deprecated ${probe.tlsProtocol} (${probe.cipherName || 'unknown cipher'}).`,
          remediation: `Disable TLS 1.0/1.1 on ${probe.exchange} and enforce TLS 1.2+ / TLS 1.3.`,
        });
      }
      if (probe.daysRemaining !== null && probe.daysRemaining <= 0) {
        rawFindings.push({
          ruleId: 'MX_CERT_EXPIRED',
          title: `Expired TLS Certificate on ${probe.exchange}`,
          category: 'TLS/CERT',
          severity: 'Critical',
          summary: `X.509 certificate on ${probe.exchange} expired ${Math.abs(probe.daysRemaining)} day(s) ago (${probe.validTo}).`,
          remediation: `Immediately renew and deploy a valid certificate covering ${probe.exchange}.`,
        });
      } else if (probe.daysRemaining !== null && probe.daysRemaining <= policy.certExpiryWarnDays) {
        rawFindings.push({
          ruleId: 'MX_CERT_EXPIRING_SOON',
          title: `MX Certificate Expiring in ${probe.daysRemaining} Days`,
          category: 'TLS/CERT',
          severity: probe.daysRemaining <= 7 ? 'Critical' : 'High',
          summary: `TLS certificate on ${probe.exchange} expires on ${probe.validTo} (within ${policy.certExpiryWarnDays}-day threshold).`,
          remediation: `Rotate the SMTP TLS certificate on ${probe.exchange} before expiration to prevent MTA-STS delivery failures.`,
        });
      }
      if (probe.sanMatchesHost === false) {
        rawFindings.push({
          ruleId: 'MX_CERT_SAN_MISMATCH',
          title: `MX Certificate Hostname Mismatch (${probe.exchange})`,
          category: 'TLS/CERT',
          severity: 'High',
          summary: `Certificate SANs (${probe.certSans.join(', ') || 'none'}) do not match MX hostname ${probe.exchange}.`,
          remediation: `Re-issue the certificate with ${probe.exchange} in the Subject Alternative Name (SAN) extension.`,
        });
      }
    }
  }

  // Rule 3: Missing TLS-RPT
  if (tlsRpt.status === 'fail') {
    rawFindings.push({
      ruleId: 'TLS_RPT_MISSING',
      title: 'SMTP TLS-RPT Failure Reporting Not Configured',
      category: 'TLS-RPT',
      severity: 'Medium',
      summary: `No _smtp._tls.${domain} TXT record found. Your SOC has zero visibility into external TLS negotiation failures.`,
      remediation: `Publish TXT record at _smtp._tls.${domain}: ${tlsRpt.recommendedDnsRecord}`,
    });
  }

  // Rule 4: Broken DANE (TLSA without DNSSEC)
  const brokenDane = daneChecks.filter((d) => d.status === 'warn');
  if (brokenDane.length > 0) {
    rawFindings.push({
      ruleId: 'DANE_DNSSEC_UNVALIDATED',
      title: 'DANE TLSA Published Without Valid DNSSEC',
      category: 'DANE',
      severity: 'High',
      summary: `TLSA records exist on ${brokenDane.map((d) => d.exchange).join(', ')} but DNSSEC AD validation failed.`,
      remediation: 'Enable DNSSEC signing and publish DS records at your registrar for the MX zone.',
    });
  }

  // Rule 5: Expired BIMI VMC or Broken Logo
  if (bimi.vmcExpired) {
    rawFindings.push({
      ruleId: 'BIMI_VMC_EXPIRED',
      title: 'BIMI Verified Mark Certificate Expired',
      category: 'BIMI/VMC',
      severity: 'High',
      summary: `The VMC certificate referenced by ${bimi.dnsHost} expired on ${bimi.vmcValidTo}. Brand logos will stop rendering in Gmail/Apple Mail.`,
      remediation: 'Renew your Verified Mark Certificate (VMC) and update the PEM hosted at your a= URL.',
    });
  } else if (bimi.logoStatus === 'fetch_failed' || bimi.logoStatus === 'svg_non_compliant') {
    rawFindings.push({
      ruleId: 'BIMI_LOGO_INVALID',
      title: 'BIMI SVG Logo Validation Failed',
      category: 'BIMI/VMC',
      severity: 'Low',
      summary: bimi.logoIssues.join(' '),
      remediation: 'Convert your brand logo to compliant SVG Tiny 1.2 Portable/Secure (baseProfile="tiny-ps", <=32KB).',
    });
  }

  // Persist audit & incidents + run auto-escalation policy
  const db = getDb();
  const incidents: CorrelatedTransportIncident[] = rawFindings.map((f) => {
    const inc: CorrelatedTransportIncident = {
      id: `stbi_${crypto.randomBytes(6).toString('hex')}`,
      auditId,
      domain,
      ruleId: f.ruleId,
      title: f.title,
      category: f.category,
      severity: f.severity,
      status: 'open',
      summary: f.summary,
      remediation: f.remediation,
      autoEscalated: false,
      socCaseNumber: null,
      siemEventId: null,
      createdAt: auditedAt,
      updatedAt: auditedAt,
    };

    if (policy.autoEscalateCritical && f.severity === 'Critical') {
      const esc = escalateIncidentToSocAndSiem(inc, 'Automated Critical Transport Trigger');
      inc.autoEscalated = true;
      inc.status = 'escalated';
      inc.socCaseNumber = esc.socCaseNumber;
      inc.siemEventId = esc.siemEventId;
    } else if (policy.emitSiemOnHigh && (f.severity === 'Critical' || f.severity === 'High')) {
      inc.siemEventId = emitSiemOnly(inc);
    }

    return inc;
  });

  const durationMs = Math.max(1, Math.round(performance.now() - t0));
  const report: SmtpTransportBrandAuditReport = {
    id: auditId,
    domain,
    bimiSelector,
    probePort,
    auditedAt,
    durationMs,
    score,
    grade,
    riskLevel,
    mxRecords,
    mxTlsProbes,
    mtaSts,
    tlsRpt,
    daneChecks,
    bimi,
    incidents,
  };

  const insertAudit = db.prepare(
    `INSERT INTO smtp_transport_brand_audits (
      id, domain, bimi_selector, probe_port, audited_at, duration_ms,
      score, grade, risk_level, mta_sts_mode, bimi_status, dane_count, tls_reachable_count, report_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insertInc = db.prepare(
    `INSERT INTO smtp_transport_incidents (
      id, audit_id, domain, rule_id, title, category, severity, status,
      summary, remediation, auto_escalated, soc_case_number, siem_event_id, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  const tx = db.transaction(() => {
    // Supersede older open incidents for the same domain + ruleId so dashboard stays signal-rich
    for (const inc of incidents) {
      db.prepare(
        `UPDATE smtp_transport_incidents
         SET status = 'acknowledged', updated_at = ?
         WHERE domain = ? AND rule_id = ? AND status = 'open'`
      ).run(auditedAt, domain, inc.ruleId);
    }

    insertAudit.run(
      auditId,
      domain,
      bimiSelector,
      probePort,
      auditedAt,
      durationMs,
      score,
      grade,
      riskLevel,
      mtaSts.mode,
      bimi.status,
      daneChecks.filter((d) => d.status === 'pass').length,
      mxTlsProbes.filter((p) => p.reachable).length,
      JSON.stringify(report)
    );

    for (const inc of incidents) {
      insertInc.run(
        inc.id,
        inc.auditId,
        inc.domain,
        inc.ruleId,
        inc.title,
        inc.category,
        inc.severity,
        inc.status,
        inc.summary,
        inc.remediation,
        inc.autoEscalated ? 1 : 0,
        inc.socCaseNumber,
        inc.siemEventId,
        inc.createdAt,
        inc.updatedAt
      );
    }
  });
  tx();

  return report;
}

// ============================================================================
// QUERY & MANUAL OVERRIDE OPERATIONS
// ============================================================================

function mapIncidentRow(row: any): CorrelatedTransportIncident {
  return {
    id: row.id,
    auditId: row.audit_id,
    domain: row.domain,
    ruleId: row.rule_id,
    title: row.title,
    category: row.category,
    severity: row.severity,
    status: row.status,
    summary: row.summary,
    remediation: row.remediation,
    autoEscalated: Boolean(row.auto_escalated),
    socCaseNumber: row.soc_case_number || null,
    siemEventId: row.siem_event_id ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function getSmtpTransportBrandSummary(limit = 20): {
  stats: {
    totalAudits: number;
    uniqueDomains: number;
    avgScore: number | null;
    mtaStsEnforcedCount: number;
    openIncidents: number;
    criticalOpenIncidents: number;
    escalatedIncidents: number;
  };
  policy: TransportBrandPolicyConfig;
  recentAudits: SmtpTransportBrandAuditListItem[];
  incidents: CorrelatedTransportIncident[];
} {
  const db = getDb();
  const auditRows = db
    .prepare(
      `SELECT a.*,
         (SELECT COUNT(*) FROM smtp_transport_incidents i WHERE i.audit_id = a.id AND i.status IN ('open', 'escalated')) AS open_incident_count
       FROM smtp_transport_brand_audits a
       ORDER BY a.audited_at DESC
       LIMIT ?`
    )
    .all(Math.max(1, Math.min(100, limit))) as any[];

  const incidentRows = db
    .prepare(
      `SELECT * FROM smtp_transport_incidents
       ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'escalated' THEN 1 WHEN 'acknowledged' THEN 2 ELSE 3 END,
                created_at DESC
       LIMIT 50`
    )
    .all() as any[];

  const totals = db
    .prepare(
      `SELECT COUNT(*) AS total_audits,
              COUNT(DISTINCT domain) AS unique_domains,
              AVG(score) AS avg_score
       FROM smtp_transport_brand_audits`
    )
    .get() as any;

  // Count latest audit per domain with mta_sts_mode='enforce'
  const enforcedRow = db
    .prepare(
      `SELECT COUNT(*) AS c FROM smtp_transport_brand_audits a
       WHERE a.mta_sts_mode = 'enforce'
         AND a.audited_at = (SELECT MAX(b.audited_at) FROM smtp_transport_brand_audits b WHERE b.domain = a.domain)`
    )
    .get() as any;

  const incCounts = db
    .prepare(
      `SELECT
         SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_cnt,
         SUM(CASE WHEN status IN ('open', 'escalated') AND severity = 'Critical' THEN 1 ELSE 0 END) AS crit_cnt,
         SUM(CASE WHEN status = 'escalated' THEN 1 ELSE 0 END) AS esc_cnt
       FROM smtp_transport_incidents`
    )
    .get() as any;

  return {
    stats: {
      totalAudits: Number(totals?.total_audits || 0),
      uniqueDomains: Number(totals?.unique_domains || 0),
      avgScore: totals?.avg_score !== null && totals?.avg_score !== undefined ? Math.round(Number(totals.avg_score)) : null,
      mtaStsEnforcedCount: Number(enforcedRow?.c || 0),
      openIncidents: Number(incCounts?.open_cnt || 0),
      criticalOpenIncidents: Number(incCounts?.crit_cnt || 0),
      escalatedIncidents: Number(incCounts?.esc_cnt || 0),
    },
    policy: getTransportBrandPolicyConfig(),
    recentAudits: auditRows.map((r) => ({
      id: r.id,
      domain: r.domain,
      bimiSelector: r.bimi_selector,
      auditedAt: r.audited_at,
      durationMs: Number(r.duration_ms),
      score: Number(r.score),
      grade: r.grade,
      riskLevel: r.risk_level,
      mtaStsMode: r.mta_sts_mode || null,
      bimiStatus: r.bimi_status,
      daneCount: Number(r.dane_count || 0),
      tlsReachableCount: Number(r.tls_reachable_count || 0),
      openIncidentCount: Number(r.open_incident_count || 0),
    })),
    incidents: incidentRows.map(mapIncidentRow),
  };
}

export function getSmtpTransportBrandAuditById(id: string): SmtpTransportBrandAuditReport | null {
  const db = getDb();
  const row = db.prepare('SELECT report_json FROM smtp_transport_brand_audits WHERE id = ?').get(id) as any;
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.report_json) as SmtpTransportBrandAuditReport;
    // Hydrate latest incident statuses from table
    const incRows = db
      .prepare('SELECT * FROM smtp_transport_incidents WHERE audit_id = ? ORDER BY created_at DESC')
      .all(id) as any[];
    parsed.incidents = incRows.map(mapIncidentRow);
    return parsed;
  } catch {
    return null;
  }
}

export function deleteSmtpTransportBrandAudit(id: string): boolean {
  const db = getDb();
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM smtp_transport_incidents WHERE audit_id = ?').run(id);
    const info = db.prepare('DELETE FROM smtp_transport_brand_audits WHERE id = ?').run(id);
    return info.changes > 0;
  });
  return tx();
}

export function actOnTransportIncident(
  incidentId: string,
  action: 'acknowledge' | 'suppress' | 'reopen' | 'escalate'
): CorrelatedTransportIncident | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM smtp_transport_incidents WHERE id = ?').get(incidentId) as any;
  if (!row) return null;
  const current = mapIncidentRow(row);
  const now = new Date().toISOString();

  if (action === 'escalate') {
    const esc = escalateIncidentToSocAndSiem(current, 'Manual Analyst Override Escalation');
    db.prepare(
      `UPDATE smtp_transport_incidents
       SET status = 'escalated', soc_case_number = ?, siem_event_id = ?, updated_at = ?
       WHERE id = ?`
    ).run(esc.socCaseNumber, esc.siemEventId, now, incidentId);
    return mapIncidentRow(db.prepare('SELECT * FROM smtp_transport_incidents WHERE id = ?').get(incidentId));
  }

  const nextStatus: TransportIncidentStatus =
    action === 'acknowledge' ? 'acknowledged' : action === 'suppress' ? 'suppressed' : 'open';
  db.prepare('UPDATE smtp_transport_incidents SET status = ?, updated_at = ? WHERE id = ?').run(
    nextStatus,
    now,
    incidentId
  );
  return mapIncidentRow(db.prepare('SELECT * FROM smtp_transport_incidents WHERE id = ?').get(incidentId));
}
