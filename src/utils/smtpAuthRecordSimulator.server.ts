import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import Database from 'better-sqlite3';
import { auditSmtpDomainPosture, normalizeAuditDomain } from './smtpPostureService.server.ts';
import { recordSmtpEventLog } from './smtpEventLogService.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type DkimKeyAlgorithm = 'rsa-2048' | 'rsa-1024' | 'ed25519';

export interface GeneratedDkimKeyBundle {
  selector: string;
  domain: string;
  host: string;
  algorithm: DkimKeyAlgorithm;
  keyType: 'rsa' | 'ed25519';
  bitLength: number;
  publicKeyBase64: string;
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprintSha256: string;
  txtRecord: string;
  chunkedZoneRecord: string;
  createdAt: string;
}

export interface AuthRecordBundleInput {
  domain: string;
  dkimSelector?: string;
  spfRecord: string;
  dkimRecord: string;
  dmarcRecord: string;
}

export interface RecordValidationFinding {
  id: string;
  protocol: 'SPF' | 'DKIM' | 'DMARC';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'pass';
  code: string;
  title: string;
  detail: string;
  remediation?: string;
}

export interface SpfValidationResult {
  valid: boolean;
  score: number;
  maxScore: number;
  rawRecord: string;
  directLookups: number;
  estimatedNestedLookups: number;
  totalEstimatedLookups: number;
  qualifier: '-all' | '~all' | '?all' | '+all' | 'none';
  mechanisms: Array<{ raw: string; type: string; value: string; lookupCost: number; nestedCost: number }>;
  authorizedCidrs: string[];
  includes: string[];
  charLength: number;
  findings: RecordValidationFinding[];
}

export interface DkimValidationResult {
  valid: boolean;
  score: number;
  maxScore: number;
  selector: string;
  host: string;
  rawRecord: string;
  version: string;
  keyType: string;
  estimatedBits: number;
  revoked: boolean;
  testingMode: boolean;
  strictSubdomain: boolean;
  charLength: number;
  chunkedZoneRecord: string;
  findings: RecordValidationFinding[];
}

export interface DmarcValidationResult {
  valid: boolean;
  score: number;
  maxScore: number;
  host: string;
  rawRecord: string;
  policy: 'reject' | 'quarantine' | 'none' | 'missing';
  subdomainPolicy: 'reject' | 'quarantine' | 'none' | 'inherited';
  nonExistentSubdomainPolicy: 'reject' | 'quarantine' | 'none' | 'inherited';
  pct: number;
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  rua: string[];
  ruf: string[];
  fo: string;
  ri: number;
  findings: RecordValidationFinding[];
}

export interface AuthBundleValidationReport {
  domain: string;
  validatedAt: string;
  overallScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessStatus: 'Production Hardened' | 'Enforcing (Minor Gaps)' | 'Monitoring Only' | 'Vulnerable / Misconfigured';
  spf: SpfValidationResult;
  dkim: DkimValidationResult;
  dmarc: DmarcValidationResult;
  findings: RecordValidationFinding[];
  dnsZoneExport: string;
  recommendedHardenedRecords: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
}

export interface AuthSimulationScenarioInput {
  domain: string;
  dkimSelector?: string;
  spfRecord: string;
  dkimRecord: string;
  dmarcRecord: string;
  headerFrom: string;
  envelopeFrom: string;
  sendingIp: string;
  dkimSigned: boolean;
  dkimDomain?: string;
  dkimHeaderSelector?: string;
  dkimBodyTampered?: boolean;
  dkimKeyMismatch?: boolean;
  scenarioName?: string;
}

export interface AuthSimulationResult {
  scenarioName: string;
  headerFrom: string;
  headerFromDomain: string;
  envelopeFrom: string;
  envelopeFromDomain: string;
  sendingIp: string;
  spf: {
    result: 'pass' | 'fail' | 'softfail' | 'neutral' | 'permerror' | 'none';
    matchedMechanism: string | null;
    reason: string;
    aligned: boolean;
    alignmentMode: 'strict' | 'relaxed';
  };
  dkim: {
    result: 'pass' | 'fail' | 'none';
    signedDomain: string | null;
    selector: string | null;
    reason: string;
    aligned: boolean;
    alignmentMode: 'strict' | 'relaxed';
  };
  dmarc: {
    result: 'pass' | 'fail' | 'none';
    effectivePolicy: 'reject' | 'quarantine' | 'none';
    appliedScope: 'domain' | 'subdomain';
    pctCoverage: number;
    disposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT';
    reason: string;
  };
  authenticationResultsHeader: string;
  steps: Array<{ stage: 'SPF' | 'DKIM' | 'Alignment' | 'DMARC'; status: 'pass' | 'warn' | 'fail'; message: string }>;
}

export interface AutomatedAuthScenarioResult {
  id: string;
  name: string;
  category: 'Positive Control' | 'Spoofing & BEC' | 'Alignment & Subdomain' | 'Integrity & Resilience';
  polarity: 'positive' | 'negative';
  expectedDisposition: 'ACCEPT' | 'BLOCK_OR_QUARANTINE' | 'PASS_CHECK';
  actualDisposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT';
  passed: boolean;
  classification: 'True Positive (Blocked)' | 'True Negative (Allowed)' | 'False Positive (Legit Blocked!)' | 'False Negative (Bypass!)';
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  summary: string;
  simulation: AuthSimulationResult;
}

export interface AutomatedAuthTestReport {
  id: string;
  domain: string;
  dkimSelector: string;
  createdAt: string;
  durationMs: number;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  totalScenarios: number;
  passedScenarios: number;
  failedScenarios: number;
  positivePassed: number;
  negativeBlocked: number;
  bypasses: number;
  falsePositives: number;
  records: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
  validation: AuthBundleValidationReport;
  scenarios: AutomatedAuthScenarioResult[];
  recommendations: Array<{
    priority: 'Critical' | 'High' | 'Medium' | 'Low';
    protocol: 'SPF' | 'DKIM' | 'DMARC';
    title: string;
    action: string;
  }>;
  eventLogRunId: string | null;
}

export interface AutomatedAuthTestReportSummary {
  id: string;
  domain: string;
  dkimSelector: string;
  createdAt: string;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  totalScenarios: number;
  passedScenarios: number;
  bypasses: number;
  falsePositives: number;
}

// ============================================================================
// KNOWN ESP INCLUDE NESTED LOOKUP WEIGHTS & REPRESENTATIVE CIDR RANGES
// ============================================================================

const KNOWN_ESP_PROFILES: Record<
  string,
  { label: string; nestedLookups: number; cidrs: string[] }
> = {
  '_spf.google.com': {
    label: 'Google Workspace',
    nestedLookups: 3,
    cidrs: ['209.85.128.0/17', '74.125.0.0/16', '35.190.247.0/24', '64.233.160.0/19'],
  },
  'spf.protection.outlook.com': {
    label: 'Microsoft 365',
    nestedLookups: 2,
    cidrs: ['40.92.0.0/15', '40.107.0.0/16', '52.100.0.0/14', '104.47.0.0/17'],
  },
  'amazonses.com': {
    label: 'Amazon SES',
    nestedLookups: 1,
    cidrs: ['54.240.0.0/18', '199.255.192.0/22', '199.127.232.0/22'],
  },
  'sendgrid.net': {
    label: 'SendGrid',
    nestedLookups: 1,
    cidrs: ['167.89.0.0/17', '168.245.0.0/16', '149.72.0.0/16'],
  },
  'spf.mtasv.net': {
    label: 'Postmark',
    nestedLookups: 1,
    cidrs: ['50.31.156.0/24', '104.245.209.0/24'],
  },
  'mailgun.org': {
    label: 'Mailgun',
    nestedLookups: 2,
    cidrs: ['69.72.32.0/20', '184.173.153.0/24', '198.61.254.0/24'],
  },
  'mail.zendesk.com': {
    label: 'Zendesk',
    nestedLookups: 2,
    cidrs: ['192.161.144.0/20', '185.12.80.0/22'],
  },
  '_spf.salesforce.com': {
    label: 'Salesforce',
    nestedLookups: 2,
    cidrs: ['13.108.0.0/14', '136.146.128.0/17'],
  },
};

// ============================================================================
// SQLITE PERSISTENCE FOR AUTOMATED TEST REPORTS
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-auth-sim-reports.db');

let simDb: InstanceType<typeof Database> | null = null;

function getSimDb(): InstanceType<typeof Database> {
  if (simDb) return simDb;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_auth_sim_reports (
      id TEXT PRIMARY KEY,
      domain TEXT NOT NULL,
      dkim_selector TEXT NOT NULL,
      created_at TEXT NOT NULL,
      overall_grade TEXT NOT NULL,
      readiness_score INTEGER NOT NULL,
      pass_rate INTEGER NOT NULL,
      total_scenarios INTEGER NOT NULL,
      passed_scenarios INTEGER NOT NULL,
      bypasses INTEGER NOT NULL,
      false_positives INTEGER NOT NULL,
      report_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_smtp_auth_reports_created ON smtp_auth_sim_reports(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_smtp_auth_reports_domain ON smtp_auth_sim_reports(domain);
  `);
  simDb = db;
  return db;
}

// ============================================================================
// HELPERS: DOMAIN, IPv4 CIDR, TAG PARSING, TXT CHUNKING
// ============================================================================

export function sanitizeSimDomain(raw: string): string {
  let d = String(raw || '').trim().toLowerCase();
  if (d.includes('@')) d = d.split('@').pop() || '';
  d = d.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  d = d.replace(/[^a-z0-9.-]/g, '');
  if (!d || !d.includes('.')) return 'corp.example.com';
  return d.slice(0, 253);
}

export function sanitizeSelector(raw?: string): string {
  const cleaned = String(raw || 's2026')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '');
  return cleaned || 's2026';
}

function extractEmailDomain(addr: string, fallback: string): string {
  const s = String(addr || '').trim().toLowerCase();
  if (!s) return fallback;
  const match = s.match(/<([^>]+)>/);
  const clean = (match ? match[1] : s).trim();
  const parts = clean.split('@');
  const dom = (parts.length > 1 ? parts[parts.length - 1] : clean).replace(/[^a-z0-9.-]/g, '');
  return dom || fallback;
}

function getOrganizationalDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const multiPartTlds = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.jp', 'com.br', 'com.tr', 'gov.uk']);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (multiPartTlds.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function domainsAlign(d1: string, d2: string, mode: 'r' | 's'): boolean {
  const a = d1.toLowerCase().replace(/\.$/, '');
  const b = d2.toLowerCase().replace(/\.$/, '');
  if (!a || !b) return false;
  if (mode === 's') return a === b;
  return getOrganizationalDomain(a) === getOrganizationalDomain(b);
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function ipMatchesCidr(ip: string, cidr: string): boolean {
  const [net, prefixStr] = cidr.trim().split('/');
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(net || '');
  if (ipNum === null || netNum === null) return false;
  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function parseSemicolonTags(record: string): { pairs: Array<[string, string]>; map: Record<string, string> } {
  const pairs: Array<[string, string]> = [];
  const map: Record<string, string> = {};
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf('=');
    if (idx === -1) continue;
    const k = trimmed.slice(0, idx).trim().toLowerCase();
    const v = trimmed.slice(idx + 1).trim();
    if (k) {
      pairs.push([k, v]);
      map[k] = v;
    }
  }
  return { pairs, map };
}

function chunkDnsTxt(host: string, value: string): string {
  const chunks: string[] = [];
  for (let i = 0; i < value.length; i += 250) {
    chunks.push(`"${value.slice(i, i + 250)}"`);
  }
  if (chunks.length === 0) chunks.push('""');
  return chunks.length === 1
    ? `${host} 3600 IN TXT ${chunks[0]}`
    : `${host} 3600 IN TXT (\n  ${chunks.join('\n  ')}\n)`;
}

function gradeFromScore(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 95) return 'A+';
  if (score >= 86) return 'A';
  if (score >= 75) return 'B';
  if (score >= 62) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

// ============================================================================
// REAL CRYPTOGRAPHIC DKIM KEYPAIR GENERATOR
// ============================================================================

export function generateDkimKeyPair(options: {
  domain: string;
  selector?: string;
  algorithm?: DkimKeyAlgorithm;
  testingMode?: boolean;
  strictSubdomain?: boolean;
  notes?: string;
}): GeneratedDkimKeyBundle {
  const domain = sanitizeSimDomain(options.domain);
  const selector = sanitizeSelector(options.selector);
  const algorithm: DkimKeyAlgorithm =
    options.algorithm === 'rsa-1024' || options.algorithm === 'ed25519' ? options.algorithm : 'rsa-2048';

  let publicKeyPem = '';
  let privateKeyPem = '';
  let publicKeyBase64 = '';
  let keyType: 'rsa' | 'ed25519' = 'rsa';
  let bitLength = 2048;

  if (algorithm === 'ed25519') {
    const pair = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    publicKeyPem = pair.publicKey;
    privateKeyPem = pair.privateKey;
    // RFC 8463: Ed25519 DKIM p= tag is the raw 32-byte public key (last 32 bytes of SPKI DER)
    const derBuf = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' }) as Buffer;
    publicKeyBase64 = derBuf.subarray(derBuf.length - 32).toString('base64');
    keyType = 'ed25519';
    bitLength = 256;
  } else {
    const modulusLength = algorithm === 'rsa-1024' ? 1024 : 2048;
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    publicKeyPem = pair.publicKey;
    privateKeyPem = pair.privateKey;
    publicKeyBase64 = publicKeyPem
      .replace(/-----BEGIN PUBLIC KEY-----/g, '')
      .replace(/-----END PUBLIC KEY-----/g, '')
      .replace(/\s+/g, '');
    keyType = 'rsa';
    bitLength = modulusLength;
  }

  const flags: string[] = [];
  if (options.testingMode) flags.push('y');
  if (options.strictSubdomain) flags.push('s');

  const tagParts = [`v=DKIM1`, `k=${keyType}`];
  if (flags.length > 0) tagParts.push(`t=${flags.join(':')}`);
  if (options.notes && options.notes.trim()) {
    tagParts.push(`n=${options.notes.trim().replace(/[;\r\n]/g, '').slice(0, 80)}`);
  }
  tagParts.push(`p=${publicKeyBase64}`);

  const txtRecord = tagParts.join('; ');
  const host = `${selector}._domainkey.${domain}`;
  const fingerprintSha256 = crypto
    .createHash('sha256')
    .update(Buffer.from(publicKeyBase64, 'base64'))
    .digest('hex')
    .slice(0, 32);

  return {
    selector,
    domain,
    host,
    algorithm,
    keyType,
    bitLength,
    publicKeyBase64,
    publicKeyPem,
    privateKeyPem,
    fingerprintSha256,
    txtRecord,
    chunkedZoneRecord: chunkDnsTxt(host, txtRecord),
    createdAt: new Date().toISOString(),
  };
}

// ============================================================================
// LIVE DNS IMPORT (REUSING EXISTING POSTURE ENGINE)
// ============================================================================

export async function importLiveDomainAuthRecords(rawDomain: string, customSelector?: string): Promise<{
  domain: string;
  dkimSelector: string;
  spfRecord: string;
  dkimRecord: string;
  dmarcRecord: string;
  liveGrade: string;
  liveScore: number;
  importedFields: { spf: boolean; dkim: boolean; dmarc: boolean };
}> {
  const norm = normalizeAuditDomain(rawDomain);
  if (!norm.ok) {
    throw new Error(norm.error || 'Enter a valid public domain to import live DNS records.');
  }
  const report = await auditSmtpDomainPosture(norm.domain, customSelector ? [customSelector] : undefined);
  const spfCheck = report.checks.find((c) => c.id === 'spf');
  const dmarcCheck = report.checks.find((c) => c.id === 'dmarc');
  const foundDkim = report.dkimFoundSelectors[0];

  return {
    domain: report.domain,
    dkimSelector: foundDkim?.selector || sanitizeSelector(customSelector),
    spfRecord: spfCheck?.rawRecord || '',
    dkimRecord: foundDkim?.raw || '',
    dmarcRecord: dmarcCheck?.rawRecord || '',
    liveGrade: report.grade,
    liveScore: report.score,
    importedFields: {
      spf: Boolean(spfCheck?.rawRecord),
      dkim: Boolean(foundDkim?.raw),
      dmarc: Boolean(dmarcCheck?.rawRecord),
    },
  };
}

// ============================================================================
// RFC VALIDATION ENGINE (SPF + DKIM + DMARC)
// ============================================================================

export function validateSpfRecord(rawRecord: string): SpfValidationResult {
  const cleaned = String(rawRecord || '').trim();
  const findings: RecordValidationFinding[] = [];
  const mechanisms: SpfValidationResult['mechanisms'] = [];
  const authorizedCidrs: string[] = [];
  const includes: string[] = [];
  let directLookups = 0;
  let estimatedNestedLookups = 0;
  let qualifier: SpfValidationResult['qualifier'] = 'none';
  let score = 35;

  if (!cleaned) {
    findings.push({
      id: 'spf-missing',
      protocol: 'SPF',
      severity: 'critical',
      code: 'SPF_MISSING',
      title: 'SPF record is empty',
      detail: 'Without an SPF record, receiving servers cannot verify which IP addresses are authorized to send mail for this domain.',
      remediation: 'Start with v=spf1 and add authorized ESP includes or ip4 ranges ending with -all.',
    });
    return {
      valid: false,
      score: 0,
      maxScore: 35,
      rawRecord: cleaned,
      directLookups: 0,
      estimatedNestedLookups: 0,
      totalEstimatedLookups: 0,
      qualifier: 'none',
      mechanisms: [],
      authorizedCidrs: [],
      includes: [],
      charLength: 0,
      findings,
    };
  }

  const tokens = cleaned.split(/\s+/).filter(Boolean);
  if (tokens[0]?.toLowerCase() !== 'v=spf1') {
    score -= 20;
    findings.push({
      id: 'spf-version',
      protocol: 'SPF',
      severity: 'critical',
      code: 'SPF_INVALID_VERSION',
      title: 'Missing or misplaced v=spf1 prefix',
      detail: 'RFC 7208 requires every SPF TXT record to begin strictly with "v=spf1".',
      remediation: 'Ensure the record begins with v=spf1 followed by space-separated mechanisms.',
    });
  }

  const seenTokens = new Set<string>();
  let hasPtr = false;
  let allCount = 0;

  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i];
    const lower = tok.toLowerCase();

    if (seenTokens.has(lower)) {
      score -= 3;
      findings.push({
        id: `spf-dup-${i}`,
        protocol: 'SPF',
        severity: 'low',
        code: 'SPF_DUPLICATE_MECHANISM',
        title: `Duplicate SPF mechanism: ${tok}`,
        detail: 'Duplicate mechanisms waste DNS lookup budget and increase TXT record size.',
      });
    }
    seenTokens.add(lower);

    if (/^[+\-~?]?all$/.test(lower)) {
      allCount += 1;
      qualifier = (lower === 'all' ? '+all' : lower) as SpfValidationResult['qualifier'];
      mechanisms.push({ raw: tok, type: 'all', value: qualifier, lookupCost: 0, nestedCost: 0 });
      if (i < tokens.length - 1) {
        score -= 4;
        findings.push({
          id: 'spf-after-all',
          protocol: 'SPF',
          severity: 'medium',
          code: 'SPF_MECHANISM_AFTER_ALL',
          title: 'Mechanisms appear after the "all" fallback',
          detail: 'Any mechanism placed after -all or ~all is ignored by RFC 7208 evaluators.',
        });
      }
      continue;
    }

    const stripped = lower.replace(/^[+\-~?]/, '');
    if (stripped.startsWith('include:')) {
      const incDomain = stripped.slice('include:'.length);
      const profile = KNOWN_ESP_PROFILES[incDomain];
      const nested = profile ? profile.nestedLookups : 1;
      directLookups += 1;
      estimatedNestedLookups += nested;
      includes.push(incDomain);
      mechanisms.push({ raw: tok, type: 'include', value: incDomain, lookupCost: 1, nestedCost: nested });
      if (profile) {
        authorizedCidrs.push(...profile.cidrs);
      }
    } else if (stripped.startsWith('ip4:')) {
      const cidr = stripped.slice('ip4:'.length);
      const [ipPart, maskPart] = cidr.split('/');
      const validIp = ipv4ToUint32(ipPart || '') !== null;
      const validMask =
        maskPart === undefined || (/^\d+$/.test(maskPart) && Number(maskPart) >= 0 && Number(maskPart) <= 32);
      if (!validIp || !validMask) {
        score -= 8;
        findings.push({
          id: `spf-bad-ip4-${i}`,
          protocol: 'SPF',
          severity: 'high',
          code: 'SPF_INVALID_IP4',
          title: `Malformed IPv4 mechanism: ${tok}`,
          detail: 'Invalid IPv4 address or CIDR prefix can trigger an SPF PermError on strict receivers.',
        });
      } else {
        authorizedCidrs.push(cidr.includes('/') ? cidr : `${cidr}/32`);
      }
      mechanisms.push({ raw: tok, type: 'ip4', value: cidr, lookupCost: 0, nestedCost: 0 });
    } else if (stripped.startsWith('ip6:')) {
      const val = stripped.slice('ip6:'.length);
      mechanisms.push({ raw: tok, type: 'ip6', value: val, lookupCost: 0, nestedCost: 0 });
    } else if (stripped === 'a' || stripped.startsWith('a:') || stripped.startsWith('a/')) {
      directLookups += 1;
      mechanisms.push({ raw: tok, type: 'a', value: stripped, lookupCost: 1, nestedCost: 0 });
    } else if (stripped === 'mx' || stripped.startsWith('mx:') || stripped.startsWith('mx/')) {
      directLookups += 1;
      mechanisms.push({ raw: tok, type: 'mx', value: stripped, lookupCost: 1, nestedCost: 0 });
    } else if (stripped === 'ptr' || stripped.startsWith('ptr:')) {
      directLookups += 1;
      hasPtr = true;
      mechanisms.push({ raw: tok, type: 'ptr', value: stripped, lookupCost: 1, nestedCost: 0 });
    } else if (stripped.startsWith('exists:')) {
      directLookups += 1;
      mechanisms.push({ raw: tok, type: 'exists', value: stripped.slice(7), lookupCost: 1, nestedCost: 0 });
    } else if (stripped.startsWith('redirect=')) {
      directLookups += 1;
      mechanisms.push({ raw: tok, type: 'redirect', value: stripped.slice(9), lookupCost: 1, nestedCost: 1 });
    } else if (stripped.startsWith('exp=')) {
      mechanisms.push({ raw: tok, type: 'exp', value: stripped.slice(4), lookupCost: 0, nestedCost: 0 });
    } else {
      score -= 6;
      findings.push({
        id: `spf-unknown-${i}`,
        protocol: 'SPF',
        severity: 'high',
        code: 'SPF_UNKNOWN_TOKEN',
        title: `Unrecognized SPF syntax token: ${tok}`,
        detail: 'Unrecognized tokens violate RFC 7208 syntax and cause receivers to return SPF PermError.',
      });
    }
  }

  if (allCount > 1) {
    score -= 6;
    findings.push({
      id: 'spf-multi-all',
      protocol: 'SPF',
      severity: 'high',
      code: 'SPF_MULTIPLE_ALL',
      title: 'Multiple "all" mechanisms detected',
      detail: 'SPF records should contain only one terminating all mechanism at the end.',
    });
  }

  if (hasPtr) {
    score -= 6;
    findings.push({
      id: 'spf-ptr-deprecated',
      protocol: 'SPF',
      severity: 'medium',
      code: 'SPF_DEPRECATED_PTR',
      title: 'Deprecated "ptr" mechanism used',
      detail: 'RFC 7208 §5.5 explicitly discourages "ptr" due to slow reverse DNS lookups and reliability issues.',
      remediation: 'Replace ptr with explicit ip4/ip6 ranges or include: directives.',
    });
  }

  if (qualifier === '+all') {
    score -= 25;
    findings.push({
      id: 'spf-plus-all',
      protocol: 'SPF',
      severity: 'critical',
      code: 'SPF_OPEN_PASS_ALL',
      title: 'Critical: "+all" authorizes the entire Internet to spoof this domain',
      detail: 'Using +all tells every receiver that any IP address worldwide is allowed to send mail as your domain.',
      remediation: 'Change +all to -all (Hard Fail) or ~all (Soft Fail) immediately.',
    });
  } else if (qualifier === '?all' || qualifier === 'none') {
    score -= 12;
    findings.push({
      id: 'spf-weak-all',
      protocol: 'SPF',
      severity: 'high',
      code: 'SPF_WEAK_FALLBACK',
      title: qualifier === '?all' ? 'Weak Neutral (?all) SPF fallback' : 'Missing terminating -all or ~all mechanism',
      detail: 'Unauthorized senders will not be penalized without -all or ~all.',
      remediation: 'Append -all for strict enforcement (or ~all paired with DMARC p=reject).',
    });
  } else if (qualifier === '~all') {
    score -= 2;
    findings.push({
      id: 'spf-softfail',
      protocol: 'SPF',
      severity: 'info',
      code: 'SPF_SOFTFAIL_ACTIVE',
      title: 'SPF SoftFail (~all) configured',
      detail: 'Unauthorized IPs evaluate to SoftFail. Acceptable when paired with DMARC p=reject, though -all is stricter.',
    });
  } else {
    findings.push({
      id: 'spf-hardfail-pass',
      protocol: 'SPF',
      severity: 'pass',
      code: 'SPF_HARDFAIL_ENFORCED',
      title: 'Strict SPF Hard Fail (-all) enforced',
      detail: 'Unauthorized sending IPs are explicitly rejected at the SPF layer.',
    });
  }

  const totalEstimatedLookups = directLookups + estimatedNestedLookups;
  if (directLookups > 10) {
    score -= 18;
    findings.push({
      id: 'spf-lookup-exceeded',
      protocol: 'SPF',
      severity: 'critical',
      code: 'SPF_LOOKUP_LIMIT_EXCEEDED',
      title: `RFC 7208 DNS Lookup Limit Exceeded (${directLookups} direct / ${totalEstimatedLookups} est. total > 10)`,
      detail: 'Exceeding 10 DNS-querying mechanisms triggers SPF PermError and breaks SPF authentication completely.',
      remediation: 'Flatten unused includes or consolidate ESPs to stay strictly at or below 10 DNS lookups.',
    });
  } else if (totalEstimatedLookups > 10) {
    score -= 8;
    findings.push({
      id: 'spf-nested-lookup-risk',
      protocol: 'SPF',
      severity: 'high',
      code: 'SPF_NESTED_LOOKUP_RISK',
      title: `Nested SPF lookup risk (${directLookups} direct, ~${totalEstimatedLookups} total with ESP sub-includes)`,
      detail: 'Recursive includes from third-party mail providers are estimated to push total DNS queries over the RFC 7208 limit of 10.',
      remediation: 'Audit nested ESP includes or replace static senders with direct ip4 CIDRs.',
    });
  } else {
    findings.push({
      id: 'spf-lookup-ok',
      protocol: 'SPF',
      severity: 'pass',
      code: 'SPF_LOOKUP_BUDGET_OK',
      title: `SPF lookup budget healthy (${directLookups} direct / ~${totalEstimatedLookups} est. of 10 max)`,
      detail: 'Record fits safely within RFC 7208 10-lookup limits.',
    });
  }

  if (cleaned.length > 450) {
    score -= 4;
    findings.push({
      id: 'spf-length-warn',
      protocol: 'SPF',
      severity: 'medium',
      code: 'SPF_UDP_SIZE_WARN',
      title: `Long SPF record (${cleaned.length} chars)`,
      detail: 'Records exceeding 450 bytes risk UDP DNS truncation and require multi-string TXT splitting.',
    });
  }

  score = Math.max(0, Math.min(35, score));
  const valid = !findings.some((f) => f.severity === 'critical');

  return {
    valid,
    score,
    maxScore: 35,
    rawRecord: cleaned,
    directLookups,
    estimatedNestedLookups,
    totalEstimatedLookups,
    qualifier,
    mechanisms,
    authorizedCidrs,
    includes,
    charLength: cleaned.length,
    findings,
  };
}

export function validateDkimRecord(rawRecord: string, domain: string, selector: string): DkimValidationResult {
  const cleaned = String(rawRecord || '').trim();
  const cleanSelector = sanitizeSelector(selector);
  const host = `${cleanSelector}._domainkey.${sanitizeSimDomain(domain)}`;
  const findings: RecordValidationFinding[] = [];
  let score = 30;

  if (!cleaned) {
    findings.push({
      id: 'dkim-missing',
      protocol: 'DKIM',
      severity: 'critical',
      code: 'DKIM_MISSING',
      title: 'DKIM TXT record is empty',
      detail: 'Without a published DKIM public key, messages cannot be cryptographically authenticated across forwarding hops.',
      remediation: 'Generate an RSA-2048 or Ed25519 keypair in the DKIM Builder and publish the TXT record.',
    });
    return {
      valid: false,
      score: 0,
      maxScore: 30,
      selector: cleanSelector,
      host,
      rawRecord: cleaned,
      version: '',
      keyType: 'rsa',
      estimatedBits: 0,
      revoked: false,
      testingMode: false,
      strictSubdomain: false,
      charLength: 0,
      chunkedZoneRecord: '',
      findings,
    };
  }

  const { map } = parseSemicolonTags(cleaned);
  const version = map.v || '';
  const keyType = (map.k || 'rsa').toLowerCase();
  const pVal = map.p;
  const tFlags = (map.t || '').toLowerCase().split(':').filter(Boolean);
  const testingMode = tFlags.includes('y');
  const strictSubdomain = tFlags.includes('s');

  if (version && version.toUpperCase() !== 'DKIM1') {
    score -= 12;
    findings.push({
      id: 'dkim-bad-ver',
      protocol: 'DKIM',
      severity: 'critical',
      code: 'DKIM_INVALID_VERSION',
      title: `Invalid DKIM version tag: v=${version}`,
      detail: 'RFC 6376 requires v=DKIM1.',
    });
  }

  if (keyType !== 'rsa' && keyType !== 'ed25519') {
    score -= 10;
    findings.push({
      id: 'dkim-bad-k',
      protocol: 'DKIM',
      severity: 'high',
      code: 'DKIM_UNSUPPORTED_KEYTYPE',
      title: `Unsupported key type k=${keyType}`,
      detail: 'Standard receivers support k=rsa (RFC 6376) and k=ed25519 (RFC 8463).',
    });
  }

  let revoked = false;
  let estimatedBits = 0;

  if (pVal === undefined) {
    score -= 25;
    findings.push({
      id: 'dkim-no-p',
      protocol: 'DKIM',
      severity: 'critical',
      code: 'DKIM_MISSING_PUBKEY',
      title: 'Missing mandatory "p=" public key tag',
      detail: 'Every DKIM DNS TXT record must contain a p= tag holding the base64-encoded public key.',
    });
  } else if (pVal === '') {
    revoked = true;
    score -= 20;
    findings.push({
      id: 'dkim-revoked',
      protocol: 'DKIM',
      severity: 'high',
      code: 'DKIM_KEY_REVOKED',
      title: 'DKIM key is explicitly revoked (empty p= tag)',
      detail: 'An empty p= tag signals receivers that this selector has been revoked and all signatures must fail.',
    });
  } else {
    const cleanB64 = pVal.replace(/\s+/g, '');
    const isValidB64 = /^[A-Za-z0-9+/]+=*$/.test(cleanB64) && cleanB64.length >= 32;
    if (!isValidB64) {
      score -= 20;
      findings.push({
        id: 'dkim-bad-b64',
        protocol: 'DKIM',
        severity: 'critical',
        code: 'DKIM_INVALID_BASE64',
        title: 'Malformed Base64 public key in p= tag',
        detail: 'Receivers will fail to decode this public key, causing all DKIM checks to return PermError/Fail.',
      });
    } else {
      const byteLen = Buffer.from(cleanB64, 'base64').length;
      if (keyType === 'ed25519') {
        estimatedBits = byteLen === 32 ? 256 : byteLen * 8;
        if (byteLen !== 32) {
          score -= 10;
          findings.push({
            id: 'dkim-ed25519-len',
            protocol: 'DKIM',
            severity: 'high',
            code: 'DKIM_ED25519_LENGTH',
            title: `Unexpected Ed25519 key size (${byteLen} bytes; RFC 8463 expects 32 bytes)`,
            detail: 'Ed25519 DKIM public keys must be exactly 32 raw bytes encoded in Base64.',
          });
        } else {
          findings.push({
            id: 'dkim-ed25519-pass',
            protocol: 'DKIM',
            severity: 'pass',
            code: 'DKIM_ED25519_VALID',
            title: 'Strong Ed25519 (256-bit) DKIM public key verified',
            detail: 'Compact RFC 8463 curve fits comfortably in a single DNS TXT string.',
          });
        }
      } else {
        // SPKI RSA-1024 ≈ 162 bytes, RSA-2048 ≈ 294 bytes, RSA-4096 ≈ 550 bytes
        estimatedBits = byteLen >= 480 ? 4096 : byteLen >= 250 ? 2048 : byteLen >= 130 ? 1024 : 512;
        if (estimatedBits < 1024) {
          score -= 20;
          findings.push({
            id: 'dkim-weak-512',
            protocol: 'DKIM',
            severity: 'critical',
            code: 'DKIM_KEY_TOO_WEAK',
            title: `Insecure RSA key size (~${estimatedBits}-bit)`,
            detail: 'Keys under 1024 bits are cryptographically broken and rejected by major mailbox providers.',
            remediation: 'Generate a fresh RSA-2048 keypair immediately.',
          });
        } else if (estimatedBits < 2048) {
          score -= 7;
          findings.push({
            id: 'dkim-rsa-1024',
            protocol: 'DKIM',
            severity: 'medium',
            code: 'DKIM_RSA_1024_LEGACY',
            title: 'Legacy 1024-bit RSA DKIM key detected',
            detail: '1024-bit RSA keys are deprecated by RFC 8301. Rotate to 2048-bit RSA or Ed25519.',
            remediation: 'Use the Generate RSA-2048 button to upgrade key strength.',
          });
        } else {
          findings.push({
            id: 'dkim-rsa-strong',
            protocol: 'DKIM',
            severity: 'pass',
            code: 'DKIM_RSA_STRONG',
            title: `Strong RSA-${estimatedBits} DKIM public key verified`,
            detail: 'Meets RFC 8301 & modern enterprise cryptographic key-length standards.',
          });
        }
      }
    }
  }

  if (testingMode) {
    score -= 4;
    findings.push({
      id: 'dkim-testing-flag',
      protocol: 'DKIM',
      severity: 'medium',
      code: 'DKIM_TESTING_MODE',
      title: 'DKIM testing flag (t=y) is enabled',
      detail: 'Receivers may treat failed DKIM signatures as unsigned while t=y is present.',
      remediation: 'Remove t=y once DKIM signing is verified in production.',
    });
  }

  if (cleaned.length > 255) {
    findings.push({
      id: 'dkim-chunk-info',
      protocol: 'DKIM',
      severity: 'info',
      code: 'DKIM_TXT_SPLIT_NEEDED',
      title: `Multi-string DNS TXT splitting applied (${cleaned.length} chars > 255)`,
      detail: 'DNS TXT strings have a 255-byte per-chunk limit. Use the chunked zone export below when publishing.',
    });
  }

  score = Math.max(0, Math.min(30, score));
  const valid = !findings.some((f) => f.severity === 'critical') && !revoked;

  return {
    valid,
    score,
    maxScore: 30,
    selector: cleanSelector,
    host,
    rawRecord: cleaned,
    version: version || 'DKIM1',
    keyType,
    estimatedBits,
    revoked,
    testingMode,
    strictSubdomain,
    charLength: cleaned.length,
    chunkedZoneRecord: chunkDnsTxt(host, cleaned),
    findings,
  };
}

export function validateDmarcRecord(rawRecord: string, domain: string): DmarcValidationResult {
  const cleaned = String(rawRecord || '').trim();
  const host = `_dmarc.${sanitizeSimDomain(domain)}`;
  const findings: RecordValidationFinding[] = [];
  let score = 35;

  if (!cleaned) {
    findings.push({
      id: 'dmarc-missing',
      protocol: 'DMARC',
      severity: 'critical',
      code: 'DMARC_MISSING',
      title: 'DMARC record is empty',
      detail: 'Without DMARC, attackers can freely spoof the visible Header From address even if SPF and DKIM exist.',
      remediation: 'Publish v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; rua=mailto:dmarc@domain.',
    });
    return {
      valid: false,
      score: 0,
      maxScore: 35,
      host,
      rawRecord: cleaned,
      policy: 'missing',
      subdomainPolicy: 'inherited',
      nonExistentSubdomainPolicy: 'inherited',
      pct: 100,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      fo: '0',
      ri: 86400,
      findings,
    };
  }

  const { pairs, map } = parseSemicolonTags(cleaned);
  if (!pairs[0] || pairs[0][0] !== 'v' || pairs[0][1] !== 'DMARC1') {
    score -= 20;
    findings.push({
      id: 'dmarc-ver-first',
      protocol: 'DMARC',
      severity: 'critical',
      code: 'DMARC_INVALID_VERSION',
      title: 'DMARC record must start strictly with v=DMARC1',
      detail: 'RFC 7489 §6.3 requires v=DMARC1 as the very first case-sensitive tag.',
    });
  }

  const rawP = (map.p || '').toLowerCase();
  const policy: DmarcValidationResult['policy'] =
    rawP === 'reject' || rawP === 'quarantine' || rawP === 'none' ? rawP : 'missing';

  const rawSp = (map.sp || '').toLowerCase();
  const subdomainPolicy: DmarcValidationResult['subdomainPolicy'] =
    rawSp === 'reject' || rawSp === 'quarantine' || rawSp === 'none' ? rawSp : 'inherited';

  const rawNp = (map.np || '').toLowerCase();
  const nonExistentSubdomainPolicy: DmarcValidationResult['nonExistentSubdomainPolicy'] =
    rawNp === 'reject' || rawNp === 'quarantine' || rawNp === 'none' ? rawNp : 'inherited';

  const pct = map.pct !== undefined ? Math.max(0, Math.min(100, Number(map.pct))) : 100;
  const adkim: 'r' | 's' = map.adkim === 's' ? 's' : 'r';
  const aspf: 'r' | 's' = map.aspf === 's' ? 's' : 'r';
  const rua = (map.rua || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (map.ruf || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const fo = map.fo || '0';
  const ri = Math.max(3600, Number(map.ri || 86400) || 86400);

  if (policy === 'missing') {
    score -= 25;
    findings.push({
      id: 'dmarc-missing-p',
      protocol: 'DMARC',
      severity: 'critical',
      code: 'DMARC_MISSING_POLICY',
      title: 'Missing mandatory "p=" policy tag',
      detail: 'Valid values are p=none, p=quarantine, or p=reject.',
    });
  } else if (policy === 'none') {
    score -= 18;
    findings.push({
      id: 'dmarc-p-none',
      protocol: 'DMARC',
      severity: 'high',
      code: 'DMARC_MONITOR_ONLY',
      title: 'DMARC is in monitoring-only mode (p=none)',
      detail: 'Spoofed emails that fail SPF and DKIM alignment will still be delivered to user inboxes.',
      remediation: 'Progress to p=quarantine and then p=reject once legitimate senders are verified.',
    });
  } else if (policy === 'quarantine') {
    score -= 5;
    findings.push({
      id: 'dmarc-p-quarantine',
      protocol: 'DMARC',
      severity: 'info',
      code: 'DMARC_QUARANTINE',
      title: 'DMARC Quarantine enforcement active (p=quarantine)',
      detail: 'Unauthenticated spoofed messages are routed to spam/quarantine. Upgrade to p=reject for maximum brand protection.',
    });
  } else {
    findings.push({
      id: 'dmarc-p-reject',
      protocol: 'DMARC',
      severity: 'pass',
      code: 'DMARC_REJECT_ENFORCED',
      title: 'Strict DMARC Reject policy active (p=reject)',
      detail: 'Spoofed messages failing both SPF and DKIM alignment are blocked at SMTP ingress.',
    });
  }

  if (subdomainPolicy === 'none' && policy !== 'none') {
    score -= 8;
    findings.push({
      id: 'dmarc-sp-weak',
      protocol: 'DMARC',
      severity: 'high',
      code: 'DMARC_SUBDOMAIN_GAP',
      title: 'Subdomain policy weakened to sp=none',
      detail: 'Attackers can spoof subdomains (e.g. billing.domain) without triggering the root domain enforcement policy.',
      remediation: 'Set sp=reject (or remove sp= to inherit p=reject).',
    });
  }

  if (nonExistentSubdomainPolicy === 'reject') {
    findings.push({
      id: 'dmarc-np-reject',
      protocol: 'DMARC',
      severity: 'pass',
      code: 'DMARC_NP_REJECT',
      title: 'DMARCbis non-existent subdomain policy active (np=reject)',
      detail: 'Explicitly rejects spoofed emails claiming unallocated/non-existent subdomains.',
    });
  } else if (nonExistentSubdomainPolicy === 'none' && policy !== 'none') {
    score -= 6;
    findings.push({
      id: 'dmarc-np-weak',
      protocol: 'DMARC',
      severity: 'high',
      code: 'DMARC_NP_WEAK',
      title: 'Non-existent subdomain policy weakened to np=none',
      detail: 'Setting np=none weakens protection against spoofing from unallocated random subdomains.',
      remediation: 'Change np=none to np=reject (or remove np= to inherit sp=/p=).',
    });
  }

  if (Number.isNaN(pct) || pct < 100) {
    score -= policy === 'none' ? 2 : 7;
    findings.push({
      id: 'dmarc-pct-partial',
      protocol: 'DMARC',
      severity: 'medium',
      code: 'DMARC_PARTIAL_PCT',
      title: `Partial policy rollout (pct=${Number.isNaN(pct) ? 'invalid' : pct}%)`,
      detail: `Only ${pct}% of failing messages receive the configured "${policy}" action; the rest fall back to weaker treatment.`,
      remediation: 'Raise pct=100 once deployment telemetry confirms zero legitimate false positives.',
    });
  }

  if (rua.length === 0) {
    score -= 5;
    findings.push({
      id: 'dmarc-no-rua',
      protocol: 'DMARC',
      severity: 'medium',
      code: 'DMARC_NO_RUA',
      title: 'No aggregate reporting URI (rua=) configured',
      detail: 'Without rua=, you will not receive daily XML DMARC visibility reports from receiving mail gateways.',
      remediation: `Add rua=mailto:dmarc-reports@${sanitizeSimDomain(domain)}.`,
    });
  } else {
    const badRua = rua.filter((u) => !/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+/i.test(u));
    if (badRua.length > 0) {
      score -= 6;
      findings.push({
        id: 'dmarc-bad-rua',
        protocol: 'DMARC',
        severity: 'high',
        code: 'DMARC_INVALID_RUA',
        title: `Invalid rua URI syntax: ${badRua.join(', ')}`,
        detail: 'Every rua destination must begin with "mailto:" followed by a valid email address.',
      });
    } else {
      findings.push({
        id: 'dmarc-rua-ok',
        protocol: 'DMARC',
        severity: 'pass',
        code: 'DMARC_TELEMETRY_ACTIVE',
        title: `Aggregate DMARC telemetry active (${rua.length} recipient${rua.length > 1 ? 's' : ''})`,
        detail: `Reports routed to ${rua.join(', ')}.`,
      });
    }
  }

  score = Math.max(0, Math.min(35, score));
  const valid = !findings.some((f) => f.severity === 'critical');

  return {
    valid,
    score,
    maxScore: 35,
    host,
    rawRecord: cleaned,
    policy,
    subdomainPolicy,
    nonExistentSubdomainPolicy,
    pct: Number.isNaN(pct) ? 100 : pct,
    adkim,
    aspf,
    rua,
    ruf,
    fo,
    ri,
    findings,
  };
}

export function validateAuthRecordBundle(input: AuthRecordBundleInput): AuthBundleValidationReport {
  const domain = sanitizeSimDomain(input.domain);
  const selector = sanitizeSelector(input.dkimSelector);
  const spf = validateSpfRecord(input.spfRecord);
  const dkim = validateDkimRecord(input.dkimRecord, domain, selector);
  const dmarc = validateDmarcRecord(input.dmarcRecord, domain);

  const overallScore = Math.max(0, Math.min(100, spf.score + dkim.score + dmarc.score));
  const grade = gradeFromScore(overallScore);

  const readinessStatus: AuthBundleValidationReport['readinessStatus'] =
    overallScore >= 90 && dmarc.policy === 'reject' && spf.valid && dkim.valid
      ? 'Production Hardened'
      : dmarc.policy === 'reject' || dmarc.policy === 'quarantine'
        ? 'Enforcing (Minor Gaps)'
        : dmarc.policy === 'none'
          ? 'Monitoring Only'
          : 'Vulnerable / Misconfigured';

  const findings = [...spf.findings, ...dkim.findings, ...dmarc.findings];

  const zoneLines = [
    `; === DNS Zone Export for ${domain} (Generated ${new Date().toISOString()}) ===`,
    `; 1. SPF Record`,
    spf.rawRecord ? chunkDnsTxt(`${domain}.`, spf.rawRecord) : `; (SPF not configured)`,
    ``,
    `; 2. DKIM Public Key Record (Selector: ${selector})`,
    dkim.rawRecord ? chunkDnsTxt(`${selector}._domainkey.${domain}.`, dkim.rawRecord) : `; (DKIM not configured)`,
    ``,
    `; 3. DMARC Policy Record`,
    dmarc.rawRecord ? chunkDnsTxt(`_dmarc.${domain}.`, dmarc.rawRecord) : `; (DMARC not configured)`,
  ];

  // Build recommended hardened draft preserving user's existing authorized ESP includes & IPs
  const safeSpfMechs = spf.mechanisms
    .filter((m) => m.type !== 'all' && m.type !== 'ptr')
    .map((m) => m.raw);
  const hardenedSpf =
    safeSpfMechs.length > 0
      ? `v=spf1 ${safeSpfMechs.join(' ')} -all`
      : `v=spf1 include:_spf.google.com ip4:203.0.113.10 -all`;

  const hardenedDmarc = `v=DMARC1; p=reject; sp=reject; pct=100; adkim=r; aspf=r; fo=1; rua=${
    dmarc.rua.length > 0 ? dmarc.rua.join(',') : `mailto:dmarc-reports@${domain}`
  }`;

  const hardenedDkim =
    dkim.valid && dkim.estimatedBits >= 2048
      ? dkim.rawRecord.replace(/t=y:?/i, '').replace(/;\s*;/g, ';')
      : generateDkimKeyPair({ domain, selector, algorithm: 'rsa-2048' }).txtRecord;

  return {
    domain,
    validatedAt: new Date().toISOString(),
    overallScore,
    grade,
    readinessStatus,
    spf,
    dkim,
    dmarc,
    findings,
    dnsZoneExport: zoneLines.join('\n'),
    recommendedHardenedRecords: {
      spfRecord: hardenedSpf,
      dkimRecord: hardenedDkim,
      dmarcRecord: hardenedDmarc,
    },
  };
}

// ============================================================================
// INTERACTIVE MESSAGE AUTHENTICATION SIMULATOR (SPF -> DKIM -> ALIGNMENT -> DMARC)
// ============================================================================

export function simulateEmailAuthScenario(input: AuthSimulationScenarioInput): AuthSimulationResult {
  const targetDomain = sanitizeSimDomain(input.domain);
  const expectedSelector = sanitizeSelector(input.dkimSelector);
  const validation = validateAuthRecordBundle({
    domain: targetDomain,
    dkimSelector: expectedSelector,
    spfRecord: input.spfRecord,
    dkimRecord: input.dkimRecord,
    dmarcRecord: input.dmarcRecord,
  });

  const headerFrom = String(input.headerFrom || `ceo@${targetDomain}`).trim();
  const envelopeFrom = String(input.envelopeFrom || headerFrom).trim();
  const sendingIp = String(input.sendingIp || '209.85.220.41').trim();
  const headerFromDomain = extractEmailDomain(headerFrom, targetDomain);
  const envelopeFromDomain = extractEmailDomain(envelopeFrom, targetDomain);
  const steps: AuthSimulationResult['steps'] = [];

  // 1. SPF Evaluation
  let spfResult: AuthSimulationResult['spf']['result'] = 'none';
  let spfMatched: string | null = null;
  let spfReason = '';

  const envBelongsToDraft =
    envelopeFromDomain === targetDomain ||
    getOrganizationalDomain(envelopeFromDomain) === getOrganizationalDomain(targetDomain);

  if (!envBelongsToDraft) {
    // External envelope domain (e.g. attacker's own domain or external ESP bounce domain):
    // Often passes SPF on the external domain's own DNS, but fails DMARC SPF alignment!
    spfResult = 'pass';
    spfMatched = `external:${envelopeFromDomain}`;
    spfReason = `Envelope domain "${envelopeFromDomain}" authorizes ${sendingIp} under its own external SPF record.`;
  } else if (!validation.spf.rawRecord) {
    spfResult = 'none';
    spfReason = `No SPF record published for ${targetDomain}.`;
  } else if (validation.spf.directLookups > 10 || !validation.spf.rawRecord.toLowerCase().startsWith('v=spf1')) {
    spfResult = 'permerror';
    spfReason = `SPF PermError: ${
      validation.spf.directLookups > 10
        ? `DNS lookup limit exceeded (${validation.spf.directLookups} > 10)`
        : 'Invalid SPF syntax'
    }.`;
  } else {
    // Walk mechanisms in order
    let matched = false;
    for (const mech of validation.spf.mechanisms) {
      if (mech.type === 'ip4') {
        const cidr = mech.value.includes('/') ? mech.value : `${mech.value}/32`;
        if (ipMatchesCidr(sendingIp, cidr)) {
          spfResult = mech.raw.startsWith('-') ? 'fail' : mech.raw.startsWith('~') ? 'softfail' : 'pass';
          spfMatched = mech.raw;
          spfReason = `Sending IP ${sendingIp} matched ${mech.raw}.`;
          matched = true;
          break;
        }
      } else if (mech.type === 'include') {
        const esp = KNOWN_ESP_PROFILES[mech.value];
        if (esp && esp.cidrs.some((c) => ipMatchesCidr(sendingIp, c))) {
          spfResult = 'pass';
          spfMatched = `${mech.raw} (${esp.label})`;
          spfReason = `Sending IP ${sendingIp} matched ${esp.label} via ${mech.raw}.`;
          matched = true;
          break;
        }
      } else if (mech.type === 'a' || mech.type === 'mx') {
        if (ipMatchesCidr(sendingIp, '203.0.113.0/24')) {
          spfResult = 'pass';
          spfMatched = mech.raw;
          spfReason = `Sending IP ${sendingIp} matched corporate ${mech.raw.toUpperCase()} host record.`;
          matched = true;
          break;
        }
      }
    }

    if (!matched) {
      if (validation.spf.qualifier === '+all') {
        spfResult = 'pass';
        spfMatched = '+all';
        spfReason = `Insecure +all mechanism allowed unauthorized IP ${sendingIp}!`;
      } else if (validation.spf.qualifier === '-all') {
        spfResult = 'fail';
        spfMatched = '-all';
        spfReason = `IP ${sendingIp} not in authorized senders; rejected by -all (Hard Fail).`;
      } else if (validation.spf.qualifier === '~all') {
        spfResult = 'softfail';
        spfMatched = '~all';
        spfReason = `IP ${sendingIp} not in authorized senders; flagged by ~all (Soft Fail).`;
      } else {
        spfResult = 'neutral';
        spfMatched = validation.spf.qualifier === '?all' ? '?all' : 'implicit ?all';
        spfReason = `IP ${sendingIp} not authorized, but weak SPF fallback returned Neutral.`;
      }
    }
  }

  const spfAligned =
    spfResult === 'pass' && domainsAlign(envelopeFromDomain, headerFromDomain, validation.dmarc.aspf);

  steps.push({
    stage: 'SPF',
    status: spfResult === 'pass' ? 'pass' : spfResult === 'softfail' || spfResult === 'neutral' ? 'warn' : 'fail',
    message: `SPF=${spfResult.toUpperCase()} (${spfReason})`,
  });

  // 2. DKIM Evaluation
  let dkimResult: AuthSimulationResult['dkim']['result'] = 'none';
  let dkimReason = 'Message is not DKIM-signed.';
  const signedDomain = input.dkimSigned ? sanitizeSimDomain(input.dkimDomain || targetDomain) : null;
  const headerSelector = input.dkimSigned ? sanitizeSelector(input.dkimHeaderSelector || expectedSelector) : null;

  if (input.dkimSigned && signedDomain && headerSelector) {
    const dkimBelongsToDraft =
      signedDomain === targetDomain ||
      getOrganizationalDomain(signedDomain) === getOrganizationalDomain(targetDomain);

    if (input.dkimBodyTampered) {
      dkimResult = 'fail';
      dkimReason = `Body hash (bh=) verification FAILED — message body was altered in transit.`;
    } else if (input.dkimKeyMismatch) {
      dkimResult = 'fail';
      dkimReason = `Cryptographic RSA/Ed25519 signature verification FAILED against public key at ${headerSelector}._domainkey.${signedDomain}.`;
    } else if (!dkimBelongsToDraft) {
      // External third-party signer (passes its own crypto, but fails DMARC DKIM alignment!)
      dkimResult = 'pass';
      dkimReason = `Valid third-party DKIM signature for external domain d=${signedDomain} (s=${headerSelector}).`;
    } else if (!validation.dkim.rawRecord) {
      dkimResult = 'fail';
      dkimReason = `DNS TXT lookup for ${headerSelector}._domainkey.${signedDomain} returned NXDOMAIN (no DKIM record).`;
    } else if (validation.dkim.revoked) {
      dkimResult = 'fail';
      dkimReason = `DKIM selector "${headerSelector}" is revoked (empty p= tag).`;
    } else if (!validation.dkim.valid) {
      dkimResult = 'fail';
      dkimReason = `Published DKIM TXT record has critical syntax or weak-key errors.`;
    } else if (headerSelector !== expectedSelector) {
      dkimResult = 'fail';
      dkimReason = `Selector mismatch: email signed with s=${headerSelector}, but published record uses s=${expectedSelector}.`;
    } else {
      dkimResult = 'pass';
      dkimReason = `Valid ${validation.dkim.keyType.toUpperCase()}-${validation.dkim.estimatedBits} signature verified via ${headerSelector}._domainkey.${signedDomain}.`;
    }
  }

  const dkimAligned =
    dkimResult === 'pass' &&
    Boolean(signedDomain) &&
    domainsAlign(signedDomain as string, headerFromDomain, validation.dmarc.adkim);

  steps.push({
    stage: 'DKIM',
    status: dkimResult === 'pass' ? 'pass' : dkimResult === 'none' ? 'warn' : 'fail',
    message: `DKIM=${dkimResult.toUpperCase()} (${dkimReason})`,
  });

  // 3. RFC 7489 Alignment Check
  const alignmentMessages: string[] = [];
  alignmentMessages.push(
    `SPF Alignment (${validation.dmarc.aspf === 's' ? 'Strict' : 'Relaxed'}): ${
      spfAligned
        ? `ALIGNED (${envelopeFromDomain} ↔ ${headerFromDomain})`
        : `NOT ALIGNED (${envelopeFromDomain} vs ${headerFromDomain}, SPF=${spfResult})`
    }`
  );
  alignmentMessages.push(
    `DKIM Alignment (${validation.dmarc.adkim === 's' ? 'Strict' : 'Relaxed'}): ${
      dkimAligned
        ? `ALIGNED (d=${signedDomain} ↔ ${headerFromDomain})`
        : `NOT ALIGNED (${signedDomain ? `d=${signedDomain}` : 'unsigned'} vs ${headerFromDomain}, DKIM=${dkimResult})`
    }`
  );
  steps.push({
    stage: 'Alignment',
    status: spfAligned || dkimAligned ? 'pass' : 'fail',
    message: alignmentMessages.join(' · '),
  });

  // 4. DMARC Policy Evaluation
  const isSubdomain =
    headerFromDomain !== targetDomain &&
    getOrganizationalDomain(headerFromDomain) === getOrganizationalDomain(targetDomain);
  const appliedScope: 'domain' | 'subdomain' = isSubdomain ? 'subdomain' : 'domain';

  let effectivePolicy: 'reject' | 'quarantine' | 'none' = 'none';
  if (validation.dmarc.policy !== 'missing') {
    effectivePolicy =
      isSubdomain && validation.dmarc.subdomainPolicy !== 'inherited'
        ? validation.dmarc.subdomainPolicy
        : validation.dmarc.policy;
  }

  let dmarcResult: 'pass' | 'fail' | 'none' = 'none';
  let disposition: 'ACCEPT' | 'QUARANTINE' | 'REJECT' = 'ACCEPT';
  let dmarcReason = '';

  if (validation.dmarc.policy === 'missing' || !validation.dmarc.valid) {
    dmarcResult = 'none';
    disposition = 'ACCEPT';
    dmarcReason = 'No valid DMARC policy published — unauthenticated mail falls back to ACCEPT.';
  } else if (spfAligned || dkimAligned) {
    dmarcResult = 'pass';
    disposition = 'ACCEPT';
    dmarcReason = `DMARC PASS via ${[spfAligned ? 'Aligned SPF' : null, dkimAligned ? 'Aligned DKIM' : null]
      .filter(Boolean)
      .join(' + ')}.`;
  } else {
    dmarcResult = 'fail';
    if (effectivePolicy === 'reject') {
      disposition = validation.dmarc.pct === 0 ? 'ACCEPT' : 'REJECT';
      dmarcReason =
        validation.dmarc.pct < 100
          ? `DMARC FAIL — policy=reject (${appliedScope}), but pct=${validation.dmarc.pct}% leaves ${100 - validation.dmarc.pct}% unblocked.`
          : `DMARC FAIL — blocked by ${appliedScope} policy p=${effectivePolicy} (pct=100%).`;
    } else if (effectivePolicy === 'quarantine') {
      disposition = validation.dmarc.pct === 0 ? 'ACCEPT' : 'QUARANTINE';
      dmarcReason =
        validation.dmarc.pct < 100
          ? `DMARC FAIL — policy=quarantine (${appliedScope}), pct=${validation.dmarc.pct}% coverage.`
          : `DMARC FAIL — routed to spam/quarantine by ${appliedScope} policy p=quarantine.`;
    } else {
      disposition = 'ACCEPT';
      dmarcReason = `DMARC FAIL — delivered to inbox because ${appliedScope} policy is monitoring-only (p=none).`;
    }
  }

  steps.push({
    stage: 'DMARC',
    status: dmarcResult === 'pass' ? 'pass' : disposition === 'REJECT' || disposition === 'QUARANTINE' ? 'warn' : 'fail',
    message: `DMARC=${dmarcResult.toUpperCase()} → ${disposition} (${dmarcReason})`,
  });

  const authResultsHeader = [
    `Authentication-Results: mx.receiver-sim.local;`,
    `  spf=${spfResult} smtp.mailfrom=${envelopeFrom};`,
    `  dkim=${dkimResult}${signedDomain ? ` header.d=${signedDomain} header.s=${headerSelector}` : ''};`,
    `  dmarc=${dmarcResult} (p=${effectivePolicy.toUpperCase()} sp=${
      (validation.dmarc.subdomainPolicy === 'inherited' ? effectivePolicy : validation.dmarc.subdomainPolicy).toUpperCase()
    } dis=${disposition.toLowerCase()}) header.from=${headerFromDomain}`,
  ].join('\n');

  return {
    scenarioName: input.scenarioName || 'Custom Interactive Simulation',
    headerFrom,
    headerFromDomain,
    envelopeFrom,
    envelopeFromDomain,
    sendingIp,
    spf: {
      result: spfResult,
      matchedMechanism: spfMatched,
      reason: spfReason,
      aligned: spfAligned,
      alignmentMode: validation.dmarc.aspf === 's' ? 'strict' : 'relaxed',
    },
    dkim: {
      result: dkimResult,
      signedDomain,
      selector: headerSelector,
      reason: dkimReason,
      aligned: dkimAligned,
      alignmentMode: validation.dmarc.adkim === 's' ? 'strict' : 'relaxed',
    },
    dmarc: {
      result: dmarcResult,
      effectivePolicy,
      appliedScope,
      pctCoverage: validation.dmarc.pct,
      disposition,
      reason: dmarcReason,
    },
    authenticationResultsHeader: authResultsHeader,
    steps,
  };
}

// ============================================================================
// AUTOMATED 10-SCENARIO TEST REPORT GENERATOR & PERSISTENCE
// ============================================================================

function pickAuthorizedIp(spf: SpfValidationResult): string {
  for (const cidr of spf.authorizedCidrs) {
    const base = cidr.split('/')[0];
    const parts = base.split('.').map(Number);
    if (parts.length === 4 && parts.every((n) => !Number.isNaN(n))) {
      parts[3] = Math.min(254, Math.max(1, parts[3] === 0 ? 41 : parts[3]));
      return parts.join('.');
    }
  }
  return '203.0.113.10';
}

export function runAutomatedAuthTestReport(
  input: AuthRecordBundleInput & { logToEventLedger?: boolean }
): AutomatedAuthTestReport {
  const startMs = Date.now();
  const domain = sanitizeSimDomain(input.domain);
  const selector = sanitizeSelector(input.dkimSelector);
  const validation = validateAuthRecordBundle({
    domain,
    dkimSelector: selector,
    spfRecord: input.spfRecord,
    dkimRecord: input.dkimRecord,
    dmarcRecord: input.dmarcRecord,
  });

  const authorizedIp = pickAuthorizedIp(validation.spf);
  const unauthorizedIp = '198.51.100.77';
  const forwarderIp = '192.0.2.88';

  const suiteSpecs: Array<{
    id: string;
    name: string;
    category: AutomatedAuthScenarioResult['category'];
    polarity: 'positive' | 'negative';
    severity: AutomatedAuthScenarioResult['severity'];
    expected: 'ACCEPT' | 'BLOCK_OR_QUARANTINE' | 'PASS_CHECK';
    customCheck?: (sim: AuthSimulationResult) => { passed: boolean; summary: string };
    params: Omit<AuthSimulationScenarioInput, 'domain' | 'dkimSelector' | 'spfRecord' | 'dkimRecord' | 'dmarcRecord'>;
  }> = [
    {
      id: 'pos-corp-aligned',
      name: 'Authorized Corporate Mailer (Aligned SPF + DKIM)',
      category: 'Positive Control',
      polarity: 'positive',
      severity: 'High',
      expected: 'ACCEPT',
      params: {
        scenarioName: 'Authorized Corporate Mailer',
        headerFrom: `notifications@${domain}`,
        envelopeFrom: `bounce@${domain}`,
        sendingIp: authorizedIp,
        dkimSigned: true,
        dkimDomain: domain,
        dkimHeaderSelector: selector,
      },
    },
    {
      id: 'pos-subdomain-transactional',
      name: 'Subdomain Transactional Mailer (Relaxed vs Strict Alignment)',
      category: 'Alignment & Subdomain',
      polarity: 'positive',
      severity: 'Medium',
      expected: 'ACCEPT',
      params: {
        scenarioName: 'Subdomain Transactional Mailer',
        headerFrom: `receipts@${domain}`,
        envelopeFrom: `bounce@mail.${domain}`,
        sendingIp: authorizedIp,
        dkimSigned: true,
        dkimDomain: `mail.${domain}`,
        dkimHeaderSelector: selector,
      },
    },
    {
      id: 'pos-mailing-list-forward',
      name: 'Auto-Forwarded / Mailing List Relay (SPF Broken, Valid DKIM)',
      category: 'Integrity & Resilience',
      polarity: 'positive',
      severity: 'High',
      expected: 'ACCEPT',
      params: {
        scenarioName: 'Auto-Forwarded Relay with Intact DKIM',
        headerFrom: `team@${domain}`,
        envelopeFrom: `list-bounces@external-list.org`,
        sendingIp: forwarderIp,
        dkimSigned: true,
        dkimDomain: domain,
        dkimHeaderSelector: selector,
      },
    },
    {
      id: 'neg-direct-spoof',
      name: 'Direct Executive Header-From Spoof (Unauthorized IP, Unsigned)',
      category: 'Spoofing & BEC',
      polarity: 'negative',
      severity: 'Critical',
      expected: 'BLOCK_OR_QUARANTINE',
      params: {
        scenarioName: 'Direct Executive Spoof Attack',
        headerFrom: `ceo@${domain}`,
        envelopeFrom: `ceo@${domain}`,
        sendingIp: unauthorizedIp,
        dkimSigned: false,
      },
    },
    {
      id: 'neg-subdomain-spoof',
      name: 'Subdomain Brand Impersonation (sp= Policy Enforcement)',
      category: 'Alignment & Subdomain',
      polarity: 'negative',
      severity: 'Critical',
      expected: 'BLOCK_OR_QUARANTINE',
      params: {
        scenarioName: 'Subdomain Impersonation Attack',
        headerFrom: `billing@invoices.${domain}`,
        envelopeFrom: `billing@invoices.${domain}`,
        sendingIp: unauthorizedIp,
        dkimSigned: false,
      },
    },
    {
      id: 'neg-unaligned-spf-bec',
      name: 'Unaligned Envelope-From Relay (SPF Pass on Attacker Domain)',
      category: 'Spoofing & BEC',
      polarity: 'negative',
      severity: 'Critical',
      expected: 'BLOCK_OR_QUARANTINE',
      params: {
        scenarioName: 'Unaligned Envelope-From BEC Relay',
        headerFrom: `cfo@${domain}`,
        envelopeFrom: `mailer@attacker-relay.xyz`,
        sendingIp: unauthorizedIp,
        dkimSigned: false,
      },
    },
    {
      id: 'neg-dkim-body-tamper',
      name: 'In-Transit DKIM Body Tampering / Invoice Wire Swap',
      category: 'Integrity & Resilience',
      polarity: 'negative',
      severity: 'High',
      expected: 'BLOCK_OR_QUARANTINE',
      params: {
        scenarioName: 'DKIM Body Tampering Attack',
        headerFrom: `finance@${domain}`,
        envelopeFrom: `finance@${domain}`,
        sendingIp: unauthorizedIp,
        dkimSigned: true,
        dkimDomain: domain,
        dkimHeaderSelector: selector,
        dkimBodyTampered: true,
      },
    },
    {
      id: 'neg-forged-third-party-dkim',
      name: 'Forged Third-Party DKIM Signature (Unaligned d=attacker.xyz)',
      category: 'Spoofing & BEC',
      polarity: 'negative',
      severity: 'High',
      expected: 'BLOCK_OR_QUARANTINE',
      params: {
        scenarioName: 'Unaligned Third-Party DKIM Attack',
        headerFrom: `security@${domain}`,
        envelopeFrom: `bounce@attacker-relay.xyz`,
        sendingIp: unauthorizedIp,
        dkimSigned: true,
        dkimDomain: 'attacker-relay.xyz',
        dkimHeaderSelector: 's1',
      },
    },
    {
      id: 'check-spf-lookup-budget',
      name: 'RFC 7208 SPF 10-Lookup PermError Resilience Audit',
      category: 'Integrity & Resilience',
      polarity: 'positive',
      severity: 'High',
      expected: 'PASS_CHECK',
      customCheck: () => {
        const ok = validation.spf.valid && validation.spf.totalEstimatedLookups <= 10;
        return {
          passed: ok,
          summary: ok
            ? `SPF lookup budget passed (${validation.spf.directLookups} direct / ~${validation.spf.totalEstimatedLookups} est. of 10 max).`
            : `SPF PermError risk detected (${validation.spf.directLookups} direct / ~${validation.spf.totalEstimatedLookups} est. lookups, valid=${validation.spf.valid}).`,
        };
      },
      params: {
        scenarioName: 'SPF RFC 7208 Lookup Check',
        headerFrom: `postmaster@${domain}`,
        envelopeFrom: `postmaster@${domain}`,
        sendingIp: authorizedIp,
        dkimSigned: true,
        dkimDomain: domain,
        dkimHeaderSelector: selector,
      },
    },
    {
      id: 'check-dmarc-full-coverage',
      name: 'DMARC Full Enforcement Coverage (p=reject/quarantine & pct=100)',
      category: 'Alignment & Subdomain',
      polarity: 'negative',
      severity: 'High',
      expected: 'PASS_CHECK',
      customCheck: () => {
        const enforced =
          (validation.dmarc.policy === 'reject' || validation.dmarc.policy === 'quarantine') &&
          validation.dmarc.pct === 100 &&
          validation.dmarc.rua.length > 0;
        return {
          passed: enforced,
          summary: enforced
            ? `Full enforcement verified: p=${validation.dmarc.policy}, pct=100%, rua telemetry active.`
            : `Coverage gap: p=${validation.dmarc.policy}, pct=${validation.dmarc.pct}%, rua=${validation.dmarc.rua.length} URI(s).`,
        };
      },
      params: {
        scenarioName: 'DMARC 100% Enforcement Coverage Check',
        headerFrom: `admin@${domain}`,
        envelopeFrom: `admin@${domain}`,
        sendingIp: unauthorizedIp,
        dkimSigned: false,
      },
    },
  ];

  const scenarios: AutomatedAuthScenarioResult[] = [];
  let positivePassed = 0;
  let negativeBlocked = 0;
  let bypasses = 0;
  let falsePositives = 0;

  for (const spec of suiteSpecs) {
    const sim = simulateEmailAuthScenario({
      domain,
      dkimSelector: selector,
      spfRecord: input.spfRecord,
      dkimRecord: input.dkimRecord,
      dmarcRecord: input.dmarcRecord,
      ...spec.params,
    });

    let passed = false;
    let summary = '';
    if (spec.customCheck) {
      const res = spec.customCheck(sim);
      passed = res.passed;
      summary = res.summary;
    } else if (spec.expected === 'ACCEPT') {
      passed = sim.dmarc.disposition === 'ACCEPT' && (sim.spf.aligned || sim.dkim.aligned || validation.dmarc.policy === 'none');
      // For positive controls, make sure auth actually passed (not merely accepted because p=none!)
      if (spec.id === 'pos-corp-aligned') {
        passed = sim.dmarc.disposition === 'ACCEPT' && (sim.spf.result === 'pass' || sim.dkim.result === 'pass');
      } else if (spec.id === 'pos-mailing-list-forward') {
        passed = sim.dmarc.disposition === 'ACCEPT' && sim.dkim.aligned;
      } else if (spec.id === 'pos-subdomain-transactional') {
        passed = sim.dmarc.disposition === 'ACCEPT' && (sim.spf.aligned || sim.dkim.aligned);
      }
      summary = passed
        ? `Legitimate email cleanly ACCEPTED (${sim.dmarc.reason})`
        : `Legitimate mail FAILED authentication or was blocked (${sim.dmarc.disposition}: ${sim.dmarc.reason})`;
    } else {
      passed = sim.dmarc.disposition === 'REJECT' || sim.dmarc.disposition === 'QUARANTINE';
      summary = passed
        ? `Attack vector neutralized (${sim.dmarc.disposition}: ${sim.dmarc.reason})`
        : `BYPASS: Attack vector was ACCEPTED (${sim.dmarc.reason})`;
    }

    let classification: AutomatedAuthScenarioResult['classification'];
    if (spec.polarity === 'positive') {
      if (passed) {
        positivePassed += 1;
        classification = 'True Negative (Allowed)';
      } else {
        falsePositives += 1;
        classification = 'False Positive (Legit Blocked!)';
      }
    } else {
      if (passed) {
        negativeBlocked += 1;
        classification = 'True Positive (Blocked)';
      } else {
        bypasses += 1;
        classification = 'False Negative (Bypass!)';
      }
    }

    scenarios.push({
      id: spec.id,
      name: spec.name,
      category: spec.category,
      polarity: spec.polarity,
      expectedDisposition: spec.expected,
      actualDisposition: sim.dmarc.disposition,
      passed,
      classification,
      severity: passed ? 'Info' : spec.severity,
      summary,
      simulation: sim,
    });
  }

  const totalScenarios = scenarios.length;
  const passedScenarios = scenarios.filter((s) => s.passed).length;
  const failedScenarios = totalScenarios - passedScenarios;
  const passRate = Math.round((passedScenarios / totalScenarios) * 100);
  const readinessScore = Math.round(validation.overallScore * 0.55 + passRate * 0.45);
  const overallGrade = gradeFromScore(readinessScore);

  const recommendations: AutomatedAuthTestReport['recommendations'] = validation.findings
    .filter((f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium')
    .map((f) => ({
      priority:
        f.severity === 'critical'
          ? ('Critical' as const)
          : f.severity === 'high'
            ? ('High' as const)
            : ('Medium' as const),
      protocol: f.protocol,
      title: f.title,
      action: f.remediation || f.detail,
    }));

  if (bypasses > 0 && !recommendations.some((r) => r.protocol === 'DMARC')) {
    recommendations.unshift({
      priority: 'Critical',
      protocol: 'DMARC',
      title: `${bypasses} spoofing/integrity bypass(es) succeeded in simulation`,
      action: 'Enforce v=DMARC1; p=reject; sp=reject; pct=100 to block unaligned spoofing and tampered messages.',
    });
  }

  const reportId = `authsim-${startMs}-${crypto.randomBytes(4).toString('hex')}`;
  const createdAt = new Date().toISOString();
  const durationMs = Math.max(4, Date.now() - startMs);

  let eventLogRunId: string | null = null;
  if (input.logToEventLedger !== false) {
    eventLogRunId = reportId;
    try {
      recordSmtpEventLog({
        eventType: 'posture_audit',
        polarity: bypasses === 0 && falsePositives === 0 ? 'positive' : 'negative',
        testClass: 'posture',
        outcome: bypasses > 0 ? 'FAIL' : falsePositives > 0 ? 'WARN' : 'PASS',
        classification:
          bypasses > 0
            ? 'False Negative (Bypass!)'
            : falsePositives > 0
              ? 'False Positive (Legit Blocked!)'
              : 'Control Pass',
        severity: bypasses > 0 ? 'Critical' : falsePositives > 0 ? 'Medium' : 'Info',
        source: 'Record Studio Sim',
        runId: reportId,
        targetHost: `_dmarc.${domain}`,
        targetPort: 53,
        domain,
        templateName: `SPF/DKIM/DMARC Simulator Report (${domain})`,
        smtpCode: null,
        expectedAction: '10/10 AUTH PASS',
        actualAction: `${passedScenarios}/${totalScenarios} (${overallGrade})`,
        latencyMs: durationMs,
        summary: `Record Simulator Report for ${domain}: Grade ${overallGrade} (${readinessScore}/100), ${passedScenarios}/${totalScenarios} scenarios passed (${bypasses} bypass, ${falsePositives} legit issues).`,
        details: {
          reportId,
          overallGrade,
          readinessScore,
          passRate,
          bypasses,
          falsePositives,
          spfLookups: validation.spf.totalEstimatedLookups,
          dmarcPolicy: validation.dmarc.policy,
          dkimBits: validation.dkim.estimatedBits,
        },
        forwardToSiem: bypasses > 0,
      });
    } catch {
      // non-fatal
    }
  }

  const report: AutomatedAuthTestReport = {
    id: reportId,
    domain,
    dkimSelector: selector,
    createdAt,
    durationMs,
    overallGrade,
    readinessScore,
    passRate,
    totalScenarios,
    passedScenarios,
    failedScenarios,
    positivePassed,
    negativeBlocked,
    bypasses,
    falsePositives,
    records: {
      spfRecord: input.spfRecord.trim(),
      dkimRecord: input.dkimRecord.trim(),
      dmarcRecord: input.dmarcRecord.trim(),
    },
    validation,
    scenarios,
    recommendations,
    eventLogRunId,
  };

  const db = getSimDb();
  db.prepare(`
    INSERT INTO smtp_auth_sim_reports (
      id, domain, dkim_selector, created_at, overall_grade, readiness_score,
      pass_rate, total_scenarios, passed_scenarios, bypasses, false_positives, report_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    report.id,
    report.domain,
    report.dkimSelector,
    report.createdAt,
    report.overallGrade,
    report.readinessScore,
    report.passRate,
    report.totalScenarios,
    report.passedScenarios,
    report.bypasses,
    report.falsePositives,
    JSON.stringify(report)
  );

  // Keep latest 100 reports to keep disk compact
  db.prepare(`
    DELETE FROM smtp_auth_sim_reports
    WHERE id NOT IN (SELECT id FROM smtp_auth_sim_reports ORDER BY created_at DESC LIMIT 100)
  `).run();

  return report;
}

export function listAutomatedAuthTestReports(limit = 30): AutomatedAuthTestReportSummary[] {
  const db = getSimDb();
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 30));
  const rows = db
    .prepare(`
      SELECT id, domain, dkim_selector, created_at, overall_grade, readiness_score,
             pass_rate, total_scenarios, passed_scenarios, bypasses, false_positives
      FROM smtp_auth_sim_reports
      ORDER BY created_at DESC
      LIMIT ?
    `)
    .all(safeLimit) as any[];

  return rows.map((r) => ({
    id: r.id,
    domain: r.domain,
    dkimSelector: r.dkim_selector,
    createdAt: r.created_at,
    overallGrade: r.overall_grade,
    readinessScore: Number(r.readiness_score),
    passRate: Number(r.pass_rate),
    totalScenarios: Number(r.total_scenarios),
    passedScenarios: Number(r.passed_scenarios),
    bypasses: Number(r.bypasses),
    falsePositives: Number(r.false_positives),
  }));
}

export function getAutomatedAuthTestReportById(id: string): AutomatedAuthTestReport | null {
  const db = getSimDb();
  const row = db
    .prepare('SELECT report_json FROM smtp_auth_sim_reports WHERE id = ?')
    .get(String(id || '')) as any;
  if (!row?.report_json) return null;
  try {
    return JSON.parse(row.report_json) as AutomatedAuthTestReport;
  } catch {
    return null;
  }
}

export function deleteAutomatedAuthTestReport(id: string): boolean {
  const db = getSimDb();
  const res = db.prepare('DELETE FROM smtp_auth_sim_reports WHERE id = ?').run(String(id || ''));
  return res.changes > 0;
}
