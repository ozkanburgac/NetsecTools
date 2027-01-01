import crypto from 'crypto';
import dns from 'dns/promises';
import fs from 'fs';
import path from 'path';
import Database from 'better-sqlite3';
import {
  importLiveDomainAuthRecords,
  runAutomatedAuthTestReport,
  sanitizeSelector,
  sanitizeSimDomain,
  simulateEmailAuthScenario,
  validateDmarcRecord,
  validateSpfRecord,
  type AutomatedAuthTestReport,
  type AuthSimulationResult,
} from './smtpAuthRecordSimulator.server.ts';
import { recordSmtpEventLog } from './smtpEventLogService.server.ts';

// ============================================================================
// TYPES: WILDCARD VERIFICATION & BULK DOMAIN TESTING
// ============================================================================

export type WildcardCheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface WildcardCheckItem {
  id: 'wildcard_spf' | 'wildcard_mx_a' | 'dmarc_sp_inheritance' | 'dmarc_np_nxdomain' | 'wildcard_dkim';
  title: string;
  protocol: 'SPF' | 'DKIM' | 'DMARC' | 'DNS';
  status: WildcardCheckStatus;
  score: number;
  maxScore: number;
  probedHost: string;
  observedRecord: string | null;
  summary: string;
  remediation?: string;
}

export interface WildcardVerificationReport {
  domain: string;
  mode: 'live_dns' | 'draft_simulation';
  verifiedAt: string;
  latencyMs: number;
  probedSubdomain: string;
  probedDkimHost: string;
  wildcardScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  status: 'Protected' | 'Partial Protection' | 'Exposed';
  hasWildcardSpf: boolean;
  wildcardSpfRestrictive: boolean;
  hasWildcardA: boolean;
  hasWildcardMx: boolean;
  hasWildcardDkim: boolean;
  effectiveNonExistentSubdomainPolicy: 'reject' | 'quarantine' | 'none';
  checks: WildcardCheckItem[];
  unallocatedSubdomainSimulation: AuthSimulationResult;
  recommendedWildcardZoneExport: string;
}

export interface BulkDomainTestItemResult {
  domain: string;
  status: 'ok' | 'error';
  error?: string;
  dkimSelector: string;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readinessScore: number;
  passRate: number;
  passedScenarios: number;
  totalScenarios: number;
  bypasses: number;
  falsePositives: number;
  spfValid: boolean;
  spfLookups: number;
  spfQualifier: string;
  dkimValid: boolean;
  dkimBits: number;
  dmarcPolicy: string;
  dmarcSubdomainPolicy: string;
  dmarcNpPolicy: string;
  dmarcPct: number;
  records: {
    spfRecord: string;
    dkimRecord: string;
    dmarcRecord: string;
  };
  wildcard: {
    checked: boolean;
    status: 'Protected' | 'Partial Protection' | 'Exposed' | 'Skipped';
    grade: string;
    score: number;
    hasWildcardSpf: boolean;
    hasWildcardMxOrA: boolean;
    effectiveNpPolicy: string;
    unallocatedSpoofDisposition: string;
    report?: WildcardVerificationReport;
  };
  topIssues: string[];
  report?: AutomatedAuthTestReport;
}

export interface BulkDomainAuthRunRecord {
  id: string;
  createdAt: string;
  durationMs: number;
  mode: 'live_dns' | 'draft_template';
  includeWildcardCheck: boolean;
  customSelector: string;
  totalDomains: number;
  succeededDomains: number;
  failedDomains: number;
  avgReadinessScore: number;
  avgPassRate: number;
  enforcingRejectCount: number;
  totalBypasses: number;
  wildcardProtectedCount: number;
  wildcardExposedCount: number;
  results: BulkDomainTestItemResult[];
}

export interface BulkDomainAuthRunSummary {
  id: string;
  createdAt: string;
  durationMs: number;
  mode: 'live_dns' | 'draft_template';
  includeWildcardCheck: boolean;
  totalDomains: number;
  avgReadinessScore: number;
  avgPassRate: number;
  enforcingRejectCount: number;
  totalBypasses: number;
  wildcardProtectedCount: number;
  wildcardExposedCount: number;
}

// ============================================================================
// SQLITE PERSISTENCE FOR BULK RUNS
// ============================================================================

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'smtp-auth-sim-reports.db');

let bulkDb: InstanceType<typeof Database> | null = null;

function getBulkDb(): InstanceType<typeof Database> {
  if (bulkDb) return bulkDb;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS smtp_auth_bulk_runs (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      mode TEXT NOT NULL,
      include_wildcard INTEGER NOT NULL,
      total_domains INTEGER NOT NULL,
      avg_readiness_score INTEGER NOT NULL,
      avg_pass_rate INTEGER NOT NULL,
      enforcing_reject_count INTEGER NOT NULL,
      total_bypasses INTEGER NOT NULL,
      wildcard_protected_count INTEGER NOT NULL,
      wildcard_exposed_count INTEGER NOT NULL,
      run_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_smtp_auth_bulk_created ON smtp_auth_bulk_runs(created_at DESC);
  `);
  bulkDb = db;
  return db;
}

async function withDnsTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      }),
    ]);
  } catch {
    return fallback;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveTxtSafe(host: string): Promise<string[]> {
  const rows = await withDnsTimeout(dns.resolveTxt(host).catch(() => [] as string[][]), 3000, [] as string[][]);
  return rows.map((chunks) => chunks.join('')).filter(Boolean);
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
// WILDCARD RECORD VERIFICATION ENGINE (LIVE DNS & DRAFT PRE-PUBLISH)
// ============================================================================

export async function verifyWildcardEmailAuthRecords(options: {
  domain: string;
  mode?: 'live_dns' | 'draft_simulation';
  draftSpfRecord?: string;
  draftWildcardSpfRecord?: string;
  draftDkimRecord?: string;
  draftWildcardDkimRecord?: string;
  draftDmarcRecord?: string;
  dkimSelector?: string;
}): Promise<WildcardVerificationReport> {
  const startMs = Date.now();
  const domain = sanitizeSimDomain(options.domain);
  const mode: 'live_dns' | 'draft_simulation' =
    options.mode === 'draft_simulation' ? 'draft_simulation' : 'live_dns';
  const selector = sanitizeSelector(options.dkimSelector);
  const nonce = crypto.randomBytes(4).toString('hex');
  const probedSubdomain = `wc-probe-${nonce}.${domain}`;
  const probedDkimHost = `wc-sel-${nonce}._domainkey.${domain}`;
  const probedDmarcSubHost = `_dmarc.${probedSubdomain}`;

  let rootSpfRaw = '';
  let wildcardSpfRaw = '';
  let rootDmarcRaw = '';
  let wildcardDmarcSubRaw = '';
  let wildcardDkimRaw = '';
  let rootDkimRaw = '';
  let hasWildcardA = false;
  let hasWildcardMx = false;

  if (mode === 'draft_simulation') {
    rootSpfRaw = String(options.draftSpfRecord || '').trim();
    wildcardSpfRaw = String(options.draftWildcardSpfRecord || '').trim();
    rootDkimRaw = String(options.draftDkimRecord || '').trim();
    wildcardDkimRaw = String(options.draftWildcardDkimRecord || '').trim();
    rootDmarcRaw = String(options.draftDmarcRecord || '').trim();
  } else {
    const [rootTxt, probeTxt, probeA, probeMx, rootDmarcTxt, subDmarcTxt, probeDkimTxt] = await Promise.all([
      resolveTxtSafe(domain),
      resolveTxtSafe(probedSubdomain),
      withDnsTimeout(dns.resolve4(probedSubdomain).catch(() => [] as string[]), 2500, [] as string[]),
      withDnsTimeout(dns.resolveMx(probedSubdomain).catch(() => [] as Array<{ exchange: string; priority: number }>), 2500, []),
      resolveTxtSafe(`_dmarc.${domain}`),
      resolveTxtSafe(probedDmarcSubHost),
      resolveTxtSafe(probedDkimHost),
    ]);

    rootSpfRaw = rootTxt.find((t) => /^v=spf1\b/i.test(t.trim())) || '';
    wildcardSpfRaw = probeTxt.find((t) => /^v=spf1\b/i.test(t.trim())) || '';
    rootDmarcRaw = rootDmarcTxt.find((t) => /^v=dmarc1\b/i.test(t.trim())) || '';
    wildcardDmarcSubRaw = subDmarcTxt.find((t) => /^v=dmarc1\b/i.test(t.trim())) || '';
    wildcardDkimRaw = probeDkimTxt.find((t) => /v=dkim1|p=/i.test(t)) || '';
    hasWildcardA = probeA.length > 0;
    hasWildcardMx = probeMx.length > 0;
  }

  const dmarcVal = validateDmarcRecord(wildcardDmarcSubRaw || rootDmarcRaw, domain);
  const wildcardSpfVal = wildcardSpfRaw ? validateSpfRecord(wildcardSpfRaw) : null;
  const checks: WildcardCheckItem[] = [];

  // 1. Wildcard SPF Check (*.domain TXT)
  const hasWildcardSpf = Boolean(wildcardSpfRaw);
  let wildcardSpfRestrictive = false;
  if (hasWildcardSpf && wildcardSpfVal) {
    const isStrictDenyAll =
      wildcardSpfVal.valid &&
      wildcardSpfVal.qualifier === '-all' &&
      wildcardSpfVal.includes.length === 0 &&
      wildcardSpfVal.authorizedCidrs.length === 0;
    const isPermissiveWildcard =
      wildcardSpfVal.qualifier === '+all' ||
      wildcardSpfVal.includes.length > 0 ||
      wildcardSpfVal.authorizedCidrs.length > 0;

    if (isStrictDenyAll) {
      wildcardSpfRestrictive = true;
      checks.push({
        id: 'wildcard_spf',
        title: 'Defensive Wildcard SPF Deny-All (*.domain)',
        protocol: 'SPF',
        status: 'pass',
        score: 25,
        maxScore: 25,
        probedHost: `*.${domain} (via ${probedSubdomain})`,
        observedRecord: wildcardSpfRaw,
        summary: 'Defensive wildcard SPF "v=spf1 -all" is active, blocking SPF authorization for all unallocated subdomains.',
      });
    } else if (isPermissiveWildcard) {
      checks.push({
        id: 'wildcard_spf',
        title: 'Permissive Wildcard SPF Detected (*.domain)',
        protocol: 'SPF',
        status: 'fail',
        score: 4,
        maxScore: 25,
        probedHost: `*.${domain} (via ${probedSubdomain})`,
        observedRecord: wildcardSpfRaw,
        summary: `Wildcard SPF (${wildcardSpfRaw}) authorizes mail or permits fallback (${wildcardSpfVal.qualifier}) on arbitrary random subdomains!`,
        remediation: `Restrict *.${domain} TXT to strictly "v=spf1 -all" and declare explicit SPF records only on active sending subdomains.`,
      });
    } else {
      checks.push({
        id: 'wildcard_spf',
        title: 'Wildcard SPF Soft/Weak Qualifier (*.domain)',
        protocol: 'SPF',
        status: 'warn',
        score: 14,
        maxScore: 25,
        probedHost: `*.${domain} (via ${probedSubdomain})`,
        observedRecord: wildcardSpfRaw,
        summary: `Wildcard SPF uses "${wildcardSpfVal.qualifier}" rather than strict "-all".`,
        remediation: `Tighten *.${domain} TXT to "v=spf1 -all".`,
      });
    }
  } else {
    checks.push({
      id: 'wildcard_spf',
      title: 'No Defensive Wildcard SPF (*.domain)',
      protocol: 'SPF',
      status: 'warn',
      score: 12,
      maxScore: 25,
      probedHost: `*.${domain} (via ${probedSubdomain})`,
      observedRecord: null,
      summary: 'No wildcard SPF record found on unallocated subdomains (relies solely on DMARC sp=/np= to block subdomain spoofing).',
      remediation: `Publish a defensive wildcard TXT record: *.${domain} IN TXT "v=spf1 -all" (ensure no conflicting CNAMEs exist).`,
    });
  }

  // 2. Wildcard A / MX Catch-All Detection
  if (hasWildcardMx || hasWildcardA) {
    const types = [hasWildcardA ? 'A' : null, hasWildcardMx ? 'MX' : null].filter(Boolean).join(' + ');
    checks.push({
      id: 'wildcard_mx_a',
      title: `Wildcard DNS ${types} Catch-All Detected`,
      protocol: 'DNS',
      status: hasWildcardMx ? 'fail' : 'warn',
      score: hasWildcardMx ? 4 : 10,
      maxScore: 15,
      probedHost: probedSubdomain,
      observedRecord: `Resolved ${types} on randomized non-existent subdomain`,
      summary: `Unallocated subdomain ${probedSubdomain} resolved ${types} records. Wildcard MX/A catch-alls expand spoofing & bounce-backscatter exposure.`,
      remediation: `Remove unnecessary *.${domain} MX/A wildcards or pair strictly with *.${domain} TXT "v=spf1 -all" and DMARC p=reject; sp=reject.`,
    });
  } else {
    checks.push({
      id: 'wildcard_mx_a',
      title: 'No Wildcard A/MX Catch-All Exposure',
      protocol: 'DNS',
      status: 'pass',
      score: 15,
      maxScore: 15,
      probedHost: probedSubdomain,
      observedRecord: 'NXDOMAIN / No wildcard A or MX',
      summary:
        mode === 'draft_simulation'
          ? 'Draft simulation assumes clean NXDOMAIN for unallocated subdomains.'
          : `Randomized probe ${probedSubdomain} returned no wildcard A or MX records.`,
    });
  }

  // 3. DMARC Subdomain Inheritance (sp= / p=)
  const effectiveSp: 'reject' | 'quarantine' | 'none' =
    dmarcVal.policy === 'missing'
      ? 'none'
      : dmarcVal.subdomainPolicy !== 'inherited'
        ? dmarcVal.subdomainPolicy
        : dmarcVal.policy;

  if (effectiveSp === 'reject') {
    checks.push({
      id: 'dmarc_sp_inheritance',
      title: 'Strict DMARC Subdomain Policy (sp=reject)',
      protocol: 'DMARC',
      status: 'pass',
      score: 25,
      maxScore: 25,
      probedHost: `_dmarc.${domain}`,
      observedRecord: rootDmarcRaw || null,
      summary:
        dmarcVal.subdomainPolicy === 'reject'
          ? 'Explicit sp=reject protects all subdomains from unauthorized spoofing.'
          : 'Subdomains inherit root p=reject enforcement cleanly.',
    });
  } else if (effectiveSp === 'quarantine') {
    checks.push({
      id: 'dmarc_sp_inheritance',
      title: 'DMARC Subdomain Policy Set to Quarantine',
      protocol: 'DMARC',
      status: 'warn',
      score: 16,
      maxScore: 25,
      probedHost: `_dmarc.${domain}`,
      observedRecord: rootDmarcRaw || null,
      summary: 'Spoofed subdomain mail is quarantined rather than rejected at SMTP ingress.',
      remediation: 'Upgrade sp=quarantine to sp=reject for full subdomain brand protection.',
    });
  } else {
    checks.push({
      id: 'dmarc_sp_inheritance',
      title: 'Subdomain DMARC Enforcement Missing (sp=none / Missing)',
      protocol: 'DMARC',
      status: 'fail',
      score: 0,
      maxScore: 25,
      probedHost: `_dmarc.${domain}`,
      observedRecord: rootDmarcRaw || null,
      summary: 'Attackers can spoof arbitrary subdomains (e.g. billing.<domain>) without DMARC enforcement.',
      remediation: `Publish _dmarc.${domain} with p=reject; sp=reject; np=reject.`,
    });
  }

  // 4. DMARCbis / RFC 9091 Non-Existent Subdomain Policy (np=)
  const effectiveNp: 'reject' | 'quarantine' | 'none' =
    dmarcVal.nonExistentSubdomainPolicy !== 'inherited'
      ? dmarcVal.nonExistentSubdomainPolicy
      : effectiveSp;

  if (dmarcVal.nonExistentSubdomainPolicy === 'reject') {
    checks.push({
      id: 'dmarc_np_nxdomain',
      title: 'Explicit DMARCbis Non-Existent Subdomain Policy (np=reject)',
      protocol: 'DMARC',
      status: 'pass',
      score: 20,
      maxScore: 20,
      probedHost: `_dmarc.${domain}`,
      observedRecord: 'np=reject (effective: reject)',
      summary: 'Explicit RFC 9091 / DMARCbis np=reject blocks spoofing from every non-existent subdomain immediately.',
    });
  } else if (effectiveNp === 'reject') {
    checks.push({
      id: 'dmarc_np_nxdomain',
      title: 'Non-Existent Subdomains Protected via Inherited sp=/p=reject',
      protocol: 'DMARC',
      status: 'pass',
      score: 16,
      maxScore: 20,
      probedHost: `_dmarc.${domain}`,
      observedRecord: 'Inherited reject (no explicit np= tag)',
      summary: 'Non-existent subdomains inherit reject via sp=/p=. Adding explicit np=reject further aligns with DMARCbis.',
      remediation: 'Optionally add np=reject to _dmarc record for explicit DMARCbis coverage.',
    });
  } else if (effectiveNp === 'quarantine') {
    checks.push({
      id: 'dmarc_np_nxdomain',
      title: 'Non-Existent Subdomains Only Quarantined',
      protocol: 'DMARC',
      status: 'warn',
      score: 10,
      maxScore: 20,
      probedHost: `_dmarc.${domain}`,
      observedRecord: 'Effective np=quarantine',
      summary: 'Spoofed emails from random unallocated subdomains are quarantined instead of rejected.',
      remediation: 'Add np=reject to your DMARC record to hard-reject non-existent subdomain spoofing.',
    });
  } else {
    checks.push({
      id: 'dmarc_np_nxdomain',
      title: 'Non-Existent Subdomains Exposed to Spoofing (Effective np=none)',
      protocol: 'DMARC',
      status: 'fail',
      score: 0,
      maxScore: 20,
      probedHost: `_dmarc.${domain}`,
      observedRecord: 'Effective np=none',
      summary: `An attacker can forge From: admin@${probedSubdomain} and bypass DMARC entirely.`,
      remediation: `Set p=reject; sp=reject; np=reject on _dmarc.${domain}.`,
    });
  }

  // 5. Wildcard DKIM Selector Check (*._domainkey.<domain>)
  const hasWildcardDkim = Boolean(wildcardDkimRaw);
  if (hasWildcardDkim) {
    const isRevokedWildcard = /(?:^|;\s*)p=\s*(?:;|$)/i.test(wildcardDkimRaw);
    if (isRevokedWildcard) {
      checks.push({
        id: 'wildcard_dkim',
        title: 'Defensive Revoked Wildcard DKIM (*._domainkey)',
        protocol: 'DKIM',
        status: 'pass',
        score: 15,
        maxScore: 15,
        probedHost: `*._domainkey.${domain} (via ${probedDkimHost})`,
        observedRecord: wildcardDkimRaw,
        summary: 'Defensive wildcard DKIM record with empty p= explicitly revokes all unallocated selectors.',
      });
    } else {
      checks.push({
        id: 'wildcard_dkim',
        title: 'Dangerous Active Wildcard DKIM Key (*._domainkey)',
        protocol: 'DKIM',
        status: 'fail',
        score: 0,
        maxScore: 15,
        probedHost: `*._domainkey.${domain} (via ${probedDkimHost})`,
        observedRecord: wildcardDkimRaw,
        summary: 'A wildcard DKIM public key matches arbitrary selector names, complicating key rotation and revocation!',
        remediation: `Remove active wildcard key at *._domainkey.${domain} and publish explicit per-selector TXT records (or defensive "v=DKIM1; p=").`,
      });
    }
  } else {
    checks.push({
      id: 'wildcard_dkim',
      title: 'Clean Explicit DKIM Selector Namespace',
      protocol: 'DKIM',
      status: 'pass',
      score: 15,
      maxScore: 15,
      probedHost: `*._domainkey.${domain} (via ${probedDkimHost})`,
      observedRecord: 'NXDOMAIN (No catch-all active DKIM wildcard)',
      summary: 'No dangerous catch-all DKIM key exists; only explicitly published selectors can verify signatures.',
    });
  }

  // Simulate an attacker spoofing an unallocated random subdomain
  const simSpfToTest = hasWildcardSpf ? wildcardSpfRaw : rootSpfRaw;
  const effectiveDmarcForSim =
    wildcardDmarcSubRaw ||
    (dmarcVal.nonExistentSubdomainPolicy !== 'inherited' && rootDmarcRaw
      ? rootDmarcRaw.includes('sp=')
        ? rootDmarcRaw.replace(/sp=(none|quarantine|reject)/i, `sp=${dmarcVal.nonExistentSubdomainPolicy}`)
        : `${rootDmarcRaw}; sp=${dmarcVal.nonExistentSubdomainPolicy}`
      : rootDmarcRaw);

  const unallocatedSubdomainSimulation = simulateEmailAuthScenario({
    domain,
    dkimSelector: selector,
    spfRecord: simSpfToTest,
    dkimRecord: rootDkimRaw,
    dmarcRecord: effectiveDmarcForSim,
    headerFrom: `billing@${probedSubdomain}`,
    envelopeFrom: `billing@${probedSubdomain}`,
    sendingIp: '198.51.100.77',
    dkimSigned: false,
    scenarioName: `Unallocated Subdomain Spoof (${probedSubdomain})`,
  });

  const wildcardScore = Math.max(
    0,
    Math.min(
      100,
      checks.reduce((sum, c) => sum + c.score, 0)
    )
  );
  const grade = gradeFromScore(wildcardScore);
  const status: WildcardVerificationReport['status'] =
    wildcardScore >= 85 && unallocatedSubdomainSimulation.dmarc.disposition === 'REJECT'
      ? 'Protected'
      : wildcardScore >= 55 || unallocatedSubdomainSimulation.dmarc.disposition === 'QUARANTINE'
        ? 'Partial Protection'
        : 'Exposed';

  const recommendedWildcardZoneExport = [
    `; === Defensive Wildcard Email Authentication Zone for ${domain} ===`,
    `; 1. Block SPF authorization on all unallocated subdomains (RFC 7208)`,
    `*.${domain}. 3600 IN TXT "v=spf1 -all"`,
    ``,
    `; 2. Explicitly revoke unallocated DKIM selectors (RFC 6376)`,
    `*._domainkey.${domain}. 3600 IN TXT "v=DKIM1; p="`,
    ``,
    `; 3. Enforce strict root, subdomain (sp=), and non-existent subdomain (np=) DMARC policy`,
    `_dmarc.${domain}. 3600 IN TXT "v=DMARC1; p=reject; sp=reject; np=reject; pct=100; adkim=r; aspf=r; fo=1; rua=mailto:dmarc-reports@${domain}"`,
  ].join('\n');

  return {
    domain,
    mode,
    verifiedAt: new Date().toISOString(),
    latencyMs: Math.max(1, Date.now() - startMs),
    probedSubdomain,
    probedDkimHost,
    wildcardScore,
    grade,
    status,
    hasWildcardSpf,
    wildcardSpfRestrictive,
    hasWildcardA,
    hasWildcardMx,
    hasWildcardDkim,
    effectiveNonExistentSubdomainPolicy: effectiveNp,
    checks,
    unallocatedSubdomainSimulation,
    recommendedWildcardZoneExport,
  };
}

// ============================================================================
// BULK DOMAIN TESTING ENGINE (UP TO 25 DOMAINS CONCURRENTLY)
// ============================================================================

export function parseBulkDomainList(raw: string | string[]): string[] {
  const tokens = Array.isArray(raw)
    ? raw.map((x) => String(x || ''))
    : String(raw || '').split(/[\n,;\s]+/);

  const seen = new Set<string>();
  const cleaned: string[] = [];
  for (const tok of tokens) {
    let d = tok.trim().toLowerCase();
    if (!d) continue;
    if (d.includes('@')) d = d.split('@').pop() || '';
    d = d.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
    d = d.replace(/[^a-z0-9.-]/g, '');
    if (!d || !d.includes('.') || d.length > 253) continue;
    if (!seen.has(d)) {
      seen.add(d);
      cleaned.push(d);
    }
    if (cleaned.length >= 25) break;
  }
  return cleaned;
}

function adaptTemplateForDomain(template: string, sourceDomain: string, targetDomain: string): string {
  if (!template) return '';
  let out = template.replace(/\{domain\}/gi, targetDomain);
  if (sourceDomain && sourceDomain !== targetDomain) {
    const escaped = sourceDomain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(escaped, 'gi'), targetDomain);
  }
  return out;
}

export async function runBulkDomainAuthSuite(options: {
  domains: string | string[];
  mode?: 'live_dns' | 'draft_template';
  includeWildcardCheck?: boolean;
  customSelector?: string;
  templateSourceDomain?: string;
  draftSpfRecord?: string;
  draftWildcardSpfRecord?: string;
  draftDkimRecord?: string;
  draftDmarcRecord?: string;
  logToEventLedger?: boolean;
}): Promise<BulkDomainAuthRunRecord> {
  const startMs = Date.now();
  const domains = parseBulkDomainList(options.domains);
  if (domains.length === 0) {
    throw new Error('Provide at least one valid domain name (e.g. example.com, google.com) for bulk testing.');
  }

  const mode: 'live_dns' | 'draft_template' =
    options.mode === 'draft_template' ? 'draft_template' : 'live_dns';
  const includeWildcardCheck = options.includeWildcardCheck !== false;
  const customSelector = sanitizeSelector(options.customSelector || 's2026');
  const templateSourceDomain = options.templateSourceDomain
    ? sanitizeSimDomain(options.templateSourceDomain)
    : '';

  const results: BulkDomainTestItemResult[] = new Array(domains.length);
  const CONCURRENCY = 4;
  let cursor = 0;

  async function worker() {
    while (cursor < domains.length) {
      const idx = cursor++;
      const dom = domains[idx];
      try {
        let spfRecord = '';
        let dkimRecord = '';
        let dmarcRecord = '';
        let selectorUsed = customSelector;

        if (mode === 'draft_template') {
          spfRecord = adaptTemplateForDomain(String(options.draftSpfRecord || ''), templateSourceDomain, dom);
          dkimRecord = adaptTemplateForDomain(String(options.draftDkimRecord || ''), templateSourceDomain, dom);
          dmarcRecord = adaptTemplateForDomain(String(options.draftDmarcRecord || ''), templateSourceDomain, dom);
        } else {
          const imported = await importLiveDomainAuthRecords(dom, customSelector);
          spfRecord = imported.spfRecord;
          dkimRecord = imported.dkimRecord;
          dmarcRecord = imported.dmarcRecord;
          selectorUsed = imported.dkimSelector;
        }

        const report = runAutomatedAuthTestReport({
          domain: dom,
          dkimSelector: selectorUsed,
          spfRecord,
          dkimRecord,
          dmarcRecord,
          logToEventLedger: false,
        });

        let wildcardReport: WildcardVerificationReport | undefined;
        if (includeWildcardCheck) {
          wildcardReport = await verifyWildcardEmailAuthRecords({
            domain: dom,
            mode: mode === 'draft_template' ? 'draft_simulation' : 'live_dns',
            draftSpfRecord: spfRecord,
            draftWildcardSpfRecord: options.draftWildcardSpfRecord,
            draftDkimRecord: dkimRecord,
            draftDmarcRecord: dmarcRecord,
            dkimSelector: selectorUsed,
          });
        }

        const topIssues = report.validation.findings
          .filter((f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium')
          .slice(0, 4)
          .map((f) => `[${f.protocol}] ${f.title}`);

        if (wildcardReport && wildcardReport.status !== 'Protected') {
          topIssues.push(`[WILDCARD] ${wildcardReport.status} (${wildcardReport.unallocatedSubdomainSimulation.dmarc.disposition} on random subdomain)`);
        }

        results[idx] = {
          domain: dom,
          status: 'ok',
          dkimSelector: selectorUsed,
          overallGrade: report.overallGrade,
          readinessScore: report.readinessScore,
          passRate: report.passRate,
          passedScenarios: report.passedScenarios,
          totalScenarios: report.totalScenarios,
          bypasses: report.bypasses,
          falsePositives: report.falsePositives,
          spfValid: report.validation.spf.valid,
          spfLookups: report.validation.spf.totalEstimatedLookups,
          spfQualifier: report.validation.spf.qualifier,
          dkimValid: report.validation.dkim.valid,
          dkimBits: report.validation.dkim.estimatedBits,
          dmarcPolicy: report.validation.dmarc.policy,
          dmarcSubdomainPolicy: report.validation.dmarc.subdomainPolicy,
          dmarcNpPolicy: report.validation.dmarc.nonExistentSubdomainPolicy,
          dmarcPct: report.validation.dmarc.pct,
          records: { spfRecord, dkimRecord, dmarcRecord },
          wildcard: wildcardReport
            ? {
                checked: true,
                status: wildcardReport.status,
                grade: wildcardReport.grade,
                score: wildcardReport.wildcardScore,
                hasWildcardSpf: wildcardReport.hasWildcardSpf,
                hasWildcardMxOrA: wildcardReport.hasWildcardA || wildcardReport.hasWildcardMx,
                effectiveNpPolicy: wildcardReport.effectiveNonExistentSubdomainPolicy,
                unallocatedSpoofDisposition: wildcardReport.unallocatedSubdomainSimulation.dmarc.disposition,
                report: wildcardReport,
              }
            : {
                checked: false,
                status: 'Skipped',
                grade: '—',
                score: 0,
                hasWildcardSpf: false,
                hasWildcardMxOrA: false,
                effectiveNpPolicy: 'unknown',
                unallocatedSpoofDisposition: 'SKIPPED',
              },
          topIssues,
          report,
        };
      } catch (err: any) {
        results[idx] = {
          domain: dom,
          status: 'error',
          error: err?.message || 'Domain evaluation failed',
          dkimSelector: customSelector,
          overallGrade: 'F',
          readinessScore: 0,
          passRate: 0,
          passedScenarios: 0,
          totalScenarios: 10,
          bypasses: 0,
          falsePositives: 0,
          spfValid: false,
          spfLookups: 0,
          spfQualifier: 'none',
          dkimValid: false,
          dkimBits: 0,
          dmarcPolicy: 'missing',
          dmarcSubdomainPolicy: 'inherited',
          dmarcNpPolicy: 'inherited',
          dmarcPct: 0,
          records: { spfRecord: '', dkimRecord: '', dmarcRecord: '' },
          wildcard: {
            checked: false,
            status: 'Skipped',
            grade: '—',
            score: 0,
            hasWildcardSpf: false,
            hasWildcardMxOrA: false,
            effectiveNpPolicy: 'none',
            unallocatedSpoofDisposition: 'ERROR',
          },
          topIssues: [err?.message || 'Evaluation failed'],
        };
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, domains.length) }, () => worker()));

  const okItems = results.filter((r) => r.status === 'ok');
  const succeededDomains = okItems.length;
  const failedDomains = results.length - succeededDomains;
  const avgReadinessScore =
    succeededDomains > 0
      ? Math.round(okItems.reduce((sum, r) => sum + r.readinessScore, 0) / succeededDomains)
      : 0;
  const avgPassRate =
    succeededDomains > 0
      ? Math.round(okItems.reduce((sum, r) => sum + r.passRate, 0) / succeededDomains)
      : 0;
  const enforcingRejectCount = okItems.filter((r) => r.dmarcPolicy === 'reject').length;
  const totalBypasses = okItems.reduce((sum, r) => sum + r.bypasses, 0);
  const wildcardProtectedCount = okItems.filter((r) => r.wildcard.status === 'Protected').length;
  const wildcardExposedCount = okItems.filter((r) => r.wildcard.status === 'Exposed').length;

  const runId = `authbulk-${startMs}-${crypto.randomBytes(4).toString('hex')}`;
  const createdAt = new Date().toISOString();
  const durationMs = Math.max(5, Date.now() - startMs);

  const runRecord: BulkDomainAuthRunRecord = {
    id: runId,
    createdAt,
    durationMs,
    mode,
    includeWildcardCheck,
    customSelector,
    totalDomains: results.length,
    succeededDomains,
    failedDomains,
    avgReadinessScore,
    avgPassRate,
    enforcingRejectCount,
    totalBypasses,
    wildcardProtectedCount,
    wildcardExposedCount,
    results,
  };

  const db = getBulkDb();
  db.prepare(`
    INSERT INTO smtp_auth_bulk_runs (
      id, created_at, duration_ms, mode, include_wildcard, total_domains,
      avg_readiness_score, avg_pass_rate, enforcing_reject_count, total_bypasses,
      wildcard_protected_count, wildcard_exposed_count, run_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    runRecord.id,
    runRecord.createdAt,
    runRecord.durationMs,
    runRecord.mode,
    runRecord.includeWildcardCheck ? 1 : 0,
    runRecord.totalDomains,
    runRecord.avgReadinessScore,
    runRecord.avgPassRate,
    runRecord.enforcingRejectCount,
    runRecord.totalBypasses,
    runRecord.wildcardProtectedCount,
    runRecord.wildcardExposedCount,
    JSON.stringify(runRecord)
  );
  db.prepare(`
    DELETE FROM smtp_auth_bulk_runs
    WHERE id NOT IN (SELECT id FROM smtp_auth_bulk_runs ORDER BY created_at DESC LIMIT 50)
  `).run();

  if (options.logToEventLedger !== false) {
    try {
      recordSmtpEventLog({
        eventType: 'posture_audit',
        polarity: totalBypasses === 0 && wildcardExposedCount === 0 ? 'positive' : 'negative',
        testClass: 'posture',
        outcome: totalBypasses > 0 || wildcardExposedCount > 0 ? 'FAIL' : 'PASS',
        classification:
          totalBypasses > 0 ? 'False Negative (Bypass!)' : wildcardExposedCount > 0 ? 'Control Fail' : 'Control Pass',
        severity: totalBypasses > 0 ? 'High' : wildcardExposedCount > 0 ? 'Medium' : 'Info',
        source: 'Bulk Auth Simulator',
        runId,
        targetHost: `${results.length} domains`,
        targetPort: 53,
        domain: domains[0] || null,
        templateName: `Bulk SPF/DKIM/DMARC + Wildcard Sweep (${results.length} domains)`,
        smtpCode: null,
        expectedAction: 'ALL DOMAINS HARDENED',
        actualAction: `Avg ${avgReadinessScore}/100 · ${enforcingRejectCount}/${results.length} p=reject`,
        latencyMs: durationMs,
        summary: `Bulk auth sweep across ${results.length} domain(s) (${mode}): Avg score ${avgReadinessScore}/100, ${totalBypasses} total bypasses, ${wildcardProtectedCount} wildcard-protected, ${wildcardExposedCount} wildcard-exposed.`,
        details: {
          runId,
          mode,
          domains,
          avgReadinessScore,
          avgPassRate,
          totalBypasses,
          wildcardProtectedCount,
          wildcardExposedCount,
        },
        forwardToSiem: totalBypasses > 0,
      });
    } catch {
      // non-fatal
    }
  }

  return runRecord;
}

export function listBulkDomainAuthRuns(limit = 25): BulkDomainAuthRunSummary[] {
  const db = getBulkDb();
  const safeLimit = Math.max(1, Math.min(50, Number(limit) || 25));
  const rows = db
    .prepare(`
      SELECT id, created_at, duration_ms, mode, include_wildcard, total_domains,
             avg_readiness_score, avg_pass_rate, enforcing_reject_count, total_bypasses,
             wildcard_protected_count, wildcard_exposed_count
      FROM smtp_auth_bulk_runs
      ORDER BY created_at DESC
      LIMIT ?
    `)
    .all(safeLimit) as any[];

  return rows.map((r) => ({
    id: r.id,
    createdAt: r.created_at,
    durationMs: Number(r.duration_ms),
    mode: r.mode,
    includeWildcardCheck: Boolean(r.include_wildcard),
    totalDomains: Number(r.total_domains),
    avgReadinessScore: Number(r.avg_readiness_score),
    avgPassRate: Number(r.avg_pass_rate),
    enforcingRejectCount: Number(r.enforcing_reject_count),
    totalBypasses: Number(r.total_bypasses),
    wildcardProtectedCount: Number(r.wildcard_protected_count),
    wildcardExposedCount: Number(r.wildcard_exposed_count),
  }));
}

export function getBulkDomainAuthRunById(id: string): BulkDomainAuthRunRecord | null {
  const db = getBulkDb();
  const row = db
    .prepare('SELECT run_json FROM smtp_auth_bulk_runs WHERE id = ?')
    .get(String(id || '')) as any;
  if (!row?.run_json) return null;
  try {
    return JSON.parse(row.run_json) as BulkDomainAuthRunRecord;
  } catch {
    return null;
  }
}

export function deleteBulkDomainAuthRun(id: string): boolean {
  const db = getBulkDb();
  const res = db.prepare('DELETE FROM smtp_auth_bulk_runs WHERE id = ?').run(String(id || ''));
  return res.changes > 0;
}
