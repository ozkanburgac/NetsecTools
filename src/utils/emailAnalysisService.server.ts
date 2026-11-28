import dns from 'dns/promises';
import { simpleParser } from 'mailparser';

export type AuthStatus = 'pass' | 'fail' | 'softfail' | 'none' | 'unknown';

export interface AuthCheckResult {
  status: AuthStatus;
  rawResult?: string;
  details: string;
}

export interface EmailAnalysisResult {
  subject: string;
  from: Array<{ address: string; name?: string }>;
  to: Array<{ address: string; name?: string }>;
  date: string | Date | null;
  text: string;
  html: string | false;
  headers: Record<string, any>;
  authResults: {
    spf: AuthCheckResult;
    dkim: AuthCheckResult;
    dmarc: AuthCheckResult;
  };
  alignment: {
    headerFromDomain: string;
    envelopeFromDomain: string;
    dkimSigningDomain: string;
    spfAligned: boolean | null;
    dkimAligned: boolean | null;
    dmarcPolicy: string | null;
  };
  dmarcRecord: string | null;
  spfRecord: string | null;
  dkimRecord: string | null;
  dkimSelector: string;
  dkimDomain: string;
  spfDomain: string;
  dmarcDomain: string;
  securityScore: number | null;
  sourceMethod: 'raw-rfc822' | 'provider-summary';
  rawSourceAvailable: boolean;
  warnings: string[];
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.mx',
  'co.in',
  'co.nz',
  'co.za',
  'com.tr',
  'com.sg',
  'com.hk',
  'com.tw',
]);

export function getOrganizationalDomain(domain: string): string {
  const clean = domain.toLowerCase().trim().replace(/\.$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function domainMatchesRelaxed(domainA: string, domainB: string): boolean {
  if (!domainA || !domainB) return false;
  return getOrganizationalDomain(domainA) === getOrganizationalDomain(domainB);
}

export function normalizeAuthStatus(raw: string | undefined): AuthStatus {
  if (!raw) return 'none';
  const v = raw.toLowerCase().trim();
  if (v === 'pass' || v === 'bestguesspass') return 'pass';
  if (v === 'softfail' || v === 'neutral') return 'softfail';
  if (v === 'none' || v === 'unsigned') return 'none';
  if (v === 'temperror' || v === 'permerror' || v === 'policy' || v === 'unknown') return 'unknown';
  if (v === 'fail' || v === 'hardfail') return 'fail';
  return 'unknown';
}

function extractRawHeaderSection(rawSource: string): string {
  const match = rawSource.match(/^([\s\S]*?)(?:\r?\n\r?\n|$)/);
  return match ? match[1] : rawSource;
}

interface UnfoldedHeaderEntry {
  name: string;
  value: string;
}

function parseUnfoldedHeaders(rawSource: string): UnfoldedHeaderEntry[] {
  const headerBlock = extractRawHeaderSection(rawSource);
  // RFC 5322 unfolding: CRLF/LF followed by linear whitespace (SP or HTAB)
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  const lines = unfolded.split(/\r?\n/);
  const entries: UnfoldedHeaderEntry[] = [];

  for (const line of lines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (name) {
      entries.push({ name, value });
    }
  }
  return entries;
}

function extractAddressDomain(rawValue: string): { email: string; domain: string } {
  if (!rawValue) return { email: '', domain: '' };
  const angleMatch = rawValue.match(/<([^<>\s]+@[^<>\s]+)>/);
  const plainMatch = rawValue.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  const email = (angleMatch?.[1] || plainMatch?.[1] || '').toLowerCase().trim();
  const atIdx = email.lastIndexOf('@');
  const domain = atIdx !== -1 ? email.slice(atIdx + 1).replace(/[>;,\s]+$/, '') : '';
  return { email, domain };
}

function parseDkimSignatureTags(headerVal: string): { domain: string; selector: string } {
  const clean = headerVal.replace(/\s+/g, ' ');
  const dMatch = clean.match(/(?:^|;\s*)d=([^;\s]+)/i);
  const sMatch = clean.match(/(?:^|;\s*)s=([^;\s]+)/i);
  return {
    domain: (dMatch?.[1] || '').toLowerCase().trim(),
    selector: (sMatch?.[1] || '').trim(),
  };
}

function parseDmarcPolicyTag(dmarcRecord: string | null): string | null {
  if (!dmarcRecord) return null;
  const m = dmarcRecord.match(/(?:^|;\s*)p=(none|quarantine|reject)\b/i);
  return m ? m[1].toLowerCase() : null;
}

async function resolveTxtJoinedWithTimeout(
  hostname: string,
  timeoutMs = 3500
): Promise<string[]> {
  if (!hostname || hostname.length > 253) return [];
  try {
    const lookupPromise = dns.resolveTxt(hostname).then((records) =>
      records.map((chunks) => chunks.join('').trim()).filter(Boolean)
    );
    const timeoutPromise = new Promise<string[]>((resolve) =>
      setTimeout(() => resolve([]), timeoutMs)
    );
    return await Promise.race([lookupPromise, timeoutPromise]);
  } catch {
    return [];
  }
}

function serializeHeaderValue(val: any): string {
  if (val == null) return '';
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return val.map(serializeHeaderValue).join('\n');
  if (typeof val === 'object') {
    if (typeof val.text === 'string') return val.text;
    if (typeof val.value === 'string') {
      const paramsStr = val.params
        ? Object.entries(val.params)
            .map(([k, v]) => `${k}=${v}`)
            .join('; ')
        : '';
      return paramsStr ? `${val.value}; ${paramsStr}` : val.value;
    }
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }
  return String(val);
}

export async function analyzeRawEmailSource(rawSource: string): Promise<EmailAnalysisResult> {
  const sourceText = typeof rawSource === 'string' ? rawSource : String(rawSource || '');
  const parsed = await simpleParser(sourceText);
  const unfolded = parseUnfoldedHeaders(sourceText);
  const warnings: string[] = [];

  const getRawHeaderValues = (name: string): string[] =>
    unfolded.filter((h) => h.name === name).map((h) => h.value);

  // Combine Authentication-Results and fallback ARC-Authentication-Results
  const authResultHeaders = [
    ...getRawHeaderValues('authentication-results'),
    ...getRawHeaderValues('arc-authentication-results'),
  ];
  const receivedSpfHeaders = getRawHeaderValues('received-spf');
  const dkimSignatureHeaders = getRawHeaderValues('dkim-signature');
  const returnPathRaw = getRawHeaderValues('return-path')[0] || '';

  const fromAddresses: Array<{ address: string; name?: string }> = Array.isArray(
    (parsed.from as any)?.value
  )
    ? (parsed.from as any).value
        .filter((v: any) => v?.address)
        .map((v: any) => ({ address: String(v.address), name: v.name ? String(v.name) : undefined }))
    : [];

  const toField = (parsed.to as any);
  const toValues = Array.isArray(toField)
    ? toField.flatMap((t: any) => (Array.isArray(t?.value) ? t.value : []))
    : Array.isArray(toField?.value)
      ? toField.value
      : [];
  const toAddresses: Array<{ address: string; name?: string }> = toValues
    .filter((v: any) => v?.address)
    .map((v: any) => ({ address: String(v.address), name: v.name ? String(v.name) : undefined }));

  const headerFromEmail = (fromAddresses[0]?.address || '').toLowerCase();
  const headerFromDomain = headerFromEmail.includes('@')
    ? headerFromEmail.split('@')[1].trim()
    : '';

  let envelopeFromDomain = extractAddressDomain(returnPathRaw).domain;
  let dkimSigningDomain = '';
  let dkimSelector = '';

  // Parse DKIM-Signature headers (prefer signature matching headerFromDomain)
  const parsedDkimSigs = dkimSignatureHeaders.map(parseDkimSignatureTags);
  const preferredSig =
    parsedDkimSigs.find(
      (s) => s.domain && headerFromDomain && domainMatchesRelaxed(s.domain, headerFromDomain)
    ) || parsedDkimSigs.find((s) => s.domain && s.selector) || parsedDkimSigs[0];

  if (preferredSig) {
    dkimSigningDomain = preferredSig.domain;
    dkimSelector = preferredSig.selector;
  }

  let spfRawResult = '';
  let dkimRawResult = '';
  let dmarcRawResult = '';
  let spfDetailNote = '';
  let dkimDetailNote = '';
  let dmarcDetailNote = '';

  // Parse Authentication-Results clauses carefully (first explicit result per mechanism wins, or upgrade none->pass if multiple headers exist)
  const spfCandidates: Array<{ raw: string; status: AuthStatus; mailFromDomain: string; clause: string }> = [];
  const dkimCandidates: Array<{ raw: string; status: AuthStatus; d: string; s: string; clause: string }> = [];
  const dmarcCandidates: Array<{ raw: string; status: AuthStatus; fromDom: string; clause: string }> = [];

  for (const hdr of authResultHeaders) {
    const clauses = hdr.split(';');
    for (const rawClause of clauses) {
      const clause = rawClause.trim();
      if (!clause) continue;

      // Match mechanism=result (supporting e.g. spf=pass, dkim=pass, dmarc=bestguesspass)
      const spfMatch = clause.match(/(?:^|\s)spf=([a-z0-9_-]+)/i);
      if (spfMatch) {
        const rawRes = spfMatch[1].toLowerCase();
        const mfMatch = clause.match(/smtp\.mailfrom=([^\s;]+)/i);
        const mfDomain = mfMatch ? extractAddressDomain(`<${mfMatch[1].replace(/[<>]/g, '')}>`).domain : '';
        spfCandidates.push({
          raw: rawRes,
          status: normalizeAuthStatus(rawRes),
          mailFromDomain: mfDomain,
          clause,
        });
      }

      const dkimMatch = clause.match(/(?:^|\s)dkim=([a-z0-9_-]+)/i);
      if (dkimMatch) {
        const rawRes = dkimMatch[1].toLowerCase();
        const dMatch = clause.match(/header\.d=([^\s;]+)/i);
        const iMatch = clause.match(/header\.i=([^\s;]+)/i);
        const sMatch = clause.match(/header\.s=([^\s;]+)/i);
        const dVal = (
          dMatch?.[1] ||
          (iMatch?.[1]?.includes('@') ? iMatch[1].split('@')[1] : '') ||
          ''
        )
          .toLowerCase()
          .trim();
        dkimCandidates.push({
          raw: rawRes,
          status: normalizeAuthStatus(rawRes),
          d: dVal,
          s: (sMatch?.[1] || '').trim(),
          clause,
        });
      }

      const dmarcMatch = clause.match(/(?:^|\s)dmarc=([a-z0-9_-]+)/i);
      if (dmarcMatch) {
        const rawRes = dmarcMatch[1].toLowerCase();
        const hfMatch = clause.match(/header\.from=([^\s;]+)/i);
        dmarcCandidates.push({
          raw: rawRes,
          status: normalizeAuthStatus(rawRes),
          fromDom: (hfMatch?.[1] || '').toLowerCase().trim(),
          clause,
        });
      }
    }
  }

  // Fallback to Received-SPF if Authentication-Results lacked spf=
  if (spfCandidates.length === 0 && receivedSpfHeaders.length > 0) {
    for (const rSpf of receivedSpfHeaders) {
      const m = rSpf.match(/^([a-z0-9_-]+)/i);
      if (m) {
        const rawRes = m[1].toLowerCase();
        const envMatch = rSpf.match(/envelope-from=([^\s;)]+)/i) || rSpf.match(/domain of ([^\s;)]+)/i);
        const mfDomain = envMatch ? extractAddressDomain(`<${envMatch[1].replace(/[<>]/g, '')}>`).domain : '';
        spfCandidates.push({
          raw: rawRes,
          status: normalizeAuthStatus(rawRes),
          mailFromDomain: mfDomain,
          clause: rSpf,
        });
      }
    }
  }

  // Pick best SPF candidate (prefer pass > fail/softfail > none/unknown)
  if (spfCandidates.length > 0) {
    const chosen =
      spfCandidates.find((c) => c.status === 'pass') ||
      spfCandidates.find((c) => c.status === 'fail' || c.status === 'softfail') ||
      spfCandidates[0];
    spfRawResult = chosen.raw;
    if (!envelopeFromDomain && chosen.mailFromDomain) {
      envelopeFromDomain = chosen.mailFromDomain;
    }
    spfDetailNote = `SPF evaluation reported '${chosen.raw}'${
      envelopeFromDomain ? ` for envelope domain '${envelopeFromDomain}'` : ''
    }.`;
  }

  // Pick best DKIM candidate (prefer passing aligned signature, else passing, else first)
  if (dkimCandidates.length > 0) {
    const chosen =
      dkimCandidates.find(
        (c) => c.status === 'pass' && c.d && headerFromDomain && domainMatchesRelaxed(c.d, headerFromDomain)
      ) ||
      dkimCandidates.find((c) => c.status === 'pass') ||
      dkimCandidates.find((c) => c.status === 'fail') ||
      dkimCandidates[0];
    dkimRawResult = chosen.raw;
    if (chosen.d) dkimSigningDomain = chosen.d;
    if (chosen.s) dkimSelector = chosen.s;
    dkimDetailNote = `DKIM verification reported '${chosen.raw}'${
      dkimSigningDomain ? ` (d=${dkimSigningDomain}${dkimSelector ? `, s=${dkimSelector}` : ''})` : ''
    }.`;
  } else if (preferredSig) {
    dkimRawResult = 'unsigned-or-unverified';
    dkimDetailNote = `DKIM-Signature header present (d=${preferredSig.domain}, s=${preferredSig.selector}), but the receiving server did not record DKIM verification results.`;
  }

  // Pick best DMARC candidate
  if (dmarcCandidates.length > 0) {
    const chosen =
      dmarcCandidates.find((c) => c.status === 'pass') ||
      dmarcCandidates.find((c) => c.status === 'fail' || c.status === 'softfail') ||
      dmarcCandidates[0];
    dmarcRawResult = chosen.raw;
    dmarcDetailNote = `DMARC evaluation reported '${chosen.raw}'${
      chosen.fromDom ? ` for header domain '${chosen.fromDom}'` : ''
    }.`;
  }

  const spfStatus: AuthStatus = spfCandidates.length > 0 ? normalizeAuthStatus(spfRawResult) : 'none';
  const dkimStatus: AuthStatus =
    dkimCandidates.length > 0
      ? normalizeAuthStatus(dkimRawResult)
      : preferredSig
        ? 'unknown'
        : 'none';
  const dmarcStatus: AuthStatus = dmarcCandidates.length > 0 ? normalizeAuthStatus(dmarcRawResult) : 'none';

  // Live DNS Lookups (joining 255-byte TXT chunks cleanly)
  const spfDomain = envelopeFromDomain || headerFromDomain;
  const dkimLookupDomain = dkimSigningDomain || headerFromDomain;
  let dmarcDomain = headerFromDomain;

  let spfRecord: string | null = null;
  let dkimRecord: string | null = null;
  let dmarcRecord: string | null = null;

  const dnsPromises: Promise<void>[] = [];

  if (spfDomain) {
    dnsPromises.push(
      resolveTxtJoinedWithTimeout(spfDomain).then((txts) => {
        spfRecord = txts.find((r) => /^v=spf1\b/i.test(r)) || null;
      })
    );
  }

  if (dkimSelector && dkimLookupDomain) {
    dnsPromises.push(
      resolveTxtJoinedWithTimeout(`${dkimSelector}._domainkey.${dkimLookupDomain}`).then((txts) => {
        dkimRecord =
          txts.find((r) => /v=DKIM1\b/i.test(r) || /\bp=[A-Za-z0-9+/=]+/i.test(r)) || null;
      })
    );
  }

  if (headerFromDomain) {
    dnsPromises.push(
      (async () => {
        const subTxts = await resolveTxtJoinedWithTimeout(`_dmarc.${headerFromDomain}`);
        const subDmarc = subTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
        if (subDmarc) {
          dmarcRecord = subDmarc;
          dmarcDomain = headerFromDomain;
          return;
        }
        const orgDomain = getOrganizationalDomain(headerFromDomain);
        if (orgDomain && orgDomain !== headerFromDomain) {
          const orgTxts = await resolveTxtJoinedWithTimeout(`_dmarc.${orgDomain}`);
          const orgDmarc = orgTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
          if (orgDmarc) {
            dmarcRecord = orgDmarc;
            dmarcDomain = orgDomain;
          }
        }
      })()
    );
  }

  await Promise.all(dnsPromises);

  const spfAligned =
    headerFromDomain && envelopeFromDomain
      ? domainMatchesRelaxed(headerFromDomain, envelopeFromDomain)
      : spfStatus === 'pass' && headerFromDomain
        ? true
        : null;

  const dkimAligned =
    headerFromDomain && dkimSigningDomain
      ? domainMatchesRelaxed(headerFromDomain, dkimSigningDomain)
      : null;

  const dmarcPolicy = parseDmarcPolicyTag(dmarcRecord);

  // Enhance details with DNS / alignment insights
  const authResults = {
    spf: {
      status: spfStatus,
      rawResult: spfRawResult || undefined,
      details:
        spfDetailNote ||
        (spfRecord
          ? `No SPF check found in Authentication-Results / Received-SPF headers (DNS SPF exists for ${spfDomain}).`
          : 'No SPF check found in email headers.'),
    },
    dkim: {
      status: dkimStatus,
      rawResult: dkimRawResult || undefined,
      details:
        dkimDetailNote ||
        'No DKIM-Signature or verification header found in email.',
    },
    dmarc: {
      status: dmarcStatus,
      rawResult: dmarcRawResult || undefined,
      details:
        dmarcDetailNote ||
        (dmarcRecord
          ? `No DMARC result header added by receiving MTA (published policy: p=${dmarcPolicy || 'unknown'}).`
          : 'No DMARC check found in headers and no DNS DMARC policy detected.'),
    },
  };

  if (
    spfStatus === 'pass' &&
    envelopeFromDomain &&
    headerFromDomain &&
    !domainMatchesRelaxed(headerFromDomain, envelopeFromDomain)
  ) {
    warnings.push(
      `SPF passed for envelope domain '${envelopeFromDomain}', which does not align with Header From domain '${headerFromDomain}'.`
    );
  }
  if (
    dkimStatus === 'pass' &&
    dkimSigningDomain &&
    headerFromDomain &&
    !domainMatchesRelaxed(headerFromDomain, dkimSigningDomain)
  ) {
    warnings.push(
      `DKIM passed for signing domain '${dkimSigningDomain}', which does not align with Header From domain '${headerFromDomain}'.`
    );
  }
  if (authResultHeaders.length === 0) {
    warnings.push(
      'Receiving mail server did not include an Authentication-Results header; pass/fail status relies on available fallback headers.'
    );
  }

  // Deterministic RFC-aligned security score
  let securityScore = 0;
  if (authResults.spf.status === 'pass') securityScore += 33;
  else if (authResults.spf.status === 'softfail') securityScore += 12;

  if (authResults.dkim.status === 'pass') securityScore += 33;

  if (authResults.dmarc.status === 'pass') securityScore += 34;
  else if (
    authResults.dmarc.status === 'none' &&
    dmarcRecord &&
    ((authResults.spf.status === 'pass' && spfAligned === true) ||
      (authResults.dkim.status === 'pass' && dkimAligned === true))
  ) {
    // Receiving MTA omitted dmarc= header, but DNS DMARC policy & aligned auth exist
    securityScore += 20;
  }

  const allHeaders: Record<string, any> = {};
  parsed.headers.forEach((value, key) => {
    allHeaders[key] = serializeHeaderValue(value);
  });

  return {
    subject: parsed.subject || '(No Subject)',
    from: fromAddresses,
    to: toAddresses,
    date: parsed.date || null,
    text: parsed.text || '',
    html: parsed.html || false,
    headers: allHeaders,
    authResults,
    alignment: {
      headerFromDomain,
      envelopeFromDomain,
      dkimSigningDomain,
      spfAligned,
      dkimAligned,
      dmarcPolicy,
    },
    dmarcRecord,
    spfRecord,
    dkimRecord,
    dkimSelector,
    dkimDomain: dkimLookupDomain,
    spfDomain,
    dmarcDomain,
    securityScore,
    sourceMethod: 'raw-rfc822',
    rawSourceAvailable: true,
    warnings,
  };
}

export async function analyzeLimitedProviderSummary(params: {
  subject?: string;
  fromAddress?: string;
  fromName?: string;
  toList?: Array<{ address: string; name?: string }>;
  date?: string;
  text?: string;
  html?: string | false;
  providerNote: string;
}): Promise<EmailAnalysisResult> {
  const cleanFrom = (params.fromAddress || '').toLowerCase().trim();
  const domain = cleanFrom.includes('@') ? cleanFrom.split('@')[1] : '';

  let dmarcRecord: string | null = null;
  let spfRecord: string | null = null;
  let dmarcDomain = domain;

  if (domain) {
    const [spfTxts, subDmarcTxts] = await Promise.all([
      resolveTxtJoinedWithTimeout(domain),
      resolveTxtJoinedWithTimeout(`_dmarc.${domain}`),
    ]);
    spfRecord = spfTxts.find((r) => /^v=spf1\b/i.test(r)) || null;
    dmarcRecord = subDmarcTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
    if (!dmarcRecord) {
      const org = getOrganizationalDomain(domain);
      if (org && org !== domain) {
        const orgTxts = await resolveTxtJoinedWithTimeout(`_dmarc.${org}`);
        dmarcRecord = orgTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
        if (dmarcRecord) dmarcDomain = org;
      }
    }
  }

  return {
    subject: params.subject || '(No Subject)',
    from: cleanFrom ? [{ address: cleanFrom, name: params.fromName }] : [],
    to: params.toList || [],
    date: params.date || null,
    text: params.text || '',
    html: params.html || false,
    headers: {},
    authResults: {
      spf: { status: 'unknown', details: params.providerNote },
      dkim: { status: 'unknown', details: params.providerNote },
      dmarc: { status: 'unknown', details: params.providerNote },
    },
    alignment: {
      headerFromDomain: domain,
      envelopeFromDomain: '',
      dkimSigningDomain: '',
      spfAligned: null,
      dkimAligned: null,
      dmarcPolicy: parseDmarcPolicyTag(dmarcRecord),
    },
    dmarcRecord,
    spfRecord,
    dkimRecord: null,
    dkimSelector: '',
    dkimDomain: domain,
    spfDomain: domain,
    dmarcDomain,
    securityScore: null,
    sourceMethod: 'provider-summary',
    rawSourceAvailable: false,
    warnings: [params.providerNote],
  };
}

export interface BulkBatchItemResult extends EmailAnalysisResult {
  id: string;
  itemType: 'address' | 'headers';
  inputTarget: string;
  domain: string;
  mxRecords: Array<{ exchange: string; priority: number }>;
  spfQualifier: string | null;
  checkedIp: string | null;
  blacklistedOn: string[];
  statusTier: 'pass' | 'partial' | 'fail';
  durationMs: number;
  error?: string;
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a >= 224) return false;
  return true;
}

const DNSBL_ZONES = [
  { host: 'zen.spamhaus.org', label: 'Spamhaus ZEN' },
  { host: 'bl.spamcop.net', label: 'SpamCop' },
];

async function checkIpv4Dnsbl(ip: string | null, timeoutMs = 1800): Promise<string[]> {
  if (!ip || !isPublicIpv4(ip)) return [];
  const reversed = ip.split('.').reverse().join('.');
  const hits = await Promise.all(
    DNSBL_ZONES.map(async (zone) => {
      try {
        const lookup = dns.resolve4(`${reversed}.${zone.host}`);
        const res = await Promise.race<string[]>([
          lookup,
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
        ]);
        // Only treat genuine 127.0.0.x codes as listed (ignore 127.255.255.* resolver query errors)
        const validHit = res.some((addr) => addr.startsWith('127.0.0.'));
        return validHit ? zone.label : null;
      } catch {
        return null;
      }
    })
  );
  return hits.filter((x): x is string => Boolean(x));
}

async function resolveFirstPublicIpv4(hostname: string, timeoutMs = 2000): Promise<string | null> {
  if (!hostname) return null;
  try {
    const res = await Promise.race<string[]>([
      dns.resolve4(hostname),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
    ]);
    return res.find((ip) => isPublicIpv4(ip)) || null;
  } catch {
    return null;
  }
}

function extractSenderIpFromHeaders(headers: Record<string, any>): string | null {
  const candidates: string[] = [];
  for (const key of ['received-spf', 'authentication-results', 'x-sender-ip', 'x-originating-ip', 'received']) {
    if (headers[key]) candidates.push(String(headers[key]));
  }
  const combined = candidates.join(' ');
  const matches = combined.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  return matches.find((ip) => isPublicIpv4(ip)) || null;
}

const DEFAULT_BULK_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 'dkim'];

async function resolveMxWithTimeout(
  hostname: string,
  timeoutMs = 3500
): Promise<Array<{ exchange: string; priority: number }>> {
  if (!hostname || hostname.length > 253) return [];
  try {
    const lookupPromise = dns
      .resolveMx(hostname)
      .then((list) =>
        list
          .map((m) => ({ exchange: m.exchange, priority: m.priority }))
          .sort((a, b) => a.priority - b.priority)
      );
    const timeoutPromise = new Promise<Array<{ exchange: string; priority: number }>>((resolve) =>
      setTimeout(() => resolve([]), timeoutMs)
    );
    return await Promise.race([lookupPromise, timeoutPromise]);
  } catch {
    return [];
  }
}

export function extractTargetAddressAndDomain(rawInput: string): {
  address: string;
  domain: string;
} {
  const cleaned = rawInput.trim();
  const angleMatch = cleaned.match(/<([^<>\s]+@[^<>\s]+)>/);
  const candidate = (angleMatch?.[1] || cleaned).replace(/^mailto:/i, '').trim();

  if (candidate.includes('@')) {
    const parts = candidate.split('@');
    const dom = parts[parts.length - 1].toLowerCase().replace(/[>,;\s]+$/, '');
    return { address: candidate.toLowerCase(), domain: dom };
  }

  // Strip optional protocol/path if someone pasted a URL or bare domain
  const hostOnly = candidate
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase()
    .trim();

  return { address: hostOnly, domain: hostOnly };
}

export async function analyzeEmailAddressOrDomain(
  rawInput: string,
  index: number,
  dkimSelectors: string[] = []
): Promise<BulkBatchItemResult> {
  const startedAt = Date.now();
  const { address, domain } = extractTargetAddressAndDomain(rawInput);
  const warnings: string[] = [];

  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) {
    return {
      id: `bulk-${index}`,
      itemType: 'address',
      inputTarget: rawInput.trim(),
      domain: domain || rawInput.trim(),
      subject: `Domain Posture Audit: ${rawInput.trim()}`,
      from: address ? [{ address }] : [],
      to: [],
      date: new Date().toISOString(),
      text: '',
      html: false,
      headers: {},
      authResults: {
        spf: { status: 'fail', details: 'Invalid email address or domain syntax.' },
        dkim: { status: 'unknown', details: 'Skipped due to invalid domain.' },
        dmarc: { status: 'fail', details: 'Invalid email address or domain syntax.' },
      },
      alignment: {
        headerFromDomain: domain,
        envelopeFromDomain: domain,
        dkimSigningDomain: '',
        spfAligned: null,
        dkimAligned: null,
        dmarcPolicy: null,
      },
      dmarcRecord: null,
      spfRecord: null,
      dkimRecord: null,
      dkimSelector: '',
      dkimDomain: domain,
      spfDomain: domain,
      dmarcDomain: domain,
      mxRecords: [],
      spfQualifier: null,
      checkedIp: null,
      blacklistedOn: [],
      securityScore: 0,
      sourceMethod: 'provider-summary',
      rawSourceAvailable: false,
      warnings: ['Invalid email address or domain format.'],
      statusTier: 'fail',
      durationMs: Date.now() - startedAt,
      error: 'Invalid email address or domain format',
    };
  }

  const selectorsToCheck = (
    dkimSelectors.length > 0 ? dkimSelectors : DEFAULT_BULK_DKIM_SELECTORS
  )
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 8);

  const [mxRecords, rootTxts, dmarcLookup, dkimProbeResult] = await Promise.all([
    resolveMxWithTimeout(domain),
    resolveTxtJoinedWithTimeout(domain),
    (async () => {
      const subTxts = await resolveTxtJoinedWithTimeout(`_dmarc.${domain}`);
      const subRec = subTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
      if (subRec) return { record: subRec, matchedDomain: domain };
      const org = getOrganizationalDomain(domain);
      if (org && org !== domain) {
        const orgTxts = await resolveTxtJoinedWithTimeout(`_dmarc.${org}`);
        const orgRec = orgTxts.find((r) => /^v=DMARC1\b/i.test(r)) || null;
        if (orgRec) return { record: orgRec, matchedDomain: org };
      }
      return { record: null, matchedDomain: domain };
    })(),
    Promise.all(
      selectorsToCheck.map(async (sel) => {
        const txts = await resolveTxtJoinedWithTimeout(`${sel}._domainkey.${domain}`, 2500);
        const rec =
          txts.find((r) => /v=DKIM1\b/i.test(r) || /\bp=[A-Za-z0-9+/=]+/i.test(r)) || null;
        return rec ? { selector: sel, record: rec } : null;
      })
    ),
  ]);

  const spfRecord = rootTxts.find((r) => /^v=spf1\b/i.test(r)) || null;
  const spfQualifierMatch = spfRecord?.match(/\s([+\-~?])all\b/i);
  const spfQualifier = spfQualifierMatch ? `${spfQualifierMatch[1]}all` : null;

  const dmarcRecord = dmarcLookup.record;
  const dmarcDomain = dmarcLookup.matchedDomain;
  const dmarcPolicy = parseDmarcPolicyTag(dmarcRecord);

  const matchedDkim = dkimProbeResult.find((x) => x !== null) || null;
  const dkimRecord = matchedDkim?.record || null;
  const dkimSelector = matchedDkim?.selector || '';

  // Evaluate SPF status
  let spfStatus: AuthStatus = 'none';
  let spfDetails = `No SPF (v=spf1) record published in DNS for ${domain}.`;
  if (spfRecord) {
    if (spfQualifier === '+all') {
      spfStatus = 'fail';
      spfDetails = `Insecure SPF '+all' policy allows any IP to send mail for ${domain}.`;
      warnings.push(`SPF uses '+all' (allows all senders globally — severe spoofing risk).`);
    } else if (spfQualifier === '-all') {
      spfStatus = 'pass';
      spfDetails = `Strict SPF hardfail (-all) policy published for ${domain}.`;
    } else if (spfQualifier === '~all') {
      spfStatus = 'pass';
      spfDetails = `SPF softfail (~all) policy published for ${domain}.`;
    } else {
      spfStatus = 'softfail';
      spfDetails = `Permissive SPF (${spfQualifier || 'no explicit all qualifier'}) policy on ${domain}.`;
      warnings.push(`SPF lacks strict '-all' or '~all' enforcement.`);
    }
  } else {
    warnings.push(`Missing SPF record for ${domain}.`);
  }

  // Evaluate DKIM selector probe status
  let dkimStatus: AuthStatus = 'none';
  let dkimDetails = `No DKIM public key found across probed selectors (${selectorsToCheck.join(', ')}). Domains may use custom selectors.`;
  if (matchedDkim) {
    dkimStatus = 'pass';
    dkimDetails = `Valid DKIM public key discovered at selector '${matchedDkim.selector}._domainkey.${domain}'.`;
  }

  // Evaluate DMARC status
  let dmarcStatus: AuthStatus = 'none';
  let dmarcDetails = `No DMARC policy record found at _dmarc.${domain}.`;
  if (dmarcRecord) {
    if (dmarcPolicy === 'reject' || dmarcPolicy === 'quarantine') {
      dmarcStatus = 'pass';
      dmarcDetails = `Enforced DMARC policy (p=${dmarcPolicy}) published at _dmarc.${dmarcDomain}.`;
    } else {
      dmarcStatus = 'softfail';
      dmarcDetails = `Monitoring-only DMARC policy (p=${dmarcPolicy || 'none'}) — does not block spoofed mail.`;
      warnings.push(`DMARC policy is p=${dmarcPolicy || 'none'} (monitoring only; consider quarantine/reject).`);
    }
  } else {
    warnings.push(`Missing DMARC record at _dmarc.${domain}.`);
  }

  const primaryMxHost = mxRecords[0]?.exchange || '';
  const checkedIp = primaryMxHost ? await resolveFirstPublicIpv4(primaryMxHost) : null;
  const blacklistedOn = checkedIp ? await checkIpv4Dnsbl(checkedIp) : [];

  if (mxRecords.length === 0) {
    warnings.push(`No MX mail exchanger records found for ${domain}.`);
  }
  if (blacklistedOn.length > 0) {
    warnings.push(
      `Blacklisted MX IP ${checkedIp} detected on DNSBL: ${blacklistedOn.join(', ')}.`
    );
  }

  // Score calculation (0-100): SPF (35), DMARC (40), DKIM/MX posture (25)
  let score = 0;
  if (spfStatus === 'pass') score += spfQualifier === '-all' ? 35 : 30;
  else if (spfStatus === 'softfail') score += 15;

  if (dmarcStatus === 'pass') score += dmarcPolicy === 'reject' ? 40 : 35;
  else if (dmarcStatus === 'softfail') score += 18;

  if (dkimStatus === 'pass') score += 15;
  if (mxRecords.length > 0) score += 10;
  if (blacklistedOn.length > 0) score = Math.max(0, score - 25);

  const statusTier: 'pass' | 'partial' | 'fail' =
    score >= 70 ? 'pass' : score >= 35 ? 'partial' : 'fail';

  return {
    id: `bulk-${index}`,
    itemType: 'address',
    inputTarget: rawInput.trim(),
    domain,
    subject: `Domain DNS Audit: ${domain}`,
    from: address ? [{ address }] : [],
    to: [],
    date: new Date().toISOString(),
    text: '',
    html: false,
    headers: {},
    authResults: {
      spf: { status: spfStatus, details: spfDetails },
      dkim: { status: dkimStatus, details: dkimDetails },
      dmarc: { status: dmarcStatus, details: dmarcDetails },
    },
    alignment: {
      headerFromDomain: domain,
      envelopeFromDomain: domain,
      dkimSigningDomain: matchedDkim ? domain : '',
      spfAligned: spfStatus === 'pass' ? true : null,
      dkimAligned: dkimStatus === 'pass' ? true : null,
      dmarcPolicy,
    },
    dmarcRecord,
    spfRecord,
    dkimRecord,
    dkimSelector,
    dkimDomain: domain,
    spfDomain: domain,
    dmarcDomain,
    mxRecords,
    spfQualifier,
    checkedIp,
    blacklistedOn,
    securityScore: score,
    sourceMethod: 'provider-summary',
    rawSourceAvailable: false,
    warnings,
    statusTier,
    durationMs: Date.now() - startedAt,
  };
}

export interface BulkAuditRequestItem {
  type: 'address' | 'headers';
  content: string;
}

export async function runBulkEmailAudit(
  items: BulkAuditRequestItem[],
  dkimSelectors: string[] = []
): Promise<{
  results: BulkBatchItemResult[];
  summary: {
    total: number;
    passed: number;
    partial: number;
    failed: number;
    averageScore: number;
    totalDurationMs: number;
  };
}> {
  const startedAt = Date.now();
  const capped = items.slice(0, 50);
  const results: BulkBatchItemResult[] = new Array(capped.length);

  // Bounded concurrency worker pool (5 concurrent items)
  const concurrency = Math.min(5, Math.max(1, capped.length));
  let cursor = 0;

  const worker = async () => {
    while (cursor < capped.length) {
      const idx = cursor++;
      const item = capped[idx];
      const itemStart = Date.now();

      try {
        if (item.type === 'headers') {
          const analyzed = await analyzeRawEmailSource(item.content);
          const headerIp = extractSenderIpFromHeaders(analyzed.headers);
          const blacklistedOn = headerIp ? await checkIpv4Dnsbl(headerIp) : [];
          const warnings = [...analyzed.warnings];
          let score = analyzed.securityScore ?? 0;
          if (blacklistedOn.length > 0) {
            warnings.push(
              `Blacklisted sender IP ${headerIp} detected on DNSBL: ${blacklistedOn.join(', ')}.`
            );
            score = Math.max(0, score - 25);
          }
          const statusTier: 'pass' | 'partial' | 'fail' =
            score >= 80 ? 'pass' : score >= 40 ? 'partial' : 'fail';
          results[idx] = {
            ...analyzed,
            id: `bulk-${idx}`,
            itemType: 'headers',
            inputTarget:
              analyzed.from[0]?.address || analyzed.subject || `Header Block #${idx + 1}`,
            domain: analyzed.alignment.headerFromDomain || analyzed.dmarcDomain || '',
            mxRecords: [],
            spfQualifier: null,
            checkedIp: headerIp,
            blacklistedOn,
            securityScore: score,
            warnings,
            statusTier,
            durationMs: Date.now() - itemStart,
          };
        } else {
          results[idx] = await analyzeEmailAddressOrDomain(item.content, idx, dkimSelectors);
        }
      } catch (err: any) {
        results[idx] = {
          id: `bulk-${idx}`,
          itemType: item.type,
          inputTarget: item.content.slice(0, 80),
          domain: '',
          subject: `Failed Item #${idx + 1}`,
          from: [],
          to: [],
          date: new Date().toISOString(),
          text: '',
          html: false,
          headers: {},
          authResults: {
            spf: { status: 'unknown', details: err.message || 'Analysis failed' },
            dkim: { status: 'unknown', details: err.message || 'Analysis failed' },
            dmarc: { status: 'unknown', details: err.message || 'Analysis failed' },
          },
          alignment: {
            headerFromDomain: '',
            envelopeFromDomain: '',
            dkimSigningDomain: '',
            spfAligned: null,
            dkimAligned: null,
            dmarcPolicy: null,
          },
          dmarcRecord: null,
          spfRecord: null,
          dkimRecord: null,
          dkimSelector: '',
          dkimDomain: '',
          spfDomain: '',
          dmarcDomain: '',
          mxRecords: [],
          spfQualifier: null,
          checkedIp: null,
          blacklistedOn: [],
          securityScore: 0,
          sourceMethod: 'provider-summary',
          rawSourceAvailable: false,
          warnings: [err.message || 'Failed to audit item'],
          statusTier: 'fail',
          durationMs: Date.now() - itemStart,
          error: err.message || 'Failed to audit item',
        };
      }
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));

  const passed = results.filter((r) => r.statusTier === 'pass').length;
  const partial = results.filter((r) => r.statusTier === 'partial').length;
  const failed = results.filter((r) => r.statusTier === 'fail').length;
  const scores = results.map((r) => r.securityScore ?? 0);
  const averageScore =
    scores.length > 0 ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 0;

  return {
    results,
    summary: {
      total: results.length,
      passed,
      partial,
      failed,
      averageScore,
      totalDurationMs: Date.now() - startedAt,
    },
  };
}

