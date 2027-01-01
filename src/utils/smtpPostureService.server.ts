import dns from 'dns/promises';

export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface DomainPostureCheck {
  id: 'mx' | 'spf' | 'dkim' | 'dmarc' | 'mta_sts' | 'tls_rpt' | 'bimi';
  protocol: string;
  status: CheckStatus;
  score: number;
  maxScore: number;
  recordHost: string;
  rawRecord: string | null;
  summary: string;
  details: Record<string, string | number | boolean | string[] | null>;
  remediation?: {
    title: string;
    recordType: string;
    host: string;
    recommendedValue: string;
    impact: 'Critical' | 'High' | 'Medium' | 'Low';
  };
}

export interface SmtpDomainPostureReport {
  domain: string;
  auditedAt: number;
  latencyMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: 'Low' | 'Moderate' | 'Elevated' | 'High';
  mxRecords: Array<{ exchange: string; priority: number }>;
  dkimFoundSelectors: Array<{ selector: string; host: string; keyType: string; keyLengthHint: string; raw: string }>;
  dkimProbedSelectors: string[];
  checks: DomainPostureCheck[];
  remediationActions: Array<{
    protocol: string;
    impact: 'Critical' | 'High' | 'Medium' | 'Low';
    title: string;
    recordType: string;
    host: string;
    recommendedValue: string;
  }>;
}

const DEFAULT_DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  's1',
  'mail',
  'dkim',
  'mimecast',
  'proofpoint',
];

export function normalizeAuditDomain(raw: string): { ok: boolean; domain: string; error?: string } {
  let cleaned = String(raw || '').trim().toLowerCase();
  if (!cleaned) return { ok: false, domain: '', error: 'Domain is required.' };
  // If user pasted an email address, take the domain part
  if (cleaned.includes('@')) {
    cleaned = cleaned.split('@').pop() || '';
  }
  cleaned = cleaned.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  if (!cleaned || cleaned.length > 253) {
    return { ok: false, domain: '', error: 'Enter a valid public domain name (e.g. example.com).' };
  }
  if (
    cleaned === 'localhost' ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) ||
    cleaned.includes(':')
  ) {
    return { ok: false, domain: '', error: 'Only public DNS domain names can be audited.' };
  }
  const domainRegex = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  if (!domainRegex.test(cleaned)) {
    return { ok: false, domain: '', error: 'Invalid domain format. Use a standard domain like company.com.' };
  }
  return { ok: true, domain: cleaned };
}

async function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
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

async function resolveTxtJoined(host: string): Promise<string[]> {
  const records = await withTimeout(dns.resolveTxt(host).catch(() => [] as string[][]), 3500, [] as string[][]);
  return records.map((chunks) => chunks.join('')).filter(Boolean);
}

function parseTagMap(record: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const part of record.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim().toLowerCase();
    const val = part.slice(idx + 1).trim();
    if (key) map[key] = val;
  }
  return map;
}

function gradeFromScore(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 72) return 'B';
  if (score >= 58) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export async function auditSmtpDomainPosture(
  rawDomain: string,
  customSelectors?: string[]
): Promise<SmtpDomainPostureReport> {
  const startedAt = Date.now();
  const norm = normalizeAuditDomain(rawDomain);
  if (!norm.ok) {
    throw new Error(norm.error || 'Invalid domain.');
  }
  const domain = norm.domain;

  const extraSelectors = Array.isArray(customSelectors)
    ? customSelectors
        .map((s) => String(s || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, ''))
        .filter(Boolean)
        .slice(0, 6)
    : [];
  const dkimProbedSelectors = Array.from(new Set([...extraSelectors, ...DEFAULT_DKIM_SELECTORS]));

  const [mxRaw, rootTxt, dmarcTxt, mtaStsTxt, tlsRptTxt, bimiTxt, dkimResults] = await Promise.all([
    withTimeout(dns.resolveMx(domain).catch(() => [] as Array<{ exchange: string; priority: number }>), 3500, []),
    resolveTxtJoined(domain),
    resolveTxtJoined(`_dmarc.${domain}`),
    resolveTxtJoined(`_mta-sts.${domain}`),
    resolveTxtJoined(`_smtp._tls.${domain}`),
    resolveTxtJoined(`default._bimi.${domain}`),
    Promise.all(
      dkimProbedSelectors.map(async (selector) => {
        const host = `${selector}._domainkey.${domain}`;
        const records = await resolveTxtJoined(host);
        const match = records.find((r) => /v=dkim1|p=/i.test(r));
        if (!match) return null;
        const tags = parseTagMap(match);
        const pub = tags.p || '';
        const keyHint = !pub
          ? 'Revoked / Empty Key'
          : pub.length >= 340
          ? '2048-bit+ RSA'
          : pub.length >= 160
          ? '1024-bit RSA'
          : 'Short / Ed25519';
        return {
          selector,
          host,
          keyType: (tags.k || 'rsa').toUpperCase(),
          keyLengthHint: keyHint,
          raw: match,
        };
      })
    ),
  ]);

  const mxRecords = [...mxRaw].sort((a, b) => a.priority - b.priority);
  const dkimFoundSelectors = dkimResults.filter((x): x is NonNullable<typeof x> => Boolean(x));

  const checks: DomainPostureCheck[] = [];

  // 1. MX Check (10 pts)
  if (mxRecords.length > 0) {
    checks.push({
      id: 'mx',
      protocol: 'MX Routing',
      status: 'pass',
      score: 10,
      maxScore: 10,
      recordHost: domain,
      rawRecord: mxRecords.map((m) => `${m.priority} ${m.exchange}`).join(' | '),
      summary: `${mxRecords.length} MX mail exchanger${mxRecords.length === 1 ? '' : 's'} published (primary: ${mxRecords[0].exchange}).`,
      details: {
        count: mxRecords.length,
        primaryExchange: mxRecords[0].exchange,
        exchanges: mxRecords.map((m) => `${m.priority} ${m.exchange}`),
      },
    });
  } else {
    checks.push({
      id: 'mx',
      protocol: 'MX Routing',
      status: 'warn',
      score: 4,
      maxScore: 10,
      recordHost: domain,
      rawRecord: null,
      summary: 'No MX records published. If this is a non-sending parked domain, enforce strict SPF (-all) and DMARC (p=reject).',
      details: { count: 0, primaryExchange: null },
    });
  }

  // 2. SPF Check (25 pts)
  const spfRecords = rootTxt.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (spfRecords.length === 0) {
    checks.push({
      id: 'spf',
      protocol: 'SPF (RFC 7208)',
      status: 'fail',
      score: 0,
      maxScore: 25,
      recordHost: domain,
      rawRecord: null,
      summary: 'No SPF TXT record found. External attackers can send unauthorized mail claiming your envelope domain.',
      details: { present: false, lookups: 0, qualifier: null },
      remediation: {
        title: 'Publish an authoritative SPF TXT record with hardfail (-all)',
        recordType: 'TXT',
        host: domain,
        recommendedValue: 'v=spf1 mx -all',
        impact: 'Critical',
      },
    });
  } else if (spfRecords.length > 1) {
    checks.push({
      id: 'spf',
      protocol: 'SPF (RFC 7208)',
      status: 'fail',
      score: 6,
      maxScore: 25,
      recordHost: domain,
      rawRecord: spfRecords.join('\n'),
      summary: `Multiple SPF records detected (${spfRecords.length}). RFC 7208 mandates a single SPF record or receivers return PermError.`,
      details: { present: true, duplicateCount: spfRecords.length },
      remediation: {
        title: 'Consolidate duplicate SPF records into one single TXT entry',
        recordType: 'TXT',
        host: domain,
        recommendedValue: spfRecords[0],
        impact: 'Critical',
      },
    });
  } else {
    const spf = spfRecords[0];
    const tokens = spf.split(/\s+/).filter(Boolean);
    const lookupTokens = tokens.filter((t) =>
      /^[+\-~?]?(include:|a($|:|\/)|mx($|:|\/)|ptr($|:)|exists:|redirect=)/i.test(t)
    );
    const lookupCount = lookupTokens.length;
    const allToken = tokens.find((t) => /^[+\-~?]?all$/i.test(t))?.toLowerCase() || 'missing';

    let score = 25;
    let status: CheckStatus = 'pass';
    let summary = `Valid SPF policy (${allToken}) with ${lookupCount}/10 DNS lookup mechanisms.`;
    let remediation: DomainPostureCheck['remediation'] | undefined;

    if (allToken === '+all' || allToken === 'all') {
      score = 4;
      status = 'fail';
      summary = 'SPF uses permissive +all, allowing any IP address on the Internet to send as your domain.';
      remediation = {
        title: 'Replace permissive +all with strict hardfail (-all)',
        recordType: 'TXT',
        host: domain,
        recommendedValue: spf.replace(/\+?all\b/i, '-all'),
        impact: 'Critical',
      };
    } else if (lookupCount > 10) {
      score = 10;
      status = 'fail';
      summary = `SPF exceeds the RFC 7208 10-DNS-lookup limit (${lookupCount} lookups detected), causing PermError.`;
      remediation = {
        title: 'Flatten nested SPF include mechanisms to stay within 10 DNS lookups',
        recordType: 'TXT',
        host: domain,
        recommendedValue: spf,
        impact: 'High',
      };
    } else if (allToken === '~all') {
      score = 21;
      status = 'pass';
      summary = `SPF softfail (~all) active with ${lookupCount}/10 DNS lookups. Consider tightening to -all once DMARC reports confirm clean sources.`;
    } else if (allToken === '?all' || allToken === 'missing') {
      score = 13;
      status = 'warn';
      summary = `SPF ends with ${allToken}, providing weak spoofing protection.`;
      remediation = {
        title: 'Enforce strict SPF policy termination (-all or ~all)',
        recordType: 'TXT',
        host: domain,
        recommendedValue: `${spf.replace(/[?~+]?all\b/i, '').trim()} -all`,
        impact: 'High',
      };
    }

    checks.push({
      id: 'spf',
      protocol: 'SPF (RFC 7208)',
      status,
      score,
      maxScore: 25,
      recordHost: domain,
      rawRecord: spf,
      summary,
      details: {
        present: true,
        allQualifier: allToken,
        dnsLookups: lookupCount,
        lookupLimitExceeded: lookupCount > 10,
      },
      remediation,
    });
  }

  // 3. DMARC Check (30 pts)
  const dmarcRecord = dmarcTxt.find((r) => /^v=dmarc1/i.test(r.trim())) || null;
  if (!dmarcRecord) {
    checks.push({
      id: 'dmarc',
      protocol: 'DMARC (RFC 7489)',
      status: 'fail',
      score: 0,
      maxScore: 30,
      recordHost: `_dmarc.${domain}`,
      rawRecord: null,
      summary: 'No DMARC record published. Receivers have no alignment or rejection policy for spoofed From headers.',
      details: { present: false, policy: null },
      remediation: {
        title: 'Publish a DMARC record with aggregate reporting (rua) and enforcement policy',
        recordType: 'TXT',
        host: `_dmarc.${domain}`,
        recommendedValue: `v=DMARC1; p=quarantine; sp=reject; adkim=r; aspf=r; pct=100; rua=mailto:dmarc-reports@${domain}`,
        impact: 'Critical',
      },
    });
  } else {
    const tags = parseTagMap(dmarcRecord);
    const p = (tags.p || 'none').toLowerCase();
    const sp = (tags.sp || p).toLowerCase();
    const pct = tags.pct ? Number(tags.pct) : 100;
    const rua = tags.rua || null;

    let score = 30;
    let status: CheckStatus = 'pass';
    let summary = `DMARC enforced with p=${p}, sp=${sp}, pct=${pct}%.`;
    let remediation: DomainPostureCheck['remediation'] | undefined;

    if (p === 'reject') {
      score = rua ? 30 : 27;
      status = 'pass';
      summary = `Strong DMARC enforcement (p=reject, sp=${sp}, pct=${pct}%)${rua ? ' with aggregate reporting enabled.' : ', but rua reporting URI is missing.'}`;
      if (!rua) {
        remediation = {
          title: 'Add a DMARC aggregate report URI (rua) for continuous visibility',
          recordType: 'TXT',
          host: `_dmarc.${domain}`,
          recommendedValue: `${dmarcRecord.replace(/;\s*$/, '')}; rua=mailto:dmarc-reports@${domain}`,
          impact: 'Low',
        };
      }
    } else if (p === 'quarantine') {
      score = rua ? 24 : 21;
      status = 'pass';
      summary = `DMARC quarantine active (p=quarantine, pct=${pct}%). Upgrade to p=reject after verifying authorized senders.`;
      remediation = {
        title: 'Promote DMARC policy from quarantine to p=reject for full anti-spoofing enforcement',
        recordType: 'TXT',
        host: `_dmarc.${domain}`,
        recommendedValue: dmarcRecord.replace(/p=quarantine/i, 'p=reject'),
        impact: 'Medium',
      };
    } else {
      score = 10;
      status = 'warn';
      summary = 'DMARC is in monitor-only mode (p=none) — spoofed emails are not blocked or quarantined.';
      remediation = {
        title: 'Transition DMARC from monitor-only (p=none) to p=quarantine or p=reject',
        recordType: 'TXT',
        host: `_dmarc.${domain}`,
        recommendedValue: dmarcRecord.replace(/p=none/i, 'p=quarantine'),
        impact: 'High',
      };
    }

    checks.push({
      id: 'dmarc',
      protocol: 'DMARC (RFC 7489)',
      status,
      score,
      maxScore: 30,
      recordHost: `_dmarc.${domain}`,
      rawRecord: dmarcRecord,
      summary,
      details: {
        present: true,
        policy: p,
        subdomainPolicy: sp,
        pct,
        adkim: tags.adkim || 'r',
        aspf: tags.aspf || 'r',
        rua: rua || 'Not configured',
      },
      remediation,
    });
  }

  // 4. DKIM Check (15 pts)
  if (dkimFoundSelectors.length > 0) {
    const validKeyCount = dkimFoundSelectors.filter((d) => !d.keyLengthHint.includes('Revoked')).length;
    checks.push({
      id: 'dkim',
      protocol: 'DKIM Signing',
      status: validKeyCount > 0 ? 'pass' : 'warn',
      score: validKeyCount > 0 ? 15 : 6,
      maxScore: 15,
      recordHost: dkimFoundSelectors[0].host,
      rawRecord: dkimFoundSelectors[0].raw,
      summary: `Discovered ${dkimFoundSelectors.length} DKIM selector${dkimFoundSelectors.length === 1 ? '' : 's'} (${dkimFoundSelectors.map((d) => d.selector).join(', ')}).`,
      details: {
        selectorsFound: dkimFoundSelectors.map((d) => `${d.selector} (${d.keyType} ${d.keyLengthHint})`),
        probedCount: dkimProbedSelectors.length,
      },
    });
  } else {
    checks.push({
      id: 'dkim',
      protocol: 'DKIM Signing',
      status: 'warn',
      score: 5,
      maxScore: 15,
      recordHost: `<selector>._domainkey.${domain}`,
      rawRecord: null,
      summary: `No DKIM public key found across ${dkimProbedSelectors.length} common selectors. Provide your custom DKIM selector above if non-standard.`,
      details: {
        selectorsFound: [],
        probedCount: dkimProbedSelectors.length,
      },
      remediation: {
        title: 'Publish a 2048-bit DKIM public key under your mail provider selector',
        recordType: 'TXT',
        host: `selector1._domainkey.${domain}`,
        recommendedValue: 'v=DKIM1; k=rsa; p=<YOUR_2048_BIT_PUBLIC_KEY>',
        impact: 'High',
      },
    });
  }

  // 5. MTA-STS Check (10 pts) + Live HTTPS Policy Fetch
  const mtaStsRecord = mtaStsTxt.find((r) => /^v=stsv1/i.test(r.trim())) || null;
  let mtaStsPolicyText: string | null = null;
  let mtaStsMode: string | null = null;
  let mtaStsMaxAge: string | null = null;

  if (mtaStsRecord) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const resp = await fetch(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, {
        method: 'GET',
        headers: { 'User-Agent': 'NetSec-Email-Posture-Auditor/1.0' },
        signal: controller.signal,
      });
      if (resp.ok) {
        const text = (await resp.text()).slice(0, 2000);
        if (/version:\s*stsv1/i.test(text)) {
          mtaStsPolicyText = text.trim();
          const modeMatch = text.match(/mode:\s*(\w+)/i);
          const ageMatch = text.match(/max_age:\s*(\d+)/i);
          mtaStsMode = modeMatch ? modeMatch[1].toLowerCase() : null;
          mtaStsMaxAge = ageMatch ? ageMatch[1] : null;
        }
      }
    } catch {
      // Policy endpoint unreachable or timed out
    } finally {
      clearTimeout(timer);
    }
  }

  if (mtaStsRecord && mtaStsMode === 'enforce') {
    checks.push({
      id: 'mta_sts',
      protocol: 'MTA-STS (RFC 8461)',
      status: 'pass',
      score: 10,
      maxScore: 10,
      recordHost: `_mta-sts.${domain}`,
      rawRecord: `${mtaStsRecord}${mtaStsPolicyText ? `\n---\n${mtaStsPolicyText}` : ''}`,
      summary: `MTA-STS enforced (mode: enforce, max_age: ${mtaStsMaxAge || 'set'}s). Protects inbound SMTP against TLS downgrade and MitM.`,
      details: { present: true, mode: mtaStsMode, maxAge: mtaStsMaxAge, policyReachable: true },
    });
  } else if (mtaStsRecord) {
    checks.push({
      id: 'mta_sts',
      protocol: 'MTA-STS (RFC 8461)',
      status: 'warn',
      score: 6,
      maxScore: 10,
      recordHost: `_mta-sts.${domain}`,
      rawRecord: `${mtaStsRecord}${mtaStsPolicyText ? `\n---\n${mtaStsPolicyText}` : ''}`,
      summary: mtaStsMode
        ? `MTA-STS TXT exists, but policy mode is "${mtaStsMode}" (not enforce).`
        : 'MTA-STS TXT record exists, but https://mta-sts policy file could not be verified.',
      details: { present: true, mode: mtaStsMode || 'unreachable', maxAge: mtaStsMaxAge, policyReachable: Boolean(mtaStsPolicyText) },
      remediation: {
        title: 'Publish valid HTTPS MTA-STS policy in enforce mode',
        recordType: 'HTTPS',
        host: `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
        recommendedValue: `version: STSv1\nmode: enforce\nmx: ${mxRecords[0]?.exchange || `mail.${domain}`}\nmax_age: 604800`,
        impact: 'Medium',
      },
    });
  } else {
    checks.push({
      id: 'mta_sts',
      protocol: 'MTA-STS (RFC 8461)',
      status: 'warn',
      score: 0,
      maxScore: 10,
      recordHost: `_mta-sts.${domain}`,
      rawRecord: null,
      summary: 'No MTA-STS policy published. Opportunistic STARTTLS connections remain vulnerable to downgrade attacks.',
      details: { present: false, mode: null, policyReachable: false },
      remediation: {
        title: 'Enable MTA-STS to mandate authenticated TLS for inbound mail',
        recordType: 'TXT',
        host: `_mta-sts.${domain}`,
        recommendedValue: `v=STSv1; id=${new Date().toISOString().slice(0, 10).replace(/-/g, '')}01`,
        impact: 'Medium',
      },
    });
  }

  // 6. TLS-RPT Check (5 pts)
  const tlsRptRecord = tlsRptTxt.find((r) => /^v=tlsrptv1/i.test(r.trim())) || null;
  if (tlsRptRecord) {
    const tags = parseTagMap(tlsRptRecord);
    checks.push({
      id: 'tls_rpt',
      protocol: 'SMTP TLS-RPT',
      status: 'pass',
      score: 5,
      maxScore: 5,
      recordHost: `_smtp._tls.${domain}`,
      rawRecord: tlsRptRecord,
      summary: `TLS reporting active (${tags.rua || 'configured'}). Receives failure telemetry for inbound TLS handshakes.`,
      details: { present: true, rua: tags.rua || null },
    });
  } else {
    checks.push({
      id: 'tls_rpt',
      protocol: 'SMTP TLS-RPT',
      status: 'info',
      score: 0,
      maxScore: 5,
      recordHost: `_smtp._tls.${domain}`,
      rawRecord: null,
      summary: 'No SMTP TLS-RPT record found. Add TLS-RPT alongside MTA-STS to receive TLS failure reports.',
      details: { present: false },
      remediation: {
        title: 'Add SMTP TLS-RPT record for TLS delivery failure visibility',
        recordType: 'TXT',
        host: `_smtp._tls.${domain}`,
        recommendedValue: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`,
        impact: 'Low',
      },
    });
  }

  // 7. BIMI Check (5 pts)
  const bimiRecord = bimiTxt.find((r) => /^v=bimi1/i.test(r.trim())) || null;
  if (bimiRecord) {
    const tags = parseTagMap(bimiRecord);
    checks.push({
      id: 'bimi',
      protocol: 'BIMI Brand Indicator',
      status: 'pass',
      score: 5,
      maxScore: 5,
      recordHost: `default._bimi.${domain}`,
      rawRecord: bimiRecord,
      summary: `BIMI published${tags.a ? ' with VMC certificate' : ' (SVG logo indicator only)'}. Helps recipients visually verify authentic mail.`,
      details: { present: true, logoUrl: tags.l || null, vmcUrl: tags.a || null },
    });
  } else {
    checks.push({
      id: 'bimi',
      protocol: 'BIMI Brand Indicator',
      status: 'info',
      score: 0,
      maxScore: 5,
      recordHost: `default._bimi.${domain}`,
      rawRecord: null,
      summary: 'No BIMI record found. Optional once DMARC is at p=quarantine or p=reject.',
      details: { present: false },
      remediation: {
        title: 'Publish BIMI TXT record once DMARC enforcement is active',
        recordType: 'TXT',
        host: `default._bimi.${domain}`,
        recommendedValue: `v=BIMI1; l=https://${domain}/brand/logo.svg; a=https://${domain}/brand/vmc.pem`,
        impact: 'Low',
      },
    });
  }

  const totalScore = Math.max(
    0,
    Math.min(
      100,
      checks.reduce((acc, c) => acc + c.score, 0)
    )
  );
  const grade = gradeFromScore(totalScore);
  const riskLevel: SmtpDomainPostureReport['riskLevel'] =
    totalScore >= 85 ? 'Low' : totalScore >= 70 ? 'Moderate' : totalScore >= 50 ? 'Elevated' : 'High';

  const impactOrder: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  const remediationActions = checks
    .filter((c) => Boolean(c.remediation))
    .map((c) => ({
      protocol: c.protocol,
      ...c.remediation!,
    }))
    .sort((a, b) => (impactOrder[a.impact] ?? 9) - (impactOrder[b.impact] ?? 9));

  return {
    domain,
    auditedAt: Date.now(),
    latencyMs: Math.max(1, Date.now() - startedAt),
    score: totalScore,
    grade,
    riskLevel,
    mxRecords,
    dkimFoundSelectors,
    dkimProbedSelectors,
    checks,
    remediationActions,
  };
}
