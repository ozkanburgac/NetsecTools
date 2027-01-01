import dns from 'dns/promises';
import { performance } from 'perf_hooks';
import { normalizeAuditDomain } from './smtpPostureService.server.ts';
import { sanitizeSelector } from './smtpAuthRecordSimulator.server.ts';

// ============================================================================
// TYPES
// ============================================================================

export type PropagationRecordFocus = 'all' | 'spf' | 'dkim' | 'dmarc';
export type ResolverPropagationStatus = 'propagated' | 'mismatch' | 'missing' | 'error';

export interface PublicDnsResolverSpec {
  id: string;
  provider: 'Cloudflare' | 'Google' | 'Quad9' | 'OpenDNS' | 'AdGuard' | 'CleanBrowsing' | 'DNS.SB' | 'Verisign';
  label: string;
  ip: string;
  city: string;
  country: string;
  region: 'North America' | 'Europe' | 'Asia-Pacific';
  lat: number;
  lon: number;
  dohUrl?: string;
  dohMode?: 'json';
  major: boolean;
}

export interface SingleRecordProbeResult {
  host: string;
  found: boolean;
  record: string | null;
  allTxtCount: number;
  latencyMs: number;
  transport: 'udp53' | 'doh';
  matchesConsensus: boolean;
  matchesExpected: boolean | null;
  error?: string;
}

export interface ResolverPropagationResult {
  id: string;
  provider: PublicDnsResolverSpec['provider'];
  label: string;
  ip: string;
  city: string;
  country: string;
  region: PublicDnsResolverSpec['region'];
  lat: number;
  lon: number;
  major: boolean;
  status: ResolverPropagationStatus;
  avgLatencyMs: number;
  minLatencyMs: number;
  maxLatencyMs: number;
  transport: 'udp53' | 'doh' | 'mixed';
  spf: SingleRecordProbeResult;
  dkim: SingleRecordProbeResult;
  dmarc: SingleRecordProbeResult;
  discrepancies: string[];
}

export interface ProviderLatencySummary {
  provider: string;
  major: boolean;
  resolverCount: number;
  respondingCount: number;
  propagatedCount: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
}

export interface DnsPropagationMapReport {
  domain: string;
  dkimSelector: string;
  probedAt: string;
  totalDurationMs: number;
  compareAgainstStudio: boolean;
  consensus: {
    spf: string | null;
    dkim: string | null;
    dmarc: string | null;
    spfAgreementPct: number;
    dkimAgreementPct: number;
    dmarcAgreementPct: number;
  };
  stats: {
    totalResolvers: number;
    respondingResolvers: number;
    propagatedCount: number;
    mismatchCount: number;
    missingCount: number;
    errorCount: number;
    propagationPct: number;
    avgLatencyMs: number;
    minLatencyMs: number;
    p95LatencyMs: number;
    maxLatencyMs: number;
    fastestResolver: { id: string; label: string; provider: string; latencyMs: number } | null;
    slowestResolver: { id: string; label: string; provider: string; latencyMs: number } | null;
  };
  providerSummaries: ProviderLatencySummary[];
  resolvers: ResolverPropagationResult[];
}

// ============================================================================
// ALLOWLISTED GLOBAL PUBLIC DNS RESOLVER NETWORK
// ============================================================================

export const GLOBAL_DNS_RESOLVERS: PublicDnsResolverSpec[] = [
  {
    id: 'cloudflare-primary',
    provider: 'Cloudflare',
    label: 'Cloudflare Primary',
    ip: '1.1.1.1',
    city: 'San Francisco',
    country: 'United States',
    region: 'North America',
    lat: 37.7749,
    lon: -122.4194,
    dohUrl: 'https://cloudflare-dns.com/dns-query',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'cloudflare-secondary',
    provider: 'Cloudflare',
    label: 'Cloudflare Secondary',
    ip: '1.0.0.1',
    city: 'London',
    country: 'United Kingdom',
    region: 'Europe',
    lat: 51.5074,
    lon: -0.1278,
    dohUrl: 'https://1.0.0.1/dns-query',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'google-primary',
    provider: 'Google',
    label: 'Google Public DNS',
    ip: '8.8.8.8',
    city: 'Mountain View',
    country: 'United States',
    region: 'North America',
    lat: 37.3861,
    lon: -122.0839,
    dohUrl: 'https://dns.google/resolve',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'google-secondary',
    provider: 'Google',
    label: 'Google DNS EU',
    ip: '8.8.4.4',
    city: 'Frankfurt',
    country: 'Germany',
    region: 'Europe',
    lat: 50.1109,
    lon: 8.6821,
    dohUrl: 'https://dns.google/resolve',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'quad9-primary',
    provider: 'Quad9',
    label: 'Quad9 Secure',
    ip: '9.9.9.9',
    city: 'Zurich',
    country: 'Switzerland',
    region: 'Europe',
    lat: 47.3769,
    lon: 8.5417,
    dohUrl: 'https://dns.quad9.net:5053/dns-query',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'quad9-secondary',
    provider: 'Quad9',
    label: 'Quad9 Americas',
    ip: '149.112.112.112',
    city: 'Toronto',
    country: 'Canada',
    region: 'North America',
    lat: 43.6532,
    lon: -79.3832,
    dohUrl: 'https://dns.quad9.net:5053/dns-query',
    dohMode: 'json',
    major: true,
  },
  {
    id: 'opendns-primary',
    provider: 'OpenDNS',
    label: 'OpenDNS Home',
    ip: '208.67.222.222',
    city: 'San Jose',
    country: 'United States',
    region: 'North America',
    lat: 37.3382,
    lon: -121.8863,
    major: true,
  },
  {
    id: 'opendns-secondary',
    provider: 'OpenDNS',
    label: 'OpenDNS EU',
    ip: '208.67.220.220',
    city: 'Amsterdam',
    country: 'Netherlands',
    region: 'Europe',
    lat: 52.3676,
    lon: 4.9041,
    major: true,
  },
  {
    id: 'verisign-primary',
    provider: 'Verisign',
    label: 'Verisign Public DNS',
    ip: '64.6.64.6',
    city: 'Ashburn',
    country: 'United States',
    region: 'North America',
    lat: 39.0438,
    lon: -77.4874,
    major: false,
  },
  {
    id: 'adguard-primary',
    provider: 'AdGuard',
    label: 'AdGuard DNS',
    ip: '94.140.14.14',
    city: 'Paris',
    country: 'France',
    region: 'Europe',
    lat: 48.8566,
    lon: 2.3522,
    major: false,
  },
  {
    id: 'cleanbrowsing-apac',
    provider: 'CleanBrowsing',
    label: 'CleanBrowsing APAC',
    ip: '185.228.168.9',
    city: 'Singapore',
    country: 'Singapore',
    region: 'Asia-Pacific',
    lat: 1.3521,
    lon: 103.8198,
    major: false,
  },
  {
    id: 'dnssb-apac',
    provider: 'DNS.SB',
    label: 'DNS.SB Tokyo',
    ip: '185.222.222.222',
    city: 'Tokyo',
    country: 'Japan',
    region: 'Asia-Pacific',
    lat: 35.6762,
    lon: 139.6503,
    dohUrl: 'https://doh.dns.sb/dns-query',
    dohMode: 'json',
    major: false,
  },
];

// ============================================================================
// REAL MULTI-RESOLVER TXT PROBE (UDP/53 + DoH FALLBACK)
// ============================================================================

function normalizeTxtForComparison(raw: string | null | undefined): string {
  return String(raw || '')
    .trim()
    .replace(/\s+/g, ' ')
    .replace(/;\s+/g, '; ')
    .toLowerCase();
}

async function queryTxtViaDoh(
  dohUrl: string,
  host: string,
  timeoutMs: number
): Promise<{ ok: boolean; records: string[]; latencyMs: number; error?: string }> {
  const t0 = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const url = `${dohUrl}?name=${encodeURIComponent(host)}&type=TXT`;
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      signal: controller.signal,
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    if (!res.ok) {
      return { ok: false, records: [], latencyMs, error: `DoH HTTP ${res.status}` };
    }
    const json: any = await res.json();
    const answers = Array.isArray(json?.Answer) ? json.Answer : [];
    const records: string[] = answers
      .filter((a: any) => Number(a?.type) === 16 && typeof a?.data === 'string')
      .map((a: any) => {
        // Strip enclosing quotes from DoH TXT wire-presentation strings ("v=spf1 ..." "...")
        const raw = String(a.data).trim();
        const quotedChunks = raw.match(/"([^"\\]*(?:\\.[^"\\]*)*)"/g);
        if (quotedChunks && quotedChunks.length > 0) {
          return quotedChunks.map((c) => c.slice(1, -1).replace(/\\"/g, '"')).join('');
        }
        return raw.replace(/^"|"$/g, '');
      })
      .filter(Boolean);
    return { ok: true, records, latencyMs };
  } catch (err: any) {
    return {
      ok: false,
      records: [],
      latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      error: err?.name === 'AbortError' ? 'DoH timeout' : err?.message || 'DoH query failed',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryTxtOnResolver(
  spec: PublicDnsResolverSpec,
  host: string,
  matcher: (txt: string) => boolean,
  timeoutMs = 2600
): Promise<SingleRecordProbeResult> {
  const resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
  resolver.setServers([spec.ip]);

  const t0 = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const rawRows = await Promise.race([
      resolver.resolveTxt(host),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS_TIMEOUT')), timeoutMs);
      }),
    ]);
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    const joined = rawRows.map((chunks) => chunks.join('')).filter(Boolean);
    const matched = joined.find(matcher) || null;
    return {
      host,
      found: Boolean(matched),
      record: matched,
      allTxtCount: joined.length,
      latencyMs,
      transport: 'udp53',
      matchesConsensus: true,
      matchesExpected: null,
    };
  } catch (err: any) {
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    const code = String(err?.code || err?.message || '');
    // NXDOMAIN / NODATA are authoritative negative answers — no error!
    if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'ESERVFAIL') {
      return {
        host,
        found: false,
        record: null,
        allTxtCount: 0,
        latencyMs,
        transport: 'udp53',
        matchesConsensus: true,
        matchesExpected: null,
        ...(code === 'ESERVFAIL' ? { error: 'SERVFAIL' } : {}),
      };
    }

    // If UDP/53 timed out or was blocked, try DoH fallback when available for this provider
    if (spec.dohUrl) {
      const doh = await queryTxtViaDoh(spec.dohUrl, host, timeoutMs);
      if (doh.ok) {
        const matched = doh.records.find(matcher) || null;
        return {
          host,
          found: Boolean(matched),
          record: matched,
          allTxtCount: doh.records.length,
          latencyMs: doh.latencyMs,
          transport: 'doh',
          matchesConsensus: true,
          matchesExpected: null,
        };
      }
    }

    return {
      host,
      found: false,
      record: null,
      allTxtCount: 0,
      latencyMs,
      transport: 'udp53',
      matchesConsensus: false,
      matchesExpected: null,
      error: code === 'DNS_TIMEOUT' || code === 'ETIMEOUT' ? 'Query timeout' : code || 'Lookup error',
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function findConsensusRecord(records: Array<string | null>): { consensus: string | null; agreementPct: number } {
  const counts = new Map<string, { raw: string; count: number }>();
  let totalValid = 0;

  for (const r of records) {
    if (!r) continue;
    totalValid += 1;
    const norm = normalizeTxtForComparison(r);
    const existing = counts.get(norm);
    if (existing) existing.count += 1;
    else counts.set(norm, { raw: r, count: 1 });
  }

  if (totalValid === 0) {
    return { consensus: null, agreementPct: 0 };
  }

  let winner: { raw: string; count: number } | null = null;
  for (const entry of counts.values()) {
    if (!winner || entry.count > winner.count) winner = entry;
  }

  const totalSlots = Math.max(1, records.length);
  return {
    consensus: winner?.raw || null,
    agreementPct: winner ? Math.round((winner.count / totalSlots) * 100) : 0,
  };
}

// ============================================================================
// MAIN PROPAGATION PROBE ENTRYPOINT
// ============================================================================

export async function probeGlobalDnsPropagation(options: {
  domain: string;
  dkimSelector?: string;
  compareAgainstStudio?: boolean;
  expectedSpf?: string;
  expectedDkim?: string;
  expectedDmarc?: string;
}): Promise<DnsPropagationMapReport> {
  const tStart = performance.now();
  const norm = normalizeAuditDomain(options.domain);
  if (!norm.ok) {
    throw new Error(norm.error || 'Enter a valid public domain (e.g. google.com, cloudflare.com) to probe DNS propagation.');
  }

  const domain = norm.domain;
  const selector = sanitizeSelector(options.dkimSelector || 'google');
  const compareAgainstStudio = Boolean(options.compareAgainstStudio);
  const expSpf = compareAgainstStudio ? String(options.expectedSpf || '').trim() : '';
  const expDkim = compareAgainstStudio ? String(options.expectedDkim || '').trim() : '';
  const expDmarc = compareAgainstStudio ? String(options.expectedDmarc || '').trim() : '';

  const spfHost = domain;
  const dkimHost = `${selector}._domainkey.${domain}`;
  const dmarcHost = `_dmarc.${domain}`;

  // Probe all 12 global public DNS resolvers concurrently
  const rawResults = await Promise.all(
    GLOBAL_DNS_RESOLVERS.map(async (spec) => {
      const [spf, dkim, dmarc] = await Promise.all([
        queryTxtOnResolver(spec, spfHost, (t) => /^v=spf1\b/i.test(t.trim())),
        queryTxtOnResolver(spec, dkimHost, (t) => /v=dkim1|p=/i.test(t)),
        queryTxtOnResolver(spec, dmarcHost, (t) => /^v=dmarc1\b/i.test(t.trim())),
      ]);
      return { spec, spf, dkim, dmarc };
    })
  );

  // Compute majority consensus across all responding resolvers
  const respondingOnly = rawResults.filter((r) => !r.spf.error || !r.dmarc.error || !r.dkim.error);
  const spfCons = findConsensusRecord(respondingOnly.map((r) => r.spf.record));
  const dkimCons = findConsensusRecord(respondingOnly.map((r) => r.dkim.record));
  const dmarcCons = findConsensusRecord(respondingOnly.map((r) => r.dmarc.record));

  const resolvers: ResolverPropagationResult[] = rawResults.map(({ spec, spf, dkim, dmarc }) => {
    const discrepancies: string[] = [];

    const checkMatch = (
      label: string,
      probe: SingleRecordProbeResult,
      consensusVal: string | null,
      expectedVal: string
    ) => {
      if (consensusVal) {
        probe.matchesConsensus =
          Boolean(probe.record) && normalizeTxtForComparison(probe.record) === normalizeTxtForComparison(consensusVal);
        if (!probe.matchesConsensus && !probe.error) {
          discrepancies.push(`${label} differs from global consensus`);
        }
      } else {
        probe.matchesConsensus = !probe.record;
      }

      if (compareAgainstStudio && expectedVal) {
        probe.matchesExpected =
          Boolean(probe.record) && normalizeTxtForComparison(probe.record) === normalizeTxtForComparison(expectedVal);
        if (!probe.matchesExpected && !probe.error) {
          discrepancies.push(`${label} does not yet match Studio draft`);
        }
      }
    };

    checkMatch('SPF', spf, spfCons.consensus, expSpf);
    checkMatch('DKIM', dkim, dkimCons.consensus, expDkim);
    checkMatch('DMARC', dmarc, dmarcCons.consensus, expDmarc);

    const allErrored = Boolean(spf.error && dkim.error && dmarc.error);
    const anyFound = spf.found || dkim.found || dmarc.found;
    const latencies = [spf.latencyMs, dkim.latencyMs, dmarc.latencyMs];
    const avgLatencyMs = Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length);
    const minLatencyMs = Math.min(...latencies);
    const maxLatencyMs = Math.max(...latencies);

    const transports = new Set([spf.transport, dkim.transport, dmarc.transport]);
    const transport: ResolverPropagationResult['transport'] =
      transports.size > 1 ? 'mixed' : spf.transport;

    let status: ResolverPropagationStatus = 'propagated';
    if (allErrored) {
      status = 'error';
    } else if (!anyFound) {
      status = 'missing';
    } else if (discrepancies.length > 0) {
      status = 'mismatch';
    } else {
      status = 'propagated';
    }

    return {
      id: spec.id,
      provider: spec.provider,
      label: spec.label,
      ip: spec.ip,
      city: spec.city,
      country: spec.country,
      region: spec.region,
      lat: spec.lat,
      lon: spec.lon,
      major: spec.major,
      status,
      avgLatencyMs,
      minLatencyMs,
      maxLatencyMs,
      transport,
      spf,
      dkim,
      dmarc,
      discrepancies,
    };
  });

  // Aggregate latency & propagation statistics
  const responding = resolvers.filter((r) => r.status !== 'error');
  const sortedLatencies = responding.map((r) => r.avgLatencyMs).sort((a, b) => a - b);
  const avgLatencyMs =
    sortedLatencies.length > 0
      ? Math.round(sortedLatencies.reduce((a, b) => a + b, 0) / sortedLatencies.length)
      : 0;
  const minLatencyMs = sortedLatencies[0] ?? 0;
  const maxLatencyMs = sortedLatencies[sortedLatencies.length - 1] ?? 0;
  const p95Idx = Math.max(0, Math.min(sortedLatencies.length - 1, Math.ceil(sortedLatencies.length * 0.95) - 1));
  const p95LatencyMs = sortedLatencies[p95Idx] ?? 0;

  const propagatedCount = resolvers.filter((r) => r.status === 'propagated').length;
  const mismatchCount = resolvers.filter((r) => r.status === 'mismatch').length;
  const missingCount = resolvers.filter((r) => r.status === 'missing').length;
  const errorCount = resolvers.filter((r) => r.status === 'error').length;
  const propagationPct = Math.round((propagatedCount / Math.max(1, resolvers.length)) * 100);

  const sortedBySpeed = [...responding].sort((a, b) => a.avgLatencyMs - b.avgLatencyMs);
  const fastest = sortedBySpeed[0] || null;
  const slowest = sortedBySpeed[sortedBySpeed.length - 1] || null;

  // Per-provider summary (Cloudflare, Google, Quad9, OpenDNS first)
  const providerOrder = ['Cloudflare', 'Google', 'Quad9', 'OpenDNS', 'Verisign', 'AdGuard', 'CleanBrowsing', 'DNS.SB'];
  const providerSummaries: ProviderLatencySummary[] = providerOrder.map((prov) => {
    const items = resolvers.filter((r) => r.provider === prov);
    const okItems = items.filter((r) => r.status !== 'error');
    const lats = okItems.map((r) => r.avgLatencyMs);
    return {
      provider: prov,
      major: Boolean(items[0]?.major),
      resolverCount: items.length,
      respondingCount: okItems.length,
      propagatedCount: items.filter((r) => r.status === 'propagated').length,
      avgLatencyMs: lats.length > 0 ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : null,
      minLatencyMs: lats.length > 0 ? Math.min(...lats) : null,
      maxLatencyMs: lats.length > 0 ? Math.max(...lats) : null,
    };
  });

  return {
    domain,
    dkimSelector: selector,
    probedAt: new Date().toISOString(),
    totalDurationMs: Math.max(1, Math.round(performance.now() - tStart)),
    compareAgainstStudio,
    consensus: {
      spf: spfCons.consensus,
      dkim: dkimCons.consensus,
      dmarc: dmarcCons.consensus,
      spfAgreementPct: spfCons.agreementPct,
      dkimAgreementPct: dkimCons.agreementPct,
      dmarcAgreementPct: dmarcCons.agreementPct,
    },
    stats: {
      totalResolvers: resolvers.length,
      respondingResolvers: responding.length,
      propagatedCount,
      mismatchCount,
      missingCount,
      errorCount,
      propagationPct,
      avgLatencyMs,
      minLatencyMs,
      p95LatencyMs,
      maxLatencyMs,
      fastestResolver: fastest
        ? { id: fastest.id, label: fastest.label, provider: fastest.provider, latencyMs: fastest.avgLatencyMs }
        : null,
      slowestResolver: slowest
        ? { id: slowest.id, label: slowest.label, provider: slowest.provider, latencyMs: slowest.avgLatencyMs }
        : null,
    },
    providerSummaries,
    resolvers,
  };
}
