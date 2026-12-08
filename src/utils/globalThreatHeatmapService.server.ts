import dns from 'dns/promises';
import geoip from 'geoip-lite';

export type ThreatCategoryId =
  | 'malware'
  | 'phishing'
  | 'botnet'
  | 'brute_force'
  | 'web_exploit'
  | 'scanner';

export const ALL_THREAT_CATEGORIES: ThreatCategoryId[] = [
  'malware',
  'phishing',
  'botnet',
  'brute_force',
  'web_exploit',
  'scanner',
];

export type ThreatSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface ThreatFeedSourceStatus {
  id: string;
  name: string;
  category: ThreatCategoryId;
  status: 'ok' | 'error';
  rawCount: number;
  sampledCount: number;
  elapsedMs: number;
}

export interface ThreatCountryMetric {
  countryCode: string;
  countryName: string;
  lat: number;
  lon: number;
  attackCount: number;
  heatIntensity: number; // 0-100 normalized heat score
  severity: ThreatSeverity;
  topVector: string;
  topCategory: ThreatCategoryId;
  categoryCounts: Record<ThreatCategoryId, number>;
  threatDescription: string;
  latestObservedAt: string;
  firstObservedAt: string;
  sampleIps: string[];
  sources: string[];
}

export interface ThreatHotspotPoint {
  id: string;
  countryCode: string;
  countryName: string;
  city: string;
  lat: number;
  lon: number;
  attackCount: number;
  heatIntensity: number; // 0-100
  severity: ThreatSeverity;
  topVector: string;
  category: ThreatCategoryId;
  categoryCounts: Record<ThreatCategoryId, number>;
  threatDescription: string;
  latestObservedAt: string;
  firstObservedAt: string;
  targetPort: number;
  sampleIp: string;
  sources: string[];
}

export interface ThreatOriginRecord {
  ip: string;
  countryCode: string;
  countryName: string;
  city: string;
  lat: number;
  lon: number;
  category: ThreatCategoryId;
  vectorLabel: string;
  severity: ThreatSeverity;
  targetPort: number;
  sourceName: string;
  observedAt: string;
}

export interface GlobalThreatHeatmapPayload {
  fetchedAt: string;
  cached: boolean;
  activeCategories: ThreatCategoryId[];
  categoryCounts: Record<ThreatCategoryId, number>;
  totalLiveIndicators: number;
  geolocatedIndicators: number;
  affectedCountriesCount: number;
  topOriginCountry: {
    countryCode: string;
    countryName: string;
    attackCount: number;
    sharePct: number;
  } | null;
  primaryVector: {
    category: ThreatCategoryId;
    label: string;
    count: number;
  } | null;
  sources: ThreatFeedSourceStatus[];
  countries: ThreatCountryMetric[];
  hotspots: ThreatHotspotPoint[];
  recentOrigins: ThreatOriginRecord[];
}

interface RawThreatEntry {
  ip: string;
  category: ThreatCategoryId;
  vectorLabel: string;
  severity: ThreatSeverity;
  targetPort: number;
  sourceName: string;
  observedAt: string;
}

const VALID_CATEGORY_SET = new Set<ThreatCategoryId>(ALL_THREAT_CATEGORIES);

const LEGACY_CATEGORY_MAP: Record<string, ThreatCategoryId> = {
  botnet_c2: 'botnet',
  ssh_bruteforce: 'brute_force',
  http_exploit: 'web_exploit',
  compromised_host: 'malware',
  malicious_scanner: 'scanner',
};

export function parseThreatCategoriesParam(
  categoriesRaw: unknown,
  legacyCategoryRaw?: unknown
): ThreatCategoryId[] {
  if (typeof categoriesRaw === 'string') {
    const trimmed = categoriesRaw.trim().toLowerCase();
    if (trimmed === 'none') return [];
    if (trimmed === 'all' || trimmed === '') return [...ALL_THREAT_CATEGORIES];

    const parsed = trimmed
      .split(',')
      .slice(0, 12)
      .map((tok) => tok.trim())
      .map((tok) => (LEGACY_CATEGORY_MAP[tok] || tok) as ThreatCategoryId)
      .filter((tok): tok is ThreatCategoryId => VALID_CATEGORY_SET.has(tok));

    const unique = Array.from(new Set(parsed));
    return unique.length > 0 ? unique : [...ALL_THREAT_CATEGORIES];
  }

  if (typeof legacyCategoryRaw === 'string') {
    const lower = legacyCategoryRaw.trim().toLowerCase();
    if (lower === 'all' || lower === '') return [...ALL_THREAT_CATEGORIES];
    const mapped = (LEGACY_CATEGORY_MAP[lower] || lower) as ThreatCategoryId;
    if (VALID_CATEGORY_SET.has(mapped)) return [mapped];
  }

  return [...ALL_THREAT_CATEGORIES];
}

export const CATEGORY_LABELS: Record<ThreatCategoryId, string> = {
  malware: 'Malware',
  phishing: 'Phishing',
  botnet: 'Botnet',
  brute_force: 'Brute-Force',
  web_exploit: 'Web Exploit',
  scanner: 'Scanners',
};

const CATEGORY_THREAT_SUMMARIES: Record<ThreatCategoryId, string> = {
  malware:
    'Compromised hosts and malware distribution infrastructure flagged for active payload delivery and command callbacks',
  phishing:
    'Active phishing infrastructure and mail abuse relays hosting credential-harvesting links or spoofed campaigns',
  botnet:
    'Automated botnet command-and-control or infected swarm nodes coordinating volumetric probes and lateral infections',
  brute_force:
    'Automated SSH credential-stuffing and brute-force sources executing repeated remote authentication attempts',
  web_exploit:
    'Web application exploit origins probing HTTP/HTTPS services for injection, path traversal, and RCE vulnerabilities',
  scanner:
    'High-frequency network reconnaissance scanners sweeping public IP space for exposed services and open ports',
};

function normalizeTimestampIso(raw: unknown, fallbackIso: string): string {
  if (typeof raw !== 'string') return fallbackIso;
  const trimmed = raw.trim();
  if (!trimmed) return fallbackIso;
  // Normalize "YYYY-MM-DD HH:MM:SS" (used by Abuse.ch Feodo Tracker) to UTC ISO-8601
  const normalized = /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const parsedMs = Date.parse(normalized);
  if (!Number.isFinite(parsedMs)) return fallbackIso;
  return new Date(parsedMs).toISOString();
}

function buildThreatDescription(params: {
  category: ThreatCategoryId;
  categoryCounts: Record<ThreatCategoryId, number>;
  targetPort?: number;
  attackCount: number;
  locationName: string;
}): string {
  const base = CATEGORY_THREAT_SUMMARIES[params.category];
  const secondary = (Object.entries(params.categoryCounts) as Array<[ThreatCategoryId, number]>)
    .filter(([cat, count]) => cat !== params.category && count > 0)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 2)
    .map(([cat]) => CATEGORY_LABELS[cat]);

  const portClause =
    params.targetPort && params.targetPort > 0 ? ` targeting TCP/${params.targetPort}` : '';
  const secondaryClause =
    secondary.length > 0 ? ` Also correlates with ${secondary.join(' & ')} activity.` : '';

  return `${base}${portClause}.${secondaryClause}`;
}

const SEVERITY_RANK: Record<ThreatSeverity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

function createEmptyCategoryCounts(): Record<ThreatCategoryId, number> {
  return {
    malware: 0,
    phishing: 0,
    botnet: 0,
    brute_force: 0,
    web_exploit: 0,
    scanner: 0,
  };
}

const regionNames =
  typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function'
    ? new Intl.DisplayNames(['en'], { type: 'region' })
    : null;

function resolveCountryName(code: string): string {
  const upper = code.trim().toUpperCase();
  if (!upper || upper.length !== 2) return upper || 'Unknown';
  try {
    return regionNames?.of(upper) || upper;
  } catch {
    return upper;
  }
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a >= 224) return false;
  return true;
}

function isValidPublicHostname(host: string): boolean {
  if (!host || host.length > 253 || !host.includes('.')) return false;
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(host);
}

function sampleEvenly<T>(items: T[], maxCount: number): T[] {
  if (items.length <= maxCount) return items;
  const step = items.length / maxCount;
  const sampled: T[] = [];
  for (let i = 0; i < maxCount; i++) {
    sampled.push(items[Math.floor(i * step)]);
  }
  return sampled;
}

function extractIpsFromPlainText(text: string): string[] {
  const lines = text.split(/\r?\n/);
  const unique = new Set<string>();
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const match = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (match && isPublicIpv4(match[1])) {
      unique.add(match[1]);
    }
  }
  return Array.from(unique);
}

async function fetchTextWithMeta(
  url: string,
  timeoutMs = 6000
): Promise<{ text: string; lastModifiedIso: string | null }> {
  const res = await fetch(url, {
    method: 'GET',
    headers: {
      'User-Agent': 'NetSec-GlobalThreatHeatmap/1.0',
      Accept: 'text/plain, application/json, */*',
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  const lastModHeader = res.headers.get('last-modified');
  let lastModifiedIso: string | null = null;
  if (lastModHeader) {
    const parsedMs = Date.parse(lastModHeader);
    if (Number.isFinite(parsedMs)) {
      lastModifiedIso = new Date(parsedMs).toISOString();
    }
  }
  const text = await res.text();
  return {
    text: text.length > 2_000_000 ? text.slice(0, 2_000_000) : text,
    lastModifiedIso,
  };
}

async function resolveHostWithTimeout(hostname: string, timeoutMs = 1500): Promise<string | null> {
  try {
    const ips = await Promise.race([
      dns.resolve4(hostname),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
    ]);
    const valid = ips.find((ip) => isPublicIpv4(ip));
    return valid || null;
  } catch {
    return null;
  }
}

interface FeedFetchResult {
  status: ThreatFeedSourceStatus;
  entries: RawThreatEntry[];
}

async function fetchFeodoTrackerFeed(): Promise<FeedFetchResult> {
  const started = Date.now();
  const id = 'feodo_tracker';
  const name = 'Abuse.ch Feodo Tracker';
  const category: ThreatCategoryId = 'botnet';

  try {
    const { text: raw, lastModifiedIso } = await fetchTextWithMeta(
      'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json',
      6000
    );
    const parsed = JSON.parse(raw);
    const list: any[] = Array.isArray(parsed) ? parsed : [];
    const entries: RawThreatEntry[] = [];
    const fallbackIso = lastModifiedIso || new Date().toISOString();

    for (const item of list.slice(0, 350)) {
      const ip = String(item?.ip_address || '').trim();
      if (!isPublicIpv4(ip)) continue;
      const port = Number(item?.port) || 443;
      const malware = String(item?.malware || 'Botnet C2').trim();
      entries.push({
        ip,
        category,
        vectorLabel: malware ? `${malware} Botnet C2` : 'Botnet C2',
        severity: 'Critical',
        targetPort: port > 0 && port <= 65535 ? port : 443,
        sourceName: name,
        observedAt: normalizeTimestampIso(item?.last_online, fallbackIso),
      });
    }

    return {
      status: {
        id,
        name,
        category,
        status: 'ok',
        rawCount: list.length,
        sampledCount: entries.length,
        elapsedMs: Date.now() - started,
      },
      entries,
    };
  } catch {
    return {
      status: {
        id,
        name,
        category,
        status: 'error',
        rawCount: 0,
        sampledCount: 0,
        elapsedMs: Date.now() - started,
      },
      entries: [],
    };
  }
}

async function fetchOpenPhishFeed(): Promise<FeedFetchResult> {
  const started = Date.now();
  const id = 'openphish_live';
  const name = 'OpenPhish Live URLs';
  const category: ThreatCategoryId = 'phishing';

  try {
    const { text: raw, lastModifiedIso } = await fetchTextWithMeta(
      'https://openphish.com/feed.txt',
      6000
    );
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith('http://') || l.startsWith('https://'));

    const hostSet = new Set<string>();
    const directIps = new Set<string>();

    for (const urlStr of lines) {
      try {
        const parsed = new URL(urlStr);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
        const host = parsed.hostname.toLowerCase();
        if (isPublicIpv4(host)) {
          directIps.add(host);
        } else if (isValidPublicHostname(host)) {
          hostSet.add(host);
        }
      } catch {
        // skip malformed URLs
      }
    }

    const sampledHosts = sampleEvenly(Array.from(hostSet), 40);
    const resolvedIps = await Promise.all(
      sampledHosts.map((host) => resolveHostWithTimeout(host, 1500))
    );

    const uniqueIps = new Set<string>(directIps);
    for (const ip of resolvedIps) {
      if (ip && isPublicIpv4(ip)) {
        uniqueIps.add(ip);
      }
    }

    const observedIso = lastModifiedIso || new Date().toISOString();
    const entries: RawThreatEntry[] = Array.from(uniqueIps).map((ip) => ({
      ip,
      category,
      vectorLabel: 'Active Phishing Infrastructure',
      severity: 'High',
      targetPort: 443,
      sourceName: name,
      observedAt: observedIso,
    }));

    return {
      status: {
        id,
        name,
        category,
        status: 'ok',
        rawCount: lines.length,
        sampledCount: entries.length,
        elapsedMs: Date.now() - started,
      },
      entries,
    };
  } catch {
    return {
      status: {
        id,
        name,
        category,
        status: 'error',
        rawCount: 0,
        sampledCount: 0,
        elapsedMs: Date.now() - started,
      },
      entries: [],
    };
  }
}

async function fetchPlainIpFeed(config: {
  id: string;
  name: string;
  url: string;
  category: ThreatCategoryId;
  vectorLabel: string;
  severity: ThreatSeverity;
  targetPort: number;
  maxSample: number;
}): Promise<FeedFetchResult> {
  const started = Date.now();
  try {
    const { text: raw, lastModifiedIso } = await fetchTextWithMeta(config.url, 6000);
    const allIps = extractIpsFromPlainText(raw);
    const sampledIps = sampleEvenly(allIps, config.maxSample);
    const observedIso = lastModifiedIso || new Date().toISOString();

    const entries: RawThreatEntry[] = sampledIps.map((ip) => ({
      ip,
      category: config.category,
      vectorLabel: config.vectorLabel,
      severity: config.severity,
      targetPort: config.targetPort,
      sourceName: config.name,
      observedAt: observedIso,
    }));

    return {
      status: {
        id: config.id,
        name: config.name,
        category: config.category,
        status: 'ok',
        rawCount: allIps.length,
        sampledCount: entries.length,
        elapsedMs: Date.now() - started,
      },
      entries,
    };
  } catch {
    return {
      status: {
        id: config.id,
        name: config.name,
        category: config.category,
        status: 'error',
        rawCount: 0,
        sampledCount: 0,
        elapsedMs: Date.now() - started,
      },
      entries: [],
    };
  }
}

interface CacheEntry {
  fetchedAtMs: number;
  fetchedAtIso: string;
  entries: RawThreatEntry[];
  sources: ThreatFeedSourceStatus[];
}

const CACHE_TTL_MS = 90_000;
const REFRESH_COOLDOWN_MS = 8_000;
let heatmapCache: CacheEntry | null = null;

function aggregateHeatmapPayload(
  entries: RawThreatEntry[],
  sources: ThreatFeedSourceStatus[],
  fetchedAtIso: string,
  cached: boolean,
  activeCategories: ThreatCategoryId[]
): GlobalThreatHeatmapPayload {
  const activeSet = new Set<ThreatCategoryId>(activeCategories);

  // Compute global geolocated counts per category (for toggle badge counts regardless of filter)
  const fullCategoryCounts = createEmptyCategoryCounts();
  const geoCache = new Map<string, ReturnType<typeof geoip.lookup>>();
  const lookupGeo = (ip: string) => {
    if (geoCache.has(ip)) return geoCache.get(ip) ?? null;
    const res = geoip.lookup(ip);
    geoCache.set(ip, res);
    return res;
  };

  for (const entry of entries) {
    const geo = lookupGeo(entry.ip);
    if (geo && geo.country && Array.isArray(geo.ll) && geo.ll.length >= 2) {
      fullCategoryCounts[entry.category] += 1;
    }
  }

  const activeEntries = entries.filter((entry) => activeSet.has(entry.category));

  const countryMap = new Map<
    string,
    {
      countryCode: string;
      countryName: string;
      latSum: number;
      lonSum: number;
      attackCount: number;
      severity: ThreatSeverity;
      categoryCounts: Record<ThreatCategoryId, number>;
      latestObservedMs: number;
      latestObservedAt: string;
      firstObservedMs: number;
      firstObservedAt: string;
      sampleIps: Set<string>;
      sources: Set<string>;
    }
  >();

  const hotspotMap = new Map<
    string,
    {
      id: string;
      countryCode: string;
      countryName: string;
      city: string;
      latSum: number;
      lonSum: number;
      attackCount: number;
      severity: ThreatSeverity;
      categoryCounts: Record<ThreatCategoryId, number>;
      topVectorLabel: string;
      targetPort: number;
      latestObservedMs: number;
      latestObservedAt: string;
      firstObservedMs: number;
      firstObservedAt: string;
      sampleIp: string;
      sources: Set<string>;
    }
  >();

  const filteredCategoryCounts = createEmptyCategoryCounts();
  const recentOrigins: ThreatOriginRecord[] = [];
  const seenRecentIps = new Set<string>();
  let geolocatedIndicators = 0;

  for (const entry of activeEntries) {
    const geo = lookupGeo(entry.ip);
    if (!geo || !geo.country || !Array.isArray(geo.ll) || geo.ll.length < 2) {
      continue;
    }

    const lat = Number(geo.ll[0]);
    const lon = Number(geo.ll[1]);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;

    geolocatedIndicators += 1;
    filteredCategoryCounts[entry.category] += 1;

    const countryCode = geo.country.toUpperCase();
    const countryName = resolveCountryName(countryCode);
    const city = (geo.city || '').trim() || countryName;
    const entryObservedIso = normalizeTimestampIso(entry.observedAt, fetchedAtIso);
    const entryObservedMs = Date.parse(entryObservedIso) || Date.now();

    // 1) Aggregate Country Choropleth & Stats
    let cBucket = countryMap.get(countryCode);
    if (!cBucket) {
      cBucket = {
        countryCode,
        countryName,
        latSum: 0,
        lonSum: 0,
        attackCount: 0,
        severity: entry.severity,
        categoryCounts: createEmptyCategoryCounts(),
        latestObservedMs: entryObservedMs,
        latestObservedAt: entryObservedIso,
        firstObservedMs: entryObservedMs,
        firstObservedAt: entryObservedIso,
        sampleIps: new Set<string>(),
        sources: new Set<string>(),
      };
      countryMap.set(countryCode, cBucket);
    }

    cBucket.latSum += lat;
    cBucket.lonSum += lon;
    cBucket.attackCount += 1;
    cBucket.categoryCounts[entry.category] += 1;
    if (entryObservedMs > cBucket.latestObservedMs) {
      cBucket.latestObservedMs = entryObservedMs;
      cBucket.latestObservedAt = entryObservedIso;
    }
    if (entryObservedMs < cBucket.firstObservedMs) {
      cBucket.firstObservedMs = entryObservedMs;
      cBucket.firstObservedAt = entryObservedIso;
    }
    if (SEVERITY_RANK[entry.severity] > SEVERITY_RANK[cBucket.severity]) {
      cBucket.severity = entry.severity;
    }
    if (cBucket.sampleIps.size < 6) {
      cBucket.sampleIps.add(entry.ip);
    }
    cBucket.sources.add(entry.sourceName);

    // 2) Aggregate Spatial Thermal Hotspot Grid (~2 deg cell per country/city)
    const gridLat = Math.round(lat / 2) * 2;
    const gridLon = Math.round(lon / 2) * 2;
    const hotspotKey = `${countryCode}:${gridLat}:${gridLon}`;
    let hBucket = hotspotMap.get(hotspotKey);
    if (!hBucket) {
      hBucket = {
        id: hotspotKey,
        countryCode,
        countryName,
        city,
        latSum: 0,
        lonSum: 0,
        attackCount: 0,
        severity: entry.severity,
        categoryCounts: createEmptyCategoryCounts(),
        topVectorLabel: entry.vectorLabel,
        targetPort: entry.targetPort,
        latestObservedMs: entryObservedMs,
        latestObservedAt: entryObservedIso,
        firstObservedMs: entryObservedMs,
        firstObservedAt: entryObservedIso,
        sampleIp: entry.ip,
        sources: new Set<string>(),
      };
      hotspotMap.set(hotspotKey, hBucket);
    }

    hBucket.latSum += lat;
    hBucket.lonSum += lon;
    hBucket.attackCount += 1;
    hBucket.categoryCounts[entry.category] += 1;
    if (entryObservedMs > hBucket.latestObservedMs) {
      hBucket.latestObservedMs = entryObservedMs;
      hBucket.latestObservedAt = entryObservedIso;
    }
    if (entryObservedMs < hBucket.firstObservedMs) {
      hBucket.firstObservedMs = entryObservedMs;
      hBucket.firstObservedAt = entryObservedIso;
    }
    if (SEVERITY_RANK[entry.severity] > SEVERITY_RANK[hBucket.severity]) {
      hBucket.severity = entry.severity;
      hBucket.topVectorLabel = entry.vectorLabel;
      hBucket.targetPort = entry.targetPort;
      hBucket.sampleIp = entry.ip;
    }
    hBucket.sources.add(entry.sourceName);

    // 3) Collect diverse live origin records across active categories
    if (!seenRecentIps.has(entry.ip) && recentOrigins.length < 40) {
      seenRecentIps.add(entry.ip);
      recentOrigins.push({
        ip: entry.ip,
        countryCode,
        countryName,
        city,
        lat,
        lon,
        category: entry.category,
        vectorLabel: entry.vectorLabel,
        severity: entry.severity,
        targetPort: entry.targetPort,
        sourceName: entry.sourceName,
        observedAt: entryObservedIso,
      });
    }
  }

  const rawCountries = Array.from(countryMap.values()).sort(
    (a, b) => b.attackCount - a.attackCount
  );
  const maxCountryCount = Math.max(1, rawCountries[0]?.attackCount || 1);

  const countries: ThreatCountryMetric[] = rawCountries.map((c) => {
    const topCatEntry = (
      Object.entries(c.categoryCounts) as Array<[ThreatCategoryId, number]>
    ).sort((a, b) => b[1] - a[1])[0];
    const topCategory = topCatEntry ? topCatEntry[0] : 'malware';
    const heatIntensity = Math.min(
      100,
      Math.max(12, Math.round((Math.log1p(c.attackCount) / Math.log1p(maxCountryCount)) * 100))
    );

    return {
      countryCode: c.countryCode,
      countryName: c.countryName,
      lat: Number((c.latSum / c.attackCount).toFixed(3)),
      lon: Number((c.lonSum / c.attackCount).toFixed(3)),
      attackCount: c.attackCount,
      heatIntensity,
      severity: c.severity,
      topVector: CATEGORY_LABELS[topCategory],
      topCategory,
      categoryCounts: c.categoryCounts,
      threatDescription: buildThreatDescription({
        category: topCategory,
        categoryCounts: c.categoryCounts,
        attackCount: c.attackCount,
        locationName: c.countryName,
      }),
      latestObservedAt: c.latestObservedAt,
      firstObservedAt: c.firstObservedAt,
      sampleIps: Array.from(c.sampleIps),
      sources: Array.from(c.sources),
    };
  });

  const rawHotspots = Array.from(hotspotMap.values())
    .sort((a, b) => b.attackCount - a.attackCount)
    .slice(0, 85);
  const maxHotspotCount = Math.max(1, rawHotspots[0]?.attackCount || 1);

  const hotspots: ThreatHotspotPoint[] = rawHotspots.map((h) => {
    const topCatEntry = (
      Object.entries(h.categoryCounts) as Array<[ThreatCategoryId, number]>
    ).sort((a, b) => b[1] - a[1])[0];
    const topCat = topCatEntry ? topCatEntry[0] : 'malware';
    const heatIntensity = Math.min(
      100,
      Math.max(15, Math.round((Math.log1p(h.attackCount) / Math.log1p(maxHotspotCount)) * 100))
    );

    return {
      id: h.id,
      countryCode: h.countryCode,
      countryName: h.countryName,
      city: h.city,
      lat: Number((h.latSum / h.attackCount).toFixed(3)),
      lon: Number((h.lonSum / h.attackCount).toFixed(3)),
      attackCount: h.attackCount,
      heatIntensity,
      severity: h.severity,
      topVector: h.topVectorLabel || CATEGORY_LABELS[topCat],
      category: topCat,
      categoryCounts: h.categoryCounts,
      threatDescription: buildThreatDescription({
        category: topCat,
        categoryCounts: h.categoryCounts,
        targetPort: h.targetPort,
        attackCount: h.attackCount,
        locationName: h.city !== h.countryName ? `${h.city}, ${h.countryName}` : h.countryName,
      }),
      latestObservedAt: h.latestObservedAt,
      firstObservedAt: h.firstObservedAt,
      targetPort: h.targetPort,
      sampleIp: h.sampleIp,
      sources: Array.from(h.sources),
    };
  });

  const topCountry = countries[0]
    ? {
        countryCode: countries[0].countryCode,
        countryName: countries[0].countryName,
        attackCount: countries[0].attackCount,
        sharePct:
          geolocatedIndicators > 0
            ? Number(((countries[0].attackCount / geolocatedIndicators) * 100).toFixed(1))
            : 0,
      }
    : null;

  const primaryVectorEntry = (
    Object.entries(filteredCategoryCounts) as Array<[ThreatCategoryId, number]>
  )
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])[0];

  const primaryVector = primaryVectorEntry
    ? {
        category: primaryVectorEntry[0],
        label: CATEGORY_LABELS[primaryVectorEntry[0]],
        count: primaryVectorEntry[1],
      }
    : null;

  recentOrigins.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const totalLiveIndicators = sources
    .filter((s) => activeSet.has(s.category))
    .reduce((acc, s) => acc + s.rawCount, 0);

  return {
    fetchedAt: fetchedAtIso,
    cached,
    activeCategories,
    categoryCounts: fullCategoryCounts,
    totalLiveIndicators,
    geolocatedIndicators,
    affectedCountriesCount: countries.length,
    topOriginCountry: topCountry,
    primaryVector,
    sources,
    countries,
    hotspots,
    recentOrigins: recentOrigins.slice(0, 24),
  };
}

export async function fetchGlobalThreatHeatmap(options?: {
  refresh?: boolean;
  categories?: ThreatCategoryId[];
}): Promise<GlobalThreatHeatmapPayload> {
  const activeCategories =
    options?.categories !== undefined ? options.categories : [...ALL_THREAT_CATEGORIES];
  const now = Date.now();

  const cacheValid =
    heatmapCache !== null &&
    now - heatmapCache.fetchedAtMs < CACHE_TTL_MS &&
    (!options?.refresh || now - heatmapCache.fetchedAtMs < REFRESH_COOLDOWN_MS);

  if (cacheValid && heatmapCache) {
    return aggregateHeatmapPayload(
      heatmapCache.entries,
      heatmapCache.sources,
      heatmapCache.fetchedAtIso,
      true,
      activeCategories
    );
  }

  const results = await Promise.all([
    // Malware feeds
    fetchPlainIpFeed({
      id: 'emerging_threats',
      name: 'Emerging Threats Malware',
      url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
      category: 'malware',
      vectorLabel: 'Malware / Compromised Host',
      severity: 'Critical',
      targetPort: 445,
      maxSample: 300,
    }),
    fetchPlainIpFeed({
      id: 'ipsum_malware',
      name: 'IPsum L3 Threat IOCs',
      url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt',
      category: 'malware',
      vectorLabel: 'Malware Distribution / IOC',
      severity: 'Critical',
      targetPort: 443,
      maxSample: 300,
    }),
    // Phishing feeds
    fetchOpenPhishFeed(),
    fetchPlainIpFeed({
      id: 'blocklist_mail_phish',
      name: 'Blocklist.de Mail / Phishing',
      url: 'https://lists.blocklist.de/lists/mail.txt',
      category: 'phishing',
      vectorLabel: 'Phishing / Mail Abuse Origin',
      severity: 'High',
      targetPort: 25,
      maxSample: 340,
    }),
    // Botnet feeds
    fetchFeodoTrackerFeed(),
    fetchPlainIpFeed({
      id: 'blocklist_bots',
      name: 'Blocklist.de Botnet Nodes',
      url: 'https://lists.blocklist.de/lists/bots.txt',
      category: 'botnet',
      vectorLabel: 'Automated Botnet Activity',
      severity: 'Critical',
      targetPort: 443,
      maxSample: 360,
    }),
    // Brute-Force feed
    fetchPlainIpFeed({
      id: 'blocklist_ssh',
      name: 'Blocklist.de SSH Brute-Force',
      url: 'https://lists.blocklist.de/lists/ssh.txt',
      category: 'brute_force',
      vectorLabel: 'SSH Credential Brute-Force',
      severity: 'High',
      targetPort: 22,
      maxSample: 380,
    }),
    // Web Exploit feed
    fetchPlainIpFeed({
      id: 'blocklist_http',
      name: 'Blocklist.de Web Exploit',
      url: 'https://lists.blocklist.de/lists/apache.txt',
      category: 'web_exploit',
      vectorLabel: 'Web / HTTP Exploit Probe',
      severity: 'High',
      targetPort: 443,
      maxSample: 380,
    }),
    // Scanners feed
    fetchPlainIpFeed({
      id: 'cins_army',
      name: 'CINS Army IPS Scanners',
      url: 'https://cinsscore.com/list/ci-badguys.txt',
      category: 'scanner',
      vectorLabel: 'Malicious Network Scanner',
      severity: 'Medium',
      targetPort: 80,
      maxSample: 380,
    }),
  ]);

  const entries: RawThreatEntry[] = [];
  const sources: ThreatFeedSourceStatus[] = [];

  for (const res of results) {
    sources.push(res.status);
    entries.push(...res.entries);
  }

  const fetchedAtIso = new Date().toISOString();
  if (entries.length > 0) {
    heatmapCache = {
      fetchedAtMs: now,
      fetchedAtIso,
      entries,
      sources,
    };
  }

  return aggregateHeatmapPayload(entries, sources, fetchedAtIso, false, activeCategories);
}
