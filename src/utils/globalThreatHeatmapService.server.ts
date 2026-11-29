import geoip from 'geoip-lite';

export type ThreatVectorCategory =
  | 'all'
  | 'botnet_c2'
  | 'ssh_bruteforce'
  | 'http_exploit'
  | 'compromised_host'
  | 'malicious_scanner';

export type ThreatSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface ThreatFeedSourceStatus {
  id: string;
  name: string;
  category: Exclude<ThreatVectorCategory, 'all'>;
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
  topCategory: Exclude<ThreatVectorCategory, 'all'>;
  vectorCounts: Record<Exclude<ThreatVectorCategory, 'all'>, number>;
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
  category: Exclude<ThreatVectorCategory, 'all'>;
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
  category: Exclude<ThreatVectorCategory, 'all'>;
  vectorLabel: string;
  severity: ThreatSeverity;
  targetPort: number;
  sourceName: string;
  observedAt: string;
}

export interface GlobalThreatHeatmapPayload {
  fetchedAt: string;
  cached: boolean;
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
    category: Exclude<ThreatVectorCategory, 'all'>;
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
  category: Exclude<ThreatVectorCategory, 'all'>;
  vectorLabel: string;
  severity: ThreatSeverity;
  targetPort: number;
  sourceName: string;
  observedAt: string;
}

const VALID_CATEGORIES = new Set<ThreatVectorCategory>([
  'all',
  'botnet_c2',
  'ssh_bruteforce',
  'http_exploit',
  'compromised_host',
  'malicious_scanner',
]);

export function parseThreatVectorCategory(raw: unknown): ThreatVectorCategory {
  if (typeof raw === 'string' && VALID_CATEGORIES.has(raw as ThreatVectorCategory)) {
    return raw as ThreatVectorCategory;
  }
  return 'all';
}

const VECTOR_LABELS: Record<Exclude<ThreatVectorCategory, 'all'>, string> = {
  botnet_c2: 'Botnet C2 Infrastructure',
  ssh_bruteforce: 'SSH Brute-Force',
  http_exploit: 'Web / HTTP Exploit',
  compromised_host: 'Compromised Host',
  malicious_scanner: 'Malicious Scanner / IPS',
};

const SEVERITY_RANK: Record<ThreatSeverity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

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

async function fetchTextWithTimeout(url: string, timeoutMs = 6000): Promise<string> {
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
  const text = await res.text();
  // Guard against unexpectedly massive responses
  return text.length > 2_000_000 ? text.slice(0, 2_000_000) : text;
}

interface FeedFetchResult {
  status: ThreatFeedSourceStatus;
  entries: RawThreatEntry[];
}

async function fetchFeodoTrackerFeed(): Promise<FeedFetchResult> {
  const started = Date.now();
  const id = 'feodo_tracker';
  const name = 'Abuse.ch Feodo Tracker';
  const category: Exclude<ThreatVectorCategory, 'all'> = 'botnet_c2';

  try {
    const raw = await fetchTextWithTimeout(
      'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json',
      6000
    );
    const parsed = JSON.parse(raw);
    const list: any[] = Array.isArray(parsed) ? parsed : [];
    const entries: RawThreatEntry[] = [];

    for (const item of list.slice(0, 350)) {
      const ip = String(item?.ip_address || '').trim();
      if (!isPublicIpv4(ip)) continue;
      const port = Number(item?.port) || 443;
      const malware = String(item?.malware || 'Botnet C2').trim();
      entries.push({
        ip,
        category,
        vectorLabel: malware ? `${malware} C2` : VECTOR_LABELS[category],
        severity: 'Critical',
        targetPort: port > 0 && port <= 65535 ? port : 443,
        sourceName: name,
        observedAt: String(item?.last_online || new Date().toISOString()),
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

async function fetchPlainIpFeed(config: {
  id: string;
  name: string;
  url: string;
  category: Exclude<ThreatVectorCategory, 'all'>;
  severity: ThreatSeverity;
  targetPort: number;
  maxSample: number;
}): Promise<FeedFetchResult> {
  const started = Date.now();
  try {
    const raw = await fetchTextWithTimeout(config.url, 6000);
    const allIps = extractIpsFromPlainText(raw);
    const sampledIps = sampleEvenly(allIps, config.maxSample);
    const nowIso = new Date().toISOString();

    const entries: RawThreatEntry[] = sampledIps.map((ip) => ({
      ip,
      category: config.category,
      vectorLabel: VECTOR_LABELS[config.category],
      severity: config.severity,
      targetPort: config.targetPort,
      sourceName: config.name,
      observedAt: nowIso,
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
  filterCategory: ThreatVectorCategory
): GlobalThreatHeatmapPayload {
  const activeEntries =
    filterCategory === 'all'
      ? entries
      : entries.filter((entry) => entry.category === filterCategory);

  const countryMap = new Map<
    string,
    {
      countryCode: string;
      countryName: string;
      latSum: number;
      lonSum: number;
      attackCount: number;
      severity: ThreatSeverity;
      vectorCounts: Record<Exclude<ThreatVectorCategory, 'all'>, number>;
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
      categoryCounts: Record<Exclude<ThreatVectorCategory, 'all'>, number>;
      topVectorLabel: string;
      targetPort: number;
      sampleIp: string;
      sources: Set<string>;
    }
  >();

  const globalVectorCounts: Record<Exclude<ThreatVectorCategory, 'all'>, number> = {
    botnet_c2: 0,
    ssh_bruteforce: 0,
    http_exploit: 0,
    compromised_host: 0,
    malicious_scanner: 0,
  };

  const recentOrigins: ThreatOriginRecord[] = [];
  const seenRecentIps = new Set<string>();
  let geolocatedIndicators = 0;

  for (const entry of activeEntries) {
    const geo = geoip.lookup(entry.ip);
    if (!geo || !geo.country || !Array.isArray(geo.ll) || geo.ll.length < 2) {
      continue;
    }

    const lat = Number(geo.ll[0]);
    const lon = Number(geo.ll[1]);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;

    geolocatedIndicators += 1;
    globalVectorCounts[entry.category] += 1;

    const countryCode = geo.country.toUpperCase();
    const countryName = resolveCountryName(countryCode);
    const city = (geo.city || '').trim() || countryName;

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
        vectorCounts: {
          botnet_c2: 0,
          ssh_bruteforce: 0,
          http_exploit: 0,
          compromised_host: 0,
          malicious_scanner: 0,
        },
        sampleIps: new Set<string>(),
        sources: new Set<string>(),
      };
      countryMap.set(countryCode, cBucket);
    }

    cBucket.latSum += lat;
    cBucket.lonSum += lon;
    cBucket.attackCount += 1;
    cBucket.vectorCounts[entry.category] += 1;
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
        categoryCounts: {
          botnet_c2: 0,
          ssh_bruteforce: 0,
          http_exploit: 0,
          compromised_host: 0,
          malicious_scanner: 0,
        },
        topVectorLabel: entry.vectorLabel,
        targetPort: entry.targetPort,
        sampleIp: entry.ip,
        sources: new Set<string>(),
      };
      hotspotMap.set(hotspotKey, hBucket);
    }

    hBucket.latSum += lat;
    hBucket.lonSum += lon;
    hBucket.attackCount += 1;
    hBucket.categoryCounts[entry.category] += 1;
    if (SEVERITY_RANK[entry.severity] > SEVERITY_RANK[hBucket.severity]) {
      hBucket.severity = entry.severity;
      hBucket.topVectorLabel = entry.vectorLabel;
      hBucket.targetPort = entry.targetPort;
      hBucket.sampleIp = entry.ip;
    }
    hBucket.sources.add(entry.sourceName);

    // 3) Collect diverse live origin records prioritizing high severity
    if (!seenRecentIps.has(entry.ip) && recentOrigins.length < 30) {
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
        observedAt: entry.observedAt,
      });
    }
  }

  // Normalize country heat intensity (log-weighted 0-100 so mid-tier countries remain visually clear)
  const rawCountries = Array.from(countryMap.values()).sort(
    (a, b) => b.attackCount - a.attackCount
  );
  const maxCountryCount = Math.max(1, rawCountries[0]?.attackCount || 1);

  const countries: ThreatCountryMetric[] = rawCountries.map((c) => {
    const topCatEntry = (
      Object.entries(c.vectorCounts) as Array<[Exclude<ThreatVectorCategory, 'all'>, number]>
    ).sort((a, b) => b[1] - a[1])[0];
    const topCategory = topCatEntry ? topCatEntry[0] : 'malicious_scanner';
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
      topVector: VECTOR_LABELS[topCategory],
      topCategory,
      vectorCounts: c.vectorCounts,
      sampleIps: Array.from(c.sampleIps),
      sources: Array.from(c.sources),
    };
  });

  // Normalize spatial hotspots (top 85 densest regional clusters for crisp GPU-friendly SVG blur)
  const rawHotspots = Array.from(hotspotMap.values())
    .sort((a, b) => b.attackCount - a.attackCount)
    .slice(0, 85);
  const maxHotspotCount = Math.max(1, rawHotspots[0]?.attackCount || 1);

  const hotspots: ThreatHotspotPoint[] = rawHotspots.map((h) => {
    const topCatEntry = (
      Object.entries(h.categoryCounts) as Array<[Exclude<ThreatVectorCategory, 'all'>, number]>
    ).sort((a, b) => b[1] - a[1])[0];
    const topCat = topCatEntry ? topCatEntry[0] : 'malicious_scanner';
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
      topVector: h.topVectorLabel || VECTOR_LABELS[topCat],
      category: topCat,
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
    Object.entries(globalVectorCounts) as Array<[Exclude<ThreatVectorCategory, 'all'>, number]>
  )
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])[0];

  const primaryVector = primaryVectorEntry
    ? {
        category: primaryVectorEntry[0],
        label: VECTOR_LABELS[primaryVectorEntry[0]],
        count: primaryVectorEntry[1],
      }
    : null;

  // Sort recent origins so highest severity & diverse countries appear first
  recentOrigins.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const totalLiveIndicators = sources.reduce((acc, s) => acc + s.rawCount, 0);

  return {
    fetchedAt: fetchedAtIso,
    cached,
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
  category?: ThreatVectorCategory;
}): Promise<GlobalThreatHeatmapPayload> {
  const category = options?.category || 'all';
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
      category
    );
  }

  const results = await Promise.all([
    fetchFeodoTrackerFeed(),
    fetchPlainIpFeed({
      id: 'blocklist_ssh',
      name: 'Blocklist.de SSH',
      url: 'https://lists.blocklist.de/lists/ssh.txt',
      category: 'ssh_bruteforce',
      severity: 'High',
      targetPort: 22,
      maxSample: 450,
    }),
    fetchPlainIpFeed({
      id: 'blocklist_http',
      name: 'Blocklist.de Web/HTTP',
      url: 'https://lists.blocklist.de/lists/apache.txt',
      category: 'http_exploit',
      severity: 'High',
      targetPort: 443,
      maxSample: 450,
    }),
    fetchPlainIpFeed({
      id: 'emerging_threats',
      name: 'Emerging Threats Compromised',
      url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
      category: 'compromised_host',
      severity: 'Critical',
      targetPort: 445,
      maxSample: 450,
    }),
    fetchPlainIpFeed({
      id: 'cins_army',
      name: 'CINS Army IPS',
      url: 'https://cinsscore.com/list/ci-badguys.txt',
      category: 'malicious_scanner',
      severity: 'Medium',
      targetPort: 80,
      maxSample: 450,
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

  return aggregateHeatmapPayload(entries, sources, fetchedAtIso, false, category);
}
