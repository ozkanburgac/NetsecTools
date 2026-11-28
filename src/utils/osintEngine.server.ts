import dns from 'dns/promises';
import net from 'net';
import tls from 'tls';
import axios from 'axios';
import crypto from 'crypto';
import { detectOsintType } from './osintService.server';
import type {
  CustomOsintSource,
  DarkWebFinding,
  DarkWebSearchResponse,
  DarkWebSourceId,
  DarkWebSourceStatus,
  GraphEntityType,
  MultiSourceFinding,
  MultiSourceResearchResponse,
  OsintGraphEdge,
  OsintGraphEntity,
  OsintTransformResponse,
  OsintType,
  PlatformConnectorInfo,
  OnionSearchEngineId,
  OnionSearchEngineStatus,
  OnionSearchResponse,
  OnionSearchResultItem,
} from '../types/osint';

const USER_AGENT = 'NetSec-OSINT-Workbench/3.0 (+https://localhost/osint-research)';
const MAX_RESPONSE_BYTES = 1_500_000;

// In-memory Tor exit node list cache (TTL 1 hour)
let torExitCache: { fetchedAt: number; ips: Set<string> } | null = null;

// ---------------------------------------------------------------------------
// Strict SSRF Protection for User-Supplied URLs & Outbound Research Requests
// ---------------------------------------------------------------------------
function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const norm = ip.toLowerCase();
  if (norm === '::' || norm === '::1') return true;
  if (norm.startsWith('fc') || norm.startsWith('fd')) return true; // unique local fc00::/7
  if (norm.startsWith('fe8') || norm.startsWith('fe9') || norm.startsWith('fea') || norm.startsWith('feb')) {
    return true; // link-local fe80::/10
  }
  if (norm.startsWith('ff')) return true; // multicast
  const mappedMatch = norm.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedMatch) {
    return isPrivateOrReservedIpv4(mappedMatch[1]);
  }
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) return isPrivateOrReservedIpv4(ip);
  if (net.isIPv6(ip)) return isPrivateOrReservedIpv6(ip);
  return true;
}

export async function validateSafeOutboundUrl(rawUrl: string): Promise<URL> {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error('URL must be a non-empty string under 2048 characters.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid URL format. Include http:// or https://.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are permitted.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials are not allowed.');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.onion')
  ) {
    throw new Error(`Outbound fetch blocked for restricted hostname: ${host}`);
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error('Outbound fetch to private, loopback, or metadata IP addresses is blocked.');
    }
    return parsed;
  }

  try {
    const resolved = await dns.lookup(host, { all: true });
    if (!resolved || resolved.length === 0) {
      throw new Error(`Could not resolve hostname: ${host}`);
    }
    for (const addr of resolved) {
      if (isPrivateOrReservedIp(addr.address)) {
        throw new Error(`Hostname ${host} resolves to a restricted internal IP address.`);
      }
    }
  } catch (err: any) {
    if (err?.message?.includes('restricted') || err?.message?.includes('Could not resolve')) {
      throw err;
    }
    throw new Error(`DNS resolution failed for ${host}.`);
  }

  return parsed;
}

function makeEntityId(type: GraphEntityType, value: string): string {
  const norm = `${type}:${value.trim().toLowerCase()}`;
  return `ent-${crypto.createHash('sha1').update(norm).digest('hex').slice(0, 12)}`;
}

function makeEdgeId(source: string, target: string, label: string): string {
  return `edge-${crypto.createHash('sha1').update(`${source}|${target}|${label}`).digest('hex').slice(0, 12)}`;
}

function createEntity(
  type: GraphEntityType,
  value: string,
  source: string,
  options?: {
    label?: string;
    riskLevel?: OsintGraphEntity['riskLevel'];
    properties?: Record<string, string | number | boolean | string[]>;
  }
): OsintGraphEntity {
  const cleanValue = value.trim();
  return {
    id: makeEntityId(type, cleanValue),
    type,
    label: options?.label || cleanValue,
    value: cleanValue,
    source,
    riskLevel: options?.riskLevel || 'Clean',
    properties: options?.properties,
    discoveredAt: new Date().toISOString(),
  };
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function extractByDotPath(obj: any, path?: string): any {
  if (!path || !path.trim()) return obj;
  const segments = path.trim().split('.').filter(Boolean);
  let cursor = obj;
  for (const seg of segments) {
    if (cursor == null) return undefined;
    cursor = cursor[seg];
  }
  return cursor;
}

// ---------------------------------------------------------------------------
// Built-in Platform Connectors Status (Never Exposes Secret Values)
// ---------------------------------------------------------------------------
export function getPlatformConnectorsStatus(): PlatformConnectorInfo[] {
  const hasVt = Boolean(process.env.VT_API_KEY && !process.env.VT_API_KEY.startsWith('YOUR_'));
  const hasShodan = Boolean(process.env.SHODAN_API_KEY && !process.env.SHODAN_API_KEY.startsWith('YOUR_'));
  const hasOtx = Boolean(process.env.OTX_API_KEY && !process.env.OTX_API_KEY.startsWith('YOUR_'));
  const hasAbuseCh = Boolean(process.env.ABUSECH_AUTH_KEY && !process.env.ABUSECH_AUTH_KEY.startsWith('YOUR_'));

  return [
    {
      id: 'dns_tls',
      name: 'Live DNS & TLS Inspector',
      category: 'Infrastructure',
      description: 'Resolves A, AAAA, MX, NS, TXT (SPF/DMARC) records and inspects active X.509 certificates.',
      supportedTypes: ['domain', 'url', 'ip', 'email'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'shodan_internetdb',
      name: 'Shodan InternetDB & Host API',
      category: 'Infrastructure',
      description: 'Queries open ports, CPEs, hostnames, and known CVEs for IP infrastructure.',
      supportedTypes: ['ip', 'domain'],
      mode: hasShodan ? 'server_key_configured' : 'public_api',
      envVarName: 'SHODAN_API_KEY',
      defaultEnabled: true,
    },
    {
      id: 'crtsh',
      name: 'crt.sh Certificate Transparency',
      category: 'Certificates',
      description: 'Enumerates historical TLS certificates, SANs, and subdomains from CT logs.',
      supportedTypes: ['domain', 'url'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'rdap',
      name: 'RDAP Global Registry (WHOIS)',
      category: 'Infrastructure',
      description: 'Retrieves authoritative registrar, registrant org, CIDR allocation, and abuse contacts.',
      supportedTypes: ['domain', 'ip', 'asn'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'wayback',
      name: 'Wayback Machine CDX Archive',
      category: 'Web Archive',
      description: 'Discovers historical snapshots, legacy endpoints, and archived URLs.',
      supportedTypes: ['domain', 'url'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'github_api',
      name: 'GitHub Public Intelligence API',
      category: 'Identity',
      description: 'Maps developer profiles, organizations, public repositories, and code references.',
      supportedTypes: ['username', 'domain', 'email'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'abusech',
      name: 'Abuse.ch (URLhaus & ThreatFox)',
      category: 'Threat Intel',
      description: 'Correlates domains, IPs, URLs, and file hashes against active malware and C2 feeds.',
      supportedTypes: ['ip', 'domain', 'url', 'hash'],
      mode: hasAbuseCh ? 'server_key_configured' : 'public_api',
      envVarName: 'ABUSECH_AUTH_KEY',
      defaultEnabled: true,
    },
    {
      id: 'otx',
      name: 'AlienVault OTX Threat Pulses',
      category: 'Threat Intel',
      description: 'Queries open threat exchange indicators, passive pulses, and adversary tags.',
      supportedTypes: ['ip', 'domain', 'hash'],
      mode: hasOtx ? 'server_key_configured' : 'public_api',
      envVarName: 'OTX_API_KEY',
      defaultEnabled: true,
    },
    {
      id: 'xposedornot',
      name: 'XposedOrNot Breach Intelligence',
      category: 'Dark Web',
      description: 'Checks email addresses against publicly cataloged credential breach compilations.',
      supportedTypes: ['email'],
      mode: 'public_api',
      defaultEnabled: true,
    },
    {
      id: 'virustotal',
      name: 'VirusTotal Intelligence v3',
      category: 'Threat Intel',
      description: 'Multi-engine reputation and malware telemetry (uses server VT_API_KEY when set).',
      supportedTypes: ['ip', 'domain', 'url', 'hash'],
      mode: hasVt ? 'server_key_configured' : 'pivot_only',
      envVarName: 'VT_API_KEY',
      defaultEnabled: true,
    },
  ];
}

// ---------------------------------------------------------------------------
// Custom Site URL & Public REST API Query Executor (SSRF-Guarded)
// ---------------------------------------------------------------------------
export async function executeCustomSourceQuery(
  source: CustomOsintSource,
  query: string
): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const cleanQuery = query.trim();
  const encodedQuery = encodeURIComponent(cleanQuery);

  let targetUrl = source.url.trim();
  if (targetUrl.includes('{query}')) {
    targetUrl = targetUrl.replace(/\{query\}/g, encodedQuery);
  } else if (targetUrl.includes('%s')) {
    targetUrl = targetUrl.replace(/%s/g, encodedQuery);
  }

  if (source.kind === 'pivot_template') {
    let safeHref: string | undefined;
    try {
      const u = new URL(targetUrl);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        safeHref = u.toString();
      }
    } catch {}
    return {
      finding: {
        sourceId: source.id,
        sourceName: source.name,
        category: source.category || 'Custom Source',
        status: 'pivot_only',
        elapsedMs: Date.now() - started,
        summary: `Prepared direct research URL for "${cleanQuery}".`,
        riskContribution: 0,
        recordsCount: 1,
        items: [
          {
            title: `Open ${source.name} search`,
            subtitle: safeHref || targetUrl,
            url: safeHref,
            severity: 'info',
          },
        ],
        pivotUrl: safeHref,
      },
      entities: [],
    };
  }

  try {
    let currentUrl = await validateSafeOutboundUrl(targetUrl);
    let res: any = null;
    for (let hop = 0; hop < 3; hop++) {
      res = await axios.get(currentUrl.toString(), {
        timeout: 7500,
        maxRedirects: 0,
        maxContentLength: MAX_RESPONSE_BYTES,
        validateStatus: () => true,
        responseType: 'text',
        headers: {
          'User-Agent': USER_AGENT,
          Accept: source.kind === 'rest_api' ? 'application/json, text/plain;q=0.9, */*;q=0.8' : 'text/html, application/json;q=0.9, */*;q=0.8',
        },
      });
      if (res.status >= 300 && res.status < 400 && res.headers?.location) {
        const nextUrlRaw = new URL(String(res.headers.location), currentUrl.toString()).toString();
        currentUrl = await validateSafeOutboundUrl(nextUrlRaw);
        continue;
      }
      break;
    }
    const validatedUrl = currentUrl;

    const elapsedMs = Date.now() - started;
    const rawBody = typeof res.data === 'string' ? res.data : JSON.stringify(res.data ?? '');
    const contentType = String(res.headers['content-type'] || '').toLowerCase();

    if (res.status >= 400) {
      return {
        finding: {
          sourceId: source.id,
          sourceName: source.name,
          category: source.category || 'Custom Source',
          status: 'error',
          elapsedMs,
          summary: `Endpoint responded with HTTP ${res.status}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: validatedUrl.toString(),
          error: `HTTP ${res.status}`,
        },
        entities: [],
      };
    }

    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];

    const tryJson =
      source.responseType === 'json' ||
      contentType.includes('application/json') ||
      contentType.includes('+json') ||
      (source.responseType === 'auto' && (rawBody.trim().startsWith('{') || rawBody.trim().startsWith('[')));

    if (tryJson) {
      try {
        const parsedJson = JSON.parse(rawBody);
        const extracted = extractByDotPath(parsedJson, source.jsonResultPath);
        if (Array.isArray(extracted)) {
          extracted.slice(0, 12).forEach((entry, idx) => {
            if (typeof entry === 'string' || typeof entry === 'number') {
              const val = String(entry);
              items.push({ title: val, subtitle: `${source.name} item #${idx + 1}`, severity: 'info' });
            } else if (entry && typeof entry === 'object') {
              const title = String(
                entry.title || entry.name || entry.hostname || entry.domain || entry.ip || entry.url || entry.id || `Record #${idx + 1}`
              ).slice(0, 140);
              const detail = Object.entries(entry)
                .slice(0, 4)
                .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v).slice(0, 50) : String(v).slice(0, 60)}`)
                .join(' · ');
              items.push({ title, detail, severity: 'info' });
            }
          });
        } else if (extracted && typeof extracted === 'object') {
          Object.entries(extracted)
            .slice(0, 12)
            .forEach(([k, v]) => {
              const valStr = typeof v === 'object' ? JSON.stringify(v).slice(0, 140) : String(v).slice(0, 140);
              items.push({ title: k, detail: valStr, severity: 'info' });
            });
        } else if (extracted !== undefined) {
          items.push({ title: String(extracted).slice(0, 200), severity: 'info' });
        }

        // Extract IPs, domains, emails, and onion indicators from JSON text
        const jsonText: string = rawBody.slice(0, 60_000);
        const emailMatches: string[] = Array.from(new Set<string>(jsonText.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [])).slice(0, 4);
        emailMatches.forEach((em) => entities.push(createEntity('email', em, source.name)));
        const onionMatches: string[] = Array.from(new Set<string>(jsonText.match(/\b[a-z2-7]{56}\.onion\b/gi) || [])).slice(0, 4);
        onionMatches.forEach((on) => entities.push(createEntity('onion', on.toLowerCase(), source.name, { riskLevel: 'Medium' })));

        return {
          finding: {
            sourceId: source.id,
            sourceName: source.name,
            category: source.category || 'Custom API',
            status: items.length > 0 ? 'ok' : 'no_match',
            elapsedMs,
            summary: `HTTP ${res.status} JSON response with ${items.length} structured field${items.length === 1 ? '' : 's'}.`,
            riskContribution: 0,
            recordsCount: items.length,
            items,
            pivotUrl: validatedUrl.toString(),
          },
          entities,
        };
      } catch {
        // Fall through to HTML/text parsing
      }
    }

    // HTML or plain text extraction
    const titleMatch = rawBody.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const pageTitle = titleMatch ? stripHtmlTags(titleMatch[1]).slice(0, 140) : validatedUrl.hostname;
    const metaDescMatch = rawBody.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i);
    const metaDesc = metaDescMatch ? metaDescMatch[1].trim().slice(0, 220) : '';

    const textSample = stripHtmlTags(rawBody.slice(0, 120_000));
    const lowerQuery = cleanQuery.toLowerCase();
    const queryIdx = lowerQuery.length >= 2 ? textSample.toLowerCase().indexOf(lowerQuery) : -1;
    const matchSnippet =
      queryIdx >= 0
        ? `...${textSample.slice(Math.max(0, queryIdx - 70), Math.min(textSample.length, queryIdx + 140))}...`
        : metaDesc || textSample.slice(0, 180);

    // Extract emails, external domains, and onion references
    const emails: string[] = Array.from(new Set<string>(rawBody.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []))
      .filter((e) => !/\.(png|jpg|jpeg|gif|svg|css|js|webp)$/i.test(e))
      .slice(0, 6);
    const hrefMatches: string[] = Array.from(rawBody.matchAll(/href=["'](https?:\/\/[^"'#\s>]+)["']/gi)).map((m) => String(m[1]));
    const uniqueLinks: string[] = Array.from(new Set<string>(hrefMatches)).slice(0, 8);
    const externalDomains: string[] = Array.from(
      new Set<string>(
        uniqueLinks
          .map((l) => {
            try {
              return new URL(l).hostname.toLowerCase();
            } catch {
              return '';
            }
          })
          .filter((h) => h && h !== validatedUrl.hostname.toLowerCase())
      )
    ).slice(0, 6);
    const onions: string[] = Array.from(new Set<string>(rawBody.match(/\b[a-z2-7]{56}\.onion\b/gi) || [])).slice(0, 4);

    items.push({
      title: pageTitle || validatedUrl.toString(),
      subtitle: `HTTP ${res.status} · ${res.headers['server'] || validatedUrl.hostname}${queryIdx >= 0 ? ` · Query matched` : ''}`,
      detail: matchSnippet,
      url: validatedUrl.toString(),
      entityType: 'url',
      entityValue: validatedUrl.toString(),
      severity: 'info',
    });

    emails.forEach((em) => {
      items.push({
        title: em,
        subtitle: 'Extracted Email Entity',
        entityType: 'email',
        entityValue: em,
        severity: 'low',
      });
      entities.push(createEntity('email', em, source.name));
    });

    externalDomains.forEach((dom) => {
      items.push({
        title: dom,
        subtitle: 'Linked External Domain',
        entityType: 'domain',
        entityValue: dom,
        severity: 'info',
      });
      entities.push(createEntity('domain', dom, source.name));
    });

    onions.forEach((on) => {
      items.push({
        title: on.toLowerCase(),
        subtitle: 'Referenced .onion Hidden Service',
        entityType: 'onion',
        entityValue: on.toLowerCase(),
        severity: 'medium',
      });
      entities.push(createEntity('onion', on.toLowerCase(), source.name, { riskLevel: 'Medium' }));
    });

    entities.push(
      createEntity('url', validatedUrl.toString(), source.name, {
        label: pageTitle || validatedUrl.hostname,
        properties: {
          httpStatus: res.status,
          server: String(res.headers['server'] || 'Unknown'),
          linksExtracted: uniqueLinks.length,
          emailsExtracted: emails.length,
        },
      })
    );

    return {
      finding: {
        sourceId: source.id,
        sourceName: source.name,
        category: source.category || 'Site URL',
        status: 'ok',
        elapsedMs,
        summary: `Inspected ${validatedUrl.hostname} (HTTP ${res.status}): extracted ${externalDomains.length} linked domain${externalDomains.length === 1 ? '' : 's'}, ${emails.length} email${emails.length === 1 ? '' : 's'}${queryIdx >= 0 ? ', and direct keyword match' : ''}.`,
        riskContribution: onions.length > 0 ? 15 : 0,
        recordsCount: items.length,
        items,
        pivotUrl: validatedUrl.toString(),
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: source.id,
        sourceName: source.name,
        category: source.category || 'Custom Source',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: err?.message || 'Failed to query custom source.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        error: err?.message || 'Request failed',
      },
      entities: [],
    };
  }
}

// ---------------------------------------------------------------------------
// Individual Platform Research Modules
// ---------------------------------------------------------------------------
async function queryShodanInternetDb(ipOrDomain: string, resolvedIp?: string): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  let ip = resolvedIp || (net.isIP(ipOrDomain) ? ipOrDomain : '');
  if (!ip) {
    try {
      const a = await dns.resolve4(ipOrDomain);
      ip = a[0] || '';
    } catch {}
  }
  if (!ip || isPrivateOrReservedIp(ip)) {
    return {
      finding: {
        sourceId: 'shodan_internetdb',
        sourceName: 'Shodan InternetDB',
        category: 'Infrastructure',
        status: 'no_match',
        elapsedMs: Date.now() - started,
        summary: ip ? 'Skipped private/non-routable IP.' : 'No public IPv4 resolved for Shodan lookup.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
      },
      entities: [],
    };
  }

  try {
    const res = await axios.get(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
      timeout: 5500,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || !res.data) {
      return {
        finding: {
          sourceId: 'shodan_internetdb',
          sourceName: 'Shodan InternetDB',
          category: 'Infrastructure',
          status: 'no_match',
          elapsedMs,
          summary: `No open service telemetry indexed for ${ip}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: `https://www.shodan.io/host/${ip}`,
        },
        entities: [],
      };
    }

    const ports: number[] = Array.isArray(res.data.ports) ? res.data.ports : [];
    const vulns: string[] = Array.isArray(res.data.vulns) ? res.data.vulns : [];
    const hostnames: string[] = Array.isArray(res.data.hostnames) ? res.data.hostnames : [];
    const cpes: string[] = Array.isArray(res.data.cpes) ? res.data.cpes : [];
    const tags: string[] = Array.isArray(res.data.tags) ? res.data.tags : [];

    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];

    ports.slice(0, 10).forEach((p) => {
      const svcLabel = `${ip}:${p}/tcp`;
      items.push({
        title: `TCP Port ${p}`,
        subtitle: cpes[0] || 'Exposed network service',
        entityType: 'service',
        entityValue: svcLabel,
        severity: [21, 23, 445, 3389, 6379, 27017].includes(p) ? 'high' : 'info',
      });
      entities.push(
        createEntity('service', svcLabel, 'Shodan InternetDB', {
          label: `Port ${p}/tcp`,
          riskLevel: [21, 23, 445, 3389, 6379, 27017].includes(p) ? 'High' : 'Low',
          properties: { ip, port: p, tags },
        })
      );
    });

    hostnames.slice(0, 5).forEach((hn) => {
      items.push({
        title: hn,
        subtitle: 'Associated Hostname',
        entityType: 'domain',
        entityValue: hn,
        severity: 'info',
      });
      entities.push(createEntity('domain', hn, 'Shodan InternetDB'));
    });

    vulns.slice(0, 6).forEach((cve) => {
      items.push({
        title: cve,
        subtitle: 'Shodan CVE Indicator',
        url: `https://nvd.nist.gov/vuln/detail/${cve}`,
        entityType: 'threat_ioc',
        entityValue: cve,
        severity: 'high',
      });
      entities.push(createEntity('threat_ioc', cve, 'Shodan InternetDB', { riskLevel: 'High' }));
    });

    return {
      finding: {
        sourceId: 'shodan_internetdb',
        sourceName: 'Shodan InternetDB',
        category: 'Infrastructure',
        status: 'ok',
        elapsedMs,
        summary: `${ip}: ${ports.length} exposed port${ports.length === 1 ? '' : 's'}, ${vulns.length} CVE indicator${vulns.length === 1 ? '' : 's'}, ${hostnames.length} hostname${hostnames.length === 1 ? '' : 's'}.`,
        riskContribution: Math.min(35, vulns.length * 8 + (tags.includes('compromised') ? 25 : 0)),
        recordsCount: items.length,
        items,
        pivotUrl: `https://www.shodan.io/host/${ip}`,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'shodan_internetdb',
        sourceName: 'Shodan InternetDB',
        category: 'Infrastructure',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'Shodan InternetDB request timed out or failed.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: `https://www.shodan.io/host/${ip}`,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryCrtSh(domain: string): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const cleanDomain = domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  try {
    const res = await axios.get(`https://crt.sh/?q=${encodeURIComponent(`%.${cleanDomain}`)}&output=json`, {
      timeout: 7000,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || !Array.isArray(res.data)) {
      return {
        finding: {
          sourceId: 'crtsh',
          sourceName: 'crt.sh Certificate Transparency',
          category: 'Certificates',
          status: 'no_match',
          elapsedMs,
          summary: `No certificate transparency entries returned for ${cleanDomain}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: `https://crt.sh/?q=${encodeURIComponent(cleanDomain)}`,
        },
        entities: [],
      };
    }

    const subdomains = new Set<string>();
    const issuers = new Set<string>();
    for (const row of res.data.slice(0, 120)) {
      const names = String(row.name_value || '').split('\n');
      for (const n of names) {
        const cleaned = n.trim().toLowerCase().replace(/^\*\./, '');
        if (cleaned && cleaned !== cleanDomain && cleaned.endsWith(`.${cleanDomain}`)) {
          subdomains.add(cleaned);
        }
      }
      if (row.issuer_name) {
        const orgMatch = String(row.issuer_name).match(/O=([^,]+)/);
        if (orgMatch) issuers.add(orgMatch[1].trim());
      }
    }

    const topSubs = Array.from(subdomains).slice(0, 10);
    const topIssuers = Array.from(issuers).slice(0, 3);
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];

    topSubs.forEach((sub) => {
      items.push({
        title: sub,
        subtitle: 'Discovered CT Subdomain',
        entityType: 'domain',
        entityValue: sub,
        severity: 'info',
      });
      entities.push(createEntity('domain', sub, 'crt.sh'));
    });

    topIssuers.forEach((iss) => {
      items.push({
        title: iss,
        subtitle: 'Certificate Authority Issuer',
        entityType: 'ssl_cert',
        entityValue: `${iss} (${cleanDomain})`,
        severity: 'info',
      });
      entities.push(createEntity('ssl_cert', `${iss} (${cleanDomain})`, 'crt.sh', { label: iss }));
    });

    return {
      finding: {
        sourceId: 'crtsh',
        sourceName: 'crt.sh Certificate Transparency',
        category: 'Certificates',
        status: items.length > 0 ? 'ok' : 'no_match',
        elapsedMs,
        summary: `Enumerated ${subdomains.size} unique subdomain${subdomains.size === 1 ? '' : 's'} across ${res.data.length} CT log records.`,
        riskContribution: 0,
        recordsCount: subdomains.size,
        items,
        pivotUrl: `https://crt.sh/?q=${encodeURIComponent(cleanDomain)}`,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'crtsh',
        sourceName: 'crt.sh Certificate Transparency',
        category: 'Certificates',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'crt.sh lookup unavailable or rate-limited.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: `https://crt.sh/?q=${encodeURIComponent(cleanDomain)}`,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryRdap(target: string, entityType: 'domain' | 'ip' | 'asn'): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = target.trim().toLowerCase().replace(/^as/i, '');
  const endpoint =
    entityType === 'ip'
      ? `https://rdap.org/ip/${encodeURIComponent(target.trim())}`
      : entityType === 'asn'
      ? `https://rdap.org/autnum/${encodeURIComponent(clean)}`
      : `https://rdap.org/domain/${encodeURIComponent(target.trim().toLowerCase())}`;

  try {
    const res = await axios.get(endpoint, {
      timeout: 6000,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/rdap+json, application/json' },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || !res.data) {
      return {
        finding: {
          sourceId: 'rdap',
          sourceName: 'RDAP Global Registry',
          category: 'Infrastructure',
          status: 'no_match',
          elapsedMs,
          summary: `No authoritative RDAP record found for ${target}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: endpoint,
        },
        entities: [],
      };
    }

    const d = res.data;
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];

    if (d.name) {
      items.push({ title: String(d.name), subtitle: 'Network / Registry Handle', severity: 'info' });
    }
    if (d.country) {
      items.push({ title: String(d.country), subtitle: 'Registered Country', severity: 'info' });
    }

    const rdapEntities: any[] = Array.isArray(d.entities) ? d.entities : [];
    for (const ent of rdapEntities.slice(0, 6)) {
      const roles = Array.isArray(ent.roles) ? ent.roles.join(', ') : 'entity';
      const vcard = Array.isArray(ent.vcardArray?.[1]) ? ent.vcardArray[1] : [];
      const fnEntry = vcard.find((v: any) => Array.isArray(v) && v[0] === 'fn');
      const emailEntry = vcard.find((v: any) => Array.isArray(v) && v[0] === 'email');
      if (fnEntry && fnEntry[3]) {
        const orgName = String(fnEntry[3]).trim();
        items.push({
          title: orgName,
          subtitle: `RDAP Role: ${roles}`,
          entityType: 'organization',
          entityValue: orgName,
          severity: 'info',
        });
        entities.push(createEntity('organization', orgName, 'RDAP Registry', { properties: { roles } }));
      }
      if (emailEntry && emailEntry[3]) {
        const em = String(emailEntry[3]).trim();
        items.push({
          title: em,
          subtitle: `RDAP Contact (${roles})`,
          entityType: 'email',
          entityValue: em,
          severity: 'info',
        });
        entities.push(createEntity('email', em, 'RDAP Registry', { properties: { roles } }));
      }
    }

    const nameservers: any[] = Array.isArray(d.nameservers) ? d.nameservers : [];
    nameservers.slice(0, 4).forEach((ns) => {
      if (ns?.ldhName) {
        const nsName = String(ns.ldhName).toLowerCase();
        items.push({
          title: nsName,
          subtitle: 'Authoritative Nameserver',
          entityType: 'domain',
          entityValue: nsName,
          severity: 'info',
        });
        entities.push(createEntity('domain', nsName, 'RDAP Registry'));
      }
    });

    return {
      finding: {
        sourceId: 'rdap',
        sourceName: 'RDAP Global Registry',
        category: 'Infrastructure',
        status: items.length > 0 ? 'ok' : 'no_match',
        elapsedMs,
        summary: `RDAP record retrieved (${d.handle || d.ldhName || target}) with ${entities.length} linked org/contact/NS entit${entities.length === 1 ? 'y' : 'ies'}.`,
        riskContribution: 0,
        recordsCount: items.length,
        items,
        pivotUrl: endpoint,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'rdap',
        sourceName: 'RDAP Global Registry',
        category: 'Infrastructure',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'RDAP registry lookup failed or timed out.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: endpoint,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryWaybackCdx(domainOrUrl: string): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = domainOrUrl.trim().replace(/^https?:\/\//i, '').split('/')[0];
  try {
    const res = await axios.get(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(clean)}/*&output=json&limit=8&collapse=urlkey&filter=statuscode:200`,
      { timeout: 6500, validateStatus: () => true, headers: { 'User-Agent': USER_AGENT } }
    );
    const elapsedMs = Date.now() - started;
    if (res.status !== 200 || !Array.isArray(res.data) || res.data.length <= 1) {
      return {
        finding: {
          sourceId: 'wayback',
          sourceName: 'Wayback Machine CDX',
          category: 'Web Archive',
          status: 'no_match',
          elapsedMs,
          summary: `No archived snapshots returned for ${clean}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: `https://web.archive.org/web/*/${encodeURIComponent(clean)}`,
        },
        entities: [],
      };
    }

    const rows = res.data.slice(1, 9);
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];

    rows.forEach((row: any[]) => {
      const timestamp = String(row[1] || '');
      const origUrl = String(row[2] || '');
      if (!origUrl) return;
      const dateStr = timestamp.length >= 8 ? `${timestamp.slice(0, 4)}-${timestamp.slice(4, 6)}-${timestamp.slice(6, 8)}` : timestamp;
      items.push({
        title: origUrl,
        subtitle: `Snapshot ${dateStr} · HTTP ${row[4] || '200'}`,
        url: `https://web.archive.org/web/${timestamp}/${origUrl}`,
        entityType: 'url',
        entityValue: origUrl,
        severity: 'info',
      });
      entities.push(createEntity('url', origUrl, 'Wayback Machine', { properties: { archivedDate: dateStr } }));
    });

    return {
      finding: {
        sourceId: 'wayback',
        sourceName: 'Wayback Machine CDX',
        category: 'Web Archive',
        status: 'ok',
        elapsedMs,
        summary: `Discovered ${items.length} archived web endpoints for ${clean}.`,
        riskContribution: 0,
        recordsCount: items.length,
        items,
        pivotUrl: `https://web.archive.org/web/*/${encodeURIComponent(clean)}`,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'wayback',
        sourceName: 'Wayback Machine CDX',
        category: 'Web Archive',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'Wayback Machine CDX timed out.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: `https://web.archive.org/web/*/${encodeURIComponent(clean)}`,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryGitHubIntel(query: string, type: OsintType): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = query.trim().replace(/^@/, '');
  try {
    if (type === 'username') {
      const res = await axios.get(`https://api.github.com/users/${encodeURIComponent(clean)}`, {
        timeout: 5500,
        validateStatus: () => true,
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/vnd.github+json' },
      });
      const elapsedMs = Date.now() - started;
      if (res.status !== 200 || !res.data?.login) {
        return {
          finding: {
            sourceId: 'github_api',
            sourceName: 'GitHub Public API',
            category: 'Identity',
            status: 'no_match',
            elapsedMs,
            summary: `No GitHub user profile found for "${clean}".`,
            riskContribution: 0,
            recordsCount: 0,
            items: [],
            pivotUrl: `https://github.com/search?q=${encodeURIComponent(clean)}`,
          },
          entities: [],
        };
      }

      const u = res.data;
      const entities: OsintGraphEntity[] = [];
      const items: MultiSourceFinding['items'] = [
        {
          title: `${u.name || u.login} (@${u.login})`,
          subtitle: `${u.public_repos ?? 0} repos · ${u.followers ?? 0} followers${u.location ? ` · ${u.location}` : ''}`,
          detail: u.bio || undefined,
          url: u.html_url,
          entityType: 'url',
          entityValue: u.html_url,
          severity: 'info',
        },
      ];
      if (u.company) {
        const org = String(u.company).replace(/^@/, '').trim();
        items.push({ title: org, subtitle: 'Affiliated Organization', entityType: 'organization', entityValue: org, severity: 'info' });
        entities.push(createEntity('organization', org, 'GitHub API'));
      }
      if (u.blog) {
        const blogUrl = /^https?:\/\//i.test(u.blog) ? u.blog : `https://${u.blog}`;
        items.push({ title: blogUrl, subtitle: 'Linked Website', url: blogUrl, entityType: 'url', entityValue: blogUrl, severity: 'info' });
        entities.push(createEntity('url', blogUrl, 'GitHub API'));
      }
      if (u.email) {
        items.push({ title: u.email, subtitle: 'Public Email', entityType: 'email', entityValue: u.email, severity: 'low' });
        entities.push(createEntity('email', u.email, 'GitHub API'));
      }
      return {
        finding: {
          sourceId: 'github_api',
          sourceName: 'GitHub Public API',
          category: 'Identity',
          status: 'ok',
          elapsedMs,
          summary: `Verified GitHub profile @${u.login} (${u.public_repos} public repos, joined ${String(u.created_at || '').slice(0, 10)}).`,
          riskContribution: 0,
          recordsCount: items.length,
          items,
          pivotUrl: u.html_url,
        },
        entities,
      };
    }

    // Repository mention search for domains/brands/emails
    const res = await axios.get(
      `https://api.github.com/search/repositories?q=${encodeURIComponent(clean)}&per_page=5&sort=updated`,
      { timeout: 5500, validateStatus: () => true, headers: { 'User-Agent': USER_AGENT, Accept: 'application/vnd.github+json' } }
    );
    const elapsedMs = Date.now() - started;
    const repos: any[] = Array.isArray(res.data?.items) ? res.data.items : [];
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = repos.map((r) => {
      if (r.owner?.login) {
        entities.push(createEntity('username', r.owner.login, 'GitHub API'));
      }
      return {
        title: r.full_name,
        subtitle: `★ ${r.stargazers_count ?? 0} · ${r.language || 'Unknown'} · Updated ${String(r.updated_at || '').slice(0, 10)}`,
        detail: r.description || undefined,
        url: r.html_url,
        entityType: 'url',
        entityValue: r.html_url,
        severity: 'info',
      };
    });

    return {
      finding: {
        sourceId: 'github_api',
        sourceName: 'GitHub Public API',
        category: 'Identity',
        status: items.length > 0 ? 'ok' : 'no_match',
        elapsedMs,
        summary: `Found ${res.data?.total_count ?? items.length} public GitHub repository reference${(res.data?.total_count ?? items.length) === 1 ? '' : 's'} for "${clean}".`,
        riskContribution: 0,
        recordsCount: res.data?.total_count ?? items.length,
        items,
        pivotUrl: `https://github.com/search?q=${encodeURIComponent(clean)}`,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'github_api',
        sourceName: 'GitHub Public API',
        category: 'Identity',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'GitHub API rate-limited or unreachable.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: `https://github.com/search?q=${encodeURIComponent(clean)}`,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryAbuseCh(query: string, type: OsintType): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = query.trim();
  const headers: Record<string, string> = { 'User-Agent': USER_AGENT };
  if (process.env.ABUSECH_AUTH_KEY && !process.env.ABUSECH_AUTH_KEY.startsWith('YOUR_')) {
    headers['Auth-Key'] = process.env.ABUSECH_AUTH_KEY;
  }

  try {
    const form = new URLSearchParams();
    let endpoint = 'https://urlhaus-api.abuse.ch/v1/host/';
    if (type === 'url') {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/url/';
      form.append('url', clean);
    } else if (type === 'hash') {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/payload/';
      form.append(clean.length === 32 ? 'md5_hash' : 'sha256_hash', clean);
    } else {
      form.append('host', clean.replace(/^https?:\/\//i, '').split('/')[0]);
    }

    const res = await axios.post(endpoint, form.toString(), {
      timeout: 5500,
      validateStatus: () => true,
      headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    const elapsedMs = Date.now() - started;

    const statusStr = String(res.data?.query_status || '');
    if (res.status !== 200 || statusStr === 'no_results' || !res.data) {
      return {
        finding: {
          sourceId: 'abusech',
          sourceName: 'Abuse.ch URLhaus',
          category: 'Threat Intel',
          status: 'no_match',
          elapsedMs,
          summary: `No malicious URLs or malware payloads listed on Abuse.ch for "${clean}".`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(clean)}`,
        },
        entities: [],
      };
    }

    const urls: any[] = Array.isArray(res.data.urls) ? res.data.urls.slice(0, 6) : [];
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = urls.map((u) => {
      const threat = u.threat || 'malware_download';
      if (u.url) {
        entities.push(
          createEntity('threat_ioc', u.url, 'Abuse.ch URLhaus', {
            label: `${threat}: ${String(u.url).slice(0, 48)}`,
            riskLevel: 'High',
            properties: { status: u.url_status || 'unknown', tags: u.tags || [] },
          })
        );
      }
      return {
        title: u.url || clean,
        subtitle: `${threat} · Status: ${u.url_status || 'unknown'} · Added ${u.date_added || 'recent'}`,
        detail: Array.isArray(u.tags) && u.tags.length > 0 ? `Tags: ${u.tags.join(', ')}` : undefined,
        entityType: 'threat_ioc',
        entityValue: u.url || clean,
        severity: u.url_status === 'online' ? 'critical' : 'high',
      };
    });

    if (items.length === 0 && statusStr === 'ok') {
      items.push({
        title: `${res.data.threat || 'Abuse.ch Indicator Match'} (${clean})`,
        subtitle: `Status: ${res.data.url_status || res.data.file_type || 'Cataloged'}`,
        entityType: 'threat_ioc',
        entityValue: clean,
        severity: 'high',
      });
      entities.push(createEntity('threat_ioc', clean, 'Abuse.ch URLhaus', { riskLevel: 'High' }));
    }

    return {
      finding: {
        sourceId: 'abusech',
        sourceName: 'Abuse.ch URLhaus',
        category: 'Threat Intel',
        status: items.length > 0 ? 'ok' : 'no_match',
        elapsedMs,
        summary:
          items.length > 0
            ? `Matched ${res.data.url_count || items.length} malware distribution record(s) in Abuse.ch URLhaus.`
            : `No active Abuse.ch URLhaus hits for "${clean}".`,
        riskContribution: items.length > 0 ? 40 : 0,
        recordsCount: res.data.url_count || items.length,
        items,
        pivotUrl: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(clean)}`,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'abusech',
        sourceName: 'Abuse.ch URLhaus',
        category: 'Threat Intel',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'Abuse.ch lookup unavailable.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(clean)}`,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryAlienVaultOtx(query: string, type: OsintType): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = query.trim();
  const section =
    type === 'ip' ? `IPv4/${encodeURIComponent(clean)}` : type === 'hash' ? `file/${encodeURIComponent(clean)}` : `domain/${encodeURIComponent(clean.replace(/^https?:\/\//i, '').split('/')[0])}`;
  const pivotUrl = `https://otx.alienvault.com/indicator/${section}`;
  const headers: Record<string, string> = { 'User-Agent': USER_AGENT };
  if (process.env.OTX_API_KEY && !process.env.OTX_API_KEY.startsWith('YOUR_')) {
    headers['X-OTX-API-KEY'] = process.env.OTX_API_KEY;
  }

  try {
    const res = await axios.get(`https://otx.alienvault.com/api/v1/indicators/${section}/general`, {
      timeout: 5500,
      validateStatus: () => true,
      headers,
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || !res.data) {
      return {
        finding: {
          sourceId: 'otx',
          sourceName: 'AlienVault OTX',
          category: 'Threat Intel',
          status: 'no_match',
          elapsedMs,
          summary: `No OTX pulse telemetry returned (HTTP ${res.status}).`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl,
        },
        entities: [],
      };
    }

    const pulseCount = Number(res.data?.pulse_info?.count || 0);
    const pulses: any[] = Array.isArray(res.data?.pulse_info?.pulses) ? res.data.pulse_info.pulses.slice(0, 6) : [];
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = pulses.map((p) => {
      const pulseName = String(p.name || 'OTX Pulse');
      entities.push(
        createEntity('threat_ioc', pulseName, 'AlienVault OTX', {
          riskLevel: pulseCount > 5 ? 'High' : 'Medium',
          properties: { adversary: p.adversary || 'Unknown', created: p.created || '' },
        })
      );
      return {
        title: pulseName,
        subtitle: `${p.adversary ? `Adversary: ${p.adversary} · ` : ''}Modified ${String(p.modified || '').slice(0, 10)}`,
        detail: Array.isArray(p.tags) && p.tags.length > 0 ? `Tags: ${p.tags.slice(0, 6).join(', ')}` : undefined,
        url: p.id ? `https://otx.alienvault.com/pulse/${p.id}` : pivotUrl,
        entityType: 'threat_ioc',
        entityValue: pulseName,
        severity: pulseCount > 5 ? 'high' : 'medium',
      };
    });

    return {
      finding: {
        sourceId: 'otx',
        sourceName: 'AlienVault OTX',
        category: 'Threat Intel',
        status: pulseCount > 0 ? 'ok' : 'no_match',
        elapsedMs,
        summary:
          pulseCount > 0
            ? `Referenced in ${pulseCount} AlienVault OTX threat intelligence pulse${pulseCount === 1 ? '' : 's'}.`
            : `Zero threat intelligence pulses found for "${clean}" on AlienVault OTX.`,
        riskContribution: Math.min(30, pulseCount * 4),
        recordsCount: pulseCount,
        items,
        pivotUrl,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'otx',
        sourceName: 'AlienVault OTX',
        category: 'Threat Intel',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'AlienVault OTX API request timed out.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl,
        error: err?.message,
      },
      entities: [],
    };
  }
}

async function queryXposedOrNot(email: string): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
  darkWebFindings: DarkWebFinding[];
}> {
  const started = Date.now();
  const clean = email.trim().toLowerCase();
  try {
    const res = await axios.get(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(clean)}`, {
      timeout: 5500,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT },
    });
    const elapsedMs = Date.now() - started;

    const breachesRaw = res.data?.breaches?.[0];
    if (res.status !== 200 || !Array.isArray(breachesRaw) || breachesRaw.length === 0) {
      return {
        finding: {
          sourceId: 'xposedornot',
          sourceName: 'XposedOrNot Breach DB',
          category: 'Dark Web',
          status: 'no_match',
          elapsedMs,
          summary: `No public credential breaches recorded for ${clean}.`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl: 'https://xposedornot.com/',
        },
        entities: [],
        darkWebFindings: [],
      };
    }

    const breaches: string[] = breachesRaw.slice(0, 15).map(String);
    const entities: OsintGraphEntity[] = [];
    const items: MultiSourceFinding['items'] = [];
    const darkWebFindings: DarkWebFinding[] = [];

    breaches.forEach((bName, i) => {
      items.push({
        title: bName,
        subtitle: 'Public Credential Breach Dataset',
        entityType: 'breach',
        entityValue: `${bName} (${clean})`,
        severity: 'high',
      });
      entities.push(
        createEntity('breach', `${bName} (${clean})`, 'XposedOrNot', {
          label: `Breach: ${bName}`,
          riskLevel: 'High',
          properties: { email: clean, dataset: bName },
        })
      );
      darkWebFindings.push({
        id: `dw-breach-${i}-${crypto.createHash('sha1').update(`${clean}:${bName}`).digest('hex').slice(0, 8)}`,
        source: 'xposed_breaches',
        sourceLabel: 'XposedOrNot Breach Index',
        category: 'Breach Exposure',
        title: `Credential Exposure in "${bName}"`,
        snippet: `Email address ${clean} appears in the cataloged "${bName}" breach compilation.`,
        referenceUrl: 'https://xposedornot.com/',
        severity: 'high',
        matchedIndicator: clean,
        tags: ['credential-leak', 'breach-corpus', bName.toLowerCase().replace(/\s+/g, '-')],
      });
    });

    return {
      finding: {
        sourceId: 'xposedornot',
        sourceName: 'XposedOrNot Breach DB',
        category: 'Dark Web',
        status: 'ok',
        elapsedMs,
        summary: `Email ${clean} appeared in ${breachesRaw.length} cataloged data breach${breachesRaw.length === 1 ? '' : 'es'}.`,
        riskContribution: Math.min(45, breachesRaw.length * 10),
        recordsCount: breachesRaw.length,
        items,
        pivotUrl: 'https://xposedornot.com/',
      },
      entities,
      darkWebFindings,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'xposedornot',
        sourceName: 'XposedOrNot Breach DB',
        category: 'Dark Web',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'XposedOrNot API lookup unavailable.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        error: err?.message,
      },
      entities: [],
      darkWebFindings: [],
    };
  }
}

async function queryDnsAndTlsLive(query: string, type: OsintType): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
  resolvedIps: string[];
}> {
  const started = Date.now();
  const entities: OsintGraphEntity[] = [];
  const items: MultiSourceFinding['items'] = [];
  let resolvedIps: string[] = [];

  try {
    if (type === 'ip') {
      const ptrs = await dns.reverse(query).catch(() => []);
      resolvedIps = [query];
      ptrs.slice(0, 6).forEach((ptr) => {
        items.push({ title: ptr, subtitle: 'Reverse DNS (PTR)', entityType: 'domain', entityValue: ptr, severity: 'info' });
        entities.push(createEntity('domain', ptr, 'Live DNS'));
      });
      return {
        finding: {
          sourceId: 'dns_tls',
          sourceName: 'Live DNS & TLS Inspector',
          category: 'Infrastructure',
          status: items.length > 0 ? 'ok' : 'no_match',
          elapsedMs: Date.now() - started,
          summary: items.length > 0 ? `Resolved ${ptrs.length} PTR record(s) for ${query}.` : `No PTR record configured for ${query}.`,
          riskContribution: 0,
          recordsCount: items.length,
          items,
        },
        entities,
        resolvedIps,
      };
    }

    const domain =
      type === 'email'
        ? query.split('@')[1]
        : query.replace(/^https?:\/\//i, '').split('/')[0];

    const [aRecs, mxRecs, nsRecs, txtRecs] = await Promise.all([
      dns.resolve4(domain).catch(() => []),
      dns.resolveMx(domain).catch(() => []),
      dns.resolveNs(domain).catch(() => []),
      dns.resolveTxt(domain).catch(() => []),
    ]);

    resolvedIps = aRecs;

    aRecs.slice(0, 6).forEach((ip) => {
      items.push({ title: ip, subtitle: 'IPv4 Address (A Record)', entityType: 'ip', entityValue: ip, severity: 'info' });
      entities.push(createEntity('ip', ip, 'Live DNS'));
    });

    mxRecs.slice(0, 4).forEach((mx) => {
      items.push({
        title: mx.exchange,
        subtitle: `Mail Exchanger (MX · Priority ${mx.priority})`,
        entityType: 'domain',
        entityValue: mx.exchange,
        severity: 'info',
      });
      entities.push(createEntity('domain', mx.exchange, 'Live DNS', { properties: { recordType: 'MX', priority: mx.priority } }));
    });

    nsRecs.slice(0, 4).forEach((ns) => {
      items.push({ title: ns, subtitle: 'Authoritative Nameserver (NS)', entityType: 'domain', entityValue: ns, severity: 'info' });
      entities.push(createEntity('domain', ns, 'Live DNS', { properties: { recordType: 'NS' } }));
    });

    const flatTxt = txtRecs.map((t) => t.join(' '));
    const hasSpf = flatTxt.some((t) => t.toLowerCase().startsWith('v=spf1'));

    // Quick TLS cert probe for domain/url
    if ((type === 'domain' || type === 'url') && aRecs.length > 0 && !isPrivateOrReservedIp(aRecs[0])) {
      const certInfo = await new Promise<{ issuer: string; cn: string; validTo: string; sans: string[] } | null>((resolve) => {
        const sock = tls.connect({ host: domain, port: 443, servername: domain, rejectUnauthorized: false }, () => {
          const cert = sock.getPeerCertificate();
          sock.end();
          if (cert && Object.keys(cert).length > 0) {
            resolve({
              issuer: String(cert.issuer?.O || cert.issuer?.CN || 'Public CA'),
              cn: String(cert.subject?.CN || domain),
              validTo: String(cert.valid_to || ''),
              sans: cert.subjectaltname
                ? cert.subjectaltname.split(', ').map((s: string) => s.replace(/^DNS:/, '').trim())
                : [],
            });
          } else {
            resolve(null);
          }
        });
        sock.on('error', () => resolve(null));
        sock.setTimeout(3000, () => {
          sock.destroy();
          resolve(null);
        });
      });

      if (certInfo) {
        const certLabel = `${certInfo.issuer} — ${certInfo.cn}`;
        items.push({
          title: certLabel,
          subtitle: `TLS Certificate · Expires ${certInfo.validTo.slice(0, 16)} · ${certInfo.sans.length} SAN(s)`,
          entityType: 'ssl_cert',
          entityValue: certLabel,
          severity: 'info',
        });
        entities.push(
          createEntity('ssl_cert', certLabel, 'Live TLS', {
            label: certInfo.issuer,
            properties: { cn: certInfo.cn, validTo: certInfo.validTo, sanCount: certInfo.sans.length },
          })
        );
      }
    }

    return {
      finding: {
        sourceId: 'dns_tls',
        sourceName: 'Live DNS & TLS Inspector',
        category: 'Infrastructure',
        status: items.length > 0 ? 'ok' : 'no_match',
        elapsedMs: Date.now() - started,
        summary: `Resolved ${aRecs.length} A, ${mxRecs.length} MX, ${nsRecs.length} NS record(s) for ${domain}${hasSpf ? ' (SPF configured)' : ''}.`,
        riskContribution: hasSpf ? 0 : 5,
        recordsCount: items.length,
        items,
      },
      entities,
      resolvedIps,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'dns_tls',
        sourceName: 'Live DNS & TLS Inspector',
        category: 'Infrastructure',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'DNS/TLS resolution failed.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        error: err?.message,
      },
      entities: [],
      resolvedIps: [],
    };
  }
}

async function queryVirusTotalIfConfigured(query: string, type: OsintType): Promise<{
  finding: MultiSourceFinding;
  entities: OsintGraphEntity[];
}> {
  const started = Date.now();
  const clean = query.trim();
  const pivotPath =
    type === 'ip'
      ? `ip-address/${encodeURIComponent(clean)}`
      : type === 'hash'
      ? `file/${encodeURIComponent(clean)}`
      : `domain/${encodeURIComponent(clean.replace(/^https?:\/\//i, '').split('/')[0])}`;
  const pivotUrl = `https://www.virustotal.com/gui/${pivotPath}`;
  const apiKey = process.env.VT_API_KEY;

  if (!apiKey || apiKey.startsWith('YOUR_')) {
    return {
      finding: {
        sourceId: 'virustotal',
        sourceName: 'VirusTotal Intelligence v3',
        category: 'Threat Intel',
        status: 'pivot_only',
        elapsedMs: Date.now() - started,
        summary: 'Configure VT_API_KEY on the server for inline multi-AV verdicts, or open the direct VirusTotal report.',
        riskContribution: 0,
        recordsCount: 0,
        items: [{ title: `Open VirusTotal GUI for ${clean}`, subtitle: 'External Pivot', url: pivotUrl, severity: 'info' }],
        pivotUrl,
      },
      entities: [],
    };
  }

  try {
    const apiPath =
      type === 'ip'
        ? `ip_addresses/${encodeURIComponent(clean)}`
        : type === 'hash'
        ? `files/${encodeURIComponent(clean)}`
        : `domains/${encodeURIComponent(clean.replace(/^https?:\/\//i, '').split('/')[0])}`;

    const res = await axios.get(`https://www.virustotal.com/api/v3/${apiPath}`, {
      timeout: 6000,
      validateStatus: () => true,
      headers: { 'x-apikey': apiKey, 'User-Agent': USER_AGENT },
    });
    const elapsedMs = Date.now() - started;

    const stats = res.data?.data?.attributes?.last_analysis_stats;
    if (res.status !== 200 || !stats) {
      return {
        finding: {
          sourceId: 'virustotal',
          sourceName: 'VirusTotal Intelligence v3',
          category: 'Threat Intel',
          status: 'no_match',
          elapsedMs,
          summary: `No VirusTotal verdict available (HTTP ${res.status}).`,
          riskContribution: 0,
          recordsCount: 0,
          items: [],
          pivotUrl,
        },
        entities: [],
      };
    }

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const entities: OsintGraphEntity[] = [];
    if (malicious > 0) {
      entities.push(
        createEntity('threat_ioc', `VT: ${malicious} malicious (${clean})`, 'VirusTotal v3', {
          riskLevel: malicious >= 5 ? 'Critical' : 'High',
        })
      );
    }

    return {
      finding: {
        sourceId: 'virustotal',
        sourceName: 'VirusTotal Intelligence v3',
        category: 'Threat Intel',
        status: 'ok',
        elapsedMs,
        summary: `VirusTotal verdict: ${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless engines.`,
        riskContribution: Math.min(50, malicious * 10 + suspicious * 4),
        recordsCount: malicious + suspicious + harmless,
        items: [
          {
            title: `${malicious} Malicious / ${suspicious} Suspicious / ${harmless} Clean`,
            subtitle: `Reputation Score: ${res.data?.data?.attributes?.reputation ?? 0}`,
            url: pivotUrl,
            severity: malicious >= 5 ? 'critical' : malicious > 0 ? 'high' : 'info',
          },
        ],
        pivotUrl,
      },
      entities,
    };
  } catch (err: any) {
    return {
      finding: {
        sourceId: 'virustotal',
        sourceName: 'VirusTotal Intelligence v3',
        category: 'Threat Intel',
        status: 'error',
        elapsedMs: Date.now() - started,
        summary: 'VirusTotal API request failed.',
        riskContribution: 0,
        recordsCount: 0,
        items: [],
        pivotUrl,
        error: err?.message,
      },
      entities: [],
    };
  }
}

// ---------------------------------------------------------------------------
// Dark Web Threat Intelligence Search (Clearnet Tor Indexes & Leak Feeds)
// ---------------------------------------------------------------------------
async function getTorExitNodes(): Promise<Set<string>> {
  const now = Date.now();
  if (torExitCache && now - torExitCache.fetchedAt < 3_600_000) {
    return torExitCache.ips;
  }
  try {
    const res = await axios.get('https://check.torproject.org/torbulkexitlist', {
      timeout: 5000,
      responseType: 'text',
      headers: { 'User-Agent': USER_AGENT },
    });
    const ips = new Set<string>(
      String(res.data || '')
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => net.isIP(l) !== 0)
    );
    if (ips.size > 0) {
      torExitCache = { fetchedAt: now, ips };
      return ips;
    }
  } catch {}
  return torExitCache?.ips || new Set<string>();
}

async function searchAhmiaClearnetIndex(query: string): Promise<{
  status: DarkWebSourceStatus;
  findings: DarkWebFinding[];
}> {
  const started = Date.now();
  const clean = query.trim();
  try {
    const res = await axios.get(`https://ahmia.fi/search/?q=${encodeURIComponent(clean)}`, {
      timeout: 7000,
      maxContentLength: MAX_RESPONSE_BYTES,
      validateStatus: () => true,
      responseType: 'text',
      headers: {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || typeof res.data !== 'string') {
      return {
        status: {
          id: 'ahmia_onion_index',
          name: 'Ahmia.fi Clearnet Tor Index',
          status: 'error',
          matches: 0,
          elapsedMs,
          note: `HTTP ${res.status}`,
        },
        findings: [],
      };
    }

    const html = res.data;
    const findings: DarkWebFinding[] = [];
    const seenOnions = new Set<string>();

    // Parse <li class="result"> blocks from Ahmia's clearnet HTML output
    const resultBlocks = html.match(/<li[^>]+class=["'][^"']*result[^"']*["'][^>]*>[\s\S]*?<\/li>/gi) || [];
    for (const block of resultBlocks.slice(0, 15)) {
      const onionMatch = block.match(/([a-z2-7]{16,56}\.onion(?:\/[^\s"'<>]*)?)/i);
      const citeMatch = block.match(/<cite[^>]*>([\s\S]*?)<\/cite>/i);
      const titleMatch = block.match(/<h4[^>]*>([\s\S]*?)<\/h4>/i) || block.match(/<a[^>]*>([\s\S]*?)<\/a>/i);
      const descMatch = block.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
      const timeMatch = block.match(/<span[^>]+class=["'][^"']*lastSeen[^"']*["'][^>]*>([\s\S]*?)<\/span>/i);

      const onionAddr = (onionMatch?.[1] || stripHtmlTags(citeMatch?.[1] || '')).trim().toLowerCase();
      if (!onionAddr || !onionAddr.includes('.onion') || seenOnions.has(onionAddr)) continue;
      seenOnions.add(onionAddr);

      const title = stripHtmlTags(titleMatch?.[1] || '') || onionAddr;
      const snippet = stripHtmlTags(descMatch?.[1] || '') || `Indexed Tor hidden service referencing "${clean}".`;
      const lastSeen = stripHtmlTags(timeMatch?.[1] || '') || undefined;

      findings.push({
        id: `dw-ahmia-${crypto.createHash('sha1').update(onionAddr).digest('hex').slice(0, 10)}`,
        source: 'ahmia_onion_index',
        sourceLabel: 'Ahmia.fi Tor Index',
        category: 'Onion Index',
        title: title.slice(0, 140),
        snippet: snippet.slice(0, 280),
        onionAddress: onionAddr,
        referenceUrl: `https://ahmia.fi/search/?q=${encodeURIComponent(clean)}`,
        discoveredAt: lastSeen,
        severity: /leak|dump|breach|ransom|paste|cred|db|stealer/i.test(`${title} ${snippet}`) ? 'high' : 'medium',
        matchedIndicator: clean,
        tags: ['tor-onion-index', 'clearnet-index'],
      });
    }

    return {
      status: {
        id: 'ahmia_onion_index',
        name: 'Ahmia.fi Clearnet Tor Index',
        status: findings.length > 0 ? 'ok' : 'no_match',
        matches: findings.length,
        elapsedMs,
        note: findings.length === 0 ? 'No matching .onion hidden service mentions indexed' : undefined,
      },
      findings,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'ahmia_onion_index',
        name: 'Ahmia.fi Clearnet Tor Index',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'Index unreachable',
      },
      findings: [],
    };
  }
}

async function searchRansomwareLive(query: string): Promise<{
  status: DarkWebSourceStatus;
  findings: DarkWebFinding[];
}> {
  const started = Date.now();
  const clean = query.trim();
  const keyword = clean.replace(/^https?:\/\//i, '').split('/')[0].split('@').pop() || clean;

  try {
    const res = await axios.get(`https://api.ransomware.live/v2/searchvictims/${encodeURIComponent(keyword)}`, {
      timeout: 6500,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    });
    const elapsedMs = Date.now() - started;

    const list: any[] = Array.isArray(res.data) ? res.data : [];
    if (res.status !== 200 || list.length === 0) {
      return {
        status: {
          id: 'ransomware_live',
          name: 'Ransomware.live Leak Monitor',
          status: res.status === 200 || res.status === 404 ? 'no_match' : 'error',
          matches: 0,
          elapsedMs,
          note: res.status === 200 || res.status === 404 ? 'No ransomware leak-site claims matched' : `HTTP ${res.status}`,
        },
        findings: [],
      };
    }

    const findings: DarkWebFinding[] = list.slice(0, 12).map((item, idx) => {
      const victim = String(item.victim || item.post_title || keyword);
      const group = String(item.group || item.group_name || 'Unknown Group');
      const discovered = String(item.discovered || item.published || '').slice(0, 19);
      const postUrl = typeof item.post_url === 'string' && item.post_url.includes('.onion') ? item.post_url : undefined;
      return {
        id: `dw-ransom-${idx}-${crypto.createHash('sha1').update(`${group}:${victim}:${discovered}`).digest('hex').slice(0, 8)}`,
        source: 'ransomware_live',
        sourceLabel: 'Ransomware.live',
        category: 'Ransomware Leak',
        title: `${victim} — Claimed by ${group}`,
        snippet: String(item.description || `Listed on ${group} extortion leak site${item.country ? ` (${item.country})` : ''}${item.activity ? ` · Sector: ${item.activity}` : ''}.`).slice(0, 280),
        onionAddress: postUrl,
        referenceUrl: `https://www.ransomware.live/group/${encodeURIComponent(group)}`,
        discoveredAt: discovered || undefined,
        severity: 'critical',
        matchedIndicator: keyword,
        tags: ['ransomware-leak', group.toLowerCase(), item.country ? String(item.country).toLowerCase() : 'global'],
      };
    });

    return {
      status: {
        id: 'ransomware_live',
        name: 'Ransomware.live Leak Monitor',
        status: 'ok',
        matches: findings.length,
        elapsedMs,
      },
      findings,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'ransomware_live',
        name: 'Ransomware.live Leak Monitor',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'API unavailable',
      },
      findings: [],
    };
  }
}

export async function executeDarkWebSearch(
  query: string,
  enabledSources?: DarkWebSourceId[]
): Promise<DarkWebSearchResponse> {
  const clean = query.trim();
  if (!clean) {
    throw new Error('Dark Web search query cannot be empty.');
  }

  const activeSet = new Set<DarkWebSourceId>(
    enabledSources && enabledSources.length > 0
      ? enabledSources
      : ['ahmia_onion_index', 'ransomware_live', 'xposed_breaches', 'abusech_darknet_iocs', 'tor_exit_nodes']
  );

  const detected = detectOsintType(clean);
  const sources: DarkWebSourceStatus[] = [];
  const results: DarkWebFinding[] = [];
  const extractedEntities: OsintGraphEntity[] = [];

  // Check if input itself is a .onion hidden service address
  if (/^[a-z2-7]{16,56}\.onion$/i.test(clean)) {
    const version = clean.split('.')[0].length === 56 ? 'Tor v3 (ed25519)' : 'Legacy Tor v2 (deprecated)';
    results.push({
      id: `dw-onion-self-${crypto.createHash('sha1').update(clean.toLowerCase()).digest('hex').slice(0, 8)}`,
      source: 'ahmia_onion_index',
      sourceLabel: 'Onion Syntax Inspector',
      category: 'Tor Infrastructure',
      title: `${clean.toLowerCase()} (${version})`,
      snippet: `Validated ${version} hidden service address format. Clearnet index correlation executed below.`,
      onionAddress: clean.toLowerCase(),
      severity: 'info',
      matchedIndicator: clean.toLowerCase(),
      tags: ['onion-address', version.includes('v3') ? 'tor-v3' : 'tor-v2'],
    });
    extractedEntities.push(createEntity('onion', clean.toLowerCase(), 'Dark Web Search', { riskLevel: 'Medium' }));
  }

  const tasks: Promise<void>[] = [];

  if (activeSet.has('ahmia_onion_index')) {
    tasks.push(
      searchAhmiaClearnetIndex(clean).then(({ status, findings }) => {
        sources.push(status);
        results.push(...findings);
        findings.slice(0, 8).forEach((f) => {
          if (f.onionAddress) {
            const hostOnly = f.onionAddress.split('/')[0];
            extractedEntities.push(
              createEntity('onion', hostOnly, 'Ahmia.fi Tor Index', {
                label: f.title.slice(0, 42),
                riskLevel: f.severity === 'high' ? 'High' : 'Medium',
                properties: { fullPath: f.onionAddress, snippet: f.snippet.slice(0, 120) },
              })
            );
          }
        });
      })
    );
  }

  if (activeSet.has('ransomware_live')) {
    tasks.push(
      searchRansomwareLive(clean).then(({ status, findings }) => {
        sources.push(status);
        results.push(...findings);
        findings.slice(0, 6).forEach((f) => {
          extractedEntities.push(
            createEntity('breach', f.title, 'Ransomware.live', {
              riskLevel: 'Critical',
              properties: { discoveredAt: f.discoveredAt || '', onion: f.onionAddress || '' },
            })
          );
        });
      })
    );
  }

  if (activeSet.has('xposed_breaches')) {
    if (detected === 'email') {
      tasks.push(
        queryXposedOrNot(clean).then(({ finding, entities, darkWebFindings }) => {
          sources.push({
            id: 'xposed_breaches',
            name: 'XposedOrNot Breach Exposure',
            status: finding.status === 'ok' ? 'ok' : finding.status === 'error' ? 'error' : 'no_match',
            matches: darkWebFindings.length,
            elapsedMs: finding.elapsedMs,
            note: finding.error,
          });
          results.push(...darkWebFindings);
          extractedEntities.push(...entities);
        })
      );
    } else {
      sources.push({
        id: 'xposed_breaches',
        name: 'XposedOrNot Breach Exposure',
        status: 'skipped',
        matches: 0,
        elapsedMs: 0,
        note: 'Applies to email address queries',
      });
    }
  }

  if (activeSet.has('abusech_darknet_iocs')) {
    if (['ip', 'domain', 'url', 'hash'].includes(detected)) {
      tasks.push(
        queryAbuseCh(clean, detected).then(({ finding, entities }) => {
          const dwItems: DarkWebFinding[] = finding.items.map((it, idx) => ({
            id: `dw-abusech-${idx}-${crypto.createHash('sha1').update(it.title).digest('hex').slice(0, 8)}`,
            source: 'abusech_darknet_iocs',
            sourceLabel: 'Abuse.ch IOC Feed',
            category: 'Malware / C2',
            title: it.title,
            snippet: `${it.subtitle || ''}${it.detail ? ` — ${it.detail}` : ''}`,
            referenceUrl: finding.pivotUrl,
            severity: it.severity || 'high',
            matchedIndicator: clean,
            tags: ['malware-ioc', 'abuse-ch'],
          }));
          sources.push({
            id: 'abusech_darknet_iocs',
            name: 'Abuse.ch Darknet & C2 IOCs',
            status: finding.status === 'ok' ? 'ok' : finding.status === 'error' ? 'error' : 'no_match',
            matches: dwItems.length,
            elapsedMs: finding.elapsedMs,
            note: finding.error,
          });
          results.push(...dwItems);
          extractedEntities.push(...entities);
        })
      );
    } else {
      sources.push({
        id: 'abusech_darknet_iocs',
        name: 'Abuse.ch Darknet & C2 IOCs',
        status: 'skipped',
        matches: 0,
        elapsedMs: 0,
        note: 'Applies to IP, domain, URL, or file hash indicators',
      });
    }
  }

  if (activeSet.has('tor_exit_nodes')) {
    const tStart = Date.now();
    tasks.push(
      (async () => {
        let candidateIps: string[] = [];
        if (net.isIP(clean)) {
          candidateIps = [clean];
        } else if (detected === 'domain' || detected === 'url') {
          const dom = clean.replace(/^https?:\/\//i, '').split('/')[0];
          candidateIps = await dns.resolve4(dom).catch(() => []);
        }

        if (candidateIps.length === 0) {
          sources.push({
            id: 'tor_exit_nodes',
            name: 'Tor Project Exit Node List',
            status: 'skipped',
            matches: 0,
            elapsedMs: Date.now() - tStart,
            note: 'Applies to IP or resolvable domain targets',
          });
          return;
        }

        const exitIps = await getTorExitNodes();
        const matched = candidateIps.filter((ip) => exitIps.has(ip));
        sources.push({
          id: 'tor_exit_nodes',
          name: 'Tor Project Exit Node List',
          status: matched.length > 0 ? 'ok' : 'no_match',
          matches: matched.length,
          elapsedMs: Date.now() - tStart,
          note: matched.length === 0 ? `Checked against ${exitIps.size} active Tor exit nodes` : undefined,
        });

        matched.forEach((ip) => {
          results.push({
            id: `dw-tor-exit-${ip}`,
            source: 'tor_exit_nodes',
            sourceLabel: 'Tor Project Consensus',
            category: 'Tor Infrastructure',
            title: `Active Tor Exit Node: ${ip}`,
            snippet: `IP address ${ip} is listed in the official Tor Project bulk exit node directory (${exitIps.size} active exits).`,
            referenceUrl: 'https://metrics.torproject.org/rs.html#search/' + encodeURIComponent(ip),
            severity: 'medium',
            matchedIndicator: ip,
            tags: ['tor-exit-node', 'anonymization-relay'],
          });
          extractedEntities.push(createEntity('ip', ip, 'Tor Project Consensus', { riskLevel: 'Medium', properties: { torExitNode: true } }));
        });
      })()
    );
  }

  await Promise.all(tasks);

  // Compute aggregate threat score
  let riskScore = 0;
  for (const r of results) {
    if (r.severity === 'critical') riskScore += 35;
    else if (r.severity === 'high') riskScore += 20;
    else if (r.severity === 'medium') riskScore += 10;
    else if (r.severity === 'low') riskScore += 5;
  }
  riskScore = Math.min(100, riskScore);
  const threatLevel: DarkWebSearchResponse['threatLevel'] =
    riskScore >= 75 ? 'Critical' : riskScore >= 50 ? 'High' : riskScore >= 25 ? 'Medium' : riskScore > 0 ? 'Low' : 'Clean';

  const uniqueEntities = Array.from(new Map(extractedEntities.map((e) => [e.id, e])).values());

  return {
    query: clean,
    timestamp: new Date().toISOString(),
    totalMatches: results.length,
    riskScore,
    threatLevel,
    summary:
      results.length > 0
        ? `Identified ${results.length} dark web / threat exposure match${results.length === 1 ? '' : 'es'} across ${sources.filter((s) => s.status === 'ok').length} active intelligence feed${sources.filter((s) => s.status === 'ok').length === 1 ? '' : 's'} for "${clean}".`
        : `No dark web index mentions, ransomware leak claims, or public breach matches found for "${clean}" across queried sources.`,
    sources,
    results,
    extractedEntities: uniqueEntities,
  };
}

// ---------------------------------------------------------------------------
// Multi-Source Research Orchestrator
// ---------------------------------------------------------------------------
export async function executeMultiSourceResearch(params: {
  query: string;
  type?: OsintType;
  selectedPlatforms?: string[];
  customSources?: CustomOsintSource[];
}): Promise<MultiSourceResearchResponse> {
  const cleanQuery = params.query.trim();
  if (!cleanQuery) {
    throw new Error('Research query cannot be empty.');
  }

  const detectedType: OsintType =
    !params.type || params.type === 'auto' ? detectOsintType(cleanQuery) : params.type;

  const enabledPlatforms = new Set(
    params.selectedPlatforms && params.selectedPlatforms.length > 0
      ? params.selectedPlatforms
      : ['dns_tls', 'shodan_internetdb', 'crtsh', 'rdap', 'wayback', 'github_api', 'abusech', 'otx', 'xposedornot', 'virustotal']
  );

  const rootEntityType: GraphEntityType =
    detectedType === 'ip'
      ? 'ip'
      : detectedType === 'url'
      ? 'url'
      : detectedType === 'email'
      ? 'email'
      : detectedType === 'username'
      ? 'username'
      : detectedType === 'hash'
      ? 'hash'
      : detectedType === 'asn'
      ? 'asn'
      : 'domain';

  const rootEntity = createEntity(rootEntityType, cleanQuery, 'Seed Query');
  const findings: MultiSourceFinding[] = [];
  const allEntities: OsintGraphEntity[] = [rootEntity];
  const allEdges: OsintGraphEdge[] = [];

  const attachEntities = (children: OsintGraphEntity[], edgeLabel: string, transformId: string) => {
    for (const child of children) {
      if (child.id === rootEntity.id) continue;
      allEntities.push(child);
      allEdges.push({
        id: makeEdgeId(rootEntity.id, child.id, edgeLabel),
        source: rootEntity.id,
        target: child.id,
        label: edgeLabel,
        transform: transformId,
      });
    }
  };

  let resolvedIps: string[] = [];

  // Run DNS/TLS first if enabled so Shodan can use resolved IP for domains
  if (enabledPlatforms.has('dns_tls') && ['domain', 'url', 'ip', 'email'].includes(detectedType)) {
    const dnsRes = await queryDnsAndTlsLive(cleanQuery, detectedType);
    findings.push(dnsRes.finding);
    resolvedIps = dnsRes.resolvedIps;
    attachEntities(dnsRes.entities, 'DNS / TLS', 'dns_tls');
  }

  const parallelJobs: Promise<void>[] = [];

  if (enabledPlatforms.has('shodan_internetdb') && ['ip', 'domain', 'url'].includes(detectedType)) {
    const domainOrIp = cleanQuery.replace(/^https?:\/\//i, '').split('/')[0];
    parallelJobs.push(
      queryShodanInternetDb(domainOrIp, resolvedIps[0]).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'Shodan Service', 'shodan_internetdb');
      })
    );
  }

  if (enabledPlatforms.has('crtsh') && ['domain', 'url'].includes(detectedType)) {
    parallelJobs.push(
      queryCrtSh(cleanQuery).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'CT Log', 'crtsh');
      })
    );
  }

  if (enabledPlatforms.has('rdap') && ['domain', 'url', 'ip', 'asn'].includes(detectedType)) {
    const rdapTarget = detectedType === 'url' ? cleanQuery.replace(/^https?:\/\//i, '').split('/')[0] : cleanQuery;
    const rdapKind = detectedType === 'ip' ? 'ip' : detectedType === 'asn' ? 'asn' : 'domain';
    parallelJobs.push(
      queryRdap(rdapTarget, rdapKind).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'RDAP Registry', 'rdap');
      })
    );
  }

  if (enabledPlatforms.has('wayback') && ['domain', 'url'].includes(detectedType)) {
    parallelJobs.push(
      queryWaybackCdx(cleanQuery).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'Archived URL', 'wayback');
      })
    );
  }

  if (enabledPlatforms.has('github_api') && ['username', 'domain', 'email'].includes(detectedType)) {
    parallelJobs.push(
      queryGitHubIntel(cleanQuery, detectedType).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'GitHub Intel', 'github_api');
      })
    );
  }

  if (enabledPlatforms.has('abusech') && ['ip', 'domain', 'url', 'hash'].includes(detectedType)) {
    parallelJobs.push(
      queryAbuseCh(cleanQuery, detectedType).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'Malware IOC', 'abusech');
      })
    );
  }

  if (enabledPlatforms.has('otx') && ['ip', 'domain', 'url', 'hash'].includes(detectedType)) {
    parallelJobs.push(
      queryAlienVaultOtx(cleanQuery, detectedType).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'OTX Pulse', 'otx');
      })
    );
  }

  if (enabledPlatforms.has('xposedornot') && detectedType === 'email') {
    parallelJobs.push(
      queryXposedOrNot(cleanQuery).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'Breach Match', 'xposedornot');
      })
    );
  }

  if (enabledPlatforms.has('virustotal') && ['ip', 'domain', 'url', 'hash'].includes(detectedType)) {
    parallelJobs.push(
      queryVirusTotalIfConfigured(cleanQuery, detectedType).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, 'VT Verdict', 'virustotal');
      })
    );
  }

  // Execute enabled custom Site URLs & REST API connectors (capped at 8 per run for latency safety)
  const customList = (params.customSources || []).filter((s) => s.enabled).slice(0, 8);
  for (const cs of customList) {
    parallelJobs.push(
      executeCustomSourceQuery(cs, cleanQuery).then(({ finding, entities }) => {
        findings.push(finding);
        attachEntities(entities, cs.name, `custom:${cs.id}`);
      })
    );
  }

  await Promise.all(parallelJobs);

  const uniqueEntities = Array.from(new Map(allEntities.map((e) => [e.id, e])).values());
  const uniqueEdges = Array.from(new Map(allEdges.map((e) => [e.id, e])).values());

  const totalMatches = findings.reduce((sum, f) => sum + (f.status === 'ok' ? Math.max(1, f.recordsCount) : 0), 0);
  const aggregateRiskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + (f.riskContribution || 0), 0)
  );
  const threatLevel: MultiSourceResearchResponse['threatLevel'] =
    aggregateRiskScore >= 75
      ? 'Critical'
      : aggregateRiskScore >= 50
      ? 'High'
      : aggregateRiskScore >= 25
      ? 'Medium'
      : aggregateRiskScore > 0
      ? 'Low'
      : 'Clean';

  return {
    query: cleanQuery,
    detectedType,
    timestamp: new Date().toISOString(),
    totalSourcesQueried: findings.length,
    successfulSources: findings.filter((f) => f.status === 'ok' || f.status === 'no_match').length,
    totalMatches,
    aggregateRiskScore,
    threatLevel,
    findings,
    suggestedEntities: uniqueEntities,
    suggestedEdges: uniqueEdges,
  };
}

// ---------------------------------------------------------------------------
// Maltego-Style Graph Transform Executor
// ---------------------------------------------------------------------------
export async function executeOsintTransform(params: {
  entity: OsintGraphEntity;
  transformId: string;
  customSource?: CustomOsintSource;
}): Promise<OsintTransformResponse> {
  const started = Date.now();
  const { entity, transformId, customSource } = params;
  const discoveredEntities: OsintGraphEntity[] = [];
  const discoveredEdges: OsintGraphEdge[] = [];
  const notes: string[] = [];

  const addDiscovered = (items: OsintGraphEntity[], edgeLabel: string) => {
    for (const item of items) {
      if (item.id === entity.id) continue;
      discoveredEntities.push(item);
      discoveredEdges.push({
        id: makeEdgeId(entity.id, item.id, edgeLabel),
        source: entity.id,
        target: item.id,
        label: edgeLabel,
        transform: transformId,
      });
    }
  };

  try {
    switch (transformId) {
      case 'dns_records': {
        const res = await queryDnsAndTlsLive(entity.value, entity.type === 'ip' ? 'ip' : entity.type === 'email' ? 'email' : 'domain');
        addDiscovered(res.entities, 'DNS / TLS');
        notes.push(res.finding.summary);
        break;
      }
      case 'crtsh_subdomains': {
        const res = await queryCrtSh(entity.value);
        addDiscovered(res.entities, 'CT Subdomain');
        notes.push(res.finding.summary);
        break;
      }
      case 'rdap_whois': {
        const kind = entity.type === 'ip' ? 'ip' : entity.type === 'asn' ? 'asn' : 'domain';
        const res = await queryRdap(entity.value, kind);
        addDiscovered(res.entities, 'RDAP Owner');
        notes.push(res.finding.summary);
        break;
      }
      case 'shodan_internetdb': {
        const res = await queryShodanInternetDb(entity.value);
        addDiscovered(res.entities, 'Exposed Service');
        notes.push(res.finding.summary);
        break;
      }
      case 'wayback_urls': {
        const res = await queryWaybackCdx(entity.value);
        addDiscovered(res.entities, 'Archived URL');
        notes.push(res.finding.summary);
        break;
      }
      case 'github_intel': {
        const t: OsintType = entity.type === 'username' ? 'username' : entity.type === 'email' ? 'email' : 'domain';
        const res = await queryGitHubIntel(entity.value, t);
        addDiscovered(res.entities, 'GitHub Link');
        notes.push(res.finding.summary);
        break;
      }
      case 'threat_feeds': {
        const t: OsintType =
          entity.type === 'ip' ? 'ip' : entity.type === 'hash' ? 'hash' : entity.type === 'url' ? 'url' : 'domain';
        const [ab, otx] = await Promise.all([queryAbuseCh(entity.value, t), queryAlienVaultOtx(entity.value, t)]);
        addDiscovered(ab.entities, 'Abuse.ch IOC');
        addDiscovered(otx.entities, 'OTX Pulse');
        notes.push(ab.finding.summary, otx.finding.summary);
        break;
      }
      case 'breach_check': {
        const res = await queryXposedOrNot(entity.value);
        addDiscovered(res.entities, 'Breach Exposure');
        notes.push(res.finding.summary);
        break;
      }
      case 'darkweb_mentions': {
        const dw = await executeDarkWebSearch(entity.value);
        addDiscovered(dw.extractedEntities, 'Dark Web Mention');
        notes.push(dw.summary);
        break;
      }
      case 'site_extract': {
        const urlToFetch = /^https?:\/\//i.test(entity.value) ? entity.value : `https://${entity.value}`;
        const syntheticSource: CustomOsintSource = {
          id: 'transform-site-extract',
          name: 'Site URL Extractor',
          kind: 'site_url',
          url: urlToFetch,
          category: 'Web Recon',
          responseType: 'html',
          enabled: true,
          createdAt: new Date().toISOString(),
        };
        const res = await executeCustomSourceQuery(syntheticSource, entity.value);
        addDiscovered(res.entities, 'Linked Resource');
        notes.push(res.finding.summary);
        break;
      }
      case 'custom_source': {
        if (!customSource) {
          throw new Error('Custom source definition is required for custom_source transform.');
        }
        const res = await executeCustomSourceQuery(customSource, entity.value);
        addDiscovered(res.entities, customSource.name);
        notes.push(res.finding.summary);
        break;
      }
      case 'run_all': {
        const autoTransforms: string[] =
          entity.type === 'ip'
            ? ['dns_records', 'shodan_internetdb', 'rdap_whois', 'threat_feeds']
            : entity.type === 'email'
            ? ['dns_records', 'breach_check', 'github_intel']
            : entity.type === 'username'
            ? ['github_intel', 'darkweb_mentions']
            : entity.type === 'url'
            ? ['site_extract', 'dns_records', 'threat_feeds']
            : entity.type === 'hash'
            ? ['threat_feeds', 'darkweb_mentions']
            : ['dns_records', 'crtsh_subdomains', 'rdap_whois', 'shodan_internetdb', 'threat_feeds'];

        const subResults = await Promise.all(
          autoTransforms.map((tid) => executeOsintTransform({ entity, transformId: tid }))
        );
        for (const sr of subResults) {
          discoveredEntities.push(...sr.discoveredEntities);
          discoveredEdges.push(...sr.discoveredEdges);
          if (sr.notes) notes.push(...sr.notes);
        }
        break;
      }
      default:
        throw new Error(`Unknown transform ID: ${transformId}`);
    }

    const uniqueEntities = Array.from(new Map(discoveredEntities.map((e) => [e.id, e])).values());
    const uniqueEdges = Array.from(new Map(discoveredEdges.map((e) => [e.id, e])).values());

    return {
      transformId,
      sourceEntityId: entity.id,
      discoveredEntities: uniqueEntities,
      discoveredEdges: uniqueEdges,
      summary:
        uniqueEntities.length > 0
          ? `Discovered ${uniqueEntities.length} new linked entit${uniqueEntities.length === 1 ? 'y' : 'ies'} via ${transformId}.`
          : `Transform "${transformId}" completed with no new linked entities.`,
      sourceStatus: uniqueEntities.length > 0 ? 'ok' : 'empty',
      elapsedMs: Date.now() - started,
      notes,
    };
  } catch (err: any) {
    return {
      transformId,
      sourceEntityId: entity.id,
      discoveredEntities: [],
      discoveredEdges: [],
      summary: err?.message || 'Transform execution failed.',
      sourceStatus: 'error',
      elapsedMs: Date.now() - started,
      notes: [err?.message || 'Error'],
    };
  }
}

// ---------------------------------------------------------------------------
// Dedicated Onion Search Engine Integration (Clearnet Tor Service Indexers)
// ---------------------------------------------------------------------------
const CRITICAL_ONION_KEYWORDS = [
  'ransom', 'ransomware', 'extortion', 'leak', 'leaked', 'dump', 'stealer', 'infostealer',
  'combo', 'combolist', 'exploit', '0day', 'zero-day', 'botnet', 'rat ', 'c2', 'malware',
  'carding', 'cvv', 'fullz', 'credential', 'passwords', 'database dump', 'breach',
];
const HIGH_ONION_KEYWORDS = [
  'market', 'marketplace', 'vendor', 'escrow', 'phish', 'clone', 'hack', 'hacker',
  'forum', 'paste', 'dox', 'shell', 'access', 'rdp', 'logs', 'darknet', 'anonymous',
];
const LOW_TRUSTED_ONION_MARKERS = [
  'duckduckgo', 'proton', 'bbc', 'propublica', 'torproject', 'nytimes', 'cia', 'facebook',
  'debian', 'archlinux', 'riseup', 'securedrop', 'wikimedia', 'cloudflare', 'brave',
];

function defangOnionAddress(rawOnion: string): string {
  return rawOnion.replace(/\.onion/gi, '[.]onion').replace(/^https?:\/\//i, 'hxxp://');
}

function classifyOnionResultRisk(
  title: string,
  snippet: string,
  onionDomain: string
): {
  riskLevel: OnionSearchResultItem['riskLevel'];
  riskFlags: string[];
  riskReason: string;
  detectedKeywords: string[];
  onionVersion: OnionSearchResultItem['onionVersion'];
  addressEntropyValid: boolean;
} {
  const host = onionDomain.toLowerCase().split('/')[0];
  const labelPart = host.replace(/\.onion$/i, '');
  const isV3 = /^[a-z2-7]{56}$/.test(labelPart);
  const isV2 = /^[a-z2-7]{16}$/.test(labelPart);
  const onionVersion: OnionSearchResultItem['onionVersion'] = isV3 ? 'v3' : isV2 ? 'v2' : 'unknown';

  const haystack = `${title} ${snippet} ${host}`.toLowerCase();
  const criticalHits = CRITICAL_ONION_KEYWORDS.filter((kw) => haystack.includes(kw));
  const highHits = HIGH_ONION_KEYWORDS.filter((kw) => haystack.includes(kw));
  const trustedHits = LOW_TRUSTED_ONION_MARKERS.filter((kw) => haystack.includes(kw));
  const detectedKeywords = Array.from(new Set([...criticalHits, ...highHits])).map((k) => k.trim());

  const riskFlags: string[] = [];
  if (isV2) {
    riskFlags.push('Deprecated Tor v2 Address (Insecure / Retired)');
  }
  if (criticalHits.length > 0) {
    riskFlags.push(`Critical Threat Terms: ${criticalHits.slice(0, 3).join(', ')}`);
  }
  if (highHits.length > 0) {
    riskFlags.push(`Elevated Darknet Risk Terms: ${highHits.slice(0, 3).join(', ')}`);
  }
  if (onionVersion === 'unknown') {
    riskFlags.push('Non-Standard Onion Host Format');
  }

  let riskLevel: OnionSearchResultItem['riskLevel'] = 'Medium';
  let riskReason =
    'Unverified Tor hidden service indexed on the clearnet. Content, operator identity, and safety cannot be independently guaranteed.';

  if (criticalHits.length > 0) {
    riskLevel = 'Critical';
    riskReason = `Listing references high-severity threat activity (${criticalHits.slice(0, 3).join(', ')}). Treat as hostile; inspect metadata only inside this isolated sandbox.`;
  } else if (highHits.length > 0 || isV2) {
    riskLevel = 'High';
    riskReason = isV2
      ? 'Uses retired 16-character Tor v2 addressing or elevated darknet marketplace/forum terminology. High phishing and impersonation risk.'
      : `Contains elevated darknet risk indicators (${highHits.slice(0, 3).join(', ')}). High probability of credential harvesting, scams, or malicious payloads.`;
  } else if (trustedHits.length > 0 && isV3) {
    riskLevel = 'Low';
    riskReason = `Valid v3 .onion listing referencing a well-known organization (${trustedHits[0]}). Still verify cryptographic address authenticity against the official clearnet publisher before trust.`;
    riskFlags.push('Verify Official Publisher Mirror');
  } else {
    riskFlags.push('Unverified Third-Party Hidden Service');
  }

  return {
    riskLevel,
    riskFlags,
    riskReason,
    detectedKeywords,
    onionVersion,
    addressEntropyValid: isV3,
  };
}

async function queryAhmiaOnionEngine(query: string): Promise<{
  status: OnionSearchEngineStatus;
  results: OnionSearchResultItem[];
}> {
  const started = Date.now();
  const endpoint = `https://ahmia.fi/search/?q=${encodeURIComponent(query)}`;
  try {
    const res = await axios.get(endpoint, {
      timeout: 7000,
      maxContentLength: MAX_RESPONSE_BYTES,
      validateStatus: () => true,
      responseType: 'text',
      headers: {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || typeof res.data !== 'string') {
      return {
        status: {
          id: 'ahmia',
          name: 'Ahmia.fi Tor Index',
          endpoint: 'ahmia.fi',
          status: 'error',
          matches: 0,
          elapsedMs,
          note: `HTTP ${res.status}`,
        },
        results: [],
      };
    }

    const html = res.data;
    const blocks = html.match(/<li[^>]+class=["'][^"']*result[^"']*["'][^>]*>[\s\S]*?<\/li>/gi) || [];
    const results: OnionSearchResultItem[] = [];
    const seen = new Set<string>();

    for (const block of blocks.slice(0, 18)) {
      const onionMatch = block.match(/([a-z2-7]{16,56}\.onion)(\/[^\s"'<>]*)?/i);
      const citeMatch = block.match(/<cite[^>]*>([\s\S]*?)<\/cite>/i);
      const titleMatch = block.match(/<h4[^>]*>([\s\S]*?)<\/h4>/i) || block.match(/<a[^>]*>([\s\S]*?)<\/a>/i);
      const descMatch = block.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
      const timeMatch = block.match(/<span[^>]+class=["'][^"']*lastSeen[^"']*["'][^>]*>([\s\S]*?)<\/span>/i);

      const rawDomain = (onionMatch?.[1] || stripHtmlTags(citeMatch?.[1] || '').split('/')[0]).trim().toLowerCase();
      if (!rawDomain || !rawDomain.endsWith('.onion') || seen.has(rawDomain)) continue;
      seen.add(rawDomain);

      const onionPath = (onionMatch?.[2] || '/').slice(0, 120);
      const title = (stripHtmlTags(titleMatch?.[1] || '') || rawDomain).slice(0, 140);
      const snippet = (stripHtmlTags(descMatch?.[1] || '') || `Tor hidden service indexed on Ahmia.fi matching "${query}".`).slice(0, 320);
      const lastSeen = stripHtmlTags(timeMatch?.[1] || '') || undefined;
      const risk = classifyOnionResultRisk(title, snippet, rawDomain);

      results.push({
        id: `onion-ahmia-${crypto.createHash('sha1').update(`${rawDomain}${onionPath}`).digest('hex').slice(0, 10)}`,
        engineId: 'ahmia',
        engineName: 'Ahmia.fi Tor Index',
        title,
        onionDomain: rawDomain,
        onionPath,
        defangedAddress: defangOnionAddress(`${rawDomain}${onionPath === '/' ? '' : onionPath}`),
        onionVersion: risk.onionVersion,
        snippet,
        lastSeen,
        riskLevel: risk.riskLevel,
        riskFlags: risk.riskFlags,
        riskReason: risk.riskReason,
        clearnetRefUrl: endpoint,
        sandboxMetadata: {
          contentSanitized: true,
          directNavigationBlocked: true,
          detectedKeywords: risk.detectedKeywords,
          addressEntropyValid: risk.addressEntropyValid,
        },
      });
    }

    return {
      status: {
        id: 'ahmia',
        name: 'Ahmia.fi Tor Index',
        endpoint: 'ahmia.fi',
        status: results.length > 0 ? 'ok' : 'no_match',
        matches: results.length,
        elapsedMs,
        note: results.length === 0 ? 'No matching hidden services indexed' : undefined,
      },
      results,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'ahmia',
        name: 'Ahmia.fi Tor Index',
        endpoint: 'ahmia.fi',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'Indexer unreachable',
      },
      results: [],
    };
  }
}

async function queryOnionlandEngine(query: string): Promise<{
  status: OnionSearchEngineStatus;
  results: OnionSearchResultItem[];
}> {
  const started = Date.now();
  const endpoint = `https://onionlandsearchengine.com/search?q=${encodeURIComponent(query)}`;
  try {
    const res = await axios.get(endpoint, {
      timeout: 7000,
      maxContentLength: MAX_RESPONSE_BYTES,
      validateStatus: () => true,
      responseType: 'text',
      headers: {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || typeof res.data !== 'string') {
      return {
        status: {
          id: 'onionland',
          name: 'Onionland Search',
          endpoint: 'onionlandsearchengine.com',
          status: 'error',
          matches: 0,
          elapsedMs,
          note: `HTTP ${res.status}`,
        },
        results: [],
      };
    }

    const html = res.data;
    const results: OnionSearchResultItem[] = [];
    const seen = new Set<string>();

    // Extract .onion matches along with surrounding title/description context
    const blockMatches = html.match(/<div[^>]+class=["'][^"']*result-block[^"']*["'][^>]*>[\s\S]*?<\/div>\s*<\/div>/gi) || [];
    for (const block of blockMatches.slice(0, 14)) {
      const onionMatch = block.match(/([a-z2-7]{16,56}\.onion)(\/[^\s"'<>]*)?/i);
      if (!onionMatch) continue;
      const rawDomain = onionMatch[1].toLowerCase();
      if (seen.has(rawDomain)) continue;
      seen.add(rawDomain);

      const onionPath = (onionMatch[2] || '/').slice(0, 120);
      const titleMatch = block.match(/<div[^>]+class=["'][^"']*title[^"']*["'][^>]*>([\s\S]*?)<\/div>/i) || block.match(/<a[^>]*>([\s\S]*?)<\/a>/i);
      const descMatch = block.match(/<div[^>]+class=["'][^"']*desc[^"']*["'][^>]*>([\s\S]*?)<\/div>/i) || block.match(/<p[^>]*>([\s\S]*?)<\/p>/i);

      const title = (stripHtmlTags(titleMatch?.[1] || '') || rawDomain).slice(0, 140);
      const snippet = (stripHtmlTags(descMatch?.[1] || '') || `Indexed on Onionland Search for "${query}".`).slice(0, 320);
      const risk = classifyOnionResultRisk(title, snippet, rawDomain);

      results.push({
        id: `onion-ol-${crypto.createHash('sha1').update(`${rawDomain}${onionPath}`).digest('hex').slice(0, 10)}`,
        engineId: 'onionland',
        engineName: 'Onionland Search',
        title,
        onionDomain: rawDomain,
        onionPath,
        defangedAddress: defangOnionAddress(`${rawDomain}${onionPath === '/' ? '' : onionPath}`),
        onionVersion: risk.onionVersion,
        snippet,
        riskLevel: risk.riskLevel,
        riskFlags: risk.riskFlags,
        riskReason: risk.riskReason,
        clearnetRefUrl: endpoint,
        sandboxMetadata: {
          contentSanitized: true,
          directNavigationBlocked: true,
          detectedKeywords: risk.detectedKeywords,
          addressEntropyValid: risk.addressEntropyValid,
        },
      });
    }

    // Fallback generic .onion scan if markup layout shifted
    if (results.length === 0) {
      const bareMatches = Array.from(new Set<string>(html.match(/\b[a-z2-7]{56}\.onion\b/gi) || [])).slice(0, 10);
      for (const dom of bareMatches) {
        const lowerDom = dom.toLowerCase();
        const risk = classifyOnionResultRisk(lowerDom, `Indexed on Onionland Search for "${query}".`, lowerDom);
        results.push({
          id: `onion-ol-${crypto.createHash('sha1').update(lowerDom).digest('hex').slice(0, 10)}`,
          engineId: 'onionland',
          engineName: 'Onionland Search',
          title: lowerDom,
          onionDomain: lowerDom,
          onionPath: '/',
          defangedAddress: defangOnionAddress(lowerDom),
          onionVersion: risk.onionVersion,
          snippet: `Tor v3 hidden service indexed on Onionland Search matching query "${query}".`,
          riskLevel: risk.riskLevel,
          riskFlags: risk.riskFlags,
          riskReason: risk.riskReason,
          clearnetRefUrl: endpoint,
          sandboxMetadata: {
            contentSanitized: true,
            directNavigationBlocked: true,
            detectedKeywords: risk.detectedKeywords,
            addressEntropyValid: risk.addressEntropyValid,
          },
        });
      }
    }

    return {
      status: {
        id: 'onionland',
        name: 'Onionland Search',
        endpoint: 'onionlandsearchengine.com',
        status: results.length > 0 ? 'ok' : 'no_match',
        matches: results.length,
        elapsedMs,
        note: results.length === 0 ? 'No matching listings returned' : undefined,
      },
      results,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'onionland',
        name: 'Onionland Search',
        endpoint: 'onionlandsearchengine.com',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'Indexer unreachable',
      },
      results: [],
    };
  }
}

async function queryTorTaxiDirectory(query: string): Promise<{
  status: OnionSearchEngineStatus;
  results: OnionSearchResultItem[];
}> {
  const started = Date.now();
  const endpoint = 'https://tor.taxi/';
  const qLower = query.trim().toLowerCase();
  try {
    const res = await axios.get(endpoint, {
      timeout: 6500,
      maxContentLength: MAX_RESPONSE_BYTES,
      validateStatus: () => true,
      responseType: 'text',
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html',
      },
    });
    const elapsedMs = Date.now() - started;

    if (res.status !== 200 || typeof res.data !== 'string') {
      return {
        status: {
          id: 'tor_taxi',
          name: 'Tor.taxi Directory Index',
          endpoint: 'tor.taxi',
          status: 'error',
          matches: 0,
          elapsedMs,
          note: `HTTP ${res.status}`,
        },
        results: [],
      };
    }

    const html = res.data;
    const anchorMatches = Array.from(html.matchAll(/<a[^>]+href=["'](https?:\/\/([a-z2-7]{16,56}\.onion)([^"']*))["'][^>]*>([\s\S]*?)<\/a>/gi));
    const results: OnionSearchResultItem[] = [];
    const seen = new Set<string>();

    for (const m of anchorMatches) {
      const domain = String(m[2] || '').toLowerCase();
      const path = String(m[3] || '/') || '/';
      const label = stripHtmlTags(String(m[4] || '')) || domain;
      if (!domain || seen.has(domain)) continue;
      if (!label.toLowerCase().includes(qLower) && !domain.includes(qLower)) continue;
      seen.add(domain);

      const snippet = `Listed in Tor.taxi clearnet Tor hidden service directory under "${label}". Verify PGP/official mirror before interacting.`;
      const risk = classifyOnionResultRisk(label, snippet, domain);

      results.push({
        id: `onion-taxi-${crypto.createHash('sha1').update(domain).digest('hex').slice(0, 10)}`,
        engineId: 'tor_taxi',
        engineName: 'Tor.taxi Directory Index',
        title: label.slice(0, 120),
        onionDomain: domain,
        onionPath: path.slice(0, 100),
        defangedAddress: defangOnionAddress(`${domain}${path === '/' ? '' : path}`),
        onionVersion: risk.onionVersion,
        snippet,
        riskLevel: risk.riskLevel,
        riskFlags: risk.riskFlags,
        riskReason: risk.riskReason,
        clearnetRefUrl: endpoint,
        sandboxMetadata: {
          contentSanitized: true,
          directNavigationBlocked: true,
          detectedKeywords: risk.detectedKeywords,
          addressEntropyValid: risk.addressEntropyValid,
        },
      });
      if (results.length >= 10) break;
    }

    return {
      status: {
        id: 'tor_taxi',
        name: 'Tor.taxi Directory Index',
        endpoint: 'tor.taxi',
        status: results.length > 0 ? 'ok' : 'no_match',
        matches: results.length,
        elapsedMs,
        note: results.length === 0 ? 'No matching directory entries' : undefined,
      },
      results,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'tor_taxi',
        name: 'Tor.taxi Directory Index',
        endpoint: 'tor.taxi',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'Directory unavailable',
      },
      results: [],
    };
  }
}

async function queryTorOnionooRelays(query: string): Promise<{
  status: OnionSearchEngineStatus;
  results: OnionSearchResultItem[];
}> {
  const started = Date.now();
  const endpoint = `https://onionoo.torproject.org/summary?search=${encodeURIComponent(query)}&limit=8`;
  try {
    const res = await axios.get(endpoint, {
      timeout: 6500,
      validateStatus: () => true,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    });
    const elapsedMs = Date.now() - started;

    const relays: any[] = Array.isArray(res.data?.relays) ? res.data.relays : [];
    if (res.status !== 200 || relays.length === 0) {
      return {
        status: {
          id: 'onionoo_relays',
          name: 'Tor Onionoo Relay Directory',
          endpoint: 'onionoo.torproject.org',
          status: res.status === 200 ? 'no_match' : 'error',
          matches: 0,
          elapsedMs,
          note: res.status === 200 ? 'No Tor relays matched nickname/IP/fingerprint' : `HTTP ${res.status}`,
        },
        results: [],
      };
    }

    const results: OnionSearchResultItem[] = relays.slice(0, 8).map((r) => {
      const nick = String(r.n || 'UnnamedRelay');
      const fp = String(r.f || '');
      const addrs: string[] = Array.isArray(r.a) ? r.a.map(String) : [];
      const running = Boolean(r.r);
      const primaryAddr = addrs[0] || fp.slice(0, 16);

      return {
        id: `onion-relay-${fp.slice(0, 12) || crypto.randomBytes(4).toString('hex')}`,
        engineId: 'onionoo_relays',
        engineName: 'Tor Onionoo Relay Directory',
        title: `Tor Relay: ${nick} (${running ? 'Running' : 'Offline'})`,
        onionDomain: primaryAddr,
        onionPath: `/fingerprint/${fp}`,
        defangedAddress: `${primaryAddr.replace(/\./g, '[.]')} (FP: ${fp.slice(0, 12)}…)`,
        onionVersion: 'relay',
        snippet: `Official Tor consensus relay "${nick}" · Fingerprint: ${fp} · Addresses: ${addrs.join(', ') || 'N/A'} · Status: ${running ? 'Active in consensus' : 'Not currently running'}.`,
        riskLevel: 'Low',
        riskFlags: [running ? 'Active Tor Consensus Relay' : 'Inactive Tor Relay', 'Anonymization Infrastructure'],
        riskReason:
          'Public Tor network relay node indexed by Tor Project Onionoo. Monitor for anonymized egress or C2 proxy correlation in network logs.',
        clearnetRefUrl: `https://metrics.torproject.org/rs.html#details/${encodeURIComponent(fp)}`,
        sandboxMetadata: {
          contentSanitized: true,
          directNavigationBlocked: true,
          detectedKeywords: [],
          addressEntropyValid: true,
        },
      };
    });

    return {
      status: {
        id: 'onionoo_relays',
        name: 'Tor Onionoo Relay Directory',
        endpoint: 'onionoo.torproject.org',
        status: 'ok',
        matches: results.length,
        elapsedMs,
      },
      results,
    };
  } catch (err: any) {
    return {
      status: {
        id: 'onionoo_relays',
        name: 'Tor Onionoo Relay Directory',
        endpoint: 'onionoo.torproject.org',
        status: 'error',
        matches: 0,
        elapsedMs: Date.now() - started,
        note: err?.message || 'Onionoo API unreachable',
      },
      results: [],
    };
  }
}

export async function executeOnionSearch(
  query: string,
  requestedEngines?: OnionSearchEngineId[]
): Promise<OnionSearchResponse> {
  const clean = query.trim();
  if (!clean) {
    throw new Error('Onion search query cannot be empty.');
  }

  const activeEngines = new Set<OnionSearchEngineId>(
    requestedEngines && requestedEngines.length > 0
      ? requestedEngines
      : ['ahmia', 'onionland', 'tor_taxi', 'onionoo_relays']
  );

  const engineStatuses: OnionSearchEngineStatus[] = [];
  const allResults: OnionSearchResultItem[] = [];
  const jobs: Promise<void>[] = [];

  if (activeEngines.has('ahmia')) {
    jobs.push(
      queryAhmiaOnionEngine(clean).then(({ status, results }) => {
        engineStatuses.push(status);
        allResults.push(...results);
      })
    );
  }
  if (activeEngines.has('onionland')) {
    jobs.push(
      queryOnionlandEngine(clean).then(({ status, results }) => {
        engineStatuses.push(status);
        allResults.push(...results);
      })
    );
  }
  if (activeEngines.has('tor_taxi')) {
    jobs.push(
      queryTorTaxiDirectory(clean).then(({ status, results }) => {
        engineStatuses.push(status);
        allResults.push(...results);
      })
    );
  }
  if (activeEngines.has('onionoo_relays')) {
    jobs.push(
      queryTorOnionooRelays(clean).then(({ status, results }) => {
        engineStatuses.push(status);
        allResults.push(...results);
      })
    );
  }

  await Promise.all(jobs);

  // Sort results by severity (Critical -> High -> Medium -> Low)
  const riskRank: Record<OnionSearchResultItem['riskLevel'], number> = {
    Critical: 4,
    High: 3,
    Medium: 2,
    Low: 1,
  };
  allResults.sort((a, b) => riskRank[b.riskLevel] - riskRank[a.riskLevel]);

  let highestRisk: OnionSearchResponse['highestRisk'] = 'Clean';
  if (allResults.length > 0) {
    highestRisk = allResults[0].riskLevel;
  }

  const extractedEntities: OsintGraphEntity[] = allResults.slice(0, 15).map((r) =>
    createEntity(r.onionVersion === 'relay' ? 'ip' : 'onion', r.onionDomain, r.engineName, {
      label: r.title.slice(0, 44),
      riskLevel: r.riskLevel,
      properties: {
        onionVersion: r.onionVersion,
        defanged: r.defangedAddress,
        riskFlags: r.riskFlags,
      },
    })
  );

  return {
    query: clean,
    timestamp: new Date().toISOString(),
    totalMatches: allResults.length,
    highestRisk,
    engines: engineStatuses,
    results: allResults,
    extractedEntities: Array.from(new Map(extractedEntities.map((e) => [e.id, e])).values()),
    safetyNotice:
      'All results are retrieved via clearnet Tor search indexers, stripped of HTML/scripts, defanged by default, and isolated in a read-only sandbox. No direct Tor hidden-service connections are opened.',
  };
}

