import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import path from 'node:path';
import axios from 'axios';
import {
  runDockerSandboxAnalysis,
  type DockerSandboxAnalysisResult,
  type DockerSandboxProfile,
} from './dockerSandboxService.server.ts';

export type ServiceVerdict =
  | 'malicious'
  | 'suspicious'
  | 'test_signature'
  | 'clean'
  | 'trusted'
  | 'unknown'
  | 'unconfigured'
  | 'error';

export interface ServiceReport {
  service: string;
  category: string;
  configured: boolean;
  queried: boolean;
  status: ServiceVerdict;
  summary: string;
  scoreImpact?: number;
  details?: Record<string, any>;
}

export interface ThreatScoreBreakdownItem {
  source: string;
  category: string;
  points: number;
  status: ServiceVerdict;
  reason: string;
}

export interface EngineResult {
  name: string;
  source: string;
  infected: boolean;
  detected?: boolean;
  verdict: 'Malicious' | 'Suspicious' | 'Test Signature' | 'Clean' | 'Trusted' | 'Unindexed';
  threatName: string | null;
  detail?: string;
  definitionTime?: string | null;
}

function buildThreatScoreBreakdown(
  services: ServiceReport[],
  extraItems: ThreatScoreBreakdownItem[] = []
): ThreatScoreBreakdownItem[] {
  const fromServices: ThreatScoreBreakdownItem[] = services
    .filter((s) => s.queried || s.status === 'error')
    .map((s) => ({
      source: s.service,
      category: s.category,
      points: s.scoreImpact ?? 0,
      status: s.status,
      reason: s.summary,
    }));
  return [...extraItems, ...fromServices].sort((a, b) => b.points - a.points);
}

function sortEnginesFlaggedFirst(engines: EngineResult[]): EngineResult[] {
  return [...engines].sort((a, b) => {
    if (a.infected !== b.infected) return a.infected ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}

export interface AnalyzeFileOptions {
  fileBuffer: Buffer;
  fileName: string;
  enableCdr: boolean;
  enableDockerSandbox?: boolean;
  sandboxProfile?: DockerSandboxProfile;
  metadefenderApiKey?: string;
  filescanApiKey?: string;
  vtApiKey?: string;
  abusechApiKey?: string;
}

export interface AnalyzeUrlOptions {
  url: string;
  metadefenderApiKey?: string;
  filescanApiKey?: string;
  vtApiKey?: string;
  abusechApiKey?: string;
}

export interface AnalyzeHashOptions {
  hash: string;
  metadefenderApiKey?: string;
  filescanApiKey?: string;
  vtApiKey?: string;
  abusechApiKey?: string;
}

const EICAR_SIGNATURE =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const EICAR_MD5 = '44d88612fea8a8f36de82e1278abb02f';
const EICAR_SHA1 = '3395856ce81f2b7382dee72602f798b642f14140';
const EICAR_SHA256 =
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

const EICAR_DOMAINS = new Set(['eicar.org', 'www.eicar.org', 'secure.eicar.org']);

function isEicarDomain(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  return EICAR_DOMAINS.has(clean) || clean.endsWith('.eicar.org');
}

function normalizeUrlInput(raw: string): {
  normalizedUrl: string;
  hostname: string;
  pathname: string;
  isIp: boolean;
} {
  let candidate = raw.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  const parsed = new URL(candidate);
  const hostname = parsed.hostname.toLowerCase();
  const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':');
  return {
    normalizedUrl: parsed.toString(),
    hostname,
    pathname: parsed.pathname || '/',
    isIp,
  };
}

function isPublicIp(ip: string): boolean {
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

async function resolveTxtDoH(name: string, timeoutMs = 3000): Promise<string[]> {
  try {
    const res = await axios.get(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`,
      { timeout: timeoutMs }
    );
    const answers = res.data?.Answer;
    if (!Array.isArray(answers)) return [];
    return answers
      .filter((a: any) => a.type === 16 && typeof a.data === 'string')
      .map((a: any) => a.data.replace(/^"|"$/g, '').trim());
  } catch {
    return [];
  }
}

async function resolveADoH(name: string, timeoutMs = 3000): Promise<string[]> {
  try {
    const res = await axios.get(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=A`,
      { timeout: timeoutMs }
    );
    const answers = res.data?.Answer;
    if (!Array.isArray(answers)) return [];
    return answers
      .filter((a: any) => a.type === 1 && typeof a.data === 'string')
      .map((a: any) => a.data.trim());
  } catch {
    return [];
  }
}

/**
 * Team Cymru Malware Hash Registry (zero-auth DNS TXT lookup).
 * Supports MD5, SHA-1, and SHA-256.
 * Response format: "<last_seen_unix_epoch> <av_detection_pct>"
 */
async function queryTeamCymruMhr(hash: string): Promise<ServiceReport> {
  const cleanHash = hash.toLowerCase().trim();
  const txts = await resolveTxtDoH(`${cleanHash}.malware.hash.cymru.com`, 3000);
  if (txts.length === 0) {
    return {
      service: 'Team Cymru MHR',
      category: 'Multi-AV Hash Registry',
      configured: true,
      queried: true,
      status: 'clean',
      summary: 'Hash not present in Team Cymru Malware Hash Registry.',
    };
  }
  const parts = txts[0].split(/\s+/);
  const epoch = Number(parts[0]);
  const pct = Number(parts[1] ?? 0);
  const lastSeen = Number.isFinite(epoch) && epoch > 0 ? new Date(epoch * 1000).toISOString() : undefined;

  return {
    service: 'Team Cymru MHR',
    category: 'Multi-AV Hash Registry',
    configured: true,
    queried: true,
    status: pct > 0 ? 'malicious' : 'clean',
    summary:
      pct > 0
        ? `Detected by ~${pct}% of AV engines in Team Cymru MHR.`
        : 'Listed with 0% AV detection.',
    scoreImpact: pct > 0 ? Math.max(40, pct) : 0,
    details: { detectionPercent: pct, lastSeen },
  };
}

/**
 * CIRCL Hashlookup (zero-auth NSRL + KnownMalicious registry).
 */
async function queryCirclHashlookup(
  algo: 'md5' | 'sha1' | 'sha256',
  hash: string
): Promise<ServiceReport> {
  try {
    const res = await axios.get(
      `https://hashlookup.circl.lu/lookup/${algo}/${encodeURIComponent(hash.toLowerCase())}`,
      { timeout: 4000, validateStatus: (s) => s === 200 || s === 404 }
    );
    if (res.status === 404 || !res.data) {
      return {
        service: 'CIRCL Hashlookup',
        category: 'NSRL & Threat Hash DB',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: 'Hash not indexed in CIRCL Hashlookup (NSRL / Malshare).',
      };
    }

    const d = res.data;
    if (d.KnownMalicious) {
      return {
        service: 'CIRCL Hashlookup',
        category: 'NSRL & Threat Hash DB',
        configured: true,
        queried: true,
        status: 'malicious',
        summary: `Flagged KnownMalicious (${d.KnownMalicious})${d.FileName ? ` as "${d.FileName}"` : ''}.`,
        scoreImpact: 90,
        details: {
          knownMalicious: d.KnownMalicious,
          fileName: d.FileName,
          fileSize: d.FileSize,
        },
      };
    }

    return {
      service: 'CIRCL Hashlookup',
      category: 'NSRL & Threat Hash DB',
      configured: true,
      queried: true,
      status: 'trusted',
      summary: `Verified known-good software hash${d.FileName ? ` (${d.FileName})` : ''}${d.ProductCode?.ProductName ? ` — ${d.ProductCode.ProductName}` : ''}.`,
      scoreImpact: 0,
      details: {
        fileName: d.FileName,
        product: d.ProductCode?.ProductName,
        trust: d['hashlookup:trust'],
      },
    };
  } catch (err: any) {
    return {
      service: 'CIRCL Hashlookup',
      category: 'NSRL & Threat Hash DB',
      configured: true,
      queried: false,
      status: 'error',
      summary: `CIRCL Hashlookup unreachable: ${err.message}`,
    };
  }
}

/**
 * OPSWAT MetaDefender Cloud v4 Hash Lookup.
 */
async function queryOpswatHash(hash: string, apiKey?: string): Promise<ServiceReport> {
  if (!apiKey) {
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: '30+ Multi-AV Cloud',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure METADEFENDER_API_KEY to query 30+ live cloud AV engines.',
    };
  }
  try {
    const res = await axios.get(
      `https://api.metadefender.com/v4/hash/${encodeURIComponent(hash)}`,
      {
        headers: { apikey: apiKey },
        timeout: 6000,
        validateStatus: (s) => s === 200 || s === 404,
      }
    );
    if (res.status === 404) {
      return {
        service: 'OPSWAT MetaDefender Cloud',
        category: '30+ Multi-AV Cloud',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: 'No cached hash report in MetaDefender Cloud.',
      };
    }
    const scanResults = res.data?.scan_results || {};
    const detected = Number(scanResults.total_detected_avs || 0);
    const totalAvs = Number(scanResults.total_avs || 0);
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: '30+ Multi-AV Cloud',
      configured: true,
      queried: true,
      status: detected > 0 ? 'malicious' : 'clean',
      summary:
        detected > 0
          ? `${detected}/${totalAvs} AV engines flagged malicious (${scanResults.scan_all_result_a || 'Infected'}).`
          : `0/${totalAvs} AV engines flagged malicious.`,
      scoreImpact: totalAvs > 0 && detected > 0 ? Math.min(100, Math.round((detected / totalAvs) * 100) + 25) : 0,
      details: {
        detected,
        totalAvs,
        scanDetails: scanResults.scan_details || null,
        fileInfo: res.data?.file_info || null,
      },
    };
  } catch (err: any) {
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: '30+ Multi-AV Cloud',
      configured: true,
      queried: false,
      status: 'error',
      summary: `MetaDefender API error: ${err.response?.data?.error?.messages?.[0] || err.message}`,
    };
  }
}

/**
 * VirusTotal API v3 Hash Lookup.
 */
async function queryVirusTotalHash(hash: string, vtApiKey?: string): Promise<ServiceReport> {
  if (!vtApiKey) {
    return {
      service: 'VirusTotal v3',
      category: '70+ AV & Sandbox Intel',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure VT_API_KEY to cross-check 70+ VirusTotal engines.',
    };
  }
  try {
    const res = await axios.get(
      `https://www.virustotal.com/api/v3/files/${encodeURIComponent(hash)}`,
      {
        headers: { 'x-apikey': vtApiKey },
        timeout: 6000,
        validateStatus: (s) => s === 200 || s === 404,
      }
    );
    if (res.status === 404) {
      return {
        service: 'VirusTotal v3',
        category: '70+ AV & Sandbox Intel',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: 'Hash not found in VirusTotal database.',
      };
    }
    const attrs = res.data?.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const total =
      malicious +
      suspicious +
      Number(stats.harmless || 0) +
      Number(stats.undetected || 0);

    return {
      service: 'VirusTotal v3',
      category: '70+ AV & Sandbox Intel',
      configured: true,
      queried: true,
      status: malicious > 0 ? 'malicious' : suspicious > 0 ? 'suspicious' : 'clean',
      summary:
        malicious > 0
          ? `${malicious}/${total} engines flagged malicious (${attrs.popular_threat_classification?.suggested_threat_label || 'Threat'}).`
          : `0/${total} engines flagged malicious.`,
      scoreImpact: malicious > 0 ? Math.min(100, malicious * 4 + 20) : suspicious > 0 ? 35 : 0,
      details: {
        malicious,
        suspicious,
        total,
        threatLabel: attrs.popular_threat_classification?.suggested_threat_label,
        results: attrs.last_analysis_results || null,
      },
    };
  } catch (err: any) {
    return {
      service: 'VirusTotal v3',
      category: '70+ AV & Sandbox Intel',
      configured: true,
      queried: false,
      status: 'error',
      summary: `VirusTotal API error: ${err.message}`,
    };
  }
}

/**
 * abuse.ch MalwareBazaar Hash Lookup (requires optional Auth-Key).
 */
async function queryMalwareBazaarHash(hash: string, abusechKey?: string): Promise<ServiceReport> {
  if (!abusechKey) {
    return {
      service: 'abuse.ch MalwareBazaar',
      category: 'Malware Sample Feed',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure ABUSECH_AUTH_KEY to query MalwareBazaar sample intel.',
    };
  }
  try {
    const params = new URLSearchParams({ query: 'get_info', hash });
    const res = await axios.post('https://mb-api.abuse.ch/api/v1/', params.toString(), {
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Auth-Key': abusechKey,
      },
      timeout: 5000,
    });
    if (res.data?.query_status === 'ok' && Array.isArray(res.data.data) && res.data.data.length > 0) {
      const sample = res.data.data[0];
      return {
        service: 'abuse.ch MalwareBazaar',
        category: 'Malware Sample Feed',
        configured: true,
        queried: true,
        status: 'malicious',
        summary: `Matched MalwareBazaar sample: ${sample.signature || sample.file_name || 'Malware'} (${sample.file_type || 'binary'}).`,
        scoreImpact: 95,
        details: {
          signature: sample.signature,
          tags: sample.tags,
          fileType: sample.file_type,
        },
      };
    }
    return {
      service: 'abuse.ch MalwareBazaar',
      category: 'Malware Sample Feed',
      configured: true,
      queried: true,
      status: 'clean',
      summary: 'Not listed in abuse.ch MalwareBazaar.',
    };
  } catch (err: any) {
    return {
      service: 'abuse.ch MalwareBazaar',
      category: 'Malware Sample Feed',
      configured: true,
      queried: false,
      status: 'error',
      summary: `MalwareBazaar error: ${err.message}`,
    };
  }
}

/**
 * Spamhaus DBL + SURBL Multi-DNSBL domain check (zero-auth).
 */
async function queryDomainDnsbls(hostname: string, isIp: boolean): Promise<ServiceReport> {
  if (isIp) {
    return {
      service: 'Spamhaus DBL & SURBL',
      category: 'DNS Domain Blocklists',
      configured: true,
      queried: false,
      status: 'unknown',
      summary: 'Domain blocklists skipped for raw IP target.',
    };
  }
  const [dblAns, surblAns] = await Promise.all([
    resolveADoH(`${hostname}.dbl.spamhaus.org`, 2500),
    resolveADoH(`${hostname}.multi.surbl.org`, 2500),
  ]);

  // Spamhaus DBL valid codes are 127.0.1.x (ignore 127.255.255.x resolver errors)
  const validDbl = dblAns.filter((ip) => ip.startsWith('127.0.1.'));
  // SURBL valid codes are 127.0.0.x (ignore 127.0.0.1 administrative error if bitmask=0)
  const validSurbl = surblAns.filter((ip) => /^127\.0\.0\.([2-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])$/.test(ip));

  const hits: string[] = [];
  if (validDbl.length > 0) hits.push(`Spamhaus DBL (${validDbl.join(', ')})`);
  if (validSurbl.length > 0) hits.push(`SURBL (${validSurbl.join(', ')})`);

  if (hits.length > 0) {
    return {
      service: 'Spamhaus DBL & SURBL',
      category: 'DNS Domain Blocklists',
      configured: true,
      queried: true,
      status: 'malicious',
      summary: `Listed on real-time domain blocklist(s): ${hits.join('; ')}.`,
      scoreImpact: 85,
      details: { dbl: validDbl, surbl: validSurbl },
    };
  }

  return {
    service: 'Spamhaus DBL & SURBL',
    category: 'DNS Domain Blocklists',
    configured: true,
    queried: true,
    status: 'clean',
    summary: `Not listed on Spamhaus DBL or SURBL.`,
  };
}

/**
 * OPSWAT MetaDefender Cloud v4 URL Lookup (uses GET /v4/url/{encodedUrl}).
 */
async function queryOpswatUrl(normalizedUrl: string, apiKey?: string): Promise<ServiceReport> {
  if (!apiKey) {
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: 'URL Reputation Cloud',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure METADEFENDER_API_KEY to query MetaDefender Cloud URL intel.',
    };
  }
  try {
    const res = await axios.get(
      `https://api.metadefender.com/v4/url/${encodeURIComponent(normalizedUrl)}`,
      {
        headers: { apikey: apiKey },
        timeout: 6000,
        validateStatus: (s) => s === 200 || s === 404,
      }
    );
    if (res.status === 404 || !res.data) {
      return {
        service: 'OPSWAT MetaDefender Cloud',
        category: 'URL Reputation Cloud',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: 'No MetaDefender URL reputation history found.',
      };
    }
    const detectedBy = Number(res.data?.lookup_results?.detected_by || 0);
    const sources = Array.isArray(res.data?.lookup_results?.sources)
      ? res.data.lookup_results.sources
      : [];
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: 'URL Reputation Cloud',
      configured: true,
      queried: true,
      status: detectedBy > 0 ? 'malicious' : 'clean',
      summary:
        detectedBy > 0
          ? `Flagged by ${detectedBy} MetaDefender URL reputation provider(s).`
          : `Clean across ${sources.length || 'all'} MetaDefender URL providers.`,
      scoreImpact: detectedBy > 0 ? Math.min(100, detectedBy * 25 + 30) : 0,
      details: { detectedBy, sources },
    };
  } catch (err: any) {
    return {
      service: 'OPSWAT MetaDefender Cloud',
      category: 'URL Reputation Cloud',
      configured: true,
      queried: false,
      status: 'error',
      summary: `MetaDefender URL API error: ${err.message}`,
    };
  }
}

/**
 * VirusTotal API v3 Domain / URL Lookup.
 */
async function queryVirusTotalUrl(
  normalizedUrl: string,
  hostname: string,
  vtApiKey?: string
): Promise<ServiceReport> {
  if (!vtApiKey) {
    return {
      service: 'VirusTotal v3',
      category: 'Domain & URL Reputation',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure VT_API_KEY for VirusTotal domain & URL scoring.',
    };
  }
  try {
    const urlId = Buffer.from(normalizedUrl)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

    const [domainRes, urlRes] = await Promise.all([
      axios
        .get(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(hostname)}`, {
          headers: { 'x-apikey': vtApiKey },
          timeout: 6000,
          validateStatus: (s) => s === 200 || s === 404,
        })
        .catch(() => null),
      axios
        .get(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
          headers: { 'x-apikey': vtApiKey },
          timeout: 6000,
          validateStatus: (s) => s === 200 || s === 404,
        })
        .catch(() => null),
    ]);

    const stats =
      urlRes?.status === 200
        ? urlRes.data?.data?.attributes?.last_analysis_stats
        : domainRes?.status === 200
          ? domainRes.data?.data?.attributes?.last_analysis_stats
          : null;

    if (!stats) {
      return {
        service: 'VirusTotal v3',
        category: 'Domain & URL Reputation',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: 'No VirusTotal analysis record found for URL or domain.',
      };
    }

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const total =
      malicious +
      suspicious +
      Number(stats.harmless || 0) +
      Number(stats.undetected || 0);

    return {
      service: 'VirusTotal v3',
      category: 'Domain & URL Reputation',
      configured: true,
      queried: true,
      status: malicious > 0 ? 'malicious' : suspicious > 0 ? 'suspicious' : 'clean',
      summary:
        malicious > 0
          ? `${malicious}/${total} engines flagged malicious (${suspicious} suspicious).`
          : suspicious > 0
            ? `${suspicious}/${total} engines flagged suspicious.`
            : `Clean (${stats.harmless || 0} harmless, 0/${total} malicious).`,
      scoreImpact: malicious > 0 ? Math.min(100, malicious * 8 + 25) : suspicious > 0 ? 40 : 0,
      details: {
        malicious,
        suspicious,
        total,
        categories: domainRes?.data?.data?.attributes?.categories || null,
        results:
          urlRes?.data?.data?.attributes?.last_analysis_results ||
          domainRes?.data?.data?.attributes?.last_analysis_results ||
          null,
      },
    };
  } catch (err: any) {
    return {
      service: 'VirusTotal v3',
      category: 'Domain & URL Reputation',
      configured: true,
      queried: false,
      status: 'error',
      summary: `VirusTotal URL error: ${err.message}`,
    };
  }
}

/**
 * abuse.ch URLhaus & ThreatFox URL/Host Lookup (requires optional Auth-Key).
 */
async function queryUrlhaus(
  normalizedUrl: string,
  hostname: string,
  abusechKey?: string
): Promise<ServiceReport> {
  if (!abusechKey) {
    return {
      service: 'abuse.ch URLhaus',
      category: 'Malicious URL Feed',
      configured: false,
      queried: false,
      status: 'unconfigured',
      summary: 'Configure ABUSECH_AUTH_KEY to query URLhaus & ThreatFox.',
    };
  }
  try {
    const res = await axios.post(
      'https://urlhaus-api.abuse.ch/v1/host/',
      new URLSearchParams({ host: hostname }).toString(),
      {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Auth-Key': abusechKey,
        },
        timeout: 5000,
      }
    );
    const urlsCount = Number(res.data?.url_count || 0);
    if (res.data?.query_status === 'ok' && urlsCount > 0) {
      return {
        service: 'abuse.ch URLhaus',
        category: 'Malicious URL Feed',
        configured: true,
        queried: true,
        status: 'malicious',
        summary: `Host flagged in URLhaus with ${urlsCount} tracked malicious URL(s).`,
        scoreImpact: 90,
        details: { urlCount: urlsCount, threat: res.data?.urls?.[0]?.threat, url: normalizedUrl },
      };
    }
    return {
      service: 'abuse.ch URLhaus',
      category: 'Malicious URL Feed',
      configured: true,
      queried: true,
      status: 'clean',
      summary: 'Not listed in abuse.ch URLhaus.',
    };
  } catch (err: any) {
    return {
      service: 'abuse.ch URLhaus',
      category: 'Malicious URL Feed',
      configured: true,
      queried: false,
      status: 'error',
      summary: `URLhaus API error: ${err.message}`,
    };
  }
}

/**
 * Safe Live HTTP Probe (checks content-type & first 128 KB for EICAR test signatures).
 */
async function probeUrlContentSafely(normalizedUrl: string): Promise<{
  reachable: boolean;
  httpStatus?: number;
  contentType?: string;
  containsEicar: boolean;
  finalUrl?: string;
}> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(normalizedUrl, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'NetSec-CDR-Inspector/1.0' },
    });
    clearTimeout(timer);

    const contentType = res.headers.get('content-type') || '';
    const reader = res.body?.getReader();
    let sample = '';
    if (reader) {
      let bytesRead = 0;
      const decoder = new TextDecoder('utf-8', { fatal: false });
      while (bytesRead < 131072) {
        const { done, value } = await reader.read();
        if (done || !value) break;
        bytesRead += value.byteLength;
        sample += decoder.decode(value, { stream: true });
      }
      reader.cancel().catch(() => {});
    }

    const containsEicar = sample.includes(EICAR_SIGNATURE);
    return {
      reachable: true,
      httpStatus: res.status,
      contentType,
      containsEicar,
      finalUrl: res.url,
    };
  } catch {
    return { reachable: false, containsEicar: false };
  }
}

export async function analyzeFileWithMultiService({
  fileBuffer,
  fileName,
  enableCdr,
  enableDockerSandbox = true,
  sandboxProfile = 'strict-airgap',
  metadefenderApiKey,
  filescanApiKey,
  vtApiKey,
  abusechApiKey,
}: AnalyzeFileOptions) {
  const fileSize = fileBuffer.length;
  const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');
  const sha1 = crypto.createHash('sha1').update(fileBuffer).digest('hex');
  const md5 = crypto.createHash('md5').update(fileBuffer).digest('hex');
  const ext = path.extname(fileName).toLowerCase();

  // Inspect actual file bytes (first 256 KB text slice + magic bytes)
  const preview = fileBuffer.subarray(0, Math.min(fileBuffer.length, 262144)).toString('utf8');
  const hasEicarBytes =
    preview.includes(EICAR_SIGNATURE) || sha256 === EICAR_SHA256 || md5 === EICAR_MD5;

  const isPeExecutable =
    fileBuffer.length >= 2 && fileBuffer[0] === 0x4d && fileBuffer[1] === 0x5a; // MZ
  const isElfBinary =
    fileBuffer.length >= 4 &&
    fileBuffer[0] === 0x7f &&
    fileBuffer[1] === 0x45 &&
    fileBuffer[2] === 0x4c &&
    fileBuffer[3] === 0x46;

  const hasVbaMacro =
    /vbaProject\.bin/i.test(preview) ||
    /\bSub\s+(AutoOpen|AutoExec|Document_Open|Workbook_Open)\b/i.test(preview) ||
    /WScript\.Shell|CreateObject\s*\(/i.test(preview);

  const hasPdfJs =
    (ext === '.pdf' || preview.startsWith('%PDF-')) &&
    (/\/JavaScript\b|\/JS\b|\/Launch\b|\/OpenAction\b/i.test(preview) ||
      /JavaScript\s+actions/i.test(preview));

  const hasSuspiciousScript =
    /\b(Invoke-Expression|FromBase64String|-EncodedCommand|certutil\s+-urlcache|mshta\s+http)\b/i.test(
      preview
    );

  // Extract ONLY real URLs/IPs present in the file (never fabricate IoCs)
  const extractedUrls = Array.from(
    new Set(preview.match(/https?:\/\/[^\s"'<>)\]]{4,120}/gi) || [])
  ).slice(0, 8);
  const extractedIps = Array.from(
    new Set(
      (preview.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter((ip) => isPublicIp(ip))
    )
  ).slice(0, 8);

  // Query live multi-service intelligence in parallel
  const [cymruReport, circlReport, opswatHashReport, vtReport, mbReport] = await Promise.all([
    queryTeamCymruMhr(md5),
    queryCirclHashlookup('sha256', sha256),
    (async (): Promise<ServiceReport> => {
      if (!metadefenderApiKey) {
        return {
          service: 'OPSWAT MetaDefender Cloud',
          category: '30+ Multi-AV & CDR',
          configured: false,
          queried: false,
          status: 'unconfigured',
          summary: 'Configure METADEFENDER_API_KEY to run OPSWAT Cloud Multi-AV & CDR.',
        };
      }
      // First check hash reputation, then upload if unknown
      const cached = await queryOpswatHash(sha256, metadefenderApiKey);
      if (cached.status === 'malicious' || cached.status === 'clean') {
        return cached;
      }
      try {
        const upRes = await axios.post('https://api.metadefender.com/v4/file', fileBuffer, {
          headers: {
            apikey: metadefenderApiKey,
            'content-type': 'application/octet-stream',
            filename: fileName,
          },
          timeout: 10000,
        });
        const dataId = upRes.data?.data_id;
        if (dataId) {
          for (let i = 0; i < 3; i++) {
            await new Promise((r) => setTimeout(r, 1500));
            const poll = await axios.get(`https://api.metadefender.com/v4/file/${dataId}`, {
              headers: { apikey: metadefenderApiKey },
              timeout: 6000,
            });
            if ((poll.data?.scan_results?.progress_percentage ?? 0) >= 100) {
              const sr = poll.data.scan_results;
              const det = Number(sr.total_detected_avs || 0);
              const tot = Number(sr.total_avs || 0);
              return {
                service: 'OPSWAT MetaDefender Cloud',
                category: '30+ Multi-AV & CDR',
                configured: true,
                queried: true,
                status: det > 0 ? 'malicious' : 'clean',
                summary: `${det}/${tot} live OPSWAT engines detected threats.`,
                scoreImpact: det > 0 ? Math.min(100, Math.round((det / Math.max(1, tot)) * 100) + 25) : 0,
                details: { detected: det, totalAvs: tot, scanDetails: sr.scan_details },
              };
            }
          }
          return {
            service: 'OPSWAT MetaDefender Cloud',
            category: '30+ Multi-AV & CDR',
            configured: true,
            queried: true,
            status: 'unknown',
            summary: `Upload accepted (data_id: ${dataId}); cloud scan still processing.`,
          };
        }
      } catch (err: any) {
        return {
          service: 'OPSWAT MetaDefender Cloud',
          category: '30+ Multi-AV & CDR',
          configured: true,
          queried: false,
          status: 'error',
          summary: `OPSWAT upload error: ${err.message}`,
        };
      }
      return cached;
    })(),
    queryVirusTotalHash(sha256, vtApiKey),
    queryMalwareBazaarHash(sha256, abusechKeyOrUndefined(abusechApiKey)),
  ]);

  let filescanReport: ServiceReport = {
    service: 'FileScan.io Sandbox',
    category: 'Behavioral Sandbox',
    configured: Boolean(filescanApiKey),
    queried: false,
    status: filescanApiKey ? 'unknown' : 'unconfigured',
    summary: filescanApiKey
      ? 'FileScan.io upload queued.'
      : 'Configure FILESCAN_API_KEY for live cloud sandbox detonation.',
  };

  if (filescanApiKey) {
    try {
      const form = new FormData();
      form.append('file', new Blob([new Uint8Array(fileBuffer)]), fileName);
      const fsRes = await axios.post('https://www.filescan.io/api/scan/file', form, {
        headers: { 'x-apikey': filescanApiKey },
        timeout: 10000,
      });
      filescanReport = {
        service: 'FileScan.io Sandbox',
        category: 'Behavioral Sandbox',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: fsRes.data?.flow_id
          ? `Submitted to FileScan.io (Flow ID: ${fsRes.data.flow_id}).`
          : 'Submitted to FileScan.io Sandbox.',
        details: fsRes.data,
      };
    } catch (err: any) {
      filescanReport = {
        service: 'FileScan.io Sandbox',
        category: 'Behavioral Sandbox',
        configured: true,
        queried: false,
        status: 'error',
        summary: `FileScan.io API error: ${err.message}`,
      };
    }
  }

  // Local Static Byte & EICAR Engine report
  const staticFindings: string[] = [];
  if (hasEicarBytes) staticFindings.push('EICAR-Standard-AntiVirus-Test-File');
  if (hasVbaMacro) staticFindings.push('Embedded Active VBA Macro / Execution Hook');
  if (hasPdfJs) staticFindings.push('PDF Embedded JavaScript / Launch Action');
  if (hasSuspiciousScript) staticFindings.push('Suspicious Script Obfuscation / Dropper Pattern');
  if (isPeExecutable && !circlReport.details?.trust) {
    staticFindings.push('Unverified Windows PE Executable Binary');
  }
  if (isElfBinary && !circlReport.details?.trust) {
    staticFindings.push('Unverified ELF Executable Binary');
  }

  const localStaticReport: ServiceReport = {
    service: 'Local CDR & Static Byte Inspector',
    category: 'Static & Structural Analysis',
    configured: true,
    queried: true,
    status: hasEicarBytes
      ? 'test_signature'
      : hasVbaMacro || hasPdfJs || hasSuspiciousScript
        ? 'malicious'
        : isPeExecutable || isElfBinary
          ? 'suspicious'
          : 'clean',
    summary:
      staticFindings.length > 0
        ? `Identified: ${staticFindings.join('; ')}.`
        : 'No EICAR signatures, malicious macros, embedded JS, or suspicious script payloads found.',
    scoreImpact: hasEicarBytes
      ? 95
      : hasVbaMacro || hasPdfJs || hasSuspiciousScript
        ? 82
        : isPeExecutable || isElfBinary
          ? 40
          : 0,
  };

  // Optional Self-Hosted Docker CDR & ClamAV Sandbox execution
  let dockerSandbox: DockerSandboxAnalysisResult | null = null;
  if (enableDockerSandbox) {
    try {
      dockerSandbox = await runDockerSandboxAnalysis({
        fileBuffer,
        fileName,
        enableCdr,
        profile: sandboxProfile,
        persistHistory: true,
      });
    } catch {
      dockerSandbox = null;
    }
  }

  const services: ServiceReport[] = [
    localStaticReport,
    cymruReport,
    circlReport,
    opswatHashReport,
    vtReport,
    mbReport,
    filescanReport,
  ];

  if (dockerSandbox) {
    services.unshift(
      {
        service: 'Self-Hosted Docker CDR Sandbox',
        category: 'Isolated Container Sandbox',
        configured: true,
        queried: true,
        status:
          dockerSandbox.verdict === 'Malicious'
            ? hasEicarBytes
              ? 'test_signature'
              : 'malicious'
            : dockerSandbox.verdict === 'Suspicious'
              ? 'suspicious'
              : 'clean',
        summary: `${dockerSandbox.runtimeLabel} — ${dockerSandbox.magicType}, entropy ${dockerSandbox.entropy}, ${dockerSandbox.yaraMatches.length} YARA match(es), ${dockerSandbox.cdr.removedElementsCount} element(s) disarmed.`,
        scoreImpact: dockerSandbox.threatScore,
        details: {
          runtimeMode: dockerSandbox.runtimeMode,
          executedInContainer: dockerSandbox.worker.executedInContainer,
          entropy: dockerSandbox.entropy,
          extensionMismatch: dockerSandbox.extensionMismatch,
        },
      },
      {
        service:
          dockerSandbox.clamav.engine === 'clamd_sidecar'
            ? 'ClamAV Antivirus Daemon (Docker)'
            : dockerSandbox.clamav.engine === 'local_cli'
              ? 'ClamAV Local CLI Scanner'
              : 'ClamAV-Compatible Local AV Engine',
        category: 'Self-Hosted AV Engine',
        configured: true,
        queried: dockerSandbox.clamav.scanned,
        status:
          dockerSandbox.clamav.status === 'infected'
            ? hasEicarBytes
              ? 'test_signature'
              : 'malicious'
            : dockerSandbox.clamav.status === 'clean'
              ? 'clean'
              : dockerSandbox.clamav.status === 'offline'
                ? 'unconfigured'
                : 'error',
        summary: dockerSandbox.clamav.detail,
        scoreImpact: dockerSandbox.clamav.infected ? 96 : 0,
      }
    );
  }

  // Build full per-AV engine matrix from all real cloud engines + local/public scanners
  const enginesRaw: EngineResult[] = [];

  if (opswatHashReport.details?.scanDetails) {
    for (const [engName, det] of Object.entries<any>(opswatHashReport.details.scanDetails)) {
      const flagged = det.scan_result_i === 1;
      enginesRaw.push({
        name: engName,
        source: 'OPSWAT MetaDefender Cloud',
        infected: flagged,
        detected: flagged,
        verdict: flagged ? (hasEicarBytes ? 'Test Signature' : 'Malicious') : 'Clean',
        threatName: det.threat_found || null,
        detail: det.threat_found || 'No threat detected',
        definitionTime: det.def_time || null,
      });
    }
  }

  if (vtReport.details?.results) {
    for (const [engName, det] of Object.entries<any>(vtReport.details.results)) {
      const isMal = det.category === 'malicious';
      const isSusp = det.category === 'suspicious';
      const flagged = isMal || isSusp;
      enginesRaw.push({
        name: engName,
        source: 'VirusTotal v3',
        infected: flagged,
        detected: flagged,
        verdict: isMal ? 'Malicious' : isSusp ? 'Suspicious' : 'Clean',
        threatName: det.result || null,
        detail: det.result || det.category || 'Clean',
        definitionTime: det.engine_update || null,
      });
    }
  }

  // Always include queried public & local engines with exact findings
  enginesRaw.push(
    {
      name: 'Team Cymru MHR',
      source: 'Team Cymru Malware Hash Registry',
      infected: cymruReport.status === 'malicious',
      detected: cymruReport.status === 'malicious',
      verdict:
        cymruReport.status === 'malicious'
          ? hasEicarBytes
            ? 'Test Signature'
            : 'Malicious'
          : 'Clean',
      threatName:
        cymruReport.status === 'malicious'
          ? hasEicarBytes
            ? `EICAR-Test-File (${cymruReport.details?.detectionPercent}% AV consensus)`
            : `Malware.MHR (${cymruReport.details?.detectionPercent}% AV consensus)`
          : null,
      detail: cymruReport.summary,
      definitionTime: cymruReport.details?.lastSeen || null,
    },
    {
      name: 'CIRCL Hashlookup',
      source: 'CIRCL NSRL / Malshare DB',
      infected: circlReport.status === 'malicious',
      detected: circlReport.status === 'malicious',
      verdict:
        circlReport.status === 'malicious'
          ? 'Malicious'
          : circlReport.status === 'trusted'
            ? 'Trusted'
            : 'Unindexed',
      threatName:
        circlReport.status === 'malicious'
          ? `KnownMalicious (${circlReport.details?.knownMalicious})`
          : null,
      detail: circlReport.summary,
      definitionTime: null,
    },
    {
      name: 'Local CDR & EICAR Byte Inspector',
      source: 'Static & Structural Inspector',
      infected: hasEicarBytes || hasVbaMacro || hasPdfJs || hasSuspiciousScript,
      detected: hasEicarBytes || hasVbaMacro || hasPdfJs || hasSuspiciousScript,
      verdict: hasEicarBytes
        ? 'Test Signature'
        : hasVbaMacro || hasPdfJs || hasSuspiciousScript
          ? 'Malicious'
          : isPeExecutable || isElfBinary
            ? 'Suspicious'
            : 'Clean',
      threatName: hasEicarBytes
        ? 'EICAR-Standard-AntiVirus-Test-File'
        : hasVbaMacro
          ? 'Macro.Downloader.Heuristic'
          : hasPdfJs
            ? 'PDF.EmbeddedJS.Heuristic'
            : hasSuspiciousScript
              ? 'Script.Dropper.Heuristic'
              : null,
      detail: localStaticReport.summary,
      definitionTime: null,
    }
  );

  if (mbReport.queried) {
    enginesRaw.push({
      name: 'abuse.ch MalwareBazaar',
      source: 'abuse.ch Threat Feed',
      infected: mbReport.status === 'malicious',
      detected: mbReport.status === 'malicious',
      verdict: mbReport.status === 'malicious' ? 'Malicious' : 'Clean',
      threatName: mbReport.details?.signature || null,
      detail: mbReport.summary,
      definitionTime: null,
    });
  }

  if (dockerSandbox) {
    if (dockerSandbox.clamav.scanned) {
      enginesRaw.push({
        name:
          dockerSandbox.clamav.engine === 'clamd_sidecar'
            ? 'ClamAV (Self-Hosted Docker)'
            : dockerSandbox.clamav.engine === 'local_cli'
              ? 'ClamAV (Local CLI)'
              : 'ClamAV-Compat Local Signatures',
        source:
          dockerSandbox.clamav.engine === 'clamd_sidecar'
            ? 'ClamAV INSTREAM Sidecar'
            : dockerSandbox.clamav.engine === 'local_cli'
              ? 'Local ClamAV Binary'
              : `Built-in AV Signatures (${dockerSandbox.clamav.signaturesChecked} rules)`,
        infected: dockerSandbox.clamav.infected,
        detected: dockerSandbox.clamav.infected,
        verdict: dockerSandbox.clamav.infected
          ? hasEicarBytes
            ? 'Test Signature'
            : 'Malicious'
          : 'Clean',
        threatName: dockerSandbox.clamav.signature,
        detail: dockerSandbox.clamav.detail,
        definitionTime: null,
      });
    }
    enginesRaw.push({
      name: 'Docker CDR & YARA Sandbox',
      source: dockerSandbox.worker.engine,
      infected: dockerSandbox.verdict === 'Malicious',
      detected: dockerSandbox.verdict !== 'Clean',
      verdict:
        dockerSandbox.verdict === 'Malicious'
          ? hasEicarBytes
            ? 'Test Signature'
            : 'Malicious'
          : dockerSandbox.verdict === 'Suspicious'
            ? 'Suspicious'
            : 'Clean',
      threatName: dockerSandbox.yaraMatches[0]?.rule || null,
      detail: `${dockerSandbox.yaraMatches.length} YARA hit(s), entropy ${dockerSandbox.entropy}, ${dockerSandbox.magicType}`,
      definitionTime: null,
    });
  }

  const engines = sortEnginesFlaggedFirst(enginesRaw);

  const detectedCount = engines.filter((e) => e.infected).length;
  const anyCloudMalicious = services.some((s) => s.status === 'malicious');
  const anyTestSignature = hasEicarBytes;
  const isSuspiciousOnly =
    !anyCloudMalicious && !anyTestSignature && services.some((s) => s.status === 'suspicious');

  let verdict: 'Infected' | 'Suspicious' | 'Clean' = 'Clean';
  if (anyTestSignature || anyCloudMalicious || detectedCount > 0) {
    verdict = 'Infected';
  } else if (isSuspiciousOnly) {
    verdict = 'Suspicious';
  }

  // Threat score computed strictly from real signals (no fake baseline)
  const rawMaxImpact = Math.max(0, ...services.map((s) => s.scoreImpact || 0));
  const threatScore =
    verdict === 'Clean' ? 0 : Math.min(100, rawMaxImpact || (verdict === 'Infected' ? 88 : 45));
  const threatScoreBreakdown = buildThreatScoreBreakdown(services);
  const threatScoreFormula =
    'Peak weighted severity (0-100) across queried Multi-AV engines, hash registries, and static/CDR byte analyzers.';

  // Real CDR Sanitization Log & Disarmed Content Generation
  const sanitizationLog: string[] = [];
  let removedElementsCount = 0;
  let sanitizedContent: string | null = null;

  if (!enableCdr) {
    sanitizationLog.push('Deep CDR sanitization was disabled for this scan.');
  } else if (hasEicarBytes) {
    removedElementsCount = 1;
    sanitizationLog.push('Detected EICAR standard antivirus test signature payload.');
    sanitizationLog.push('Stripped EICAR signature bytes and reconstructed harmless plain-text output.');
    sanitizedContent = preview.replace(EICAR_SIGNATURE, '[CDR-DISARMED: EICAR-TEST-SIGNATURE-REMOVED]');
  } else if (hasVbaMacro) {
    removedElementsCount = 2;
    sanitizationLog.push('Detected active VBA Macro / scripting execution patterns.');
    sanitizationLog.push('Stripped AutoOpen hooks and WScript execution tokens via Deep CDR.');
    sanitizedContent = preview
      .replace(/Sub\s+(AutoOpen|AutoExec|Document_Open|Workbook_Open)[\s\S]*?End\s+Sub/gi, '[CDR-DISARMED: MACRO-REMOVED]')
      .replace(/WScript\.Shell|CreateObject\s*\(/gi, '[CDR-DISARMED]');
  } else if (hasPdfJs) {
    removedElementsCount = 1;
    sanitizationLog.push('Detected embedded PDF JavaScript / Launch action directives.');
    sanitizationLog.push('Neutralized /JavaScript, /JS, and /OpenAction stream objects.');
    sanitizedContent = preview.replace(/\/(JavaScript|JS|Launch|OpenAction)\b/gi, '/CDR_Removed_$1');
  } else if (hasSuspiciousScript) {
    removedElementsCount = 1;
    sanitizationLog.push('Detected obfuscated script execution directives.');
    sanitizationLog.push('Neutralized active execution statements in sanitized output.');
    sanitizedContent = preview.replace(/\b(Invoke-Expression|FromBase64String|-EncodedCommand)\b/gi, '[CDR-DISARMED]');
  } else {
    sanitizationLog.push(`Inspected ${fileSize.toLocaleString()} bytes and structural headers.`);
    sanitizationLog.push('No active macros, embedded scripts, or EICAR test signatures detected.');
    if (circlReport.status === 'trusted') {
      sanitizationLog.push(`CIRCL NSRL Hashlookup verified known-good binary (${circlReport.details?.fileName || 'NSRL'}).`);
    }
  }

  // Only populate MITRE ATT&CK and YARA matches grounded in actual file findings
  const mitreAttck: Array<{ id: string; tactic: string; name: string }> = [];
  const yaraMatches: Array<{ rule: string; category: string; author: string }> = [];

  if (hasEicarBytes) {
    yaraMatches.push({
      rule: 'eicar_standard_av_test_file',
      category: 'Test Signature',
      author: 'Local Static Inspector',
    });
  }
  if (hasVbaMacro) {
    mitreAttck.push(
      { id: 'T1566.001', tactic: 'Initial Access', name: 'Spearphishing Attachment' },
      { id: 'T1059.005', tactic: 'Execution', name: 'Visual Basic' }
    );
    yaraMatches.push({
      rule: 'office_vba_autoexec_macro',
      category: 'Macro Threat',
      author: 'Local CDR Inspector',
    });
  }
  if (hasPdfJs) {
    mitreAttck.push({ id: 'T1204.002', tactic: 'Execution', name: 'Malicious File (PDF JS)' });
    yaraMatches.push({
      rule: 'pdf_embedded_js_action',
      category: 'Active Script',
      author: 'Local CDR Inspector',
    });
  }
  if (hasSuspiciousScript) {
    mitreAttck.push(
      { id: 'T1059.001', tactic: 'Execution', name: 'Command & Scripting Interpreter' },
      { id: 'T1027', tactic: 'Defense Evasion', name: 'Obfuscated Files or Information' }
    );
    yaraMatches.push({
      rule: 'script_encoded_downloader_pattern',
      category: 'Execution',
      author: 'Local Static Inspector',
    });
  }

  if (dockerSandbox) {
    const existingRules = new Set(yaraMatches.map((y) => y.rule.toLowerCase()));
    for (const hit of dockerSandbox.yaraMatches) {
      if (!existingRules.has(hit.rule.toLowerCase())) {
        existingRules.add(hit.rule.toLowerCase());
        yaraMatches.push({
          rule: hit.rule,
          category: hit.category,
          author: hit.author,
        });
      }
    }
    const existingMitre = new Set(mitreAttck.map((m) => m.id));
    for (const techId of dockerSandbox.mitreTechniques) {
      if (!existingMitre.has(techId)) {
        existingMitre.add(techId);
        mitreAttck.push({
          id: techId,
          tactic: 'Docker Sandbox Detection',
          name: `Matched via YARA (${techId})`,
        });
      }
    }
    if (enableCdr && dockerSandbox.cdr.removedElementsCount > removedElementsCount) {
      removedElementsCount = dockerSandbox.cdr.removedElementsCount;
      for (const act of dockerSandbox.cdr.actions) {
        if (!sanitizationLog.includes(act)) sanitizationLog.push(act);
      }
      if (dockerSandbox.cdr.sanitizedPreview && !sanitizedContent) {
        sanitizedContent = dockerSandbox.cdr.sanitizedPreview;
      }
    }
  }

  const networkIocs = [
    ...extractedUrls.map((u) => ({
      ip: 'Extracted URL',
      domain: u,
      protocol: u.startsWith('https') ? 'HTTPS' : 'HTTP',
      status: 'Observed in File',
    })),
    ...extractedIps.map((ip) => ({
      ip,
      domain: ip,
      protocol: 'IPv4',
      status: 'Observed in File',
    })),
  ];

  return {
    fileName,
    fileSize,
    sha256,
    sha1,
    md5,
    verdict,
    threatType: hasEicarBytes ? 'EICAR Standard Anti-Virus Test File' : undefined,
    detectedCount,
    totalEngines: engines.length,
    cdrStatus: !enableCdr
      ? 'CDR Disabled'
      : removedElementsCount > 0
        ? 'Sanitized & Disarmed'
        : 'Verified Clean',
    cdrDetails: {
      originalFormat: ext.toUpperCase().replace('.', '') || 'BINARY',
      sanitizedFormat:
        removedElementsCount > 0
          ? `${(ext.toUpperCase().replace('.', '') || 'FILE')} (Disarmed)`
          : `${ext.toUpperCase().replace('.', '') || 'FILE'} (Unmodified)`,
      removedElementsCount,
      sanitizationLog,
      sanitizedPreview: sanitizedContent ? sanitizedContent.slice(0, 2000) : null,
    },
    engines,
    services,
    threatScore,
    threatScoreBreakdown,
    threatScoreFormula,
    filescanData: {
      threatScore,
      threatLevel:
        threatScore >= 70
          ? 'High Risk'
          : threatScore >= 30
            ? 'Moderate / Test Signal'
            : 'Clean / Minimal Risk',
      verdict:
        verdict === 'Infected'
          ? hasEicarBytes
            ? 'TEST_SIGNATURE (EICAR)'
            : 'MALICIOUS'
          : verdict === 'Suspicious'
            ? 'SUSPICIOUS'
            : 'BENIGN',
      mitreAttck,
      yaraMatches,
      networkIocs,
      sandboxExecutionTime: 'Live Multi-Service',
      engineSource: services
        .filter((s) => s.queried)
        .map((s) => s.service)
        .join(' + '),
    },
    apiSource: services
      .filter((s) => s.queried)
      .map((s) => s.service)
      .join(' + '),
    dockerSandbox,
  };
}

export async function analyzeUrlWithMultiService({
  url,
  metadefenderApiKey,
  filescanApiKey,
  vtApiKey,
  abusechApiKey,
}: AnalyzeUrlOptions) {
  const { normalizedUrl, hostname, isIp } = normalizeUrlInput(url);
  const eicarHost = isEicarDomain(hostname);
  const urlIndicatesEicarPayload = /eicar\.(com|zip|tgz|txt)/i.test(normalizedUrl);

  const [resolvedIps, dblReport, opswatReport, vtReport, urlhausReport, httpProbe] =
    await Promise.all([
      isIp ? Promise.resolve([hostname]) : resolveADoH(hostname, 3000),
      queryDomainDnsbls(hostname, isIp),
      queryOpswatUrl(normalizedUrl, metadefenderApiKey),
      queryVirusTotalUrl(normalizedUrl, hostname, vtApiKey),
      queryUrlhaus(normalizedUrl, hostname, abusechApiKey),
      probeUrlContentSafely(normalizedUrl),
    ]);

  const eicarTestReport: ServiceReport = {
    service: 'EICAR & Test-Fixture Classifier',
    category: 'Security Research Classification',
    configured: true,
    queried: true,
    status: httpProbe.containsEicar || urlIndicatesEicarPayload
      ? 'test_signature'
      : eicarHost
        ? 'suspicious'
        : 'clean',
    summary: httpProbe.containsEicar
      ? 'Live HTTP payload contains the EICAR Standard Anti-Virus Test Signature.'
      : urlIndicatesEicarPayload
        ? 'URL targets an EICAR standard antivirus test file archive/binary.'
        : eicarHost
          ? 'eicar.org is the official EICAR Anti-Virus Test File portal (hosts harmless test signatures designed to trigger AV/CDR alarms, not a normal benign website).'
          : 'Not a known AV test signature fixture.',
    scoreImpact: httpProbe.containsEicar || urlIndicatesEicarPayload ? 75 : eicarHost ? 45 : 0,
  };

  let filescanReport: ServiceReport = {
    service: 'FileScan.io URL Scanner',
    category: 'Sandbox URL Detonation',
    configured: Boolean(filescanApiKey),
    queried: false,
    status: filescanApiKey ? 'unknown' : 'unconfigured',
    summary: filescanApiKey
      ? 'Configured for live FileScan.io submission.'
      : 'Configure FILESCAN_API_KEY for automated browser/sandbox URL detonation.',
  };

  if (filescanApiKey) {
    try {
      const form = new URLSearchParams({ url: normalizedUrl });
      const fsRes = await axios.post('https://www.filescan.io/api/scan/url', form.toString(), {
        headers: {
          'x-apikey': filescanApiKey,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        timeout: 8000,
      });
      filescanReport = {
        service: 'FileScan.io URL Scanner',
        category: 'Sandbox URL Detonation',
        configured: true,
        queried: true,
        status: 'unknown',
        summary: fsRes.data?.flow_id
          ? `URL submitted to FileScan.io (Flow ID: ${fsRes.data.flow_id}).`
          : 'URL submitted to FileScan.io.',
        details: fsRes.data,
      };
    } catch (err: any) {
      filescanReport = {
        service: 'FileScan.io URL Scanner',
        category: 'Sandbox URL Detonation',
        configured: true,
        queried: false,
        status: 'error',
        summary: `FileScan.io error: ${err.message}`,
      };
    }
  }

  const services: ServiceReport[] = [
    eicarTestReport,
    dblReport,
    opswatReport,
    vtReport,
    urlhausReport,
    filescanReport,
  ];

  // Aggregate engine matrix cleanly from real services (sorted flagged first)
  const enginesRaw: EngineResult[] = [];

  if (vtReport.details?.results) {
    for (const [name, info] of Object.entries<any>(vtReport.details.results)) {
      const isMal = info.category === 'malicious';
      const isSusp = info.category === 'suspicious';
      const flagged = isMal || isSusp;
      enginesRaw.push({
        name,
        source: 'VirusTotal v3',
        infected: flagged,
        detected: flagged,
        verdict: isMal ? 'Malicious' : isSusp ? 'Suspicious' : 'Clean',
        threatName: info.result && info.result !== 'clean' && info.result !== 'unrated' ? info.result : null,
        detail: info.result || info.category || 'Clean',
      });
    }
  }

  if (opswatReport.details?.sources?.length) {
    for (const src of opswatReport.details.sources) {
      const flagged = Boolean(
        src.assessment && src.assessment !== 'clean' && src.assessment !== 'trustworthy'
      );
      enginesRaw.push({
        name: src.provider || 'OPSWAT Provider',
        source: 'OPSWAT MetaDefender Cloud',
        infected: flagged,
        detected: flagged,
        verdict: flagged ? 'Malicious' : 'Clean',
        threatName: flagged ? src.assessment : null,
        detail: src.assessment || 'checked',
        definitionTime: src.update_time || null,
      });
    }
  }

  // Always include the zero-auth live checks in the engine breakdown
  enginesRaw.push(
    {
      name: 'Spamhaus DBL',
      source: 'Spamhaus DNS Blocklist',
      infected: Boolean(dblReport.details?.dbl?.length),
      detected: Boolean(dblReport.details?.dbl?.length),
      verdict: dblReport.details?.dbl?.length ? 'Malicious' : 'Clean',
      threatName: dblReport.details?.dbl?.length
        ? `Spamhaus DBL (${dblReport.details.dbl.join(', ')})`
        : null,
      detail: dblReport.details?.dbl?.length ? dblReport.details.dbl.join(', ') : 'Clean',
    },
    {
      name: 'SURBL Multi',
      source: 'SURBL URI Blocklist',
      infected: Boolean(dblReport.details?.surbl?.length),
      detected: Boolean(dblReport.details?.surbl?.length),
      verdict: dblReport.details?.surbl?.length ? 'Malicious' : 'Clean',
      threatName: dblReport.details?.surbl?.length
        ? `SURBL (${dblReport.details.surbl.join(', ')})`
        : null,
      detail: dblReport.details?.surbl?.length ? dblReport.details.surbl.join(', ') : 'Clean',
    },
    {
      name: 'EICAR Payload / Test Host Detector',
      source: 'Local Classifier & HTTP Probe',
      infected: eicarTestReport.status === 'test_signature' || eicarTestReport.status === 'suspicious',
      detected: eicarTestReport.status === 'test_signature' || eicarTestReport.status === 'suspicious',
      verdict:
        eicarTestReport.status === 'test_signature'
          ? 'Test Signature'
          : eicarTestReport.status === 'suspicious'
            ? 'Suspicious'
            : 'Clean',
      threatName:
        eicarTestReport.status === 'test_signature'
          ? 'EICAR-Standard-AntiVirus-Test-File'
          : eicarTestReport.status === 'suspicious'
            ? 'AV Test Payload Portal (eicar.org)'
            : null,
      detail: eicarTestReport.summary,
    }
  );

  if (urlhausReport.queried) {
    enginesRaw.push({
      name: 'abuse.ch URLhaus',
      source: 'abuse.ch Threat Feed',
      infected: urlhausReport.status === 'malicious',
      detected: urlhausReport.status === 'malicious',
      verdict: urlhausReport.status === 'malicious' ? 'Malicious' : 'Clean',
      threatName: urlhausReport.details?.threat || null,
      detail: urlhausReport.summary,
    });
  }

  const engines = sortEnginesFlaggedFirst(enginesRaw);

  const anyMalicious = services.some((s) => s.status === 'malicious');
  const anyTestSig = eicarTestReport.status === 'test_signature';
  const anySuspicious = services.some((s) => s.status === 'suspicious');

  let verdict: 'Malicious' | 'Test Signature (EICAR)' | 'Suspicious' | 'Clean' = 'Clean';
  if (anyMalicious) {
    verdict = 'Malicious';
  } else if (anyTestSig) {
    verdict = 'Test Signature (EICAR)';
  } else if (anySuspicious) {
    verdict = 'Suspicious';
  }

  const maxImpact = Math.max(0, ...services.map((s) => s.scoreImpact || 0));
  const numericRiskScore =
    verdict === 'Clean' ? 0 : Math.min(100, maxImpact);
  const threatScoreBreakdown = buildThreatScoreBreakdown(services);
  const threatScoreFormula =
    'Peak weighted severity (0-100) across DNS blocklists, HTTP payload inspection, test-fixture classifiers, and configured cloud URL engines.';

  const riskLabel =
    numericRiskScore >= 70
      ? `High Risk (${numericRiskScore}/100)`
      : numericRiskScore >= 30
        ? `Moderate / Test Fixture (${numericRiskScore}/100)`
        : `Low Risk (${numericRiskScore}/100)`;

  const category = anyMalicious
    ? 'Malware / Blocklisted Domain'
    : eicarHost || anyTestSig
      ? 'Anti-Virus Test & Security Research (EICAR)'
      : vtReport.details?.categories
        ? Object.values(vtReport.details.categories).slice(0, 2).join(', ') || 'General Web'
        : resolvedIps.length > 0
          ? 'Verified DNS Host'
          : 'Unresolved / Parked Domain';

  return {
    url: normalizedUrl,
    hostname,
    resolvedIps,
    httpProbe: {
      reachable: httpProbe.reachable,
      status: httpProbe.httpStatus,
      contentType: httpProbe.contentType,
      containsEicar: httpProbe.containsEicar,
    },
    verdict,
    category,
    riskScore: riskLabel,
    numericRiskScore,
    threatScore: numericRiskScore,
    threatScoreBreakdown,
    threatScoreFormula,
    detectedCount: engines.filter((e) => e.infected).length,
    totalEngines: engines.length,
    engines,
    services,
    filescanData: {
      threatScore: numericRiskScore,
      verdict:
        verdict === 'Malicious'
          ? 'MALICIOUS'
          : verdict === 'Test Signature (EICAR)'
            ? 'EICAR_TEST_PAYLOAD'
            : verdict === 'Suspicious'
              ? 'TEST_HOST_WARNING'
              : 'BENIGN',
      mitreAttck: anyMalicious
        ? [{ id: 'T1566.002', tactic: 'Initial Access', name: 'Spearphishing Link' }]
        : [],
    },
  };
}

export async function analyzeHashWithMultiService({
  hash,
  metadefenderApiKey,
  vtApiKey,
  abusechApiKey,
}: AnalyzeHashOptions) {
  const cleanHash = hash.trim().toLowerCase();
  let algo: 'md5' | 'sha1' | 'sha256' = 'sha256';
  if (/^[a-f0-9]{32}$/.test(cleanHash)) algo = 'md5';
  else if (/^[a-f0-9]{40}$/.test(cleanHash)) algo = 'sha1';
  else if (/^[a-f0-9]{64}$/.test(cleanHash)) algo = 'sha256';
  else {
    throw new Error('Invalid hash format. Provide a 32-char MD5, 40-char SHA-1, or 64-char SHA-256 hex digest.');
  }

  const isEicarHash =
    cleanHash === EICAR_MD5 || cleanHash === EICAR_SHA1 || cleanHash === EICAR_SHA256;

  const [cymruReport, circlReport, opswatReport, vtReport, mbReport] = await Promise.all([
    queryTeamCymruMhr(cleanHash),
    queryCirclHashlookup(algo, cleanHash),
    queryOpswatHash(cleanHash, metadefenderApiKey),
    queryVirusTotalHash(cleanHash, vtApiKey),
    queryMalwareBazaarHash(cleanHash, abusechKeyOrUndefined(abusechApiKey)),
  ]);

  const services: ServiceReport[] = [
    cymruReport,
    circlReport,
    opswatReport,
    vtReport,
    mbReport,
  ];

  const maliciousCount = services.filter((s) => s.status === 'malicious').length;
  const isTrusted = circlReport.status === 'trusted' && maliciousCount === 0;

  let verdict: 'Malicious' | 'Test Signature (EICAR)' | 'Suspicious' | 'Trusted / Clean' | 'Unknown' =
    'Unknown';
  if (isEicarHash) {
    verdict = 'Test Signature (EICAR)';
  } else if (maliciousCount > 0) {
    verdict = 'Malicious';
  } else if (services.some((s) => s.status === 'suspicious')) {
    verdict = 'Suspicious';
  } else if (isTrusted || services.some((s) => s.status === 'clean')) {
    verdict = 'Trusted / Clean';
  }

  const enginesRaw: EngineResult[] = [];

  if (opswatReport.details?.scanDetails) {
    for (const [engName, det] of Object.entries<any>(opswatReport.details.scanDetails)) {
      const flagged = det.scan_result_i === 1;
      enginesRaw.push({
        name: engName,
        source: 'OPSWAT MetaDefender Cloud',
        infected: flagged,
        detected: flagged,
        verdict: flagged ? (isEicarHash ? 'Test Signature' : 'Malicious') : 'Clean',
        threatName: det.threat_found || null,
        detail: det.threat_found || 'No threat detected',
        definitionTime: det.def_time || null,
      });
    }
  }

  if (vtReport.details?.results) {
    for (const [engName, det] of Object.entries<any>(vtReport.details.results)) {
      const isMal = det.category === 'malicious';
      const isSusp = det.category === 'suspicious';
      const flagged = isMal || isSusp;
      enginesRaw.push({
        name: engName,
        source: 'VirusTotal v3',
        infected: flagged,
        detected: flagged,
        verdict: isMal ? 'Malicious' : isSusp ? 'Suspicious' : 'Clean',
        threatName: det.result || null,
        detail: det.result || det.category || 'Clean',
        definitionTime: det.engine_update || null,
      });
    }
  }

  enginesRaw.push(
    {
      name: 'Team Cymru MHR',
      source: 'Team Cymru Malware Hash Registry',
      infected: cymruReport.status === 'malicious',
      detected: cymruReport.status === 'malicious',
      verdict:
        cymruReport.status === 'malicious'
          ? isEicarHash
            ? 'Test Signature'
            : 'Malicious'
          : 'Clean',
      threatName:
        cymruReport.status === 'malicious'
          ? `MHR Consensus (${cymruReport.details?.detectionPercent}% AVs)`
          : null,
      detail: cymruReport.summary,
      definitionTime: cymruReport.details?.lastSeen || null,
    },
    {
      name: 'CIRCL Hashlookup',
      source: 'CIRCL NSRL / Malshare DB',
      infected: circlReport.status === 'malicious',
      detected: circlReport.status === 'malicious',
      verdict:
        circlReport.status === 'malicious'
          ? 'Malicious'
          : circlReport.status === 'trusted'
            ? 'Trusted'
            : 'Unindexed',
      threatName:
        circlReport.status === 'malicious'
          ? `KnownMalicious (${circlReport.details?.knownMalicious})`
          : null,
      detail: circlReport.summary,
      definitionTime: null,
    },
    {
      name: 'EICAR Known-Digest Matcher',
      source: 'Local Reference Signatures',
      infected: isEicarHash,
      detected: isEicarHash,
      verdict: isEicarHash ? 'Test Signature' : 'Clean',
      threatName: isEicarHash ? 'EICAR-Standard-AntiVirus-Test-File' : null,
      detail: isEicarHash
        ? `Matches canonical EICAR ${algo.toUpperCase()} test file digest.`
        : 'Does not match canonical EICAR reference digests.',
      definitionTime: null,
    }
  );

  if (mbReport.queried) {
    enginesRaw.push({
      name: 'abuse.ch MalwareBazaar',
      source: 'abuse.ch Threat Feed',
      infected: mbReport.status === 'malicious',
      detected: mbReport.status === 'malicious',
      verdict: mbReport.status === 'malicious' ? 'Malicious' : 'Clean',
      threatName: mbReport.details?.signature || null,
      detail: mbReport.summary,
      definitionTime: null,
    });
  }

  const engines = sortEnginesFlaggedFirst(enginesRaw);

  const threatScore = isEicarHash
    ? Math.max(85, cymruReport.details?.detectionPercent || 95)
    : Math.max(0, ...services.map((s) => s.scoreImpact || 0));

  const extraHashItems: ThreatScoreBreakdownItem[] = isEicarHash
    ? [
        {
          source: 'EICAR Reference Digest Match',
          category: 'Test Signature Verification',
          points: 85,
          status: 'test_signature',
          reason: `Matched canonical EICAR ${algo.toUpperCase()} digest (${cleanHash.slice(0, 16)}...).`,
        },
      ]
    : [];

  const threatScoreBreakdown = buildThreatScoreBreakdown(services, extraHashItems);
  const threatScoreFormula =
    'Peak weighted severity (0-100) across queried Multi-AV hash feeds, CIRCL NSRL/Malshare, Team Cymru MHR, and reference signatures.';

  const detectedEngines = engines.filter((e) => e.infected).length;
  const totalEngines = engines.length;

  return {
    hash: cleanHash,
    algorithm: algo.toUpperCase(),
    status: isEicarHash
      ? 'EICAR Test Signature Verified'
      : maliciousCount > 0
        ? 'Malicious Hash Match'
        : isTrusted
          ? 'NSRL Known-Good Match'
          : 'Queried Across Multi-Service Feeds',
    fileType:
      circlReport.details?.fileName ||
      opswatReport.details?.fileInfo?.file_type_description ||
      (isEicarHash ? 'eicar.com (68 bytes AV Test File)' : 'Unindexed Binary / Document'),
    verdict,
    detectedEngines,
    totalEngines,
    threatScore,
    filescanThreatScore: threatScore,
    threatScoreBreakdown,
    threatScoreFormula,
    engines,
    filescanVerdict:
      verdict === 'Malicious'
        ? 'MALICIOUS'
        : verdict === 'Test Signature (EICAR)'
          ? 'EICAR_TEST_FILE'
          : verdict === 'Trusted / Clean'
            ? 'BENIGN'
            : 'UNKNOWN',
    services,
  };
}

function abusechKeyOrUndefined(key?: string): string | undefined {
  return key?.trim() || process.env.ABUSECH_AUTH_KEY || undefined;
}

export async function resolveHostnameSafely(hostname: string): Promise<string[]> {
  try {
    return await dns.resolve4(hostname);
  } catch {
    return [];
  }
}
