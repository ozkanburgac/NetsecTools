import dns from 'dns/promises';
import net from 'net';
import geoip from 'geoip-lite';
import {
  auditSmtpDomainPosture,
  normalizeAuditDomain,
  type SmtpDomainPostureReport,
} from './smtpPostureService.server.ts';
import {
  listWatchlistDomains,
  listDriftEvents,
  type WatchlistDomainItem,
  type PostureDriftEventItem,
} from './smtpPostureWatchlistService.server.ts';
import { listIocRecords } from './iocDatabaseService.server.ts';
import { syncAndListCmdbAssets } from './hybridModulesService.server.ts';
import { listMonitoredTargets } from './secmonTargetsService.server.ts';
import { querySyslogEvents } from './syslogSiemService.server.ts';
import { listSocCases } from './socGovernanceService.server.ts';
import {
  listEdlEntries,
  checkEdlAllowlist,
  isPrivateOrReservedIp,
} from './soarDefenseService.server.ts';

export type TargetKind = 'ipv4' | 'ipv6' | 'domain' | 'hostname';

export interface TargetDossierSnapshot {
  target: string;
  originalInput: string;
  kind: TargetKind;
  generatedAt: number;
  latencyMs: number;
  riskScore: number;
  riskLevel: 'Critical' | 'High' | 'Moderate' | 'Low';
  summaryLine: string;
  dns: {
    a: string[];
    aaaa: string[];
    mx: Array<{ exchange: string; priority: number }>;
    ptr: string[];
    geo: {
      country: string;
      region: string;
      city: string;
      timezone: string;
    } | null;
    isPrivateIp: boolean;
  };
  emailPosture: {
    available: boolean;
    report: SmtpDomainPostureReport | null;
    watchedDomain: WatchlistDomainItem | null;
    activeDrifts: PostureDriftEventItem[];
    error?: string;
  };
  ioc: {
    totalMatches: number;
    maliciousCount: number;
    suspiciousCount: number;
    matches: Array<{
      id: string;
      indicator: string;
      type: string;
      verdict: string;
      severity: string;
      malwareFamily: string;
      threatActor: string;
      summary: string;
      tags: string[];
    }>;
  };
  cmdb: {
    totalMatches: number;
    assets: Array<{
      id: string;
      hostname: string;
      ipAddress: string;
      assetClass: string;
      environment: string;
      criticality: string;
      owner: string;
      openPortsCount: number;
      vulnCount: number;
      sourceSystem: string;
      lastSeenAt: string;
    }>;
  };
  secmon: {
    totalMatches: number;
    targets: Array<{
      id: string;
      label: string;
      value: string;
      enabled: boolean;
      openPorts: number;
      vulnerabilities: number;
      lastScannedAt: string | null;
    }>;
  };
  siem: {
    totalEvents: number;
    alertEvents: number;
    recentEvents: Array<{
      id: number;
      timestamp: string;
      severityName: string;
      hostname: string;
      sourceIp: string;
      appName: string;
      message: string;
      matchedRuleName: string | null;
    }>;
  };
  soc: {
    totalCases: number;
    openCases: number;
    cases: Array<{
      id: string;
      caseNumber: string;
      title: string;
      severity: string;
      status: string;
      createdAt: string;
    }>;
  };
  soar: {
    edlBlocked: boolean;
    edlEntryId: string | null;
    edlReason: string | null;
    allowlisted: boolean;
    allowlistRule: string | null;
    primaryIp: string | null;
  };
  signals: Array<{
    severity: 'Critical' | 'High' | 'Medium' | 'Info';
    source: string;
    text: string;
  }>;
}

function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([
    promise.catch(() => fallback),
    new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

export function normalizeDossierTarget(raw: string): {
  ok: boolean;
  target: string;
  kind: TargetKind;
  error?: string;
} {
  let cleaned = String(raw || '').trim();
  if (!cleaned) {
    return { ok: false, target: '', kind: 'hostname', error: 'Enter an IP address, domain, or hostname.' };
  }

  // Strip protocol/path/port/email user if pasted
  if (cleaned.includes('@') && !cleaned.includes('://')) {
    cleaned = cleaned.split('@').pop() || '';
  }
  cleaned = cleaned.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0].trim();
  // Strip port on IPv4/domain (not bare IPv6)
  if (cleaned.includes(':') && net.isIP(cleaned) === 0) {
    cleaned = cleaned.split(':')[0];
  }
  cleaned = cleaned.replace(/\.$/, '').toLowerCase();

  if (!cleaned || cleaned.length > 253 || /\s/.test(cleaned)) {
    return { ok: false, target: '', kind: 'hostname', error: 'Target must be a valid IP, domain, or hostname.' };
  }

  const ipVer = net.isIP(cleaned);
  if (ipVer === 4) return { ok: true, target: cleaned, kind: 'ipv4' };
  if (ipVer === 6) return { ok: true, target: cleaned, kind: 'ipv6' };

  const domainCheck = normalizeAuditDomain(cleaned);
  if (domainCheck.ok) {
    return { ok: true, target: domainCheck.domain, kind: 'domain' };
  }

  if (/^[a-z0-9._-]{1,128}$/i.test(cleaned)) {
    return { ok: true, target: cleaned, kind: 'hostname' };
  }

  return { ok: false, target: '', kind: 'hostname', error: 'Invalid IP address, domain, or hostname.' };
}

export async function buildTargetDossier(
  rawInput: string,
  options?: { includeLiveEmailPosture?: boolean }
): Promise<TargetDossierSnapshot> {
  const startedAt = Date.now();
  const norm = normalizeDossierTarget(rawInput);
  if (!norm.ok) {
    throw new Error(norm.error || 'Invalid target.');
  }

  const { target, kind } = norm;
  const includeLiveEmailPosture = options?.includeLiveEmailPosture !== false;

  // 1. Live DNS & GeoIP resolution
  let a: string[] = [];
  let aaaa: string[] = [];
  let mx: Array<{ exchange: string; priority: number }> = [];
  let ptr: string[] = [];

  if (kind === 'ipv4' || kind === 'ipv6') {
    ptr = await withTimeout(dns.reverse(target), 2200, []);
    if (kind === 'ipv4') a = [target];
    else aaaa = [target];
  } else if (kind === 'domain') {
    const [resA, resAaaa, resMx] = await Promise.all([
      withTimeout(dns.resolve4(target), 2200, []),
      withTimeout(dns.resolve6(target), 2200, []),
      withTimeout(dns.resolveMx(target), 2200, []),
    ]);
    a = resA.slice(0, 8);
    aaaa = resAaaa.slice(0, 6);
    mx = resMx
      .sort((x, y) => x.priority - y.priority)
      .slice(0, 6)
      .map((m) => ({ exchange: m.exchange, priority: m.priority }));
  }

  const primaryIp = kind === 'ipv4' || kind === 'ipv6' ? target : a[0] || aaaa[0] || null;
  const isPrivateIp = primaryIp ? isPrivateOrReservedIp(primaryIp) : false;

  let geo: TargetDossierSnapshot['dns']['geo'] = null;
  if (primaryIp && !isPrivateIp) {
    try {
      const lookup = geoip.lookup(primaryIp);
      if (lookup) {
        geo = {
          country: lookup.country || '',
          region: lookup.region || '',
          city: lookup.city || '',
          timezone: lookup.timezone || '',
        };
      }
    } catch {}
  }

  // 2. Live Email Auth Posture + Watchlist & Drift Status (for public domains)
  let emailPosture: TargetDossierSnapshot['emailPosture'] = {
    available: false,
    report: null,
    watchedDomain: null,
    activeDrifts: [],
  };

  if (kind === 'domain') {
    const watched = listWatchlistDomains().find((d) => d.domain === target) || null;
    const activeDrifts = listDriftEvents({ domain: target, acknowledged: false, limit: 10 });
    let report: SmtpDomainPostureReport | null = null;
    let postureError: string | undefined;

    if (includeLiveEmailPosture) {
      try {
        report = await withTimeout(
          auditSmtpDomainPosture(target, watched?.dkimSelectors),
          4500,
          null
        );
      } catch (err: any) {
        postureError = err?.message || 'DNS posture check timed out';
      }
    }

    emailPosture = {
      available: Boolean(report || watched),
      report,
      watchedDomain: watched,
      activeDrifts,
      error: postureError,
    };
  }

  // 3. Correlate IOC Threat Intel
  let iocMatches: TargetDossierSnapshot['ioc']['matches'] = [];
  try {
    const queries = Array.from(new Set([target, ...(primaryIp ? [primaryIp] : [])]));
    const seen = new Set<string>();
    for (const q of queries) {
      const rows = listIocRecords({ q });
      for (const r of rows) {
        if (seen.has(r.id)) continue;
        seen.add(r.id);
        iocMatches.push({
          id: r.id,
          indicator: r.indicator,
          type: r.type,
          verdict: r.verdict,
          severity: r.severity,
          malwareFamily: r.malwareFamily || '',
          threatActor: r.threatActor || '',
          summary: r.summary || '',
          tags: Array.isArray(r.tags) ? r.tags : [],
        });
      }
    }
  } catch {}
  iocMatches = iocMatches.slice(0, 12);
  const maliciousCount = iocMatches.filter((m) => m.verdict === 'malicious').length;
  const suspiciousCount = iocMatches.filter((m) => m.verdict === 'suspicious').length;

  // 4. Correlate Enterprise CMDB Assets
  let cmdbAssets: TargetDossierSnapshot['cmdb']['assets'] = [];
  try {
    const { assets } = syncAndListCmdbAssets();
    const needles = [target, ...(primaryIp ? [primaryIp] : []), ...ptr.map((p) => p.toLowerCase())];
    cmdbAssets = assets
      .filter((asset) => {
        const hay = `${asset.assetKey} ${asset.hostname} ${asset.ipAddress}`.toLowerCase();
        return needles.some((n) => n && hay.includes(n));
      })
      .slice(0, 8)
      .map((aItem) => ({
        id: aItem.id,
        hostname: aItem.hostname,
        ipAddress: aItem.ipAddress,
        assetClass: aItem.assetClass,
        environment: aItem.environment,
        criticality: aItem.criticality,
        owner: aItem.owner,
        openPortsCount: aItem.openPortsCount,
        vulnCount: aItem.vulnCount,
        sourceSystem: aItem.sourceSystem,
        lastSeenAt: aItem.lastSeenAt,
      }));
  } catch {}

  // 5. Correlate Security Monitoring Targets
  let secmonMatches: TargetDossierSnapshot['secmon']['targets'] = [];
  try {
    const allTargets = listMonitoredTargets();
    const needles = [target, ...(primaryIp ? [primaryIp] : [])];
    secmonMatches = allTargets
      .filter((t) => {
        const hay = `${t.value} ${t.hostname || ''} ${t.label || ''} ${t.latestResult?.resolvedIp || ''}`.toLowerCase();
        return needles.some((n) => n && hay.includes(n));
      })
      .slice(0, 8)
      .map((t) => ({
        id: t.id,
        label: t.label || t.value,
        value: t.value,
        enabled: t.enabled,
        openPorts: t.latestResult?.counts?.openPorts || 0,
        vulnerabilities: t.latestResult?.counts?.vulnerabilities || 0,
        lastScannedAt: t.lastScannedAt || null,
      }));
  } catch {}

  // 6. Correlate SIEM Syslog Events
  let siemTotal = 0;
  let siemAlerts = 0;
  let siemRecent: TargetDossierSnapshot['siem']['recentEvents'] = [];
  try {
    const res = querySyslogEvents({ search: target, limit: 12 });
    siemTotal = res.total || 0;
    siemAlerts = res.events.filter((e) => Boolean(e.matchedRuleName)).length;
    siemRecent = res.events.slice(0, 10).map((e) => ({
      id: e.id,
      timestamp: e.receivedAt || e.timestamp,
      severityName: e.severityName,
      hostname: e.hostname,
      sourceIp: e.sourceIp,
      appName: e.appName,
      message: e.message,
      matchedRuleName: e.matchedRuleName || null,
    }));
  } catch {}

  // 7. Correlate SOC Cases
  let socMatches: TargetDossierSnapshot['soc']['cases'] = [];
  try {
    const { cases } = listSocCases({ search: target });
    socMatches = cases.slice(0, 10).map((c) => ({
      id: c.id,
      caseNumber: c.caseNumber,
      title: c.title,
      severity: c.severity,
      status: c.status,
      createdAt: c.createdAt,
    }));
  } catch {}
  const openSocCases = socMatches.filter((c) => c.status !== 'closed').length;

  // 8. Correlate SOAR Firewall EDL Status
  let edlBlocked = false;
  let edlEntryId: string | null = null;
  let edlReason: string | null = null;
  let allowlisted = false;
  let allowlistRule: string | null = null;

  if (primaryIp) {
    try {
      const entries = listEdlEntries(false);
      const match = entries.find((e) => e.ip === primaryIp && e.status === 'active');
      if (match) {
        edlBlocked = true;
        edlEntryId = match.id;
        edlReason = match.reason || null;
      }
      const allow = checkEdlAllowlist(primaryIp);
      allowlisted = allow.allowlisted;
      allowlistRule = allow.matchedRule;
    } catch {}
  }

  // 9. Compute Composite Risk Score & Key Signals
  let riskScore = 10;
  const signals: TargetDossierSnapshot['signals'] = [];

  if (maliciousCount > 0) {
    riskScore += Math.min(45, maliciousCount * 30);
    signals.push({
      severity: 'Critical',
      source: 'IOC Threat Intel',
      text: `${maliciousCount} malicious IOC record(s) matched this target or resolved IP.`,
    });
  } else if (suspiciousCount > 0) {
    riskScore += Math.min(25, suspiciousCount * 15);
    signals.push({
      severity: 'High',
      source: 'IOC Threat Intel',
      text: `${suspiciousCount} suspicious IOC indicator(s) associated with this target.`,
    });
  }

  if (emailPosture.activeDrifts.length > 0) {
    riskScore += Math.min(25, emailPosture.activeDrifts.length * 14);
    signals.push({
      severity: emailPosture.activeDrifts.some((d) => d.severity === 'Critical' || d.severity === 'High')
        ? 'High'
        : 'Medium',
      source: 'Email Posture Watchlist',
      text: `${emailPosture.activeDrifts.length} unacknowledged DNS authentication drift alert(s) active.`,
    });
  }

  if (emailPosture.report && emailPosture.report.score < 70) {
    riskScore += 18;
    signals.push({
      severity: emailPosture.report.score < 50 ? 'High' : 'Medium',
      source: 'Email Auth Posture',
      text: `Domain email authentication graded ${emailPosture.report.grade} (${emailPosture.report.score}/100) with ${emailPosture.report.remediationActions.length} DNS hardening gap(s).`,
    });
  }

  if (openSocCases > 0) {
    riskScore += Math.min(25, openSocCases * 12);
    signals.push({
      severity: socMatches.some((c) => c.status !== 'closed' && c.severity === 'Critical')
        ? 'Critical'
        : 'High',
      source: 'SOC Cases',
      text: `${openSocCases} open SOC case(s) reference this target.`,
    });
  }

  if (siemAlerts > 0) {
    riskScore += Math.min(18, siemAlerts * 6);
    signals.push({
      severity: 'High',
      source: 'SIEM Syslog',
      text: `${siemAlerts} recent SIEM detection rule alert(s) out of ${siemTotal} matching log events.`,
    });
  }

  const totalVulns =
    cmdbAssets.reduce((acc, item) => acc + item.vulnCount, 0) +
    secmonMatches.reduce((acc, item) => acc + item.vulnerabilities, 0);
  if (totalVulns > 0) {
    riskScore += Math.min(20, totalVulns * 4);
    signals.push({
      severity: totalVulns >= 5 ? 'High' : 'Medium',
      source: 'Asset Vulnerability Posture',
      text: `${totalVulns} vulnerability finding(s) logged across CMDB / Security Monitoring.`,
    });
  }

  if (edlBlocked) {
    signals.push({
      severity: 'Info',
      source: 'SOAR Firewall EDL',
      text: `Primary IP ${primaryIp} is actively blocked in the Dynamic Blocklist EDL.`,
    });
  }

  if (signals.length === 0) {
    signals.push({
      severity: 'Info',
      source: 'Cross-Module Correlation',
      text: 'No malicious IOCs, open SOC cases, or active posture drift alerts detected.',
    });
  }

  riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));
  const riskLevel: TargetDossierSnapshot['riskLevel'] =
    riskScore >= 75 ? 'Critical' : riskScore >= 50 ? 'High' : riskScore >= 25 ? 'Moderate' : 'Low';

  const summaryParts = [
    kind.toUpperCase(),
    primaryIp && primaryIp !== target ? `IP ${primaryIp}` : null,
    emailPosture.report ? `Email Grade ${emailPosture.report.grade}` : null,
    `${iocMatches.length} IOC`,
    `${siemTotal} SIEM`,
    `${openSocCases} Open SOC`,
  ].filter(Boolean);

  return {
    target,
    originalInput: rawInput,
    kind,
    generatedAt: Date.now(),
    latencyMs: Date.now() - startedAt,
    riskScore,
    riskLevel,
    summaryLine: summaryParts.join(' · '),
    dns: {
      a,
      aaaa,
      mx,
      ptr,
      geo,
      isPrivateIp,
    },
    emailPosture,
    ioc: {
      totalMatches: iocMatches.length,
      maliciousCount,
      suspiciousCount,
      matches: iocMatches,
    },
    cmdb: {
      totalMatches: cmdbAssets.length,
      assets: cmdbAssets,
    },
    secmon: {
      totalMatches: secmonMatches.length,
      targets: secmonMatches,
    },
    siem: {
      totalEvents: siemTotal,
      alertEvents: siemAlerts,
      recentEvents: siemRecent,
    },
    soc: {
      totalCases: socMatches.length,
      openCases: openSocCases,
      cases: socMatches,
    },
    soar: {
      edlBlocked,
      edlEntryId,
      edlReason,
      allowlisted,
      allowlistRule,
      primaryIp,
    },
    signals,
  };
}
