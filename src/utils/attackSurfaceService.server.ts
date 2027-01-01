import { listMonitoredTargets } from "./secmonTargetsService.server.ts";
import { syncAndListCmdbAssets } from "./hybridModulesService.server.ts";
import { listPentestFindings } from "./enterpriseHybridCore.server.ts";
import { listWatchlistDomains } from "./smtpPostureWatchlistService.server.ts";
import { listEdlEntries } from "./soarDefenseService.server.ts";
import { createSocCase } from "./socGovernanceService.server.ts";
import {
  querySyslogEvents,
  type SyslogEventRecord,
} from "./syslogSiemService.server.ts";
import {
  listCorrelationRules,
  listExploitedVectorAlerts,
  listRegisteredIpRanges,
  listStoredVulnFindings,
  normalizeExposureSeverity,
  recordOrBumpExploitedVectorAlert,
  SEVERITY_WEIGHT,
  updateExploitedVectorAlert,
  type ExploitedVectorAlertRecord,
  type ExposureSeverity,
  type FwVulnCorrelationRuleRecord,
} from "./attackSurfaceStore.server.ts";

export interface UnifiedActiveVulnerability {
  id: string;
  host: string;
  ip: string | null;
  port: number | null;
  protocol: string;
  service: string;
  endpointUrl: string | null;
  severity: ExposureSeverity;
  category: string;
  title: string;
  cve: string | null;
  source: string;
}

export interface IpRangeExposureSummary {
  id: string;
  cidr: string;
  label: string;
  environment: string;
  owner: string;
  registered: boolean;
  assetCount: number;
  openPortCount: number;
  highRiskPortCount: number;
  webEndpointCount: number;
  vulnCount: number;
  cveCount: number;
  firewallHits: number;
  exploitedVectorCount: number;
  riskScore: number;
  grade: "A" | "B" | "C" | "D" | "F";
  riskLevel: ExposureSeverity;
  assets: string[];
}

export interface OpenPortExposureSummary {
  port: number;
  protocol: string;
  service: string;
  category: "Remote Admin" | "DB & Cache" | "Web & API" | "Mail" | "Infrastructure";
  exposedAssetCount: number;
  exposedAssets: Array<{ host: string; ip: string | null; risk: ExposureSeverity; banner: string | null }>;
  highestRisk: ExposureSeverity;
  vulnCount: number;
  cves: string[];
  firewallHits: number;
  exploitedVectorCount: number;
  riskScore: number;
}

export interface WebEndpointExposureSummary {
  id: string;
  url: string;
  host: string;
  ip: string | null;
  port: number;
  scheme: "https" | "http" | "mail";
  statusCode: number | null;
  serverHeader: string | null;
  tlsProtocol: string | null;
  tlsDaysRemaining: number | null;
  tlsAuthorized: boolean | null;
  emailPostureGrade: string | null;
  emailPostureScore: number | null;
  vulnCount: number;
  cves: string[];
  exploitedVectorCount: number;
  riskScore: number;
  riskLevel: ExposureSeverity;
  source: string;
}

export interface AssetExposureRow {
  assetKey: string;
  hostname: string;
  ip: string | null;
  cidr24: string | null;
  assetClass: string;
  environment: string;
  owner: string;
  sources: string[];
  openPorts: Array<{ port: number; service: string; risk: ExposureSeverity }>;
  webEndpoints: string[];
  vulnCount: number;
  criticalHighVulns: number;
  cves: string[];
  firewallHits: number;
  exploitedVectorCount: number;
  riskScore: number;
  riskLevel: ExposureSeverity;
  breakdown: {
    portRisk: number;
    vulnRisk: number;
    webRisk: number;
    activeExploitRisk: number;
  };
}

export type HeatmapVectorCategory =
  | "Remote Admin"
  | "DB & Cache"
  | "Web & TLS"
  | "Mail Perimeter"
  | "Active CVEs"
  | "Exploited Vectors";

export interface ExposureHeatmapRow {
  rowKey: string;
  label: string;
  sublabel: string;
  assetCount: number;
  riskScore: number;
  cells: Record<
    HeatmapVectorCategory,
    {
      score: number;
      count: number;
      severity: ExposureSeverity | "None";
    }
  >;
}

export interface AttackSurfaceMatrixPayload {
  generatedAt: string;
  summary: {
    overallExposureScore: number;
    overallGrade: "A" | "B" | "C" | "D" | "F";
    overallRiskLevel: ExposureSeverity;
    totalAssets: number;
    criticalAssets: number;
    ipRangeCount: number;
    uniqueOpenPorts: number;
    totalOpenPortInstances: number;
    webEndpointCount: number;
    activeVulnCount: number;
    uniqueCveCount: number;
    activeExploitedVectors: number;
    totalExploitedVectors: number;
    enabledCorrelationRules: number;
    recentFirewallEventsAnalyzed: number;
  };
  heatmapCategories: HeatmapVectorCategory[];
  heatmapRows: ExposureHeatmapRow[];
  ipRanges: IpRangeExposureSummary[];
  openPorts: OpenPortExposureSummary[];
  webEndpoints: WebEndpointExposureSummary[];
  assets: AssetExposureRow[];
  exploitedVectors: ExploitedVectorAlertRecord[];
  rules: FwVulnCorrelationRuleRecord[];
}

const REMOTE_ADMIN_PORTS = new Set([21, 22, 23, 445, 3389, 5900, 5985, 5986]);
const DB_CACHE_PORTS = new Set([1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]);
const WEB_PORTS = new Set([80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443]);
const MAIL_PORTS = new Set([25, 110, 143, 465, 587, 993, 995]);

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isValidIpv4(ip: string | null | undefined): ip is string {
  if (!ip) return false;
  const m = ip.trim().match(IPV4_REGEX);
  if (!m) return false;
  return [m[1], m[2], m[3], m[4]].every((o) => Number(o) >= 0 && Number(o) <= 255);
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const [netIp, prefixStr] = cidr.split("/");
  if (!isValidIpv4(netIp)) return false;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(netIp) & mask);
}

function ipv4ToSlash24(ip: string | null | undefined): string | null {
  if (!isValidIpv4(ip)) return null;
  const parts = ip.trim().split(".");
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

function classifyPortCategory(port: number): OpenPortExposureSummary["category"] {
  if (REMOTE_ADMIN_PORTS.has(port)) return "Remote Admin";
  if (DB_CACHE_PORTS.has(port)) return "DB & Cache";
  if (WEB_PORTS.has(port)) return "Web & API";
  if (MAIL_PORTS.has(port)) return "Mail";
  return "Infrastructure";
}

function defaultPortRisk(port: number): ExposureSeverity {
  if (DB_CACHE_PORTS.has(port) || [23, 445, 3389, 5900].includes(port)) return "Critical";
  if ([21, 22, 80, 8080, 8888, 9000].includes(port)) return "High";
  if ([25, 110, 143, 443, 8443].includes(port)) return "Medium";
  return "Low";
}

function scoreToRiskLevel(score: number): ExposureSeverity {
  if (score >= 75) return "Critical";
  if (score >= 50) return "High";
  if (score >= 25) return "Medium";
  return "Low";
}

function scoreToGrade(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score < 20) return "A";
  if (score < 40) return "B";
  if (score < 60) return "C";
  if (score < 80) return "D";
  return "F";
}

function extractPortFromAssetString(asset: string): { host: string; ip: string | null; port: number | null } {
  const trimmed = asset.trim().replace(/^https?:\/\//i, "").split("/")[0];
  const portMatch = trimmed.match(/^(.+):(\d{1,5})$/);
  const host = (portMatch ? portMatch[1] : trimmed).toLowerCase();
  const port = portMatch ? Number(portMatch[2]) : null;
  const ip = isValidIpv4(host) ? host : null;
  return { host, ip, port: port && port >= 1 && port <= 65535 ? port : null };
}

// ============================================================================
// UNIFIED ACTIVE VULNERABILITY COLLECTOR (NMAP + SECMON + PENTEST)
// ============================================================================

export function collectUnifiedActiveVulnerabilities(): UnifiedActiveVulnerability[] {
  const list: UnifiedActiveVulnerability[] = [];
  const seen = new Set<string>();

  const pushUnique = (item: UnifiedActiveVulnerability) => {
    const key = `${(item.ip || item.host).toLowerCase()}|${item.port ?? -1}|${(item.cve || item.title).toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    list.push(item);
  };

  // 1. Persisted Nmap Passive Vuln Audits & Registered EASM Vulnerability Findings
  try {
    for (const f of listStoredVulnFindings(false)) {
      pushUnique({
        id: f.id,
        host: f.host,
        ip: f.ip,
        port: f.port,
        protocol: f.protocol,
        service: f.service,
        endpointUrl: f.endpointUrl,
        severity: f.severity,
        category: f.category,
        title: f.title,
        cve: f.cve,
        source: f.source,
      });
    }
  } catch {
    // non-fatal
  }

  // 2. Security Monitoring Service live target scan results (CVEs, defensive vulns, high-risk open ports)
  try {
    for (const t of listMonitoredTargets()) {
      const res = t.latestResult;
      if (!res) continue;
      const host = (t.hostname || t.value).toLowerCase();
      const ip = res.resolvedIp || (isValidIpv4(t.value) ? t.value : null);

      for (const cve of res.cves || []) {
        const matchedPort = res.activePorts?.[0]?.port ?? (res.httpSummary ? 443 : null);
        pushUnique({
          id: `secmon-cve-${t.id}-${cve.cveId}`,
          host,
          ip,
          port: matchedPort,
          protocol: "tcp",
          service: cve.product || res.activePorts?.[0]?.service || "service",
          endpointUrl: res.httpSummary?.url || null,
          severity: normalizeExposureSeverity(cve.severity),
          category: "CVE Advisory",
          title: `${cve.cveId}: ${cve.product || host}`,
          cve: cve.cveId,
          source: "Security Monitoring Scan",
        });
      }

      for (const v of res.vulnerabilities || []) {
        const portInEvidence = v.evidence?.match(/:(\d{1,5})\b/)?.[1];
        const parsedPort = portInEvidence ? Number(portInEvidence) : res.activePorts?.[0]?.port ?? null;
        pushUnique({
          id: `secmon-vuln-${t.id}-${v.id}`,
          host,
          ip,
          port: parsedPort && parsedPort <= 65535 ? parsedPort : null,
          protocol: "tcp",
          service: res.activePorts?.find((p) => p.port === parsedPort)?.service || v.category || "network",
          endpointUrl: res.httpSummary?.url || null,
          severity: normalizeExposureSeverity(v.severity),
          category: v.category || "Vulnerability",
          title: v.title,
          cve: v.title.match(/CVE-\d{4}-\d+/i)?.[0]?.toUpperCase() || null,
          source: "Security Monitoring Scan",
        });
      }

      for (const p of res.activePorts || []) {
        if (p.status !== "open") continue;
        if (p.risk === "Critical" || p.risk === "High" || DB_CACHE_PORTS.has(p.port) || REMOTE_ADMIN_PORTS.has(p.port)) {
          pushUnique({
            id: `secmon-port-${t.id}-${p.port}`,
            host,
            ip,
            port: p.port,
            protocol: "tcp",
            service: p.service || `port-${p.port}`,
            endpointUrl: WEB_PORTS.has(p.port) ? `${p.port === 443 || p.port === 8443 ? "https" : "http"}://${host}:${p.port}` : null,
            severity: normalizeExposureSeverity(p.risk),
            category: "Exposed Open Port",
            title: `Exposed ${p.service || "service"} on port ${p.port}/tcp`,
            cve: null,
            source: "SecMon Open Port Scan",
          });
        }
      }
    }
  } catch {
    // non-fatal
  }

  // 3. Pentest Tracker open findings
  try {
    const { findings } = listPentestFindings();
    for (const f of findings) {
      if (f.status === "Verified Fixed") continue;
      const parsed = extractPortFromAssetString(f.asset || "");
      if (!parsed.host) continue;
      pushUnique({
        id: `pentest-${f.id}`,
        host: parsed.host,
        ip: parsed.ip,
        port: parsed.port,
        protocol: "tcp",
        service: f.sourceModule || "application",
        endpointUrl: /^https?:\/\//i.test(f.asset) ? f.asset : null,
        severity: normalizeExposureSeverity(f.severity),
        category: "Pentest Finding",
        title: f.title,
        cve: f.cveId || null,
        source: "Pentest Tracker",
      });
    }
  } catch {
    // non-fatal
  }

  return list;
}

// ============================================================================
// REAL-TIME FIREWALL SYSLOG <-> VULNERABILITY CORRELATION ENGINE
// ============================================================================

export function evaluateFirewallEventForExploitCorrelation(
  event: SyslogEventRecord,
  options?: { allowAutoSocCase?: boolean; cachedVulns?: UnifiedActiveVulnerability[]; cachedRules?: FwVulnCorrelationRuleRecord[] }
): ExploitedVectorAlertRecord[] {
  const rules = (options?.cachedRules ?? listCorrelationRules()).filter((r) => r.enabled);
  if (rules.length === 0) return [];

  const activeVulns = options?.cachedVulns ?? collectUnifiedActiveVulnerabilities();
  if (activeVulns.length === 0) return [];

  const eventDeviceType = String(event.deviceType || "unknown").toLowerCase();
  const eventAction = String(event.action || "other").toLowerCase();
  const dstIp = event.dstIp && isValidIpv4(event.dstIp) ? event.dstIp : null;
  const srcIp = event.srcIp && isValidIpv4(event.srcIp) ? event.srcIp : event.sourceIp;
  const dstPort = event.dstPort ?? null;
  const eventHostLower = String(event.hostname || "").trim().toLowerCase();
  const messageText = `${event.appName || ""} ${event.message || ""}`;

  // Identify candidate target IPs/hosts referenced by this firewall syslog event
  const candidateTargets = new Set<string>();
  if (dstIp) candidateTargets.add(dstIp);
  if (eventHostLower && eventHostLower !== "unknown") candidateTargets.add(eventHostLower);
  for (const ip of event.extractedIps || []) {
    if (ip && ip !== srcIp && ip !== "127.0.0.1" && ip !== "0.0.0.0") {
      candidateTargets.add(ip);
    }
  }
  if (candidateTargets.size === 0 && srcIp && isValidIpv4(srcIp)) {
    candidateTargets.add(srcIp);
  }

  // Filter active vulnerabilities matching this event's target host or destination IP
  const hostMatchedVulns = activeVulns.filter((v) => {
    const vIp = v.ip?.toLowerCase();
    const vHost = v.host.toLowerCase();
    if (vIp && candidateTargets.has(vIp)) return true;
    if (vHost && candidateTargets.has(vHost)) return true;
    if (vHost && messageText.toLowerCase().includes(vHost)) return true;
    return false;
  });

  if (hostMatchedVulns.length === 0) return [];

  const triggeredAlerts: ExploitedVectorAlertRecord[] = [];
  const allowAutoSocCase = options?.allowAutoSocCase !== false;

  for (const rule of rules) {
    // 1. Device type filter
    if (rule.deviceTypes.length > 0 && !rule.deviceTypes.includes(eventDeviceType)) {
      continue;
    }

    // 2. Firewall action filter
    if (rule.firewallActions.length > 0 && !rule.firewallActions.includes(eventAction)) {
      continue;
    }

    // 3. Optional payload regex filter
    let payloadMatched = false;
    if (rule.payloadRegex) {
      try {
        const re = new RegExp(rule.payloadRegex, "i");
        if (!re.test(messageText)) continue;
        payloadMatched = true;
      } catch {
        continue;
      }
    }

    // 4. Target port whitelist on rule
    if (rule.targetPorts.length > 0 && dstPort !== null && !rule.targetPorts.includes(dstPort)) {
      continue;
    }

    // 5. Find highest-severity matching vulnerability on target host/IP
    const minWeight = SEVERITY_WEIGHT[rule.minVulnSeverity];
    const matchingVulns = hostMatchedVulns.filter((v) => {
      if (SEVERITY_WEIGHT[v.severity] < minWeight) return false;
      if (rule.targetPorts.length > 0 && v.port !== null && !rule.targetPorts.includes(v.port)) {
        return false;
      }
      if (rule.requirePortMatch) {
        if (dstPort === null || v.port === null) return false;
        return dstPort === v.port;
      }
      return true;
    });

    if (matchingVulns.length === 0) continue;

    // Pick strongest vulnerability match (exact port + CVE + highest severity)
    matchingVulns.sort((a, b) => {
      const aExact = dstPort !== null && a.port === dstPort ? 1 : 0;
      const bExact = dstPort !== null && b.port === dstPort ? 1 : 0;
      if (bExact !== aExact) return bExact - aExact;
      const aCve = a.cve ? 1 : 0;
      const bCve = b.cve ? 1 : 0;
      if (bCve !== aCve) return bCve - aCve;
      return SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
    });

    const bestVuln = matchingVulns[0];

    // Calculate confidence score (65 - 99)
    let confidence = 68;
    if (dstIp && bestVuln.ip && dstIp === bestVuln.ip) confidence += 10;
    if (dstPort !== null && bestVuln.port === dstPort) confidence += 10;
    if (bestVuln.cve) confidence += 5;
    if (eventAction === "allow" || eventAction === "alert") confidence += 5;
    if (payloadMatched) confidence += 6;
    confidence = Math.min(99, confidence);

    const attackerIp =
      srcIp && srcIp !== bestVuln.ip && srcIp !== "127.0.0.1"
        ? srcIp
        : event.extractedIps.find((ip) => ip !== bestVuln.ip && ip !== "127.0.0.1") || event.sourceIp || "unknown";

    const { alert, isNew } = recordOrBumpExploitedVectorAlert({
      rule,
      confidence,
      attackerIp,
      targetHost: bestVuln.host,
      targetIp: bestVuln.ip || dstIp,
      targetPort: dstPort ?? bestVuln.port,
      protocol: event.netProto || bestVuln.protocol || "TCP",
      service: bestVuln.service,
      firewallHost: event.hostname || "perimeter-fw",
      firewallVendor: event.vendor || "Perimeter Firewall",
      firewallAction: eventAction,
      syslogEventId: event.id ?? null,
      syslogMessage: event.message || event.rawMessage,
      matchedVulnId: bestVuln.id,
      matchedVulnTitle: bestVuln.title,
      matchedCve: bestVuln.cve,
      matchedVulnSeverity: bestVuln.severity,
      vulnSource: bestVuln.source,
      eventMs: event.receivedAtMs || Date.now(),
    });

    let finalAlert = alert;

    // Optional automated SOC Case creation on brand-new high/critical exploited vector
    if (isNew && allowAutoSocCase && rule.autoCreateSocCase && !alert.socCaseNumber) {
      try {
        const caseRes = createSocCase({
          title: `Exploited Vector: ${attackerIp} → ${alert.targetHost}${alert.targetPort ? `:${alert.targetPort}` : ""} (${bestVuln.cve || bestVuln.title})`,
          description: `Automated Firewall-to-Vulnerability correlation rule "${rule.name}" detected ${event.vendor} (${eventAction.toUpperCase()}) traffic from ${attackerIp} targeting vulnerable asset ${alert.targetHost}${alert.targetPort ? `:${alert.targetPort}` : ""} (${bestVuln.title}${bestVuln.cve ? ` / ${bestVuln.cve}` : ""}). Confidence: ${confidence}%.`,
          severity: rule.severity,
          mitreTactic: rule.mitreTechnique,
          sourceType: "alert",
          affectedHosts: [alert.targetHost, ...(alert.targetIp && alert.targetIp !== alert.targetHost ? [alert.targetIp] : [])],
          tags: [
            "exploited-vector",
            "fw-vuln-correlation",
            ...(bestVuln.cve ? [bestVuln.cve.toLowerCase()] : []),
          ],
          createdBy: "easm-exploit-correlator",
          initialNote: `Matched firewall syslog event #${event.id ?? "live"}: ${event.message.slice(0, 320)}`,
        });
        if (caseRes.ok && caseRes.caseRecord) {
          const linked = updateExploitedVectorAlert(alert.id, {
            socCaseNumber: caseRes.caseRecord.caseNumber,
          });
          if (linked) finalAlert = linked;
        }
      } catch {
        // non-fatal
      }
    }

    triggeredAlerts.push(finalAlert);
  }

  return triggeredAlerts;
}

export function sweepRecentFirewallLogsForExploits(limit = 300): {
  eventsScanned: number;
  activeVulnsCount: number;
  enabledRulesCount: number;
  triggeredCount: number;
  alerts: ExploitedVectorAlertRecord[];
} {
  const { events } = querySyslogEvents({ limit: Math.max(20, Math.min(800, limit)) });
  const activeVulns = collectUnifiedActiveVulnerabilities();
  const rules = listCorrelationRules().filter((r) => r.enabled);
  const triggered: ExploitedVectorAlertRecord[] = [];

  // Process oldest-to-newest so timestamps & hit counts advance chronologically
  const chronological = [...events].reverse();
  for (const ev of chronological) {
    const matches = evaluateFirewallEventForExploitCorrelation(ev, {
      allowAutoSocCase: false,
      cachedVulns: activeVulns,
      cachedRules: rules,
    });
    triggered.push(...matches);
  }

  return {
    eventsScanned: chronological.length,
    activeVulnsCount: activeVulns.length,
    enabledRulesCount: rules.length,
    triggeredCount: triggered.length,
    alerts: listExploitedVectorAlerts({ limit: 120 }),
  };
}

// ============================================================================
// EXTERNAL ATTACK SURFACE & EXPOSURE MATRIX AGGREGATOR
// ============================================================================

export function buildAttackSurfaceMatrix(): AttackSurfaceMatrixPayload {
  const monitoredTargets = listMonitoredTargets();
  const { assets: cmdbAssets } = syncAndListCmdbAssets();
  const activeVulns = collectUnifiedActiveVulnerabilities();
  const watchlistDomains = listWatchlistDomains();
  const registeredRanges = listRegisteredIpRanges();
  const exploitedVectors = listExploitedVectorAlerts({ limit: 120 });
  const rules = listCorrelationRules();
  const activeEdlIps = new Set(
    listEdlEntries()
      .filter((e) => e.status === "active")
      .map((e) => e.ip)
  );
  const { events: recentSyslog } = querySyslogEvents({ limit: 400 });

  // Index recent firewall hits by target IP/host and by destination port
  const fwHitsByHost = new Map<string, number>();
  const fwHitsByPort = new Map<number, number>();
  let fwEventsCount = 0;

  for (const ev of recentSyslog) {
    const isNetDevice = ["firewall", "router", "ids_waf"].includes(String(ev.deviceType || "").toLowerCase());
    if (isNetDevice) fwEventsCount += 1;
    if (ev.dstIp) {
      fwHitsByHost.set(ev.dstIp.toLowerCase(), (fwHitsByHost.get(ev.dstIp.toLowerCase()) || 0) + 1);
    }
    if (ev.hostname) {
      fwHitsByHost.set(ev.hostname.toLowerCase(), (fwHitsByHost.get(ev.hostname.toLowerCase()) || 0) + 1);
    }
    if (ev.dstPort) {
      fwHitsByPort.set(ev.dstPort, (fwHitsByPort.get(ev.dstPort) || 0) + 1);
    }
  }

  // Index exploited vectors (sync live EDL blocked status too)
  const enrichedExploitedVectors = exploitedVectors.map((ev) => ({
    ...ev,
    edlBlocked: ev.edlBlocked || activeEdlIps.has(ev.attackerIp),
  }));

  const activeExploitList = enrichedExploitedVectors.filter(
    (e) => e.status === "active" || e.status === "investigating"
  );

  // Build unified per-asset accumulator
  interface MutableAsset {
    assetKey: string;
    hostname: string;
    ip: string | null;
    assetClass: string;
    environment: string;
    owner: string;
    sources: Set<string>;
    portsMap: Map<number, { port: number; service: string; risk: ExposureSeverity; banner: string | null }>;
    webEndpoints: Set<string>;
    vulns: UnifiedActiveVulnerability[];
    cves: Set<string>;
    emailPostureScore: number | null;
    emailPostureGrade: string | null;
  }

  const assetsMap = new Map<string, MutableAsset>();

  const getOrCreateAsset = (params: {
    keyHint: string;
    hostname: string;
    ip?: string | null;
    assetClass?: string;
    environment?: string;
    owner?: string;
    source: string;
  }): MutableAsset => {
    const cleanIp = isValidIpv4(params.ip) ? params.ip : isValidIpv4(params.hostname) ? params.hostname : null;
    const key = (cleanIp || params.keyHint || params.hostname).trim().toLowerCase();

    // Check if an existing asset already matches this IP or hostname
    let existing = assetsMap.get(key);
    if (!existing && cleanIp) {
      for (const a of assetsMap.values()) {
        if (a.ip === cleanIp || a.hostname.toLowerCase() === params.hostname.toLowerCase()) {
          existing = a;
          break;
        }
      }
    }
    if (!existing) {
      existing = {
        assetKey: key,
        hostname: params.hostname || cleanIp || key,
        ip: cleanIp,
        assetClass: params.assetClass || (cleanIp ? "perimeter_host" : "web_domain"),
        environment: params.environment || "External Perimeter",
        owner: params.owner || "NetSec Ops",
        sources: new Set([params.source]),
        portsMap: new Map(),
        webEndpoints: new Set(),
        vulns: [],
        cves: new Set(),
        emailPostureScore: null,
        emailPostureGrade: null,
      };
      assetsMap.set(key, existing);
    } else {
      existing.sources.add(params.source);
      if (!existing.ip && cleanIp) existing.ip = cleanIp;
      if (existing.hostname === existing.ip && params.hostname && !isValidIpv4(params.hostname)) {
        existing.hostname = params.hostname;
      }
    }
    return existing;
  };

  const webEndpointsMap = new Map<string, WebEndpointExposureSummary>();

  // 1. Ingest SecMon targets
  for (const t of monitoredTargets) {
    const res = t.latestResult;
    const host = (t.hostname || t.value).toLowerCase();
    const ip = res?.resolvedIp || (isValidIpv4(t.value) ? t.value : null);
    const asset = getOrCreateAsset({
      keyHint: ip || host,
      hostname: t.label || host,
      ip,
      assetClass: t.targetType === "url" ? "web_endpoint" : "network_host",
      source: "Security Monitoring",
    });

    for (const p of res?.activePorts || []) {
      if (p.status !== "open") continue;
      asset.portsMap.set(p.port, {
        port: p.port,
        service: p.service || `port-${p.port}`,
        risk: normalizeExposureSeverity(p.risk),
        banner: p.banner || null,
      });
      if (WEB_PORTS.has(p.port)) {
        const scheme: "https" | "http" = [443, 8443, 9443].includes(p.port) ? "https" : "http";
        const url = `${scheme}://${host}${p.port === 80 || p.port === 443 ? "" : `:${p.port}`}`;
        asset.webEndpoints.add(url);
        if (!webEndpointsMap.has(url)) {
          webEndpointsMap.set(url, {
            id: `web-${host}-${p.port}`,
            url,
            host,
            ip,
            port: p.port,
            scheme,
            statusCode: res?.httpSummary?.statusCode ?? null,
            serverHeader: res?.httpSummary?.serverHeader ?? p.banner ?? null,
            tlsProtocol: scheme === "https" ? res?.tlsSummary?.protocol ?? null : null,
            tlsDaysRemaining: scheme === "https" ? res?.tlsSummary?.daysRemaining ?? null : null,
            tlsAuthorized: scheme === "https" ? res?.tlsSummary?.authorized ?? null : null,
            emailPostureGrade: null,
            emailPostureScore: null,
            vulnCount: 0,
            cves: [],
            exploitedVectorCount: 0,
            riskScore: scheme === "http" ? 42 : 20,
            riskLevel: scheme === "http" ? "Medium" : "Low",
            source: "Security Monitoring",
          });
        }
      }
    }

    if (res?.httpSummary?.url) {
      const url = res.httpSummary.url;
      asset.webEndpoints.add(url);
      const isHttps = url.startsWith("https://");
      const port = isHttps ? 443 : 80;
      webEndpointsMap.set(url, {
        id: `web-http-${t.id}`,
        url,
        host,
        ip,
        port,
        scheme: isHttps ? "https" : "http",
        statusCode: res.httpSummary.statusCode,
        serverHeader: res.httpSummary.serverHeader,
        tlsProtocol: res.tlsSummary?.protocol ?? null,
        tlsDaysRemaining: res.tlsSummary?.daysRemaining ?? null,
        tlsAuthorized: res.tlsSummary?.authorized ?? null,
        emailPostureGrade: null,
        emailPostureScore: null,
        vulnCount: 0,
        cves: [],
        exploitedVectorCount: 0,
        riskScore: !isHttps ? 45 : res.tlsSummary && !res.tlsSummary.authorized ? 65 : 22,
        riskLevel: "Medium",
        source: "SecMon HTTP/TLS Probe",
      });
    }
  }

  // 2. Ingest CMDB Assets
  for (const c of cmdbAssets) {
    getOrCreateAsset({
      keyHint: c.ipAddress || c.assetKey,
      hostname: c.hostname,
      ip: c.ipAddress || null,
      assetClass: c.assetClass,
      environment: c.environment,
      owner: c.owner,
      source: c.sourceSystem || "Enterprise CMDB",
    });
  }

  // 3. Ingest Email Posture Watchlist domains (external mail & perimeter surface)
  for (const d of watchlistDomains) {
    const asset = getOrCreateAsset({
      keyHint: d.domain,
      hostname: d.domain,
      ip: null,
      assetClass: "mail_perimeter_domain",
      environment: "External Perimeter",
      owner: "Email Security Ops",
      source: "Posture Watchlist",
    });
    asset.emailPostureScore = d.lastScore;
    asset.emailPostureGrade = d.lastGrade;
    const mailUrl = `mail://${d.domain}`;
    asset.webEndpoints.add(mailUrl);
    const mailRisk = d.lastScore !== null ? Math.max(5, 100 - d.lastScore) : 35;
    webEndpointsMap.set(mailUrl, {
      id: `mail-${d.id}`,
      url: mailUrl,
      host: d.domain,
      ip: null,
      port: 25,
      scheme: "mail",
      statusCode: null,
      serverHeader: d.lastGrade ? `SPF/DKIM/DMARC Grade ${d.lastGrade}` : "Pending Audit",
      tlsProtocol: null,
      tlsDaysRemaining: null,
      tlsAuthorized: null,
      emailPostureGrade: d.lastGrade,
      emailPostureScore: d.lastScore,
      vulnCount: d.unacknowledgedDrifts,
      cves: [],
      exploitedVectorCount: 0,
      riskScore: mailRisk,
      riskLevel: scoreToRiskLevel(mailRisk),
      source: "Email Posture Watchlist",
    });
  }

  // 4. Attach all unified active vulnerabilities (including Nmap Vuln Audits & Pentest)
  for (const v of activeVulns) {
    const asset = getOrCreateAsset({
      keyHint: v.ip || v.host,
      hostname: v.host,
      ip: v.ip,
      source: v.source,
    });
    asset.vulns.push(v);
    if (v.cve) asset.cves.add(v.cve);
    if (v.port) {
      const existingPort = asset.portsMap.get(v.port);
      if (!existingPort || SEVERITY_WEIGHT[v.severity] > SEVERITY_WEIGHT[existingPort.risk]) {
        asset.portsMap.set(v.port, {
          port: v.port,
          service: v.service || existingPort?.service || `port-${v.port}`,
          risk: existingPort
            ? SEVERITY_WEIGHT[v.severity] > SEVERITY_WEIGHT[existingPort.risk]
              ? v.severity
              : existingPort.risk
            : v.severity,
          banner: existingPort?.banner || null,
        });
      }
      if (v.endpointUrl || WEB_PORTS.has(v.port)) {
        const scheme: "https" | "http" = [443, 8443, 9443].includes(v.port) ? "https" : "http";
        const url =
          v.endpointUrl || `${scheme}://${v.host}${v.port === 80 || v.port === 443 ? "" : `:${v.port}`}`;
        asset.webEndpoints.add(url);
        const existingWeb = webEndpointsMap.get(url);
        if (existingWeb) {
          existingWeb.vulnCount += 1;
          if (v.cve && !existingWeb.cves.includes(v.cve)) existingWeb.cves.push(v.cve);
        } else {
          webEndpointsMap.set(url, {
            id: `web-vuln-${v.id}`,
            url,
            host: v.host,
            ip: v.ip,
            port: v.port,
            scheme,
            statusCode: null,
            serverHeader: v.service || null,
            tlsProtocol: null,
            tlsDaysRemaining: null,
            tlsAuthorized: null,
            emailPostureGrade: null,
            emailPostureScore: null,
            vulnCount: 1,
            cves: v.cve ? [v.cve] : [],
            exploitedVectorCount: 0,
            riskScore: 40,
            riskLevel: "Medium",
            source: v.source,
          });
        }
      }
    }
  }

  // Finalize Asset Exposure Rows + Open Port Map
  const openPortAgg = new Map<
    number,
    {
      port: number;
      protocol: string;
      service: string;
      exposedAssets: Array<{ host: string; ip: string | null; risk: ExposureSeverity; banner: string | null }>;
      highestRisk: ExposureSeverity;
      vulnCount: number;
      cves: Set<string>;
      exploitedVectorCount: number;
    }
  >();

  const assetRows: AssetExposureRow[] = [];

  for (const a of assetsMap.values()) {
    const assetExploits = activeExploitList.filter(
      (e) =>
        (a.ip && e.targetIp === a.ip) ||
        e.targetHost.toLowerCase() === a.hostname.toLowerCase() ||
        e.targetHost.toLowerCase() === a.assetKey
    );

    const openPortsArr = Array.from(a.portsMap.values()).sort((x, y) => x.port - y.port);
    for (const p of openPortsArr) {
      let portEntry = openPortAgg.get(p.port);
      if (!portEntry) {
        portEntry = {
          port: p.port,
          protocol: "tcp",
          service: p.service,
          exposedAssets: [],
          highestRisk: p.risk,
          vulnCount: 0,
          cves: new Set(),
          exploitedVectorCount: 0,
        };
        openPortAgg.set(p.port, portEntry);
      }
      portEntry.exposedAssets.push({
        host: a.hostname,
        ip: a.ip,
        risk: p.risk,
        banner: p.banner,
      });
      if (SEVERITY_WEIGHT[p.risk] > SEVERITY_WEIGHT[portEntry.highestRisk]) {
        portEntry.highestRisk = p.risk;
      }
      for (const v of a.vulns) {
        if (v.port === p.port) {
          portEntry.vulnCount += 1;
          if (v.cve) portEntry.cves.add(v.cve);
        }
      }
      for (const e of assetExploits) {
        if (e.targetPort === p.port) portEntry.exploitedVectorCount += 1;
      }
    }

    // Score Breakdown (each capped and combined to 0..100)
    const portRiskRaw = openPortsArr.reduce((sum, p) => {
      const r = p.risk;
      return sum + (r === "Critical" ? 22 : r === "High" ? 14 : r === "Medium" ? 7 : 3);
    }, 0);
    const portRisk = Math.min(35, portRiskRaw);

    const critHighVulns = a.vulns.filter((v) => v.severity === "Critical" || v.severity === "High").length;
    const vulnRiskRaw = a.vulns.reduce((sum, v) => {
      return sum + (v.severity === "Critical" ? 26 : v.severity === "High" ? 16 : v.severity === "Medium" ? 8 : 3);
    }, 0);
    const vulnRisk = Math.min(35, vulnRiskRaw);

    const mailDeficit = a.emailPostureScore !== null ? Math.round((100 - a.emailPostureScore) * 0.2) : 0;
    const httpUnencrypted = Array.from(a.webEndpoints).some((u) => u.startsWith("http://")) ? 10 : 0;
    const webRisk = Math.min(20, mailDeficit + httpUnencrypted + (a.webEndpoints.size > 0 ? 4 : 0));

    const activeExploitRisk = Math.min(
      40,
      assetExploits.reduce(
        (sum, e) => sum + (e.severity === "Critical" ? 30 : e.severity === "High" ? 20 : 12),
        0
      )
    );

    const riskScore = Math.min(100, portRisk + vulnRisk + webRisk + activeExploitRisk);
    const firewallHits =
      (a.ip ? fwHitsByHost.get(a.ip.toLowerCase()) || 0 : 0) +
      (fwHitsByHost.get(a.hostname.toLowerCase()) || 0);

    assetRows.push({
      assetKey: a.assetKey,
      hostname: a.hostname,
      ip: a.ip,
      cidr24: ipv4ToSlash24(a.ip),
      assetClass: a.assetClass,
      environment: a.environment,
      owner: a.owner,
      sources: Array.from(a.sources),
      openPorts: openPortsArr.map((p) => ({ port: p.port, service: p.service, risk: p.risk })),
      webEndpoints: Array.from(a.webEndpoints),
      vulnCount: a.vulns.length,
      criticalHighVulns: critHighVulns,
      cves: Array.from(a.cves),
      firewallHits,
      exploitedVectorCount: assetExploits.length,
      riskScore,
      riskLevel: scoreToRiskLevel(riskScore),
      breakdown: { portRisk, vulnRisk, webRisk, activeExploitRisk },
    });
  }

  assetRows.sort((a, b) => b.riskScore - a.riskScore || b.exploitedVectorCount - a.exploitedVectorCount);

  // Finalize Open Ports Array
  const openPorts: OpenPortExposureSummary[] = Array.from(openPortAgg.values())
    .map((p) => {
      const fwHits = fwHitsByPort.get(p.port) || 0;
      const base = SEVERITY_WEIGHT[p.highestRisk] * 14;
      const score = Math.min(
        100,
        base + Math.min(20, p.exposedAssets.length * 4) + Math.min(25, p.vulnCount * 8) + Math.min(35, p.exploitedVectorCount * 22)
      );
      return {
        port: p.port,
        protocol: p.protocol,
        service: p.service,
        category: classifyPortCategory(p.port),
        exposedAssetCount: p.exposedAssets.length,
        exposedAssets: p.exposedAssets,
        highestRisk: p.highestRisk,
        vulnCount: p.vulnCount,
        cves: Array.from(p.cves),
        firewallHits: fwHits,
        exploitedVectorCount: p.exploitedVectorCount,
        riskScore: score,
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore || b.exploitedVectorCount - a.exploitedVectorCount);

  // Finalize Web Endpoints Array
  const webEndpoints: WebEndpointExposureSummary[] = Array.from(webEndpointsMap.values())
    .map((w) => {
      const exploits = activeExploitList.filter(
        (e) =>
          (w.ip && e.targetIp === w.ip && (!e.targetPort || e.targetPort === w.port)) ||
          (e.targetHost.toLowerCase() === w.host.toLowerCase() && (!e.targetPort || e.targetPort === w.port))
      ).length;
      let score = w.scheme === "http" ? 38 : w.scheme === "mail" ? (w.emailPostureScore !== null ? 100 - w.emailPostureScore : 35) : 14;
      if (w.tlsAuthorized === false) score += 28;
      if (w.tlsDaysRemaining !== null && w.tlsDaysRemaining <= 14) score += 22;
      score += Math.min(35, w.vulnCount * 14);
      score += Math.min(40, exploits * 28);
      const capped = Math.min(100, Math.max(5, score));
      return {
        ...w,
        exploitedVectorCount: exploits,
        riskScore: capped,
        riskLevel: scoreToRiskLevel(capped),
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore);

  // Finalize IP Ranges (Registered CIDRs + Auto-discovered /24 buckets)
  const ipRangesMap = new Map<
    string,
    {
      id: string;
      cidr: string;
      label: string;
      environment: string;
      owner: string;
      registered: boolean;
      matchedAssets: AssetExposureRow[];
    }
  >();

  for (const reg of registeredRanges) {
    ipRangesMap.set(reg.cidr, {
      id: reg.id,
      cidr: reg.cidr,
      label: reg.label,
      environment: reg.environment,
      owner: reg.owner,
      registered: true,
      matchedAssets: [],
    });
  }

  for (const asset of assetRows) {
    if (!asset.ip) continue;
    let matchedRegistered = false;
    for (const bucket of ipRangesMap.values()) {
      if (bucket.registered && ipMatchesCidr(asset.ip, bucket.cidr)) {
        bucket.matchedAssets.push(asset);
        matchedRegistered = true;
      }
    }
    if (!matchedRegistered && asset.cidr24) {
      let auto = ipRangesMap.get(asset.cidr24);
      if (!auto) {
        auto = {
          id: `auto-${asset.cidr24.replace(/[./]/g, "-")}`,
          cidr: asset.cidr24,
          label: `Discovered Subnet ${asset.cidr24}`,
          environment: asset.environment,
          owner: asset.owner,
          registered: false,
          matchedAssets: [],
        };
        ipRangesMap.set(asset.cidr24, auto);
      }
      auto.matchedAssets.push(asset);
    }
  }

  const ipRanges: IpRangeExposureSummary[] = Array.from(ipRangesMap.values())
    .map((b) => {
      const openPortCount = b.matchedAssets.reduce((s, a) => s + a.openPorts.length, 0);
      const highRiskPortCount = b.matchedAssets.reduce(
        (s, a) => s + a.openPorts.filter((p) => p.risk === "Critical" || p.risk === "High").length,
        0
      );
      const webEndpointCount = b.matchedAssets.reduce((s, a) => s + a.webEndpoints.length, 0);
      const vulnCount = b.matchedAssets.reduce((s, a) => s + a.vulnCount, 0);
      const cves = new Set(b.matchedAssets.flatMap((a) => a.cves));
      const firewallHits = b.matchedAssets.reduce((s, a) => s + a.firewallHits, 0);
      const exploitedVectorCount = b.matchedAssets.reduce((s, a) => s + a.exploitedVectorCount, 0);
      const maxAssetRisk = b.matchedAssets.reduce((m, a) => Math.max(m, a.riskScore), 0);
      const avgAssetRisk =
        b.matchedAssets.length > 0
          ? Math.round(b.matchedAssets.reduce((s, a) => s + a.riskScore, 0) / b.matchedAssets.length)
          : 0;
      const riskScore = b.matchedAssets.length > 0 ? Math.min(100, Math.round(maxAssetRisk * 0.65 + avgAssetRisk * 0.35)) : 0;

      return {
        id: b.id,
        cidr: b.cidr,
        label: b.label,
        environment: b.environment,
        owner: b.owner,
        registered: b.registered,
        assetCount: b.matchedAssets.length,
        openPortCount,
        highRiskPortCount,
        webEndpointCount,
        vulnCount,
        cveCount: cves.size,
        firewallHits,
        exploitedVectorCount,
        riskScore,
        grade: scoreToGrade(riskScore),
        riskLevel: scoreToRiskLevel(riskScore),
        assets: b.matchedAssets.map((a) => a.hostname),
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore || b.assetCount - a.assetCount);

  // Build Interactive Exposure Matrix Heatmap (IP Ranges + Unassigned/Domain Surface x 6 Categories)
  const heatmapCategories: HeatmapVectorCategory[] = [
    "Remote Admin",
    "DB & Cache",
    "Web & TLS",
    "Mail Perimeter",
    "Active CVEs",
    "Exploited Vectors",
  ];

  const makeHeatmapRow = (
    rowKey: string,
    label: string,
    sublabel: string,
    groupAssets: AssetExposureRow[]
  ): ExposureHeatmapRow => {
    const adminPorts = groupAssets.reduce(
      (s, a) => s + a.openPorts.filter((p) => REMOTE_ADMIN_PORTS.has(p.port)).length,
      0
    );
    const dbPorts = groupAssets.reduce(
      (s, a) => s + a.openPorts.filter((p) => DB_CACHE_PORTS.has(p.port)).length,
      0
    );
    const webSurfaces = groupAssets.reduce(
      (s, a) => s + a.webEndpoints.filter((u) => !u.startsWith("mail://")).length,
      0
    );
    const mailSurfaces = groupAssets.reduce(
      (s, a) =>
        s +
        a.webEndpoints.filter((u) => u.startsWith("mail://")).length +
        a.openPorts.filter((p) => MAIL_PORTS.has(p.port)).length,
      0
    );
    const cveTotal = groupAssets.reduce((s, a) => s + a.cves.length + a.criticalHighVulns, 0);
    const exploitTotal = groupAssets.reduce((s, a) => s + a.exploitedVectorCount, 0);

    const cell = (count: number, mult: number): { score: number; count: number; severity: ExposureSeverity | "None" } => {
      if (count <= 0) return { score: 0, count: 0, severity: "None" };
      const score = Math.min(100, count * mult);
      return { score, count, severity: scoreToRiskLevel(score) };
    };

    const rowRisk = groupAssets.reduce((m, a) => Math.max(m, a.riskScore), 0);
    return {
      rowKey,
      label,
      sublabel,
      assetCount: groupAssets.length,
      riskScore: rowRisk,
      cells: {
        "Remote Admin": cell(adminPorts, 28),
        "DB & Cache": cell(dbPorts, 38),
        "Web & TLS": cell(webSurfaces, 18),
        "Mail Perimeter": cell(mailSurfaces, 22),
        "Active CVEs": cell(cveTotal, 22),
        "Exploited Vectors": cell(exploitTotal, 45),
      },
    };
  };

  const heatmapRows: ExposureHeatmapRow[] = [];
  for (const r of ipRanges.slice(0, 8)) {
    const groupAssets = assetRows.filter((a) => a.ip && ipMatchesCidr(a.ip, r.cidr));
    heatmapRows.push(makeHeatmapRow(r.cidr, r.cidr, r.label, groupAssets));
  }
  const domainOnlyAssets = assetRows.filter((a) => !a.ip);
  if (domainOnlyAssets.length > 0) {
    heatmapRows.push(
      makeHeatmapRow("external-domains", "External Domains & Mail", "DNS / Web / Email Perimeter", domainOnlyAssets)
    );
  }

  // Overall Summary KPIs
  const uniqueCves = new Set(activeVulns.map((v) => v.cve).filter(Boolean) as string[]);
  const criticalAssets = assetRows.filter((a) => a.riskLevel === "Critical").length;
  const topRiskAvg =
    assetRows.length > 0
      ? Math.round(
          assetRows.slice(0, Math.min(5, assetRows.length)).reduce((s, a) => s + a.riskScore, 0) /
            Math.min(5, assetRows.length)
        )
      : 0;
  const exploitBoost = activeExploitList.length > 0 ? Math.min(25, activeExploitList.length * 10) : 0;
  const overallExposureScore = Math.min(100, topRiskAvg + exploitBoost);

  return {
    generatedAt: new Date().toISOString(),
    summary: {
      overallExposureScore,
      overallGrade: scoreToGrade(overallExposureScore),
      overallRiskLevel: scoreToRiskLevel(overallExposureScore),
      totalAssets: assetRows.length,
      criticalAssets,
      ipRangeCount: ipRanges.length,
      uniqueOpenPorts: openPorts.length,
      totalOpenPortInstances: openPorts.reduce((s, p) => s + p.exposedAssetCount, 0),
      webEndpointCount: webEndpoints.length,
      activeVulnCount: activeVulns.length,
      uniqueCveCount: uniqueCves.size,
      activeExploitedVectors: activeExploitList.length,
      totalExploitedVectors: enrichedExploitedVectors.length,
      enabledCorrelationRules: rules.filter((r) => r.enabled).length,
      recentFirewallEventsAnalyzed: fwEventsCount,
    },
    heatmapCategories,
    heatmapRows,
    ipRanges,
    openPorts,
    webEndpoints,
    assets: assetRows,
    exploitedVectors: enrichedExploitedVectors,
    rules,
  };
}
