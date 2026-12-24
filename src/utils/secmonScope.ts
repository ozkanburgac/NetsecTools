export type PortCategory = 'Web' | 'Database' | 'Remote Access' | 'Infrastructure' | 'Custom';
export type PortProtocol = 'TCP' | 'UDP';
export type AsnPolicy = 'Monitor' | 'Watchlist' | 'Allowlist';
export type CidrPolicy = 'Scan & Monitor' | 'Monitor Only' | 'Exclude';

export interface MonitoredAsn {
  id: string;
  asn: string; // Normalized e.g. "AS13335"
  asnNumber: number;
  label: string;
  holder?: string;
  policy: AsnPolicy;
  enabled: boolean;
  prefixes: string[];
  totalIpv4Prefixes?: number;
  ipv6Count?: number;
  lastResolvedAt?: string;
}

export interface MonitoredCidr {
  id: string;
  cidr: string; // Normalized e.g. "1.1.1.0/30"
  label: string;
  source: string; // "Manual" or "AS13335"
  policy: CidrPolicy;
  enabled: boolean;
  addedAt: string;
}

export interface SecMonScanConfig {
  timeoutMs: number;
  maxHostsPerCidr: number;
  pollIntervalMs: number;
  autoScanIntervalSec: number; // 0 = manual only
  alertOnHighRiskOpenPorts: boolean;
}

export interface GlobalAlertThresholds {
  latencyHighMs: number;
  latencyCriticalMs: number;
  ppsSpikeHighMultiplier: number;
  ppsSpikeCriticalMultiplier: number;
  packetLossHighPct: number;
  packetLossCriticalPct: number;
  openRiskPortsHighCount: number;
  openRiskPortsCriticalCount: number;
  autoTriggerToastOnBreach: boolean;
}

export const DEFAULT_GLOBAL_ALERT_THRESHOLDS: GlobalAlertThresholds = {
  latencyHighMs: 80,
  latencyCriticalMs: 180,
  ppsSpikeHighMultiplier: 1.5,
  ppsSpikeCriticalMultiplier: 2.5,
  packetLossHighPct: 10,
  packetLossCriticalPct: 30,
  openRiskPortsHighCount: 1,
  openRiskPortsCriticalCount: 3,
  autoTriggerToastOnBreach: true,
};

export const ALERT_THRESHOLD_PRESETS: {
  id: string;
  label: string;
  description: string;
  values: GlobalAlertThresholds;
}[] = [
  {
    id: 'strict',
    label: 'Strict SOC',
    description: 'Tight latency and traffic burst triggers for critical production networks.',
    values: {
      latencyHighMs: 45,
      latencyCriticalMs: 100,
      ppsSpikeHighMultiplier: 1.3,
      ppsSpikeCriticalMultiplier: 2.0,
      packetLossHighPct: 5,
      packetLossCriticalPct: 15,
      openRiskPortsHighCount: 1,
      openRiskPortsCriticalCount: 2,
      autoTriggerToastOnBreach: true,
    },
  },
  {
    id: 'balanced',
    label: 'Balanced (Default)',
    description: 'Recommended thresholds balancing early detection with low alert noise.',
    values: DEFAULT_GLOBAL_ALERT_THRESHOLDS,
  },
  {
    id: 'relaxed',
    label: 'Relaxed WAN',
    description: 'Tolerant limits suitable for remote WAN links and high-jitter endpoints.',
    values: {
      latencyHighMs: 150,
      latencyCriticalMs: 350,
      ppsSpikeHighMultiplier: 2.0,
      ppsSpikeCriticalMultiplier: 3.5,
      packetLossHighPct: 20,
      packetLossCriticalPct: 50,
      openRiskPortsHighCount: 2,
      openRiskPortsCriticalCount: 5,
      autoTriggerToastOnBreach: true,
    },
  },
];

export interface ScopeScanPortResult {
  port: number;
  service: string;
  status: 'open' | 'closed' | 'filtered';
  latencyMs: number;
  risk: 'Critical' | 'High' | 'Medium' | 'Low';
}

export interface ScopeScanHostResult {
  ip: string;
  cidr: string;
  openCount: number;
  highRiskCount: number;
  ports: ScopeScanPortResult[];
}

export interface ScopeScanReport {
  scanId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  scannedCidrs: {
    cidr: string;
    sampledHosts: number;
    totalHosts: number;
    truncated: boolean;
  }[];
  scannedPorts: number[];
  summary: {
    totalHosts: number;
    hostsWithOpenPorts: number;
    totalProbes: number;
    openPortsCount: number;
    highRiskOpenCount: number;
  };
  hosts: ScopeScanHostResult[];
}

export type SecMonPanelId =
  | 'asset_monitor'
  | 'ping_monitor'
  | 'threat_timeline'
  | 'scope'
  | 'notifications'
  | 'latency'
  | 'ports'
  | 'scan_results'
  | 'alerts';

export interface SecMonPanelMeta {
  id: SecMonPanelId;
  label: string;
  description: string;
}

export const SECMON_PANELS: SecMonPanelMeta[] = [
  {
    id: 'asset_monitor',
    label: 'Multi-Target IP & URL Continuous Monitor',
    description: 'Monitor multiple IP addresses and URLs in real time or custom intervals for active ports, defensive vulnerability posture, and CVE advisories.',
  },
  {
    id: 'ping_monitor',
    label: 'ICMP Ping & Reachability Monitor',
    description: 'Run instant or continuous multi-host ping checks with packet loss, min/avg/max RTT, and live latency sparklines.',
  },
  {
    id: 'threat_timeline',
    label: 'Chronological Threat Event Timeline (Forensic Audit)',
    description: 'Unified chronological ledger correlating live alerts, attack-surface drift, perimeter scope scans, and historical threat logs with SHA-256 audit exports.',
  },
  {
    id: 'scope',
    label: 'Target Scope & Scanner (ASNs, CIDRs, Ports)',
    description: 'Configure ASNs, CIDR blocks, monitored ports, and execute active scope scans.',
  },
  {
    id: 'notifications',
    label: 'Background Threat Notifications',
    description: 'Control severity thresholds and browser toast delivery across all tabs.',
  },
  {
    id: 'latency',
    label: 'Network Latency Guard',
    description: 'Live RTT latency gauge, threshold slider, and spike simulation controls.',
  },
  {
    id: 'ports',
    label: 'Monitored Service Ports Matrix',
    description: 'Live PPS telemetry cards and inline controls for configured ports.',
  },
  {
    id: 'scan_results',
    label: 'Active Scope Scan Results',
    description: 'Per-host TCP scan findings, latency measurements, and exposure indicators.',
  },
  {
    id: 'alerts',
    label: 'Real-Time AI Threat Alert Feed',
    description: 'Live SSE & scan threat feed with Gemini AI prioritization and mitigations.',
  },
];

export type SecMonDensity = 'comfortable' | 'compact';
export type SecMonLayoutMode = 'stack' | 'split';
export type SecMonPortGridCols = 'auto' | '4' | '6' | '8';

export interface SecMonUiConfig {
  panelOrder: SecMonPanelId[];
  hiddenPanels: SecMonPanelId[];
  density: SecMonDensity;
  layoutMode: SecMonLayoutMode;
  portGridCols: SecMonPortGridCols;
}

export const DEFAULT_SECMON_UI_CONFIG: SecMonUiConfig = {
  panelOrder: ['asset_monitor', 'ping_monitor', 'threat_timeline', 'scope', 'notifications', 'latency', 'ports', 'scan_results', 'alerts'],
  hiddenPanels: [],
  density: 'comfortable',
  layoutMode: 'stack',
  portGridCols: 'auto',
};

export const DEFAULT_SCAN_CONFIG: SecMonScanConfig = {
  timeoutMs: 900,
  maxHostsPerCidr: 4,
  pollIntervalMs: 4000,
  autoScanIntervalSec: 0,
  alertOnHighRiskOpenPorts: true,
};

export const DEFAULT_ASNS: MonitoredAsn[] = [
  {
    id: 'asn-13335',
    asn: 'AS13335',
    asnNumber: 13335,
    label: 'Cloudflare Edge Network',
    holder: 'CLOUDFLARENET',
    policy: 'Monitor',
    enabled: true,
    prefixes: ['1.1.1.0/24', '1.0.0.0/24'],
  },
  {
    id: 'asn-15169',
    asn: 'AS15169',
    asnNumber: 15169,
    label: 'Google Public DNS / Core',
    holder: 'GOOGLE',
    policy: 'Watchlist',
    enabled: false,
    prefixes: ['8.8.8.0/24', '8.8.4.0/24'],
  },
];

export const DEFAULT_CIDRS: MonitoredCidr[] = [
  {
    id: 'cidr-local',
    cidr: '127.0.0.1/32',
    label: 'Localhost Perimeter Sensor',
    source: 'Manual',
    policy: 'Scan & Monitor',
    enabled: true,
    addedAt: new Date().toISOString(),
  },
  {
    id: 'cidr-cf-dns',
    cidr: '1.1.1.1/32',
    label: 'Cloudflare DNS Resolver',
    source: 'AS13335',
    policy: 'Scan & Monitor',
    enabled: true,
    addedAt: new Date().toISOString(),
  },
  {
    id: 'cidr-rfc5737',
    cidr: '198.51.100.0/24',
    label: 'Monitored External Watch Subnet',
    source: 'Manual',
    policy: 'Monitor Only',
    enabled: true,
    addedAt: new Date().toISOString(),
  },
];

export const WELL_KNOWN_PORTS: Record<
  number,
  { service: string; category: PortCategory; baselinePps: number; protocol?: PortProtocol }
> = {
  21: { service: 'FTP', category: 'Infrastructure', baselinePps: 20 },
  22: { service: 'SSH', category: 'Remote Access', baselinePps: 50 },
  23: { service: 'Telnet', category: 'Remote Access', baselinePps: 10 },
  25: { service: 'SMTP', category: 'Infrastructure', baselinePps: 85 },
  53: { service: 'DNS', category: 'Infrastructure', baselinePps: 500, protocol: 'UDP' },
  80: { service: 'HTTP', category: 'Web', baselinePps: 400 },
  110: { service: 'POP3', category: 'Infrastructure', baselinePps: 40 },
  123: { service: 'NTP', category: 'Infrastructure', baselinePps: 90, protocol: 'UDP' },
  143: { service: 'IMAP', category: 'Infrastructure', baselinePps: 45 },
  443: { service: 'HTTPS', category: 'Web', baselinePps: 1100 },
  445: { service: 'SMB', category: 'Infrastructure', baselinePps: 75 },
  587: { service: 'SMTP-Sub', category: 'Infrastructure', baselinePps: 60 },
  1433: { service: 'MSSQL', category: 'Database', baselinePps: 140 },
  3000: { service: 'App-HTTP', category: 'Web', baselinePps: 180 },
  3306: { service: 'MySQL', category: 'Database', baselinePps: 200 },
  3389: { service: 'RDP', category: 'Remote Access', baselinePps: 80 },
  5432: { service: 'PostgreSQL', category: 'Database', baselinePps: 160 },
  5900: { service: 'VNC', category: 'Remote Access', baselinePps: 35 },
  6379: { service: 'Redis', category: 'Database', baselinePps: 30 },
  8080: { service: 'HTTP-Alt', category: 'Web', baselinePps: 260 },
  8443: { service: 'HTTPS-Alt', category: 'Web', baselinePps: 300 },
  9200: { service: 'Elastic', category: 'Database', baselinePps: 110 },
  27017: { service: 'MongoDB', category: 'Database', baselinePps: 120 },
};

export const PORT_PRESET_PROFILES: {
  id: string;
  label: string;
  ports: number[];
}[] = [
  { id: 'web', label: 'Web Stack', ports: [80, 443, 3000, 8080, 8443] },
  { id: 'database', label: 'Database Tier', ports: [1433, 3306, 5432, 6379, 9200, 27017] },
  { id: 'remote', label: 'Remote Admin', ports: [22, 23, 445, 3389, 5900] },
  { id: 'infra', label: 'Core Infra', ports: [21, 25, 53, 123, 587] },
];

export function inferPortDefaults(port: number): {
  service: string;
  category: PortCategory;
  baselinePps: number;
  protocol: PortProtocol;
} {
  const known = WELL_KNOWN_PORTS[port];
  if (known) {
    return {
      service: known.service,
      category: known.category,
      baselinePps: known.baselinePps,
      protocol: known.protocol || 'TCP',
    };
  }
  return {
    service: `PORT-${port}`,
    category: 'Custom',
    baselinePps: 60,
    protocol: 'TCP',
  };
}

export function normalizeAsn(raw: string): { asn: string; asnNumber: number } | null {
  const cleaned = String(raw || '').trim().toUpperCase();
  const match = cleaned.match(/^(?:AS)?(\d{1,10})$/);
  if (!match) return null;
  const asnNumber = Number(match[1]);
  if (!Number.isInteger(asnNumber) || asnNumber < 1 || asnNumber > 4294967295) return null;
  return { asn: `AS${asnNumber}`, asnNumber };
}

export function isValidIpv4(ip: string): boolean {
  const regex = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
  return regex.test(ip.trim());
}

export function normalizeCidr(raw: string): string | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  if (isValidIpv4(trimmed)) return `${trimmed}/32`;
  const parts = trimmed.split('/');
  if (parts.length !== 2) return null;
  const [ip, prefixStr] = parts;
  if (!isValidIpv4(ip)) return null;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  return `${ip.trim()}/${prefix}`;
}

export function getCidrHostCount(cidr: string): number {
  const parts = cidr.split('/');
  if (parts.length !== 2) return 0;
  const prefix = Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return 0;
  return Math.pow(2, 32 - prefix);
}

export function ipv4ToUint32(ip: string): number {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) + Number(oct)) >>> 0, 0);
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const normalized = normalizeCidr(cidr);
  if (!normalized) return false;
  const [netIp, prefixStr] = normalized.split('/');
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipv4ToUint32(ip) & mask) >>> 0) === ((ipv4ToUint32(netIp) & mask) >>> 0);
}

export function parsePortSpec(spec: string, maxCount = 64): number[] {
  const result = new Set<number>();
  const tokens = String(spec || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  for (const token of tokens) {
    if (token.includes('-')) {
      const [startStr, endStr] = token.split('-');
      const start = Number(startStr);
      const end = Number(endStr);
      if (
        Number.isInteger(start) &&
        Number.isInteger(end) &&
        start >= 1 &&
        end <= 65535 &&
        start <= end
      ) {
        for (let p = start; p <= end && result.size < maxCount; p++) {
          result.add(p);
        }
      }
    } else {
      const p = Number(token);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        result.add(p);
      }
    }
    if (result.size >= maxCount) break;
  }

  return Array.from(result).sort((a, b) => a - b);
}
