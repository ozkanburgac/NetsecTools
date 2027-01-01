export type ExposureSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type ExploitedVectorStatus = 'active' | 'investigating' | 'contained' | 'false_positive';

export type HeatmapVectorCategory =
  | 'Remote Admin'
  | 'DB & Cache'
  | 'Web & TLS'
  | 'Mail Perimeter'
  | 'Active CVEs'
  | 'Exploited Vectors';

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
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: ExposureSeverity;
  assets: string[];
}

export interface OpenPortExposureSummary {
  port: number;
  protocol: string;
  service: string;
  category: 'Remote Admin' | 'DB & Cache' | 'Web & API' | 'Mail' | 'Infrastructure';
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
  scheme: 'https' | 'http' | 'mail';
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
      severity: ExposureSeverity | 'None';
    }
  >;
}

export interface FwVulnCorrelationRuleRecord {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  builtIn: boolean;
  severity: ExposureSeverity;
  mitreTechnique: string;
  deviceTypes: string[];
  firewallActions: string[];
  minVulnSeverity: ExposureSeverity;
  targetPorts: number[];
  requirePortMatch: boolean;
  payloadRegex: string | null;
  cooldownSeconds: number;
  autoCreateSocCase: boolean;
  autoRaiseSiemAlert: boolean;
  hitCount: number;
  lastTriggeredAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ExploitedVectorAlertRecord {
  id: string;
  createdAt: string;
  createdAtMs: number;
  lastSeenAt: string;
  lastSeenAtMs: number;
  ruleId: string;
  ruleName: string;
  severity: ExposureSeverity;
  confidence: number;
  mitreTechnique: string;
  attackerIp: string;
  targetHost: string;
  targetIp: string | null;
  targetPort: number | null;
  protocol: string | null;
  service: string | null;
  firewallHost: string;
  firewallVendor: string;
  firewallAction: string;
  syslogEventId: number | null;
  syslogMessage: string;
  matchedVulnId: string;
  matchedVulnTitle: string;
  matchedCve: string | null;
  matchedVulnSeverity: ExposureSeverity;
  vulnSource: string;
  status: ExploitedVectorStatus;
  hitCount: number;
  socCaseNumber: string | null;
  edlBlocked: boolean;
  notes: string | null;
}

export interface AttackSurfaceMatrixPayload {
  generatedAt: string;
  summary: {
    overallExposureScore: number;
    overallGrade: 'A' | 'B' | 'C' | 'D' | 'F';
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
