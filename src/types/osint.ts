export type OsintType =
  | 'auto'
  | 'ip'
  | 'domain'
  | 'url'
  | 'email'
  | 'username'
  | 'hash'
  | 'asn'
  | 'mac'
  | 'phone';

export type GraphEntityType =
  | 'domain'
  | 'ip'
  | 'url'
  | 'email'
  | 'username'
  | 'hash'
  | 'asn'
  | 'organization'
  | 'ssl_cert'
  | 'service'
  | 'onion'
  | 'breach'
  | 'threat_ioc'
  | 'custom_source';

export interface OsintGraphEntity {
  id: string;
  type: GraphEntityType;
  label: string;
  value: string;
  source: string;
  riskLevel?: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  properties?: Record<string, string | number | boolean | string[]>;
  discoveredAt: string;
  x?: number;
  y?: number;
  fx?: number | null;
  fy?: number | null;
}

export interface OsintGraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  transform: string;
}

export interface OsintTransformDefinition {
  id: string;
  name: string;
  description: string;
  inputTypes: GraphEntityType[];
  category: 'DNS & Network' | 'Web & Certs' | 'Threat Intel' | 'Identity' | 'Dark Web' | 'Custom';
}

export interface OsintTransformResponse {
  transformId: string;
  sourceEntityId: string;
  discoveredEntities: OsintGraphEntity[];
  discoveredEdges: OsintGraphEdge[];
  summary: string;
  sourceStatus: 'ok' | 'partial' | 'empty' | 'error';
  elapsedMs: number;
  notes?: string[];
}

export type CustomSourceKind = 'site_url' | 'rest_api' | 'pivot_template';

export interface CustomOsintSource {
  id: string;
  name: string;
  kind: CustomSourceKind;
  url: string;
  category: string;
  description?: string;
  responseType: 'auto' | 'json' | 'html' | 'text';
  jsonResultPath?: string;
  enabled: boolean;
  createdAt: string;
  lastCheckedAt?: string;
  lastStatus?: 'ok' | 'error';
  lastSummary?: string;
}

export interface PlatformConnectorInfo {
  id: string;
  name: string;
  category: 'Infrastructure' | 'Certificates' | 'Threat Intel' | 'Web Archive' | 'Identity' | 'Dark Web';
  description: string;
  supportedTypes: string[];
  mode: 'public_api' | 'server_key_configured' | 'pivot_only';
  envVarName?: string;
  defaultEnabled: boolean;
}

export interface MultiSourceFinding {
  sourceId: string;
  sourceName: string;
  category: string;
  status: 'ok' | 'no_match' | 'error' | 'pivot_only';
  elapsedMs: number;
  summary: string;
  riskContribution: number;
  recordsCount: number;
  items: Array<{
    title: string;
    subtitle?: string;
    detail?: string;
    url?: string;
    entityType?: GraphEntityType;
    entityValue?: string;
    severity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
  }>;
  pivotUrl?: string;
  error?: string;
}

export interface MultiSourceResearchResponse {
  query: string;
  detectedType: OsintType;
  timestamp: string;
  totalSourcesQueried: number;
  successfulSources: number;
  totalMatches: number;
  aggregateRiskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  findings: MultiSourceFinding[];
  suggestedEntities: OsintGraphEntity[];
  suggestedEdges: OsintGraphEdge[];
}

export type DarkWebSourceId =
  | 'ahmia_onion_index'
  | 'ransomware_live'
  | 'xposed_breaches'
  | 'abusech_darknet_iocs'
  | 'tor_exit_nodes';

export interface DarkWebFinding {
  id: string;
  source: DarkWebSourceId;
  sourceLabel: string;
  category: 'Onion Index' | 'Ransomware Leak' | 'Breach Exposure' | 'Malware / C2' | 'Tor Infrastructure';
  title: string;
  snippet: string;
  onionAddress?: string;
  referenceUrl?: string;
  discoveredAt?: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  matchedIndicator: string;
  tags: string[];
}

export interface DarkWebSourceStatus {
  id: DarkWebSourceId;
  name: string;
  status: 'ok' | 'no_match' | 'error' | 'skipped';
  matches: number;
  elapsedMs: number;
  note?: string;
}

export interface DarkWebSearchResponse {
  query: string;
  timestamp: string;
  totalMatches: number;
  riskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  summary: string;
  sources: DarkWebSourceStatus[];
  results: DarkWebFinding[];
  extractedEntities: OsintGraphEntity[];
}

export type OnionSearchEngineId = 'ahmia' | 'onionland' | 'tor_taxi' | 'onionoo_relays';

export interface OnionSearchResultItem {
  id: string;
  engineId: OnionSearchEngineId;
  engineName: string;
  title: string;
  onionDomain: string;
  onionPath: string;
  defangedAddress: string;
  onionVersion: 'v3' | 'v2' | 'relay' | 'unknown';
  snippet: string;
  lastSeen?: string;
  riskLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  riskFlags: string[];
  riskReason: string;
  clearnetRefUrl?: string;
  sandboxMetadata: {
    contentSanitized: boolean;
    directNavigationBlocked: boolean;
    detectedKeywords: string[];
    addressEntropyValid: boolean;
  };
}

export interface OnionSearchEngineStatus {
  id: OnionSearchEngineId;
  name: string;
  endpoint: string;
  status: 'ok' | 'no_match' | 'error';
  matches: number;
  elapsedMs: number;
  note?: string;
}

export interface OnionSearchResponse {
  query: string;
  timestamp: string;
  totalMatches: number;
  highestRisk: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  engines: OnionSearchEngineStatus[];
  results: OnionSearchResultItem[];
  extractedEntities: OsintGraphEntity[];
  safetyNotice: string;
}

export interface OsintSnapshotSourceSummary {
  sourceId: string;
  sourceName: string;
  category: string;
  status: 'ok' | 'no_match' | 'error' | 'pivot_only';
  recordsCount: number;
  riskContribution: number;
  summary: string;
  itemTitles: string[];
}

export interface OsintSnapshot {
  id: string;
  entityKey: string;
  query: string;
  detectedType: OsintType;
  label?: string;
  savedAt: string;
  queriedAt: string;
  riskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  summary: string;
  totalSourcesQueried: number;
  totalMatches: number;
  entities: Array<{
    id: string;
    type: GraphEntityType;
    label: string;
    value: string;
    source: string;
    riskLevel?: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  }>;
  edgesCount: number;
  sourceSummaries: OsintSnapshotSourceSummary[];
  attributes: {
    ipv4: string[];
    mx: string[];
    ns: string[];
    openPorts: string[];
    tlsIssuer?: string;
    tlsValidTo?: string;
    serverHeader?: string;
    abuseConfidenceScore?: number;
  };
}

export interface OsintSnapshotDiff {
  entityKey: string;
  baseline: OsintSnapshot;
  comparison: OsintSnapshot;
  riskScoreDelta: number;
  totalMatchesDelta: number;
  entitiesCountDelta: number;
  edgesCountDelta: number;
  threatLevelChanged: boolean;
  addedEntities: OsintSnapshot['entities'];
  removedEntities: OsintSnapshot['entities'];
  unchangedEntitiesCount: number;
  riskChangedEntities: Array<{
    entity: OsintSnapshot['entities'][number];
    previousRisk: string;
    currentRisk: string;
  }>;
  sourceDeltas: Array<{
    sourceId: string;
    sourceName: string;
    previousStatus: string;
    currentStatus: string;
    previousCount: number;
    currentCount: number;
    countDelta: number;
    addedItems: string[];
    removedItems: string[];
  }>;
  attributeChanges: Array<{
    field: string;
    previousValue: string;
    currentValue: string;
  }>;
}


