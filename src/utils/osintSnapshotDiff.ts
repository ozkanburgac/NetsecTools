import type {
  MultiSourceResearchResponse,
  OsintSnapshot,
  OsintSnapshotDiff,
  OsintSnapshotSourceSummary,
} from '../types/osint';
import { buildDossierGraph, type DossierResultLike } from './osintGraphBuilder';

export const OSINT_SNAPSHOTS_STORAGE_KEY = 'netsec_osint_snapshots';

export function normalizeSnapshotEntityKey(query: string): string {
  return query.trim().toLowerCase();
}

export function loadOsintSnapshots(): OsintSnapshot[] {
  try {
    const raw = localStorage.getItem(OSINT_SNAPSHOTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveOsintSnapshots(snapshots: OsintSnapshot[]): void {
  try {
    localStorage.setItem(OSINT_SNAPSHOTS_STORAGE_KEY, JSON.stringify(snapshots.slice(0, 60)));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function createSnapshotFromSearch(
  result: DossierResultLike,
  multiResult: MultiSourceResearchResponse | null,
  options?: { id?: string; label?: string; savedAt?: string }
): OsintSnapshot {
  const graph = buildDossierGraph(result, multiResult);
  const effectiveRiskScore = multiResult
    ? Math.max(result.riskScore, multiResult.aggregateRiskScore || 0)
    : result.riskScore;
  const effectiveThreatLevel = multiResult?.threatLevel || result.threatLevel;

  const sourceSummaries: OsintSnapshotSourceSummary[] = (multiResult?.findings || []).map((f) => ({
    sourceId: f.sourceId,
    sourceName: f.sourceName,
    category: f.category,
    status: f.status,
    recordsCount: f.recordsCount,
    riskContribution: f.riskContribution,
    summary: f.summary,
    itemTitles: (f.items || []).slice(0, 20).map((it) => it.title),
  }));

  const data = result.data || {};
  const ipv4: string[] = Array.isArray(data.ipResolutions?.ipv4)
    ? data.ipResolutions.ipv4.map(String)
    : result.detectedType === 'ip'
    ? [result.query]
    : [];
  const mx: string[] = Array.isArray(data.dns?.mx)
    ? data.dns.mx.map((m: any) => String(typeof m === 'string' ? m : m?.exchange || '')).filter(Boolean)
    : Array.isArray(data.mxRecords)
    ? data.mxRecords.map((m: any) => String(typeof m === 'string' ? m : m?.exchange || '')).filter(Boolean)
    : [];
  const ns: string[] = Array.isArray(data.dns?.ns) ? data.dns.ns.map(String) : [];
  const openPorts: string[] = Array.isArray(data.network?.openPorts)
    ? data.network.openPorts.map(String)
    : [];

  return {
    id: options?.id || `snap-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    entityKey: normalizeSnapshotEntityKey(result.query),
    query: result.query,
    detectedType: result.detectedType,
    label: options?.label?.trim() || undefined,
    savedAt: options?.savedAt || new Date().toISOString(),
    queriedAt: result.timestamp || new Date().toISOString(),
    riskScore: effectiveRiskScore,
    threatLevel: effectiveThreatLevel,
    summary: result.summary,
    totalSourcesQueried: multiResult?.totalSourcesQueried || 1,
    totalMatches: multiResult?.totalMatches || graph.entities.length,
    entities: graph.entities.map((e) => ({
      id: e.id,
      type: e.type,
      label: e.label,
      value: e.value,
      source: e.source,
      riskLevel: e.riskLevel,
    })),
    edgesCount: graph.edges.length,
    sourceSummaries,
    attributes: {
      ipv4: Array.from(new Set(ipv4)).sort(),
      mx: Array.from(new Set(mx)).sort(),
      ns: Array.from(new Set(ns)).sort(),
      openPorts: Array.from(new Set(openPorts)).sort(),
      tlsIssuer: data.tls?.issuer?.O ? String(data.tls.issuer.O) : undefined,
      tlsValidTo: data.tls?.validTo ? String(data.tls.validTo).slice(0, 10) : undefined,
      serverHeader: data.http?.server ? String(data.http.server) : undefined,
      abuseConfidenceScore:
        typeof data.reputation?.abuseConfidenceScore === 'number'
          ? data.reputation.abuseConfidenceScore
          : undefined,
    },
  };
}

export function compareOsintSnapshots(
  baseline: OsintSnapshot,
  comparison: OsintSnapshot
): OsintSnapshotDiff {
  const baseEntMap = new Map(
    baseline.entities.map((e) => [`${e.type}:${e.value.toLowerCase()}`, e])
  );
  const compEntMap = new Map(
    comparison.entities.map((e) => [`${e.type}:${e.value.toLowerCase()}`, e])
  );

  const addedEntities: OsintSnapshot['entities'] = [];
  const removedEntities: OsintSnapshot['entities'] = [];
  const riskChangedEntities: OsintSnapshotDiff['riskChangedEntities'] = [];
  let unchangedEntitiesCount = 0;

  compEntMap.forEach((ent, key) => {
    const prev = baseEntMap.get(key);
    if (!prev) {
      addedEntities.push(ent);
    } else {
      unchangedEntitiesCount += 1;
      const prevRisk = prev.riskLevel || 'Clean';
      const currRisk = ent.riskLevel || 'Clean';
      if (prevRisk !== currRisk) {
        riskChangedEntities.push({
          entity: ent,
          previousRisk: prevRisk,
          currentRisk: currRisk,
        });
      }
    }
  });

  baseEntMap.forEach((ent, key) => {
    if (!compEntMap.has(key)) {
      removedEntities.push(ent);
    }
  });

  // Source-by-source delta
  const allSourceIds = new Set<string>([
    ...baseline.sourceSummaries.map((s) => s.sourceId),
    ...comparison.sourceSummaries.map((s) => s.sourceId),
  ]);
  const baseSourceMap = new Map(baseline.sourceSummaries.map((s) => [s.sourceId, s]));
  const compSourceMap = new Map(comparison.sourceSummaries.map((s) => [s.sourceId, s]));

  const sourceDeltas: OsintSnapshotDiff['sourceDeltas'] = Array.from(allSourceIds)
    .map((sourceId) => {
      const prev = baseSourceMap.get(sourceId);
      const curr = compSourceMap.get(sourceId);
      const prevTitles = new Set(prev?.itemTitles || []);
      const currTitles = new Set(curr?.itemTitles || []);
      const addedItems = Array.from(currTitles).filter((t) => !prevTitles.has(t));
      const removedItems = Array.from(prevTitles).filter((t) => !currTitles.has(t));
      const previousCount = prev?.recordsCount ?? 0;
      const currentCount = curr?.recordsCount ?? 0;

      return {
        sourceId,
        sourceName: curr?.sourceName || prev?.sourceName || sourceId,
        previousStatus: prev?.status || 'not_queried',
        currentStatus: curr?.status || 'not_queried',
        previousCount,
        currentCount,
        countDelta: currentCount - previousCount,
        addedItems,
        removedItems,
      };
    })
    .sort((a, b) => Math.abs(b.countDelta) - Math.abs(a.countDelta) || a.sourceName.localeCompare(b.sourceName));

  // Attribute changes
  const attributeChanges: OsintSnapshotDiff['attributeChanges'] = [];
  const compareAttr = (field: string, prevVal: string, currVal: string) => {
    if (prevVal !== currVal) {
      attributeChanges.push({
        field,
        previousValue: prevVal || 'None',
        currentValue: currVal || 'None',
      });
    }
  };

  compareAttr('IPv4 Resolutions', baseline.attributes.ipv4.join(', '), comparison.attributes.ipv4.join(', '));
  compareAttr('MX Mail Servers', baseline.attributes.mx.join(', '), comparison.attributes.mx.join(', '));
  compareAttr('Nameservers (NS)', baseline.attributes.ns.join(', '), comparison.attributes.ns.join(', '));
  compareAttr('Open Ports', baseline.attributes.openPorts.join(', '), comparison.attributes.openPorts.join(', '));
  compareAttr('TLS Issuer', baseline.attributes.tlsIssuer || '', comparison.attributes.tlsIssuer || '');
  compareAttr('TLS Valid Until', baseline.attributes.tlsValidTo || '', comparison.attributes.tlsValidTo || '');
  compareAttr('Web Server Header', baseline.attributes.serverHeader || '', comparison.attributes.serverHeader || '');
  if (
    baseline.attributes.abuseConfidenceScore !== undefined ||
    comparison.attributes.abuseConfidenceScore !== undefined
  ) {
    compareAttr(
      'Abuse Confidence Score',
      baseline.attributes.abuseConfidenceScore !== undefined ? `${baseline.attributes.abuseConfidenceScore}%` : 'N/A',
      comparison.attributes.abuseConfidenceScore !== undefined ? `${comparison.attributes.abuseConfidenceScore}%` : 'N/A'
    );
  }

  return {
    entityKey: comparison.entityKey,
    baseline,
    comparison,
    riskScoreDelta: comparison.riskScore - baseline.riskScore,
    totalMatchesDelta: comparison.totalMatches - baseline.totalMatches,
    entitiesCountDelta: comparison.entities.length - baseline.entities.length,
    edgesCountDelta: comparison.edgesCount - baseline.edgesCount,
    threatLevelChanged: baseline.threatLevel !== comparison.threatLevel,
    addedEntities,
    removedEntities,
    unchangedEntitiesCount,
    riskChangedEntities,
    sourceDeltas,
    attributeChanges,
  };
}

export function formatTimeSpan(isoStart: string, isoEnd: string): string {
  const diffMs = Math.abs(new Date(isoEnd).getTime() - new Date(isoStart).getTime());
  if (!Number.isFinite(diffMs) || diffMs < 60_000) return '< 1m';
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}
