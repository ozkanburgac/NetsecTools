import type { GraphEntityType, OsintGraphEdge, OsintGraphEntity } from '../types/osint';
import type { ThreatLevelKey } from '../components/OsintForceGraphCanvas';

export type ClusterMode = 'auto' | 'on' | 'off';
export type ClusterAttributeKey = 'smart' | 'entity_type' | 'source' | 'threat_level';

export interface GraphDensityMetrics {
  nodeCount: number;
  edgeCount: number;
  avgDegree: number;
  edgeDensityPct: number;
  densityScore: number; // 0-100 composite density index
}

export interface GraphClusterGroup {
  id: string;
  label: string;
  attributeType: string;
  attributeValue: string;
  dominantType: GraphEntityType;
  highestRisk: ThreatLevelKey;
  memberIds: string[];
  members: OsintGraphEntity[];
  internalEdgesCount: number;
}

export interface ClusteredGraphNode extends OsintGraphEntity {
  isCluster?: boolean;
  clusterGroup?: GraphClusterGroup;
}

export interface ClusteredGraphEdge extends OsintGraphEdge {
  aggregatedCount?: number;
}

export interface ClusteredGraphResult {
  metrics: GraphDensityMetrics;
  isClustered: boolean;
  triggeredByThreshold: boolean;
  nodes: ClusteredGraphNode[];
  edges: ClusteredGraphEdge[];
  clusters: GraphClusterGroup[];
  collapsedCount: number;
}

const RISK_RANK: Record<ThreatLevelKey, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Clean: 1,
};

function normalizeRisk(level?: OsintGraphEntity['riskLevel']): ThreatLevelKey {
  if (level === 'Critical' || level === 'High' || level === 'Medium' || level === 'Low') {
    return level;
  }
  return 'Clean';
}

export function computeGraphDensity(
  entities: OsintGraphEntity[],
  edges: OsintGraphEdge[]
): GraphDensityMetrics {
  const nodeCount = entities.length;
  const idSet = new Set(entities.map((e) => e.id));
  const validEdges = edges.filter((ed) => idSet.has(ed.source) && idSet.has(ed.target) && ed.source !== ed.target);
  const edgeCount = validEdges.length;

  const avgDegree = nodeCount > 0 ? (2 * edgeCount) / nodeCount : 0;
  const maxPossibleEdges = nodeCount > 1 ? (nodeCount * (nodeCount - 1)) / 2 : 0;
  const edgeDensityPct = maxPossibleEdges > 0 ? Math.min(100, (edgeCount / maxPossibleEdges) * 100) : 0;

  // Composite density index (0-100): reflects both interconnectivity (avgDegree) and graph size (nodeCount)
  // Example: 5 nodes / 4 edges => ~31%; 12 nodes / 14 edges => ~54%; 20 nodes / 29 edges => ~76%
  const densityScore =
    nodeCount < 3
      ? 0
      : Math.min(
          100,
          Math.round(Math.min(55, (avgDegree / 4) * 55) + Math.min(45, (nodeCount / 25) * 45))
        );

  return {
    nodeCount,
    edgeCount,
    avgDegree: Number(avgDegree.toFixed(2)),
    edgeDensityPct: Number(edgeDensityPct.toFixed(1)),
    densityScore,
  };
}

function extractApexDomain(raw: string): string | null {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^\*\./, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/\.$/, '');

  if (clean.includes('@')) {
    const part = clean.split('@')[1];
    return part ? extractApexDomain(part) : null;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return null;
  const segments = clean.split('.').filter(Boolean);
  if (segments.length < 2) return null;
  return segments.slice(-2).join('.');
}

function extractIpv4Subnet24(raw: string): string | null {
  const m = raw.trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  return m ? `${m[1]}.0/24` : null;
}

function getEntityAttributeSignature(
  entity: OsintGraphEntity,
  attribute: ClusterAttributeKey
): { key: string; attributeType: string; attributeValue: string; label: string } {
  if (attribute === 'entity_type') {
    return {
      key: `type:${entity.type}`,
      attributeType: 'Entity Type',
      attributeValue: entity.type,
      label: `${entity.type.replace('_', ' ').toUpperCase()} Group`,
    };
  }

  if (attribute === 'source') {
    const src = (entity.source || 'Unknown Source').trim();
    return {
      key: `source:${src.toLowerCase()}`,
      attributeType: 'Shared Source',
      attributeValue: src,
      label: src,
    };
  }

  if (attribute === 'threat_level') {
    const risk = normalizeRisk(entity.riskLevel);
    return {
      key: `risk:${risk.toLowerCase()}`,
      attributeType: 'Threat Level',
      attributeValue: risk,
      label: `${risk} Risk Group`,
    };
  }

  // 'smart': group by most specific shared OSINT attribute (domain family, /24 IP subnet, or source + type)
  if (entity.type === 'domain' || entity.type === 'url' || entity.type === 'email') {
    const apex = extractApexDomain(entity.value);
    if (apex) {
      return {
        key: `smart:domain:${apex}`,
        attributeType: 'Shared Domain',
        attributeValue: apex,
        label: `${apex} cluster`,
      };
    }
  }

  if (entity.type === 'ip') {
    const subnet = extractIpv4Subnet24(entity.value);
    if (subnet) {
      return {
        key: `smart:subnet:${subnet}`,
        attributeType: 'Shared Subnet',
        attributeValue: subnet,
        label: subnet,
      };
    }
  }

  const src = (entity.source || 'OSINT').trim();
  return {
    key: `smart:src-type:${entity.type}:${src.toLowerCase()}`,
    attributeType: 'Shared Source & Type',
    attributeValue: `${src} (${entity.type})`,
    label: `${src}`,
  };
}

/**
 * Computes interconnected connected-component IDs for all entities so clustering only groups
 * nodes that are both interconnected AND share the selected attribute.
 */
function computeConnectedComponents(
  entities: OsintGraphEntity[],
  edges: OsintGraphEdge[]
): Map<string, number> {
  const adj = new Map<string, Set<string>>();
  entities.forEach((e) => adj.set(e.id, new Set()));
  edges.forEach((ed) => {
    if (adj.has(ed.source) && adj.has(ed.target)) {
      adj.get(ed.source)!.add(ed.target);
      adj.get(ed.target)!.add(ed.source);
    }
  });

  const compMap = new Map<string, number>();
  let compId = 0;

  entities.forEach((e) => {
    if (compMap.has(e.id)) return;
    const queue = [e.id];
    compMap.set(e.id, compId);
    while (queue.length > 0) {
      const curr = queue.shift()!;
      adj.get(curr)?.forEach((nbr) => {
        if (!compMap.has(nbr)) {
          compMap.set(nbr, compId);
          queue.push(nbr);
        }
      });
    }
    compId += 1;
  });

  return compMap;
}

export function buildClusteredGraph(
  entities: OsintGraphEntity[],
  edges: OsintGraphEdge[],
  options: {
    mode: ClusterMode;
    densityThreshold: number;
    attribute: ClusterAttributeKey;
    expandedClusterIds: Set<string>;
  }
): ClusteredGraphResult {
  const metrics = computeGraphDensity(entities, edges);
  const triggeredByThreshold = metrics.densityScore >= options.densityThreshold;
  const shouldCluster =
    options.mode === 'on' || (options.mode === 'auto' && triggeredByThreshold);

  if (!shouldCluster || entities.length < 3) {
    return {
      metrics,
      isClustered: false,
      triggeredByThreshold,
      nodes: entities,
      edges,
      clusters: [],
      collapsedCount: 0,
    };
  }

  const compMap = computeConnectedComponents(entities, edges);

  // Bucket interconnected nodes by (connectedComponentId + sharedAttributeKey)
  const buckets = new Map<
    string,
    {
      sig: ReturnType<typeof getEntityAttributeSignature>;
      members: OsintGraphEntity[];
    }
  >();

  entities.forEach((ent) => {
    const compId = compMap.get(ent.id) ?? 0;
    const sig = getEntityAttributeSignature(ent, options.attribute);
    const bucketKey = `c${compId}::${sig.key}`;
    const existing = buckets.get(bucketKey);
    if (existing) {
      existing.members.push(ent);
    } else {
      buckets.set(bucketKey, { sig, members: [ent] });
    }
  });

  const clusters: GraphClusterGroup[] = [];
  const memberToClusterId = new Map<string, string>();

  buckets.forEach((bucket, bucketKey) => {
    // Only form a cluster when >= 2 interconnected nodes share the attribute
    if (bucket.members.length < 2) return;

    const clusterId = `cluster:${bucketKey}`;
    const memberSet = new Set(bucket.members.map((m) => m.id));
    const internalEdgesCount = edges.filter(
      (ed) => memberSet.has(ed.source) && memberSet.has(ed.target)
    ).length;

    // Pick dominant entity type and highest threat level in the cluster
    const typeFreq = new Map<GraphEntityType, number>();
    let highestRisk: ThreatLevelKey = 'Clean';

    bucket.members.forEach((m) => {
      typeFreq.set(m.type, (typeFreq.get(m.type) || 0) + 1);
      const r = normalizeRisk(m.riskLevel);
      if (RISK_RANK[r] > RISK_RANK[highestRisk]) {
        highestRisk = r;
      }
    });

    const dominantType =
      Array.from(typeFreq.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || 'domain';

    clusters.push({
      id: clusterId,
      label: bucket.sig.label,
      attributeType: bucket.sig.attributeType,
      attributeValue: bucket.sig.attributeValue,
      dominantType,
      highestRisk,
      memberIds: bucket.members.map((m) => m.id),
      members: bucket.members,
      internalEdgesCount,
    });

    bucket.members.forEach((m) => memberToClusterId.set(m.id, clusterId));
  });

  if (clusters.length === 0) {
    return {
      metrics,
      isClustered: false,
      triggeredByThreshold,
      nodes: entities,
      edges,
      clusters: [],
      collapsedCount: 0,
    };
  }

  // Collapse clusters that are NOT explicitly expanded by the user
  const activeCollapsedClusterIds = new Set(
    clusters
      .filter((c) => !options.expandedClusterIds.has(c.id))
      .map((c) => c.id)
  );

  const outputNodes: ClusteredGraphNode[] = [];
  const collapsedClusterAdded = new Set<string>();

  entities.forEach((ent) => {
    const cid = memberToClusterId.get(ent.id);
    if (cid && activeCollapsedClusterIds.has(cid)) {
      if (!collapsedClusterAdded.has(cid)) {
        collapsedClusterAdded.add(cid);
        const grp = clusters.find((c) => c.id === cid)!;
        outputNodes.push({
          id: grp.id,
          type: grp.dominantType,
          label: `${grp.label} (${grp.members.length})`,
          value: `${grp.attributeType}: ${grp.attributeValue}`,
          source: `Cluster · ${grp.attributeType}`,
          riskLevel: grp.highestRisk,
          discoveredAt: grp.members[0]?.discoveredAt || new Date().toISOString(),
          isCluster: true,
          clusterGroup: grp,
        });
      }
    } else {
      outputNodes.push(ent);
    }
  });

  // Rewire and aggregate edges across collapsed cluster super-nodes
  const outputNodeIds = new Set(outputNodes.map((n) => n.id));
  const aggregatedEdges = new Map<
    string,
    { source: string; target: string; labels: Set<string>; count: number; transform: string }
  >();

  edges.forEach((ed) => {
    const srcCluster = memberToClusterId.get(ed.source);
    const tgtCluster = memberToClusterId.get(ed.target);
    const mappedSource =
      srcCluster && activeCollapsedClusterIds.has(srcCluster) ? srcCluster : ed.source;
    const mappedTarget =
      tgtCluster && activeCollapsedClusterIds.has(tgtCluster) ? tgtCluster : ed.target;

    if (mappedSource === mappedTarget) return; // Internal cluster edge
    if (!outputNodeIds.has(mappedSource) || !outputNodeIds.has(mappedTarget)) return;

    const edgeKey = `${mappedSource}->${mappedTarget}`;
    const existing = aggregatedEdges.get(edgeKey);
    if (existing) {
      existing.labels.add(ed.label);
      existing.count += 1;
    } else {
      aggregatedEdges.set(edgeKey, {
        source: mappedSource,
        target: mappedTarget,
        labels: new Set([ed.label]),
        count: 1,
        transform: ed.transform,
      });
    }
  });

  const outputEdges: ClusteredGraphEdge[] = Array.from(aggregatedEdges.entries()).map(
    ([key, data]) => {
      const labelArr = Array.from(data.labels);
      const primaryLabel = labelArr[0] || 'LINKED';
      const displayLabel =
        data.count > 1
          ? labelArr.length === 1
            ? `${primaryLabel} ×${data.count}`
            : `${data.count} links`
          : primaryLabel;

      return {
        id: `cedge-${key}`,
        source: data.source,
        target: data.target,
        label: displayLabel,
        transform: data.transform,
        aggregatedCount: data.count,
      };
    }
  );

  return {
    metrics,
    isClustered: activeCollapsedClusterIds.size > 0,
    triggeredByThreshold,
    nodes: outputNodes,
    edges: outputEdges,
    clusters,
    collapsedCount: activeCollapsedClusterIds.size,
  };
}
