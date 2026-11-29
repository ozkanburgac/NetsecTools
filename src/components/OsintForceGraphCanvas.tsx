import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Boxes,
  Expand,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  Pause,
  PinOff,
  Play,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Tag,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { clsx } from 'clsx';
import type { GraphEntityType, OsintGraphEdge, OsintGraphEntity } from '../types/osint';
import { ENTITY_TYPE_META } from './OsintEntityGraph';
import {
  buildClusteredGraph,
  type ClusterAttributeKey,
  type ClusterMode,
  type ClusteredGraphNode,
  type GraphClusterGroup,
} from '../utils/osintGraphClustering';

export type ThreatLevelKey = 'Critical' | 'High' | 'Medium' | 'Low' | 'Clean';

export const THREAT_LEVEL_ORDER: ThreatLevelKey[] = ['Critical', 'High', 'Medium', 'Low', 'Clean'];

export const THREAT_LEVEL_META: Record<
  ThreatLevelKey,
  {
    label: ThreatLevelKey;
    color: string;
    badgeClass: string;
    activeClass: string;
    hasHalo: boolean;
  }
> = {
  Critical: {
    label: 'Critical',
    color: '#ef4444',
    badgeClass: 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/30',
    activeClass: 'bg-red-600 text-white border-red-600',
    hasHalo: true,
  },
  High: {
    label: 'High',
    color: '#f97316',
    badgeClass: 'bg-orange-500/12 text-orange-700 dark:text-orange-300 border-orange-500/30',
    activeClass: 'bg-orange-600 text-white border-orange-600',
    hasHalo: true,
  },
  Medium: {
    label: 'Medium',
    color: '#f59e0b',
    badgeClass: 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-500/30',
    activeClass: 'bg-amber-500 text-zinc-950 border-amber-500',
    hasHalo: true,
  },
  Low: {
    label: 'Low',
    color: '#0ea5e9',
    badgeClass: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/30',
    activeClass: 'bg-sky-600 text-white border-sky-600',
    hasHalo: false,
  },
  Clean: {
    label: 'Clean',
    color: '#10b981',
    badgeClass: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
    activeClass: 'bg-emerald-600 text-white border-emerald-600',
    hasHalo: false,
  },
};

function normalizeRiskLevel(level?: OsintGraphEntity['riskLevel']): ThreatLevelKey {
  if (level === 'Critical' || level === 'High' || level === 'Medium' || level === 'Low') {
    return level;
  }
  return 'Clean';
}

interface OsintForceGraphCanvasProps {
  entities: OsintGraphEntity[];
  allEntities?: OsintGraphEntity[];
  edges: OsintGraphEdge[];
  selectedEntityId: string | null;
  onSelectEntity: (entityId: string) => void;
  layoutMode?: 'force' | 'radial';
  heightClassName?: string;
  activeLegendType?: GraphEntityType | 'all';
  onSelectLegendType?: (type: GraphEntityType | 'all') => void;
  emptyTitle?: string;
  emptyDescription?: string;
  statusOverlay?: React.ReactNode;
}

interface SimNode extends ClusteredGraphNode, d3.SimulationNodeDatum {
  degree: number;
  pinned?: boolean;
}

interface SimLink {
  id: string;
  source: string | SimNode;
  target: string | SimNode;
  label: string;
  pairIndex: number;
  pairTotal: number;
  aggregatedCount?: number;
}

interface HoverTooltipState {
  entity: SimNode;
  x: number;
  y: number;
}

export default function OsintForceGraphCanvas({
  entities,
  allEntities,
  edges,
  selectedEntityId,
  onSelectEntity,
  layoutMode = 'force',
  heightClassName = 'min-h-[500px]',
  activeLegendType = 'all',
  onSelectLegendType,
  emptyTitle = 'Investigation Graph Empty',
  emptyDescription = 'Add a seed entity or run an OSINT investigation to visualize relationships between domains, IPs, and email addresses.',
  statusOverlay,
}: OsintForceGraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const rootGroupRef = useRef<d3.Selection<SVGGElement, unknown, null, undefined> | null>(null);
  const simulationRef = useRef<d3.Simulation<SimNode, SimLink> | null>(null);
  const nodePositionsRef = useRef<Map<string, { x: number; y: number; pinned?: boolean }>>(new Map());
  const onSelectRef = useRef(onSelectEntity);
  onSelectRef.current = onSelectEntity;

  const [isPaused, setIsPaused] = useState(false);
  const [showEdgeLabels, setShowEdgeLabels] = useState(true);
  const [showPhysicsPanel, setShowPhysicsPanel] = useState(false);
  const [showClusterPanel, setShowClusterPanel] = useState(false);
  const [showLegend, setShowLegend] = useState(true);
  const [clusterMode, setClusterMode] = useState<ClusterMode>('auto');
  const [densityThreshold, setDensityThreshold] = useState(50);
  const [clusterAttribute, setClusterAttribute] = useState<ClusterAttributeKey>('smart');
  const [expandedClusterIds, setExpandedClusterIds] = useState<Set<string>>(() => new Set());
  const [repulsionStrength, setRepulsionStrength] = useState(-360);
  const [linkDistance, setLinkDistance] = useState(135);
  const [pinnedCount, setPinnedCount] = useState(0);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredLegendType, setHoveredLegendType] = useState<GraphEntityType | null>(null);
  const [hoveredThreatLevel, setHoveredThreatLevel] = useState<ThreatLevelKey | null>(null);
  const [activeThreatLevel, setActiveThreatLevel] = useState<ThreatLevelKey | 'all'>('all');
  const [tooltip, setTooltip] = useState<HoverTooltipState | null>(null);

  const handleToggleClusterExpand = useCallback((clusterId: string) => {
    setHoveredNodeId(null);
    setTooltip(null);
    setExpandedClusterIds((prev) => {
      const next = new Set(prev);
      if (next.has(clusterId)) {
        next.delete(clusterId);
      } else {
        next.add(clusterId);
      }
      return next;
    });
  }, []);

  const toggleClusterExpandRef = useRef(handleToggleClusterExpand);
  toggleClusterExpandRef.current = handleToggleClusterExpand;

  // Use the full unfiltered dataset when provided so legend counts remain complete while filtering
  const legendSourceEntities = allEntities && allEntities.length > 0 ? allEntities : entities;

  const entityTypeSummary = useMemo(() => {
    const counts = new Map<GraphEntityType, { count: number; highestThreat: ThreatLevelKey }>();
    const rank: Record<ThreatLevelKey, number> = {
      Critical: 5,
      High: 4,
      Medium: 3,
      Low: 2,
      Clean: 1,
    };

    legendSourceEntities.forEach((e) => {
      const risk = normalizeRiskLevel(e.riskLevel);
      const prev = counts.get(e.type);
      if (!prev) {
        counts.set(e.type, { count: 1, highestThreat: risk });
      } else {
        counts.set(e.type, {
          count: prev.count + 1,
          highestThreat: rank[risk] > rank[prev.highestThreat] ? risk : prev.highestThreat,
        });
      }
    });

    return Array.from(counts.entries()).sort((a, b) => b[1].count - a[1].count);
  }, [legendSourceEntities]);

  const threatLevelSummary = useMemo(() => {
    const counts: Record<ThreatLevelKey, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Clean: 0,
    };
    legendSourceEntities.forEach((e) => {
      const lvl = normalizeRiskLevel(e.riskLevel);
      counts[lvl] += 1;
    });
    return THREAT_LEVEL_ORDER.map((level) => ({
      level,
      count: counts[level],
      meta: THREAT_LEVEL_META[level],
    }));
  }, [legendSourceEntities]);

  // Reset activeThreatLevel if the filtered dataset has 0 nodes matching it
  useEffect(() => {
    if (
      activeThreatLevel !== 'all' &&
      !legendSourceEntities.some((e) => normalizeRiskLevel(e.riskLevel) === activeThreatLevel)
    ) {
      setActiveThreatLevel('all');
    }
  }, [legendSourceEntities, activeThreatLevel]);

  const displayedEntities = useMemo(() => {
    if (activeThreatLevel === 'all') return entities;
    return entities.filter((e) => normalizeRiskLevel(e.riskLevel) === activeThreatLevel);
  }, [entities, activeThreatLevel]);

  const displayedEdges = useMemo(() => {
    if (activeThreatLevel === 'all') return edges;
    const ids = new Set(displayedEntities.map((e) => e.id));
    return edges.filter((ed) => ids.has(ed.source) && ids.has(ed.target));
  }, [edges, displayedEntities, activeThreatLevel]);

  const clusteredGraph = useMemo(
    () =>
      buildClusteredGraph(displayedEntities, displayedEdges, {
        mode: clusterMode,
        densityThreshold,
        attribute: clusterAttribute,
        expandedClusterIds,
      }),
    [displayedEntities, displayedEdges, clusterMode, densityThreshold, clusterAttribute, expandedClusterIds]
  );

  const renderedNodes = clusteredGraph.nodes;
  const renderedEdges = clusteredGraph.edges;

  const degreeMap = useMemo(() => {
    const deg = new Map<string, number>();
    renderedNodes.forEach((e) => deg.set(e.id, 0));
    renderedEdges.forEach((ed) => {
      deg.set(ed.source, (deg.get(ed.source) || 0) + 1);
      deg.set(ed.target, (deg.get(ed.target) || 0) + 1);
    });
    return deg;
  }, [renderedNodes, renderedEdges]);

  const neighborMap = useMemo(() => {
    const map = new Map<string, Set<string>>();
    renderedNodes.forEach((e) => map.set(e.id, new Set([e.id])));
    renderedEdges.forEach((ed) => {
      if (!map.has(ed.source)) map.set(ed.source, new Set([ed.source]));
      if (!map.has(ed.target)) map.set(ed.target, new Set([ed.target]));
      map.get(ed.source)!.add(ed.target);
      map.get(ed.target)!.add(ed.source);
    });
    return map;
  }, [renderedNodes, renderedEdges]);

  const handleZoomControl = useCallback((action: 'in' | 'out' | 'fit') => {
    const svgEl = svgRef.current;
    const zoom = zoomBehaviorRef.current;
    if (!svgEl || !zoom) return;
    const sel = d3.select(svgEl);

    if (action === 'in') {
      sel.transition().duration(180).call(zoom.scaleBy, 1.28);
      return;
    }
    if (action === 'out') {
      sel.transition().duration(180).call(zoom.scaleBy, 0.78);
      return;
    }

    // Smooth Fit-to-View based on rendered graph bounding box
    const rootNode = rootGroupRef.current?.node();
    if (!rootNode) {
      sel.transition().duration(220).call(zoom.transform, d3.zoomIdentity);
      return;
    }
    const bbox = rootNode.getBBox();
    const width = svgEl.clientWidth || 760;
    const height = svgEl.clientHeight || 500;
    if (bbox.width <= 0 || bbox.height <= 0) {
      sel.transition().duration(220).call(zoom.transform, d3.zoomIdentity);
      return;
    }
    const pad = 64;
    const scale = Math.max(0.35, Math.min(1.6, Math.min((width - pad) / bbox.width, (height - pad) / bbox.height)));
    const tx = width / 2 - (bbox.x + bbox.width / 2) * scale;
    const ty = height / 2 - (bbox.y + bbox.height / 2) * scale;
    sel.transition().duration(280).call(zoom.transform, d3.zoomIdentity.translate(tx, ty).scale(scale));
  }, []);

  const handleTogglePause = () => {
    const sim = simulationRef.current;
    if (!sim) return;
    if (isPaused) {
      sim.alphaTarget(0.15).restart();
      setTimeout(() => sim.alphaTarget(0), 600);
      setIsPaused(false);
    } else {
      sim.stop();
      setIsPaused(true);
    }
  };

  const handleReheat = () => {
    const sim = simulationRef.current;
    if (!sim) return;
    setIsPaused(false);
    sim.alpha(0.85).restart();
  };

  const handleUnpinAll = () => {
    const sim = simulationRef.current;
    nodePositionsRef.current.forEach((pos) => {
      pos.pinned = false;
    });
    if (sim) {
      sim.nodes().forEach((n) => {
        n.fx = null;
        n.fy = null;
        n.pinned = false;
      });
      sim.alpha(0.55).restart();
    }
    setPinnedCount(0);
    setIsPaused(false);
  };

  // Update simulation forces live when sliders change
  useEffect(() => {
    const sim = simulationRef.current;
    if (!sim) return;
    const chargeForce = sim.force('charge') as d3.ForceManyBody<SimNode> | undefined;
    const linkForce = sim.force('link') as d3.ForceLink<SimNode, SimLink> | undefined;
    if (chargeForce) chargeForce.strength(layoutMode === 'radial' ? repulsionStrength * 0.7 : repulsionStrength);
    if (linkForce) linkForce.distance(layoutMode === 'radial' ? linkDistance + 20 : linkDistance);
    if (!isPaused) {
      sim.alpha(0.45).restart();
    }
  }, [repulsionStrength, linkDistance, layoutMode, isPaused]);

  // Main d3-force-directed graph rendering
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = svgEl.clientWidth || 760;
    const height = svgEl.clientHeight || 500;
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    if (renderedNodes.length === 0) {
      simulationRef.current = null;
      return;
    }

    const defs = svg.append('defs');

    // Subtle canvas dot-grid pattern
    const patternId = `osint-dot-grid-${Math.random().toString(36).slice(2, 7)}`;
    const pattern = defs
      .append('pattern')
      .attr('id', patternId)
      .attr('width', 24)
      .attr('height', 24)
      .attr('patternUnits', 'userSpaceOnUse');
    pattern
      .append('circle')
      .attr('cx', 1)
      .attr('cy', 1)
      .attr('r', 1)
      .attr('fill', 'currentColor')
      .attr('opacity', 0.14);

    // Arrowhead markers (default + highlighted)
    const arrowDefaultId = `osint-arrow-default-${patternId}`;
    const arrowActiveId = `osint-arrow-active-${patternId}`;

    defs
      .append('marker')
      .attr('id', arrowDefaultId)
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 28)
      .attr('refY', 0)
      .attr('markerWidth', 6)
      .attr('markerHeight', 6)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4.5L9.5,0L0,4.5Z')
      .attr('fill', '#64748b')
      .attr('opacity', 0.75);

    defs
      .append('marker')
      .attr('id', arrowActiveId)
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 28)
      .attr('refY', 0)
      .attr('markerWidth', 6.5)
      .attr('markerHeight', 6.5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4.5L9.5,0L0,4.5Z')
      .attr('fill', '#06b6d4');

    // Background grid rect
    svg
      .append('rect')
      .attr('width', '100%')
      .attr('height', '100%')
      .attr('fill', `url(#${patternId})`)
      .attr('pointer-events', 'none');

    const rootGroup = svg.append('g').attr('class', 'osint-force-root');
    rootGroupRef.current = rootGroup;

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.25, 3.5])
      .on('zoom', (event) => {
        rootGroup.attr('transform', event.transform);
      });
    zoomBehaviorRef.current = zoom;
    svg.call(zoom);

    // Prepare nodes with preserved coordinates & pin state
    const nodes: SimNode[] = renderedNodes.map((ent, idx) => {
      const saved = nodePositionsRef.current.get(ent.id);
      const deg = degreeMap.get(ent.id) || 0;
      if (layoutMode === 'radial') {
        const angle = (idx / Math.max(1, renderedNodes.length)) * Math.PI * 2;
        const radius = idx === 0 ? 0 : Math.min(width, height) * 0.34;
        return {
          ...ent,
          degree: deg,
          x: width / 2 + Math.cos(angle) * radius,
          y: height / 2 + Math.sin(angle) * radius,
          pinned: false,
        };
      }
      const x = saved?.x ?? width / 2 + Math.cos(idx * 1.15) * (95 + (idx % 3) * 35);
      const y = saved?.y ?? height / 2 + Math.sin(idx * 1.15) * (95 + (idx % 3) * 35);
      return {
        ...ent,
        degree: deg,
        x,
        y,
        fx: saved?.pinned ? x : null,
        fy: saved?.pinned ? y : null,
        pinned: Boolean(saved?.pinned),
      };
    });

    const nodeById = new Map<string, SimNode>();
    nodes.forEach((n) => nodeById.set(n.id, n));

    // Compute parallel edge offsets so multiple associations between 2 nodes curve cleanly
    const pairCounts = new Map<string, number>();
    const pairIndices = new Map<string, number>();
    const validIds = new Set(nodes.map((n) => n.id));
    const filteredEdges = renderedEdges.filter((ed) => validIds.has(ed.source) && validIds.has(ed.target));

    filteredEdges.forEach((ed) => {
      const pairKey = [ed.source, ed.target].sort().join('::');
      pairCounts.set(pairKey, (pairCounts.get(pairKey) || 0) + 1);
    });

    const links: SimLink[] = filteredEdges.map((ed) => {
      const pairKey = [ed.source, ed.target].sort().join('::');
      const idx = pairIndices.get(pairKey) || 0;
      pairIndices.set(pairKey, idx + 1);
      return {
        id: ed.id,
        source: ed.source,
        target: ed.target,
        label: ed.label,
        pairIndex: idx,
        pairTotal: pairCounts.get(pairKey) || 1,
        aggregatedCount: ed.aggregatedCount,
      };
    });

    // Subtle bounding hulls for expanded clusters so analysts see shared-attribute boundaries
    const expandedClusters: GraphClusterGroup[] = clusteredGraph.clusters.filter((c) =>
      expandedClusterIds.has(c.id)
    );
    const hullGroup = rootGroup.append('g').attr('class', 'osint-cluster-hulls');
    const hullItems = hullGroup
      .selectAll<SVGGElement, GraphClusterGroup>('g')
      .data<GraphClusterGroup>(expandedClusters, (c) => c.id)
      .enter()
      .append('g')
      .attr('data-testid', 'graph-expanded-cluster-hull');

    hullItems
      .append('rect')
      .attr('rx', 20)
      .attr('ry', 20)
      .attr('fill', (c) => `${(ENTITY_TYPE_META[c.dominantType] || ENTITY_TYPE_META.custom_source).color}10`)
      .attr('stroke', (c) => (ENTITY_TYPE_META[c.dominantType] || ENTITY_TYPE_META.custom_source).color)
      .attr('stroke-width', 1.25)
      .attr('stroke-dasharray', '5 4')
      .attr('stroke-opacity', 0.55)
      .attr('pointer-events', 'none');

    hullItems
      .append('text')
      .text((c) => `${c.label} · ${c.members.length} nodes (click to collapse)`)
      .attr('font-size', 10)
      .attr('font-weight', 600)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (c) => (ENTITY_TYPE_META[c.dominantType] || ENTITY_TYPE_META.custom_source).color)
      .attr('class', 'cursor-pointer')
      .on('click', (event, c) => {
        event.stopPropagation();
        toggleClusterExpandRef.current(c.id);
      });

    const linkGroup = rootGroup.append('g').attr('class', 'osint-links');
    const linkPaths = linkGroup
      .selectAll<SVGPathElement, SimLink>('path')
      .data(links, (d) => d.id)
      .enter()
      .append('path')
      .attr('data-testid', 'force-graph-edge')
      .attr('fill', 'none')
      .attr('stroke', '#64748b')
      .attr('stroke-opacity', 0.55)
      .attr('stroke-width', (d) =>
        d.aggregatedCount && d.aggregatedCount > 1
          ? Math.min(3.4, 1.6 + d.aggregatedCount * 0.45)
          : 1.6
      )
      .attr('marker-end', `url(#${arrowDefaultId})`);

    const linkLabels = linkGroup
      .selectAll<SVGTextElement, SimLink>('text')
      .data(links, (d) => d.id)
      .enter()
      .append('text')
      .attr('data-testid', 'force-graph-edge-label')
      .text((d) => d.label)
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#64748b')
      .attr('text-anchor', 'middle')
      .attr('pointer-events', 'none')
      .attr('opacity', showEdgeLabels ? 0.85 : 0);

    const nodeRadius = (d: SimNode) => {
      if (d.isCluster && d.clusterGroup) {
        return Math.min(38, 27 + Math.min(11, d.clusterGroup.members.length * 1.4));
      }
      const base = d.id === selectedEntityId ? 23 : 18;
      return Math.min(28, base + Math.min(5, d.degree * 1.1));
    };

    const nodeGroup = rootGroup.append('g').attr('class', 'osint-nodes');
    const nodeGs = nodeGroup
      .selectAll<SVGGElement, SimNode>('g')
      .data(nodes, (d) => d.id)
      .enter()
      .append('g')
      .attr('class', (d) =>
        d.isCluster ? 'cursor-pointer' : 'cursor-grab active:cursor-grabbing'
      )
      .attr('data-testid', (d) => (d.isCluster ? 'graph-cluster-node' : `graph-node-${d.type}`))
      .attr('data-entity-id', (d) => d.id)
      .on('click', (event, d) => {
        event.stopPropagation();
        if (d.isCluster) {
          toggleClusterExpandRef.current(d.id);
        } else {
          onSelectRef.current(d.id);
        }
      })
      .on('dblclick', (event, d) => {
        event.stopPropagation();
        // Double-click releases a pinned node back to d3-force physics
        if (d.pinned) {
          d.fx = null;
          d.fy = null;
          d.pinned = false;
          const prev = nodePositionsRef.current.get(d.id);
          if (prev) nodePositionsRef.current.set(d.id, { ...prev, pinned: false });
          setPinnedCount(nodes.filter((n) => n.pinned).length);
          simulation.alpha(0.35).restart();
        }
      })
      .on('mouseenter', (event, d) => {
        setHoveredNodeId(d.id);
        const rect = containerRef.current?.getBoundingClientRect();
        if (rect) {
          setTooltip({
            entity: d,
            x: event.clientX - rect.left,
            y: event.clientY - rect.top,
          });
        }
      })
      .on('mousemove', (event, d) => {
        const rect = containerRef.current?.getBoundingClientRect();
        if (rect) {
          setTooltip({
            entity: d,
            x: event.clientX - rect.left,
            y: event.clientY - rect.top,
          });
        }
      })
      .on('mouseleave', () => {
        setHoveredNodeId(null);
        setTooltip(null);
      });

    // Outer dashed grouping ring for Cluster Super-Nodes
    nodeGs
      .filter((d) => Boolean(d.isCluster))
      .append('circle')
      .attr('r', (d) => nodeRadius(d) + 6)
      .attr('fill', (d) => `${(ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color}0e`)
      .attr('stroke', (d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color)
      .attr('stroke-width', 1.6)
      .attr('stroke-dasharray', '4 3')
      .attr('opacity', 0.9);

    // Outer threat-level halo ring for non-cluster Medium / High / Critical entities
    nodeGs
      .filter((d) => !d.isCluster && THREAT_LEVEL_META[normalizeRiskLevel(d.riskLevel)].hasHalo)
      .append('circle')
      .attr('r', (d) => nodeRadius(d) + 5)
      .attr('fill', 'none')
      .attr('stroke', (d) => THREAT_LEVEL_META[normalizeRiskLevel(d.riskLevel)].color)
      .attr('stroke-width', (d) => (d.riskLevel === 'Critical' ? 1.8 : 1.4))
      .attr('stroke-dasharray', (d) => (d.riskLevel === 'Medium' ? '2 2.5' : '3.5 2.5'))
      .attr('opacity', 0.85);

    // Main node circle (color-coded by node type)
    nodeGs
      .append('circle')
      .attr('class', 'node-body')
      .attr('r', (d) => nodeRadius(d))
      .attr('fill', (d) => {
        const meta = ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source;
        return d.isCluster ? `${meta.color}30` : `${meta.color}24`;
      })
      .attr('stroke', (d) => {
        if (!d.isCluster && d.id === selectedEntityId) return '#06b6d4';
        const meta = ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source;
        return meta.color;
      })
      .attr('stroke-width', (d) => (d.isCluster ? 2.4 : d.id === selectedEntityId ? 3 : 1.9));

    // Short entity type tag inside single-entity nodes
    nodeGs
      .filter((d) => !d.isCluster)
      .append('text')
      .text((d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).shortTag)
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('font-size', 9.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color)
      .attr('pointer-events', 'none');

    // Member count badge inside Cluster Super-Nodes
    const clusterNodeGs = nodeGs.filter((d) => Boolean(d.isCluster));
    clusterNodeGs
      .append('text')
      .text((d) => `×${d.clusterGroup?.members.length ?? 2}`)
      .attr('text-anchor', 'middle')
      .attr('dy', '-0.12em')
      .attr('font-size', 12)
      .attr('font-weight', 800)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color)
      .attr('pointer-events', 'none');

    clusterNodeGs
      .append('text')
      .text('GROUP')
      .attr('text-anchor', 'middle')
      .attr('dy', '1.15em')
      .attr('font-size', 7.5)
      .attr('font-weight', 700)
      .attr('letter-spacing', '0.06em')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color)
      .attr('opacity', 0.85)
      .attr('pointer-events', 'none');

    // Bottom-right threat-level color-coded indicator dot synced 1:1 with the Threat Legend
    nodeGs
      .append('circle')
      .attr('class', 'node-threat-dot')
      .attr('cx', (d) => nodeRadius(d) * 0.72)
      .attr('cy', (d) => nodeRadius(d) * 0.72)
      .attr('r', (d) => (d.isCluster ? 5 : 4.2))
      .attr('fill', (d) => THREAT_LEVEL_META[normalizeRiskLevel(d.riskLevel)].color)
      .attr('stroke', '#09090b')
      .attr('stroke-width', 1.2)
      .attr('pointer-events', 'none');

    // Top-right pin dot indicator when node is pinned by user drag
    nodeGs
      .append('circle')
      .attr('class', 'node-pin-dot')
      .attr('cx', (d) => nodeRadius(d) * 0.72)
      .attr('cy', (d) => -nodeRadius(d) * 0.72)
      .attr('r', 3.5)
      .attr('fill', '#06b6d4')
      .attr('stroke', '#09090b')
      .attr('stroke-width', 1)
      .attr('opacity', (d) => (d.pinned ? 1 : 0));

    // Entity or Cluster value label below node
    nodeGs
      .append('text')
      .text((d) => {
        const txt = d.isCluster && d.clusterGroup ? d.clusterGroup.label : d.label;
        return txt.length > 26 ? `${txt.slice(0, 24)}…` : txt;
      })
      .attr('text-anchor', 'middle')
      .attr('dy', (d) => nodeRadius(d) + (d.isCluster ? 18 : 14))
      .attr('font-size', (d) => (d.isCluster ? 11.5 : 11))
      .attr('font-weight', (d) => (d.isCluster || d.id === selectedEntityId ? 700 : 500))
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', 'currentColor')
      .attr('pointer-events', 'none');

    // Configure d3-force simulation
    const simulation = d3
      .forceSimulation<SimNode>(nodes)
      .force(
        'link',
        d3
          .forceLink<SimNode, SimLink>(links)
          .id((d) => d.id)
          .distance(layoutMode === 'radial' ? linkDistance + 20 : linkDistance)
          .strength(0.75)
      )
      .force('charge', d3.forceManyBody<SimNode>().strength(layoutMode === 'radial' ? repulsionStrength * 0.7 : repulsionStrength))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('x', d3.forceX(width / 2).strength(0.05))
      .force('y', d3.forceY(height / 2).strength(0.05))
      .force('collision', d3.forceCollide<SimNode>().radius((d) => nodeRadius(d) + 28));

    simulationRef.current = simulation;
    setIsPaused(false);
    setPinnedCount(nodes.filter((n) => n.pinned).length);

    // Drag to reposition and pin nodes cleanly
    const dragBehavior = d3
      .drag<SVGGElement, SimNode>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.28).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
        d.pinned = true;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        // Keep pinned where dropped (double-click or Unpin All releases)
        d.fx = d.x;
        d.fy = d.y;
        d.pinned = true;
        nodePositionsRef.current.set(d.id, { x: d.x ?? 0, y: d.y ?? 0, pinned: true });
        setPinnedCount(nodes.filter((n) => n.pinned).length);
        nodeGs
          .select<SVGCircleElement>('.node-pin-dot')
          .attr('opacity', (n) => (n.pinned ? 1 : 0));
      });

    nodeGs.call(dragBehavior);

    const computeEdgePath = (d: SimLink) => {
      const s = d.source as SimNode;
      const t = d.target as SimNode;
      const sx = s.x ?? 0;
      const sy = s.y ?? 0;
      const tx = t.x ?? 0;
      const ty = t.y ?? 0;
      if (d.pairTotal <= 1) {
        return `M${sx},${sy}L${tx},${ty}`;
      }
      const dx = tx - sx;
      const dy = ty - sy;
      const dist = Math.hypot(dx, dy) || 1;
      const offset = (d.pairIndex - (d.pairTotal - 1) / 2) * 34;
      const cx = (sx + tx) / 2 - (dy / dist) * offset;
      const cy = (sy + ty) / 2 + (dx / dist) * offset;
      return `M${sx},${sy}Q${cx},${cy} ${tx},${ty}`;
    };

    const computeLabelPos = (d: SimLink): [number, number] => {
      const s = d.source as SimNode;
      const t = d.target as SimNode;
      const sx = s.x ?? 0;
      const sy = s.y ?? 0;
      const tx = t.x ?? 0;
      const ty = t.y ?? 0;
      if (d.pairTotal <= 1) {
        return [(sx + tx) / 2, (sy + ty) / 2 - 5];
      }
      const dx = tx - sx;
      const dy = ty - sy;
      const dist = Math.hypot(dx, dy) || 1;
      const offset = (d.pairIndex - (d.pairTotal - 1) / 2) * 20;
      return [(sx + tx) / 2 - (dy / dist) * offset, (sy + ty) / 2 + (dx / dist) * offset - 4];
    };

    simulation.on('tick', () => {
      linkPaths.attr('d', computeEdgePath);
      linkLabels
        .attr('x', (d) => computeLabelPos(d)[0])
        .attr('y', (d) => computeLabelPos(d)[1]);

      nodeGs.attr('transform', (d) => {
        const nx = d.x ?? 0;
        const ny = d.y ?? 0;
        nodePositionsRef.current.set(d.id, { x: nx, y: ny, pinned: d.pinned });
        return `translate(${nx},${ny})`;
      });

      if (expandedClusters.length > 0) {
        hullItems.each(function (cluster) {
          const memberSimNodes = cluster.memberIds
            .map((id) => nodeById.get(id))
            .filter((n): n is SimNode => Boolean(n));
          if (memberSimNodes.length === 0) return;

          const pad = 42;
          let minX = Infinity;
          let minY = Infinity;
          let maxX = -Infinity;
          let maxY = -Infinity;

          memberSimNodes.forEach((n) => {
            const nx = n.x ?? 0;
            const ny = n.y ?? 0;
            if (nx < minX) minX = nx;
            if (ny < minY) minY = ny;
            if (nx > maxX) maxX = nx;
            if (ny > maxY) maxY = ny;
          });

          const g = d3.select(this);
          g.select('rect')
            .attr('x', minX - pad)
            .attr('y', minY - pad - 8)
            .attr('width', Math.max(96, maxX - minX + pad * 2))
            .attr('height', Math.max(96, maxY - minY + pad * 2 + 16));
          g.select('text')
            .attr('x', minX - pad + 12)
            .attr('y', minY - pad + 6);
        });
      }
    });

    // Save arrow marker IDs on svg dataset for hover/selection highlighting effect
    svgEl.dataset.arrowDefault = arrowDefaultId;
    svgEl.dataset.arrowActive = arrowActiveId;

    return () => {
      simulation.stop();
    };
  }, [renderedNodes, renderedEdges, clusteredGraph.clusters, expandedClusterIds, layoutMode, degreeMap, selectedEntityId]);

  // Fast 1-hop neighborhood + legend hover highlight & edge-label visibility effect (without restarting d3 simulation!)
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const svg = d3.select(svgEl);
    const hasLegendHover = hoveredLegendType !== null || hoveredThreatLevel !== null;
    const focusId = hasLegendHover
      ? null
      : hoveredNodeId || (renderedNodes.length > 1 && selectedEntityId && neighborMap.has(selectedEntityId) ? selectedEntityId : null);
    const neighbors = focusId ? neighborMap.get(focusId) || new Set<string>([focusId]) : null;
    const arrowDefault = svgEl.dataset.arrowDefault || '';
    const arrowActive = svgEl.dataset.arrowActive || '';

    const matchesLegendHover = (d: SimNode) => {
      if (d.isCluster && d.clusterGroup) {
        return d.clusterGroup.members.some((m) => {
          if (hoveredLegendType !== null && m.type !== hoveredLegendType) return false;
          if (hoveredThreatLevel !== null && normalizeRiskLevel(m.riskLevel) !== hoveredThreatLevel) {
            return false;
          }
          return true;
        });
      }
      if (hoveredLegendType !== null && d.type !== hoveredLegendType) return false;
      if (hoveredThreatLevel !== null && normalizeRiskLevel(d.riskLevel) !== hoveredThreatLevel) return false;
      return true;
    };

    svg
      .selectAll<SVGGElement, SimNode>('.osint-nodes > g')
      .transition()
      .duration(140)
      .attr('opacity', (d) => {
        if (hasLegendHover) return matchesLegendHover(d) ? 1 : 0.16;
        if (!neighbors) return 1;
        return neighbors.has(d.id) ? 1 : 0.22;
      });

    svg
      .selectAll<SVGPathElement, SimLink>('.osint-links > path')
      .transition()
      .duration(140)
      .attr('stroke', (d) => {
        if (!focusId) return '#64748b';
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? '#06b6d4' : '#64748b';
      })
      .attr('stroke-width', (d) => {
        const baseWidth =
          d.aggregatedCount && d.aggregatedCount > 1
            ? Math.min(3.4, 1.6 + d.aggregatedCount * 0.45)
            : 1.6;
        if (!focusId) return baseWidth;
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? Math.max(2.4, baseWidth + 0.6) : 1.2;
      })
      .attr('stroke-opacity', (d) => {
        if (hasLegendHover) {
          const s = d.source as SimNode;
          const t = d.target as SimNode;
          return matchesLegendHover(s) || matchesLegendHover(t) ? 0.65 : 0.1;
        }
        if (!focusId) return 0.55;
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? 0.95 : 0.14;
      })
      .attr('marker-end', (d) => {
        if (!focusId) return `url(#${arrowDefault})`;
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? `url(#${arrowActive})` : `url(#${arrowDefault})`;
      });

    svg
      .selectAll<SVGTextElement, SimLink>('.osint-links > text')
      .transition()
      .duration(140)
      .attr('opacity', (d) => {
        if (!showEdgeLabels) return 0;
        if (hasLegendHover) return 0.25;
        if (!focusId) return 0.8;
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? 1 : 0.12;
      })
      .attr('fill', (d) => {
        if (!focusId) return '#64748b';
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? '#06b6d4' : '#64748b';
      });
  }, [
    hoveredNodeId,
    hoveredLegendType,
    hoveredThreatLevel,
    selectedEntityId,
    neighborMap,
    showEdgeLabels,
    renderedNodes.length,
  ]);

  return (
    <div className="flex flex-col h-full">
      {/* Top Interactive Canvas Controls Bar */}
      <div className="px-4 py-2.5 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="text-zinc-500 truncate">
          Drag to pin · Double-click to unpin · Scroll to zoom · Hover to trace 1-hop links
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          <button
            type="button"
            data-testid="force-graph-pause-btn"
            onClick={handleTogglePause}
            className="px-2 py-1 text-[11px] font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/50 rounded-lg inline-flex items-center gap-1 whitespace-nowrap"
            title={isPaused ? 'Resume d3-force physics' : 'Pause d3-force physics'}
          >
            {isPaused ? <Play size={12} className="text-emerald-500" /> : <Pause size={12} />}
            {isPaused ? 'Resume' : 'Pause'}
          </button>

          <button
            type="button"
            data-testid="force-graph-reheat-btn"
            onClick={handleReheat}
            className="p-1.5 text-zinc-600 dark:text-zinc-300 hover:text-cyan-500 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg"
            title="Re-heat force simulation"
          >
            <RefreshCw size={13} />
          </button>

          {pinnedCount > 0 && (
            <button
              type="button"
              data-testid="force-graph-unpin-btn"
              onClick={handleUnpinAll}
              className="px-2 py-1 text-[11px] font-medium text-cyan-600 dark:text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 rounded-lg inline-flex items-center gap-1 whitespace-nowrap"
              title="Release all pinned nodes"
            >
              <PinOff size={12} /> Unpin ({pinnedCount})
            </button>
          )}

          <button
            type="button"
            data-testid="force-graph-labels-btn"
            onClick={() => setShowEdgeLabels((v) => !v)}
            className={clsx(
              'p-1.5 border rounded-lg transition-colors',
              showEdgeLabels
                ? 'text-cyan-600 dark:text-cyan-400 bg-cyan-500/10 border-cyan-500/30'
                : 'text-zinc-500 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
            )}
            title={showEdgeLabels ? 'Hide relationship labels' : 'Show relationship labels'}
          >
            <Tag size={13} />
          </button>

          <button
            type="button"
            data-testid="force-graph-cluster-btn"
            onClick={() => setShowClusterPanel((v) => !v)}
            className={clsx(
              'px-2 py-1 text-[11px] font-medium border rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              showClusterPanel || clusteredGraph.isClustered
                ? 'text-cyan-700 dark:text-cyan-300 bg-cyan-500/12 border-cyan-500/35'
                : 'text-zinc-600 dark:text-zinc-300 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/40'
            )}
            title="Auto-group interconnected nodes sharing attributes when graph density exceeds threshold"
          >
            <Boxes size={12} />
            <span>Cluster Nodes</span>
            {clusteredGraph.isClustered ? (
              <span className="px-1 py-0.2 rounded bg-cyan-600 text-white font-mono tabular-nums text-[10px]">
                {clusteredGraph.collapsedCount}
              </span>
            ) : (
              <span className="font-mono tabular-nums text-[10px] opacity-75">
                {clusterMode === 'off' ? 'OFF' : `${clusteredGraph.metrics.densityScore}%`}
              </span>
            )}
          </button>

          <button
            type="button"
            data-testid="force-graph-legend-toggle"
            onClick={() => setShowLegend((v) => !v)}
            className={clsx(
              'px-2 py-1 text-[11px] font-medium border rounded-lg inline-flex items-center gap-1 transition-colors whitespace-nowrap',
              showLegend
                ? 'text-cyan-600 dark:text-cyan-400 bg-cyan-500/10 border-cyan-500/30'
                : 'text-zinc-600 dark:text-zinc-300 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
            )}
            title={showLegend ? 'Hide dynamic legend' : 'Show dynamic legend'}
          >
            <Layers size={12} /> Legend
          </button>

          <button
            type="button"
            data-testid="force-graph-physics-btn"
            onClick={() => setShowPhysicsPanel((v) => !v)}
            className={clsx(
              'p-1.5 border rounded-lg transition-colors',
              showPhysicsPanel
                ? 'text-cyan-600 dark:text-cyan-400 bg-cyan-500/10 border-cyan-500/30'
                : 'text-zinc-600 dark:text-zinc-300 bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800'
            )}
            title="Adjust d3-force physics parameters"
          >
            <SlidersHorizontal size={13} />
          </button>

          <div className="flex items-center gap-1 pl-1 border-l border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={() => handleZoomControl('in')}
              className="p-1.5 text-zinc-600 dark:text-zinc-300 hover:text-cyan-500 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg"
              title="Zoom In"
            >
              <ZoomIn size={13} />
            </button>
            <button
              type="button"
              onClick={() => handleZoomControl('out')}
              className="p-1.5 text-zinc-600 dark:text-zinc-300 hover:text-cyan-500 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg"
              title="Zoom Out"
            >
              <ZoomOut size={13} />
            </button>
            <button
              type="button"
              data-testid="force-graph-fit-btn"
              onClick={() => handleZoomControl('fit')}
              className="p-1.5 text-zinc-600 dark:text-zinc-300 hover:text-cyan-500 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg"
              title="Fit Graph to Viewport"
            >
              <Maximize2 size={13} />
            </button>
          </div>
        </div>
      </div>

      {/* Collapsible Cluster Nodes Configuration & Density Threshold Strip */}
      {showClusterPanel && (
        <div
          data-testid="force-graph-cluster-panel"
          className="px-4 py-3 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 space-y-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              {/* Clustering Mode Selector */}
              <div className="inline-flex items-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-0.5">
                {(
                  [
                    { id: 'auto', label: 'Auto' },
                    { id: 'on', label: 'Force On' },
                    { id: 'off', label: 'Off' },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`cluster-mode-${item.id}`}
                    onClick={() => {
                      setClusterMode(item.id);
                      if (item.id !== 'off') setExpandedClusterIds(new Set());
                    }}
                    className={clsx(
                      'px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap',
                      clusterMode === item.id
                        ? 'bg-cyan-600 text-white'
                        : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                    )}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {/* Density Threshold Slider */}
              <label className="flex items-center gap-2 text-zinc-600 dark:text-zinc-400">
                <span className="whitespace-nowrap">Density Threshold</span>
                <input
                  type="range"
                  data-testid="cluster-threshold-slider"
                  min={20}
                  max={90}
                  step={5}
                  value={densityThreshold}
                  onChange={(e) => setDensityThreshold(Number(e.target.value))}
                  disabled={clusterMode === 'off'}
                  className="accent-cyan-600 w-24 cursor-pointer disabled:opacity-40"
                />
                <span className="font-mono tabular-nums font-semibold text-zinc-800 dark:text-zinc-200 w-9">
                  {densityThreshold}%
                </span>
              </label>

              {/* Shared Attribute Selector */}
              <label className="flex items-center gap-2 text-zinc-600 dark:text-zinc-400">
                <span className="whitespace-nowrap">Group By</span>
                <select
                  data-testid="cluster-attribute-select"
                  value={clusterAttribute}
                  onChange={(e) => {
                    setClusterAttribute(e.target.value as ClusterAttributeKey);
                    setExpandedClusterIds(new Set());
                  }}
                  disabled={clusterMode === 'off'}
                  className="px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-zinc-800 dark:text-zinc-200 text-[11px] focus:outline-none focus:border-cyan-500 disabled:opacity-40"
                >
                  <option value="smart">Smart (Domain / Subnet / Source)</option>
                  <option value="entity_type">Entity Type (IP / Domain / Email)</option>
                  <option value="source">Intelligence Source</option>
                  <option value="threat_level">Threat Level</option>
                </select>
              </label>
            </div>

            {/* Live Graph Density Readout */}
            <div
              data-testid="cluster-density-readout"
              className="flex items-center gap-2 font-mono tabular-nums text-[11px]"
            >
              <span className="text-zinc-500">
                Density:{' '}
                <strong
                  className={clsx(
                    clusteredGraph.metrics.densityScore >= densityThreshold
                      ? 'text-cyan-600 dark:text-cyan-400'
                      : 'text-zinc-800 dark:text-zinc-200'
                  )}
                >
                  {clusteredGraph.metrics.densityScore}%
                </strong>
              </span>
              <span className="text-zinc-400">·</span>
              <span className="text-zinc-500">
                avg deg {clusteredGraph.metrics.avgDegree}
              </span>
              <span
                className={clsx(
                  'px-2 py-0.5 rounded border text-[10px] font-sans font-medium whitespace-nowrap',
                  clusteredGraph.isClustered
                    ? 'bg-cyan-500/12 text-cyan-700 dark:text-cyan-300 border-cyan-500/30'
                    : 'bg-zinc-100 dark:bg-zinc-900 text-zinc-500 border-zinc-200 dark:border-zinc-800'
                )}
              >
                {clusterMode === 'off'
                  ? 'Clustering Off'
                  : clusteredGraph.isClustered
                  ? clusterMode === 'auto'
                    ? `Auto-clustered (${clusteredGraph.collapsedCount})`
                    : `Clustered (${clusteredGraph.collapsedCount})`
                  : clusteredGraph.clusters.length > 0
                  ? 'All clusters expanded'
                  : `Below ${densityThreshold}% threshold`}
              </span>
            </div>
          </div>

          {/* Interactive Cluster Chips & Expand/Collapse All */}
          {clusteredGraph.clusters.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-semibold text-zinc-500 mr-1">
                  Active Groups:
                </span>
                {clusteredGraph.clusters.map((cluster) => {
                  const isExpanded = expandedClusterIds.has(cluster.id);
                  const meta = ENTITY_TYPE_META[cluster.dominantType] || ENTITY_TYPE_META.custom_source;
                  return (
                    <button
                      key={cluster.id}
                      type="button"
                      data-testid="cluster-chip"
                      onClick={() => handleToggleClusterExpand(cluster.id)}
                      className={clsx(
                        'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] transition-colors whitespace-nowrap',
                        isExpanded
                          ? 'bg-white dark:bg-zinc-900 border-dashed border-cyan-500/60 text-zinc-800 dark:text-zinc-200'
                          : 'bg-zinc-100 dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:border-cyan-500/50'
                      )}
                      title={`${cluster.attributeType}: ${cluster.attributeValue} — Click to ${isExpanded ? 'collapse' : 'expand'}`}
                    >
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: meta.color }}
                      />
                      <span className="font-mono">{cluster.label}</span>
                      <span className="font-mono tabular-nums text-[10px] opacity-75">
                        ×{cluster.members.length}
                      </span>
                      <span className="text-[10px] text-cyan-600 dark:text-cyan-400">
                        {isExpanded ? 'Collapse' : 'Expand'}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  data-testid="cluster-expand-all-btn"
                  onClick={() =>
                    setExpandedClusterIds(new Set(clusteredGraph.clusters.map((c) => c.id)))
                  }
                  disabled={clusteredGraph.collapsedCount === 0}
                  className="px-2 py-0.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 hover:border-cyan-500/50 text-[11px] inline-flex items-center gap-1 disabled:opacity-40"
                >
                  <Expand size={11} /> Expand All
                </button>
                <button
                  type="button"
                  data-testid="cluster-collapse-all-btn"
                  onClick={() => setExpandedClusterIds(new Set())}
                  disabled={expandedClusterIds.size === 0}
                  className="px-2 py-0.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 hover:border-cyan-500/50 text-[11px] inline-flex items-center gap-1 disabled:opacity-40"
                >
                  <Minimize2 size={11} /> Collapse All
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Collapsible d3-force Physics Tuning Strip */}
      {showPhysicsPanel && (
        <div
          data-testid="force-graph-physics-panel"
          className="px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center gap-6 text-xs"
        >
          <label className="flex items-center gap-2.5 text-zinc-600 dark:text-zinc-400">
            <span>Charge Repulsion</span>
            <input
              type="range"
              min={-700}
              max={-120}
              step={20}
              value={repulsionStrength}
              onChange={(e) => setRepulsionStrength(Number(e.target.value))}
              className="accent-cyan-600 w-28 cursor-pointer"
            />
            <span className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200 w-10">
              {repulsionStrength}
            </span>
          </label>
          <label className="flex items-center gap-2.5 text-zinc-600 dark:text-zinc-400">
            <span>Link Distance</span>
            <input
              type="range"
              min={70}
              max={230}
              step={10}
              value={linkDistance}
              onChange={(e) => setLinkDistance(Number(e.target.value))}
              className="accent-cyan-600 w-28 cursor-pointer"
            />
            <span className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200 w-12">
              {linkDistance}px
            </span>
          </label>
        </div>
      )}

      {/* Main SVG Viewport */}
      <div
        ref={containerRef}
        className={clsx(
          'relative flex-1 bg-zinc-50 dark:bg-zinc-950 text-zinc-800 dark:text-zinc-200 overflow-hidden',
          heightClassName
        )}
      >
        {displayedEntities.length === 0 ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center p-6 text-center space-y-3">
            <Network size={28} className="text-zinc-400" />
            <div className="space-y-1">
              <p className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">
                {activeThreatLevel !== 'all' || activeLegendType !== 'all'
                  ? 'No Nodes Match Active Legend Filter'
                  : emptyTitle}
              </p>
              <p className="text-xs text-zinc-500 max-w-sm">
                {activeThreatLevel !== 'all' || activeLegendType !== 'all'
                  ? 'Clear the active node type or threat level filter in the legend below to restore all graph entities.'
                  : emptyDescription}
              </p>
            </div>
            {(activeThreatLevel !== 'all' || activeLegendType !== 'all') && (
              <button
                type="button"
                onClick={() => {
                  setActiveThreatLevel('all');
                  onSelectLegendType?.('all');
                }}
                className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium transition-colors"
              >
                Reset Legend Filters
              </button>
            )}
          </div>
        ) : (
          <svg
            ref={svgRef}
            data-testid="osint-graph-svg"
            className={clsx('w-full h-full block select-none', heightClassName)}
          />
        )}

        {/* Live Node & Cluster Hover Tooltip */}
        {tooltip && (
          <div
            data-testid="force-graph-tooltip"
            style={{
              transform: `translate(${Math.min(tooltip.x + 14, (containerRef.current?.clientWidth || 600) - 270)}px, ${Math.max(12, tooltip.y - 12)}px)`,
            }}
            className="pointer-events-none absolute top-0 left-0 z-20 w-64 bg-white/95 dark:bg-zinc-900/95 border border-zinc-200 dark:border-zinc-700 rounded-xl p-3 shadow-lg space-y-1.5 text-xs"
          >
            {tooltip.entity.isCluster && tooltip.entity.clusterGroup ? (
              <>
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="inline-flex items-center gap-1 font-semibold text-cyan-600 dark:text-cyan-400">
                    <Boxes size={12} />
                    Cluster · {tooltip.entity.clusterGroup.members.length} nodes
                  </span>
                  <span
                    className={clsx(
                      'inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] font-semibold',
                      THREAT_LEVEL_META[tooltip.entity.clusterGroup.highestRisk].badgeClass
                    )}
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{
                        backgroundColor:
                          THREAT_LEVEL_META[tooltip.entity.clusterGroup.highestRisk].color,
                      }}
                    />
                    {tooltip.entity.clusterGroup.highestRisk}
                  </span>
                </div>
                <div className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 break-all">
                  {tooltip.entity.clusterGroup.label}
                </div>
                <div className="text-[11px] text-zinc-500">
                  {tooltip.entity.clusterGroup.attributeType}:{' '}
                  <span className="font-mono text-zinc-700 dark:text-zinc-300">
                    {tooltip.entity.clusterGroup.attributeValue}
                  </span>
                </div>
                <div className="pt-1 border-t border-zinc-100 dark:border-zinc-800 space-y-0.5">
                  {tooltip.entity.clusterGroup.members.slice(0, 4).map((m) => (
                    <div
                      key={m.id}
                      className="text-[10px] font-mono text-zinc-600 dark:text-zinc-400 truncate"
                    >
                      · {m.value}
                    </div>
                  ))}
                  {tooltip.entity.clusterGroup.members.length > 4 && (
                    <div className="text-[10px] font-mono text-zinc-400">
                      +{tooltip.entity.clusterGroup.members.length - 4} more entities
                    </div>
                  )}
                </div>
                <div className="text-[10px] font-medium text-cyan-600 dark:text-cyan-400 pt-0.5">
                  Click cluster to expand into individual nodes
                </div>
              </>
            ) : (
              <>
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span
                    className={clsx(
                      'inline-flex items-center gap-1 font-semibold',
                      ENTITY_TYPE_META[tooltip.entity.type]?.textClass || 'text-zinc-500'
                    )}
                  >
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{
                        backgroundColor: (ENTITY_TYPE_META[tooltip.entity.type] || ENTITY_TYPE_META.custom_source).color,
                      }}
                    />
                    {ENTITY_TYPE_META[tooltip.entity.type]?.label || tooltip.entity.type}
                  </span>
                  <span
                    className={clsx(
                      'inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] font-semibold',
                      THREAT_LEVEL_META[normalizeRiskLevel(tooltip.entity.riskLevel)].badgeClass
                    )}
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{
                        backgroundColor: THREAT_LEVEL_META[normalizeRiskLevel(tooltip.entity.riskLevel)].color,
                      }}
                    />
                    {normalizeRiskLevel(tooltip.entity.riskLevel)}
                  </span>
                </div>
                <div className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 break-all">
                  {tooltip.entity.value}
                </div>
                <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                  {tooltip.entity.source} · {tooltip.entity.degree} link{tooltip.entity.degree === 1 ? '' : 's'}
                </div>
              </>
            )}
          </div>
        )}

        {statusOverlay}
      </div>

      {/* Dynamic Node Types & Threat Levels Legend */}
      {showLegend && legendSourceEntities.length > 0 && (
        <div
          data-testid="force-graph-legend"
          className="px-4 py-3 border-t border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 space-y-2.5 text-[11px]"
        >
          {/* Row 1: Node Types (Dynamic Color-Coded Badges) */}
          <div
            data-testid="force-graph-legend-types"
            className="flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-zinc-500 mr-1 inline-flex items-center gap-1 whitespace-nowrap">
                <Layers size={11} className="text-cyan-500" />
                Node Types:
              </span>
              {onSelectLegendType && (
                <button
                  type="button"
                  data-testid="legend-type-badge-all"
                  onClick={() => onSelectLegendType('all')}
                  className={clsx(
                    'px-2 py-0.5 rounded-md border font-medium transition-colors whitespace-nowrap',
                    activeLegendType === 'all'
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-zinc-900 dark:border-zinc-100'
                      : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:border-zinc-400'
                  )}
                >
                  All <span className="font-mono tabular-nums opacity-80">{legendSourceEntities.length}</span>
                </button>
              )}
              {entityTypeSummary.map(([type, info]) => {
                const meta = ENTITY_TYPE_META[type] || ENTITY_TYPE_META.custom_source;
                const Icon = meta.icon;
                const active = activeLegendType === type;
                return (
                  <button
                    key={type}
                    type="button"
                    data-testid={`legend-type-badge-${type}`}
                    onClick={() => onSelectLegendType?.(active ? 'all' : type)}
                    onMouseEnter={() => setHoveredLegendType(type)}
                    onMouseLeave={() => setHoveredLegendType(null)}
                    disabled={!onSelectLegendType}
                    style={{
                      borderColor: active ? meta.color : `${meta.color}55`,
                      backgroundColor: active ? `${meta.color}26` : `${meta.color}12`,
                    }}
                    className={clsx(
                      'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border transition-colors whitespace-nowrap',
                      onSelectLegendType ? 'cursor-pointer' : 'cursor-default',
                      active ? 'font-semibold text-zinc-950 dark:text-white' : 'text-zinc-700 dark:text-zinc-200'
                    )}
                    title={`Filter or hover to highlight ${meta.label} nodes (${info.count})`}
                  >
                    <span
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{ backgroundColor: meta.color }}
                    />
                    <Icon size={11} className={meta.textClass} />
                    <span>{meta.label}</span>
                    <span className="font-mono tabular-nums text-[10px] opacity-80">{info.count}</span>
                  </button>
                );
              })}
            </div>

            <div className="font-mono tabular-nums text-zinc-500 whitespace-nowrap">
              {displayedEntities.length}/{legendSourceEntities.length} nodes · {displayedEdges.length} edges
              {clusteredGraph.isClustered && (
                <span className="text-cyan-600 dark:text-cyan-400">
                  {' '}
                  · {clusteredGraph.collapsedCount} cluster{clusteredGraph.collapsedCount === 1 ? '' : 's'}
                </span>
              )}
            </div>
          </div>

          {/* Row 2: Threat Levels (Dynamic Color-Coded Severity Badges) */}
          <div
            data-testid="force-graph-legend-threats"
            className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-100 dark:border-zinc-800/80"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-zinc-500 mr-1 inline-flex items-center gap-1 whitespace-nowrap">
                <ShieldAlert size={11} className="text-amber-500" />
                Threat Levels:
              </span>
              {threatLevelSummary.map(({ level, count, meta }) => {
                const active = activeThreatLevel === level;
                const isEmpty = count === 0;
                return (
                  <button
                    key={level}
                    type="button"
                    data-testid={`legend-threat-badge-${level.toLowerCase()}`}
                    disabled={isEmpty && !active}
                    onClick={() => setActiveThreatLevel(active ? 'all' : level)}
                    onMouseEnter={() => !isEmpty && setHoveredThreatLevel(level)}
                    onMouseLeave={() => setHoveredThreatLevel(null)}
                    className={clsx(
                      'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border font-medium transition-colors whitespace-nowrap',
                      active
                        ? meta.activeClass
                        : isEmpty
                        ? 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200/70 dark:border-zinc-800/70 text-zinc-400 dark:text-zinc-600 opacity-60 cursor-not-allowed'
                        : clsx(meta.badgeClass, 'cursor-pointer hover:brightness-95 dark:hover:brightness-110')
                    )}
                    title={
                      isEmpty
                        ? `No ${level} threat nodes in current graph`
                        : `Click to filter or hover to highlight ${level} threat nodes (${count})`
                    }
                  >
                    <span
                      className={clsx(
                        'w-2 h-2 rounded-full shrink-0',
                        meta.hasHalo && 'ring-2 ring-offset-1 ring-offset-transparent'
                      )}
                      style={{
                        backgroundColor: active ? '#ffffff' : meta.color,
                        boxShadow:
                          meta.hasHalo && !active ? `0 0 0 1.5px ${meta.color}55` : undefined,
                      }}
                    />
                    <span>{level}</span>
                    <span className="font-mono tabular-nums text-[10px] opacity-85">{count}</span>
                  </button>
                );
              })}
            </div>

            {(activeThreatLevel !== 'all' || activeLegendType !== 'all') && (
              <button
                type="button"
                data-testid="force-graph-legend-reset"
                onClick={() => {
                  setActiveThreatLevel('all');
                  onSelectLegendType?.('all');
                }}
                className="text-[11px] font-medium text-cyan-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap"
              >
                <X size={11} /> Clear Filters
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
