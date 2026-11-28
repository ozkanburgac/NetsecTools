import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Layers,
  Maximize2,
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

interface SimNode extends OsintGraphEntity, d3.SimulationNodeDatum {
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
  const [showLegend, setShowLegend] = useState(true);
  const [repulsionStrength, setRepulsionStrength] = useState(-360);
  const [linkDistance, setLinkDistance] = useState(135);
  const [pinnedCount, setPinnedCount] = useState(0);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredLegendType, setHoveredLegendType] = useState<GraphEntityType | null>(null);
  const [hoveredThreatLevel, setHoveredThreatLevel] = useState<ThreatLevelKey | null>(null);
  const [activeThreatLevel, setActiveThreatLevel] = useState<ThreatLevelKey | 'all'>('all');
  const [tooltip, setTooltip] = useState<HoverTooltipState | null>(null);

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

  const degreeMap = useMemo(() => {
    const deg = new Map<string, number>();
    displayedEntities.forEach((e) => deg.set(e.id, 0));
    displayedEdges.forEach((ed) => {
      deg.set(ed.source, (deg.get(ed.source) || 0) + 1);
      deg.set(ed.target, (deg.get(ed.target) || 0) + 1);
    });
    return deg;
  }, [displayedEntities, displayedEdges]);

  const neighborMap = useMemo(() => {
    const map = new Map<string, Set<string>>();
    displayedEntities.forEach((e) => map.set(e.id, new Set([e.id])));
    displayedEdges.forEach((ed) => {
      if (!map.has(ed.source)) map.set(ed.source, new Set([ed.source]));
      if (!map.has(ed.target)) map.set(ed.target, new Set([ed.target]));
      map.get(ed.source)!.add(ed.target);
      map.get(ed.target)!.add(ed.source);
    });
    return map;
  }, [displayedEntities, displayedEdges]);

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

    if (displayedEntities.length === 0) {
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
    const nodes: SimNode[] = displayedEntities.map((ent, idx) => {
      const saved = nodePositionsRef.current.get(ent.id);
      const deg = degreeMap.get(ent.id) || 0;
      if (layoutMode === 'radial') {
        const angle = (idx / Math.max(1, displayedEntities.length)) * Math.PI * 2;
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

    // Compute parallel edge offsets so multiple associations between 2 nodes curve cleanly
    const pairCounts = new Map<string, number>();
    const pairIndices = new Map<string, number>();
    const validIds = new Set(nodes.map((n) => n.id));
    const filteredEdges = displayedEdges.filter((ed) => validIds.has(ed.source) && validIds.has(ed.target));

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
      };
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
      .attr('stroke-width', 1.6)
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
      const base = d.id === selectedEntityId ? 23 : 18;
      return Math.min(28, base + Math.min(5, d.degree * 1.1));
    };

    const nodeGroup = rootGroup.append('g').attr('class', 'osint-nodes');
    const nodeGs = nodeGroup
      .selectAll<SVGGElement, SimNode>('g')
      .data(nodes, (d) => d.id)
      .enter()
      .append('g')
      .attr('class', 'cursor-grab active:cursor-grabbing')
      .attr('data-testid', (d) => `graph-node-${d.type}`)
      .attr('data-entity-id', (d) => d.id)
      .on('click', (event, d) => {
        event.stopPropagation();
        onSelectRef.current(d.id);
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

    // Outer threat-level halo ring for Medium / High / Critical entities
    nodeGs
      .filter((d) => THREAT_LEVEL_META[normalizeRiskLevel(d.riskLevel)].hasHalo)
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
        return `${meta.color}24`;
      })
      .attr('stroke', (d) => {
        if (d.id === selectedEntityId) return '#06b6d4';
        const meta = ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source;
        return meta.color;
      })
      .attr('stroke-width', (d) => (d.id === selectedEntityId ? 3 : 1.9));

    // Short entity type tag inside circle
    nodeGs
      .append('text')
      .text((d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).shortTag)
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('font-size', 9.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (d) => (ENTITY_TYPE_META[d.type] || ENTITY_TYPE_META.custom_source).color)
      .attr('pointer-events', 'none');

    // Bottom-right threat-level color-coded indicator dot synced 1:1 with the Threat Legend
    nodeGs
      .append('circle')
      .attr('class', 'node-threat-dot')
      .attr('cx', (d) => nodeRadius(d) * 0.72)
      .attr('cy', (d) => nodeRadius(d) * 0.72)
      .attr('r', 4.2)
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

    // Entity value label below node
    nodeGs
      .append('text')
      .text((d) => (d.label.length > 26 ? `${d.label.slice(0, 24)}…` : d.label))
      .attr('text-anchor', 'middle')
      .attr('dy', (d) => nodeRadius(d) + 14)
      .attr('font-size', 11)
      .attr('font-weight', (d) => (d.id === selectedEntityId ? 700 : 500))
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
      .force('collision', d3.forceCollide<SimNode>().radius((d) => nodeRadius(d) + 26));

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
    });

    // Save arrow marker IDs on svg dataset for hover/selection highlighting effect
    svgEl.dataset.arrowDefault = arrowDefaultId;
    svgEl.dataset.arrowActive = arrowActiveId;

    return () => {
      simulation.stop();
    };
  }, [displayedEntities, displayedEdges, layoutMode, degreeMap, selectedEntityId]);

  // Fast 1-hop neighborhood + legend hover highlight & edge-label visibility effect (without restarting d3 simulation!)
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const svg = d3.select(svgEl);
    const hasLegendHover = hoveredLegendType !== null || hoveredThreatLevel !== null;
    const focusId = hasLegendHover
      ? null
      : hoveredNodeId || (displayedEntities.length > 1 ? selectedEntityId : null);
    const neighbors = focusId ? neighborMap.get(focusId) || new Set<string>([focusId]) : null;
    const arrowDefault = svgEl.dataset.arrowDefault || '';
    const arrowActive = svgEl.dataset.arrowActive || '';

    const matchesLegendHover = (d: SimNode) => {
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
        if (!focusId) return 1.6;
        const sId = typeof d.source === 'string' ? d.source : d.source.id;
        const tId = typeof d.target === 'string' ? d.target : d.target.id;
        return sId === focusId || tId === focusId ? 2.4 : 1.2;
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
    displayedEntities.length,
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

        {/* Live Node Hover Tooltip */}
        {tooltip && (
          <div
            data-testid="force-graph-tooltip"
            style={{
              transform: `translate(${Math.min(tooltip.x + 14, (containerRef.current?.clientWidth || 600) - 250)}px, ${Math.max(12, tooltip.y - 12)}px)`,
            }}
            className="pointer-events-none absolute top-0 left-0 z-20 w-60 bg-white/95 dark:bg-zinc-900/95 border border-zinc-200 dark:border-zinc-700 rounded-xl p-3 shadow-lg space-y-1.5 text-xs"
          >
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
