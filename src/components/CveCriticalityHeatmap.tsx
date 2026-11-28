import React, { useEffect, useRef, useState, useMemo } from 'react';
import * as d3 from 'd3';
import { 
  Flame, 
  ZoomIn, 
  ZoomOut, 
  RotateCcw, 
  ExternalLink, 
  Calendar, 
  Activity, 
  Info, 
  Maximize2, 
  Eye, 
  Layers, 
  Filter
} from 'lucide-react';
import { clsx } from 'clsx';

export interface CveData {
  id: string;
  description: string;
  severity: string;
  score: number | string;
  vectorString?: string;
  published: string;
  references?: Array<{ url: string; source?: string }>;
  configurations?: string[];
}

interface CveCriticalityHeatmapProps {
  cves: CveData[];
  selectedCveId?: string | null;
  onSelectCve?: (cveId: string) => void;
  keyword?: string;
}

interface CveBubbleNode extends d3.SimulationNodeDatum {
  id: string;
  cve: CveData;
  score: number;
  date: Date;
  timestamp: number;
  year: number;
  month: number;
  temporalKey: string;
  temporalFrequency: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  radius: number;
  initialX: number;
  initialY: number;
}

interface HeatCell {
  x0: number;
  x1: number;
  y0: number;
  y1: number;
  count: number;
  avgScore: number;
  maxScore: number;
  timeLabel: string;
  severityBand: string;
}

export default function CveCriticalityHeatmap({
  cves,
  selectedCveId,
  onSelectCve,
  keyword = 'vulnerabilities'
}: CveCriticalityHeatmapProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  // View state
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [radiusMetric, setRadiusMetric] = useState<'frequency' | 'score' | 'uniform'>('frequency');
  const [showHeatGrid, setShowHeatGrid] = useState<boolean>(true);
  const [showFrequencyWave, setShowFrequencyWave] = useState<boolean>(true);
  const [hoveredNode, setHoveredNode] = useState<CveBubbleNode | null>(null);
  const [tooltipPos, setTooltipPos] = useState<{ x: number; y: number } | null>(null);
  const [dimensions, setDimensions] = useState<{ width: number; height: number }>({ width: 900, height: 480 });

  // Handle container resize
  useEffect(() => {
    if (!containerRef.current) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const { width } = entry.contentRect;
        if (width > 0) {
          const clampedWidth = Math.max(500, Math.min(width, 1400));
          const calculatedHeight = Math.max(400, Math.min(Math.round(clampedWidth * 0.48), 540));
          setDimensions({ width: clampedWidth, height: calculatedHeight });
        }
      }
    });

    observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, []);

  // Compute processed nodes and temporal frequency metrics
  const { nodes, stats, timeExtent, temporalBuckets, heatGridCells } = useMemo(() => {
    if (!cves || cves.length === 0) {
      return { 
        nodes: [], 
        stats: { total: 0, avgScore: 0, criticalCount: 0, highCount: 0, medCount: 0, lowCount: 0, peakMonth: 'N/A' },
        timeExtent: [new Date(), new Date()] as [Date, Date],
        temporalBuckets: new Map<string, number>(),
        heatGridCells: [] as HeatCell[]
      };
    }

    // Temporal frequency counting by Year-Month
    const tempBuckets = new Map<string, number>();
    const monthCounts = new Map<string, number>();

    const parsedItems = cves.map((cve) => {
      let date = new Date(cve.published);
      if (isNaN(date.getTime())) {
        // Fallback: deduce from CVE year e.g. CVE-2023-XXXX
        const yearMatch = cve.id.match(/CVE-(\d{4})-/i);
        if (yearMatch) {
          date = new Date(`${yearMatch[1]}-06-15T00:00:00Z`);
        } else {
          date = new Date();
        }
      }

      let numScore = typeof cve.score === 'number' ? cve.score : parseFloat(String(cve.score));
      if (isNaN(numScore)) {
        const sev = (cve.severity || '').toUpperCase();
        if (sev === 'CRITICAL') numScore = 9.5;
        else if (sev === 'HIGH') numScore = 8.0;
        else if (sev === 'MEDIUM') numScore = 5.5;
        else if (sev === 'LOW') numScore = 2.5;
        else numScore = 0;
      }
      numScore = Math.min(10, Math.max(0, numScore));

      const year = date.getFullYear();
      const month = date.getMonth();
      const temporalKey = `${year}-${String(month + 1).padStart(2, '0')}`;
      const monthLabel = date.toLocaleString('default', { month: 'short', year: 'numeric' });

      tempBuckets.set(temporalKey, (tempBuckets.get(temporalKey) || 0) + 1);
      monthCounts.set(monthLabel, (monthCounts.get(monthLabel) || 0) + 1);

      let severityNormalized: CveBubbleNode['severity'] = 'UNKNOWN';
      const sev = (cve.severity || '').toUpperCase();
      if (sev.includes('CRIT') || numScore >= 9.0) severityNormalized = 'CRITICAL';
      else if (sev.includes('HIGH') || numScore >= 7.0) severityNormalized = 'HIGH';
      else if (sev.includes('MED') || numScore >= 4.0) severityNormalized = 'MEDIUM';
      else if (sev.includes('LOW') || numScore > 0) severityNormalized = 'LOW';

      return {
        cve,
        id: cve.id,
        score: numScore,
        date,
        timestamp: date.getTime(),
        year,
        month,
        temporalKey,
        severity: severityNormalized
      };
    });

    // Time extent
    let minTime = d3.min(parsedItems, (d) => d.timestamp) || Date.now();
    let maxTime = d3.max(parsedItems, (d) => d.timestamp) || Date.now();

    // If all dates are in the same month/week, pad bounds
    if (maxTime - minTime < 1000 * 60 * 60 * 24 * 30) {
      minTime -= 1000 * 60 * 60 * 24 * 45;
      maxTime += 1000 * 60 * 60 * 24 * 45;
    }

    const tExtent: [Date, Date] = [new Date(minTime), new Date(maxTime)];

    // Max temporal frequency
    const maxFreq = Math.max(1, ...Array.from(tempBuckets.values()));

    // Radius scale based on metric
    const radiusScale = d3.scaleSqrt().domain([1, maxFreq]).range([9, 22]);
    const scoreRadiusScale = d3.scaleLinear().domain([0, 10]).range([8, 22]);

    const finalNodes: CveBubbleNode[] = parsedItems.map((item) => {
      const freq = tempBuckets.get(item.temporalKey) || 1;
      let r = 12;
      if (radiusMetric === 'frequency') {
        r = radiusScale(freq);
      } else if (radiusMetric === 'score') {
        r = scoreRadiusScale(item.score);
      } else {
        r = 13;
      }

      return {
        ...item,
        temporalFrequency: freq,
        radius: r,
        initialX: 0,
        initialY: 0
      };
    });

    // Peak Month
    let peakMonth = 'N/A';
    let maxMonthCount = 0;
    monthCounts.forEach((count, monthStr) => {
      if (count > maxMonthCount) {
        maxMonthCount = count;
        peakMonth = `${monthStr} (${count})`;
      }
    });

    // Statistics
    const total = finalNodes.length;
    const avgScore = total > 0 ? (finalNodes.reduce((acc, curr) => acc + curr.score, 0) / total) : 0;
    const criticalCount = finalNodes.filter((n) => n.severity === 'CRITICAL').length;
    const highCount = finalNodes.filter((n) => n.severity === 'HIGH').length;
    const medCount = finalNodes.filter((n) => n.severity === 'MEDIUM').length;
    const lowCount = finalNodes.filter((n) => n.severity === 'LOW').length;

    return {
      nodes: finalNodes,
      stats: {
        total,
        avgScore: parseFloat(avgScore.toFixed(1)),
        criticalCount,
        highCount,
        medCount,
        lowCount,
        peakMonth
      },
      timeExtent: tExtent,
      temporalBuckets: tempBuckets,
      heatGridCells: []
    };
  }, [cves, radiusMetric]);

  // Filter nodes based on active severity filter
  const filteredNodes = useMemo(() => {
    if (severityFilter === 'ALL') return nodes;
    return nodes.filter((n) => n.severity === severityFilter);
  }, [nodes, severityFilter]);

  // Render D3 SVG visualization
  useEffect(() => {
    if (!svgRef.current || filteredNodes.length === 0) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const { width, height } = dimensions;
    const margin = { top: 32, right: 36, bottom: 50, left: 62 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    // Defs for gradients & filters
    const defs = svg.append('defs');

    // Severity Glow Filters
    const glowFilter = defs.append('filter')
      .attr('id', 'critical-glow')
      .attr('x', '-50%').attr('y', '-50%')
      .attr('width', '200%').attr('height', '200%');
    glowFilter.append('feGaussianBlur').attr('stdDeviation', '4').attr('result', 'coloredBlur');
    const feMerge = glowFilter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'coloredBlur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // Radial Gradients for Bubbles
    const createBubbleGradient = (id: string, startColor: string, endColor: string) => {
      const grad = defs.append('radialGradient')
        .attr('id', id)
        .attr('cx', '35%').attr('cy', '35%')
        .attr('r', '65%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', startColor);
      grad.append('stop').attr('offset', '100%').attr('stop-color', endColor);
    };

    createBubbleGradient('grad-critical', '#f87171', '#dc2626');
    createBubbleGradient('grad-high', '#fb923c', '#ea580c');
    createBubbleGradient('grad-medium', '#fbbf24', '#d97706');
    createBubbleGradient('grad-low', '#34d399', '#059669');
    createBubbleGradient('grad-unknown', '#a1a1aa', '#52525b');

    // Scales
    const xScale = d3.scaleTime()
      .domain(timeExtent)
      .range([0, innerWidth]);

    const yScale = d3.scaleLinear()
      .domain([0, 10.2])
      .range([innerHeight, 0]);

    // Root Group
    const rootG = svg.append('g')
      .attr('transform', `translate(${margin.left}, ${margin.top})`);

    // Severity Bands in background
    const severityBands = [
      { min: 9.0, max: 10.2, label: 'CRITICAL', color: 'rgba(239, 68, 68, 0.07)', stroke: 'rgba(239, 68, 68, 0.25)', text: '#ef4444' },
      { min: 7.0, max: 9.0, label: 'HIGH', color: 'rgba(249, 115, 22, 0.05)', stroke: 'rgba(249, 115, 22, 0.2)', text: '#f97316' },
      { min: 4.0, max: 7.0, label: 'MEDIUM', color: 'rgba(245, 158, 11, 0.04)', stroke: 'rgba(245, 158, 11, 0.18)', text: '#f59e0b' },
      { min: 0.1, max: 4.0, label: 'LOW', color: 'rgba(16, 185, 129, 0.03)', stroke: 'rgba(16, 185, 129, 0.15)', text: '#10b981' },
      { min: 0.0, max: 0.1, label: 'INFO', color: 'rgba(161, 161, 170, 0.02)', stroke: 'rgba(161, 161, 170, 0.1)', text: '#71717a' },
    ];

    const backgroundG = rootG.append('g').attr('class', 'background-bands');

    severityBands.forEach((band) => {
      const yTop = yScale(band.max);
      const yBottom = yScale(band.min);
      const bandHeight = Math.max(0, yBottom - yTop);

      backgroundG.append('rect')
        .attr('x', 0)
        .attr('y', yTop)
        .attr('width', innerWidth)
        .attr('height', bandHeight)
        .attr('fill', band.color);

      // Boundary Line
      backgroundG.append('line')
        .attr('x1', 0)
        .attr('x2', innerWidth)
        .attr('y1', yTop)
        .attr('y2', yTop)
        .attr('stroke', band.stroke)
        .attr('stroke-dasharray', '3,3')
        .attr('stroke-width', 1);

      // Severity Band Watermark Label
      backgroundG.append('text')
        .attr('x', innerWidth - 8)
        .attr('y', yTop + 14)
        .attr('text-anchor', 'end')
        .attr('fill', band.text)
        .attr('font-size', '10px')
        .attr('font-weight', '600')
        .attr('letter-spacing', '0.05em')
        .attr('opacity', 0.65)
        .text(`${band.label} (${band.min.toFixed(1)}${band.max <= 10 ? `-${band.max.toFixed(1)}` : '+'})`);
    });

    // Criticality Heatmap Matrix (Background 2D Density Grid)
    if (showHeatGrid) {
      const heatG = rootG.append('g').attr('class', 'heat-grid');
      const timeSteps = 12; // 12 temporal bins
      const scoreTiers = [
        { label: 'Crit', min: 9.0, max: 10.2, baseColor: [239, 68, 68] },
        { label: 'High', min: 7.0, max: 9.0, baseColor: [249, 115, 22] },
        { label: 'Med', min: 4.0, max: 7.0, baseColor: [245, 158, 11] },
        { label: 'Low', min: 0.0, max: 4.0, baseColor: [16, 185, 129] }
      ];

      const minT = timeExtent[0].getTime();
      const maxT = timeExtent[1].getTime();
      const timeInterval = (maxT - minT) / timeSteps;

      // Populate density matrix
      let maxCellDensity = 1;
      const cells: Array<{
        x: number;
        y: number;
        w: number;
        h: number;
        count: number;
        rgb: number[];
      }> = [];

      for (let t = 0; t < timeSteps; t++) {
        const binStart = minT + t * timeInterval;
        const binEnd = binStart + timeInterval;
        const xPos = xScale(new Date(binStart));
        const cellW = (xScale(new Date(binEnd)) - xPos);

        for (const tier of scoreTiers) {
          const yTop = yScale(tier.max);
          const yBottom = yScale(tier.min);
          const cellH = yBottom - yTop;

          // Count matching nodes
          const cellCount = filteredNodes.filter((node) => 
            node.timestamp >= binStart && node.timestamp < binEnd && 
            node.score >= tier.min && node.score < tier.max
          ).length;

          if (cellCount > maxCellDensity) maxCellDensity = cellCount;

          if (cellCount > 0) {
            cells.push({
              x: xPos,
              y: yTop,
              w: Math.max(1, cellW),
              h: Math.max(1, cellH),
              count: cellCount,
              rgb: tier.baseColor
            });
          }
        }
      }

      // Draw glowing heat cells
      cells.forEach((cell) => {
        const intensity = Math.min(1, Math.max(0.15, cell.count / maxCellDensity));
        const alpha = (intensity * 0.28).toFixed(3);

        heatG.append('rect')
          .attr('x', cell.x + 2)
          .attr('y', cell.y + 2)
          .attr('width', Math.max(2, cell.w - 4))
          .attr('height', Math.max(2, cell.h - 4))
          .attr('rx', 6)
          .attr('fill', `rgba(${cell.rgb[0]}, ${cell.rgb[1]}, ${cell.rgb[2]}, ${alpha})`)
          .attr('stroke', `rgba(${cell.rgb[0]}, ${cell.rgb[1]}, ${cell.rgb[2]}, ${(intensity * 0.45).toFixed(3)})`)
          .attr('stroke-width', 1);
      });
    }

    // Temporal Frequency Density Curve (Area Wave at Bottom)
    if (showFrequencyWave) {
      const waveG = rootG.append('g').attr('class', 'frequency-wave').attr('opacity', 0.45);
      
      // Calculate binned density curve along X
      const binCount = 24;
      const minT = timeExtent[0].getTime();
      const maxT = timeExtent[1].getTime();
      const step = (maxT - minT) / binCount;
      const curveData: Array<{ date: Date; count: number }> = [];

      for (let i = 0; i <= binCount; i++) {
        const curT = minT + i * step;
        const count = filteredNodes.filter(n => Math.abs(n.timestamp - curT) < step * 1.2).length;
        curveData.push({ date: new Date(curT), count });
      }

      const maxCurveCount = Math.max(1, d3.max(curveData, d => d.count) || 1);
      const waveHeightScale = d3.scaleLinear()
        .domain([0, maxCurveCount])
        .range([0, innerHeight * 0.28]);

      const areaGen = d3.area<{ date: Date; count: number }>()
        .curve(d3.curveBasis)
        .x(d => xScale(d.date))
        .y0(innerHeight)
        .y1(d => innerHeight - waveHeightScale(d.count));

      // Wave Gradient
      const waveGrad = defs.append('linearGradient')
        .attr('id', 'wave-grad')
        .attr('x1', '0%').attr('y1', '0%')
        .attr('x2', '0%').attr('y2', '100%');
      waveGrad.append('stop').attr('offset', '0%').attr('stop-color', '#10b981').attr('stop-opacity', 0.5);
      waveGrad.append('stop').attr('offset', '100%').attr('stop-color', '#10b981').attr('stop-opacity', 0.0);

      waveG.append('path')
        .datum(curveData)
        .attr('fill', 'url(#wave-grad)')
        .attr('d', areaGen);

      const lineGen = d3.line<{ date: Date; count: number }>()
        .curve(d3.curveBasis)
        .x(d => xScale(d.date))
        .y(d => innerHeight - waveHeightScale(d.count));

      waveG.append('path')
        .datum(curveData)
        .attr('fill', 'none')
        .attr('stroke', '#10b981')
        .attr('stroke-width', 1.5)
        .attr('stroke-dasharray', '2,2')
        .attr('d', lineGen);
    }

    // Interactive Bubble Content Layer
    const bubblesG = rootG.append('g').attr('class', 'bubbles-layer');

    // Run Force Simulation to prevent collision of bubbles with identical/close scores
    const simulationNodes = filteredNodes.map((d) => ({
      ...d,
      x: xScale(d.date),
      y: yScale(d.score),
      targetX: xScale(d.date),
      targetY: yScale(d.score),
    }));

    // Run force simulation synchronously for pristine render stability
    const simulation = d3.forceSimulation(simulationNodes)
      .force('x', d3.forceX<any>(d => d.targetX).strength(0.85))
      .force('y', d3.forceY<any>(d => d.targetY).strength(0.85))
      .force('collide', d3.forceCollide<any>(d => d.radius + 3).strength(0.95))
      .stop();

    for (let i = 0; i < 120; i++) simulation.tick();

    // Render Bubbles
    type SimulationNode = CveBubbleNode & { targetX: number; targetY: number };
    const bubbleGroups = bubblesG.selectAll<SVGGElement, SimulationNode>('.cve-bubble')
      .data(simulationNodes, (d: SimulationNode) => d.id)
      .enter()
      .append('g')
      .attr('class', 'cve-bubble cursor-pointer')
      .attr('transform', (d: SimulationNode) => {
        const clampedX = Math.max(d.radius, Math.min(innerWidth - d.radius, d.x || 0));
        const clampedY = Math.max(d.radius, Math.min(innerHeight - d.radius, d.y || 0));
        return `translate(${clampedX}, ${clampedY})`;
      });

    // Selection Ring / Pulse
    bubbleGroups.each(function(d: SimulationNode) {
      const g = d3.select(this);
      const isSelected = selectedCveId === d.id;

      if (isSelected) {
        g.append('circle')
          .attr('r', d.radius + 7)
          .attr('fill', 'none')
          .attr('stroke', '#10b981')
          .attr('stroke-width', 2.5)
          .attr('stroke-dasharray', '4,3')
          .attr('class', 'animate-pulse');

        g.append('circle')
          .attr('r', d.radius + 11)
          .attr('fill', 'none')
          .attr('stroke', '#10b981')
          .attr('stroke-width', 1)
          .attr('opacity', 0.5);
      }

      // Outer Halo for Critical severity
      if (d.severity === 'CRITICAL') {
        g.append('circle')
          .attr('r', d.radius + 3)
          .attr('fill', 'none')
          .attr('stroke', 'rgba(239, 68, 68, 0.45)')
          .attr('stroke-width', 1.5)
          .attr('filter', 'url(#critical-glow)');
      }

      // Main Bubble Circle
      const fillGradient = d.severity === 'CRITICAL' ? 'url(#grad-critical)' :
                           d.severity === 'HIGH' ? 'url(#grad-high)' :
                           d.severity === 'MEDIUM' ? 'url(#grad-medium)' :
                           d.severity === 'LOW' ? 'url(#grad-low)' : 'url(#grad-unknown)';

      const circle = g.append('circle')
        .attr('r', d.radius)
        .attr('fill', fillGradient)
        .attr('stroke', '#ffffff')
        .attr('stroke-width', 1.5)
        .attr('stroke-opacity', 0.85)
        .attr('class', 'transition-all duration-200');

      // Inner CVSS Score Label for bubbles with adequate radius
      if (d.radius >= 13) {
        g.append('text')
          .attr('text-anchor', 'middle')
          .attr('dy', '0.35em')
          .attr('fill', '#ffffff')
          .attr('font-size', d.radius >= 17 ? '11px' : '9px')
          .attr('font-weight', '700')
          .attr('pointer-events', 'none')
          .attr('font-family', 'ui-monospace, monospace')
          .text(d.score.toFixed(1));
      }

      // Hover and Click Events
      g.on('mouseenter', (event: MouseEvent) => {
        circle.transition().duration(150).attr('r', d.radius + 4).attr('stroke-width', 2.5);
        setHoveredNode(d);
        const rect = svgRef.current?.getBoundingClientRect();
        if (rect) {
          setTooltipPos({
            x: event.clientX - rect.left,
            y: event.clientY - rect.top
          });
        }
      });

      g.on('mousemove', (event: MouseEvent) => {
        const rect = svgRef.current?.getBoundingClientRect();
        if (rect) {
          setTooltipPos({
            x: event.clientX - rect.left,
            y: event.clientY - rect.top
          });
        }
      });

      g.on('mouseleave', () => {
        circle.transition().duration(150).attr('r', d.radius).attr('stroke-width', 1.5);
        setHoveredNode(null);
        setTooltipPos(null);
      });

      g.on('click', (event: MouseEvent) => {
        event.stopPropagation();
        if (onSelectCve) {
          onSelectCve(d.id);
        }
      });
    });

    // X Axis (Time Scale)
    const xAxis = d3.axisBottom(xScale)
      .ticks(Math.max(4, Math.floor(innerWidth / 120)))
      .tickFormat((d) => d3.timeFormat('%b %Y')(d as Date));

    const xAxisG = rootG.append('g')
      .attr('class', 'x-axis text-zinc-500 text-xs font-mono')
      .attr('transform', `translate(0, ${innerHeight})`)
      .call(xAxis);

    xAxisG.select('.domain').attr('stroke', 'rgba(161, 161, 170, 0.35)').attr('stroke-width', 1);
    xAxisG.selectAll('.tick line').attr('stroke', 'rgba(161, 161, 170, 0.2)').attr('y2', 6);
    xAxisG.selectAll('.tick text').attr('fill', 'currentColor').attr('dy', '1.2em');

    // X Axis Label
    xAxisG.append('text')
      .attr('x', innerWidth / 2)
      .attr('y', 36)
      .attr('text-anchor', 'middle')
      .attr('fill', 'currentColor')
      .attr('font-size', '11px')
      .attr('font-weight', '500')
      .text('Publication Timeline (Temporal Distribution)');

    // Y Axis (CVSS Score Scale)
    const yAxis = d3.axisLeft(yScale)
      .tickValues([0, 2, 4, 6, 8, 10])
      .tickFormat(d => (d as number).toFixed(1));

    const yAxisG = rootG.append('g')
      .attr('class', 'y-axis text-zinc-500 text-xs font-mono')
      .call(yAxis);

    yAxisG.select('.domain').attr('stroke', 'rgba(161, 161, 170, 0.35)').attr('stroke-width', 1);
    yAxisG.selectAll('.tick line').attr('stroke', 'rgba(161, 161, 170, 0.2)').attr('x2', -6);
    yAxisG.selectAll('.tick text').attr('fill', 'currentColor').attr('dx', '-0.5em');

    // Y Axis Title
    yAxisG.append('text')
      .attr('transform', 'rotate(-90)')
      .attr('x', -innerHeight / 2)
      .attr('y', -42)
      .attr('text-anchor', 'middle')
      .attr('fill', 'currentColor')
      .attr('font-size', '11px')
      .attr('font-weight', '500')
      .text('CVSS Base Severity Score (0.0 — 10.0)');

    // D3 Zoom & Pan Support
    const zoomBehavior = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.8, 8])
      .extent([[0, 0], [width, height]])
      .on('zoom', (event) => {
        const newX = event.transform.rescaleX(xScale);
        xAxisG.call(xAxis.scale(newX));
        
        // Reposition bubbles based on transformed scale
        bubbleGroups.attr('transform', (d: any) => {
          const updatedX = newX(d.date);
          const clampedX = Math.max(d.radius, Math.min(innerWidth - d.radius, updatedX));
          const clampedY = Math.max(d.radius, Math.min(innerHeight - d.radius, d.y || 0));
          return `translate(${clampedX}, ${clampedY})`;
        });
      });

    zoomBehaviorRef.current = zoomBehavior;
    svg.call(zoomBehavior);

  }, [filteredNodes, dimensions, timeExtent, showHeatGrid, showFrequencyWave, selectedCveId, onSelectCve]);

  // Reset zoom handler
  const handleResetZoom = () => {
    if (svgRef.current && zoomBehaviorRef.current) {
      d3.select(svgRef.current)
        .transition()
        .duration(400)
        .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
    }
  };

  const handleZoomIn = () => {
    if (svgRef.current && zoomBehaviorRef.current) {
      d3.select(svgRef.current)
        .transition()
        .duration(300)
        .call(zoomBehaviorRef.current.scaleBy, 1.35);
    }
  };

  const handleZoomOut = () => {
    if (svgRef.current && zoomBehaviorRef.current) {
      d3.select(svgRef.current)
        .transition()
        .duration(300)
        .call(zoomBehaviorRef.current.scaleBy, 0.75);
    }
  };

  // Helper for severity pill styling
  const getSeverityBadgeClass = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-500/10 text-red-500 border-red-500/20';
      case 'HIGH': return 'bg-orange-500/10 text-orange-500 border-orange-500/20';
      case 'MEDIUM': return 'bg-amber-500/10 text-amber-500 border-amber-500/20';
      case 'LOW': return 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20';
      default: return 'bg-zinc-100 dark:bg-zinc-800 text-zinc-400 border-zinc-300 dark:border-zinc-700';
    }
  };

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-6 shadow-sm">
      {/* Header and KPI Strip */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-100 dark:border-zinc-800 pb-5">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="p-1.5 rounded-lg bg-red-500/10 text-red-500 dark:bg-red-500/20">
              <Flame size={18} />
            </span>
            <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Criticality Heatmap & Temporal Frequency Bubble Chart
            </h4>
          </div>
          <p className="text-xs text-zinc-500 dark:text-zinc-400">
            D3-powered multi-dimensional mapping of CVE publication frequency across CVSS severity tiers.
          </p>
        </div>

        {/* Statistical Summary Strip */}
        <div className="flex items-center gap-4 text-xs font-mono bg-zinc-50 dark:bg-zinc-950 px-4 py-2.5 rounded-xl border border-zinc-200 dark:border-zinc-800 shrink-0">
          <div>
            <span className="text-zinc-400 block text-[10px] uppercase font-sans">Total Plotted</span>
            <span className="font-semibold text-zinc-800 dark:text-zinc-200 tabular-nums">{stats.total}</span>
          </div>
          <div className="w-px h-6 bg-zinc-200 dark:bg-zinc-800" />
          <div>
            <span className="text-zinc-400 block text-[10px] uppercase font-sans">Mean CVSS</span>
            <span className="font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums">{stats.avgScore}</span>
          </div>
          <div className="w-px h-6 bg-zinc-200 dark:bg-zinc-800" />
          <div>
            <span className="text-zinc-400 block text-[10px] uppercase font-sans">Critical / High</span>
            <span className="font-semibold text-red-500 tabular-nums">{stats.criticalCount} / {stats.highCount}</span>
          </div>
          <div className="w-px h-6 bg-zinc-200 dark:bg-zinc-800" />
          <div>
            <span className="text-zinc-400 block text-[10px] uppercase font-sans">Peak Window</span>
            <span className="font-semibold text-amber-500 tabular-nums">{stats.peakMonth}</span>
          </div>
        </div>
      </div>

      {/* Chart Control Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        {/* Severity Filter Controls */}
        <div className="flex items-center gap-1.5 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
          <span className="px-2 text-zinc-400 font-medium flex items-center gap-1">
            <Filter size={12} /> Severity:
          </span>
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => {
            const count = sev === 'ALL' ? stats.total : 
                          sev === 'CRITICAL' ? stats.criticalCount :
                          sev === 'HIGH' ? stats.highCount :
                          sev === 'MEDIUM' ? stats.medCount : stats.lowCount;

            const isActive = severityFilter === sev;
            return (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={clsx(
                  "px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap",
                  isActive
                    ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm"
                    : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
                )}
                title={`Filter by ${sev}`}
              >
                {sev} <span className="opacity-60 text-[10px] tabular-nums">({count})</span>
              </button>
            );
          })}
        </div>

        {/* View Options & Zoom Controls */}
        <div className="flex items-center gap-2">
          {/* Bubble Size Metric */}
          <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
            <button
              onClick={() => setRadiusMetric('frequency')}
              className={clsx(
                "px-2.5 py-1 rounded-lg font-medium transition-colors",
                radiusMetric === 'frequency' ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm" : "text-zinc-500 hover:text-zinc-900"
              )}
              title="Bubble radius represents temporal cluster frequency"
            >
              Frequency Size
            </button>
            <button
              onClick={() => setRadiusMetric('score')}
              className={clsx(
                "px-2.5 py-1 rounded-lg font-medium transition-colors",
                radiusMetric === 'score' ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm" : "text-zinc-500 hover:text-zinc-900"
              )}
              title="Bubble radius represents CVSS score"
            >
              Score Size
            </button>
          </div>

          {/* Layer Toggles */}
          <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
            <button
              onClick={() => setShowHeatGrid(!showHeatGrid)}
              className={clsx(
                "px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1",
                showHeatGrid ? "bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-sm" : "text-zinc-500 hover:text-zinc-900"
              )}
              title="Toggle Criticality Heat Grid Cells"
            >
              <Layers size={13} />
              Heatmap
            </button>
            <button
              onClick={() => setShowFrequencyWave(!showFrequencyWave)}
              className={clsx(
                "px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1",
                showFrequencyWave ? "bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-sm" : "text-zinc-500 hover:text-zinc-900"
              )}
              title="Toggle Temporal Frequency Area Wave"
            >
              <Activity size={13} />
              Frequency Wave
            </button>
          </div>

          {/* Zoom Buttons */}
          <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
            <button
              onClick={handleZoomIn}
              className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
              title="Zoom In"
            >
              <ZoomIn size={14} />
            </button>
            <button
              onClick={handleZoomOut}
              className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
              title="Zoom Out"
            >
              <ZoomOut size={14} />
            </button>
            <button
              onClick={handleResetZoom}
              className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
              title="Reset Zoom / Pan"
            >
              <RotateCcw size={14} />
            </button>
          </div>
        </div>
      </div>

      {/* SVG Canvas Container */}
      <div 
        ref={containerRef} 
        className="relative w-full overflow-hidden bg-zinc-50/60 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-xl select-none"
        style={{ minHeight: `${dimensions.height}px` }}
      >
        <svg
          ref={svgRef}
          width={dimensions.width}
          height={dimensions.height}
          viewBox={`0 0 ${dimensions.width} ${dimensions.height}`}
          className="w-full h-full block"
        />

        {/* Floating Interactive Tooltip */}
        {hoveredNode && tooltipPos && (
          <div 
            className="pointer-events-none absolute z-30 w-80 bg-white/95 dark:bg-zinc-900/95 backdrop-blur-md border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 shadow-xl text-xs space-y-2.5 transition-opacity duration-150"
            style={{
              left: `${Math.min(dimensions.width - 330, Math.max(16, tooltipPos.x + 16))}px`,
              top: `${Math.min(dimensions.height - 180, Math.max(16, tooltipPos.y - 70))}px`,
            }}
          >
            <div className="flex items-center justify-between gap-2 border-b border-zinc-100 dark:border-zinc-800 pb-2">
              <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100 text-sm">
                {hoveredNode.id}
              </span>
              <span className={clsx("px-2 py-0.5 rounded-full text-[10px] font-semibold border", getSeverityBadgeClass(hoveredNode.severity))}>
                {hoveredNode.severity} {hoveredNode.score.toFixed(1)}
              </span>
            </div>

            <div className="flex items-center justify-between text-zinc-500 text-[11px]">
              <span className="flex items-center gap-1">
                <Calendar size={12} />
                {hoveredNode.date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}
              </span>
              <span className="font-mono text-emerald-600 dark:text-emerald-400">
                {hoveredNode.temporalFrequency} cluster disclosure{hoveredNode.temporalFrequency > 1 ? 's' : ''}
              </span>
            </div>

            <p className="text-zinc-600 dark:text-zinc-400 line-clamp-3 leading-relaxed">
              {hoveredNode.cve.description}
            </p>

            {hoveredNode.cve.configurations && hoveredNode.cve.configurations.length > 0 && (
              <div className="text-[10px] text-zinc-400">
                <span>{hoveredNode.cve.configurations.length} affected CPE environment(s)</span>
              </div>
            )}

            <div className="pt-1 text-[10px] text-emerald-600 dark:text-emerald-400 font-medium flex items-center justify-between border-t border-zinc-100 dark:border-zinc-800/60">
              <span>Click bubble to inspect details</span>
              <span>CVSS v3.1</span>
            </div>
          </div>
        )}
      </div>

      {/* Selected CVE Quick Banner */}
      {selectedCveId && (
        <div className="bg-emerald-500/10 border border-emerald-500/20 rounded-xl p-3.5 flex items-center justify-between text-xs">
          <div className="flex items-center gap-3">
            <span className="p-1.5 rounded-lg bg-emerald-500/20 text-emerald-600 dark:text-emerald-400">
              <Info size={15} />
            </span>
            <div>
              <span className="text-zinc-500 mr-2">Selected in Heatmap:</span>
              <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">{selectedCveId}</span>
            </div>
          </div>
          <button
            onClick={() => onSelectCve && onSelectCve(selectedCveId)}
            className="text-emerald-600 dark:text-emerald-400 font-medium hover:underline flex items-center gap-1"
          >
            <span>Jump to details below</span>
            <Maximize2 size={13} />
          </button>
        </div>
      )}

      {/* Legend & Guide Strip */}
      <div className="flex flex-wrap items-center justify-between gap-4 text-xs text-zinc-500 pt-2 border-t border-zinc-100 dark:border-zinc-800">
        <div className="flex items-center gap-4">
          <span className="font-medium text-zinc-600 dark:text-zinc-400">Severity Tiers:</span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Critical (9.0-10.0)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-500" /> High (7.0-8.9)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Medium (4.0-6.9)
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Low (0.1-3.9)
          </span>
        </div>

        <div className="flex items-center gap-2 text-zinc-400">
          <span>Bubble size = {radiusMetric === 'frequency' ? 'Cluster frequency density' : 'CVSS score'}</span>
          <span>·</span>
          <span>Scroll to zoom, drag to pan</span>
        </div>
      </div>
    </div>
  );
}
