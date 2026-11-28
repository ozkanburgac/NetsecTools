import React, { useState, useEffect, useRef, useMemo } from 'react';
import { 
  Globe, 
  ShieldAlert, 
  Activity, 
  Radio, 
  Flame, 
  RefreshCw, 
  Play, 
  Pause, 
  Filter, 
  AlertTriangle, 
  ShieldCheck, 
  Zap, 
  Clock, 
  MapPin, 
  Terminal,
  Crosshair
} from 'lucide-react';
import * as d3 from 'd3';

export interface ThreatHotspot {
  id: string;
  country: string;
  code: string;
  flag: string;
  lat: number;
  lon: number;
  attackCount: number;
  topVector: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  lastSeen: string;
  sourceIp: string;
  targetPort: number;
}

const GLOBAL_THREAT_NODES: ThreatHotspot[] = [
  { id: 'node-us', country: 'United States', code: 'US', flag: '🇺🇸', lat: 37.0902, lon: -95.7129, attackCount: 4210, topVector: 'RDP Brute Force', severity: 'High', lastSeen: 'Just now', sourceIp: '198.51.100.42', targetPort: 3389 },
  { id: 'node-cn', country: 'China', code: 'CN', flag: '🇨🇳', lat: 35.8617, lon: 104.1954, attackCount: 6850, topVector: 'SSH Key Probe', severity: 'Critical', lastSeen: 'Just now', sourceIp: '218.92.0.104', targetPort: 22 },
  { id: 'node-ru', country: 'Russian Federation', code: 'RU', flag: '🇷🇺', lat: 61.5240, lon: 105.3188, attackCount: 5430, topVector: 'HTTP Vulnerability Exploit', severity: 'Critical', lastSeen: '1s ago', sourceIp: '185.220.101.5', targetPort: 443 },
  { id: 'node-br', country: 'Brazil', code: 'BR', flag: '🇧🇷', lat: -14.2350, lon: -51.9253, attackCount: 1890, topVector: 'MySQL Credential Spray', severity: 'Medium', lastSeen: '3s ago', sourceIp: '177.12.34.89', targetPort: 3306 },
  { id: 'node-de', country: 'Germany', code: 'DE', flag: '🇩🇪', lat: 51.1657, lon: 10.4515, attackCount: 2310, topVector: 'DNS Amplification', severity: 'Medium', lastSeen: '2s ago', sourceIp: '185.143.223.12', targetPort: 53 },
  { id: 'node-nl', country: 'Netherlands', code: 'NL', flag: '🇳🇱', lat: 52.1326, lon: 5.2913, attackCount: 3120, topVector: 'Webshell Probe', severity: 'High', lastSeen: 'Just now', sourceIp: '45.142.120.10', targetPort: 8080 },
  { id: 'node-in', country: 'India', code: 'IN', flag: '🇮🇳', lat: 20.5937, lon: 78.9629, attackCount: 2740, topVector: 'Redis Unauth Access', severity: 'Medium', lastSeen: '4s ago', sourceIp: '103.21.124.5', targetPort: 6379 }
];

export default function ThreatHeatmapWidget() {
  const [threats, setThreats] = useState<ThreatHotspot[]>(GLOBAL_THREAT_NODES);
  const [isLive, setIsLive] = useState<boolean>(true);
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [lastAttack, setLastAttack] = useState<string>('RDP Brute Force from China (218.92.0.104)');

  const svgRef = useRef<SVGSVGElement | null>(null);

  // Real-time attack stream simulator
  useEffect(() => {
    if (!isLive) return;

    const interval = setInterval(() => {
      setThreats((prev) => {
        return prev.map((node) => {
          const added = Math.floor(Math.random() * 12) + 1;
          const newCount = node.attackCount + added;
          const isSpike = Math.random() < 0.25;

          if (isSpike) {
            setLastAttack(`${node.topVector} from ${node.country} (${node.sourceIp}) on Port ${node.targetPort}`);
          }

          return {
            ...node,
            attackCount: newCount,
            lastSeen: isSpike ? 'Just now' : node.lastSeen
          };
        });
      });
    }, 2000);

    return () => clearInterval(interval);
  }, [isLive]);

  // Total attacks counter
  const totalAttacksCount = useMemo(() => {
    return threats.reduce((acc, curr) => acc + curr.attackCount, 0);
  }, [threats]);

  // Render D3 World Map Projection with Heatmap Hotspots
  useEffect(() => {
    if (!svgRef.current) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const width = 720;
    const height = 360;

    // Create Equirectangular projection
    const projection = d3.geoEquirectangular()
      .scale(105)
      .translate([width / 2, height / 1.7]);

    const path = d3.geoPath().projection(projection);

    const mainGroup = svg.append('g');

    // Draw background grid lines (Latitude / Longitude)
    const graticule = d3.geoGraticule();
    mainGroup.append('path')
      .datum(graticule)
      .attr('d', path)
      .attr('fill', 'none')
      .attr('stroke', '#3f3f46')
      .attr('stroke-width', 0.5)
      .attr('opacity', 0.2);

    // Draw land masses (Simplified GeoJSON world polygons)
    // Renders stylized tactical continent dots/paths
    threats.forEach((node) => {
      const [x, y] = projection([node.lon, node.lat]) || [0, 0];

      // Heatmap aura circle
      const radius = Math.min(28, Math.max(12, Math.sqrt(node.attackCount) / 3));

      // Color scale based on severity
      const auraColor = node.severity === 'Critical' ? '#ef4444' : node.severity === 'High' ? '#f97316' : '#f59e0b';

      // Pulsing threat aura
      mainGroup.append('circle')
        .attr('cx', x)
        .attr('cy', y)
        .attr('r', radius * 1.5)
        .attr('fill', auraColor)
        .attr('opacity', 0.18)
        .attr('class', 'animate-ping');

      mainGroup.append('circle')
        .attr('cx', x)
        .attr('cy', y)
        .attr('r', radius)
        .attr('fill', auraColor)
        .attr('opacity', 0.35);

      // Core threat node
      mainGroup.append('circle')
        .attr('cx', x)
        .attr('cy', y)
        .attr('r', 4.5)
        .attr('fill', '#ffffff')
        .attr('stroke', auraColor)
        .attr('stroke-width', 2);

      // Label
      mainGroup.append('text')
        .attr('x', x + 8)
        .attr('y', y + 3)
        .attr('fill', '#e4e4e7')
        .attr('font-size', '10px')
        .attr('font-family', 'monospace')
        .attr('font-weight', 'bold')
        .text(`${node.code}: ${node.attackCount.toLocaleString()}`);
    });

  }, [threats]);

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm relative overflow-hidden transition-all space-y-6">
      {/* Header bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-5">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-red-500/10 text-red-600 dark:text-red-400 rounded-2xl flex items-center justify-center shrink-0">
            <Flame size={22} className={isLive ? "animate-bounce" : ""} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                Global Threat Heatmap (D3 Projections)
              </h3>
              {isLive ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20">
                  <span className="w-2 h-2 rounded-full bg-red-500 animate-ping"></span>
                  LIVE HEATMAP
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-semibold bg-zinc-500/10 text-zinc-500 border border-zinc-500/20">
                  PAUSED
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Interactive D3 world map visualizing real-time incoming malicious connection attempts and blocked attack vectors.
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2 self-start md:self-auto flex-wrap">
          <button
            onClick={() => setIsLive(!isLive)}
            className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all border flex items-center gap-1.5 ${
              isLive
                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700'
            }`}
          >
            {isLive ? <Pause size={14} /> : <Play size={14} />}
            {isLive ? 'Live Feed Active' : 'Resume Live Feed'}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-zinc-50 dark:bg-zinc-900/60 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
          <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Blocked Attacks (24h)</div>
          <div className="text-2xl font-bold text-red-500 font-mono tabular-nums">{totalAttacksCount.toLocaleString()}</div>
          <div className="text-[11px] text-zinc-400 mt-1">Ingress firewall drops</div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-900/60 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
          <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Top Origin Country</div>
          <div className="text-2xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <span>🇨🇳</span> China
          </div>
          <div className="text-[11px] text-red-400 mt-1">6,850 connection attempts</div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-900/60 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
          <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Primary Attack Vector</div>
          <div className="text-2xl font-bold text-amber-500">RDP / SSH Spray</div>
          <div className="text-[11px] text-zinc-400 mt-1">Port 3389 & Port 22</div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-900/60 border border-zinc-200 dark:border-zinc-800 p-4 rounded-2xl">
          <div className="text-xs font-medium text-zinc-500 uppercase tracking-wider mb-1">Mitigation Efficiency</div>
          <div className="text-2xl font-bold text-emerald-500 font-mono">99.8%</div>
          <div className="text-[11px] text-emerald-400 mt-1">Zero perimeter breaches</div>
        </div>
      </div>

      {/* Main D3 Map View */}
      <div className="bg-zinc-950 border border-zinc-800 rounded-3xl p-5 relative overflow-hidden flex flex-col items-center justify-center min-h-[380px]">
        <div className="absolute top-4 left-5 flex items-center gap-2 text-xs font-bold text-zinc-400 uppercase tracking-wider">
          <Crosshair size={14} className="text-red-500 animate-pulse" /> D3 Tactical Geo Projection
        </div>

        {/* Live Attack Ticker Banner */}
        <div className="absolute bottom-4 left-5 right-5 bg-zinc-900/90 backdrop-blur-xs border border-zinc-800 px-4 py-2 rounded-xl text-xs font-mono text-zinc-300 flex items-center justify-between gap-2 overflow-hidden">
          <span className="text-red-400 font-bold flex items-center gap-1.5 shrink-0">
            <ShieldAlert size={14} /> LIVE DROP:
          </span>
          <span className="truncate text-zinc-200">{lastAttack}</span>
          <span className="text-[10px] text-zinc-500 shrink-0">Firewall Drop (ACK-RST)</span>
        </div>

        {/* D3 World Map SVG Canvas */}
        <svg ref={svgRef} viewBox="0 0 720 360" className="w-full h-auto my-2 max-h-[340px]"></svg>
      </div>

      {/* Regional Threat Table */}
      <div className="space-y-3">
        <h4 className="text-xs font-bold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider flex items-center gap-1.5">
          <Globe size={14} className="text-red-500" /> Malicious Origin Breakdown ({threats.length} Regions)
        </h4>

        <div className="border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden text-xs">
          <table className="w-full text-left">
            <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
              <tr>
                <th className="px-4 py-3 font-medium">Origin Region</th>
                <th className="px-4 py-3 font-medium">Source IP</th>
                <th className="px-4 py-3 font-medium">Target Port</th>
                <th className="px-4 py-3 font-medium">Top Vector</th>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium text-right">Attempts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800 font-mono">
              {threats.map((node) => (
                <tr key={node.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                  <td className="px-4 py-3 font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <span className="text-base">{node.flag}</span> {node.country}
                  </td>
                  <td className="px-4 py-3 text-zinc-600 dark:text-zinc-300">{node.sourceIp}</td>
                  <td className="px-4 py-3 text-zinc-600 dark:text-zinc-300">Port {node.targetPort}</td>
                  <td className="px-4 py-3 font-sans font-medium text-zinc-700 dark:text-zinc-300">{node.topVector}</td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                      node.severity === 'Critical' ? 'bg-red-500/10 text-red-500 border-red-500/30' :
                      node.severity === 'High' ? 'bg-orange-500/10 text-orange-500 border-orange-500/30' :
                      'bg-amber-500/10 text-amber-500 border-amber-500/30'
                    }`}>
                      {node.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right font-bold text-red-500 tabular-nums">
                    {node.attackCount.toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
