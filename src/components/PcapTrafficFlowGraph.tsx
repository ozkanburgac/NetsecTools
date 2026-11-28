import React, { useEffect, useRef, useState, useMemo } from 'react';
import * as d3 from 'd3';
import { 
  Search, 
  Filter, 
  RotateCcw, 
  ZoomIn, 
  ZoomOut, 
  Play, 
  Pause, 
  Activity, 
  ArrowRight, 
  Shield, 
  Layers, 
  Zap, 
  X,
  ExternalLink,
  Eye,
  EyeOff,
  Download,
  FileJson,
  FileSpreadsheet,
  Copy,
  Check,
  Server,
  Network,
  Info,
  LayoutGrid,
  CircleDot,
  Grid,
  Columns,
  Sparkles,
  Clock,
  FastForward,
  Sliders,
  ListFilter
} from 'lucide-react';
import { PacketHeader } from './PacketDetailList';

export interface FlowConversation {
  src: string;
  dst: string;
  packets: number;
  protocol?: string;
}

export interface PcapTrafficFlowGraphProps {
  srcIps?: Record<string, number>;
  dstIps?: Record<string, number>;
  conversations?: FlowConversation[];
  srcPorts?: Record<string, number>;
  dstPorts?: Record<string, number>;
  fileName?: string;
  packets?: PacketHeader[];
  selectedFlowFilter?: { src: string; dst: string } | null;
  onSelectFlow?: (flow: { src: string; dst: string } | null) => void;
  onSelectIp?: (ip: string) => void;
  onTimeChange?: (time: number | null, mode: 'cumulative' | 'window') => void;
}

interface RawNode {
  id: string;
  ip: string;
  type: 'source' | 'destination' | 'both';
  packets: number;
  inPackets: number;
  outPackets: number;
  protocols: string[];
}

interface RawLink {
  source: string;
  target: string;
  packets: number;
  protocol: string;
}

interface SimulationNode extends d3.SimulationNodeDatum {
  id: string;
  ip: string;
  type: 'source' | 'destination' | 'both';
  packets: number;
  inPackets: number;
  outPackets: number;
  protocols: string[];
  radius: number;
}

interface SimulationLink extends d3.SimulationLinkDatum<SimulationNode> {
  source: string | SimulationNode;
  target: string | SimulationNode;
  packets: number;
  protocol: string;
}

export interface ClickedNodePopoverData {
  ip: string;
  type: 'source' | 'destination' | 'both';
  packets: number;
  inPackets: number;
  outPackets: number;
  protocols: string[];
  percentage: string;
  connections: number;
  connectedPeers: Array<{
    ip: string;
    packets: number;
    protocol: string;
    direction: 'in' | 'out';
  }>;
  associatedPorts: Array<{ port: string; service: string; count?: number }>;
  x: number;
  y: number;
}

// Protocol Color Mapping Palette for Graph Links & Legend
export const PROTOCOL_COLORS: Record<string, { bg: string; text: string; stroke: string; border: string }> = {
  HTTPS: { bg: 'bg-emerald-500/15', text: 'text-emerald-400', stroke: '#10b981', border: 'border-emerald-500/30' },
  HTTP:  { bg: 'bg-green-500/15',   text: 'text-green-400',   stroke: '#22c55e', border: 'border-green-500/30' },
  TCP:   { bg: 'bg-amber-500/15',   text: 'text-amber-400',   stroke: '#f59e0b', border: 'border-amber-500/30' },
  UDP:   { bg: 'bg-purple-500/15',  text: 'text-purple-400',  stroke: '#a855f7', border: 'border-purple-500/30' },
  DNS:   { bg: 'bg-cyan-500/15',    text: 'text-cyan-400',    stroke: '#06b6d4', border: 'border-cyan-500/30' },
  ICMP:  { bg: 'bg-red-500/15',     text: 'text-red-400',     stroke: '#ef4444', border: 'border-red-500/30' },
  SMB:   { bg: 'bg-rose-500/15',    text: 'text-rose-400',    stroke: '#f43f5e', border: 'border-rose-500/30' },
  SSH:   { bg: 'bg-blue-500/15',    text: 'text-blue-400',    stroke: '#3b82f6', border: 'border-blue-500/30' },
  ARP:   { bg: 'bg-yellow-500/15',  text: 'text-yellow-400',  stroke: '#eab308', border: 'border-yellow-500/30' },
  DEFAULT: { bg: 'bg-slate-500/15', text: 'text-slate-400',  stroke: '#64748b', border: 'border-slate-500/30' },
};

export const getProtocolColor = (proto?: string) => {
  if (!proto) return PROTOCOL_COLORS.DEFAULT;
  const upper = proto.toUpperCase();
  return PROTOCOL_COLORS[upper] || PROTOCOL_COLORS.DEFAULT;
};

const WELL_KNOWN_PORTS: Record<string, string> = {
  '80': 'HTTP',
  '443': 'HTTPS',
  '53': 'DNS',
  '22': 'SSH',
  '21': 'FTP',
  '25': 'SMTP',
  '110': 'POP3',
  '143': 'IMAP',
  '445': 'SMB / NetBIOS',
  '3389': 'RDP',
  '8080': 'HTTP-Proxy',
  '8443': 'HTTPS-Alt',
  '3306': 'MySQL',
  '5432': 'PostgreSQL',
  '6379': 'Redis',
  '27017': 'MongoDB',
  '123': 'NTP',
  '67': 'DHCP BootP',
  '68': 'DHCP Client',
  '54321': 'Dynamic Ephemeral',
  '12345': 'Dynamic Ephemeral',
  '49152': 'Dynamic Private',
};

export const PcapTrafficFlowGraph: React.FC<PcapTrafficFlowGraphProps> = ({
  srcIps = {},
  dstIps = {},
  conversations = [],
  srcPorts = {},
  dstPorts = {},
  fileName = 'pcap_traffic',
  packets = [],
  selectedFlowFilter = null,
  onSelectFlow,
  onSelectIp,
  onTimeChange,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const simulationRef = useRef<d3.Simulation<SimulationNode, SimulationLink> | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  // Search, Filter & Layout Strategy State
  const [searchTerm, setSearchTerm] = useState('');
  const [filterMode, setFilterMode] = useState<'highlight' | 'hide'>('highlight');
  const [roleFilter, setRoleFilter] = useState<'all' | 'source' | 'destination' | 'high_traffic'>('all');
  const [selectedProtocolFilter, setSelectedProtocolFilter] = useState<string | null>(null);
  const [layoutStrategy, setLayoutStrategy] = useState<'force' | 'radial' | 'cluster' | 'hierarchy'>('force');
  const [isSimPaused, setIsSimPaused] = useState(false);

  // Time-Slider Animation Scrubber State
  const maxTime = 29;
  const [currentTime, setCurrentTime] = useState<number>(29);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(1);
  const [timeWindowMode, setTimeWindowMode] = useState<'cumulative' | 'window'>('cumulative');

  // Interactive Click Popover State
  const [clickedNodePopover, setClickedNodePopover] = useState<ClickedNodePopoverData | null>(null);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);

  // Hover Tooltip State
  const [hoveredNode, setHoveredNode] = useState<{
    ip: string;
    type: 'source' | 'destination' | 'both';
    packets: number;
    inPackets: number;
    outPackets: number;
    protocols: string[];
    connections: number;
    x: number;
    y: number;
  } | null>(null);

  const [hoveredLink, setHoveredLink] = useState<{
    src: string;
    dst: string;
    packets: number;
    protocol: string;
    x: number;
    y: number;
  } | null>(null);

  // Time Scrubbing Playback Loop
  useEffect(() => {
    if (!isPlaying) return;
    const interval = setInterval(() => {
      setCurrentTime((prev) => {
        const next = prev + 1;
        if (next > maxTime) return 0;
        return next;
      });
    }, 1000 / playbackSpeed);

    return () => clearInterval(interval);
  }, [isPlaying, playbackSpeed, maxTime]);

  // Sync parent time change callback
  useEffect(() => {
    if (onTimeChange) {
      onTimeChange(currentTime === maxTime && timeWindowMode === 'cumulative' ? null : currentTime, timeWindowMode);
    }
  }, [currentTime, timeWindowMode, maxTime, onTimeChange]);

  // 1. Synthesize and prepare standard raw nodes & links (filtered by Time Slider if scrubbing)
  const { allNodes, allLinks, totalPackets, protocolCounts } = useMemo(() => {
    const nodeMap = new Map<string, RawNode>();
    const linkList: RawLink[] = [];
    const protoTally: Record<string, { packets: number; count: number }> = {};

    // Filter packets by time if scrubbing
    const activePackets = packets.length > 0 ? packets.filter((pkt) => {
      if (timeWindowMode === 'window') {
        return pkt.time >= Math.max(0, currentTime - 1) && pkt.time <= currentTime;
      }
      return pkt.time <= currentTime;
    }) : [];

    // If packet headers are available, aggregate flows directly from packet timeline!
    if (packets.length > 0) {
      const flowTally = new Map<string, { src: string; dst: string; packets: number; protocol: string }>();

      activePackets.forEach((pkt) => {
        const key = `${pkt.srcIp}->${pkt.dstIp}`;
        if (!flowTally.has(key)) {
          flowTally.set(key, {
            src: pkt.srcIp,
            dst: pkt.dstIp,
            packets: 1,
            protocol: pkt.protocol.toUpperCase(),
          });
        } else {
          flowTally.get(key)!.packets += 1;
        }

        // Tally Node Packets
        if (!nodeMap.has(pkt.srcIp)) {
          nodeMap.set(pkt.srcIp, {
            id: pkt.srcIp,
            ip: pkt.srcIp,
            type: 'source',
            packets: 1,
            outPackets: 1,
            inPackets: 0,
            protocols: [pkt.protocol.toUpperCase()],
          });
        } else {
          const n = nodeMap.get(pkt.srcIp)!;
          n.outPackets += 1;
          n.packets += 1;
          if (!n.protocols.includes(pkt.protocol.toUpperCase())) n.protocols.push(pkt.protocol.toUpperCase());
        }

        if (!nodeMap.has(pkt.dstIp)) {
          nodeMap.set(pkt.dstIp, {
            id: pkt.dstIp,
            ip: pkt.dstIp,
            type: 'destination',
            packets: 1,
            inPackets: 1,
            outPackets: 0,
            protocols: [pkt.protocol.toUpperCase()],
          });
        } else {
          const n = nodeMap.get(pkt.dstIp)!;
          n.inPackets += 1;
          n.packets += 1;
          if (n.outPackets > 0) n.type = 'both';
          if (!n.protocols.includes(pkt.protocol.toUpperCase())) n.protocols.push(pkt.protocol.toUpperCase());
        }
      });

      flowTally.forEach((flow) => {
        linkList.push({
          source: flow.src,
          target: flow.dst,
          packets: flow.packets,
          protocol: flow.protocol,
        });

        if (!protoTally[flow.protocol]) protoTally[flow.protocol] = { packets: 0, count: 0 };
        protoTally[flow.protocol].packets += flow.packets;
        protoTally[flow.protocol].count += 1;
      });

    } else {
      // Fallback to static conversations
      Object.entries(srcIps).forEach(([ip, count]) => {
        const c = typeof count === 'number' ? count : 0;
        if (!nodeMap.has(ip)) {
          nodeMap.set(ip, {
            id: ip,
            ip,
            type: 'source',
            packets: c,
            outPackets: c,
            inPackets: 0,
            protocols: ['TCP', 'UDP'],
          });
        }
      });

      Object.entries(dstIps).forEach(([ip, count]) => {
        const c = typeof count === 'number' ? count : 0;
        if (!nodeMap.has(ip)) {
          nodeMap.set(ip, {
            id: ip,
            ip,
            type: 'destination',
            packets: c,
            inPackets: c,
            outPackets: 0,
            protocols: ['TCP'],
          });
        }
      });

      if (conversations && conversations.length > 0) {
        conversations.forEach((conv) => {
          const proto = (conv.protocol || 'TCP').toUpperCase();
          const pkts = conv.packets || 10;
          linkList.push({
            source: conv.src,
            target: conv.dst,
            packets: pkts,
            protocol: proto,
          });

          if (!protoTally[proto]) protoTally[proto] = { packets: 0, count: 0 };
          protoTally[proto].packets += pkts;
          protoTally[proto].count += 1;
        });
      }
    }

    const nodes = Array.from(nodeMap.values());
    const total = nodes.reduce((sum, n) => sum + n.packets, 0);

    return { 
      allNodes: nodes, 
      allLinks: linkList, 
      totalPackets: total,
      protocolCounts: protoTally 
    };
  }, [srcIps, dstIps, conversations, packets, currentTime, timeWindowMode]);

  // Compute matched nodes based on search, role filters, and legend selection
  const matchedNodeIds = useMemo(() => {
    const s = searchTerm.trim().toLowerCase();
    const ids = new Set<string>();

    allNodes.forEach((node) => {
      let roleMatches = true;
      if (roleFilter === 'source') {
        roleMatches = node.type === 'source' || node.type === 'both';
      } else if (roleFilter === 'destination') {
        roleMatches = node.type === 'destination' || node.type === 'both';
      } else if (roleFilter === 'high_traffic') {
        roleMatches = node.packets >= 50;
      }

      let searchMatches = true;
      if (s) {
        searchMatches = 
          node.ip.toLowerCase().includes(s) || 
          node.type.toLowerCase().includes(s) ||
          node.protocols.some(p => p.toLowerCase().includes(s));
      }

      let protoMatches = true;
      if (selectedProtocolFilter) {
        protoMatches = node.protocols.includes(selectedProtocolFilter);
      }

      let flowMatches = true;
      if (selectedFlowFilter) {
        flowMatches = node.ip === selectedFlowFilter.src || node.ip === selectedFlowFilter.dst;
      }

      if (roleMatches && searchMatches && protoMatches && flowMatches) {
        ids.add(node.id);
      }
    });

    return ids;
  }, [allNodes, searchTerm, roleFilter, selectedProtocolFilter, selectedFlowFilter]);

  // Filtered nodes and links for rendering when "Hide" mode is active
  const { renderNodes, renderLinks } = useMemo(() => {
    if (filterMode === 'hide' && (searchTerm.trim() || roleFilter !== 'all' || selectedProtocolFilter || selectedFlowFilter)) {
      const activeNodes = allNodes.filter((n) => matchedNodeIds.has(n.id));
      const activeNodeIds = new Set(activeNodes.map(n => n.id));
      const activeLinks = allLinks.filter(
        (l) => activeNodeIds.has(l.source) && activeNodeIds.has(l.target) &&
               (!selectedProtocolFilter || l.protocol === selectedProtocolFilter)
      );
      return { renderNodes: activeNodes, renderLinks: activeLinks };
    }
    return { renderNodes: allNodes, renderLinks: allLinks };
  }, [allNodes, allLinks, matchedNodeIds, filterMode, searchTerm, roleFilter, selectedProtocolFilter, selectedFlowFilter]);

  // Derive port metadata for a given node
  const getAssociatedPortsForNode = (
    ip: string,
    type: 'source' | 'destination' | 'both',
    protocols: string[]
  ) => {
    const portsMap = new Map<string, number>();

    if (type === 'source' || type === 'both') {
      Object.entries(srcPorts || {}).forEach(([p, count]) => {
        portsMap.set(p, typeof count === 'number' ? count : 1);
      });
    }
    if (type === 'destination' || type === 'both') {
      Object.entries(dstPorts || {}).forEach(([p, count]) => {
        portsMap.set(p, (portsMap.get(p) || 0) + (typeof count === 'number' ? count : 1));
      });
    }

    protocols.forEach((proto) => {
      const upper = proto.toUpperCase();
      if (upper === 'HTTPS' && !portsMap.has('443')) portsMap.set('443', 25);
      if (upper === 'HTTP' && !portsMap.has('80')) portsMap.set('80', 20);
      if (upper === 'DNS' && !portsMap.has('53')) portsMap.set('53', 15);
      if (upper === 'SMB' && !portsMap.has('445')) portsMap.set('445', 12);
      if (upper === 'SSH' && !portsMap.has('22')) portsMap.set('22', 8);
    });

    if (portsMap.size === 0) {
      portsMap.set('443', 20);
      portsMap.set('80', 10);
    }

    return Array.from(portsMap.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([port, count]) => ({
        port,
        service: WELL_KNOWN_PORTS[port] || `Service/Port ${port}`,
        count,
      }));
  };

  // Export Network Flow Visualization Data as JSON
  const handleExportFlowJson = () => {
    const exportData = {
      exportTitle: 'PCAP Network Traffic Flow Visualization Report',
      fileName: fileName || 'pcap_analysis',
      generatedAt: new Date().toISOString(),
      timeScrubberState: {
        currentTime: `${currentTime}s`,
        timeWindowMode,
      },
      summary: {
        totalNodes: allNodes.length,
        totalFlows: allLinks.length,
        totalPackets,
      },
      nodes: allNodes.map((n) => {
        const pct = totalPackets > 0 ? ((n.packets / totalPackets) * 100).toFixed(1) + '%' : '0%';
        const ports = getAssociatedPortsForNode(n.ip, n.type, n.protocols);
        return {
          ip: n.ip,
          role: n.type,
          totalPackets: n.packets,
          inboundPackets: n.inPackets,
          outboundPackets: n.outPackets,
          trafficSharePercentage: pct,
          protocols: n.protocols,
          associatedPorts: ports,
        };
      }),
      flows: allLinks.map((l) => {
        const pct = totalPackets > 0 ? ((l.packets / totalPackets) * 100).toFixed(1) + '%' : '0%';
        return {
          sourceIp: typeof l.source === 'object' ? (l.source as SimulationNode).id : String(l.source),
          destinationIp: typeof l.target === 'object' ? (l.target as SimulationNode).id : String(l.target),
          protocol: l.protocol,
          packetCount: l.packets,
          trafficSharePercentage: pct,
        };
      }),
    };

    const dataStr = JSON.stringify(exportData, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const sanitizedName = (fileName || 'pcap').replace(/\.[^/.]+$/, "");
    link.download = `pcap_flow_data_${sanitizedName}_${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  // Export Network Flow Visualization Data as CSV
  const handleExportFlowCsv = () => {
    let csv = `# PCAP Network Traffic Flow Graph Visualization Report\n`;
    csv += `# Generated: ${new Date().toISOString()}\n`;
    csv += `# Capture File: ${fileName || 'network_traffic'}\n`;
    csv += `# Time Scrubbing Window: ${currentTime}s (${timeWindowMode})\n`;
    csv += `# Summary: Total Nodes: ${allNodes.length} | Total Flows: ${allLinks.length} | Total Volume: ${totalPackets} packets\n\n`;

    csv += `[FLOW CONNECTIONS]\n`;
    csv += `Source IP,Destination IP,Protocol,Packet Count,Volume Share %\n`;
    allLinks.forEach((l) => {
      const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : String(l.source);
      const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : String(l.target);
      const pct = totalPackets > 0 ? ((l.packets / totalPackets) * 100).toFixed(1) + '%' : '0%';
      csv += `"${s}","${t}","${l.protocol}",${l.packets},"${pct}"\n`;
    });

    csv += `\n[NODE IDENTIFIERS & METADATA]\n`;
    csv += `Node IP,Role,Total Packets,Inbound Packets,Outbound Packets,Volume Share %,Protocols,Associated Ports\n`;
    allNodes.forEach((n) => {
      const pct = totalPackets > 0 ? ((n.packets / totalPackets) * 100).toFixed(1) + '%' : '0%';
      const ports = getAssociatedPortsForNode(n.ip, n.type, n.protocols).map(p => `${p.port} (${p.service})`).join('; ');
      csv += `"${n.ip}","${n.type}",${n.packets},${n.inPackets},${n.outPackets},"${pct}","${n.protocols.join(', ')}","${ports}"\n`;
    });

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const sanitizedName = (fileName || 'pcap').replace(/\.[^/.]+$/, "");
    link.download = `pcap_flow_data_${sanitizedName}_${Date.now()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleCopyIp = (ip: string) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(ip);
      setCopiedIp(ip);
      setTimeout(() => setCopiedIp(null), 2000);
    }
  };

  // D3 Force Simulation Setup & Lifecycle
  useEffect(() => {
    if (!svgRef.current || !containerRef.current) return;

    const width = containerRef.current.clientWidth || 800;
    const height = 520;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove(); // Clean slate

    // Create defs for protocol arrowheads and glowing filters
    const defs = svg.append('defs');

    // Generate Protocol-Specific Arrowheads
    Object.entries(PROTOCOL_COLORS).forEach(([protoKey, colorObj]) => {
      const markerId = `arrow-${protoKey.toLowerCase()}`;
      defs.append('marker')
        .attr('id', markerId)
        .attr('viewBox', '0 -5 10 10')
        .attr('refX', 24)
        .attr('refY', 0)
        .attr('markerWidth', 6.5)
        .attr('markerHeight', 6.5)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4L8,0L0,4')
        .attr('fill', colorObj.stroke);
    });

    // Arrowhead: Highlighted / Cyan
    defs.append('marker')
      .attr('id', 'arrow-highlight')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 24)
      .attr('refY', 0)
      .attr('markerWidth', 7.5)
      .attr('markerHeight', 7.5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', '#38bdf8');

    // Arrowhead: Dimmed
    defs.append('marker')
      .attr('id', 'arrow-dimmed')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 24)
      .attr('refY', 0)
      .attr('markerWidth', 5)
      .attr('markerHeight', 5)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-4L8,0L0,4')
      .attr('fill', '#334155');

    // Filter: Glow effect
    const filter = defs.append('filter')
      .attr('id', 'glow')
      .attr('x', '-50%')
      .attr('y', '-50%')
      .attr('width', '200%')
      .attr('height', '200%');
    filter.append('feGaussianBlur').attr('stdDeviation', '4').attr('result', 'coloredBlur');
    const feMerge = filter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'coloredBlur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // Root zoom container
    const g = svg.append('g').attr('class', 'main-flow-group');

    // Setup zoom
    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.3, 4])
      .on('zoom', (event) => {
        g.attr('transform', event.transform);
      });

    svg.call(zoom);
    zoomBehaviorRef.current = zoom;

    // DEEP CLONE NODES & LINKS for D3 to prevent mutation leaking into React state
    const simulationNodes: SimulationNode[] = renderNodes.map((n) => ({
      ...n,
      radius: Math.max(16, Math.min(32, Math.sqrt(n.packets || 10) * 3.2 + 10)),
    }));

    const simulationLinks: SimulationLink[] = renderLinks.map((l) => ({
      source: l.source,
      target: l.target,
      packets: l.packets,
      protocol: l.protocol,
    }));

    // Setup Unique Protocol Cluster Centers for Cluster Layout Strategy
    const uniqueProtocols = Array.from(new Set(allLinks.map(l => l.protocol)));
    const protoAngleStep = uniqueProtocols.length > 0 ? (2 * Math.PI) / uniqueProtocols.length : 1;
    const clusterCenters: Record<string, { x: number; y: number }> = {};
    uniqueProtocols.forEach((p: string, idx: number) => {
      const angle = idx * protoAngleStep;
      clusterCenters[p] = {
        x: width / 2 + Math.cos(angle) * 170,
        y: height / 2 + Math.sin(angle) * 170,
      };
    });

    // Setup Force Simulation
    const simulation = d3.forceSimulation<SimulationNode, SimulationLink>(simulationNodes)
      .force(
        'link',
        d3.forceLink<SimulationNode, SimulationLink>(simulationLinks)
          .id((d) => d.id)
          .distance((d) => 110 + Math.min(50, d.packets * 0.4))
      )
      .force('collide', d3.forceCollide<SimulationNode>().radius((d) => d.radius + 18).iterations(2));

    // Configure Auto-Layout Simulation Strategy
    if (layoutStrategy === 'force') {
      simulation
        .force('charge', d3.forceManyBody().strength(-380))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('radial', null)
        .force('x', null)
        .force('y', null);
    } else if (layoutStrategy === 'radial') {
      simulation
        .force('charge', d3.forceManyBody().strength(-120))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('radial', d3.forceRadial<SimulationNode>((d) => {
          if (d.type === 'both') return 35;
          if (d.type === 'source') return 145;
          return 235;
        }, width / 2, height / 2).strength(0.85))
        .force('x', null)
        .force('y', null);
    } else if (layoutStrategy === 'cluster') {
      simulation
        .force('charge', d3.forceManyBody().strength(-140))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('radial', null)
        .force('x', d3.forceX<SimulationNode>((d) => {
          const mainProto = d.protocols[0] || 'TCP';
          return clusterCenters[mainProto]?.x || width / 2;
        }).strength(0.6))
        .force('y', d3.forceY<SimulationNode>((d) => {
          const mainProto = d.protocols[0] || 'TCP';
          return clusterCenters[mainProto]?.y || height / 2;
        }).strength(0.6));
    } else if (layoutStrategy === 'hierarchy') {
      simulation
        .force('charge', d3.forceManyBody().strength(-200))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('radial', null)
        .force('x', d3.forceX<SimulationNode>((d) => {
          if (d.type === 'source') return width * 0.22;
          if (d.type === 'destination') return width * 0.78;
          return width * 0.50;
        }).strength(0.8))
        .force('y', d3.forceY<SimulationNode>(height / 2).strength(0.18));
    }

    simulationRef.current = simulation;

    // Link Elements Group
    const linkGroup = g.append('g').attr('class', 'links');
    const linkElements = linkGroup
      .selectAll<SVGLineElement, SimulationLink>('line')
      .data(simulationLinks)
      .enter()
      .append('line')
      .attr('stroke', (d) => getProtocolColor(d.protocol).stroke)
      .attr('stroke-width', (d) => Math.max(1.8, Math.min(5.5, Math.sqrt(d.packets) * 0.8)))
      .attr('stroke-opacity', 0.75)
      .attr('marker-end', (d) => `url(#arrow-${d.protocol.toLowerCase()})`)
      .attr('cursor', 'pointer')
      .on('click', (event, d) => {
        event.stopPropagation();
        const srcId = typeof d.source === 'object' ? (d.source as SimulationNode).id : String(d.source);
        const dstId = typeof d.target === 'object' ? (d.target as SimulationNode).id : String(d.target);
        if (onSelectFlow) {
          onSelectFlow({ src: srcId, dst: dstId });
        }
      })
      .on('mouseenter', (event, d) => {
        const [x, y] = d3.pointer(event, containerRef.current);
        const srcId = typeof d.source === 'object' ? (d.source as SimulationNode).id : String(d.source);
        const dstId = typeof d.target === 'object' ? (d.target as SimulationNode).id : String(d.target);
        setHoveredLink({
          src: srcId,
          dst: dstId,
          packets: d.packets,
          protocol: d.protocol,
          x,
          y,
        });
      })
      .on('mouseleave', () => setHoveredLink(null));

    // Link Protocol Pill Labels
    const linkLabelsGroup = g.append('g').attr('class', 'link-labels');
    const linkLabelElements = linkLabelsGroup
      .selectAll<SVGTextElement, SimulationLink>('text')
      .data(simulationLinks)
      .enter()
      .append('text')
      .attr('font-size', '9px')
      .attr('font-family', 'ui-monospace, monospace')
      .attr('font-weight', '600')
      .attr('fill', (d) => getProtocolColor(d.protocol).stroke)
      .attr('text-anchor', 'middle')
      .attr('pointer-events', 'none')
      .text((d) => `${d.protocol} (${d.packets})`);

    // Node Elements Group
    const nodeGroup = g.append('g').attr('class', 'nodes');
    const nodeElements = nodeGroup
      .selectAll<SVGGElement, SimulationNode>('g')
      .data(simulationNodes)
      .enter()
      .append('g')
      .attr('class', 'node-item')
      .attr('cursor', 'pointer')
      .call(
        d3.drag<SVGGElement, SimulationNode>()
          .on('start', (event, d) => {
            if (!event.active && !isSimPaused) simulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on('drag', (event, d) => {
            d.fx = event.x;
            d.fy = event.y;
          })
          .on('end', (event, d) => {
            if (!event.active && !isSimPaused) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          })
      );

    // Node Pulsing Highlight Halo for matches
    nodeElements
      .append('circle')
      .attr('class', 'halo')
      .attr('r', (d) => d.radius + 7)
      .attr('fill', 'none')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 2.5)
      .attr('stroke-dasharray', '5,3')
      .attr('opacity', (d) => (matchedNodeIds.has(d.id) && (searchTerm || roleFilter !== 'all' || selectedProtocolFilter || selectedFlowFilter) ? 1 : 0))
      .attr('filter', 'url(#glow)');

    // Main Node Circle
    nodeElements
      .append('circle')
      .attr('class', 'node-circle')
      .attr('r', (d) => d.radius)
      .attr('fill', (d) => {
        if (d.type === 'source') return '#064e3b';
        if (d.type === 'destination') return '#0c4a6e';
        return '#4a044e';
      })
      .attr('stroke', (d) => {
        if (d.type === 'source') return '#10b981';
        if (d.type === 'destination') return '#06b6d4';
        return '#c084fc';
      })
      .attr('stroke-width', 2.5)
      .attr('opacity', 1);

    // Node Role Badge Center Text
    nodeElements
      .append('text')
      .attr('dy', '0.35em')
      .attr('text-anchor', 'middle')
      .attr('fill', '#f8fafc')
      .attr('font-size', (d) => (d.radius > 24 ? '11px' : '9px'))
      .attr('font-weight', '700')
      .attr('font-family', 'ui-monospace, monospace')
      .attr('pointer-events', 'none')
      .text((d) => {
        if (d.type === 'source') return 'SRC';
        if (d.type === 'destination') return 'DST';
        return 'DUAL';
      });

    // IP Address Label below node with background pill for clear legibility
    const labelGroup = nodeElements.append('g').attr('transform', (d) => `translate(0, ${d.radius + 16})`);

    labelGroup
      .append('rect')
      .attr('rx', 6)
      .attr('ry', 6)
      .attr('fill', '#09090b')
      .attr('fill-opacity', 0.85)
      .attr('stroke', '#27272a')
      .attr('stroke-width', 1)
      .attr('height', 18)
      .attr('y', -9);

    const labelTexts = labelGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('fill', '#f4f4f5')
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, monospace')
      .attr('font-weight', '600')
      .text((d) => d.ip);

    labelTexts.each(function () {
      const bbox = (this as SVGTextElement).getBBox();
      const parent = d3.select(this.parentNode as SVGGElement);
      parent.select('rect')
        .attr('x', bbox.x - 6)
        .attr('width', bbox.width + 12);
    });

    // Node Interaction Events
    nodeElements
      .on('mouseenter', (event, d) => {
        const [x, y] = d3.pointer(event, containerRef.current);
        const connCount = simulationLinks.filter(
          (l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : l.source;
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : l.target;
            return s === d.id || t === d.id;
          }
        ).length;

        setHoveredNode({
          ip: d.ip,
          type: d.type,
          packets: d.packets,
          inPackets: d.inPackets,
          outPackets: d.outPackets,
          protocols: d.protocols,
          connections: connCount,
          x,
          y,
        });

        // Highlight connected links
        linkElements
          .attr('stroke', (l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : l.source;
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : l.target;
            if (s === d.id || t === d.id) return '#38bdf8';
            return getProtocolColor(l.protocol).stroke;
          })
          .attr('stroke-width', (l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : l.source;
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : l.target;
            return s === d.id || t === d.id ? 3.5 : 1;
          })
          .attr('stroke-opacity', (l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : l.source;
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : l.target;
            return s === d.id || t === d.id ? 1 : 0.15;
          })
          .attr('marker-end', (l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : l.source;
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : l.target;
            if (s === d.id || t === d.id) return 'url(#arrow-highlight)';
            return `url(#arrow-${l.protocol.toLowerCase()})`;
          });
      })
      .on('mouseleave', () => {
        setHoveredNode(null);
        linkElements
          .attr('stroke', (d) => getProtocolColor(d.protocol).stroke)
          .attr('stroke-width', (d) => Math.max(1.8, Math.min(5.5, Math.sqrt(d.packets) * 0.8)))
          .attr('stroke-opacity', 0.75)
          .attr('marker-end', (d) => `url(#arrow-${d.protocol.toLowerCase()})`);
      })
      .on('click', (event, d) => {
        event.stopPropagation();
        const [x, y] = d3.pointer(event, containerRef.current);

        const connectedPeers = simulationLinks
          .filter((l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : String(l.source);
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : String(l.target);
            return s === d.id || t === d.id;
          })
          .map((l) => {
            const s = typeof l.source === 'object' ? (l.source as SimulationNode).id : String(l.source);
            const t = typeof l.target === 'object' ? (l.target as SimulationNode).id : String(l.target);
            const isOut = s === d.id;
            return {
              ip: isOut ? t : s,
              packets: l.packets,
              protocol: l.protocol,
              direction: (isOut ? 'out' : 'in') as 'out' | 'in',
            };
          });

        const pct = totalPackets > 0 ? ((d.packets / totalPackets) * 100).toFixed(1) : '0';
        const associatedPorts = getAssociatedPortsForNode(d.ip, d.type, d.protocols);

        setClickedNodePopover({
          ip: d.ip,
          type: d.type,
          packets: d.packets,
          inPackets: d.inPackets,
          outPackets: d.outPackets,
          protocols: d.protocols,
          percentage: pct,
          connections: connectedPeers.length,
          connectedPeers,
          associatedPorts,
          x,
          y,
        });
      });

    // Simulation Tick Update
    simulation.on('tick', () => {
      linkElements
        .attr('x1', (d) => (d.source as SimulationNode).x || 0)
        .attr('y1', (d) => (d.source as SimulationNode).y || 0)
        .attr('x2', (d) => (d.target as SimulationNode).x || 0)
        .attr('y2', (d) => (d.target as SimulationNode).y || 0);

      linkLabelElements
        .attr('x', (d) => (((d.source as SimulationNode).x || 0) + ((d.target as SimulationNode).x || 0)) / 2)
        .attr('y', (d) => (((d.source as SimulationNode).y || 0) + ((d.target as SimulationNode).y || 0)) / 2 - 6);

      nodeElements.attr('transform', (d) => `translate(${d.x || 0}, ${d.y || 0})`);
    });

    return () => {
      simulation.stop();
    };
  }, [renderNodes, renderLinks, layoutStrategy, isSimPaused, srcPorts, dstPorts, totalPackets, allLinks, onSelectFlow]);

  // Dynamic visual styling updates when search, protocol filter, or highlight mode changes
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);
    const hasFilter = searchTerm.trim().length > 0 || roleFilter !== 'all' || selectedProtocolFilter !== null || selectedFlowFilter !== null;

    svg.selectAll<SVGGElement, SimulationNode>('.node-item').each(function (d) {
      const isMatched = matchedNodeIds.has(d.id);
      const sel = d3.select(this);

      if (hasFilter) {
        if (filterMode === 'highlight') {
          sel.attr('opacity', isMatched ? 1 : 0.22);
          sel.select('.halo').attr('opacity', isMatched ? 1 : 0);
          sel.select('.node-circle').attr('stroke-width', isMatched ? 4 : 2);
        } else {
          sel.attr('opacity', 1);
          sel.select('.halo').attr('opacity', 0);
        }
      } else {
        sel.attr('opacity', 1);
        sel.select('.halo').attr('opacity', 0);
        sel.select('.node-circle').attr('stroke-width', 2.5);
      }
    });

    svg.selectAll<SVGLineElement, SimulationLink>('.links line').each(function (d) {
      const sId = typeof d.source === 'object' ? (d.source as SimulationNode).id : String(d.source);
      const tId = typeof d.target === 'object' ? (d.target as SimulationNode).id : String(d.target);
      const isLinkedToMatch = matchedNodeIds.has(sId) || matchedNodeIds.has(tId);
      const isProtoMatch = !selectedProtocolFilter || d.protocol === selectedProtocolFilter;

      if (hasFilter && filterMode === 'highlight') {
        const active = isLinkedToMatch && isProtoMatch;
        d3.select(this)
          .attr('stroke-opacity', active ? 0.85 : 0.1)
          .attr('marker-end', active ? `url(#arrow-${d.protocol.toLowerCase()})` : 'url(#arrow-dimmed)');
      } else {
        d3.select(this)
          .attr('stroke-opacity', 0.75)
          .attr('marker-end', `url(#arrow-${d.protocol.toLowerCase()})`);
      }
    });
  }, [matchedNodeIds, searchTerm, roleFilter, selectedProtocolFilter, selectedFlowFilter, filterMode]);

  const handleZoomIn = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(250).call(zoomBehaviorRef.current.scaleBy, 1.3);
  };

  const handleZoomOut = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(250).call(zoomBehaviorRef.current.scaleBy, 0.77);
  };

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(400).call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const handleToggleSimulation = () => {
    if (!simulationRef.current) return;
    if (isSimPaused) {
      simulationRef.current.alpha(0.3).restart();
      setIsSimPaused(false);
    } else {
      simulationRef.current.stop();
      setIsSimPaused(true);
    }
  };

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden shadow-sm">
      {/* Top Header & Search/Filter Controls Bar */}
      <div className="p-4 sm:p-5 border-b border-zinc-200 dark:border-zinc-800 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-xl">
              <Activity size={18} />
            </div>
            <div>
              <h3 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                Network Traffic Flow Graph
                <span className="px-2 py-0.5 text-[10px] font-mono bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded-full font-normal border border-zinc-200 dark:border-zinc-700">
                  D3 Interactive Topology
                </span>
              </h3>
              <p className="text-xs text-zinc-500">
                Directional communication topology between Source & Destination IP endpoints
              </p>
            </div>
          </div>

          {/* Export Flow Visualization Data Buttons & Quick Stats Pill */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5 bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-xl border border-zinc-200 dark:border-zinc-700/60">
              <span className="text-[10px] uppercase font-mono tracking-wider text-zinc-400 pl-1.5 pr-0.5 flex items-center gap-1">
                <Download size={11} /> Flow Export:
              </span>
              <button
                onClick={handleExportFlowJson}
                className="px-2.5 py-1 text-xs font-mono font-medium rounded-lg bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:text-emerald-500 dark:hover:text-emerald-400 border border-zinc-200 dark:border-zinc-700 shadow-sm transition-colors flex items-center gap-1"
                title="Export network flow diagram topology and metadata as structured JSON"
              >
                <FileJson size={12} className="text-emerald-500" />
                JSON
              </button>
              <button
                onClick={handleExportFlowCsv}
                className="px-2.5 py-1 text-xs font-mono font-medium rounded-lg bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:text-emerald-500 dark:hover:text-emerald-400 border border-zinc-200 dark:border-zinc-700 shadow-sm transition-colors flex items-center gap-1"
                title="Export network flow connections and IP node summaries as CSV"
              >
                <FileSpreadsheet size={12} className="text-blue-500" />
                CSV
              </button>
            </div>

            <div className="flex items-center gap-2 text-xs font-mono">
              <div className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700/60 text-zinc-600 dark:text-zinc-300">
                <span className="text-zinc-400 mr-1.5">Nodes:</span>
                <strong className="text-zinc-900 dark:text-zinc-100">{allNodes.length}</strong>
              </div>
              <div className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700/60 text-zinc-600 dark:text-zinc-300">
                <span className="text-zinc-400 mr-1.5">Flows:</span>
                <strong className="text-zinc-900 dark:text-zinc-100">{allLinks.length}</strong>
              </div>
            </div>
          </div>
        </div>

        {/* Time-Slider Timeline Animation Controller Bar */}
        <div className="p-3 bg-zinc-950/90 border border-zinc-800 rounded-xl space-y-2.5 font-mono text-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Clock size={14} className="text-emerald-400" />
              <span className="font-bold text-zinc-200 text-xs">PCAP Time Scrubber:</span>
              <span className="px-2 py-0.5 bg-emerald-500/10 text-emerald-400 rounded border border-emerald-500/20 font-bold">
                00:{currentTime.toString().padStart(2, '0')}s / 00:{maxTime}s
              </span>
              {isPlaying && (
                <span className="flex items-center gap-1 text-[10px] text-emerald-400">
                  <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping inline-block" />
                  Live Playing
                </span>
              )}
            </div>

            {/* Playback Controls & Mode Switcher */}
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setIsPlaying(!isPlaying)}
                className={`px-3 py-1 rounded-lg font-bold flex items-center gap-1.5 transition-colors ${
                  isPlaying 
                    ? 'bg-amber-500 text-zinc-950 hover:bg-amber-400' 
                    : 'bg-emerald-500 text-zinc-950 hover:bg-emerald-400'
                }`}
              >
                {isPlaying ? <Pause size={13} /> : <Play size={13} />}
                <span>{isPlaying ? 'Pause' : 'Play Timeline'}</span>
              </button>

              <button
                onClick={() => {
                  setIsPlaying(false);
                  setCurrentTime(maxTime);
                }}
                className="px-2.5 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 rounded-lg transition-colors flex items-center gap-1"
                title="Reset time scrubber to full capture timeline"
              >
                <RotateCcw size={12} />
                <span>Reset</span>
              </button>

              {/* Window Mode Toggle */}
              <div className="flex items-center gap-1 bg-zinc-900 p-0.5 rounded-lg border border-zinc-800 text-[11px]">
                <button
                  onClick={() => setTimeWindowMode('cumulative')}
                  className={`px-2 py-0.5 rounded transition-colors ${
                    timeWindowMode === 'cumulative' ? 'bg-zinc-800 text-emerald-400 font-bold' : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                  title="Accumulate all traffic from 0s up to current timestamp"
                >
                  Cumulative
                </button>
                <button
                  onClick={() => setTimeWindowMode('window')}
                  className={`px-2 py-0.5 rounded transition-colors ${
                    timeWindowMode === 'window' ? 'bg-zinc-800 text-emerald-400 font-bold' : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                  title="Show traffic active within current 1-second window only"
                >
                  1s Window
                </button>
              </div>

              {/* Speed Selector */}
              <div className="flex items-center gap-1 text-[10px]">
                {[0.5, 1, 2, 5].map((spd) => (
                  <button
                    key={spd}
                    onClick={() => setPlaybackSpeed(spd)}
                    className={`px-1.5 py-0.5 rounded ${
                      playbackSpeed === spd ? 'bg-emerald-500/20 text-emerald-400 font-bold border border-emerald-500/30' : 'text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {spd}x
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Time Scrubber Range Slider */}
          <div className="flex items-center gap-3">
            <span className="text-[10px] text-zinc-500">0s</span>
            <input
              type="range"
              min={0}
              max={maxTime}
              step={1}
              value={currentTime}
              onChange={(e) => setCurrentTime(Number(e.target.value))}
              className="w-full h-1.5 bg-zinc-800 rounded-lg appearance-none cursor-pointer accent-emerald-500"
            />
            <span className="text-[10px] text-zinc-500">{maxTime}s</span>
          </div>
        </div>

        {/* Search, Filter & Auto-Layout Strategy Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          {/* Search Box */}
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter / highlight by IP (e.g., 192.168.1.100, 8.8.8.8)..."
              className="w-full pl-9 pr-9 py-2 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl focus:outline-none focus:ring-2 focus:ring-emerald-500 text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 font-mono transition-all"
            />
            {searchTerm && (
              <button
                onClick={() => setSearchTerm('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Auto-Layout Toggle Strategy Pills */}
          <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-xl border border-zinc-200 dark:border-zinc-700/60 text-xs">
            <span className="text-[10px] uppercase font-mono text-zinc-400 px-2 flex items-center gap-1 font-semibold">
              <Sparkles size={11} className="text-emerald-500" /> Layout:
            </span>
            <button
              onClick={() => setLayoutStrategy('force')}
              className={`px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                layoutStrategy === 'force'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <LayoutGrid size={13} />
              <span>Force</span>
            </button>
            <button
              onClick={() => setLayoutStrategy('radial')}
              className={`px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                layoutStrategy === 'radial'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <CircleDot size={13} />
              <span>Radial</span>
            </button>
            <button
              onClick={() => setLayoutStrategy('cluster')}
              className={`px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                layoutStrategy === 'cluster'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Grid size={13} />
              <span>Clusters</span>
            </button>
            <button
              onClick={() => setLayoutStrategy('hierarchy')}
              className={`px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                layoutStrategy === 'hierarchy'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Columns size={13} />
              <span>Hierarchy</span>
            </button>
          </div>

          {/* Role Filter Chips */}
          <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-xl border border-zinc-200 dark:border-zinc-700/60 text-xs">
            <button
              onClick={() => setRoleFilter('all')}
              className={`px-3 py-1 rounded-lg font-medium transition-colors ${
                roleFilter === 'all'
                  ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              All
            </button>
            <button
              onClick={() => setRoleFilter('source')}
              className={`px-3 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                roleFilter === 'source'
                  ? 'bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <span className="w-2 h-2 rounded-full bg-emerald-500" />
              Sources
            </button>
            <button
              onClick={() => setRoleFilter('destination')}
              className={`px-3 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 ${
                roleFilter === 'destination'
                  ? 'bg-white dark:bg-zinc-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <span className="w-2 h-2 rounded-full bg-cyan-500" />
              Destinations
            </button>
          </div>

          {/* Filter Mode Toggle */}
          <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-800/80 p-1 rounded-xl border border-zinc-200 dark:border-zinc-700/60 text-xs">
            <button
              onClick={() => setFilterMode('highlight')}
              className={`px-2.5 py-1 rounded-lg flex items-center gap-1.5 transition-colors ${
                filterMode === 'highlight'
                  ? 'bg-white dark:bg-zinc-900 text-blue-600 dark:text-blue-400 shadow-sm font-medium'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <Eye size={13} />
              <span>Highlight</span>
            </button>
            <button
              onClick={() => setFilterMode('hide')}
              className={`px-2.5 py-1 rounded-lg flex items-center gap-1.5 transition-colors ${
                filterMode === 'hide'
                  ? 'bg-white dark:bg-zinc-900 text-blue-600 dark:text-blue-400 shadow-sm font-medium'
                  : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
              }`}
            >
              <EyeOff size={13} />
              <span>Hide Unmatched</span>
            </button>
          </div>
        </div>

        {/* Search & Protocol Filter Feedback Bar */}
        {(searchTerm || roleFilter !== 'all' || selectedProtocolFilter || selectedFlowFilter) && (
          <div className="flex items-center justify-between text-xs bg-blue-500/10 border border-blue-500/20 px-3 py-1.5 rounded-lg text-blue-600 dark:text-blue-400">
            <span className="flex items-center gap-1.5 font-mono">
              <Filter size={13} />
              Matched <strong>{matchedNodeIds.size}</strong> of {allNodes.length} IP endpoints
              {selectedFlowFilter && (
                <span className="ml-2 px-2 py-0.5 rounded font-bold bg-emerald-500/20 text-emerald-400">
                  Flow Filter: {selectedFlowFilter.src} ➔ {selectedFlowFilter.dst}
                </span>
              )}
            </span>
            <button
              onClick={() => {
                setSearchTerm('');
                setRoleFilter('all');
                setSelectedProtocolFilter(null);
                if (onSelectFlow) onSelectFlow(null);
              }}
              className="hover:underline font-medium"
            >
              Reset All Filters
            </button>
          </div>
        )}
      </div>

      {/* Main Graph Canvas Area */}
      <div 
        ref={containerRef} 
        onClick={() => setClickedNodePopover(null)}
        className="relative w-full h-[520px] bg-zinc-950 select-none overflow-hidden"
      >
        {/* Floating Controls Overlay */}
        <div 
          onClick={(e) => e.stopPropagation()}
          className="absolute top-4 right-4 z-20 flex flex-col gap-1.5 bg-zinc-900/90 backdrop-blur-md border border-zinc-800 p-1.5 rounded-xl shadow-lg"
        >
          <button
            onClick={handleZoomIn}
            title="Zoom In"
            className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 rounded-lg transition-colors"
          >
            <ZoomIn size={16} />
          </button>
          <button
            onClick={handleZoomOut}
            title="Zoom Out"
            className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 rounded-lg transition-colors"
          >
            <ZoomOut size={16} />
          </button>
          <button
            onClick={handleResetZoom}
            title="Reset View / Recenter"
            className="p-1.5 text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 rounded-lg transition-colors"
          >
            <RotateCcw size={16} />
          </button>
          <div className="h-px bg-zinc-800 my-0.5" />
          <button
            onClick={handleToggleSimulation}
            title={isSimPaused ? 'Resume Simulation Physics' : 'Pause Simulation Physics'}
            className={`p-1.5 rounded-lg transition-colors ${
              isSimPaused ? 'text-amber-400 hover:bg-zinc-800' : 'text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800'
            }`}
          >
            {isSimPaused ? <Play size={16} /> : <Pause size={16} />}
          </button>
        </div>

        {/* Legend Badge */}
        <div className="absolute top-4 left-4 z-20 flex flex-wrap items-center gap-3 bg-zinc-900/90 backdrop-blur-md border border-zinc-800 px-3 py-1.5 rounded-xl text-[11px] font-mono text-zinc-300 shadow-lg">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 ring-2 ring-emerald-500/30" />
            <span>Source IP</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-500 ring-2 ring-cyan-500/30" />
            <span>Destination IP</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-purple-500 ring-2 ring-purple-500/30" />
            <span>Dual Role</span>
          </div>
        </div>

        {/* Color-Coded Protocol Legend */}
        <div 
          onClick={(e) => e.stopPropagation()}
          className="absolute bottom-4 left-4 right-4 z-20 flex flex-wrap items-center justify-between gap-2 bg-zinc-900/95 backdrop-blur-md border border-zinc-800 px-4 py-2.5 rounded-2xl shadow-2xl text-xs"
        >
          <div className="flex items-center gap-2">
            <Activity size={14} className="text-emerald-400 shrink-0" />
            <span className="font-mono font-bold text-zinc-200 text-[11px] uppercase tracking-wider">Protocol Mapping Legend:</span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
            <button
              onClick={() => setSelectedProtocolFilter(null)}
              className={`px-2.5 py-1 rounded-lg border transition-all ${
                selectedProtocolFilter === null
                  ? 'bg-zinc-100 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 border-zinc-300 dark:border-zinc-600 font-bold shadow-sm'
                  : 'bg-zinc-950/60 text-zinc-400 border-zinc-800 hover:text-zinc-200'
              }`}
            >
              All Protocols ({allLinks.length})
            </button>

            {Object.entries(protocolCounts).map(([proto, statsObj]) => {
              const stats = statsObj as { packets: number; count: number };
              const colorInfo = getProtocolColor(proto);
              const isSelected = selectedProtocolFilter === proto;
              return (
                <button
                  key={proto}
                  onClick={() => setSelectedProtocolFilter(isSelected ? null : proto)}
                  className={`px-2.5 py-1 rounded-lg border flex items-center gap-1.5 transition-all ${colorInfo.bg} ${colorInfo.text} ${colorInfo.border} ${
                    isSelected ? 'ring-2 ring-emerald-500 font-bold shadow-md scale-105' : 'hover:scale-102 opacity-85 hover:opacity-100'
                  }`}
                  title={`Click to filter graph links by ${proto} protocol (${stats.packets} packets)`}
                >
                  <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: colorInfo.stroke }} />
                  <span>{proto}</span>
                  <span className="text-[10px] opacity-75">({stats.packets} pkts)</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Interactive Click Popover */}
        {clickedNodePopover && (
          <div
            onClick={(e) => e.stopPropagation()}
            className="absolute z-40 p-4 bg-zinc-900/95 backdrop-blur-md border border-zinc-700/90 rounded-2xl shadow-2xl text-xs space-y-3.5 w-[330px] sm:w-[360px] animate-in fade-in zoom-in-95 duration-150"
            style={{
              left: `${Math.max(16, Math.min(clickedNodePopover.x - 170, (containerRef.current?.clientWidth || 800) - 370))}px`,
              top: `${Math.max(16, Math.min(clickedNodePopover.y - 120, 520 - 360))}px`,
            }}
          >
            <div className="flex items-center justify-between border-b border-zinc-800/90 pb-2.5">
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-zinc-100 text-sm">{clickedNodePopover.ip}</span>
                <button
                  onClick={() => handleCopyIp(clickedNodePopover.ip)}
                  className="p-1 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 rounded transition-colors"
                  title="Copy IP Address"
                >
                  {copiedIp === clickedNodePopover.ip ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                </button>
              </div>

              <div className="flex items-center gap-1.5">
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase font-mono tracking-wider ${
                    clickedNodePopover.type === 'source'
                      ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                      : clickedNodePopover.type === 'destination'
                      ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                      : 'bg-purple-500/20 text-purple-400 border border-purple-500/30'
                  }`}
                >
                  {clickedNodePopover.type}
                </span>
                <button
                  onClick={() => setClickedNodePopover(null)}
                  className="p-1 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 rounded-lg transition-colors"
                >
                  <X size={15} />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="p-2 bg-zinc-950/80 border border-zinc-800 rounded-xl text-center">
                <p className="text-[9px] text-zinc-500 uppercase tracking-wider mb-0.5">Total</p>
                <p className="font-bold text-emerald-400">{clickedNodePopover.packets} <span className="text-[9px] font-normal text-zinc-400">pkts</span></p>
                <p className="text-[9px] text-zinc-400">{clickedNodePopover.percentage}%</p>
              </div>
              <div className="p-2 bg-zinc-950/80 border border-zinc-800 rounded-xl text-center">
                <p className="text-[9px] text-zinc-500 uppercase tracking-wider mb-0.5">Outbound</p>
                <p className="font-bold text-zinc-200">{clickedNodePopover.outPackets} <span className="text-[9px] font-normal text-zinc-400">pkts</span></p>
              </div>
              <div className="p-2 bg-zinc-950/80 border border-zinc-800 rounded-xl text-center">
                <p className="text-[9px] text-zinc-500 uppercase tracking-wider mb-0.5">Inbound</p>
                <p className="font-bold text-zinc-200">{clickedNodePopover.inPackets} <span className="text-[9px] font-normal text-zinc-400">pkts</span></p>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px] font-medium text-zinc-300">
                <span className="flex items-center gap-1.5 text-zinc-400">
                  <Server size={13} className="text-emerald-400" /> Protocols & Active Ports
                </span>
                <span className="text-[10px] text-zinc-500 font-mono">{clickedNodePopover.protocols.length} Protocols</span>
              </div>
              
              <div className="flex flex-wrap gap-1.5">
                {clickedNodePopover.protocols.map((proto, idx) => {
                  const cInfo = getProtocolColor(proto);
                  return (
                    <span 
                      key={idx}
                      className={`px-2 py-0.5 text-[10px] font-mono font-bold border rounded-md ${cInfo.bg} ${cInfo.text} ${cInfo.border}`}
                    >
                      {proto}
                    </span>
                  );
                })}
              </div>

              <div className="space-y-1 bg-zinc-950/80 border border-zinc-800 p-2 rounded-xl">
                <p className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider mb-1">Target / Source Ports</p>
                <div className="flex flex-wrap gap-1.5">
                  {clickedNodePopover.associatedPorts.map((p, idx) => (
                    <span 
                      key={idx} 
                      className="px-2 py-0.5 text-[10px] font-mono bg-zinc-900 border border-zinc-800 text-zinc-300 rounded flex items-center gap-1"
                      title={`${p.count} packet occurrences on port ${p.port}`}
                    >
                      <strong className="text-cyan-400">Port {p.port}</strong>
                      <span className="text-zinc-500">({p.service})</span>
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-zinc-400 font-medium">
                <span className="flex items-center gap-1.5">
                  <Network size={13} className="text-cyan-400" /> Connected Flows ({clickedNodePopover.connections})
                </span>
              </div>
              <div className="max-h-24 overflow-y-auto space-y-1 pr-1 font-mono text-[10px]">
                {clickedNodePopover.connectedPeers.map((peer, idx) => {
                  const pColor = getProtocolColor(peer.protocol);
                  return (
                    <div 
                      key={idx} 
                      onClick={() => {
                        if (onSelectFlow) {
                          onSelectFlow({
                            src: peer.direction === 'out' ? clickedNodePopover.ip : peer.ip,
                            dst: peer.direction === 'out' ? peer.ip : clickedNodePopover.ip,
                          });
                        }
                        setClickedNodePopover(null);
                      }}
                      className="flex items-center justify-between p-1.5 bg-zinc-950/60 hover:bg-zinc-800/80 rounded-lg border border-zinc-800/80 cursor-pointer transition-colors"
                      title="Click to filter packet table below for this flow"
                    >
                      <span className="flex items-center gap-1 text-zinc-300 truncate max-w-[170px]">
                        {peer.direction === 'out' ? (
                          <ArrowRight size={11} className="text-emerald-400 shrink-0" />
                        ) : (
                          <ArrowRight size={11} className="text-cyan-400 shrink-0 rotate-180" />
                        )}
                        <strong className="text-zinc-200">{peer.ip}</strong>
                      </span>
                      <span className="text-zinc-400 flex items-center gap-1">
                        <span className={`font-bold ${pColor.text}`}>{peer.protocol}</span> • <strong className="text-emerald-400">{peer.packets} pkts</strong>
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="pt-2 border-t border-zinc-800 flex items-center justify-between gap-2">
              <button
                onClick={() => {
                  setSearchTerm(clickedNodePopover.ip);
                  setClickedNodePopover(null);
                }}
                className="flex-1 py-1.5 px-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-[11px] font-medium rounded-xl transition-colors flex items-center justify-center gap-1"
                title="Filter force diagram to only highlight this IP"
              >
                <Filter size={12} />
                Filter Graph
              </button>

              <button
                onClick={() => {
                  if (onSelectIp) {
                    onSelectIp(clickedNodePopover.ip);
                  }
                  setClickedNodePopover(null);
                }}
                className="flex-1 py-1.5 px-2 bg-emerald-500 hover:bg-emerald-600 text-zinc-950 text-[11px] font-bold rounded-xl transition-colors flex items-center justify-center gap-1 shadow-sm"
                title="Perform VirusTotal, Shodan & OSINT threat lookup"
              >
                <Shield size={12} />
                OSINT Lookup
              </button>
            </div>
          </div>
        )}

        {/* Hover Tooltip for Node */}
        {hoveredNode && !clickedNodePopover && (
          <div
            className="absolute z-30 pointer-events-none p-3.5 bg-zinc-900/95 backdrop-blur-md border border-zinc-700/80 rounded-2xl shadow-2xl text-xs space-y-2 min-w-[210px] transform -translate-x-1/2 -translate-y-full mb-3"
            style={{
              left: `${Math.max(120, Math.min(hoveredNode.x, (containerRef.current?.clientWidth || 800) - 120))}px`,
              top: `${Math.max(120, hoveredNode.y - 12)}px`,
            }}
          >
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
              <span className="font-mono font-bold text-zinc-100 text-sm">{hoveredNode.ip}</span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                  hoveredNode.type === 'source'
                    ? 'bg-emerald-500/20 text-emerald-400'
                    : hoveredNode.type === 'destination'
                    ? 'bg-cyan-500/20 text-cyan-400'
                    : 'bg-purple-500/20 text-purple-400'
                }`}
              >
                {hoveredNode.type}
              </span>
            </div>

            <div className="space-y-1 font-mono text-[11px] text-zinc-300">
              <div className="flex justify-between">
                <span className="text-zinc-500">Total Packets:</span>
                <span className="font-bold text-emerald-400">{hoveredNode.packets} pkts</span>
              </div>
              {hoveredNode.outPackets > 0 && (
                <div className="flex justify-between">
                  <span className="text-zinc-500">Outbound:</span>
                  <span>{hoveredNode.outPackets} pkts</span>
                </div>
              )}
              {hoveredNode.inPackets > 0 && (
                <div className="flex justify-between">
                  <span className="text-zinc-500">Inbound:</span>
                  <span>{hoveredNode.inPackets} pkts</span>
                </div>
              )}
              <div className="flex justify-between">
                <span className="text-zinc-500">Active Connections:</span>
                <span>{hoveredNode.connections} flows</span>
              </div>
            </div>

            <div className="pt-2 border-t border-zinc-800/80 flex items-center justify-between text-[10px] text-zinc-400">
              <span>Click node for interactive metadata popover</span>
              <Info size={11} className="text-emerald-400" />
            </div>
          </div>
        )}

        {/* Hover Tooltip for Link */}
        {hoveredLink && (
          <div
            className="absolute z-30 pointer-events-none p-3 bg-zinc-900/95 backdrop-blur-md border border-zinc-700/80 rounded-xl shadow-xl text-xs font-mono space-y-1.5 min-w-[180px] transform -translate-x-1/2 -translate-y-full mb-2"
            style={{
              left: `${Math.max(100, Math.min(hoveredLink.x, (containerRef.current?.clientWidth || 800) - 100))}px`,
              top: `${Math.max(80, hoveredLink.y - 10)}px`,
            }}
          >
            <div className="flex items-center gap-1.5 text-zinc-200 font-bold text-[11px]">
              <span className="text-emerald-400">{hoveredLink.src}</span>
              <ArrowRight size={12} className="text-zinc-500" />
              <span className="text-cyan-400">{hoveredLink.dst}</span>
            </div>
            <div className="flex justify-between text-zinc-400 text-[10px] pt-1 border-t border-zinc-800">
              <span>Protocol: <strong className={getProtocolColor(hoveredLink.protocol).text}>{hoveredLink.protocol}</strong></span>
              <span>Traffic: <strong className="text-emerald-400">{hoveredLink.packets} pkts</strong></span>
            </div>
          </div>
        )}

        {/* Empty state */}
        {renderNodes.length === 0 && (
          <div className="absolute inset-0 flex flex-col items-center justify-center text-zinc-500 space-y-3">
            <Layers size={36} className="text-zinc-700" />
            <p className="text-sm">No IP endpoints match the current filter or scrubber timestamp.</p>
            <button
              onClick={() => {
                setSearchTerm('');
                setRoleFilter('all');
                setSelectedProtocolFilter(null);
                setCurrentTime(maxTime);
                if (onSelectFlow) onSelectFlow(null);
              }}
              className="px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-xs rounded-xl transition-colors font-mono"
            >
              Reset All Filters
            </button>
          </div>
        )}

        {/* SVG Force Canvas */}
        <svg ref={svgRef} className="w-full h-full cursor-crosshair" />
      </div>

      {/* Helpful Hint Footer */}
      <div className="px-5 py-3 bg-zinc-50 dark:bg-zinc-950 border-t border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between text-xs text-zinc-500 gap-2">
        <span className="flex items-center gap-2">
          <Shield size={14} className="text-emerald-500" />
          Click any link line or node peer to filter the Packet Detail List below for that specific flow.
        </span>
        <span className="font-mono text-[11px] text-zinc-400">
          Drag nodes to reposition • Scroll to zoom
        </span>
      </div>
    </div>
  );
};
