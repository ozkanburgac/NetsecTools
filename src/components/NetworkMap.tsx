import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { Plus, Terminal, RefreshCw, Trash2, Activity, Search, Server, Calculator } from 'lucide-react';
import { apiClient } from '../utils/api';

function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

interface Node extends d3.SimulationNodeDatum {
  id: string;
  group: number;
  status: 'online' | 'offline' | 'scanning' | 'unknown';
  radius: number;
}

interface Link extends d3.SimulationLinkDatum<Node> {
  source: string | Node;
  target: string | Node;
  value: number;
}

export default function NetworkMap({ onScanAction }: { onScanAction?: (tool: string, target: string) => void }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [nodes, setNodes] = useState<Node[]>([
    { id: 'localhost', group: 1, status: 'online', radius: 24 }
  ]);
  const [links, setLinks] = useState<Link[]>([]);
  const [targetInput, setTargetInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [contextMenu, setContextMenu] = useState<{x: number, y: number, nodeId: string} | null>(null);
  const simulationRef = useRef<d3.Simulation<Node, undefined> | null>(null);

  useEffect(() => {
    const handleGlobalClick = () => setContextMenu(null);
    window.addEventListener('click', handleGlobalClick);
    return () => window.removeEventListener('click', handleGlobalClick);
  }, []);

  const clearAll = () => {
    setNodes([{ id: 'localhost', group: 1, status: 'online', radius: 24 }]);
    setLinks([]);
    setTargetInput('');
  };

  const refreshNodeStatus = async (nodeId: string) => {
    setContextMenu(null); // Close menu immediately
    setNodes(prev => prev.map(n => n.id === nodeId ? { ...n, status: 'scanning' } : n));
    try {
      const res = await apiClient.post('/api/ping', { host: nodeId, count: 1 });
      const data = res.data;
      setNodes(prev => prev.map(n => 
        n.id === nodeId ? { ...n, status: data.alive ? 'online' : 'offline' } : n
      ));
    } catch (err) {
      setNodes(prev => prev.map(n => 
        n.id === nodeId ? { ...n, status: 'offline' } : n
      ));
    }
  };

  const addTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetInput.trim()) return;

    const newTarget = targetInput.toLowerCase().trim();
    if (nodes.some(n => n.id === newTarget)) {
       setTargetInput('');
       return; 
    }

    const newNode: Node = {
      id: newTarget,
      group: 2,
      status: 'scanning',
      radius: 16
    };

    const newLink: Link = {
      source: 'localhost',
      target: newTarget,
      value: 1
    };

    setNodes(prev => [...prev, newNode]);
    setLinks(prev => [...prev, newLink]);
    setTargetInput('');
    setIsScanning(true);

    try {
      const res = await apiClient.post('/api/ping', { host: newTarget, count: 1 });
      const data = res.data;
      
      setNodes(prev => prev.map(n => 
        n.id === newTarget 
          ? { ...n, status: data.alive ? 'online' : 'offline' }
          : n
      ));
    } catch (err) {
      setNodes(prev => prev.map(n => 
        n.id === newTarget 
          ? { ...n, status: 'offline' }
          : n
      ));
    } finally {
      setIsScanning(false);
    }
  };

  useEffect(() => {
    if (!containerRef.current) return;
    
    const width = containerRef.current.clientWidth;
    const height = 400;

    d3.select(containerRef.current).select('svg').remove();

    const svg = d3.select(containerRef.current)
      .append('svg')
      .attr('width', '100%')
      .attr('height', height)
      .attr('viewBox', [0, 0, width, height]);

    const colors = {
      online: '#10b981', // emerald-500
      offline: '#ef4444', // red-500
      scanning: '#f59e0b', // amber-500
      unknown: '#71717a', // zinc-500
      localhost: '#3b82f6' // blue-500
    };

    const simulation = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id((d: any) => d.id).distance(120))
      .force('charge', d3.forceManyBody().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius((d: any) => d.radius + 10));

    simulationRef.current = simulation;

    const link = svg.append('g')
      .attr('stroke', '#a1a1aa')
      .attr('stroke-opacity', 0.6)
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke-width', 2);

    const node = svg.append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .call(d3.drag<any, any>()
        .on('start', dragstarted)
        .on('drag', dragged)
        .on('end', dragended))
      .on('contextmenu', (event, d: any) => {
        event.preventDefault();
        setContextMenu({
          x: event.clientX,
          y: event.clientY,
          nodeId: d.id
        });
      })
      .on('mouseenter', (event, d: any) => {
        if (d.id !== 'localhost') {
           link.filter((l: any) => l.target.id === d.id || l.source.id === d.id)
               .attr('stroke', colors.localhost)
               .attr('stroke-width', 3)
               .attr('stroke-opacity', 1);
        }
      })
      .on('mouseleave', (event, d: any) => {
        if (d.id !== 'localhost') {
           link.filter((l: any) => l.target.id === d.id || l.source.id === d.id)
               .attr('stroke', '#a1a1aa')
               .attr('stroke-width', 2)
               .attr('stroke-opacity', 0.6);
        }
      });

    // Outer ring for pulsing effect
    node.append('circle')
      .attr('class', 'pulse-ring')
      .attr('r', (d: any) => d.radius + 4)
      .attr('fill', 'none')
      .attr('stroke', (d: Node) => d.id === 'localhost' ? colors.localhost : colors[d.status])
      .attr('stroke-width', 2)
      .attr('opacity', 0.6);

    // Inner circle
    node.append('circle')
      .attr('r', (d: any) => d.radius)
      .attr('fill', (d: Node) => d.id === 'localhost' ? colors.localhost : colors[d.status])
      .attr('stroke', '#fff')
      .attr('stroke-width', 1.5);

    node.append('text')
      .text((d: any) => d.id)
      .attr('x', 0)
      .attr('y', (d: any) => d.radius + 15)
      .attr('text-anchor', 'middle')
      .attr('fill', 'currentColor')
      .attr('class', 'text-xs font-medium dark:fill-zinc-300 fill-zinc-700 pointer-events-none');

    // Add scanning animation for scanning nodes
    svg.selectAll('.pulse-ring')
      .filter((d: any) => d.status === 'scanning')
      .style('transform-origin', 'center')
      .style('animation', 'ping 1.5s cubic-bezier(0, 0, 0.2, 1) infinite');

    simulation.on('tick', () => {
      link
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y);

      node.attr('transform', (d: any) => {
        // Keep nodes within bounds
        const radius = d.radius;
        d.x = Math.max(radius, Math.min(width - radius, d.x));
        d.y = Math.max(radius, Math.min(height - radius, d.y));
        return `translate(${d.x},${d.y})`;
      });
    });

    function dragstarted(event: any) {
      if (!event.active) simulation.alphaTarget(0.3).restart();
      event.subject.fx = event.subject.x;
      event.subject.fy = event.subject.y;
    }

    function dragged(event: any) {
      event.subject.fx = event.x;
      event.subject.fy = event.y;
    }

    function dragended(event: any) {
      if (!event.active) simulation.alphaTarget(0);
      event.subject.fx = null;
      event.subject.fy = null;
    }

    return () => {
      simulation.stop();
    };

  }, [nodes, links]);

  // Handle resize
  useEffect(() => {
    const handleResize = () => {
       if (simulationRef.current) {
          simulationRef.current.alpha(1).restart();
       }
    };
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm overflow-hidden flex flex-col items-stretch space-y-4 relative">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h3 className="text-xl font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <Terminal size={20} className="text-emerald-500" />
            Network Map
          </h3>
          <p className="text-sm text-zinc-500 dark:text-zinc-400 mt-1">
            Visual map of scan targets and connectivity status
          </p>
        </div>
        
        <div className="flex gap-2 min-w-[300px]">
          <form onSubmit={addTarget} className="flex flex-1">
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="Add target (e.g., example.com)"
              className="flex-1 min-w-0 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-l-xl px-4 py-2 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
            />
            <button 
              type="submit"
              disabled={!targetInput.trim() || isScanning}
              className="bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 disabled:hover:bg-emerald-600 text-white px-4 py-2 rounded-r-xl transition-colors flex items-center gap-2 font-medium text-sm whitespace-nowrap"
            >
              {isScanning ? <RefreshCw size={18} className="animate-spin" /> : <Plus size={18} />}
              Add
            </button>
          </form>
          <button 
            onClick={clearAll}
            disabled={nodes.length <= 1 || isScanning}
            className="bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-800 dark:hover:bg-zinc-700 disabled:opacity-50 text-zinc-700 dark:text-zinc-300 px-4 py-2 rounded-xl transition-colors flex items-center gap-2 font-medium text-sm whitespace-nowrap"
            title="Clear All Targets"
          >
            <Trash2 size={16} />
            Clear
          </button>
        </div>
      </div>

      <div className="border border-zinc-200 dark:border-zinc-800 rounded-2xl bg-zinc-50 dark:bg-zinc-950/50 flex-1 relative flex items-center justify-center min-h-[400px]">
        <div ref={containerRef} className="w-full h-full absolute inset-0 text-zinc-800 dark:text-zinc-200" />
        
        {/* Legend */}
        <div className="absolute top-4 right-4 bg-white/80 dark:bg-zinc-900/80 backdrop-blur-sm border border-zinc-200 dark:border-zinc-800 rounded-lg p-3 text-xs flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-blue-500 border border-white"></span>
            <span className="text-zinc-600 dark:text-zinc-300">Local Node</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-emerald-500 border border-white"></span>
            <span className="text-zinc-600 dark:text-zinc-300">Online</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-red-500 border border-white"></span>
            <span className="text-zinc-600 dark:text-zinc-300">Offline</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-amber-500 border border-white animate-pulse"></span>
            <span className="text-zinc-600 dark:text-zinc-300">Scanning</span>
          </div>
        </div>

        {/* Context Menu */}
        {contextMenu && (
          <div 
            className="fixed z-50 bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg shadow-xl py-1 w-48 font-medium text-sm text-zinc-700 dark:text-zinc-200 overflow-hidden"
            style={{ top: contextMenu.y, left: contextMenu.x }}
          >
            <div className="px-3 py-2 border-b border-zinc-100 dark:border-zinc-700/50 flex flex-col">
              <span className="text-xs text-zinc-500 dark:text-zinc-400">Target</span>
              <span className="truncate">{contextMenu.nodeId}</span>
            </div>
            <button 
              className="w-full text-left px-4 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700 flex items-center gap-2 transition-colors disabled:opacity-50"
              disabled={contextMenu.nodeId === 'localhost'}
              onClick={(e) => {
                e.preventDefault();
                if (contextMenu.nodeId !== 'localhost') {
                  refreshNodeStatus(contextMenu.nodeId);
                }
              }}
            >
              <RefreshCw size={16} />
              Refresh Status
            </button>
            <button 
              className="w-full text-left px-4 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700 flex items-center gap-2 transition-colors disabled:opacity-50"
              disabled={contextMenu.nodeId === 'localhost'}
              onClick={(e) => {
                e.preventDefault();
                if (onScanAction && contextMenu.nodeId !== 'localhost') {
                  onScanAction('ping', contextMenu.nodeId);
                }
              }}
            >
              <Activity size={16} />
              Ping
            </button>
            <button 
              className="w-full text-left px-4 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700 flex items-center gap-2 transition-colors disabled:opacity-50"
              disabled={contextMenu.nodeId === 'localhost'}
              onClick={(e) => {
                e.preventDefault();
                if (onScanAction && contextMenu.nodeId !== 'localhost') {
                  onScanAction('nmap', contextMenu.nodeId);
                }
              }}
            >
              <Search size={16} />
              Nmap Scan
            </button>
            <button 
              className="w-full text-left px-4 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700 flex items-center gap-2 transition-colors disabled:opacity-50"
              disabled={contextMenu.nodeId === 'localhost'}
              onClick={(e) => {
                e.preventDefault();
                if (onScanAction && contextMenu.nodeId !== 'localhost') {
                  onScanAction('portscan', contextMenu.nodeId);
                }
              }}
            >
              <Server size={16} />
              Port Scan
            </button>
            <button 
              className="w-full text-left px-4 py-2 hover:bg-zinc-100 dark:hover:bg-zinc-700 flex items-center gap-2 transition-colors disabled:opacity-50"
              disabled={contextMenu.nodeId === 'localhost'}
              onClick={(e) => {
                e.preventDefault();
                if (onScanAction && contextMenu.nodeId !== 'localhost') {
                  onScanAction('ipcalc', contextMenu.nodeId);
                }
              }}
            >
              <Calculator size={16} />
              Show Subnet Info
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
