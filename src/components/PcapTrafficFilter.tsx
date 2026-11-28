import React, { useState } from 'react';
import { 
  Search, 
  Filter, 
  X, 
  RotateCcw, 
  SlidersHorizontal, 
  ShieldAlert, 
  Globe, 
  Radio, 
  Cpu, 
  ArrowRightLeft,
  Check,
  ChevronDown,
  Sparkles
} from 'lucide-react';

export interface TrafficFilterState {
  ip: string;
  ipDirection: 'any' | 'src' | 'dst';
  port: string;
  portDirection: 'any' | 'src' | 'dst';
  protocol: string;
  searchTerm: string;
  minSize: string;
  maxSize: string;
}

export const INITIAL_TRAFFIC_FILTER_STATE: TrafficFilterState = {
  ip: '',
  ipDirection: 'any',
  port: '',
  portDirection: 'any',
  protocol: 'All',
  searchTerm: '',
  minSize: '',
  maxSize: ''
};

interface PcapTrafficFilterProps {
  filterState: TrafficFilterState;
  onFilterChange: (newState: TrafficFilterState) => void;
  onReset: () => void;
  availableIps?: string[];
  availablePorts?: (number | string)[];
  availableProtocols?: string[];
  totalPacketsCount: number;
  matchedPacketsCount: number;
}

export const PcapTrafficFilter: React.FC<PcapTrafficFilterProps> = ({
  filterState,
  onFilterChange,
  onReset,
  availableIps = ['192.168.1.100', '142.250.190.46', '8.8.8.8', '10.0.0.15', '172.16.0.4'],
  availablePorts = [80, 443, 53, 22, 445, 3306, 54321],
  availableProtocols = ['All', 'TCP', 'UDP', 'ICMP', 'HTTPS', 'HTTP', 'DNS', 'SMB', 'ARP'],
  totalPacketsCount = 0,
  matchedPacketsCount = 0,
}) => {
  const [expandedAdvanced, setExpandedAdvanced] = useState(false);

  const hasActiveFilters = 
    Boolean(filterState.ip.trim()) ||
    Boolean(filterState.port.trim()) ||
    filterState.protocol !== 'All' ||
    Boolean(filterState.searchTerm.trim()) ||
    Boolean(filterState.minSize.trim()) ||
    Boolean(filterState.maxSize.trim());

  const handleChange = <K extends keyof TrafficFilterState>(key: K, value: TrafficFilterState[K]) => {
    onFilterChange({
      ...filterState,
      [key]: value
    });
  };

  const applyPreset = (preset: {
    ip?: string;
    port?: string;
    protocol?: string;
    portDirection?: 'any' | 'src' | 'dst';
  }) => {
    onFilterChange({
      ...filterState,
      ip: preset.ip !== undefined ? preset.ip : filterState.ip,
      port: preset.port !== undefined ? preset.port : filterState.port,
      protocol: preset.protocol !== undefined ? preset.protocol : filterState.protocol,
      portDirection: preset.portDirection || filterState.portDirection
    });
  };

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-4">
      {/* Top Header Row with Active Count & Quick Reset */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-zinc-100 dark:border-zinc-800">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-xl">
            <Filter size={18} />
          </div>
          <div>
            <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              Traffic Logs Filter Engine
              <span className="px-2 py-0.5 text-[11px] font-mono font-medium bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 rounded-md border border-emerald-500/20">
                {matchedPacketsCount} of {totalPacketsCount} Packets Matched
              </span>
            </h4>
            <p className="text-xs text-zinc-500">Filter packet capture records by IP endpoint, port, protocol, size, or payload string</p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setExpandedAdvanced(!expandedAdvanced)}
            className={`px-3 py-1.5 text-xs font-medium rounded-xl border transition-colors flex items-center gap-1.5 ${
              expandedAdvanced 
                ? 'bg-zinc-100 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 border-zinc-300 dark:border-zinc-700' 
                : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:text-zinc-900 dark:hover:text-zinc-100'
            }`}
          >
            <SlidersHorizontal size={13} />
            <span>Advanced Filters</span>
            <ChevronDown size={13} className={`transition-transform duration-200 ${expandedAdvanced ? 'rotate-180' : ''}`} />
          </button>

          {hasActiveFilters && (
            <button
              onClick={onReset}
              className="px-3 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 rounded-xl transition-colors flex items-center gap-1.5"
              title="Reset all filter parameters"
            >
              <RotateCcw size={13} />
              <span>Clear Filters</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Filter Grid (IP, Port, Protocol, Search) */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* 1. IP Address Filter */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
              <Globe size={13} className="text-emerald-500" />
              IP Address
            </label>
            <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-950 p-0.5 rounded-lg text-[10px] font-mono">
              <button
                type="button"
                onClick={() => handleChange('ipDirection', 'any')}
                className={`px-1.5 py-0.5 rounded ${filterState.ipDirection === 'any' ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Any
              </button>
              <button
                type="button"
                onClick={() => handleChange('ipDirection', 'src')}
                className={`px-1.5 py-0.5 rounded ${filterState.ipDirection === 'src' ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Src
              </button>
              <button
                type="button"
                onClick={() => handleChange('ipDirection', 'dst')}
                className={`px-1.5 py-0.5 rounded ${filterState.ipDirection === 'dst' ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Dst
              </button>
            </div>
          </div>
          <div className="relative">
            <input
              type="text"
              value={filterState.ip}
              onChange={(e) => handleChange('ip', e.target.value)}
              placeholder="e.g. 192.168.1.100 or 8.8.8.8"
              className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
            {filterState.ip && (
              <button
                onClick={() => handleChange('ip', '')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
              >
                <X size={13} />
              </button>
            )}
          </div>
        </div>

        {/* 2. Port Filter */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
              <Radio size={13} className="text-blue-500" />
              Port Number
            </label>
            <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-950 p-0.5 rounded-lg text-[10px] font-mono">
              <button
                type="button"
                onClick={() => handleChange('portDirection', 'any')}
                className={`px-1.5 py-0.5 rounded ${filterState.portDirection === 'any' ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Any
              </button>
              <button
                type="button"
                onClick={() => handleChange('portDirection', 'src')}
                className={`px-1.5 py-0.5 rounded ${filterState.portDirection === 'src' ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Src
              </button>
              <button
                type="button"
                onClick={() => handleChange('portDirection', 'dst')}
                className={`px-1.5 py-0.5 rounded ${filterState.portDirection === 'dst' ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 font-bold shadow-xs' : 'text-zinc-500'}`}
              >
                Dst
              </button>
            </div>
          </div>
          <div className="relative">
            <input
              type="text"
              value={filterState.port}
              onChange={(e) => handleChange('port', e.target.value)}
              placeholder="e.g. 80, 443, 53, 22"
              className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
            {filterState.port && (
              <button
                onClick={() => handleChange('port', '')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
              >
                <X size={13} />
              </button>
            )}
          </div>
        </div>

        {/* 3. Protocol Selector */}
        <div className="space-y-1.5">
          <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
            <Cpu size={13} className="text-purple-500" />
            Protocol Filter
          </label>
          <select
            value={filterState.protocol}
            onChange={(e) => handleChange('protocol', e.target.value)}
            className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 outline-none focus:ring-2 focus:ring-emerald-500"
          >
            {availableProtocols.map(proto => (
              <option key={proto} value={proto}>{proto === 'All' ? 'All Protocols' : proto}</option>
            ))}
          </select>
        </div>

        {/* 4. Search Terms */}
        <div className="space-y-1.5">
          <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
            <Search size={13} className="text-amber-500" />
            Payload / Text Search
          </label>
          <div className="relative">
            <input
              type="text"
              value={filterState.searchTerm}
              onChange={(e) => handleChange('searchTerm', e.target.value)}
              placeholder="Search GET, Basic, TLS, SYN, etc..."
              className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
            {filterState.searchTerm && (
              <button
                onClick={() => handleChange('searchTerm', '')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
              >
                <X size={13} />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Advanced Filter Expansion (Packet Sizes & Fine-grained controls) */}
      {expandedAdvanced && (
        <div className="pt-3 border-t border-zinc-100 dark:border-zinc-800 grid grid-cols-1 sm:grid-cols-2 gap-4 animate-in fade-in duration-150">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Min Packet Length (Bytes)</label>
            <input
              type="number"
              value={filterState.minSize}
              onChange={(e) => handleChange('minSize', e.target.value)}
              placeholder="Min bytes (e.g. 64)"
              className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Max Packet Length (Bytes)</label>
            <input
              type="number"
              value={filterState.maxSize}
              onChange={(e) => handleChange('maxSize', e.target.value)}
              placeholder="Max bytes (e.g. 1500)"
              className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
          </div>
        </div>
      )}

      {/* Quick Filter Presets & Available IP Chips */}
      <div className="pt-2 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-zinc-500 font-medium flex items-center gap-1">
            <Sparkles size={12} className="text-amber-500" /> Quick Presets:
          </span>
          
          <button
            type="button"
            onClick={() => applyPreset({ port: '80,443', protocol: 'All' })}
            className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/10 hover:text-emerald-600 dark:hover:text-emerald-400 text-zinc-700 dark:text-zinc-300 rounded-lg text-[11px] font-mono transition-colors border border-zinc-200 dark:border-zinc-700"
          >
            Web Traffic (80/443)
          </button>

          <button
            type="button"
            onClick={() => applyPreset({ port: '53', protocol: 'DNS' })}
            className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-purple-500/10 hover:text-purple-600 dark:hover:text-purple-400 text-zinc-700 dark:text-zinc-300 rounded-lg text-[11px] font-mono transition-colors border border-zinc-200 dark:border-zinc-700"
          >
            DNS Queries (53)
          </button>

          <button
            type="button"
            onClick={() => applyPreset({ port: '22,445,3389,21' })}
            className="px-2.5 py-1 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 rounded-lg text-[11px] font-mono transition-colors border border-red-500/20 font-semibold"
          >
            High Risk Ports (22,445,3389)
          </button>
        </div>

        {/* Quick IP selector chips */}
        {availableIps.length > 0 && (
          <div className="flex flex-wrap items-center gap-1">
            <span className="text-[11px] text-zinc-500">Top IPs:</span>
            {availableIps.slice(0, 4).map(ip => (
              <button
                key={ip}
                type="button"
                onClick={() => handleChange('ip', filterState.ip === ip ? '' : ip)}
                className={`px-2 py-0.5 rounded text-[11px] font-mono transition-colors border ${
                  filterState.ip === ip
                    ? 'bg-emerald-500 text-white border-emerald-600 font-bold'
                    : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700 hover:text-zinc-900 dark:hover:text-zinc-100'
                }`}
              >
                {ip}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Active Filter Tags Bar */}
      {hasActiveFilters && (
        <div className="pt-2 border-t border-zinc-100 dark:border-zinc-800 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[11px] text-zinc-500 font-medium">Active Filters:</span>

          {filterState.ip && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 rounded-lg font-mono text-[11px]">
              <span>IP ({filterState.ipDirection}): {filterState.ip}</span>
              <button onClick={() => handleChange('ip', '')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}

          {filterState.port && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20 rounded-lg font-mono text-[11px]">
              <span>Port ({filterState.portDirection}): {filterState.port}</span>
              <button onClick={() => handleChange('port', '')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}

          {filterState.protocol !== 'All' && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20 rounded-lg font-mono text-[11px]">
              <span>Protocol: {filterState.protocol}</span>
              <button onClick={() => handleChange('protocol', 'All')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}

          {filterState.searchTerm && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20 rounded-lg font-mono text-[11px]">
              <span>Search: "{filterState.searchTerm}"</span>
              <button onClick={() => handleChange('searchTerm', '')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}

          {filterState.minSize && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono text-[11px]">
              <span>Min Size: {filterState.minSize}B</span>
              <button onClick={() => handleChange('minSize', '')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}

          {filterState.maxSize && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 rounded-lg font-mono text-[11px]">
              <span>Max Size: {filterState.maxSize}B</span>
              <button onClick={() => handleChange('maxSize', '')} className="hover:text-red-400"><X size={12} /></button>
            </span>
          )}
        </div>
      )}
    </div>
  );
};
