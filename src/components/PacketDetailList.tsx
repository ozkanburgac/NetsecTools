import React, { useState, useMemo } from 'react';
import { 
  Search, 
  Filter, 
  ArrowUpDown, 
  ChevronLeft, 
  ChevronRight, 
  Download, 
  X, 
  Shield, 
  ListFilter,
  FileJson,
  FileSpreadsheet,
  ExternalLink,
  Check,
  Clock
} from 'lucide-react';
import { getProtocolColor } from './PcapTrafficFlowGraph';
import { PcapTrafficFilter, TrafficFilterState, INITIAL_TRAFFIC_FILTER_STATE } from './PcapTrafficFilter';

export interface PacketHeader {
  num: number;
  time: number;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: string;
  length: number;
  info: string;
}

export interface PacketDetailListProps {
  packets: PacketHeader[];
  selectedIpFilter?: string | null;
  selectedFlowFilter?: { src: string; dst: string } | null;
  currentTimeFilter?: number | null;
  timeWindowMode?: 'cumulative' | 'window';
  onClearFilter?: () => void;
  onSelectIp?: (ip: string) => void;
  trafficFilterState?: TrafficFilterState;
  onTrafficFilterChange?: (newState: TrafficFilterState) => void;
}

type SortField = 'num' | 'time' | 'srcIp' | 'dstIp' | 'protocol' | 'length';
type SortOrder = 'asc' | 'desc';

export const PacketDetailList: React.FC<PacketDetailListProps> = ({
  packets = [],
  selectedIpFilter = null,
  selectedFlowFilter = null,
  currentTimeFilter = null,
  timeWindowMode = 'cumulative',
  onClearFilter,
  onSelectIp,
  trafficFilterState,
  onTrafficFilterChange,
}) => {
  const [internalFilterState, setInternalFilterState] = useState<TrafficFilterState>(INITIAL_TRAFFIC_FILTER_STATE);
  const [sortField, setSortField] = useState<SortField>('num');
  const [sortOrder, setSortOrder] = useState<SortOrder>('asc');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);

  const activeFilterState = trafficFilterState || internalFilterState;
  const handleFilterChange = (newState: TrafficFilterState) => {
    if (onTrafficFilterChange) {
      onTrafficFilterChange(newState);
    } else {
      setInternalFilterState(newState);
    }
    setCurrentPage(1);
  };

  const handleResetFilters = () => {
    handleFilterChange(INITIAL_TRAFFIC_FILTER_STATE);
    if (onClearFilter) onClearFilter();
  };

  const availableIps = useMemo(() => {
    const set = new Set<string>();
    packets.forEach(p => {
      if (p.srcIp) set.add(p.srcIp);
      if (p.dstIp) set.add(p.dstIp);
    });
    return Array.from(set);
  }, [packets]);

  const availablePorts = useMemo(() => {
    const set = new Set<number>();
    packets.forEach(p => {
      if (p.srcPort) set.add(p.srcPort);
      if (p.dstPort) set.add(p.dstPort);
    });
    return Array.from(set).sort((a, b) => a - b);
  }, [packets]);

  const availableProtocols = useMemo(() => {
    const set = new Set<string>();
    packets.forEach(p => set.add(p.protocol.toUpperCase()));
    return ['All', ...Array.from(set)];
  }, [packets]);

  // Filter packets based on flow selection, IP selection, search term, time scrubbing, and traffic filter state
  const filteredPackets = useMemo(() => {
    return packets.filter((pkt) => {
      // Flow selection filter
      if (selectedFlowFilter) {
        const matchesFlow = 
          (pkt.srcIp === selectedFlowFilter.src && pkt.dstIp === selectedFlowFilter.dst) ||
          (pkt.srcIp === selectedFlowFilter.dst && pkt.dstIp === selectedFlowFilter.src);
        if (!matchesFlow) return false;
      }

      // Selected IP endpoint filter
      if (selectedIpFilter) {
        if (pkt.srcIp !== selectedIpFilter && pkt.dstIp !== selectedIpFilter) {
          return false;
        }
      }

      // Time Slider filter
      if (currentTimeFilter !== null && currentTimeFilter !== undefined) {
        if (timeWindowMode === 'window') {
          if (pkt.time < Math.max(0, currentTimeFilter - 1) || pkt.time > currentTimeFilter) {
            return false;
          }
        } else {
          // Cumulative mode
          if (pkt.time > currentTimeFilter) {
            return false;
          }
        }
      }

      // IP Filter from Traffic Filter Engine
      if (activeFilterState.ip.trim()) {
        const queryIp = activeFilterState.ip.trim().toLowerCase();
        if (activeFilterState.ipDirection === 'src') {
          if (!pkt.srcIp.toLowerCase().includes(queryIp)) return false;
        } else if (activeFilterState.ipDirection === 'dst') {
          if (!pkt.dstIp.toLowerCase().includes(queryIp)) return false;
        } else {
          if (!pkt.srcIp.toLowerCase().includes(queryIp) && !pkt.dstIp.toLowerCase().includes(queryIp)) return false;
        }
      }

      // Port Filter from Traffic Filter Engine
      if (activeFilterState.port.trim()) {
        const portParts = activeFilterState.port.split(',').map(p => parseInt(p.trim(), 10)).filter(p => !isNaN(p));
        if (portParts.length > 0) {
          if (activeFilterState.portDirection === 'src') {
            if (!portParts.includes(pkt.srcPort)) return false;
          } else if (activeFilterState.portDirection === 'dst') {
            if (!portParts.includes(pkt.dstPort)) return false;
          } else {
            if (!portParts.includes(pkt.srcPort) && !portParts.includes(pkt.dstPort)) return false;
          }
        }
      }

      // Protocol Filter
      if (activeFilterState.protocol !== 'All' && pkt.protocol.toUpperCase() !== activeFilterState.protocol.toUpperCase()) {
        return false;
      }

      // Text search
      if (activeFilterState.searchTerm.trim()) {
        const query = activeFilterState.searchTerm.toLowerCase();
        const matchesSearch = 
          pkt.srcIp.toLowerCase().includes(query) ||
          pkt.dstIp.toLowerCase().includes(query) ||
          pkt.protocol.toLowerCase().includes(query) ||
          pkt.info.toLowerCase().includes(query) ||
          String(pkt.srcPort).includes(query) ||
          String(pkt.dstPort).includes(query) ||
          String(pkt.num).includes(query);

        if (!matchesSearch) return false;
      }

      // Packet length min/max filter
      if (activeFilterState.minSize) {
        const min = parseInt(activeFilterState.minSize, 10);
        if (!isNaN(min) && pkt.length < min) return false;
      }

      if (activeFilterState.maxSize) {
        const max = parseInt(activeFilterState.maxSize, 10);
        if (!isNaN(max) && pkt.length > max) return false;
      }

      return true;
    });
  }, [packets, selectedFlowFilter, selectedIpFilter, currentTimeFilter, timeWindowMode, activeFilterState]);

  // Sort packets
  const sortedPackets = useMemo(() => {
    return [...filteredPackets].sort((a, b) => {
      let valA: any = a[sortField];
      let valB: any = b[sortField];

      if (typeof valA === 'string') {
        valA = valA.toLowerCase();
        valB = valB.toLowerCase();
      }

      if (valA < valB) return sortOrder === 'asc' ? -1 : 1;
      if (valA > valB) return sortOrder === 'asc' ? 1 : -1;
      return 0;
    });
  }, [filteredPackets, sortField, sortOrder]);

  // Pagination slice
  const totalPages = Math.max(1, Math.ceil(sortedPackets.length / pageSize));
  const currentPackets = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return sortedPackets.slice(start, start + pageSize);
  }, [sortedPackets, currentPage, pageSize]);

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder(prev => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortOrder('asc');
    }
  };

  const handleExportCsv = () => {
    let csv = `No.,Time (s),Source IP,Source Port,Destination IP,Destination Port,Protocol,Length (Bytes),Info\n`;
    sortedPackets.forEach((p) => {
      csv += `${p.num},${p.time},"${p.srcIp}",${p.srcPort},"${p.dstIp}",${p.dstPort},"${p.protocol}",${p.length},"${p.info.replace(/"/g, '""')}"\n`;
    });

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `pcap_packets_export_${Date.now()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportJson = () => {
    const dataStr = JSON.stringify(sortedPackets, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `pcap_packets_export_${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      {/* Interactive Filtering UI Engine */}
      <PcapTrafficFilter
        filterState={activeFilterState}
        onFilterChange={handleFilterChange}
        onReset={handleResetFilters}
        availableIps={availableIps}
        availablePorts={availablePorts}
        availableProtocols={availableProtocols}
        totalPacketsCount={packets.length}
        matchedPacketsCount={filteredPackets.length}
      />

      {/* Packet Table Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden shadow-sm space-y-0">
        {/* Header Bar */}
        <div className="p-4 sm:p-5 border-b border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-blue-500/10 text-blue-600 dark:text-blue-400 rounded-xl">
              <ListFilter size={18} />
            </div>
            <div>
              <h3 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                Packet Detail Logs
                <span className="px-2 py-0.5 text-[10px] font-mono bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded-full font-normal border border-zinc-200 dark:border-zinc-700">
                  {filteredPackets.length} Packets
                </span>
              </h3>
              <p className="text-xs text-zinc-500">
                Detailed packet header inspection, protocol decode, and payload info
              </p>
            </div>
          </div>

          {/* Export & Pagination Controls */}
          <div className="flex items-center gap-2">
            <button
              onClick={handleExportCsv}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-xl text-xs font-mono font-medium transition-colors flex items-center gap-1.5 border border-zinc-200 dark:border-zinc-700"
              title="Export filtered packet list to CSV"
            >
              <FileSpreadsheet size={13} className="text-emerald-500" />
              CSV
            </button>
            <button
              onClick={handleExportJson}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-xl text-xs font-mono font-medium transition-colors flex items-center gap-1.5 border border-zinc-200 dark:border-zinc-700"
              title="Export filtered packet list to JSON"
            >
              <FileJson size={13} className="text-blue-500" />
              JSON
            </button>
          </div>
        </div>

        {/* Active External Flow/IP Filter Banner */}
        {(selectedFlowFilter || selectedIpFilter || currentTimeFilter !== null) && (
          <div className="p-3 bg-blue-500/10 border-b border-blue-500/20 text-xs flex flex-wrap items-center justify-between gap-2 text-blue-600 dark:text-blue-400 font-mono">
            <div className="flex items-center gap-2">
              <Filter size={14} className="shrink-0" />
              <span>
                {selectedFlowFilter ? (
                  <>
                    Filtering Topology Flow: <strong className="text-emerald-400">{selectedFlowFilter.src}</strong> ➔ <strong className="text-cyan-400">{selectedFlowFilter.dst}</strong>
                  </>
                ) : selectedIpFilter ? (
                  <>
                    Filtering IP Endpoint: <strong className="text-emerald-400">{selectedIpFilter}</strong>
                  </>
                ) : null}

                {currentTimeFilter !== null && (
                  <span className="ml-2 text-zinc-400 border-l border-blue-500/30 pl-2">
                    Time Scrubber: <strong>{currentTimeFilter.toFixed(1)}s</strong> ({timeWindowMode})
                  </span>
                )}
              </span>
            </div>

            {onClearFilter && (
              <button
                onClick={onClearFilter}
                className="px-2.5 py-1 bg-blue-500/20 hover:bg-blue-500/30 text-blue-300 rounded-lg transition-colors flex items-center gap-1 text-[11px] font-bold"
              >
                <X size={12} /> Clear Topology Filter
              </button>
            )}
          </div>
        )}
      </div>

      {/* Packet Table Canvas */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs font-mono border-collapse">
          <thead>
            <tr className="bg-zinc-100 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 uppercase text-[10px] tracking-wider select-none">
              <th 
                onClick={() => handleSort('num')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200 w-16"
              >
                <div className="flex items-center gap-1">
                  # {sortField === 'num' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th 
                onClick={() => handleSort('time')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200 w-24"
              >
                <div className="flex items-center gap-1">
                  Time (s) {sortField === 'time' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th 
                onClick={() => handleSort('srcIp')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200"
              >
                <div className="flex items-center gap-1">
                  Source IP : Port {sortField === 'srcIp' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th 
                onClick={() => handleSort('dstIp')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200"
              >
                <div className="flex items-center gap-1">
                  Destination IP : Port {sortField === 'dstIp' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th 
                onClick={() => handleSort('protocol')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200 w-24"
              >
                <div className="flex items-center gap-1">
                  Protocol {sortField === 'protocol' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th 
                onClick={() => handleSort('length')} 
                className="py-3 px-4 cursor-pointer hover:text-zinc-200 text-right w-24"
              >
                <div className="flex items-center justify-end gap-1">
                  Length {sortField === 'length' && <ArrowUpDown size={11} className="text-emerald-500" />}
                </div>
              </th>

              <th className="py-3 px-4">Info / Packet Decode Details</th>
            </tr>
          </thead>

          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/60">
            {currentPackets.length > 0 ? (
              currentPackets.map((pkt) => {
                const protoInfo = getProtocolColor(pkt.protocol);
                return (
                  <tr 
                    key={pkt.num}
                    className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors group"
                  >
                    <td className="py-2.5 px-4 text-zinc-500">{pkt.num}</td>
                    <td className="py-2.5 px-4 text-zinc-400 font-bold">{pkt.time.toFixed(2)}s</td>

                    {/* Source IP & Port */}
                    <td className="py-2.5 px-4">
                      <span 
                        onClick={() => onSelectIp && onSelectIp(pkt.srcIp)}
                        className="text-emerald-600 dark:text-emerald-400 font-bold hover:underline cursor-pointer flex items-center gap-1"
                        title="Click to view OSINT threat intelligence"
                      >
                        {pkt.srcIp}
                        <span className="text-zinc-500 font-normal text-[11px]">: {pkt.srcPort}</span>
                      </span>
                    </td>

                    {/* Dest IP & Port */}
                    <td className="py-2.5 px-4">
                      <span 
                        onClick={() => onSelectIp && onSelectIp(pkt.dstIp)}
                        className="text-cyan-600 dark:text-cyan-400 font-bold hover:underline cursor-pointer flex items-center gap-1"
                        title="Click to view OSINT threat intelligence"
                      >
                        {pkt.dstIp}
                        <span className="text-zinc-500 font-normal text-[11px]">: {pkt.dstPort}</span>
                      </span>
                    </td>

                    {/* Protocol Badge */}
                    <td className="py-2.5 px-4">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${protoInfo.bg} ${protoInfo.text} ${protoInfo.border}`}>
                        {pkt.protocol}
                      </span>
                    </td>

                    {/* Length */}
                    <td className="py-2.5 px-4 text-right text-zinc-300 font-bold">
                      {pkt.length} B
                    </td>

                    {/* Info string */}
                    <td className="py-2.5 px-4 text-zinc-400 max-w-md truncate" title={pkt.info}>
                      {pkt.info}
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={7} className="py-8 text-center text-zinc-500 italic">
                  No packets match the current filter criteria.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <div className="p-4 border-t border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs font-mono text-zinc-500">
        <div className="flex items-center gap-4">
          <div>
            Showing <strong>{sortedPackets.length > 0 ? (currentPage - 1) * pageSize + 1 : 0}</strong> to{' '}
            <strong>{Math.min(sortedPackets.length, currentPage * pageSize)}</strong> of{' '}
            <strong>{sortedPackets.length}</strong> packets
          </div>
          <div className="flex items-center gap-1.5 text-[11px]">
            <span>Rows:</span>
            <select
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setCurrentPage(1);
              }}
              className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200 font-mono outline-none"
            >
              <option value={10}>10</option>
              <option value={15}>15</option>
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
            </select>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
            disabled={currentPage === 1}
            className="p-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-40 transition-colors"
          >
            <ChevronLeft size={16} />
          </button>
          <span>Page {currentPage} of {totalPages}</span>
          <button
            onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
            disabled={currentPage === totalPages}
            className="p-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800 disabled:opacity-40 transition-colors"
          >
            <ChevronRight size={16} />
          </button>
        </div>
      </div>
    </div>
  );
};
