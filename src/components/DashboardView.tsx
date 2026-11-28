import React from 'react';
import { 
  ShieldAlert, Activity, Globe, Server, FileText, 
  ShieldCheck, AlertTriangle, ArrowRight, Database, Terminal 
} from 'lucide-react';

interface DashboardViewProps {
  pcapResult: any;
  onNavigate: (tabId: string) => void;
}

const COLORS = ['#10b981', '#3b82f6', '#8b5cf6', '#f59e0b', '#ef4444', '#6366f1'];

export default function DashboardView({ pcapResult, onNavigate }: DashboardViewProps) {
  if (!pcapResult) {
    return (
      <div className="space-y-8">
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-8 relative overflow-hidden shadow-sm">
          <div className="relative z-10 max-w-2xl">
            <span className="px-3 py-1 text-xs font-semibold rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 inline-block mb-3">
              Enterprise SOC & Threat Intelligence Platform
            </span>
            <h2 className="text-3xl font-bold tracking-tight mb-3">Network Forensics Dashboard</h2>
            <p className="text-sm text-zinc-500 dark:text-zinc-400 leading-relaxed mb-6">
              No PCAP capture has been analyzed in the current session. Upload a PCAP or PCAPNG file in the PCAP Analysis module to generate telemetry, threat intelligence feeds, and SOC alerts.
            </p>
            <button
              onClick={() => onNavigate('pcap')}
              className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold flex items-center gap-2 transition-colors shadow-sm"
            >
              <Activity size={16} />
              Open PCAP Analysis Module
              <ArrowRight size={16} />
            </button>
          </div>
          <div className="absolute top-0 right-0 w-96 h-96 bg-emerald-500/5 blur-3xl rounded-full -mr-20 -mt-20 pointer-events-none"></div>
        </div>

        {/* Quick Access Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
            <div className="p-3 bg-blue-500/10 text-blue-500 rounded-xl w-fit">
              <Globe size={22} />
            </div>
            <h3 className="font-bold text-sm">IP & URL Intelligence</h3>
            <p className="text-xs text-zinc-500">Extract and cross-reference discovered endpoints with VirusTotal, Shodan, and AbuseIPDB.</p>
          </div>
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
            <div className="p-3 bg-amber-500/10 text-amber-500 rounded-xl w-fit">
              <ShieldAlert size={22} />
            </div>
            <h3 className="font-bold text-sm">Threat Alerts & Risk</h3>
            <p className="text-xs text-zinc-500">Automated multi-source threat classification with LOW, MEDIUM, HIGH, and CRITICAL indicators.</p>
          </div>
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
            <div className="p-3 bg-purple-500/10 text-purple-500 rounded-xl w-fit">
              <FileText size={22} />
            </div>
            <h3 className="font-bold text-sm">Forensic Reporting</h3>
            <p className="text-xs text-zinc-500">Generate professional audit-ready security reports in PDF, CSV, and JSON formats for stakeholders.</p>
          </div>
        </div>
      </div>
    );
  }

  const protocolData = Object.entries(pcapResult.protocols || {}).map(([name, value]) => ({ name, value }));
  const ipVersionData = Object.entries(pcapResult.ipVersions || {}).map(([name, value]) => ({ name, value }));
  const totalPackets = pcapResult.packetCount || 0;
  const uniqueIps = Object.keys(pcapResult.srcIps || {}).length + Object.keys(pcapResult.dstIps || {}).length;
  const findingsCount = pcapResult.findings?.length || 0;
  const criticalFindings = pcapResult.findings?.filter((f: any) => f.severity === 'High' || f.severity === 'Critical')?.length || 0;

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-sm">
        <div>
          <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
            Active Forensic Telemetry Loaded
          </span>
          <h2 className="text-xl font-bold mt-2">{pcapResult.fileName}</h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            File Size: {(pcapResult.fileSize / (1024 * 1024)).toFixed(2)} MB | Analyzed successfully
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={() => onNavigate('alerts')}
            className="px-4 py-2 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/20 rounded-xl text-xs font-bold flex items-center gap-2 transition-colors"
          >
            <ShieldAlert size={15} />
            {findingsCount} Security Findings
          </button>
          <button
            onClick={() => onNavigate('reports')}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold flex items-center gap-2 transition-colors shadow-sm"
          >
            <FileText size={15} />
            View Reports
          </button>
        </div>
      </div>

      {/* Stats Overview */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
          <span className="text-[11px] font-semibold text-zinc-400 uppercase">Total Packets</span>
          <div className="text-2xl font-black text-zinc-900 dark:text-zinc-100">{totalPackets.toLocaleString()}</div>
        </div>
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
          <span className="text-[11px] font-semibold text-zinc-400 uppercase">Unique Endpoints</span>
          <div className="text-2xl font-black text-blue-600 dark:text-blue-400">{uniqueIps}</div>
        </div>
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
          <span className="text-[11px] font-semibold text-zinc-400 uppercase">Security Findings</span>
          <div className="text-2xl font-black text-amber-600 dark:text-amber-400">{findingsCount}</div>
        </div>
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
          <span className="text-[11px] font-semibold text-zinc-400 uppercase">High/Critical Alerts</span>
          <div className="text-2xl font-black text-red-600 dark:text-red-400">{criticalFindings}</div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Server size={16} className="text-emerald-500" />
            Protocol Distribution
          </h3>
          <div className="space-y-3 pt-2">
            {protocolData.length === 0 ? (
              <div className="text-xs text-zinc-400">No protocol data available</div>
            ) : (
              protocolData.map((item: any, idx: number) => {
                const total = protocolData.reduce((acc, cur: any) => acc + cur.value, 0) || 1;
                const pct = Math.min(100, Math.max(10, (item.value / total) * 100));
                return (
                  <div key={idx} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="font-bold text-zinc-800 dark:text-zinc-200">{item.name}</span>
                      <span className="font-mono text-zinc-500">{item.value} packets ({pct.toFixed(1)}%)</span>
                    </div>
                    <div className="w-full bg-zinc-100 dark:bg-zinc-800 rounded-full h-2 overflow-hidden">
                      <div className="bg-emerald-500 h-2 transition-all" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Globe size={16} className="text-blue-500" />
            IP Version Breakdown
          </h3>
          <div className="space-y-3 pt-2">
            {ipVersionData.length === 0 ? (
              <div className="text-xs text-zinc-400">No IP version data available</div>
            ) : (
              ipVersionData.map((item: any, idx: number) => {
                const total = ipVersionData.reduce((acc, cur: any) => acc + cur.value, 0) || 1;
                const pct = Math.min(100, Math.max(10, (item.value / total) * 100));
                return (
                  <div key={idx} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="font-bold text-zinc-800 dark:text-zinc-200">{item.name}</span>
                      <span className="font-mono text-zinc-500">{item.value} packets ({pct.toFixed(1)}%)</span>
                    </div>
                    <div className="w-full bg-zinc-100 dark:bg-zinc-800 rounded-full h-2 overflow-hidden">
                      <div className="bg-blue-500 h-2 transition-all" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
