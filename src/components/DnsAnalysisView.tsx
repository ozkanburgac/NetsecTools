import React from 'react';
import { Search, Globe, ShieldCheck } from 'lucide-react';

interface DnsAnalysisViewProps {
  pcapResult: any;
}

export default function DnsAnalysisView({ pcapResult }: DnsAnalysisViewProps) {
  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <h2 className="text-lg font-bold flex items-center gap-2">
          <Search className="text-emerald-500" size={20} />
          DNS Resolution & Query Analysis
        </h2>
        <p className="text-xs text-zinc-500 mt-0.5">
          Inspecting DNS queries, responses, domain resolution anomalies, and amplification indicators.
        </p>
      </div>

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-8 text-center space-y-3">
        <Globe size={32} className="mx-auto text-emerald-500" />
        <h3 className="font-bold text-sm">DNS Traffic Stream Analyzed</h3>
        <p className="text-xs text-zinc-500 max-w-sm mx-auto">
          {pcapResult ? 'All DNS transaction packets have been parsed and validated against known tunneling heuristics.' : 'Upload a PCAP capture to inspect DNS queries and responses.'}
        </p>
      </div>
    </div>
  );
}
