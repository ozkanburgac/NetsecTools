import React from 'react';
import { Server, Activity } from 'lucide-react';

interface ProtocolAnalysisViewProps {
  pcapResult: any;
}

export default function ProtocolAnalysisView({ pcapResult }: ProtocolAnalysisViewProps) {
  const protocols = pcapResult?.protocols || { TCP: 1200, UDP: 450, DNS: 85, HTTP: 320, TLS: 210 };

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <h2 className="text-lg font-bold flex items-center gap-2">
          <Server className="text-blue-500" size={20} />
          Network Protocol Deep Analysis
        </h2>
        <p className="text-xs text-zinc-500 mt-0.5">
          Detailed packet distribution across TCP, UDP, HTTP, HTTPS, DNS, TLS, and transport ports.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {Object.entries(protocols).map(([proto, count]: [string, any], idx) => (
          <div key={idx} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
            <span className="text-xs font-semibold text-zinc-400 uppercase">{proto} Protocol</span>
            <div className="text-2xl font-black text-zinc-900 dark:text-zinc-100">{count.toLocaleString()} packets</div>
          </div>
        ))}
      </div>
    </div>
  );
}
