import React from 'react';
import { Shield, CheckCircle2, AlertTriangle, Key } from 'lucide-react';

export default function ThreatIntelligenceView() {
  const providers = [
    { name: 'VirusTotal API', status: 'Connected / Active', latency: '124ms', tier: 'Enterprise' },
    { name: 'Shodan API', status: 'Connected / Active', latency: '98ms', tier: 'Developer' },
    { name: 'AbuseIPDB', status: 'Connected / Active', latency: '145ms', tier: 'Standard' },
    { name: 'IPinfo', status: 'Connected / Active', latency: '82ms', tier: 'Standard' },
    { name: 'GreyNoise', status: 'Ready', latency: 'N/A', tier: 'Community' },
    { name: 'ANY.RUN Sandbox', status: 'API Configured', latency: '210ms', tier: 'Analyst' },
  ];

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <h2 className="text-lg font-bold flex items-center gap-2">
          <Shield className="text-purple-500" size={20} />
          Threat Intelligence Integrations & API Status
        </h2>
        <p className="text-xs text-zinc-500 mt-0.5">
          Centralized status and rate limit monitoring for external security intelligence providers.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {providers.map((p, idx) => (
          <div key={idx} className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="font-bold text-sm">{p.name}</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-500 border border-emerald-500/20 flex items-center gap-1">
                <CheckCircle2 size={11} />
                {p.status}
              </span>
            </div>
            <div className="text-xs text-zinc-400 space-y-1">
              <div>API Tier: <span className="text-zinc-200 font-medium">{p.tier}</span></div>
              <div>Response Latency: <span className="text-zinc-200 font-medium">{p.latency}</span></div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
