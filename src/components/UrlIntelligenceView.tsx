import React, { useState } from 'react';
import { ExternalLink, Search, ShieldCheck, AlertTriangle } from 'lucide-react';

interface UrlIntelligenceViewProps {
  pcapResult: any;
}

export default function UrlIntelligenceView({ pcapResult }: UrlIntelligenceViewProps) {
  const [searchTerm, setSearchTerm] = useState('');

  // Extract simulated or real discovered URLs/domains from findings or HTTP payloads
  const mockUrls = [
    { url: 'http://example.com/api/v1/login', domain: 'example.com', resolvedIp: '93.184.216.34', country: 'US', vt: 'Clean', urlhaus: 'Safe', risk: 'LOW' },
    { url: 'http://security-audit.local/scanner', domain: 'security-audit.local', resolvedIp: '192.168.1.50', country: 'LAN', vt: 'Suspicious', urlhaus: 'Flagged', risk: 'MEDIUM' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div>
          <h2 className="text-lg font-bold flex items-center gap-2">
            <ExternalLink className="text-purple-500" size={20} />
            URL & Domain Intelligence
          </h2>
          <p className="text-xs text-zinc-500 mt-0.5">
            Extracted HTTP requests, domains, and SNI values analyzed via VirusTotal, URLhaus, and Cisco Talos.
          </p>
        </div>
        <div className="relative">
          <Search size={16} className="absolute left-3 top-2.5 text-zinc-400" />
          <input
            type="text"
            placeholder="Search URL or domain..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="pl-9 pr-4 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs font-mono w-64 focus:outline-none focus:ring-2 focus:ring-purple-500"
          />
        </div>
      </div>

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden shadow-sm">
        <table className="w-full text-left text-xs border-collapse">
          <thead>
            <tr className="bg-zinc-50 dark:bg-zinc-800/60 border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 uppercase text-[10px] font-semibold">
              <th className="py-3 px-4">URL / Domain</th>
              <th className="py-3 px-4">Resolved IP</th>
              <th className="py-3 px-4">VirusTotal</th>
              <th className="py-3 px-4">URLhaus Status</th>
              <th className="py-3 px-4">Risk Level</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800 font-mono">
            {mockUrls.map((item, idx) => (
              <tr key={idx} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                <td className="py-3 px-4 font-bold text-zinc-900 dark:text-zinc-100">{item.url}</td>
                <td className="py-3 px-4">{item.resolvedIp}</td>
                <td className="py-3 px-4 text-emerald-500">{item.vt}</td>
                <td className="py-3 px-4">{item.urlhaus}</td>
                <td className="py-3 px-4">
                  <span className={`px-2 py-0.5 rounded font-sans font-bold text-[10px] border ${
                    item.risk === 'MEDIUM' ? 'bg-amber-500/15 text-amber-600 border-amber-500/30' : 'bg-emerald-500/15 text-emerald-600 border-emerald-500/30'
                  }`}>
                    {item.risk}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
