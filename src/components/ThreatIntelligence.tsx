import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, ShieldCheck, Search, Globe, Server, 
  Activity, Key, RefreshCw, AlertTriangle, CheckCircle2, 
  ExternalLink, Copy, Check, Clock, Database, Shield
} from 'lucide-react';
import { apiClient } from '../utils/api';

export interface ThreatIntelResult {
  target: string;
  timestamp: string;
  reputation: 'Clean' | 'Suspicious' | 'Malicious';
  riskScore: number;
  threatLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  country?: string;
  asn?: string;
  registrar?: string;
  tags: string[];
  scanners: Array<{
    engine: string;
    detected: boolean;
    result: string;
    confidence?: number;
    reports?: number;
  }>;
  resolutions?: string[];
  whois?: string;
}

export default function ThreatIntelligence() {
  const [target, setTarget] = useState('');
  const [apiKey, setApiKey] = useState(() => localStorage.getItem('netsec_threat_apikey') || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ThreatIntelResult | null>(null);
  const [history, setHistory] = useState<ThreatIntelResult[]>(() => {
    const saved = localStorage.getItem('netsec_threat_history');
    return saved ? JSON.parse(saved) : [];
  });
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    localStorage.setItem('netsec_threat_apikey', apiKey);
  }, [apiKey]);

  useEffect(() => {
    localStorage.setItem('netsec_threat_history', JSON.stringify(history));
  }, [history]);

  const handleSearch = async (e?: React.FormEvent, searchTarget?: string) => {
    if (e) e.preventDefault();
    const query = (searchTarget !== undefined ? searchTarget : target).trim();
    if (!query) return;

    setLoading(true);
    setError(null);

    try {
      const res = await apiClient.post('/api/threat-intel/lookup', {
        target: query,
        apiKey: apiKey.trim()
      });

      setResult(res.data);
      setHistory(prev => [res.data, ...prev.filter(item => item.target !== query)].slice(0, 20));
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to perform threat intelligence lookup.');
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20">
                Global Threat Intelligence
              </span>
              <span className="px-2.5 py-1 text-xs font-medium rounded-md bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                IP & Domain Reputation
              </span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-purple-500" size={26} />
              Threat Intelligence & Reputation Lookup
            </h2>
            <p className="text-sm text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Query IP addresses and domains against multi-engine security feeds, threat databases, and vulnerability indicators.
            </p>
          </div>
        </div>
      </div>

      {/* Search & API Key Configuration Bar */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
          <form onSubmit={(e) => handleSearch(e)} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-zinc-700 dark:text-zinc-300 mb-1.5 flex items-center gap-1.5">
                <Search size={14} className="text-purple-500" />
                Target IP Address or Domain Name
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="e.g. 8.8.8.8 or malicious-domain.com"
                  className="flex-1 px-3.5 py-2.5 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-purple-500"
                />
                <button
                  type="submit"
                  disabled={loading || !target.trim()}
                  className="px-5 py-2.5 bg-purple-600 hover:bg-purple-500 text-white rounded-xl text-xs font-bold flex items-center gap-2 transition-colors shadow-sm disabled:opacity-50"
                >
                  {loading ? <RefreshCw className="animate-spin" size={16} /> : <Search size={16} />}
                  Lookup
                </button>
              </div>
            </div>

            <div className="pt-2 border-t border-zinc-100 dark:border-zinc-800 flex items-center gap-4 flex-wrap">
              <div className="flex items-center gap-2 flex-1 min-w-[240px]">
                <Key size={14} className="text-zinc-400" />
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Optional API Key (VirusTotal / AbuseIPDB)"
                  className="w-full px-3 py-1.5 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg text-xs font-mono text-zinc-800 dark:text-zinc-200"
                />
              </div>
              <div className="text-[11px] text-zinc-400">
                Leaves blank to use simulated enrichment feeds.
              </div>
            </div>
          </form>

          {error && (
            <div className="p-3 bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl text-xs flex items-center gap-2">
              <AlertTriangle size={16} />
              {error}
            </div>
          )}
        </div>

        {/* Quick History Sidebar */}
        <div className="lg:col-span-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-3">
          <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <Clock size={16} className="text-purple-500" />
            Recent Searches ({history.length})
          </h3>
          {history.length === 0 ? (
            <div className="text-xs text-zinc-400 py-8 text-center">No recent searches recorded.</div>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {history.map((item, idx) => (
                <div
                  key={idx}
                  onClick={() => {
                    setTarget(item.target);
                    setResult(item);
                  }}
                  className="p-2.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-800/40 text-xs flex items-center justify-between cursor-pointer hover:border-purple-500 transition-colors"
                >
                  <div className="truncate font-mono font-medium text-zinc-800 dark:text-zinc-200">
                    {item.target}
                  </div>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    item.reputation === 'Malicious' ? 'bg-red-500/15 text-red-600' :
                    item.reputation === 'Suspicious' ? 'bg-amber-500/15 text-amber-600' :
                    'bg-emerald-500/15 text-emerald-600'
                  }`}>
                    {item.reputation}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Results Section */}
      {result && (
        <div className="space-y-6 animate-fade-in">
          {/* Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
              <span className="text-[11px] font-bold text-zinc-400 uppercase">Reputation Verdict</span>
              <div className={`text-xl font-black ${
                result.reputation === 'Malicious' ? 'text-red-600 dark:text-red-400' :
                result.reputation === 'Suspicious' ? 'text-amber-600 dark:text-amber-400' :
                'text-emerald-600 dark:text-emerald-400'
              }`}>
                {result.reputation}
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
              <span className="text-[11px] font-bold text-zinc-400 uppercase">Risk Score / 100</span>
              <div className="text-xl font-black text-purple-600 dark:text-purple-400">
                {result.riskScore} / 100
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
              <span className="text-[11px] font-bold text-zinc-400 uppercase">Threat Level</span>
              <div className="text-xl font-black text-zinc-900 dark:text-zinc-100">
                {result.threatLevel}
              </div>
            </div>

            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-1">
              <span className="text-[11px] font-bold text-zinc-400 uppercase">Country / ISP</span>
              <div className="text-sm font-bold text-zinc-800 dark:text-zinc-200 truncate">
                {result.country || 'Unknown'} ({result.asn || 'N/A'})
              </div>
            </div>
          </div>

          {/* Tags & Metadata */}
          {result.tags && result.tags.length > 0 && (
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-3">
              <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">Associated Threat Tags</h3>
              <div className="flex flex-wrap gap-2">
                {result.tags.map((tag, idx) => (
                  <span key={idx} className="px-2.5 py-1 bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20 rounded-lg text-xs font-mono">
                    #{tag}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Structured Scanners Table */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Database size={16} className="text-purple-500" />
              Multi-Engine Security Feed Analysis
            </h3>

            <div className="overflow-x-auto rounded-xl border border-zinc-200 dark:border-zinc-800">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="bg-zinc-50 dark:bg-zinc-800/60 border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 font-semibold uppercase text-[10px]">
                    <th className="py-3 px-4">Security Engine</th>
                    <th className="py-3 px-4">Detection Status</th>
                    <th className="py-3 px-4">Engine Result / Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800 font-mono text-xs">
                  {result.scanners.map((scanner, idx) => (
                    <tr key={idx} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                      <td className="py-3 px-4 font-bold text-zinc-900 dark:text-zinc-100 font-sans">
                        {scanner.engine}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                          scanner.detected ? 'bg-red-500/15 text-red-600' : 'bg-emerald-500/15 text-emerald-600'
                        }`}>
                          {scanner.detected ? 'FLAGGED' : 'CLEAN'}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-zinc-600 dark:text-zinc-300">
                        {scanner.result}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
