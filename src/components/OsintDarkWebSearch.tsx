import React, { useMemo, useState } from 'react';
import {
  Eye,
  Search,
  Loader2,
  ShieldAlert,
  Copy,
  Check,
  Network,
  ExternalLink,
  AlertTriangle,
  Info,
  Clock,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import type {
  DarkWebFinding,
  DarkWebSearchResponse,
  DarkWebSourceId,
  OsintGraphEntity,
} from '../types/osint';

const DARK_WEB_SOURCES: Array<{ id: DarkWebSourceId; label: string; desc: string }> = [
  { id: 'ahmia_onion_index', label: 'Ahmia.fi Tor Index', desc: 'Clearnet .onion hidden service search index' },
  { id: 'ransomware_live', label: 'Ransomware.live Leaks', desc: 'Public ransomware group extortion leak monitor' },
  { id: 'xposed_breaches', label: 'XposedOrNot Breaches', desc: 'Public email credential breach corpus' },
  { id: 'abusech_darknet_iocs', label: 'Abuse.ch Darknet IOCs', desc: 'URLhaus & C2 malware distribution indicators' },
  { id: 'tor_exit_nodes', label: 'Tor Exit Node List', desc: 'Official Tor Project relay exit correlation' },
];

const EXAMPLE_QUERIES = [
  { label: 'Domain mention (cloudflare.com)', value: 'cloudflare.com' },
  { label: 'Keyword (ransomware)', value: 'ransomware' },
  { label: 'Email exposure (test@example.com)', value: 'test@example.com' },
  { label: 'IP Tor Exit check (185.220.101.1)', value: '185.220.101.1' },
];

interface OsintDarkWebSearchProps {
  defaultQuery?: string;
  onAddEntitiesToGraph: (entities: OsintGraphEntity[], rootQuery?: string) => void;
}

export default function OsintDarkWebSearch({ defaultQuery, onAddEntitiesToGraph }: OsintDarkWebSearchProps) {
  const { showToast } = useToast();

  const [query, setQuery] = useState(defaultQuery || '');
  const [selectedSources, setSelectedSources] = useState<DarkWebSourceId[]>(DARK_WEB_SOURCES.map((s) => s.id));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [response, setResponse] = useState<DarkWebSearchResponse | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const toggleSource = (id: DarkWebSourceId) => {
    setSelectedSources((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((x) => x !== id) : prev) : [...prev, id]
    );
  };

  const handleSearch = async (e?: React.FormEvent, overrideQuery?: string) => {
    if (e) e.preventDefault();
    const target = (overrideQuery !== undefined ? overrideQuery : query).trim();
    if (!target) return;

    setLoading(true);
    setError(null);
    setCategoryFilter('all');

    try {
      const res = await apiClient.post<DarkWebSearchResponse>('/api/osint/darkweb-search', {
        query: target,
        sources: selectedSources,
      });
      setResponse(res.data);
    } catch (err: any) {
      setError(err.response?.data?.error || err.message || 'Dark Web intelligence search failed');
    } finally {
      setLoading(false);
    }
  };

  const filteredResults = useMemo(() => {
    if (!response) return [];
    if (categoryFilter === 'all') return response.results;
    return response.results.filter((r) => r.category === categoryFilter);
  }, [response, categoryFilter]);

  const categories = useMemo(() => {
    if (!response) return [];
    return Array.from(new Set(response.results.map((r) => r.category)));
  }, [response]);

  const copyOnion = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
    showToast('Copied indicator to clipboard.', 'info');
  };

  const pushFindingToGraph = (finding: DarkWebFinding) => {
    const isOnion = Boolean(finding.onionAddress);
    const val = finding.onionAddress ? finding.onionAddress.split('/')[0] : finding.title;
    const entity: OsintGraphEntity = {
      id: `dw-ent-${finding.id}`,
      type: isOnion ? 'onion' : finding.category === 'Malware / C2' ? 'threat_ioc' : 'breach',
      label: finding.title.slice(0, 44),
      value: val,
      source: finding.sourceLabel,
      riskLevel:
        finding.severity === 'critical'
          ? 'Critical'
          : finding.severity === 'high'
          ? 'High'
          : finding.severity === 'medium'
          ? 'Medium'
          : 'Low',
      properties: {
        category: finding.category,
        matchedIndicator: finding.matchedIndicator,
        ...(finding.discoveredAt ? { discoveredAt: finding.discoveredAt } : {}),
      },
      discoveredAt: new Date().toISOString(),
    };
    onAddEntitiesToGraph([entity], response?.query);
    showToast(`Added "${finding.title.slice(0, 36)}" to Entity Graph.`, 'success');
  };

  const severityLabelClass = (sev: DarkWebFinding['severity']) => {
    switch (sev) {
      case 'critical':
        return 'text-red-600 dark:text-red-400 font-semibold';
      case 'high':
        return 'text-orange-600 dark:text-orange-400 font-semibold';
      case 'medium':
        return 'text-amber-600 dark:text-amber-400 font-medium';
      default:
        return 'text-zinc-500';
    }
  };

  return (
    <div data-testid="osint-darkweb-panel" className="space-y-6">
      {/* Search Console */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Eye size={16} className="text-purple-500" />
              Dark Web &amp; Leak Intelligence Search
            </h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Monitor domain, brand, email, IP, and keyword mentions across clearnet Tor hidden-service indexes, ransomware leak feeds, and breach corpuses.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-zinc-500 text-[11px]">Examples:</span>
            {EXAMPLE_QUERIES.map((ex) => (
              <button
                key={ex.value}
                type="button"
                onClick={() => {
                  setQuery(ex.value);
                  void handleSearch(undefined, ex.value);
                }}
                className="px-2 py-1 text-[11px] font-mono bg-zinc-100 dark:bg-zinc-800 hover:bg-purple-500/10 hover:text-purple-600 dark:hover:text-purple-400 text-zinc-600 dark:text-zinc-300 rounded-lg transition-colors whitespace-nowrap"
              >
                {ex.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={(e) => handleSearch(e)} className="space-y-3">
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="flex-1 relative">
              <Search size={16} className="absolute left-3.5 top-3.5 text-zinc-400" />
              <input
                type="text"
                data-testid="darkweb-search-input"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search domain, organization, email, IP, keyword, or v3 .onion address..."
                className="w-full pl-10 pr-4 py-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-sm font-mono focus:outline-none focus:border-purple-500"
                required
              />
            </div>
            <button
              type="submit"
              data-testid="darkweb-search-submit"
              disabled={loading}
              className="px-6 py-3 bg-purple-600 hover:bg-purple-500 text-white text-sm font-medium rounded-xl transition-colors inline-flex items-center justify-center gap-2 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {loading ? <Loader2 size={16} className="animate-spin" /> : <Eye size={16} />}
              {loading ? 'Searching Dark Web...' : 'Search Dark Web'}
            </button>
          </div>

          {/* Source Selection Checkboxes */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1 text-xs">
            <span className="text-zinc-500 font-medium">Sources:</span>
            {DARK_WEB_SOURCES.map((src) => (
              <label key={src.id} className="inline-flex items-center gap-1.5 cursor-pointer text-zinc-700 dark:text-zinc-300" title={src.desc}>
                <input
                  type="checkbox"
                  checked={selectedSources.includes(src.id)}
                  onChange={() => toggleSource(src.id)}
                  className="rounded border-zinc-300 dark:border-zinc-700 text-purple-600 focus:ring-purple-500"
                />
                <span>{src.label}</span>
              </label>
            ))}
          </div>
        </form>

        <div className="text-[11px] text-zinc-500 flex items-start gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
          <Info size={13} className="shrink-0 mt-0.5 text-zinc-400" />
          <span>
            Defensive threat intelligence mode: queries clearnet Tor search indexes (Ahmia.fi) and public leak/IOC APIs without connecting directly to hidden services. Discovered <code className="font-mono">.onion</code> addresses are rendered as non-clickable text for safe inspection.
          </span>
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-xs text-red-600 dark:text-red-400 flex items-center gap-2">
            <AlertTriangle size={14} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Results View */}
      {response && (
        <div data-testid="darkweb-results-container" className="space-y-4">
          {/* Summary & Per-Source Telemetry */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500 font-mono tabular-nums">
                  <span className="text-base font-bold text-zinc-900 dark:text-zinc-100">{response.query}</span>
                  <span aria-hidden="true">·</span>
                  <span>{response.totalMatches} match{response.totalMatches === 1 ? '' : 'es'}</span>
                  <span aria-hidden="true">·</span>
                  <span
                    className={clsx(
                      'font-semibold',
                      response.threatLevel === 'Critical' || response.threatLevel === 'High'
                        ? 'text-red-600 dark:text-red-400'
                        : response.threatLevel === 'Medium'
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    )}
                  >
                    {response.threatLevel} Exposure ({response.riskScore}/100)
                  </span>
                </div>
                <p className="text-xs text-zinc-600 dark:text-zinc-400">{response.summary}</p>
              </div>

              {response.extractedEntities.length > 0 && (
                <button
                  type="button"
                  data-testid="darkweb-push-all-graph"
                  onClick={() => {
                    onAddEntitiesToGraph(response.extractedEntities, response.query);
                    showToast(`Sent ${response.extractedEntities.length} Dark Web entities to Entity Graph.`, 'success');
                  }}
                  className="px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Network size={13} /> Send {response.extractedEntities.length} to Entity Graph
                </button>
              )}
            </div>

            {/* Source Status Table */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
              {response.sources.map((src) => (
                <div
                  key={src.id}
                  className="p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-0.5"
                >
                  <div className="text-[11px] font-semibold text-zinc-800 dark:text-zinc-200 truncate">{src.name}</div>
                  <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-zinc-500">
                    <span
                      className={clsx(
                        src.status === 'ok'
                          ? 'text-purple-600 dark:text-purple-400 font-semibold'
                          : src.status === 'error'
                          ? 'text-red-500'
                          : 'text-zinc-500'
                      )}
                    >
                      {src.status === 'ok'
                        ? `${src.matches} found`
                        : src.status === 'no_match'
                        ? '0 matches'
                        : src.status === 'skipped'
                        ? 'Skipped'
                        : 'Unavailable'}
                    </span>
                    <span>{src.elapsedMs}ms</span>
                  </div>
                  {src.note && <div className="text-[10px] text-zinc-500 truncate" title={src.note}>{src.note}</div>}
                </div>
              ))}
            </div>
          </div>

          {/* Category Filter Bar & Findings List */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs">
                <button
                  type="button"
                  onClick={() => setCategoryFilter('all')}
                  className={clsx(
                    'px-3 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                    categoryFilter === 'all'
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400'
                  )}
                >
                  All Findings ({response.results.length})
                </button>
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={clsx(
                      'px-3 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                      categoryFilter === cat
                        ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                        : 'text-zinc-600 dark:text-zinc-400'
                    )}
                  >
                    {cat}
                  </button>
                ))}
              </div>
              <span className="text-xs text-zinc-500 font-mono tabular-nums flex items-center gap-1">
                <Clock size={12} /> {new Date(response.timestamp).toLocaleTimeString()}
              </span>
            </div>

            {filteredResults.length === 0 ? (
              <div className="p-8 text-center text-xs text-zinc-500 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl">
                No findings matched across the selected clearnet Tor indexes and public leak databases.
              </div>
            ) : (
              <div className="divide-y divide-zinc-200 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
                {filteredResults.map((item) => (
                  <div
                    key={item.id}
                    data-testid="darkweb-finding-row"
                    className="p-4 bg-zinc-50/40 dark:bg-zinc-950/50 space-y-2"
                  >
                    <div className="flex flex-col md:flex-row md:items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono text-zinc-500">
                          <span className={severityLabelClass(item.severity)}>{item.severity.toUpperCase()}</span>
                          <span aria-hidden="true">·</span>
                          <span>{item.category}</span>
                          <span aria-hidden="true">·</span>
                          <span>{item.sourceLabel}</span>
                          {item.discoveredAt && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="tabular-nums">{item.discoveredAt}</span>
                            </>
                          )}
                        </div>
                        <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 break-words">
                          {item.title}
                        </h4>
                        <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{item.snippet}</p>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => pushFindingToGraph(item)}
                          className="px-2.5 py-1.5 text-xs font-medium text-cyan-700 dark:text-cyan-300 bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/25 rounded-lg inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Network size={12} /> Add to Graph
                        </button>
                        {item.referenceUrl && (
                          <a
                            href={item.referenceUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="p-1.5 text-zinc-500 hover:text-purple-500 border border-zinc-200 dark:border-zinc-800 rounded-lg"
                            title="Open clearnet intelligence reference"
                          >
                            <ExternalLink size={13} />
                          </a>
                        )}
                      </div>
                    </div>

                    {item.onionAddress && (
                      <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        <div className="flex items-center gap-2 min-w-0">
                          <ShieldAlert size={13} className="text-purple-500 shrink-0" />
                          <code className="text-[11px] font-mono text-purple-700 dark:text-purple-300 truncate">
                            {item.onionAddress}
                          </code>
                        </div>
                        <button
                          type="button"
                          onClick={() => copyOnion(item.onionAddress!, item.id)}
                          className="text-[11px] text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 inline-flex items-center gap-1 shrink-0"
                        >
                          {copiedId === item.id ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                          Copy .onion
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
