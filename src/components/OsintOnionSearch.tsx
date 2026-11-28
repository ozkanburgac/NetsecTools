import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Filter,
  Loader2,
  Lock,
  Network,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import type {
  OnionSearchEngineId,
  OnionSearchResponse,
  OnionSearchResultItem,
  OsintGraphEntity,
} from '../types/osint';

interface OsintOnionSearchProps {
  defaultQuery?: string;
  onAddEntitiesToGraph: (entities: OsintGraphEntity[], rootQuery?: string) => void;
}

const ONION_ENGINES: Array<{ id: OnionSearchEngineId; label: string; description: string }> = [
  { id: 'ahmia', label: 'Ahmia.fi', description: 'Clearnet Tor hidden service index' },
  { id: 'onionland', label: 'Onionland Search', description: 'Indexed .onion service crawler' },
  { id: 'tor_taxi', label: 'Tor.taxi Directory', description: 'Curated hidden service directory' },
  { id: 'onionoo_relays', label: 'Tor Onionoo Relays', description: 'Official Tor Project relay & bridge index' },
];

const QUICK_QUERIES = ['proton', 'duckduckgo', 'tor', 'leak', 'ransomware'];

const RISK_LEVELS = ['All', 'Critical', 'High', 'Medium', 'Low'] as const;
type RiskFilter = (typeof RISK_LEVELS)[number];

function isSafeHttpsClearnetUrl(url?: string): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (host.endsWith('.onion') || host.includes('.onion.')) return false;
    return true;
  } catch {
    return false;
  }
}

export default function OsintOnionSearch({ defaultQuery = '', onAddEntitiesToGraph }: OsintOnionSearchProps) {
  const { showToast } = useToast();

  const [query, setQuery] = useState(defaultQuery || 'proton');
  const [selectedEngines, setSelectedEngines] = useState<OnionSearchEngineId[]>([
    'ahmia',
    'onionland',
    'tor_taxi',
    'onionoo_relays',
  ]);
  const [defangUrls, setDefangUrls] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [response, setResponse] = useState<OnionSearchResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('All');
  const [engineFilter, setEngineFilter] = useState<'all' | OnionSearchEngineId>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (defaultQuery && defaultQuery.trim() && !response) {
      setQuery(defaultQuery.trim());
    }
  }, [defaultQuery, response]);

  const toggleEngine = (engineId: OnionSearchEngineId) => {
    setSelectedEngines((prev) =>
      prev.includes(engineId)
        ? prev.length > 1
          ? prev.filter((id) => id !== engineId)
          : prev
        : [...prev, engineId]
    );
  };

  const runSearch = async (e?: React.FormEvent, overrideQuery?: string) => {
    if (e) e.preventDefault();
    const targetQuery = (overrideQuery !== undefined ? overrideQuery : query).trim();
    if (!targetQuery) return;

    setLoading(true);
    setError(null);
    setRiskFilter('All');
    setEngineFilter('all');

    try {
      const res = await apiClient.post<OnionSearchResponse>('/api/osint/onion-search', {
        query: targetQuery,
        engines: selectedEngines,
      });
      setResponse(res.data);
      if (res.data.results.length > 0) {
        setSelectedId(res.data.results[0].id);
      } else {
        setSelectedId(null);
      }
    } catch (err: any) {
      setError(err.response?.data?.error || err.message || 'Onion search query failed.');
    } finally {
      setLoading(false);
    }
  };

  const filteredResults = useMemo(() => {
    if (!response) return [];
    return response.results.filter((item) => {
      if (riskFilter !== 'All' && item.riskLevel !== riskFilter) return false;
      if (engineFilter !== 'all' && item.engineId !== engineFilter) return false;
      return true;
    });
  }, [response, riskFilter, engineFilter]);

  useEffect(() => {
    if (filteredResults.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !filteredResults.some((item) => item.id === selectedId)) {
      setSelectedId(filteredResults[0].id);
    }
  }, [filteredResults, selectedId]);

  const selectedItem: OnionSearchResultItem | null = useMemo(() => {
    if (!selectedId) return filteredResults[0] || null;
    return filteredResults.find((item) => item.id === selectedId) || filteredResults[0] || null;
  }, [filteredResults, selectedId]);

  const getDisplayedAddress = (item: OnionSearchResultItem) => {
    if (defangUrls) return item.defangedAddress;
    return item.onionPath && item.onionPath !== '/'
      ? `${item.onionDomain}${item.onionPath}`
      : item.onionDomain;
  };

  const handleCopySafe = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    showToast(
      defangUrls ? 'Copied defanged address to clipboard.' : 'Copied raw address to clipboard.',
      'info'
    );
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleSendSingleToGraph = (item: OnionSearchResultItem) => {
    const entity: OsintGraphEntity = {
      id: `onion-${item.id}`,
      type: item.onionVersion === 'relay' ? 'service' : 'onion',
      label: item.title.slice(0, 48),
      value: item.defangedAddress,
      source: `Onion Search (${item.engineName})`,
      riskLevel: item.riskLevel,
      properties: {
        engine: item.engineName,
        onionVersion: item.onionVersion,
        riskFlags: item.riskFlags,
        defangedAddress: item.defangedAddress,
      },
      discoveredAt: new Date().toISOString(),
    };
    onAddEntitiesToGraph([entity], response?.query || query);
    showToast(`Added "${item.title.slice(0, 36)}" to Entity Graph.`, 'success');
  };

  const handleSendAllToGraph = () => {
    if (!response) return;
    if (response.extractedEntities.length === 0) {
      showToast('No entities available to push to the graph.', 'info');
      return;
    }
    onAddEntitiesToGraph(response.extractedEntities, response.query);
    showToast(`Pushed ${response.extractedEntities.length} Onion entities to Entity Graph.`, 'success');
  };

  const getRiskTextClass = (level: string) => {
    switch (level) {
      case 'Critical':
        return 'text-red-600 dark:text-red-400 font-semibold';
      case 'High':
        return 'text-orange-600 dark:text-orange-400 font-semibold';
      case 'Medium':
        return 'text-amber-600 dark:text-amber-400 font-semibold';
      case 'Low':
        return 'text-sky-600 dark:text-sky-400 font-medium';
      default:
        return 'text-emerald-600 dark:text-emerald-400 font-medium';
    }
  };

  const getRiskBannerClass = (level: OnionSearchResultItem['riskLevel']) => {
    switch (level) {
      case 'Critical':
        return 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300';
      case 'High':
        return 'bg-orange-500/10 border-orange-500/30 text-orange-700 dark:text-orange-300';
      case 'Medium':
        return 'bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-300';
      default:
        return 'bg-sky-500/10 border-sky-500/25 text-sky-800 dark:text-sky-300';
    }
  };

  const formatVersionLabel = (version: OnionSearchResultItem['onionVersion']) => {
    switch (version) {
      case 'v3':
        return 'Tor v3 (56-char ed25519)';
      case 'v2':
        return 'Deprecated Tor v2 (16-char)';
      case 'relay':
        return 'Tor Network Relay / Guard';
      default:
        return 'Unverified Tor Service Format';
    }
  };

  return (
    <div className="space-y-5">
      {/* Prominent OPSEC & Sandboxed Inspection Risk Warning Banner */}
      <div
        data-testid="onion-opsec-banner"
        className="bg-amber-500/10 border border-amber-500/30 rounded-2xl p-4 flex items-start gap-3"
      >
        <ShieldAlert size={18} className="text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs">
          <div className="font-semibold text-amber-800 dark:text-amber-300">
            Tor Hidden Service Indexer · Isolated Sandbox Mode Active
          </div>
          <p className="text-amber-900/80 dark:text-amber-200/80 leading-relaxed">
            Queries clearnet search engines that index Tor services (Ahmia.fi, Onionland, Tor.taxi, Tor Onionoo)
            without opening a Tor circuit from your browser. All HTML, scripts, and active links are stripped server-side,
            and <code className="font-mono">.onion</code> addresses are defanged by default. Indexed hidden services can
            host phishing, malware, or illicit content—inspect results strictly inside the read-only sandbox below.
          </p>
        </div>
      </div>

      {/* Search Bar & Engine Selector */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
        <form onSubmit={(e) => runSearch(e)} className="flex flex-col sm:flex-row gap-3">
          <div className="flex-1 relative">
            <div className="absolute left-3.5 top-3.5 text-zinc-400">
              <Search size={16} />
            </div>
            <input
              type="text"
              data-testid="onion-search-input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search Tor hidden service indexes (keyword, brand, leak term, .onion prefix, relay name)..."
              className="w-full pl-10 pr-4 py-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-sm font-mono focus:outline-none focus:border-cyan-500 transition-colors"
              required
            />
          </div>
          <button
            type="submit"
            data-testid="onion-search-submit"
            disabled={loading}
            className="bg-cyan-600 hover:bg-cyan-500 text-white font-medium px-6 py-3 rounded-xl transition-colors inline-flex items-center justify-center gap-2 text-sm disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {loading ? <Loader2 size={16} className="animate-spin" /> : <Shield size={16} />}
            {loading ? 'Querying Tor Indexes...' : 'Search Onion Indexes'}
          </button>
        </form>

        {/* Quick Queries & Defang Toggle */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-zinc-500 mr-1">Example queries:</span>
            {QUICK_QUERIES.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => {
                  setQuery(preset);
                  void runSearch(undefined, preset);
                }}
                className="px-2 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-cyan-500/10 hover:text-cyan-600 dark:hover:text-cyan-400 rounded-lg text-[11px] font-mono text-zinc-600 dark:text-zinc-400 transition-colors"
              >
                {preset}
              </button>
            ))}
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer select-none">
            <input
              type="checkbox"
              data-testid="onion-defang-toggle"
              checked={defangUrls}
              onChange={(e) => setDefangUrls(e.target.checked)}
              className="accent-cyan-600 rounded cursor-pointer"
            />
            <Lock size={13} className="text-cyan-500" />
            <span>Defang .onion URLs ([.]onion)</span>
          </label>
        </div>

        {/* Engine Selection Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 pt-1">
          {ONION_ENGINES.map((engine) => {
            const checked = selectedEngines.includes(engine.id);
            return (
              <label
                key={engine.id}
                className={clsx(
                  'p-3 rounded-xl border text-xs cursor-pointer transition-colors flex items-start gap-2.5',
                  checked
                    ? 'bg-cyan-500/5 border-cyan-500/40 text-zinc-900 dark:text-zinc-100'
                    : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-500'
                )}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleEngine(engine.id)}
                  className="accent-cyan-600 mt-0.5 rounded cursor-pointer"
                />
                <div className="min-w-0">
                  <div className="font-semibold text-xs">{engine.label}</div>
                  <div className="text-[11px] text-zinc-500 truncate">{engine.description}</div>
                </div>
              </label>
            );
          })}
        </div>

        {error && (
          <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-3 text-xs flex items-center gap-2">
            <AlertTriangle size={15} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Results & Dedicated Sandbox View */}
      {response && (
        <div data-testid="onion-results-container" className="space-y-5">
          {/* Telemetry & Summary Strip */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                    Onion Index Results for{' '}
                    <code className="font-mono text-cyan-600 dark:text-cyan-400">{response.query}</code>
                  </span>
                  <span className="text-xs font-mono text-zinc-500 tabular-nums">
                    · {response.totalMatches} match{response.totalMatches === 1 ? '' : 'es'} · Highest Risk:{' '}
                    <span className={getRiskTextClass(response.highestRisk)}>{response.highestRisk}</span>
                  </span>
                </div>
                <p className="text-xs text-zinc-500">{response.safetyNotice}</p>
              </div>

              <button
                type="button"
                data-testid="onion-push-all-graph-btn"
                onClick={handleSendAllToGraph}
                disabled={response.extractedEntities.length === 0}
                className="px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-xl text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
              >
                <Network size={14} />
                Push {response.extractedEntities.length} Entities to Graph
              </button>
            </div>

            {/* Per-Engine Status Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {response.engines.map((eng) => (
                <div
                  key={eng.id}
                  data-testid={`onion-engine-status-${eng.id}`}
                  className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-zinc-800 dark:text-zinc-200 truncate">{eng.name}</span>
                    <span
                      className={clsx(
                        'font-mono text-[11px] shrink-0',
                        eng.status === 'ok'
                          ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                          : eng.status === 'error'
                          ? 'text-red-500'
                          : 'text-zinc-500'
                      )}
                    >
                      {eng.status === 'ok'
                        ? `${eng.matches} hit${eng.matches === 1 ? '' : 's'}`
                        : eng.status === 'no_match'
                        ? '0 hits'
                        : 'Unavailable'}
                    </span>
                  </div>
                  <div className="text-[11px] text-zinc-500 font-mono tabular-nums truncate">
                    {eng.endpoint} · {eng.elapsedMs}ms
                  </div>
                  {eng.note && <div className="text-[11px] text-zinc-500 truncate">{eng.note}</div>}
                </div>
              ))}
            </div>
          </div>

          {/* 2-Pane Dedicated Sandbox View */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* LEFT PANE: Indexed Tor Services List */}
            <div className="lg:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
              <div className="p-4 border-b border-zinc-200 dark:border-zinc-800 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <Filter size={13} className="text-cyan-500" />
                    Indexed Tor Services ({filteredResults.length})
                  </h3>
                  <select
                    aria-label="Filter by Tor search engine"
                    value={engineFilter}
                    onChange={(e) => setEngineFilter(e.target.value as 'all' | OnionSearchEngineId)}
                    className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2 py-1 text-[11px] text-zinc-700 dark:text-zinc-300 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="all">All Engines</option>
                    {ONION_ENGINES.map((eng) => (
                      <option key={eng.id} value={eng.id}>
                        {eng.label}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Risk Filter Bar */}
                <div className="flex flex-wrap items-center gap-1 text-[11px]">
                  {RISK_LEVELS.map((level) => (
                    <button
                      key={level}
                      type="button"
                      onClick={() => setRiskFilter(level)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg font-medium transition-colors',
                        riskFilter === level
                          ? 'bg-cyan-600 text-white'
                          : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                      )}
                    >
                      {level}
                    </button>
                  ))}
                </div>
              </div>

              <div className="divide-y divide-zinc-100 dark:divide-zinc-800 max-h-[600px] overflow-y-auto">
                {filteredResults.length === 0 ? (
                  <div className="p-8 text-center text-xs text-zinc-500 space-y-1">
                    <div className="font-medium text-zinc-700 dark:text-zinc-300">
                      No matching indexed Tor services
                    </div>
                    <p>Try a broader keyword or clear the active risk and engine filters.</p>
                  </div>
                ) : (
                  filteredResults.map((item) => {
                    const isSelected = selectedItem?.id === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        data-testid="onion-result-item"
                        onClick={() => setSelectedId(item.id)}
                        className={clsx(
                          'w-full text-left p-4 transition-colors space-y-1.5',
                          isSelected
                            ? 'bg-cyan-500/10'
                            : 'hover:bg-zinc-50 dark:hover:bg-zinc-950/70'
                        )}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span className={getRiskTextClass(item.riskLevel)}>
                            {item.riskLevel.toUpperCase()} RISK
                          </span>
                          <span className="text-zinc-500 truncate">
                            {item.engineName} · {item.onionVersion.toUpperCase()}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 line-clamp-1">
                          {item.title}
                        </div>
                        <div className="text-[11px] font-mono text-zinc-600 dark:text-zinc-400 break-all line-clamp-1">
                          {getDisplayedAddress(item)}
                        </div>
                        <p className="text-[11px] text-zinc-500 line-clamp-2">{item.snippet}</p>
                      </button>
                    );
                  })
                )}
              </div>
            </div>

            {/* RIGHT PANE: Dedicated Isolated Sandbox Inspection View */}
            <div
              data-testid="onion-sandbox-viewer"
              className="lg:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden"
            >
              {/* Sandbox Header Bar */}
              <div className="px-5 py-3.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  <Lock size={14} className="text-cyan-500" />
                  Dedicated Read-Only Sandbox View
                </div>
                <div className="text-[11px] font-mono text-zinc-500">
                  HTML/JS Stripped · Direct Navigation Blocked · Clearnet Index Only
                </div>
              </div>

              {!selectedItem ? (
                <div className="p-10 text-center text-xs text-zinc-500 space-y-2">
                  <Shield size={28} className="mx-auto text-zinc-400" />
                  <div className="font-medium text-zinc-700 dark:text-zinc-300">
                    Select an indexed Tor result to inspect inside the sandbox
                  </div>
                  <p>
                    All service titles, snippets, and defanged hidden service addresses render as sanitized plain text.
                  </p>
                </div>
              ) : (
                <div className="p-5 space-y-5">
                  {/* Explicit Risk Warning Callout */}
                  <div
                    data-testid="onion-sandbox-risk-warning"
                    className={clsx(
                      'border rounded-xl p-4 space-y-2',
                      getRiskBannerClass(selectedItem.riskLevel)
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs font-semibold">
                        <AlertTriangle size={15} className="shrink-0" />
                        <span>{selectedItem.riskLevel} Risk Warning</span>
                      </div>
                      <span className="text-[11px] font-mono">
                        {selectedItem.riskFlags.length} flag{selectedItem.riskFlags.length === 1 ? '' : 's'}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed">{selectedItem.riskReason}</p>
                    {selectedItem.riskFlags.length > 0 && (
                      <div className="text-[11px] font-mono pt-1 border-t border-current/15">
                        Flags: {selectedItem.riskFlags.join(' · ')}
                      </div>
                    )}
                  </div>

                  {/* Defanged / Non-Clickable Hidden Service Address */}
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-zinc-500">
                      <span className="font-medium">
                        {defangUrls
                          ? 'Defanged Onion Address (Plain Text · Non-Clickable)'
                          : 'Raw Onion Address (Plain Text · Navigation Blocked)'}
                      </span>
                      <button
                        type="button"
                        data-testid="onion-copy-address-btn"
                        onClick={() => handleCopySafe(getDisplayedAddress(selectedItem), selectedItem.id)}
                        className="text-cyan-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1 font-medium"
                      >
                        {copiedId === selectedItem.id ? <Check size={12} /> : <Copy size={12} />}
                        {copiedId === selectedItem.id ? 'Copied' : 'Copy Address'}
                      </button>
                    </div>
                    <div
                      data-testid="onion-sandbox-address"
                      className="p-3 bg-zinc-950 text-cyan-300 border border-zinc-800 rounded-xl font-mono text-xs break-all select-all"
                    >
                      {getDisplayedAddress(selectedItem)}
                    </div>
                  </div>

                  {/* Protocol & Index Metadata */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-1">
                      <div className="text-[11px] text-zinc-500">Onion Service Format</div>
                      <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100">
                        {formatVersionLabel(selectedItem.onionVersion)}
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        {selectedItem.sandboxMetadata.addressEntropyValid
                          ? 'Base32 / Relay format verified'
                          : 'Non-standard or deprecated identifier'}
                      </div>
                    </div>

                    <div className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-1">
                      <div className="text-[11px] text-zinc-500">Indexed By</div>
                      <div className="font-semibold text-zinc-900 dark:text-zinc-100">{selectedItem.engineName}</div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        Last seen: {selectedItem.lastSeen || 'Indexed clearnet snapshot'}
                      </div>
                    </div>
                  </div>

                  {/* Sanitized Content Sandbox Frame */}
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-medium text-zinc-500 flex items-center gap-1.5">
                      <Terminal size={12} className="text-cyan-500" />
                      Sanitized Text Snapshot (Read-Only)
                    </div>
                    <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-2 font-mono text-xs text-zinc-800 dark:text-zinc-200">
                      <div className="font-semibold text-zinc-900 dark:text-zinc-100 break-words">
                        {selectedItem.title}
                      </div>
                      {selectedItem.onionPath && selectedItem.onionPath !== '/' && (
                        <div className="text-[11px] text-zinc-500 break-all">
                          Indexed Path: {selectedItem.onionPath}
                        </div>
                      )}
                      <p className="text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed whitespace-pre-wrap break-words">
                        {selectedItem.snippet}
                      </p>
                      {selectedItem.sandboxMetadata.detectedKeywords.length > 0 && (
                        <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 text-[11px] text-amber-600 dark:text-amber-400">
                          Detected Risk Keywords: {selectedItem.sandboxMetadata.detectedKeywords.join(', ')}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Sandbox Security Verification Strip */}
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-zinc-500 pt-1">
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 size={12} /> HTML/JS Stripped
                    </span>
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                      <ShieldCheck size={12} /> Direct .onion Links Blocked
                    </span>
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                      <Lock size={12} /> No Tor Circuit Opened
                    </span>
                  </div>

                  {/* Sandbox Action Footer */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                    <button
                      type="button"
                      data-testid="onion-sandbox-push-graph-btn"
                      onClick={() => handleSendSingleToGraph(selectedItem)}
                      className="px-3.5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-xl text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
                    >
                      <Network size={13} />
                      Send to Entity Graph
                    </button>

                    {isSafeHttpsClearnetUrl(selectedItem.clearnetRefUrl) && (
                      <a
                        href={selectedItem.clearnetRefUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-3 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
                      >
                        <ExternalLink size={12} />
                        Clearnet Indexer Reference
                      </a>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
