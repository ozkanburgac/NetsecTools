import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Globe,
  RefreshCw,
  ExternalLink,
  ShieldAlert,
  Search,
  Sparkles,
  AlertCircle,
  Clock,
  Layers,
  X,
  ChevronRight,
  Check,
  CheckCheck,
} from 'lucide-react';
import { fetchApiJson } from '../utils/api';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';

type ThreatFeedTopic = 'all' | 'zerodays' | 'ransomware' | 'cloud_network';
type ThreatFeedSeverity = 'Critical' | 'High' | 'Medium' | 'Advisory';

interface LiveThreatAdvisoryItem {
  id: string;
  headline: string;
  severity: ThreatFeedSeverity;
  category: string;
  cves: string[];
  affectedSystems: string;
  summary: string;
  publishedAt: string;
  sourceName: string;
  sourceUrl: string | null;
}

interface GroundingSourceLink {
  title: string;
  uri: string;
  domain: string;
}

interface LiveThreatFeedResponse {
  topic: ThreatFeedTopic;
  query: string;
  model: string;
  fetchedAt: string;
  cached: boolean;
  briefing: string;
  items: LiveThreatAdvisoryItem[];
  groundingSources: GroundingSourceLink[];
  searchQueries: string[];
}

const TOPIC_TABS: Array<{ id: ThreatFeedTopic; label: string }> = [
  { id: 'all', label: 'All Global Threats' },
  { id: 'zerodays', label: 'Zero-Days & CVEs' },
  { id: 'ransomware', label: 'Ransomware & APT' },
  { id: 'cloud_network', label: 'Cloud & Network' },
];

const SEVERITY_BADGE_STYLES: Record<ThreatFeedSeverity, string> = {
  Critical:
    'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
  High:
    'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Medium:
    'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30',
  Advisory:
    'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
};

function isSafeExternalUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export default function LiveThreatFeedWidget({
  onLookupCve,
}: {
  onLookupCve?: (cveId: string) => void;
}) {
  const [topic, setTopic] = useState<ThreatFeedTopic>('all');
  const [searchInput, setSearchInput] = useState('');
  const [activeQuery, setActiveQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | ThreatFeedSeverity>('All');
  const [autoRefreshMin, setAutoRefreshMin] = useState<number>(0);

  const {
    unackLiveFeedCount,
    syncLiveFeedThreats,
    acknowledgeLiveFeedThreat,
    acknowledgeAllLiveFeedThreats,
    isLiveFeedThreatAcknowledged,
  } = useSecurityMonitor();

  const [feed, setFeed] = useState<LiveThreatFeedResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadFeed = useCallback(
    async (opts?: { nextTopic?: ThreatFeedTopic; nextQuery?: string; forceRefresh?: boolean }) => {
      const targetTopic = opts?.nextTopic ?? topic;
      const targetQuery = opts?.nextQuery !== undefined ? opts.nextQuery : activeQuery;
      const force = Boolean(opts?.forceRefresh);

      setIsLoading(true);
      setError(null);

      try {
        const params = new URLSearchParams();
        params.set('topic', targetTopic);
        if (targetQuery.trim()) params.set('q', targetQuery.trim());
        if (force) params.set('refresh', 'true');

        const result = await fetchApiJson<LiveThreatFeedResponse>(
          `/api/threat-feed/live?${params.toString()}`
        );
        if (!result.ok || !result.data || !Array.isArray(result.data.items)) {
          throw new Error(
            result.error ||
              (result.status
                ? `Failed to load threat feed (HTTP ${result.status})`
                : 'Unable to retrieve live security headlines.')
          );
        }
        setFeed(result.data);
        syncLiveFeedThreats(
          result.data.items.map((item) => ({
            id: item.id,
            headline: item.headline,
            severity: item.severity,
            category: item.category,
            publishedAt: item.publishedAt,
          }))
        );
      } catch (err: any) {
        setError(err?.message || 'Unable to retrieve live security headlines.');
      } finally {
        setIsLoading(false);
      }
    },
    [topic, activeQuery, syncLiveFeedThreats]
  );

  useEffect(() => {
    loadFeed({ nextTopic: topic, nextQuery: activeQuery, forceRefresh: false });
  }, [topic, activeQuery, loadFeed]);

  useEffect(() => {
    if (!autoRefreshMin || autoRefreshMin <= 0) return;
    const id = setInterval(() => {
      loadFeed({ forceRefresh: true });
    }, autoRefreshMin * 60 * 1000);
    return () => clearInterval(id);
  }, [autoRefreshMin, loadFeed]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setActiveQuery(searchInput.trim());
  };

  const handleClearSearch = () => {
    setSearchInput('');
    setActiveQuery('');
  };

  const severityCounts = useMemo(() => {
    const items = feed?.items || [];
    return {
      All: items.length,
      Critical: items.filter((i) => i.severity === 'Critical').length,
      High: items.filter((i) => i.severity === 'High').length,
      Medium: items.filter((i) => i.severity === 'Medium').length,
      Advisory: items.filter((i) => i.severity === 'Advisory').length,
    };
  }, [feed]);

  const filteredItems = useMemo(() => {
    const items = feed?.items || [];
    if (severityFilter === 'All') return items;
    return items.filter((i) => i.severity === severityFilter);
  }, [feed, severityFilter]);

  const formattedUpdatedTime = useMemo(() => {
    if (!feed?.fetchedAt) return '';
    try {
      return new Date(feed.fetchedAt).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return '';
    }
  }, [feed?.fetchedAt]);

  return (
    <div
      data-testid="live-threat-feed-widget"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="p-2.5 rounded-xl bg-sky-500/10 border border-sky-500/20 text-sky-500 shrink-0">
            <Globe size={20} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-base font-bold text-zinc-900 dark:text-zinc-100">
                Live Threat Feed
              </h4>
              <span className="inline-flex items-center gap-1 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md bg-sky-500/10 text-sky-600 dark:text-sky-400 border border-sky-500/25">
                <Sparkles size={10} /> Google Search Grounded
              </span>
              {formattedUpdatedTime && (
                <span className="inline-flex items-center gap-1 text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
                  <Clock size={11} />
                  {formattedUpdatedTime}
                  {feed?.cached ? ' (cached)' : ' (live)'}
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              Real-time global cybersecurity headlines, actively exploited CVEs, and threat advisories verified with live web search citations.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Threat feed auto-refresh interval"
            value={autoRefreshMin}
            onChange={(e) => setAutoRefreshMin(Number(e.target.value))}
            className="bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl px-2.5 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
          >
            <option value={0}>Auto-refresh: Off</option>
            <option value={5}>Every 5 min</option>
            <option value={15}>Every 15 min</option>
          </select>

          <button
            type="button"
            data-testid="threat-feed-refresh-btn"
            onClick={() => loadFeed({ forceRefresh: true })}
            disabled={isLoading}
            className="px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw size={13} className={isLoading ? 'animate-spin' : ''} />
            {isLoading ? 'Fetching...' : 'Refresh Feed'}
          </button>
        </div>
      </div>

      {/* Topic Filter Tabs + Custom Grounded Search */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {TOPIC_TABS.map((t) => {
            const isSelected = topic === t.id && !activeQuery;
            return (
              <button
                key={t.id}
                type="button"
                data-testid={`threat-feed-topic-${t.id}`}
                onClick={() => {
                  setTopic(t.id);
                  setSearchInput('');
                  setActiveQuery('');
                  setSeverityFilter('All');
                }}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition-colors border ${
                  isSelected
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
                    : 'bg-zinc-100 dark:bg-zinc-800/80 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700/70 hover:bg-zinc-200 dark:hover:bg-zinc-800'
                }`}
              >
                {t.label}
              </button>
            );
          })}
        </div>

        <form onSubmit={handleSearchSubmit} className="flex items-center gap-2 w-full md:w-72">
          <div className="relative flex-1">
            <Search
              size={13}
              className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none"
            />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search vendor, CVE, or APT..."
              data-testid="threat-feed-search-input"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl pl-8 pr-7 py-1.5 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
            {(searchInput || activeQuery) && (
              <button
                type="button"
                onClick={handleClearSearch}
                aria-label="Clear threat search"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
              >
                <X size={13} />
              </button>
            )}
          </div>
          <button
            type="submit"
            data-testid="threat-feed-search-btn"
            disabled={isLoading}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 hover:opacity-90 disabled:opacity-50 shrink-0"
          >
            Search
          </button>
        </form>
      </div>

      {/* Active custom search indicator */}
      {activeQuery && (
        <div className="flex items-center justify-between gap-2 px-3.5 py-2 rounded-xl bg-sky-500/10 border border-sky-500/25 text-xs text-sky-700 dark:text-sky-300">
          <span>
            Grounded threat search active for: <strong className="font-mono">{activeQuery}</strong>
          </span>
          <button
            type="button"
            onClick={handleClearSearch}
            className="underline font-semibold hover:opacity-80"
          >
            Reset to topic feed
          </button>
        </div>
      )}

      {/* Error State */}
      {error && (
        <div
          role="alert"
          data-testid="threat-feed-error"
          className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-sm text-red-700 dark:text-red-300"
        >
          <div className="flex items-start gap-2.5">
            <AlertCircle size={18} className="shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-xs uppercase tracking-wider">
                Live Threat Feed Unavailable
              </div>
              <p className="text-xs mt-0.5 opacity-95">{error}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => loadFeed({ forceRefresh: true })}
            className="px-3.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {/* Loading Skeleton */}
      {isLoading && !feed && (
        <div data-testid="threat-feed-loading" className="space-y-3">
          <div className="h-14 rounded-xl bg-zinc-100 dark:bg-zinc-800/70 animate-pulse" />
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {[0, 1, 2, 3].map((n) => (
              <div
                key={n}
                className="h-36 rounded-xl bg-zinc-100 dark:bg-zinc-800/60 animate-pulse"
              />
            ))}
          </div>
        </div>
      )}

      {/* Feed Content */}
      {feed && (
        <div className={`space-y-4 transition-opacity ${isLoading ? 'opacity-65' : 'opacity-100'}`}>
          {/* Executive Landscape Briefing */}
          {feed.briefing && (
            <div
              data-testid="threat-feed-briefing"
              className="bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 flex items-start gap-3"
            >
              <ShieldAlert size={18} className="text-amber-500 shrink-0 mt-0.5" />
              <div className="space-y-1 min-w-0">
                <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  Global Threat Briefing
                </div>
                <p className="text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed">
                  {feed.briefing}
                </p>
              </div>
            </div>
          )}

          {/* Severity Filter Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', 'Critical', 'High', 'Medium', 'Advisory'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-colors ${
                    severityFilter === sev
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950 border-zinc-900 dark:border-zinc-100'
                      : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                  }`}
                >
                  {sev} ({severityCounts[sev]})
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              {unackLiveFeedCount > 0 && (
                <button
                  type="button"
                  data-testid="threat-feed-ack-all-btn"
                  onClick={acknowledgeAllLiveFeedThreats}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30 transition-colors"
                >
                  <CheckCheck size={12} />
                  Acknowledge New ({unackLiveFeedCount})
                </button>
              )}
              <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                {filteredItems.length} advisor{filteredItems.length === 1 ? 'y' : 'ies'} displayed
              </span>
            </div>
          </div>

          {/* Advisory Cards Grid */}
          {filteredItems.length === 0 ? (
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-dashed border-zinc-300 dark:border-zinc-800 rounded-xl p-8 text-center text-xs text-zinc-500">
              No advisories matched the selected severity filter.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {filteredItems.map((item) => {
                const isAck = isLiveFeedThreatAcknowledged(item.id);
                return (
                <article
                  key={item.id}
                  data-testid="threat-feed-item"
                  className={`bg-zinc-50 dark:bg-zinc-950/75 border rounded-xl p-4 flex flex-col justify-between gap-3 transition-colors ${
                    isAck
                      ? 'border-zinc-200 dark:border-zinc-800/70 opacity-85 hover:opacity-100'
                      : 'border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/40'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {!isAck && (
                          <span className="text-[10px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded-md bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">
                            New
                          </span>
                        )}
                        <span
                          className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md border ${SEVERITY_BADGE_STYLES[item.severity]}`}
                        >
                          {item.severity}
                        </span>
                        <span className="text-[10px] font-semibold px-2 py-0.5 rounded-md bg-zinc-200/70 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300">
                          {item.category}
                        </span>
                      </div>
                      <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                        {item.publishedAt}
                      </span>
                    </div>

                    <h5 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 leading-snug">
                      {item.headline}
                    </h5>

                    <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      {item.summary}
                    </p>

                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400 flex items-center gap-1.5">
                      <Layers size={12} className="shrink-0 text-zinc-400" />
                      <span className="truncate">
                        <strong className="text-zinc-700 dark:text-zinc-300">Affected:</strong>{' '}
                        {item.affectedSystems}
                      </span>
                    </div>

                    {item.cves.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        {item.cves.map((cve) =>
                          onLookupCve ? (
                            <button
                              key={cve}
                              type="button"
                              onClick={() => {
                                acknowledgeLiveFeedThreat(item.id);
                                onLookupCve(cve);
                              }}
                              title={`Inspect ${cve} in CVE Search`}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono font-bold bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/25 transition-colors"
                            >
                              {cve}
                              <ChevronRight size={10} />
                            </button>
                          ) : (
                            <span
                              key={cve}
                              className="px-2 py-0.5 rounded-md text-[10px] font-mono font-bold bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/25"
                            >
                              {cve}
                            </span>
                          )
                        )}
                      </div>
                    )}
                  </div>

                  <div className="pt-2.5 border-t border-zinc-200 dark:border-zinc-800/80 flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-zinc-500 dark:text-zinc-400 truncate">
                      Source: <strong className="text-zinc-700 dark:text-zinc-300">{item.sourceName}</strong>
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      {!isAck && (
                        <button
                          type="button"
                          data-testid="threat-feed-ack-item-btn"
                          onClick={() => acknowledgeLiveFeedThreat(item.id)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold bg-zinc-200/80 dark:bg-zinc-800 hover:bg-emerald-500/15 hover:text-emerald-600 dark:hover:text-emerald-400 text-zinc-600 dark:text-zinc-300 transition-colors"
                          title="Acknowledge threat advisory"
                        >
                          <Check size={10} /> Ack
                        </button>
                      )}
                      {isSafeExternalUrl(item.sourceUrl) && (
                        <a
                          href={item.sourceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={() => acknowledgeLiveFeedThreat(item.id)}
                          className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400 hover:underline shrink-0"
                        >
                          Read Advisory <ExternalLink size={11} />
                        </a>
                      )}
                    </div>
                  </div>
                </article>
                );
              })}
            </div>
          )}

          {/* Grounded Google Search Sources Tray */}
          {feed.groundingSources.length > 0 && (
            <div
              data-testid="threat-feed-grounding-sources"
              className="bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 dark:text-zinc-400 flex items-center gap-1.5">
                  <Sparkles size={12} className="text-sky-500" />
                  Verified Google Search Grounding Sources ({feed.groundingSources.length})
                </div>
                {feed.searchQueries.length > 0 && (
                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-md">
                    Queries: <span className="font-mono">{feed.searchQueries.slice(0, 2).join(' · ')}</span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-2">
                {feed.groundingSources.slice(0, 10).map((src, idx) =>
                  isSafeExternalUrl(src.uri) ? (
                    <a
                      key={`${src.uri}-${idx}`}
                      href={src.uri}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 hover:border-sky-500/50 text-[11px] text-zinc-700 dark:text-zinc-300 transition-colors max-w-xs"
                    >
                      <span className="truncate font-medium">{src.title}</span>
                      <span className="text-[10px] text-zinc-400 font-mono shrink-0">
                        ({src.domain})
                      </span>
                      <ExternalLink size={10} className="text-sky-500 shrink-0" />
                    </a>
                  ) : null
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
