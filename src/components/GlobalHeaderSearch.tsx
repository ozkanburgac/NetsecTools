import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Search,
  ArrowRight,
  ShieldCheck,
  Globe,
  Server,
  Database,
  Radar,
  Calculator,
  ShieldAlert,
  X,
  History,
  Clock,
  Trash2,
  CornerDownLeft,
} from 'lucide-react';

export interface ToolTab {
  id: string;
  name: string;
  icon: any;
}

export interface GlobalHeaderSearchProps {
  tabs: ToolTab[];
  onSelectTab: (tabId: string, queryTarget?: string) => void;
}

export type EntityType = 'ip' | 'domain' | 'hash' | 'email' | 'cve' | 'text';

export interface SearchHistoryItem {
  id: string;
  query: string;
  entityType: EntityType;
  tabId: string;
  tabName: string;
  timestamp: string;
}

const SEARCH_HISTORY_STORAGE_KEY = 'netsec_global_search_history_v1';
const MAX_SEARCH_HISTORY_ITEMS = 12;

const ENTITY_TYPE_LABELS: Record<EntityType, string> = {
  ip: 'IP',
  domain: 'Domain',
  hash: 'Hash',
  email: 'Email',
  cve: 'CVE',
  text: 'Search',
};

function detectEntity(rawQuery: string): { type: EntityType; label: string } {
  const q = rawQuery.trim();
  if (!q) return { type: 'text', label: 'General Search' };

  const ipRegex =
    /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  if (ipRegex.test(q)) return { type: 'ip', label: 'IPv4 Address Entity' };

  if (/^CVE-\d{4}-\d{4,7}$/i.test(q)) return { type: 'cve', label: 'CVE Identifier Entity' };

  if (
    /^[a-fA-F0-9]{32}$/.test(q) ||
    /^[a-fA-F0-9]{40}$/.test(q) ||
    /^[a-fA-F0-9]{64}$/.test(q)
  ) {
    return { type: 'hash', label: 'Cryptographic File Hash' };
  }

  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) {
    return { type: 'email', label: 'Email Address Entity' };
  }

  if (/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(q)) {
    return { type: 'domain', label: 'Domain Name Entity' };
  }

  return { type: 'text', label: 'Tool Search' };
}

function loadSearchHistory(): SearchHistoryItem[] {
  try {
    const raw = localStorage.getItem(SEARCH_HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is SearchHistoryItem =>
          Boolean(
            item &&
              typeof item.id === 'string' &&
              typeof item.query === 'string' &&
              item.query.trim().length > 0 &&
              typeof item.tabId === 'string' &&
              typeof item.tabName === 'string' &&
              typeof item.timestamp === 'string'
          )
      )
      .slice(0, MAX_SEARCH_HISTORY_ITEMS);
  } catch {
    return [];
  }
}

function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - Date.parse(iso);
  if (Number.isNaN(diffMs) || diffMs < 60_000) return 'Just now';
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export default function GlobalHeaderSearch({ tabs, onSelectTab }: GlobalHeaderSearchProps) {
  const [query, setQuery] = useState('');
  const [isOpen, setIsOpen] = useState(false);
  const [searchHistory, setSearchHistory] = useState<SearchHistoryItem[]>(loadSearchHistory);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  // Persist search history locally
  useEffect(() => {
    try {
      localStorage.setItem(SEARCH_HISTORY_STORAGE_KEY, JSON.stringify(searchHistory));
    } catch {
      // ignore storage quota errors
    }
  }, [searchHistory]);

  // Keyboard Shortcuts: Cmd+K / Ctrl+K / '/'
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setIsOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 50);
      } else if (
        e.key === '/' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        e.preventDefault();
        setIsOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 50);
      } else if (e.key === 'Escape') {
        setIsOpen(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Close when clicking outside
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Entity Detection Logic
  const detectedEntity = useMemo(() => detectEntity(query), [query]);

  // Tool Matches
  const matchedTools = useMemo(() => {
    const q = query.toLowerCase().trim();
    if (!q) return tabs.slice(0, 6);

    return tabs.filter(
      (t) => t.name.toLowerCase().includes(q) || t.id.toLowerCase().includes(q)
    );
  }, [tabs, query]);

  // Filtered Search History (all recent when query empty; matching recent when typing)
  const visibleHistory = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return searchHistory;
    return searchHistory
      .filter(
        (item) =>
          item.query.toLowerCase().includes(q) ||
          item.tabName.toLowerCase().includes(q) ||
          item.entityType.toLowerCase().includes(q)
      )
      .slice(0, 4);
  }, [searchHistory, query]);

  const recordSearchHistory = (tabId: string, rawTarget?: string) => {
    const trimmed = (rawTarget ?? '').trim();
    if (!trimmed) return;

    const entity = detectEntity(trimmed);
    const matchedTab = tabs.find((t) => t.id === tabId);
    const tabName = matchedTab?.name || tabId;
    const nowIso = new Date().toISOString();

    setSearchHistory((prev) => {
      const filtered = prev.filter(
        (item) =>
          !(
            item.query.toLowerCase() === trimmed.toLowerCase() &&
            item.tabId === tabId
          )
      );
      const nextItem: SearchHistoryItem = {
        id: `sh-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        query: trimmed.slice(0, 160),
        entityType: entity.type,
        tabId,
        tabName,
        timestamp: nowIso,
      };
      return [nextItem, ...filtered].slice(0, MAX_SEARCH_HISTORY_ITEMS);
    });
  };

  const handleExecuteAction = (tabId: string, target?: string) => {
    const trimmed = (target ?? '').trim();
    if (trimmed) {
      recordSearchHistory(tabId, trimmed);
    }
    onSelectTab(tabId, trimmed || undefined);
    setIsOpen(false);
    setQuery('');
  };

  const handleRemoveHistoryItem = (e: React.MouseEvent, itemId: string) => {
    e.stopPropagation();
    setSearchHistory((prev) => prev.filter((item) => item.id !== itemId));
  };

  const handlePrefillHistoryItem = (e: React.MouseEvent, itemQuery: string) => {
    e.stopPropagation();
    setQuery(itemQuery);
    setIsOpen(true);
    searchInputRef.current?.focus();
  };

  const handleClearHistory = () => {
    setSearchHistory([]);
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key !== 'Enter') return;
    const trimmed = query.trim();
    if (!trimmed) return;

    e.preventDefault();
    if (detectedEntity.type === 'ip') {
      handleExecuteAction('ipcalc', trimmed);
    } else if (detectedEntity.type === 'domain') {
      handleExecuteAction('dns', trimmed);
    } else if (detectedEntity.type === 'cve') {
      handleExecuteAction('cve', trimmed);
    } else if (detectedEntity.type === 'hash' || detectedEntity.type === 'email') {
      handleExecuteAction('osint', trimmed);
    } else if (matchedTools.length > 0) {
      handleExecuteAction(matchedTools[0].id, trimmed);
    }
  };

  return (
    <div ref={containerRef} className="relative w-full max-w-lg">
      {/* Header Search Trigger Bar */}
      <div className="relative">
        <Search size={14} className="absolute left-3.5 top-2.5 text-slate-400" />
        <input
          ref={searchInputRef}
          type="text"
          value={query}
          onFocus={() => setIsOpen(true)}
          onClick={() => setIsOpen(true)}
          onChange={(e) => {
            setQuery(e.target.value);
            setIsOpen(true);
          }}
          onKeyDown={handleInputKeyDown}
          data-testid="global-header-search-input"
          aria-label="Global quick search"
          placeholder="Search modules or lookup IP, domain, CVE... (⌘K)"
          className="w-full pl-9 pr-12 py-2 bg-slate-100/90 dark:bg-slate-900 border border-slate-200/90 dark:border-slate-800 rounded-md text-xs text-slate-800 dark:text-slate-200 placeholder:text-slate-400 focus:outline-none focus:border-blue-500/70 transition-colors font-sans"
        />
        {query ? (
          <button
            type="button"
            aria-label="Clear search query"
            onClick={() => {
              setQuery('');
              searchInputRef.current?.focus();
            }}
            className="absolute right-3 top-2.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
          >
            <X size={14} />
          </button>
        ) : (
          <kbd className="absolute right-2.5 top-2 px-1.5 py-0.5 text-[10px] font-mono bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 rounded">
            ⌘K
          </kbd>
        )}
      </div>

      {/* Auto-Complete / Entity Quick Routing Dropdown Modal */}
      {isOpen && (
        <div
          data-testid="global-header-search-dropdown"
          className="absolute top-11 left-0 right-0 z-50 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl overflow-hidden text-xs max-h-[75vh] overflow-y-auto custom-scrollbar divide-y divide-slate-100 dark:divide-slate-800"
        >
          {/* Entity Badge Header */}
          {query.trim() && (
            <div className="p-3 bg-slate-50 dark:bg-slate-900/60 flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-slate-500">Detected Query Entity:</span>
              <span className="text-[11px] font-semibold font-mono text-blue-600 dark:text-blue-400">
                {detectedEntity.label}
              </span>
            </div>
          )}

          {/* Unified 360° Target Dossier Primary Action for IP / Domain / Email */}
          {(detectedEntity.type === 'ip' ||
            detectedEntity.type === 'domain' ||
            detectedEntity.type === 'email') && (
            <div className="p-2">
              <button
                type="button"
                data-testid="header-search-open-dossier"
                onClick={() => handleExecuteAction('dossier', query)}
                className="w-full text-left p-2.5 rounded-lg bg-blue-600/10 hover:bg-blue-600/15 text-blue-700 dark:text-blue-300 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <Radar size={15} className="text-blue-500 shrink-0" />
                  <div className="min-w-0">
                    <div className="font-semibold truncate">
                      Open 360° Target Dossier for &quot;{query.trim()}&quot;
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400">
                      Live DNS &amp; email posture, IOC hits, CMDB, SIEM logs, SOC cases &amp; EDL
                    </div>
                  </div>
                </div>
                <ArrowRight size={13} className="shrink-0" />
              </button>
            </div>
          )}

          {/* Quick Action Routing Suggestions Based on Entity Type */}
          {detectedEntity.type === 'ip' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-400">
                Targeted IP Routing Options for &quot;{query.trim()}&quot;
              </div>
              <button
                type="button"
                onClick={() => handleExecuteAction('ipcalc', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Calculator size={15} className="text-blue-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Analyze in IP Calculator &amp; Geolocation
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                type="button"
                onClick={() => handleExecuteAction('nmap', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Server size={15} className="text-blue-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Run Nmap Scanner on {query.trim()}
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                type="button"
                onClick={() => handleExecuteAction('osint', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Radar size={15} className="text-cyan-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Query OSINT Intelligence Hub for {query.trim()}
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {detectedEntity.type === 'domain' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-400">
                Targeted Domain Routing Options for &quot;{query.trim()}&quot;
              </div>
              <button
                type="button"
                onClick={() => handleExecuteAction('dns', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Globe size={15} className="text-blue-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Lookup DNS Records for {query.trim()}
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                type="button"
                onClick={() => handleExecuteAction('webanalysis', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <ShieldCheck size={15} className="text-indigo-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Analyze Web Security Headers for {query.trim()}
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                type="button"
                onClick={() => handleExecuteAction('vulnscan', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <ShieldAlert size={15} className="text-red-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Run WP Scan &amp; OWASP Assessment on {query.trim()}
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {detectedEntity.type === 'cve' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-400">
                CVE Identifier Routing Options
              </div>
              <button
                type="button"
                onClick={() => handleExecuteAction('cve', query)}
                className="w-full text-left p-2 rounded-lg hover:bg-blue-600/10 hover:text-blue-600 dark:hover:text-blue-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Database size={15} className="text-indigo-500" />
                  <span className="font-semibold text-slate-800 dark:text-slate-200">
                    Search {query.trim()} in CVE Database Index
                  </span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {/* Search History Section */}
          {(visibleHistory.length > 0 || !query.trim()) && (
            <div data-testid="global-search-history" className="p-2 space-y-1">
              <div className="px-2 py-1 flex items-center justify-between gap-2">
                <span className="text-[10px] font-bold uppercase text-zinc-400 inline-flex items-center gap-1.5">
                  <History size={11} />
                  {query.trim() ? 'Matching Search History' : 'Search History'}
                  {searchHistory.length > 0 && (
                    <span className="font-mono tabular-nums text-zinc-500">
                      ({visibleHistory.length})
                    </span>
                  )}
                </span>
                {searchHistory.length > 0 && (
                  <button
                    type="button"
                    data-testid="global-search-history-clear"
                    onClick={handleClearHistory}
                    className="text-[10px] font-medium text-zinc-400 hover:text-red-500 inline-flex items-center gap-1 transition-colors"
                  >
                    <Trash2 size={10} />
                    Clear all
                  </button>
                )}
              </div>

              {visibleHistory.length === 0 ? (
                <div
                  data-testid="global-search-history-empty"
                  className="px-2.5 py-2 text-[11px] text-zinc-500 dark:text-zinc-400"
                >
                  No recent lookups yet. Search an IP, domain, CVE, or tool to save it here.
                </div>
              ) : (
                <div className="space-y-0.5">
                  {visibleHistory.map((item, idx) => (
                    <div
                      key={item.id}
                      data-testid={`global-search-history-item-${idx}`}
                      className="flex items-center justify-between gap-1 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800/80 transition-colors group pr-1.5"
                    >
                      <button
                        type="button"
                        data-testid={`global-search-history-run-${idx}`}
                        onClick={() => handleExecuteAction(item.tabId, item.query)}
                        className="flex-1 min-w-0 text-left px-2.5 py-2 flex items-center gap-2.5"
                        title={`Re-run "${item.query}" in ${item.tabName}`}
                      >
                        <Clock
                          size={13}
                          className="text-slate-400 group-hover:text-blue-500 shrink-0 transition-colors"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="font-mono text-xs font-medium text-slate-800 dark:text-slate-200 truncate">
                            {item.query}
                          </div>
                          <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate font-mono tabular-nums">
                            <span>{ENTITY_TYPE_LABELS[item.entityType]}</span>
                            <span className="mx-1" aria-hidden="true">·</span>
                            <span>{item.tabName}</span>
                            <span className="mx-1" aria-hidden="true">·</span>
                            <span>{formatRelativeTime(item.timestamp)}</span>
                          </div>
                        </div>
                      </button>

                      <div className="flex items-center gap-0.5 shrink-0">
                        <button
                          type="button"
                          data-testid={`global-search-history-fill-${idx}`}
                          onClick={(e) => handlePrefillHistoryItem(e, item.query)}
                          title="Edit query in search bar"
                          aria-label={`Edit ${item.query} in search bar`}
                          className="p-1.5 rounded-md text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-blue-600/10 transition-colors"
                        >
                          <CornerDownLeft size={11} />
                        </button>
                        <button
                          type="button"
                          data-testid={`global-search-history-remove-${idx}`}
                          onClick={(e) => handleRemoveHistoryItem(e, item.id)}
                          title="Remove from history"
                          aria-label={`Remove ${item.query} from search history`}
                          className="p-1.5 rounded-md text-slate-400 hover:text-red-500 hover:bg-red-500/10 transition-colors"
                        >
                          <X size={11} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Matching Tool Navigation Links */}
          <div className="p-2 space-y-1">
            <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-400">
              Available Tool Modules ({matchedTools.length})
            </div>
            {matchedTools.length === 0 ? (
              <div className="p-3 text-center text-slate-500 text-[11px]">
                No tools match &quot;{query}&quot;
              </div>
            ) : (
              matchedTools.map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => handleExecuteAction(t.id, query)}
                    className="w-full text-left p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors flex items-center justify-between group"
                  >
                    <div className="flex items-center gap-2.5">
                      <div className="p-1.5 bg-slate-100 dark:bg-slate-800 rounded-md text-slate-600 dark:text-slate-300 group-hover:text-blue-600 dark:group-hover:text-blue-400">
                        <Icon size={14} />
                      </div>
                      <span className="font-semibold text-slate-800 dark:text-slate-200">
                        {t.name}
                      </span>
                    </div>
                    <span className="text-[10px] text-slate-400 group-hover:text-blue-600 dark:group-hover:text-blue-400 font-mono flex items-center gap-1">
                      Jump to <ArrowRight size={11} />
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}

