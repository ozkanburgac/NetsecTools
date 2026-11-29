import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Clock,
  CornerDownLeft,
  Network,
  Search,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import { ENTITY_TYPE_META } from './OsintEntityGraph';
import type { GraphEntityType, OsintGraphEntity, OsintType } from '../types/osint';

export interface RecentSearchSuggestionSource {
  query: string;
  detectedType: OsintType;
  timestamp: string;
  riskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
}

export interface AutocompleteSuggestion {
  id: string;
  value: string;
  label: string;
  osintType: OsintType;
  graphType: GraphEntityType;
  category: 'recent' | 'graph';
  subtitle: string;
  threatLevel: string;
  riskScore?: number;
  timestamp?: string;
  inGraph?: boolean;
  graphEntityId?: string;
  score: number;
}

interface OsintAutocompleteInputProps {
  value: string;
  onChange: (value: string) => void;
  onSelectSuggestion: (value: string, type: OsintType, runImmediately: boolean) => void;
  onRemoveRecent?: (queryValue: string) => void;
  onFocusGraphNode?: (entityId: string) => void;
  recentHistory: RecentSearchSuggestionSource[];
  cachedGraphNodes: OsintGraphEntity[];
  placeholder?: string;
  disabled?: boolean;
}

type CategoryFilter = 'all' | 'recent' | 'graph';

function mapGraphTypeToOsintType(type: GraphEntityType): OsintType {
  switch (type) {
    case 'ip':
    case 'domain':
    case 'url':
    case 'email':
    case 'username':
    case 'hash':
    case 'asn':
      return type;
    default:
      return 'auto';
  }
}

function mapOsintTypeToGraphType(type: OsintType): GraphEntityType {
  switch (type) {
    case 'ip':
    case 'domain':
    case 'url':
    case 'email':
    case 'username':
    case 'hash':
    case 'asn':
      return type;
    default:
      return 'custom_source';
  }
}

function getThreatTextClass(level: string): string {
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
}

function formatRelativeTime(iso?: string): string {
  if (!iso) return '';
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return '';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function computeMatchScore(
  needle: string,
  value: string,
  label: string,
  subtitle: string,
  typeLabel: string,
  isRecent: boolean
): number {
  if (!needle) return isRecent ? 100 : 70;

  const v = value.toLowerCase();
  const l = label.toLowerCase();
  const s = subtitle.toLowerCase();
  const t = typeLabel.toLowerCase();

  let base = 0;
  if (v === needle || l === needle) {
    base = 140;
  } else if (v.startsWith(needle) || l.startsWith(needle)) {
    base = 115;
  } else if (v.includes(needle) || l.includes(needle)) {
    base = 85;
  } else if (t.startsWith(needle) || t.includes(needle)) {
    base = 60;
  } else if (s.includes(needle)) {
    base = 45;
  } else {
    return -1;
  }

  return base + (isRecent ? 12 : 0);
}

function HighlightedText({ text, query }: { text: string; query: string }) {
  const needle = query.trim();
  if (!needle) return <>{text}</>;

  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const idx = lowerText.indexOf(lowerNeedle);
  if (idx === -1) return <>{text}</>;

  return (
    <>
      {text.slice(0, idx)}
      <mark className="bg-cyan-500/20 text-cyan-800 dark:text-cyan-200 rounded-xs px-0.5 font-semibold">
        {text.slice(idx, idx + needle.length)}
      </mark>
      {text.slice(idx + needle.length)}
    </>
  );
}

export default function OsintAutocompleteInput({
  value,
  onChange,
  onSelectSuggestion,
  onRemoveRecent,
  onFocusGraphNode,
  recentHistory,
  cachedGraphNodes,
  placeholder = 'Enter IP, Domain, Site URL, Email, Username, File Hash, ASN, MAC, or Phone...',
  disabled = false,
}: OsintAutocompleteInputProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const listboxId = useId();

  const [isOpen, setIsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');

  // Close suggestions when clicking outside
  useEffect(() => {
    const handleOutsideClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
        setActiveIndex(-1);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  const { allRecentSuggestions, allGraphSuggestions } = useMemo(() => {
    const needle = value.trim().toLowerCase();

    // Index cached graph nodes by normalized value for deduplication & cross-referencing
    const graphByValue = new Map<string, OsintGraphEntity>();
    cachedGraphNodes.forEach((node) => {
      const key = node.value.trim().toLowerCase();
      if (key && !graphByValue.has(key)) {
        graphByValue.set(key, node);
      }
    });

    const seenValues = new Set<string>();
    const recentItems: AutocompleteSuggestion[] = [];

    recentHistory.forEach((item, idx) => {
      const cleanVal = item.query.trim();
      const key = cleanVal.toLowerCase();
      if (!cleanVal || seenValues.has(key)) return;

      const graphMatch = graphByValue.get(key);
      const graphType = graphMatch ? graphMatch.type : mapOsintTypeToGraphType(item.detectedType);
      const typeLabel = ENTITY_TYPE_META[graphType]?.label || item.detectedType.toUpperCase();
      const relTime = formatRelativeTime(item.timestamp);
      const subtitle = relTime ? `Searched ${relTime}` : 'Recent search';

      const score = computeMatchScore(needle, cleanVal, cleanVal, subtitle, typeLabel, true);
      if (score < 0) return;

      seenValues.add(key);
      recentItems.push({
        id: `recent-${idx}-${key}`,
        value: cleanVal,
        label: cleanVal,
        osintType: item.detectedType,
        graphType,
        category: 'recent',
        subtitle,
        threatLevel: item.threatLevel,
        riskScore: item.riskScore,
        timestamp: item.timestamp,
        inGraph: Boolean(graphMatch),
        graphEntityId: graphMatch?.id,
        score: score - idx * 0.25,
      });
    });

    const graphItems: AutocompleteSuggestion[] = [];
    cachedGraphNodes.forEach((node, idx) => {
      const cleanVal = node.value.trim();
      const key = cleanVal.toLowerCase();
      if (!cleanVal || seenValues.has(key)) return;

      const meta = ENTITY_TYPE_META[node.type] || ENTITY_TYPE_META.custom_source;
      const subtitle = `Graph · ${node.source || 'Cached Node'}`;
      const score = computeMatchScore(needle, cleanVal, node.label || cleanVal, subtitle, meta.label, false);
      if (score < 0) return;

      seenValues.add(key);
      graphItems.push({
        id: `graph-${node.id}`,
        value: cleanVal,
        label: node.label || cleanVal,
        osintType: mapGraphTypeToOsintType(node.type),
        graphType: node.type,
        category: 'graph',
        subtitle,
        threatLevel: node.riskLevel || 'Clean',
        timestamp: node.discoveredAt,
        inGraph: true,
        graphEntityId: node.id,
        score: score - idx * 0.1,
      });
    });

    recentItems.sort((a, b) => b.score - a.score);
    graphItems.sort((a, b) => b.score - a.score);

    return {
      allRecentSuggestions: recentItems.slice(0, 6),
      allGraphSuggestions: graphItems.slice(0, 10),
    };
  }, [value, recentHistory, cachedGraphNodes]);

  const visibleRecent = categoryFilter === 'graph' ? [] : allRecentSuggestions;
  const visibleGraph = categoryFilter === 'recent' ? [] : allGraphSuggestions;

  const flatSuggestions = useMemo(
    () => [...visibleRecent, ...visibleGraph],
    [visibleRecent, visibleGraph]
  );

  // Reset active highlight when the visible suggestion list changes
  useEffect(() => {
    setActiveIndex((prev) => (prev >= flatSuggestions.length ? -1 : prev));
  }, [flatSuggestions.length]);

  // Keep active keyboard-selected item scrolled into view
  useEffect(() => {
    if (activeIndex < 0 || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>(
      `[data-suggestion-idx="${activeIndex}"]`
    );
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex]);

  const handleChoose = (item: AutocompleteSuggestion, runImmediately: boolean) => {
    setIsOpen(false);
    setActiveIndex(-1);
    onSelectSuggestion(item.value, item.osintType, runImmediately);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!isOpen) {
        setIsOpen(true);
        setActiveIndex(flatSuggestions.length > 0 ? 0 : -1);
      } else if (flatSuggestions.length > 0) {
        setActiveIndex((prev) => (prev + 1) % flatSuggestions.length);
      }
      return;
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!isOpen) {
        setIsOpen(true);
        setActiveIndex(flatSuggestions.length > 0 ? flatSuggestions.length - 1 : -1);
      } else if (flatSuggestions.length > 0) {
        setActiveIndex((prev) => (prev <= 0 ? flatSuggestions.length - 1 : prev - 1));
      }
      return;
    }

    if (e.key === 'Escape') {
      if (isOpen) {
        e.preventDefault();
        setIsOpen(false);
        setActiveIndex(-1);
      }
      return;
    }

    if (e.key === 'Tab' && isOpen && flatSuggestions.length > 0) {
      const target = activeIndex >= 0 ? flatSuggestions[activeIndex] : flatSuggestions[0];
      if (target) {
        e.preventDefault();
        handleChoose(target, false);
      }
      return;
    }

    if (e.key === 'Enter' && isOpen && activeIndex >= 0 && flatSuggestions[activeIndex]) {
      e.preventDefault();
      handleChoose(flatSuggestions[activeIndex], true);
    }
  };

  const totalIndexed = recentHistory.length + cachedGraphNodes.length;
  const activeOptionId =
    activeIndex >= 0 && flatSuggestions[activeIndex]
      ? `${listboxId}-opt-${activeIndex}`
      : undefined;

  const renderSuggestionRow = (item: AutocompleteSuggestion, flatIdx: number) => {
    const isActive = flatIdx === activeIndex;
    const meta = ENTITY_TYPE_META[item.graphType] || ENTITY_TYPE_META.custom_source;
    const Icon = meta.icon;

    return (
      <div
        key={item.id}
        id={`${listboxId}-opt-${flatIdx}`}
        role="option"
        aria-selected={isActive}
        data-testid={`osint-autocomplete-item-${item.category}`}
        data-suggestion-value={item.value}
        data-suggestion-idx={flatIdx}
        onMouseEnter={() => setActiveIndex(flatIdx)}
        onMouseDown={(e) => {
          // Prevent input blur before click handler runs
          e.preventDefault();
        }}
        onClick={() => handleChoose(item, true)}
        className={clsx(
          'px-3 py-2 flex items-center justify-between gap-2.5 cursor-pointer transition-colors text-xs',
          isActive
            ? 'bg-cyan-500/12 dark:bg-cyan-500/15'
            : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/60'
        )}
      >
        <div className="flex items-center gap-2.5 min-w-0 flex-1">
          <div
            className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 border"
            style={{
              backgroundColor: `${meta.color}18`,
              borderColor: `${meta.color}38`,
            }}
          >
            <Icon size={13} className={meta.textClass} />
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 min-w-0">
              <span className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                <HighlightedText text={item.value} query={value} />
              </span>
              <span
                className="text-[10px] font-mono font-semibold px-1.5 py-0.2 rounded shrink-0"
                style={{
                  backgroundColor: `${meta.color}18`,
                  color: meta.color,
                }}
              >
                {meta.shortTag}
              </span>
              {item.category === 'recent' && item.inGraph && (
                <span className="text-[10px] font-mono text-cyan-600 dark:text-cyan-400 inline-flex items-center gap-0.5 shrink-0">
                  <Network size={10} /> In Graph
                </span>
              )}
            </div>
            <div className="text-[11px] text-zinc-500 truncate flex items-center gap-1.5">
              <span>{item.subtitle}</span>
              <span aria-hidden="true">·</span>
              <span className={getThreatTextClass(item.threatLevel)}>
                {item.threatLevel}
                {item.riskScore !== undefined ? ` (${item.riskScore})` : ''}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {item.inGraph && item.graphEntityId && onFocusGraphNode && (
            <button
              type="button"
              data-testid="osint-autocomplete-open-graph"
              onMouseDown={(e) => e.preventDefault()}
              onClick={(e) => {
                e.stopPropagation();
                setIsOpen(false);
                onFocusGraphNode(item.graphEntityId!);
              }}
              className="p-1 text-zinc-400 hover:text-cyan-600 dark:hover:text-cyan-400 rounded-md hover:bg-zinc-200/60 dark:hover:bg-zinc-700/60 transition-colors"
              title="Open in Entity Graph"
            >
              <Network size={13} />
            </button>
          )}
          {item.category === 'recent' && onRemoveRecent && (
            <button
              type="button"
              data-testid="osint-autocomplete-remove-recent"
              onMouseDown={(e) => e.preventDefault()}
              onClick={(e) => {
                e.stopPropagation();
                onRemoveRecent(item.value);
              }}
              className="p-1 text-zinc-400 hover:text-red-500 rounded-md hover:bg-zinc-200/60 dark:hover:bg-zinc-700/60 transition-colors"
              title="Remove from recent searches"
            >
              <Trash2 size={12} />
            </button>
          )}
          {isActive && (
            <span className="text-[10px] font-mono text-cyan-600 dark:text-cyan-400 inline-flex items-center gap-0.5 pl-1">
              <CornerDownLeft size={11} />
            </span>
          )}
        </div>
      </div>
    );
  };

  return (
    <div ref={containerRef} className="flex-1 relative">
      <div className="absolute left-3.5 top-3.5 text-zinc-400 pointer-events-none">
        <Search size={17} />
      </div>

      <input
        ref={inputRef}
        type="text"
        role="combobox"
        aria-expanded={isOpen}
        aria-autocomplete="list"
        aria-controls={listboxId}
        aria-activedescendant={activeOptionId}
        autoComplete="off"
        spellCheck={false}
        data-testid="osint-research-input"
        value={value}
        disabled={disabled}
        onFocus={() => setIsOpen(true)}
        onChange={(e) => {
          onChange(e.target.value);
          setIsOpen(true);
          setActiveIndex(-1);
        }}
        onKeyDown={handleKeyDown}
        placeholder={placeholder}
        className="w-full pl-10 pr-24 py-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-sm font-mono focus:outline-none focus:border-cyan-500 transition-colors"
        required
      />

      {/* Inline Clear & Indexed Suggestions Trigger */}
      <div className="absolute right-2.5 top-2.5 flex items-center gap-1">
        {value && !disabled && (
          <button
            type="button"
            data-testid="osint-autocomplete-clear"
            onClick={() => {
              onChange('');
              setIsOpen(true);
              setActiveIndex(-1);
              inputRef.current?.focus();
            }}
            className="p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 rounded-md transition-colors"
            title="Clear query"
          >
            <X size={14} />
          </button>
        )}
        <button
          type="button"
          data-testid="osint-autocomplete-toggle"
          onClick={() => {
            setIsOpen((prev) => !prev);
            inputRef.current?.focus();
          }}
          className={clsx(
            'px-2 py-1 rounded-lg text-[10px] font-mono tabular-nums border transition-colors inline-flex items-center gap-1',
            isOpen
              ? 'bg-cyan-500/12 text-cyan-700 dark:text-cyan-300 border-cyan-500/35'
              : 'bg-white dark:bg-zinc-900 text-zinc-500 border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/40'
          )}
          title="Browse recent searches & cached graph nodes"
        >
          <Sparkles size={11} className="text-cyan-500" />
          <span>{totalIndexed}</span>
        </button>
      </div>

      {/* Autocomplete Suggestions Popover */}
      {isOpen && (
        <div
          id={listboxId}
          role="listbox"
          data-testid="osint-autocomplete-dropdown"
          className="absolute left-0 right-0 top-full mt-1.5 z-40 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-xl overflow-hidden"
        >
          {/* Filter Tabs Header */}
          <div className="px-3 py-2 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/80 flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="inline-flex items-center gap-1">
              {(
                [
                  {
                    id: 'all',
                    label: 'All',
                    count: allRecentSuggestions.length + allGraphSuggestions.length,
                  },
                  {
                    id: 'recent',
                    label: 'Recent Searches',
                    count: allRecentSuggestions.length,
                  },
                  {
                    id: 'graph',
                    label: 'Cached Graph Nodes',
                    count: allGraphSuggestions.length,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`osint-autocomplete-filter-${tab.id}`}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    setCategoryFilter(tab.id);
                    setActiveIndex(-1);
                  }}
                  className={clsx(
                    'px-2 py-0.5 rounded-md font-medium transition-colors inline-flex items-center gap-1 whitespace-nowrap',
                    categoryFilter === tab.id
                      ? 'bg-cyan-600 text-white'
                      : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/70 dark:hover:bg-zinc-800'
                  )}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono tabular-nums text-[10px] opacity-85">
                    {tab.count}
                  </span>
                </button>
              ))}
            </div>

            {value.trim() && (
              <span className="text-[10px] font-mono text-zinc-500">
                Matching &ldquo;{value.trim()}&rdquo;
              </span>
            )}
          </div>

          {/* Scrollable Suggestions List */}
          <div ref={listRef} className="max-h-80 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/70">
            {flatSuggestions.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-zinc-500 space-y-1">
                <p className="font-medium text-zinc-700 dark:text-zinc-300">
                  {value.trim()
                    ? `No recent entities or cached graph nodes match "${value.trim()}"`
                    : 'No recent searches or cached graph nodes yet'}
                </p>
                <p className="text-[11px]">
                  Press <span className="font-mono text-cyan-600 dark:text-cyan-400">Enter</span> to run a fresh multi-source OSINT investigation.
                </p>
              </div>
            ) : (
              <>
                {visibleRecent.length > 0 && (
                  <div>
                    <div className="px-3 py-1.5 bg-zinc-50/70 dark:bg-zinc-950/50 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                      <Clock size={11} className="text-cyan-500" />
                      Recently Searched Entities ({visibleRecent.length})
                    </div>
                    <div className="divide-y divide-zinc-100/80 dark:divide-zinc-800/60">
                      {visibleRecent.map((item, idx) => renderSuggestionRow(item, idx))}
                    </div>
                  </div>
                )}

                {visibleGraph.length > 0 && (
                  <div>
                    <div className="px-3 py-1.5 bg-zinc-50/70 dark:bg-zinc-950/50 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                      <Network size={11} className="text-cyan-500" />
                      Cached Graph Nodes ({visibleGraph.length})
                    </div>
                    <div className="divide-y divide-zinc-100/80 dark:divide-zinc-800/60">
                      {visibleGraph.map((item, idx) =>
                        renderSuggestionRow(item, visibleRecent.length + idx)
                      )}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>

          {/* Keyboard Navigation Hints Footer */}
          <div className="px-3 py-1.5 border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/80 flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-zinc-500">
            <span>↑↓ Navigate · ↵ Investigate · Tab Fill · Esc Close</span>
            <span className="tabular-nums">
              {recentHistory.length} recent · {cachedGraphNodes.length} cached nodes
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
