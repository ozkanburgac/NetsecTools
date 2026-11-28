import React, { useState, useEffect, useRef, useMemo } from 'react';
import { Search, Command, ArrowRight, ShieldCheck, Globe, Server, Terminal, Database, Radar, Calculator, Activity, Fingerprint as FingerprintIcon, ShieldAlert, Key, X } from 'lucide-react';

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

export default function GlobalHeaderSearch({ tabs, onSelectTab }: GlobalHeaderSearchProps) {
  const [query, setQuery] = useState('');
  const [isOpen, setIsOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  // Keyboard Shortcuts: Cmd+K / Ctrl+K / '/'
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setIsOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 50);
      } else if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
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
  const detectedEntity = useMemo<{ type: EntityType; label: string }>(() => {
    const q = query.trim();
    if (!q) return { type: 'text', label: 'General Search' };

    // IPv4 Regex
    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    if (ipRegex.test(q)) return { type: 'ip', label: 'IPv4 Address Entity' };

    // CVE Regex
    if (/^CVE-\d{4}-\d{4,7}$/i.test(q)) return { type: 'cve', label: 'CVE Identifier Entity' };

    // Hash Regex (MD5, SHA1, SHA256)
    if (/^[a-fA-F0-9]{32}$/.test(q) || /^[a-fA-F0-9]{40}$/.test(q) || /^[a-fA-F0-9]{64}$/.test(q)) {
      return { type: 'hash', label: 'Cryptographic File Hash' };
    }

    // Email Regex
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) return { type: 'email', label: 'Email Address Entity' };

    // Domain Regex
    if (/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(q)) {
      return { type: 'domain', label: 'Domain Name Entity' };
    }

    return { type: 'text', label: 'Tool Search' };
  }, [query]);

  // Tool Matches
  const matchedTools = useMemo(() => {
    const q = query.toLowerCase().trim();
    if (!q) return tabs.slice(0, 6); // default top tools

    return tabs.filter(t => t.name.toLowerCase().includes(q) || t.id.toLowerCase().includes(q));
  }, [tabs, query]);

  const handleExecuteAction = (tabId: string, target?: string) => {
    onSelectTab(tabId, target);
    setIsOpen(false);
    setQuery('');
  };

  return (
    <div ref={containerRef} className="relative w-full max-w-md">
      {/* Header Search Trigger Bar */}
      <div className="relative">
        <Search size={15} className="absolute left-3.5 top-2.5 text-zinc-400" />
        <input
          ref={searchInputRef}
          type="text"
          value={query}
          onFocus={() => setIsOpen(true)}
          onChange={(e) => {
            setQuery(e.target.value);
            setIsOpen(true);
          }}
          placeholder="Quick jump or lookup IP, domain, CVE... (⌘K / /)"
          className="w-full pl-9 pr-12 py-2 bg-zinc-100 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700/80 rounded-xl text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500/80 transition-all font-sans"
        />
        {query ? (
          <button
            onClick={() => {
              setQuery('');
              setIsOpen(false);
            }}
            className="absolute right-3 top-2.5 text-zinc-400 hover:text-zinc-200"
          >
            <X size={14} />
          </button>
        ) : (
          <kbd className="absolute right-3 top-2.5 px-1.5 py-0.5 text-[10px] font-mono bg-zinc-200 dark:bg-zinc-700 text-zinc-500 dark:text-zinc-400 rounded">
            ⌘K
          </kbd>
        )}
      </div>

      {/* Auto-Complete / Entity Quick Routing Dropdown Modal */}
      {isOpen && (
        <div className="absolute top-12 left-0 right-0 z-50 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-2xl overflow-hidden text-xs max-h-[75vh] overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800">
          {/* Entity Badge Header */}
          {query.trim() && (
            <div className="p-3 bg-zinc-50 dark:bg-zinc-800/40 flex items-center justify-between">
              <span className="text-[11px] font-semibold text-zinc-500">Detected Query Entity:</span>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                {detectedEntity.label}
              </span>
            </div>
          )}

          {/* Quick Action Routing Suggestions Based on Entity Type */}
          {detectedEntity.type === 'ip' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-zinc-400">Targeted IP Routing Options for &quot;{query}&quot;</div>
              <button
                onClick={() => handleExecuteAction('ipcalc', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Calculator size={15} className="text-emerald-500" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Analyze in IP Calculator & Geolocation</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                onClick={() => handleExecuteAction('portscan', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Server size={15} className="text-emerald-500" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Run TCP/UDP Port Scanner on {query}</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                onClick={() => handleExecuteAction('osint', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Radar size={15} className="text-cyan-400" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Query OSINT Intelligence Hub for {query}</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {detectedEntity.type === 'domain' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-zinc-400">Targeted Domain Routing Options for &quot;{query}&quot;</div>
              <button
                onClick={() => handleExecuteAction('dns', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Globe size={15} className="text-blue-400" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Lookup DNS Records for {query}</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                onClick={() => handleExecuteAction('webanalysis', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <ShieldCheck size={15} className="text-purple-400" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Analyze Web Security Headers for {query}</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>

              <button
                onClick={() => handleExecuteAction('vulnscan', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <ShieldAlert size={15} className="text-red-400" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Run WP Scan & OWASP Assessment on {query}</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {detectedEntity.type === 'cve' && (
            <div className="p-2 space-y-1">
              <div className="px-2 py-1 text-[10px] font-bold uppercase text-zinc-400">CVE Identifier Routing Options</div>
              <button
                onClick={() => handleExecuteAction('cve', query)}
                className="w-full text-left p-2 rounded-xl hover:bg-emerald-500/10 hover:text-emerald-400 transition-colors flex items-center justify-between group"
              >
                <div className="flex items-center gap-2">
                  <Database size={15} className="text-purple-400" />
                  <span className="font-semibold text-zinc-800 dark:text-zinc-200">Search {query} in CVE Database Index</span>
                </div>
                <ArrowRight size={13} className="opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            </div>
          )}

          {/* Matching Tool Navigation Links */}
          <div className="p-2 space-y-1">
            <div className="px-2 py-1 text-[10px] font-bold uppercase text-zinc-400">Available Tool Modules ({matchedTools.length})</div>
            {matchedTools.length === 0 ? (
              <div className="p-3 text-center text-zinc-500 text-[11px]">No tools match &quot;{query}&quot;</div>
            ) : (
              matchedTools.map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    onClick={() => handleExecuteAction(t.id, query)}
                    className="w-full text-left p-2 rounded-xl hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors flex items-center justify-between group"
                  >
                    <div className="flex items-center gap-2.5">
                      <div className="p-1.5 bg-zinc-100 dark:bg-zinc-800 rounded-lg text-zinc-600 dark:text-zinc-300 group-hover:text-emerald-400">
                        <Icon size={14} />
                      </div>
                      <span className="font-semibold text-zinc-800 dark:text-zinc-200">{t.name}</span>
                    </div>
                    <span className="text-[10px] text-zinc-400 group-hover:text-emerald-400 font-mono flex items-center gap-1">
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
