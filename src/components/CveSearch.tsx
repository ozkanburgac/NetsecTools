import React, { useState, useEffect, useRef } from 'react';
import { apiClient } from '../utils/api';
import { 
  Search, 
  Loader2, 
  ShieldAlert, 
  ExternalLink, 
  AlertTriangle, 
  ChevronDown, 
  ChevronUp, 
  Link as LinkIcon, 
  Server, 
  Flame, 
  ListFilter, 
  Layers, 
  Info,
  Sparkles,
  CheckCircle2
} from 'lucide-react';
import { clsx } from 'clsx';
import CveCriticalityHeatmap, { CveData } from './CveCriticalityHeatmap';

export default function CveSearch() {
  const [keyword, setKeyword] = useState('wordpress');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<CveData[]>([]);
  const [error, setError] = useState('');
  const [expandedCve, setExpandedCve] = useState<string | null>(null);
  const [selectedCveId, setSelectedCveId] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<'both' | 'heatmap' | 'list'>('both');
  const [dataSource, setDataSource] = useState<string | null>(null);
  const [sourceNote, setSourceNote] = useState<string | null>(null);

  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});

  // Preset keywords for rapid exploration
  const presetKeywords = [
    { label: 'WordPress', val: 'wordpress' },
    { label: 'Apache', val: 'apache' },
    { label: 'Nginx', val: 'nginx' },
    { label: 'OpenSSL', val: 'openssl' },
    { label: 'Linux Kernel', val: 'linux' },
    { label: 'Cisco', val: 'cisco' },
    { label: 'Kubernetes', val: 'kubernetes' }
  ];

  const executeSearch = async (searchTerm: string) => {
    const term = searchTerm.trim();
    if (!term || term.length < 2) {
      setError('Please enter a keyword with at least 2 characters.');
      return;
    }

    setLoading(true);
    setError('');
    setResults([]);
    setExpandedCve(null);
    setSelectedCveId(null);
    setDataSource(null);
    setSourceNote(null);

    try {
      const res = await apiClient.post('/api/cve', { keyword: term, limit: 30 });
      setResults(res.data.results || []);
      setDataSource(res.data.source || 'nvd');
      setSourceNote(res.data.note || null);
    } catch (err: any) {
      setError(err.response?.data?.error || err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    executeSearch(keyword);
  };

  // Perform initial search on mount for instant visual engagement
  useEffect(() => {
    executeSearch('wordpress');
  }, []);

  // Handle bubble selection from D3 Heatmap
  const handleSelectFromHeatmap = (cveId: string) => {
    setSelectedCveId(cveId);
    setExpandedCve(cveId);

    // If currently in heatmap-only view, switch to both so the user sees the card
    if (activeView === 'heatmap') {
      setActiveView('both');
    }

    // Scroll to the card smoothly
    setTimeout(() => {
      const targetElement = cardRefs.current[cveId];
      if (targetElement) {
        targetElement.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    }, 150);
  };

  const getSeverityColor = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-500/10 text-red-500 border-red-500/20';
      case 'HIGH': return 'bg-orange-500/10 text-orange-500 border-orange-500/20';
      case 'MEDIUM': return 'bg-amber-500/10 text-amber-500 border-amber-500/20';
      case 'LOW': return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-500 border-emerald-500/20';
      default: return 'bg-zinc-100 dark:bg-zinc-800 text-zinc-400 border-zinc-300 dark:border-zinc-700';
    }
  };

  return (
    <div className="space-y-6">
      {/* Search Header Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div>
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-emerald-500" size={22} />
              CVE Vulnerability Intelligence & Criticality Heatmap
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
              Search national vulnerability databases and visualize severity clusters using a multi-dimensional D3 bubble heatmap.
            </p>
          </div>

          {/* Preset Buttons */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-zinc-400 mr-1">Presets:</span>
            {presetKeywords.map((preset) => (
              <button
                key={preset.val}
                type="button"
                onClick={() => {
                  setKeyword(preset.val);
                  executeSearch(preset.val);
                }}
                className={clsx(
                  "px-2.5 py-1 rounded-lg text-xs font-medium transition-colors border",
                  keyword.toLowerCase() === preset.val
                    ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                    : "bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700"
                )}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        {/* Search Input Form */}
        <form onSubmit={handleSearch} className="flex flex-col sm:flex-row gap-3">
          <div className="flex-1 relative">
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="Enter software, vendor, or technology keyword (e.g., wordpress, apache, openssl, linux)"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl pl-4 pr-10 py-3 text-sm focus:outline-none focus:border-emerald-500 transition-colors"
              title="Keyword to search in the CVE database"
              required
            />
            {keyword && (
              <button
                type="button"
                onClick={() => setKeyword('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 text-xs px-1.5 py-0.5 rounded"
              >
                Clear
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={loading}
            className="bg-emerald-500 hover:bg-emerald-600 text-white dark:text-zinc-950 font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 disabled:opacity-50 shrink-0"
            title="Search for vulnerabilities matching the keyword"
          >
            {loading ? <Loader2 className="animate-spin" size={18} /> : <Search size={18} />}
            Search CVEs
          </button>
        </form>

        {/* Source indicator note if present */}
        {sourceNote && (
          <div className="mt-3 flex items-start gap-2 text-xs text-amber-600 dark:text-amber-400 bg-amber-500/10 border border-amber-500/20 px-3 py-2 rounded-xl">
            <Info size={14} className="shrink-0 mt-0.5" />
            <span>{sourceNote}</span>
          </div>
        )}
      </div>

      {/* Error state */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-4 text-sm space-y-3">
          <div className="flex items-start gap-3">
            <AlertTriangle size={18} className="mt-0.5 shrink-0" />
            <p>{error}</p>
          </div>
          <div className="pl-7">
            <a 
              href={`https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${encodeURIComponent(keyword)}&search_type=all`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
            >
              Search directly on official NVD website <ExternalLink size={14} />
            </a>
          </div>
        </div>
      )}

      {/* Loading State */}
      {loading && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-12 text-center space-y-4">
          <Loader2 className="animate-spin mx-auto text-emerald-500" size={32} />
          <div className="text-zinc-600 dark:text-zinc-400 font-medium text-sm">
            Querying vulnerability databases for "{keyword}"...
          </div>
          <p className="text-xs text-zinc-500 max-w-md mx-auto">
            Extracting CVSS base scores, temporal publication vectors, and affected configurations for Criticality Heatmap rendering.
          </p>
        </div>
      )}

      {/* Empty State */}
      {results.length === 0 && !loading && !error && keyword && (
        <div className="bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-8 text-center space-y-4">
          <div className="text-zinc-500 font-medium">No vulnerabilities found for "{keyword}" via API.</div>
          <a 
            href={`https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${encodeURIComponent(keyword)}&search_type=all`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
          >
            Try searching on the official NVD website <ExternalLink size={14} />
          </a>
        </div>
      )}

      {/* Populated State with Criticality Heatmap Visualization */}
      {results.length > 0 && !loading && (
        <div className="space-y-6">
          {/* View Mode Switcher Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-1">
            <div className="flex items-center gap-2 text-xs text-zinc-500">
              <span className="font-semibold text-zinc-800 dark:text-zinc-200 text-sm">
                {results.length} Disclosed Vulnerabilities
              </span>
              <span>·</span>
              <span>Keyword: <strong className="text-emerald-600 dark:text-emerald-400 font-mono">"{keyword}"</strong></span>
              {dataSource && (
                <>
                  <span>·</span>
                  <span className="capitalize">{dataSource === 'nvd' ? 'Live NVD Feed' : 'Verified Local Intelligence'}</span>
                </>
              )}
            </div>

            {/* View Selector Tabs */}
            <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800 text-xs shrink-0">
              <button
                onClick={() => setActiveView('both')}
                className={clsx(
                  "px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5",
                  activeView === 'both'
                    ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm"
                    : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200"
                )}
              >
                <Layers size={13} />
                Heatmap & Feed
              </button>
              <button
                onClick={() => setActiveView('heatmap')}
                className={clsx(
                  "px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5",
                  activeView === 'heatmap'
                    ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm"
                    : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200"
                )}
              >
                <Flame size={13} />
                Heatmap Only
              </button>
              <button
                onClick={() => setActiveView('list')}
                className={clsx(
                  "px-3 py-1.5 rounded-lg font-medium transition-colors flex items-center gap-1.5",
                  activeView === 'list'
                    ? "bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-sm"
                    : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200"
                )}
              >
                <ListFilter size={13} />
                Findings List
              </button>
            </div>
          </div>

          {/* D3 Criticality Heatmap Bubble Chart Component */}
          {(activeView === 'both' || activeView === 'heatmap') && (
            <CveCriticalityHeatmap
              cves={results}
              selectedCveId={selectedCveId}
              onSelectCve={handleSelectFromHeatmap}
              keyword={keyword}
            />
          )}

          {/* Findings Explorer List */}
          {(activeView === 'both' || activeView === 'list') && (
            <div className="space-y-4 pt-2">
              <div className="flex items-center justify-between px-1">
                <h4 className="font-semibold text-sm text-zinc-800 dark:text-zinc-200 flex items-center gap-2">
                  <ListFilter size={16} />
                  Vulnerability Findings Explorer ({results.length})
                </h4>
                {selectedCveId && (
                  <button
                    onClick={() => {
                      setSelectedCveId(null);
                      setExpandedCve(null);
                    }}
                    className="text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 transition-colors"
                  >
                    Clear Filter
                  </button>
                )}
              </div>

              {results.map((cve) => {
                const isExpanded = expandedCve === cve.id;
                const isSelected = selectedCveId === cve.id;

                return (
                  <div 
                    key={cve.id} 
                    ref={(el) => { cardRefs.current[cve.id] = el; }}
                    className={clsx(
                      "bg-white dark:bg-zinc-900 border rounded-2xl transition-all duration-200 group overflow-hidden shadow-sm",
                      isSelected
                        ? "border-emerald-500 ring-2 ring-emerald-500/20 dark:ring-emerald-500/20"
                        : isExpanded 
                          ? "border-emerald-500/50 dark:border-emerald-500/50" 
                          : "border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700"
                    )}
                  >
                    <div 
                      className="p-6 cursor-pointer flex flex-col gap-4"
                      onClick={() => {
                        setExpandedCve(isExpanded ? null : cve.id);
                        setSelectedCveId(cve.id);
                      }}
                    >
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex items-center gap-3">
                          <div className={clsx(
                            "w-10 h-10 rounded-full border flex items-center justify-center transition-colors",
                            isSelected 
                              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-600 dark:text-emerald-400"
                              : "bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-400 dark:text-zinc-600"
                          )}>
                            <ShieldAlert size={20} />
                          </div>
                          <div>
                            <h5 className="font-mono font-medium text-zinc-800 dark:text-zinc-200 text-lg flex items-center gap-2">
                              {cve.id}
                              {isExpanded ? <ChevronUp size={16} className="text-zinc-400" /> : <ChevronDown size={16} className="text-zinc-400" />}
                              {isSelected && (
                                <span className="text-[10px] uppercase font-sans font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded-full">
                                  Selected in Chart
                                </span>
                              )}
                            </h5>
                            <div className="text-xs text-zinc-500 mt-1 flex items-center gap-2">
                              <span>Published: {new Date(cve.published).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}</span>
                              <span>·</span>
                              <span>{cve.configurations?.length || 0} configurations</span>
                            </div>
                          </div>
                        </div>
                        
                        <div className="flex items-center gap-3">
                          <div className={clsx(
                            "px-3 py-1 rounded-full text-xs font-medium uppercase tracking-wider border flex items-center gap-2",
                            getSeverityColor(cve.severity)
                          )}>
                            {cve.severity}
                            <span className="opacity-70">|</span>
                            {cve.score}
                          </div>
                          <a 
                            href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="p-2 text-zinc-500 hover:text-emerald-600 dark:text-emerald-500 bg-zinc-50 dark:bg-zinc-950 rounded-lg transition-colors border border-transparent hover:border-zinc-200 dark:hover:border-zinc-800"
                            title="View on NVD"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <ExternalLink size={16} />
                          </a>
                        </div>
                      </div>
                      
                      <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                        {cve.description}
                      </p>
                    </div>

                    {isExpanded && (
                      <div className="px-6 pb-6 pt-2 border-t border-zinc-100 dark:border-zinc-800/50 bg-zinc-50/50 dark:bg-zinc-900/50 space-y-6">
                        {/* CVSS Vector */}
                        {cve.vectorString && cve.vectorString !== "N/A" && (
                          <div>
                            <h6 className="text-xs font-semibold text-zinc-500 uppercase tracking-wider mb-2 flex items-center gap-2">
                              <AlertTriangle size={14} /> CVSS Vector String
                            </h6>
                            <div className="bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl font-mono text-xs text-zinc-700 dark:text-zinc-300 break-all">
                              {cve.vectorString}
                            </div>
                          </div>
                        )}

                        {/* Configurations */}
                        {cve.configurations && cve.configurations.length > 0 && (
                          <div>
                            <h6 className="text-xs font-semibold text-zinc-500 uppercase tracking-wider mb-2 flex items-center gap-2">
                              <Server size={14} /> Affected Configurations (CPE)
                            </h6>
                            <div className="bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl max-h-40 overflow-y-auto">
                              <ul className="space-y-1">
                                {cve.configurations.map((conf: string, idx: number) => (
                                  <li key={idx} className="font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all">
                                    {conf}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          </div>
                        )}

                        {/* References */}
                        {cve.references && cve.references.length > 0 && (
                          <div>
                            <h6 className="text-xs font-semibold text-zinc-500 uppercase tracking-wider mb-2 flex items-center gap-2">
                              <LinkIcon size={14} /> References
                            </h6>
                            <div className="bg-white dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3 rounded-xl max-h-40 overflow-y-auto">
                              <ul className="space-y-2">
                                {cve.references.map((ref: any, idx: number) => (
                                  <li key={idx} className="text-xs flex flex-col gap-1">
                                    {ref.source && <span className="text-zinc-400 font-medium">{ref.source}</span>}
                                    <a 
                                      href={ref.url} 
                                      target="_blank" 
                                      rel="noopener noreferrer"
                                      className="text-emerald-600 dark:text-emerald-500 hover:underline break-all"
                                    >
                                      {ref.url}
                                    </a>
                                  </li>
                                ))}
                              </ul>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
