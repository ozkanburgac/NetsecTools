import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Layers,
  Lock,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import {
  CRS_PARANOIA_LEVELS,
  OWASP_API_2023_GUIDELINES,
  OWASP_TOP_10_GUIDELINES,
  SECURITY_HEADER_GUIDELINES,
} from '../data/owaspGuidelines';

interface OwaspGuidelinesPanelProps {
  activeParanoiaLevel: 1 | 2 | 3 | 4;
  onSelectParanoiaLevel: (level: 1 | 2 | 3 | 4) => void;
  onLaunchOwaspAudit: () => void;
}

type GuideSection = 'top10' | 'api2023' | 'crs' | 'headers';

export default function OwaspGuidelinesPanel({
  activeParanoiaLevel,
  onSelectParanoiaLevel,
  onLaunchOwaspAudit,
}: OwaspGuidelinesPanelProps) {
  const [section, setSection] = useState<GuideSection>('top10');
  const [search, setSearch] = useState('');
  const [expandedCode, setExpandedCode] = useState<string>('A01:2021');
  const [snippetMode, setSnippetMode] = useState<'nginx' | 'express'>('nginx');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const q = search.trim().toLowerCase();

  const filteredTop10 = useMemo(() => {
    if (!q) return OWASP_TOP_10_GUIDELINES;
    return OWASP_TOP_10_GUIDELINES.filter(
      (item) =>
        item.code.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.focus2025.toLowerCase().includes(q) ||
        item.crsRuleGroups.some((r) => r.toLowerCase().includes(q)) ||
        item.hardeningChecklist.some((c) => c.toLowerCase().includes(q))
    );
  }, [q]);

  const filteredApi = useMemo(() => {
    if (!q) return OWASP_API_2023_GUIDELINES;
    return OWASP_API_2023_GUIDELINES.filter(
      (item) =>
        item.code.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.mitigation.toLowerCase().includes(q)
    );
  }, [q]);

  const filteredHeaders = useMemo(() => {
    if (!q) return SECURITY_HEADER_GUIDELINES;
    return SECURITY_HEADER_GUIDELINES.filter(
      (item) =>
        item.header.toLowerCase().includes(q) ||
        item.purpose.toLowerCase().includes(q) ||
        item.owaspRef.toLowerCase().includes(q)
    );
  }, [q]);

  const severityStyle = (severity: 'Critical' | 'High' | 'Medium' | 'Low') => {
    if (severity === 'Critical') return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/20';
    if (severity === 'High') return 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20';
    if (severity === 'Medium') return 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20';
    return 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/20';
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <BookOpen size={20} className="text-purple-500" />
              OWASP Guidelines & WAF Standards Reference
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl leading-relaxed">
              Practical defensive reference covering OWASP Top 10:2021 (with 2025+ focus areas), OWASP API Security Top 10:2023, ModSecurity CRS v4.x paranoia levels, and copy-ready security header configurations.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onLaunchOwaspAudit}
              className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors"
            >
              <ShieldCheck size={14} />
              Run Live OWASP Audit
            </button>
          </div>
        </div>

        {/* Navigation + Search */}
        <div className="mt-5 pt-4 border-t border-zinc-200 dark:border-zinc-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-1 overflow-x-auto pb-1 md:pb-0">
            {(
              [
                { id: 'top10', label: 'OWASP Top 10:2021', icon: ShieldAlert },
                { id: 'api2023', label: 'API Security 2023', icon: Lock },
                { id: 'crs', label: 'CRS v4.x Paranoia', icon: Sliders },
                { id: 'headers', label: 'Security Headers', icon: Layers },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              const active = section === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setSection(tab.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 flex items-center gap-1.5 transition-colors ${
                    active
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900'
                      : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                  }`}
                >
                  <Icon size={13} />
                  {tab.label}
                </button>
              );
            })}
          </div>

          {section !== 'crs' && (
            <div className="relative w-full md:w-64 shrink-0">
              <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter rules, codes, headers..."
                className="w-full pl-8 pr-3 py-1.5 bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 rounded-lg text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-purple-500"
              />
            </div>
          )}
        </div>
      </div>

      {/* Section: OWASP Top 10 */}
      {section === 'top10' && (
        <div className="space-y-2.5">
          {filteredTop10.map((item) => {
            const expanded = expandedCode === item.code;
            return (
              <div
                key={item.code}
                className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden transition-colors hover:border-zinc-300 dark:hover:border-zinc-700"
              >
                <button
                  type="button"
                  onClick={() => setExpandedCode(expanded ? '' : item.code)}
                  className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    {expanded ? (
                      <ChevronDown size={15} className="text-zinc-400 shrink-0" />
                    ) : (
                      <ChevronRight size={15} className="text-zinc-400 shrink-0" />
                    )}
                    <span className="font-mono text-xs font-bold text-purple-600 dark:text-purple-400 shrink-0">
                      {item.code}
                    </span>
                    <span className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                      {item.title}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className={`px-2 py-0.5 text-[11px] font-semibold rounded border ${severityStyle(item.riskRating)}`}>
                      {item.riskRating}
                    </span>
                  </div>
                </button>

                {expanded && (
                  <div className="px-5 pb-5 pt-2 border-t border-zinc-100 dark:border-zinc-800 grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
                    <div className="lg:col-span-6 space-y-3">
                      <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed">{item.summary}</p>
                      <div className="p-3 rounded-lg bg-zinc-50 dark:bg-zinc-800/50 border border-zinc-200 dark:border-zinc-700/60 space-y-1">
                        <div className="text-[11px] font-semibold text-zinc-500 uppercase tracking-wide">
                          2025+ Focus & Modernization
                        </div>
                        <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed">{item.focus2025}</p>
                      </div>
                      <div className="flex flex-wrap gap-1.5 text-[11px]">
                        {item.asvsRefs.map((ref) => (
                          <span
                            key={ref}
                            className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-mono"
                          >
                            {ref}
                          </span>
                        ))}
                        {item.crsRuleGroups.map((group) => (
                          <span
                            key={group}
                            className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-700 dark:text-purple-300 font-mono"
                          >
                            CRS {group}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="lg:col-span-6 space-y-3">
                      <div>
                        <div className="text-[11px] font-semibold text-zinc-500 uppercase tracking-wide mb-1.5">
                          Hardening Checklist
                        </div>
                        <ul className="space-y-1.5">
                          {item.hardeningChecklist.map((check, i) => (
                            <li key={i} className="flex items-start gap-2 text-zinc-700 dark:text-zinc-300">
                              <CheckCircle2 size={13} className="text-emerald-500 shrink-0 mt-0.5" />
                              <span>{check}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <div className="text-[11px] font-semibold text-zinc-500 uppercase tracking-wide mb-1">
                          Updated Verification Methods
                        </div>
                        <p className="text-zinc-500 dark:text-zinc-400">
                          {item.testMethods.join(' · ')}
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
          {filteredTop10.length === 0 && (
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-8 text-center text-xs text-zinc-500">
              No OWASP Top 10 guidelines match &ldquo;{search}&rdquo;.
            </div>
          )}
        </div>
      )}

      {/* Section: API Security 2023 */}
      {section === 'api2023' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredApi.map((item) => (
            <div
              key={item.code}
              className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-5 space-y-3"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="font-mono text-xs font-bold text-purple-600 dark:text-purple-400">{item.code}</div>
                  <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 mt-0.5">{item.title}</h4>
                </div>
                <span className={`px-2 py-0.5 text-[11px] font-semibold rounded border shrink-0 ${severityStyle(item.severity)}`}>
                  {item.severity}
                </span>
              </div>
              <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">{item.summary}</p>
              <div className="pt-2 border-t border-zinc-100 dark:border-zinc-800 space-y-2 text-xs">
                <div>
                  <span className="font-semibold text-zinc-500">Test Method: </span>
                  <span className="text-zinc-700 dark:text-zinc-300">{item.testMethod}</span>
                </div>
                <div>
                  <span className="font-semibold text-emerald-600 dark:text-emerald-400">Mitigation: </span>
                  <span className="text-zinc-700 dark:text-zinc-300">{item.mitigation}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Section: CRS v4.x Paranoia Levels */}
      {section === 'crs' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {CRS_PARANOIA_LEVELS.map((pl) => {
            const isActive = activeParanoiaLevel === pl.level;
            return (
              <div
                key={pl.level}
                className={`bg-white dark:bg-zinc-900 border rounded-xl p-5 flex flex-col justify-between gap-4 transition-colors ${
                  isActive
                    ? 'border-purple-500 ring-1 ring-purple-500/30'
                    : 'border-zinc-200 dark:border-zinc-800'
                }`}
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">{pl.name}</div>
                      <div className="text-xs text-zinc-500 dark:text-zinc-400">{pl.tagline}</div>
                    </div>
                    <span className="px-2 py-0.5 text-[11px] font-mono font-semibold rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 shrink-0">
                      FP: {pl.falsePositiveRisk}
                    </span>
                  </div>

                  <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">{pl.description}</p>

                  <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    <span className="font-semibold text-zinc-700 dark:text-zinc-300">Best for: </span>
                    {pl.recommendedFor}
                  </div>

                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {pl.enabledRuleFamilies.map((family) => (
                      <span
                        key={family}
                        className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 text-[11px] font-mono"
                      >
                        {family}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="pt-3 border-t border-zinc-100 dark:border-zinc-800 flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono text-zinc-500">
                    Thresholds: In {pl.defaultInboundThreshold} / Out {pl.defaultOutboundThreshold}
                  </span>
                  <button
                    type="button"
                    onClick={() => onSelectParanoiaLevel(pl.level)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      isActive
                        ? 'bg-emerald-600 text-white'
                        : 'bg-purple-600 hover:bg-purple-500 text-white'
                    }`}
                  >
                    {isActive ? 'Active in Scanner' : `Apply PL${pl.level} to Scanner`}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Section: Security Headers */}
      {section === 'headers' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="text-xs text-zinc-600 dark:text-zinc-400 flex items-center gap-2">
              <Shield size={15} className="text-purple-500" />
              Copy-ready hardening directives for the 8 weighted headers scored by the scanner (0–100, Grade A+ to F).
            </div>
            <div className="flex items-center gap-1 bg-zinc-100 dark:bg-zinc-800 p-1 rounded-lg shrink-0">
              <button
                type="button"
                onClick={() => setSnippetMode('nginx')}
                className={`px-3 py-1 rounded text-xs font-semibold transition-colors ${
                  snippetMode === 'nginx'
                    ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500'
                }`}
              >
                Nginx
              </button>
              <button
                type="button"
                onClick={() => setSnippetMode('express')}
                className={`px-3 py-1 rounded text-xs font-semibold transition-colors ${
                  snippetMode === 'express'
                    ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500'
                }`}
              >
                Express
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {filteredHeaders.map((h) => {
              const snippet = snippetMode === 'nginx' ? h.nginxSnippet : h.expressSnippet;
              const isCopied = copiedId === `${h.header}-${snippetMode}`;
              return (
                <div
                  key={h.header}
                  className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-xs font-bold text-zinc-900 dark:text-zinc-100">{h.header}</div>
                      <div className="text-[11px] text-zinc-500 mt-0.5">
                        Weight: {h.weight} pts · {h.owaspRef}
                      </div>
                    </div>
                    <span className={`px-2 py-0.5 text-[11px] font-semibold rounded border ${severityStyle(h.severity)}`}>
                      {h.severity}
                    </span>
                  </div>
                  <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">{h.purpose}</p>
                  <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3 flex items-start justify-between gap-2">
                    <code className="font-mono text-[11px] text-emerald-300 break-all leading-relaxed">{snippet}</code>
                    <button
                      type="button"
                      onClick={() => handleCopy(snippet, `${h.header}-${snippetMode}`)}
                      className="text-zinc-400 hover:text-white shrink-0 p-1"
                      title="Copy directive"
                    >
                      {isCopied ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
