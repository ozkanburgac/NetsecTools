import React, { useState } from 'react';
import {
  Globe,
  Plug,
  Link2,
  Plus,
  Trash2,
  Play,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Network,
  KeyRound,
  Database,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import type {
  CustomOsintSource,
  CustomSourceKind,
  MultiSourceFinding,
  OsintGraphEntity,
  PlatformConnectorInfo,
} from '../types/osint';

export const CUSTOM_SOURCES_STORAGE_KEY = 'netsec_osint_custom_sources_v1';

export const DEFAULT_CUSTOM_SOURCES: CustomOsintSource[] = [
  {
    id: 'preset-hackertarget-host',
    name: 'HackerTarget Host Search API',
    kind: 'rest_api',
    url: 'https://api.hackertarget.com/hostsearch/?q={query}',
    category: 'DNS & Subdomains',
    description: 'Public API returning discovered subdomains and IP pairs for a domain.',
    responseType: 'text',
    enabled: false,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'preset-rdap-domain',
    name: 'RDAP Domain JSON Feed',
    kind: 'rest_api',
    url: 'https://rdap.org/domain/{query}',
    category: 'Registry API',
    description: 'Authoritative ICANN RDAP JSON lookup endpoint.',
    responseType: 'json',
    enabled: false,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'preset-cisa-kev',
    name: 'CISA KEV Advisory Site',
    kind: 'site_url',
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    category: 'Threat Advisories',
    description: 'Inspect CISA Known Exploited Vulnerabilities catalog page metadata & links.',
    responseType: 'html',
    enabled: false,
    createdAt: new Date().toISOString(),
  },
];

export function loadCustomOsintSources(): CustomOsintSource[] {
  try {
    const raw = localStorage.getItem(CUSTOM_SOURCES_STORAGE_KEY);
    if (!raw) return DEFAULT_CUSTOM_SOURCES;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed;
  } catch {}
  return DEFAULT_CUSTOM_SOURCES;
}

interface OsintSourcesManagerProps {
  connectors: PlatformConnectorInfo[];
  selectedPlatformIds: string[];
  onTogglePlatform: (id: string) => void;
  customSources: CustomOsintSource[];
  onAddCustomSource: (source: CustomOsintSource) => void;
  onToggleCustomSource: (id: string) => void;
  onDeleteCustomSource: (id: string) => void;
  onUpdateCustomSourceStatus: (id: string, status: 'ok' | 'error', summary: string) => void;
  onPushEntitiesToGraph: (entities: OsintGraphEntity[]) => void;
  defaultTestQuery: string;
}

export default function OsintSourcesManager({
  connectors,
  selectedPlatformIds,
  onTogglePlatform,
  customSources,
  onAddCustomSource,
  onToggleCustomSource,
  onDeleteCustomSource,
  onUpdateCustomSourceStatus,
  onPushEntitiesToGraph,
  defaultTestQuery,
}: OsintSourcesManagerProps) {
  const { showToast } = useToast();

  const [kind, setKind] = useState<CustomSourceKind>('site_url');
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [category, setCategory] = useState('Web Research');
  const [description, setDescription] = useState('');
  const [responseType, setResponseType] = useState<'auto' | 'json' | 'html' | 'text'>('auto');
  const [jsonResultPath, setJsonResultPath] = useState('');
  const [formError, setFormError] = useState('');

  const [testQuery, setTestQuery] = useState(defaultTestQuery || 'github.com');
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testOutput, setTestOutput] = useState<{
    sourceName: string;
    finding: MultiSourceFinding;
    entities: OsintGraphEntity[];
  } | null>(null);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    const trimmedName = name.trim();
    const trimmedUrl = url.trim();
    if (!trimmedName) {
      setFormError('Provide a short name for this source.');
      return;
    }

    try {
      const checkSample = trimmedUrl.replace(/\{query\}/g, 'example.com').replace(/%s/g, 'example.com');
      const parsed = new URL(checkSample);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        setFormError('URL must start with http:// or https://.');
        return;
      }
    } catch {
      setFormError('Enter a valid URL (e.g. https://example.com or https://api.example.com/lookup?q={query}).');
      return;
    }

    const newSrc: CustomOsintSource = {
      id: `custom-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name: trimmedName,
      kind,
      url: trimmedUrl,
      category: category.trim() || (kind === 'site_url' ? 'Site URL' : kind === 'rest_api' ? 'Custom API' : 'Search Pivot'),
      description: description.trim() || undefined,
      responseType: kind === 'rest_api' ? (responseType === 'auto' ? 'json' : responseType) : responseType,
      jsonResultPath: kind === 'rest_api' && jsonResultPath.trim() ? jsonResultPath.trim() : undefined,
      enabled: true,
      createdAt: new Date().toISOString(),
    };

    onAddCustomSource(newSrc);
    setName('');
    setUrl('');
    setDescription('');
    setJsonResultPath('');
    showToast(`Added "${trimmedName}" to active research sources.`, 'success');
  };

  const handleTestSource = async (src: CustomOsintSource) => {
    setTestingId(src.id);
    setTestOutput(null);
    try {
      const res = await apiClient.post<{ finding: MultiSourceFinding; entities: OsintGraphEntity[] }>(
        '/api/osint/custom-source/query',
        { source: src, query: testQuery.trim() || 'github.com' }
      );
      const { finding, entities } = res.data;
      setTestOutput({ sourceName: src.name, finding, entities });
      onUpdateCustomSourceStatus(src.id, finding.status === 'error' ? 'error' : 'ok', finding.summary);
      showToast(finding.summary, finding.status === 'error' ? 'error' : 'success');
    } catch (err: any) {
      const msg = err.response?.data?.error || err.message || 'Source inspection failed';
      onUpdateCustomSourceStatus(src.id, 'error', msg);
      showToast(msg, 'error');
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div data-testid="osint-sources-manager" className="space-y-6">
      {/* Section 1: Add Site URLs & Custom API Connectors */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Plug size={16} className="text-cyan-500" />
              Add Site URLs &amp; Custom API Research Connectors
            </h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Register target websites for live entity extraction, integrate public JSON/text APIs using{' '}
              <code className="font-mono text-cyan-600 dark:text-cyan-400">{'{query}'}</code> placeholders, or add quick research URL templates.
            </p>
          </div>

          <div className="flex items-center p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs shrink-0">
            {(
              [
                { id: 'site_url', label: 'Site URL', icon: Globe },
                { id: 'rest_api', label: 'REST API', icon: Database },
                { id: 'pivot_template', label: 'Search Link', icon: Link2 },
              ] as const
            ).map((opt) => {
              const Icon = opt.icon;
              return (
                <button
                  key={opt.id}
                  type="button"
                  data-testid={`custom-source-kind-${opt.id}`}
                  onClick={() => {
                    setKind(opt.id);
                    setCategory(opt.id === 'site_url' ? 'Site URL' : opt.id === 'rest_api' ? 'Custom API' : 'Search Pivot');
                  }}
                  className={clsx(
                    'px-3 py-1.5 rounded-lg font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                    kind === opt.id
                      ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  )}
                >
                  <Icon size={13} />
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <form onSubmit={handleAdd} data-testid="custom-source-form" className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-3 space-y-1">
              <label className="block text-[11px] font-medium text-zinc-500">Source Name</label>
              <input
                type="text"
                data-testid="custom-source-name-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={
                  kind === 'site_url'
                    ? 'e.g. Target Security Portal'
                    : kind === 'rest_api'
                    ? 'e.g. IPInfo JSON API'
                    : 'e.g. Censys Host Pivot'
                }
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-cyan-500"
                required
              />
            </div>

            <div className="md:col-span-6 space-y-1">
              <label className="block text-[11px] font-medium text-zinc-500">
                {kind === 'site_url' ? 'Website URL (http/https)' : 'Endpoint URL (use {query} placeholder)'}
              </label>
              <input
                type="text"
                data-testid="custom-source-url-input"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={
                  kind === 'site_url'
                    ? 'https://example.com/security'
                    : kind === 'rest_api'
                    ? 'https://api.example.com/v1/search?q={query}'
                    : 'https://search.censys.io/search?resource=hosts&q={query}'
                }
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-cyan-500"
                required
              />
            </div>

            <div className="md:col-span-3 space-y-1">
              <label className="block text-[11px] font-medium text-zinc-500">Category</label>
              <input
                type="text"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                placeholder="e.g. Threat Advisories"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className={kind === 'rest_api' ? 'md:col-span-5 space-y-1' : 'md:col-span-9 space-y-1'}>
              <label className="block text-[11px] font-medium text-zinc-500">Description (optional)</label>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What intelligence does this site or API return?"
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:border-cyan-500"
              />
            </div>

            {kind === 'rest_api' && (
              <>
                <div className="md:col-span-2 space-y-1">
                  <label className="block text-[11px] font-medium text-zinc-500">Format</label>
                  <select
                    value={responseType}
                    onChange={(e) => setResponseType(e.target.value as 'auto' | 'json' | 'html' | 'text')}
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-2 text-xs focus:outline-none focus:border-cyan-500"
                  >
                    <option value="auto">Auto</option>
                    <option value="json">JSON</option>
                    <option value="text">Text</option>
                    <option value="html">HTML</option>
                  </select>
                </div>
                <div className="md:col-span-2 space-y-1">
                  <label className="block text-[11px] font-medium text-zinc-500">JSON Path (opt.)</label>
                  <input
                    type="text"
                    value={jsonResultPath}
                    onChange={(e) => setJsonResultPath(e.target.value)}
                    placeholder="e.g. data.items"
                    className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </>
            )}

            <div className="md:col-span-3">
              <button
                type="submit"
                data-testid="custom-source-add-btn"
                className="w-full py-2 px-4 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium rounded-lg transition-colors inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <Plus size={14} /> Add Research Source
              </button>
            </div>
          </div>

          {formError && (
            <div className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1.5">
              <AlertTriangle size={13} />
              <span>{formError}</span>
            </div>
          )}
        </form>

        {/* Configured Custom Site URLs & APIs Table */}
        <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <h4 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              Saved Site URLs &amp; Custom API Connectors ({customSources.length})
            </h4>
            <div className="flex items-center gap-2 text-xs">
              <span className="text-zinc-500">Live test query:</span>
              <input
                type="text"
                value={testQuery}
                onChange={(e) => setTestQuery(e.target.value)}
                placeholder="github.com"
                className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-1 text-xs font-mono w-44 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          {customSources.length === 0 ? (
            <div className="p-6 text-center text-xs text-zinc-500 border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl">
              No custom site URLs or APIs added yet. Use the form above to add a target URL or public API connector.
            </div>
          ) : (
            <div data-testid="custom-sources-list" className="divide-y divide-zinc-200 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
              {customSources.map((src) => (
                <div
                  key={src.id}
                  data-testid="custom-source-item"
                  className="p-3.5 bg-zinc-50/50 dark:bg-zinc-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <input
                      type="checkbox"
                      checked={src.enabled}
                      onChange={() => onToggleCustomSource(src.id)}
                      className="mt-1 rounded border-zinc-300 dark:border-zinc-700 text-cyan-600 focus:ring-cyan-500 cursor-pointer"
                      title="Include in Multi-Source Research runs"
                    />
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">{src.name}</span>
                        <span className="text-[11px] text-zinc-500">
                          {src.kind === 'site_url' ? 'Site URL' : src.kind === 'rest_api' ? 'REST API' : 'Search Pivot'} · {src.category}
                        </span>
                        {src.lastStatus === 'ok' && (
                          <span className="text-[11px] text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1">
                            <CheckCircle2 size={11} /> Verified
                          </span>
                        )}
                        {src.lastStatus === 'error' && (
                          <span className="text-[11px] text-red-600 dark:text-red-400 inline-flex items-center gap-1">
                            <AlertTriangle size={11} /> Error
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400 break-all">{src.url}</div>
                      {src.lastSummary && <div className="text-[11px] text-zinc-500">{src.lastSummary}</div>}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      data-testid="custom-source-test-btn"
                      disabled={testingId === src.id}
                      onClick={() => handleTestSource(src)}
                      className="px-2.5 py-1.5 text-xs font-medium text-cyan-700 dark:text-cyan-300 bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 rounded-lg inline-flex items-center gap-1 disabled:opacity-50 whitespace-nowrap"
                    >
                      {testingId === src.id ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                      Inspect Now
                    </button>
                    <button
                      type="button"
                      data-testid="custom-source-delete-btn"
                      onClick={() => onDeleteCustomSource(src.id)}
                      className="p-1.5 text-zinc-400 hover:text-red-500 rounded-lg hover:bg-red-500/10"
                      title="Delete custom source"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Live Test Output Drawer */}
          {testOutput && (
            <div
              data-testid="custom-source-test-output"
              className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl space-y-3"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                    Inspection Output: {testOutput.sourceName}
                  </div>
                  <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                    {testOutput.finding.summary} · {testOutput.finding.elapsedMs}ms
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {testOutput.entities.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        onPushEntitiesToGraph(testOutput.entities);
                        showToast(`Added ${testOutput.entities.length} extracted entities to Entity Graph.`, 'success');
                      }}
                      className="px-2.5 py-1.5 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <Network size={12} /> Send {testOutput.entities.length} Entities to Graph
                    </button>
                  )}
                  {testOutput.finding.pivotUrl && (
                    <a
                      href={testOutput.finding.pivotUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-2.5 py-1.5 text-xs text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-800 rounded-lg inline-flex items-center gap-1 hover:border-cyan-500/40 whitespace-nowrap"
                    >
                      Open <ExternalLink size={11} />
                    </a>
                  )}
                </div>
              </div>

              {testOutput.finding.items.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {testOutput.finding.items.slice(0, 8).map((item, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs space-y-0.5"
                    >
                      <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 break-all">{item.title}</div>
                      {item.subtitle && <div className="text-[11px] text-zinc-500">{item.subtitle}</div>}
                      {item.detail && <div className="text-[11px] text-zinc-600 dark:text-zinc-400 line-clamp-2">{item.detail}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Section 2: Built-In Intelligence Platform Integrations */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Database size={16} className="text-cyan-500" />
              Integrated OSINT &amp; Threat Intelligence Platforms
            </h3>
            <p className="text-xs text-zinc-500 mt-0.5">
              Enable or disable platforms included in Multi-Source Research. API keys are managed securely on the server via environment variables.
            </p>
          </div>
          <div className="text-xs font-mono tabular-nums text-zinc-500">
            {selectedPlatformIds.length} / {connectors.length} active
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {connectors.map((conn) => {
            const isEnabled = selectedPlatformIds.includes(conn.id);
            return (
              <div
                key={conn.id}
                className={clsx(
                  'p-4 rounded-xl border transition-colors flex items-start justify-between gap-3',
                  isEnabled
                    ? 'bg-zinc-50/70 dark:bg-zinc-950/70 border-cyan-500/35'
                    : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 opacity-75'
                )}
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">{conn.name}</span>
                    <span className="text-[11px] text-zinc-500">{conn.category}</span>
                  </div>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-relaxed">{conn.description}</p>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono text-zinc-500 pt-1">
                    {conn.mode === 'server_key_configured' ? (
                      <span className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1">
                        <KeyRound size={11} /> Server API Key Active
                      </span>
                    ) : conn.mode === 'public_api' ? (
                      <span className="text-cyan-600 dark:text-cyan-400 inline-flex items-center gap-1">
                        <CheckCircle2 size={11} /> Live Public API
                      </span>
                    ) : (
                      <span className="text-amber-600 dark:text-amber-400 inline-flex items-center gap-1">
                        <KeyRound size={11} /> Pivot Mode (set {conn.envVarName} on server)
                      </span>
                    )}
                    <span aria-hidden="true">·</span>
                    <span>Targets: {conn.supportedTypes.join(', ')}</span>
                  </div>
                </div>

                <label className="inline-flex items-center cursor-pointer shrink-0 pt-0.5">
                  <input
                    type="checkbox"
                    checked={isEnabled}
                    onChange={() => onTogglePlatform(conn.id)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-cyan-600 focus:ring-cyan-500 cursor-pointer"
                  />
                </label>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
