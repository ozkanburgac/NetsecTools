import React, { useEffect, useMemo, useState } from 'react';
import {
  Network,
  Globe,
  Server,
  Mail,
  User,
  Hash,
  Layers,
  Building2,
  ShieldAlert,
  Lock,
  Radio,
  Link2,
  Play,
  Sparkles,
  Plus,
  Trash2,
  Download,
  Loader2,
  Search,
  Database,
  Skull,
  Eye,
  Plug,
  ArrowRight,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import OsintForceGraphCanvas from './OsintForceGraphCanvas';
import type {
  CustomOsintSource,
  GraphEntityType,
  OsintGraphEdge,
  OsintGraphEntity,
  OsintTransformDefinition,
  OsintTransformResponse,
} from '../types/osint';

interface EntityMetaStyle {
  label: string;
  color: string;
  bgClass: string;
  textClass: string;
  shortTag: string;
  icon: React.ComponentType<{ size?: number; className?: string }>;
}

export const ENTITY_TYPE_META: Record<GraphEntityType, EntityMetaStyle> = {
  domain: { label: 'Domain', color: '#06b6d4', bgClass: 'bg-cyan-500/15', textClass: 'text-cyan-600 dark:text-cyan-400', shortTag: 'DOM', icon: Globe },
  ip: { label: 'IP Address', color: '#3b82f6', bgClass: 'bg-blue-500/15', textClass: 'text-blue-600 dark:text-blue-400', shortTag: 'IP', icon: Server },
  url: { label: 'Site URL', color: '#0ea5e9', bgClass: 'bg-sky-500/15', textClass: 'text-sky-600 dark:text-sky-400', shortTag: 'URL', icon: Link2 },
  email: { label: 'Email', color: '#8b5cf6', bgClass: 'bg-violet-500/15', textClass: 'text-violet-600 dark:text-violet-400', shortTag: 'EML', icon: Mail },
  username: { label: 'Username', color: '#10b981', bgClass: 'bg-emerald-500/15', textClass: 'text-emerald-600 dark:text-emerald-400', shortTag: 'USR', icon: User },
  hash: { label: 'File Hash', color: '#f59e0b', bgClass: 'bg-amber-500/15', textClass: 'text-amber-600 dark:text-amber-400', shortTag: 'HSH', icon: Hash },
  asn: { label: 'BGP ASN', color: '#6366f1', bgClass: 'bg-indigo-500/15', textClass: 'text-indigo-600 dark:text-indigo-400', shortTag: 'ASN', icon: Layers },
  organization: { label: 'Organization', color: '#14b8a6', bgClass: 'bg-teal-500/15', textClass: 'text-teal-600 dark:text-teal-400', shortTag: 'ORG', icon: Building2 },
  ssl_cert: { label: 'TLS Cert', color: '#22c55e', bgClass: 'bg-green-500/15', textClass: 'text-green-600 dark:text-green-400', shortTag: 'TLS', icon: Lock },
  service: { label: 'Port / Service', color: '#eab308', bgClass: 'bg-yellow-500/15', textClass: 'text-yellow-600 dark:text-yellow-400', shortTag: 'SVC', icon: Radio },
  onion: { label: 'Dark Web (.onion)', color: '#a855f7', bgClass: 'bg-purple-500/15', textClass: 'text-purple-600 dark:text-purple-400', shortTag: 'TOR', icon: Eye },
  breach: { label: 'Leak / Breach', color: '#ef4444', bgClass: 'bg-red-500/15', textClass: 'text-red-600 dark:text-red-400', shortTag: 'BRH', icon: Skull },
  threat_ioc: { label: 'Threat IOC', color: '#f97316', bgClass: 'bg-orange-500/15', textClass: 'text-orange-600 dark:text-orange-400', shortTag: 'IOC', icon: ShieldAlert },
  custom_source: { label: 'Custom Source', color: '#64748b', bgClass: 'bg-zinc-500/15', textClass: 'text-zinc-600 dark:text-zinc-300', shortTag: 'SRC', icon: Database },
};

const PALETTE_ENTITY_TYPES: GraphEntityType[] = [
  'domain',
  'ip',
  'url',
  'email',
  'username',
  'hash',
  'asn',
  'organization',
  'onion',
];

const BUILTIN_TRANSFORMS: OsintTransformDefinition[] = [
  {
    id: 'run_all',
    name: 'Run All Compatible Transforms',
    description: 'Execute all recommended infrastructure, certificate, and threat transforms in parallel.',
    inputTypes: ['domain', 'ip', 'url', 'email', 'username', 'hash', 'asn', 'organization', 'onion'],
    category: 'DNS & Network',
  },
  {
    id: 'dns_records',
    name: 'To DNS Records & TLS Cert',
    description: 'Resolve A, MX, NS records, PTR hostnames, and live port 443 TLS certificate metadata.',
    inputTypes: ['domain', 'ip', 'url', 'email'],
    category: 'DNS & Network',
  },
  {
    id: 'crtsh_subdomains',
    name: 'To Subdomains [crt.sh CT Logs]',
    description: 'Enumerate certificate transparency logs for subdomains and CA issuers.',
    inputTypes: ['domain', 'url'],
    category: 'Web & Certs',
  },
  {
    id: 'rdap_whois',
    name: 'To Registrar & Org [RDAP]',
    description: 'Fetch authoritative RDAP ownership, registrar, nameservers, and abuse contacts.',
    inputTypes: ['domain', 'ip', 'asn'],
    category: 'DNS & Network',
  },
  {
    id: 'shodan_internetdb',
    name: 'To Open Services & CVEs [Shodan]',
    description: 'Query Shodan InternetDB for exposed TCP ports, hostnames, and CVE tags.',
    inputTypes: ['ip', 'domain'],
    category: 'DNS & Network',
  },
  {
    id: 'wayback_urls',
    name: 'To Archived URLs [Wayback CDX]',
    description: 'Pull historical web endpoints from Internet Archive snapshots.',
    inputTypes: ['domain', 'url'],
    category: 'Web & Certs',
  },
  {
    id: 'site_extract',
    name: 'To Linked Domains & Emails [Site URL]',
    description: 'Fetch target web page safely to extract outbound links, emails, and .onion mentions.',
    inputTypes: ['url', 'domain'],
    category: 'Web & Certs',
  },
  {
    id: 'github_intel',
    name: 'To GitHub Profiles & Repos',
    description: 'Correlate usernames, domains, or emails with GitHub public developer intelligence.',
    inputTypes: ['username', 'domain', 'email'],
    category: 'Identity',
  },
  {
    id: 'threat_feeds',
    name: 'To Threat IOCs [Abuse.ch + OTX]',
    description: 'Check URLhaus malware distribution feeds and AlienVault OTX threat pulses.',
    inputTypes: ['ip', 'domain', 'url', 'hash'],
    category: 'Threat Intel',
  },
  {
    id: 'breach_check',
    name: 'To Credential Breaches [XposedOrNot]',
    description: 'Check email exposure across publicly cataloged credential breach datasets.',
    inputTypes: ['email'],
    category: 'Dark Web',
  },
  {
    id: 'darkweb_mentions',
    name: 'To Dark Web & Leak Mentions',
    description: 'Search clearnet Tor indexes (Ahmia), Ransomware.live leaks, and Tor exit lists.',
    inputTypes: ['domain', 'ip', 'email', 'username', 'organization', 'onion', 'hash'],
    category: 'Dark Web',
  },
];

interface OsintEntityGraphProps {
  entities: OsintGraphEntity[];
  edges: OsintGraphEdge[];
  customSources: CustomOsintSource[];
  onAddEntitiesAndEdges: (newEntities: OsintGraphEntity[], newEdges: OsintGraphEdge[]) => void;
  onRemoveEntity: (entityId: string) => void;
  onClearGraph: () => void;
  onInvestigateEntity?: (value: string, type: GraphEntityType) => void;
}

export default function OsintEntityGraph({
  entities,
  edges,
  customSources,
  onAddEntitiesAndEdges,
  onRemoveEntity,
  onClearGraph,
  onInvestigateEntity,
}: OsintEntityGraphProps) {
  const { showToast } = useToast();

  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(entities[0]?.id || null);
  const [newEntityType, setNewEntityType] = useState<GraphEntityType>('domain');
  const [newEntityValue, setNewEntityValue] = useState('');
  const [runningTransformId, setRunningTransformId] = useState<string | null>(null);
  const [transformLog, setTransformLog] = useState<Array<{ id: string; text: string; time: string; count: number }>>([]);
  const [layoutMode, setLayoutMode] = useState<'force' | 'radial'>('force');
  const [typeFilter, setTypeFilter] = useState<GraphEntityType | 'all'>('all');
  const [searchFilter, setSearchFilter] = useState('');
  const [linkTargetId, setLinkTargetId] = useState('');
  const [linkRelationLabel, setLinkRelationLabel] = useState('ASSOCIATED_WITH');

  useEffect(() => {
    if (entities.length > 0 && (!selectedEntityId || !entities.some((e) => e.id === selectedEntityId))) {
      setSelectedEntityId(entities[0].id);
    } else if (entities.length === 0) {
      setSelectedEntityId(null);
    }
  }, [entities, selectedEntityId]);

  const selectedEntity = useMemo(
    () => entities.find((e) => e.id === selectedEntityId) || null,
    [entities, selectedEntityId]
  );

  const visibleEntities = useMemo(() => {
    return entities.filter((e) => {
      if (typeFilter !== 'all' && e.type !== typeFilter) return false;
      if (searchFilter.trim()) {
        const q = searchFilter.trim().toLowerCase();
        return e.label.toLowerCase().includes(q) || e.value.toLowerCase().includes(q) || e.source.toLowerCase().includes(q);
      }
      return true;
    });
  }, [entities, typeFilter, searchFilter]);

  const visibleEdges = useMemo(() => {
    const ids = new Set(visibleEntities.map((e) => e.id));
    return edges.filter((ed) => ids.has(ed.source) && ids.has(ed.target));
  }, [edges, visibleEntities]);

  const compatibleTransforms = useMemo(() => {
    if (!selectedEntity) return [];
    return BUILTIN_TRANSFORMS.filter((t) => t.inputTypes.includes(selectedEntity.type));
  }, [selectedEntity]);

  const connectedEdges = useMemo(() => {
    if (!selectedEntity) return [];
    return edges.filter((e) => e.source === selectedEntity.id || e.target === selectedEntity.id);
  }, [edges, selectedEntity]);

  const connectedNeighbors = useMemo(() => {
    if (!selectedEntity) return [];
    const byId = new Map(entities.map((e) => [e.id, e]));
    return connectedEdges
      .map((ed) => {
        const isOutgoing = ed.source === selectedEntity.id;
        const peer = byId.get(isOutgoing ? ed.target : ed.source);
        if (!peer) return null;
        return {
          edgeId: ed.id,
          label: ed.label,
          direction: isOutgoing ? 'outgoing' : 'incoming',
          peer,
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);
  }, [connectedEdges, entities, selectedEntity]);

  const linkableEntities = useMemo(() => {
    if (!selectedEntity) return [];
    return entities.filter((e) => e.id !== selectedEntity.id);
  }, [entities, selectedEntity]);

  const handleCreateManualLink = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedEntity || !linkTargetId) return;
    const targetEnt = entities.find((ent) => ent.id === linkTargetId);
    if (!targetEnt) return;
    const cleanRel = linkRelationLabel.trim() || 'ASSOCIATED_WITH';
    const newEdge: OsintGraphEdge = {
      id: `edge-manual-${selectedEntity.id}-${targetEnt.id}-${cleanRel.toLowerCase().replace(/[^a-z0-9]/g, '_')}`,
      source: selectedEntity.id,
      target: targetEnt.id,
      label: cleanRel,
      transform: 'manual_association',
    };
    onAddEntitiesAndEdges([], [newEdge]);
    setLinkTargetId('');
    showToast(`Linked ${selectedEntity.label} → ${targetEnt.label} (${cleanRel}).`, 'success');
  };

  const handleAddSeedEntity = (e: React.FormEvent) => {
    e.preventDefault();
    const val = newEntityValue.trim();
    if (!val) return;
    const id = `seed-${newEntityType}-${val.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16)}-${Date.now().toString(36)}`;
    const existing = entities.find((ent) => ent.type === newEntityType && ent.value.toLowerCase() === val.toLowerCase());
    if (existing) {
      setSelectedEntityId(existing.id);
      showToast(`Selected existing entity "${existing.value}" on graph.`, 'info');
      setNewEntityValue('');
      return;
    }

    const entity: OsintGraphEntity = {
      id,
      type: newEntityType,
      label: val,
      value: val,
      source: 'Manual Seed',
      riskLevel: newEntityType === 'onion' ? 'Medium' : 'Clean',
      discoveredAt: new Date().toISOString(),
    };
    onAddEntitiesAndEdges([entity], []);
    setSelectedEntityId(entity.id);
    setNewEntityValue('');
    showToast(`Added ${ENTITY_TYPE_META[newEntityType].label} "${val}" to graph.`, 'success');
  };

  const handleRunTransform = async (transformId: string, customSource?: CustomOsintSource) => {
    if (!selectedEntity || runningTransformId) return;
    const runKey = customSource ? `custom:${customSource.id}` : transformId;
    setRunningTransformId(runKey);
    try {
      const res = await apiClient.post<OsintTransformResponse>('/api/osint/transform', {
        entity: selectedEntity,
        transformId: customSource ? 'custom_source' : transformId,
        customSource,
      });
      const data = res.data;
      if (data.discoveredEntities.length > 0) {
        onAddEntitiesAndEdges(data.discoveredEntities, data.discoveredEdges);
        showToast(data.summary, 'success');
      } else {
        showToast(data.summary || 'Transform completed with no new entities.', 'info');
      }
      setTransformLog((prev) => [
        {
          id: `${Date.now()}`,
          text: `${customSource ? customSource.name : transformId} on ${selectedEntity.label}: ${data.summary}`,
          time: new Date().toLocaleTimeString(),
          count: data.discoveredEntities.length,
        },
        ...prev.slice(0, 9),
      ]);
    } catch (err: any) {
      const msg = err.response?.data?.error || err.message || 'Transform execution failed';
      showToast(msg, 'error');
    } finally {
      setRunningTransformId(null);
    }
  };

  const handleExportGraph = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      entityCount: entities.length,
      edgeCount: edges.length,
      entities,
      edges,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `OSINT_Entity_Graph_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const entityTypeCounts = useMemo(() => {
    const map: Partial<Record<GraphEntityType, number>> = {};
    entities.forEach((e) => {
      map[e.type] = (map[e.type] || 0) + 1;
    });
    return map;
  }, [entities]);

  const activeCustomSources = useMemo(
    () => customSources.filter((s) => s.enabled && s.kind !== 'pivot_template'),
    [customSources]
  );

  return (
    <div data-testid="osint-entity-graph-workbench" className="space-y-4">
      {/* Top Graph Toolbar */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
            <Network size={16} className="text-cyan-500" />
            <span>Link-Analysis Entity Graph</span>
          </div>
          <div className="flex items-center gap-2 text-xs text-zinc-500 font-mono tabular-nums">
            <span>{entities.length} entities</span>
            <span aria-hidden="true">·</span>
            <span>{edges.length} relationships</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search size={13} className="absolute left-2.5 top-2.5 text-zinc-400" />
            <input
              type="text"
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder="Filter nodes..."
              className="pl-8 pr-3 py-1.5 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg focus:outline-none focus:border-cyan-500 w-40"
            />
          </div>

          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as GraphEntityType | 'all')}
            className="text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-cyan-500"
            title="Filter by entity type"
          >
            <option value="all">All Types ({entities.length})</option>
            {Object.entries(entityTypeCounts).map(([k, count]) => (
              <option key={k} value={k}>
                {ENTITY_TYPE_META[k as GraphEntityType]?.label || k} ({count})
              </option>
            ))}
          </select>

          <div className="flex items-center p-0.5 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => setLayoutMode('force')}
              className={clsx(
                'px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                layoutMode === 'force'
                  ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400'
              )}
            >
              Force
            </button>
            <button
              type="button"
              onClick={() => setLayoutMode('radial')}
              className={clsx(
                'px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                layoutMode === 'radial'
                  ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400'
              )}
            >
              Radial
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportGraph}
            disabled={entities.length === 0}
            className="px-2.5 py-1.5 text-xs font-medium text-zinc-700 dark:text-zinc-300 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/50 rounded-lg inline-flex items-center gap-1.5 disabled:opacity-40 whitespace-nowrap"
          >
            <Download size={13} /> Export
          </button>
          <button
            type="button"
            onClick={onClearGraph}
            disabled={entities.length === 0}
            className="px-2.5 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-red-500/40 rounded-lg inline-flex items-center gap-1.5 disabled:opacity-40 whitespace-nowrap"
          >
            <Trash2 size={13} /> Clear
          </button>
        </div>
      </div>

      {/* 3-Pane Maltego-Style Workbench: Palette (Left) | Canvas (Center) | Inspector & Transforms (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left Pane: Entity Palette & Seed Adder */}
        <div className="xl:col-span-3 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col justify-between gap-4">
          <div className="space-y-4">
            <div>
              <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">Entity Palette</h4>
              <p className="text-[11px] text-zinc-500 mt-0.5">
                Pick an entity type and drop a seed node onto the canvas to pivot with transforms.
              </p>
            </div>

            <div className="grid grid-cols-3 gap-1.5">
              {PALETTE_ENTITY_TYPES.map((et) => {
                const meta = ENTITY_TYPE_META[et];
                const Icon = meta.icon;
                const active = newEntityType === et;
                return (
                  <button
                    key={et}
                    type="button"
                    onClick={() => setNewEntityType(et)}
                    className={clsx(
                      'p-2 rounded-xl border text-left transition-colors flex flex-col items-start gap-1',
                      active
                        ? 'border-cyan-500/50 bg-cyan-500/10 text-zinc-900 dark:text-zinc-100'
                        : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 text-zinc-600 dark:text-zinc-400 hover:border-zinc-300 dark:hover:border-zinc-700'
                    )}
                  >
                    <Icon size={14} className={meta.textClass} />
                    <span className="text-[11px] font-medium truncate w-full">{meta.label}</span>
                  </button>
                );
              })}
            </div>

            <form onSubmit={handleAddSeedEntity} className="space-y-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
              <label className="block text-[11px] font-medium text-zinc-500">
                Add {ENTITY_TYPE_META[newEntityType].label} Entity
              </label>
              <input
                type="text"
                data-testid="graph-seed-input"
                value={newEntityValue}
                onChange={(e) => setNewEntityValue(e.target.value)}
                placeholder={
                  newEntityType === 'domain'
                    ? 'e.g. cloudflare.com'
                    : newEntityType === 'ip'
                    ? 'e.g. 1.1.1.1'
                    : newEntityType === 'url'
                    ? 'e.g. https://github.com'
                    : newEntityType === 'email'
                    ? 'e.g. security@github.com'
                    : newEntityType === 'onion'
                    ? 'e.g. example...onion'
                    : 'Enter entity value...'
                }
                className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-cyan-500"
                required
              />
              <button
                type="submit"
                data-testid="graph-seed-add-btn"
                className="w-full py-2 px-3 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium rounded-lg transition-colors inline-flex items-center justify-center gap-1.5"
              >
                <Plus size={13} /> Add to Graph
              </button>
            </form>
          </div>

          {/* Recent Transform Execution Log */}
          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
            <div className="text-[11px] font-semibold text-zinc-500">Transform Activity</div>
            {transformLog.length === 0 ? (
              <p className="text-[11px] text-zinc-500">
                Select any node and run a transform to expand connected infrastructure and threat entities.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                {transformLog.map((entry) => (
                  <div key={entry.id} className="text-[11px] text-zinc-600 dark:text-zinc-400 leading-snug">
                    <span className="font-mono text-zinc-400 tabular-nums mr-1.5">{entry.time}</span>
                    <span>{entry.text}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Center Pane: Interactive d3-force Link-Analysis Canvas */}
        <div className="xl:col-span-6 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden flex flex-col min-h-[560px]">
          <OsintForceGraphCanvas
            entities={visibleEntities}
            allEntities={entities}
            edges={visibleEdges}
            selectedEntityId={selectedEntityId}
            onSelectEntity={setSelectedEntityId}
            layoutMode={layoutMode}
            heightClassName="min-h-[500px]"
            activeLegendType={typeFilter}
            onSelectLegendType={setTypeFilter}
            statusOverlay={
              runningTransformId ? (
                <div className="absolute bottom-3 left-3 bg-white/95 dark:bg-zinc-900/95 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-cyan-600 dark:text-cyan-400 flex items-center gap-2 shadow-sm">
                  <Loader2 size={14} className="animate-spin" />
                  <span className="font-mono">Running transform: {runningTransformId}...</span>
                </div>
              ) : null
            }
          />
        </div>

        {/* Right Pane: Selected Entity Inspector & Transform Runner */}
        <div className="xl:col-span-3 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col gap-4 max-h-[600px] overflow-y-auto">
          {!selectedEntity ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center p-4 space-y-2 text-zinc-500">
              <Sparkles size={20} className="text-zinc-400" />
              <p className="text-xs">Select a node on the canvas to inspect attributes and execute OSINT transforms.</p>
            </div>
          ) : (
            <>
              <div className="space-y-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[11px] font-medium text-zinc-500">
                      {ENTITY_TYPE_META[selectedEntity.type]?.label || selectedEntity.type} · {selectedEntity.source}
                    </div>
                    <h4
                      data-testid="graph-selected-entity-value"
                      className="text-sm font-semibold font-mono text-zinc-900 dark:text-zinc-100 break-all mt-0.5"
                    >
                      {selectedEntity.value}
                    </h4>
                  </div>
                  <button
                    type="button"
                    onClick={() => onRemoveEntity(selectedEntity.id)}
                    className="p-1.5 text-zinc-400 hover:text-red-500 rounded-lg hover:bg-red-500/10 shrink-0"
                    title="Remove node from graph"
                  >
                    <Trash2 size={14} />
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-zinc-500 font-mono tabular-nums">
                  <span>Risk: {selectedEntity.riskLevel || 'Clean'}</span>
                  <span aria-hidden="true">·</span>
                  <span>{connectedEdges.length} link{connectedEdges.length === 1 ? '' : 's'}</span>
                </div>

                {onInvestigateEntity && (
                  <button
                    type="button"
                    onClick={() => onInvestigateEntity(selectedEntity.value, selectedEntity.type)}
                    className="w-full py-1.5 px-3 text-xs font-medium text-cyan-700 dark:text-cyan-300 bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/25 rounded-lg transition-colors"
                  >
                    Run Full Multi-Source Research
                  </button>
                )}
              </div>

              {/* Connected Associations & Quick Manual Linker */}
              <div className="space-y-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
                <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  Connected Associations ({connectedNeighbors.length})
                </div>
                {connectedNeighbors.length === 0 ? (
                  <p className="text-[11px] text-zinc-500">
                    No linked entities yet. Run a transform below or associate this node with another entity.
                  </p>
                ) : (
                  <div className="space-y-1 max-h-32 overflow-y-auto pr-1">
                    {connectedNeighbors.map((item) => {
                      const peerMeta = ENTITY_TYPE_META[item.peer.type] || ENTITY_TYPE_META.custom_source;
                      return (
                        <button
                          key={item.edgeId}
                          type="button"
                          onClick={() => setSelectedEntityId(item.peer.id)}
                          className="w-full text-left px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 hover:border-cyan-500/40 border border-zinc-200 dark:border-zinc-800 transition-colors flex items-center justify-between gap-2 text-[11px]"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-zinc-900 dark:text-zinc-100 truncate">
                              {item.peer.label}
                            </div>
                            <div className="text-[10px] font-mono text-zinc-500">
                              {item.label} · {peerMeta.label}
                            </div>
                          </div>
                          <ArrowRight size={12} className="text-zinc-400 shrink-0" />
                        </button>
                      );
                    })}
                  </div>
                )}

                {linkableEntities.length > 0 && (
                  <form onSubmit={handleCreateManualLink} className="pt-1.5 space-y-1.5">
                    <div className="text-[11px] text-zinc-500 font-medium">Associate with entity</div>
                    <div className="flex gap-1.5">
                      <select
                        aria-label="Target entity to link"
                        value={linkTargetId}
                        onChange={(e) => setLinkTargetId(e.target.value)}
                        className="flex-1 min-w-0 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2 py-1 text-[11px] font-mono focus:outline-none focus:border-cyan-500"
                      >
                        <option value="">Select target node...</option>
                        {linkableEntities.map((ent) => (
                          <option key={ent.id} value={ent.id}>
                            [{ENTITY_TYPE_META[ent.type]?.shortTag || ent.type}] {ent.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="flex gap-1.5">
                      <select
                        aria-label="Relationship type"
                        value={linkRelationLabel}
                        onChange={(e) => setLinkRelationLabel(e.target.value)}
                        className="flex-1 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2 py-1 text-[11px] font-mono focus:outline-none focus:border-cyan-500"
                      >
                        <option value="ASSOCIATED_WITH">ASSOCIATED_WITH</option>
                        <option value="RESOLVES_TO">RESOLVES_TO</option>
                        <option value="EMAIL_DOMAIN">EMAIL_DOMAIN</option>
                        <option value="SUBDOMAIN_OF">SUBDOMAIN_OF</option>
                        <option value="OWNED_BY">OWNED_BY</option>
                        <option value="HOSTED_ON">HOSTED_ON</option>
                        <option value="MENTIONS">MENTIONS</option>
                      </select>
                      <button
                        type="submit"
                        disabled={!linkTargetId}
                        data-testid="graph-manual-link-btn"
                        className="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white rounded-lg text-[11px] font-medium whitespace-nowrap"
                      >
                        Link
                      </button>
                    </div>
                  </form>
                )}
              </div>

              {/* Built-In Maltego-Style Transforms */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center justify-between">
                  <span>Run Transforms ({compatibleTransforms.length})</span>
                </div>
                <div className="space-y-1.5">
                  {compatibleTransforms.map((tr) => {
                    const isRunning = runningTransformId === tr.id;
                    return (
                      <button
                        key={tr.id}
                        type="button"
                        data-testid={`graph-transform-${tr.id}`}
                        disabled={Boolean(runningTransformId)}
                        onClick={() => handleRunTransform(tr.id)}
                        className={clsx(
                          'w-full text-left p-2.5 rounded-xl border transition-colors flex items-start justify-between gap-2 disabled:opacity-50',
                          tr.id === 'run_all'
                            ? 'bg-cyan-600 hover:bg-cyan-500 text-white border-cyan-600'
                            : 'bg-zinc-50 dark:bg-zinc-950 hover:border-cyan-500/50 border-zinc-200 dark:border-zinc-800 text-zinc-800 dark:text-zinc-200'
                        )}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold leading-tight">{tr.name}</div>
                          <div
                            className={clsx(
                              'text-[11px] mt-0.5 leading-snug',
                              tr.id === 'run_all' ? 'text-cyan-100' : 'text-zinc-500'
                            )}
                          >
                            {tr.description}
                          </div>
                        </div>
                        <div className="shrink-0 mt-0.5">
                          {isRunning ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Custom User-Added Site / API Transforms */}
              {activeCustomSources.length > 0 && (
                <div className="space-y-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                    <Plug size={13} className="text-cyan-500" />
                    <span>Custom API &amp; Site Transforms ({activeCustomSources.length})</span>
                  </div>
                  <div className="space-y-1.5">
                    {activeCustomSources.map((src) => {
                      const isRunning = runningTransformId === `custom:${src.id}`;
                      return (
                        <button
                          key={src.id}
                          type="button"
                          disabled={Boolean(runningTransformId)}
                          onClick={() => handleRunTransform('custom_source', src)}
                          className="w-full text-left p-2 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/50 transition-colors flex items-center justify-between gap-2 disabled:opacity-50"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-zinc-900 dark:text-zinc-100 truncate">{src.name}</div>
                            <div className="text-[10px] font-mono text-zinc-500 truncate">{src.url}</div>
                          </div>
                          {isRunning ? <Loader2 size={12} className="animate-spin shrink-0" /> : <Play size={12} className="shrink-0 text-cyan-500" />}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Entity Properties */}
              {selectedEntity.properties && Object.keys(selectedEntity.properties).length > 0 && (
                <div className="space-y-1.5 pt-3 border-t border-zinc-200 dark:border-zinc-800">
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">Properties</div>
                  <div className="space-y-1 text-[11px]">
                    {Object.entries(selectedEntity.properties).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2 py-1 border-b border-zinc-100 dark:border-zinc-800/70">
                        <span className="text-zinc-500">{k}</span>
                        <span className="font-mono text-zinc-800 dark:text-zinc-200 text-right break-all">
                          {Array.isArray(v) ? v.join(', ') : String(v)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
