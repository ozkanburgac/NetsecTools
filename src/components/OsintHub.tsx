import React, { useState, useEffect, useCallback } from 'react';
import {
  Radar,
  Search,
  Globe,
  Server,
  User,
  Mail,
  Hash,
  Cpu,
  Phone,
  ExternalLink,
  Copy,
  Check,
  Clock,
  Trash2,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  CheckCircle2,
  Download,
  Layers,
  MapPin,
  Eye,
  Sparkles,
  Terminal,
  Bookmark,
  Send,
  Calendar,
  X,
  Network,
  Plug,
  Database,
  Loader2,
  Camera,
  History,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import OsintEntityGraph, { ENTITY_TYPE_META } from './OsintEntityGraph';
import OsintForceGraphCanvas from './OsintForceGraphCanvas';
import OsintSourcesManager, {
  CUSTOM_SOURCES_STORAGE_KEY,
  loadCustomOsintSources,
} from './OsintSourcesManager';
import OsintDarkWebSearch from './OsintDarkWebSearch';
import OsintOnionSearch from './OsintOnionSearch';
import OsintSnapshotComparison from './OsintSnapshotComparison';
import OsintAutocompleteInput from './OsintAutocompleteInput';
import { buildDossierGraph, inferCrossEntityEdges } from '../utils/osintGraphBuilder';
import {
  createSnapshotFromSearch,
  loadOsintSnapshots,
  normalizeSnapshotEntityKey,
  saveOsintSnapshots,
} from '../utils/osintSnapshotDiff';
import type {
  CustomOsintSource,
  GraphEntityType,
  MultiSourceResearchResponse,
  OsintGraphEdge,
  OsintGraphEntity,
  OsintSnapshot,
  OsintType,
  PlatformConnectorInfo,
} from '../types/osint';

export type { OsintType };

export interface SavedOsintProfile {
  id: string;
  target: string;
  type: OsintType;
  riskScore: number;
  threatLevel: string;
  savedDate: string;
  enableWeeklyReport: boolean;
  reportRecipientEmail: string;
  lastReportSent?: string | null;
}

interface OsintResult {
  query: string;
  detectedType: OsintType;
  timestamp: string;
  riskScore: number;
  threatLevel: 'Clean' | 'Low' | 'Medium' | 'High' | 'Critical';
  summary: string;
  tags: string[];
  data: Record<string, any>;
  pivots: Array<{ name: string; url: string; category: string }>;
}

type HubWorkspace = 'research' | 'graph' | 'snapshots' | 'onion' | 'darkweb' | 'sources';

const OSINT_TYPES: { id: OsintType; label: string; icon: any }[] = [
  { id: 'auto', label: 'Auto-Detect', icon: Sparkles },
  { id: 'ip', label: 'IP Address', icon: Server },
  { id: 'domain', label: 'Domain', icon: Globe },
  { id: 'url', label: 'URL', icon: Globe },
  { id: 'email', label: 'Email', icon: Mail },
  { id: 'username', label: 'Username', icon: User },
  { id: 'hash', label: 'File Hash', icon: Hash },
  { id: 'asn', label: 'BGP ASN', icon: Layers },
  { id: 'mac', label: 'MAC / OUI', icon: Cpu },
  { id: 'phone', label: 'Phone', icon: Phone },
];

const PRESET_QUERIES = [
  { label: 'github.com', value: 'github.com', type: 'domain' as OsintType },
  { label: '1.1.1.1 (Cloudflare)', value: '1.1.1.1', type: 'ip' as OsintType },
  { label: 'torvalds', value: 'torvalds', type: 'username' as OsintType },
  { label: 'contact@github.com', value: 'contact@github.com', type: 'email' as OsintType },
  { label: 'EICAR Hash', value: '44d88612fea8a8f36de82e1278abb02f', type: 'hash' as OsintType },
  { label: 'AS15169', value: 'AS15169', type: 'asn' as OsintType },
];

const INITIAL_GRAPH_SEED: OsintGraphEntity[] = [
  {
    id: 'domain:github.com',
    type: 'domain',
    label: 'github.com',
    value: 'github.com',
    source: 'Starter Seed',
    riskLevel: 'Clean',
    discoveredAt: new Date().toISOString(),
  },
  {
    id: 'ip:140.82.121.4',
    type: 'ip',
    label: '140.82.121.4',
    value: '140.82.121.4',
    source: 'DNS A Record',
    riskLevel: 'Low',
    discoveredAt: new Date().toISOString(),
  },
  {
    id: 'email:security@github.com',
    type: 'email',
    label: 'security@github.com',
    value: 'security@github.com',
    source: 'Domain Contact',
    riskLevel: 'Low',
    discoveredAt: new Date().toISOString(),
  },
  {
    id: 'domain:aspmx.l.google.com',
    type: 'domain',
    label: 'aspmx.l.google.com',
    value: 'aspmx.l.google.com',
    source: 'MX Record',
    riskLevel: 'Clean',
    discoveredAt: new Date().toISOString(),
  },
  {
    id: 'asn:AS36459',
    type: 'asn',
    label: 'AS36459',
    value: 'AS36459',
    source: 'BGP Routing',
    riskLevel: 'Clean',
    properties: { organization: 'GitHub, Inc.' },
    discoveredAt: new Date().toISOString(),
  },
];

const INITIAL_GRAPH_EDGES: OsintGraphEdge[] = [
  {
    id: 'edge-init-dom-ip',
    source: 'domain:github.com',
    target: 'ip:140.82.121.4',
    label: 'RESOLVES_TO',
    transform: 'starter_seed',
  },
  {
    id: 'edge-init-email-dom',
    source: 'email:security@github.com',
    target: 'domain:github.com',
    label: 'EMAIL_DOMAIN',
    transform: 'starter_seed',
  },
  {
    id: 'edge-init-dom-mx',
    source: 'domain:github.com',
    target: 'domain:aspmx.l.google.com',
    label: 'MX_RECORD',
    transform: 'starter_seed',
  },
  {
    id: 'edge-init-ip-asn',
    source: 'ip:140.82.121.4',
    target: 'asn:AS36459',
    label: 'BELONGS_TO_ASN',
    transform: 'starter_seed',
  },
];

interface OsintHubProps {
  initialTarget?: string | null;
}

export default function OsintHub({ initialTarget }: OsintHubProps) {
  const { showToast } = useToast();

  const [workspace, setWorkspace] = useState<HubWorkspace>('research');
  const [query, setQuery] = useState(initialTarget || 'github.com');
  const [selectedType, setSelectedType] = useState<OsintType>('auto');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<OsintResult | null>(null);
  const [multiResult, setMultiResult] = useState<MultiSourceResearchResponse | null>(null);
  const [activeTab, setActiveTab] = useState<'multisource' | 'graph' | 'snapshots' | 'overview' | 'technical' | 'pivots'>('multisource');
  const [inlineGraphSelectedId, setInlineGraphSelectedId] = useState<string | null>(null);
  const [inlineGraphTypeFilter, setInlineGraphTypeFilter] = useState<GraphEntityType | 'all'>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<OsintSnapshot[]>(() => loadOsintSnapshots());

  // Platform Connectors & Custom Site URLs / APIs
  const [connectors, setConnectors] = useState<PlatformConnectorInfo[]>([]);
  const [selectedPlatformIds, setSelectedPlatformIds] = useState<string[]>([
    'dns_tls',
    'shodan_internetdb',
    'crtsh',
    'rdap',
    'wayback',
    'github_api',
    'abusech',
    'otx',
    'xposedornot',
    'virustotal',
  ]);
  const [customSources, setCustomSources] = useState<CustomOsintSource[]>(() => loadCustomOsintSources());

  // Maltego-style Entity Graph State (persisted to localStorage so cached nodes speed up recurrent investigations)
  const [graphEntities, setGraphEntities] = useState<OsintGraphEntity[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_osint_graph_entities');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {}
    return INITIAL_GRAPH_SEED;
  });
  const [graphEdges, setGraphEdges] = useState<OsintGraphEdge[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_osint_graph_edges');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {}
    return INITIAL_GRAPH_EDGES;
  });

  const [history, setHistory] = useState<OsintResult[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_osint_history');
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  const [savedProfiles, setSavedProfiles] = useState<SavedOsintProfile[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_osint_profiles');
      if (saved) return JSON.parse(saved);
    } catch {}
    return [
      {
        id: 'prof-1',
        target: 'github.com',
        type: 'domain',
        riskScore: 10,
        threatLevel: 'Clean',
        savedDate: new Date(Date.now() - 86400000 * 3).toLocaleDateString(),
        enableWeeklyReport: true,
        reportRecipientEmail: 'secops@enterprise.com',
        lastReportSent: '3 days ago',
      },
    ];
  });

  const [isProfilesModalOpen, setIsProfilesModalOpen] = useState(false);

  // Load built-in platform connector readiness from server
  useEffect(() => {
    apiClient
      .get<{ connectors: PlatformConnectorInfo[] }>('/api/osint/connectors/status')
      .then((res) => {
        if (Array.isArray(res.data?.connectors)) {
          setConnectors(res.data.connectors);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem('netsec_osint_history', JSON.stringify(history));
    } catch {}
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem('netsec_osint_profiles', JSON.stringify(savedProfiles));
    } catch {}
  }, [savedProfiles]);

  useEffect(() => {
    try {
      localStorage.setItem(CUSTOM_SOURCES_STORAGE_KEY, JSON.stringify(customSources));
    } catch {}
  }, [customSources]);

  useEffect(() => {
    saveOsintSnapshots(snapshots);
  }, [snapshots]);

  useEffect(() => {
    try {
      localStorage.setItem('netsec_osint_graph_entities', JSON.stringify(graphEntities));
      localStorage.setItem('netsec_osint_graph_edges', JSON.stringify(graphEdges));
    } catch {}
  }, [graphEntities, graphEdges]);

  useEffect(() => {
    if (initialTarget && initialTarget.trim()) {
      setQuery(initialTarget.trim());
    }
  }, [initialTarget]);

  const mergeGraphData = useCallback((newEntities: OsintGraphEntity[], newEdges: OsintGraphEdge[]) => {
    setGraphEntities((prevEntities) => {
      const byId = new Map<string, OsintGraphEntity>();
      prevEntities.forEach((e) => byId.set(e.id, e));
      newEntities.forEach((e) => {
        if (!byId.has(e.id)) {
          byId.set(e.id, e);
        } else {
          const existing = byId.get(e.id)!;
          byId.set(e.id, {
            ...existing,
            riskLevel: e.riskLevel && e.riskLevel !== 'Clean' ? e.riskLevel : existing.riskLevel,
            properties: { ...(existing.properties || {}), ...(e.properties || {}) },
          });
        }
      });
      const mergedEntities = Array.from(byId.values()).slice(0, 120);

      setGraphEdges((prevEdges) => {
        const edgeById = new Map<string, OsintGraphEdge>();
        prevEdges.forEach((ed) => edgeById.set(ed.id, ed));
        newEdges.forEach((ed) => edgeById.set(ed.id, ed));
        return inferCrossEntityEdges(mergedEntities, Array.from(edgeById.values())).slice(0, 260);
      });

      return mergedEntities;
    });
  }, []);

  const handleRemoveGraphEntity = (entityId: string) => {
    setGraphEntities((prev) => prev.filter((e) => e.id !== entityId));
    setGraphEdges((prev) => prev.filter((ed) => ed.source !== entityId && ed.target !== entityId));
  };

  const handleClearGraph = () => {
    setGraphEntities([]);
    setGraphEdges([]);
    try {
      localStorage.removeItem('netsec_osint_graph_entities');
      localStorage.removeItem('netsec_osint_graph_edges');
    } catch {}
    showToast('Cleared investigation entity graph.', 'info');
  };

  const handlePushEntitiesWithRoot = (entitiesToAdd: OsintGraphEntity[], rootQuery?: string) => {
    const edgesToAdd: OsintGraphEdge[] = [];
    const extraEntities = [...entitiesToAdd];
    if (rootQuery && rootQuery.trim()) {
      const rootId = `seed-query-${rootQuery.trim().toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16)}`;
      const rootNode: OsintGraphEntity = {
        id: rootId,
        type: rootQuery.includes('@') ? 'email' : /^\d+\.\d+\.\d+\.\d+$/.test(rootQuery) ? 'ip' : 'domain',
        label: rootQuery.trim(),
        value: rootQuery.trim(),
        source: 'Investigation Query',
        riskLevel: 'Low',
        discoveredAt: new Date().toISOString(),
      };
      extraEntities.unshift(rootNode);
      entitiesToAdd.forEach((child) => {
        if (child.id !== rootId) {
          edgesToAdd.push({
            id: `edge-${rootId}-${child.id}`,
            source: rootId,
            target: child.id,
            label: child.source,
            transform: 'push_to_graph',
          });
        }
      });
    }
    mergeGraphData(extraEntities, edgesToAdd);
  };

  const handleTogglePlatform = (id: string) => {
    setSelectedPlatformIds((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((x) => x !== id) : prev) : [...prev, id]
    );
  };

  const handleAddCustomSource = (source: CustomOsintSource) => {
    setCustomSources((prev) => [source, ...prev]);
  };

  const handleToggleCustomSource = (id: string) => {
    setCustomSources((prev) => prev.map((s) => (s.id === id ? { ...s, enabled: !s.enabled } : s)));
  };

  const handleDeleteCustomSource = (id: string) => {
    setCustomSources((prev) => prev.filter((s) => s.id !== id));
    showToast('Removed custom research source.', 'info');
  };

  const handleUpdateCustomSourceStatus = (id: string, status: 'ok' | 'error', summary: string) => {
    setCustomSources((prev) =>
      prev.map((s) =>
        s.id === id
          ? { ...s, lastCheckedAt: new Date().toISOString(), lastStatus: status, lastSummary: summary }
          : s
      )
    );
  };

  const handleSaveSnapshot = (label?: string) => {
    if (!result) return;
    const snap = createSnapshotFromSearch(result, multiResult, { label });
    setSnapshots((prev) => [snap, ...prev].slice(0, 60));
    showToast(
      `Saved snapshot${snap.label ? ` "${snap.label}"` : ''} for ${result.query}.`,
      'success'
    );
  };

  const handleDeleteSnapshot = (snapshotId: string) => {
    setSnapshots((prev) => prev.filter((s) => s.id !== snapshotId));
    showToast('Deleted OSINT snapshot.', 'info');
  };

  const handleSaveCurrentProfile = () => {
    if (!result) return;
    const existing = savedProfiles.find((p) => p.target.toLowerCase() === result.query.toLowerCase());
    if (existing) {
      showToast(`Target "${result.query}" is already saved in Target Profiles!`, 'info');
      return;
    }

    const newProf: SavedOsintProfile = {
      id: `prof-${Date.now()}`,
      target: result.query,
      type: result.detectedType,
      riskScore: multiResult ? Math.max(result.riskScore, multiResult.aggregateRiskScore) : result.riskScore,
      threatLevel: result.threatLevel,
      savedDate: new Date().toLocaleDateString(),
      enableWeeklyReport: true,
      reportRecipientEmail: 'secops@company.com',
      lastReportSent: 'Pending',
    };

    setSavedProfiles((prev) => [newProf, ...prev]);
    showToast(`Saved target "${result.query}" to OSINT Profiles.`, 'success');
  };

  const handleToggleWeeklyReport = (profileId: string) => {
    setSavedProfiles((prev) =>
      prev.map((p) => {
        if (p.id !== profileId) return p;
        const nextVal = !p.enableWeeklyReport;
        showToast(`Weekly summary report for ${p.target} is now ${nextVal ? 'ENABLED' : 'DISABLED'}.`, 'info');
        return { ...p, enableWeeklyReport: nextVal };
      })
    );
  };

  const handleUpdateRecipientEmail = (profileId: string, email: string) => {
    setSavedProfiles((prev) => prev.map((p) => (p.id === profileId ? { ...p, reportRecipientEmail: email } : p)));
  };

  const handleDispatchWeeklyReport = async (prof: SavedOsintProfile) => {
    if (!prof.reportRecipientEmail) {
      showToast('Please enter a recipient email address for SMTP dispatch.', 'error');
      return;
    }
    try {
      await apiClient.post('/api/port-monitor/alert', {
        recipient: prof.reportRecipientEmail,
        target: prof.target,
        status: prof.threatLevel,
        details: `[Automated Weekly OSINT Summary Report] Target: ${prof.target} (${prof.type.toUpperCase()}). Threat Risk Score: ${prof.riskScore}/100 (${prof.threatLevel}). Automated intelligence monitoring active.`,
      });
      setSavedProfiles((prev) => prev.map((p) => (p.id === prof.id ? { ...p, lastReportSent: 'Just now' } : p)));
      showToast(`Dispatched weekly OSINT summary report for ${prof.target} to ${prof.reportRecipientEmail}!`, 'success');
    } catch (err: any) {
      showToast(`Failed to send report email: ${err.message}`, 'error');
    }
  };

  const handleDeleteProfile = (profileId: string) => {
    setSavedProfiles((prev) => prev.filter((p) => p.id !== profileId));
    showToast('Removed target profile from OSINT Hub.', 'info');
  };

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleSearch = async (e?: React.FormEvent, directQuery?: string, directType?: OsintType) => {
    if (e) e.preventDefault();
    const searchQuery = (directQuery !== undefined ? directQuery : query).trim();
    if (!searchQuery) return;

    setLoading(true);
    setError(null);
    const typeToUse = directType !== undefined ? directType : selectedType;
    const enabledCustomSources = customSources.filter((s) => s.enabled);

    try {
      const [singleRes, multiRes] = await Promise.all([
        apiClient.post<OsintResult>('/api/osint/query', {
          query: searchQuery,
          type: typeToUse,
        }),
        apiClient.post<MultiSourceResearchResponse>('/api/osint/multi-search', {
          query: searchQuery,
          type: typeToUse,
          selectedPlatforms: selectedPlatformIds,
          customSources: enabledCustomSources,
        }),
      ]);

      setResult(singleRes.data);
      setMultiResult(multiRes.data);
      setActiveTab('multisource');
      setInlineGraphTypeFilter('all');

      // Extract & auto-merge all linked domains, IPs, emails, certs, and services into the d3-force Entity Graph
      const extracted = buildDossierGraph(singleRes.data, multiRes.data);
      if (extracted.entities.length > 0) {
        mergeGraphData(extracted.entities, extracted.edges);
        setInlineGraphSelectedId(extracted.entities[0].id);
      }

      setHistory((prev) =>
        [singleRes.data, ...prev.filter((h) => h.query.toLowerCase() !== singleRes.data.query.toLowerCase())].slice(0, 25)
      );
    } catch (err: any) {
      setError(err.response?.data?.error || err.message || 'OSINT query execution failed');
    } finally {
      setLoading(false);
    }
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem('netsec_osint_history');
  };

  const handleRemoveRecentItem = (queryValue: string) => {
    const normalized = queryValue.trim().toLowerCase();
    setHistory((prev) => prev.filter((item) => item.query.trim().toLowerCase() !== normalized));
  };

  const exportJsonReport = () => {
    if (!result && !multiResult) return;
    const payload = { singleEntityDossier: result, multiSourceResearch: multiResult };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const nameSafe = (result?.query || multiResult?.query || 'report').replace(/[^a-zA-Z0-9]/g, '_');
    a.download = `OSINT_Research_${nameSafe}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getThreatTextClass = (level: string) => {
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

  const enabledCustomCount = customSources.filter((s) => s.enabled).length;

  const dossierGraph = React.useMemo(
    () => buildDossierGraph(result, multiResult),
    [result, multiResult]
  );

  const visibleInlineGraphEntities = React.useMemo(() => {
    if (inlineGraphTypeFilter === 'all') return dossierGraph.entities;
    return dossierGraph.entities.filter((e) => e.type === inlineGraphTypeFilter);
  }, [dossierGraph.entities, inlineGraphTypeFilter]);

  const visibleInlineGraphEdges = React.useMemo(() => {
    const ids = new Set(visibleInlineGraphEntities.map((e) => e.id));
    return dossierGraph.edges.filter((ed) => ids.has(ed.source) && ids.has(ed.target));
  }, [dossierGraph.edges, visibleInlineGraphEntities]);

  const inlineSelectedEntity = React.useMemo(
    () =>
      dossierGraph.entities.find((e) => e.id === inlineGraphSelectedId) ||
      dossierGraph.entities[0] ||
      null,
    [dossierGraph.entities, inlineGraphSelectedId]
  );

  const inlineSelectedLinks = React.useMemo(() => {
    if (!inlineSelectedEntity) return [];
    const byId = new Map(dossierGraph.entities.map((e) => [e.id, e]));
    return dossierGraph.edges
      .filter((ed) => ed.source === inlineSelectedEntity.id || ed.target === inlineSelectedEntity.id)
      .map((ed) => {
        const peer = byId.get(ed.source === inlineSelectedEntity.id ? ed.target : ed.source);
        return peer ? { id: ed.id, label: ed.label, peer } : null;
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [dossierGraph, inlineSelectedEntity]);

  const currentLiveSnapshot = React.useMemo(
    () => (result ? createSnapshotFromSearch(result, multiResult, { id: '__CURRENT_LIVE__' }) : null),
    [result, multiResult]
  );

  const currentEntitySnapshotsCount = React.useMemo(() => {
    if (!result) return 0;
    const key = normalizeSnapshotEntityKey(result.query);
    return snapshots.filter((s) => s.entityKey === key).length;
  }, [result, snapshots]);

  return (
    <div className="space-y-6">
      {/* Top Workbench Header & Workspace Switcher */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 rounded-xl shrink-0">
              <Radar size={22} />
            </div>
            <div className="space-y-0.5">
              <h2 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">OSINT Intelligence Hub</h2>
              <p className="text-xs text-zinc-500">
                Maltego-style entity link analysis, multi-source API aggregation, custom site URL inspection, and clearnet Dark Web threat search.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="text-xs text-zinc-500 font-mono tabular-nums mr-1">
              <span>{selectedPlatformIds.length} platforms</span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>{enabledCustomCount} custom sources</span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>{graphEntities.length} graph nodes</span>
            </div>
            <button
              type="button"
              onClick={() => setIsProfilesModalOpen(true)}
              className="px-3 py-1.5 bg-zinc-50 dark:bg-zinc-950 hover:border-cyan-500/50 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-800 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              <Bookmark size={13} className="text-cyan-500" />
              Saved Profiles ({savedProfiles.length})
            </button>
          </div>
        </div>

        {/* Workspace Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs">
          {(
            [
              { id: 'research', label: 'Multi-Source Research', icon: Search },
              { id: 'graph', label: `Entity Graph (${graphEntities.length})`, icon: Network },
              { id: 'snapshots', label: `Snapshots & Diff (${snapshots.length})`, icon: History },
              { id: 'onion', label: 'Onion Search', icon: ShieldAlert },
              { id: 'darkweb', label: 'Dark Web Search', icon: Eye },
              { id: 'sources', label: `Sources, URLs & APIs (${customSources.length})`, icon: Plug },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = workspace === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                data-testid={`osint-tab-${tab.id}`}
                onClick={() => setWorkspace(tab.id)}
                className={clsx(
                  'px-3.5 py-2 rounded-lg font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
                  active
                    ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 shadow-xs'
                    : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                )}
              >
                <Icon size={14} />
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* WORKSPACE 1: MULTI-SOURCE RESEARCH & ENTITY DOSSIER */}
      {workspace === 'research' && (
        <div className="space-y-6">
          {/* Search Console */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
            <form onSubmit={(e) => handleSearch(e)} className="space-y-3">
              <div className="flex flex-col sm:flex-row gap-3">
                <OsintAutocompleteInput
                  value={query}
                  onChange={setQuery}
                  onSelectSuggestion={(val, suggestedType, runImmediately) => {
                    setQuery(val);
                    setSelectedType(suggestedType);
                    if (runImmediately) {
                      void handleSearch(undefined, val, suggestedType);
                    }
                  }}
                  onRemoveRecent={handleRemoveRecentItem}
                  onFocusGraphNode={() => setWorkspace('graph')}
                  recentHistory={history}
                  cachedGraphNodes={graphEntities}
                  disabled={loading}
                />

                <select
                  value={selectedType}
                  onChange={(e) => setSelectedType(e.target.value as OsintType)}
                  className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-3 text-xs font-medium focus:outline-none focus:border-cyan-500 transition-colors"
                  title="Target Entity Type"
                >
                  {OSINT_TYPES.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.label}
                    </option>
                  ))}
                </select>

                <button
                  type="submit"
                  data-testid="osint-research-submit"
                  disabled={loading}
                  className="bg-cyan-600 hover:bg-cyan-500 text-white font-medium px-6 py-3 rounded-xl transition-colors flex items-center justify-center gap-2 text-sm disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {loading ? <Loader2 className="animate-spin" size={16} /> : <Search size={16} />}
                  {loading ? 'Querying Sources...' : 'Investigate'}
                </button>
              </div>
            </form>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-zinc-500 text-[11px] mr-1">Quick targets:</span>
                {PRESET_QUERIES.map((preset, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setQuery(preset.value);
                      setSelectedType(preset.type);
                      void handleSearch(undefined, preset.value, preset.type);
                    }}
                    className="px-2 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-cyan-500/10 hover:text-cyan-600 dark:hover:text-cyan-400 rounded-lg text-[11px] font-mono text-zinc-600 dark:text-zinc-400 transition-colors whitespace-nowrap"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setWorkspace('sources')}
                className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Plug size={12} /> Manage {selectedPlatformIds.length} Platforms &amp; {enabledCustomCount} Custom URLs/APIs
              </button>
            </div>

            {error && (
              <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-3 text-xs flex items-center gap-2">
                <AlertTriangle size={15} className="shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </div>

          {/* Main Results Container */}
          {result && (
            <div data-testid="osint-results-container" className="space-y-6">
              {/* Executive Overview Banner */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
                        {result.query}
                      </span>
                      <span className="text-xs font-mono text-zinc-500">
                        {result.detectedType.toUpperCase()} ·{' '}
                        <span className={getThreatTextClass(multiResult?.threatLevel || result.threatLevel)}>
                          {multiResult?.threatLevel || result.threatLevel} Risk (
                          {Math.max(result.riskScore, multiResult?.aggregateRiskScore || 0)}/100)
                        </span>
                      </span>
                    </div>
                    <p className="text-xs text-zinc-500 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                      <Clock size={12} /> {new Date(result.timestamp).toLocaleString()}
                      {multiResult && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{multiResult.totalSourcesQueried} sources queried</span>
                          <span aria-hidden="true">·</span>
                          <span>{multiResult.totalMatches} findings</span>
                          <span aria-hidden="true">·</span>
                          <span>{multiResult.suggestedEntities.length} graph entities discovered</span>
                        </>
                      )}
                    </p>
                  </div>

                  {/* Action Buttons */}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      data-testid="osint-open-in-graph-btn"
                      onClick={() => setWorkspace('graph')}
                      className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <Network size={13} /> Open in Entity Graph
                    </button>
                    <button
                      type="button"
                      data-testid="osint-save-snapshot-btn"
                      onClick={() => handleSaveSnapshot()}
                      className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-cyan-500/15 hover:text-cyan-600 dark:hover:text-cyan-400 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <Camera size={13} /> Save Snapshot
                    </button>
                    <button
                      type="button"
                      onClick={handleSaveCurrentProfile}
                      className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <Bookmark size={13} /> Save Profile
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopy(result.query, 'query')}
                      className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      {copiedKey === 'query' ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                      Copy
                    </button>
                    <button
                      type="button"
                      onClick={exportJsonReport}
                      className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <Download size={13} /> Export JSON
                    </button>
                  </div>
                </div>

                {/* Synopsis */}
                <p className="text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed font-mono">{result.summary}</p>

                {/* Sub-Tabs Selector */}
                <div className="flex flex-wrap border-b border-zinc-200 dark:border-zinc-800 pt-1 gap-5 text-xs font-medium">
                  <button
                    type="button"
                    onClick={() => setActiveTab('multisource')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'multisource'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <Database size={14} />
                    Multi-Source Findings ({multiResult?.findings.length || 0})
                  </button>
                  <button
                    type="button"
                    data-testid="osint-subtab-graph"
                    onClick={() => setActiveTab('graph')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'graph'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <Network size={14} />
                    Relationship Graph ({dossierGraph.entities.length})
                  </button>
                  <button
                    type="button"
                    data-testid="osint-subtab-snapshots"
                    onClick={() => setActiveTab('snapshots')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'snapshots'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <History size={14} />
                    Snapshots &amp; Diff ({currentEntitySnapshotsCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('overview')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'overview'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <Eye size={14} />
                    Entity Dossier
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('technical')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'technical'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <Terminal size={14} />
                    Technical JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('pivots')}
                    className={clsx(
                      'pb-2.5 transition-colors border-b-2 flex items-center gap-1.5 whitespace-nowrap',
                      activeTab === 'pivots'
                        ? 'border-cyan-500 text-cyan-600 dark:text-cyan-400'
                        : 'border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                    )}
                  >
                    <ExternalLink size={14} />
                    External Pivots ({result.pivots.length})
                  </button>
                </div>
              </div>

              {/* TAB 0: Multi-Source Cross-Platform Findings */}
              {activeTab === 'multisource' && multiResult && (
                <div data-testid="osint-multisource-grid" className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {multiResult.findings.map((finding) => (
                    <div
                      key={finding.sourceId}
                      data-testid={`multisource-card-${finding.sourceId}`}
                      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3 flex flex-col justify-between"
                    >
                      <div className="space-y-2.5">
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                              {finding.sourceName}
                            </h4>
                            <div className="text-[11px] text-zinc-500 font-mono tabular-nums mt-0.5">
                              {finding.category} · {finding.elapsedMs}ms ·{' '}
                              <span
                                className={clsx(
                                  finding.status === 'ok'
                                    ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                                    : finding.status === 'error'
                                    ? 'text-red-500'
                                    : 'text-zinc-500'
                                )}
                              >
                                {finding.status === 'ok'
                                  ? `${finding.recordsCount} record${finding.recordsCount === 1 ? '' : 's'}`
                                  : finding.status === 'no_match'
                                  ? 'No hits'
                                  : finding.status === 'pivot_only'
                                  ? 'Direct Pivot'
                                  : 'Unavailable'}
                              </span>
                            </div>
                          </div>

                          {finding.pivotUrl && (
                            <a
                              href={finding.pivotUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="p-1.5 text-zinc-400 hover:text-cyan-500 border border-zinc-200 dark:border-zinc-800 rounded-lg shrink-0"
                              title={`Open ${finding.sourceName}`}
                            >
                              <ExternalLink size={13} />
                            </a>
                          )}
                        </div>

                        <p className="text-xs text-zinc-600 dark:text-zinc-400">{finding.summary}</p>

                        {finding.items.length > 0 && (
                          <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
                            {finding.items.slice(0, 6).map((item, idx) => (
                              <div
                                key={idx}
                                className="px-3 py-2 bg-zinc-50/50 dark:bg-zinc-950/60 flex items-start justify-between gap-2 text-xs"
                              >
                                <div className="min-w-0">
                                  <div className="font-mono text-zinc-900 dark:text-zinc-100 break-all">
                                    {item.title}
                                  </div>
                                  {item.subtitle && (
                                    <div className="text-[11px] text-zinc-500">{item.subtitle}</div>
                                  )}
                                  {item.detail && (
                                    <div className="text-[11px] text-zinc-500 line-clamp-2 mt-0.5">{item.detail}</div>
                                  )}
                                </div>
                                {item.url && (
                                  <a
                                    href={item.url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-zinc-400 hover:text-cyan-500 shrink-0 mt-0.5"
                                  >
                                    <ExternalLink size={12} />
                                  </a>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* TAB 0.5: Inline d3-force Relationship Graph for Retrieved Entities */}
              {activeTab === 'graph' && (
                <div
                  data-testid="osint-inline-force-graph"
                  className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch"
                >
                  <div className="lg:col-span-8 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden flex flex-col min-h-[520px]">
                    <OsintForceGraphCanvas
                      entities={visibleInlineGraphEntities}
                      allEntities={dossierGraph.entities}
                      edges={visibleInlineGraphEdges}
                      selectedEntityId={inlineSelectedEntity?.id || null}
                      onSelectEntity={setInlineGraphSelectedId}
                      heightClassName="min-h-[450px]"
                      activeLegendType={inlineGraphTypeFilter}
                      onSelectLegendType={setInlineGraphTypeFilter}
                    />
                  </div>

                  <div className="lg:col-span-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex flex-col justify-between gap-4">
                    {inlineSelectedEntity ? (
                      <div className="space-y-4">
                        <div className="space-y-1 pb-3 border-b border-zinc-200 dark:border-zinc-800">
                          <div className="text-[11px] text-zinc-500 font-medium">
                            {ENTITY_TYPE_META[inlineSelectedEntity.type]?.label || inlineSelectedEntity.type} ·{' '}
                            {inlineSelectedEntity.source}
                          </div>
                          <div
                            data-testid="inline-graph-selected-value"
                            className="text-sm font-mono font-semibold text-zinc-900 dark:text-zinc-100 break-all"
                          >
                            {inlineSelectedEntity.value}
                          </div>
                          <div className="text-[11px] font-mono text-zinc-500 tabular-nums">
                            Risk: {inlineSelectedEntity.riskLevel || 'Clean'} · {inlineSelectedLinks.length} direct{' '}
                            {inlineSelectedLinks.length === 1 ? 'association' : 'associations'}
                          </div>
                        </div>

                        <div className="space-y-2">
                          <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                            Associated Entities ({inlineSelectedLinks.length})
                          </div>
                          {inlineSelectedLinks.length === 0 ? (
                            <p className="text-xs text-zinc-500">
                              No direct associations for this node yet.
                            </p>
                          ) : (
                            <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
                              {inlineSelectedLinks.map((link) => (
                                <button
                                  key={link.id}
                                  type="button"
                                  onClick={() => setInlineGraphSelectedId(link.peer.id)}
                                  className="w-full text-left p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 hover:border-cyan-500/40 transition-colors"
                                >
                                  <div className="text-xs font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                                    {link.peer.label}
                                  </div>
                                  <div className="text-[11px] font-mono text-zinc-500">
                                    {link.label} · {ENTITY_TYPE_META[link.peer.type]?.label || link.peer.type}
                                  </div>
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    ) : (
                      <div className="text-xs text-zinc-500">
                        Select any node in the force-directed graph to inspect its associations.
                      </div>
                    )}

                    <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
                      {inlineSelectedEntity && (
                        <button
                          type="button"
                          onClick={() => {
                            const t = inlineSelectedEntity.type;
                            const mapped: OsintType =
                              t === 'ip' || t === 'domain' || t === 'url' || t === 'email' || t === 'username' || t === 'hash' || t === 'asn'
                                ? t
                                : 'auto';
                            setQuery(inlineSelectedEntity.value);
                            setSelectedType(mapped);
                            void handleSearch(undefined, inlineSelectedEntity.value, mapped);
                          }}
                          className="w-full py-2 px-3 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-xl text-xs font-medium transition-colors"
                        >
                          Pivot Research on Selected Entity
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setWorkspace('graph')}
                        className="w-full py-2 px-3 bg-cyan-600 hover:bg-cyan-500 text-white rounded-xl text-xs font-medium inline-flex items-center justify-center gap-1.5 transition-colors"
                      >
                        <Network size={13} /> Open Full Entity Graph Workbench
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* TAB 0.75: Snapshots & Time-Series Diff for Current Entity */}
              {activeTab === 'snapshots' && (
                <OsintSnapshotComparison
                  snapshots={snapshots}
                  currentLiveSnapshot={currentLiveSnapshot}
                  scopedEntityKey={normalizeSnapshotEntityKey(result.query)}
                  onSaveSnapshot={handleSaveSnapshot}
                  onDeleteSnapshot={handleDeleteSnapshot}
                  onRerunEntity={(q, t) => {
                    setQuery(q);
                    setSelectedType(t);
                    void handleSearch(undefined, q, t);
                  }}
                />
              )}

              {/* TAB 1: Classic Intelligence Overview Dossier */}
              {activeTab === 'overview' && (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {result.detectedType === 'ip' && (
                    <>
                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <MapPin size={14} className="text-cyan-500" /> Geolocation &amp; Network
                        </h3>
                        <div className="space-y-2 text-xs">
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">Location</span>
                            <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                              {result.data.geo?.city}, {result.data.geo?.country}
                            </span>
                          </div>
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">Coordinates</span>
                            <span className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200">
                              {result.data.geo?.coordinates?.join(', ') || 'N/A'}
                            </span>
                          </div>
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">ASN</span>
                            <span className="font-mono text-cyan-600 dark:text-cyan-400">{result.data.network?.asn}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Bogon / Private</span>
                            <span className={result.data.isBogon ? 'text-amber-500 font-semibold' : 'text-emerald-500'}>
                              {result.data.isBogon ? 'Yes (Bogon)' : 'No (Public Routable)'}
                            </span>
                          </div>
                        </div>
                      </div>

                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <Globe size={14} className="text-cyan-500" /> Hostname &amp; Reverse DNS
                        </h3>
                        <div className="space-y-2 text-xs">
                          {result.data.reverseDns && result.data.reverseDns.length > 0 ? (
                            result.data.reverseDns.map((ptr: string, idx: number) => (
                              <div
                                key={idx}
                                className="p-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded font-mono text-xs text-zinc-800 dark:text-zinc-200 break-all"
                              >
                                {ptr}
                              </div>
                            ))
                          ) : (
                            <div className="text-zinc-500">No Reverse DNS PTR records configured.</div>
                          )}
                        </div>
                      </div>

                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <ShieldCheck size={14} className="text-cyan-500" /> Reputation &amp; Ports
                        </h3>
                        <div className="space-y-2 text-xs">
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">Abuse Confidence</span>
                            <span className="font-mono font-semibold tabular-nums">
                              {result.data.reputation?.abuseConfidenceScore}%
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Probed Open Ports</span>
                            <span className="font-mono text-cyan-600 dark:text-cyan-400">
                              {result.data.network?.openPorts?.join(', ') || 'None'}
                            </span>
                          </div>
                        </div>
                      </div>
                    </>
                  )}

                  {(result.detectedType === 'domain' || result.detectedType === 'url') && (
                    <>
                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <Server size={14} className="text-cyan-500" /> IP Resolutions &amp; HTTP
                        </h3>
                        <div className="space-y-2 text-xs">
                          <div className="text-zinc-500">IPv4 (A Records):</div>
                          <div className="font-mono text-cyan-600 dark:text-cyan-400">
                            {result.data.ipResolutions?.ipv4?.join(', ') || 'None resolved'}
                          </div>
                          <div className="pt-2 border-t border-zinc-100 dark:border-zinc-800/80">
                            <span className="text-zinc-500 block mb-1">Web Server Header:</span>
                            <code className="text-xs font-mono text-zinc-800 dark:text-zinc-200">
                              {result.data.http?.server || 'Undisclosed'}
                            </code>
                          </div>
                        </div>
                      </div>

                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <ShieldCheck size={14} className="text-cyan-500" /> TLS Certificate
                        </h3>
                        {result.data.tls ? (
                          <div className="space-y-2 text-xs">
                            <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                              <span className="text-zinc-500">Issuer</span>
                              <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                                {result.data.tls.issuer?.O || 'Public CA'}
                              </span>
                            </div>
                            <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                              <span className="text-zinc-500">Valid Until</span>
                              <span className="font-mono tabular-nums text-zinc-800 dark:text-zinc-200">
                                {result.data.tls.validTo?.slice(0, 10)}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-zinc-500 truncate">
                              SANs: {result.data.tls.subjectAltNames?.slice(0, 4).join(', ') || 'None'}
                            </div>
                          </div>
                        ) : (
                          <div className="text-xs text-zinc-500">No active TLS certificate on port 443.</div>
                        )}
                      </div>

                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <Mail size={14} className="text-cyan-500" /> Email Auth (SPF / DMARC)
                        </h3>
                        <div className="space-y-2 text-xs">
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">SPF Record</span>
                            <span className={result.data.dns?.spf ? 'text-emerald-500 font-semibold' : 'text-amber-500'}>
                              {result.data.dns?.spf ? 'Configured' : 'Missing'}
                            </span>
                          </div>
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">DMARC Record</span>
                            <span className={result.data.dns?.dmarc ? 'text-emerald-500 font-semibold' : 'text-amber-500'}>
                              {result.data.dns?.dmarc ? 'Configured' : 'Missing'}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-zinc-500">
                            MX: {result.data.dns?.mx?.slice(0, 2).map((m: any) => m.exchange).join(', ') || 'None'}
                          </div>
                        </div>
                      </div>
                    </>
                  )}

                  {result.detectedType === 'email' && (
                    <>
                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <Mail size={14} className="text-cyan-500" /> Mailbox &amp; Deliverability
                        </h3>
                        <div className="space-y-2 text-xs">
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">Domain</span>
                            <span className="font-mono text-zinc-800 dark:text-zinc-200">{result.data.domain}</span>
                          </div>
                          <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                            <span className="text-zinc-500">MX Status</span>
                            <span className={result.data.mxVerified ? 'text-emerald-500 font-semibold' : 'text-red-500'}>
                              {result.data.mxVerified ? 'Resolved' : 'Failed'}
                            </span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-zinc-500">Disposable</span>
                            <span className={result.data.isDisposable ? 'text-red-500 font-semibold' : 'text-emerald-500'}>
                              {result.data.isDisposable ? 'Yes (High Risk)' : 'No'}
                            </span>
                          </div>
                        </div>
                      </div>
                      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <User size={14} className="text-cyan-500" /> Gravatar Footprint
                        </h3>
                        <div className="text-xs space-y-1">
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {result.data.gravatar?.displayName || 'No public display name'}
                          </div>
                          <div className="font-mono text-[11px] text-zinc-500">
                            MD5: {result.data.gravatar?.hash}
                          </div>
                        </div>
                      </div>
                    </>
                  )}

                  {result.detectedType === 'username' && (
                    <div className="col-span-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
                      <div className="flex items-center justify-between">
                        <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                          <User size={14} className="text-cyan-500" /> Platform Presence ({result.data.confirmedMatchesCount} matches)
                        </h3>
                        <span className="text-xs text-zinc-500 font-mono tabular-nums">
                          {result.data.totalPlatformsChecked} checked
                        </span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2.5">
                        {result.data.profiles?.map((p: any, idx: number) => (
                          <a
                            key={idx}
                            href={p.profileUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={clsx(
                              'p-3 rounded-xl border transition-colors flex items-center justify-between',
                              p.exists
                                ? 'bg-emerald-500/5 border-emerald-500/30 hover:bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                                : 'bg-zinc-50 dark:bg-zinc-950/40 border-zinc-200 dark:border-zinc-800/60 opacity-60 text-zinc-400'
                            )}
                          >
                            <div>
                              <div className="font-semibold text-xs">{p.platform}</div>
                              <div className="text-[10px] text-zinc-500">{p.category}</div>
                            </div>
                            {p.exists ? <CheckCircle2 size={15} className="text-emerald-500" /> : <span className="text-[10px]">None</span>}
                          </a>
                        ))}
                      </div>
                    </div>
                  )}

                  {result.detectedType === 'hash' && (
                    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                      <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                        <Hash size={14} className="text-cyan-500" /> Checksum Signature
                      </h3>
                      <div className="space-y-2 text-xs">
                        <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                          <span className="text-zinc-500">Algorithm</span>
                          <span className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">{result.data.algorithm}</span>
                        </div>
                        <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                          <span className="text-zinc-500">Bit Length</span>
                          <span className="font-mono tabular-nums">{result.data.bitLength} bits</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-zinc-500">Signature Match</span>
                          <span className={result.data.vtMatched ? 'text-red-500 font-semibold' : 'text-emerald-500'}>
                            {result.data.knownSignature?.family || 'No local malware signature'}
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {result.detectedType === 'asn' && (
                    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                      <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                        <Layers size={14} className="text-cyan-500" /> BGP Routing Overview
                      </h3>
                      <div className="space-y-2 text-xs">
                        <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                          <span className="text-zinc-500">Organization</span>
                          <span className="font-semibold">{result.data.organization}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-zinc-500">Prefixes</span>
                          <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400">
                            {result.data.announcedPrefixCount} CIDRs
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {result.detectedType === 'mac' && (
                    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                      <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                        <Cpu size={14} className="text-cyan-500" /> Hardware Manufacturer
                      </h3>
                      <div className="space-y-2 text-xs">
                        <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                          <span className="text-zinc-500">Vendor OUI</span>
                          <span className="font-semibold text-cyan-600 dark:text-cyan-400">{result.data.vendor}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-zinc-500">Administration</span>
                          <span>{result.data.administrationType}</span>
                        </div>
                      </div>
                    </div>
                  )}

                  {result.detectedType === 'phone' && (
                    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                      <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                        <Phone size={14} className="text-cyan-500" /> Telecom Intelligence
                      </h3>
                      <div className="space-y-2 text-xs">
                        <div className="flex justify-between border-b border-zinc-100 dark:border-zinc-800/80 pb-1.5">
                          <span className="text-zinc-500">Country</span>
                          <span className="font-semibold">{result.data.country}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-zinc-500">E.164</span>
                          <span className="font-mono">{result.data.e164Format}</span>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* TAB 2: Technical JSON */}
              {activeTab === 'technical' && (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-zinc-500">Raw Reconnaissance Payload</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(JSON.stringify({ dossier: result.data, multiSource: multiResult }, null, 2), 'raw')}
                      className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline flex items-center gap-1"
                    >
                      {copiedKey === 'raw' ? <Check size={13} /> : <Copy size={13} />}
                      Copy JSON
                    </button>
                  </div>
                  <pre className="p-4 bg-zinc-950 border border-zinc-800 rounded-xl font-mono text-xs text-emerald-400 overflow-x-auto max-h-96 whitespace-pre-wrap">
                    {JSON.stringify({ dossier: result.data, multiSource: multiResult?.findings }, null, 2)}
                  </pre>
                </div>
              )}

              {/* TAB 3: External Pivots */}
              {activeTab === 'pivots' && (
                <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
                  <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                    <ExternalLink size={14} className="text-cyan-500" /> External Threat Intelligence Pivots
                  </h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                    {result.pivots.map((pivot, idx) => (
                      <a
                        key={idx}
                        href={pivot.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl hover:border-cyan-500/50 transition-colors flex items-center justify-between group"
                      >
                        <div>
                          <div className="font-semibold text-xs text-zinc-800 dark:text-zinc-200 group-hover:text-cyan-600 dark:group-hover:text-cyan-400">
                            {pivot.name}
                          </div>
                          <div className="text-[11px] text-zinc-500">{pivot.category}</div>
                        </div>
                        <ExternalLink size={13} className="text-zinc-400 group-hover:text-cyan-500" />
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Investigation History */}
          {history.length > 0 && (
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-zinc-500 flex items-center gap-1.5">
                  <Clock size={14} /> Recent Investigations ({history.length})
                </h3>
                <button
                  type="button"
                  onClick={clearHistory}
                  className="text-xs text-zinc-400 hover:text-red-500 inline-flex items-center gap-1"
                >
                  <Trash2 size={13} /> Clear
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {history.slice(0, 9).map((item, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setQuery(item.query);
                      setSelectedType(item.detectedType);
                      setResult(item);
                    }}
                    className="text-left p-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl hover:border-cyan-500/40 transition-colors flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-xs text-zinc-800 dark:text-zinc-200 font-medium truncate">
                        {item.query}
                      </div>
                      <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                        {item.detectedType.toUpperCase()} · {new Date(item.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                    <span className={clsx('text-[11px] font-mono shrink-0', getThreatTextClass(item.threatLevel))}>
                      {item.threatLevel}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* WORKSPACE 2: MALTEGO-STYLE ENTITY LINK-ANALYSIS GRAPH */}
      {workspace === 'graph' && (
        <OsintEntityGraph
          entities={graphEntities}
          edges={graphEdges}
          customSources={customSources}
          onAddEntitiesAndEdges={mergeGraphData}
          onRemoveEntity={handleRemoveGraphEntity}
          onClearGraph={handleClearGraph}
          onInvestigateEntity={(val, entType) => {
            const mappedType: OsintType =
              entType === 'ip' ||
              entType === 'domain' ||
              entType === 'url' ||
              entType === 'email' ||
              entType === 'username' ||
              entType === 'hash' ||
              entType === 'asn'
                ? entType
                : 'auto';
            setQuery(val);
            setSelectedType(mappedType);
            setWorkspace('research');
            void handleSearch(undefined, val, mappedType);
          }}
        />
      )}

      {/* WORKSPACE 2.5: SNAPSHOTS & TIME-SERIES COMPARISON */}
      {workspace === 'snapshots' && (
        <OsintSnapshotComparison
          snapshots={snapshots}
          currentLiveSnapshot={currentLiveSnapshot}
          onSaveSnapshot={result ? handleSaveSnapshot : undefined}
          onDeleteSnapshot={handleDeleteSnapshot}
          onRerunEntity={(q, t) => {
            setQuery(q);
            setSelectedType(t);
            setWorkspace('research');
            void handleSearch(undefined, q, t);
          }}
        />
      )}

      {/* WORKSPACE 3: ONION SEARCH (TOR HIDDEN SERVICE INDEXER SANDBOX) */}
      {workspace === 'onion' && (
        <OsintOnionSearch
          defaultQuery={query}
          onAddEntitiesToGraph={(ents, rootQ) => {
            handlePushEntitiesWithRoot(ents, rootQ);
          }}
        />
      )}

      {/* WORKSPACE 4: DARK WEB & LEAK INTELLIGENCE SEARCH */}
      {workspace === 'darkweb' && (
        <OsintDarkWebSearch
          defaultQuery={query}
          onAddEntitiesToGraph={(ents, rootQ) => {
            handlePushEntitiesWithRoot(ents, rootQ);
          }}
        />
      )}

      {/* WORKSPACE 4: SOURCES, SITE URLS & CUSTOM API CONNECTORS */}
      {workspace === 'sources' && (
        <OsintSourcesManager
          connectors={connectors}
          selectedPlatformIds={selectedPlatformIds}
          onTogglePlatform={handleTogglePlatform}
          customSources={customSources}
          onAddCustomSource={handleAddCustomSource}
          onToggleCustomSource={handleToggleCustomSource}
          onDeleteCustomSource={handleDeleteCustomSource}
          onUpdateCustomSourceStatus={handleUpdateCustomSourceStatus}
          onPushEntitiesToGraph={(ents) => mergeGraphData(ents, [])}
          defaultTestQuery={query}
        />
      )}

      {/* SAVED PROFILES & WEEKLY REPORTS MODAL */}
      {isProfilesModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 max-w-2xl w-full space-y-5 shadow-2xl">
            <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-4">
              <div>
                <h4 className="text-base font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Bookmark className="text-cyan-500" size={18} />
                  Saved OSINT Target Profiles &amp; Automated Weekly Reports
                </h4>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Manage persistent target profiles and schedule automated weekly intelligence summary emails.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIsProfilesModalOpen(false)}
                className="p-1.5 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 rounded-lg"
              >
                <X size={18} />
              </button>
            </div>

            <div className="space-y-3 max-h-[60vh] overflow-y-auto pr-1">
              {savedProfiles.length === 0 ? (
                <div className="p-8 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-zinc-200 dark:border-zinc-800">
                  No saved target profiles yet. Run a research query and click Save Profile.
                </div>
              ) : (
                savedProfiles.map((prof) => (
                  <div
                    key={prof.id}
                    className="p-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/60 space-y-3"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-zinc-200/60 dark:border-zinc-800/60 pb-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                        <span className="font-bold text-sm text-zinc-900 dark:text-zinc-100">{prof.target}</span>
                        <span className="text-zinc-500">{prof.type.toUpperCase()}</span>
                        <span className={getThreatTextClass(prof.threatLevel)}>
                          {prof.threatLevel} ({prof.riskScore}/100)
                        </span>
                      </div>
                      <span className="text-[11px] text-zinc-500 font-mono tabular-nums">Saved: {prof.savedDate}</span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      <label className="flex items-center gap-2 font-medium text-zinc-700 dark:text-zinc-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={prof.enableWeeklyReport}
                          onChange={() => handleToggleWeeklyReport(prof.id)}
                          className="accent-cyan-600 rounded cursor-pointer"
                        />
                        <Calendar size={13} className="text-cyan-500" />
                        Weekly Email Report Schedule
                      </label>
                      <input
                        type="email"
                        value={prof.reportRecipientEmail}
                        onChange={(e) => handleUpdateRecipientEmail(prof.id, e.target.value)}
                        placeholder="Recipient Email"
                        className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs font-mono focus:outline-none focus:border-cyan-500"
                      />
                    </div>

                    <div className="flex items-center justify-between text-[11px] pt-2 border-t border-zinc-200/40 dark:border-zinc-800/40">
                      <span className="text-zinc-500">
                        Last dispatched: <strong>{prof.lastReportSent || 'Pending'}</strong>
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleDispatchWeeklyReport(prof)}
                          className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg font-medium text-[11px] inline-flex items-center gap-1"
                        >
                          <Send size={11} /> Send Report Now
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteProfile(prof.id)}
                          className="p-1.5 text-zinc-400 hover:text-red-500"
                          title="Delete profile"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="flex justify-end pt-3 border-t border-zinc-200 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setIsProfilesModalOpen(false)}
                className="px-4 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-lg text-xs font-medium"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
