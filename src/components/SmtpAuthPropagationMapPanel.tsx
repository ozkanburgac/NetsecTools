import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import {
  Globe,
  RefreshCw,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Clock,
  Zap,
  Server,
  Activity,
  Download,
  Copy,
  Check,
  Radio,
  ShieldCheck,
  Layers,
  MapPin,
  ArrowUpDown,
  Filter,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';

// ============================================================================
// TYPES (MATCHING SERVER CONTRACT)
// ============================================================================

type PropagationRecordFocus = 'all' | 'spf' | 'dkim' | 'dmarc';
type ResolverPropagationStatus = 'propagated' | 'mismatch' | 'missing' | 'error';

interface PublicDnsResolverSpec {
  id: string;
  provider: 'Cloudflare' | 'Google' | 'Quad9' | 'OpenDNS' | 'AdGuard' | 'CleanBrowsing' | 'DNS.SB' | 'Verisign';
  label: string;
  ip: string;
  city: string;
  country: string;
  region: 'North America' | 'Europe' | 'Asia-Pacific';
  lat: number;
  lon: number;
  major: boolean;
}

interface SingleRecordProbeResult {
  host: string;
  found: boolean;
  record: string | null;
  allTxtCount: number;
  latencyMs: number;
  transport: 'udp53' | 'doh';
  matchesConsensus: boolean;
  matchesExpected: boolean | null;
  error?: string;
}

interface ResolverPropagationResult {
  id: string;
  provider: PublicDnsResolverSpec['provider'];
  label: string;
  ip: string;
  city: string;
  country: string;
  region: PublicDnsResolverSpec['region'];
  lat: number;
  lon: number;
  major: boolean;
  status: ResolverPropagationStatus;
  avgLatencyMs: number;
  minLatencyMs: number;
  maxLatencyMs: number;
  transport: 'udp53' | 'doh' | 'mixed';
  spf: SingleRecordProbeResult;
  dkim: SingleRecordProbeResult;
  dmarc: SingleRecordProbeResult;
  discrepancies: string[];
}

interface ProviderLatencySummary {
  provider: string;
  major: boolean;
  resolverCount: number;
  respondingCount: number;
  propagatedCount: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
}

interface DnsPropagationMapReport {
  domain: string;
  dkimSelector: string;
  probedAt: string;
  totalDurationMs: number;
  compareAgainstStudio: boolean;
  consensus: {
    spf: string | null;
    dkim: string | null;
    dmarc: string | null;
    spfAgreementPct: number;
    dkimAgreementPct: number;
    dmarcAgreementPct: number;
  };
  stats: {
    totalResolvers: number;
    respondingResolvers: number;
    propagatedCount: number;
    mismatchCount: number;
    missingCount: number;
    errorCount: number;
    propagationPct: number;
    avgLatencyMs: number;
    minLatencyMs: number;
    p95LatencyMs: number;
    maxLatencyMs: number;
    fastestResolver: { id: string; label: string; provider: string; latencyMs: number } | null;
    slowestResolver: { id: string; label: string; provider: string; latencyMs: number } | null;
  };
  providerSummaries: ProviderLatencySummary[];
  resolvers: ResolverPropagationResult[];
}

export interface SmtpAuthPropagationMapPanelProps {
  studioDomain: string;
  studioSelector: string;
  studioSpfRecord: string;
  studioDkimRecord: string;
  studioDmarcRecord: string;
}

// ============================================================================
// CONSTANTS & HELPERS
// ============================================================================

const WORLD_ATLAS_URL = 'https://unpkg.com/world-atlas@2.0.2/countries-110m.json';
let cachedWorldTopology: any | null = null;

const MAJOR_PROVIDERS = ['Cloudflare', 'Google', 'Quad9', 'OpenDNS'] as const;

const QUICK_DOMAINS = [
  { domain: 'cloudflare.com', selector: 'default' },
  { domain: 'google.com', selector: '20230601' },
  { domain: 'github.com', selector: 'pf2023' },
  { domain: 'microsoft.com', selector: 'selector1' },
];

const PROVIDER_ACCENTS: Record<string, { badge: string; dot: string; bar: string; ring: string }> = {
  Cloudflare: {
    badge: 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30',
    dot: '#f97316',
    bar: 'bg-orange-500',
    ring: 'ring-orange-500/40',
  },
  Google: {
    badge: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
    dot: '#0ea5e9',
    bar: 'bg-sky-500',
    ring: 'ring-sky-500/40',
  },
  Quad9: {
    badge: 'bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30',
    dot: '#8b5cf6',
    bar: 'bg-violet-500',
    ring: 'ring-violet-500/40',
  },
  OpenDNS: {
    badge: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
    dot: '#10b981',
    bar: 'bg-emerald-500',
    ring: 'ring-emerald-500/40',
  },
};

function getProviderAccent(provider: string) {
  return (
    PROVIDER_ACCENTS[provider] || {
      badge: 'bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30',
      dot: '#64748b',
      bar: 'bg-slate-500',
      ring: 'ring-slate-400/40',
    }
  );
}

function isLikelyPublicDomain(d: string): boolean {
  const clean = d.trim().toLowerCase();
  if (!clean || !clean.includes('.')) return false;
  if (
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.localhost') ||
    clean === 'corp.example.com' ||
    clean === 'example.com' ||
    clean.endsWith('.example.com')
  ) {
    return false;
  }
  return true;
}

function getFocusedLatency(r: ResolverPropagationResult, focus: PropagationRecordFocus): number {
  if (focus === 'spf') return r.spf.latencyMs;
  if (focus === 'dkim') return r.dkim.latencyMs;
  if (focus === 'dmarc') return r.dmarc.latencyMs;
  return r.avgLatencyMs;
}

function getFocusedStatus(r: ResolverPropagationResult, focus: PropagationRecordFocus): ResolverPropagationStatus {
  if (focus === 'all') return r.status;
  const probe = r[focus];
  if (probe.error) return 'error';
  if (!probe.found) return 'missing';
  if (!probe.matchesConsensus || probe.matchesExpected === false) return 'mismatch';
  return 'propagated';
}

function statusHexColor(status: ResolverPropagationStatus | 'standby'): string {
  switch (status) {
    case 'propagated':
      return '#10b981'; // emerald-500
    case 'mismatch':
      return '#f59e0b'; // amber-500
    case 'missing':
      return '#94a3b8'; // slate-400
    case 'error':
      return '#f43f5e'; // rose-500
    default:
      return '#6366f1'; // indigo-500 standby
  }
}

function statusBadgeClass(status: ResolverPropagationStatus): string {
  switch (status) {
    case 'propagated':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    case 'mismatch':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    case 'missing':
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-400/30';
    case 'error':
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
  }
}

function latencyTierClass(ms: number): string {
  if (ms <= 40) return 'text-emerald-600 dark:text-emerald-400';
  if (ms <= 120) return 'text-sky-600 dark:text-sky-400';
  if (ms <= 260) return 'text-amber-600 dark:text-amber-400';
  return 'text-rose-600 dark:text-rose-400';
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpAuthPropagationMapPanel({
  studioDomain,
  studioSelector,
  studioSpfRecord,
  studioDkimRecord,
  studioDmarcRecord,
}: SmtpAuthPropagationMapPanelProps) {
  const { showToast } = useToast();

  // Query state
  const [domainInput, setDomainInput] = useState<string>(() =>
    isLikelyPublicDomain(studioDomain) ? studioDomain.trim().toLowerCase() : 'cloudflare.com'
  );
  const [selectorInput, setSelectorInput] = useState<string>(() =>
    isLikelyPublicDomain(studioDomain) ? studioSelector || 'default' : 'default'
  );
  const [recordFocus, setRecordFocus] = useState<PropagationRecordFocus>('all');
  const [compareAgainstStudio, setCompareAgainstStudio] = useState<boolean>(false);
  const [autoWatch, setAutoWatch] = useState<boolean>(false);
  const [providerFilter, setProviderFilter] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<'latency' | 'provider' | 'status'>('latency');

  // Data state
  const [standbyResolvers, setStandbyResolvers] = useState<PublicDnsResolverSpec[]>([]);
  const [report, setReport] = useState<DnsPropagationMapReport | null>(null);
  const [probing, setProbing] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [selectedResolverId, setSelectedResolverId] = useState<string | null>(null);
  const [hoveredResolverId, setHoveredResolverId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Map rendering state
  const mapContainerRef = useRef<HTMLDivElement>(null);
  const [mapSize, setMapSize] = useState<{ width: number; height: number }>({ width: 880, height: 380 });
  const [worldGeo, setWorldGeo] = useState<any | null>(null);
  const [mapOfflineFallback, setMapOfflineFallback] = useState<boolean>(false);

  // Load resolver topology for standby map view
  useEffect(() => {
    let active = true;
    fetch('/api/smtp/records/propagation-resolvers')
      .then((res) => res.json())
      .then((data) => {
        if (active && data?.ok && Array.isArray(data.resolvers)) {
          setStandbyResolvers(data.resolvers);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  // Load TopoJSON world countries once (cached across mounts)
  useEffect(() => {
    let active = true;
    const loadWorld = async () => {
      try {
        if (!cachedWorldTopology) {
          const res = await fetch(WORLD_ATLAS_URL);
          if (!res.ok) throw new Error('World atlas fetch failed');
          cachedWorldTopology = await res.json();
        }
        if (active && cachedWorldTopology) {
          const countries = feature(cachedWorldTopology, cachedWorldTopology.objects.countries);
          setWorldGeo(countries);
          setMapOfflineFallback(false);
        }
      } catch {
        if (active) setMapOfflineFallback(true);
      }
    };
    loadWorld();
    return () => {
      active = false;
    };
  }, []);

  // Responsive ResizeObserver for D3 SVG
  useEffect(() => {
    const el = mapContainerRef.current;
    if (!el) return;
    const updateSize = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 120) {
        const w = Math.round(rect.width);
        const h = Math.max(300, Math.min(430, Math.round(w * 0.44)));
        setMapSize({ width: w, height: h });
      }
    };
    updateSize();
    const ro = new ResizeObserver(updateSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const runProbe = useCallback(
    async (overrideDomain?: string, overrideSelector?: string, silent = false) => {
      const targetDomain = (overrideDomain ?? domainInput).trim().toLowerCase();
      const targetSelector = (overrideSelector ?? selectorInput).trim() || 'default';
      if (!targetDomain) {
        setErrorMsg('Enter a public domain name to probe global DNS propagation.');
        return;
      }

      setProbing(true);
      setErrorMsg(null);
      try {
        const res = await fetch('/api/smtp/records/propagation-map', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            domain: targetDomain,
            dkimSelector: targetSelector,
            compareAgainstStudio,
            expectedSpf: compareAgainstStudio ? studioSpfRecord : undefined,
            expectedDkim: compareAgainstStudio ? studioDkimRecord : undefined,
            expectedDmarc: compareAgainstStudio ? studioDmarcRecord : undefined,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data?.ok) {
          throw new Error(data?.error || 'Failed to probe global DNS resolvers.');
        }
        const nextReport: DnsPropagationMapReport = data.report;
        setReport(nextReport);
        setSelectedResolverId((prev) =>
          prev && nextReport.resolvers.some((r) => r.id === prev)
            ? prev
            : nextReport.stats.fastestResolver?.id || nextReport.resolvers[0]?.id || null
        );
        if (!silent) {
          showToast(
            `Probed ${nextReport.stats.totalResolvers} global resolvers for ${nextReport.domain} (${nextReport.stats.avgLatencyMs}ms avg)`,
            'success'
          );
        }
      } catch (err: any) {
        const msg = err?.message || 'Global DNS propagation probe failed.';
        setErrorMsg(msg);
        if (!silent) showToast(msg, 'error');
      } finally {
        setProbing(false);
      }
    },
    [
      domainInput,
      selectorInput,
      compareAgainstStudio,
      studioSpfRecord,
      studioDkimRecord,
      studioDmarcRecord,
      showToast,
    ]
  );

  // Auto-probe initial domain once on first mount for instant telemetry
  const initialProbeDoneRef = useRef(false);
  useEffect(() => {
    if (!initialProbeDoneRef.current) {
      initialProbeDoneRef.current = true;
      runProbe(undefined, undefined, true);
    }
  }, [runProbe]);

  // Optional 30s live auto-watch polling
  useEffect(() => {
    if (!autoWatch) return;
    const timer = window.setInterval(() => {
      runProbe(undefined, undefined, true);
    }, 30000);
    return () => window.clearInterval(timer);
  }, [autoWatch, runProbe]);

  // Derived focused metrics (react to All / SPF / DKIM / DMARC focus pill)
  const focusedMetrics = useMemo(() => {
    if (!report) return null;
    const items = report.resolvers;
    const focused = items.map((r) => ({
      resolver: r,
      status: getFocusedStatus(r, recordFocus),
      latencyMs: getFocusedLatency(r, recordFocus),
    }));
    const responding = focused.filter((f) => f.status !== 'error');
    const propagated = focused.filter((f) => f.status === 'propagated').length;
    const mismatch = focused.filter((f) => f.status === 'mismatch').length;
    const missing = focused.filter((f) => f.status === 'missing').length;
    const errored = focused.filter((f) => f.status === 'error').length;
    const sortedLat = responding.map((f) => f.latencyMs).sort((a, b) => a - b);
    const avgMs =
      sortedLat.length > 0 ? Math.round(sortedLat.reduce((a, b) => a + b, 0) / sortedLat.length) : 0;
    const p95Idx = Math.max(0, Math.min(sortedLat.length - 1, Math.ceil(sortedLat.length * 0.95) - 1));
    const p95Ms = sortedLat[p95Idx] ?? 0;
    const maxMs = sortedLat[sortedLat.length - 1] ?? 0;
    const fastestItem = [...responding].sort((a, b) => a.latencyMs - b.latencyMs)[0] || null;
    const propagationPct = Math.round((propagated / Math.max(1, items.length)) * 100);

    // Recompute per-provider summary for active focus
    const providerOrder = ['Cloudflare', 'Google', 'Quad9', 'OpenDNS', 'Verisign', 'AdGuard', 'CleanBrowsing', 'DNS.SB'];
    const providers: ProviderLatencySummary[] = providerOrder.map((prov) => {
      const pItems = focused.filter((f) => f.resolver.provider === prov);
      const ok = pItems.filter((f) => f.status !== 'error');
      const lats = ok.map((f) => f.latencyMs);
      return {
        provider: prov,
        major: MAJOR_PROVIDERS.includes(prov as any),
        resolverCount: pItems.length,
        respondingCount: ok.length,
        propagatedCount: pItems.filter((f) => f.status === 'propagated').length,
        avgLatencyMs: lats.length > 0 ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : null,
        minLatencyMs: lats.length > 0 ? Math.min(...lats) : null,
        maxLatencyMs: lats.length > 0 ? Math.max(...lats) : null,
      };
    });

    const maxProviderAvg = Math.max(
      1,
      ...providers.map((p) => p.avgLatencyMs ?? 0)
    );

    return {
      propagated,
      mismatch,
      missing,
      errored,
      respondingCount: responding.length,
      total: items.length,
      propagationPct,
      avgMs,
      p95Ms,
      maxMs,
      fastest: fastestItem
        ? {
            id: fastestItem.resolver.id,
            label: fastestItem.resolver.label,
            provider: fastestItem.resolver.provider,
            latencyMs: fastestItem.latencyMs,
          }
        : null,
      providers,
      maxProviderAvg,
    };
  }, [report, recordFocus]);

  // Filtered and sorted resolver list for table
  const visibleResolvers = useMemo(() => {
    if (!report) return [];
    let list = [...report.resolvers];
    if (providerFilter === 'REGIONAL') {
      list = list.filter((r) => !r.major);
    } else if (providerFilter !== 'ALL') {
      list = list.filter((r) => r.provider === providerFilter);
    }
    const statusWeight: Record<ResolverPropagationStatus, number> = {
      propagated: 0,
      mismatch: 1,
      missing: 2,
      error: 3,
    };
    list.sort((a, b) => {
      if (sortBy === 'latency') {
        const aErr = getFocusedStatus(a, recordFocus) === 'error' ? 1 : 0;
        const bErr = getFocusedStatus(b, recordFocus) === 'error' ? 1 : 0;
        if (aErr !== bErr) return aErr - bErr;
        return getFocusedLatency(a, recordFocus) - getFocusedLatency(b, recordFocus);
      }
      if (sortBy === 'status') {
        return (
          statusWeight[getFocusedStatus(a, recordFocus)] -
          statusWeight[getFocusedStatus(b, recordFocus)]
        );
      }
      return a.provider.localeCompare(b.provider) || a.label.localeCompare(b.label);
    });
    return list;
  }, [report, providerFilter, sortBy, recordFocus]);

  const selectedResolver = useMemo(() => {
    if (!report) return null;
    return report.resolvers.find((r) => r.id === selectedResolverId) || report.resolvers[0] || null;
  }, [report, selectedResolverId]);

  const hoveredResolver = useMemo(() => {
    if (!hoveredResolverId) return null;
    if (report) {
      return report.resolvers.find((r) => r.id === hoveredResolverId) || null;
    }
    return null;
  }, [report, hoveredResolverId]);

  // D3 projection & paths
  const mapGeometry = useMemo(() => {
    const { width, height } = mapSize;
    const projection = d3
      .geoNaturalEarth1()
      .scale(width / 5.45)
      .translate([width / 2, height / 1.88]);
    const pathGen = d3.geoPath(projection);
    const graticulePath = pathGen(d3.geoGraticule10()) || '';
    const countries: Array<{ id: string; d: string }> = worldGeo?.features
      ? worldGeo.features.map((f: any, idx: number) => ({
          id: String(f.id ?? idx),
          d: pathGen(f) || '',
        }))
      : [];

    // Compute projected nodes (live report or standby specs)
    const sourceNodes: Array<{
      id: string;
      provider: string;
      label: string;
      ip: string;
      city: string;
      country: string;
      lat: number;
      lon: number;
      major: boolean;
      status: ResolverPropagationStatus | 'standby';
      latencyMs: number | null;
      highlighted: boolean;
    }> = report
      ? report.resolvers.map((r) => ({
          id: r.id,
          provider: r.provider,
          label: r.label,
          ip: r.ip,
          city: r.city,
          country: r.country,
          lat: r.lat,
          lon: r.lon,
          major: r.major,
          status: getFocusedStatus(r, recordFocus),
          latencyMs: getFocusedLatency(r, recordFocus),
          highlighted:
            providerFilter === 'ALL' ||
            (providerFilter === 'REGIONAL' ? !r.major : r.provider === providerFilter),
        }))
      : standbyResolvers.map((s) => ({
          id: s.id,
          provider: s.provider,
          label: s.label,
          ip: s.ip,
          city: s.city,
          country: s.country,
          lat: s.lat,
          lon: s.lon,
          major: s.major,
          status: 'standby' as const,
          latencyMs: null,
          highlighted: true,
        }));

    // Apply slight deterministic pixel offset when two PoPs share nearly identical Bay Area coords
    // (San Francisco 1.1.1.1, Mountain View 8.8.8.8, Berkeley 9.9.9.9, San Jose 208.67.222.222)
    const clusterOffsets: Record<string, [number, number]> = {
      'cloudflare-primary': [-18, -14],
      'google-primary': [18, 12],
      'quad9-primary': [-16, 14],
      'opendns-primary': [20, -12],
      'google-secondary': [14, -8],
      'quad9-secondary': [-14, 12],
      'opendns-secondary': [-10, -12],
      'verisign-us-east': [14, 10],
    };

    const plottedNodes = sourceNodes
      .map((n) => {
        const pt = projection([n.lon, n.lat]);
        if (!pt) return null;
        const [dx, dy] = clusterOffsets[n.id] || [0, 0];
        return { ...n, x: pt[0] + dx, y: pt[1] + dy };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    // Subtle global propagation mesh arcs between primary transatlantic/transpacific hubs
    const arcPairs: Array<[string, string]> = [
      ['cloudflare-primary', 'cloudflare-secondary'],
      ['google-primary', 'google-secondary'],
      ['quad9-primary', 'quad9-secondary'],
      ['opendns-primary', 'verisign-us-east'],
      ['cloudflare-secondary', 'cleanbrowsing-sg'],
      ['google-secondary', 'dnssb-tokyo'],
      ['cleanbrowsing-sg', 'dnssb-tokyo'],
    ];

    const nodeById = new Map(plottedNodes.map((n) => [n.id, n]));
    const arcs = arcPairs
      .map(([aId, bId]) => {
        const a = nodeById.get(aId);
        const b = nodeById.get(bId);
        if (!a || !b) return null;
        const mx = (a.x + b.x) / 2;
        const my = (a.y + b.y) / 2 - Math.min(48, Math.hypot(b.x - a.x, b.y - a.y) * 0.16);
        return {
          id: `${aId}-${bId}`,
          d: `M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}`,
          active: a.highlighted && b.highlighted,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    return { width, height, graticulePath, countries, plottedNodes, arcs };
  }, [mapSize, worldGeo, report, standbyResolvers, recordFocus, providerFilter]);

  const copyValue = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedKey(key);
    showToast('Copied record to clipboard', 'success');
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const exportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dns-propagation-${report.domain}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported global DNS propagation JSON report', 'success');
  };

  const exportCsv = () => {
    if (!report) return;
    const headers = [
      'Provider',
      'Resolver',
      'IP',
      'City',
      'Country',
      'Region',
      'Status',
      'Transport',
      'Avg Latency (ms)',
      'SPF Latency (ms)',
      'SPF Found',
      'DKIM Latency (ms)',
      'DKIM Found',
      'DMARC Latency (ms)',
      'DMARC Found',
      'SPF Record',
      'DMARC Record',
    ];
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = report.resolvers.map((r) => [
      r.provider,
      r.label,
      r.ip,
      r.city,
      r.country,
      r.region,
      r.status,
      r.transport,
      r.avgLatencyMs,
      r.spf.latencyMs,
      r.spf.found,
      r.dkim.latencyMs,
      r.dkim.found,
      r.dmarc.latencyMs,
      r.dmarc.found,
      r.spf.record || '',
      r.dmarc.record || '',
    ]);
    const csv = [headers.map(esc).join(','), ...rows.map((row) => row.map(esc).join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dns-propagation-${report.domain}-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported global DNS propagation CSV report', 'success');
  };

  const maxResolverLatency = useMemo(() => {
    if (!report) return 100;
    return Math.max(
      1,
      ...report.resolvers.map((r) => getFocusedLatency(r, recordFocus))
    );
  }, [report, recordFocus]);

  return (
    <div data-testid="smtp-propagation-map-panel" className="space-y-5">
      {/* Control Bar */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Globe size={16} className="ui-accent-text" />
              <span>Global DNS Propagation Map &amp; Resolver Latency Benchmark</span>
            </h4>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live concurrent TXT lookups across Cloudflare, Google, Quad9, OpenDNS, and regional resolvers measuring real propagation consensus and lookup latency.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              data-testid="propagation-autowatch-toggle"
              onClick={() => setAutoWatch((v) => !v)}
              className={clsx(
                'px-2.5 py-1.5 ui-radius-sm text-xs font-medium border inline-flex items-center gap-1.5 transition-colors',
                autoWatch
                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/35'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              )}
            >
              <Radio size={13} className={autoWatch ? 'animate-pulse text-emerald-500' : ''} />
              <span>{autoWatch ? 'Live Watch (30s)' : 'Auto-Watch'}</span>
            </button>

            <button
              type="button"
              data-testid="propagation-export-csv"
              disabled={!report}
              onClick={exportCsv}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1.5"
            >
              <Download size={13} />
              <span>CSV</span>
            </button>

            <button
              type="button"
              data-testid="propagation-export-json"
              disabled={!report}
              onClick={exportJson}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 inline-flex items-center gap-1.5"
            >
              <Download size={13} />
              <span>JSON</span>
            </button>
          </div>
        </div>

        {/* Inputs Row */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-4 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Public Domain
            </label>
            <input
              type="text"
              data-testid="propagation-domain-input"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') runProbe();
              }}
              placeholder="e.g. cloudflare.com"
              className="w-full px-3 py-2 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500/40"
            />
          </div>

          <div className="md:col-span-2 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              DKIM Selector
            </label>
            <input
              type="text"
              data-testid="propagation-selector-input"
              value={selectorInput}
              onChange={(e) => setSelectorInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') runProbe();
              }}
              placeholder="default"
              className="w-full px-3 py-2 text-xs font-mono ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500/40"
            />
          </div>

          <div className="md:col-span-3 space-y-1">
            <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Record Focus
            </label>
            <div className="flex items-center gap-1 p-1 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60">
              {(['all', 'spf', 'dkim', 'dmarc'] as const).map((focus) => (
                <button
                  key={focus}
                  type="button"
                  data-testid={`propagation-focus-${focus}`}
                  onClick={() => setRecordFocus(focus)}
                  className={clsx(
                    'flex-1 px-2 py-1 ui-radius-sm text-[11px] font-semibold uppercase transition-colors',
                    recordFocus === focus
                      ? 'ui-accent-solid'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  )}
                >
                  {focus === 'all' ? 'All' : focus}
                </button>
              ))}
            </div>
          </div>

          <div className="md:col-span-3 flex items-center gap-2">
            <button
              type="button"
              data-testid="propagation-probe-button"
              disabled={probing}
              onClick={() => runProbe()}
              className="w-full px-4 py-2 ui-radius-sm text-xs font-semibold ui-accent-solid inline-flex items-center justify-center gap-2 disabled:opacity-60"
            >
              {probing ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
              <span>{probing ? 'Probing 12 Resolvers…' : 'Probe Global Resolvers'}</span>
            </button>
          </div>
        </div>

        {/* Quick Picks & Studio Draft Comparison */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1 border-t border-slate-200/70 dark:border-slate-800">
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">Quick probe:</span>
            {QUICK_DOMAINS.map((q) => (
              <button
                key={q.domain}
                type="button"
                onClick={() => {
                  setDomainInput(q.domain);
                  setSelectorInput(q.selector);
                  runProbe(q.domain, q.selector);
                }}
                className={clsx(
                  'px-2 py-0.5 ui-radius-sm text-[11px] font-mono border transition-colors',
                  domainInput === q.domain
                    ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                )}
              >
                {q.domain}
              </button>
            ))}
            {isLikelyPublicDomain(studioDomain) &&
              !QUICK_DOMAINS.some((q) => q.domain === studioDomain.trim().toLowerCase()) && (
                <button
                  type="button"
                  onClick={() => {
                    setDomainInput(studioDomain.trim().toLowerCase());
                    setSelectorInput(studioSelector || 'default');
                    runProbe(studioDomain.trim().toLowerCase(), studioSelector || 'default');
                  }}
                  className="px-2 py-0.5 ui-radius-sm text-[11px] font-mono border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                >
                  Studio: {studioDomain}
                </button>
              )}
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              data-testid="propagation-compare-studio-checkbox"
              checked={compareAgainstStudio}
              onChange={(e) => setCompareAgainstStudio(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-700"
            />
            <span>Compare live DNS against Studio draft</span>
          </label>
        </div>

        {errorMsg && (
          <div className="p-3 ui-radius-sm bg-rose-500/10 border border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
            <AlertTriangle size={14} className="shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </div>

      {/* Executive KPI Strip */}
      {report && focusedMetrics && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>Global Propagation</span>
              <ShieldCheck size={14} className="text-emerald-500" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {focusedMetrics.propagationPct}%
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              {focusedMetrics.propagated}/{focusedMetrics.total} resolvers aligned
              {focusedMetrics.mismatch > 0 ? ` · ${focusedMetrics.mismatch} drift` : ''}
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>Avg Lookup Latency</span>
              <Clock size={14} className="text-sky-500" />
            </div>
            <div className={clsx('text-2xl font-bold font-mono', latencyTierClass(focusedMetrics.avgMs))}>
              {focusedMetrics.avgMs}
              <span className="text-xs font-normal ml-0.5">ms</span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              {focusedMetrics.respondingCount}/{focusedMetrics.total} resolvers responded
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>Fastest Resolver</span>
              <Zap size={14} className="text-amber-500" />
            </div>
            <div className="text-2xl font-bold font-mono text-emerald-600 dark:text-emerald-400">
              {focusedMetrics.fastest ? `${focusedMetrics.fastest.latencyMs}ms` : '—'}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              {focusedMetrics.fastest
                ? `${focusedMetrics.fastest.provider} (${focusedMetrics.fastest.label})`
                : 'No responder'}
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>P95 / Max Latency</span>
              <Activity size={14} className="text-violet-500" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {focusedMetrics.p95Ms}
              <span className="text-xs font-normal text-slate-500 mx-1">/</span>
              {focusedMetrics.maxMs}
              <span className="text-xs font-normal ml-0.5">ms</span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              Full sweep in {report.totalDurationMs}ms
            </div>
          </div>

          <div className="ui-surface-card p-4 space-y-1 col-span-2 lg:col-span-1">
            <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
              <span>Record Consensus</span>
              <Layers size={14} className="text-indigo-500" />
            </div>
            <div className="flex items-center gap-2 pt-0.5 text-xs font-mono">
              <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200">
                SPF {report.consensus.spfAgreementPct}%
              </span>
              <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200">
                DMARC {report.consensus.dmarcAgreementPct}%
              </span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              DKIM ({report.dkimSelector}): {report.consensus.dkimAgreementPct}%
            </div>
          </div>
        </div>
      )}

      {/* Major DNS Provider Latency Benchmark Strip (Cloudflare, Google, Quad9, OpenDNS) */}
      {focusedMetrics && (
        <div className="ui-surface-card p-5 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h5 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                <Server size={13} className="ui-accent-text" />
                <span>Major Resolver Latency Comparison</span>
              </h5>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Click any provider card to highlight its global Points of Presence on the map and filter the matrix below.
              </p>
            </div>
            {providerFilter !== 'ALL' && (
              <button
                type="button"
                onClick={() => setProviderFilter('ALL')}
                className="text-[11px] font-medium text-indigo-600 dark:text-indigo-400 hover:underline self-start sm:self-auto"
              >
                Clear provider filter ({providerFilter})
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
            {focusedMetrics.providers
              .filter((p) => p.major)
              .map((prov) => {
                const accent = getProviderAccent(prov.provider);
                const selected = providerFilter === prov.provider;
                const barPct =
                  prov.avgLatencyMs !== null
                    ? Math.max(8, Math.round((prov.avgLatencyMs / focusedMetrics.maxProviderAvg) * 100))
                    : 0;
                return (
                  <button
                    key={prov.provider}
                    type="button"
                    data-testid={`provider-benchmark-${prov.provider.toLowerCase()}`}
                    onClick={() =>
                      setProviderFilter((prev) => (prev === prov.provider ? 'ALL' : prov.provider))
                    }
                    className={clsx(
                      'text-left p-3.5 ui-radius-sm border transition-all space-y-2.5',
                      selected
                        ? 'border-indigo-500 bg-indigo-500/5 ring-2 ring-indigo-500/20'
                        : 'border-slate-200/80 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-slate-50/50 dark:bg-slate-900/40'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={clsx(
                          'px-2 py-0.5 text-[11px] font-semibold ui-radius-sm border inline-flex items-center gap-1.5',
                          accent.badge
                        )}
                      >
                        <span
                          className="w-2 h-2 rounded-full"
                          style={{ backgroundColor: accent.dot }}
                        />
                        {prov.provider}
                      </span>
                      <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {prov.propagatedCount}/{prov.resolverCount} synced
                      </span>
                    </div>

                    <div className="flex items-baseline justify-between">
                      <div className="text-xl font-bold font-mono text-slate-900 dark:text-slate-100">
                        {prov.avgLatencyMs !== null ? `${prov.avgLatencyMs}ms` : 'Timeout'}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {prov.minLatencyMs !== null && prov.maxLatencyMs !== null
                          ? `${prov.minLatencyMs}–${prov.maxLatencyMs}ms`
                          : 'No reply'}
                      </div>
                    </div>

                    <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                      <div
                        className={clsx('h-full rounded-full transition-all duration-500', accent.bar)}
                        style={{ width: `${barPct}%` }}
                      />
                    </div>
                  </button>
                );
              })}
          </div>

          {/* Regional Resolvers Compact Bar */}
          <div className="flex items-center gap-2 flex-wrap pt-1 text-[11px]">
            <span className="text-slate-500 dark:text-slate-400 font-medium">Regional PoPs:</span>
            {focusedMetrics.providers
              .filter((p) => !p.major)
              .map((prov) => (
                <button
                  key={prov.provider}
                  type="button"
                  onClick={() =>
                    setProviderFilter((prev) => (prev === prov.provider ? 'ALL' : prov.provider))
                  }
                  className={clsx(
                    'px-2.5 py-1 ui-radius-sm border font-mono inline-flex items-center gap-1.5 transition-colors',
                    providerFilter === prov.provider
                      ? 'border-indigo-500 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  )}
                >
                  <span>{prov.provider}</span>
                  <span className="font-semibold">
                    {prov.avgLatencyMs !== null ? `${prov.avgLatencyMs}ms` : 'err'}
                  </span>
                </button>
              ))}
          </div>
        </div>
      )}

      {/* Interactive Global Propagation Map + Selected Resolver Deep Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* World Map */}
        <div className="xl:col-span-8 ui-surface-card p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <MapPin size={15} className="ui-accent-text" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Global Resolver Propagation Topology
                {report ? ` — ${report.domain}` : ''}
              </span>
              {report && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 uppercase">
                  Focus: {recordFocus}
                </span>
              )}
            </div>

            {/* Map Status Legend */}
            <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400 flex-wrap">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                Propagated
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
                Mismatch / Drift
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-slate-400" />
                Not Found
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500" />
                Error
              </span>
            </div>
          </div>

          <div
            ref={mapContainerRef}
            data-testid="propagation-world-map"
            className="relative w-full rounded-lg overflow-hidden border border-slate-200/80 dark:border-slate-800 bg-slate-950"
          >
            <svg
              viewBox={`0 0 ${mapGeometry.width} ${mapGeometry.height}`}
              className="w-full h-auto block select-none"
              role="img"
              aria-label="Global DNS Propagation and Resolver Latency World Map"
            >
              <defs>
                <radialGradient id="prop-ocean-bg" cx="50%" cy="45%" r="65%">
                  <stop offset="0%" stopColor="#0f172a" />
                  <stop offset="100%" stopColor="#020617" />
                </radialGradient>
                <filter id="prop-glow" x="-50%" y="-50%" width="200%" height="200%">
                  <feGaussianBlur stdDeviation="2.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {/* Ocean backdrop */}
              <rect
                x={0}
                y={0}
                width={mapGeometry.width}
                height={mapGeometry.height}
                fill="url(#prop-ocean-bg)"
              />

              {/* Graticule grid */}
              <path
                d={mapGeometry.graticulePath}
                fill="none"
                stroke="#1e293b"
                strokeWidth={0.65}
                strokeDasharray="2 3"
              />

              {/* World landmasses */}
              <g>
                {mapGeometry.countries.map((c) => (
                  <path
                    key={c.id}
                    d={c.d}
                    fill="#1e293b"
                    stroke="#334155"
                    strokeWidth={0.55}
                  />
                ))}
              </g>

              {/* Subtle global propagation mesh arcs */}
              <g>
                {mapGeometry.arcs.map((arc) => (
                  <path
                    key={arc.id}
                    d={arc.d}
                    fill="none"
                    stroke={arc.active ? '#38bdf8' : '#334155'}
                    strokeOpacity={arc.active ? 0.28 : 0.12}
                    strokeWidth={1.1}
                    strokeDasharray="4 4"
                  />
                ))}
              </g>

              {/* Plotted Resolver Nodes */}
              <g>
                {mapGeometry.plottedNodes.map((node) => {
                  const isSelected = selectedResolver?.id === node.id;
                  const isHovered = hoveredResolverId === node.id;
                  const fill = statusHexColor(node.status);
                  const opacity = node.highlighted ? 1 : 0.28;
                  const radius = node.major ? 6.5 : 5;
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      style={{ cursor: 'pointer', opacity }}
                      onClick={() => setSelectedResolverId(node.id)}
                      onMouseEnter={() => setHoveredResolverId(node.id)}
                      onMouseLeave={() => setHoveredResolverId((prev) => (prev === node.id ? null : prev))}
                    >
                      {/* Outer halo / pulse ring */}
                      {(isSelected || node.status === 'propagated') && (
                        <circle
                          r={isSelected ? 16 : 11}
                          fill={fill}
                          fillOpacity={isSelected ? 0.26 : 0.14}
                          stroke={fill}
                          strokeOpacity={isSelected ? 0.8 : 0.35}
                          strokeWidth={isSelected ? 1.5 : 0.8}
                        />
                      )}

                      {/* Core node dot */}
                      <circle
                        r={isSelected || isHovered ? radius + 1.5 : radius}
                        fill={fill}
                        stroke="#020617"
                        strokeWidth={1.6}
                        filter="url(#prop-glow)"
                      />

                      {/* Latency pill label */}
                      {node.latencyMs !== null && (
                        <g transform="translate(0, -15)">
                          <rect
                            x={-22}
                            y={-9}
                            width={44}
                            height={15}
                            rx={4}
                            fill="#0f172a"
                            fillOpacity={0.92}
                            stroke={isSelected ? '#38bdf8' : fill}
                            strokeOpacity={isSelected ? 0.95 : 0.55}
                            strokeWidth={0.9}
                          />
                          <text
                            textAnchor="middle"
                            y={1.5}
                            fill="#f8fafc"
                            fontSize={8.5}
                            fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                            fontWeight={600}
                          >
                            {node.status === 'error' ? 'ERR' : `${node.latencyMs}ms`}
                          </text>
                        </g>
                      )}

                      {/* Provider short label for major resolvers or selected */}
                      {(node.major || isSelected || isHovered) && (
                        <text
                          textAnchor="middle"
                          y={radius + 11}
                          fill="#cbd5e1"
                          fontSize={8.5}
                          fontWeight={isSelected ? 700 : 500}
                        >
                          {node.provider}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* Offline graticule badge */}
            {mapOfflineFallback && (
              <div className="absolute bottom-2 left-2 px-2 py-0.5 rounded bg-slate-900/80 text-[10px] text-slate-400 border border-slate-700/60">
                Coordinate graticule mode
              </div>
            )}

            {/* Hover Tooltip */}
            {hoveredResolver && (
              <div className="pointer-events-none absolute top-3 right-3 max-w-xs p-3 rounded-lg bg-slate-900/95 border border-slate-700 text-slate-100 shadow-xl space-y-1.5 text-[11px]">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-semibold">{hoveredResolver.label}</span>
                  <span className="font-mono text-sky-400">{hoveredResolver.ip}</span>
                </div>
                <div className="text-slate-400">
                  {hoveredResolver.city}, {hoveredResolver.country} · {hoveredResolver.transport.toUpperCase()}
                </div>
                <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[10px]">
                  <div className="px-1.5 py-1 rounded bg-slate-800">
                    <div className="text-slate-400">SPF</div>
                    <div className="font-semibold text-slate-100">
                      {hoveredResolver.spf.error ? 'ERR' : `${hoveredResolver.spf.latencyMs}ms`}
                    </div>
                  </div>
                  <div className="px-1.5 py-1 rounded bg-slate-800">
                    <div className="text-slate-400">DKIM</div>
                    <div className="font-semibold text-slate-100">
                      {hoveredResolver.dkim.error ? 'ERR' : `${hoveredResolver.dkim.latencyMs}ms`}
                    </div>
                  </div>
                  <div className="px-1.5 py-1 rounded bg-slate-800">
                    <div className="text-slate-400">DMARC</div>
                    <div className="font-semibold text-slate-100">
                      {hoveredResolver.dmarc.error ? 'ERR' : `${hoveredResolver.dmarc.latencyMs}ms`}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Probing overlay */}
            {probing && (
              <div className="absolute inset-0 bg-slate-950/55 backdrop-blur-[1px] flex items-center justify-center">
                <div className="px-4 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 inline-flex items-center gap-2 shadow-lg">
                  <Loader2 size={15} className="animate-spin text-sky-400" />
                  <span>Querying 12 global DNS resolvers (SPF, DKIM, DMARC)…</span>
                </div>
              </div>
            )}
          </div>

          {/* Consensus Baseline Records */}
          {report && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 pt-1">
              {(
                [
                  { key: 'spf', label: 'SPF Consensus', val: report.consensus.spf, pct: report.consensus.spfAgreementPct },
                  { key: 'dkim', label: `DKIM (${report.dkimSelector})`, val: report.consensus.dkim, pct: report.consensus.dkimAgreementPct },
                  { key: 'dmarc', label: 'DMARC Consensus', val: report.consensus.dmarc, pct: report.consensus.dmarcAgreementPct },
                ] as const
              ).map((c) => (
                <div
                  key={c.key}
                  className="p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                      {c.label}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="text-[10px] font-mono text-slate-500">{c.pct}% agree</span>
                      {c.val && (
                        <button
                          type="button"
                          onClick={() => copyValue(`cons-${c.key}`, c.val!)}
                          className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          title="Copy consensus TXT record"
                        >
                          {copiedKey === `cons-${c.key}` ? <Check size={11} className="text-emerald-500" /> : <Copy size={11} />}
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="text-[10px] font-mono text-slate-600 dark:text-slate-400 truncate" title={c.val || 'None published'}>
                    {c.val || 'No TXT record published across resolvers'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Selected Resolver Deep Inspector */}
        <div className="xl:col-span-4 ui-surface-card p-4 space-y-4 flex flex-col">
          <div className="flex items-center justify-between border-b border-slate-200/80 dark:border-slate-800 pb-2.5">
            <div>
              <h5 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Resolver Deep Inspector
              </h5>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Click any map node or table row
              </p>
            </div>
            {selectedResolver && (
              <span
                className={clsx(
                  'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                  statusBadgeClass(getFocusedStatus(selectedResolver, recordFocus))
                )}
              >
                {getFocusedStatus(selectedResolver, recordFocus)}
              </span>
            )}
          </div>

          {!selectedResolver ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-10 text-xs text-slate-500 dark:text-slate-400 space-y-2">
              <Globe size={28} className="opacity-30" />
              <p>Run a global probe to inspect per-resolver SPF, DKIM, and DMARC responses.</p>
            </div>
          ) : (
            <div className="space-y-3.5 text-xs flex-1">
              {/* Resolver Identity */}
              <div className="p-3 ui-radius-sm bg-slate-50 dark:bg-slate-900/60 border border-slate-200/80 dark:border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {selectedResolver.label}
                  </span>
                  <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                    {selectedResolver.ip}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
                  <span>
                    {selectedResolver.city}, {selectedResolver.country}
                  </span>
                  <span className="font-mono uppercase">{selectedResolver.transport}</span>
                </div>
                <div className="grid grid-cols-3 gap-2 pt-1.5 text-center font-mono">
                  <div className="p-1.5 rounded bg-white dark:bg-slate-950 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] text-slate-500">Min</div>
                    <div className="font-semibold text-emerald-600 dark:text-emerald-400">
                      {selectedResolver.minLatencyMs}ms
                    </div>
                  </div>
                  <div className="p-1.5 rounded bg-white dark:bg-slate-950 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] text-slate-500">Avg</div>
                    <div className={clsx('font-semibold', latencyTierClass(selectedResolver.avgLatencyMs))}>
                      {selectedResolver.avgLatencyMs}ms
                    </div>
                  </div>
                  <div className="p-1.5 rounded bg-white dark:bg-slate-950 border border-slate-200/70 dark:border-slate-800">
                    <div className="text-[10px] text-slate-500">Max</div>
                    <div className="font-semibold text-slate-800 dark:text-slate-200">
                      {selectedResolver.maxLatencyMs}ms
                    </div>
                  </div>
                </div>
              </div>

              {/* Per-Protocol Probes */}
              <div className="space-y-2">
                {(
                  [
                    { label: 'SPF', probe: selectedResolver.spf },
                    { label: 'DKIM', probe: selectedResolver.dkim },
                    { label: 'DMARC', probe: selectedResolver.dmarc },
                  ] as const
                ).map(({ label, probe }) => (
                  <div
                    key={label}
                    className="p-2.5 ui-radius-sm border border-slate-200/80 dark:border-slate-800 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {probe.error ? (
                          <XCircle size={13} className="text-rose-500" />
                        ) : probe.found ? (
                          probe.matchesConsensus && probe.matchesExpected !== false ? (
                            <CheckCircle2 size={13} className="text-emerald-500" />
                          ) : (
                            <AlertTriangle size={13} className="text-amber-500" />
                          )
                        ) : (
                          <XCircle size={13} className="text-slate-400" />
                        )}
                        <span className="font-semibold text-slate-800 dark:text-slate-200">
                          {label}
                        </span>
                        <span className="text-[10px] font-mono text-slate-500 truncate max-w-[140px]">
                          {probe.host}
                        </span>
                      </div>
                      <span className={clsx('text-[11px] font-mono font-semibold', latencyTierClass(probe.latencyMs))}>
                        {probe.latencyMs}ms
                      </span>
                    </div>

                    <div className="p-2 rounded bg-slate-950 text-slate-200 font-mono text-[10px] break-all max-h-20 overflow-y-auto">
                      {probe.error
                        ? `ERROR: ${probe.error}`
                        : probe.record || 'NXDOMAIN / No matching TXT record'}
                    </div>

                    <div className="flex items-center gap-2 flex-wrap text-[10px]">
                      <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-mono">
                        {probe.transport.toUpperCase()}
                      </span>
                      <span
                        className={clsx(
                          'px-1.5 py-0.5 rounded font-medium',
                          probe.matchesConsensus
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        )}
                      >
                        {probe.matchesConsensus ? 'Matches consensus' : 'Consensus drift'}
                      </span>
                      {probe.matchesExpected !== null && (
                        <span
                          className={clsx(
                            'px-1.5 py-0.5 rounded font-medium',
                            probe.matchesExpected
                              ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300'
                              : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                          )}
                        >
                          {probe.matchesExpected ? 'Matches Studio' : 'Differs from Studio'}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Discrepancies */}
              {selectedResolver.discrepancies.length > 0 && (
                <div className="p-2.5 ui-radius-sm bg-amber-500/10 border border-amber-500/30 space-y-1">
                  <div className="text-[11px] font-semibold text-amber-700 dark:text-amber-300">
                    Propagation Discrepancies
                  </div>
                  <ul className="list-disc list-inside text-[11px] text-amber-700/90 dark:text-amber-200/90 space-y-0.5">
                    {selectedResolver.discrepancies.map((d, i) => (
                      <li key={i}>{d}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Full 12-Resolver Latency & Propagation Matrix Table */}
      {report && (
        <div className="ui-surface-card p-5 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Filter size={14} className="ui-accent-text" />
              <h5 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Global Resolver Matrix ({visibleResolvers.length} / {report.resolvers.length})
              </h5>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Probed {new Date(report.probedAt).toLocaleTimeString()}
              </span>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <div className="flex items-center gap-1 text-[11px]">
                {(['ALL', 'Cloudflare', 'Google', 'Quad9', 'OpenDNS', 'REGIONAL'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setProviderFilter(f)}
                    className={clsx(
                      'px-2 py-1 ui-radius-sm border font-medium transition-colors',
                      providerFilter === f
                        ? 'ui-accent-solid border-transparent'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                    )}
                  >
                    {f === 'ALL' ? 'All' : f === 'REGIONAL' ? 'Regional' : f}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() =>
                  setSortBy((s) => (s === 'latency' ? 'provider' : s === 'provider' ? 'status' : 'latency'))
                }
                className="px-2.5 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
              >
                <ArrowUpDown size={12} />
                <span>Sort: {sortBy}</span>
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-3 font-medium">Resolver &amp; Provider</th>
                  <th className="py-2 px-3 font-medium">Location &amp; IP</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Lookup Latency</th>
                  <th className="py-2 px-3 font-medium">SPF</th>
                  <th className="py-2 px-3 font-medium">DKIM</th>
                  <th className="py-2 px-3 font-medium">DMARC</th>
                  <th className="py-2 pl-3 font-medium">Transport</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/80">
                {visibleResolvers.map((r) => {
                  const accent = getProviderAccent(r.provider);
                  const fStatus = getFocusedStatus(r, recordFocus);
                  const fLatency = getFocusedLatency(r, recordFocus);
                  const barWidth = Math.max(6, Math.round((fLatency / maxResolverLatency) * 100));
                  const isSelected = selectedResolver?.id === r.id;

                  const renderMiniProbe = (p: SingleRecordProbeResult) => (
                    <div className="inline-flex items-center gap-1 font-mono text-[11px]">
                      {p.error ? (
                        <XCircle size={12} className="text-rose-500 shrink-0" />
                      ) : p.found ? (
                        p.matchesConsensus && p.matchesExpected !== false ? (
                          <CheckCircle2 size={12} className="text-emerald-500 shrink-0" />
                        ) : (
                          <AlertTriangle size={12} className="text-amber-500 shrink-0" />
                        )
                      ) : (
                        <span className="w-2 h-2 rounded-full bg-slate-400 shrink-0" />
                      )}
                      <span className={p.error ? 'text-rose-500' : 'text-slate-700 dark:text-slate-300'}>
                        {p.error ? 'err' : `${p.latencyMs}ms`}
                      </span>
                    </div>
                  );

                  return (
                    <tr
                      key={r.id}
                      onClick={() => setSelectedResolverId(r.id)}
                      className={clsx(
                        'cursor-pointer transition-colors',
                        isSelected
                          ? 'bg-indigo-500/8 dark:bg-indigo-500/12'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-900/50'
                      )}
                    >
                      <td className="py-2.5 pr-3">
                        <div className="flex items-center gap-2">
                          <span
                            className={clsx(
                              'px-1.5 py-0.5 text-[10px] font-semibold ui-radius-sm border',
                              accent.badge
                            )}
                          >
                            {r.provider}
                          </span>
                          <span className="font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                            {r.label}
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="text-slate-700 dark:text-slate-300">
                          {r.city}, {r.country}
                        </div>
                        <div className="text-[10px] font-mono text-slate-500">{r.ip}</div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={clsx(
                            'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                            statusBadgeClass(fStatus)
                          )}
                        >
                          {fStatus}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 min-w-[140px]">
                        <div className="flex items-center gap-2">
                          <span className={clsx('font-mono font-semibold w-12', latencyTierClass(fLatency))}>
                            {fStatus === 'error' ? 'ERR' : `${fLatency}ms`}
                          </span>
                          <div className="flex-1 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                            <div
                              className={clsx('h-full rounded-full', accent.bar)}
                              style={{ width: `${fStatus === 'error' ? 100 : barWidth}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">{renderMiniProbe(r.spf)}</td>
                      <td className="py-2.5 px-3 whitespace-nowrap">{renderMiniProbe(r.dkim)}</td>
                      <td className="py-2.5 px-3 whitespace-nowrap">{renderMiniProbe(r.dmarc)}</td>
                      <td className="py-2.5 pl-3 whitespace-nowrap">
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-mono uppercase text-slate-600 dark:text-slate-400">
                          {r.transport}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
