import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import {
  AlertTriangle,
  Bot,
  Bug,
  Clock,
  Code2,
  Crosshair,
  Filter,
  Flame,
  Globe,
  KeyRound,
  Layers,
  Loader2,
  MailWarning,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  ScanLine,
  ShieldAlert,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { clsx } from 'clsx';
import { fetchApiJson } from '../utils/api';
import type {
  GlobalThreatHeatmapPayload,
  ThreatCategoryId,
  ThreatCountryMetric,
  ThreatHotspotPoint,
  ThreatSeverity,
} from '../utils/globalThreatHeatmapService.server';

interface ThreatHeatmapWidgetProps {
  onInvestigateIp?: (ip: string) => void;
}

interface ThreatCategoryMeta {
  id: ThreatCategoryId;
  label: string;
  color: string;
  activeClass: string;
  badgeClass: string;
  icon: React.ComponentType<{ size?: number; className?: string }>;
}

const THREAT_CATEGORY_LIST: ThreatCategoryMeta[] = [
  {
    id: 'malware',
    label: 'Malware',
    color: '#ef4444',
    activeClass: 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/35',
    badgeClass: 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/30',
    icon: Bug,
  },
  {
    id: 'phishing',
    label: 'Phishing',
    color: '#a855f7',
    activeClass: 'bg-purple-500/12 text-purple-700 dark:text-purple-300 border-purple-500/35',
    badgeClass: 'bg-purple-500/12 text-purple-700 dark:text-purple-300 border-purple-500/30',
    icon: MailWarning,
  },
  {
    id: 'botnet',
    label: 'Botnet',
    color: '#f97316',
    activeClass: 'bg-orange-500/12 text-orange-700 dark:text-orange-300 border-orange-500/35',
    badgeClass: 'bg-orange-500/12 text-orange-700 dark:text-orange-300 border-orange-500/30',
    icon: Bot,
  },
  {
    id: 'brute_force',
    label: 'Brute-Force',
    color: '#f59e0b',
    activeClass: 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-500/35',
    badgeClass: 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-500/30',
    icon: KeyRound,
  },
  {
    id: 'web_exploit',
    label: 'Web Exploit',
    color: '#ec4899',
    activeClass: 'bg-pink-500/12 text-pink-700 dark:text-pink-300 border-pink-500/35',
    badgeClass: 'bg-pink-500/12 text-pink-700 dark:text-pink-300 border-pink-500/30',
    icon: Code2,
  },
  {
    id: 'scanner',
    label: 'Scanners',
    color: '#0ea5e9',
    activeClass: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/35',
    badgeClass: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/30',
    icon: ScanLine,
  },
];

const ALL_CATEGORY_IDS: ThreatCategoryId[] = THREAT_CATEGORY_LIST.map((c) => c.id);

const THREAT_CATEGORY_META: Record<ThreatCategoryId, ThreatCategoryMeta> = THREAT_CATEGORY_LIST.reduce(
  (acc, item) => {
    acc[item.id] = item;
    return acc;
  },
  {} as Record<ThreatCategoryId, ThreatCategoryMeta>
);

// Map world-atlas TopoJSON country names to ISO-3166 alpha-2 codes where DisplayNames differs
const TOPO_NAME_ALIASES: Record<string, string> = {
  'united states of america': 'US',
  'united states': 'US',
  russia: 'RU',
  'russian federation': 'RU',
  'south korea': 'KR',
  'korea, republic of': 'KR',
  'north korea': 'KP',
  'united kingdom': 'GB',
  czechia: 'CZ',
  'czech republic': 'CZ',
  vietnam: 'VN',
  'viet nam': 'VN',
  iran: 'IR',
  syria: 'SY',
  taiwan: 'TW',
  turkey: 'TR',
  türkiye: 'TR',
  'bosnia and herz.': 'BA',
  'dominican rep.': 'DO',
  'central african rep.': 'CF',
  'dem. rep. congo': 'CD',
  congo: 'CG',
  's. sudan': 'SS',
  'eq. guinea': 'GQ',
  "côte d'ivoire": 'CI',
  'ivory coast': 'CI',
  eswatini: 'SZ',
  swaziland: 'SZ',
  macedonia: 'MK',
  'north macedonia': 'MK',
  moldova: 'MD',
  venezuela: 'VE',
  bolivia: 'BO',
  tanzania: 'TZ',
  laos: 'LA',
  brunei: 'BN',
  myanmar: 'MM',
  palestine: 'PS',
  'falkland is.': 'FK',
  'solomon is.': 'SB',
  'w. sahara': 'EH',
};

let cachedWorldTopology: any = null;

function severityBadgeClass(sev: ThreatSeverity): string {
  switch (sev) {
    case 'Critical':
      return 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/30';
    case 'High':
      return 'bg-orange-500/12 text-orange-700 dark:text-orange-300 border-orange-500/30';
    case 'Medium':
      return 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-500/30';
    default:
      return 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/30';
  }
}

function heatIntensityToColor(intensity: number): string {
  if (intensity <= 0) return '#182234';
  if (intensity < 25) return '#5c2d16';
  if (intensity < 45) return '#9a3412';
  if (intensity < 65) return '#d97706';
  if (intensity < 82) return '#ea580c';
  return '#dc2626';
}

function hotspotColor(intensity: number, severity: ThreatSeverity): string {
  if (severity === 'Critical' || intensity >= 78) return '#ef4444';
  if (severity === 'High' || intensity >= 52) return '#f97316';
  return '#f59e0b';
}

const FALLBACK_CATEGORY_DESCRIPTIONS: Record<ThreatCategoryId, string> = {
  malware:
    'Compromised hosts and malware distribution infrastructure flagged for active payload delivery and command callbacks.',
  phishing:
    'Active phishing infrastructure and mail abuse relays hosting credential-harvesting links or spoofed campaigns.',
  botnet:
    'Automated botnet command-and-control or infected swarm nodes coordinating volumetric probes and lateral infections.',
  brute_force:
    'Automated SSH credential-stuffing and brute-force sources executing repeated remote authentication attempts.',
  web_exploit:
    'Web application exploit origins probing HTTP/HTTPS services for injection, path traversal, and RCE vulnerabilities.',
  scanner:
    'High-frequency network reconnaissance scanners sweeping public IP space for exposed services and open ports.',
};

function severityTextClass(sev: ThreatSeverity): string {
  switch (sev) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-orange-400';
    case 'Medium':
      return 'text-amber-300';
    default:
      return 'text-sky-300';
  }
}

function formatIncidentTimestamp(iso: string | undefined, fallbackIso?: string): {
  formatted: string;
  relative: string;
} {
  const candidate = iso || fallbackIso;
  if (!candidate) {
    return { formatted: 'Live feed', relative: 'active' };
  }
  const ms = Date.parse(candidate);
  if (!Number.isFinite(ms)) {
    return { formatted: candidate, relative: 'recent' };
  }
  const date = new Date(ms);
  const formatted = date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });

  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  let relative = 'just now';
  if (diffSec >= 86400) {
    relative = `${Math.floor(diffSec / 86400)}d ago`;
  } else if (diffSec >= 3600) {
    relative = `${Math.floor(diffSec / 3600)}h ago`;
  } else if (diffSec >= 60) {
    relative = `${Math.floor(diffSec / 60)}m ago`;
  } else if (diffSec >= 10) {
    relative = `${diffSec}s ago`;
  }

  return { formatted, relative };
}

function extractCategoryBreakdown(
  counts?: Record<ThreatCategoryId, number>
): Array<{ id: ThreatCategoryId; label: string; count: number; color: string }> {
  if (!counts) return [];
  return (Object.entries(counts) as Array<[ThreatCategoryId, number]>)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([id, count]) => ({
      id,
      label: THREAT_CATEGORY_META[id]?.label || id,
      count,
      color: THREAT_CATEGORY_META[id]?.color || '#f97316',
    }));
}

interface HoverTooltipData {
  x: number;
  y: number;
  kind: 'hotspot' | 'country';
  title: string;
  code: string;
  attackCount: number;
  heatIntensity: number;
  category: ThreatCategoryId;
  topVector: string;
  severity: ThreatSeverity;
  threatDescription: string;
  latestObservedAt: string;
  targetPort?: number;
  sources: string[];
  sampleIps: string[];
  categoryBreakdown: Array<{ id: ThreatCategoryId; label: string; count: number; color: string }>;
}

function isValidHeatmapPayload(payload: unknown): payload is GlobalThreatHeatmapPayload {
  if (!payload || typeof payload !== 'object') return false;
  const p = payload as Partial<GlobalThreatHeatmapPayload>;
  return (
    Array.isArray(p.sources) &&
    Array.isArray(p.countries) &&
    Array.isArray(p.hotspots) &&
    Array.isArray(p.recentOrigins)
  );
}

export default function ThreatHeatmapWidget({ onInvestigateIp }: ThreatHeatmapWidgetProps) {
  const [data, setData] = useState<GlobalThreatHeatmapPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedCategories, setSelectedCategories] = useState<ThreatCategoryId[]>(ALL_CATEGORY_IDS);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [showThermalOverlay, setShowThermalOverlay] = useState<boolean>(true);
  const [showOriginPins, setShowOriginPins] = useState<boolean>(true);
  const [selectedCountryCode, setSelectedCountryCode] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<HoverTooltipData | null>(null);
  const [topology, setTopology] = useState<any>(cachedWorldTopology);
  const [isMaximized, setIsMaximized] = useState<boolean>(false);

  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const hasLoadedRef = useRef<boolean>(false);
  const requestSeqRef = useRef<number>(0);

  const handleToggleMaximize = useCallback((nextValue?: boolean) => {
    setTooltip(null);
    setIsMaximized((prev) => (typeof nextValue === 'boolean' ? nextValue : !prev));
  }, []);

  // Lock background scroll and allow Escape to exit full-page modal
  useEffect(() => {
    if (!isMaximized) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleToggleMaximize(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isMaximized, handleToggleMaximize]);

  const categoriesKey = selectedCategories.join(',');
  const allCategoriesSelected = selectedCategories.length === ALL_CATEGORY_IDS.length;

  const handleToggleCategory = (catId: ThreatCategoryId) => {
    setSelectedCountryCode(null);
    setSelectedCategories((prev) => {
      if (prev.includes(catId)) {
        return prev.filter((id) => id !== catId);
      }
      const nextSet = new Set([...prev, catId]);
      return ALL_CATEGORY_IDS.filter((id) => nextSet.has(id));
    });
  };

  const handleSelectAllCategories = () => {
    setSelectedCountryCode(null);
    setSelectedCategories(ALL_CATEGORY_IDS);
  };

  const loadHeatmapData = useCallback(
    async (opts?: { forceRefresh?: boolean; activeCategories?: ThreatCategoryId[]; silent?: boolean }) => {
      const targetCategories = opts?.activeCategories ?? selectedCategories;
      const seq = ++requestSeqRef.current;

      if (opts?.silent) {
        setRefreshing(true);
      } else if (!hasLoadedRef.current) {
        setLoading(true);
      } else {
        setRefreshing(true);
      }
      setError(null);

      try {
        const params = new URLSearchParams();
        if (targetCategories.length === 0) {
          params.set('categories', 'none');
        } else if (targetCategories.length < ALL_CATEGORY_IDS.length) {
          params.set('categories', targetCategories.join(','));
        }
        if (opts?.forceRefresh) params.set('refresh', 'true');
        const qs = params.toString();
        const result = await fetchApiJson<GlobalThreatHeatmapPayload>(
          `/api/threat-heatmap${qs ? `?${qs}` : ''}`
        );
        if (seq !== requestSeqRef.current) return;

        if (!result.ok || !isValidHeatmapPayload(result.data)) {
          if (!result.aborted) {
            setError(
              result.isNonJson
                ? 'Threat heatmap feed service is reconnecting — please retry in a moment.'
                : result.error || 'Unable to load real-time threat heatmap feeds.'
            );
          }
          return;
        }

        hasLoadedRef.current = true;
        setData(result.data);
      } catch (err: any) {
        if (seq !== requestSeqRef.current) return;
        setError(err?.message || 'Unable to load real-time threat heatmap feeds.');
      } finally {
        if (seq === requestSeqRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [selectedCategories]
  );

  // Fetch live world-atlas TopoJSON once
  useEffect(() => {
    if (cachedWorldTopology) return;
    let active = true;
    fetch('https://unpkg.com/world-atlas@2.0.2/countries-110m.json')
      .then((res) => (res.ok ? res.json() : null))
      .then((topo) => {
        if (topo && active) {
          cachedWorldTopology = topo;
          setTopology(topo);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  // Fetch live threat heatmap whenever active category selection changes
  useEffect(() => {
    void loadHeatmapData({ activeCategories: selectedCategories });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [categoriesKey]);

  // Auto-refresh live threat feed every 60s when active
  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadHeatmapData({ forceRefresh: true, activeCategories: selectedCategories, silent: true });
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, categoriesKey, loadHeatmapData, selectedCategories]);

  // Quick lookup tables for country choropleth matching
  const { countryByCode, countryByLowerName } = useMemo(() => {
    const byCode = new Map<string, ThreatCountryMetric>();
    const byName = new Map<string, ThreatCountryMetric>();
    if (Array.isArray(data?.countries)) {
      for (const c of data.countries) {
        byCode.set(c.countryCode.toUpperCase(), c);
        byName.set(c.countryName.toLowerCase(), c);
      }
    }
    return { countryByCode: byCode, countryByLowerName: byName };
  }, [data]);

  const selectedCountry = useMemo(
    () => (selectedCountryCode ? countryByCode.get(selectedCountryCode) || null : null),
    [selectedCountryCode, countryByCode]
  );

  const visibleOrigins = useMemo(() => {
    if (!Array.isArray(data?.recentOrigins)) return [];
    if (!selectedCountryCode) return data.recentOrigins.slice(0, 8);
    const matching = data.recentOrigins.filter((o) => o.countryCode === selectedCountryCode);
    if (matching.length > 0) return matching.slice(0, 8);
    // Fall back to country's sampleIps if recentOrigins slice didn't include it
    if (selectedCountry) {
      const fallbackPort =
        selectedCountry.topCategory === 'brute_force'
          ? 22
          : selectedCountry.topCategory === 'phishing'
          ? 25
          : 443;
      return selectedCountry.sampleIps.map((ip) => ({
        ip,
        countryCode: selectedCountry.countryCode,
        countryName: selectedCountry.countryName,
        city: selectedCountry.countryName,
        lat: selectedCountry.lat,
        lon: selectedCountry.lon,
        category: selectedCountry.topCategory,
        vectorLabel: selectedCountry.topVector,
        severity: selectedCountry.severity,
        targetPort: fallbackPort,
        sourceName: selectedCountry.sources[0] || 'Live Threat Feed',
        observedAt: data.fetchedAt,
      }));
    }
    return [];
  }, [data, selectedCountryCode, selectedCountry]);

  const handleZoomAction = (action: 'in' | 'out' | 'reset') => {
    const svgEl = svgRef.current;
    const zoom = zoomBehaviorRef.current;
    if (!svgEl || !zoom) return;
    const sel = d3.select(svgEl);
    if (action === 'in') {
      sel.transition().duration(180).call(zoom.scaleBy, 1.45);
    } else if (action === 'out') {
      sel.transition().duration(180).call(zoom.scaleBy, 1 / 1.45);
    } else {
      sel.transition().duration(240).call(zoom.transform, d3.zoomIdentity);
    }
  };

  // Render D3-Geo World Map + Choropleth + Thermal Heatmap Overlay
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 960;
    const height = 450;
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const defs = svg.append('defs');

    // Deep slate ocean gradient
    const oceanGrad = defs
      .append('radialGradient')
      .attr('id', 'gth-ocean-grad')
      .attr('cx', '50%')
      .attr('cy', '46%')
      .attr('r', '68%');
    oceanGrad.append('stop').attr('offset', '0%').attr('stop-color', '#0f172a');
    oceanGrad.append('stop').attr('offset', '100%').attr('stop-color', '#090d16');

    // Gaussian blur filter for smooth thermal heatmap diffusion
    const blurFilter = defs
      .append('filter')
      .attr('id', 'gth-thermal-blur')
      .attr('x', '-40%')
      .attr('y', '-40%')
      .attr('width', '180%')
      .attr('height', '180%');
    blurFilter.append('feGaussianBlur').attr('stdDeviation', '9.5');

    // Thermal radial gradients (Critical, High, Medium)
    const addHeatGradient = (id: string, inner: string, mid: string, outer: string) => {
      const grad = defs.append('radialGradient').attr('id', id);
      grad.append('stop').attr('offset', '0%').attr('stop-color', inner).attr('stop-opacity', 0.92);
      grad.append('stop').attr('offset', '45%').attr('stop-color', mid).attr('stop-opacity', 0.55);
      grad.append('stop').attr('offset', '100%').attr('stop-color', outer).attr('stop-opacity', 0);
    };
    addHeatGradient('gth-heat-critical', '#fef08a', '#ef4444', '#991b1b');
    addHeatGradient('gth-heat-high', '#fde68a', '#f97316', '#9a3412');
    addHeatGradient('gth-heat-medium', '#fef3c7', '#f59e0b', '#78350f');

    const projection = d3
      .geoNaturalEarth1()
      .scale(178)
      .translate([width / 2, height / 1.92]);
    const pathGen = d3.geoPath().projection(projection);

    const mapRoot = svg.append('g').attr('class', 'gth-map-root');

    // Ocean sphere background
    mapRoot
      .append('path')
      .datum({ type: 'Sphere' } as d3.GeoPermissibleObjects)
      .attr('d', pathGen as any)
      .attr('fill', 'url(#gth-ocean-grad)')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 1.1);

    // Subtle latitude/longitude graticule
    mapRoot
      .append('path')
      .datum(d3.geoGraticule10())
      .attr('d', pathGen as any)
      .attr('fill', 'none')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 0.55)
      .attr('stroke-dasharray', '2,3')
      .attr('opacity', 0.75);

    const lookupCountryMetric = (featureName: string): ThreatCountryMetric | null => {
      const lower = featureName.trim().toLowerCase();
      const aliasCode = TOPO_NAME_ALIASES[lower];
      if (aliasCode && countryByCode.has(aliasCode)) {
        return countryByCode.get(aliasCode)!;
      }
      if (countryByLowerName.has(lower)) {
        return countryByLowerName.get(lower)!;
      }
      return null;
    };

    const updateHoverPos = (event: MouseEvent, payload: Omit<HoverTooltipData, 'x' | 'y'>) => {
      const rect = mapContainerRef.current?.getBoundingClientRect();
      if (!rect) return;
      setTooltip({
        ...payload,
        x: event.clientX - rect.left,
        y: event.clientY - rect.top,
      });
    };

    // Layer 1: World Country Choropleth Heatmap
    if (topology?.objects?.countries) {
      const countriesGeo = feature(topology, topology.objects.countries) as any;
      mapRoot
        .append('g')
        .attr('class', 'gth-countries')
        .selectAll<SVGPathElement, any>('path')
        .data(countriesGeo.features)
        .enter()
        .append('path')
        .attr('data-testid', 'heatmap-country-path')
        .attr('d', pathGen as any)
        .attr('fill', (d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (!metric) return '#182234';
          return heatIntensityToColor(metric.heatIntensity);
        })
        .attr('stroke', (d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (metric && metric.countryCode === selectedCountryCode) return '#38bdf8';
          return metric ? '#fb923c66' : '#334155';
        })
        .attr('stroke-width', (d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          return metric && metric.countryCode === selectedCountryCode ? 1.6 : 0.55;
        })
        .style('cursor', (d: any) => (lookupCountryMetric(String(d?.properties?.name || '')) ? 'pointer' : 'default'))
        .on('mouseenter', function (event: MouseEvent, d: any) {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (!metric) return;
          d3.select(this).attr('stroke', '#38bdf8').attr('stroke-width', 1.5);
          updateHoverPos(event, {
            kind: 'country',
            title: metric.countryName,
            code: metric.countryCode,
            attackCount: metric.attackCount,
            heatIntensity: metric.heatIntensity,
            category: metric.topCategory,
            topVector: metric.topVector,
            severity: metric.severity,
            threatDescription:
              metric.threatDescription || FALLBACK_CATEGORY_DESCRIPTIONS[metric.topCategory],
            latestObservedAt: metric.latestObservedAt || data?.fetchedAt || '',
            sources: metric.sources || [],
            sampleIps: metric.sampleIps,
            categoryBreakdown: extractCategoryBreakdown(metric.categoryCounts),
          });
        })
        .on('mousemove', (event: MouseEvent, d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (!metric) return;
          updateHoverPos(event, {
            kind: 'country',
            title: metric.countryName,
            code: metric.countryCode,
            attackCount: metric.attackCount,
            heatIntensity: metric.heatIntensity,
            category: metric.topCategory,
            topVector: metric.topVector,
            severity: metric.severity,
            threatDescription:
              metric.threatDescription || FALLBACK_CATEGORY_DESCRIPTIONS[metric.topCategory],
            latestObservedAt: metric.latestObservedAt || data?.fetchedAt || '',
            sources: metric.sources || [],
            sampleIps: metric.sampleIps,
            categoryBreakdown: extractCategoryBreakdown(metric.categoryCounts),
          });
        })
        .on('mouseleave', function (_event: MouseEvent, d: any) {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          const isSelected = metric && metric.countryCode === selectedCountryCode;
          d3.select(this)
            .attr('stroke', isSelected ? '#38bdf8' : metric ? '#fb923c66' : '#334155')
            .attr('stroke-width', isSelected ? 1.6 : 0.55);
          setTooltip(null);
        })
        .on('click', (_event: MouseEvent, d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (!metric) return;
          setSelectedCountryCode((prev) => (prev === metric.countryCode ? null : metric.countryCode));
        });
    }

    const hotspots: ThreatHotspotPoint[] = data?.hotspots || [];

    const buildHotspotTooltip = (pt: ThreatHotspotPoint): Omit<HoverTooltipData, 'x' | 'y'> => ({
      kind: 'hotspot',
      title: pt.city !== pt.countryName ? `${pt.city}, ${pt.countryName}` : pt.countryName,
      code: pt.countryCode,
      attackCount: pt.attackCount,
      heatIntensity: pt.heatIntensity,
      category: pt.category,
      topVector: pt.topVector,
      severity: pt.severity,
      threatDescription: pt.threatDescription || FALLBACK_CATEGORY_DESCRIPTIONS[pt.category],
      latestObservedAt: pt.latestObservedAt || data?.fetchedAt || '',
      targetPort: pt.targetPort,
      sources: pt.sources || [],
      sampleIps: [pt.sampleIp],
      categoryBreakdown: extractCategoryBreakdown(pt.categoryCounts),
    });

    // Layer 2: Thermal Gaussian-Blurred Heatmap Glow Layer
    if (showThermalOverlay && hotspots.length > 0) {
      const heatGroup = mapRoot
        .append('g')
        .attr('class', 'gth-thermal-layer')
        .attr('filter', 'url(#gth-thermal-blur)')
        .style('mix-blend-mode', 'screen')
        .attr('pointer-events', 'none');

      hotspots.forEach((pt) => {
        const coords = projection([pt.lon, pt.lat]);
        if (!coords) return;
        const [px, py] = coords;
        const isDimmed = selectedCountryCode && pt.countryCode !== selectedCountryCode;
        const radius = 14 + (pt.heatIntensity / 100) * 34;
        const gradId =
          pt.severity === 'Critical' || pt.heatIntensity >= 75
            ? 'gth-heat-critical'
            : pt.severity === 'High' || pt.heatIntensity >= 48
            ? 'gth-heat-high'
            : 'gth-heat-medium';

        heatGroup
          .append('circle')
          .attr('data-testid', 'heatmap-thermal-blob')
          .attr('cx', px)
          .attr('cy', py)
          .attr('r', radius)
          .attr('fill', `url(#${gradId})`)
          .attr('opacity', isDimmed ? 0.16 : 0.85);
      });
    }

    // Layer 3: Crisp Origin Hotspot Markers (Top 48 densest clusters, category-colored)
    // Plus invisible interactive hotspot hover targets when pins are toggled off so thermal hotspots remain hoverable
    if (showOriginPins && hotspots.length > 0) {
      const pinsGroup = mapRoot.append('g').attr('class', 'gth-origin-pins');
      hotspots.slice(0, 48).forEach((pt) => {
        const coords = projection([pt.lon, pt.lat]);
        if (!coords) return;
        const [px, py] = coords;
        const color = THREAT_CATEGORY_META[pt.category]?.color || hotspotColor(pt.heatIntensity, pt.severity);
        const isSelected = selectedCountryCode === pt.countryCode;
        const isDimmed = selectedCountryCode && !isSelected;
        const r = Math.min(7.5, Math.max(3, 2.5 + (pt.heatIntensity / 100) * 4.5));

        const pinG = pinsGroup
          .append('g')
          .attr('data-testid', 'heatmap-origin-pin')
          .attr('data-category', pt.category)
          .attr('data-hotspot-id', pt.id)
          .attr('transform', `translate(${px}, ${py})`)
          .attr('opacity', isDimmed ? 0.25 : 1)
          .style('cursor', 'pointer')
          .on('mouseenter', function (event: MouseEvent) {
            d3.select(this).select('.gth-pin-halo').attr('r', r + 6.5).attr('opacity', 0.45);
            d3.select(this).select('.gth-pin-core').attr('stroke', '#38bdf8').attr('stroke-width', 1.8);
            updateHoverPos(event, buildHotspotTooltip(pt));
          })
          .on('mousemove', (event: MouseEvent) => {
            updateHoverPos(event, buildHotspotTooltip(pt));
          })
          .on('mouseleave', function () {
            d3.select(this).select('.gth-pin-halo').attr('r', r + 3).attr('opacity', 0.28);
            d3.select(this)
              .select('.gth-pin-core')
              .attr('stroke', isSelected ? '#38bdf8' : '#fef2f2')
              .attr('stroke-width', isSelected ? 1.8 : 1);
            setTooltip(null);
          })
          .on('click', (event: MouseEvent) => {
            event.stopPropagation();
            setSelectedCountryCode((prev) => (prev === pt.countryCode ? null : pt.countryCode));
          });

        // Generous invisible hit zone for effortless hotspot hover
        pinG
          .append('circle')
          .attr('r', Math.max(r + 6, 10))
          .attr('fill', 'transparent');

        pinG
          .append('circle')
          .attr('class', 'gth-pin-halo')
          .attr('r', r + 3)
          .attr('fill', color)
          .attr('opacity', 0.28);

        pinG
          .append('circle')
          .attr('class', 'gth-pin-core')
          .attr('r', r)
          .attr('fill', color)
          .attr('stroke', isSelected ? '#38bdf8' : '#fef2f2')
          .attr('stroke-width', isSelected ? 1.8 : 1);
      });
    } else if (showThermalOverlay && hotspots.length > 0) {
      const targetGroup = mapRoot.append('g').attr('class', 'gth-thermal-targets');
      hotspots.slice(0, 48).forEach((pt) => {
        const coords = projection([pt.lon, pt.lat]);
        if (!coords) return;
        const [px, py] = coords;
        const hitR = Math.max(12, 8 + (pt.heatIntensity / 100) * 16);

        targetGroup
          .append('circle')
          .attr('data-testid', 'heatmap-hotspot-target')
          .attr('data-category', pt.category)
          .attr('cx', px)
          .attr('cy', py)
          .attr('r', hitR)
          .attr('fill', 'transparent')
          .style('cursor', 'pointer')
          .on('mouseenter', (event: MouseEvent) => {
            updateHoverPos(event, buildHotspotTooltip(pt));
          })
          .on('mousemove', (event: MouseEvent) => {
            updateHoverPos(event, buildHotspotTooltip(pt));
          })
          .on('mouseleave', () => setTooltip(null))
          .on('click', (event: MouseEvent) => {
            event.stopPropagation();
            setSelectedCountryCode((prev) => (prev === pt.countryCode ? null : pt.countryCode));
          });
      });
    }

    // D3 Zoom & Pan
    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 6])
      .translateExtent([
        [-120, -80],
        [width + 120, height + 80],
      ])
      .on('zoom', (event) => {
        mapRoot.attr('transform', event.transform.toString());
      });

    zoomBehaviorRef.current = zoom;
    svg.call(zoom);
  }, [
    topology,
    data,
    countryByCode,
    countryByLowerName,
    selectedCountryCode,
    showThermalOverlay,
    showOriginPins,
    isMaximized,
  ]);

  const sourcesList = Array.isArray(data?.sources) ? data.sources : [];
  const countriesList = Array.isArray(data?.countries) ? data.countries : [];
  const hotspotsList = Array.isArray(data?.hotspots) ? data.hotspots : [];
  const activeFeedsCount = sourcesList.filter((s) => s.status === 'ok').length;
  const totalFeedsCount = sourcesList.length;

  const renderFilterAndControlsBar = () => (
    <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 text-xs">
      <div
        data-testid="heatmap-category-filter"
        className="flex flex-wrap items-center gap-1.5"
        role="group"
        aria-label="Filter map by threat category"
      >
        <span className="inline-flex items-center gap-1 text-[11px] font-medium text-zinc-500 mr-0.5">
          <Filter size={12} />
          Categories:
        </span>

        <button
          type="button"
          data-testid="heatmap-category-all"
          aria-pressed={allCategoriesSelected}
          onClick={handleSelectAllCategories}
          className={clsx(
            'px-2.5 py-1 rounded-lg font-medium border transition-colors whitespace-nowrap inline-flex items-center gap-1.5',
            allCategoriesSelected
              ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-zinc-900 dark:border-zinc-100'
              : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
          )}
        >
          All
          <span className="font-mono tabular-nums text-[10px] opacity-75">
            {selectedCategories.length}/{ALL_CATEGORY_IDS.length}
          </span>
        </button>

        {THREAT_CATEGORY_LIST.map((cat) => {
          const Icon = cat.icon;
          const isActive = selectedCategories.includes(cat.id);
          const count = data?.categoryCounts?.[cat.id];
          return (
            <button
              key={cat.id}
              type="button"
              data-testid={`heatmap-category-${cat.id}`}
              aria-pressed={isActive}
              onClick={() => handleToggleCategory(cat.id)}
              className={clsx(
                'px-2.5 py-1 rounded-lg font-medium border transition-colors whitespace-nowrap inline-flex items-center gap-1.5',
                isActive
                  ? cat.activeClass
                  : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-500 dark:text-zinc-500 border-zinc-200 dark:border-zinc-800 opacity-65 hover:opacity-100'
              )}
            >
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{ backgroundColor: cat.color, opacity: isActive ? 1 : 0.4 }}
              />
              <Icon size={12} className="shrink-0" />
              <span>{cat.label}</span>
              {typeof count === 'number' && (
                <span className="font-mono tabular-nums text-[10px] opacity-80">
                  {count.toLocaleString()}
                </span>
              )}
            </button>
          );
        })}

        {!allCategoriesSelected && (
          <button
            type="button"
            data-testid="heatmap-category-reset"
            onClick={handleSelectAllCategories}
            className="px-2 py-1 rounded-lg text-[11px] font-medium text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
            title="Reset all threat categories"
          >
            <RotateCcw size={11} />
            Reset
          </button>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          data-testid="heatmap-toggle-thermal"
          onClick={() => setShowThermalOverlay((v) => !v)}
          className={clsx(
            'px-2.5 py-1 rounded-lg text-[11px] font-medium border inline-flex items-center gap-1 transition-colors whitespace-nowrap',
            showThermalOverlay
              ? 'bg-orange-500/12 text-orange-700 dark:text-orange-300 border-orange-500/30'
              : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-zinc-200 dark:border-zinc-800'
          )}
        >
          <Flame size={12} /> Thermal Glow
        </button>
        <button
          type="button"
          data-testid="heatmap-toggle-pins"
          onClick={() => setShowOriginPins((v) => !v)}
          className={clsx(
            'px-2.5 py-1 rounded-lg text-[11px] font-medium border inline-flex items-center gap-1 transition-colors whitespace-nowrap',
            showOriginPins
              ? 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/30'
              : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-zinc-200 dark:border-zinc-800'
          )}
        >
          <Crosshair size={12} /> Origin Pins
        </button>
        <div className="inline-flex items-center gap-1 pl-1.5 border-l border-zinc-200 dark:border-zinc-800">
          <button
            type="button"
            onClick={() => handleZoomAction('in')}
            className="p-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:border-red-500/40"
            title="Zoom In"
            aria-label="Zoom in map"
          >
            <ZoomIn size={13} />
          </button>
          <button
            type="button"
            onClick={() => handleZoomAction('out')}
            className="p-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:border-red-500/40"
            title="Zoom Out"
            aria-label="Zoom out map"
          >
            <ZoomOut size={13} />
          </button>
          <button
            type="button"
            onClick={() => handleZoomAction('reset')}
            className="p-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:border-red-500/40"
            title="Reset Map View"
            aria-label="Reset map zoom and pan"
          >
            <RotateCcw size={13} />
          </button>
        </div>
      </div>
    </div>
  );

  const renderMapCanvas = (expanded: boolean) => (
    <div
      ref={mapContainerRef}
      className={clsx(
        'relative bg-[#090d16] overflow-hidden flex flex-col',
        expanded
          ? 'flex-1 min-h-0'
          : 'border border-zinc-200 dark:border-zinc-800 rounded-2xl'
      )}
    >
      {loading && !data && (
        <div className="absolute inset-0 z-20 flex flex-col items-center justify-center bg-[#090d16]/85 text-zinc-300 gap-2 text-xs">
          <Loader2 size={22} className="animate-spin text-red-500" />
          <span>Fetching real-time threat intelligence feeds &amp; geolocating origins…</span>
        </div>
      )}

      {!loading && selectedCategories.length === 0 && (
        <div
          data-testid="heatmap-empty-filter-state"
          className="absolute inset-0 z-20 flex flex-col items-center justify-center bg-[#090d16]/80 text-zinc-200 gap-3 p-6 text-center"
        >
          <Filter size={22} className="text-zinc-400" />
          <div className="space-y-1">
            <div className="text-sm font-semibold">All threat categories are currently hidden</div>
            <div className="text-xs text-zinc-400">
              Toggle one or more categories above (Malware, Phishing, Botnet, Brute-Force, Web Exploit, Scanners) to plot active origins.
            </div>
          </div>
          <button
            type="button"
            data-testid="heatmap-empty-reset-btn"
            onClick={handleSelectAllCategories}
            className="px-3.5 py-1.5 rounded-lg bg-zinc-100 hover:bg-white text-zinc-900 text-xs font-semibold transition-colors"
          >
            Show All Threat Categories
          </button>
        </div>
      )}

      <div className={clsx('relative w-full', expanded ? 'flex-1 min-h-[340px]' : '')}>
        <svg
          ref={svgRef}
          data-testid="global-threat-heatmap-svg"
          viewBox="0 0 960 450"
          preserveAspectRatio="xMidYMid meet"
          className={clsx(
            'w-full block select-none',
            expanded ? 'h-full min-h-[340px]' : 'h-auto min-h-[280px] max-h-[460px]'
          )}
        />
      </div>

      {/* Selected Country Filter Pill inside Map */}
      {selectedCountry && (
        <div className="absolute top-3 left-3 z-10 bg-zinc-950/90 border border-sky-500/40 rounded-lg px-3 py-1.5 text-xs text-zinc-100 flex items-center gap-2">
          <Globe size={13} className="text-sky-400" />
          <span className="font-semibold">{selectedCountry.countryName}</span>
          <span className="font-mono tabular-nums text-zinc-400">
            {selectedCountry.attackCount} active origins
          </span>
          <button
            type="button"
            onClick={() => setSelectedCountryCode(null)}
            className="text-[11px] text-sky-400 hover:underline ml-1"
          >
            Clear
          </button>
        </div>
      )}

      {/* Dynamic Hotspot & Country Hover Pop-Up Tooltip */}
      {tooltip && (() => {
        const containerW = mapContainerRef.current?.clientWidth || 720;
        const containerH = mapContainerRef.current?.clientHeight || 420;
        const tooltipW = 296;
        const tooltipEstH = 216;
        const offset = 16;

        const preferRight = tooltip.x + offset + tooltipW <= containerW - 10;
        const clampedX = Math.max(
          10,
          Math.min(
            preferRight ? tooltip.x + offset : tooltip.x - tooltipW - offset,
            containerW - tooltipW - 10
          )
        );
        const preferBelow = tooltip.y + offset + tooltipEstH <= containerH - 42;
        const clampedY = Math.max(
          10,
          Math.min(
            preferBelow ? tooltip.y + 8 : tooltip.y - tooltipEstH - 8,
            containerH - tooltipEstH - 10
          )
        );

        const ts = formatIncidentTimestamp(tooltip.latestObservedAt, data?.fetchedAt);
        const catMeta = THREAT_CATEGORY_META[tooltip.category];

        return (
          <div
            data-testid="heatmap-hover-tooltip"
            data-tooltip-kind={tooltip.kind}
            role="tooltip"
            style={{
              transform: `translate3d(${clampedX}px, ${clampedY}px, 0)`,
            }}
            className="pointer-events-none absolute top-0 left-0 z-30 w-[296px] bg-zinc-950/95 backdrop-blur-sm border border-zinc-700/90 rounded-xl p-3.5 shadow-xl space-y-2 text-xs text-zinc-100 transition-opacity duration-150"
          >
            {/* Location & Severity Header */}
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold text-zinc-100 leading-snug truncate">
                  {tooltip.title}{' '}
                  <span className="font-mono text-zinc-400 font-normal">({tooltip.code})</span>
                </div>
                <div className="flex items-center gap-1.5 text-[11px] text-zinc-400 mt-0.5 truncate">
                  <span
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{ backgroundColor: catMeta?.color || '#f97316' }}
                  />
                  <span className="text-zinc-200 font-medium shrink-0">
                    {catMeta?.label || 'Threat'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="truncate">{tooltip.topVector}</span>
                  {tooltip.targetPort ? (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums shrink-0">
                        TCP/{tooltip.targetPort}
                      </span>
                    </>
                  ) : null}
                </div>
              </div>
              <span
                className={clsx(
                  'text-[11px] font-semibold shrink-0 whitespace-nowrap',
                  severityTextClass(tooltip.severity)
                )}
              >
                {tooltip.severity}
              </span>
            </div>

            {/* High-Level Threat Description */}
            <p
              data-testid="heatmap-tooltip-description"
              className="text-[11px] leading-relaxed text-zinc-300"
            >
              {tooltip.threatDescription}
            </p>

            {/* Incident Timestamp */}
            <div
              data-testid="heatmap-tooltip-timestamp"
              className="flex items-center justify-between gap-2 text-[10.5px] font-mono tabular-nums text-zinc-300 bg-zinc-900/90 border border-zinc-800 rounded-lg px-2.5 py-1.5"
            >
              <span className="inline-flex items-center gap-1.5 text-zinc-400">
                <Clock size={11} className="text-zinc-400 shrink-0" />
                <span>Incident</span>
              </span>
              <span className="text-zinc-100 truncate">
                {ts.formatted} <span className="text-zinc-400">({ts.relative})</span>
              </span>
            </div>

            {/* Metrics, Breakdown & Source Metadata */}
            <div className="pt-2 border-t border-zinc-800 space-y-1 text-[10.5px]">
              <div className="flex items-center justify-between font-mono tabular-nums text-zinc-300">
                <span>{tooltip.attackCount.toLocaleString()} active origins</span>
                <span className="text-orange-400">Heat {tooltip.heatIntensity}/100</span>
              </div>

              {tooltip.categoryBreakdown.length > 1 && (
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-zinc-400 font-mono tabular-nums">
                  {tooltip.categoryBreakdown.map((item, idx) => (
                    <span key={item.id} className="inline-flex items-center gap-1">
                      {idx > 0 && <span aria-hidden="true" className="text-zinc-600">·</span>}
                      <span
                        className="w-1.5 h-1.5 rounded-full"
                        style={{ backgroundColor: item.color }}
                      />
                      <span>
                        {item.label} {item.count}
                      </span>
                    </span>
                  ))}
                </div>
              )}

              <div className="flex items-center justify-between gap-2 text-[10px] text-zinc-400 font-mono truncate">
                {tooltip.sampleIps.length > 0 && (
                  <span className="truncate">IP: {tooltip.sampleIps.slice(0, 2).join(', ')}</span>
                )}
                {tooltip.sources.length > 0 && (
                  <span className="truncate text-zinc-500 text-right">
                    {tooltip.sources[0]}
                  </span>
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {/* Bottom Thermal Scale Bar & Category Pin Legend */}
      <div className="px-4 py-2.5 bg-zinc-950/90 border-t border-zinc-800 flex flex-wrap items-center justify-between gap-3 text-[11px] text-zinc-400 shrink-0">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="font-medium text-zinc-300 inline-flex items-center gap-1">
              <Layers size={12} className="text-orange-400" />
              Heat:
            </span>
            <span>Low</span>
            <div
              className="w-24 h-2 rounded-full border border-zinc-700"
              style={{
                background:
                  'linear-gradient(90deg, #182234 0%, #5c2d16 25%, #d97706 55%, #ea580c 78%, #dc2626 100%)',
              }}
            />
            <span>Critical</span>
          </div>

          {selectedCategories.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 pl-3 border-l border-zinc-800">
              {selectedCategories.map((catId) => {
                const meta = THREAT_CATEGORY_META[catId];
                return (
                  <span key={catId} className="inline-flex items-center gap-1 text-[10px] text-zinc-300">
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{ backgroundColor: meta.color }}
                    />
                    {meta.label}
                  </span>
                );
              })}
            </div>
          )}
        </div>
        <div className="text-[11px] text-zinc-500">
          Click any country or hotspot to filter origins · Scroll to zoom
        </div>
      </div>
    </div>
  );

  return (
    <div
      data-testid="global-threat-heatmap-widget"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5"
    >
      {/* Widget Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
        <div className="flex items-start gap-3">
          <div className="p-2.5 bg-red-500/10 text-red-600 dark:text-red-400 rounded-xl shrink-0">
            <Flame size={20} />
          </div>
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                Global Threat Heatmap
              </h3>
              <span
                data-testid="heatmap-feed-status"
                className="text-[11px] font-mono tabular-nums px-2 py-0.5 rounded-md border bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400"
              >
                {loading
                  ? 'Syncing live feeds…'
                  : `${activeFeedsCount}/${totalFeedsCount} live feeds · ${
                      data?.fetchedAt ? new Date(data.fetchedAt).toLocaleTimeString() : '—'
                    }`}
              </span>
            </div>
            <p className="text-xs text-zinc-500">
              Real-time attack origins geolocated from Abuse.ch Feodo Tracker, OpenPhish, Emerging Threats, IPsum, Blocklist.de, and CINS Army feeds.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            data-testid="heatmap-autorefresh-btn"
            onClick={() => setAutoRefresh((v) => !v)}
            className={clsx(
              'px-3 py-1.5 rounded-lg text-xs font-medium border inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              autoRefresh
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800'
            )}
          >
            {autoRefresh ? <Pause size={13} /> : <Play size={13} />}
            {autoRefresh ? 'Auto-Refresh (60s)' : 'Auto-Refresh Off'}
          </button>

          <button
            type="button"
            data-testid="heatmap-refresh-btn"
            onClick={() => void loadHeatmapData({ forceRefresh: true, activeCategories: selectedCategories })}
            disabled={loading || refreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-900 dark:bg-zinc-100 hover:bg-zinc-800 dark:hover:bg-zinc-200 text-white dark:text-zinc-900 inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw size={13} className={clsx((loading || refreshing) && 'animate-spin')} />
            {refreshing ? 'Refreshing…' : 'Refresh Live Data'}
          </button>

          <button
            type="button"
            data-testid="heatmap-maximize-btn"
            onClick={() => handleToggleMaximize(true)}
            title="Open Global Threat Heatmap in full-page modal"
            className="px-3 py-1.5 rounded-lg text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <Maximize2 size={13} />
            Maximize
          </button>
        </div>
      </div>

      {/* Threat Category Toggle Filter Bar & Layer Controls */}
      {!isMaximized && renderFilterAndControlsBar()}

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-3 text-xs flex items-center gap-2">
          <AlertTriangle size={15} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div
          style={{ '--kpi-delay': '0ms' } as React.CSSProperties}
          className="kpi-metric-enter kpi-metric-card bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 hover:border-blue-500/40 rounded-xl p-4 space-y-1"
        >
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Live Threat Indicators</div>
          <div
            data-testid="heatmap-kpi-total"
            className="text-xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400"
          >
            {data ? (data.totalLiveIndicators ?? 0).toLocaleString() : '—'}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data ? `${(data.geolocatedIndicators ?? 0).toLocaleString()} sampled & mapped` : 'Loading feeds'}
          </div>
        </div>

        <div
          style={{ '--kpi-delay': '55ms' } as React.CSSProperties}
          className="kpi-metric-enter kpi-metric-card bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 hover:border-blue-500/40 rounded-xl p-4 space-y-1"
        >
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Affected Countries</div>
          <div
            data-testid="heatmap-kpi-countries"
            className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100"
          >
            {data ? (data.affectedCountriesCount ?? countriesList.length) : '—'}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data ? `${hotspotsList.length} thermal hotspot clusters` : 'Geolocating…'}
          </div>
        </div>

        <div
          style={{ '--kpi-delay': '110ms' } as React.CSSProperties}
          className="kpi-metric-enter kpi-metric-card bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 hover:border-blue-500/40 rounded-xl p-4 space-y-1"
        >
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Top Origin Country</div>
          <div
            data-testid="heatmap-kpi-top-country"
            className="text-xl font-bold text-slate-900 dark:text-slate-100 truncate"
          >
            {data?.topOriginCountry ? data.topOriginCountry.countryName : '—'}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data?.topOriginCountry
              ? `${data.topOriginCountry.countryCode} · ${data.topOriginCountry.attackCount} hits (${data.topOriginCountry.sharePct}%)`
              : 'Analyzing origins'}
          </div>
        </div>

        <div
          style={{ '--kpi-delay': '165ms' } as React.CSSProperties}
          className="kpi-metric-enter kpi-metric-card bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 hover:border-blue-500/40 rounded-xl p-4 space-y-1"
        >
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Primary Attack Vector</div>
          <div className="text-lg font-bold text-amber-600 dark:text-amber-400 truncate">
            {data?.primaryVector ? data.primaryVector.label : '—'}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data?.primaryVector ? `${data.primaryVector.count.toLocaleString()} geolocated origins` : 'Aggregating'}
          </div>
        </div>
      </div>

      {/* Main World Map Heatmap Canvas (or compact placeholder when maximized) */}
      {isMaximized ? (
        <div className="bg-zinc-50 dark:bg-zinc-950 border border-dashed border-zinc-300 dark:border-zinc-800 rounded-2xl p-10 flex flex-col items-center justify-center text-center gap-3">
          <Maximize2 size={20} className="text-zinc-400" />
          <div className="space-y-1">
            <div className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">
              Global Threat Heatmap is open in full-page view
            </div>
            <div className="text-xs text-zinc-500">
              Close the modal or press Escape to return the map to the dashboard.
            </div>
          </div>
          <button
            type="button"
            onClick={() => handleToggleMaximize(false)}
            className="px-3.5 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Minimize2 size={13} />
            Return to Dashboard Widget
          </button>
        </div>
      ) : (
        renderMapCanvas(false)
      )}

      {/* Bottom Split Breakdown: Ranked Origin Countries + Live Attack Origin Inspector */}
      {data && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Top Origin Countries Table */}
          <div className="xl:col-span-7 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5">
                <Globe size={13} className="text-red-500" />
                Top Attack Origin Countries ({countriesList.length})
              </span>
              <span className="text-[11px] text-zinc-500">Click row to isolate on map</span>
            </div>
            <div className="overflow-x-auto max-h-72 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-50/70 dark:bg-zinc-950/70 text-[11px] text-zinc-500 border-b border-zinc-200 dark:border-zinc-800 sticky top-0">
                  <tr>
                    <th className="px-3.5 py-2 font-medium">Origin Country</th>
                    <th className="px-3.5 py-2 font-medium">Top Vector</th>
                    <th className="px-3.5 py-2 font-medium">Heat</th>
                    <th className="px-3.5 py-2 font-medium text-right">Origins</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {countriesList.slice(0, 12).map((country) => {
                    const isSelected = selectedCountryCode === country.countryCode;
                    return (
                      <tr
                        key={country.countryCode}
                        data-testid={`heatmap-country-row-${country.countryCode}`}
                        onClick={() =>
                          setSelectedCountryCode((prev) =>
                            prev === country.countryCode ? null : country.countryCode
                          )
                        }
                        className={clsx(
                          'cursor-pointer transition-colors',
                          isSelected
                            ? 'bg-sky-500/10'
                            : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                        )}
                      >
                        <td className="px-3.5 py-2 font-medium text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                          <span className="inline-block w-7 font-mono text-[10px] font-semibold text-zinc-500">
                            {country.countryCode}
                          </span>
                          {country.countryName}
                        </td>
                        <td className="px-3.5 py-2 text-zinc-600 dark:text-zinc-400 truncate max-w-[175px]">
                          <span className="inline-flex items-center gap-1.5">
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{
                                backgroundColor:
                                  THREAT_CATEGORY_META[country.topCategory]?.color || '#f97316',
                              }}
                            />
                            <span className="truncate">{country.topVector}</span>
                          </span>
                        </td>
                        <td className="px-3.5 py-2 w-28">
                          <div className="flex items-center gap-2">
                            <div className="flex-1 h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${country.heatIntensity}%`,
                                  backgroundColor: heatIntensityToColor(country.heatIntensity),
                                }}
                              />
                            </div>
                            <span className="font-mono tabular-nums text-[10px] text-zinc-500 w-6 text-right">
                              {country.heatIntensity}
                            </span>
                          </div>
                        </td>
                        <td className="px-3.5 py-2 text-right font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                          {country.attackCount.toLocaleString()}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Live Attack Origins Sample & Pivot Inspector */}
          <div className="xl:col-span-5 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5">
                <ShieldAlert size={13} className="text-orange-500" />
                {selectedCountry
                  ? `${selectedCountry.countryName} Attack Origins`
                  : 'Recent High-Risk Attack Origins'}
              </span>
              {selectedCountry && (
                <button
                  type="button"
                  onClick={() => setSelectedCountryCode(null)}
                  className="text-[11px] text-cyan-600 dark:text-cyan-400 hover:underline"
                >
                  Show All
                </button>
              )}
            </div>

            <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80 max-h-72 overflow-y-auto">
              {visibleOrigins.length === 0 ? (
                <div className="p-6 text-center text-xs text-zinc-500">
                  No active origins match the selected threat categories.
                </div>
              ) : (
                visibleOrigins.map((origin) => {
                  const catMeta = THREAT_CATEGORY_META[origin.category];
                  return (
                    <div
                      key={`${origin.ip}-${origin.category}-${origin.sourceName}`}
                      data-testid="heatmap-origin-record"
                      data-category={origin.category}
                      className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                            {origin.ip}
                          </span>
                          {catMeta && (
                            <span
                              className={clsx(
                                'px-1.5 py-0.2 rounded border text-[10px] font-medium inline-flex items-center gap-1',
                                catMeta.badgeClass
                              )}
                            >
                              <span
                                className="w-1.5 h-1.5 rounded-full"
                                style={{ backgroundColor: catMeta.color }}
                              />
                              {catMeta.label}
                            </span>
                          )}
                          <span
                            className={clsx(
                              'px-1.5 py-0.2 rounded border text-[10px] font-semibold',
                              severityBadgeClass(origin.severity)
                            )}
                          >
                            {origin.severity}
                          </span>
                        </div>
                        <div className="text-[11px] text-zinc-500 truncate">
                          {origin.countryCode} · {origin.vectorLabel} · {origin.sourceName}
                        </div>
                      </div>

                      {onInvestigateIp && (
                        <button
                          type="button"
                          data-testid="heatmap-investigate-ip-btn"
                          onClick={() => onInvestigateIp(origin.ip)}
                          className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-cyan-500/15 hover:text-cyan-600 dark:hover:text-cyan-400 text-zinc-700 dark:text-zinc-300 text-[11px] font-medium inline-flex items-center gap-1 transition-colors shrink-0 whitespace-nowrap"
                          title={`Investigate ${origin.ip} in OSINT Hub`}
                        >
                          <Radar size={11} /> OSINT
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* Compact Real-Time Feed Sources Footer */}
      {sourcesList.length > 0 && (
        <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center gap-2 text-[11px] text-zinc-500">
          <span className="font-medium text-zinc-600 dark:text-zinc-400">Live Feeds:</span>
          {sourcesList.map((src) => (
            <span
              key={src.id}
              className={clsx(
                'px-2 py-0.5 rounded-md border font-mono tabular-nums text-[10px]',
                src.status === 'ok'
                  ? 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400'
                  : 'bg-red-500/10 border-red-500/20 text-red-500'
              )}
            >
              {src.name}: {src.status === 'ok' ? `${src.rawCount.toLocaleString()} IOCs` : 'offline'}
            </span>
          ))}
        </div>
      )}
      {/* Full-Page Maximized Modal */}
      {isMaximized &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Global Threat Heatmap Full-Page View"
            data-testid="heatmap-maximize-modal"
            onClick={(e) => {
              if (e.target === e.currentTarget) {
                handleToggleMaximize(false);
              }
            }}
            className="fixed inset-0 z-50 bg-zinc-950/80 backdrop-blur-sm p-3 sm:p-5 flex items-center justify-center"
          >
            <div className="w-full h-full max-w-[1680px] bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-2xl flex flex-col overflow-hidden">
              {/* Modal Top Bar */}
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-3 shrink-0">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="p-2 bg-red-500/10 text-red-600 dark:text-red-400 rounded-xl shrink-0">
                    <Flame size={18} />
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                        Global Threat Heatmap
                      </h3>
                      <span className="text-[11px] font-mono tabular-nums text-zinc-500">
                        · {data ? (data.totalLiveIndicators ?? 0).toLocaleString() : '—'} IOCs ·{' '}
                        {data ? (data.affectedCountriesCount ?? countriesList.length) : '—'} countries ·{' '}
                        {hotspotsList.length} hotspots
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void loadHeatmapData({ forceRefresh: true, activeCategories: selectedCategories })}
                    disabled={loading || refreshing}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 whitespace-nowrap"
                  >
                    <RefreshCw size={13} className={clsx((loading || refreshing) && 'animate-spin')} />
                    {refreshing ? 'Refreshing…' : 'Refresh'}
                  </button>

                  <button
                    type="button"
                    data-testid="heatmap-minimize-btn"
                    onClick={() => handleToggleMaximize(false)}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-zinc-900 dark:bg-zinc-100 hover:opacity-90 text-white dark:text-zinc-900 inline-flex items-center gap-1.5 transition-opacity whitespace-nowrap"
                  >
                    <Minimize2 size={13} />
                    Exit Full-Page
                  </button>

                  <button
                    type="button"
                    data-testid="heatmap-modal-close-btn"
                    onClick={() => handleToggleMaximize(false)}
                    aria-label="Close maximized heatmap modal"
                    className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                  >
                    <X size={16} />
                  </button>
                </div>
              </div>

              {/* Modal Filter & Map Layer Controls */}
              <div className="px-5 py-3 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/60 shrink-0">
                {renderFilterAndControlsBar()}
              </div>

              {/* Modal Main Interactive Split: Spacious Map + Live Origins Side Panel */}
              <div className="flex-1 min-h-0 grid grid-cols-1 xl:grid-cols-12 overflow-hidden">
                <div className="xl:col-span-9 flex flex-col min-h-0">
                  {renderMapCanvas(true)}
                </div>

                {/* Right Side Inspector inside Maximized Modal */}
                <div className="xl:col-span-3 border-t xl:border-t-0 xl:border-l border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 flex flex-col min-h-0 overflow-hidden">
                  {/* Quick Country Filter Chips */}
                  <div className="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 space-y-2 shrink-0">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-zinc-800 dark:text-zinc-200 inline-flex items-center gap-1.5">
                        <Globe size={13} className="text-red-500" />
                        Top Origin Countries
                      </span>
                      {selectedCountry && (
                        <button
                          type="button"
                          onClick={() => setSelectedCountryCode(null)}
                          className="text-[11px] text-sky-600 dark:text-sky-400 hover:underline"
                        >
                          Show All
                        </button>
                      )}
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1 pr-1">
                      {countriesList.slice(0, 8).map((country) => {
                        const isSelected = selectedCountryCode === country.countryCode;
                        return (
                          <button
                            key={country.countryCode}
                            type="button"
                            onClick={() =>
                              setSelectedCountryCode((prev) =>
                                prev === country.countryCode ? null : country.countryCode
                              )
                            }
                            className={clsx(
                              'w-full px-2.5 py-1.5 rounded-lg text-left text-xs flex items-center justify-between gap-2 transition-colors',
                              isSelected
                                ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300'
                                : 'hover:bg-zinc-100 dark:hover:bg-zinc-800/70 text-zinc-700 dark:text-zinc-300'
                            )}
                          >
                            <span className="truncate">
                              <span className="font-mono text-[10px] text-zinc-500 mr-1.5">
                                {country.countryCode}
                              </span>
                              {country.countryName}
                            </span>
                            <span className="font-mono tabular-nums text-[11px] font-semibold text-red-600 dark:text-red-400 shrink-0">
                              {country.attackCount.toLocaleString()}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Live Attack Origins Feed */}
                  <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
                    <div className="px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-xs font-semibold text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5 shrink-0">
                      <ShieldAlert size={13} className="text-orange-500" />
                      <span className="truncate">
                        {selectedCountry
                          ? `${selectedCountry.countryName} Origins`
                          : 'Recent High-Risk Origins'}
                      </span>
                    </div>
                    <div className="flex-1 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
                      {visibleOrigins.length === 0 ? (
                        <div className="p-6 text-center text-xs text-zinc-500">
                          No active origins match the selected threat categories.
                        </div>
                      ) : (
                        visibleOrigins.map((origin) => {
                          const catMeta = THREAT_CATEGORY_META[origin.category];
                          return (
                            <div
                              key={`modal-${origin.ip}-${origin.category}-${origin.sourceName}`}
                              className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                            >
                              <div className="min-w-0 space-y-0.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                                    {origin.ip}
                                  </span>
                                  {catMeta && (
                                    <span className="text-[10px] font-medium text-zinc-500 dark:text-zinc-400 inline-flex items-center gap-1">
                                      <span
                                        className="w-1.5 h-1.5 rounded-full"
                                        style={{ backgroundColor: catMeta.color }}
                                      />
                                      {catMeta.label}
                                    </span>
                                  )}
                                </div>
                                <div className="text-[11px] text-zinc-500 truncate">
                                  {origin.countryCode} · {origin.vectorLabel}
                                </div>
                              </div>

                              {onInvestigateIp && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    handleToggleMaximize(false);
                                    onInvestigateIp(origin.ip);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-cyan-500/15 hover:text-cyan-600 dark:hover:text-cyan-400 text-zinc-700 dark:text-zinc-300 text-[11px] font-medium inline-flex items-center gap-1 transition-colors shrink-0 whitespace-nowrap"
                                  title={`Investigate ${origin.ip} in OSINT Hub`}
                                >
                                  <Radar size={11} /> OSINT
                                </button>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>,
          document.body
        )}
    </div>
  );
}
