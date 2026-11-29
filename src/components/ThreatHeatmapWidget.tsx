import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import {
  AlertTriangle,
  Crosshair,
  Flame,
  Globe,
  Layers,
  Loader2,
  Maximize2,
  Pause,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import type {
  GlobalThreatHeatmapPayload,
  ThreatCountryMetric,
  ThreatHotspotPoint,
  ThreatSeverity,
  ThreatVectorCategory,
} from '../utils/globalThreatHeatmapService.server';

interface ThreatHeatmapWidgetProps {
  onInvestigateIp?: (ip: string) => void;
}

const VECTOR_FILTER_OPTIONS: Array<{ id: ThreatVectorCategory; label: string }> = [
  { id: 'all', label: 'All Vectors' },
  { id: 'botnet_c2', label: 'Botnet C2' },
  { id: 'ssh_bruteforce', label: 'SSH Brute-Force' },
  { id: 'http_exploit', label: 'Web / HTTP' },
  { id: 'compromised_host', label: 'Compromised' },
  { id: 'malicious_scanner', label: 'Scanners' },
];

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

interface HoverTooltipData {
  x: number;
  y: number;
  title: string;
  code: string;
  attackCount: number;
  heatIntensity: number;
  topVector: string;
  severity: ThreatSeverity;
  sampleIps: string[];
}

export default function ThreatHeatmapWidget({ onInvestigateIp }: ThreatHeatmapWidgetProps) {
  const [data, setData] = useState<GlobalThreatHeatmapPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [category, setCategory] = useState<ThreatVectorCategory>('all');
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [showThermalOverlay, setShowThermalOverlay] = useState<boolean>(true);
  const [showOriginPins, setShowOriginPins] = useState<boolean>(true);
  const [selectedCountryCode, setSelectedCountryCode] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<HoverTooltipData | null>(null);
  const [topology, setTopology] = useState<any>(cachedWorldTopology);

  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const loadHeatmapData = useCallback(
    async (opts?: { forceRefresh?: boolean; activeCategory?: ThreatVectorCategory; silent?: boolean }) => {
      const targetCat = opts?.activeCategory ?? category;
      if (opts?.silent) {
        setRefreshing(true);
      } else if (!data) {
        setLoading(true);
      } else {
        setRefreshing(true);
      }
      setError(null);

      try {
        const params = new URLSearchParams();
        if (targetCat !== 'all') params.set('category', targetCat);
        if (opts?.forceRefresh) params.set('refresh', 'true');
        const qs = params.toString();
        const res = await apiClient.get<GlobalThreatHeatmapPayload>(
          `/api/threat-heatmap${qs ? `?${qs}` : ''}`
        );
        setData(res.data);
      } catch (err: any) {
        setError(err?.response?.data?.error || err?.message || 'Unable to load real-time threat heatmap feeds.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [category, data]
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

  // Fetch live threat heatmap whenever vector category changes
  useEffect(() => {
    void loadHeatmapData({ activeCategory: category });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [category]);

  // Auto-refresh live threat feed every 60s when active
  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadHeatmapData({ forceRefresh: true, activeCategory: category, silent: true });
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, category, loadHeatmapData]);

  // Quick lookup tables for country choropleth matching
  const { countryByCode, countryByLowerName } = useMemo(() => {
    const byCode = new Map<string, ThreatCountryMetric>();
    const byName = new Map<string, ThreatCountryMetric>();
    if (data?.countries) {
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
    if (!data?.recentOrigins) return [];
    if (!selectedCountryCode) return data.recentOrigins.slice(0, 8);
    const matching = data.recentOrigins.filter((o) => o.countryCode === selectedCountryCode);
    if (matching.length > 0) return matching.slice(0, 8);
    // Fall back to country's sampleIps if recentOrigins slice didn't include it
    if (selectedCountry) {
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
        targetPort: selectedCountry.topCategory === 'ssh_bruteforce' ? 22 : 443,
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
            title: metric.countryName,
            code: metric.countryCode,
            attackCount: metric.attackCount,
            heatIntensity: metric.heatIntensity,
            topVector: metric.topVector,
            severity: metric.severity,
            sampleIps: metric.sampleIps,
          });
        })
        .on('mousemove', (event: MouseEvent, d: any) => {
          const name = String(d?.properties?.name || '');
          const metric = lookupCountryMetric(name);
          if (!metric) return;
          updateHoverPos(event, {
            title: metric.countryName,
            code: metric.countryCode,
            attackCount: metric.attackCount,
            heatIntensity: metric.heatIntensity,
            topVector: metric.topVector,
            severity: metric.severity,
            sampleIps: metric.sampleIps,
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

    // Layer 3: Crisp Origin Hotspot Markers (Top 32 densest clusters)
    if (showOriginPins && hotspots.length > 0) {
      const pinsGroup = mapRoot.append('g').attr('class', 'gth-origin-pins');
      hotspots.slice(0, 32).forEach((pt) => {
        const coords = projection([pt.lon, pt.lat]);
        if (!coords) return;
        const [px, py] = coords;
        const color = hotspotColor(pt.heatIntensity, pt.severity);
        const isSelected = selectedCountryCode === pt.countryCode;
        const isDimmed = selectedCountryCode && !isSelected;
        const r = Math.min(7.5, Math.max(3, 2.5 + (pt.heatIntensity / 100) * 4.5));

        const pinG = pinsGroup
          .append('g')
          .attr('data-testid', 'heatmap-origin-pin')
          .attr('transform', `translate(${px}, ${py})`)
          .attr('opacity', isDimmed ? 0.25 : 1)
          .style('cursor', 'pointer')
          .on('mouseenter', (event: MouseEvent) => {
            updateHoverPos(event, {
              title: pt.city !== pt.countryName ? `${pt.city}, ${pt.countryName}` : pt.countryName,
              code: pt.countryCode,
              attackCount: pt.attackCount,
              heatIntensity: pt.heatIntensity,
              topVector: pt.topVector,
              severity: pt.severity,
              sampleIps: [pt.sampleIp],
            });
          })
          .on('mousemove', (event: MouseEvent) => {
            updateHoverPos(event, {
              title: pt.city !== pt.countryName ? `${pt.city}, ${pt.countryName}` : pt.countryName,
              code: pt.countryCode,
              attackCount: pt.attackCount,
              heatIntensity: pt.heatIntensity,
              topVector: pt.topVector,
              severity: pt.severity,
              sampleIps: [pt.sampleIp],
            });
          })
          .on('mouseleave', () => setTooltip(null))
          .on('click', (event: MouseEvent) => {
            event.stopPropagation();
            setSelectedCountryCode((prev) => (prev === pt.countryCode ? null : pt.countryCode));
          });

        pinG
          .append('circle')
          .attr('r', r + 3)
          .attr('fill', color)
          .attr('opacity', 0.26);

        pinG
          .append('circle')
          .attr('r', r)
          .attr('fill', color)
          .attr('stroke', isSelected ? '#38bdf8' : '#fef2f2')
          .attr('stroke-width', isSelected ? 1.8 : 1);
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
  ]);

  const activeFeedsCount = data?.sources.filter((s) => s.status === 'ok').length ?? 0;
  const totalFeedsCount = data?.sources.length ?? 0;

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
              Real-time attack origins geolocated from Abuse.ch Feodo Tracker, Blocklist.de, Emerging Threats, and CINS Army IPS feeds.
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
            onClick={() => void loadHeatmapData({ forceRefresh: true, activeCategory: category })}
            disabled={loading || refreshing}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-zinc-900 dark:bg-zinc-100 hover:bg-zinc-800 dark:hover:bg-zinc-200 text-white dark:text-zinc-900 inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw size={13} className={clsx((loading || refreshing) && 'animate-spin')} />
            {refreshing ? 'Refreshing…' : 'Refresh Live Data'}
          </button>
        </div>
      </div>

      {/* Vector Category Filters & Layer Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl">
          {VECTOR_FILTER_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              data-testid={`heatmap-vector-${opt.id}`}
              onClick={() => {
                setCategory(opt.id);
                setSelectedCountryCode(null);
              }}
              className={clsx(
                'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap',
                category === opt.id
                  ? 'bg-white dark:bg-zinc-800 text-red-600 dark:text-red-400 shadow-xs'
                  : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
              )}
            >
              {opt.label}
            </button>
          ))}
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
            >
              <ZoomIn size={13} />
            </button>
            <button
              type="button"
              onClick={() => handleZoomAction('out')}
              className="p-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:border-red-500/40"
              title="Zoom Out"
            >
              <ZoomOut size={13} />
            </button>
            <button
              type="button"
              onClick={() => handleZoomAction('reset')}
              className="p-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:border-red-500/40"
              title="Reset Map View"
            >
              <Maximize2 size={13} />
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 rounded-xl p-3 text-xs flex items-center gap-2">
          <AlertTriangle size={15} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-zinc-500">Live Threat Indicators</div>
          <div
            data-testid="heatmap-kpi-total"
            className="text-xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400"
          >
            {data ? data.totalLiveIndicators.toLocaleString() : '—'}
          </div>
          <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
            {data ? `${data.geolocatedIndicators.toLocaleString()} sampled & mapped` : 'Loading feeds'}
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-zinc-500">Affected Countries</div>
          <div
            data-testid="heatmap-kpi-countries"
            className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100"
          >
            {data ? data.affectedCountriesCount : '—'}
          </div>
          <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
            {data ? `${data.hotspots.length} thermal hotspot clusters` : 'Geolocating…'}
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-zinc-500">Top Origin Country</div>
          <div
            data-testid="heatmap-kpi-top-country"
            className="text-xl font-bold text-zinc-900 dark:text-zinc-100 truncate"
          >
            {data?.topOriginCountry ? data.topOriginCountry.countryName : '—'}
          </div>
          <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
            {data?.topOriginCountry
              ? `${data.topOriginCountry.countryCode} · ${data.topOriginCountry.attackCount} hits (${data.topOriginCountry.sharePct}%)`
              : 'Analyzing origins'}
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-zinc-500">Primary Attack Vector</div>
          <div className="text-lg font-bold text-amber-600 dark:text-amber-400 truncate">
            {data?.primaryVector ? data.primaryVector.label : '—'}
          </div>
          <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
            {data?.primaryVector ? `${data.primaryVector.count.toLocaleString()} geolocated origins` : 'Aggregating'}
          </div>
        </div>
      </div>

      {/* Main World Map Heatmap Canvas */}
      <div
        ref={mapContainerRef}
        className="relative bg-[#090d16] border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden"
      >
        {loading && !data && (
          <div className="absolute inset-0 z-20 flex flex-col items-center justify-center bg-[#090d16]/85 text-zinc-300 gap-2 text-xs">
            <Loader2 size={22} className="animate-spin text-red-500" />
            <span>Fetching real-time threat intelligence feeds &amp; geolocating origins…</span>
          </div>
        )}

        <svg
          ref={svgRef}
          data-testid="global-threat-heatmap-svg"
          viewBox="0 0 960 450"
          className="w-full h-auto block select-none min-h-[280px] max-h-[460px]"
        />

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

        {/* Interactive Hover Tooltip */}
        {tooltip && (
          <div
            data-testid="heatmap-hover-tooltip"
            style={{
              transform: `translate(${Math.min(tooltip.x + 14, (mapContainerRef.current?.clientWidth || 720) - 250)}px, ${Math.max(12, tooltip.y - 12)}px)`,
            }}
            className="pointer-events-none absolute top-0 left-0 z-30 w-60 bg-zinc-950/95 border border-zinc-700 rounded-xl p-3 shadow-xl space-y-1.5 text-xs text-zinc-100"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold truncate">
                {tooltip.title} <span className="font-mono text-zinc-400">({tooltip.code})</span>
              </span>
              <span
                className={clsx(
                  'px-1.5 py-0.5 rounded border text-[10px] font-semibold shrink-0',
                  severityBadgeClass(tooltip.severity)
                )}
              >
                {tooltip.severity}
              </span>
            </div>
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-zinc-300">
              <span>{tooltip.attackCount} active origins</span>
              <span className="text-orange-400">Heat {tooltip.heatIntensity}/100</span>
            </div>
            <div className="text-[11px] text-zinc-400 truncate">
              Vector: <span className="text-zinc-200">{tooltip.topVector}</span>
            </div>
            {tooltip.sampleIps.length > 0 && (
              <div className="pt-1 border-t border-zinc-800 text-[10px] font-mono text-zinc-400 truncate">
                Sample IP: {tooltip.sampleIps.slice(0, 2).join(', ')}
              </div>
            )}
          </div>
        )}

        {/* Bottom Thermal Scale Bar & Feed Legend */}
        <div className="px-4 py-2.5 bg-zinc-950/90 border-t border-zinc-800 flex flex-wrap items-center justify-between gap-3 text-[11px] text-zinc-400">
          <div className="flex items-center gap-2.5">
            <span className="font-medium text-zinc-300 inline-flex items-center gap-1">
              <Layers size={12} className="text-orange-400" />
              Threat Density:
            </span>
            <span>Low</span>
            <div
              className="w-32 h-2 rounded-full border border-zinc-700"
              style={{
                background:
                  'linear-gradient(90deg, #182234 0%, #5c2d16 25%, #d97706 55%, #ea580c 78%, #dc2626 100%)',
              }}
            />
            <span>Critical</span>
          </div>
          <div className="text-[11px] text-zinc-500">
            Click any country or hotspot to filter origins · Scroll to zoom
          </div>
        </div>
      </div>

      {/* Bottom Split Breakdown: Ranked Origin Countries + Live Attack Origin Inspector */}
      {data && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Top Origin Countries Table */}
          <div className="xl:col-span-7 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-700 dark:text-zinc-300 inline-flex items-center gap-1.5">
                <Globe size={13} className="text-red-500" />
                Top Attack Origin Countries ({data.countries.length})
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
                  {data.countries.slice(0, 12).map((country) => {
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
                        <td className="px-3.5 py-2 text-zinc-600 dark:text-zinc-400 truncate max-w-[160px]">
                          {country.topVector}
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
                  No active origins match this filter.
                </div>
              ) : (
                visibleOrigins.map((origin) => (
                  <div
                    key={`${origin.ip}-${origin.sourceName}`}
                    data-testid="heatmap-origin-record"
                    className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                          {origin.ip}
                        </span>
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
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Compact Real-Time Feed Sources Footer */}
      {data && data.sources.length > 0 && (
        <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center gap-2 text-[11px] text-zinc-500">
          <span className="font-medium text-zinc-600 dark:text-zinc-400">Live Feeds:</span>
          {data.sources.map((src) => (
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
    </div>
  );
}
