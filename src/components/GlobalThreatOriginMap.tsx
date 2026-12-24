import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import html2canvas from 'html2canvas';
import {
  Globe,
  Crosshair,
  ShieldAlert,
  Search,
  RefreshCw,
  RotateCcw,
  Layers,
  MapPin,
  Radar,
  Server,
  Activity,
  Calculator,
  Download,
  ImageDown,
  Loader2,
  Plus,
  Minus,
  Trash2,
  Compass,
  Navigation,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import {
  getAllThreatLogs,
  getAllManagedEntities,
  getAllHistoryRecords,
} from '../utils/scanStorageIndexedDb';
import { fetchApiJson } from '../utils/api';
import { useToast } from './Toast';
import { useIpInspect } from '../context/IpInspectContext';

type OriginSourceType = 'Live Alert' | 'SIEM Syslog' | 'SIEM History' | 'Scope Scan' | 'Managed Intel' | 'Custom Lookup';
type OriginSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
type MapProjectionMode = 'naturalEarth' | 'mercator' | 'orthographic';

interface RawOriginSeed {
  ip: string;
  source: OriginSourceType;
  severity: OriginSeverity;
  label: string;
  port?: number;
  service?: string;
  timestamp?: string;
}

interface GeoBatchItem {
  input: string;
  ip: string;
  resolved: boolean;
  isPrivate: boolean;
  isDocumentation: boolean;
  country?: string;
  countryCode?: string;
  city?: string;
  region?: string;
  lat: number | null;
  lon: number | null;
  timezone?: string;
  provider?: string;
  error?: string;
}

interface PlottedOrigin {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  region: string;
  lat: number;
  lon: number;
  timezone: string;
  severity: OriginSeverity;
  sources: OriginSourceType[];
  eventCount: number;
  signatures: string[];
  ports: number[];
  lastSeen: string;
}

interface CustomTrackedTarget {
  ip: string;
  label: string;
  severity: OriginSeverity;
}

const SEVERITY_RANK: Record<OriginSeverity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

const SEVERITY_COLOR: Record<OriginSeverity, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#38bdf8',
  Info: '#10b981',
};

const SEVERITY_BADGE: Record<OriginSeverity, string> = {
  Critical: 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Low: 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30',
  Info: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
};

const LEGEND_SEVERITY_ITEMS: Array<{
  severity: OriginSeverity;
  label: string;
  description: string;
  dotClass: string;
  ringClass?: string;
  exportKey: string;
}> = [
  {
    severity: 'Critical',
    label: 'Critical',
    description: 'Active exploit / C2',
    dotClass: 'bg-red-500',
    ringClass: 'ring-2 ring-red-500/40',
    exportKey: 'critical',
  },
  {
    severity: 'High',
    label: 'High',
    description: 'Brute-force / probe',
    dotClass: 'bg-orange-500',
    ringClass: 'ring-2 ring-orange-500/35',
    exportKey: 'high',
  },
  {
    severity: 'Medium',
    label: 'Medium',
    description: 'Recon / port sweep',
    dotClass: 'bg-amber-500',
    exportKey: 'medium',
  },
  {
    severity: 'Low',
    label: 'Low',
    description: 'Low-risk anomaly',
    dotClass: 'bg-sky-400',
    exportKey: 'low',
  },
  {
    severity: 'Info',
    label: 'Scanned / Info',
    description: 'Monitored targets',
    dotClass: 'bg-emerald-500',
    exportKey: 'info',
  },
];

// Default global threat intelligence & infrastructure baseline IPs (real routable public IPs)
const BASELINE_INTEL_TARGETS: CustomTrackedTarget[] = [
  { ip: '185.220.101.44', label: 'Tor Exit / Automated SSH Scanner Node', severity: 'Critical' },
  { ip: '218.92.0.104', label: 'SSH Brute-Force Origin Cluster', severity: 'Critical' },
  { ip: '45.142.120.10', label: 'HTTP Exploit & Webshell Probe Source', severity: 'High' },
  { ip: '185.143.223.12', label: 'DNS Amplification & Recon Origin', severity: 'Medium' },
  { ip: '103.21.124.5', label: 'Exposed Redis / Port Sweep Source', severity: 'High' },
  { ip: '1.1.1.1', label: 'Cloudflare Anycast DNS Target', severity: 'Info' },
  { ip: '8.8.8.8', label: 'Google Public DNS Target', severity: 'Info' },
  { ip: '9.9.9.9', label: 'Quad9 Security Resolver Target', severity: 'Info' },
];

// Default SOC collector hub (Frankfurt / EU-Central) for optional geodesic trajectory arcs
const SOC_HUB_COORDS: [number, number] = [8.6821, 50.1109];

let cachedWorldTopology: any = null;

function extractIpv4FromText(raw: string): string | null {
  const match = raw.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  if (!match) return null;
  const octets = match[1].split('.').map(Number);
  if (octets.some((n) => n < 0 || n > 255)) return null;
  return match[1];
}

function normalizeSeverity(raw: unknown): OriginSeverity {
  const s = String(raw || '').toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Info';
}

export default function GlobalThreatOriginMap({
  onPivotTool,
}: {
  onPivotTool?: (toolId: string, target: string) => void;
}) {
  const { alerts, monitoredCidrs, latestScanReport, scanHistory } = useSecurityMonitor();
  const { showToast } = useToast();
  const { inspectIp } = useIpInspect();

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const currentTransformRef = useRef<d3.ZoomTransform>(d3.zoomIdentity);

  const [topology, setTopology] = useState<any>(cachedWorldTopology);
  const [containerWidth, setContainerWidth] = useState<number>(920);
  const [projectionMode, setProjectionMode] = useState<MapProjectionMode>('naturalEarth');
  const [globeRotation, setGlobeRotation] = useState<[number, number]>([-15, -20]);
  const [zoomScale, setZoomScale] = useState<number>(1);
  const [globeZoom, setGlobeZoom] = useState<number>(1);
  const [showArcs, setShowArcs] = useState<boolean>(true);
  const [showLabels, setShowLabels] = useState<boolean>(true);
  const [isLegendExpanded, setIsLegendExpanded] = useState<boolean>(true);

  const [sourceFilter, setSourceFilter] = useState<'All' | 'Threats' | 'SIEM Syslog' | 'Scanned' | 'Intel'>('All');
  const [severityFilter, setSeverityFilter] = useState<'All' | OriginSeverity>('All');
  const [selectedCountryCode, setSelectedCountryCode] = useState<string | null>(null);
  const [selectedOrigin, setSelectedOrigin] = useState<PlottedOrigin | null>(null);
  const [hoveredOrigin, setHoveredOrigin] = useState<PlottedOrigin | null>(null);

  const [ipInput, setIpInput] = useState('');
  const [customTargets, setCustomTargets] = useState<CustomTrackedTarget[]>(() => {
    try {
      const saved = localStorage.getItem('netsec_geomap_custom_ips_v1');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // ignore storage errors
    }
    return BASELINE_INTEL_TARGETS;
  });

  const [idbSeeds, setIdbSeeds] = useState<RawOriginSeed[]>([]);
  const [siemSyslogSeeds, setSiemSyslogSeeds] = useState<RawOriginSeed[]>([]);
  const [geoCache, setGeoCache] = useState<Record<string, GeoBatchItem>>({});
  const [isResolvingGeo, setIsResolvingGeo] = useState<boolean>(false);
  const [isExportingImage, setIsExportingImage] = useState<boolean>(false);
  const [lastResolvedAt, setLastResolvedAt] = useState<string>('');

  useEffect(() => {
    try {
      localStorage.setItem('netsec_geomap_custom_ips_v1', JSON.stringify(customTargets));
    } catch {
      // ignore
    }
  }, [customTargets]);

  // Load world-atlas TopoJSON once
  useEffect(() => {
    if (cachedWorldTopology) return;
    let active = true;
    fetch('https://unpkg.com/world-atlas@2.0.2/countries-110m.json')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && active) {
          cachedWorldTopology = data;
          setTopology(data);
        }
      })
      .catch(() => {
        // Graticule + sphere still render accurately if offline
      });
    return () => {
      active = false;
    };
  }, []);

  // Measure responsive SVG width
  useEffect(() => {
    if (!wrapperRef.current) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setContainerWidth(entry.contentRect.width);
        }
      }
    });
    obs.observe(wrapperRef.current);
    setContainerWidth(wrapperRef.current.clientWidth || 920);
    return () => obs.disconnect();
  }, []);

  // Load persisted IndexedDB threat logs, managed intel entities, and scan history
  const loadIndexedDbSeeds = useCallback(async () => {
    try {
      const [threatLogs, managedEntities, historyRecords] = await Promise.all([
        getAllThreatLogs().catch(() => []),
        getAllManagedEntities().catch(() => []),
        getAllHistoryRecords().catch(() => []),
      ]);

      const collected: RawOriginSeed[] = [];

      for (const log of threatLogs) {
        const ip = extractIpv4FromText(log.sourceIp || '');
        if (!ip) continue;
        collected.push({
          ip,
          source: 'SIEM History',
          severity: normalizeSeverity(log.severity),
          label: log.signature || 'SIEM Threat Event',
          port: log.port,
          service: log.service,
          timestamp: log.timestamp,
        });
      }

      for (const ent of managedEntities) {
        const ip = extractIpv4FromText(ent.target || '');
        if (!ip) continue;
        collected.push({
          ip,
          source: 'Managed Intel',
          severity: normalizeSeverity(ent.threatSeverity),
          label: `${ent.category}: ${ent.target}`,
          timestamp: ent.lastAnalyzedAt || ent.createdAt,
        });
      }

      for (const rec of historyRecords) {
        const ip = extractIpv4FromText(rec.target || '');
        if (!ip) continue;
        const sev: OriginSeverity =
          rec.criticalCount > 0
            ? 'Critical'
            : rec.highCount > 0
            ? 'High'
            : rec.mediumCount > 0
            ? 'Medium'
            : 'Info';
        collected.push({
          ip,
          source: 'Scope Scan',
          severity: sev,
          label: `${rec.scanType.toUpperCase()} Scan (${rec.target})`,
          timestamp: rec.timestamp,
        });
      }

      setIdbSeeds(collected);
    } catch {
      // ignore IndexedDB errors in restricted contexts
    }
  }, []);

  // Load live SIEM Syslog attacker GeoIP points directly from the on-premise SQLite SIEM collector
  const loadSiemAttackerGeos = useCallback(async () => {
    try {
      const resp = await fetch('/api/siem/syslog/attacker-geo?limit=60');
      if (!resp.ok) return;
      const data = await resp.json();
      const points = Array.isArray(data?.points) ? data.points : [];
      if (points.length === 0) {
        setSiemSyslogSeeds([]);
        return;
      }

      const nextSeeds: RawOriginSeed[] = [];
      const preResolvedGeo: Record<string, GeoBatchItem> = {};

      for (const pt of points) {
        if (!pt?.ip || typeof pt.lat !== 'number' || typeof pt.lon !== 'number') continue;
        preResolvedGeo[pt.ip] = {
          input: pt.ip,
          ip: pt.ip,
          resolved: true,
          isPrivate: false,
          isDocumentation: false,
          country: pt.country || 'Unknown',
          countryCode: pt.countryCode || '',
          city: pt.city || 'Regional Hub',
          region: pt.region || '',
          lat: pt.lat,
          lon: pt.lon,
          timezone: pt.timezone || 'UTC',
          provider: 'SIEM Offline GeoIP',
        };
        const label =
          pt.iocLabel ||
          (Array.isArray(pt.signatures) && pt.signatures.length > 0
            ? pt.signatures[0]
            : `SIEM Syslog Attacker (${pt.eventCount || 1} events)`);
        nextSeeds.push({
          ip: pt.ip,
          source: 'SIEM Syslog',
          severity: normalizeSeverity(pt.severity),
          label,
          port: Array.isArray(pt.targetPorts) && pt.targetPorts.length > 0 ? pt.targetPorts[0] : undefined,
          timestamp: pt.lastSeen || new Date().toISOString(),
        });
      }

      setGeoCache((prev) => ({ ...prev, ...preResolvedGeo }));
      setSiemSyslogSeeds(nextSeeds);
    } catch {
      // ignore network failure
    }
  }, []);

  useEffect(() => {
    loadIndexedDbSeeds();
    loadSiemAttackerGeos();
  }, [loadIndexedDbSeeds, loadSiemAttackerGeos]);

  // Combine all live threats, scope scans, configured CIDRs, IndexedDB records, and custom targets
  const allSeeds = useMemo<RawOriginSeed[]>(() => {
    const list: RawOriginSeed[] = [];

    for (const alert of alerts) {
      const ip = extractIpv4FromText(alert.sourceIp || '');
      if (!ip) continue;
      list.push({
        ip,
        source: 'Live Alert',
        severity: normalizeSeverity(alert.severity),
        label: alert.signature,
        port: alert.port,
        service: alert.service,
        timestamp: alert.timestamp,
      });
    }

    const reports = latestScanReport
      ? [latestScanReport, ...scanHistory.filter((r) => r.scanId !== latestScanReport.scanId)]
      : scanHistory;
    for (const report of reports.slice(0, 3)) {
      for (const host of report.hosts) {
        const ip = extractIpv4FromText(host.ip || '');
        if (!ip) continue;
        const sev: OriginSeverity =
          host.highRiskCount >= 2
            ? 'Critical'
            : host.highRiskCount === 1
            ? 'High'
            : host.openCount > 0
            ? 'Medium'
            : 'Info';
        list.push({
          ip,
          source: 'Scope Scan',
          severity: sev,
          label: `Scope Scan (${host.openCount} open port${host.openCount === 1 ? '' : 's'})`,
          timestamp: report.completedAt,
        });
      }
    }

    for (const cidr of monitoredCidrs) {
      if (!cidr.enabled || cidr.policy === 'Exclude') continue;
      const ip = extractIpv4FromText(cidr.cidr || '');
      if (!ip) continue;
      list.push({
        ip,
        source: 'Scope Scan',
        severity: 'Info',
        label: `Monitored CIDR: ${cidr.label || cidr.cidr}`,
        timestamp: cidr.addedAt,
      });
    }

    for (const seed of siemSyslogSeeds) {
      list.push(seed);
    }

    for (const seed of idbSeeds) {
      list.push(seed);
    }

    for (const ct of customTargets) {
      list.push({
        ip: ct.ip,
        source: 'Custom Lookup',
        severity: ct.severity,
        label: ct.label,
        timestamp: 'Tracked',
      });
    }

    return list;
  }, [alerts, latestScanReport, scanHistory, monitoredCidrs, siemSyslogSeeds, idbSeeds, customTargets]);

  const uniqueTargetList = useMemo(() => {
    return Array.from(new Set(allSeeds.map((s) => s.ip))).slice(0, 60);
  }, [allSeeds]);

  const resolveBatchGeos = useCallback(async (targetsToResolve: string[], force = false) => {
    const pending = force
      ? targetsToResolve
      : targetsToResolve.filter((ip) => !geoCache[ip]);
    if (pending.length === 0) return;

    setIsResolvingGeo(true);
    try {
      const result = await fetchApiJson<{ results?: GeoBatchItem[] }>('/api/geoip/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: pending }),
      });
      if (!result.ok || !result.data) {
        throw new Error(result.error || `HTTP ${result.status || 'network'}`);
      }
      const data = result.data;
      const items: GeoBatchItem[] = Array.isArray(data?.results) ? data.results : [];
      setGeoCache((prev) => {
        const next = { ...prev };
        for (const item of items) {
          next[item.input] = item;
          if (item.ip && item.ip !== item.input) {
            next[item.ip] = item;
          }
        }
        return next;
      });
      setLastResolvedAt(new Date().toLocaleTimeString());
    } catch (err: any) {
      showToast(err?.message || 'Failed to geolocate IP targets.', 'error');
    } finally {
      setIsResolvingGeo(false);
    }
  }, [geoCache, showToast]);

  const uniqueTargetKey = useMemo(() => uniqueTargetList.join(','), [uniqueTargetList]);

  useEffect(() => {
    if (uniqueTargetList.length > 0) {
      resolveBatchGeos(uniqueTargetList, false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [uniqueTargetKey]);

  // Aggregate seeds by resolved IP into PlottedOrigin entries
  const { plottedOrigins, unmappedCount } = useMemo(() => {
    const byIp = new Map<string, PlottedOrigin>();
    let unmapped = 0;
    const seenUnmapped = new Set<string>();

    for (const seed of allSeeds) {
      const geo = geoCache[seed.ip];
      if (!geo || !geo.resolved || geo.lat === null || geo.lon === null) {
        if (geo && !seenUnmapped.has(seed.ip)) {
          seenUnmapped.add(seed.ip);
          unmapped++;
        }
        continue;
      }

      const resolvedKey = geo.ip || seed.ip;
      const existing = byIp.get(resolvedKey);
      if (!existing) {
        byIp.set(resolvedKey, {
          ip: resolvedKey,
          country: geo.country || 'Unknown',
          countryCode: geo.countryCode || '',
          city: geo.city || 'Regional Hub',
          region: geo.region || '',
          lat: geo.lat,
          lon: geo.lon,
          timezone: geo.timezone || 'UTC',
          severity: seed.severity,
          sources: [seed.source],
          eventCount: 1,
          signatures: seed.label ? [seed.label] : [],
          ports: seed.port && seed.port > 0 ? [seed.port] : [],
          lastSeen: seed.timestamp || 'Active',
        });
      } else {
        existing.eventCount += 1;
        if (SEVERITY_RANK[seed.severity] > SEVERITY_RANK[existing.severity]) {
          existing.severity = seed.severity;
        }
        if (!existing.sources.includes(seed.source)) {
          existing.sources.push(seed.source);
        }
        if (seed.label && !existing.signatures.includes(seed.label) && existing.signatures.length < 5) {
          existing.signatures.push(seed.label);
        }
        if (seed.port && seed.port > 0 && !existing.ports.includes(seed.port)) {
          existing.ports.push(seed.port);
        }
      }
    }

    const origins = Array.from(byIp.values()).sort(
      (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.eventCount - a.eventCount
    );
    return { plottedOrigins: origins, unmappedCount: unmapped };
  }, [allSeeds, geoCache]);

  const filteredOrigins = useMemo(() => {
    return plottedOrigins.filter((o) => {
      if (sourceFilter === 'Threats') {
        const isThreat =
          o.sources.includes('Live Alert') ||
          o.sources.includes('SIEM Syslog') ||
          o.sources.includes('SIEM History') ||
          o.severity === 'Critical' ||
          o.severity === 'High';
        if (!isThreat) return false;
      } else if (sourceFilter === 'SIEM Syslog') {
        if (!o.sources.includes('SIEM Syslog')) return false;
      } else if (sourceFilter === 'Scanned') {
        if (!o.sources.includes('Scope Scan')) return false;
      } else if (sourceFilter === 'Intel') {
        if (!o.sources.includes('Managed Intel') && !o.sources.includes('Custom Lookup')) {
          return false;
        }
      }

      if (severityFilter !== 'All' && o.severity !== severityFilter) {
        return false;
      }

      if (selectedCountryCode && o.countryCode !== selectedCountryCode) {
        return false;
      }

      return true;
    });
  }, [plottedOrigins, sourceFilter, severityFilter, selectedCountryCode]);

  // Live per-severity counts across current source/country scope for the map legend
  const legendSeverityCounts = useMemo(() => {
    const counts: Record<OriginSeverity, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Info: 0,
    };
    for (const o of plottedOrigins) {
      if (sourceFilter === 'Threats') {
        const isThreat =
          o.sources.includes('Live Alert') ||
          o.sources.includes('SIEM Syslog') ||
          o.sources.includes('SIEM History') ||
          o.severity === 'Critical' ||
          o.severity === 'High';
        if (!isThreat) continue;
      } else if (sourceFilter === 'SIEM Syslog') {
        if (!o.sources.includes('SIEM Syslog')) continue;
      } else if (sourceFilter === 'Scanned') {
        if (!o.sources.includes('Scope Scan')) continue;
      } else if (sourceFilter === 'Intel') {
        if (!o.sources.includes('Managed Intel') && !o.sources.includes('Custom Lookup')) {
          continue;
        }
      }
      if (selectedCountryCode && o.countryCode !== selectedCountryCode) continue;
      counts[o.severity] += 1;
    }
    return counts;
  }, [plottedOrigins, sourceFilter, selectedCountryCode]);

  // Country density breakdown
  const countryStats = useMemo(() => {
    const map = new Map<
      string,
      {
        country: string;
        countryCode: string;
        ipCount: number;
        eventCount: number;
        criticalHighCount: number;
      }
    >();
    for (const o of plottedOrigins) {
      const key = o.countryCode || o.country;
      const curr = map.get(key) || {
        country: o.country,
        countryCode: o.countryCode,
        ipCount: 0,
        eventCount: 0,
        criticalHighCount: 0,
      };
      curr.ipCount += 1;
      curr.eventCount += o.eventCount;
      if (o.severity === 'Critical' || o.severity === 'High') {
        curr.criticalHighCount += 1;
      }
      map.set(key, curr);
    }
    return Array.from(map.values()).sort(
      (a, b) => b.criticalHighCount - a.criticalHighCount || b.ipCount - a.ipCount
    );
  }, [plottedOrigins]);

  // Render D3-Geo Interactive World Map
  useEffect(() => {
    if (!svgRef.current) return;

    const width = Math.max(360, containerWidth);
    const height = Math.min(480, Math.max(340, Math.round(width * 0.48)));

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    let projection: d3.GeoProjection;
    if (projectionMode === 'mercator') {
      projection = d3
        .geoMercator()
        .scale(width / 6.3)
        .translate([width / 2, height / 1.55]);
    } else if (projectionMode === 'orthographic') {
      projection = d3
        .geoOrthographic()
        .scale(Math.min(width, height) * 0.44 * globeZoom)
        .translate([width / 2, height / 2])
        .rotate(globeRotation)
        .clipAngle(90);
    } else {
      projection = d3
        .geoNaturalEarth1()
        .scale(width / 5.45)
        .translate([width / 2, height / 1.92]);
    }

    const pathGenerator = d3.geoPath().projection(projection);

    // Defs for subtle ocean gradient & marker glows
    const defs = svg.append('defs');
    const oceanGrad = defs
      .append('radialGradient')
      .attr('id', 'geomap-ocean-grad')
      .attr('cx', '50%')
      .attr('cy', '45%')
      .attr('r', '65%');
    oceanGrad.append('stop').attr('offset', '0%').attr('stop-color', '#111827');
    oceanGrad.append('stop').attr('offset', '100%').attr('stop-color', '#09090b');

    const mapLayer = svg.append('g').attr('class', 'geomap-layer');

    // Sphere background
    mapLayer
      .append('path')
      .datum({ type: 'Sphere' } as d3.GeoPermissibleObjects)
      .attr('d', pathGenerator as any)
      .attr('fill', 'url(#geomap-ocean-grad)')
      .attr('stroke', '#27272a')
      .attr('stroke-width', 1.2);

    // Lat/Lon Graticule
    const graticule = d3.geoGraticule10();
    mapLayer
      .append('path')
      .datum(graticule)
      .attr('d', pathGenerator as any)
      .attr('fill', 'none')
      .attr('stroke', '#27272a')
      .attr('stroke-width', 0.55)
      .attr('stroke-dasharray', '2,3')
      .attr('opacity', 0.8);

    // Build quick lookup of country names with active threats for choropleth tinting
    const activeCountryNames = new Map<string, number>();
    for (const c of countryStats) {
      activeCountryNames.set(c.country.toLowerCase(), c.criticalHighCount > 0 ? 2 : 1);
    }

    // World Country Polygons
    if (topology?.objects?.countries) {
      const countriesGeo = feature(topology, topology.objects.countries) as any;
      mapLayer
        .append('g')
        .attr('class', 'geomap-countries')
        .selectAll('path')
        .data(countriesGeo.features)
        .enter()
        .append('path')
        .attr('d', pathGenerator as any)
        .attr('fill', (d: any) => {
          const name = String(d?.properties?.name || '').toLowerCase();
          const level = activeCountryNames.get(name);
          if (level === 2) return '#3f1d24'; // subtle crimson highlight for Critical/High origin country
          if (level === 1) return '#15342b'; // subtle emerald highlight for scanned/intel origin country
          return '#1f2229';
        })
        .attr('stroke', '#3f3f46')
        .attr('stroke-width', 0.55);
    }

    // Optional Geodesic Trajectory Arcs to SOC Collector Hub
    if (showArcs) {
      const hubPoint = projection(SOC_HUB_COORDS);
      const arcsGroup = mapLayer.append('g').attr('class', 'geomap-arcs');

      filteredOrigins.forEach((origin) => {
        const lineString: GeoJSON.LineString = {
          type: 'LineString',
          coordinates: [
            [origin.lon, origin.lat],
            SOC_HUB_COORDS,
          ],
        };
        const dPath = pathGenerator(lineString as any);
        if (!dPath) return;

        arcsGroup
          .append('path')
          .datum(lineString)
          .attr('d', dPath)
          .attr('fill', 'none')
          .attr('stroke', SEVERITY_COLOR[origin.severity])
          .attr('stroke-width', origin.severity === 'Critical' ? 1.6 : 1.1)
          .attr('stroke-dasharray', '4,4')
          .attr('opacity', origin.severity === 'Critical' || origin.severity === 'High' ? 0.65 : 0.35);
      });

      // Plot SOC Hub marker
      if (hubPoint) {
        const hubG = mapLayer
          .append('g')
          .attr('transform', `translate(${hubPoint[0]}, ${hubPoint[1]})`);
        hubG
          .append('circle')
          .attr('r', 5)
          .attr('fill', '#10b981')
          .attr('stroke', '#ecfdf5')
          .attr('stroke-width', 1.5);
        hubG
          .append('circle')
          .attr('r', 10)
          .attr('fill', 'none')
          .attr('stroke', '#10b981')
          .attr('stroke-width', 1)
          .attr('stroke-dasharray', '2,2')
          .attr('opacity', 0.7);
      }
    }

    // Plot Threat / Scanned IP Origin Markers
    const pinsGroup = mapLayer.append('g').attr('class', 'geomap-pins');

    filteredOrigins.forEach((origin) => {
      // On orthographic globe, hide points on the back hemisphere
      if (projectionMode === 'orthographic') {
        const center: [number, number] = [-globeRotation[0], -globeRotation[1]];
        const dist = d3.geoDistance([origin.lon, origin.lat], center);
        if (dist > Math.PI / 2) return;
      }

      const coords = projection([origin.lon, origin.lat]);
      if (!coords) return;
      const [px, py] = coords;
      const color = SEVERITY_COLOR[origin.severity];
      const baseRadius = Math.min(11, Math.max(5, 4.5 + Math.sqrt(origin.eventCount) * 1.4));
      const isSelected = selectedOrigin?.ip === origin.ip;

      const pinG = pinsGroup
        .append('g')
        .attr('class', 'geomap-pin')
        .attr('data-ip', origin.ip)
        .attr('transform', `translate(${px}, ${py})`)
        .style('cursor', 'pointer')
        .on('mouseenter', () => setHoveredOrigin(origin))
        .on('mouseleave', () => setHoveredOrigin((curr) => (curr?.ip === origin.ip ? null : curr)))
        .on('click', () => setSelectedOrigin(origin));

      // Outer pulse ring for Critical / High
      if (origin.severity === 'Critical' || origin.severity === 'High' || isSelected) {
        pinG
          .append('circle')
          .attr('r', baseRadius * 2.1)
          .attr('fill', color)
          .attr('opacity', isSelected ? 0.35 : 0.18);
      }

      // Main severity halo
      pinG
        .append('circle')
        .attr('r', baseRadius)
        .attr('fill', color)
        .attr('fill-opacity', 0.42)
        .attr('stroke', color)
        .attr('stroke-width', isSelected ? 2.4 : 1.3);

      // Core center dot
      pinG
        .append('circle')
        .attr('r', 2.8)
        .attr('fill', '#ffffff');

      if (showLabels) {
        pinG
          .append('text')
          .attr('x', baseRadius + 5)
          .attr('y', 3)
          .attr('fill', '#e4e4e7')
          .attr('font-size', '10px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, monospace')
          .attr('font-weight', isSelected ? '700' : '600')
          .style('pointer-events', 'none')
          .text(`${origin.countryCode || 'IP'} · ${origin.ip}`);
      }
    });

    // Zoom / Pan for 2D projections; Drag-to-rotate + zoom for 3D Orthographic Globe
    if (projectionMode === 'orthographic') {
      zoomBehaviorRef.current = null;
      const dragBehavior = d3
        .drag<SVGSVGElement, unknown>()
        .on('drag', (event) => {
          const sensitivity = 0.45 / Math.sqrt(globeZoom);
          setGlobeRotation(([lon, lat]) => [
            lon + event.dx * sensitivity,
            Math.max(-75, Math.min(75, lat - event.dy * sensitivity)),
          ]);
        });
      svg.on('.zoom', null);
      svg.call(dragBehavior as any);
    } else {
      const applyCrispZoomScaling = (k: number) => {
        const invStroke = 1 / Math.sqrt(k);
        mapLayer.selectAll('.geomap-countries path').attr('stroke-width', 0.55 * invStroke);
        mapLayer.selectAll('.geomap-arcs path').attr('stroke-width', 1.25 * invStroke);
      };

      const zoomBehavior = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([1, 8])
        .translateExtent([
          [-width * 0.35, -height * 0.35],
          [width * 1.35, height * 1.35],
        ])
        .on('zoom', (event) => {
          currentTransformRef.current = event.transform;
          mapLayer.attr('transform', event.transform.toString());
          applyCrispZoomScaling(event.transform.k);
          setZoomScale(Math.round(event.transform.k * 100) / 100);
        });
      zoomBehaviorRef.current = zoomBehavior;
      svg.on('.drag', null);
      svg.call(zoomBehavior as any);

      // Preserve existing pan/zoom across marker selection or filter updates
      if (currentTransformRef.current.k !== 1 || currentTransformRef.current.x !== 0 || currentTransformRef.current.y !== 0) {
        svg.call(zoomBehavior.transform as any, currentTransformRef.current);
      }
    }
  }, [
    topology,
    containerWidth,
    projectionMode,
    globeRotation,
    globeZoom,
    filteredOrigins,
    countryStats,
    showArcs,
    showLabels,
    selectedOrigin,
  ]);

  const activeZoom = projectionMode === 'orthographic' ? globeZoom : zoomScale;
  const maxZoom = projectionMode === 'orthographic' ? 4 : 8;
  const minZoom = 1;

  const handleProjectionChange = (nextProj: MapProjectionMode) => {
    currentTransformRef.current = d3.zoomIdentity;
    setZoomScale(1);
    setGlobeZoom(1);
    setProjectionMode(nextProj);
  };

  const handleZoomIn = () => {
    if (projectionMode === 'orthographic') {
      setGlobeZoom((prev) => Math.min(4, Math.round(prev * 1.35 * 100) / 100));
      return;
    }
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(240).call(zoomBehaviorRef.current.scaleBy, 1.5);
  };

  const handleZoomOut = () => {
    if (projectionMode === 'orthographic') {
      setGlobeZoom((prev) => Math.max(1, Math.round((prev / 1.35) * 100) / 100));
      return;
    }
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(240).call(zoomBehaviorRef.current.scaleBy, 1 / 1.5);
  };

  const handleResetView = () => {
    if (projectionMode === 'orthographic') {
      setGlobeRotation([-15, -20]);
      setGlobeZoom(1);
      return;
    }
    currentTransformRef.current = d3.zoomIdentity;
    setZoomScale(1);
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(280)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const handlePlotCustomIps = async (e: React.FormEvent) => {
    e.preventDefault();
    const tokens = ipInput
      .split(/[\s,;]+/)
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
      .slice(0, 15);

    if (tokens.length === 0) {
      showToast('Enter one or more IPv4 addresses or hostnames to geolocate.', 'warning');
      return;
    }

    const newEntries: CustomTrackedTarget[] = [];
    for (const tok of tokens) {
      if (!customTargets.some((c) => c.ip.toLowerCase() === tok.toLowerCase())) {
        newEntries.push({
          ip: tok,
          label: `Manual Recon Target (${tok})`,
          severity: 'Info',
        });
      }
    }

    if (newEntries.length > 0) {
      setCustomTargets((prev) => [...newEntries, ...prev].slice(0, 40));
    }
    setIpInput('');
    await resolveBatchGeos(tokens, true);
    showToast(`Geolocated ${tokens.length} target(s) on the Global Threat Origin Map.`, 'success');
  };

  const handleRemoveCustomTarget = (ip: string) => {
    setCustomTargets((prev) => prev.filter((c) => c.ip !== ip));
    if (selectedOrigin?.ip === ip) setSelectedOrigin(null);
  };

  const handleExportGeoJson = () => {
    const geoJson = {
      type: 'FeatureCollection',
      generatedAt: new Date().toISOString(),
      features: filteredOrigins.map((o) => ({
        type: 'Feature',
        geometry: {
          type: 'Point',
          coordinates: [o.lon, o.lat],
        },
        properties: {
          ip: o.ip,
          country: o.country,
          countryCode: o.countryCode,
          city: o.city,
          severity: o.severity,
          eventCount: o.eventCount,
          sources: o.sources,
          signatures: o.signatures,
        },
      })),
    };
    const blob = new Blob([JSON.stringify(geoJson, null, 2)], { type: 'application/geo+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netsec-threat-origins-${new Date().toISOString().slice(0, 10)}.geojson`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported geolocated origins as GeoJSON.', 'success');
  };

  const renderSvgFallbackPng = async (): Promise<string> => {
    const svgEl = svgRef.current;
    if (!svgEl) throw new Error('Map SVG is not ready.');

    const rect = svgEl.getBoundingClientRect();
    const width = Math.max(640, Math.round(rect.width || containerWidth));
    const height = Math.max(340, Math.round(rect.height || 420));
    const scale = 2;

    const clonedSvg = svgEl.cloneNode(true) as SVGSVGElement;
    clonedSvg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clonedSvg.setAttribute('width', String(width));
    clonedSvg.setAttribute('height', String(height));

    const svgData = new XMLSerializer().serializeToString(clonedSvg);
    const svgBlob = new Blob([svgData], { type: 'image/svg+xml;charset=utf-8' });
    const svgUrl = URL.createObjectURL(svgBlob);

    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const image = new Image();
        image.onload = () => resolve(image);
        image.onerror = () => reject(new Error('Failed to rasterize map SVG.'));
        image.src = svgUrl;
      });

      const canvas = document.createElement('canvas');
      canvas.width = width * scale;
      canvas.height = height * scale;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas 2D context unavailable.');

      ctx.scale(scale, scale);
      ctx.fillStyle = '#09090b';
      ctx.fillRect(0, 0, width, height);
      ctx.drawImage(img, 0, 0, width, height);

      // Draw crisp legend badge in bottom-left for report clarity
      const legendItems = [
        { label: 'Critical', color: '#ef4444' },
        { label: 'High', color: '#f97316' },
        { label: 'Medium', color: '#f59e0b' },
        { label: 'Low', color: '#38bdf8' },
        { label: 'Scanned / Info', color: '#10b981' },
      ];
      ctx.fillStyle = 'rgba(24, 24, 27, 0.9)';
      ctx.strokeStyle = '#27272a';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(12, height - 38, 396, 26, 8);
      ctx.fill();
      ctx.stroke();

      ctx.font = '600 11px ui-sans-serif, system-ui, sans-serif';
      let cursorX = 24;
      for (const item of legendItems) {
        ctx.fillStyle = item.color;
        ctx.beginPath();
        ctx.arc(cursorX + 4, height - 25, 4, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = '#d4d4d8';
        ctx.fillText(item.label, cursorX + 13, height - 21);
        cursorX += ctx.measureText(item.label).width + 28;
      }

      return canvas.toDataURL('image/png');
    } finally {
      URL.revokeObjectURL(svgUrl);
    }
  };

  const handleDownloadMapImage = async () => {
    if (!wrapperRef.current || isExportingImage) return;
    setIsExportingImage(true);

    try {
      let dataUrl = '';

      try {
        const canvas = await html2canvas(wrapperRef.current, {
          backgroundColor: '#09090b',
          scale: 2,
          useCORS: true,
          logging: false,
          onclone: (clonedDoc) => {
            // Override Tailwind v4 oklch/oklab CSS variables with hex/rgba values so html2canvas v1.4 parses cleanly
            const styleEl = clonedDoc.createElement('style');
            styleEl.textContent = `
              [data-geomap-export-root="true"],
              [data-geomap-export-root="true"] * {
                --tw-ring-color: transparent !important;
                --tw-shadow-color: transparent !important;
              }
              [data-geomap-export-root="true"] {
                background-color: #09090b !important;
                border-color: #27272a !important;
                color: #f4f4f5 !important;
              }
              [data-geomap-export-legend="true"] {
                background-color: rgba(24, 24, 27, 0.92) !important;
                border-color: #27272a !important;
                color: #d4d4d8 !important;
              }
              [data-geomap-dot="critical"] { background-color: #ef4444 !important; }
              [data-geomap-dot="high"] { background-color: #f97316 !important; }
              [data-geomap-dot="medium"] { background-color: #f59e0b !important; }
              [data-geomap-dot="low"] { background-color: #38bdf8 !important; }
              [data-geomap-dot="info"] { background-color: #10b981 !important; }
              [data-geomap-swatch="threat-country"] { background-color: #3f1d24 !important; border-color: #7f1d1d !important; }
              [data-geomap-swatch="intel-country"] { background-color: #15342b !important; border-color: #065f46 !important; }
            `;
            clonedDoc.head.appendChild(styleEl);

            // Strip global stylesheets containing oklch() rules while preserving layout & SVG attributes
            clonedDoc.querySelectorAll('style').forEach((s) => {
              if (s !== styleEl && (s.textContent?.includes('oklch') || s.textContent?.includes('oklab'))) {
                s.textContent = s.textContent
                  .replace(/oklch\([^)]*\)/g, '#18181b')
                  .replace(/oklab\([^)]*\)/g, '#18181b');
              }
            });
          },
        });
        dataUrl = canvas.toDataURL('image/png');
      } catch {
        dataUrl = await renderSvgFallbackPng();
      }

      if (!dataUrl || !dataUrl.startsWith('data:image/png')) {
        dataUrl = await renderSvgFallbackPng();
      }

      const link = document.createElement('a');
      link.href = dataUrl;
      link.download = `global-threat-origin-map-${projectionMode}-${new Date().toISOString().slice(0, 10)}.png`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);

      showToast('Downloaded Global Threat Origin Map as PNG.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to export map image.', 'error');
    } finally {
      setIsExportingImage(false);
    }
  };

  const criticalHighTotal = useMemo(
    () => plottedOrigins.filter((o) => o.severity === 'Critical' || o.severity === 'High').length,
    [plottedOrigins]
  );

  return (
    <div data-testid="global-threat-origin-map" className="space-y-6">
      {/* Header Banner */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="p-3 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-500 shrink-0">
              <Globe size={24} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100">
                  Global Threat Origin Map
                </h3>
                <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">
                  d3-geo + MaxMind GeoIP
                </span>
                {lastResolvedAt && (
                  <span className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                    Synced {lastResolvedAt}
                  </span>
                )}
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
                Interactive geospatial visualization of detected threat origins, SIEM logs, active CIDR scope scans, and manually plotted reconnaissance IPs using D3-Geo cartographic projections.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                loadIndexedDbSeeds();
                resolveBatchGeos(uniqueTargetList, true);
              }}
              disabled={isResolvingGeo}
              data-testid="geomap-refresh-btn"
              className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw size={14} className={isResolvingGeo ? 'animate-spin' : ''} />
              {isResolvingGeo ? 'Geolocating...' : 'Sync & Re-Locate'}
            </button>
            <button
              type="button"
              onClick={handleDownloadMapImage}
              disabled={isExportingImage}
              data-testid="geomap-download-png-btn"
              className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-60 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5 transition-colors"
            >
              {isExportingImage ? (
                <Loader2 size={14} className="animate-spin" />
              ) : (
                <ImageDown size={14} />
              )}
              {isExportingImage ? 'Exporting PNG...' : 'Download Map Image'}
            </button>
            <button
              type="button"
              onClick={handleExportGeoJson}
              className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1.5 transition-colors"
            >
              <Download size={14} />
              Export GeoJSON
            </button>
          </div>
        </div>

        {/* KPI Summary Row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Mapped Origins
            </div>
            <div className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
              {plottedOrigins.length}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {unmappedCount > 0 ? `${unmappedCount} private/RFC5737 excluded` : 'All public IPs resolved'}
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Critical / High Origins
            </div>
            <div className="text-2xl font-bold font-mono text-red-500 mt-1">
              {criticalHighTotal}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              Active threat sources plotted
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Distinct Countries
            </div>
            <div className="text-2xl font-bold font-mono text-sky-500 mt-1">
              {countryStats.length}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {countryStats[0] ? `Top: ${countryStats[0].country}` : 'Awaiting geo data'}
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
              Active Projection
            </div>
            <div className="text-sm font-bold text-zinc-900 dark:text-zinc-100 mt-2 flex items-center gap-1.5">
              <Compass size={15} className="text-emerald-500" />
              {projectionMode === 'naturalEarth'
                ? 'Natural Earth (d3-geo)'
                : projectionMode === 'mercator'
                ? 'Mercator (d3-geo)'
                : '3D Orthographic Globe'}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {projectionMode === 'orthographic' ? 'Drag globe to rotate' : 'Scroll or drag to zoom/pan'}
            </div>
          </div>
        </div>

        {/* Manual IP / Hostname Plot Form */}
        <form
          onSubmit={handlePlotCustomIps}
          className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-1"
        >
          <div className="relative flex-1">
            <Search
              size={14}
              className="absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none"
            />
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              data-testid="geomap-ip-input"
              placeholder="Plot IP(s) or hostnames on map (e.g. 45.33.32.156, 208.67.222.222, cloudflare.com)"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl pl-9 pr-4 py-2.5 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <button
            type="submit"
            data-testid="geomap-plot-btn"
            disabled={isResolvingGeo}
            className="px-4 py-2.5 rounded-xl text-xs font-bold bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950 hover:opacity-90 disabled:opacity-50 flex items-center justify-center gap-1.5 shrink-0"
          >
            <Plus size={14} /> Plot on Map
          </button>
        </form>
      </div>

      {/* Main Map Canvas & Controls */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-5 shadow-sm space-y-4">
        {/* Filter & Projection Toolbar */}
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-1.5">
            {(['All', 'Threats', 'SIEM Syslog', 'Scanned', 'Intel'] as const).map((src) => (
              <button
                key={src}
                type="button"
                data-testid={`geomap-filter-${src.toLowerCase().replace(/\s+/g, '-')}`}
                onClick={() => setSourceFilter(src)}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold border transition-colors ${
                  sourceFilter === src
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
                    : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200 dark:hover:bg-zinc-700'
                }`}
              >
                {src === 'All'
                  ? 'All Origins'
                  : src === 'Threats'
                  ? 'Detected Threats'
                  : src === 'SIEM Syslog'
                  ? `SIEM Syslog (${siemSyslogSeeds.length})`
                  : src === 'Scanned'
                  ? 'Scanned & Scope'
                  : 'Intel & Custom'}
              </button>
            ))}

            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as any)}
              className="bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl px-2.5 py-1.5 text-xs font-semibold text-zinc-700 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Info">Scanned / Info</option>
            </select>

            {selectedCountryCode && (
              <button
                type="button"
                onClick={() => setSelectedCountryCode(null)}
                className="px-2.5 py-1.5 rounded-xl text-xs font-semibold bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30 flex items-center gap-1"
              >
                Country: {selectedCountryCode} ×
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-xl bg-zinc-100 dark:bg-zinc-800 p-0.5 border border-zinc-200 dark:border-zinc-700">
              {(
                [
                  { id: 'naturalEarth', label: 'Natural Earth' },
                  { id: 'mercator', label: 'Mercator' },
                  { id: 'orthographic', label: 'Globe' },
                ] as const
              ).map((proj) => (
                <button
                  key={proj.id}
                  type="button"
                  data-testid={`geomap-proj-${proj.id}`}
                  onClick={() => handleProjectionChange(proj.id)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors ${
                    projectionMode === proj.id
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                  }`}
                >
                  {proj.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setShowArcs((v) => !v)}
              className={`px-2.5 py-1.5 rounded-xl text-[11px] font-semibold border transition-colors flex items-center gap-1 ${
                showArcs
                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 border-zinc-200 dark:border-zinc-700'
              }`}
            >
              <Navigation size={12} /> Arcs
            </button>

            <button
              type="button"
              onClick={() => setShowLabels((v) => !v)}
              className={`px-2.5 py-1.5 rounded-xl text-[11px] font-semibold border transition-colors ${
                showLabels
                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 border-zinc-200 dark:border-zinc-700'
              }`}
            >
              Labels
            </button>

            <button
              type="button"
              onClick={handleResetView}
              title="Reset Map View"
              className="px-2.5 py-1.5 rounded-xl text-[11px] font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 flex items-center gap-1 transition-colors"
            >
              <RotateCcw size={12} /> Reset View
            </button>
          </div>
        </div>

        {/* SVG Map Container */}
        <div
          ref={wrapperRef}
          data-geomap-export-root="true"
          className="relative rounded-2xl overflow-hidden bg-zinc-950 border border-zinc-800"
        >
          <svg
            ref={svgRef}
            data-testid="geomap-svg"
            className="block w-full select-none"
          />

          {/* Hover Tooltip Overlay */}
          {hoveredOrigin && (
            <div
              data-html2canvas-ignore="true"
              className="absolute top-3 left-3 z-20 pointer-events-none bg-zinc-900/95 backdrop-blur-md border border-zinc-700 rounded-xl p-3 text-xs text-zinc-100 shadow-2xl max-w-xs space-y-1"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-bold text-sm">{hoveredOrigin.ip}</span>
                <span
                  className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${SEVERITY_BADGE[hoveredOrigin.severity]}`}
                >
                  {hoveredOrigin.severity}
                </span>
              </div>
              <div className="text-zinc-300 flex items-center gap-1.5">
                <MapPin size={12} className="text-emerald-400 shrink-0" />
                {hoveredOrigin.city}, {hoveredOrigin.country} ({hoveredOrigin.countryCode})
              </div>
              <div className="text-[11px] font-mono text-zinc-400">
                Coords: {hoveredOrigin.lat.toFixed(3)}, {hoveredOrigin.lon.toFixed(3)} · {hoveredOrigin.eventCount} event(s)
              </div>
              {hoveredOrigin.signatures[0] && (
                <div className="text-[11px] text-zinc-300 truncate pt-0.5">
                  {hoveredOrigin.signatures[0]}
                </div>
              )}
            </div>
          )}

          {/* Interactive On-Map Zoom Controls (+ / - / Reset) */}
          <div
            data-testid="geomap-zoom-controls"
            data-html2canvas-ignore="true"
            className="absolute bottom-3 right-3 z-20 flex flex-col items-center bg-zinc-900/90 backdrop-blur-md border border-zinc-700/80 rounded-xl shadow-xl overflow-hidden"
          >
            <button
              type="button"
              data-testid="geomap-zoom-in"
              onClick={handleZoomIn}
              disabled={activeZoom >= maxZoom - 0.01}
              aria-label="Zoom in"
              title="Zoom In (+)"
              className="w-9 h-9 flex items-center justify-center text-zinc-200 hover:text-white hover:bg-zinc-800 disabled:opacity-35 disabled:hover:bg-transparent transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              <Plus size={16} />
            </button>
            <div
              data-testid="geomap-zoom-level"
              className="w-full py-1 px-1.5 text-center font-mono text-[10px] font-bold text-emerald-400 bg-zinc-950/70 border-y border-zinc-800 select-none tabular-nums"
              title="Current zoom level"
            >
              {Math.round(activeZoom * 100)}%
            </div>
            <button
              type="button"
              data-testid="geomap-zoom-out"
              onClick={handleZoomOut}
              disabled={activeZoom <= minZoom + 0.01}
              aria-label="Zoom out"
              title="Zoom Out (-)"
              className="w-9 h-9 flex items-center justify-center text-zinc-200 hover:text-white hover:bg-zinc-800 disabled:opacity-35 disabled:hover:bg-transparent transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              <Minus size={16} />
            </button>
            <button
              type="button"
              data-testid="geomap-zoom-reset"
              onClick={handleResetView}
              disabled={activeZoom <= minZoom + 0.01 && projectionMode !== 'orthographic'}
              aria-label="Reset zoom"
              title="Reset Map Zoom & Position"
              className="w-9 h-8 flex items-center justify-center text-zinc-400 hover:text-emerald-400 hover:bg-zinc-800 disabled:opacity-35 disabled:hover:bg-transparent border-t border-zinc-800 transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              <RotateCcw size={13} />
            </button>
          </div>

          {/* Interactive Map Legend Overlay */}
          <div
            data-testid="geomap-legend-overlay"
            data-geomap-export-legend="true"
            className="absolute bottom-3 left-3 z-20 bg-zinc-900/92 backdrop-blur-md border border-zinc-700/80 rounded-xl shadow-2xl text-zinc-200 max-w-[calc(100%-5rem)]"
          >
            <div className="flex items-center justify-between gap-3 px-3 py-2 border-b border-zinc-800/90">
              <div className="flex items-center gap-1.5">
                <Layers size={12} className="text-emerald-400 shrink-0" />
                <span className="text-[10px] font-bold uppercase tracking-wider text-zinc-300">
                  Threat Origin Legend
                </span>
                {severityFilter !== 'All' && (
                  <button
                    type="button"
                    data-html2canvas-ignore="true"
                    onClick={() => setSeverityFilter('All')}
                    className="ml-1 px-1.5 py-0.5 rounded text-[9px] font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 hover:bg-emerald-500/25 transition-colors"
                  >
                    Show All
                  </button>
                )}
              </div>
              <button
                type="button"
                data-testid="geomap-legend-toggle"
                data-html2canvas-ignore="true"
                onClick={() => setIsLegendExpanded((prev) => !prev)}
                aria-label={isLegendExpanded ? 'Collapse map legend' : 'Expand map legend'}
                title={isLegendExpanded ? 'Collapse Legend' : 'Expand Legend'}
                className="p-0.5 rounded text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 transition-colors"
              >
                {isLegendExpanded ? <ChevronDown size={13} /> : <ChevronUp size={13} />}
              </button>
            </div>

            {isLegendExpanded ? (
              <div className="p-2.5 space-y-2">
                {/* Severity Color Key (click to isolate severity on map) */}
                <div className="flex flex-wrap items-center gap-1.5">
                  {LEGEND_SEVERITY_ITEMS.map((item) => {
                    const count = legendSeverityCounts[item.severity];
                    const isActive = severityFilter === item.severity;
                    const isDimmed = severityFilter !== 'All' && !isActive;

                    return (
                      <button
                        key={item.severity}
                        type="button"
                        data-testid={`geomap-legend-item-${item.severity.toLowerCase()}`}
                        onClick={() =>
                          setSeverityFilter((prev) => (prev === item.severity ? 'All' : item.severity))
                        }
                        title={`${item.label}: ${item.description} — click to filter`}
                        className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-lg border text-[11px] transition-all cursor-pointer ${
                          isActive
                            ? 'bg-zinc-800 border-emerald-500/50 text-white shadow-sm'
                            : isDimmed
                            ? 'bg-zinc-950/40 border-zinc-800/70 text-zinc-500 hover:text-zinc-300 hover:border-zinc-700'
                            : 'bg-zinc-950/60 border-zinc-800 text-zinc-200 hover:border-zinc-600'
                        }`}
                      >
                        <span
                          data-geomap-dot={item.exportKey}
                          className={`w-2.5 h-2.5 rounded-full shrink-0 ${item.dotClass} ${item.ringClass || ''}`}
                        />
                        <span className="font-semibold">{item.label}</span>
                        <span className="text-[10px] text-zinc-400 hidden sm:inline">
                          · {item.description}
                        </span>
                        <span className="font-mono text-[10px] font-bold px-1 rounded bg-zinc-800/90 text-zinc-300 tabular-nums">
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {/* Map Region Shading & Marker Symbology Key */}
                <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 pt-1.5 border-t border-zinc-800/80 text-[10px] text-zinc-400">
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      data-geomap-swatch="threat-country"
                      className="w-3 h-2.5 rounded-xs bg-[#3f1d24] border border-red-900/80 shrink-0"
                    />
                    High/Critical Origin Country
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      data-geomap-swatch="intel-country"
                      className="w-3 h-2.5 rounded-xs bg-[#15342b] border border-emerald-900/80 shrink-0"
                    />
                    Scanned / Intel Country
                  </span>
                  {showArcs && (
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 border border-emerald-100 ring-2 ring-emerald-500/40 shrink-0" />
                      SOC Collector Hub
                    </span>
                  )}
                  <span className="text-zinc-500">
                    Halo size scales with event volume · Click severity to filter
                  </span>
                </div>
              </div>
            ) : (
              <div className="px-3 py-1.5 flex flex-wrap items-center gap-2.5 text-[10px] text-zinc-300">
                {LEGEND_SEVERITY_ITEMS.map((item) => (
                  <span key={item.severity} className="inline-flex items-center gap-1">
                    <span
                      data-geomap-dot={item.exportKey}
                      className={`w-2 h-2 rounded-full ${item.dotClass}`}
                    />
                    {item.label}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Selected Origin Inspector Bar */}
        {selectedOrigin && (
          <div
            data-testid="geomap-selected-inspector"
            className="bg-zinc-50 dark:bg-zinc-950 border border-emerald-500/35 rounded-2xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
          >
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <Crosshair size={16} className="text-emerald-500 shrink-0" />
                <span className="font-mono font-bold text-sm text-zinc-900 dark:text-zinc-100">
                  {selectedOrigin.ip}
                </span>
                <span
                  className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-md border ${SEVERITY_BADGE[selectedOrigin.severity]}`}
                >
                  {selectedOrigin.severity}
                </span>
                <span className="text-xs text-zinc-500 dark:text-zinc-400">
                  {selectedOrigin.city}, {selectedOrigin.country} ({selectedOrigin.countryCode}) &middot;{' '}
                  <span className="font-mono">
                    {selectedOrigin.lat.toFixed(3)}, {selectedOrigin.lon.toFixed(3)}
                  </span>
                </span>
              </div>
              <div className="text-xs text-zinc-600 dark:text-zinc-400">
                <strong>Signals ({selectedOrigin.eventCount}):</strong>{' '}
                {selectedOrigin.signatures.join(' · ') || 'Tracked network origin'}
              </div>
              <div className="text-[11px] text-zinc-500">
                Sources: {selectedOrigin.sources.join(', ')} · Timezone: {selectedOrigin.timezone}
                {selectedOrigin.ports.length > 0 && ` · Ports: ${selectedOrigin.ports.join(', ')}`}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() =>
                  inspectIp(
                    selectedOrigin.ip,
                    `Threat Origin Map (${selectedOrigin.city}, ${selectedOrigin.country} · ${selectedOrigin.severity})`
                  )
                }
                className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white flex items-center gap-1.5"
              >
                <Crosshair size={13} /> Inspect &amp; EDL Block
              </button>
              {onPivotTool && (
                <>
                  <button
                    type="button"
                    onClick={() => onPivotTool('osint', selectedOrigin.ip)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white flex items-center gap-1.5"
                  >
                    <Radar size={13} /> OSINT Lookup
                  </button>
                  <button
                    type="button"
                    onClick={() => onPivotTool('nmap', selectedOrigin.ip)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5"
                  >
                    <Server size={13} /> Nmap Scan
                  </button>
                  <button
                    type="button"
                    onClick={() => onPivotTool('secmon_ping', selectedOrigin.ip)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5"
                  >
                    <Activity size={13} /> Ping
                  </button>
                  <button
                    type="button"
                    onClick={() => onPivotTool('ipcalc', selectedOrigin.ip)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5"
                  >
                    <Calculator size={13} /> IP Calc
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => setSelectedOrigin(null)}
                className="px-2.5 py-1.5 rounded-xl text-xs text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Country Density Breakdown + Geolocated Origins Table */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Top Countries Card */}
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Layers size={16} className="text-emerald-500" />
              Top Origin Countries
            </h4>
            {selectedCountryCode && (
              <button
                type="button"
                onClick={() => setSelectedCountryCode(null)}
                className="text-[11px] text-emerald-500 hover:underline font-semibold"
              >
                Show All
              </button>
            )}
          </div>

          <div className="space-y-2">
            {countryStats.length === 0 ? (
              <p className="text-xs text-zinc-500 py-4 text-center">No geolocated origins yet.</p>
            ) : (
              countryStats.map((c) => {
                const isSelected = selectedCountryCode === c.countryCode;
                const pct = Math.max(
                  8,
                  Math.round((c.ipCount / Math.max(1, plottedOrigins.length)) * 100)
                );
                return (
                  <button
                    key={c.countryCode || c.country}
                    type="button"
                    onClick={() =>
                      setSelectedCountryCode((prev) =>
                        prev === c.countryCode ? null : c.countryCode
                      )
                    }
                    className={`w-full text-left p-2.5 rounded-xl border transition-colors space-y-1.5 ${
                      isSelected
                        ? 'bg-emerald-500/10 border-emerald-500/40'
                        : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-zinc-800 dark:text-zinc-200 truncate">
                        {c.country}{' '}
                        <span className="font-mono text-[10px] text-zinc-400">
                          ({c.countryCode})
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-zinc-500 shrink-0">
                        {c.ipCount} IP{c.ipCount === 1 ? '' : 's'}
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          c.criticalHighCount > 0 ? 'bg-red-500' : 'bg-emerald-500'
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Origin Ledger Table */}
        <div className="lg:col-span-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert size={16} className="text-red-500" />
              Geolocated Threat &amp; Scanned IP Origins ({filteredOrigins.length})
            </h4>
            <span className="text-[11px] text-zinc-500">
              Click any row to inspect &amp; pivot
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-[10px] uppercase tracking-wider text-zinc-500">
                  <th className="py-2 pr-3">IP Address</th>
                  <th className="py-2 px-3">Location</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Origin Source</th>
                  <th className="py-2 pl-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80">
                {filteredOrigins.map((origin) => {
                  const isCustom = customTargets.some((c) => c.ip === origin.ip);
                  return (
                    <tr
                      key={origin.ip}
                      data-testid={`geomap-row-${origin.ip}`}
                      onClick={() => setSelectedOrigin(origin)}
                      className={`cursor-pointer transition-colors ${
                        selectedOrigin?.ip === origin.ip
                          ? 'bg-emerald-500/10'
                          : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                      }`}
                    >
                      <td className="py-2.5 pr-3 font-mono font-bold text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                        {origin.ip}
                      </td>
                      <td className="py-2.5 px-3 text-zinc-600 dark:text-zinc-300">
                        <div>
                          {origin.city}, {origin.country}
                        </div>
                        <div className="text-[10px] font-mono text-zinc-400">
                          {origin.lat.toFixed(2)}, {origin.lon.toFixed(2)}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-md border ${SEVERITY_BADGE[origin.severity]}`}
                        >
                          {origin.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-zinc-500 dark:text-zinc-400">
                        <div className="truncate max-w-[200px]" title={origin.signatures.join(', ')}>
                          {origin.signatures[0] || origin.sources[0]}
                        </div>
                        <div className="text-[10px] text-zinc-400">
                          {origin.sources.join(' · ')}
                        </div>
                      </td>
                      <td className="py-2.5 pl-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {onPivotTool && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onPivotTool('osint', origin.ip);
                              }}
                              title="Investigate in OSINT Hub"
                              className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/20 text-zinc-600 dark:text-zinc-300 hover:text-emerald-500 text-[10px] font-semibold"
                            >
                              OSINT
                            </button>
                          )}
                          {isCustom && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleRemoveCustomTarget(origin.ip);
                              }}
                              title="Remove custom tracked IP"
                              className="p-1 rounded-lg text-zinc-400 hover:text-red-500"
                            >
                              <Trash2 size={13} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {filteredOrigins.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-zinc-500">
                      No geolocated origins match the active filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
