import React, { useMemo, useState } from 'react';
import {
  Server,
  Cpu,
  Layers,
  Tag,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Copy,
  Check,
  Search,
  Download,
  FileCode2,
  RotateCcw,
  ArrowRight,
  Clock,
  Route,
  Monitor,
  Wifi,
} from 'lucide-react';
import { clsx } from 'clsx';
import {
  parseNmapOutput,
  NmapHostResult,
  NmapCpeEntry,
} from '../utils/nmapParser';
import { downloadJson } from '../utils/export';

interface NmapHostSummaryCardsProps {
  rawOutput: string;
  onInspectHostPorts?: (hostIndex: number) => void;
}

type HostCardFilter = 'all' | 'up' | 'fingerprinted';

function detectOsFamily(host: NmapHostResult): { label: string; tone: 'emerald' | 'sky' | 'amber' | 'violet' | 'zinc' } {
  const combined = `${host.os || ''} ${host.osRunning || ''} ${host.serviceInfo || ''} ${(host.osCpes || []).join(' ')}`.toLowerCase();
  if (!combined.trim() || combined.includes('unavailable')) {
    return { label: 'OS Undetected', tone: 'zinc' };
  }
  if (combined.includes('linux') || combined.includes('ubuntu') || combined.includes('debian') || combined.includes('centos') || combined.includes('redhat') || combined.includes('alpine')) {
    return { label: 'Linux', tone: 'emerald' };
  }
  if (combined.includes('windows') || combined.includes('microsoft')) {
    return { label: 'Windows', tone: 'sky' };
  }
  if (combined.includes('freebsd') || combined.includes('openbsd') || combined.includes('netbsd')) {
    return { label: 'BSD', tone: 'amber' };
  }
  if (combined.includes('mac os') || combined.includes('macos') || combined.includes('darwin') || combined.includes('apple')) {
    return { label: 'macOS / Darwin', tone: 'violet' };
  }
  if (combined.includes('cisco') || combined.includes('juniper') || combined.includes('mikrotik') || combined.includes('router')) {
    return { label: 'Network OS', tone: 'amber' };
  }
  return { label: 'Detected OS', tone: 'emerald' };
}

function getCpePartBadge(part: NmapCpeEntry['part']) {
  switch (part) {
    case 'o':
      return {
        label: 'OS',
        className: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
      };
    case 'h':
      return {
        label: 'HW',
        className: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
      };
    default:
      return {
        label: 'APP',
        className: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
      };
  }
}

function formatCpeLabel(cpe: NmapCpeEntry): string {
  const vendor = cpe.vendor.replace(/_/g, ' ');
  const product = cpe.product.replace(/_/g, ' ');
  return cpe.version ? `${vendor} ${product} ${cpe.version}` : `${vendor} ${product}`;
}

export default function NmapHostSummaryCards({
  rawOutput,
  onInspectHostPorts,
}: NmapHostSummaryCardsProps) {
  const [customRawInput, setCustomRawInput] = useState('');
  const [usingCustomRaw, setUsingCustomRaw] = useState(false);
  const [showPasteBox, setShowPasteBox] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterMode, setFilterMode] = useState<HostCardFilter>('all');
  const [copiedCpe, setCopiedCpe] = useState<string | null>(null);

  const effectiveRaw = usingCustomRaw ? customRawInput : rawOutput;

  const parsed = useMemo(() => parseNmapOutput(effectiveRaw || ''), [effectiveRaw]);

  const metrics = useMemo(() => {
    let hostsUp = 0;
    let osFingerprinted = 0;
    let versionedServices = 0;
    const uniqueCpes = new Set<string>();

    for (const h of parsed.hosts) {
      if (h.status === 'up') hostsUp += 1;
      const hasRealOs = Boolean(
        (h.os && !/unavailable/i.test(h.os)) ||
          h.osRunning ||
          (h.osGuesses && h.osGuesses.length > 0)
      );
      if (hasRealOs) osFingerprinted += 1;

      for (const p of h.ports) {
        if (p.state === 'open' && p.version && p.version.trim()) {
          versionedServices += 1;
        }
      }
      for (const c of h.cpes || []) {
        uniqueCpes.add(c.uri.toLowerCase());
      }
    }

    return {
      totalHosts: parsed.hosts.length,
      hostsUp,
      osFingerprinted,
      versionedServices,
      uniqueCpes: uniqueCpes.size,
    };
  }, [parsed]);

  const filteredHosts = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return parsed.hosts
      .map((host, originalIndex) => ({ host, originalIndex }))
      .filter(({ host }) => {
        if (filterMode === 'up' && host.status !== 'up') return false;
        if (filterMode === 'fingerprinted') {
          const hasSignal =
            Boolean(host.os && !/unavailable/i.test(host.os)) ||
            Boolean(host.osRunning) ||
            (host.osGuesses?.length || 0) > 0 ||
            (host.cpes?.length || 0) > 0;
          if (!hasSignal) return false;
        }
        if (!q) return true;
        return (
          host.host.toLowerCase().includes(q) ||
          (host.ip || '').toLowerCase().includes(q) ||
          (host.hostname || '').toLowerCase().includes(q) ||
          (host.os || '').toLowerCase().includes(q) ||
          (host.osRunning || '').toLowerCase().includes(q) ||
          (host.deviceType || '').toLowerCase().includes(q) ||
          (host.serviceInfo || '').toLowerCase().includes(q) ||
          (host.cpes || []).some((c) => c.uri.toLowerCase().includes(q)) ||
          host.ports.some(
            (p) =>
              String(p.port).includes(q) ||
              p.service.toLowerCase().includes(q) ||
              (p.version || '').toLowerCase().includes(q)
          )
        );
      });
  }, [parsed.hosts, searchTerm, filterMode]);

  const handleCopyCpe = async (uri: string) => {
    try {
      await navigator.clipboard.writeText(uri);
      setCopiedCpe(uri);
      window.setTimeout(() => {
        setCopiedCpe((prev) => (prev === uri ? null : prev));
      }, 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  const handleExportSummaryJson = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      source: usingCustomRaw ? 'custom-raw-input' : 'live-nmap-scan',
      metrics,
      hosts: parsed.hosts.map((h) => ({
        host: h.host,
        hostname: h.hostname,
        ip: h.ip,
        status: h.status,
        latency: h.latency,
        macAddress: h.macAddress,
        osFingerprinting: {
          osDetails: h.os,
          running: h.osRunning,
          guesses: h.osGuesses || [],
          deviceType: h.deviceType,
          networkDistance: h.networkDistance,
          uptime: h.uptime,
          serviceInfo: h.serviceInfo,
        },
        openServices: h.ports
          .filter((p) => p.state === 'open')
          .map((p) => ({
            port: p.port,
            protocol: p.protocol,
            service: p.service,
            version: p.version || null,
          })),
        cpes: h.cpes || [],
      })),
    };
    downloadJson(payload, `nmap-host-summary-cards-${new Date().toISOString().slice(0, 10)}`);
  };

  return (
    <div data-testid="nmap-host-cards-panel" className="space-y-5">
      {/* Top Aggregate KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
          <div className="text-xs text-zinc-500 flex items-center justify-between">
            <span>Hosts Profiled</span>
            <Server size={13} className="text-emerald-500" />
          </div>
          <div
            data-testid="nmap-cards-hosts-count"
            className="text-xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-1"
          >
            {metrics.hostsUp}
            <span className="text-xs font-normal text-zinc-500"> / {metrics.totalHosts} up</span>
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
          <div className="text-xs text-zinc-500 flex items-center justify-between">
            <span>OS Fingerprinted</span>
            <Cpu size={13} className="text-sky-500" />
          </div>
          <div
            data-testid="nmap-cards-os-count"
            className="text-xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400 mt-1"
          >
            {metrics.osFingerprinted}
            <span className="text-xs font-normal text-zinc-500">
              {' '}
              {metrics.osFingerprinted === 1 ? 'host' : 'hosts'}
            </span>
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
          <div className="text-xs text-zinc-500 flex items-center justify-between">
            <span>Versioned Services</span>
            <Layers size={13} className="text-emerald-500" />
          </div>
          <div
            data-testid="nmap-cards-services-count"
            className="text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1"
          >
            {metrics.versionedServices}
            <span className="text-xs font-normal text-zinc-500"> banners</span>
          </div>
        </div>

        <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
          <div className="text-xs text-zinc-500 flex items-center justify-between">
            <span>CPE Identifiers</span>
            <Tag size={13} className="text-amber-500" />
          </div>
          <div
            data-testid="nmap-cards-cpe-count"
            className="text-xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1"
          >
            {metrics.uniqueCpes}
            <span className="text-xs font-normal text-zinc-500"> unique</span>
          </div>
        </div>
      </div>

      {/* Controls & Optional Custom Raw Output Analyzer */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
        <div className="flex flex-col sm:flex-row gap-2 flex-1">
          <div className="relative flex-1">
            <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
            <input
              type="text"
              data-testid="nmap-cards-search"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search host cards by IP, hostname, OS, service version, or CPE..."
              className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs">
            {(
              [
                { id: 'all', label: `All (${parsed.hosts.length})` },
                { id: 'up', label: `Up (${metrics.hostsUp})` },
                { id: 'fingerprinted', label: 'OS / CPE' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setFilterMode(opt.id)}
                className={clsx(
                  'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap font-mono tabular-nums',
                  filterMode === opt.id
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            data-testid="nmap-cards-paste-toggle"
            onClick={() => {
              setShowPasteBox((prev) => !prev);
              if (!showPasteBox && !customRawInput && rawOutput) {
                setCustomRawInput(rawOutput);
              }
            }}
            className={clsx(
              'px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap',
              showPasteBox || usingCustomRaw
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/35'
                : 'text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800'
            )}
          >
            <FileCode2 size={13} />
            {usingCustomRaw ? 'Custom Raw Active' : 'Paste Raw Nmap'}
          </button>

          {usingCustomRaw && (
            <button
              type="button"
              data-testid="nmap-cards-reset-raw"
              onClick={() => {
                setUsingCustomRaw(false);
                setShowPasteBox(false);
              }}
              className="px-2.5 py-1.5 text-xs text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 border border-zinc-200 dark:border-zinc-700 rounded-lg inline-flex items-center gap-1 whitespace-nowrap"
            >
              <RotateCcw size={12} /> Use Live Scan
            </button>
          )}

          <button
            type="button"
            data-testid="nmap-cards-export-json"
            disabled={parsed.hosts.length === 0}
            onClick={handleExportSummaryJson}
            className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1 disabled:opacity-40 whitespace-nowrap"
          >
            <Download size={13} /> Export JSON
          </button>
        </div>
      </div>

      {/* Optional Raw Output Paste Drawer */}
      {showPasteBox && (
        <div
          data-testid="nmap-cards-paste-drawer"
          className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-2.5"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <label htmlFor="nmap-cards-raw-textarea" className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              Visualize Custom Raw Nmap Output (supports OS details, Aggressive OS guesses, OS CPE, Service Info &amp; Version tables)
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                data-testid="nmap-cards-apply-raw"
                onClick={() => setUsingCustomRaw(true)}
                disabled={!customRawInput.trim()}
                className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded-lg transition-colors disabled:opacity-40"
              >
                Parse &amp; Render Cards
              </button>
            </div>
          </div>
          <textarea
            id="nmap-cards-raw-textarea"
            data-testid="nmap-cards-raw-textarea"
            rows={6}
            value={customRawInput}
            onChange={(e) => {
              setCustomRawInput(e.target.value);
              if (usingCustomRaw) setUsingCustomRaw(true);
            }}
            placeholder="Paste raw Nmap scan output (e.g. Nmap scan report for ... PORT STATE SERVICE VERSION ... OS details: ... OS CPE: cpe:/o:...)"
            className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg p-3 text-xs font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:border-emerald-500"
          />
        </div>
      )}

      {/* Structured Host Summary Cards */}
      {filteredHosts.length === 0 ? (
        <div className="p-10 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl text-xs text-zinc-500 space-y-1">
          <Server size={24} className="mx-auto text-zinc-400 mb-1" />
          <div className="font-medium text-zinc-800 dark:text-zinc-200">
            {parsed.hosts.length === 0
              ? 'No Nmap host reports found in raw output.'
              : 'No host summary cards match your current search or filter.'}
          </div>
          <div>
            {parsed.hosts.length === 0
              ? 'Run an Nmap scan or paste raw Nmap output containing "Nmap scan report for ..." lines.'
              : 'Try clearing the search query or switching to All hosts.'}
          </div>
        </div>
      ) : (
        <div
          data-testid="nmap-host-cards-grid"
          className={clsx(
            'grid gap-4',
            filteredHosts.length > 1 ? 'grid-cols-1 xl:grid-cols-2' : 'grid-cols-1'
          )}
        >
          {filteredHosts.map(({ host, originalIndex }) => {
            const openPorts = host.ports.filter((p) => p.state === 'open');
            const filteredPortsCount = host.ports.filter((p) => p.state === 'filtered').length;
            const closedPortsCount = host.ports.filter((p) => p.state === 'closed').length;
            const totalListedPorts = Math.max(1, openPorts.length + filteredPortsCount + closedPortsCount);

            const osFamily = detectOsFamily(host);
            const cpes = host.cpes || [];
            const osGuesses = host.osGuesses || [];
            const hasExplicitOs = Boolean(host.os && !/unavailable/i.test(host.os));

            return (
              <article
                key={`${host.host}-${originalIndex}`}
                data-testid="nmap-host-summary-card"
                className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden flex flex-col"
              >
                {/* Card Header: Host Identity & Reachability */}
                <div className="px-5 py-4 bg-zinc-50/80 dark:bg-zinc-950/70 border-b border-zinc-200 dark:border-zinc-800 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={clsx(
                            'inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase border',
                            host.status === 'up'
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                              : host.status === 'down'
                              ? 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30'
                              : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border-zinc-300 dark:border-zinc-700'
                          )}
                        >
                          {host.status === 'up' ? (
                            <CheckCircle2 size={11} />
                          ) : host.status === 'down' ? (
                            <XCircle size={11} />
                          ) : (
                            <HelpCircle size={11} />
                          )}
                          {host.status}
                        </span>
                        <h4 className="font-mono font-semibold text-sm text-zinc-900 dark:text-zinc-100 truncate">
                          {host.hostname || host.ip || host.host}
                        </h4>
                        {host.hostname && host.ip && (
                          <span className="text-xs font-mono tabular-nums text-zinc-500">({host.ip})</span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-zinc-500 tabular-nums">
                        {host.latency && (
                          <span className="inline-flex items-center gap-1">
                            <Clock size={11} className="text-zinc-400" />
                            {host.latency} latency
                          </span>
                        )}
                        {host.macAddress && (
                          <span className="inline-flex items-center gap-1">
                            <Wifi size={11} className="text-zinc-400" />
                            MAC: {host.macAddress}
                          </span>
                        )}
                        {host.networkDistance && (
                          <span className="inline-flex items-center gap-1">
                            <Route size={11} className="text-zinc-400" />
                            {host.networkDistance}
                          </span>
                        )}
                      </div>
                    </div>

                    {!usingCustomRaw && onInspectHostPorts && (
                      <button
                        type="button"
                        onClick={() => onInspectHostPorts(originalIndex)}
                        className="px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/10 border border-emerald-500/30 rounded-lg transition-colors inline-flex items-center gap-1 shrink-0"
                      >
                        Inspect Ports <ArrowRight size={12} />
                      </button>
                    )}
                  </div>

                  {/* Port Distribution Micro-Bar */}
                  {host.ports.length > 0 && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-zinc-500">
                        <span>
                          <strong className="text-emerald-600 dark:text-emerald-400">{openPorts.length}</strong> open
                          {filteredPortsCount > 0 && (
                            <>
                              {' · '}
                              <strong className="text-amber-600 dark:text-amber-400">{filteredPortsCount}</strong> filtered
                            </>
                          )}
                          {closedPortsCount > 0 && (
                            <>
                              {' · '}
                              <strong className="text-zinc-600 dark:text-zinc-300">{closedPortsCount}</strong> closed
                            </>
                          )}
                        </span>
                        {host.notShownSummary && (
                          <span className="truncate max-w-[60%] text-zinc-400">{host.notShownSummary}</span>
                        )}
                      </div>
                      <div className="w-full h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden flex">
                        {openPorts.length > 0 && (
                          <div
                            className="h-full bg-emerald-500"
                            style={{ width: `${(openPorts.length / totalListedPorts) * 100}%` }}
                          />
                        )}
                        {filteredPortsCount > 0 && (
                          <div
                            className="h-full bg-amber-500"
                            style={{ width: `${(filteredPortsCount / totalListedPorts) * 100}%` }}
                          />
                        )}
                        {closedPortsCount > 0 && (
                          <div
                            className="h-full bg-zinc-400 dark:bg-zinc-600"
                            style={{ width: `${(closedPortsCount / totalListedPorts) * 100}%` }}
                          />
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* Card Body: 3 Structured Sections */}
                <div className="p-5 space-y-5 flex-1">
                  {/* Section 1: OS Fingerprinting Details */}
                  <section data-testid="nmap-card-os-section" className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <h5 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Cpu size={13} className="text-sky-500" />
                        OS Fingerprinting
                      </h5>
                      <span
                        className={clsx(
                          'px-2 py-0.5 rounded-md text-[11px] font-mono font-medium border',
                          osFamily.tone === 'emerald' &&
                            'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
                          osFamily.tone === 'sky' &&
                            'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/30',
                          osFamily.tone === 'amber' &&
                            'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
                          osFamily.tone === 'violet' &&
                            'bg-violet-500/10 text-violet-700 dark:text-violet-300 border-violet-500/30',
                          osFamily.tone === 'zinc' &&
                            'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700'
                        )}
                      >
                        {osFamily.label}
                      </span>
                    </div>

                    <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5 space-y-2.5 text-xs">
                      {hasExplicitOs || host.osRunning ? (
                        <div className="space-y-1">
                          {hasExplicitOs && (
                            <div className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                              {host.os}
                            </div>
                          )}
                          {host.osRunning && host.osRunning !== host.os && (
                            <div className="font-mono text-zinc-600 dark:text-zinc-400">
                              Running: <span className="text-zinc-800 dark:text-zinc-200">{host.osRunning}</span>
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="text-zinc-500">
                          {host.os && /unavailable/i.test(host.os)
                            ? host.os
                            : 'No OS fingerprint signature exposed in this scan output.'}
                        </div>
                      )}

                      {/* Aggressive OS Guesses with confidence bars */}
                      {osGuesses.length > 0 && (
                        <div className="space-y-1.5 pt-1 border-t border-zinc-200/70 dark:border-zinc-800/70">
                          <div className="text-[11px] font-medium text-zinc-500">OS Fingerprint Confidence</div>
                          {osGuesses.slice(0, 3).map((g, idx) => (
                            <div key={idx} className="space-y-0.5">
                              <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                                <span className="text-zinc-700 dark:text-zinc-300 truncate">{g.name}</span>
                                {typeof g.accuracy === 'number' && (
                                  <span className="tabular-nums font-semibold text-sky-600 dark:text-sky-400 shrink-0">
                                    {g.accuracy}%
                                  </span>
                                )}
                              </div>
                              {typeof g.accuracy === 'number' && (
                                <div className="w-full h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
                                  <div
                                    className="h-full bg-sky-500 rounded-full"
                                    style={{ width: `${Math.min(100, Math.max(4, g.accuracy))}%` }}
                                  />
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Secondary OS Metadata (Device Type, Uptime, Service Info) */}
                      {(host.deviceType || host.uptime || host.serviceInfo) && (
                        <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1.5 border-t border-zinc-200/70 dark:border-zinc-800/70 text-[11px] font-mono text-zinc-600 dark:text-zinc-400">
                          {host.deviceType && (
                            <span className="inline-flex items-center gap-1">
                              <Monitor size={11} className="text-zinc-400" />
                              Device: <strong className="text-zinc-800 dark:text-zinc-200">{host.deviceType}</strong>
                            </span>
                          )}
                          {host.uptime && (
                            <span>
                              Uptime: <strong className="text-zinc-800 dark:text-zinc-200">{host.uptime}</strong>
                            </span>
                          )}
                          {host.serviceInfo && (
                            <span className="break-all">
                              Service Info: <strong className="text-zinc-800 dark:text-zinc-200">{host.serviceInfo}</strong>
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </section>

                  {/* Section 2: Service Versions */}
                  <section data-testid="nmap-card-services-section" className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <h5 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Layers size={13} className="text-emerald-500" />
                        Service Versions ({openPorts.length} open)
                      </h5>
                    </div>

                    {openPorts.length === 0 ? (
                      <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-3 text-xs text-zinc-500">
                        No open services detected on this host.
                      </div>
                    ) : (
                      <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl divide-y divide-zinc-200 dark:divide-zinc-800 overflow-hidden">
                        {openPorts.map((p, pIdx) => {
                          const tlsScriptLine = p.scripts
                            ?.find((s) => s.name === 'ssl-cert')
                            ?.output.find((l) => l.startsWith('Negotiated TLS:'));
                          return (
                            <div
                              key={`${p.port}-${p.protocol}-${pIdx}`}
                              data-testid="nmap-card-service-row"
                              className="px-3.5 py-2.5 bg-white dark:bg-zinc-900 hover:bg-zinc-50 dark:hover:bg-zinc-950/60 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 text-xs"
                            >
                              <div className="flex items-center gap-2.5 min-w-0">
                                <span className="font-mono tabular-nums font-semibold text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 px-2 py-0.5 rounded-md whitespace-nowrap">
                                  {p.port}/{p.protocol}
                                </span>
                                <span className="font-mono font-semibold text-zinc-800 dark:text-zinc-200 whitespace-nowrap">
                                  {p.service}
                                </span>
                              </div>
                              <div className="sm:text-right min-w-0">
                                {p.version ? (
                                  <div className="font-mono text-zinc-700 dark:text-zinc-300 break-words">
                                    {p.version}
                                  </div>
                                ) : (
                                  <div className="font-mono text-zinc-400 italic">No version banner</div>
                                )}
                                {tlsScriptLine && (
                                  <div className="text-[11px] font-mono text-zinc-500 truncate">{tlsScriptLine}</div>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>

                  {/* Section 3: CPE Information */}
                  <section data-testid="nmap-card-cpe-section" className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <h5 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Tag size={13} className="text-amber-500" />
                        CPE Information ({cpes.length})
                      </h5>
                      {cpes.some((c) => c.source === 'inferred') && (
                        <span className="text-[11px] text-zinc-400">
                          Includes banner-derived CPEs
                        </span>
                      )}
                    </div>

                    {cpes.length === 0 ? (
                      <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-3 text-xs text-zinc-500">
                        No Common Platform Enumeration (CPE) identifiers extracted from OS or service banners.
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {cpes.map((cpe) => {
                          const badge = getCpePartBadge(cpe.part);
                          const isCopied = copiedCpe === cpe.uri;
                          return (
                            <div
                              key={cpe.uri}
                              data-testid="nmap-card-cpe-item"
                              className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
                            >
                              <div className="min-w-0 space-y-0.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span
                                    className={clsx(
                                      'px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border',
                                      badge.className
                                    )}
                                  >
                                    {badge.label}
                                  </span>
                                  <code className="text-xs font-mono font-medium text-zinc-900 dark:text-zinc-100 break-all">
                                    {cpe.uri}
                                  </code>
                                  {cpe.port && (
                                    <span className="text-[10px] font-mono tabular-nums text-zinc-500">
                                      (:{cpe.port})
                                    </span>
                                  )}
                                </div>
                                <div className="flex flex-wrap items-center gap-x-2 text-[11px] text-zinc-500">
                                  <span className="capitalize">{formatCpeLabel(cpe)}</span>
                                  <span aria-hidden="true">·</span>
                                  <span className="font-mono">
                                    {cpe.source === 'raw' ? 'Extracted from scan' : 'Derived from banner'}
                                  </span>
                                </div>
                              </div>

                              <button
                                type="button"
                                onClick={() => void handleCopyCpe(cpe.uri)}
                                className="px-2 py-1 text-[11px] font-mono text-zinc-600 dark:text-zinc-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 rounded-md transition-colors inline-flex items-center gap-1 shrink-0 self-start sm:self-center"
                                title="Copy CPE URI"
                              >
                                {isCopied ? (
                                  <>
                                    <Check size={11} className="text-emerald-500" /> Copied
                                  </>
                                ) : (
                                  <>
                                    <Copy size={11} /> Copy
                                  </>
                                )}
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
