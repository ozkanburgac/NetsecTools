import React, { useState } from 'react';
import {
  Globe,
  Network,
  Server,
  Plus,
  Trash2,
  RefreshCw,
  Loader2,
  Radar,
  Play,
  SlidersHorizontal,
  Download,
  CheckCircle2,
  Power,
  RotateCcw,
  Layers,
} from 'lucide-react';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { useToast } from './Toast';
import {
  getCidrHostCount,
  PORT_PRESET_PROFILES,
  type AsnPolicy,
  type CidrPolicy,
  type PortCategory,
  type PortProtocol,
} from '../utils/secmonScope';

export default function SecMonScopeManager({ compact = false }: { compact?: boolean }) {
  const { showToast } = useToast();
  const {
    monitoredAsns,
    resolvingAsnId,
    addAsn,
    updateAsn,
    removeAsn,
    resolveAsnPrefixes,
    monitoredCidrs,
    addCidr,
    addCidrsBulk,
    updateCidr,
    removeCidr,
    ports,
    addPort,
    addPortsFromSpec,
    updatePort,
    removePort,
    applyPortPreset,
    resetDefaultPorts,
    scanConfig,
    updateScanConfig,
    isScanningScope,
    runScopeScan,
  } = useSecurityMonitor();

  const [activeScopeTab, setActiveScopeTab] = useState<'asns' | 'cidrs' | 'ports'>('asns');
  const [showScannerOptions, setShowScannerOptions] = useState(false);

  // ASN form state
  const [asnInput, setAsnInput] = useState('');
  const [asnLabel, setAsnLabel] = useState('');
  const [asnPolicy, setAsnPolicy] = useState<AsnPolicy>('Monitor');

  // CIDR form state
  const [cidrInput, setCidrInput] = useState('');
  const [cidrLabel, setCidrLabel] = useState('');
  const [cidrPolicy, setCidrPolicy] = useState<CidrPolicy>('Scan & Monitor');
  const [showBulkCidr, setShowBulkCidr] = useState(false);
  const [bulkCidrText, setBulkCidrText] = useState('');

  // Port form state
  const [portSpecInput, setPortSpecInput] = useState('');
  const [portServiceInput, setPortServiceInput] = useState('');
  const [portProtocol, setPortProtocol] = useState<PortProtocol>('TCP');
  const [portCategory, setPortCategory] = useState<PortCategory>('Custom');
  const [portBaselineInput, setPortBaselineInput] = useState('100');

  const activeAsnCount = monitoredAsns.filter((a) => a.enabled).length;
  const scannableCidrCount = monitoredCidrs.filter(
    (c) => c.enabled && c.policy === 'Scan & Monitor'
  ).length;
  const activePortCount = ports.filter((p) => p.enabled).length;

  const handleAddAsn = (e: React.FormEvent) => {
    e.preventDefault();
    const res = addAsn(asnInput, asnLabel, asnPolicy);
    if (!res.ok) {
      showToast(res.error || 'Invalid ASN', 'error');
      return;
    }
    showToast(`Added ${res.item?.asn} to monitored ASN scope`, 'success');
    setAsnInput('');
    setAsnLabel('');
  };

  const handleAddCidr = (e: React.FormEvent) => {
    e.preventDefault();
    const res = addCidr(cidrInput, cidrLabel, cidrPolicy, 'Manual');
    if (!res.ok) {
      showToast(res.error || 'Invalid CIDR block', 'error');
      return;
    }
    showToast(`Added ${cidrInput.trim()} to CIDR scope`, 'success');
    setCidrInput('');
    setCidrLabel('');
  };

  const handleBulkImportCidrs = () => {
    const { added, skipped } = addCidrsBulk(bulkCidrText, cidrPolicy, 'Manual');
    if (added === 0) {
      showToast('No new valid IPv4 CIDR blocks found in input.', 'warning');
      return;
    }
    showToast(
      `Imported ${added} CIDR block(s)${skipped > 0 ? ` (${skipped} duplicate/invalid skipped)` : ''}`,
      'success'
    );
    setBulkCidrText('');
    setShowBulkCidr(false);
  };

  const handleImportAsnPrefixes = (asnLabelCode: string, prefixes: string[], limit = 5) => {
    const subset = prefixes.slice(0, limit);
    const { added, skipped } = addCidrsBulk(subset.join('\n'), 'Scan & Monitor', asnLabelCode);
    if (added === 0) {
      showToast(`All selected prefixes from ${asnLabelCode} are already in your CIDR scope.`, 'info');
      return;
    }
    showToast(
      `Imported ${added} CIDR prefix(es) from ${asnLabelCode}${skipped > 0 ? ` (${skipped} already present)` : ''}`,
      'success'
    );
  };

  const handleAddPorts = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = portSpecInput.trim();
    if (!trimmed) {
      showToast('Enter a port number, comma list, or range (e.g. 8443 or 8000-8005).', 'error');
      return;
    }
    // Single port with explicit custom metadata
    if (/^\d+$/.test(trimmed)) {
      const res = addPort({
        port: Number(trimmed),
        service: portServiceInput.trim() || undefined,
        protocol: portProtocol,
        category: portCategory,
        baselinePps: Number(portBaselineInput) || undefined,
      });
      if (!res.ok) {
        showToast(res.error || 'Unable to add port', 'error');
        return;
      }
      showToast(`Added port ${trimmed}/${portProtocol} to monitored ports`, 'success');
      setPortSpecInput('');
      setPortServiceInput('');
      return;
    }

    // Batch / range ports
    const { added, skipped } = addPortsFromSpec(trimmed, portCategory, portProtocol);
    if (added === 0) {
      showToast('No new valid ports (1-65535) found in specification.', 'warning');
      return;
    }
    showToast(
      `Added ${added} port(s)${skipped > 0 ? ` (${skipped} duplicate/invalid skipped)` : ''}`,
      'success'
    );
    setPortSpecInput('');
    setPortServiceInput('');
  };

  const handleExportScopeJson = () => {
    const payload = {
      schema: 'netsec-secmon-scope',
      version: 1,
      exportedAt: new Date().toISOString(),
      asns: monitoredAsns,
      cidrs: monitoredCidrs,
      ports: ports.map(({ port, service, protocol, category, baselinePps, enabled }) => ({
        port,
        service,
        protocol,
        category,
        baselinePps,
        enabled,
      })),
      scanConfig,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secmon-scope-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Exported SecMon scope (ASNs, CIDRs, Ports) as JSON', 'success');
  };

  return (
    <div className={`space-y-4 ${compact ? 'text-xs' : ''}`} data-testid="secmon-scope-manager">
      {/* Scope Action & Summary Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-zinc-50 dark:bg-zinc-950/70 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-3.5">
        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs">
            <Globe size={13} className="text-cyan-500" />
            <span className="text-zinc-500">ASNs:</span>
            <strong className="font-mono text-zinc-900 dark:text-zinc-100">
              {activeAsnCount}/{monitoredAsns.length}
            </strong>
          </div>
          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs">
            <Network size={13} className="text-emerald-500" />
            <span className="text-zinc-500">Scan CIDRs:</span>
            <strong className="font-mono text-zinc-900 dark:text-zinc-100">
              {scannableCidrCount}/{monitoredCidrs.length}
            </strong>
          </div>
          <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-xs">
            <Server size={13} className="text-purple-500" />
            <span className="text-zinc-500">Active Ports:</span>
            <strong className="font-mono text-zinc-900 dark:text-zinc-100">
              {activePortCount}/{ports.length}
            </strong>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => setShowScannerOptions((prev) => !prev)}
            data-testid="toggle-scan-options-btn"
            className={`px-3 py-2 rounded-xl text-xs font-semibold flex items-center gap-1.5 border transition-colors ${
              showScannerOptions
                ? 'bg-purple-500/15 text-purple-600 dark:text-purple-300 border-purple-500/35'
                : 'bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800'
            }`}
          >
            <SlidersHorizontal size={13} />
            Scan &amp; Poll Options
          </button>

          <button
            type="button"
            onClick={handleExportScopeJson}
            className="px-3 py-2 rounded-xl text-xs font-semibold bg-white dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5 transition-colors"
            title="Download configured ASNs, CIDRs, and Ports as JSON"
          >
            <Download size={13} />
            Export Scope
          </button>

          <button
            type="button"
            onClick={() => runScopeScan()}
            disabled={isScanningScope}
            data-testid="run-scope-scan-btn"
            className="px-4 py-2 rounded-xl text-xs font-bold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white flex items-center gap-1.5 shadow-sm transition-colors"
          >
            {isScanningScope ? <Loader2 size={14} className="animate-spin" /> : <Radar size={14} />}
            {isScanningScope ? 'Scanning Active Scope...' : 'Scan Active Scope'}
          </button>
        </div>
      </div>

      {/* Collapsible Scanner & Monitoring Engine Options */}
      {showScannerOptions && (
        <div
          data-testid="scanner-options-panel"
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 bg-purple-500/5 border border-purple-500/20 rounded-2xl p-4 text-xs"
        >
          <div className="space-y-1">
            <label className="block font-semibold text-zinc-700 dark:text-zinc-300">
              TCP Probe Timeout
            </label>
            <select
              value={scanConfig.timeoutMs}
              onChange={(e) => updateScanConfig({ timeoutMs: Number(e.target.value) })}
              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2.5 py-1.5 font-mono"
            >
              <option value={400}>400ms (Fast)</option>
              <option value={900}>900ms (Balanced)</option>
              <option value={1500}>1500ms (Thorough)</option>
              <option value={2500}>2500ms (High Latency)</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="block font-semibold text-zinc-700 dark:text-zinc-300">
              Max Hosts / CIDR
            </label>
            <select
              value={scanConfig.maxHostsPerCidr}
              onChange={(e) => updateScanConfig({ maxHostsPerCidr: Number(e.target.value) })}
              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2.5 py-1.5 font-mono"
            >
              <option value={2}>2 hosts</option>
              <option value={4}>4 hosts</option>
              <option value={8}>8 hosts</option>
              <option value={16}>16 hosts</option>
              <option value={32}>32 hosts</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="block font-semibold text-zinc-700 dark:text-zinc-300">
              Port Poll Interval
            </label>
            <select
              value={scanConfig.pollIntervalMs}
              onChange={(e) => updateScanConfig({ pollIntervalMs: Number(e.target.value) })}
              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2.5 py-1.5 font-mono"
            >
              <option value={2000}>Every 2s</option>
              <option value={4000}>Every 4s</option>
              <option value={10000}>Every 10s</option>
              <option value={30000}>Every 30s</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="block font-semibold text-zinc-700 dark:text-zinc-300">
              Recurring Auto-Scan
            </label>
            <select
              value={scanConfig.autoScanIntervalSec}
              onChange={(e) => updateScanConfig({ autoScanIntervalSec: Number(e.target.value) })}
              className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2.5 py-1.5 font-mono"
            >
              <option value={0}>Manual Only</option>
              <option value={60}>Every 1 minute</option>
              <option value={300}>Every 5 minutes</option>
              <option value={900}>Every 15 minutes</option>
            </select>
          </div>

          <div className="flex flex-col justify-between space-y-1">
            <label className="block font-semibold text-zinc-700 dark:text-zinc-300">
              High-Risk Port Alerts
            </label>
            <button
              type="button"
              onClick={() =>
                updateScanConfig({
                  alertOnHighRiskOpenPorts: !scanConfig.alertOnHighRiskOpenPorts,
                })
              }
              className={`w-full px-3 py-1.5 rounded-lg font-bold border transition-colors ${
                scanConfig.alertOnHighRiskOpenPorts
                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/35'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
              }`}
            >
              {scanConfig.alertOnHighRiskOpenPorts ? 'Auto-Alert: ON' : 'Auto-Alert: OFF'}
            </button>
          </div>
        </div>
      )}

      {/* Scope Sub-Tabs */}
      <div className="flex items-center gap-1.5 border-b border-zinc-200 dark:border-zinc-800 pb-2 flex-wrap">
        <button
          type="button"
          onClick={() => setActiveScopeTab('asns')}
          data-testid="scope-tab-asns"
          className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-colors ${
            activeScopeTab === 'asns'
              ? 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30'
              : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
          }`}
        >
          <Globe size={14} /> ASNs ({monitoredAsns.length})
        </button>

        <button
          type="button"
          onClick={() => setActiveScopeTab('cidrs')}
          data-testid="scope-tab-cidrs"
          className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-colors ${
            activeScopeTab === 'cidrs'
              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
              : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
          }`}
        >
          <Network size={14} /> CIDR Blocks ({monitoredCidrs.length})
        </button>

        <button
          type="button"
          onClick={() => setActiveScopeTab('ports')}
          data-testid="scope-tab-ports"
          className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-colors ${
            activeScopeTab === 'ports'
              ? 'bg-purple-500/15 text-purple-700 dark:text-purple-300 border border-purple-500/30'
              : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800'
          }`}
        >
          <Server size={14} /> Monitored Ports ({ports.length})
        </button>
      </div>

      {/* TAB 1: ASNs */}
      {activeScopeTab === 'asns' && (
        <div className="space-y-4">
          <form onSubmit={handleAddAsn} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={asnInput}
              onChange={(e) => setAsnInput(e.target.value)}
              placeholder="ASN (e.g. AS13335 or 16509)"
              data-testid="asn-input"
              className="sm:col-span-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-cyan-500"
            />
            <input
              type="text"
              value={asnLabel}
              onChange={(e) => setAsnLabel(e.target.value)}
              placeholder="Label / Org (optional)"
              data-testid="asn-label-input"
              className="sm:col-span-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs focus:outline-none focus:border-cyan-500"
            />
            <select
              value={asnPolicy}
              onChange={(e) => setAsnPolicy(e.target.value as AsnPolicy)}
              className="sm:col-span-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-semibold focus:outline-none focus:border-cyan-500"
            >
              <option value="Monitor">Monitor</option>
              <option value="Watchlist">Watchlist</option>
              <option value="Allowlist">Allowlist</option>
            </select>
            <button
              type="submit"
              data-testid="add-asn-btn"
              className="sm:col-span-3 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-xl text-xs font-bold flex items-center justify-center gap-1.5 transition-colors"
            >
              <Plus size={14} /> Add ASN
            </button>
          </form>

          {monitoredAsns.length === 0 ? (
            <div className="p-5 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-dashed border-zinc-300 dark:border-zinc-800">
              No ASNs configured yet. Add an Autonomous System Number (e.g. AS13335, AS15169) and resolve its BGP prefixes.
            </div>
          ) : (
            <div className="space-y-2.5">
              {monitoredAsns.map((item) => {
                const isResolving = resolvingAsnId === item.id;
                return (
                  <div
                    key={item.id}
                    data-testid={`asn-row-${item.asn}`}
                    className={`p-3.5 rounded-2xl border transition-colors space-y-2.5 ${
                      item.enabled
                        ? 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800'
                        : 'bg-zinc-100/50 dark:bg-zinc-900/40 border-zinc-200/70 dark:border-zinc-800/60 opacity-65'
                    }`}
                  >
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2.5 flex-wrap">
                        <span className="px-2.5 py-1 rounded-lg bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 font-mono font-bold text-xs">
                          {item.asn}
                        </span>
                        <div>
                          <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                            {item.label}
                          </div>
                          {item.holder && item.holder !== item.label && (
                            <div className="text-[11px] text-zinc-500 font-mono">{item.holder}</div>
                          )}
                        </div>
                        {item.prefixes.length > 0 && (
                          <span className="text-[11px] font-mono text-zinc-500">
                            ({item.totalIpv4Prefixes ?? item.prefixes.length} IPv4 prefixes)
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-2 flex-wrap">
                        <select
                          value={item.policy}
                          onChange={(e) =>
                            updateAsn(item.id, { policy: e.target.value as AsnPolicy })
                          }
                          className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2 py-1 text-[11px] font-semibold"
                        >
                          <option value="Monitor">Monitor</option>
                          <option value="Watchlist">Watchlist</option>
                          <option value="Allowlist">Allowlist</option>
                        </select>

                        <button
                          type="button"
                          onClick={() => resolveAsnPrefixes(item.id)}
                          disabled={isResolving}
                          data-testid={`resolve-asn-${item.asn}`}
                          className="px-2.5 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 text-[11px] font-bold flex items-center gap-1 transition-colors"
                        >
                          {isResolving ? (
                            <Loader2 size={12} className="animate-spin" />
                          ) : (
                            <RefreshCw size={12} />
                          )}
                          Resolve Prefixes
                        </button>

                        <button
                          type="button"
                          onClick={() => updateAsn(item.id, { enabled: !item.enabled })}
                          className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold border flex items-center gap-1 transition-colors ${
                            item.enabled
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                              : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
                          }`}
                        >
                          <Power size={11} />
                          {item.enabled ? 'Active' : 'Paused'}
                        </button>

                        <button
                          type="button"
                          onClick={() => removeAsn(item.id)}
                          className="p-1.5 text-zinc-400 hover:text-red-500 hover:bg-red-500/10 rounded-lg transition-colors"
                          title="Remove ASN"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>

                    {item.prefixes.length > 0 && (
                      <div className="pt-2 border-t border-zinc-200/70 dark:border-zinc-800 flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] font-semibold text-zinc-500 mr-1">
                          Discovered IPv4 Prefixes:
                        </span>
                        {item.prefixes.slice(0, 8).map((prefix) => {
                          const alreadyAdded = monitoredCidrs.some((c) => c.cidr === prefix);
                          return (
                            <button
                              key={prefix}
                              type="button"
                              onClick={() => {
                                if (alreadyAdded) return;
                                const res = addCidr(prefix, `${item.asn} Prefix`, 'Scan & Monitor', item.asn);
                                if (res.ok) {
                                  showToast(`Added ${prefix} from ${item.asn} to CIDR scope`, 'success');
                                }
                              }}
                              className={`px-2 py-0.5 rounded-md font-mono text-[11px] border transition-colors flex items-center gap-1 ${
                                alreadyAdded
                                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                                  : 'bg-white dark:bg-zinc-900 hover:bg-emerald-500/10 hover:border-emerald-500/40 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700'
                              }`}
                              title={alreadyAdded ? 'Already in CIDR scope' : 'Click to add prefix to CIDR scope'}
                            >
                              {alreadyAdded ? <CheckCircle2 size={10} /> : <Plus size={10} />}
                              {prefix}
                            </button>
                          );
                        })}
                        {item.prefixes.length > 1 && (
                          <button
                            type="button"
                            onClick={() => handleImportAsnPrefixes(item.asn, item.prefixes, 5)}
                            className="ml-auto px-2.5 py-0.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-bold transition-colors"
                          >
                            Import Top {Math.min(5, item.prefixes.length)} to CIDRs
                          </button>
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

      {/* TAB 2: CIDR BLOCKS */}
      {activeScopeTab === 'cidrs' && (
        <div className="space-y-4">
          <form onSubmit={handleAddCidr} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={cidrInput}
              onChange={(e) => setCidrInput(e.target.value)}
              placeholder="CIDR or IP (e.g. 10.0.0.0/24 or 1.1.1.1)"
              data-testid="cidr-input"
              className="sm:col-span-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500"
            />
            <input
              type="text"
              value={cidrLabel}
              onChange={(e) => setCidrLabel(e.target.value)}
              placeholder="Subnet Label (optional)"
              data-testid="cidr-label-input"
              className="sm:col-span-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs focus:outline-none focus:border-emerald-500"
            />
            <select
              value={cidrPolicy}
              onChange={(e) => setCidrPolicy(e.target.value as CidrPolicy)}
              className="sm:col-span-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-semibold focus:outline-none focus:border-emerald-500"
            >
              <option value="Scan & Monitor">Scan &amp; Monitor</option>
              <option value="Monitor Only">Monitor Only</option>
              <option value="Exclude">Exclude</option>
            </select>
            <div className="sm:col-span-3 flex gap-1.5">
              <button
                type="submit"
                data-testid="add-cidr-btn"
                className="flex-1 px-3 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold flex items-center justify-center gap-1 transition-colors"
              >
                <Plus size={14} /> Add CIDR
              </button>
              <button
                type="button"
                onClick={() => setShowBulkCidr((prev) => !prev)}
                className="px-2.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700"
                title="Bulk paste multiple CIDR blocks"
              >
                <Layers size={14} />
              </button>
            </div>
          </form>

          {showBulkCidr && (
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-emerald-500/30 rounded-2xl p-3.5 space-y-2.5">
              <div className="text-xs font-bold text-zinc-800 dark:text-zinc-200">
                Bulk Add CIDR Blocks (comma, space, or newline separated)
              </div>
              <textarea
                rows={3}
                value={bulkCidrText}
                onChange={(e) => setBulkCidrText(e.target.value)}
                placeholder={'10.0.10.0/24\n172.16.0.0/28, 192.168.50.0/24'}
                className="w-full bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-2.5 text-xs font-mono focus:outline-none focus:border-emerald-500"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowBulkCidr(false)}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleBulkImportCidrs}
                  className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold"
                >
                  Import CIDRs
                </button>
              </div>
            </div>
          )}

          {monitoredCidrs.length === 0 ? (
            <div className="p-5 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-950 rounded-xl border border-dashed border-zinc-300 dark:border-zinc-800">
              No CIDR blocks configured. Add subnets manually or import announced prefixes from the ASNs tab.
            </div>
          ) : (
            <div className="space-y-2">
              {monitoredCidrs.map((item) => {
                const hostCount = getCidrHostCount(item.cidr);
                return (
                  <div
                    key={item.id}
                    data-testid={`cidr-row-${item.cidr}`}
                    className={`p-3 rounded-2xl border flex flex-col md:flex-row md:items-center justify-between gap-2.5 transition-colors ${
                      item.enabled
                        ? 'bg-zinc-50 dark:bg-zinc-950/70 border-zinc-200 dark:border-zinc-800'
                        : 'bg-zinc-100/50 dark:bg-zinc-900/40 border-zinc-200/70 dark:border-zinc-800/60 opacity-65'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 font-mono font-bold text-xs">
                        {item.cidr}
                      </span>
                      <div>
                        <div className="text-xs font-bold text-zinc-900 dark:text-zinc-100">
                          {item.label}
                        </div>
                        <div className="text-[11px] text-zinc-500 font-mono">
                          {hostCount.toLocaleString()} IP{hostCount === 1 ? '' : 's'} · Source: {item.source}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      <select
                        value={item.policy}
                        onChange={(e) =>
                          updateCidr(item.id, { policy: e.target.value as CidrPolicy })
                        }
                        className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-lg px-2 py-1 text-[11px] font-semibold"
                      >
                        <option value="Scan & Monitor">Scan &amp; Monitor</option>
                        <option value="Monitor Only">Monitor Only</option>
                        <option value="Exclude">Exclude</option>
                      </select>

                      <button
                        type="button"
                        onClick={() => runScopeScan({ cidrs: [item.cidr] })}
                        disabled={isScanningScope}
                        data-testid={`scan-cidr-${item.cidr}`}
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-600/10 hover:bg-emerald-600/20 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 text-[11px] font-bold flex items-center gap-1 transition-colors"
                      >
                        <Play size={11} /> Scan Now
                      </button>

                      <button
                        type="button"
                        onClick={() => updateCidr(item.id, { enabled: !item.enabled })}
                        className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold border flex items-center gap-1 transition-colors ${
                          item.enabled
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                            : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
                        }`}
                      >
                        <Power size={11} />
                        {item.enabled ? 'Active' : 'Paused'}
                      </button>

                      <button
                        type="button"
                        onClick={() => removeCidr(item.id)}
                        className="p-1.5 text-zinc-400 hover:text-red-500 hover:bg-red-500/10 rounded-lg transition-colors"
                        title="Remove CIDR block"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: MONITORED PORTS & THRESHOLDS */}
      {activeScopeTab === 'ports' && (
        <div className="space-y-4">
          <form onSubmit={handleAddPorts} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={portSpecInput}
              onChange={(e) => setPortSpecInput(e.target.value)}
              placeholder="Port or range (e.g. 8443 or 5432, 8000-8003)"
              data-testid="port-spec-input"
              className="sm:col-span-3 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-purple-500"
            />
            <input
              type="text"
              value={portServiceInput}
              onChange={(e) => setPortServiceInput(e.target.value)}
              placeholder="Service name (auto if blank)"
              data-testid="port-service-input"
              className="sm:col-span-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs focus:outline-none focus:border-purple-500"
            />
            <select
              value={portProtocol}
              onChange={(e) => setPortProtocol(e.target.value as PortProtocol)}
              className="sm:col-span-1 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-2 py-2 text-xs font-mono font-semibold"
            >
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
            </select>
            <select
              value={portCategory}
              onChange={(e) => setPortCategory(e.target.value as PortCategory)}
              className="sm:col-span-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-2.5 py-2 text-xs font-semibold"
            >
              <option value="Web">Web</option>
              <option value="Database">Database</option>
              <option value="Remote Access">Remote Access</option>
              <option value="Infrastructure">Infrastructure</option>
              <option value="Custom">Custom</option>
            </select>
            <input
              type="number"
              min={5}
              max={50000}
              value={portBaselineInput}
              onChange={(e) => setPortBaselineInput(e.target.value)}
              placeholder="Base PPS"
              title="Baseline PPS threshold"
              className="sm:col-span-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-2.5 py-2 text-xs font-mono"
            />
            <button
              type="submit"
              data-testid="add-port-btn"
              className="sm:col-span-2 px-3 py-2 bg-purple-600 hover:bg-purple-500 text-white rounded-xl text-xs font-bold flex items-center justify-center gap-1 transition-colors"
            >
              <Plus size={14} /> Add Port
            </button>
          </form>

          {/* Port Preset Profiles */}
          <div className="flex flex-wrap items-center gap-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2">
            <span className="text-[11px] font-semibold text-zinc-500 uppercase tracking-wider">
              Quick Presets:
            </span>
            {PORT_PRESET_PROFILES.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  const added = applyPortPreset(preset.id);
                  showToast(
                    added > 0
                      ? `Added ${added} port(s) from ${preset.label} preset`
                      : `All ${preset.label} ports are already configured`,
                    added > 0 ? 'success' : 'info'
                  );
                }}
                className="px-2.5 py-1 rounded-lg bg-white dark:bg-zinc-900 hover:bg-purple-500/10 hover:text-purple-600 dark:hover:text-purple-400 border border-zinc-200 dark:border-zinc-800 text-[11px] font-semibold transition-colors"
              >
                + {preset.label}
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                resetDefaultPorts();
                showToast('Restored default monitored ports', 'info');
              }}
              className="ml-auto px-2.5 py-1 rounded-lg text-[11px] font-semibold text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200 flex items-center gap-1"
            >
              <RotateCcw size={11} /> Reset Defaults
            </button>
          </div>

          {/* Editable Ports Table */}
          <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-2xl">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-50 dark:bg-zinc-950 text-[11px] uppercase tracking-wider text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                <tr>
                  <th className="px-3 py-2.5">Port</th>
                  <th className="px-3 py-2.5">Service</th>
                  <th className="px-3 py-2.5">Proto</th>
                  <th className="px-3 py-2.5">Category</th>
                  <th className="px-3 py-2.5">Baseline PPS</th>
                  <th className="px-3 py-2.5">Live PPS</th>
                  <th className="px-3 py-2.5 text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {ports.map((p) => (
                  <tr
                    key={p.port}
                    data-testid={`port-config-row-${p.port}`}
                    className={p.enabled ? '' : 'opacity-55 bg-zinc-100/40 dark:bg-zinc-900/40'}
                  >
                    <td className="px-3 py-2 font-mono font-bold text-zinc-900 dark:text-zinc-100">
                      {p.port}
                    </td>
                    <td className="px-3 py-2">
                      <input
                        type="text"
                        value={p.service}
                        onChange={(e) => updatePort(p.port, { service: e.target.value })}
                        className="w-28 bg-transparent border border-transparent hover:border-zinc-300 dark:hover:border-zinc-700 focus:border-purple-500 focus:bg-white dark:focus:bg-zinc-950 rounded px-1.5 py-0.5 font-semibold focus:outline-none"
                      />
                    </td>
                    <td className="px-3 py-2">
                      <button
                        type="button"
                        onClick={() =>
                          updatePort(p.port, { protocol: p.protocol === 'TCP' ? 'UDP' : 'TCP' })
                        }
                        className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 font-mono text-[11px] font-bold hover:bg-purple-500/15"
                      >
                        {p.protocol}
                      </button>
                    </td>
                    <td className="px-3 py-2">
                      <select
                        value={p.category}
                        onChange={(e) =>
                          updatePort(p.port, { category: e.target.value as PortCategory })
                        }
                        className="bg-transparent border border-zinc-200 dark:border-zinc-800 rounded px-1.5 py-0.5 text-[11px]"
                      >
                        <option value="Web">Web</option>
                        <option value="Database">Database</option>
                        <option value="Remote Access">Remote Access</option>
                        <option value="Infrastructure">Infrastructure</option>
                        <option value="Custom">Custom</option>
                      </select>
                    </td>
                    <td className="px-3 py-2">
                      <input
                        type="number"
                        min={5}
                        max={100000}
                        value={p.baselinePps}
                        onChange={(e) =>
                          updatePort(p.port, {
                            baselinePps: Math.max(5, Number(e.target.value) || 5),
                          })
                        }
                        className="w-20 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded px-2 py-0.5 font-mono text-[11px]"
                      />
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-600 dark:text-zinc-300">
                      {p.enabled ? `${p.currentPps} PPS` : 'Paused'}
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => updatePort(p.port, { enabled: !p.enabled })}
                          className={`px-2 py-1 rounded-lg text-[10px] font-bold border ${
                            p.enabled
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
                              : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-500 border-zinc-300 dark:border-zinc-700'
                          }`}
                        >
                          {p.enabled ? 'ON' : 'OFF'}
                        </button>
                        <button
                          type="button"
                          onClick={() => removePort(p.port)}
                          className="p-1 text-zinc-400 hover:text-red-500 hover:bg-red-500/10 rounded-lg transition-colors"
                          title={`Remove port ${p.port}`}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
