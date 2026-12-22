import React, { useEffect, useState, useCallback } from 'react';
import {
  Database,
  RefreshCw,
  Plus,
  Trash2,
  Search,
  Server,
} from 'lucide-react';
import { useToast } from './Toast';

interface CmdbAssetRecord {
  id: string;
  tenantId: string;
  assetKey: string;
  hostname: string;
  ipOrCidr: string;
  assetType: 'server' | 'container' | 'network_device' | 'web_app' | 'subnet' | 'database';
  environment: string;
  criticalityTier: 'Tier-0' | 'Tier-1' | 'Tier-2' | 'Tier-3';
  owner: string;
  discoverySource: string;
  openPortsCount: number;
  openVulnsCount: number;
  riskScore: number;
  status: 'active' | 'decommissioned' | 'quarantined';
  tags: string[];
  lastSeenAt: string;
}

interface EnterpriseCmdbViewProps {
  activeTenantId?: string;
}

export default function EnterpriseCmdbView({ activeTenantId }: EnterpriseCmdbViewProps) {
  const { showToast } = useToast();
  const [assets, setAssets] = useState<CmdbAssetRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [search, setSearch] = useState('');
  const [tierFilter, setTierFilter] = useState<string>('all');
  const [showAdd, setShowAdd] = useState(false);
  const [draft, setDraft] = useState({
    hostname: '',
    ipOrCidr: '',
    assetType: 'server' as CmdbAssetRecord['assetType'],
    criticalityTier: 'Tier-1' as CmdbAssetRecord['criticalityTier'],
    owner: 'Platform Engineering',
    environment: 'Production',
    riskScore: 30,
  });

  const loadAssets = useCallback(async () => {
    setLoading(true);
    try {
      const qs = activeTenantId && activeTenantId !== 'all' ? `?tenantId=${encodeURIComponent(activeTenantId)}` : '';
      const res = await fetch(`/api/cmdb/assets${qs}`);
      if (!res.ok) throw new Error('Failed to load CMDB asset catalog.');
      const data = await res.json();
      setAssets(Array.isArray(data.assets) ? data.assets : []);
    } catch (err: any) {
      showToast(err?.message || 'Unable to load CMDB assets.', 'error');
    } finally {
      setLoading(false);
    }
  }, [activeTenantId, showToast]);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await fetch('/api/cmdb/sync', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Discovery sync failed.');
      setAssets(Array.isArray(data.assets) ? data.assets : assets);
      showToast(`Synchronized ${data.syncedCount ?? 0} assets from SIEM & Security Monitoring.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to sync platform telemetry.', 'error');
    } finally {
      setSyncing(false);
    }
  };

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/cmdb/assets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...draft,
          tenantId: activeTenantId && activeTenantId !== 'all' ? activeTenantId : 'tenant-hq',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Could not register asset.');
      setAssets(Array.isArray(data.assets) ? data.assets : assets);
      setShowAdd(false);
      setDraft({
        hostname: '',
        ipOrCidr: '',
        assetType: 'server',
        criticalityTier: 'Tier-1',
        owner: 'Platform Engineering',
        environment: 'Production',
        riskScore: 30,
      });
      showToast('Asset registered in Enterprise CMDB.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save CMDB asset.', 'error');
    }
  };

  const handleDelete = async (id: string) => {
    try {
      const res = await fetch(`/api/cmdb/assets/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to remove asset.');
      setAssets(Array.isArray(data.assets) ? data.assets : assets.filter((a) => a.id !== id));
      showToast('Removed asset from CMDB.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to remove asset.', 'error');
    }
  };

  const filtered = assets.filter((a) => {
    if (tierFilter !== 'all' && a.criticalityTier !== tierFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return `${a.hostname} ${a.ipOrCidr} ${a.owner} ${a.discoverySource} ${a.tags.join(' ')}`.toLowerCase().includes(q);
    }
    return true;
  });

  const avgRisk =
    assets.length > 0 ? Math.round(assets.reduce((s, a) => s + a.riskScore, 0) / assets.length) : 0;

  return (
    <div data-testid="enterprise-cmdb-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Database size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Unified Attack Surface &amp; Asset Graph</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{assets.length} tracked assets</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Enterprise CMDB &amp; Continuous Asset Inventory
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Consolidates hosts, Docker containers, network devices, web gateways, and subnets discovered across SIEM, Security Monitoring, and active scans with criticality tiers and ownership.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSync}
            disabled={syncing}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
          >
            <RefreshCw size={13} className={syncing ? 'animate-spin' : ''} />
            <span>{syncing ? 'Syncing Telemetry...' : 'Auto-Discover & Sync'}</span>
          </button>
          <button
            type="button"
            onClick={() => setShowAdd((v) => !v)}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Plus size={14} />
            <span>{showAdd ? 'Cancel' : 'Register Asset'}</span>
          </button>
        </div>
      </div>

      {/* KPI Band */}
      <div className="grid grid-cols-1 sm:grid-cols-3 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Tier-0 Crown Jewels</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {assets.filter((a) => a.criticalityTier === 'Tier-0').length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Mission-critical identity, SIEM &amp; core nodes</div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Mean Asset Risk Score</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {avgRisk}/100
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Aggregated across open ports, drift &amp; CVEs</div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">High-Risk Assets (&ge; 55)</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400">
            {assets.filter((a) => a.riskScore >= 55).length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Prioritized for patch &amp; baseline verification</div>
        </div>
      </div>

      {showAdd && (
        <form
          onSubmit={handleAdd}
          className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs"
        >
          <input
            required
            type="text"
            value={draft.hostname}
            onChange={(e) => setDraft({ ...draft, hostname: e.target.value })}
            placeholder="Hostname (e.g. api-gw-02.enterprise.local)"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <input
            required
            type="text"
            value={draft.ipOrCidr}
            onChange={(e) => setDraft({ ...draft, ipOrCidr: e.target.value })}
            placeholder="IP or CIDR (e.g. 10.0.12.44)"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-mono"
          />
          <input
            type="text"
            value={draft.owner}
            onChange={(e) => setDraft({ ...draft, owner: e.target.value })}
            placeholder="Owner / Business Unit"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <select
            value={draft.assetType}
            onChange={(e) => setDraft({ ...draft, assetType: e.target.value as any })}
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          >
            <option value="server">Server</option>
            <option value="container">Docker Container</option>
            <option value="web_app">Web Application</option>
            <option value="network_device">Network / Firewall</option>
            <option value="database">Database</option>
            <option value="subnet">Subnet / CIDR</option>
          </select>
          <select
            value={draft.criticalityTier}
            onChange={(e) => setDraft({ ...draft, criticalityTier: e.target.value as any })}
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          >
            <option value="Tier-0">Tier-0 (Crown Jewel)</option>
            <option value="Tier-1">Tier-1 (High)</option>
            <option value="Tier-2">Tier-2 (Standard)</option>
            <option value="Tier-3">Tier-3 (Low / Lab)</option>
          </select>
          <div className="flex items-center justify-end gap-2">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
            >
              Save Asset
            </button>
          </div>
        </form>
      )}

      {/* Asset Table */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 text-xs">
            {(['all', 'Tier-0', 'Tier-1', 'Tier-2', 'Tier-3'] as const).map((tier) => (
              <button
                key={tier}
                type="button"
                onClick={() => setTierFilter(tier)}
                className={`px-2.5 py-1 rounded-md font-semibold transition-colors ${
                  tierFilter === tier
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-100 dark:bg-slate-900 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tier === 'all' ? 'All Tiers' : tier}
              </button>
            ))}
          </div>

          <div className="relative">
            <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search hostname, IP, owner..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-800 text-xs w-60 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d1118] text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Asset &amp; Hostname</th>
                <th className="py-2.5 px-4 font-semibold">IP / CIDR</th>
                <th className="py-2.5 px-4 font-semibold">Tier · Type</th>
                <th className="py-2.5 px-4 font-semibold">Owner &amp; Source</th>
                <th className="py-2.5 px-4 font-semibold text-right">Risk Score</th>
                <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    Loading Enterprise CMDB inventory...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No assets match your filter. Click Auto-Discover &amp; Sync or Register Asset.
                  </td>
                </tr>
              ) : (
                filtered.map((asset) => (
                  <tr key={asset.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                        <Server size={13} className="text-blue-600 dark:text-blue-400 shrink-0" />
                        <span>{asset.hostname}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {asset.environment} · {asset.tags.join(' · ') || 'untagged'}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {asset.ipOrCidr}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap text-slate-600 dark:text-slate-300">
                      <span className="font-mono font-semibold">{asset.criticalityTier}</span>
                      <span className="mx-1.5 text-slate-400">·</span>
                      <span className="capitalize">{asset.assetType.replace('_', ' ')}</span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-slate-800 dark:text-slate-200">{asset.owner}</div>
                      <div className="text-[11px] text-slate-500">{asset.discoverySource}</div>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold">
                      <span
                        className={
                          asset.riskScore >= 65
                            ? 'text-red-600 dark:text-red-400'
                            : asset.riskScore >= 40
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }
                      >
                        {asset.riskScore}/100
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => handleDelete(asset.id)}
                        title="Remove asset"
                        className="p-1.5 rounded text-slate-400 hover:text-red-500 transition-colors"
                      >
                        <Trash2 size={13} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
