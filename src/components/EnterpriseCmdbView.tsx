import React, { useEffect, useState, useCallback } from 'react';
import { Server, RefreshCw, Plus } from 'lucide-react';
import { useToast } from './Toast';

interface CmdbAsset {
  id: string;
  tenantId: string;
  assetKey: string;
  hostname: string;
  ipAddress: string;
  assetClass: string;
  environment: string;
  criticality: 'Tier-0' | 'Tier-1' | 'Tier-2' | 'Tier-3';
  owner: string;
  openPortsCount: number;
  vulnCount: number;
  sourceSystem: string;
  lastSeenAt: string;
}

export default function EnterpriseCmdbView() {
  const { showToast } = useToast();
  const [assets, setAssets] = useState<CmdbAsset[]>([]);
  const [summary, setSummary] = useState({ totalAssets: 0, tier0Count: 0, tier1Count: 0, assetsWithVulns: 0 });
  const [search, setSearch] = useState('');
  const [form, setForm] = useState({
    hostname: '',
    ipAddress: '',
    assetClass: 'server',
    criticality: 'Tier-1' as 'Tier-0' | 'Tier-1' | 'Tier-2' | 'Tier-3',
    owner: 'Core Infrastructure',
  });

  const loadAssets = useCallback(async () => {
    const res = await fetch('/api/cmdb/assets');
    if (res.ok) {
      const data = await res.json();
      setAssets(data.assets || []);
      if (data.summary) setSummary(data.summary);
    }
  }, []);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.hostname.trim()) return;
    const res = await fetch('/api/cmdb/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(form),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not register asset.', 'error');
      return;
    }
    setAssets(data.assets || []);
    if (data.summary) setSummary(data.summary);
    setForm({ hostname: '', ipAddress: '', assetClass: 'server', criticality: 'Tier-1', owner: 'Core Infrastructure' });
    showToast('Asset registered in Enterprise CMDB.', 'success');
  };

  const filtered = assets.filter((a) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.ipAddress.toLowerCase().includes(q) ||
      a.owner.toLowerCase().includes(q) ||
      a.sourceSystem.toLowerCase().includes(q)
    );
  });

  return (
    <div data-testid="enterprise-cmdb-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Auto-Synced from SIEM Telemetry, Security Monitoring &amp; Penetration Test Findings
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
              <Server size={20} className="text-blue-600 dark:text-blue-400" />
              <span>Enterprise CMDB &amp; Attack Surface Inventory</span>
            </h2>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter hostname, IP, owner..."
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 w-56"
            />
            <button
              type="button"
              onClick={loadAssets}
              className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1.5"
            >
              <RefreshCw size={13} /> Sync Live Inventory
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Tracked Assets</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {summary.totalAssets}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Tier-0 Crown Jewels</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-0.5">
              {summary.tier0Count}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Tier-1 Production</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-blue-600 dark:text-blue-400 mt-0.5">
              {summary.tier1Count}
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Assets with Findings</div>
            <div className="text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-0.5">
              {summary.assetsWithVulns}
            </div>
          </div>
        </div>
      </div>

      {/* Register Manual Asset */}
      <form
        onSubmit={handleAddAsset}
        className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-5 gap-2.5 text-xs"
      >
        <input
          required
          type="text"
          value={form.hostname}
          onChange={(e) => setForm({ ...form, hostname: e.target.value })}
          placeholder="Hostname or service (e.g. erp-core.corp.local)"
          className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />
        <input
          type="text"
          value={form.ipAddress}
          onChange={(e) => setForm({ ...form, ipAddress: e.target.value })}
          placeholder="IP Address (optional)"
          className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />
        <select
          value={form.criticality}
          onChange={(e) => setForm({ ...form, criticality: e.target.value as any })}
          className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        >
          <option value="Tier-0">Tier-0 (Critical)</option>
          <option value="Tier-1">Tier-1 (High)</option>
          <option value="Tier-2">Tier-2 (Standard)</option>
          <option value="Tier-3">Tier-3 (Dev/Lab)</option>
        </select>
        <input
          type="text"
          value={form.owner}
          onChange={(e) => setForm({ ...form, owner: e.target.value })}
          placeholder="Business Owner"
          className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />
        <button
          type="submit"
          className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-1"
        >
          <Plus size={13} /> Register Asset
        </button>
      </form>

      {/* Asset Table */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
            <tr>
              <th className="px-4 py-3 font-semibold">Asset / Hostname</th>
              <th className="px-4 py-3 font-semibold">IP Address</th>
              <th className="px-4 py-3 font-semibold">Tier</th>
              <th className="px-4 py-3 font-semibold">Owner</th>
              <th className="px-4 py-3 font-semibold">Exposure</th>
              <th className="px-4 py-3 font-semibold">Source</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {filtered.map((a) => (
              <tr key={a.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                <td className="px-4 py-3 font-semibold text-slate-900 dark:text-slate-100">{a.hostname}</td>
                <td className="px-4 py-3 font-mono text-slate-500">{a.ipAddress || '—'}</td>
                <td className="px-4 py-3 font-mono font-semibold text-blue-600 dark:text-blue-400">{a.criticality}</td>
                <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{a.owner}</td>
                <td className="px-4 py-3 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {a.openPortsCount} ports · {a.vulnCount} vulns
                </td>
                <td className="px-4 py-3 text-slate-500">{a.sourceSystem}</td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No assets match the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
