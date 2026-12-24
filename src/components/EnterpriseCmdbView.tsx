import React, { useEffect, useState, useCallback } from 'react';
import { Server, RefreshCw, Plus, ChevronRight, X, Crosshair, Radar } from 'lucide-react';
import { useToast } from './Toast';
import { useTenant } from '../context/TenantContext';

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

export default function EnterpriseCmdbView({ onNavigateTab }: { onNavigateTab?: (tab: string) => void }) {
  const { showToast } = useToast();
  const { selectedTenantId, selectedTenant } = useTenant();
  const [assets, setAssets] = useState<CmdbAsset[]>([]);
  const [summary, setSummary] = useState({ totalAssets: 0, tier0Count: 0, tier1Count: 0, assetsWithVulns: 0 });
  const [search, setSearch] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [selectedAsset, setSelectedAsset] = useState<CmdbAsset | null>(null);
  const [form, setForm] = useState({
    hostname: '',
    ipAddress: '',
    assetClass: 'server',
    criticality: 'Tier-1' as 'Tier-0' | 'Tier-1' | 'Tier-2' | 'Tier-3',
    owner: 'Core Infrastructure',
  });

  const loadAssets = useCallback(async () => {
    const q = selectedTenantId !== 'all' ? `?tenantId=${encodeURIComponent(selectedTenantId)}` : '';
    const res = await fetch(`/api/cmdb/assets${q}`);
    if (res.ok) {
      const data = await res.json();
      setAssets(data.assets || []);
      if (data.summary) setSummary(data.summary);
    }
  }, [selectedTenantId]);

  useEffect(() => {
    void loadAssets();
  }, [loadAssets]);

  useEffect(() => {
    if (!selectedAsset) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelectedAsset(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selectedAsset]);

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.hostname.trim()) return;
    const res = await fetch('/api/cmdb/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...form,
        tenantId: selectedTenantId !== 'all' ? selectedTenantId : 'tenant-hq',
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not register asset.', 'error');
      return;
    }
    await loadAssets();
    setForm({ hostname: '', ipAddress: '', assetClass: 'server', criticality: 'Tier-1', owner: 'Core Infrastructure' });
    setShowAddForm(false);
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
      <div className="ui-surface-card overflow-hidden">
        <div className="px-6 py-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200/70 dark:border-slate-800/80">
          <div className="space-y-1">
            <h2 className="text-lg sm:text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Server size={18} className="ui-accent-text" />
              <span>Enterprise CMDB &amp; Attack Surface</span>
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {selectedTenant ? `${selectedTenant.name} · ` : 'All Tenants · '}
              Auto-reconciled from SIEM telemetry, Security Monitoring &amp; Pentest findings
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter hostname, IP, owner..."
              className="px-3 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700 w-52 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <button
              type="button"
              onClick={() => setShowAddForm((v) => !v)}
              className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus size={13} />
              <span>Add Asset</span>
            </button>
            <button
              type="button"
              onClick={loadAssets}
              className="px-3 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <RefreshCw size={13} />
              <span>Sync</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/70 dark:divide-slate-800/80">
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Tracked Assets</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
              {summary.totalAssets}
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Tier-0 Crown Jewels</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-red-600 dark:text-red-400 mt-1">
              {summary.tier0Count}
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Tier-1 Production</div>
            <div className="text-2xl font-semibold font-mono tabular-nums ui-accent-text mt-1">
              {summary.tier1Count}
            </div>
          </div>
          <div className="px-6 py-4">
            <div className="text-xs text-slate-500">Assets with Findings</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1">
              {summary.assetsWithVulns}
            </div>
          </div>
        </div>
      </div>

      {/* Progressive Disclosure: Manual Asset Form */}
      {showAddForm && (
        <form
          onSubmit={handleAddAsset}
          className="ui-surface-card p-4 grid grid-cols-1 sm:grid-cols-5 gap-2.5 text-xs"
        >
          <input
            required
            type="text"
            value={form.hostname}
            onChange={(e) => setForm({ ...form, hostname: e.target.value })}
            placeholder="Hostname (e.g. erp-core.corp.local)"
            className="px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
          />
          <input
            type="text"
            value={form.ipAddress}
            onChange={(e) => setForm({ ...form, ipAddress: e.target.value })}
            placeholder="IP Address (optional)"
            className="px-3 py-2 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
          />
          <select
            value={form.criticality}
            onChange={(e) => setForm({ ...form, criticality: e.target.value as any })}
            className="px-3 py-2 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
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
            className="px-3 py-2 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700"
          />
          <button
            type="submit"
            className="px-3 py-2 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center justify-center gap-1"
          >
            <Plus size={13} /> Save Asset
          </button>
        </form>
      )}

      {/* Clean Interactive Asset Table (Click any row for Slide-Over Detail Drawer) */}
      <div className="ui-surface-card overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200/80 dark:border-slate-800/80 text-slate-500 dark:text-slate-400">
            <tr>
              <th className="px-5 py-3.5 font-medium">Asset / Hostname</th>
              <th className="px-4 py-3.5 font-medium">IP Address</th>
              <th className="px-4 py-3.5 font-medium">Tier</th>
              <th className="px-4 py-3.5 font-medium">Owner</th>
              <th className="px-4 py-3.5 font-medium">Exposure</th>
              <th className="px-4 py-3.5 font-medium text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/80">
            {filtered.map((a) => (
              <tr
                key={a.id}
                onClick={() => setSelectedAsset(a)}
                className="cursor-pointer hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
              >
                <td className="px-5 py-3.5 font-medium text-slate-900 dark:text-slate-100">{a.hostname}</td>
                <td className="px-4 py-3.5 font-mono text-slate-500">{a.ipAddress || '—'}</td>
                <td className="px-4 py-3.5 font-mono font-semibold ui-accent-text">{a.criticality}</td>
                <td className="px-4 py-3.5 text-slate-600 dark:text-slate-300">{a.owner}</td>
                <td className="px-4 py-3.5 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {a.openPortsCount} ports · {a.vulnCount} vulns
                </td>
                <td className="px-4 py-3.5 text-right text-slate-400">
                  <ChevronRight size={14} className="inline" />
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={6} className="px-5 py-10 text-center text-slate-500">
                  No assets match the current tenant or filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Progressive Disclosure Slide-Over Asset Detail Drawer */}
      {selectedAsset && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-950/40 backdrop-blur-[2px]"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setSelectedAsset(null);
          }}
        >
          <aside
            className="w-full max-w-md h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col"
            style={{ backgroundColor: 'var(--ui-surface)' }}
          >
            <div className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-mono ui-accent-text">
                  {selectedAsset.criticality} · {selectedAsset.environment}
                </div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {selectedAsset.hostname}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAsset(null)}
                className="p-1.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 ui-radius-sm"
              >
                <X size={15} />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="text-[11px] text-slate-400">IP Address</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">{selectedAsset.ipAddress || '—'}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Tenant Scope</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">{selectedAsset.tenantId}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Owner</div>
                  <div className="text-slate-800 dark:text-slate-200 mt-0.5">{selectedAsset.owner}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Asset Class</div>
                  <div className="capitalize text-slate-800 dark:text-slate-200 mt-0.5">{selectedAsset.assetClass}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Open Ports</div>
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedAsset.openPortsCount}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Tracked Findings</div>
                  <div className="font-mono font-semibold text-amber-600 dark:text-amber-400 mt-0.5">
                    {selectedAsset.vulnCount}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Discovery Source</div>
                  <div className="text-slate-800 dark:text-slate-200 mt-0.5">{selectedAsset.sourceSystem}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Last Seen</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200 mt-0.5">
                    {new Date(selectedAsset.lastSeenAt).toLocaleString()}
                  </div>
                </div>
              </div>
            </div>

            {onNavigateTab && (
              <div className="p-4 border-t border-slate-200/80 dark:border-slate-800/80 flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedAsset(null);
                    onNavigateTab('bas');
                  }}
                  className="flex-1 px-3 py-2 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                >
                  <Crosshair size={13} />
                  <span>Run BAS Drill</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedAsset(null);
                    onNavigateTab('nmap');
                  }}
                  className="flex-1 px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center justify-center gap-1.5"
                >
                  <Radar size={13} />
                  <span>Nmap Scan</span>
                </button>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
