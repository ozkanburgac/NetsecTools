import React, { useEffect, useState, useCallback } from 'react';
import { Flame, Plus, Copy, Zap, RefreshCw } from 'lucide-react';
import { useToast } from './Toast';

interface CanaryToken {
  id: string;
  tenantId: string;
  token: string;
  label: string;
  decoyType: 'http_beacon' | 'env_credential' | 'admin_panel' | 'kubeconfig_decoy';
  placementHint: string;
  hitCount: number;
  lastTriggeredAt: string | null;
  lastSourceIp: string | null;
  lastCaseId: string | null;
}

export default function HoneypotCanaryView({ onNavigateTab }: { onNavigateTab?: (tab: string) => void }) {
  const { showToast } = useToast();
  const [canaries, setCanaries] = useState<CanaryToken[]>([]);
  const [hits, setHits] = useState<any[]>([]);
  const [form, setForm] = useState({
    label: '',
    decoyType: 'http_beacon' as CanaryToken['decoyType'],
    placementHint: 'Internal Confluence / Reverse Proxy Decoy',
  });

  const loadData = useCallback(async () => {
    const res = await fetch('/api/deception/canaries');
    if (res.ok) {
      const data = await res.json();
      setCanaries(data.canaries || []);
      setHits(data.recentHits || []);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.label.trim()) return;
    const res = await fetch('/api/deception/canaries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(form),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not create canary token.', 'error');
      return;
    }
    setCanaries(data.canaries || []);
    setForm({ label: '', decoyType: 'http_beacon', placementHint: 'Internal Confluence / Reverse Proxy Decoy' });
    showToast('Canary tripwire token minted.', 'success');
  };

  const handleSimulateTrip = async (token: string) => {
    const res = await fetch(`/api/canary/t/${encodeURIComponent(token)}`);
    const data = await res.json();
    if (res.ok) {
      await loadData();
      showToast(
        `Canary triggered! Critical SIEM alert emitted & SOC Case ${data.caseNumber || ''} opened.`,
        'warning'
      );
    }
  };

  const copyTripwireUrl = (token: string) => {
    const url = `${window.location.origin}/api/canary/t/${token}`;
    navigator.clipboard.writeText(url);
    showToast('Tripwire URL copied to clipboard.', 'success');
  };

  return (
    <div data-testid="honeypot-canary-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Zero-False-Positive Lateral Movement Traps · Auto-Emits Critical SIEM Alert &amp; SOC Case
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
            <Flame size={20} className="text-red-500" />
            <span>Internal Honeypot &amp; Canary Token Deception</span>
          </h2>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <button
            type="button"
            onClick={loadData}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300"
          >
            <RefreshCw size={14} />
          </button>
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('soccases')}
              className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
            >
              Open SOC Cases
            </button>
          )}
        </div>
      </div>

      {/* Mint New Canary */}
      <form
        onSubmit={handleCreate}
        className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-4 gap-2.5 text-xs"
      >
        <input
          required
          type="text"
          value={form.label}
          onChange={(e) => setForm({ ...form, label: e.target.value })}
          placeholder="Decoy name (e.g. Fake Finance S3 Backup Hook)"
          className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />
        <select
          value={form.decoyType}
          onChange={(e) => setForm({ ...form, decoyType: e.target.value as any })}
          className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        >
          <option value="http_beacon">HTTP Beacon Trap</option>
          <option value="admin_panel">Decoy Admin Route</option>
          <option value="env_credential">Decoy .env Credential</option>
          <option value="kubeconfig_decoy">Decoy Kubeconfig</option>
        </select>
        <input
          type="text"
          value={form.placementHint}
          onChange={(e) => setForm({ ...form, placementHint: e.target.value })}
          placeholder="Placement location"
          className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />
        <button
          type="submit"
          className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-1"
        >
          <Plus size={13} /> Mint Canary Token
        </button>
      </form>

      {/* Active Canaries */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Deployed Deception Canaries ({canaries.length})
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
          {canaries.map((c) => (
            <div key={c.id} className="px-6 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {c.label} <span className="font-mono font-normal text-slate-500">· {c.decoyType}</span>
                </div>
                <div className="font-mono text-[11px] text-slate-500 truncate">
                  /api/canary/t/{c.token} · {c.placementHint}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <span className={`font-mono tabular-nums font-semibold ${c.hitCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                  {c.hitCount} trigger(s)
                </span>
                <button
                  type="button"
                  onClick={() => copyTripwireUrl(c.token)}
                  className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                >
                  <Copy size={12} /> Copy URL
                </button>
                <button
                  type="button"
                  onClick={() => handleSimulateTrip(c.token)}
                  className="px-2.5 py-1.5 rounded-md bg-red-600 hover:bg-red-500 text-white font-semibold inline-flex items-center gap-1"
                >
                  <Zap size={12} /> Test Tripwire
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Recent Tripwire Hits */}
      {hits.length > 0 && (
        <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Tripwire Trigger History ({hits.length})
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {hits.map((h) => (
              <div key={h.id} className="px-6 py-2.5 flex items-center justify-between gap-2 font-mono">
                <span className="text-red-600 dark:text-red-400 font-semibold">{h.token}</span>
                <span className="text-slate-600 dark:text-slate-300">Source {h.sourceIp}</span>
                <span className="text-slate-500">{new Date(h.triggeredAt).toLocaleString()}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
