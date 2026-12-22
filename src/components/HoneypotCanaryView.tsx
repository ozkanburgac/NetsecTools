import React, { useEffect, useState, useCallback } from 'react';
import {
  Radar,
  Plus,
  Trash2,
  Zap,
  Copy,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react';
import { useToast } from './Toast';

interface CanaryTokenRecord {
  id: string;
  tenantId: string;
  tokenKey: string;
  name: string;
  tokenType: 'http_tripwire' | 'decoy_api_key' | 'dns_canary' | 'tcp_honeypot';
  placement: string;
  decoyValue: string;
  autoCreateSocCase: boolean;
  enabled: boolean;
  hitCount: number;
  lastHitAt: string | null;
  createdAt: string;
}

interface CanaryHitRecord {
  id: string;
  tokenId: string;
  tokenName: string;
  tokenType: string;
  sourceIp: string;
  userAgent: string;
  requestPath: string;
  siemEventId: number | null;
  socCaseId: string | null;
  triggeredAt: string;
}

export default function HoneypotCanaryView({ activeTenantId = 'tenant-hq' }: { activeTenantId?: string }) {
  const { showToast } = useToast();
  const [tokens, setTokens] = useState<CanaryTokenRecord[]>([]);
  const [hits, setHits] = useState<CanaryHitRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [trippingKey, setTrippingKey] = useState<string | null>(null);
  const [draft, setDraft] = useState({
    name: '',
    tokenType: 'http_tripwire' as CanaryTokenRecord['tokenType'],
    placement: 'Internal wiki / decoy credentials file',
    autoCreateSocCase: true,
  });

  const loadState = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/canary/state');
      if (!res.ok) throw new Error('Failed to load deception canary state.');
      const data = await res.json();
      setTokens(Array.isArray(data.tokens) ? data.tokens : []);
      setHits(Array.isArray(data.hits) ? data.hits : []);
    } catch (err: any) {
      showToast(err?.message || 'Unable to load honeypot & canary tokens.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadState();
  }, [loadState]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/canary/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...draft, tenantId: activeTenantId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Could not deploy canary token.');
      setTokens(Array.isArray(data.tokens) ? data.tokens : tokens);
      setHits(Array.isArray(data.hits) ? data.hits : hits);
      setShowCreate(false);
      setDraft({
        name: '',
        tokenType: 'http_tripwire',
        placement: 'Internal wiki / decoy credentials file',
        autoCreateSocCase: true,
      });
      showToast('Deception canary token deployed.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to deploy canary token.', 'error');
    }
  };

  const handleTestTripwire = async (token: CanaryTokenRecord) => {
    setTrippingKey(token.tokenKey);
    try {
      const res = await fetch(`/api/canary/trip/${encodeURIComponent(token.tokenKey)}`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Tripwire test failed.');
      setTokens(Array.isArray(data.tokens) ? data.tokens : tokens);
      setHits(Array.isArray(data.hits) ? data.hits : hits);
      showToast(
        `Canary "${token.name}" triggered — SIEM event #${data.hit?.siemEventId ?? 'logged'} & SOC case created.`,
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Could not trigger canary test.', 'error');
    } finally {
      setTrippingKey(null);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      const res = await fetch(`/api/canary/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Failed to remove token.');
      setTokens(Array.isArray(data.tokens) ? data.tokens : tokens.filter((t) => t.id !== id));
      showToast('Removed deception token.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to remove canary token.', 'error');
    }
  };

  const copyValue = (val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    showToast('Copied decoy indicator to clipboard.', 'info');
  };

  return (
    <div data-testid="honeypot-canary-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Radar size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Active Defense &amp; Early Intrusion Detection</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{tokens.length} decoys armed</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Internal Honeypot &amp; Canary Token Deception
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Deploy zero-false-positive HTTP tripwires, decoy API keys, DNS canaries, and internal TCP listeners. Any touch emits a Critical SIEM alert, triggers Sigma deception rules, and opens a SOC incident case.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadState}
            disabled={loading}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300"
            title="Refresh deception telemetry"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          </button>
          <button
            type="button"
            onClick={() => setShowCreate((v) => !v)}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Plus size={14} />
            <span>{showCreate ? 'Cancel' : 'Deploy Canary Token'}</span>
          </button>
        </div>
      </div>

      {showCreate && (
        <form
          onSubmit={handleCreate}
          className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs"
        >
          <input
            required
            type="text"
            value={draft.name}
            onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            placeholder="Canary Name (e.g. Finance Share Decoy Key)"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <select
            value={draft.tokenType}
            onChange={(e) => setDraft({ ...draft, tokenType: e.target.value as any })}
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          >
            <option value="http_tripwire">Live HTTP Tripwire Endpoint</option>
            <option value="decoy_api_key">Decoy API / Service Key</option>
            <option value="dns_canary">Internal DNS Canary Hostname</option>
            <option value="tcp_honeypot">Internal TCP Decoy Listener</option>
          </select>
          <input
            type="text"
            value={draft.placement}
            onChange={(e) => setDraft({ ...draft, placement: e.target.value })}
            placeholder="Placement description"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <label className="md:col-span-2 inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={draft.autoCreateSocCase}
              onChange={(e) => setDraft({ ...draft, autoCreateSocCase: e.target.checked })}
            />
            <span>Automatically open a Critical SOC Incident Case when touched</span>
          </label>
          <div className="flex justify-end">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
            >
              Create &amp; Arm Canary
            </button>
          </div>
        </form>
      )}

      {/* Armed Canaries Table */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Armed Canary Tokens &amp; Decoy Listeners ({tokens.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d1118] text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Canary Name &amp; Placement</th>
                <th className="py-2.5 px-4 font-semibold">Type</th>
                <th className="py-2.5 px-4 font-semibold">Decoy Endpoint / Value</th>
                <th className="py-2.5 px-4 font-semibold text-right">Hits</th>
                <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {tokens.map((t) => (
                <tr key={t.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30">
                  <td className="py-3 px-4">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{t.name}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{t.placement}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {t.tokenType.replace('_', ' ')}
                  </td>
                  <td className="py-3 px-4 font-mono text-[11px] text-blue-600 dark:text-blue-400">
                    <div className="inline-flex items-center gap-1.5">
                      <span>{t.decoyValue}</span>
                      <button
                        type="button"
                        onClick={() => copyValue(t.decoyValue)}
                        className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        title="Copy decoy value"
                      >
                        <Copy size={12} />
                      </button>
                    </div>
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold">
                    <span className={t.hitCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}>
                      {t.hitCount}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleTestTripwire(t)}
                        disabled={trippingKey !== null}
                        className="px-2.5 py-1 rounded-md border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-300 font-semibold inline-flex items-center gap-1"
                      >
                        <Zap size={11} />
                        <span>{trippingKey === t.tokenKey ? 'Triggering...' : 'Test Tripwire'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(t.id)}
                        className="p-1.5 rounded text-slate-400 hover:text-red-500"
                        title="Remove canary"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {tokens.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500">
                    No canary tokens deployed yet. Deploy an HTTP tripwire or decoy key to arm internal deception.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Tripwire Hits */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-sm font-semibold text-slate-900 dark:text-slate-100">
          <span>Deception Alert Log ({hits.length})</span>
          <span className="text-xs font-normal text-slate-500">
            {hits.length === 0 ? (
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 size={13} /> Zero unauthorized touches recorded
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-semibold">
                <AlertTriangle size={13} /> {hits.length} tripwire trigger(s) escalated
              </span>
            )}
          </span>
        </div>
        {hits.length > 0 && (
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {hits.slice(0, 12).map((h) => (
              <div key={h.id} className="px-5 py-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-red-600 dark:text-red-400">{h.tokenName}</div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    Source {h.sourceIp} · Path {h.requestPath} · SIEM Event #{h.siemEventId ?? '—'}
                    {h.socCaseId ? ` · SOC Case ${h.socCaseId}` : ''}
                  </div>
                </div>
                <div className="font-mono tabular-nums text-[11px] text-slate-500">
                  {new Date(h.triggeredAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
