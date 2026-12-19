import React, { useEffect, useState } from 'react';
import { ShieldBan, X, Copy, Check, Terminal, RotateCcw, AlertTriangle, Loader2 } from 'lucide-react';
import { useToast } from './Toast';

export interface FirewallBlockVendorCommand {
  id: string;
  label: string;
  platform: string;
  blockCommand: string;
  unblockCommand: string;
  notes: string;
}

export interface FirewallBlockBundle {
  ip: string;
  ipVersion: 4 | 6;
  reason: string;
  generatedAt: string;
  vendors: FirewallBlockVendorCommand[];
}

interface FirewallBlockModalProps {
  ip: string | null;
  reason?: string;
  onClose: () => void;
}

export default function FirewallBlockModal({ ip, reason, onClose }: FirewallBlockModalProps) {
  const { addToast } = useToast();
  const [bundle, setBundle] = useState<FirewallBlockBundle | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedVendorId, setSelectedVendorId] = useState<string>('fortigate');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!ip) {
      setBundle(null);
      setError(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);

    fetch('/api/siem/syslog/block-commands', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: reason || 'NetSec SIEM containment' }),
    })
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to generate firewall block commands.');
        if (!cancelled) {
          setBundle(data);
          if (data.vendors?.length > 0) {
            setSelectedVendorId((prev) =>
              data.vendors.some((v: FirewallBlockVendorCommand) => v.id === prev) ? prev : data.vendors[0].id
            );
          }
        }
      })
      .catch((err: any) => {
        if (!cancelled) setError(err?.message || 'Unable to generate block commands.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [ip, reason]);

  if (!ip) return null;

  const activeVendor = bundle?.vendors.find((v) => v.id === selectedVendorId) || bundle?.vendors[0] || null;

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      addToast('Firewall CLI command copied to clipboard.', 'success');
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      addToast('Unable to copy automatically — please copy manually.', 'error');
    }
  };

  return (
    <div
      data-testid="firewall-block-modal"
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-slate-900 border border-slate-700/80 rounded-2xl max-w-3xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-3 bg-slate-950/60">
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 shrink-0">
              <ShieldBan className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 flex-wrap">
                <span>One-Click Firewall Block Commands</span>
                <span className="font-mono text-xs px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300">
                  {ip}
                </span>
              </h3>
              <p className="text-xs text-slate-400 truncate mt-0.5">
                {reason || 'Copy-ready containment & rollback CLI snippets for on-premise firewalls and routers'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close block command modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-4">
          {loading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-xs text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin text-emerald-400" />
              Validating IP and generating vendor CLI commands...
            </div>
          ) : error ? (
            <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          ) : bundle && activeVendor ? (
            <>
              <div className="flex flex-wrap gap-1.5">
                {bundle.vendors.map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    data-testid={`block-vendor-${v.id}`}
                    onClick={() => setSelectedVendorId(v.id)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                      activeVendor.id === v.id
                        ? 'bg-rose-500/20 border-rose-500/40 text-rose-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    {v.label}
                  </button>
                ))}
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-rose-300 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    Block Command — {activeVendor.label}
                  </div>
                  <button
                    type="button"
                    data-testid="copy-block-command"
                    onClick={() => handleCopy('block', activeVendor.blockCommand)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition-colors"
                  >
                    {copiedKey === 'block' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'block' ? 'Copied' : 'Copy Block CLI'}
                  </button>
                </div>
                <pre
                  data-testid="firewall-block-cli-output"
                  className="p-4 text-xs font-mono text-emerald-300 overflow-x-auto whitespace-pre leading-relaxed"
                >
                  {activeVendor.blockCommand}
                </pre>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <RotateCcw className="w-3.5 h-3.5 text-sky-400" />
                    Rollback / Unblock Command
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy('unblock', activeVendor.unblockCommand)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium transition-colors"
                  >
                    {copiedKey === 'unblock' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'unblock' ? 'Copied' : 'Copy Rollback'}
                  </button>
                </div>
                <pre className="p-4 text-xs font-mono text-slate-300 overflow-x-auto whitespace-pre leading-relaxed">
                  {activeVendor.unblockCommand}
                </pre>
              </div>

              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-400">
                <strong className="text-slate-200">Deployment Note:</strong> {activeVendor.notes}
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
