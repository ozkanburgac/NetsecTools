import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Radio, CheckCircle2, AlertTriangle, Clock, ShieldCheck, Loader2 } from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import { useSocAuth } from '../context/SocAuthContext';

interface ThreatFeedDefinition {
  id: string;
  name: string;
  provider: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium';
  maxIndicators: number;
}

interface FeedSyncConfig {
  enabled: boolean;
  intervalHours: 6 | 12 | 24;
  selectedFeeds: string[];
  lastSyncedAt: string | null;
  lastSyncedCount: number;
  lastError: string | null;
}

interface FeedSyncRunRecord {
  id: string;
  triggerType: 'manual' | 'scheduled';
  status: 'success' | 'partial' | 'failed';
  totalImported: number;
  completedAt: string;
  durationMs: number;
}

interface FeedStatusPayload {
  config: FeedSyncConfig;
  isSyncing: boolean;
  availableFeeds: ThreatFeedDefinition[];
  recentRuns: FeedSyncRunRecord[];
}

export default function IocThreatFeedSyncCard({ onSynced }: { onSynced: () => void }) {
  const { showToast } = useToast();
  const { authFetch } = useSocAuth();

  const [status, setStatus] = useState<FeedStatusPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      const resp = await authFetch('/api/ioc/feeds/status');
      if (resp.ok) {
        const data = (await resp.json()) as FeedStatusPayload;
        setStatus(data);
      }
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, [authFetch]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleUpdateConfig = async (patch: Partial<FeedSyncConfig>) => {
    if (savingConfig) return;
    setSavingConfig(true);
    try {
      const resp = await authFetch('/api/ioc/feeds/config', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Failed to update feed sync schedule.', 'error');
        return;
      }
      setStatus(data);
      showToast('Threat feed auto-sync configuration saved.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to update feed schedule.', 'error');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleToggleFeed = (feedId: string) => {
    if (!status) return;
    const current = status.config.selectedFeeds;
    const next = current.includes(feedId)
      ? current.filter((id) => id !== feedId)
      : [...current, feedId];
    if (next.length === 0) {
      showToast('Keep at least one threat feed selected.', 'info');
      return;
    }
    handleUpdateConfig({ selectedFeeds: next });
  };

  const handleSyncNow = async () => {
    if (syncing) return;
    setSyncing(true);
    try {
      const resp = await authFetch('/api/ioc/feeds/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ feedIds: status?.config.selectedFeeds }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showToast(data?.error || 'Threat feed sync failed.', 'error');
        return;
      }
      if (data.status) setStatus(data.status);
      else await loadStatus();
      onSynced();
      const imported = data.run?.totalImported ?? 0;
      showToast(
        `Synced ${imported} public malicious IP indicators into IOC DB & refreshed SIEM live matching.`,
        data.ok ? 'success' : 'error'
      );
    } catch (err: any) {
      showToast(err?.message || 'Threat feed sync failed.', 'error');
    } finally {
      setSyncing(false);
    }
  };

  if (loading && !status) return null;

  const config = status?.config;
  const feeds = status?.availableFeeds || [];
  const lastRun = status?.recentRuns?.[0];

  return (
    <div
      data-testid="ioc-threat-feed-sync-card"
      className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4"
    >
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <Radio size={15} className="text-emerald-500" />
            Automated Public Threat Feed Sync (Feeds SIEM Live Syslog IOC Matching)
          </h4>
          <p className="text-xs text-zinc-500 dark:text-zinc-400">
            Pull verified active attacker &amp; botnet C2 IP blocklists directly into your local SQLite IOC Database and immediately refresh SIEM syslog correlation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs">
            <Clock size={12} className="text-zinc-400" />
            <span className="text-zinc-500">Auto-Sync:</span>
            <select
              aria-label="Threat feed auto-sync schedule"
              disabled={savingConfig}
              value={config?.enabled ? String(config.intervalHours) : 'manual'}
              onChange={(e) => {
                const val = e.target.value;
                if (val === 'manual') {
                  handleUpdateConfig({ enabled: false });
                } else {
                  handleUpdateConfig({ enabled: true, intervalHours: Number(val) as 6 | 12 | 24 });
                }
              }}
              className="bg-transparent font-semibold text-zinc-900 dark:text-zinc-100 focus:outline-none"
            >
              <option value="manual">Manual Only</option>
              <option value="6">Every 6 Hours</option>
              <option value="12">Every 12 Hours</option>
              <option value="24">Every 24 Hours</option>
            </select>
          </div>

          <button
            type="button"
            data-testid="ioc-sync-feeds-btn"
            onClick={handleSyncNow}
            disabled={syncing || status?.isSyncing}
            className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            {syncing || status?.isSyncing ? (
              <>
                <Loader2 size={13} className="animate-spin" />
                Syncing Feeds...
              </>
            ) : (
              <>
                <RefreshCw size={13} />
                Sync Threat Feeds Now
              </>
            )}
          </button>
        </div>
      </div>

      {/* Official Feed Checkboxes */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
        {feeds.map((feed) => {
          const selected = Boolean(config?.selectedFeeds.includes(feed.id));
          return (
            <button
              key={feed.id}
              type="button"
              onClick={() => handleToggleFeed(feed.id)}
              className={clsx(
                'text-left rounded-xl border p-3 transition-colors space-y-1',
                selected
                  ? 'bg-emerald-500/8 border-emerald-500/35'
                  : 'bg-zinc-50/70 dark:bg-zinc-950/60 border-zinc-200 dark:border-zinc-800 opacity-65 hover:opacity-100'
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                  {feed.provider}
                </span>
                <span
                  className={clsx(
                    'px-1.5 py-0.5 rounded text-[10px] font-bold',
                    feed.severity === 'Critical'
                      ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                      : 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                  )}
                >
                  {feed.severity}
                </span>
              </div>
              <div className="text-[11px] font-medium text-zinc-700 dark:text-zinc-300 truncate">{feed.name}</div>
              <div className="text-[10px] text-zinc-500 line-clamp-2">{feed.description}</div>
            </button>
          );
        })}
      </div>

      {/* Sync Status Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500">
        <div className="flex items-center gap-2">
          {config?.lastError ? (
            <span className="inline-flex items-center gap-1 text-red-500">
              <AlertTriangle size={12} /> Last sync error: {config.lastError}
            </span>
          ) : config?.lastSyncedAt ? (
            <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 size={12} />
              Last synced {new Date(config.lastSyncedAt).toLocaleString()} · {config.lastSyncedCount} IPs upserted
              {lastRun ? ` (${lastRun.durationMs}ms)` : ''}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck size={12} className="text-zinc-400" />
              Not yet synced. Click &ldquo;Sync Threat Feeds Now&rdquo; to populate live attacker blocklists.
            </span>
          )}
        </div>
        <span className="font-mono text-[10px] text-zinc-400">
          Allowlisted HTTPS feeds · Immediate SIEM IOC cache refresh
        </span>
      </div>
    </div>
  );
}
