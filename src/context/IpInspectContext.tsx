import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  X,
  Crosshair,
  ShieldBan,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  Briefcase,
  Database,
  Globe,
  RefreshCw,
  Copy,
  Check,
  AlertTriangle,
  Activity,
  ExternalLink,
  Loader2,
  Lock,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from './SocAuthContext';
import { useToast } from '../components/Toast';
import FirewallBlockModal from '../components/FirewallBlockModal';

export interface UnifiedIpInspectData {
  ip: string;
  ipVersion: 4 | 6;
  isPrivate: boolean;
  inspectedAt: string;
  geo: {
    resolved: boolean;
    country: string;
    countryCode: string;
    city: string;
    region: string;
    lat: number | null;
    lon: number | null;
    timezone: string;
  };
  iocRecord: {
    id: string;
    verdict: string;
    severity: string;
    confidence: number;
    malwareFamily: string;
    threatActor: string;
    tags: string[];
    summary: string;
    updatedAt: string;
  } | null;
  edl: {
    blocked: boolean;
    allowlisted: boolean;
    allowlistMatch: string | null;
    entry: {
      id: string;
      ip: string;
      reason: string;
      source: string;
      severity: string;
      status: 'active' | 'revoked';
      addedBy: string;
      createdAt: string;
      expiresAt: string | null;
    } | null;
  };
  siem: {
    eventCount: number;
    alertCount: number;
    correlationCount: number;
    recentEvents: Array<{
      id: number;
      receivedAt: string;
      hostname: string;
      vendor: string;
      severityName: string;
      action: string;
      message: string;
    }>;
    recentAlerts: Array<{
      id: string;
      createdAt: string;
      ruleName: string;
      severity: string;
      hostname: string;
      status: string;
      summary: string;
    }>;
    recentCorrelations: Array<{
      id: string;
      createdAt: string;
      playbookName: string;
      mitreTactic: string;
      severity: string;
      status: string;
      stageSummary: string;
    }>;
  };
  cases: Array<{
    id: string;
    caseNumber: string;
    title: string;
    severity: string;
    status: string;
    assignee: string;
    updatedAt: string;
  }>;
}

interface IpInspectContextValue {
  inspectedIp: string | null;
  inspectIp: (ip: string, contextNote?: string) => void;
  closeDrawer: () => void;
}

const IpInspectContext = createContext<IpInspectContextValue | null>(null);

function severityBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'bg-rose-500/15 text-rose-400 border-rose-500/35';
  if (s === 'high') return 'bg-orange-500/15 text-orange-400 border-orange-500/35';
  if (s === 'medium') return 'bg-amber-500/15 text-amber-400 border-amber-500/35';
  return 'bg-sky-500/15 text-sky-400 border-sky-500/35';
}

function formatShortTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function IpInspectProvider({
  onNavigateTab,
  children,
}: {
  onNavigateTab?: (tabId: string) => void;
  children: React.ReactNode;
}) {
  const { authFetch } = useSocAuth();
  const { showToast } = useToast();

  const [inspectedIp, setInspectedIp] = useState<string | null>(null);
  const [contextNote, setContextNote] = useState<string | undefined>(undefined);
  const [data, setData] = useState<UnifiedIpInspectData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [siemSubTab, setSiemSubTab] = useState<'alerts' | 'correlations' | 'events'>('alerts');
  const [copiedIp, setCopiedIp] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [cliModalIp, setCliModalIp] = useState<string | null>(null);

  const loadInspection = useCallback(async (ip: string) => {
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/soc/ip-inspect/${encodeURIComponent(ip)}`);
      const body = await resp.json();
      if (!resp.ok) {
        throw new Error(body?.error || 'Failed to inspect IP address.');
      }
      setData(body as UnifiedIpInspectData);
      if (body.siem?.alertCount > 0) {
        setSiemSubTab('alerts');
      } else if (body.siem?.correlationCount > 0) {
        setSiemSubTab('correlations');
      } else {
        setSiemSubTab('events');
      }
    } catch (err: any) {
      setError(err?.message || 'Unable to inspect IP address.');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const inspectIp = useCallback(
    (rawIp: string, note?: string) => {
      const cleaned = rawIp.trim();
      if (!cleaned) return;
      setInspectedIp(cleaned);
      setContextNote(note);
      void loadInspection(cleaned);
    },
    [loadInspection]
  );

  const closeDrawer = useCallback(() => {
    setInspectedIp(null);
    setContextNote(undefined);
    setError(null);
  }, []);

  useEffect(() => {
    if (!inspectedIp) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !cliModalIp) {
        closeDrawer();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [inspectedIp, cliModalIp, closeDrawer]);

  const handleCopyIp = async () => {
    if (!inspectedIp) return;
    try {
      await navigator.clipboard.writeText(inspectedIp);
      setCopiedIp(true);
      showToast(`Copied ${inspectedIp} to clipboard.`, 'info');
      setTimeout(() => setCopiedIp(false), 1800);
    } catch {
      showToast('Clipboard copy failed.', 'error');
    }
  };

  const handleToggleEdl = async () => {
    if (!data) return;
    setActionBusy('edl');
    try {
      if (data.edl.blocked && data.edl.entry) {
        const resp = await authFetch(`/api/soar/edl/entries/${encodeURIComponent(data.edl.entry.id)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: 'revoked' }),
        });
        const body = await resp.json();
        if (!resp.ok) throw new Error(body?.error || 'Failed to revoke EDL block.');
        showToast(`Revoked ${data.ip} from Firewall EDL blocklist.`, 'info');
      } else {
        const resp = await authFetch('/api/soar/edl/entries', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ip: data.ip,
            severity: data.iocRecord?.severity || (data.siem.alertCount > 0 ? 'High' : 'Medium'),
            source: 'Quick-Inspect',
            reason: contextNote || `Analyst containment via Unified IP Quick-Inspect (${data.siem.alertCount} SIEM alerts)`,
          }),
        });
        const body = await resp.json();
        if (!resp.ok) throw new Error(body?.error || 'Failed to add IP to Firewall EDL.');
        showToast(`Added ${data.ip} to live Firewall EDL blocklist.`, 'success', {
          actionLabel: 'Open EDL Feed',
          onAction: () => {
            closeDrawer();
            onNavigateTab?.('soarhub');
          },
        });
      }
      await loadInspection(data.ip);
    } catch (err: any) {
      showToast(err?.message || 'EDL update failed.', 'error');
    } finally {
      setActionBusy(null);
    }
  };

  const handleCreateCase = async () => {
    if (!data) return;
    setActionBusy('case');
    try {
      const resp = await authFetch('/api/soc/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `Suspicious Activity Investigation — ${data.ip}`,
          description:
            contextNote ||
            `Opened from Unified IP Quick-Inspect. GeoIP: ${data.geo.resolved ? `${data.geo.city || ''} ${data.geo.country}`.trim() : 'Unresolved'}. SIEM telemetry: ${data.siem.eventCount} events, ${data.siem.alertCount} alerts, ${data.siem.correlationCount} correlations.`,
          severity: data.iocRecord?.severity === 'Critical' || data.siem.correlationCount > 0 ? 'Critical' : 'High',
          sourceType: 'manual',
          sourceIps: [data.ip],
          mitreTactic: data.siem.recentCorrelations[0]?.mitreTactic || 'Initial Access',
        }),
      });
      const body = await resp.json();
      if (!resp.ok) throw new Error(body?.error || 'Failed to open incident case.');
      const caseNo = body?.caseRecord?.caseNumber || 'New Case';
      showToast(`Created incident ${caseNo} linked to ${data.ip}.`, 'success', {
        actionLabel: 'View in Case Manager',
        onAction: () => {
          closeDrawer();
          onNavigateTab?.('soccases');
        },
      });
      await loadInspection(data.ip);
    } catch (err: any) {
      showToast(err?.message || 'Failed to create incident case.', 'error');
    } finally {
      setActionBusy(null);
    }
  };

  const handleFlagIoc = async () => {
    if (!data) return;
    setActionBusy('ioc');
    try {
      const resp = await authFetch('/api/ioc/records', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          indicator: data.ip,
          type: 'ip',
          verdict: 'Malicious',
          severity: 'High',
          confidence: 88,
          source: 'SOC Quick-Inspect',
          tags: ['quick-inspect', 'soc-flagged'],
          summary:
            contextNote ||
            `Flagged malicious during Unified IP inspection (${data.siem.alertCount} SIEM alerts, ${data.siem.eventCount} syslog events).`,
        }),
      });
      const body = await resp.json();
      if (!resp.ok) throw new Error(body?.error || 'Failed to save IOC record.');
      showToast(`Flagged ${data.ip} as Malicious in local IOC Database.`, 'success');
      await loadInspection(data.ip);
    } catch (err: any) {
      showToast(err?.message || 'Failed to update IOC Database.', 'error');
    } finally {
      setActionBusy(null);
    }
  };

  return (
    <IpInspectContext.Provider value={{ inspectedIp, inspectIp, closeDrawer }}>
      {children}

      {inspectedIp && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-[2px]"
          role="dialog"
          aria-modal="true"
          aria-label={`Unified IP Inspection for ${inspectedIp}`}
          onClick={closeDrawer}
        >
          <div
            className="w-full max-w-xl h-full bg-white dark:bg-zinc-950 border-l border-zinc-200 dark:border-zinc-800 shadow-2xl flex flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/90 dark:bg-zinc-900/90 flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-500 shrink-0">
                    <Crosshair size={16} />
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="text-base font-bold font-mono text-zinc-900 dark:text-zinc-100 truncate">
                        {inspectedIp}
                      </h2>
                      <button
                        type="button"
                        onClick={handleCopyIp}
                        className="p-1 rounded-md text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors"
                        title="Copy IP address"
                      >
                        {copiedIp ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                      </button>
                      {data && (
                        <>
                          <span className="text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                            IPv{data.ipVersion}
                          </span>
                          <span
                            className={clsx(
                              'text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded border',
                              data.isPrivate
                                ? 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/30'
                                : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                            )}
                          >
                            {data.isPrivate ? 'Internal / Private' : 'External Public'}
                          </span>
                        </>
                      )}
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate mt-0.5">
                      {contextNote || 'Unified SIEM, GeoIP, IOC Reputation, Firewall EDL & Case Dossier'}
                    </p>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => void loadInspection(inspectedIp)}
                  disabled={loading}
                  className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 transition-colors"
                  title="Refresh intelligence"
                >
                  <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
                </button>
                <button
                  type="button"
                  onClick={closeDrawer}
                  className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 transition-colors"
                  aria-label="Close IP inspector"
                >
                  <X size={16} />
                </button>
              </div>
            </div>

            {/* Body */}
            <div className="flex-1 overflow-y-auto p-5 space-y-5">
              {loading && !data ? (
                <div className="py-16 flex flex-col items-center justify-center gap-3 text-xs text-zinc-500">
                  <Loader2 size={22} className="animate-spin text-emerald-500" />
                  <span>Correlating SIEM logs, IOC records, GeoIP, EDL status, and SOC cases...</span>
                </div>
              ) : error ? (
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-600 dark:text-rose-300 flex items-center gap-2.5">
                  <AlertTriangle size={16} className="shrink-0" />
                  <span>{error}</span>
                </div>
              ) : data ? (
                <>
                  {/* Quick Response Actions */}
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      disabled={data.edl.allowlisted || actionBusy !== null}
                      onClick={handleToggleEdl}
                      title={
                        data.edl.allowlisted
                          ? `Protected by EDL safety allowlist (${data.edl.allowlistMatch})`
                          : undefined
                      }
                      className={clsx(
                        'px-3 py-2.5 rounded-xl text-xs font-semibold border flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50',
                        data.edl.allowlisted
                          ? 'bg-zinc-100 dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-500 cursor-not-allowed'
                          : data.edl.blocked
                          ? 'bg-amber-500/15 border-amber-500/40 text-amber-700 dark:text-amber-300 hover:bg-amber-500/25'
                          : 'bg-rose-600 hover:bg-rose-500 border-rose-500 text-white'
                      )}
                    >
                      {actionBusy === 'edl' ? (
                        <Loader2 size={14} className="animate-spin" />
                      ) : data.edl.allowlisted ? (
                        <Lock size={14} />
                      ) : data.edl.blocked ? (
                        <ShieldCheck size={14} />
                      ) : (
                        <ShieldBan size={14} />
                      )}
                      <span>
                        {data.edl.allowlisted
                          ? 'Allowlist Protected'
                          : data.edl.blocked
                          ? 'Revoke EDL Block'
                          : 'Add to Firewall EDL'}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setCliModalIp(data.ip)}
                      className="px-3 py-2.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center justify-center gap-1.5 transition-colors"
                    >
                      <Terminal size={14} className="text-rose-500" />
                      <span>Vendor Block CLI</span>
                    </button>

                    <button
                      type="button"
                      disabled={actionBusy !== null}
                      onClick={handleCreateCase}
                      className="px-3 py-2.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50"
                    >
                      {actionBusy === 'case' ? (
                        <Loader2 size={14} className="animate-spin" />
                      ) : (
                        <Briefcase size={14} className="text-sky-500" />
                      )}
                      <span>Open Incident Case</span>
                    </button>

                    <button
                      type="button"
                      disabled={actionBusy !== null}
                      onClick={handleFlagIoc}
                      className="px-3 py-2.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50"
                    >
                      {actionBusy === 'ioc' ? (
                        <Loader2 size={14} className="animate-spin" />
                      ) : (
                        <Database size={14} className="text-amber-500" />
                      )}
                      <span>{data.iocRecord ? 'Update Malicious IOC' : 'Flag in IOC DB'}</span>
                    </button>
                  </div>

                  {/* GeoIP & Firewall EDL Status */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/60 p-3.5 space-y-1.5">
                      <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Globe size={12} className="text-emerald-500" />
                        GeoIP Location
                      </div>
                      {data.geo.resolved ? (
                        <>
                          <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                            {[data.geo.city, data.geo.region, data.geo.country].filter(Boolean).join(', ') ||
                              data.geo.country}
                          </div>
                          <div className="text-[11px] font-mono text-zinc-500">
                            {data.geo.countryCode} ·{' '}
                            {data.geo.lat !== null && data.geo.lon !== null
                              ? `${data.geo.lat.toFixed(2)}, ${data.geo.lon.toFixed(2)}`
                              : 'Coords N/A'}
                          </div>
                        </>
                      ) : (
                        <div className="text-xs text-zinc-500">
                          {data.isPrivate ? 'RFC1918 / Local Private Range' : 'No offline GeoIP coordinates'}
                        </div>
                      )}
                    </div>

                    <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/60 p-3.5 space-y-1.5">
                      <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <ShieldAlert size={12} className={data.edl.blocked ? 'text-rose-500' : 'text-zinc-400'} />
                        Firewall EDL Status
                      </div>
                      {data.edl.blocked && data.edl.entry ? (
                        <>
                          <div className="text-sm font-semibold text-rose-600 dark:text-rose-400">
                            Active Block on EDL Feed
                          </div>
                          <div className="text-[11px] text-zinc-500 truncate" title={data.edl.entry.reason}>
                            {data.edl.entry.source} · Expires {data.edl.entry.expiresAt ? formatShortTime(data.edl.entry.expiresAt) : 'Never'}
                          </div>
                        </>
                      ) : data.edl.allowlisted ? (
                        <>
                          <div className="text-sm font-semibold text-sky-600 dark:text-sky-400">
                            Safety Allowlisted
                          </div>
                          <div className="text-[11px] font-mono text-zinc-500">
                            Matched {data.edl.allowlistMatch}
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
                            Not Blocked in EDL
                          </div>
                          <div className="text-[11px] text-zinc-500">
                            Ready for 1-click perimeter block
                          </div>
                        </>
                      )}
                    </div>
                  </div>

                  {/* IOC Database Verdict */}
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/60 p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Database size={13} className="text-amber-500" />
                        Local IOC Database Intel
                      </div>
                      {data.iocRecord ? (
                        <span
                          className={clsx(
                            'text-[10px] font-bold uppercase px-2 py-0.5 rounded border',
                            severityBadgeClass(data.iocRecord.severity)
                          )}
                        >
                          {data.iocRecord.verdict} · {data.iocRecord.confidence}% conf
                        </span>
                      ) : (
                        <span className="text-[10px] font-medium text-zinc-500">Not in IOC DB</span>
                      )}
                    </div>
                    {data.iocRecord ? (
                      <div className="space-y-2">
                        <p className="text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed">
                          {data.iocRecord.summary || 'Tracked threat indicator in local IOC repository.'}
                        </p>
                        <div className="flex flex-wrap gap-1.5 text-[10px]">
                          {data.iocRecord.malwareFamily && (
                            <span className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-500 border border-rose-500/25 font-semibold">
                              Family: {data.iocRecord.malwareFamily}
                            </span>
                          )}
                          {data.iocRecord.threatActor && (
                            <span className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-400 border border-purple-500/25 font-semibold">
                              Actor: {data.iocRecord.threatActor}
                            </span>
                          )}
                          {data.iocRecord.tags.slice(0, 6).map((tag) => (
                            <span
                              key={tag}
                              className="px-2 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 font-mono"
                            >
                              #{tag}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <p className="text-xs text-zinc-500">
                        No local threat-feed or analyst IOC record exists for this IP yet.
                      </p>
                    )}
                  </div>

                  {/* SIEM Activity */}
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                    <div className="px-4 py-3 bg-zinc-50 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2 flex-wrap">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Activity size={13} className="text-emerald-500" />
                        SIEM Telemetry ({data.siem.eventCount} events)
                      </div>
                      <div className="flex items-center gap-1">
                        {([
                          { id: 'alerts', label: `Alerts (${data.siem.alertCount})` },
                          { id: 'correlations', label: `Correlations (${data.siem.correlationCount})` },
                          { id: 'events', label: `Logs (${data.siem.recentEvents.length})` },
                        ] as const).map((t) => (
                          <button
                            key={t.id}
                            type="button"
                            onClick={() => setSiemSubTab(t.id)}
                            className={clsx(
                              'px-2 py-1 rounded-lg text-[11px] font-medium transition-colors',
                              siemSubTab === t.id
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30'
                                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                            )}
                          >
                            {t.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="divide-y divide-zinc-200 dark:divide-zinc-800 max-h-60 overflow-y-auto">
                      {siemSubTab === 'alerts' &&
                        (data.siem.recentAlerts.length === 0 ? (
                          <div className="p-4 text-xs text-zinc-500 text-center">No SIEM alerts matched this IP.</div>
                        ) : (
                          data.siem.recentAlerts.map((al) => (
                            <div key={al.id} className="p-3 space-y-1">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                                  {al.ruleName}
                                </span>
                                <span
                                  className={clsx(
                                    'text-[10px] font-semibold px-1.5 py-0.5 rounded border shrink-0',
                                    severityBadgeClass(al.severity)
                                  )}
                                >
                                  {al.severity}
                                </span>
                              </div>
                              <p className="text-[11px] text-zinc-600 dark:text-zinc-400 line-clamp-2">{al.summary}</p>
                              <div className="text-[10px] text-zinc-500 flex items-center justify-between">
                                <span className="font-mono">{al.hostname}</span>
                                <span>{formatShortTime(al.createdAt)}</span>
                              </div>
                            </div>
                          ))
                        ))}

                      {siemSubTab === 'correlations' &&
                        (data.siem.recentCorrelations.length === 0 ? (
                          <div className="p-4 text-xs text-zinc-500 text-center">No multi-stage correlations for this IP.</div>
                        ) : (
                          data.siem.recentCorrelations.map((c) => (
                            <div key={c.id} className="p-3 space-y-1">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                                  {c.playbookName}
                                </span>
                                <span
                                  className={clsx(
                                    'text-[10px] font-semibold px-1.5 py-0.5 rounded border shrink-0',
                                    severityBadgeClass(c.severity)
                                  )}
                                >
                                  {c.mitreTactic}
                                </span>
                              </div>
                              <p className="text-[11px] text-zinc-600 dark:text-zinc-400">{c.stageSummary}</p>
                              <div className="text-[10px] text-zinc-500 text-right">{formatShortTime(c.createdAt)}</div>
                            </div>
                          ))
                        ))}

                      {siemSubTab === 'events' &&
                        (data.siem.recentEvents.length === 0 ? (
                          <div className="p-4 text-xs text-zinc-500 text-center">No recent syslog lines referencing this IP.</div>
                        ) : (
                          data.siem.recentEvents.map((ev) => (
                            <div key={ev.id} className="p-3 space-y-1">
                              <div className="flex items-center justify-between gap-2 text-[10px] text-zinc-500">
                                <span className="font-mono text-zinc-700 dark:text-zinc-300 font-semibold">
                                  {ev.hostname} ({ev.vendor})
                                </span>
                                <span>{formatShortTime(ev.receivedAt)}</span>
                              </div>
                              <div className="text-[11px] font-mono text-zinc-700 dark:text-zinc-300 break-all line-clamp-2">
                                {ev.message}
                              </div>
                            </div>
                          ))
                        ))}
                    </div>
                  </div>

                  {/* Linked SOC Cases */}
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-4 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5">
                        <Briefcase size={13} className="text-sky-500" />
                        Linked SOC Cases ({data.cases.length})
                      </div>
                      {onNavigateTab && data.cases.length > 0 && (
                        <button
                          type="button"
                          onClick={() => {
                            closeDrawer();
                            onNavigateTab('soccases');
                          }}
                          className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 hover:underline inline-flex items-center gap-1"
                        >
                          Open Case Manager <ExternalLink size={11} />
                        </button>
                      )}
                    </div>

                    {data.cases.length === 0 ? (
                      <p className="text-xs text-zinc-500">No incident cases are linked to this IP yet.</p>
                    ) : (
                      <div className="space-y-2">
                        {data.cases.map((c) => (
                          <div
                            key={c.id}
                            className="p-2.5 rounded-lg bg-zinc-50 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="text-[10px] font-mono font-bold text-sky-500">{c.caseNumber}</span>
                                <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                                  {c.title}
                                </span>
                              </div>
                              <div className="text-[10px] text-zinc-500 mt-0.5">
                                {c.status} · Assignee: {c.assignee} · Updated {formatShortTime(c.updatedAt)}
                              </div>
                            </div>
                            <span
                              className={clsx(
                                'text-[10px] font-semibold px-1.5 py-0.5 rounded border shrink-0',
                                severityBadgeClass(c.severity)
                              )}
                            >
                              {c.severity}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}

      <FirewallBlockModal
        ip={cliModalIp}
        reason={contextNote || 'Unified IP Quick-Inspect containment'}
        onClose={() => setCliModalIp(null)}
      />
    </IpInspectContext.Provider>
  );
}

export function useIpInspect() {
  const ctx = useContext(IpInspectContext);
  if (!ctx) {
    throw new Error('useIpInspect must be used inside IpInspectProvider');
  }
  return ctx;
}
