import React, { useEffect, useState, useCallback } from 'react';
import {
  X,
  ShieldAlert,
  OctagonAlert,
  Plus,
  Trash2,
  Play,
  RefreshCw,
  CheckCircle2,
  Zap,
  Globe,
  FileText,
  Lock,
} from 'lucide-react';
import { useToast } from './Toast';

interface HybridGuardrailCenterModalProps {
  isOpen: boolean;
  activeTenantId: string;
  initialTab?: 'guardrails' | 'jobs' | 'soar' | 'feeds' | 'suricata';
  onClose: () => void;
  onKillSwitchChanged?: (active: boolean) => void;
}

export default function HybridGuardrailCenterModal({
  isOpen,
  activeTenantId,
  initialTab = 'guardrails',
  onClose,
  onKillSwitchChanged,
}: HybridGuardrailCenterModalProps) {
  const { showToast } = useToast();
  const [tab, setTab] = useState<'guardrails' | 'jobs' | 'soar' | 'feeds' | 'suricata'>(initialTab);
  const [loading, setLoading] = useState(false);

  // Guardrails & Kill-Switch state
  const [killSwitch, setKillSwitch] = useState<{ active: boolean; reason: string; activeJobCount: number }>({
    active: false,
    reason: '',
    activeJobCount: 0,
  });
  const [policies, setPolicies] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [testToSiem, setTestToSiem] = useState<any>(null);

  // SOAR Reliability state
  const [breakers, setBreakers] = useState<any[]>([]);
  const [retries, setRetries] = useState<any[]>([]);

  // STIX/TAXII Feeds state
  const [feeds, setFeeds] = useState<any[]>([]);
  const [syncingFeedId, setSyncingFeedId] = useState<string | null>(null);

  // Suricata EVE Overlay state
  const [eveText, setEveText] = useState(
    '{"timestamp":"2026-12-22T10:15:00.000Z","event_type":"alert","src_ip":"198.51.100.77","src_port":54122,"dest_ip":"10.0.10.25","dest_port":443,"proto":"TCP","alert":{"action":"allowed","signature_id":2024897,"signature":"ET POLICY Suspicious TLS Beacon User-Agent","category":"Attempted Information Leak","severity":2}}'
  );
  const [suricataAlerts, setSuricataAlerts] = useState<any[]>([]);

  // Forms
  const [newPolicy, setNewPolicy] = useState({
    label: '',
    ruleType: 'allow' as 'allow' | 'deny',
    targetPattern: '',
    maintenanceWindow: '24x7 Authorized Window',
  });
  const [newJob, setNewJob] = useState({
    kind: 'nmap_profile',
    profileName: 'Enterprise Service Discovery (Nmap Docker Profile)',
    target: '10.0.10.25',
    authMode: 'none',
    authProfileLabel: 'Unauthenticated',
  });

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [gRes, sRes, fRes] = await Promise.all([
        fetch(`/api/guardrails/state?tenantId=${encodeURIComponent(activeTenantId)}`),
        fetch('/api/soar/reliability'),
        fetch('/api/threatintel/stix-feeds'),
      ]);
      if (gRes.ok) {
        const g = await gRes.json();
        setKillSwitch(g.killSwitch || { active: false, reason: '', activeJobCount: 0 });
        setPolicies(Array.isArray(g.policies) ? g.policies : []);
        setJobs(Array.isArray(g.jobs) ? g.jobs : []);
        setTestToSiem(g.testToSiem || null);
        onKillSwitchChanged?.(Boolean(g.killSwitch?.active));
      }
      if (sRes.ok) {
        const s = await sRes.json();
        setBreakers(Array.isArray(s.circuitBreakers) ? s.circuitBreakers : []);
        setRetries(Array.isArray(s.retryQueue) ? s.retryQueue : []);
      }
      if (fRes.ok) {
        const f = await fRes.json();
        setFeeds(Array.isArray(f.feeds) ? f.feeds : []);
      }
    } catch {
      // ignore transient errors
    } finally {
      setLoading(false);
    }
  }, [activeTenantId, onKillSwitchChanged]);

  useEffect(() => {
    if (!isOpen) return;
    loadAll();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, loadAll, onClose]);

  const handleToggleKillSwitch = async () => {
    const nextActive = !killSwitch.active;
    const res = await fetch('/api/guardrails/kill-switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        active: nextActive,
        reason: nextActive ? 'Operator engaged Emergency Global Scan Kill-Switch' : '',
      }),
    });
    const data = await res.json();
    if (res.ok && data.state) {
      setKillSwitch(data.state);
      onKillSwitchChanged?.(Boolean(data.state.active));
      showToast(
        nextActive
          ? `Global Kill-Switch ENGAGED (${data.killedJobsCount ?? 0} active jobs halted).`
          : 'Global Kill-Switch released — authorized scanners re-armed.',
        nextActive ? 'error' : 'success'
      );
      loadAll();
    }
  };

  const handleAddPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/guardrails/policies', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...newPolicy, tenantId: activeTenantId }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not add scope rule.', 'error');
      return;
    }
    setPolicies(Array.isArray(data.policies) ? data.policies : policies);
    setNewPolicy({ label: '', ruleType: 'allow', targetPattern: '', maintenanceWindow: '24x7 Authorized Window' });
    showToast('Authorized scope policy saved.', 'success');
  };

  const handleDeletePolicy = async (id: string) => {
    const res = await fetch(`/api/guardrails/policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
    const data = await res.json();
    if (res.ok) {
      setPolicies(Array.isArray(data.policies) ? data.policies : policies.filter((p) => p.id !== id));
      showToast('Scope policy removed.', 'info');
    }
  };

  const handleEnqueueJob = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/hybrid/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...newJob, tenantId: activeTenantId }),
    });
    const data = await res.json();
    if (Array.isArray(data.jobs)) setJobs(data.jobs);
    if (data.summary) setTestToSiem(data.summary);
    if (!res.ok) {
      showToast(data?.error || 'Job blocked by Scope Guardrail.', 'error');
      return;
    }
    showToast(
      `Queued job completed — Test-to-SIEM verdict: ${String(data.job?.siemVerdict || '').toUpperCase()}`,
      'success'
    );
  };

  const handleResetBreaker = async (key: string) => {
    const res = await fetch(`/api/soar/reliability/breakers/${encodeURIComponent(key)}/reset`, { method: 'POST' });
    const data = await res.json();
    if (res.ok) {
      setBreakers(data.circuitBreakers || breakers);
      setRetries(data.retryQueue || retries);
      showToast(`Circuit breaker "${key}" reset to CLOSED.`, 'success');
    }
  };

  const handleSimulateFailure = async (key: string) => {
    const res = await fetch('/api/soar/reliability/simulate-failure', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpointKey: key }),
    });
    const data = await res.json();
    if (res.ok) {
      setBreakers(data.circuitBreakers || breakers);
      setRetries(data.retryQueue || retries);
      showToast(`Logged webhook failure & scheduled exponential backoff retry for "${key}".`, 'info');
    }
  };

  const handleReplayRetry = async (id: string) => {
    const res = await fetch(`/api/soar/reliability/retries/${encodeURIComponent(id)}/replay`, { method: 'POST' });
    const data = await res.json();
    if (res.ok) {
      setBreakers(data.circuitBreakers || breakers);
      setRetries(data.retryQueue || retries);
      showToast(`Retry replay status: ${data.retryItem?.status}`, 'success');
    }
  };

  const handleSyncFeed = async (id: string) => {
    setSyncingFeedId(id);
    try {
      const res = await fetch(`/api/threatintel/stix-feeds/${encodeURIComponent(id)}/sync`, { method: 'POST' });
      const data = await res.json();
      if (res.ok) {
        setFeeds(data.feeds || feeds);
        showToast(data.message || 'STIX/TAXII feed synchronized.', 'success');
      } else {
        showToast(data?.error || 'Feed sync failed.', 'error');
      }
    } finally {
      setSyncingFeedId(null);
    }
  };

  const handleParseSuricata = async () => {
    const res = await fetch('/api/pcap/suricata-overlay', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ eveJson: eveText }),
    });
    const data = await res.json();
    if (res.ok) {
      setSuricataAlerts(data.alerts || []);
      showToast(`Parsed ${data.count ?? 0} Suricata EVE alert overlay(s).`, 'success');
    }
  };

  if (!isOpen) return null;

  return (
    <div
      data-testid="hybrid-guardrail-modal"
      role="dialog"
      aria-modal="true"
      aria-label="Hybrid Operations Control & Guardrails"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <div className="fixed inset-0 bg-slate-950/65 backdrop-blur-xs" onClick={onClose} aria-hidden="true" />
      <div className="relative z-10 w-full max-w-4xl max-h-[88vh] bg-white dark:bg-[#0d1117] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Enterprise Hybrid Governance · Scope Allowlists · Kill-Switch · Test-to-SIEM · SOAR · STIX/TAXII
            </div>
            <h2 className="text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100">
              Hybrid Operations Control Center
            </h2>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              data-testid="global-kill-switch-btn"
              onClick={handleToggleKillSwitch}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
                killSwitch.active
                  ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                  : 'bg-red-600 hover:bg-red-500 text-white'
              }`}
            >
              <OctagonAlert size={14} />
              <span>{killSwitch.active ? 'Release Kill-Switch' : 'Engage Global Kill-Switch'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close hybrid control center"
              className="p-2 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Sub-Nav */}
        <div className="px-6 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#11161f] flex flex-wrap items-center gap-1.5 text-xs">
          {[
            { id: 'guardrails', label: 'Scope Guardrails & Kill-Switch', icon: Lock },
            { id: 'jobs', label: 'Queued Scans & Test-to-SIEM', icon: Play },
            { id: 'soar', label: 'SOAR Breakers & Retries', icon: Zap },
            { id: 'feeds', label: 'STIX/TAXII & Offline Mirror', icon: Globe },
            { id: 'suricata', label: 'Suricata EVE Overlay', icon: FileText },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id as any)}
                className={`px-3 py-1.5 rounded-md font-semibold inline-flex items-center gap-1.5 transition-colors ${
                  tab === item.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800'
                }`}
              >
                <Icon size={13} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-5 text-xs">
          {killSwitch.active && (
            <div className="p-3.5 rounded-lg bg-red-500/12 border border-red-500/35 text-red-700 dark:text-red-300 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <ShieldAlert size={15} />
                <span>EMERGENCY KILL-SWITCH ACTIVE: All active scans, queued jobs, and BAS simulations are halted.</span>
              </div>
              <span className="font-mono text-[11px]">{killSwitch.reason}</span>
            </div>
          )}

          {tab === 'guardrails' && (
            <div className="space-y-4">
              <form onSubmit={handleAddPolicy} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 p-4 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800">
                <input
                  required
                  type="text"
                  value={newPolicy.label}
                  onChange={(e) => setNewPolicy({ ...newPolicy, label: e.target.value })}
                  placeholder="Policy Label (e.g. Lab CIDR)"
                  className="px-3 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                />
                <input
                  required
                  type="text"
                  value={newPolicy.targetPattern}
                  onChange={(e) => setNewPolicy({ ...newPolicy, targetPattern: e.target.value })}
                  placeholder="CIDR / IP / *.domain.local"
                  className="px-3 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700 font-mono"
                />
                <select
                  value={newPolicy.ruleType}
                  onChange={(e) => setNewPolicy({ ...newPolicy, ruleType: e.target.value as any })}
                  className="px-3 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                >
                  <option value="allow">Allow Scope</option>
                  <option value="deny">Deny Exclusion (Always Block)</option>
                </select>
                <button type="submit" className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-1">
                  <Plus size={13} /> Add Policy
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {policies.map((p) => (
                  <div key={p.id} className="px-4 py-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        <span
                          className={`mr-2 font-mono uppercase ${
                            p.ruleType === 'deny'
                              ? 'text-red-600 dark:text-red-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          [{p.ruleType}]
                        </span>
                        {p.label}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                        {p.targetPattern} · {p.maintenanceWindow} · Tools: {(p.allowedTools || []).join(', ')}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeletePolicy(p.id)}
                      className="p-1.5 text-slate-400 hover:text-red-500"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'jobs' && (
            <div className="space-y-4">
              {testToSiem && (
                <div className="grid grid-cols-3 gap-3 p-3.5 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 font-mono">
                  <div>
                    <div className="text-[11px] text-slate-500 font-sans">Test-to-SIEM Detection Rate</div>
                    <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums">
                      {testToSiem.detectionCoveragePct}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 font-sans">Completed Runs</div>
                    <div className="text-lg font-semibold tabular-nums">{testToSiem.totalRuns}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 font-sans">Validation MTTD</div>
                    <div className="text-lg font-semibold tabular-nums">
                      {testToSiem.avgValidationMttdSeconds ? `${testToSiem.avgValidationMttdSeconds}s` : '—'}
                    </div>
                  </div>
                </div>
              )}

              <form onSubmit={handleEnqueueJob} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 p-4 rounded-lg bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800">
                <select
                  value={newJob.kind}
                  onChange={(e) => setNewJob({ ...newJob, kind: e.target.value })}
                  className="px-2.5 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                >
                  <option value="nmap_profile">Nmap Container Profile</option>
                  <option value="zmap_profile">ZMap Subnet Profile</option>
                  <option value="web_auth_queue">Authenticated Web Audit</option>
                  <option value="owasp_queue">OWASP Header &amp; TLS Queue</option>
                  <option value="wp_queue">WordPress Posture Queue</option>
                  <option value="lab_rpc_validation">Defensive Lab RPC Check</option>
                </select>
                <input
                  required
                  type="text"
                  value={newJob.target}
                  onChange={(e) => setNewJob({ ...newJob, target: e.target.value })}
                  placeholder="Authorized Target (e.g. 10.0.10.25)"
                  className="px-3 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700 font-mono"
                />
                <select
                  value={newJob.authMode}
                  onChange={(e) =>
                    setNewJob({
                      ...newJob,
                      authMode: e.target.value,
                      authProfileLabel: e.target.value === 'none' ? 'Unauthenticated' : `Scoped ${e.target.value}`,
                    })
                  }
                  className="px-2.5 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700"
                >
                  <option value="none">No Auth</option>
                  <option value="bearer_ref">Vault Bearer Ref</option>
                  <option value="cookie_ref">Session Cookie Ref</option>
                  <option value="header_ref">Custom Auth Header Ref</option>
                </select>
                <button type="submit" className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold">
                  Run &amp; Verify SIEM
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {jobs.slice(0, 12).map((j) => (
                  <div key={j.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {j.profileName} <span className="font-mono text-blue-600 dark:text-blue-400">({j.target})</span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {j.summary}
                      </div>
                    </div>
                    <div className="text-right font-mono text-[11px]">
                      <div
                        className={
                          j.siemVerdict === 'detected'
                            ? 'text-emerald-600 dark:text-emerald-400 font-semibold uppercase'
                            : j.status === 'blocked_scope' || j.status === 'killed'
                            ? 'text-red-600 dark:text-red-400 font-semibold uppercase'
                            : 'text-amber-600 dark:text-amber-400 font-semibold uppercase'
                        }
                      >
                        {j.status === 'completed' ? `SIEM: ${j.siemVerdict}` : j.status}
                      </div>
                      <div className="text-slate-400">{j.validationRunId}</div>
                    </div>
                  </div>
                ))}
                {jobs.length === 0 && (
                  <div className="p-6 text-center text-slate-500">
                    No hybrid scan validation jobs queued yet. Launch a scoped job above to test the Test-to-SIEM bridge.
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'soar' && (
            <div className="space-y-4">
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {breakers.map((b) => (
                  <div key={b.endpointKey} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{b.label}</div>
                      <div className="text-[11px] font-mono text-slate-500">
                        State: <strong className={b.state === 'open' ? 'text-red-500' : 'text-emerald-500'}>{b.state.toUpperCase()}</strong> · Failures {b.failureCount}/{b.failureThreshold} · Cooldown {b.cooldownSeconds}s
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleSimulateFailure(b.endpointKey)}
                        className="px-2.5 py-1 rounded border border-amber-500/35 text-amber-700 dark:text-amber-300 font-semibold"
                      >
                        Test Failure
                      </button>
                      <button
                        type="button"
                        onClick={() => handleResetBreaker(b.endpointKey)}
                        className="px-2.5 py-1 rounded bg-slate-900 dark:bg-slate-800 text-white font-semibold"
                      >
                        Reset Breaker
                      </button>
                    </div>
                  </div>
                ))}
              </div>

              {retries.length > 0 && (
                <div className="space-y-2">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">Webhook Exponential Backoff Queue ({retries.length})</div>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                    {retries.slice(0, 10).map((r) => (
                      <div key={r.id} className="px-4 py-2.5 flex items-center justify-between gap-2">
                        <div>
                          <div className="font-medium text-slate-900 dark:text-slate-100">{r.eventTitle}</div>
                          <div className="text-[11px] font-mono text-slate-500">
                            {r.endpointKey} · Attempts {r.attemptCount}/{r.maxAttempts} · Status: {r.status}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleReplayRetry(r.id)}
                          className="px-2.5 py-1 rounded bg-blue-600 text-white font-semibold"
                        >
                          Replay Now
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === 'feeds' && (
            <div className="space-y-3">
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {feeds.map((f) => (
                  <div key={f.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{f.name}</div>
                      <div className="text-[11px] font-mono text-slate-500 truncate">
                        {f.feedKind.toUpperCase()} · {f.url} · Imported: {f.importedCount}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{f.lastMessage}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleSyncFeed(f.id)}
                      disabled={syncingFeedId !== null}
                      className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1.5"
                    >
                      <RefreshCw size={12} className={syncingFeedId === f.id ? 'animate-spin' : ''} />
                      <span>{syncingFeedId === f.id ? 'Syncing...' : 'Sync STIX/IOCs'}</span>
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'suricata' && (
            <div className="space-y-3">
              <p className="text-slate-500 dark:text-slate-400">
                Paste Suricata EVE JSON lines to overlay IDS alert signatures onto PCAP packet flows and verify SIEM correlation.
              </p>
              <textarea
                rows={5}
                value={eveText}
                onChange={(e) => setEveText(e.target.value)}
                className="w-full p-3 rounded-lg bg-slate-950 text-slate-100 font-mono text-[11px] border border-slate-800"
              />
              <button
                type="button"
                onClick={handleParseSuricata}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
              >
                Parse Suricata EVE Overlay
              </button>
              {suricataAlerts.length > 0 && (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                  {suricataAlerts.map((a) => (
                    <div key={a.id} className="px-4 py-2.5 flex items-center justify-between gap-2">
                      <div>
                        <div className="font-semibold text-red-600 dark:text-red-400">
                          [SID {a.signatureId}] {a.signature}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {a.proto} {a.srcIp}:{a.srcPort} → {a.destIp}:{a.destPort} · {a.category}
                        </div>
                      </div>
                      <span className="font-mono font-semibold">{a.severity}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="px-6 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#11161f] flex items-center justify-between text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 size={13} className="text-emerald-600 dark:text-emerald-400" />
            All guardrail &amp; kill-switch actions are logged to the SHA-256 immutable audit chain
          </span>
          <span className="font-mono">{loading ? 'Syncing...' : 'Prometheus /metrics live'}</span>
        </div>
      </div>
    </div>
  );
}
