import React, { useEffect, useState, useCallback } from 'react';
import {
  X,
  ShieldAlert,
  OctagonAlert,
  CheckCircle2,
  Plus,
  Trash2,
  RefreshCw,
  Radio,
  Zap,
  KeyRound,
  Radar,
  Lock,
  Play,
  Activity,
} from 'lucide-react';
import { useToast } from './Toast';

interface HybridGuardrailCenterModalProps {
  isOpen: boolean;
  onClose: () => void;
  onKillSwitchChanged?: (active: boolean) => void;
}

type ModalTab = 'guardrails' | 'bridge' | 'scanners' | 'enterprise';

export default function HybridGuardrailCenterModal({
  isOpen,
  onClose,
  onKillSwitchChanged,
}: HybridGuardrailCenterModalProps) {
  const { showToast } = useToast();
  const [tab, setTab] = useState<ModalTab>('guardrails');
  const [loading, setLoading] = useState(false);

  // Guardrails state
  const [guardrails, setGuardrails] = useState<any>(null);
  const [killReason, setKillReason] = useState('');
  const [newRule, setNewRule] = useState({ ruleType: 'allow' as 'allow' | 'deny', targetPattern: '', label: '' });
  const [testTarget, setTestTarget] = useState('10.10.20.14');
  const [checkResult, setCheckResult] = useState<{ allowed: boolean; reason: string } | null>(null);

  // Pentest-to-SIEM Bridge state
  const [bridgeData, setBridgeData] = useState<any>(null);
  const [bridgeForm, setBridgeForm] = useState({ testName: 'DMZ Port Discovery Validation', target: '10.10.20.14', mitreTechnique: 'T1046' });

  // Scanners & PCAP/Suricata state
  const [profiles, setProfiles] = useState<any[]>([]);
  const [authJobs, setAuthJobs] = useState<any[]>([]);
  const [pcapState, setPcapState] = useState<any>(null);
  const [newJob, setNewJob] = useState({ scannerType: 'owasp' as 'web_analysis' | 'owasp' | 'wpscan', targetUrl: 'https://staging.example.org', authMode: 'bearer_header', authPrincipal: 'svc-appsec' });
  const [eveInput, setEveInput] = useState('');

  // SOAR Breakers, STIX/TAXII & Keycloak SSO state
  const [breakers, setBreakers] = useState<any[]>([]);
  const [stixFeeds, setStixFeeds] = useState<any[]>([]);
  const [ssoConfig, setSsoConfig] = useState<any>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [gRes, bRes, pRes, jRes, pcRes, cbRes, stRes, ssoRes] = await Promise.all([
        fetch('/api/hybrid/guardrails'),
        fetch('/api/hybrid/pentest-siem'),
        fetch('/api/hybrid/scan-profiles'),
        fetch('/api/hybrid/auth-scan-jobs'),
        fetch('/api/hybrid/pcap-suricata'),
        fetch('/api/hybrid/soar-breakers'),
        fetch('/api/hybrid/stix-feeds'),
        fetch('/api/hybrid/sso-config'),
      ]);
      if (gRes.ok) {
        const g = await gRes.json();
        setGuardrails(g);
        onKillSwitchChanged?.(Boolean(g.killSwitchActive));
      }
      if (bRes.ok) setBridgeData(await bRes.json());
      if (pRes.ok) setProfiles((await pRes.json()).profiles || []);
      if (jRes.ok) setAuthJobs((await jRes.json()).jobs || []);
      if (pcRes.ok) setPcapState(await pcRes.json());
      if (cbRes.ok) setBreakers((await cbRes.json()).breakers || []);
      if (stRes.ok) setStixFeeds((await stRes.json()).feeds || []);
      if (ssoRes.ok) setSsoConfig(await ssoRes.json());
    } catch {
      showToast('Failed to load hybrid guardrail controls.', 'error');
    } finally {
      setLoading(false);
    }
  }, [onKillSwitchChanged, showToast]);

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
    const nextActive = !guardrails?.killSwitchActive;
    const res = await fetch('/api/hybrid/guardrails/kill-switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: nextActive, reason: killReason || (nextActive ? 'Operator emergency stop' : 'Cleared') }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not update kill-switch.', 'error');
      return;
    }
    setGuardrails(data);
    onKillSwitchChanged?.(Boolean(data.killSwitchActive));
    showToast(nextActive ? 'Emergency scan kill-switch ACTIVATED.' : 'Emergency scan kill-switch cleared.', nextActive ? 'warning' : 'success');
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRule.targetPattern.trim()) return;
    const res = await fetch('/api/hybrid/guardrails/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newRule),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Failed to add scope rule.', 'error');
      return;
    }
    setGuardrails(data);
    setNewRule({ ruleType: 'allow', targetPattern: '', label: '' });
    showToast('Authorized scope rule saved.', 'success');
  };

  const handleDeleteRule = async (id: string) => {
    const res = await fetch(`/api/hybrid/guardrails/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Rule cannot be removed.', 'error');
      return;
    }
    setGuardrails(data);
  };

  const handleCheckTarget = async () => {
    const res = await fetch('/api/hybrid/guardrails/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: testTarget }),
    });
    if (res.ok) setCheckResult(await res.json());
  };

  const handleRunBridgeVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/hybrid/pentest-siem/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bridgeForm),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Verification failed.', 'error');
      return;
    }
    setBridgeData(data);
    showToast('Pentest-to-SIEM detection verification recorded.', 'success');
  };

  const handleQueueJob = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/hybrid/auth-scan-jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newJob),
    });
    const data = await res.json();
    setAuthJobs(data.jobs || authJobs);
    if (!res.ok) {
      showToast(data?.error || 'Blocked by scope guardrails.', 'error');
      return;
    }
    showToast('Authenticated scan job queued inside authorized scope.', 'success');
  };

  const handleImportEve = async () => {
    const sample =
      eveInput.trim() ||
      JSON.stringify({
        timestamp: new Date().toISOString(),
        event_type: 'alert',
        src_ip: '198.51.100.44',
        dest_ip: '10.10.20.14',
        dest_port: 443,
        proto: 'TCP',
        alert: { signature_id: 2024897, signature: 'ET SCAN Suspicious Inbound TLS Probe', category: 'Attempted Information Leak', severity: 2, action: 'allowed' },
      });
    const res = await fetch('/api/hybrid/pcap-suricata/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ eveJson: sample }),
    });
    const data = await res.json();
    if (res.ok) {
      setPcapState(data);
      setEveInput('');
      showToast(`Imported ${data.imported} Suricata EVE alert(s).`, 'success');
    }
  };

  const handleSyncStix = async () => {
    const res = await fetch('/api/hybrid/stix-feeds/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (res.ok) {
      setStixFeeds(data.feeds || []);
      showToast(`Synced ${data.importedIndicators} STIX 2.1 IOC indicators.`, 'success');
    }
  };

  const handleToggleBreaker = async (b: any) => {
    const nextState = b.state === 'open' ? 'closed' : 'open';
    const res = await fetch(`/api/hybrid/soar-breakers/${encodeURIComponent(b.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: nextState, failureCount: nextState === 'closed' ? 0 : b.failureThreshold }),
    });
    const data = await res.json();
    if (res.ok) {
      setBreakers(data.breakers || []);
      showToast(`${b.connectorName} circuit set to ${nextState}.`, 'success');
    }
  };

  const handleSaveSso = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ssoConfig) return;
    const res = await fetch('/api/hybrid/sso-config', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ssoConfig),
    });
    if (res.ok) {
      setSsoConfig(await res.json());
      showToast('Keycloak SSO & SLA escalation policy saved.', 'success');
    }
  };

  if (!isOpen) return null;

  return (
    <div
      data-testid="hybrid-guardrail-modal"
      role="dialog"
      aria-modal="true"
      aria-label="Hybrid Guardrail and Enterprise Controls"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <div className="fixed inset-0 bg-slate-950/60 backdrop-blur-xs" onClick={onClose} aria-hidden="true" />

      <div className="relative z-10 w-full max-w-4xl max-h-[88vh] bg-white dark:bg-[#0d1117] border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Authorized Scope Enforcement · Pentest-to-SIEM Bridge · Enterprise Infrastructure
            </div>
            <h2 className="text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
              Hybrid Guardrails &amp; Corporate Control Center
            </h2>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={loadAll}
              disabled={loading}
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close modal"
              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Sub-Navigation Tabs */}
        <div className="px-6 pt-3 border-b border-slate-200 dark:border-slate-800 flex items-center gap-4 text-xs overflow-x-auto">
          {(
            [
              { id: 'guardrails', label: 'Scope Guardrails & Kill-Switch', icon: ShieldAlert },
              { id: 'bridge', label: 'Pentest-to-SIEM Bridge', icon: Radio },
              { id: 'scanners', label: 'Scan Profiles, Web Queue & Suricata', icon: Radar },
              { id: 'enterprise', label: 'SOAR Breakers, STIX/TAXII & Keycloak SSO', icon: KeyRound },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`pb-2.5 border-b-2 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                  tab === t.id
                    ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                    : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Icon size={13} />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-5 text-xs">
          {tab === 'guardrails' && guardrails && (
            <>
              {/* Emergency Kill-Switch */}
              <div
                className={`p-4 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                  guardrails.killSwitchActive
                    ? 'bg-red-500/10 border-red-500/40'
                    : 'bg-slate-50 dark:bg-[#11161f] border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-slate-100">
                    <OctagonAlert
                      size={16}
                      className={guardrails.killSwitchActive ? 'text-red-600 dark:text-red-400' : 'text-slate-500'}
                    />
                    <span>
                      Global Emergency Scan Kill-Switch:{' '}
                      <strong className={guardrails.killSwitchActive ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}>
                        {guardrails.killSwitchActive ? 'ACTIVE — ALL SCANS HALTED' : 'ARMED (NORMAL OPS)'}
                      </strong>
                    </span>
                  </div>
                  <p className="text-slate-500 dark:text-slate-400">
                    Immediately blocks all new Nmap, ZMap, Web/OWASP/WP, and BAS runs and halts queued jobs.
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <input
                    type="text"
                    value={killReason}
                    onChange={(e) => setKillReason(e.target.value)}
                    placeholder="Reason (optional)"
                    className="px-2.5 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700 w-44"
                  />
                  <button
                    type="button"
                    data-testid="kill-switch-toggle-btn"
                    onClick={handleToggleKillSwitch}
                    className={`px-3.5 py-2 rounded-lg font-semibold text-white whitespace-nowrap ${
                      guardrails.killSwitchActive ? 'bg-emerald-600 hover:bg-emerald-500' : 'bg-red-600 hover:bg-red-500'
                    }`}
                  >
                    {guardrails.killSwitchActive ? 'Resume Operations' : 'Activate Kill-Switch'}
                  </button>
                </div>
              </div>

              {/* Target Validator */}
              <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161f]/60 space-y-2.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Test Target Scope Authorization</div>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={testTarget}
                    onChange={(e) => setTestTarget(e.target.value)}
                    placeholder="Enter IP, CIDR, or URL (e.g. 169.254.169.254 or 10.10.20.14)"
                    className="flex-1 min-w-[220px] px-3 py-1.5 rounded-md font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                  />
                  <button
                    type="button"
                    onClick={handleCheckTarget}
                    className="px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold"
                  >
                    Validate Scope
                  </button>
                </div>
                {checkResult && (
                  <div
                    className={`px-3 py-2 rounded-md border font-medium ${
                      checkResult.allowed
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                        : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                    }`}
                  >
                    {checkResult.allowed ? 'ALLOWED: ' : 'BLOCKED: '}
                    {checkResult.reason}
                  </div>
                )}
              </div>

              {/* Scope Allow/Deny Rules */}
              <form onSubmit={handleAddRule} className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                <select
                  value={newRule.ruleType}
                  onChange={(e) => setNewRule({ ...newRule, ruleType: e.target.value as 'allow' | 'deny' })}
                  className="px-2.5 py-2 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                >
                  <option value="allow">Allow Scope</option>
                  <option value="deny">Deny Scope</option>
                </select>
                <input
                  required
                  type="text"
                  value={newRule.targetPattern}
                  onChange={(e) => setNewRule({ ...newRule, targetPattern: e.target.value })}
                  placeholder="CIDR or *.domain.corp"
                  className="px-2.5 py-2 rounded-md font-mono bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
                <input
                  type="text"
                  value={newRule.label}
                  onChange={(e) => setNewRule({ ...newRule, label: e.target.value })}
                  placeholder="Scope label / approval ref"
                  className="px-2.5 py-2 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
                <button
                  type="submit"
                  className="px-3 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-1"
                >
                  <Plus size={13} />
                  <span>Add Rule</span>
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {(guardrails.rules || []).map((r: any) => (
                  <div key={r.id} className="px-4 py-2.5 flex items-center justify-between gap-3 bg-white dark:bg-[#11161f]/40">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`font-mono font-semibold uppercase ${
                            r.ruleType === 'deny' ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {r.ruleType}
                        </span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">{r.targetPattern}</span>
                        <span className="text-slate-400">·</span>
                        <span className="text-slate-500 dark:text-slate-400 truncate">{r.label}</span>
                      </div>
                    </div>
                    {r.locked ? (
                      <span className="inline-flex items-center gap-1 text-[11px] text-slate-400 shrink-0">
                        <Lock size={11} /> Locked
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleDeleteRule(r.id)}
                        className="p-1 text-slate-400 hover:text-red-500"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === 'bridge' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#11161f]">
                  <div className="text-slate-500">Detection Coverage</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
                    {bridgeData?.summary?.coveragePct ?? 100}%
                  </div>
                </div>
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#11161f]">
                  <div className="text-slate-500">Avg Validation MTTD</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                    {bridgeData?.summary?.avgMttdSeconds != null ? `${bridgeData.summary.avgMttdSeconds}s` : '—'}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#11161f]">
                  <div className="text-slate-500">Verified / Missed Runs</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                    {bridgeData?.summary?.detectedCount ?? 0} / {bridgeData?.summary?.missedCount ?? 0}
                  </div>
                </div>
              </div>

              <form onSubmit={handleRunBridgeVerify} className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                <input
                  type="text"
                  value={bridgeForm.testName}
                  onChange={(e) => setBridgeForm({ ...bridgeForm, testName: e.target.value })}
                  placeholder="Validation test name"
                  className="sm:col-span-2 px-3 py-2 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
                <input
                  type="text"
                  value={bridgeForm.target}
                  onChange={(e) => setBridgeForm({ ...bridgeForm, target: e.target.value })}
                  placeholder="Target host/IP"
                  className="px-3 py-2 rounded-md font-mono bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
                <button
                  type="submit"
                  className="px-3 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center justify-center gap-1"
                >
                  <Play size={12} />
                  <span>Verify SIEM Detection</span>
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                {(bridgeData?.records || []).map((rec: any) => (
                  <div key={rec.id} className="px-4 py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {rec.testName}{' '}
                        <span className="font-mono font-normal text-slate-500">· {rec.target} · {rec.mitreTechnique}</span>
                      </div>
                      <div className="text-[11px] text-slate-500">{rec.notes}</div>
                    </div>
                    <div className="font-mono tabular-nums shrink-0">
                      {rec.detected ? (
                        <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                          DETECTED ({rec.mttdSeconds ?? 1}s)
                        </span>
                      ) : (
                        <span className="text-amber-600 dark:text-amber-400 font-semibold">MISSED</span>
                      )}
                    </div>
                  </div>
                ))}
                {(!bridgeData?.records || bridgeData.records.length === 0) && (
                  <div className="p-5 text-center text-slate-500">
                    Run a validation check above or execute a BAS purple-team drill to verify SIEM detection coverage.
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'scanners' && (
            <div className="space-y-5">
              {/* Nmap / ZMap Baseline Diff Profiles */}
              <div className="space-y-2">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Nmap &amp; ZMap Reusable Profiles with Baseline Diffs ({profiles.length})
                </div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {profiles.map((p) => (
                    <div key={p.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono uppercase text-blue-600 dark:text-blue-400 font-semibold mr-2">{p.engine}</span>
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{p.name}</span>
                        <span className="text-slate-400 mx-1.5">·</span>
                        <span className="font-mono text-slate-500">{p.target} ({p.flags})</span>
                      </div>
                      <div className="font-mono tabular-nums text-[11px]">
                        Baseline [{(p.baselinePorts || []).join(',')}] ·{' '}
                        <span className={(p.lastDiff?.added?.length || 0) > 0 ? 'text-amber-600 dark:text-amber-400 font-semibold' : 'text-emerald-600 dark:text-emerald-400'}>
                          +{(p.lastDiff?.added || []).length} / -{(p.lastDiff?.removed || []).length} drift
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Queued Authenticated Web / OWASP / WP Jobs */}
              <div className="space-y-2">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Queued Authenticated Web, OWASP &amp; WordPress Jobs ({authJobs.length})
                </div>
                <form onSubmit={handleQueueJob} className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                  <select
                    value={newJob.scannerType}
                    onChange={(e) => setNewJob({ ...newJob, scannerType: e.target.value as any })}
                    className="px-2.5 py-1.5 rounded-md bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                  >
                    <option value="owasp">OWASP Auth Audit</option>
                    <option value="web_analysis">Web Header/TLS Audit</option>
                    <option value="wpscan">WordPress Auth Audit</option>
                  </select>
                  <input
                    type="text"
                    value={newJob.targetUrl}
                    onChange={(e) => setNewJob({ ...newJob, targetUrl: e.target.value })}
                    className="sm:col-span-2 px-2.5 py-1.5 rounded-md font-mono bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                  />
                  <button type="submit" className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold">
                    Queue Job
                  </button>
                </form>
                {authJobs.length > 0 && (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                    {authJobs.slice(0, 5).map((j) => (
                      <div key={j.id} className="px-4 py-2 flex items-center justify-between gap-2">
                        <div className="truncate">
                          <span className="font-mono uppercase text-blue-600 dark:text-blue-400 mr-2">{j.scannerType}</span>
                          <span className="font-mono text-slate-800 dark:text-slate-200">{j.targetUrl}</span>
                          <span className="text-slate-400 mx-1.5">·</span>
                          <span className="text-slate-500">{j.summary}</span>
                        </div>
                        <span className="font-mono uppercase text-[11px] shrink-0">{j.status}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* PCAP Capture Profiles & Suricata EVE Overlay */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    PCAP Live Capture &amp; Suricata EVE Alert Overlay ({pcapState?.suricataAlerts?.length || 0} alerts)
                  </div>
                  <button
                    type="button"
                    onClick={handleImportEve}
                    className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold"
                  >
                    Import Suricata EVE JSON
                  </button>
                </div>
                <textarea
                  rows={2}
                  value={eveInput}
                  onChange={(e) => setEveInput(e.target.value)}
                  placeholder="Paste newline-delimited Suricata eve.json alerts (or leave blank and click Import for a sample overlay event)..."
                  className="w-full px-3 py-2 rounded-md font-mono text-[11px] bg-slate-50 dark:bg-[#11161f] border border-slate-200 dark:border-slate-800"
                />
              </div>
            </div>
          )}

          {tab === 'enterprise' && (
            <div className="space-y-5">
              {/* SOAR Webhook Retries & Circuit Breakers */}
              <div className="space-y-2">
                <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Zap size={13} className="text-blue-600 dark:text-blue-400" />
                  <span>SOAR Webhook Retries, Approvals &amp; Circuit Breakers</span>
                </div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {breakers.map((b) => (
                    <div key={b.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{b.connectorName}</span>
                        <span className="text-slate-400 mx-1.5">·</span>
                        <span className="font-mono text-slate-500">{b.endpointHost}</span>
                        <span className="text-slate-400 mx-1.5">·</span>
                        <span className="font-mono text-[11px] text-slate-500">
                          Retries: {b.retryMaxAttempts} ({b.retryBackoffMs}ms) · {b.requireApproval ? 'Approval Gate' : 'Auto'}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleToggleBreaker(b)}
                        className={`px-2.5 py-1 rounded-md font-mono uppercase text-[11px] font-semibold border ${
                          b.state === 'open'
                            ? 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400'
                            : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {b.state} (Toggle)
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              {/* STIX/TAXII 2.1 Feed Sync */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <Activity size={13} className="text-blue-600 dark:text-blue-400" />
                    <span>STIX/TAXII 2.1 &amp; Air-Gapped Mirror Synchronization</span>
                  </div>
                  <button
                    type="button"
                    onClick={handleSyncStix}
                    className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold"
                  >
                    Sync Feeds to IOC DB
                  </button>
                </div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {stixFeeds.map((f) => (
                    <div key={f.id} className="px-4 py-2.5 flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">{f.name}</div>
                        <div className="font-mono text-[11px] text-slate-500 truncate">{f.collectionUrl}</div>
                      </div>
                      <div className="font-mono tabular-nums text-[11px] text-slate-500 shrink-0">
                        {f.importedCount} IOCs · {f.lastStatus}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Keycloak On-Premise SSO & SLA Escalation */}
              {ssoConfig && (
                <form onSubmit={handleSaveSso} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#11161f] space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      Keycloak On-Premise SSO (OIDC/RBAC) &amp; SLA Escalation Policy
                    </div>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(ssoConfig.enabled)}
                        onChange={(e) => setSsoConfig({ ...ssoConfig, enabled: e.target.checked })}
                      />
                      <span>Enable Keycloak OIDC</span>
                    </label>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <input
                      type="text"
                      value={ssoConfig.issuerUrl}
                      onChange={(e) => setSsoConfig({ ...ssoConfig, issuerUrl: e.target.value })}
                      placeholder="Issuer URL"
                      className="px-2.5 py-1.5 rounded-md font-mono bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                    />
                    <input
                      type="text"
                      value={ssoConfig.clientId}
                      onChange={(e) => setSsoConfig({ ...ssoConfig, clientId: e.target.value })}
                      placeholder="OIDC Client ID"
                      className="px-2.5 py-1.5 rounded-md font-mono bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                    />
                    <input
                      type="text"
                      value={ssoConfig.escalationTarget}
                      onChange={(e) => setSsoConfig({ ...ssoConfig, escalationTarget: e.target.value })}
                      placeholder="SLA Escalation Email / Pager"
                      className="px-2.5 py-1.5 rounded-md bg-white dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                    />
                    <button
                      type="submit"
                      className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-semibold"
                    >
                      Save SSO &amp; Escalation Settings
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#11161f] flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-1.5">
            <CheckCircle2 size={14} className="text-emerald-600 dark:text-emerald-400" />
            <span>All guardrail mutations are enforced server-side and recorded in the SHA-256 audit chain</span>
          </div>
        </div>
      </div>
    </div>
  );
}
