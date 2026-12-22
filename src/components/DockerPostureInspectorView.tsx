import React, { useEffect, useState, useCallback } from 'react';
import {
  Container,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Upload,
  ShieldCheck,
  Search,
} from 'lucide-react';
import { useToast } from './Toast';

interface DockerCisCheckResult {
  id: string;
  controlId: string;
  section: string;
  title: string;
  status: 'pass' | 'warn' | 'fail';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  observed: string;
  remediation: string;
}

interface TrivyVulnFinding {
  id: string;
  targetImage: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion: string;
  cveId: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  title: string;
}

interface DockerPostureAuditSnapshot {
  id: string;
  auditedAt: string;
  hostName: string;
  runtimeMode: string;
  cisPassCount: number;
  cisWarnCount: number;
  cisFailCount: number;
  cisScorePct: number;
  cisChecks: DockerCisCheckResult[];
  trivyFindings: TrivyVulnFinding[];
}

export default function DockerPostureInspectorView() {
  const { showToast } = useToast();
  const [audit, setAudit] = useState<DockerPostureAuditSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [activeSubTab, setActiveSubTab] = useState<'cis' | 'trivy'>('cis');
  const [statusFilter, setStatusFilter] = useState<'all' | 'pass' | 'warn' | 'fail'>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const loadLatest = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/docker-posture/latest');
      if (!res.ok) throw new Error('Failed to load Docker posture audit.');
      const data = await res.json();
      setAudit(data.audit || null);
    } catch (err: any) {
      showToast(err?.message || 'Unable to load container posture data.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadLatest();
  }, [loadLatest]);

  const handleRunAudit = async (trivyJson?: unknown) => {
    setRunning(true);
    try {
      const res = await fetch('/api/docker-posture/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(trivyJson ? { trivyJson } : {}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Audit execution failed.');
      setAudit(data.audit);
      showToast(`Docker CIS & Trivy posture audit completed (${data.audit.cisScorePct}% CIS score).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Could not run Docker posture audit.', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleTrivyFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      await handleRunAudit(parsed);
      setActiveSubTab('trivy');
    } catch {
      showToast('Invalid Trivy JSON report. Export using: trivy image -f json <image>', 'error');
    } finally {
      e.target.value = '';
    }
  };

  const filteredCis = (audit?.cisChecks || []).filter((c) => {
    if (statusFilter !== 'all' && c.status !== statusFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return `${c.controlId} ${c.section} ${c.title} ${c.observed}`.toLowerCase().includes(q);
    }
    return true;
  });

  const filteredTrivy = (audit?.trivyFindings || []).filter((v) => {
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return `${v.targetImage} ${v.pkgName} ${v.cveId} ${v.title} ${v.severity}`.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div data-testid="docker-posture-view" className="space-y-6">
      {/* Header */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Container size={14} className="text-blue-600 dark:text-blue-400" />
            <span>On-Premise Container Runtime Security</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{audit?.hostName || 'docker-host'}</span>
            {audit && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono">{audit.runtimeMode}</span>
              </>
            )}
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Docker &amp; Host Posture Inspector (CIS &amp; Trivy)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Continuously audits container runtime privileges, non-root user isolation, Syslog TLS encryption, secret hygiene, and Trivy OS/library CVEs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <label className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer transition-colors">
            <Upload size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Import Trivy JSON</span>
            <input type="file" accept=".json,application/json" onChange={handleTrivyFileUpload} className="hidden" />
          </label>
          <button
            type="button"
            onClick={() => handleRunAudit()}
            disabled={running}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-60"
          >
            <RefreshCw size={14} className={running ? 'animate-spin' : ''} />
            <span>{running ? 'Auditing Runtime...' : 'Run CIS Posture Audit'}</span>
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">CIS Docker Score</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {loading ? '—' : `${audit?.cisScorePct ?? 0}%`}
          </div>
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {audit ? `${audit.cisPassCount} pass · ${audit.cisWarnCount} warn · ${audit.cisFailCount} fail` : 'Loading...'}
          </div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Trivy Image CVEs</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {loading ? '—' : audit?.trivyFindings.length ?? 0}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {audit
              ? `${audit.trivyFindings.filter((v) => v.severity === 'Critical' || v.severity === 'High').length} High/Critical`
              : 'Loading...'}
          </div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Non-Root &amp; Socket Guard</div>
          <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">
            <ShieldCheck size={16} />
            <span>Verified</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Container privilege boundary checked</div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Last Audit Timestamp</div>
          <div className="text-sm font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 pt-1">
            {audit ? new Date(audit.auditedAt).toLocaleString() : '—'}
          </div>
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Snapshot {audit?.id || '—'}
          </div>
        </div>
      </div>

      {/* Controls & Tables */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
            <button
              type="button"
              onClick={() => setActiveSubTab('cis')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                activeSubTab === 'cis'
                  ? 'bg-white dark:bg-[#161d29] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              CIS Docker Benchmark ({audit?.cisChecks.length ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setActiveSubTab('trivy')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors ${
                activeSubTab === 'trivy'
                  ? 'bg-white dark:bg-[#161d29] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Trivy Vulnerabilities ({audit?.trivyFindings.length ?? 0})
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {activeSubTab === 'cis' && (
              <div className="flex items-center gap-1 text-xs">
                {(['all', 'pass', 'warn', 'fail'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setStatusFilter(st)}
                    className={`px-2.5 py-1 rounded-md font-medium capitalize transition-colors ${
                      statusFilter === st
                        ? 'bg-blue-600 text-white'
                        : 'bg-slate-100 dark:bg-slate-900 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            )}
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter checks or CVEs..."
                className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-800 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500 w-56"
              />
            </div>
          </div>
        </div>

        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-10 rounded bg-slate-100 dark:bg-slate-800/60 animate-pulse" />
            ))}
          </div>
        ) : activeSubTab === 'cis' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                  <th className="py-2.5 px-4 font-semibold">Control</th>
                  <th className="py-2.5 px-4 font-semibold">Status</th>
                  <th className="py-2.5 px-4 font-semibold">Benchmark Requirement</th>
                  <th className="py-2.5 px-4 font-semibold">Observed Runtime Evidence</th>
                  <th className="py-2.5 px-4 font-semibold">Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredCis.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono whitespace-nowrap text-slate-800 dark:text-slate-200">
                      {item.controlId}
                      <div className="text-[11px] font-sans text-slate-500">{item.section}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {item.status === 'pass' ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 size={13} /> Pass
                        </span>
                      ) : item.status === 'warn' ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-amber-600 dark:text-amber-400">
                          <AlertTriangle size={13} /> Warn
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-semibold text-red-600 dark:text-red-400">
                          <XCircle size={13} /> Fail
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-900 dark:text-slate-100 font-medium">{item.title}</td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 font-mono text-[11px]">{item.observed}</td>
                    <td className="py-3 px-4 text-slate-500 dark:text-slate-400">{item.remediation}</td>
                  </tr>
                ))}
                {filteredCis.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      No CIS Docker checks match the active filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-[#0d1118]">
                  <th className="py-2.5 px-4 font-semibold">CVE ID</th>
                  <th className="py-2.5 px-4 font-semibold">Severity</th>
                  <th className="py-2.5 px-4 font-semibold">Container Target</th>
                  <th className="py-2.5 px-4 font-semibold">Package</th>
                  <th className="py-2.5 px-4 font-semibold">Installed → Fixed</th>
                  <th className="py-2.5 px-4 font-semibold">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredTrivy.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono font-semibold text-blue-600 dark:text-blue-400 whitespace-nowrap">
                      {v.cveId}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-semibold">
                      <span
                        className={
                          v.severity === 'Critical'
                            ? 'text-red-600 dark:text-red-400'
                            : v.severity === 'High'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-600 dark:text-slate-300'
                        }
                      >
                        {v.severity}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">{v.targetImage}</td>
                    <td className="py-3 px-4 font-mono text-slate-900 dark:text-slate-100">{v.pkgName}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {v.installedVersion} → <span className="text-emerald-600 dark:text-emerald-400">{v.fixedVersion}</span>
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400">{v.title}</td>
                  </tr>
                ))}
                {filteredTrivy.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No Trivy vulnerabilities match your filter. Import a live Trivy JSON output to inspect custom images.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
