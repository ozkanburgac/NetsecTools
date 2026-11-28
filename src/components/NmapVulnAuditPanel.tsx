import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  Info,
  Loader2,
  Square,
  Download,
  Search,
  RefreshCw,
  CheckCircle2,
  Wrench,
  FileWarning,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import { downloadCsv, downloadJson } from '../utils/export';

export type VulnSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface VulnAuditTargetPort {
  host: string;
  ip?: string;
  port: number;
  protocol: string;
  service: string;
  version?: string;
}

export interface VulnFinding {
  id: string;
  host: string;
  ip?: string;
  port: number;
  protocol: string;
  service: string;
  severity: VulnSeverity;
  category: string;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  cve?: string;
  cwe?: string;
}

export interface AuditedPortSummary {
  host: string;
  ip?: string;
  port: number;
  protocol: string;
  service: string;
  version?: string;
  checksRun: number;
  findingsCount: number;
  highestSeverity: VulnSeverity | 'none';
}

export interface NmapVulnAuditReport {
  scannedAt: string;
  elapsedSeconds: number;
  targetsAudited: number;
  portsAudited: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  auditedPorts: AuditedPortSummary[];
  findings: VulnFinding[];
  notes: string[];
}

export interface VulnAuditProgressState {
  status: 'idle' | 'running' | 'complete' | 'cancelled';
  percent: number;
  completedPorts: number;
  totalPorts: number;
  findingsSoFar: number;
  currentTarget?: string;
  message: string;
}

interface NmapVulnAuditPanelProps {
  openTargets: VulnAuditTargetPort[];
  report: NmapVulnAuditReport | null;
  progress: VulnAuditProgressState;
  error: string;
  initialPortFilter?: number | null;
  onClearInitialPortFilter?: () => void;
  onRunAudit: () => void;
  onCancelAudit: () => void;
}

type SeverityFilter = 'all' | VulnSeverity;

function renderSeverityBadge(severity: VulnSeverity) {
  switch (severity) {
    case 'critical':
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase bg-red-600/15 text-red-700 dark:text-red-300 border border-red-600/35 whitespace-nowrap">
          <AlertOctagon size={11} /> Critical
        </span>
      );
    case 'high':
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase bg-orange-500/15 text-orange-700 dark:text-orange-300 border border-orange-500/35 whitespace-nowrap">
          <ShieldAlert size={11} /> High
        </span>
      );
    case 'medium':
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/35 whitespace-nowrap">
          <AlertTriangle size={11} /> Medium
        </span>
      );
    case 'low':
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/35 whitespace-nowrap">
          <FileWarning size={11} /> Low
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold uppercase bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 whitespace-nowrap">
          <Info size={11} /> Info
        </span>
      );
  }
}

export default function NmapVulnAuditPanel({
  openTargets,
  report,
  progress,
  error,
  initialPortFilter,
  onClearInitialPortFilter,
  onRunAudit,
  onCancelAudit,
}: NmapVulnAuditPanelProps) {
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [selectedPortFilter, setSelectedPortFilter] = useState<number | null>(initialPortFilter ?? null);
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    if (initialPortFilter !== undefined && initialPortFilter !== null) {
      setSelectedPortFilter(initialPortFilter);
    }
  }, [initialPortFilter]);

  const isRunning = progress.status === 'running';

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchTerm.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (selectedPortFilter !== null && f.port !== selectedPortFilter) return false;
      if (!q) return true;
      return (
        f.host.toLowerCase().includes(q) ||
        String(f.port).includes(q) ||
        f.service.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        f.remediation.toLowerCase().includes(q) ||
        (f.cve || '').toLowerCase().includes(q) ||
        (f.cwe || '').toLowerCase().includes(q)
      );
    });
  }, [report, severityFilter, selectedPortFilter, searchTerm]);

  const handleExportCsv = () => {
    if (!report) return;
    const rows = report.findings.map((f) => ({
      Severity: f.severity.toUpperCase(),
      Host: f.host,
      IP: f.ip || '-',
      Port: f.port,
      Protocol: f.protocol,
      Service: f.service,
      Category: f.category,
      Title: f.title,
      CVE: f.cve || '-',
      CWE: f.cwe || '-',
      Evidence: f.evidence,
      Remediation: f.remediation,
    }));
    downloadCsv(rows, `nmap-vuln-audit-${new Date(report.scannedAt).toISOString().slice(0, 10)}`);
  };

  const handleExportJson = () => {
    if (!report) return;
    downloadJson(report, `nmap-vuln-audit-${new Date(report.scannedAt).toISOString().slice(0, 10)}`);
  };

  return (
    <div data-testid="nmap-vuln-panel" className="space-y-5">
      {/* Live Progress Bar while follow-up audit is running */}
      {isRunning && (
        <div
          data-testid="nmap-vuln-progress"
          className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="min-w-0 space-y-0.5">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Loader2 size={14} className="animate-spin text-emerald-500 shrink-0" />
                <span>Running Follow-Up Vulnerability Detection Scan</span>
              </div>
              <div className="text-xs font-mono text-zinc-500 truncate">
                {progress.message || 'Auditing discovered open ports...'}
              </div>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <div className="text-right font-mono tabular-nums">
                <div className="text-sm font-bold text-zinc-900 dark:text-zinc-100">{Math.round(progress.percent)}%</div>
                <div className="text-[11px] text-zinc-500">
                  {progress.completedPorts}/{progress.totalPorts} open ports
                </div>
              </div>
              <button
                type="button"
                data-testid="nmap-vuln-cancel-btn"
                onClick={onCancelAudit}
                className="px-2.5 py-1.5 rounded-lg text-xs font-medium border border-red-500/30 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 transition-colors inline-flex items-center gap-1"
              >
                <Square size={11} /> Cancel
              </button>
            </div>
          </div>
          <div className="w-full h-2 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
            <div
              className="h-full bg-emerald-500 rounded-full transition-[width] duration-200"
              style={{ width: `${Math.max(4, Math.min(100, Math.round(progress.percent)))}%` }}
            />
          </div>
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/25 text-red-700 dark:text-red-300 rounded-xl px-4 py-3 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertTriangle size={15} className="shrink-0" />
            <span>{error}</span>
          </div>
          {openTargets.length > 0 && !isRunning && (
            <button
              type="button"
              onClick={onRunAudit}
              className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white font-medium whitespace-nowrap"
            >
              Retry Audit
            </button>
          )}
        </div>
      )}

      {/* Empty / Pre-Audit Launch State */}
      {!report && !isRunning && (
        <div className="py-10 px-6 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-4">
          <ShieldAlert size={26} className="mx-auto text-emerald-500" />
          <div className="space-y-1 max-w-lg mx-auto">
            <h5 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              {openTargets.length > 0
                ? `Follow-Up Vulnerability Audit Ready (${openTargets.length} Open ${openTargets.length === 1 ? 'Port' : 'Ports'})`
                : 'No Open Ports Available for Vulnerability Auditing'}
            </h5>
            <p className="text-xs text-zinc-500">
              {openTargets.length > 0
                ? 'Run strictly passive, non-intrusive security posture checks against the open ports discovered in this scan — inspecting TLS certificates & cipher suites, HTTP security headers, cleartext/exposed services, and outdated software banners.'
                : 'The initial Nmap scan did not discover any open ports. Run a scan that discovers open ports to perform follow-up vulnerability detection.'}
            </p>
          </div>

          {openTargets.length > 0 && (
            <>
              <div className="flex flex-wrap justify-center gap-1.5 max-w-2xl mx-auto">
                {openTargets.slice(0, 14).map((t) => (
                  <span
                    key={`${t.host}-${t.port}-${t.protocol}`}
                    className="px-2 py-0.5 rounded-md text-[11px] font-mono tabular-nums bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300"
                  >
                    {t.host}:{t.port}/{t.protocol} ({t.service})
                  </span>
                ))}
                {openTargets.length > 14 && (
                  <span className="px-2 py-0.5 text-[11px] font-mono text-zinc-500">
                    +{openTargets.length - 14} more
                  </span>
                )}
              </div>

              <div className="pt-1">
                <button
                  type="button"
                  data-testid="nmap-vuln-start-btn"
                  onClick={onRunAudit}
                  className="px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg transition-colors inline-flex items-center gap-1.5"
                >
                  <ShieldAlert size={14} /> Run Vulnerability Detection Scan
                </button>
              </div>
            </>
          )}
        </div>
      )}

      {/* Completed Vulnerability Audit Report */}
      {report && (
        <div data-testid="nmap-vuln-report" className="space-y-5">
          {/* Scope & Actions Row */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-zinc-200 dark:border-zinc-800">
            <div className="space-y-1">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <ShieldCheck size={15} className="text-emerald-500 shrink-0" />
                <span>Passive Vulnerability Audit Report</span>
              </div>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-zinc-500 font-mono tabular-nums">
                <span>
                  {report.portsAudited} open {report.portsAudited === 1 ? 'port' : 'ports'} audited across{' '}
                  {report.targetsAudited} {report.targetsAudited === 1 ? 'host' : 'hosts'}
                </span>
                <span aria-hidden="true">·</span>
                <span>{report.elapsedSeconds}s</span>
                <span aria-hidden="true">·</span>
                <span>{report.summary.total} total findings</span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                data-testid="nmap-vuln-rerun-btn"
                disabled={isRunning || openTargets.length === 0}
                onClick={onRunAudit}
                className="px-3 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 rounded-lg transition-colors inline-flex items-center gap-1.5 disabled:opacity-50"
              >
                <RefreshCw size={13} /> Re-run Audit
              </button>
              <button
                type="button"
                data-testid="nmap-vuln-export-csv"
                onClick={handleExportCsv}
                className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1"
              >
                <Download size={13} /> CSV
              </button>
              <button
                type="button"
                data-testid="nmap-vuln-export-json"
                onClick={handleExportJson}
                className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1"
              >
                <Download size={13} /> JSON
              </button>
            </div>
          </div>

          {/* 4-Card Severity KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <button
              type="button"
              onClick={() => setSeverityFilter(severityFilter === 'critical' ? 'all' : 'critical')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                severityFilter === 'critical'
                  ? 'bg-red-600/10 border-red-600/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-red-600/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Critical</span>
                <AlertOctagon size={13} className="text-red-500" />
              </div>
              <div
                data-testid="nmap-vuln-critical-count"
                className="text-2xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-1"
              >
                {report.summary.critical}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSeverityFilter(severityFilter === 'high' ? 'all' : 'high')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                severityFilter === 'high'
                  ? 'bg-orange-500/10 border-orange-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-orange-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>High</span>
                <ShieldAlert size={13} className="text-orange-500" />
              </div>
              <div
                data-testid="nmap-vuln-high-count"
                className="text-2xl font-bold font-mono tabular-nums text-orange-600 dark:text-orange-400 mt-1"
              >
                {report.summary.high}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSeverityFilter(severityFilter === 'medium' ? 'all' : 'medium')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                severityFilter === 'medium'
                  ? 'bg-amber-500/10 border-amber-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-amber-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Medium</span>
                <AlertTriangle size={13} className="text-amber-500" />
              </div>
              <div
                data-testid="nmap-vuln-medium-count"
                className="text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1"
              >
                {report.summary.medium}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSeverityFilter(severityFilter === 'low' ? 'all' : 'low')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                severityFilter === 'low'
                  ? 'bg-sky-500/10 border-sky-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-sky-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Low / Info</span>
                <Info size={13} className="text-sky-500" />
              </div>
              <div
                data-testid="nmap-vuln-low-count"
                className="text-2xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400 mt-1"
              >
                {report.summary.low + report.summary.info}
              </div>
            </button>
          </div>

          {/* Audited Open Ports Strip */}
          {report.auditedPorts.length > 0 && (
            <div data-testid="nmap-vuln-ports-strip" className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-500">Audited Open Ports (click to filter)</span>
                {selectedPortFilter !== null && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedPortFilter(null);
                      onClearInitialPortFilter?.();
                    }}
                    className="text-xs text-emerald-600 dark:text-emerald-400 hover:underline inline-flex items-center gap-1"
                  >
                    <X size={12} /> Clear port filter ({selectedPortFilter})
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                {report.auditedPorts.map((p) => {
                  const isActive = selectedPortFilter === p.port;
                  return (
                    <button
                      key={`${p.host}-${p.port}-${p.protocol}`}
                      type="button"
                      onClick={() => {
                        const next = isActive ? null : p.port;
                        setSelectedPortFilter(next);
                        if (next === null) onClearInitialPortFilter?.();
                      }}
                      className={clsx(
                        'px-2.5 py-1.5 rounded-lg text-xs font-mono tabular-nums border transition-colors inline-flex items-center gap-2',
                        isActive
                          ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-700 dark:text-emerald-300 font-semibold'
                          : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 hover:border-zinc-300 dark:hover:border-zinc-700'
                      )}
                    >
                      <span>
                        {p.port}/{p.protocol}
                      </span>
                      <span className="text-zinc-400">{p.service}</span>
                      {p.findingsCount === 0 ? (
                        <span className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-0.5 text-[11px]">
                          <CheckCircle2 size={11} /> Clean
                        </span>
                      ) : (
                        <span
                          className={clsx(
                            'text-[11px] font-semibold',
                            p.highestSeverity === 'critical'
                              ? 'text-red-600 dark:text-red-400'
                              : p.highestSeverity === 'high'
                              ? 'text-orange-600 dark:text-orange-400'
                              : p.highestSeverity === 'medium'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-sky-600 dark:text-sky-400'
                          )}
                        >
                          {p.findingsCount} {p.findingsCount === 1 ? 'finding' : 'findings'}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Passive Audit Scope Note */}
          {report.notes.length > 0 && (
            <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-4 py-2.5 text-xs text-zinc-600 dark:text-zinc-400 flex items-start gap-2">
              <Info size={14} className="text-sky-500 mt-0.5 shrink-0" />
              <div className="space-y-0.5">
                {report.notes.map((n, idx) => (
                  <div key={idx}>{n}</div>
                ))}
              </div>
            </div>
          )}

          {/* Search & Severity Filter Bar */}
          <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center justify-between">
            <div className="relative flex-1">
              <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
              <input
                type="text"
                data-testid="nmap-vuln-search"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search findings by port, CVE, CWE, title, evidence, or remediation..."
                className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs">
              {(
                [
                  { id: 'all', label: `All (${report.summary.total})` },
                  { id: 'critical', label: `Critical (${report.summary.critical})` },
                  { id: 'high', label: `High (${report.summary.high})` },
                  { id: 'medium', label: `Medium (${report.summary.medium})` },
                  { id: 'low', label: `Low (${report.summary.low})` },
                  { id: 'info', label: `Info (${report.summary.info})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`nmap-vuln-filter-${tab.id}`}
                  onClick={() => setSeverityFilter(tab.id)}
                  className={clsx(
                    'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap font-mono tabular-nums',
                    severityFilter === tab.id
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  )}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* Findings List */}
          <div data-testid="nmap-vuln-findings-list" className="space-y-3">
            {filteredFindings.length === 0 ? (
              <div className="p-8 text-center border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs text-zinc-500 space-y-1">
                {report.findings.length === 0 ? (
                  <>
                    <CheckCircle2 size={22} className="mx-auto text-emerald-500 mb-1" />
                    <div className="font-medium text-zinc-800 dark:text-zinc-200">
                      No passive security misconfigurations or version advisories detected.
                    </div>
                    <div>All audited open ports passed the passive TLS, header, and exposure checks.</div>
                  </>
                ) : (
                  <div>No vulnerability findings match your current severity, port, or search filter.</div>
                )}
              </div>
            ) : (
              filteredFindings.map((finding) => (
                <div
                  key={finding.id}
                  data-testid="nmap-vuln-finding-card"
                  className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 space-y-3"
                >
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        {renderSeverityBadge(finding.severity)}
                        <span className="text-xs font-mono font-semibold text-zinc-800 dark:text-zinc-200 tabular-nums">
                          {finding.host}:{finding.port}/{finding.protocol}
                        </span>
                        <span className="text-xs font-mono text-zinc-500">({finding.service})</span>
                        <span className="text-xs text-zinc-400">·</span>
                        <span className="text-xs text-zinc-600 dark:text-zinc-400">{finding.category}</span>
                      </div>
                      <h5 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">{finding.title}</h5>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0 font-mono text-[11px]">
                      {finding.cve && (
                        <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-700 dark:text-red-300 border border-red-500/25 font-semibold">
                          {finding.cve}
                        </span>
                      )}
                      {finding.cwe && (
                        <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700">
                          {finding.cwe}
                        </span>
                      )}
                    </div>
                  </div>

                  <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{finding.description}</p>

                  <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono text-zinc-700 dark:text-zinc-300 break-words">
                    <span className="text-zinc-400 select-none">Evidence: </span>
                    {finding.evidence}
                  </div>

                  <div className="flex items-start gap-2 text-xs text-zinc-700 dark:text-zinc-300">
                    <Wrench size={13} className="text-emerald-500 mt-0.5 shrink-0" />
                    <div>
                      <span className="font-semibold text-zinc-900 dark:text-zinc-100">Remediation: </span>
                      {finding.remediation}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
