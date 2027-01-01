import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Globe,
  Network,
  Server,
  Flame,
  Sliders,
  RefreshCw,
  Plus,
  Trash2,
  Radar,
  Terminal,
  Search,
  Lock,
  Unlock,
  Mail,
  CheckCircle2,
  Loader2,
  X,
  Grid3X3,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useToast } from './Toast';
import AttackSurfaceExploitPanel from './AttackSurfaceExploitPanel';
import type {
  AttackSurfaceMatrixPayload,
  ExposureSeverity,
  HeatmapVectorCategory,
} from './AttackSurfaceTypes';

interface AttackSurfaceMatrixViewProps {
  onPivotTool?: (toolId: string, target?: string) => void;
}

type MainTab = 'matrix' | 'exploited' | 'surfaces' | 'rules';
type SurfaceSubTab = 'ranges' | 'ports' | 'web';

const SEV_BADGE: Record<ExposureSeverity, string> = {
  Critical: 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Low: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
};

const GRADE_BADGE: Record<'A' | 'B' | 'C' | 'D' | 'F', string> = {
  A: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
  B: 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30',
  C: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  D: 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30',
  F: 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30',
};

function heatCellClass(severity: ExposureSeverity | 'None', active: boolean): string {
  const ring = active ? 'ring-2 ring-indigo-500 ring-offset-1 dark:ring-offset-slate-950' : '';
  if (severity === 'Critical') return `bg-red-500/25 border-red-500/50 text-red-700 dark:text-red-300 ${ring}`;
  if (severity === 'High') return `bg-orange-500/20 border-orange-500/45 text-orange-700 dark:text-orange-300 ${ring}`;
  if (severity === 'Medium') return `bg-amber-500/20 border-amber-500/40 text-amber-700 dark:text-amber-300 ${ring}`;
  if (severity === 'Low') return `bg-sky-500/15 border-sky-500/35 text-sky-700 dark:text-sky-300 ${ring}`;
  return `bg-slate-100/70 dark:bg-slate-900/50 border-slate-200/70 dark:border-slate-800/80 text-slate-400 ${ring}`;
}

export default function AttackSurfaceMatrixView({ onPivotTool }: AttackSurfaceMatrixViewProps) {
  const { showToast } = useToast();
  const [matrix, setMatrix] = useState<AttackSurfaceMatrixPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [mainTab, setMainTab] = useState<MainTab>('matrix');
  const [surfaceTab, setSurfaceTab] = useState<SurfaceSubTab>('ranges');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedHeatmapFilter, setSelectedHeatmapFilter] = useState<{
    rowKey: string;
    category?: HeatmapVectorCategory;
  } | null>(null);

  // Quick Add Forms
  const [activeAddForm, setActiveAddForm] = useState<'none' | 'cidr' | 'vuln'>('none');
  const [cidrInput, setCidrInput] = useState('');
  const [cidrLabel, setCidrLabel] = useState('');
  const [cidrEnv, setCidrEnv] = useState('External Perimeter');
  const [vulnHost, setVulnHost] = useState('');
  const [vulnIp, setVulnIp] = useState('');
  const [vulnPort, setVulnPort] = useState('443');
  const [vulnService, setVulnService] = useState('https');
  const [vulnSeverity, setVulnSeverity] = useState<ExposureSeverity>('Critical');
  const [vulnTitle, setVulnTitle] = useState('');
  const [vulnCve, setVulnCve] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const loadMatrix = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await fetch('/api/easm/matrix');
      if (!res.ok) throw new Error('Failed to load Attack Surface Exposure Matrix');
      const data: AttackSurfaceMatrixPayload = await res.json();
      setMatrix(data);
    } catch (err: any) {
      if (!silent) showToast(err?.message || 'Could not load exposure matrix.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadMatrix();
    const interval = setInterval(() => loadMatrix(true), 20000);
    return () => clearInterval(interval);
  }, [loadMatrix]);

  const handleAddCidr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cidrInput.trim()) return;
    setSubmitting(true);
    try {
      const res = await fetch('/api/easm/ip-ranges', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          cidr: cidrInput.trim(),
          label: cidrLabel.trim() || undefined,
          environment: cidrEnv,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not add CIDR range');
      if (data.matrix) setMatrix(data.matrix);
      setCidrInput('');
      setCidrLabel('');
      setActiveAddForm('none');
      showToast(`Registered external IP range ${data.range?.cidr}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to register IP range.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteCidr = async (id: string, cidr: string) => {
    try {
      const res = await fetch(`/api/easm/ip-ranges/${id}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Delete failed');
      if (data.matrix) setMatrix(data.matrix);
      showToast(`Removed CIDR range ${cidr}.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Could not remove CIDR range.', 'error');
    }
  };

  const handleAddVulnFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vulnHost.trim() || !vulnTitle.trim()) return;
    setSubmitting(true);
    try {
      const res = await fetch('/api/easm/vuln-findings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: vulnHost.trim(),
          ip: vulnIp.trim() || undefined,
          port: Number(vulnPort) || 443,
          service: vulnService.trim() || 'unknown',
          severity: vulnSeverity,
          title: vulnTitle.trim(),
          cve: vulnCve.trim() || undefined,
          source: 'Active Vulnerability Scan',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not register vulnerability finding');
      if (data.matrix) setMatrix(data.matrix);
      setVulnHost('');
      setVulnIp('');
      setVulnTitle('');
      setVulnCve('');
      setActiveAddForm('none');
      showToast(
        data.sweepTriggered > 0
          ? `Vulnerability saved — immediate firewall sweep flagged ${data.sweepTriggered} active exploited vector(s)!`
          : 'Vulnerability scan finding added to Exposure Matrix & correlation index.',
        data.sweepTriggered > 0 ? 'warning' : 'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to save vulnerability finding.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const filteredAssets = useMemo(() => {
    if (!matrix) return [];
    const q = searchQuery.trim().toLowerCase();
    return matrix.assets.filter((a) => {
      if (selectedHeatmapFilter) {
        if (selectedHeatmapFilter.rowKey === 'external-domains') {
          if (a.ip) return false;
        } else if (a.cidr24 !== selectedHeatmapFilter.rowKey && !matrix.ipRanges.some((r) => r.cidr === selectedHeatmapFilter.rowKey && r.assets.includes(a.hostname))) {
          return false;
        }
        if (selectedHeatmapFilter.category === 'Exploited Vectors' && a.exploitedVectorCount === 0) return false;
        if (selectedHeatmapFilter.category === 'Active CVEs' && a.cves.length === 0 && a.criticalHighVulns === 0) return false;
      }
      if (!q) return true;
      return (
        a.hostname.toLowerCase().includes(q) ||
        (a.ip || '').toLowerCase().includes(q) ||
        (a.cidr24 || '').toLowerCase().includes(q) ||
        a.cves.some((c) => c.toLowerCase().includes(q)) ||
        a.openPorts.some((p) => String(p.port).includes(q) || p.service.toLowerCase().includes(q))
      );
    });
  }, [matrix, searchQuery, selectedHeatmapFilter]);

  if (loading && !matrix) {
    return (
      <div className="flex items-center justify-center py-20 text-slate-500 gap-2 text-sm">
        <Loader2 size={18} className="animate-spin text-indigo-500" />
        Aggregating External Attack Surface & Firewall-to-Vulnerability Matrix…
      </div>
    );
  }

  const summary = matrix?.summary;

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <div className="bg-white dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4 shadow-sm">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-2.5 py-0.5 text-[11px] font-bold uppercase tracking-wider rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/25">
              EASM + Live FW-to-Vuln Correlation
            </span>
            {summary && summary.activeExploitedVectors > 0 && (
              <button
                type="button"
                onClick={() => setMainTab('exploited')}
                className="px-2.5 py-0.5 text-[11px] font-bold rounded-full bg-red-500/15 text-red-600 dark:text-red-400 border border-red-500/35 inline-flex items-center gap-1.5 animate-pulse"
              >
                <Flame size={12} />
                {summary.activeExploitedVectors} Active Exploited Vector{summary.activeExploitedVectors === 1 ? '' : 's'}
              </button>
            )}
          </div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Grid3X3 size={20} className="text-indigo-500" />
            External Attack Surface & Exposure Matrix
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Aggregates composite exposure risk across IP ranges, open ports, and discovered web/mail endpoints, with real-time correlation rules between firewall syslog events and active vulnerability scans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveAddForm(activeAddForm === 'cidr' ? 'none' : 'cidr')}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
          >
            <Plus size={13} />
            Add CIDR Range
          </button>
          <button
            type="button"
            onClick={() => setActiveAddForm(activeAddForm === 'vuln' ? 'none' : 'vuln')}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-amber-500/30 bg-amber-500/10 hover:bg-amber-500/20 text-amber-700 dark:text-amber-300 inline-flex items-center gap-1.5"
          >
            <Plus size={13} />
            Register Vuln Finding
          </button>
          <button
            type="button"
            onClick={() => loadMatrix()}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white inline-flex items-center gap-1.5"
          >
            <RefreshCw size={13} className={clsx(loading && 'animate-spin')} />
            Refresh
          </button>
        </div>
      </div>

      {/* Inline Quick Registration Forms */}
      {activeAddForm === 'cidr' && (
        <form
          onSubmit={handleAddCidr}
          className="bg-white dark:bg-slate-900 border border-indigo-500/35 rounded-xl p-4 flex flex-wrap items-center gap-2.5"
        >
          <span className="text-xs font-bold text-indigo-600 dark:text-indigo-400 mr-1">Track CIDR Block:</span>
          <input
            type="text"
            required
            value={cidrInput}
            onChange={(e) => setCidrInput(e.target.value)}
            placeholder="e.g. 203.0.113.0/24"
            className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            value={cidrLabel}
            onChange={(e) => setCidrLabel(e.target.value)}
            placeholder="Label (e.g. EU-West DMZ Edge)"
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex-1 min-w-[180px]"
          />
          <select
            value={cidrEnv}
            onChange={(e) => setCidrEnv(e.target.value)}
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            <option value="External Perimeter">External Perimeter</option>
            <option value="DMZ">DMZ</option>
            <option value="Cloud VPC">Cloud VPC</option>
            <option value="Corporate Edge">Corporate Edge</option>
          </select>
          <button
            type="submit"
            disabled={submitting}
            className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white"
          >
            Save CIDR
          </button>
          <button type="button" onClick={() => setActiveAddForm('none')} className="p-1 text-slate-400 hover:text-slate-600">
            <X size={15} />
          </button>
        </form>
      )}

      {activeAddForm === 'vuln' && (
        <form
          onSubmit={handleAddVulnFinding}
          className="bg-white dark:bg-slate-900 border border-amber-500/35 rounded-xl p-4 space-y-2.5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-amber-600 dark:text-amber-400">
              Register Active Vulnerability Scan Finding (Auto-Correlates Against Firewall Syslog)
            </span>
            <button type="button" onClick={() => setActiveAddForm('none')} className="text-slate-400 hover:text-slate-600">
              <X size={15} />
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-6 gap-2.5">
            <input
              type="text"
              required
              value={vulnHost}
              onChange={(e) => setVulnHost(e.target.value)}
              placeholder="Hostname or IP"
              className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={vulnIp}
              onChange={(e) => setVulnIp(e.target.value)}
              placeholder="IPv4 (optional)"
              className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="number"
              required
              value={vulnPort}
              onChange={(e) => setVulnPort(e.target.value)}
              placeholder="Port"
              className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={vulnService}
              onChange={(e) => setVulnService(e.target.value)}
              placeholder="Service (e.g. nginx, ssh)"
              className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <select
              value={vulnSeverity}
              onChange={(e) => setVulnSeverity(e.target.value as ExposureSeverity)}
              className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <input
              type="text"
              value={vulnCve}
              onChange={(e) => setVulnCve(e.target.value)}
              placeholder="CVE ID (e.g. CVE-2024-6387)"
              className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              required
              value={vulnTitle}
              onChange={(e) => setVulnTitle(e.target.value)}
              placeholder="Vulnerability title (e.g. OpenSSH regreSSHion RCE on perimeter gateway)"
              className="flex-1 min-w-[240px] px-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-amber-600 hover:bg-amber-500 text-white"
            >
              Save & Sweep Firewall Logs
            </button>
          </div>
        </form>
      )}

      {/* Top KPI Strip */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Exposure Risk</div>
            <div className="mt-1 flex items-baseline justify-between">
              <span className="text-2xl font-black text-slate-900 dark:text-slate-100 tabular-nums">
                {summary.overallExposureScore}
                <span className="text-xs font-normal text-slate-400">/100</span>
              </span>
              <span className={clsx('px-2 py-0.5 text-xs font-black rounded border', GRADE_BADGE[summary.overallGrade])}>
                Grade {summary.overallGrade}
              </span>
            </div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">IP Ranges (/24)</div>
            <div className="mt-1 text-2xl font-black text-indigo-600 dark:text-indigo-400 tabular-nums">
              {summary.ipRangeCount}
            </div>
            <div className="text-[11px] text-slate-500">{summary.totalAssets} total assets</div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Open Ports</div>
            <div className="mt-1 text-2xl font-black text-sky-600 dark:text-sky-400 tabular-nums">
              {summary.uniqueOpenPorts}
            </div>
            <div className="text-[11px] text-slate-500">{summary.totalOpenPortInstances} exposed services</div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Web & Mail Surface</div>
            <div className="mt-1 text-2xl font-black text-violet-600 dark:text-violet-400 tabular-nums">
              {summary.webEndpointCount}
            </div>
            <div className="text-[11px] text-slate-500">HTTP/HTTPS & perimeter</div>
          </div>
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Active Vulns / CVEs</div>
            <div className="mt-1 text-2xl font-black text-amber-600 dark:text-amber-400 tabular-nums">
              {summary.activeVulnCount}
            </div>
            <div className="text-[11px] text-slate-500">{summary.uniqueCveCount} unique CVEs</div>
          </div>
          <button
            type="button"
            onClick={() => setMainTab('exploited')}
            className={clsx(
              'text-left border rounded-xl p-3.5 transition-colors',
              summary.activeExploitedVectors > 0
                ? 'bg-red-500/10 border-red-500/40 hover:bg-red-500/15'
                : 'bg-white dark:bg-slate-900/75 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
            )}
          >
            <div className="text-[11px] font-semibold text-red-600 dark:text-red-400 uppercase flex items-center gap-1">
              <Flame size={12} />
              Exploited Vectors
            </div>
            <div className="mt-1 text-2xl font-black text-red-600 dark:text-red-400 tabular-nums">
              {summary.activeExploitedVectors}
            </div>
            <div className="text-[11px] text-slate-500">
              {summary.enabledCorrelationRules} active FW rules
            </div>
          </button>
        </div>
      )}

      {/* Primary Module Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
        {[
          { id: 'matrix' as const, label: 'Exposure Matrix & Assets', icon: Grid3X3 },
          {
            id: 'exploited' as const,
            label: `Exploited Vectors (${summary?.activeExploitedVectors ?? 0})`,
            icon: Flame,
          },
          { id: 'surfaces' as const, label: 'IP Ranges, Open Ports & Web', icon: Network },
          {
            id: 'rules' as const,
            label: `FW ↔ Vuln Rules (${summary?.enabledCorrelationRules ?? 0})`,
            icon: Sliders,
          },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = mainTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setMainTab(tab.id)}
              className={clsx(
                'px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition-colors',
                active
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              )}
            >
              <Icon size={14} />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: EXPOSURE MATRIX HEATMAP + AGGREGATED ASSET RISK TABLE */}
      {mainTab === 'matrix' && matrix && (
        <div className="space-y-5">
          {/* Interactive Heatmap Matrix */}
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Attack Surface Exposure Matrix (IP Ranges × Vector Categories)
                </h2>
                <p className="text-xs text-slate-500">
                  Click any cell or subnet row to filter the aggregated asset inventory below.
                </p>
              </div>
              {selectedHeatmapFilter && (
                <button
                  type="button"
                  onClick={() => setSelectedHeatmapFilter(null)}
                  className="px-2.5 py-1 rounded-lg text-xs font-semibold bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1"
                >
                  Filter: {selectedHeatmapFilter.rowKey}
                  {selectedHeatmapFilter.category ? ` · ${selectedHeatmapFilter.category}` : ''}
                  <X size={12} />
                </button>
              )}
            </div>

            {matrix.heatmapRows.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                No assets discovered yet. Add an IP range, run an Nmap/SecMon scan, or register a vulnerability finding to populate the Exposure Matrix.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs border-separate border-spacing-1.5">
                  <thead>
                    <tr className="text-[11px] text-slate-500 uppercase">
                      <th className="text-left px-2 py-1 font-semibold">CIDR / Perimeter Segment</th>
                      <th className="text-center px-2 py-1 font-semibold">Risk</th>
                      {matrix.heatmapCategories.map((cat) => (
                        <th key={cat} className="text-center px-2 py-1 font-semibold whitespace-nowrap">
                          {cat}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrix.heatmapRows.map((row) => (
                      <tr key={row.rowKey}>
                        <td className="px-2 py-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setSelectedHeatmapFilter((prev) =>
                                prev?.rowKey === row.rowKey && !prev.category ? null : { rowKey: row.rowKey }
                              )
                            }
                            className="text-left group"
                          >
                            <div className="font-mono font-bold text-slate-900 dark:text-slate-100 group-hover:text-indigo-500">
                              {row.label}
                            </div>
                            <div className="text-[10px] text-slate-500">
                              {row.sublabel} · {row.assetCount} asset{row.assetCount === 1 ? '' : 's'}
                            </div>
                          </button>
                        </td>
                        <td className="text-center px-2 py-1.5">
                          <span className="font-mono font-black text-slate-800 dark:text-slate-200">{row.riskScore}</span>
                        </td>
                        {matrix.heatmapCategories.map((cat) => {
                          const cell = row.cells[cat];
                          const isSelected =
                            selectedHeatmapFilter?.rowKey === row.rowKey && selectedHeatmapFilter?.category === cat;
                          return (
                            <td key={cat} className="p-0">
                              <button
                                type="button"
                                onClick={() =>
                                  setSelectedHeatmapFilter((prev) =>
                                    prev?.rowKey === row.rowKey && prev?.category === cat
                                      ? null
                                      : { rowKey: row.rowKey, category: cat }
                                  )
                                }
                                className={clsx(
                                  'w-full rounded-lg border px-2 py-2 text-center transition-all',
                                  heatCellClass(cell.severity, isSelected)
                                )}
                              >
                                <div className="font-mono font-bold text-xs">{cell.count > 0 ? cell.count : '—'}</div>
                                <div className="text-[9px] uppercase tracking-wide opacity-80">
                                  {cell.severity === 'None' ? 'Clear' : cell.severity}
                                </div>
                              </button>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Aggregated Asset Exposure Table */}
          <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Aggregated Asset Risk Inventory ({filteredAssets.length})
              </h2>
              <div className="relative w-full sm:w-72">
                <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by IP, hostname, port, CVE..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 uppercase">
                    <th className="text-left py-2 px-2">Asset / IP / CIDR</th>
                    <th className="text-left py-2 px-2">Composite Risk</th>
                    <th className="text-left py-2 px-2">Open Ports</th>
                    <th className="text-left py-2 px-2">Vulns & CVEs</th>
                    <th className="text-center py-2 px-2">FW Hits</th>
                    <th className="text-center py-2 px-2">Exploited</th>
                    <th className="text-right py-2 px-2">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {filteredAssets.map((a) => (
                    <tr key={a.assetKey} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-2">
                        <div className="font-bold text-slate-900 dark:text-slate-100">{a.hostname}</div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {a.ip || 'Domain Surface'} {a.cidr24 ? `· ${a.cidr24}` : ''}
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">{a.sources.join(' · ')}</div>
                      </td>
                      <td className="py-2.5 px-2 min-w-[160px]">
                        <div className="flex items-center gap-2">
                          <span className={clsx('px-2 py-0.5 text-[10px] font-bold rounded border', SEV_BADGE[a.riskLevel])}>
                            {a.riskScore} · {a.riskLevel}
                          </span>
                        </div>
                        <div className="mt-1.5 h-1.5 w-32 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={clsx(
                              'h-full rounded-full',
                              a.riskScore >= 75
                                ? 'bg-red-500'
                                : a.riskScore >= 50
                                  ? 'bg-orange-500'
                                  : a.riskScore >= 25
                                    ? 'bg-amber-500'
                                    : 'bg-emerald-500'
                            )}
                            style={{ width: `${a.riskScore}%` }}
                          />
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5 font-mono">
                          P:{a.breakdown.portRisk} V:{a.breakdown.vulnRisk} W:{a.breakdown.webRisk} E:{a.breakdown.activeExploitRisk}
                        </div>
                      </td>
                      <td className="py-2.5 px-2">
                        <div className="flex flex-wrap gap-1 max-w-[200px]">
                          {a.openPorts.length === 0 ? (
                            <span className="text-slate-400">—</span>
                          ) : (
                            a.openPorts.slice(0, 6).map((p) => (
                              <span
                                key={p.port}
                                className={clsx(
                                  'px-1.5 py-0.5 rounded text-[10px] font-mono border',
                                  SEV_BADGE[p.risk]
                                )}
                              >
                                {p.port}/{p.service}
                              </span>
                            ))
                          )}
                          {a.openPorts.length > 6 && (
                            <span className="text-[10px] text-slate-500">+{a.openPorts.length - 6}</span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-2">
                        <div className="font-semibold text-slate-800 dark:text-slate-200">
                          {a.vulnCount} finding{a.vulnCount === 1 ? '' : 's'}
                        </div>
                        {a.cves.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {a.cves.slice(0, 3).map((cve) => (
                              <span key={cve} className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/15 text-red-600 dark:text-red-400">
                                {cve}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-2 text-center font-mono text-slate-600 dark:text-slate-300">
                        {a.firewallHits}
                      </td>
                      <td className="py-2.5 px-2 text-center">
                        {a.exploitedVectorCount > 0 ? (
                          <button
                            type="button"
                            onClick={() => setMainTab('exploited')}
                            className="px-2 py-0.5 rounded-full text-[11px] font-bold bg-red-600 text-white inline-flex items-center gap-1"
                          >
                            <Flame size={11} />
                            {a.exploitedVectorCount}
                          </button>
                        ) : (
                          <span className="text-slate-400">0</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {onPivotTool && (
                            <>
                              <button
                                type="button"
                                onClick={() => onPivotTool('dossier', a.ip || a.hostname)}
                                className="px-2 py-1 rounded-lg text-[11px] font-semibold bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1"
                                title="Open 360° Target Dossier"
                              >
                                <Radar size={12} />
                                360°
                              </button>
                              <button
                                type="button"
                                onClick={() => onPivotTool('nmap', a.ip || a.hostname)}
                                className="px-2 py-1 rounded-lg text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 inline-flex items-center gap-1"
                                title="Scan in Nmap Scanner"
                              >
                                <Terminal size={12} />
                                Nmap
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {filteredAssets.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-slate-500">
                        No assets match the current search or heatmap filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: LIVE EXPLOITED VECTORS */}
      {mainTab === 'exploited' && matrix && (
        <AttackSurfaceExploitPanel
          mode="alerts"
          exploitedVectors={matrix.exploitedVectors}
          rules={matrix.rules}
          assets={matrix.assets}
          onMatrixUpdated={setMatrix}
          onRefresh={() => loadMatrix(true)}
          onPivotTool={onPivotTool}
        />
      )}

      {/* TAB 3: IP RANGES, OPEN PORTS & DISCOVERED WEB ENDPOINTS */}
      {mainTab === 'surfaces' && matrix && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            {[
              { id: 'ranges' as const, label: `IP Ranges (${matrix.ipRanges.length})`, icon: Network },
              { id: 'ports' as const, label: `Open Ports (${matrix.openPorts.length})`, icon: Server },
              { id: 'web' as const, label: `Web & Mail Endpoints (${matrix.webEndpoints.length})`, icon: Globe },
            ].map((s) => {
              const Icon = s.icon;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSurfaceTab(s.id)}
                  className={clsx(
                    'px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 border transition-colors',
                    surfaceTab === s.id
                      ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-transparent'
                      : 'bg-white dark:bg-slate-900/60 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                  )}
                >
                  <Icon size={13} />
                  {s.label}
                </button>
              );
            })}
          </div>

          {surfaceTab === 'ranges' && (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
              {matrix.ipRanges.map((r) => (
                <div
                  key={r.id}
                  className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100">{r.cidr}</div>
                      <div className="text-xs text-slate-500">{r.label}</div>
                      <div className="text-[10px] text-slate-400">{r.environment} · {r.owner}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <span className={clsx('px-2 py-0.5 text-xs font-black rounded border', GRADE_BADGE[r.grade])}>
                        {r.riskScore} ({r.grade})
                      </span>
                      {r.registered && (
                        <button
                          type="button"
                          onClick={() => handleDeleteCidr(r.id, r.cidr)}
                          className="p-1 rounded text-slate-400 hover:text-red-500 hover:bg-red-500/10"
                          title="Remove registered CIDR"
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="grid grid-cols-4 gap-2 text-center pt-1">
                    <div className="bg-slate-50 dark:bg-slate-950/60 rounded-lg p-1.5">
                      <div className="text-xs font-bold text-slate-800 dark:text-slate-200">{r.assetCount}</div>
                      <div className="text-[10px] text-slate-500">Assets</div>
                    </div>
                    <div className="bg-slate-50 dark:bg-slate-950/60 rounded-lg p-1.5">
                      <div className="text-xs font-bold text-sky-600 dark:text-sky-400">{r.openPortCount}</div>
                      <div className="text-[10px] text-slate-500">Ports</div>
                    </div>
                    <div className="bg-slate-50 dark:bg-slate-950/60 rounded-lg p-1.5">
                      <div className="text-xs font-bold text-amber-600 dark:text-amber-400">{r.vulnCount}</div>
                      <div className="text-[10px] text-slate-500">Vulns</div>
                    </div>
                    <div className="bg-slate-50 dark:bg-slate-950/60 rounded-lg p-1.5">
                      <div className="text-xs font-bold text-red-600 dark:text-red-400">{r.exploitedVectorCount}</div>
                      <div className="text-[10px] text-slate-500">Exploits</div>
                    </div>
                  </div>
                </div>
              ))}
              {matrix.ipRanges.length === 0 && (
                <div className="col-span-full bg-white dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center text-xs text-slate-500">
                  No IP ranges discovered yet. Click “Add CIDR Range” above to register an external subnet.
                </div>
              )}
            </div>
          )}

          {surfaceTab === 'ports' && (
            <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 uppercase">
                    <th className="text-left py-2.5 px-3">Port / Service</th>
                    <th className="text-left py-2.5 px-3">Category</th>
                    <th className="text-center py-2.5 px-3">Exposed Hosts</th>
                    <th className="text-left py-2.5 px-3">Risk Score</th>
                    <th className="text-left py-2.5 px-3">CVEs & Vulns</th>
                    <th className="text-center py-2.5 px-3">FW Hits</th>
                    <th className="text-center py-2.5 px-3">Exploited</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {matrix.openPorts.map((p) => (
                    <tr key={p.port} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-3 font-mono font-bold text-slate-900 dark:text-slate-100">
                        {p.port}/{p.protocol} <span className="font-sans font-normal text-slate-500">({p.service})</span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">{p.category}</td>
                      <td className="py-2.5 px-3 text-center font-bold">{p.exposedAssetCount}</td>
                      <td className="py-2.5 px-3">
                        <span className={clsx('px-2 py-0.5 text-[10px] font-bold rounded border', SEV_BADGE[p.highestRisk])}>
                          {p.riskScore} · {p.highestRisk}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        {p.vulnCount} vulns {p.cves.length > 0 ? `(${p.cves.slice(0, 2).join(', ')})` : ''}
                      </td>
                      <td className="py-2.5 px-3 text-center font-mono">{p.firewallHits}</td>
                      <td className="py-2.5 px-3 text-center font-bold text-red-600 dark:text-red-400">
                        {p.exploitedVectorCount}
                      </td>
                    </tr>
                  ))}
                  {matrix.openPorts.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-slate-500">
                        No open ports recorded yet. Run a Security Monitoring or Nmap scan to populate exposed ports.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {surfaceTab === 'web' && (
            <div className="bg-white dark:bg-slate-900/75 border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 uppercase">
                    <th className="text-left py-2.5 px-3">Endpoint / Surface</th>
                    <th className="text-left py-2.5 px-3">TLS / Posture</th>
                    <th className="text-left py-2.5 px-3">Server / Banner</th>
                    <th className="text-left py-2.5 px-3">Risk Score</th>
                    <th className="text-center py-2.5 px-3">Exploited</th>
                    <th className="text-right py-2.5 px-3">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {matrix.webEndpoints.map((w) => (
                    <tr key={w.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-3">
                        <div className="font-mono font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                          {w.scheme === 'https' ? (
                            <Lock size={12} className="text-emerald-500" />
                          ) : w.scheme === 'mail' ? (
                            <Mail size={12} className="text-indigo-500" />
                          ) : (
                            <Unlock size={12} className="text-amber-500" />
                          )}
                          {w.url}
                        </div>
                        <div className="text-[10px] text-slate-500">{w.source}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        {w.scheme === 'mail' ? (
                          <span className="font-semibold text-indigo-600 dark:text-indigo-300">
                            {w.emailPostureGrade ? `Grade ${w.emailPostureGrade} (${w.emailPostureScore}/100)` : 'Pending'}
                          </span>
                        ) : w.tlsProtocol ? (
                          <span className={w.tlsAuthorized === false ? 'text-red-500 font-semibold' : 'text-emerald-600 dark:text-emerald-400'}>
                            {w.tlsProtocol} {w.tlsDaysRemaining !== null ? `· ${w.tlsDaysRemaining}d` : ''}
                          </span>
                        ) : (
                          <span className="text-slate-400">{w.scheme === 'http' ? 'Cleartext HTTP' : '—'}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300">
                        {w.serverHeader || (w.statusCode ? `HTTP ${w.statusCode}` : '—')}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={clsx('px-2 py-0.5 text-[10px] font-bold rounded border', SEV_BADGE[w.riskLevel])}>
                          {w.riskScore} · {w.riskLevel}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-center font-bold text-red-600 dark:text-red-400">
                        {w.exploitedVectorCount}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {onPivotTool && (
                          <button
                            type="button"
                            onClick={() => onPivotTool('dossier', w.ip || w.host)}
                            className="px-2 py-1 rounded-lg text-[11px] font-semibold bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 inline-flex items-center gap-1"
                          >
                            <Radar size={12} />
                            360° Dossier
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {matrix.webEndpoints.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-500">
                        No discovered web or mail endpoints yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: AUTOMATED CORRELATION RULES */}
      {mainTab === 'rules' && matrix && (
        <AttackSurfaceExploitPanel
          mode="rules"
          exploitedVectors={matrix.exploitedVectors}
          rules={matrix.rules}
          assets={matrix.assets}
          onMatrixUpdated={setMatrix}
          onRefresh={() => loadMatrix(true)}
          onPivotTool={onPivotTool}
        />
      )}
    </div>
  );
}
