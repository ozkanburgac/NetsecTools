import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  FileText,
  Download,
  FileJson,
  Plus,
  Trash2,
  RefreshCw,
  ShieldAlert,
  CheckCircle2,
  Calculator,
  Building2,
} from 'lucide-react';
import jsPDF from 'jspdf';
import { useToast } from './Toast';

type FindingStatus = 'Open' | 'In Remediation' | 'Retest Ready' | 'Verified Fixed';
type FindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

interface PentestFinding {
  id: string;
  findingCode: string;
  tenantId: string;
  title: string;
  asset: string;
  sourceModule: string;
  cveId: string;
  cvssVector: string;
  cvssScore: number;
  severity: FindingSeverity;
  status: FindingStatus;
  description: string;
  remediation: string;
  evidenceNotes: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
}

interface TenantOption {
  id: string;
  name: string;
}

function computeLocalCvss31(metrics: {
  AV: string;
  AC: string;
  PR: string;
  UI: string;
  S: string;
  C: string;
  I: string;
  A: string;
}): { vector: string; score: number; severity: FindingSeverity } {
  const vector = `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;
  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
  const scopeChanged = metrics.S === 'C';
  const prMap: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };

  const av = avMap[metrics.AV] ?? 0.85;
  const ac = acMap[metrics.AC] ?? 0.77;
  const pr = prMap[metrics.PR] ?? 0.85;
  const ui = uiMap[metrics.UI] ?? 0.85;
  const c = ciaMap[metrics.C] ?? 0.56;
  const i = ciaMap[metrics.I] ?? 0.56;
  const a = ciaMap[metrics.A] ?? 0;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  let raw = 0;
  if (impact > 0) {
    raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  }
  const score = Number((Math.ceil(raw * 10) / 10).toFixed(1));
  const severity: FindingSeverity =
    score >= 9.0 ? 'Critical' : score >= 7.0 ? 'High' : score >= 4.0 ? 'Medium' : score > 0 ? 'Low' : 'Info';

  return { vector, score, severity };
}

export default function SecurityReportGenerator() {
  const { showToast } = useToast();
  const [reportTitle, setReportTitle] = useState('Corporate Penetration Testing & Posture Report');
  const [targetOrg, setTargetOrg] = useState('Enterprise Security Operations');
  const [selectedTenant, setSelectedTenant] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [tenants, setTenants] = useState<TenantOption[]>([]);
  const [findings, setFindings] = useState<PentestFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAddForm, setShowAddForm] = useState(false);

  // Interactive CVSS v3.1 builder
  const [cvssMetrics, setCvssMetrics] = useState({
    AV: 'N',
    AC: 'L',
    PR: 'N',
    UI: 'N',
    S: 'U',
    C: 'H',
    I: 'H',
    A: 'N',
  });
  const liveCvss = useMemo(() => computeLocalCvss31(cvssMetrics), [cvssMetrics]);

  const [draft, setDraft] = useState({
    tenantId: 'tenant-hq',
    title: '',
    asset: '',
    sourceModule: 'Penetration Test',
    cveId: '',
    owner: 'Security Engineering',
    description: '',
    remediation: '',
    evidenceNotes: '',
  });

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [fRes, tRes] = await Promise.all([
        fetch(`/api/pentest/findings?tenantId=${encodeURIComponent(selectedTenant)}`),
        fetch('/api/tenants'),
      ]);
      if (fRes.ok) {
        const data = await fRes.json();
        setFindings(Array.isArray(data.findings) ? data.findings : []);
      }
      if (tRes.ok) {
        const tData = await tRes.json();
        setTenants(Array.isArray(tData.tenants) ? tData.tenants : []);
      }
    } catch {
      showToast('Failed to load penetration testing findings.', 'error');
    } finally {
      setLoading(false);
    }
  }, [selectedTenant, showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const filteredFindings = useMemo(() => {
    if (statusFilter === 'all') return findings;
    return findings.filter((f) => f.status === statusFilter);
  }, [findings, statusFilter]);

  const stats = useMemo(() => {
    const open = findings.filter((f) => f.status !== 'Verified Fixed');
    const critical = open.filter((f) => f.severity === 'Critical').length;
    const high = open.filter((f) => f.severity === 'High').length;
    const medium = open.filter((f) => f.severity === 'Medium').length;
    const fixed = findings.filter((f) => f.status === 'Verified Fixed').length;
    const score = Math.max(0, 100 - critical * 22 - high * 12 - medium * 5);
    return { total: findings.length, openCount: open.length, critical, high, medium, fixed, score };
  }, [findings]);

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft.title.trim() || !draft.asset.trim()) return;
    try {
      const res = await fetch('/api/pentest/findings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...draft,
          cvssVector: liveCvss.vector,
          cvssScore: liveCvss.score,
          severity: liveCvss.severity,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Unable to log finding.');
      setShowAddForm(false);
      setDraft({
        tenantId: selectedTenant === 'all' ? 'tenant-hq' : selectedTenant,
        title: '',
        asset: '',
        sourceModule: 'Penetration Test',
        cveId: '',
        owner: 'Security Engineering',
        description: '',
        remediation: '',
        evidenceNotes: '',
      });
      await loadData();
      showToast('Penetration test finding saved with CVSS v3.1 score.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Error creating pentest finding.', 'error');
    }
  };

  const handleStatusChange = async (id: string, status: FindingStatus) => {
    const res = await fetch(`/api/pentest/findings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      await loadData();
      showToast(`Finding updated to ${status}.`, 'success');
    }
  };

  const handleDeleteFinding = async (id: string) => {
    const res = await fetch(`/api/pentest/findings/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      await loadData();
      showToast('Finding removed from tracker.', 'success');
    }
  };

  const exportPdf = () => {
    const doc = new jsPDF();
    doc.setFontSize(18);
    doc.setTextColor(15, 23, 42);
    doc.text(reportTitle.slice(0, 65), 14, 20);

    doc.setFontSize(10);
    doc.setTextColor(100, 116, 139);
    doc.text(`Organization: ${targetOrg}`, 14, 28);
    doc.text(`Tenant Scope: ${selectedTenant === 'all' ? 'All Corporate Tenants' : selectedTenant}`, 14, 34);
    doc.text(`Generated: ${new Date().toISOString()}`, 14, 40);

    doc.setDrawColor(226, 232, 240);
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(14, 46, 182, 22, 2, 2, 'FD');

    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(`Posture Health Score: ${stats.score}/100`, 20, 55);
    doc.setFontSize(9.5);
    doc.text(
      `Open Findings: ${stats.openCount}  |  Critical: ${stats.critical}  |  High: ${stats.high}  |  Medium: ${stats.medium}  |  Verified Fixed: ${stats.fixed}`,
      20,
      62
    );

    let y = 78;
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('Penetration Testing Findings & CVSS v3.1 Register', 14, y);
    y += 8;

    filteredFindings.forEach((f, idx) => {
      if (y > 265) {
        doc.addPage();
        y = 20;
      }
      doc.setFontSize(10);
      doc.setTextColor(f.severity === 'Critical' ? 220 : f.severity === 'High' ? 234 : 30, 38, 38);
      doc.text(
        `${idx + 1}. [${f.findingCode}] ${f.title} (${f.severity} · CVSS ${f.cvssScore.toFixed(1)})`,
        14,
        y
      );
      y += 5;
      doc.setFontSize(8.5);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `Asset: ${f.asset}  |  Status: ${f.status}  |  Owner: ${f.owner}  |  Vector: ${f.cvssVector}`,
        16,
        y
      );
      y += 5;
      if (f.remediation) {
        const lines = doc.splitTextToSize(`Remediation: ${f.remediation}`, 176);
        doc.text(lines, 16, y);
        y += lines.length * 4.5 + 3;
      } else {
        y += 3;
      }
    });

    doc.save(`netsec-pentest-report-${Date.now()}.pdf`);
    showToast('Exported penetration testing PDF report.', 'success');
  };

  const exportJson = () => {
    const payload = {
      reportTitle,
      organization: targetOrg,
      tenantScope: selectedTenant,
      generatedAt: new Date().toISOString(),
      summary: stats,
      findings: filteredFindings,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netsec-pentest-findings-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported structured JSON findings packet.', 'success');
  };

  const severityColor = (sev: FindingSeverity) =>
    sev === 'Critical'
      ? 'text-red-600 dark:text-red-400'
      : sev === 'High'
      ? 'text-orange-600 dark:text-orange-400'
      : sev === 'Medium'
      ? 'text-amber-600 dark:text-amber-400'
      : 'text-emerald-600 dark:text-emerald-400';

  return (
    <div data-testid="security-report-generator" className="space-y-6">
      {/* Header Bar */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              CVSS v3.1 Finding Lifecycle · Multi-Tenant Remediation Register · Executive Export
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
              <FileText size={20} className="text-blue-600 dark:text-blue-400" />
              <span>Security Report Generator &amp; Pentest Finding Tracker</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={loadData}
              disabled={loading}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Refresh findings"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              onClick={() => setShowAddForm((v) => !v)}
              className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200 inline-flex items-center gap-1.5"
            >
              <Plus size={14} />
              <span>{showAddForm ? 'Close Form' : 'Log Pentest Finding'}</span>
            </button>
            <button
              type="button"
              onClick={exportJson}
              className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
            >
              <FileJson size={14} />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={exportPdf}
              className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Download size={14} />
              <span>Export Executive PDF</span>
            </button>
          </div>
        </div>

        {/* Report Metadata & Tenant Scope */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <input
            type="text"
            value={reportTitle}
            onChange={(e) => setReportTitle(e.target.value)}
            placeholder="Report Title"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
          />
          <input
            type="text"
            value={targetOrg}
            onChange={(e) => setTargetOrg(e.target.value)}
            placeholder="Organization Name"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
          />
          <div className="flex items-center gap-2">
            <Building2 size={14} className="text-slate-400 shrink-0" />
            <select
              value={selectedTenant}
              onChange={(e) => setSelectedTenant(e.target.value)}
              className="flex-1 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
            >
              <option value="all">All Corporate Tenants</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* KPI Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Posture Health</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {stats.score}/100
            </div>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Open Critical</div>
            <div className="text-xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-0.5">
              {stats.critical}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Open High</div>
            <div className="text-xl font-bold font-mono tabular-nums text-orange-600 dark:text-orange-400 mt-0.5">
              {stats.high}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Open Total</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {stats.openCount}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">Verified Fixed</div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">
              {stats.fixed}
            </div>
          </div>
        </div>
      </div>

      {/* Log New Finding + Interactive CVSS v3.1 Calculator */}
      {showAddForm && (
        <form
          onSubmit={handleCreateFinding}
          className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-slate-100">
              <Calculator size={16} className="text-blue-600 dark:text-blue-400" />
              <span>Log Penetration Testing Finding &amp; Interactive CVSS v3.1 Calculator</span>
            </div>
            <div className="font-mono tabular-nums text-sm">
              <span className="text-slate-500 mr-2">{liveCvss.vector}</span>
              <strong className={severityColor(liveCvss.severity)}>
                {liveCvss.score.toFixed(1)} · {liveCvss.severity}
              </strong>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              required
              type="text"
              value={draft.title}
              onChange={(e) => setDraft({ ...draft, title: e.target.value })}
              placeholder="Finding Title (e.g. Broken Object Level Authorization)"
              className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <input
              required
              type="text"
              value={draft.asset}
              onChange={(e) => setDraft({ ...draft, asset: e.target.value })}
              placeholder="Target Asset / Endpoint (e.g. api.corp.local)"
              className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
            {(
              [
                { k: 'AV', label: 'Vector', opts: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
                { k: 'AC', label: 'Complexity', opts: [['L', 'Low'], ['H', 'High']] },
                { k: 'PR', label: 'Privileges', opts: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
                { k: 'UI', label: 'User Int.', opts: [['N', 'None'], ['R', 'Required']] },
                { k: 'S', label: 'Scope', opts: [['U', 'Unchanged'], ['C', 'Changed']] },
                { k: 'C', label: 'Confid.', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
                { k: 'I', label: 'Integrity', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
                { k: 'A', label: 'Availab.', opts: [['H', 'High'], ['L', 'Low'], ['N', 'None']] },
              ] as const
            ).map((m) => (
              <label key={m.k} className="space-y-1">
                <span className="text-[10px] font-semibold uppercase text-slate-500">{m.label} ({m.k})</span>
                <select
                  value={(cvssMetrics as any)[m.k]}
                  onChange={(e) => setCvssMetrics({ ...cvssMetrics, [m.k]: e.target.value })}
                  className="w-full px-2 py-1.5 rounded-md bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
                >
                  {m.opts.map(([val, lbl]) => (
                    <option key={val} value={val}>
                      {lbl}
                    </option>
                  ))}
                </select>
              </label>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <select
              value={draft.tenantId}
              onChange={(e) => setDraft({ ...draft, tenantId: e.target.value })}
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            >
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={draft.cveId}
              onChange={(e) => setDraft({ ...draft, cveId: e.target.value })}
              placeholder="CVE / CWE Reference (optional)"
              className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <input
              type="text"
              value={draft.owner}
              onChange={(e) => setDraft({ ...draft, owner: e.target.value })}
              placeholder="Remediation Owner"
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <textarea
              rows={2}
              value={draft.description}
              onChange={(e) => setDraft({ ...draft, description: e.target.value })}
              placeholder="Technical description & impact..."
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <textarea
              rows={2}
              value={draft.remediation}
              onChange={(e) => setDraft({ ...draft, remediation: e.target.value })}
              placeholder="Actionable remediation guidance..."
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
            >
              Save Finding to Register
            </button>
          </div>
        </form>
      )}

      {/* Findings Table */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Active Penetration Testing Findings ({filteredFindings.length})
          </div>
          <div className="flex items-center gap-2 text-xs">
            {(['all', 'Open', 'In Remediation', 'Retest Ready', 'Verified Fixed'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                  statusFilter === st
                    ? 'bg-blue-600/10 text-blue-700 dark:text-blue-400 font-semibold'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {st === 'all' ? 'All' : st}
              </button>
            ))}
          </div>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {filteredFindings.map((f) => (
            <div key={f.id} className="px-6 py-4 flex flex-col lg:flex-row lg:items-start justify-between gap-4">
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono font-semibold text-blue-600 dark:text-blue-400">{f.findingCode}</span>
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <span className={`font-mono font-bold uppercase ${severityColor(f.severity)}`}>
                    {f.severity} ({f.cvssScore.toFixed(1)})
                  </span>
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <span className="font-mono text-slate-500">{f.asset}</span>
                  {f.cveId && (
                    <>
                      <span className="text-slate-300 dark:text-slate-700">·</span>
                      <span className="font-mono text-slate-600 dark:text-slate-300">{f.cveId}</span>
                    </>
                  )}
                </div>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</div>
                {f.description && <p className="text-xs text-slate-600 dark:text-slate-400">{f.description}</p>}
                {f.remediation && (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    <strong className="text-slate-700 dark:text-slate-300">Remediation:</strong> {f.remediation}
                  </p>
                )}
                <div className="text-[11px] font-mono text-slate-400">
                  {f.cvssVector} · Owner: {f.owner} · Source: {f.sourceModule}
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <select
                  value={f.status}
                  onChange={(e) => handleStatusChange(f.id, e.target.value as FindingStatus)}
                  className="px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200"
                >
                  <option value="Open">Open</option>
                  <option value="In Remediation">In Remediation</option>
                  <option value="Retest Ready">Retest Ready</option>
                  <option value="Verified Fixed">Verified Fixed</option>
                </select>
                <button
                  type="button"
                  onClick={() => handleDeleteFinding(f.id)}
                  title="Delete finding"
                  className="p-1.5 rounded-md text-slate-400 hover:text-red-500 transition-colors"
                >
                  <Trash2 size={14} />
                </button>
              </div>
            </div>
          ))}
          {filteredFindings.length === 0 && (
            <div className="p-10 text-center text-xs text-slate-500 space-y-1">
              <CheckCircle2 size={20} className="mx-auto text-emerald-500" />
              <div>No penetration testing findings match the active filter.</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
