import React, { useEffect, useState, useCallback } from 'react';
import { Building2, Download, Plus, RefreshCw } from 'lucide-react';
import jsPDF from 'jspdf';
import { useToast } from './Toast';

export default function MultiTenantPortalView() {
  const { showToast } = useToast();
  const [tenants, setTenants] = useState<any[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState('tenant-hq');
  const [snapshot, setSnapshot] = useState<any>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [newTenant, setNewTenant] = useState({ name: '', industry: 'Enterprise', slaTier: 'Platinum 15m / 4h', primaryContact: '' });

  const loadPortal = useCallback(async (tid: string) => {
    const res = await fetch(`/api/tenants/${encodeURIComponent(tid)}/portal`);
    if (res.ok) {
      const data = await res.json();
      setSnapshot(data);
      if (Array.isArray(data.tenants)) setTenants(data.tenants);
    }
  }, []);

  useEffect(() => {
    loadPortal(selectedTenantId);
  }, [selectedTenantId, loadPortal]);

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTenant.name.trim()) return;
    const res = await fetch('/api/tenants', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newTenant),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Could not create tenant.', 'error');
      return;
    }
    setTenants(data.tenants || []);
    setSelectedTenantId(data.id);
    setShowAdd(false);
    setNewTenant({ name: '', industry: 'Enterprise', slaTier: 'Platinum 15m / 4h', primaryContact: '' });
    showToast('Corporate client tenant provisioned.', 'success');
  };

  const handleExportClientSlaPdf = () => {
    if (!snapshot?.tenant) return;
    const doc = new jsPDF();
    const { tenant, metrics, findings } = snapshot;
    doc.setFontSize(18);
    doc.text(`CLIENT EXECUTIVE SLA & SECURITY REPORT`, 14, 20);
    doc.setFontSize(11);
    doc.text(`Tenant: ${tenant.name} (${tenant.industry})`, 14, 29);
    doc.text(`SLA Tier: ${tenant.slaTier}  |  Contact: ${tenant.primaryContact}`, 14, 35);
    doc.text(`Generated: ${new Date().toISOString()}`, 14, 41);

    doc.setFontSize(10);
    doc.text(
      `Compliance: ${metrics.complianceScorePct}% (${metrics.readinessGrade})  |  SLA Attainment: ${metrics.slaAttainmentPct}%  |  BAS Coverage: ${metrics.basDetectionCoveragePct}%`,
      14,
      52
    );
    doc.text(
      `Open SOC Cases: ${metrics.openCasesCount}  |  Open Pentest Findings: ${metrics.openPentestFindings} (${metrics.criticalPentestFindings} Critical)  |  CMDB Assets: ${metrics.cmdbAssetsCount}`,
      14,
      59
    );

    let y = 72;
    doc.setFontSize(12);
    doc.text('Tracked Penetration Testing Findings', 14, y);
    y += 7;
    doc.setFontSize(9);
    (findings || []).slice(0, 12).forEach((f: any, i: number) => {
      doc.text(`${i + 1}. [${f.findingCode}] ${f.title} — ${f.severity} (${f.cvssScore}) · ${f.status}`, 14, y);
      y += 6;
    });

    doc.save(`client-sla-${tenant.id}-${Date.now()}.pdf`);
    showToast(`Exported Executive SLA PDF for ${tenant.name}.`, 'success');
  };

  const m = snapshot?.metrics;

  return (
    <div data-testid="multi-tenant-portal-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Isolated Business Unit &amp; Client Governance · Live SLA Attainment &amp; Board PDF Packets
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
              <Building2 size={20} className="text-blue-600 dark:text-blue-400" />
              <span>Multi-Tenant Executive Client Portal</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={selectedTenantId}
              onChange={(e) => setSelectedTenantId(e.target.value)}
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 font-semibold"
            >
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setShowAdd((v) => !v)}
              className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 font-semibold inline-flex items-center gap-1"
            >
              <Plus size={13} /> Add Tenant
            </button>
            <button
              type="button"
              onClick={() => loadPortal(selectedTenantId)}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
            >
              <RefreshCw size={14} />
            </button>
            <button
              type="button"
              onClick={handleExportClientSlaPdf}
              className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1.5"
            >
              <Download size={13} /> Export Client SLA PDF
            </button>
          </div>
        </div>

        {showAdd && (
          <form onSubmit={handleCreateTenant} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs">
            <input
              required
              type="text"
              value={newTenant.name}
              onChange={(e) => setNewTenant({ ...newTenant, name: e.target.value })}
              placeholder="Client / Business Unit Name"
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <input
              type="text"
              value={newTenant.industry}
              onChange={(e) => setNewTenant({ ...newTenant, industry: e.target.value })}
              placeholder="Industry"
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <input
              type="text"
              value={newTenant.primaryContact}
              onChange={(e) => setNewTenant({ ...newTenant, primaryContact: e.target.value })}
              placeholder="Executive Contact Email"
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <button type="submit" className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold">
              Provision Tenant
            </button>
          </form>
        )}

        {m && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 pt-3 border-t border-slate-200 dark:border-slate-800">
            {[
              { label: 'SLA Attainment', val: `${m.slaAttainmentPct}%`, cls: 'text-emerald-600 dark:text-emerald-400' },
              { label: 'Compliance Score', val: `${m.complianceScorePct}%`, cls: 'text-blue-600 dark:text-blue-400' },
              { label: 'BAS Coverage', val: `${m.basDetectionCoveragePct}%`, cls: 'text-emerald-600 dark:text-emerald-400' },
              { label: 'Open SOC Cases', val: m.openCasesCount, cls: 'text-slate-900 dark:text-slate-100' },
              { label: 'Open Pentest', val: m.openPentestFindings, cls: m.criticalPentestFindings > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-slate-100' },
              { label: 'CMDB Assets', val: m.cmdbAssetsCount, cls: 'text-slate-900 dark:text-slate-100' },
            ].map((k) => (
              <div key={k.label} className="p-3 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200/80 dark:border-slate-800">
                <div className="text-[11px] text-slate-500">{k.label}</div>
                <div className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${k.cls}`}>{k.val}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Tenant Findings & Assets Split */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Tenant Penetration Testing Findings ({snapshot?.findings?.length || 0})
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {(snapshot?.findings || []).map((f: any) => (
              <div key={f.id} className="px-5 py-3 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">{f.title}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {f.findingCode} · {f.asset} · CVSS {f.cvssScore}
                  </div>
                </div>
                <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 shrink-0">{f.status}</span>
              </div>
            ))}
            {(!snapshot?.findings || snapshot.findings.length === 0) && (
              <div className="p-6 text-center text-slate-500">No pentest findings registered for this tenant.</div>
            )}
          </div>
        </div>

        <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Tenant CMDB Attack Surface ({snapshot?.assets?.length || 0})
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {(snapshot?.assets || []).map((a: any) => (
              <div key={a.id} className="px-5 py-3 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">{a.hostname}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {a.criticality} · {a.owner}
                  </div>
                </div>
                <span className="font-mono text-[11px] text-slate-500 shrink-0">{a.sourceSystem}</span>
              </div>
            ))}
            {(!snapshot?.assets || snapshot.assets.length === 0) && (
              <div className="p-6 text-center text-slate-500">No assets mapped to this tenant yet.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
