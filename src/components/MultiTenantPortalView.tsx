import React, { useEffect, useState, useCallback } from 'react';
import {
  Building2,
  Plus,
  RefreshCw,
  FileDown,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  KeyRound,
  Activity,
} from 'lucide-react';
import { useToast } from './Toast';
import { exportExecutiveBriefingPdf } from '../utils/complianceBriefingPdf';

interface EnterpriseTenant {
  id: string;
  slug: string;
  name: string;
  industry: string;
  environment: 'Production' | 'Staging' | 'Disaster Recovery' | 'Air-Gapped';
  keycloakGroup: string;
  contactEmail: string;
  mttdTargetMinutes: number;
  mttrTargetMinutes: number;
  complianceTargetPct: number;
  enabled: boolean;
}

interface MultiTenantExecutiveRow {
  tenant: EnterpriseTenant;
  complianceScorePct: number;
  cmdbAssetsCount: number;
  avgAssetRisk: number;
  openCasesCount: number;
  breachedSlaCount: number;
  slaAttainmentPct: number;
  basDetectionPct: number;
  canaryHitsCount: number;
  postureStatus: 'Nominal' | 'Attention' | 'Critical';
}

interface KeycloakSsoConfig {
  enabled: boolean;
  issuerUrl: string;
  realm: string;
  clientId: string;
  enforceMtlsHeader: boolean;
  offlineMirrorUrl: string;
  syslogTlsEnabled: boolean;
  syslogTlsPort: number;
  prometheusEnabled: boolean;
}

interface MultiTenantPortalViewProps {
  activeTenantId: string;
  onSelectTenant: (tenantId: string) => void;
}

export default function MultiTenantPortalView({
  activeTenantId,
  onSelectTenant,
}: MultiTenantPortalViewProps) {
  const { showToast } = useToast();
  const [overview, setOverview] = useState<{
    portfolioComplianceAvgPct: number;
    portfolioSlaAttainmentPct: number;
    portfolioDetectionPct: number;
    rows: MultiTenantExecutiveRow[];
  } | null>(null);
  const [sso, setSso] = useState<KeycloakSsoConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [showAddTenant, setShowAddTenant] = useState(false);
  const [exportingTenantId, setExportingTenantId] = useState<string | null>(null);
  const [newTenant, setNewTenant] = useState({
    name: '',
    industry: 'Enterprise Operations',
    environment: 'Production' as EnterpriseTenant['environment'],
    contactEmail: 'ciso@client.local',
    mttdTargetMinutes: 15,
    mttrTargetMinutes: 240,
    complianceTargetPct: 85,
  });

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [ovRes, ssoRes] = await Promise.all([
        fetch('/api/enterprise/portal/overview'),
        fetch('/api/enterprise/sso'),
      ]);
      if (ovRes.ok) setOverview(await ovRes.json());
      if (ssoRes.ok) {
        const ssoData = await ssoRes.json();
        setSso(ssoData.sso || null);
      }
    } catch (err: any) {
      showToast(err?.message || 'Unable to load multi-tenant portal.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/enterprise/tenants', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newTenant),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Could not create tenant.');
      setShowAddTenant(false);
      setNewTenant({
        name: '',
        industry: 'Enterprise Operations',
        environment: 'Production',
        contactEmail: 'ciso@client.local',
        mttdTargetMinutes: 15,
        mttrTargetMinutes: 240,
        complianceTargetPct: 85,
      });
      await loadData();
      showToast(`Onboarded tenant "${data.tenant?.name}".`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to create tenant.', 'error');
    }
  };

  const handleExportTenantPdf = async (row: MultiTenantExecutiveRow) => {
    setExportingTenantId(row.tenant.id);
    try {
      const res = await fetch('/api/briefings/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `${row.tenant.name} — Client SLA & Compliance Executive Briefing`,
          audience: `${row.tenant.name} Leadership (${row.tenant.contactEmail})`,
          organizationName: `${row.tenant.name} · ${row.tenant.environment}`,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.briefing) throw new Error(data?.error || 'PDF briefing generation failed.');
      exportExecutiveBriefingPdf(data.briefing);
      showToast(`Exported signed executive PDF for ${row.tenant.name}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Could not export tenant PDF.', 'error');
    } finally {
      setExportingTenantId(null);
    }
  };

  return (
    <div data-testid="multi-tenant-portal-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Building2 size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Enterprise MSSP &amp; Business Unit Governance</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{sso?.realm || 'netsec-soc'} Keycloak Realm</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Multi-Tenant Executive Portal &amp; Client SLA Reports
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Compare compliance scores, purple-team detection rates, CMDB risk, and MTTD/MTTR SLA attainment across business units or MSSP tenants with white-labeled PDF executive briefings.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadData}
            disabled={loading}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          </button>
          <button
            type="button"
            onClick={() => setShowAddTenant((v) => !v)}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Plus size={14} />
            <span>{showAddTenant ? 'Cancel' : 'Onboard Tenant'}</span>
          </button>
        </div>
      </div>

      {/* Portfolio KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Portfolio Compliance Mean</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {overview ? `${overview.portfolioComplianceAvgPct}%` : '—'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Across {overview?.rows.length ?? 0} isolated enterprise tenants
          </div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Portfolio SLA Attainment</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {overview ? `${overview.portfolioSlaAttainmentPct}%` : '—'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Live MTTD / MTTR contractual compliance</div>
        </div>
        <div className="p-5 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Hybrid Detection Coverage</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {overview ? `${overview.portfolioDetectionPct}%` : '—'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Verified via BAS &amp; Test-to-SIEM bridge</div>
        </div>
      </div>

      {showAddTenant && (
        <form
          onSubmit={handleCreateTenant}
          className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs"
        >
          <input
            required
            type="text"
            value={newTenant.name}
            onChange={(e) => setNewTenant({ ...newTenant, name: e.target.value })}
            placeholder="Tenant / Business Unit Name"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <input
            type="text"
            value={newTenant.industry}
            onChange={(e) => setNewTenant({ ...newTenant, industry: e.target.value })}
            placeholder="Industry / Division"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <select
            value={newTenant.environment}
            onChange={(e) => setNewTenant({ ...newTenant, environment: e.target.value as any })}
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          >
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Disaster Recovery">Disaster Recovery</option>
            <option value="Air-Gapped">Air-Gapped</option>
          </select>
          <input
            type="email"
            value={newTenant.contactEmail}
            onChange={(e) => setNewTenant({ ...newTenant, contactEmail: e.target.value })}
            placeholder="Executive Contact Email"
            className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
          />
          <div className="flex items-center gap-2">
            <input
              type="number"
              min={5}
              max={240}
              value={newTenant.mttdTargetMinutes}
              onChange={(e) => setNewTenant({ ...newTenant, mttdTargetMinutes: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-mono"
              title="MTTD SLA target (minutes)"
            />
            <input
              type="number"
              min={30}
              max={4320}
              value={newTenant.mttrTargetMinutes}
              onChange={(e) => setNewTenant({ ...newTenant, mttrTargetMinutes: Number(e.target.value) })}
              className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-mono"
              title="MTTR SLA target (minutes)"
            />
          </div>
          <div className="flex justify-end">
            <button type="submit" className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold">
              Save Tenant
            </button>
          </div>
        </form>
      )}

      {/* Tenant Matrix */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Tenant Security Posture &amp; SLA Matrix
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0d1118] text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Tenant · Keycloak Group</th>
                <th className="py-2.5 px-4 font-semibold">Posture</th>
                <th className="py-2.5 px-4 font-semibold text-right">Compliance</th>
                <th className="py-2.5 px-4 font-semibold text-right">SLA Attainment</th>
                <th className="py-2.5 px-4 font-semibold text-right">Assets / Risk</th>
                <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {(overview?.rows || []).map((row) => {
                const isSelected = activeTenantId === row.tenant.id;
                return (
                  <tr
                    key={row.tenant.id}
                    className={
                      isSelected
                        ? 'bg-blue-600/6 dark:bg-blue-600/12'
                        : 'hover:bg-slate-50/80 dark:hover:bg-slate-800/30'
                    }
                  >
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{row.tenant.name}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {row.tenant.environment} · {row.tenant.keycloakGroup} · SLA {row.tenant.mttdTargetMinutes}m/{row.tenant.mttrTargetMinutes}m
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-semibold">
                      {row.postureStatus === 'Nominal' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 size={13} /> Nominal
                        </span>
                      ) : row.postureStatus === 'Attention' ? (
                        <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                          <AlertTriangle size={13} /> Attention
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400">
                          <AlertTriangle size={13} /> Critical
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                      {row.complianceScorePct}%
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                      {row.slaAttainmentPct}%
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {row.cmdbAssetsCount} assets · {row.avgAssetRisk}/100
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onSelectTenant(row.tenant.id)}
                          className={`px-2.5 py-1 rounded-md text-xs font-semibold border transition-colors ${
                            isSelected
                              ? 'border-blue-600 bg-blue-600 text-white'
                              : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {isSelected ? 'Active Context' : 'Switch Context'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExportTenantPdf(row)}
                          disabled={exportingTenantId !== null}
                          className="px-2.5 py-1 rounded-md border border-blue-500/35 bg-blue-600/10 hover:bg-blue-600/15 text-blue-700 dark:text-blue-300 font-semibold inline-flex items-center gap-1"
                        >
                          <FileDown size={12} />
                          <span>{exportingTenantId === row.tenant.id ? 'Exporting...' : 'SLA PDF'}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* On-Premise Docker Infrastructure Services Summary */}
      {sso && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800 text-xs">
          <div className="p-4 space-y-1">
            <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <KeyRound size={13} className="text-blue-600 dark:text-blue-400" /> Keycloak SSO &amp; RBAC
            </div>
            <div className="font-mono text-[11px] text-slate-500 truncate">{sso.issuerUrl}</div>
            <div className="text-[11px] text-slate-500">Client: {sso.clientId}</div>
          </div>
          <div className="p-4 space-y-1">
            <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <ShieldCheck size={13} className="text-emerald-600 dark:text-emerald-400" /> TLS Reverse Proxy &amp; Syslog 6514
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              Syslog TLS:{sso.syslogTlsPort} ({sso.syslogTlsEnabled ? 'UP' : 'Cert Ready'})
            </div>
            <div className="text-[11px] text-slate-500">mTLS Header Gate: {sso.enforceMtlsHeader ? 'Enforced' : 'Optional'}</div>
          </div>
          <div className="p-4 space-y-1">
            <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Activity size={13} className="text-blue-600 dark:text-blue-400" /> Prometheus &amp; Grafana
            </div>
            <div className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">GET /metrics · Active</div>
            <div className="text-[11px] text-slate-500">Pre-provisioned SOC &amp; Hybrid dashboards</div>
          </div>
          <div className="p-4 space-y-1">
            <div className="font-semibold text-slate-900 dark:text-slate-100">Air-Gapped Offline Feed Mirror</div>
            <div className="font-mono text-[11px] text-slate-500 truncate">{sso.offlineMirrorUrl}</div>
            <div className="text-[11px] text-slate-500">Local NVD CVE &amp; STIX 2.1 volume sync</div>
          </div>
        </div>
      )}
    </div>
  );
}
