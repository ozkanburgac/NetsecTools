import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  GitCompareArrows,
  Download,
  RefreshCw,
  Loader2,
  X,
  TrendingDown,
  TrendingUp,
  Minus,
  Search,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';

interface CampaignDepartmentMetric {
  department: string;
  runs: number;
  recipients: number;
  ctr: number;
  captureRate: number;
  reportRate: number;
  defenseRate: number;
}

interface CampaignComparisonStat {
  campaignName: string;
  runs: number;
  recipients: number;
  blocked: number;
  quarantined: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  blockRate: number;
  quarantineRate: number;
  defenseRate: number;
  deliveryRate: number;
  openRate: number;
  clickThroughRate: number;
  credentialCaptureRate: number;
  reportRate: number;
  dmarcPassRate: number;
  spfAlignRate: number;
  dkimAlignRate: number;
  riskScore: number;
  categories: string[];
  departments: string[];
  isBaselineOnly: boolean;
  firstRunAt: number;
  lastRunAt: number;
  departmentBreakdown: CampaignDepartmentMetric[];
}

interface SmtpCampaignCompareProps {
  range: '24h' | '7d' | '30d' | 'all';
  includeBaseline: boolean;
  refreshTrigger: number;
}

const CAMPAIGN_COLORS = ['#3b82f6', '#f59e0b', '#10b981', '#ef4444'];
const MAX_SELECTED = 4;

function CompareTooltip({ active, payload, label }: any) {
  if (!active || !Array.isArray(payload) || payload.length === 0) return null;
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 ui-radius-sm shadow-lg px-3 py-2 text-xs space-y-1">
      <div className="font-semibold text-slate-900 dark:text-slate-100 pb-1 border-b border-slate-100 dark:border-slate-800">
        {label}
      </div>
      {payload.map((entry: any) => (
        <div
          key={entry.dataKey || entry.name}
          className="flex items-center justify-between gap-4 font-mono tabular-nums text-[11px]"
        >
          <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300 max-w-[200px] truncate">
            <span
              className="w-2 h-2 rounded-xs shrink-0"
              style={{ backgroundColor: entry.color || entry.fill }}
            />
            {entry.name}
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            {entry.value}%
          </span>
        </div>
      ))}
    </div>
  );
}

function DeltaBadge({
  current,
  baseline,
  higherIsBetter,
  unit = 'pp',
}: {
  current: number;
  baseline: number;
  higherIsBetter: boolean;
  unit?: string;
}) {
  const diff = Math.round((current - baseline) * 10) / 10;
  if (Math.abs(diff) < 0.05) {
    return (
      <span className="inline-flex items-center gap-0.5 text-[10px] font-mono tabular-nums text-slate-400">
        <Minus size={10} />
        <span>0{unit}</span>
      </span>
    );
  }
  const improved = higherIsBetter ? diff > 0 : diff < 0;
  const colorClass = improved
    ? 'text-emerald-600 dark:text-emerald-400'
    : 'text-red-600 dark:text-red-400';

  return (
    <span className={`inline-flex items-center gap-0.5 text-[10px] font-mono tabular-nums font-medium ${colorClass}`}>
      {diff > 0 ? <TrendingUp size={10} /> : <TrendingDown size={10} />}
      <span>
        {diff > 0 ? '+' : ''}
        {diff.toFixed(1)}
        {unit}
      </span>
    </span>
  );
}

export default function SmtpCampaignCompare({
  range,
  includeBaseline,
  refreshTrigger,
}: SmtpCampaignCompareProps) {
  const { showToast } = useToast();
  const [campaigns, setCampaigns] = useState<CampaignComparisonStat[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedNames, setSelectedNames] = useState<string[]>([]);
  const [baselineName, setBaselineName] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const fetchCampaigns = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      try {
        const res = await apiClient.get('/api/smtp/analytics/campaigns', {
          params: {
            range,
            includeBaseline: String(includeBaseline),
          },
        });
        const list: CampaignComparisonStat[] = Array.isArray(res.data?.campaigns)
          ? res.data.campaigns
          : [];
        setCampaigns(list);
        setError(null);

        setSelectedNames((prev) => {
          const validPrev = prev.filter((name) => list.some((c) => c.campaignName === name));
          if (validPrev.length >= 2) return validPrev.slice(0, MAX_SELECTED);
          return list.slice(0, Math.min(3, list.length)).map((c) => c.campaignName);
        });
      } catch (err: any) {
        setError(err?.response?.data?.error || 'Failed to load campaign comparison data.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range, includeBaseline]
  );

  useEffect(() => {
    fetchCampaigns(campaigns.length > 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fetchCampaigns, refreshTrigger]);

  // Keep baseline synchronized with selected campaigns
  useEffect(() => {
    if (selectedNames.length === 0) {
      setBaselineName('');
      return;
    }
    if (!selectedNames.includes(baselineName)) {
      setBaselineName(selectedNames[0]);
    }
  }, [selectedNames, baselineName]);

  const selectedCampaigns = useMemo(() => {
    const byName = new Map(campaigns.map((c) => [c.campaignName, c]));
    return selectedNames
      .map((name) => byName.get(name))
      .filter((c): c is CampaignComparisonStat => Boolean(c));
  }, [campaigns, selectedNames]);

  const baselineCampaign = useMemo(() => {
    return (
      selectedCampaigns.find((c) => c.campaignName === baselineName) ||
      selectedCampaigns[0] ||
      null
    );
  }, [selectedCampaigns, baselineName]);

  const filteredPickerCampaigns = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return campaigns;
    return campaigns.filter(
      (c) =>
        c.campaignName.toLowerCase().includes(q) ||
        c.categories.some((cat) => cat.toLowerCase().includes(q)) ||
        c.departments.some((d) => d.toLowerCase().includes(q))
    );
  }, [campaigns, searchQuery]);

  const toggleCampaign = (name: string) => {
    setSelectedNames((prev) => {
      if (prev.includes(name)) {
        return prev.filter((n) => n !== name);
      }
      if (prev.length >= MAX_SELECTED) {
        showToast(`You can compare up to ${MAX_SELECTED} campaigns side-by-side.`, 'info');
        return prev;
      }
      return [...prev, name];
    });
  };

  const applyPreset = (preset: 'risk' | 'recent') => {
    if (campaigns.length === 0) return;
    const sorted =
      preset === 'risk'
        ? [...campaigns].sort((a, b) => b.riskScore - a.riskScore || b.credentialCaptureRate - a.credentialCaptureRate)
        : [...campaigns].sort((a, b) => b.lastRunAt - a.lastRunAt);
    const next = sorted.slice(0, Math.min(3, sorted.length)).map((c) => c.campaignName);
    setSelectedNames(next);
    if (next[0]) setBaselineName(next[0]);
  };

  const groupedChartData = useMemo(() => {
    const metrics: Array<{ label: string; key: keyof CampaignComparisonStat }> = [
      { label: 'Defense Rate', key: 'defenseRate' },
      { label: 'Open Rate', key: 'openRate' },
      { label: 'Click-Through', key: 'clickThroughRate' },
      { label: 'Cred. Capture', key: 'credentialCaptureRate' },
      { label: 'Report Rate', key: 'reportRate' },
    ];
    return metrics.map((m) => {
      const point: Record<string, string | number> = { metric: m.label };
      selectedCampaigns.forEach((c) => {
        point[c.campaignName] = Number(c[m.key]) || 0;
      });
      return point;
    });
  }, [selectedCampaigns]);

  const sharedDepartments = useMemo(() => {
    const deptSet = new Set<string>();
    selectedCampaigns.forEach((c) => {
      c.departmentBreakdown.forEach((d) => deptSet.add(d.department));
    });
    return Array.from(deptSet).sort();
  }, [selectedCampaigns]);

  const handleExportCsv = () => {
    if (selectedCampaigns.length === 0) return;
    const headers = [
      'Metric',
      ...selectedCampaigns.map((c) => `"${c.campaignName.replace(/"/g, '""')}"`),
    ];
    const rows: Array<[string, (c: CampaignComparisonStat) => string | number]> = [
      ['Simulation Runs', (c) => c.runs],
      ['Total Recipients', (c) => c.recipients],
      ['Gateway Defense Rate (%)', (c) => c.defenseRate],
      ['Inbox Delivery Rate (%)', (c) => c.deliveryRate],
      ['Open Rate (%)', (c) => c.openRate],
      ['Click-Through Rate (%)', (c) => c.clickThroughRate],
      ['Credential Capture Rate (%)', (c) => c.credentialCaptureRate],
      ['Security Report Rate (%)', (c) => c.reportRate],
      ['DMARC Pass Rate (%)', (c) => c.dmarcPassRate],
      ['Composite Risk Score (0-100)', (c) => c.riskScore],
    ];
    const csvLines = [
      headers.join(','),
      ...rows.map(([label, getter]) =>
        [`"${label}"`, ...selectedCampaigns.map((c) => getter(c))].join(',')
      ),
    ];
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `smtp-campaign-comparison-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Exported comparison for ${selectedCampaigns.length} campaigns.`, 'success');
  };

  if (loading && campaigns.length === 0) {
    return (
      <div className="ui-surface-card p-12 flex items-center justify-center gap-2 text-xs text-slate-500">
        <Loader2 size={15} className="animate-spin" />
        <span>Loading campaign comparison metrics...</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="ui-surface-card p-6 text-xs text-red-600 dark:text-red-400">
        {error}
      </div>
    );
  }

  if (campaigns.length === 0) {
    return (
      <div className="ui-surface-card p-10 text-center space-y-2.5 text-xs text-slate-500">
        <GitCompareArrows size={24} className="mx-auto opacity-35" />
        <div className="font-semibold text-slate-800 dark:text-slate-200">
          No simulation campaigns available to compare
        </div>
        <p>Run attack simulations or log awareness drills under Charts &amp; Trends to compare campaigns side-by-side.</p>
      </div>
    );
  }

  const metricRows: Array<{
    label: string;
    key: keyof CampaignComparisonStat;
    unit: string;
    higherIsBetter: boolean;
    isRate?: boolean;
  }> = [
    { label: 'Simulation Runs', key: 'runs', unit: '', higherIsBetter: true },
    { label: 'Total Recipients', key: 'recipients', unit: '', higherIsBetter: true },
    { label: 'Gateway Defense Rate', key: 'defenseRate', unit: '%', higherIsBetter: true, isRate: true },
    { label: 'Inbox Delivery Rate', key: 'deliveryRate', unit: '%', higherIsBetter: false, isRate: true },
    { label: 'Open Rate', key: 'openRate', unit: '%', higherIsBetter: false, isRate: true },
    { label: 'Click-Through Rate (CTR)', key: 'clickThroughRate', unit: '%', higherIsBetter: false, isRate: true },
    { label: 'Credential Capture Rate', key: 'credentialCaptureRate', unit: '%', higherIsBetter: false, isRate: true },
    { label: 'Security Report Rate', key: 'reportRate', unit: '%', higherIsBetter: true, isRate: true },
    { label: 'DMARC Pass Rate', key: 'dmarcPassRate', unit: '%', higherIsBetter: true, isRate: true },
    { label: 'Composite Risk Score', key: 'riskScore', unit: '', higherIsBetter: false },
  ];

  const colGridClass =
    selectedCampaigns.length === 1
      ? 'grid-cols-1'
      : selectedCampaigns.length === 2
      ? 'grid-cols-1 md:grid-cols-2'
      : selectedCampaigns.length === 3
      ? 'grid-cols-1 md:grid-cols-3'
      : 'grid-cols-1 md:grid-cols-2 xl:grid-cols-4';

  return (
    <div data-testid="smtp-campaign-compare" className="space-y-6">
      {/* Campaign Selector Bar */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <GitCompareArrows size={15} className="ui-accent-text" />
              <span>Side-by-Side Campaign Comparison</span>
            </h4>
            <div className="flex items-center gap-2 text-xs text-slate-500 flex-wrap">
              <span>Select 2 to {MAX_SELECTED} campaigns to benchmark defense posture, CTR, capture, and reporting deltas</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {selectedCampaigns.length} of {campaigns.length} selected
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {selectedCampaigns.length >= 2 && (
              <div className="inline-flex items-center gap-1.5 text-xs">
                <span className="text-slate-500 text-[11px] whitespace-nowrap">Baseline:</span>
                <select
                  aria-label="Reference baseline campaign"
                  value={baselineName}
                  onChange={(e) => setBaselineName(e.target.value)}
                  className="px-2 py-1 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 max-w-[190px]"
                >
                  {selectedCampaigns.map((c) => (
                    <option key={c.campaignName} value={c.campaignName}>
                      {c.campaignName}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <button
              type="button"
              onClick={() => applyPreset('risk')}
              className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Top 3 Risk
            </button>

            <button
              type="button"
              onClick={() => applyPreset('recent')}
              className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Recent 3
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={selectedCampaigns.length === 0}
              className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              <Download size={12} />
              <span>Export CSV</span>
            </button>

            <button
              type="button"
              onClick={() => fetchCampaigns(true)}
              disabled={refreshing}
              className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="Refresh campaign comparison"
              title="Refresh"
            >
              <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
            </button>
          </div>
        </div>

        {/* Campaign Multi-Select Picker */}
        <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 space-y-2.5">
          {campaigns.length > 6 && (
            <div className="relative max-w-xs">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter campaigns, vectors, or teams..."
                className="w-full pl-8 pr-3 py-1.5 ui-radius-sm text-xs bg-transparent border border-slate-200 dark:border-slate-700"
              />
            </div>
          )}

          <div className="flex flex-wrap gap-1.5">
            {filteredPickerCampaigns.map((c) => {
              const selIdx = selectedNames.indexOf(c.campaignName);
              const isSelected = selIdx !== -1;
              const accent = isSelected ? CAMPAIGN_COLORS[selIdx % CAMPAIGN_COLORS.length] : undefined;
              return (
                <button
                  key={c.campaignName}
                  type="button"
                  onClick={() => toggleCampaign(c.campaignName)}
                  className={`px-2.5 py-1.5 ui-radius-sm border text-xs inline-flex items-center gap-2 transition-colors whitespace-nowrap ${
                    isSelected
                      ? 'border-slate-400 dark:border-slate-500 bg-slate-100/80 dark:bg-slate-800/70 text-slate-900 dark:text-slate-100 font-medium'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <span
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{ backgroundColor: accent || '#cbd5e1' }}
                  />
                  <span>{c.campaignName}</span>
                  <span className="text-[10px] font-mono tabular-nums text-slate-400">
                    {c.recipients} rec.
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {selectedCampaigns.length === 0 ? (
        <div className="ui-surface-card p-8 text-center text-xs text-slate-500">
          Select at least two campaigns above to compare metrics side-by-side.
        </div>
      ) : (
        <>
          {/* Side-by-Side Campaign Summary Strip (Flat Hairline Columns) */}
          <div
            className={`ui-surface-card grid ${colGridClass} divide-y md:divide-y-0 md:divide-x divide-slate-200/70 dark:divide-slate-800/80`}
          >
            {selectedCampaigns.map((c, idx) => {
              const color = CAMPAIGN_COLORS[idx % CAMPAIGN_COLORS.length];
              const isBaseline = baselineCampaign?.campaignName === c.campaignName;
              const riskLabel =
                c.riskScore >= 45 ? 'High Risk' : c.riskScore >= 20 ? 'Elevated' : 'Low Risk';
              const riskClass =
                c.riskScore >= 45
                  ? 'text-red-600 dark:text-red-400'
                  : c.riskScore >= 20
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-emerald-600 dark:text-emerald-400';

              return (
                <div key={c.campaignName} className="p-5 space-y-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2">
                        <span
                          className="w-2.5 h-2.5 rounded-full shrink-0"
                          style={{ backgroundColor: color }}
                        />
                        <h5 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {c.campaignName}
                        </h5>
                      </div>
                      <div className="text-[11px] text-slate-500 flex items-center gap-1.5 flex-wrap">
                        <span className="font-mono tabular-nums">{c.runs} run{c.runs === 1 ? '' : 's'}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">{c.recipients} recipients</span>
                        {isBaseline && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-medium ui-accent-text">Baseline</span>
                          </>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">
                        {c.categories.join(', ')} · {new Date(c.lastRunAt).toLocaleDateString()}
                      </div>
                    </div>

                    {selectedCampaigns.length > 1 && (
                      <button
                        type="button"
                        onClick={() => toggleCampaign(c.campaignName)}
                        className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0"
                        aria-label={`Remove ${c.campaignName} from comparison`}
                        title="Remove from comparison"
                      >
                        <X size={13} />
                      </button>
                    )}
                  </div>

                  {/* Risk Score Line */}
                  <div className="flex items-baseline justify-between py-2 border-y border-slate-200/60 dark:border-slate-800/60">
                    <span className="text-[11px] text-slate-500">Risk Index</span>
                    <div className="flex items-baseline gap-2">
                      <span className={`text-base font-semibold font-mono tabular-nums ${riskClass}`}>
                        {c.riskScore}/100
                      </span>
                      <span className={`text-[11px] font-medium ${riskClass}`}>{riskLabel}</span>
                    </div>
                  </div>

                  {/* Core KPI Rows with Delta vs Baseline */}
                  <div className="space-y-2 text-xs">
                    {[
                      {
                        label: 'Gateway Defense',
                        val: c.defenseRate,
                        base: baselineCampaign?.defenseRate ?? c.defenseRate,
                        higherIsBetter: true,
                        tone: 'text-emerald-600 dark:text-emerald-400',
                      },
                      {
                        label: 'Click-Through (CTR)',
                        val: c.clickThroughRate,
                        base: baselineCampaign?.clickThroughRate ?? c.clickThroughRate,
                        higherIsBetter: false,
                        tone: 'text-amber-600 dark:text-amber-400',
                      },
                      {
                        label: 'Credential Capture',
                        val: c.credentialCaptureRate,
                        base: baselineCampaign?.credentialCaptureRate ?? c.credentialCaptureRate,
                        higherIsBetter: false,
                        tone: 'text-red-600 dark:text-red-400',
                      },
                      {
                        label: 'Security Report Rate',
                        val: c.reportRate,
                        base: baselineCampaign?.reportRate ?? c.reportRate,
                        higherIsBetter: true,
                        tone: 'ui-accent-text',
                      },
                      {
                        label: 'Open Rate',
                        val: c.openRate,
                        base: baselineCampaign?.openRate ?? c.openRate,
                        higherIsBetter: false,
                        tone: 'text-slate-700 dark:text-slate-300',
                      },
                    ].map((row) => (
                      <div key={row.label} className="flex items-center justify-between gap-2">
                        <span className="text-slate-500 text-[11px]">{row.label}</span>
                        <div className="flex items-center gap-2">
                          {!isBaseline && baselineCampaign && (
                            <DeltaBadge
                              current={row.val}
                              baseline={row.base}
                              higherIsBetter={row.higherIsBetter}
                            />
                          )}
                          <span className={`font-mono tabular-nums font-semibold ${row.tone}`}>
                            {row.val.toFixed(1)}%
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Grouped Side-by-Side Bar Chart */}
          <div className="ui-surface-card p-5 space-y-4">
            <div>
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Campaign Outcome Benchmark (%)
              </h4>
              <p className="text-xs text-slate-500">
                Direct side-by-side comparison of gateway defense, engagement, simulated capture, and security reporting rates.
              </p>
            </div>
            <div className="h-[270px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={groupedChartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    vertical={false}
                    stroke="currentColor"
                    className="text-slate-200 dark:text-slate-800"
                  />
                  <XAxis
                    dataKey="metric"
                    tick={{ fontSize: 11, fill: '#94a3b8' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    unit="%"
                    domain={[0, 100]}
                    tick={{ fontSize: 11, fill: '#94a3b8' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<CompareTooltip />} />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  {selectedCampaigns.map((c, idx) => (
                    <Bar
                      key={c.campaignName}
                      dataKey={c.campaignName}
                      name={c.campaignName}
                      fill={CAMPAIGN_COLORS[idx % CAMPAIGN_COLORS.length]}
                      radius={[3, 3, 0, 0]}
                    />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Detailed Side-by-Side Metric Matrix Table */}
          <div className="ui-surface-card overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Detailed Metric Comparison Matrix
              </div>
              {baselineCampaign && selectedCampaigns.length >= 2 && (
                <span className="text-[11px] text-slate-400">
                  Deltas calculated relative to {baselineCampaign.campaignName}
                </span>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 font-medium">
                    <th className="px-5 py-2.5">Metric</th>
                    {selectedCampaigns.map((c, idx) => (
                      <th key={c.campaignName} className="px-4 py-2.5 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className="w-2 h-2 rounded-full shrink-0"
                            style={{ backgroundColor: CAMPAIGN_COLORS[idx % CAMPAIGN_COLORS.length] }}
                          />
                          <span className="text-slate-800 dark:text-slate-200 font-semibold">
                            {c.campaignName}
                          </span>
                        </span>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                  {metricRows.map((m) => {
                    const values = selectedCampaigns.map((c) => Number(c[m.key]) || 0);
                    const bestVal = m.higherIsBetter ? Math.max(...values) : Math.min(...values);
                    const hasSpread = Math.max(...values) !== Math.min(...values);

                    return (
                      <tr key={m.label} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors">
                        <td className="px-5 py-2.5 font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {m.label}
                        </td>
                        {selectedCampaigns.map((c) => {
                          const val = Number(c[m.key]) || 0;
                          const isBest = hasSpread && m.isRate && val === bestVal;
                          const isBase = baselineCampaign?.campaignName === c.campaignName;
                          const baseVal = baselineCampaign ? Number(baselineCampaign[m.key]) || 0 : val;

                          return (
                            <td
                              key={c.campaignName}
                              className="px-4 py-2.5 text-right font-mono tabular-nums whitespace-nowrap"
                            >
                              <div className="inline-flex items-center justify-end gap-2">
                                {!isBase && baselineCampaign && m.isRate && (
                                  <DeltaBadge
                                    current={val}
                                    baseline={baseVal}
                                    higherIsBetter={m.higherIsBetter}
                                  />
                                )}
                                <span
                                  className={
                                    isBest
                                      ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                                      : 'text-slate-800 dark:text-slate-200'
                                  }
                                >
                                  {m.isRate ? val.toFixed(1) : val}
                                  {m.unit}
                                </span>
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Department Cross-Campaign Breakdown */}
          {sharedDepartments.length > 0 && (
            <div className="ui-surface-card overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Department Performance Across Campaigns
                </div>
                <span className="text-[11px] text-slate-400">
                  Click-Through % · Capture % · Report %
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 font-medium">
                      <th className="px-5 py-2.5">Department</th>
                      {selectedCampaigns.map((c, idx) => (
                        <th key={c.campaignName} className="px-4 py-2.5 text-right whitespace-nowrap">
                          <span className="inline-flex items-center gap-1.5">
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{ backgroundColor: CAMPAIGN_COLORS[idx % CAMPAIGN_COLORS.length] }}
                            />
                            <span className="text-slate-800 dark:text-slate-200 font-semibold">
                              {c.campaignName}
                            </span>
                          </span>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                    {sharedDepartments.map((dept) => (
                      <tr key={dept} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors">
                        <td className="px-5 py-2.5 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                          {dept}
                        </td>
                        {selectedCampaigns.map((c) => {
                          const d = c.departmentBreakdown.find((item) => item.department === dept);
                          if (!d) {
                            return (
                              <td
                                key={c.campaignName}
                                className="px-4 py-2.5 text-right font-mono text-slate-400"
                              >
                                —
                              </td>
                            );
                          }
                          return (
                            <td
                              key={c.campaignName}
                              className="px-4 py-2.5 text-right font-mono tabular-nums whitespace-nowrap"
                            >
                              <span className="text-amber-600 dark:text-amber-400">{d.ctr.toFixed(1)}%</span>
                              <span className="text-slate-400"> · </span>
                              <span className="text-red-600 dark:text-red-400">{d.captureRate.toFixed(1)}%</span>
                              <span className="text-slate-400"> · </span>
                              <span className="text-emerald-600 dark:text-emerald-400">{d.reportRate.toFixed(1)}%</span>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
