import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  RefreshCw,
  Plus,
  Trash2,
  Loader2,
  BarChart3,
  Play,
  Edit3,
  Check,
  X,
  Bell,
  GitCompareArrows,
  FileText,
  Briefcase,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import SmtpWebhookPanel from './SmtpWebhookPanel';
import SmtpCampaignCompare from './SmtpCampaignCompare';
import SmtpCampaignEngagementCharts, {
  type ActiveCampaignStat,
  type EngagementFunnelStage,
} from './SmtpCampaignEngagementCharts';
import ExecutivePostureReportModal from './ExecutivePostureReportModal';

interface AnalyticsSummary {
  totalRuns: number;
  totalRecipients: number;
  blockedRuns: number;
  quarantinedRuns: number;
  deliveredRuns: number;
  blockRate: number;
  quarantineRate: number;
  defenseRate: number;
  simulationSuccessRate: number;
  totalOpened: number;
  totalClicked: number;
  totalSubmitted: number;
  totalReported: number;
  openRate: number;
  clickThroughRate: number;
  credentialCaptureRate: number;
  reportRate: number;
  openToClickRate?: number;
  clickToSubmitRate?: number;
  baselineCount: number;
  liveRunCount: number;
  lastUpdated: number;
}

interface TimelinePoint {
  key: string;
  label: string;
  timestamp: number;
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
  openRate?: number;
  clickRate: number;
  captureRate: number;
  reportRate: number;
}

interface DepartmentStat {
  department: string;
  runs: number;
  recipients: number;
  blocked: number;
  quarantined: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  openRate: number;
  ctr: number;
  captureRate: number;
  reportRate: number;
  defenseRate: number;
}

interface CategoryStat {
  category: string;
  runs: number;
  recipients: number;
  blocked: number;
  quarantined: number;
  delivered: number;
  blockRate: number;
  quarantineRate: number;
  deliveryRate: number;
  defenseRate: number;
  clickRate: number;
  captureRate: number;
}

interface RecentRunItem {
  id: number;
  campaignName: string;
  templateId: string;
  templateName: string;
  category: string;
  department: string;
  host: string;
  port: number;
  smtpCode: number;
  expectedAction: 'BLOCK' | 'QUARANTINE' | 'ALLOW';
  gatewayBlocked: boolean;
  liveMode: boolean;
  dmarcStatus: string;
  recipientCount: number;
  openedCount: number;
  clickedCount: number;
  submittedCount: number;
  reportedCount: number;
  isBaseline: boolean;
  createdAt: number;
}

interface AnalyticsSnapshot {
  summary: AnalyticsSummary;
  availableDepartments: string[];
  availableCampaigns?: string[];
  timeline: TimelinePoint[];
  departments: DepartmentStat[];
  activeCampaigns?: ActiveCampaignStat[];
  engagementFunnel?: EngagementFunnelStage[];
  byCategory: CategoryStat[];
  recentRuns: RecentRunItem[];
}

interface SmtpSimulationAnalyticsProps {
  refreshTrigger: number;
  defaultHost: string;
  defaultDepartment: string;
  onNavigateTab?: (tabId: string) => void;
}

const CHART_COLORS = {
  blocked: '#10b981',     // Emerald
  quarantined: '#f59e0b', // Amber
  delivered: '#ef4444',   // Crimson
  opened: '#64748b',      // Slate
  clicked: '#f59e0b',     // Amber
  submitted: '#ef4444',   // Crimson
  reported: '#10b981',    // Emerald
  primary: '#3b82f6',     // Blue
};

const CATEGORIES = [
  'Spoofing & BEC',
  'Malware & AV',
  'Anti-Spam',
  'Attachment Policy',
  'Header Injection',
  'Custom',
];

function ChartTooltip({ active, payload, label, suffix = '' }: any) {
  if (!active || !Array.isArray(payload) || payload.length === 0) return null;
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 ui-radius-sm shadow-lg px-3 py-2 text-xs space-y-1">
      <div className="font-semibold text-slate-900 dark:text-slate-100 pb-1 border-b border-slate-100 dark:border-slate-800">
        {label}
      </div>
      {payload.map((entry: any) => (
        <div key={entry.dataKey || entry.name} className="flex items-center justify-between gap-4 font-mono tabular-nums text-[11px]">
          <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
            <span
              className="w-2 h-2 rounded-xs shrink-0"
              style={{ backgroundColor: entry.color || entry.fill }}
            />
            {entry.name}
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            {entry.value}{suffix}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function SmtpSimulationAnalytics({
  refreshTrigger,
  defaultHost,
  defaultDepartment,
  onNavigateTab,
}: SmtpSimulationAnalyticsProps) {
  const { showToast } = useToast();
  const [activeView, setActiveView] = useState<'charts' | 'compare' | 'webhooks'>('charts');
  const [enabledWebhookCount, setEnabledWebhookCount] = useState<number>(0);
  const [webhookRefreshTrigger, setWebhookRefreshTrigger] = useState<number>(0);
  const [range, setRange] = useState<'24h' | '7d' | '30d' | 'all'>('all');
  const [departmentFilter, setDepartmentFilter] = useState<string>('All');
  const [campaignFilter, setCampaignFilter] = useState<string>('All');
  const [includeBaseline, setIncludeBaseline] = useState<boolean>(true);
  const [liveSync, setLiveSync] = useState<boolean>(true);
  const [streamConnected, setStreamConnected] = useState<boolean>(false);
  const [tickingRunId, setTickingRunId] = useState<number | null>(null);
  const [timelineMetric, setTimelineMetric] = useState<'counts' | 'rates'>('counts');
  const [showExecReport, setShowExecReport] = useState<boolean>(false);
  const [escalatingRunId, setEscalatingRunId] = useState<number | null>(null);
  const [lastEscalatedCase, setLastEscalatedCase] = useState<string | null>(null);

  const [snapshot, setSnapshot] = useState<AnalyticsSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Log Drill Result form
  const [showLogForm, setShowLogForm] = useState<boolean>(false);
  const [submittingDrill, setSubmittingDrill] = useState<boolean>(false);
  const [drillForm, setDrillForm] = useState({
    campaignName: 'Security Awareness Drill',
    category: 'Spoofing & BEC',
    department: defaultDepartment || 'Finance',
    expectedAction: 'ALLOW' as 'BLOCK' | 'QUARANTINE' | 'ALLOW',
    recipientCount: 40,
    openedCount: 18,
    clickedCount: 7,
    submittedCount: 2,
    reportedCount: 14,
  });

  // Inline outcome editing state
  const [editingRunId, setEditingRunId] = useState<number | null>(null);
  const [editValues, setEditValues] = useState({
    recipientCount: 1,
    openedCount: 0,
    clickedCount: 0,
    submittedCount: 0,
    reportedCount: 0,
  });

  const fetchAnalytics = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      try {
        const res = await apiClient.get('/api/smtp/analytics', {
          params: {
            range,
            department: departmentFilter,
            campaign: campaignFilter,
            includeBaseline: String(includeBaseline),
          },
        });
        setSnapshot(res.data);
        setError(null);
      } catch (err: any) {
        setError(err?.response?.data?.error || 'Failed to load SMTP simulation analytics.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range, departmentFilter, campaignFilter, includeBaseline]
  );

  useEffect(() => {
    fetchAnalytics(Boolean(snapshot));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fetchAnalytics, refreshTrigger]);

  useEffect(() => {
    let active = true;
    apiClient
      .get('/api/smtp/webhooks', { params: { limit: 1 } })
      .then((res) => {
        if (!active) return;
        const list = Array.isArray(res.data?.channels) ? res.data.channels : [];
        setEnabledWebhookCount(list.filter((c: any) => c.enabled).length);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [refreshTrigger, webhookRefreshTrigger]);

  // Real-time Server-Sent Events stream with graceful fallback polling
  useEffect(() => {
    if (!liveSync || activeView !== 'charts') {
      setStreamConnected(false);
      return;
    }

    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/smtp/analytics/stream');
      es.addEventListener('connected', () => {
        setStreamConnected(true);
      });
      es.addEventListener('analytics_update', () => {
        fetchAnalytics(true);
      });
      es.onerror = () => {
        setStreamConnected(false);
      };
    } catch {
      setStreamConnected(false);
    }

    const fallbackTimer = window.setInterval(() => {
      fetchAnalytics(true);
    }, 10000);

    return () => {
      es?.close();
      setStreamConnected(false);
      window.clearInterval(fallbackTimer);
    };
  }, [liveSync, activeView, fetchAnalytics]);

  const handleQuickEngagementEvent = async (
    runId: number,
    eventType: 'opened' | 'clicked' | 'submitted' | 'reported'
  ) => {
    setTickingRunId(runId);
    try {
      const res = await apiClient.post(`/api/smtp/analytics/runs/${runId}/event`, { eventType });
      const deliveries = Array.isArray(res.data?.webhookDeliveries) ? res.data.webhookDeliveries : [];
      if (deliveries.length > 0) {
        setWebhookRefreshTrigger((v) => v + 1);
        showToast(
          `Recorded +1 ${eventType} event and dispatched ${deliveries.length} webhook alert${deliveries.length === 1 ? '' : 's'}.`,
          'success'
        );
      }
      fetchAnalytics(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not record live engagement event.', 'error');
    } finally {
      setTickingRunId(null);
    }
  };

  const handleLogDrill = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmittingDrill(true);
    try {
      const res = await apiClient.post('/api/smtp/analytics/drill', {
        ...drillForm,
        host: defaultHost || 'mailgw.corp.local',
        templateName: `${drillForm.category} Exercise`,
      });
      setShowLogForm(false);
      const deliveries = Array.isArray(res.data?.webhookDeliveries) ? res.data.webhookDeliveries : [];
      if (deliveries.length > 0) {
        setWebhookRefreshTrigger((v) => v + 1);
        showToast(
          `Logged drill metrics and dispatched ${deliveries.length} webhook alert${deliveries.length === 1 ? '' : 's'}.`,
          'success'
        );
      } else {
        showToast('Logged awareness drill metrics to real-time charts.', 'success');
      }
      fetchAnalytics(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not log drill metrics.', 'error');
    } finally {
      setSubmittingDrill(false);
    }
  };

  const handleSaveRunEdit = async (id: number) => {
    try {
      const res = await apiClient.patch(`/api/smtp/analytics/runs/${id}/outcomes`, editValues);
      setEditingRunId(null);
      const deliveries = Array.isArray(res.data?.webhookDeliveries) ? res.data.webhookDeliveries : [];
      if (deliveries.length > 0) {
        setWebhookRefreshTrigger((v) => v + 1);
        showToast(
          `Updated outcomes and triggered ${deliveries.length} webhook alert${deliveries.length === 1 ? '' : 's'}.`,
          'success'
        );
      } else {
        showToast('Updated run interaction outcomes.', 'success');
      }
      fetchAnalytics(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to update outcomes.', 'error');
    }
  };

  const handleDeleteRun = async (id: number) => {
    try {
      await apiClient.delete(`/api/smtp/analytics/runs/${id}`);
      showToast('Removed simulation record.', 'info');
      fetchAnalytics(true);
    } catch {
      showToast('Could not remove record.', 'error');
    }
  };

  const handleClearBaseline = async () => {
    try {
      const res = await apiClient.post('/api/smtp/analytics/clear-baseline');
      showToast(`Cleared ${res.data?.removed ?? 0} baseline drill records.`, 'info');
      fetchAnalytics(true);
    } catch {
      showToast('Could not clear baseline records.', 'error');
    }
  };

  const handleEscalateRun = async (run: RecentRunItem) => {
    setEscalatingRunId(run.id);
    try {
      const capturePct = run.recipientCount > 0 ? Math.round((run.submittedCount / run.recipientCount) * 100) : 0;
      const clickPct = run.recipientCount > 0 ? Math.round((run.clickedCount / run.recipientCount) * 100) : 0;
      const severity =
        run.submittedCount >= 3 || capturePct >= 15
          ? 'Critical'
          : run.submittedCount > 0 || !run.gatewayBlocked || clickPct >= 20
          ? 'High'
          : 'Medium';
      const title = `SMTP Phishing Exposure: ${run.templateName} (${run.department})`;
      const summary = [
        `Campaign "${run.campaignName}" (${run.category}) targeting ${run.department} via ${run.host}:${run.port}.`,
        `Gateway verdict: ${run.gatewayBlocked ? 'Blocked' : run.expectedAction} (SMTP ${run.smtpCode}, DMARC ${run.dmarcStatus || 'n/a'}).`,
        `Telemetry: ${run.recipientCount} sent, ${run.openedCount} opened, ${run.clickedCount} clicked (${clickPct}%), ${run.submittedCount} credentials submitted (${capturePct}%), ${run.reportedCount} reported.`,
      ].join(' ');

      const res = await apiClient.post('/api/smtp/escalate-soc', {
        title,
        summary,
        severity,
        sourceType: 'phishing-simulation',
        host: run.host,
        department: run.department,
        campaignName: run.campaignName,
        metrics: {
          runId: run.id,
          smtpCode: run.smtpCode,
          gatewayBlocked: run.gatewayBlocked,
          recipients: run.recipientCount,
          clicked: run.clickedCount,
          submitted: run.submittedCount,
          reported: run.reportedCount,
        },
        tags: ['smtp-tester', 'phishing-sim', run.department.toLowerCase()],
      });

      const caseNo = res.data?.socCase?.caseNumber || res.data?.socCase?.id || 'SOC Case';
      setLastEscalatedCase(caseNo);
      showToast(`Escalated to ${caseNo} and logged SIEM syslog event.`, 'success');
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to escalate run to SOC.', 'error');
    } finally {
      setEscalatingRunId(null);
    }
  };

  const successRateSeries = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.byCategory.map((c) => ({
      name: c.category,
      Blocked: c.blockRate,
      Quarantined: c.quarantineRate,
      Delivered: c.deliveryRate,
      runs: c.runs,
    }));
  }, [snapshot]);

  const deptChartData = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.departments.map((d) => ({
      department: d.department,
      'Click-Through %': d.ctr,
      'Cred. Capture %': d.captureRate,
      'Reported %': d.reportRate,
      recipients: d.recipients,
    }));
  }, [snapshot]);

  const s = snapshot?.summary;

  return (
    <div data-testid="smtp-simulation-analytics" className="space-y-6">
      {/* Analytics Controls Header */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <BarChart3 size={16} className="ui-accent-text" />
              <span>Simulation &amp; Awareness Analytics</span>
            </h3>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 flex-wrap">
              <span>Gateway defense rates, capture timelines, and department click-through metrics</span>
              {s && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {s.liveRunCount} live run{s.liveRunCount === 1 ? '' : 's'}
                    {includeBaseline && s.baselineCount > 0 ? ` · ${s.baselineCount} baseline drills` : ''}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {/* Sub-view Switcher: Charts & Trends | Campaign Compare | Webhook Alerts */}
            <div className="flex items-center gap-0.5 p-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 text-xs">
              <button
                type="button"
                data-testid="analytics-subtab-charts"
                onClick={() => setActiveView('charts')}
                className={`px-2.5 py-1 ui-radius-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                  activeView === 'charts'
                    ? 'ui-accent-soft font-semibold'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <BarChart3 size={12} />
                <span>Charts &amp; Trends</span>
              </button>
              <button
                type="button"
                data-testid="analytics-subtab-compare"
                onClick={() => setActiveView('compare')}
                className={`px-2.5 py-1 ui-radius-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                  activeView === 'compare'
                    ? 'ui-accent-soft font-semibold'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <GitCompareArrows size={12} />
                <span>Campaign Compare</span>
              </button>
              <button
                type="button"
                data-testid="analytics-subtab-webhooks"
                onClick={() => setActiveView('webhooks')}
                className={`px-2.5 py-1 ui-radius-sm font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                  activeView === 'webhooks'
                    ? 'ui-accent-soft font-semibold'
                    : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Bell size={12} />
                <span>
                  Webhook Alerts{enabledWebhookCount > 0 ? ` (${enabledWebhookCount})` : ''}
                </span>
              </button>
            </div>

            {(activeView === 'charts' || activeView === 'compare') && (
              /* Time Range Segmented Filter */
              <div className="flex items-center gap-0.5 p-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 text-[11px]">
                {(['24h', '7d', '30d', 'all'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRange(r)}
                    className={`px-2.5 py-1 ui-radius-sm font-medium transition-colors whitespace-nowrap uppercase ${
                      range === r
                        ? 'ui-accent-soft font-semibold'
                        : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>
            )}

            {activeView === 'charts' && (
              <>

                <select
                  aria-label="Filter analytics by active campaign"
                  value={campaignFilter}
                  onChange={(e) => setCampaignFilter(e.target.value)}
                  className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200 max-w-[175px]"
                >
                  <option value="All">All Campaigns</option>
                  {(snapshot?.availableCampaigns || []).map((camp) => (
                    <option key={camp} value={camp}>
                      {camp}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter analytics by department"
                  value={departmentFilter}
                  onChange={(e) => setDepartmentFilter(e.target.value)}
                  className="px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-200"
                >
                  <option value="All">All Departments</option>
                  {(snapshot?.availableDepartments || []).map((dept) => (
                    <option key={dept} value={dept}>
                      {dept}
                    </option>
                  ))}
                </select>

                <button
                  type="button"
                  onClick={() => setLiveSync((v) => !v)}
                  className={`px-2.5 py-1.5 ui-radius-sm border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                    liveSync
                      ? 'border-emerald-500/40 text-emerald-700 dark:text-emerald-400 bg-emerald-500/5'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                  title={streamConnected ? 'Live SSE stream connected' : 'Toggle real-time live sync'}
                >
                  {liveSync ? (
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        streamConnected ? 'bg-emerald-500 animate-pulse' : 'bg-emerald-500/60'
                      }`}
                    />
                  ) : (
                    <Play size={12} />
                  )}
                  <span>{liveSync ? (streamConnected ? 'Live Stream' : 'Live Sync') : 'Paused'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => fetchAnalytics(true)}
                  disabled={refreshing}
                  className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                  aria-label="Refresh analytics"
                  title="Refresh now"
                >
                  <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
                </button>

                <button
                  type="button"
                  onClick={() => setShowLogForm((v) => !v)}
                  className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Plus size={13} />
                  <span>Log Drill Result</span>
                </button>
              </>
            )}

            {(activeView === 'charts' || activeView === 'compare') && (
              <button
                type="button"
                data-testid="smtp-analytics-exec-report-btn"
                onClick={() => setShowExecReport(true)}
                className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                title="Generate Executive Security Posture PDF & HTML Report"
              >
                <FileText size={13} />
                <span>Executive Report</span>
              </button>
            )}
          </div>
        </div>

        {/* Baseline Controls Row */}
        {(activeView === 'charts' || activeView === 'compare') && s && s.baselineCount > 0 && (
          <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <label className="inline-flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={includeBaseline}
                onChange={(e) => setIncludeBaseline(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700"
              />
              <span>Include baseline historical drill records ({s.baselineCount})</span>
            </label>
            <button
              type="button"
              onClick={handleClearBaseline}
              className="text-slate-500 hover:text-red-600 dark:hover:text-red-400 transition-colors"
            >
              Clear baseline records
            </button>
          </div>
        )}

        {/* Log Awareness Drill Result Form */}
        {activeView === 'charts' && showLogForm && (
          <form
            onSubmit={handleLogDrill}
            className="pt-4 border-t border-slate-200/70 dark:border-slate-800/80 space-y-3 text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Record Authorized Awareness Drill Metrics
              </span>
              <button
                type="button"
                onClick={() => setShowLogForm(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X size={14} />
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Campaign / Exercise Name</label>
                <input
                  value={drillForm.campaignName}
                  onChange={(e) => setDrillForm((p) => ({ ...p, campaignName: e.target.value }))}
                  required
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Vector Category</label>
                <select
                  value={drillForm.category}
                  onChange={(e) => setDrillForm((p) => ({ ...p, category: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Department</label>
                <select
                  value={drillForm.department}
                  onChange={(e) => setDrillForm((p) => ({ ...p, department: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  {(snapshot?.availableDepartments || ['Finance', 'Sales', 'Engineering', 'HR', 'Operations', 'Executive', 'IT Support', 'Security']).map((d) => (
                    <option key={d} value={d}>{d}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Gateway Outcome</label>
                <select
                  value={drillForm.expectedAction}
                  onChange={(e) => setDrillForm((p) => ({ ...p, expectedAction: e.target.value as any }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="BLOCK">Blocked (550 Reject)</option>
                  <option value="QUARANTINE">Quarantined</option>
                  <option value="ALLOW">Delivered to Inbox</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              {[
                { key: 'recipientCount' as const, label: 'Recipients' },
                { key: 'openedCount' as const, label: 'Opened' },
                { key: 'clickedCount' as const, label: 'Clicked' },
                { key: 'submittedCount' as const, label: 'Submitted' },
                { key: 'reportedCount' as const, label: 'Reported' },
              ].map((field) => (
                <div key={field.key}>
                  <label className="block text-[11px] text-slate-500 mb-1">{field.label}</label>
                  <input
                    type="number"
                    min={field.key === 'recipientCount' ? 1 : 0}
                    value={drillForm[field.key]}
                    onChange={(e) =>
                      setDrillForm((p) => ({ ...p, [field.key]: Math.max(0, Number(e.target.value) || 0) }))
                    }
                    className="w-full px-2.5 py-1.5 ui-radius-sm font-mono tabular-nums bg-transparent border border-slate-200 dark:border-slate-700"
                  />
                </div>
              ))}
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowLogForm(false)}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submittingDrill}
                className="px-4 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                {submittingDrill && <Loader2 size={12} className="animate-spin" />}
                <span>Save Drill Result</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {activeView === 'webhooks' ? (
        <SmtpWebhookPanel
          availableDepartments={snapshot?.availableDepartments || []}
          refreshTrigger={refreshTrigger + webhookRefreshTrigger}
          onEnabledCountChange={setEnabledWebhookCount}
        />
      ) : activeView === 'compare' ? (
        <SmtpCampaignCompare
          range={range}
          includeBaseline={includeBaseline}
          refreshTrigger={refreshTrigger + webhookRefreshTrigger}
        />
      ) : loading && !snapshot ? (
        <div className="ui-surface-card p-12 flex items-center justify-center gap-2 text-xs text-slate-500">
          <Loader2 size={15} className="animate-spin" />
          <span>Loading simulation analytics...</span>
        </div>
      ) : error ? (
        <div className="ui-surface-card p-6 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      ) : !s || s.totalRuns === 0 ? (
        <div className="ui-surface-card p-10 text-center space-y-3 text-xs text-slate-500">
          <BarChart3 size={24} className="mx-auto opacity-40" />
          <div className="font-semibold text-slate-800 dark:text-slate-200">
            No simulation records in this view
          </div>
          <p>Run a test template in Attack Simulations or log an awareness drill result to populate charts.</p>
          <button
            type="button"
            onClick={() => setShowLogForm(true)}
            className="px-3.5 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5"
          >
            <Plus size={13} />
            <span>Log First Drill</span>
          </button>
        </div>
      ) : (
        <>
          {/* Clean KPI Strip with Hairline Dividers */}
          <div className="ui-surface-card grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/70 dark:divide-slate-800/80">
            <div className="p-4 space-y-1">
              <div className="text-[11px] text-slate-500">Gateway Defense Rate</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                {s.defenseRate.toFixed(1)}%
              </div>
              <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                {s.blockedRuns} blocked · {s.quarantinedRuns} quar.
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-[11px] text-slate-500">Sim. Delivery Rate</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {s.simulationSuccessRate.toFixed(1)}%
              </div>
              <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                {s.deliveredRuns} / {s.totalRuns} reached inbox
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-[11px] text-slate-500">Dept. Click-Through Rate</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-amber-600 dark:text-amber-400">
                {s.clickThroughRate.toFixed(1)}%
              </div>
              <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                {s.totalClicked} / {s.totalRecipients} recipients
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-[11px] text-slate-500">Credential Capture Rate</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-red-600 dark:text-red-400">
                {s.credentialCaptureRate.toFixed(1)}%
              </div>
              <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                {s.totalSubmitted} form submission{s.totalSubmitted === 1 ? '' : 's'}
              </div>
            </div>

            <div className="p-4 space-y-1 col-span-2 lg:col-span-1">
              <div className="text-[11px] text-slate-500">Security Report Rate</div>
              <div className="text-xl font-semibold font-mono tabular-nums ui-accent-text">
                {s.reportRate.toFixed(1)}%
              </div>
              <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                {s.totalReported} user report{s.totalReported === 1 ? '' : 's'}
              </div>
            </div>
          </div>

          {/* Primary Chart: Credential Capture & Interaction Timeline */}
          <div className="ui-surface-card p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Credential Capture &amp; Simulation Interaction Timeline
                </h4>
                <p className="text-xs text-slate-500">
                  Tracks opened emails, link click-throughs, simulated credential submissions, and user phishing reports over time.
                </p>
              </div>
              <div className="flex items-center gap-0.5 p-0.5 ui-radius-sm border border-slate-200 dark:border-slate-800 text-[11px] self-start sm:self-auto">
                <button
                  type="button"
                  onClick={() => setTimelineMetric('counts')}
                  className={`px-2.5 py-1 ui-radius-sm font-medium transition-colors ${
                    timelineMetric === 'counts' ? 'ui-accent-soft font-semibold' : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  Counts
                </button>
                <button
                  type="button"
                  onClick={() => setTimelineMetric('rates')}
                  className={`px-2.5 py-1 ui-radius-sm font-medium transition-colors ${
                    timelineMetric === 'rates' ? 'ui-accent-soft font-semibold' : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  Rates (%)
                </button>
              </div>
            </div>

            <div className="h-[280px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={snapshot?.timeline || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="smtpGradSubmitted" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART_COLORS.submitted} stopOpacity={0.28} />
                      <stop offset="95%" stopColor={CHART_COLORS.submitted} stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="smtpGradClicked" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART_COLORS.clicked} stopOpacity={0.22} />
                      <stop offset="95%" stopColor={CHART_COLORS.clicked} stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="smtpGradReported" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART_COLORS.reported} stopOpacity={0.22} />
                      <stop offset="95%" stopColor={CHART_COLORS.reported} stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="currentColor" className="text-slate-200 dark:text-slate-800" />
                  <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} unit={timelineMetric === 'rates' ? '%' : ''} />
                  <Tooltip content={<ChartTooltip suffix={timelineMetric === 'rates' ? '%' : ''} />} />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  {timelineMetric === 'counts' ? (
                    <>
                      <Area type="monotone" dataKey="opened" name="Opened" stroke={CHART_COLORS.opened} fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
                      <Area type="monotone" dataKey="reported" name="Reported" stroke={CHART_COLORS.reported} fill="url(#smtpGradReported)" strokeWidth={2} />
                      <Area type="monotone" dataKey="clicked" name="Clicked" stroke={CHART_COLORS.clicked} fill="url(#smtpGradClicked)" strokeWidth={2} />
                      <Area type="monotone" dataKey="submitted" name="Credentials Submitted" stroke={CHART_COLORS.submitted} fill="url(#smtpGradSubmitted)" strokeWidth={2} />
                    </>
                  ) : (
                    <>
                      <Area type="monotone" dataKey="openRate" name="Open Rate" stroke={CHART_COLORS.primary} fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
                      <Area type="monotone" dataKey="reportRate" name="Report Rate" stroke={CHART_COLORS.reported} fill="url(#smtpGradReported)" strokeWidth={2} />
                      <Area type="monotone" dataKey="clickRate" name="Click-Through Rate" stroke={CHART_COLORS.clicked} fill="url(#smtpGradClicked)" strokeWidth={2} />
                      <Area type="monotone" dataKey="captureRate" name="Credential Submission Rate" stroke={CHART_COLORS.submitted} fill="url(#smtpGradSubmitted)" strokeWidth={2} />
                    </>
                  )}
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Active Campaigns CTR & Credential Submission Metrics + Recipient Engagement Pipeline */}
          {(snapshot?.activeCampaigns?.length || 0) > 0 && (
            <SmtpCampaignEngagementCharts
              activeCampaigns={snapshot?.activeCampaigns || []}
              engagementFunnel={snapshot?.engagementFunnel || []}
              selectedCampaign={campaignFilter}
              onSelectCampaign={setCampaignFilter}
              openToClickRate={s.openToClickRate ?? 0}
              clickToSubmitRate={s.clickToSubmitRate ?? 0}
            />
          )}

          {/* Side-by-Side: Vector Success Rates & Department Click-Through Analytics */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            {/* Simulation Success & Defense Rates by Vector */}
            <div className="ui-surface-card p-5 space-y-4">
              <div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Simulation Success Rates by Vector
                </h4>
                <p className="text-xs text-slate-500">
                  Share of probes blocked, quarantined, or delivered across each email security category.
                </p>
              </div>
              <div className="h-[260px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={successRateSeries} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="currentColor" className="text-slate-200 dark:text-slate-800" />
                    <XAxis type="number" domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                    <YAxis type="category" dataKey="name" width={118} tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                    <Tooltip content={<ChartTooltip suffix="%" />} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="Blocked" stackId="a" fill={CHART_COLORS.blocked} radius={[0, 0, 0, 0]} />
                    <Bar dataKey="Quarantined" stackId="a" fill={CHART_COLORS.quarantined} />
                    <Bar dataKey="Delivered" stackId="a" fill={CHART_COLORS.delivered} radius={[0, 3, 3, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Department Click-Through Analytics */}
            <div className="ui-surface-card p-5 space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Department Click-Through Analytics
                  </h4>
                  <p className="text-xs text-slate-500">
                    Compare link click-through, credential submission, and report rates by team.
                  </p>
                </div>
                {departmentFilter !== 'All' && (
                  <button
                    type="button"
                    onClick={() => setDepartmentFilter('All')}
                    className="text-[11px] ui-accent-text hover:underline whitespace-nowrap"
                  >
                    Show All
                  </button>
                )}
              </div>
              <div className="h-[260px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={deptChartData}
                    margin={{ top: 4, right: 12, left: -12, bottom: 0 }}
                    onClick={(state: any) => {
                      if (state?.activeLabel) {
                        setDepartmentFilter((prev) => (prev === state.activeLabel ? 'All' : String(state.activeLabel)));
                      }
                    }}
                  >
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="currentColor" className="text-slate-200 dark:text-slate-800" />
                    <XAxis dataKey="department" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                    <YAxis unit="%" tick={{ fontSize: 11, fill: '#94a3b8' }} axisLine={false} tickLine={false} />
                    <Tooltip content={<ChartTooltip suffix="%" />} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="Click-Through %" fill={CHART_COLORS.clicked} radius={[3, 3, 0, 0]} cursor="pointer" />
                    <Bar dataKey="Cred. Capture %" fill={CHART_COLORS.submitted} radius={[3, 3, 0, 0]} cursor="pointer" />
                    <Bar dataKey="Reported %" fill={CHART_COLORS.reported} radius={[3, 3, 0, 0]} cursor="pointer" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Runs & Awareness Drill Log */}
          <div className="ui-surface-card overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Recent Simulations &amp; Drill Logs ({snapshot?.recentRuns.length || 0})
              </div>
              <div className="flex items-center gap-3">
                {lastEscalatedCase && (
                  <button
                    type="button"
                    onClick={() => onNavigateTab?.('soccases')}
                    className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 hover:underline whitespace-nowrap"
                  >
                    <Briefcase size={11} />
                    <span>Opened {lastEscalatedCase} → View SOC Cases</span>
                  </button>
                )}
                <span className="text-[11px] font-mono tabular-nums text-slate-400">
                  Updated {new Date(s.lastUpdated).toLocaleTimeString([], { hour12: false })}
                </span>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 font-medium">
                    <th className="px-5 py-2.5">Scenario / Campaign</th>
                    <th className="px-3 py-2.5">Department</th>
                    <th className="px-3 py-2.5">Gateway</th>
                    <th className="px-3 py-2.5 text-right">Sent</th>
                    <th className="px-3 py-2.5 text-right">Opened</th>
                    <th className="px-3 py-2.5 text-right">Clicked</th>
                    <th className="px-3 py-2.5 text-right">Submitted</th>
                    <th className="px-3 py-2.5 text-right">Reported</th>
                    <th className="px-5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                  {(snapshot?.recentRuns || []).map((run) => {
                    const isEditing = editingRunId === run.id;
                    const verdictLabel = run.gatewayBlocked
                      ? 'Blocked'
                      : run.expectedAction === 'QUARANTINE'
                      ? 'Quarantined'
                      : 'Delivered';
                    const verdictColor = run.gatewayBlocked
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : run.expectedAction === 'QUARANTINE'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-red-600 dark:text-red-400';

                    return (
                      <tr key={run.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors">
                        <td className="px-5 py-2.5 min-w-[200px]">
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate max-w-[260px]">
                            {run.templateName}
                          </div>
                          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                            <span>{run.category}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">{new Date(run.createdAt).toLocaleDateString()}</span>
                            {run.isBaseline && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span>Baseline</span>
                              </>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {run.department}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] whitespace-nowrap">
                          <span className={`font-semibold ${verdictColor}`}>{verdictLabel}</span>
                          <span className="text-slate-400"> · {run.smtpCode}</span>
                        </td>
                        {isEditing ? (
                          <>
                            {(['recipientCount', 'openedCount', 'clickedCount', 'submittedCount', 'reportedCount'] as const).map((field) => (
                              <td key={field} className="px-2 py-1.5 text-right">
                                <input
                                  type="number"
                                  min={field === 'recipientCount' ? 1 : 0}
                                  value={editValues[field]}
                                  onChange={(e) =>
                                    setEditValues((p) => ({
                                      ...p,
                                      [field]: Math.max(field === 'recipientCount' ? 1 : 0, Number(e.target.value) || 0),
                                    }))
                                  }
                                  className="w-14 px-1.5 py-1 ui-radius-sm font-mono text-[11px] text-right bg-transparent border border-slate-300 dark:border-slate-700"
                                />
                              </td>
                            ))}
                            <td className="px-5 py-2.5 text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => handleSaveRunEdit(run.id)}
                                className="p-1 text-emerald-600 hover:text-emerald-500 mr-1"
                                title="Save"
                              >
                                <Check size={13} />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingRunId(null)}
                                className="p-1 text-slate-400 hover:text-slate-600"
                                title="Cancel"
                              >
                                <X size={13} />
                              </button>
                            </td>
                          </>
                        ) : (
                          <>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">{run.recipientCount}</td>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-500">{run.openedCount}</td>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-amber-600 dark:text-amber-400">{run.clickedCount}</td>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-red-600 dark:text-red-400">{run.submittedCount}</td>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-emerald-600 dark:text-emerald-400">{run.reportedCount}</td>
                            <td className="px-5 py-2.5 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1 mr-1.5 font-mono text-[10px]">
                                <button
                                  type="button"
                                  disabled={tickingRunId === run.id}
                                  onClick={() => handleQuickEngagementEvent(run.id, 'opened')}
                                  className="px-1.5 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-blue-600 dark:hover:text-blue-400 hover:border-blue-400/50 disabled:opacity-40"
                                  title="Record +1 recipient email open"
                                  aria-label={`Record open for ${run.campaignName}`}
                                >
                                  +O
                                </button>
                                <button
                                  type="button"
                                  disabled={tickingRunId === run.id}
                                  onClick={() => handleQuickEngagementEvent(run.id, 'clicked')}
                                  className="px-1.5 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-amber-600 dark:text-amber-400 hover:border-amber-400/60 disabled:opacity-40"
                                  title="Record +1 link click-through"
                                  aria-label={`Record click for ${run.campaignName}`}
                                >
                                  +C
                                </button>
                                <button
                                  type="button"
                                  disabled={tickingRunId === run.id}
                                  onClick={() => handleQuickEngagementEvent(run.id, 'submitted')}
                                  className="px-1.5 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-red-600 dark:text-red-400 hover:border-red-400/60 disabled:opacity-40"
                                  title="Record +1 simulated credential submission"
                                  aria-label={`Record submission for ${run.campaignName}`}
                                >
                                  +S
                                </button>
                                <button
                                  type="button"
                                  disabled={tickingRunId === run.id}
                                  onClick={() => handleQuickEngagementEvent(run.id, 'reported')}
                                  className="px-1.5 py-0.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-emerald-600 dark:text-emerald-400 hover:border-emerald-400/60 disabled:opacity-40"
                                  title="Record +1 user report to SOC"
                                  aria-label={`Record report for ${run.campaignName}`}
                                >
                                  +R
                                </button>
                              </div>
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingRunId(run.id);
                                  setEditValues({
                                    recipientCount: run.recipientCount,
                                    openedCount: run.openedCount,
                                    clickedCount: run.clickedCount,
                                    submittedCount: run.submittedCount,
                                    reportedCount: run.reportedCount,
                                  });
                                }}
                                className="p-1 text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 mr-1"
                                title="Update awareness outcomes"
                                aria-label={`Edit outcomes for ${run.templateName}`}
                              >
                                <Edit3 size={12} />
                              </button>
                              <button
                                type="button"
                                disabled={escalatingRunId === run.id}
                                onClick={() => handleEscalateRun(run)}
                                className="p-1 text-slate-400 hover:text-amber-600 dark:hover:text-amber-400 mr-1 disabled:opacity-40"
                                title="Escalate run to SOC Case & SIEM Syslog"
                                aria-label={`Escalate ${run.templateName} to SOC`}
                              >
                                {escalatingRunId === run.id ? (
                                  <Loader2 size={12} className="animate-spin" />
                                ) : (
                                  <Briefcase size={12} />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteRun(run.id)}
                                className="p-1 text-slate-400 hover:text-red-500"
                                title="Delete record"
                                aria-label={`Delete ${run.templateName}`}
                              >
                                <Trash2 size={12} />
                              </button>
                            </td>
                          </>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      <ExecutivePostureReportModal
        open={showExecReport}
        onClose={() => setShowExecReport(false)}
        range={range}
        includeBaseline={includeBaseline}
      />
    </div>
  );
}
