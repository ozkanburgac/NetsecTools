import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  FlaskConical,
  Loader2,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { clsx } from 'clsx';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';

// ============================================================================
// TYPES
// ============================================================================

type AlignmentSpikeProtocol = 'dmarc' | 'spf' | 'both';

interface AlignmentSpikeRule {
  id: string;
  name: string;
  enabled: boolean;
  domainPattern: string;
  protocol: AlignmentSpikeProtocol;
  windowMinutes: number;
  minSamples: number;
  failureRateThresholdPct: number;
  minFailureCount: number;
  spikeMultiplier: number;
  cooldownMinutes: number;
  severity: 'critical' | 'warning';
  channelIds: number[];
  dryRunOnly: boolean;
  lastTriggeredAt: number | null;
  triggerCount: number;
}

interface AlignmentSpikeAlertItem {
  id: string;
  ruleId: string;
  ruleName: string;
  domain: string;
  protocol: AlignmentSpikeProtocol;
  severity: 'critical' | 'warning';
  windowMinutes: number;
  totalEvents: number;
  dmarcFailures: number;
  spfFailures: number;
  failureRatePct: number;
  baselineRatePct: number;
  spikeRatio: number;
  topSources: Array<{ source: string; count: number }>;
  webhooksDispatched: number;
  webhooksSent: number;
  webhooksFailed: number;
  dryRun: boolean;
  summary: string;
  createdAt: number;
}

interface TrendBucket {
  label: string;
  total: number;
  dmarcFailures: number;
  spfFailures: number;
  dmarcFailPct: number;
  spfFailPct: number;
}

interface DomainBreakdownItem {
  domain: string;
  total: number;
  dmarcFailures: number;
  spfFailures: number;
  dmarcFailRatePct: number;
  spfFailRatePct: number;
}

interface WebhookChannelOption {
  id: number;
  name: string;
  provider: string;
  enabled: boolean;
  notifyOnAlignmentSpike: boolean;
}

interface SmtpAlignmentSpikePanelProps {
  channels: WebhookChannelOption[];
  onDeliveriesUpdated: () => void;
  onActiveRuleCountChange?: (count: number) => void;
  onJumpToChannels?: () => void;
}

// ============================================================================
// COMPONENT
// ============================================================================

export default function SmtpAlignmentSpikePanel({
  channels,
  onDeliveriesUpdated,
  onActiveRuleCountChange,
  onJumpToChannels,
}: SmtpAlignmentSpikePanelProps) {
  const { showToast } = useToast();

  const [windowMinutes, setWindowMinutes] = useState<number>(60);
  const [loading, setLoading] = useState<boolean>(true);
  const [evaluating, setEvaluating] = useState<boolean>(false);
  const [busyRuleId, setBusyRuleId] = useState<string | null>(null);
  const [showAddRule, setShowAddRule] = useState<boolean>(false);
  const [showIngestDrawer, setShowIngestDrawer] = useState<boolean>(false);
  const [savingRule, setSavingRule] = useState<boolean>(false);
  const [ingesting, setIngesting] = useState<boolean>(false);

  const [summary, setSummary] = useState({
    totalEvents: 0,
    dmarcFailures: 0,
    spfFailures: 0,
    dmarcFailRatePct: 0,
    spfFailRatePct: 0,
    activeRulesCount: 0,
    totalRulesCount: 0,
    recentAlertsCount: 0,
  });
  const [trendBuckets, setTrendBuckets] = useState<TrendBucket[]>([]);
  const [domainBreakdown, setDomainBreakdown] = useState<DomainBreakdownItem[]>([]);
  const [rules, setRules] = useState<AlignmentSpikeRule[]>([]);
  const [alerts, setAlerts] = useState<AlignmentSpikeAlertItem[]>([]);

  // New rule form
  const [ruleForm, setRuleForm] = useState({
    name: '',
    domainPattern: '*',
    protocol: 'dmarc' as AlignmentSpikeProtocol,
    windowMinutes: 60,
    minSamples: 5,
    failureRateThresholdPct: 20,
    minFailureCount: 3,
    spikeMultiplier: 2.0,
    cooldownMinutes: 30,
    severity: 'critical' as 'critical' | 'warning',
    channelIds: [] as number[],
    dryRunOnly: false,
  });

  // RUA / Gateway Alignment Batch Ingest Form
  const [ingestForm, setIngestForm] = useState({
    domain: 'corp.example.com',
    totalMessages: 20,
    dmarcFailures: 9,
    spfFailures: 7,
    sendingIp: '198.51.100.42',
    dryRun: true,
  });

  const loadOverview = useCallback(
    async (win = windowMinutes, silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await apiClient.get('/api/smtp/webhooks/alignment-spikes/overview', {
          params: { windowMinutes: win },
        });
        const data = res.data;
        if (data?.ok) {
          setSummary(data.summary);
          setTrendBuckets(data.trendBuckets || []);
          setDomainBreakdown(data.domainBreakdown || []);
          setRules(data.rules || []);
          setAlerts(data.alerts || []);
          onActiveRuleCountChange?.(data.summary?.activeRulesCount ?? 0);
        }
      } catch {
        if (!silent) showToast('Failed to load alignment spike detection telemetry.', 'error');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [windowMinutes, onActiveRuleCountChange, showToast]
  );

  useEffect(() => {
    loadOverview(windowMinutes);
  }, [windowMinutes, loadOverview]);

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRule(true);
    try {
      const res = await apiClient.post('/api/smtp/webhooks/alignment-spikes/rules', ruleForm);
      if (res.data?.overview) {
        setSummary(res.data.overview.summary);
        setRules(res.data.overview.rules || []);
        onActiveRuleCountChange?.(res.data.overview.summary?.activeRulesCount ?? 0);
      } else {
        loadOverview(windowMinutes, true);
      }
      setShowAddRule(false);
      setRuleForm({
        name: '',
        domainPattern: '*',
        protocol: 'dmarc',
        windowMinutes: 60,
        minSamples: 5,
        failureRateThresholdPct: 20,
        minFailureCount: 3,
        spikeMultiplier: 2.0,
        cooldownMinutes: 30,
        severity: 'critical',
        channelIds: [],
        dryRunOnly: false,
      });
      showToast('Created automated DMARC/SPF alignment spike rule.', 'success');
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not create spike rule.', 'error');
    } finally {
      setSavingRule(false);
    }
  };

  const handleToggleRule = async (rule: AlignmentSpikeRule) => {
    setBusyRuleId(rule.id);
    try {
      await apiClient.patch(`/api/smtp/webhooks/alignment-spikes/rules/${encodeURIComponent(rule.id)}`, {
        enabled: !rule.enabled,
      });
      showToast(`${rule.name} ${rule.enabled ? 'paused' : 'enabled'}.`, 'info');
      loadOverview(windowMinutes, true);
    } catch {
      showToast('Failed to update spike rule.', 'error');
    } finally {
      setBusyRuleId(null);
    }
  };

  const handleDeleteRule = async (rule: AlignmentSpikeRule) => {
    setBusyRuleId(rule.id);
    try {
      await apiClient.delete(`/api/smtp/webhooks/alignment-spikes/rules/${encodeURIComponent(rule.id)}`);
      showToast(`Deleted spike rule "${rule.name}".`, 'info');
      loadOverview(windowMinutes, true);
    } catch {
      showToast('Failed to delete spike rule.', 'error');
    } finally {
      setBusyRuleId(null);
    }
  };

  const handleTestRule = async (rule: AlignmentSpikeRule, dryRun: boolean) => {
    setBusyRuleId(rule.id);
    try {
      const res = await apiClient.post(
        `/api/smtp/webhooks/alignment-spikes/rules/${encodeURIComponent(rule.id)}/test`,
        { dryRun }
      );
      const count = res.data?.deliveries?.length ?? 0;
      if (count === 0) {
        showToast(
          'No active webhook channels subscribed to alignment spikes. Add or enable a webhook channel first.',
          'warning'
        );
      } else {
        showToast(
          dryRun
            ? `Generated ${count} alignment spike dry-run payload preview(s) in Delivery Log.`
            : `Dispatched live alignment spike test to ${count} webhook channel(s).`,
          'success'
        );
        onDeliveriesUpdated();
      }
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Rule test failed.', 'error');
    } finally {
      setBusyRuleId(null);
    }
  };

  const handleEvaluateNow = async (dryRun: boolean) => {
    setEvaluating(true);
    try {
      const res = await apiClient.post('/api/smtp/webhooks/alignment-spikes/evaluate', {
        windowMinutes,
        dryRun,
        forceBypassCooldown: true,
      });
      const triggered = res.data?.triggeredAlerts?.length ?? 0;
      if (res.data?.overview) {
        setSummary(res.data.overview.summary);
        setTrendBuckets(res.data.overview.trendBuckets || []);
        setDomainBreakdown(res.data.overview.domainBreakdown || []);
        setRules(res.data.overview.rules || []);
        setAlerts(res.data.overview.alerts || []);
      }
      if (triggered > 0) {
        onDeliveriesUpdated();
        showToast(
          `Detected ${triggered} alignment failure spike(s) and triggered webhook dispatch.`,
          'warning'
        );
      } else {
        showToast('Evaluated all active rules — no DMARC/SPF alignment spikes currently breaching thresholds.', 'success');
      }
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Evaluation failed.', 'error');
    } finally {
      setEvaluating(false);
    }
  };

  const handleIngestBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setIngesting(true);
    try {
      const res = await apiClient.post('/api/smtp/webhooks/alignment-spikes/ingest', {
        ...ingestForm,
        windowMinutes,
        forceBypassCooldown: true,
      });
      const triggered = res.data?.triggeredAlerts?.length ?? 0;
      if (res.data?.overview) {
        setSummary(res.data.overview.summary);
        setTrendBuckets(res.data.overview.trendBuckets || []);
        setDomainBreakdown(res.data.overview.domainBreakdown || []);
        setRules(res.data.overview.rules || []);
        setAlerts(res.data.overview.alerts || []);
      }
      if (triggered > 0) {
        onDeliveriesUpdated();
        showToast(
          `Ingested ${res.data?.recordedCount} alignment events — triggered ${triggered} spike alert(s) & webhook dispatch!`,
          'warning'
        );
      } else {
        showToast(`Ingested ${res.data?.recordedCount} alignment events (below spike thresholds).`, 'success');
      }
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to ingest alignment telemetry.', 'error');
    } finally {
      setIngesting(false);
    }
  };

  const handleClearAlerts = async () => {
    try {
      await apiClient.delete('/api/smtp/webhooks/alignment-spikes/alerts');
      showToast('Cleared alignment spike alert history.', 'info');
      loadOverview(windowMinutes, true);
    } catch {
      showToast('Could not clear alert history.', 'error');
    }
  };

  const toggleRuleChannel = (id: number) => {
    setRuleForm((prev) => ({
      ...prev,
      channelIds: prev.channelIds.includes(id)
        ? prev.channelIds.filter((c) => c !== id)
        : [...prev.channelIds, id],
    }));
  };

  const activeAlignedChannels = channels.filter((c) => c.enabled && c.notifyOnAlignmentSpike);

  return (
    <div data-testid="smtp-alignment-spike-panel" className="space-y-5">
      {/* Header & Controls */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Radio size={15} className="ui-accent-text" />
              <span>DMARC &amp; SPF Policy Alignment Failure Spike Rules</span>
            </h4>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Automatically monitor rolling DMARC &amp; SPF alignment failure rates from simulator runs, automated test suites, and ingested gateway telemetry — firing Slack, Teams, PagerDuty, or HMAC-signed JSON webhooks on spikes.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={windowMinutes}
              onChange={(e) => setWindowMinutes(Number(e.target.value))}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-mono border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
              aria-label="Rolling telemetry window"
            >
              <option value={15}>Window: 15m</option>
              <option value={60}>Window: 1h</option>
              <option value={360}>Window: 6h</option>
              <option value={1440}>Window: 24h</option>
            </select>

            <button
              type="button"
              data-testid="alignment-ingest-toggle"
              onClick={() => setShowIngestDrawer((v) => !v)}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5"
            >
              <Upload size={12} />
              <span>Ingest RUA / Burst</span>
            </button>

            <button
              type="button"
              data-testid="alignment-evaluate-now-btn"
              disabled={evaluating}
              onClick={() => handleEvaluateNow(false)}
              className="px-2.5 py-1.5 ui-radius-sm text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              {evaluating ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
              <span>Evaluate Now</span>
            </button>

            <button
              type="button"
              data-testid="add-alignment-spike-rule-btn"
              onClick={() => setShowAddRule((v) => !v)}
              className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Plus size={13} />
              <span>Add Spike Rule</span>
            </button>
          </div>
        </div>

        {/* Channel Subscription Status Banner */}
        {activeAlignedChannels.length === 0 && (
          <div className="p-3 ui-radius-sm bg-amber-500/10 border border-amber-500/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-amber-800 dark:text-amber-200">
            <div className="flex items-center gap-2">
              <AlertTriangle size={14} className="shrink-0" />
              <span>
                No active webhook channels are currently subscribed to alignment spike alerts. Add a Slack, Teams, PagerDuty, or Custom HMAC webhook channel to receive notifications.
              </span>
            </div>
            {onJumpToChannels && (
              <button
                type="button"
                onClick={onJumpToChannels}
                className="px-2.5 py-1 ui-radius-sm bg-amber-600 text-white text-[11px] font-semibold whitespace-nowrap self-start sm:self-auto"
              >
                Configure Webhook Channel
              </button>
            )}
          </div>
        )}

        {/* Create Spike Rule Form */}
        {showAddRule && (
          <form
            onSubmit={handleCreateRule}
            className="pt-4 border-t border-slate-200/70 dark:border-slate-800 space-y-4 text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Create Automated DMARC / SPF Alignment Spike Rule
              </span>
              <button
                type="button"
                onClick={() => setShowAddRule(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X size={14} />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-500 mb-1">Rule Name</label>
                <input
                  required
                  value={ruleForm.name}
                  onChange={(e) => setRuleForm((p) => ({ ...p, name: e.target.value }))}
                  placeholder="e.g. Executive Domain DMARC Reject Surge"
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Domain Scope (* or *.domain.com)</label>
                <input
                  value={ruleForm.domainPattern}
                  onChange={(e) => setRuleForm((p) => ({ ...p, domainPattern: e.target.value }))}
                  placeholder="*"
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Protocol Trigger</label>
                <select
                  value={ruleForm.protocol}
                  onChange={(e) => setRuleForm((p) => ({ ...p, protocol: e.target.value as AlignmentSpikeProtocol }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="dmarc">DMARC Alignment Failures</option>
                  <option value="spf">SPF Alignment Failures</option>
                  <option value="both">Combined DMARC + SPF</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Failure Rate (&ge; %)</label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  step={1}
                  value={ruleForm.failureRateThresholdPct}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, failureRateThresholdPct: Number(e.target.value) || 20 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Min Failures</label>
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={ruleForm.minFailureCount}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, minFailureCount: Number(e.target.value) || 3 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Min Samples</label>
                <input
                  type="number"
                  min={1}
                  max={5000}
                  value={ruleForm.minSamples}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, minSamples: Number(e.target.value) || 5 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Window (min)</label>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={ruleForm.windowMinutes}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, windowMinutes: Number(e.target.value) || 60 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Baseline Surge (x)</label>
                <input
                  type="number"
                  min={0}
                  max={20}
                  step={0.5}
                  value={ruleForm.spikeMultiplier}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, spikeMultiplier: Number(e.target.value) }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Cooldown (min)</label>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={ruleForm.cooldownMinutes}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, cooldownMinutes: Number(e.target.value) || 30 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-center">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Alert Severity</label>
                <select
                  value={ruleForm.severity}
                  onChange={(e) =>
                    setRuleForm((p) => ({ ...p, severity: e.target.value as 'critical' | 'warning' }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                >
                  <option value="critical">Critical (Immediate Escalation)</option>
                  <option value="warning">Warning (SOC Triage)</option>
                </select>
              </div>

              <div className="md:col-span-2 flex items-center gap-4 pt-4 flex-wrap">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ruleForm.dryRunOnly}
                    onChange={(e) => setRuleForm((p) => ({ ...p, dryRunOnly: e.target.checked }))}
                    className="rounded"
                  />
                  <span>Dry-run safe mode (record payloads without external POST)</span>
                </label>
              </div>
            </div>

            {/* Optional Target Channel Restriction */}
            {channels.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] text-slate-500">
                  Target Webhook Channels ({ruleForm.channelIds.length === 0 ? 'All alignment-enabled channels' : `${ruleForm.channelIds.length} selected`})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {channels.map((ch) => {
                    const selected = ruleForm.channelIds.includes(ch.id);
                    return (
                      <button
                        key={ch.id}
                        type="button"
                        onClick={() => toggleRuleChannel(ch.id)}
                        className={clsx(
                          'px-2.5 py-1 ui-radius-sm border text-[11px] transition-colors',
                          selected
                            ? 'ui-accent-border ui-accent-soft font-semibold'
                            : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                        )}
                      >
                        {ch.name} ({ch.provider})
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddRule(false)}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingRule}
                className="px-4 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                {savingRule && <Loader2 size={12} className="animate-spin" />}
                <span>Save Spike Rule</span>
              </button>
            </div>
          </form>
        )}

        {/* RUA / Gateway Alignment Telemetry Batch Ingest Form */}
        {showIngestDrawer && (
          <form
            onSubmit={handleIngestBatch}
            className="pt-4 border-t border-slate-200/70 dark:border-slate-800 space-y-3 text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Ingest DMARC / SPF Alignment Batch (Gateway Telemetry / RUA Burst Test)
              </span>
              <button
                type="button"
                onClick={() => setShowIngestDrawer(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X size={14} />
              </button>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-6 gap-3 items-end">
              <div className="col-span-2">
                <label className="block text-[11px] text-slate-500 mb-1">Domain</label>
                <input
                  required
                  value={ingestForm.domain}
                  onChange={(e) => setIngestForm((p) => ({ ...p, domain: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Total Msgs</label>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={ingestForm.totalMessages}
                  onChange={(e) => setIngestForm((p) => ({ ...p, totalMessages: Number(e.target.value) || 10 }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">DMARC Fails</label>
                <input
                  type="number"
                  min={0}
                  max={200}
                  value={ingestForm.dmarcFailures}
                  onChange={(e) => setIngestForm((p) => ({ ...p, dmarcFailures: Number(e.target.value) || 0 }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">SPF Fails</label>
                <input
                  type="number"
                  min={0}
                  max={200}
                  value={ingestForm.spfFailures}
                  onChange={(e) => setIngestForm((p) => ({ ...p, spfFailures: Number(e.target.value) || 0 }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Source IP</label>
                <input
                  value={ingestForm.sendingIp}
                  onChange={(e) => setIngestForm((p) => ({ ...p, sendingIp: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>
            <div className="flex items-center justify-between flex-wrap gap-2">
              <label className="inline-flex items-center gap-2 cursor-pointer text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={ingestForm.dryRun}
                  onChange={(e) => setIngestForm((p) => ({ ...p, dryRun: e.target.checked }))}
                  className="rounded"
                />
                <span>Dry-run webhook dispatch (log formatted payloads without external HTTP POST)</span>
              </label>
              <button
                type="submit"
                disabled={ingesting}
                className="px-3.5 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                {ingesting ? <Loader2 size={12} className="animate-spin" /> : <Upload size={12} />}
                <span>Ingest &amp; Evaluate Rules</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="ui-surface-card p-4 space-y-1">
          <div className="text-[11px] text-slate-500">DMARC Alignment Failure Rate</div>
          <div
            className={clsx(
              'text-2xl font-bold font-mono',
              summary.dmarcFailRatePct >= 20
                ? 'text-rose-600 dark:text-rose-400'
                : 'text-emerald-600 dark:text-emerald-400'
            )}
          >
            {summary.dmarcFailRatePct.toFixed(1)}%
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {summary.dmarcFailures}/{summary.totalEvents} failed ({windowMinutes}m)
          </div>
        </div>

        <div className="ui-surface-card p-4 space-y-1">
          <div className="text-[11px] text-slate-500">SPF Alignment Failure Rate</div>
          <div
            className={clsx(
              'text-2xl font-bold font-mono',
              summary.spfFailRatePct >= 25
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-emerald-600 dark:text-emerald-400'
            )}
          >
            {summary.spfFailRatePct.toFixed(1)}%
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {summary.spfFailures}/{summary.totalEvents} failed ({windowMinutes}m)
          </div>
        </div>

        <div className="ui-surface-card p-4 space-y-1">
          <div className="text-[11px] text-slate-500">Active Spike Rules</div>
          <div className="text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
            {summary.activeRulesCount}
            <span className="text-xs font-normal text-slate-500"> / {summary.totalRulesCount}</span>
          </div>
          <div className="text-[11px] text-slate-500">
            {activeAlignedChannels.length} webhook channel(s) subscribed
          </div>
        </div>

        <div className="ui-surface-card p-4 space-y-1">
          <div className="text-[11px] text-slate-500">Spike Alerts (24h)</div>
          <div
            className={clsx(
              'text-2xl font-bold font-mono',
              summary.recentAlertsCount > 0
                ? 'text-rose-600 dark:text-rose-400'
                : 'text-slate-900 dark:text-slate-100'
            )}
          >
            {summary.recentAlertsCount}
          </div>
          <div className="text-[11px] text-slate-500">Auto-dispatched on breach</div>
        </div>
      </div>

      {/* Trend Chart + Domain Failure Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 ui-surface-card p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h5 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Activity size={14} className="ui-accent-text" />
              <span>Rolling Alignment Failures ({windowMinutes}m)</span>
            </h5>
            <button
              type="button"
              onClick={() => loadOverview(windowMinutes, true)}
              className="text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-1"
            >
              <RefreshCw size={11} />
              <span>Refresh</span>
            </button>
          </div>

          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trendBuckets} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: 8,
                    fontSize: 11,
                    color: '#f8fafc',
                  }}
                />
                <Bar dataKey="dmarcFailures" name="DMARC Fail" fill="#f43f5e" radius={[3, 3, 0, 0]} />
                <Bar dataKey="spfFailures" name="SPF Fail" fill="#f59e0b" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-5 ui-surface-card p-4 space-y-3">
          <h5 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Per-Domain Alignment Health ({windowMinutes}m)
          </h5>
          {domainBreakdown.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No alignment evaluations recorded in this window yet. Run a Record Studio simulation or ingest a telemetry batch above.
            </div>
          ) : (
            <div className="divide-y divide-slate-200/70 dark:divide-slate-800 max-h-44 overflow-y-auto text-xs">
              {domainBreakdown.map((d) => (
                <div key={d.domain} className="py-2 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {d.domain}
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono">{d.total} evaluations</div>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px] shrink-0">
                    <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-700 dark:text-rose-300">
                      DMARC {d.dmarcFailRatePct}%
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-300">
                      SPF {d.spfFailRatePct}%
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Configured Alignment Spike Rules */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800 flex items-center justify-between">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Configured Spike Detection Rules ({rules.length})
          </div>
          <span className="text-[11px] text-slate-400">
            Evaluated automatically on DMARC/SPF simulations, automated reports, and gateway telemetry ingests
          </span>
        </div>

        {loading && rules.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 inline-flex items-center justify-center w-full gap-2">
            <Loader2 size={14} className="animate-spin" />
            <span>Loading spike rules…</span>
          </div>
        ) : rules.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No alignment spike rules configured. Click &ldquo;Add Spike Rule&rdquo; to create one.
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {rules.map((r) => {
              const busy = busyRuleId === r.id;
              return (
                <div
                  key={r.id}
                  className="px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={clsx(
                          'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                          r.severity === 'critical'
                            ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30'
                            : 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30'
                        )}
                      >
                        {r.severity}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 font-mono text-[10px] uppercase">
                        {r.protocol === 'both' ? 'DMARC + SPF' : r.protocol}
                      </span>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">{r.name}</span>
                      <span
                        className={clsx(
                          'text-[11px] font-medium inline-flex items-center gap-1',
                          r.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                        )}
                      >
                        <span
                          className={clsx(
                            'w-1.5 h-1.5 rounded-full',
                            r.enabled ? 'bg-emerald-500' : 'bg-slate-400'
                          )}
                        />
                        {r.enabled ? 'Active' : 'Paused'}
                      </span>
                      {r.dryRunOnly && (
                        <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-700 dark:text-sky-300 text-[10px] font-mono">
                          DRY-RUN ONLY
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-2 flex-wrap text-[11px] text-slate-500 font-mono">
                      <span>Domain: {r.domainPattern}</span>
                      <span>·</span>
                      <span>
                        Trigger: &ge;{r.failureRateThresholdPct}% (&ge;{r.minFailureCount} fails / {r.windowMinutes}m)
                      </span>
                      {r.spikeMultiplier > 0 && (
                        <>
                          <span>·</span>
                          <span>or {r.spikeMultiplier}x baseline</span>
                        </>
                      )}
                      <span>·</span>
                      <span>Cooldown: {r.cooldownMinutes}m</span>
                      <span>·</span>
                      <span>Fired: {r.triggerCount}x</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap shrink-0">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleTestRule(r, true)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 disabled:opacity-50"
                      title="Preview spike alert webhook payload without sending external HTTP requests"
                    >
                      <Eye size={12} />
                      <span>Dry-Run</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleTestRule(r, false)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 disabled:opacity-50"
                      title="Dispatch live test spike alert to subscribed webhook channels"
                    >
                      {busy ? <Loader2 size={12} className="animate-spin" /> : <Send size={12} />}
                      <span>Test Live</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleToggleRule(r)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                    >
                      {r.enabled ? 'Pause' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleDeleteRule(r)}
                      className="p-1.5 ui-radius-sm text-slate-400 hover:text-rose-600 disabled:opacity-50"
                      aria-label={`Delete rule ${r.name}`}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Triggered Alignment Spike Alerts History */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800 flex items-center justify-between">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <ShieldAlert size={15} className="text-rose-500" />
            <span>Detected Alignment Spike Alerts ({alerts.length})</span>
          </div>
          {alerts.length > 0 && (
            <button
              type="button"
              onClick={handleClearAlerts}
              className="text-[11px] text-slate-500 hover:text-rose-600"
            >
              Clear history
            </button>
          )}
        </div>

        {alerts.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No DMARC or SPF alignment failure spikes have triggered yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {alerts.map((a) => (
              <div key={a.id} className="px-5 py-3.5 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className={clsx(
                        'px-2 py-0.5 text-[10px] font-semibold uppercase ui-radius-sm border',
                        a.severity === 'critical'
                          ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30'
                          : 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30'
                      )}
                    >
                      {a.severity}
                    </span>
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {a.domain}
                    </span>
                    <span className="text-slate-500">· {a.ruleName}</span>
                  </div>

                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    {a.dryRun ? (
                      <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                        <FlaskConical size={11} />
                        Dry-Run ({a.webhooksDispatched})
                      </span>
                    ) : a.webhooksSent > 0 ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 size={11} />
                        {a.webhooksSent}/{a.webhooksDispatched} Webhooks Sent
                      </span>
                    ) : (
                      <span className="text-slate-400">
                        {a.webhooksDispatched === 0 ? '0 channels subscribed' : `${a.webhooksFailed} failed`}
                      </span>
                    )}
                    <span className="text-slate-400">
                      {new Date(a.createdAt).toLocaleTimeString([], { hour12: false })}
                    </span>
                  </div>
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-400">{a.summary}</p>
                {a.topSources.length > 0 && (
                  <div className="text-[10px] font-mono text-slate-500">
                    Top failing sources:{' '}
                    {a.topSources.map((s) => `${s.source} (${s.count})`).join(', ')}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
