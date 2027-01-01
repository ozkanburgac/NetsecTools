import React, { useState, useEffect, useCallback } from 'react';
import {
  Bell,
  Plus,
  Trash2,
  Send,
  Eye,
  CheckCircle2,
  XCircle,
  FlaskConical,
  Loader2,
  RefreshCw,
  ShieldCheck,
  ChevronDown,
  ChevronRight,
  X,
  Radio,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';
import SmtpAlignmentSpikePanel from './SmtpAlignmentSpikePanel';

export type WebhookProvider = 'slack' | 'teams' | 'pagerduty' | 'custom';

interface WebhookChannelItem {
  id: number;
  name: string;
  provider: WebhookProvider;
  webhookUrlMasked: string;
  hasRoutingKey: boolean;
  routingKeyMasked: string;
  hasSigningSecret?: boolean;
  signingSecretMasked?: string;
  enabled: boolean;
  ctrThreshold: number;
  captureThreshold: number;
  notifyOnBypass: boolean;
  notifyOnAlignmentSpike: boolean;
  dmarcSpikeThreshold: number;
  spfSpikeThreshold: number;
  departments: string[];
  createdAt: number;
  updatedAt: number;
}

interface WebhookDeliveryItem {
  id: number;
  channelId: number;
  channelName: string;
  provider: WebhookProvider;
  eventType:
    | 'high_capture_rate'
    | 'high_click_through'
    | 'gateway_bypass'
    | 'posture_drift'
    | 'dmarc_alignment_spike'
    | 'spf_alignment_spike'
    | 'combined_auth_spike'
    | 'test_notification';
  severity: 'critical' | 'warning' | 'info';
  department: string;
  campaignName: string;
  summary: string;
  status: 'sent' | 'failed' | 'dry_run';
  httpStatus: number | null;
  latencyMs: number;
  errorMessage: string | null;
  payloadPreview: string;
  createdAt: number;
}

interface SmtpWebhookPanelProps {
  availableDepartments: string[];
  refreshTrigger: number;
  onEnabledCountChange?: (count: number) => void;
}

const DEFAULT_DEPARTMENTS = [
  'Finance',
  'Sales',
  'Engineering',
  'HR',
  'Operations',
  'Executive',
  'IT Support',
  'Security',
];

const PROVIDER_META: Record<
  WebhookProvider,
  { label: string; format: string; urlPlaceholder: string; defaultUrl?: string }
> = {
  slack: {
    label: 'Slack',
    format: 'Block Kit JSON',
    urlPlaceholder: 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX',
  },
  teams: {
    label: 'Microsoft Teams',
    format: 'AdaptiveCard v1.4',
    urlPlaceholder: 'https://tenant.webhook.office.com/webhookb2/.../IncomingWebhook/...',
  },
  pagerduty: {
    label: 'PagerDuty',
    format: 'Events API v2',
    urlPlaceholder: 'https://events.pagerduty.com/v2/enqueue',
    defaultUrl: 'https://events.pagerduty.com/v2/enqueue',
  },
  custom: {
    label: 'Custom JSON',
    format: 'HMAC-SHA256 Signed',
    urlPlaceholder: 'https://soar.example.com/webhooks/smtp-alerts',
  },
};

const EVENT_LABELS: Record<WebhookDeliveryItem['eventType'], string> = {
  high_capture_rate: 'High Submission Rate',
  high_click_through: 'High Click-Through',
  gateway_bypass: 'Gateway Bypass',
  posture_drift: 'DNS Posture Drift',
  dmarc_alignment_spike: 'DMARC Alignment Spike',
  spf_alignment_spike: 'SPF Alignment Spike',
  combined_auth_spike: 'DMARC + SPF Alignment Spike',
  test_notification: 'Connectivity Test',
};

export default function SmtpWebhookPanel({
  availableDepartments,
  refreshTrigger,
  onEnabledCountChange,
}: SmtpWebhookPanelProps) {
  const { showToast } = useToast();
  const [subView, setSubView] = useState<'spikes' | 'channels'>('spikes');
  const [activeSpikeRuleCount, setActiveSpikeRuleCount] = useState<number>(0);
  const [channels, setChannels] = useState<WebhookChannelItem[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [showAddForm, setShowAddForm] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const [busyChannelId, setBusyChannelId] = useState<number | null>(null);
  const [expandedDeliveryId, setExpandedDeliveryId] = useState<number | null>(null);

  const [form, setForm] = useState({
    name: '',
    provider: 'slack' as WebhookProvider,
    webhookUrl: '',
    routingKey: '',
    signingSecret: '',
    ctrThreshold: 15,
    captureThreshold: 5,
    notifyOnBypass: false,
    notifyOnAlignmentSpike: true,
    departments: [] as string[],
  });

  const departmentChoices = Array.from(
    new Set([...(availableDepartments || []), ...DEFAULT_DEPARTMENTS])
  );

  const fetchWebhooks = useCallback(
    async (silent = false) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      try {
        const res = await apiClient.get('/api/smtp/webhooks', { params: { limit: 40 } });
        const nextChannels: WebhookChannelItem[] = res.data?.channels || [];
        const nextDeliveries: WebhookDeliveryItem[] = res.data?.deliveries || [];
        setChannels(nextChannels);
        setDeliveries(nextDeliveries);
        onEnabledCountChange?.(nextChannels.filter((c) => c.enabled).length);
      } catch (err: any) {
        if (!silent) {
          showToast(err?.response?.data?.error || 'Failed to load webhook alert channels.', 'error');
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [onEnabledCountChange, showToast]
  );

  useEffect(() => {
    fetchWebhooks(channels.length > 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTrigger]);

  const handleProviderChange = (provider: WebhookProvider) => {
    setForm((prev) => ({
      ...prev,
      provider,
      webhookUrl:
        provider === 'pagerduty'
          ? PROVIDER_META.pagerduty.defaultUrl || ''
          : prev.provider === 'pagerduty'
          ? ''
          : prev.webhookUrl,
    }));
  };

  const toggleDepartment = (dept: string) => {
    setForm((prev) => ({
      ...prev,
      departments: prev.departments.includes(dept)
        ? prev.departments.filter((d) => d !== dept)
        : [...prev.departments, dept],
    }));
  };

  const handleCreateChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await apiClient.post('/api/smtp/webhooks', {
        name: form.name,
        provider: form.provider,
        webhookUrl: form.webhookUrl,
        routingKey: form.provider === 'pagerduty' ? form.routingKey : '',
        signingSecret: form.provider === 'custom' ? form.signingSecret : '',
        ctrThreshold: Number(form.ctrThreshold),
        captureThreshold: Number(form.captureThreshold),
        notifyOnBypass: form.notifyOnBypass,
        notifyOnAlignmentSpike: form.notifyOnAlignmentSpike,
        departments: form.departments,
      });
      setForm({
        name: '',
        provider: 'slack',
        webhookUrl: '',
        routingKey: '',
        signingSecret: '',
        ctrThreshold: 15,
        captureThreshold: 5,
        notifyOnBypass: false,
        notifyOnAlignmentSpike: true,
        departments: [],
      });
      setShowAddForm(false);
      showToast('Webhook alert channel configured.', 'success');
      fetchWebhooks(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not create webhook channel.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (ch: WebhookChannelItem) => {
    setBusyChannelId(ch.id);
    try {
      await apiClient.patch(`/api/smtp/webhooks/${ch.id}`, { enabled: !ch.enabled });
      showToast(`${ch.name} ${ch.enabled ? 'paused' : 'enabled'}.`, 'info');
      fetchWebhooks(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to update channel state.', 'error');
    } finally {
      setBusyChannelId(null);
    }
  };

  const handleDeleteChannel = async (ch: WebhookChannelItem) => {
    setBusyChannelId(ch.id);
    try {
      await apiClient.delete(`/api/smtp/webhooks/${ch.id}`);
      showToast(`Removed webhook channel "${ch.name}".`, 'info');
      fetchWebhooks(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to remove channel.', 'error');
    } finally {
      setBusyChannelId(null);
    }
  };

  const handleTestChannel = async (ch: WebhookChannelItem, dryRun: boolean) => {
    setBusyChannelId(ch.id);
    try {
      const res = await apiClient.post(`/api/smtp/webhooks/${ch.id}/test`, { dryRun });
      const delivery: WebhookDeliveryItem | undefined = res.data?.delivery;
      if (delivery) {
        setExpandedDeliveryId(delivery.id);
        if (delivery.status === 'dry_run') {
          showToast(`Generated ${PROVIDER_META[ch.provider].label} payload preview.`, 'success');
        } else if (delivery.status === 'sent') {
          showToast(
            `Test alert delivered to ${ch.name} (HTTP ${delivery.httpStatus ?? 200}).`,
            'success'
          );
        } else {
          showToast(
            `Delivery to ${ch.name} failed: ${delivery.errorMessage || 'Check webhook URL.'}`,
            'error'
          );
        }
      }
      fetchWebhooks(true);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Webhook test failed.', 'error');
    } finally {
      setBusyChannelId(null);
    }
  };

  const handleClearDeliveries = async () => {
    try {
      const res = await apiClient.delete('/api/smtp/webhooks/deliveries');
      showToast(`Cleared ${res.data?.removed ?? 0} delivery log entries.`, 'info');
      fetchWebhooks(true);
    } catch {
      showToast('Could not clear delivery history.', 'error');
    }
  };

  const enabledCount = channels.filter((c) => c.enabled).length;

  return (
    <div data-testid="smtp-webhook-panel" className="space-y-6">
      {/* Sub-Mode Bar: Alignment Failure Spike Rules vs Webhook Channels */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-1 p-1 ui-surface-card">
          <button
            type="button"
            data-testid="webhook-subtab-spikes"
            onClick={() => setSubView('spikes')}
            className={`px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
              subView === 'spikes'
                ? 'ui-accent-solid font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Radio size={13} />
            <span>
              DMARC &amp; SPF Spike Rules{activeSpikeRuleCount > 0 ? ` (${activeSpikeRuleCount})` : ''}
            </span>
          </button>
          <button
            type="button"
            data-testid="webhook-subtab-channels"
            onClick={() => setSubView('channels')}
            className={`px-3 py-1.5 ui-radius-sm text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
              subView === 'channels'
                ? 'ui-accent-solid font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Bell size={13} />
            <span>
              Webhook Channels &amp; Delivery Log ({enabledCount}/{channels.length})
            </span>
          </button>
        </div>
      </div>

      {subView === 'spikes' && (
        <SmtpAlignmentSpikePanel
          channels={channels}
          onDeliveriesUpdated={() => fetchWebhooks(true)}
          onActiveRuleCountChange={setActiveSpikeRuleCount}
          onJumpToChannels={() => {
            setSubView('channels');
            setShowAddForm(true);
          }}
        />
      )}

      {subView === 'channels' && (
      <>
      {/* Header & Add Channel Controls */}
      <div className="ui-surface-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Bell size={15} className="ui-accent-text" />
              <span>Outbound Security Alert Webhooks</span>
            </h4>
            <div className="flex items-center gap-2 text-xs text-slate-500 flex-wrap">
              <span>Notify Slack, Microsoft Teams, PagerDuty, or Custom HMAC JSON endpoints on DMARC/SPF alignment spikes and awareness drill breaches</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {enabledCount} active / {channels.length} total
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <button
              type="button"
              onClick={() => fetchWebhooks(true)}
              disabled={refreshing}
              className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="Refresh webhook channels"
              title="Refresh"
            >
              <RefreshCw size={13} className={refreshing ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              data-testid="add-webhook-channel-btn"
              onClick={() => setShowAddForm((v) => !v)}
              className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus size={13} />
              <span>Add Webhook</span>
            </button>
          </div>
        </div>

        <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center gap-2 text-[11px] text-slate-500">
          <ShieldCheck size={13} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span>
            HTTPS-only outbound policy with private-network SSRF protection. Payloads transmit aggregate rate metrics only — never credentials or PII.
          </span>
        </div>

        {/* Add Webhook Form */}
        {showAddForm && (
          <form
            onSubmit={handleCreateChannel}
            className="pt-4 border-t border-slate-200/70 dark:border-slate-800/80 space-y-4 text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Configure Outbound Notification Channel
              </span>
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                aria-label="Close webhook form"
              >
                <X size={14} />
              </button>
            </div>

            {/* Provider Selector */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {(['slack', 'teams', 'pagerduty', 'custom'] as const).map((p) => {
                const active = form.provider === p;
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() => handleProviderChange(p)}
                    className={`px-3 py-2.5 ui-radius-sm border text-left transition-colors ${
                      active
                        ? 'ui-accent-border ui-accent-soft'
                        : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {PROVIDER_META[p].label}
                    </div>
                    <div className="text-[11px] text-slate-500">{PROVIDER_META[p].format}</div>
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">Channel Name</label>
                <input
                  required
                  placeholder={
                    form.provider === 'slack'
                      ? 'SOC Email Alerts (#sec-ops)'
                      : form.provider === 'teams'
                      ? 'Security Operations Teams Channel'
                      : form.provider === 'pagerduty'
                      ? 'PagerDuty Critical Incident Escalation'
                      : 'SOAR / Splunk Alignment Webhook'
                  }
                  value={form.name}
                  onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-500 mb-1">
                  {form.provider === 'pagerduty' ? 'Events API v2 Endpoint (HTTPS)' : 'Incoming Webhook URL (HTTPS)'}
                </label>
                <input
                  required
                  type="url"
                  placeholder={PROVIDER_META[form.provider].urlPlaceholder}
                  value={form.webhookUrl}
                  onChange={(e) => setForm((p) => ({ ...p, webhookUrl: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            </div>

            {form.provider === 'pagerduty' && (
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">
                  PagerDuty Integration / Routing Key
                </label>
                <input
                  required
                  type="password"
                  placeholder="32-character PagerDuty Events API v2 routing key"
                  value={form.routingKey}
                  onChange={(e) => setForm((p) => ({ ...p, routingKey: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            )}

            {form.provider === 'custom' && (
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">
                  Optional HMAC-SHA256 Signing Secret (sent via X-NetSec-Signature header)
                </label>
                <input
                  type="password"
                  placeholder="Optional shared secret for cryptographic webhook verification"
                  value={form.signingSecret}
                  onChange={(e) => setForm((p) => ({ ...p, signingSecret: e.target.value }))}
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono text-[11px] bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>
            )}

            {/* Threshold Triggers */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
              <div>
                <label className="block text-[11px] text-slate-500 mb-1">
                  High Credential Submission Alert (&ge; %)
                </label>
                <input
                  type="number"
                  min={0.1}
                  max={100}
                  step={0.5}
                  value={form.captureThreshold}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, captureThreshold: Number(e.target.value) || 5 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono tabular-nums bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-500 mb-1">
                  High-Risk Click-Through Alert (&ge; %)
                </label>
                <input
                  type="number"
                  min={0.1}
                  max={100}
                  step={0.5}
                  value={form.ctrThreshold}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, ctrThreshold: Number(e.target.value) || 15 }))
                  }
                  className="w-full px-2.5 py-1.5 ui-radius-sm font-mono tabular-nums bg-transparent border border-slate-200 dark:border-slate-700"
                />
              </div>

              <div className="space-y-1.5">
                <label className="inline-flex items-center gap-2 cursor-pointer select-none text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={form.notifyOnAlignmentSpike}
                    onChange={(e) => setForm((p) => ({ ...p, notifyOnAlignmentSpike: e.target.checked }))}
                    className="rounded border-slate-300 dark:border-slate-700"
                  />
                  <span>Receive DMARC &amp; SPF alignment spike alerts</span>
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer select-none text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={form.notifyOnBypass}
                    onChange={(e) => setForm((p) => ({ ...p, notifyOnBypass: e.target.checked }))}
                    className="rounded border-slate-300 dark:border-slate-700"
                  />
                  <span>Also alert on mail gateway bypass (SMTP 250 / ALLOW)</span>
                </label>
              </div>
            </div>

            {/* Department Scope */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-slate-500">
                <span>
                  Department Scope ({form.departments.length === 0 ? 'All Departments' : `${form.departments.length} selected`})
                </span>
                {form.departments.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setForm((p) => ({ ...p, departments: [] }))}
                    className="ui-accent-text hover:underline"
                  >
                    Reset to All
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {departmentChoices.map((dept) => {
                  const selected = form.departments.includes(dept);
                  return (
                    <button
                      key={dept}
                      type="button"
                      onClick={() => toggleDepartment(dept)}
                      className={`px-2.5 py-1 ui-radius-sm border text-[11px] transition-colors whitespace-nowrap ${
                        selected
                          ? 'ui-accent-border ui-accent-soft font-semibold'
                          : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      {dept}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                {saving && <Loader2 size={12} className="animate-spin" />}
                <span>Save Webhook Channel</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Configured Channels List */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Configured Alert Channels ({channels.length})
          </div>
          <span className="text-[11px] text-slate-400">
            Evaluated automatically on simulation runs and awareness drill updates
          </span>
        </div>

        {loading && channels.length === 0 ? (
          <div className="p-8 flex items-center justify-center gap-2 text-xs text-slate-500">
            <Loader2 size={14} className="animate-spin" />
            <span>Loading webhook channels...</span>
          </div>
        ) : channels.length === 0 ? (
          <div className="p-8 text-center space-y-2.5 text-xs text-slate-500">
            <Bell size={22} className="mx-auto opacity-35" />
            <div className="font-semibold text-slate-800 dark:text-slate-200">
              No outbound webhook channels configured
            </div>
            <p className="max-w-md mx-auto">
              Connect Slack, Microsoft Teams, or PagerDuty to receive real-time alerts when awareness drills exceed click-through or simulated credential submission thresholds.
            </p>
            <button
              type="button"
              onClick={() => setShowAddForm(true)}
              className="px-3.5 py-1.5 ui-radius-sm ui-accent-solid font-semibold inline-flex items-center gap-1.5"
            >
              <Plus size={13} />
              <span>Add First Webhook</span>
            </button>
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
            {channels.map((ch) => {
              const busy = busyChannelId === ch.id;
              return (
                <div
                  key={ch.id}
                  className="px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {ch.name}
                      </span>
                      <span className="text-xs text-slate-400" aria-hidden="true">·</span>
                      <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                        {PROVIDER_META[ch.provider].label}
                      </span>
                      <span className="text-xs text-slate-400" aria-hidden="true">·</span>
                      <span
                        className={`text-xs font-medium inline-flex items-center gap-1 ${
                          ch.enabled
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-slate-400'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            ch.enabled ? 'bg-emerald-500' : 'bg-slate-400'
                          }`}
                        />
                        {ch.enabled ? 'Active' : 'Paused'}
                      </span>
                    </div>

                    <div className="text-[11px] font-mono text-slate-500 truncate">
                      {ch.webhookUrlMasked}
                      {ch.hasRoutingKey ? ` · key ${ch.routingKeyMasked}` : ''}
                    </div>

                    <div className="flex items-center gap-2 flex-wrap text-[11px] text-slate-500 font-mono tabular-nums">
                      {ch.notifyOnAlignmentSpike && (
                        <>
                          <span className="text-indigo-600 dark:text-indigo-400 font-semibold">
                            DMARC/SPF Spikes
                          </span>
                          <span aria-hidden="true">·</span>
                        </>
                      )}
                      {ch.hasSigningSecret && (
                        <>
                          <span className="text-emerald-600 dark:text-emerald-400">HMAC Signed</span>
                          <span aria-hidden="true">·</span>
                        </>
                      )}
                      <span>Capture &ge; {ch.captureThreshold}%</span>
                      <span aria-hidden="true">·</span>
                      <span>CTR &ge; {ch.ctrThreshold}%</span>
                      {ch.notifyOnBypass && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>Gateway bypass alerts</span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span className="font-sans">
                        Scope: {ch.departments.length === 0 ? 'All Departments' : ch.departments.join(', ')}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap shrink-0">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleTestChannel(ch, true)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                      title="Generate provider JSON payload preview without sending an external request"
                    >
                      <Eye size={12} />
                      <span>Dry-Run Preview</span>
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleTestChannel(ch, false)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                      title="Send live HTTPS test notification"
                    >
                      {busy ? <Loader2 size={12} className="animate-spin" /> : <Send size={12} />}
                      <span>Send Test</span>
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleToggleEnabled(ch)}
                      className="px-2.5 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap disabled:opacity-50"
                    >
                      {ch.enabled ? 'Pause' : 'Enable'}
                    </button>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleDeleteChannel(ch)}
                      className="p-1.5 ui-radius-sm text-slate-400 hover:text-red-600 dark:hover:text-red-400 disabled:opacity-50"
                      title="Remove webhook channel"
                      aria-label={`Remove ${ch.name}`}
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

      {/* Delivery History & Payload Inspector */}
      <div className="ui-surface-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-slate-800/80 flex items-center justify-between gap-2">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Alert Delivery Log ({deliveries.length})
          </div>
          {deliveries.length > 0 && (
            <button
              type="button"
              onClick={handleClearDeliveries}
              className="text-[11px] text-slate-500 hover:text-red-600 dark:hover:text-red-400 transition-colors whitespace-nowrap"
            >
              Clear history
            </button>
          )}
        </div>

        {deliveries.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No webhook notifications dispatched yet. Run a dry-run preview or log a drill exceeding a configured threshold.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 font-medium">
                  <th className="px-5 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Channel</th>
                  <th className="px-3 py-2.5">Trigger Event</th>
                  <th className="px-3 py-2.5">Department</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5 text-right">Latency</th>
                  <th className="px-5 py-2.5 text-right">Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                {deliveries.map((d) => {
                  const isExpanded = expandedDeliveryId === d.id;
                  return (
                    <React.Fragment key={d.id}>
                      <tr className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors">
                        <td className="px-5 py-2.5 font-mono tabular-nums text-[11px] text-slate-500 whitespace-nowrap">
                          {new Date(d.createdAt).toLocaleString([], {
                            month: 'short',
                            day: 'numeric',
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                            hour12: false,
                          })}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {d.channelName}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {PROVIDER_META[d.provider].label}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 max-w-[260px]">
                          <div className="font-medium text-slate-800 dark:text-slate-200">
                            {EVENT_LABELS[d.eventType]}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate" title={d.summary}>
                            {d.summary}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {d.department}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          {d.status === 'sent' ? (
                            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                              <CheckCircle2 size={12} />
                              <span>Sent{d.httpStatus ? ` · ${d.httpStatus}` : ''}</span>
                            </span>
                          ) : d.status === 'dry_run' ? (
                            <span className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 font-medium">
                              <FlaskConical size={12} />
                              <span>Dry Run</span>
                            </span>
                          ) : (
                            <div className="space-y-0.5">
                              <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                                <XCircle size={12} />
                                <span>Failed{d.httpStatus ? ` · ${d.httpStatus}` : ''}</span>
                              </span>
                              {d.errorMessage && (
                                <div className="text-[10px] text-red-500 max-w-[180px] truncate" title={d.errorMessage}>
                                  {d.errorMessage}
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-[11px] text-slate-500 whitespace-nowrap">
                          {d.latencyMs}ms
                        </td>
                        <td className="px-5 py-2.5 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setExpandedDeliveryId(isExpanded ? null : d.id)}
                            className="inline-flex items-center gap-1 text-[11px] ui-accent-text hover:underline"
                          >
                            {isExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                            <span>JSON</span>
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-slate-50/70 dark:bg-slate-900/60">
                          <td colSpan={7} className="px-5 py-3">
                            <div className="text-[11px] text-slate-500 mb-1.5 flex items-center justify-between">
                              <span>
                                Formatted {PROVIDER_META[d.provider].label} ({PROVIDER_META[d.provider].format}) payload preview
                              </span>
                              {d.errorMessage && (
                                <span className="text-red-600 dark:text-red-400 font-mono">
                                  {d.errorMessage}
                                </span>
                              )}
                            </div>
                            <pre className="p-3 ui-radius-sm bg-slate-950 text-slate-100 text-[11px] font-mono overflow-x-auto max-h-64 leading-relaxed">
                              {d.payloadPreview}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      </>
      )}
    </div>
  );
}
