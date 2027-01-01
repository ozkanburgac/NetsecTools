import React, { useState, useEffect, useCallback } from 'react';
import {
  X,
  Bell,
  Plus,
  Send,
  Eye,
  Trash2,
  Pencil,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Loader2,
  Clock,
  ShieldCheck,
  Code2,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';

type WebhookProvider = 'slack' | 'teams';
type NotifyTrigger = 'all' | 'alerts_and_errors' | 'errors_only';
type HybridJobType = 'bas_drill' | 'stix_sync' | 'cmdb_sync' | 'posture_audit';

export interface SchedulerWebhookChannel {
  id: string;
  name: string;
  provider: WebhookProvider;
  webhookUrlMasked: string;
  tenantScope: string;
  notifyTrigger: NotifyTrigger;
  jobTypes: HybridJobType[];
  includeSummary: boolean;
  mentionChannelOnAlert: boolean;
  enabled: boolean;
  lastDeliveredAt: string | null;
  lastDeliveryStatus: 'idle' | 'sent' | 'failed' | 'dry_run';
  createdAt: string;
  updatedAt: string;
}

interface SchedulerWebhookDelivery {
  id: string;
  channelId: string;
  channelName: string;
  provider: WebhookProvider;
  jobId: string;
  jobName: string;
  jobType: string;
  runStatus: 'ok' | 'alert' | 'error' | 'test';
  deliveryStatus: 'sent' | 'failed' | 'dry_run';
  httpStatus: number | null;
  latencyMs: number;
  errorMessage: string | null;
  payloadPreview: string;
  deliveredAt: string;
}

interface SchedulerWebhookModalProps {
  isOpen: boolean;
  onClose: () => void;
  onChannelsChanged?: (activeCount: number) => void;
}

const JOB_TYPE_OPTIONS: Array<{ id: HybridJobType; label: string }> = [
  { id: 'bas_drill', label: 'BAS Purple-Team Drill' },
  { id: 'stix_sync', label: 'STIX/TAXII Feed Sync' },
  { id: 'cmdb_sync', label: 'CMDB Surface Sync' },
  { id: 'posture_audit', label: 'CIS Posture Audit' },
];

const TRIGGER_LABELS: Record<NotifyTrigger, string> = {
  all: 'Every completed scan',
  alerts_and_errors: 'Alerts & scan errors only',
  errors_only: 'Scan errors only',
};

export default function SchedulerWebhookModal({
  isOpen,
  onClose,
  onChannelsChanged,
}: SchedulerWebhookModalProps) {
  const { tenants, selectedTenantId } = useTenant();

  const [activeTab, setActiveTab] = useState<'channels' | 'deliveries'>('channels');
  const [channels, setChannels] = useState<SchedulerWebhookChannel[]>([]);
  const [deliveries, setDeliveries] = useState<SchedulerWebhookDelivery[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [provider, setProvider] = useState<WebhookProvider>('slack');
  const [name, setName] = useState('');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [tenantScope, setTenantScope] = useState<string>('all');
  const [notifyTrigger, setNotifyTrigger] = useState<NotifyTrigger>('all');
  const [jobTypes, setJobTypes] = useState<HybridJobType[]>([]);
  const [includeSummary, setIncludeSummary] = useState(true);
  const [mentionChannelOnAlert, setMentionChannelOnAlert] = useState(false);
  const [expandedDeliveryId, setExpandedDeliveryId] = useState<string | null>(null);

  const loadWebhooks = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/hybrid/webhooks');
      if (res.ok) {
        const data = await res.json();
        const nextChannels: SchedulerWebhookChannel[] = Array.isArray(data?.channels) ? data.channels : [];
        setChannels(nextChannels);
        setDeliveries(Array.isArray(data?.deliveries) ? data.deliveries : []);
        onChannelsChanged?.(nextChannels.filter((c) => c.enabled).length);
      }
    } finally {
      setLoading(false);
    }
  }, [onChannelsChanged]);

  useEffect(() => {
    if (isOpen) {
      setFeedback(null);
      void loadWebhooks();
    }
  }, [isOpen, loadWebhooks]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [isOpen, onClose]);

  const resetForm = () => {
    setEditingId(null);
    setProvider('slack');
    setName('');
    setWebhookUrl('');
    setTenantScope(selectedTenantId !== 'all' ? selectedTenantId : 'all');
    setNotifyTrigger('all');
    setJobTypes([]);
    setIncludeSummary(true);
    setMentionChannelOnAlert(false);
  };

  const openCreateForm = () => {
    resetForm();
    setFormOpen(true);
    setActiveTab('channels');
    setFeedback(null);
  };

  const openEditForm = (ch: SchedulerWebhookChannel) => {
    setEditingId(ch.id);
    setProvider(ch.provider);
    setName(ch.name);
    setWebhookUrl('');
    setTenantScope(ch.tenantScope || 'all');
    setNotifyTrigger(ch.notifyTrigger);
    setJobTypes(ch.jobTypes || []);
    setIncludeSummary(ch.includeSummary);
    setMentionChannelOnAlert(ch.mentionChannelOnAlert);
    setFormOpen(true);
    setActiveTab('channels');
    setFeedback(null);
  };

  const toggleJobType = (jt: HybridJobType) => {
    setJobTypes((prev) => (prev.includes(jt) ? prev.filter((item) => item !== jt) : [...prev, jt]));
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);

    try {
      const payload: Record<string, unknown> = {
        name,
        provider,
        tenantScope,
        notifyTrigger,
        jobTypes,
        includeSummary,
        mentionChannelOnAlert: provider === 'slack' ? mentionChannelOnAlert : false,
      };
      if (webhookUrl.trim() || !editingId) {
        payload.webhookUrl = webhookUrl.trim();
      }

      const url = editingId
        ? `/api/hybrid/webhooks/${encodeURIComponent(editingId)}`
        : '/api/hybrid/webhooks';
      const method = editingId ? 'PATCH' : 'POST';

      const res = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ tone: 'error', text: data.error || 'Could not save webhook channel.' });
        return;
      }

      setFormOpen(false);
      resetForm();
      setFeedback({
        tone: 'info',
        text: editingId
          ? 'Webhook notification channel updated.'
          : `${provider === 'slack' ? 'Slack' : 'Microsoft Teams'} channel connected for automated scan alerts.`,
      });
      await loadWebhooks();
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (ch: SchedulerWebhookChannel) => {
    setFeedback(null);
    const res = await fetch(`/api/hybrid/webhooks/${encodeURIComponent(ch.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !ch.enabled }),
    });
    if (res.ok) {
      await loadWebhooks();
    } else {
      const data = await res.json().catch(() => ({}));
      setFeedback({ tone: 'error', text: data.error || 'Failed to update channel status.' });
    }
  };

  const handleDelete = async (ch: SchedulerWebhookChannel) => {
    setFeedback(null);
    const res = await fetch(`/api/hybrid/webhooks/${encodeURIComponent(ch.id)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      if (editingId === ch.id) {
        setFormOpen(false);
        resetForm();
      }
      setFeedback({ tone: 'info', text: `Removed channel "${ch.name}".` });
      await loadWebhooks();
    } else {
      const data = await res.json().catch(() => ({}));
      setFeedback({ tone: 'error', text: data.error || 'Could not delete channel.' });
    }
  };

  const handleTest = async (ch: SchedulerWebhookChannel, dryRun: boolean) => {
    setTestingId(`${ch.id}:${dryRun ? 'dry' : 'live'}`);
    setFeedback(null);
    try {
      const res = await fetch(`/api/hybrid/webhooks/${encodeURIComponent(ch.id)}/test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dryRun }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ tone: 'error', text: data.error || 'Test delivery failed.' });
        return;
      }
      const delivery: SchedulerWebhookDelivery | undefined = data.delivery;
      await loadWebhooks();
      if (delivery?.deliveryStatus === 'dry_run') {
        setExpandedDeliveryId(delivery.id);
        setActiveTab('deliveries');
        setFeedback({
          tone: 'info',
          text: `Generated ${ch.provider === 'slack' ? 'Slack Block Kit' : 'Microsoft Teams Adaptive Card'} preview for "${ch.name}".`,
        });
      } else if (delivery?.deliveryStatus === 'sent') {
        setFeedback({
          tone: 'info',
          text: `Live test alert delivered to "${ch.name}" (HTTP ${delivery.httpStatus}, ${delivery.latencyMs}ms).`,
        });
      } else {
        setFeedback({
          tone: 'error',
          text: `Test delivery to "${ch.name}" failed: ${delivery?.errorMessage || 'Endpoint rejected request.'}`,
        });
      }
    } finally {
      setTestingId(null);
    }
  };

  const handleClearDeliveries = async () => {
    const res = await fetch('/api/hybrid/webhooks/deliveries', { method: 'DELETE' });
    if (res.ok) {
      setExpandedDeliveryId(null);
      await loadWebhooks();
    }
  };

  if (!isOpen) return null;

  const activeCount = channels.filter((c) => c.enabled).length;
  const slackActive = channels.filter((c) => c.enabled && c.provider === 'slack').length;
  const teamsActive = channels.filter((c) => c.enabled && c.provider === 'teams').length;

  return (
    <div
      data-testid="scheduler-webhook-modal"
      className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="scheduler-webhook-modal-title"
        className="w-full max-w-2xl max-h-[88vh] flex flex-col ui-radius-md border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden"
        style={{ backgroundColor: 'var(--ui-surface)' }}
      >
        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Bell size={16} className="ui-accent-text shrink-0" />
              <h3
                id="scheduler-webhook-modal-title"
                className="text-base font-semibold text-slate-900 dark:text-slate-100 truncate"
              >
                Webhook Notification Channels
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
              Push real-time Slack and Microsoft Teams alerts upon automated security scan completion
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 ui-radius-sm transition-colors"
            aria-label="Close webhook configuration modal"
          >
            <X size={16} />
          </button>
        </div>

        {/* Sub-navigation & Summary Strip */}
        <div className="px-6 py-3 border-b border-slate-200/70 dark:border-slate-800/70 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="inline-flex p-0.5 ui-radius-sm bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs">
            <button
              type="button"
              onClick={() => setActiveTab('channels')}
              className={`px-3 py-1 ui-radius-sm font-medium whitespace-nowrap transition-colors ${
                activeTab === 'channels'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Channels ({channels.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('deliveries')}
              className={`px-3 py-1 ui-radius-sm font-medium whitespace-nowrap transition-colors ${
                activeTab === 'deliveries'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Delivery Log ({deliveries.length})
            </button>
          </div>

          <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            <span>{activeCount} active</span>
            <span>·</span>
            <span>{slackActive} Slack</span>
            <span>·</span>
            <span>{teamsActive} Teams</span>
            {activeTab === 'channels' && (
              <button
                type="button"
                onClick={openCreateForm}
                className="ml-1 px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-sans font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Plus size={13} />
                <span>Add Channel</span>
              </button>
            )}
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto custom-scrollbar p-6 space-y-5">
          {feedback && (
            <div
              className={`px-3.5 py-2.5 ui-radius-sm border text-xs flex items-center justify-between gap-2 ${
                feedback.tone === 'error'
                  ? 'bg-red-500/10 border-red-500/30 text-red-600 dark:text-red-400'
                  : 'ui-accent-soft ui-accent-border'
              }`}
            >
              <span>{feedback.text}</span>
              <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
                <X size={12} />
              </button>
            </div>
          )}

          {/* TAB 1: CHANNELS */}
          {activeTab === 'channels' && (
            <div className="space-y-4">
              {formOpen && (
                <form onSubmit={handleSave} className="ui-surface-card p-4 space-y-4">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {editingId ? 'Edit Notification Channel' : 'Connect Slack or Microsoft Teams Webhook'}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setFormOpen(false);
                        resetForm();
                      }}
                      className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    >
                      <X size={14} />
                    </button>
                  </div>

                  {/* Provider Selection */}
                  <div className="grid grid-cols-2 gap-2.5">
                    <button
                      type="button"
                      onClick={() => setProvider('slack')}
                      className={`p-3 ui-radius-sm border text-left transition-colors ${
                        provider === 'slack'
                          ? 'ui-accent-soft ui-accent-border'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Slack Incoming Webhook
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Rich Block Kit alert cards
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => setProvider('teams')}
                      className={`p-3 ui-radius-sm border text-left transition-colors ${
                        provider === 'teams'
                          ? 'ui-accent-soft ui-accent-border'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Microsoft Teams
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Adaptive Card v1.4 &amp; Workflows
                      </div>
                    </button>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                        Channel Name
                      </label>
                      <input
                        required
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        placeholder={provider === 'slack' ? '#soc-scan-alerts' : 'SecOps Automated Alerts'}
                        className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                        Alert Trigger Condition
                      </label>
                      <select
                        value={notifyTrigger}
                        onChange={(e) => setNotifyTrigger(e.target.value as NotifyTrigger)}
                        className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-900 dark:text-slate-100"
                      >
                        <option value="all">Every completed scan</option>
                        <option value="alerts_and_errors">Alerts &amp; scan errors only</option>
                        <option value="errors_only">Scan errors only</option>
                      </select>
                    </div>

                    <div className="sm:col-span-2">
                      <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                        {provider === 'slack'
                          ? 'Slack Incoming Webhook URL (HTTPS)'
                          : 'Microsoft Teams Webhook / Workflow URL (HTTPS)'}
                      </label>
                      <input
                        type="url"
                        required={!editingId}
                        value={webhookUrl}
                        onChange={(e) => setWebhookUrl(e.target.value)}
                        placeholder={
                          editingId
                            ? 'Leave blank to keep existing stored HTTPS URL'
                            : provider === 'slack'
                            ? 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX'
                            : 'https://contoso.webhook.office.com/webhookb2/...'
                        }
                        className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-transparent text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                      />
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1 flex items-center gap-1">
                        <ShieldCheck size={11} className="text-emerald-500 shrink-0" />
                        <span>
                          Stored server-side and masked in API responses; HTTPS-only with private network protection.
                        </span>
                      </p>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                        Tenant Scope
                      </label>
                      <select
                        value={tenantScope}
                        onChange={(e) => setTenantScope(e.target.value)}
                        className="w-full px-3 py-2 ui-radius-sm border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-900 dark:text-slate-100"
                      >
                        <option value="all">All corporate tenants</option>
                        {tenants.map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.name} ({t.id})
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                        Scan Types Filter (blank = all scans)
                      </label>
                      <div className="grid grid-cols-2 gap-1.5 pt-0.5">
                        {JOB_TYPE_OPTIONS.map((jt) => (
                          <label
                            key={jt.id}
                            className="flex items-center gap-1.5 text-[11px] text-slate-700 dark:text-slate-300 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={jobTypes.includes(jt.id)}
                              onChange={() => toggleJobType(jt.id)}
                              className="rounded"
                            />
                            <span className="truncate">{jt.label.split(' ')[0]}</span>
                          </label>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="space-y-1.5 pt-1 border-t border-slate-200/70 dark:border-slate-800/70">
                    <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={includeSummary}
                        onChange={(e) => setIncludeSummary(e.target.checked)}
                        className="rounded"
                      />
                      <span>Include scan execution summary and auto-escalated SOC Case number</span>
                    </label>
                    {provider === 'slack' && (
                      <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={mentionChannelOnAlert}
                          onChange={(e) => setMentionChannelOnAlert(e.target.checked)}
                          className="rounded"
                        />
                        <span>Mention @channel on alert or scan error</span>
                      </label>
                    )}
                  </div>

                  <div className="flex justify-end gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setFormOpen(false);
                        resetForm();
                      }}
                      className="px-3 py-1.5 ui-radius-sm text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={saving}
                      className="px-4 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
                    >
                      {saving && <Loader2 size={12} className="animate-spin" />}
                      <span>{editingId ? 'Save Changes' : 'Save Channel'}</span>
                    </button>
                  </div>
                </form>
              )}

              {/* Channels List */}
              {loading && channels.length === 0 ? (
                <div className="ui-surface-card p-8 flex items-center justify-center gap-2 text-xs text-slate-500">
                  <Loader2 size={14} className="animate-spin" />
                  <span>Loading configured webhook channels...</span>
                </div>
              ) : channels.length === 0 ? (
                <div className="ui-surface-card p-8 text-center space-y-3">
                  <div className="w-9 h-9 mx-auto ui-radius-sm bg-slate-100 dark:bg-slate-800 flex items-center justify-center text-slate-500">
                    <Bell size={18} />
                  </div>
                  <div className="space-y-1">
                    <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      No Slack or Microsoft Teams channels configured yet
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
                      Connect a Slack Incoming Webhook or Microsoft Teams Workflow URL to automatically push real-time alerts when scheduled security scans complete.
                    </p>
                  </div>
                  {!formOpen && (
                    <button
                      type="button"
                      onClick={openCreateForm}
                      className="px-3.5 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5"
                    >
                      <Plus size={13} />
                      <span>Add First Channel</span>
                    </button>
                  )}
                </div>
              ) : (
                <div className="ui-surface-card divide-y divide-slate-200/70 dark:divide-slate-800/80">
                  {channels.map((ch) => {
                    const isDryTesting = testingId === `${ch.id}:dry`;
                    const isLiveTesting = testingId === `${ch.id}:live`;
                    return (
                      <div key={ch.id} className="p-4 space-y-2.5">
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span
                                className={`text-[10px] font-mono font-semibold uppercase ${
                                  ch.provider === 'slack'
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-blue-600 dark:text-blue-400'
                                }`}
                              >
                                {ch.provider === 'slack' ? 'Slack' : 'MS Teams'}
                              </span>
                              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {ch.name}
                              </span>
                              {!ch.enabled && (
                                <span className="text-[10px] font-mono text-slate-400 uppercase">Paused</span>
                              )}
                            </div>
                            <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate mt-0.5">
                              {ch.webhookUrlMasked}
                            </p>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1 flex items-center gap-1.5 flex-wrap">
                              <span>{TRIGGER_LABELS[ch.notifyTrigger]}</span>
                              <span>·</span>
                              <span className="font-mono">
                                {ch.tenantScope === 'all' ? 'All tenants' : ch.tenantScope}
                              </span>
                              <span>·</span>
                              <span>
                                {ch.jobTypes.length === 0
                                  ? 'All scan types'
                                  : `${ch.jobTypes.length} scan type${ch.jobTypes.length === 1 ? '' : 's'}`}
                              </span>
                              {ch.lastDeliveredAt && (
                                <>
                                  <span>·</span>
                                  <span className="font-mono tabular-nums">
                                    Last: {ch.lastDeliveryStatus.replace('_', ' ')} (
                                    {new Date(ch.lastDeliveredAt).toLocaleTimeString([], {
                                      hour: '2-digit',
                                      minute: '2-digit',
                                    })}
                                    )
                                  </span>
                                </>
                              )}
                            </div>
                          </div>

                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              type="button"
                              onClick={() => handleTest(ch, true)}
                              disabled={Boolean(testingId)}
                              title="Generate payload preview without sending external HTTP request"
                              className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                            >
                              {isDryTesting ? <Loader2 size={11} className="animate-spin" /> : <Eye size={11} />}
                              <span>Preview</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleTest(ch, false)}
                              disabled={Boolean(testingId)}
                              title="Send live test notification to webhook URL"
                              className="px-2 py-1 ui-radius-sm border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                            >
                              {isLiveTesting ? <Loader2 size={11} className="animate-spin" /> : <Send size={11} />}
                              <span>Test</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => openEditForm(ch)}
                              className="p-1.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 transition-colors"
                              aria-label={`Edit ${ch.name}`}
                            >
                              <Pencil size={13} />
                            </button>
                            <button
                              type="button"
                              onClick={() => handleToggleEnabled(ch)}
                              className="px-2 py-1 ui-radius-sm text-[11px] font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap"
                            >
                              {ch.enabled ? 'Pause' : 'Enable'}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDelete(ch)}
                              className="p-1.5 text-slate-400 hover:text-red-500 transition-colors"
                              aria-label={`Delete ${ch.name}`}
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 2: DELIVERY LOG */}
          {activeTab === 'deliveries' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  Recent Alert Deliveries
                </span>
                {deliveries.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearDeliveries}
                    className="text-[11px] text-slate-500 hover:text-red-500 transition-colors"
                  >
                    Clear Log
                  </button>
                )}
              </div>

              {deliveries.length === 0 ? (
                <div className="ui-surface-card p-7 text-center text-xs text-slate-500">
                  No webhook deliveries logged yet. Run any scheduled job or click Preview / Test on a channel.
                </div>
              ) : (
                <div className="ui-surface-card divide-y divide-slate-200/70 dark:divide-slate-800/80">
                  {deliveries.map((d) => {
                    const expanded = expandedDeliveryId === d.id;
                    return (
                      <div key={d.id} className="p-3.5 space-y-2">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2 min-w-0">
                            {d.deliveryStatus === 'sent' ? (
                              <CheckCircle2 size={13} className="text-emerald-500 shrink-0" />
                            ) : d.deliveryStatus === 'dry_run' ? (
                              <AlertTriangle size={13} className="text-blue-500 shrink-0" />
                            ) : (
                              <XCircle size={13} className="text-red-500 shrink-0" />
                            )}
                            <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {d.channelName}
                            </span>
                            <span className="text-[10px] font-mono uppercase text-slate-500 shrink-0">
                              {d.provider === 'slack' ? 'Slack' : 'Teams'}
                            </span>
                            <span className="text-slate-400">·</span>
                            <span className="text-[11px] text-slate-600 dark:text-slate-400 truncate">
                              {d.jobName}
                            </span>
                          </div>

                          <div className="flex items-center gap-2 shrink-0 text-[11px] font-mono tabular-nums text-slate-500">
                            <span>
                              {d.deliveryStatus === 'dry_run'
                                ? 'DRY RUN'
                                : d.httpStatus
                                ? `HTTP ${d.httpStatus} · ${d.latencyMs}ms`
                                : `${d.latencyMs}ms`}
                            </span>
                            <span className="inline-flex items-center gap-0.5">
                              <Clock size={10} />
                              {new Date(d.deliveredAt).toLocaleTimeString([], {
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </span>
                            <button
                              type="button"
                              onClick={() => setExpandedDeliveryId(expanded ? null : d.id)}
                              className="p-1 text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
                              title="Inspect formatted payload JSON"
                            >
                              <Code2 size={12} />
                            </button>
                          </div>
                        </div>

                        {d.errorMessage && (
                          <p className="text-[11px] text-red-600 dark:text-red-400 font-mono">
                            {d.errorMessage}
                          </p>
                        )}

                        {expanded && d.payloadPreview && (
                          <pre className="p-3 ui-radius-sm bg-slate-950 text-slate-200 border border-slate-800 text-[11px] font-mono overflow-x-auto max-h-56 leading-relaxed">
                            {d.payloadPreview}
                          </pre>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
