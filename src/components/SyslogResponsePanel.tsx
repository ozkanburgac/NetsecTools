import React, { useState, useEffect, useCallback } from 'react';
import {
  Bell,
  Plus,
  Send,
  Trash2,
  HeartPulse,
  HardDrive,
  ShieldBan,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Mail,
  Webhook,
  Activity,
  Power,
  Loader2,
} from 'lucide-react';
import { useToast } from './Toast';
import { useSocAuth } from '../context/SocAuthContext';

type WebhookChannelType = 'slack' | 'teams' | 'discord' | 'webhook' | 'email';
type AutomationSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface WebhookChannelRecord {
  id: string;
  name: string;
  type: WebhookChannelType;
  maskedTarget: string;
  enabled: boolean;
  minSeverity: AutomationSeverity;
  onAlert: boolean;
  onCorrelation: boolean;
  onSilentDevice: boolean;
  onIocMatch: boolean;
  cooldownSeconds: number;
  quietHoursStartUtc: number | null;
  quietHoursEndUtc: number | null;
  lastSentAt: string | null;
  lastStatus: string | null;
  sentCount: number;
  failureCount: number;
  createdAt: string;
}

export interface WebhookDeliveryLog {
  id: string;
  channelId: string;
  channelName: string;
  channelType: WebhookChannelType;
  eventType: string;
  severity: AutomationSeverity;
  title: string;
  status: 'sent' | 'failed' | 'skipped';
  httpStatus: number | null;
  latencyMs: number;
  error: string | null;
  createdAt: string;
}

export interface MonitoredDeviceRecord {
  id: string;
  hostname: string;
  sourceIp: string;
  vendor: string;
  deviceType: string;
  protocol: string;
  firstSeenAt: string;
  lastSeenAt: string;
  lastSeenMs: number;
  eventCount: number;
  monitorEnabled: boolean;
  expectedIntervalMinutes: number;
  status: 'online' | 'silent' | 'unmonitored';
  silentForSeconds: number;
  lastSilentAlertAt: string | null;
}

export interface RetentionPolicyConfig {
  retentionDays: number;
  maxEvents: number;
  autoPruneEnabled: boolean;
  lastPrunedAt: string | null;
  lastPrunedCount: number;
}

interface SmtpStatus {
  configured: boolean;
  host: string | null;
  port: number;
  from: string | null;
}

interface SyslogResponsePanelProps {
  onStatusUpdated?: () => void;
  onOpenBlockModal: (ip: string, reason?: string) => void;
}

function formatAgeSeconds(sec: number): string {
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

export default function SyslogResponsePanel({ onStatusUpdated, onOpenBlockModal }: SyslogResponsePanelProps) {
  const { addToast } = useToast();
  const { authFetch } = useSocAuth();
  const [section, setSection] = useState<'webhooks' | 'devices' | 'retention'>('webhooks');

  // Webhooks state
  const [channels, setChannels] = useState<WebhookChannelRecord[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryLog[]>([]);
  const [smtpStatus, setSmtpStatus] = useState<SmtpStatus>({ configured: false, host: null, port: 587, from: null });
  const [loadingWebhooks, setLoadingWebhooks] = useState(false);
  const [showAddChannel, setShowAddChannel] = useState(false);
  const [savingChannel, setSavingChannel] = useState(false);
  const [testingChannelId, setTestingChannelId] = useState<string | null>(null);

  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState<WebhookChannelType>('slack');
  const [newTarget, setNewTarget] = useState('');
  const [newMinSeverity, setNewMinSeverity] = useState<AutomationSeverity>('High');
  const [newCooldown, setNewCooldown] = useState('30');
  const [newOnAlert, setNewOnAlert] = useState(true);
  const [newOnCorrelation, setNewOnCorrelation] = useState(true);
  const [newOnSilent, setNewOnSilent] = useState(true);
  const [newOnIoc, setNewOnIoc] = useState(true);
  const [newQuietStart, setNewQuietStart] = useState('');
  const [newQuietEnd, setNewQuietEnd] = useState('');

  // Devices state
  const [devices, setDevices] = useState<MonitoredDeviceRecord[]>([]);
  const [deviceCounts, setDeviceCounts] = useState({ total: 0, online: 0, silent: 0, unmonitored: 0 });
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [checkingHeartbeats, setCheckingHeartbeats] = useState(false);

  // Retention state
  const [retentionPolicy, setRetentionPolicy] = useState<RetentionPolicyConfig>({
    retentionDays: 30,
    maxEvents: 25000,
    autoPruneEnabled: true,
    lastPrunedAt: null,
    lastPrunedCount: 0,
  });
  const [retentionDaysInput, setRetentionDaysInput] = useState('30');
  const [maxEventsInput, setMaxEventsInput] = useState('25000');
  const [autoPruneInput, setAutoPruneInput] = useState(true);
  const [savingRetention, setSavingRetention] = useState(false);
  const [runningCleanup, setRunningCleanup] = useState(false);

  // Manual block IP helper
  const [manualBlockIp, setManualBlockIp] = useState('');
  const [manualBlockReason, setManualBlockReason] = useState('SIEM Perimeter Containment');

  const loadWebhooks = useCallback(async () => {
    setLoadingWebhooks(true);
    try {
      const res = await fetch('/api/siem/syslog/webhooks');
      if (res.ok) {
        const data = await res.json();
        setChannels(data.channels || []);
        setDeliveries(data.deliveries || []);
        if (data.smtp) setSmtpStatus(data.smtp);
      }
    } finally {
      setLoadingWebhooks(false);
    }
  }, []);

  const loadDevices = useCallback(async () => {
    setLoadingDevices(true);
    try {
      const res = await fetch('/api/siem/syslog/devices');
      if (res.ok) {
        const data = await res.json();
        setDevices(data.devices || []);
        if (data.counts) setDeviceCounts(data.counts);
      }
    } finally {
      setLoadingDevices(false);
    }
  }, []);

  const loadRetention = useCallback(async () => {
    try {
      const res = await fetch('/api/siem/syslog/retention');
      if (res.ok) {
        const data = await res.json();
        if (data.policy) {
          setRetentionPolicy(data.policy);
          setRetentionDaysInput(String(data.policy.retentionDays));
          setMaxEventsInput(String(data.policy.maxEvents));
          setAutoPruneInput(Boolean(data.policy.autoPruneEnabled));
        }
      }
    } catch {}
  }, []);

  useEffect(() => {
    loadWebhooks();
    loadDevices();
    loadRetention();
  }, [loadWebhooks, loadDevices, loadRetention]);

  const handleCreateChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newTarget.trim()) {
      addToast('Channel name and target URL/email are required.', 'error');
      return;
    }
    setSavingChannel(true);
    try {
      const res = await authFetch('/api/siem/syslog/webhooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newName.trim(),
          type: newType,
          target: newTarget.trim(),
          minSeverity: newMinSeverity,
          cooldownSeconds: Number(newCooldown) || 30,
          onAlert: newOnAlert,
          onCorrelation: newOnCorrelation,
          onSilentDevice: newOnSilent,
          onIocMatch: newOnIoc,
          quietHoursStartUtc: newQuietStart !== '' ? Number(newQuietStart) : null,
          quietHoursEndUtc: newQuietEnd !== '' ? Number(newQuietEnd) : null,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to add notification channel.', 'error');
        return;
      }
      addToast(`Added ${newType.toUpperCase()} channel "${data.channel.name}".`, 'success');
      setNewName('');
      setNewTarget('');
      setNewQuietStart('');
      setNewQuietEnd('');
      setShowAddChannel(false);
      loadWebhooks();
      onStatusUpdated?.();
    } catch {
      addToast('Network error adding notification channel.', 'error');
    } finally {
      setSavingChannel(false);
    }
  };

  const handleToggleChannel = async (ch: WebhookChannelRecord) => {
    try {
      const res = await authFetch(`/api/siem/syslog/webhooks/${encodeURIComponent(ch.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !ch.enabled }),
      });
      if (res.ok) {
        addToast(`${!ch.enabled ? 'Enabled' : 'Paused'} channel "${ch.name}".`, 'info');
        loadWebhooks();
        onStatusUpdated?.();
      } else {
        const errData = await res.json().catch(() => ({}));
        addToast(errData?.error || 'Failed to update channel state.', 'error');
      }
    } catch {
      addToast('Failed to update channel state.', 'error');
    }
  };

  const handleDeleteChannel = async (ch: WebhookChannelRecord) => {
    try {
      const res = await authFetch(`/api/siem/syslog/webhooks/${encodeURIComponent(ch.id)}`, { method: 'DELETE' });
      if (res.ok) {
        addToast(`Deleted channel "${ch.name}".`, 'info');
        loadWebhooks();
        onStatusUpdated?.();
      } else {
        const errData = await res.json().catch(() => ({}));
        addToast(errData?.error || 'Failed to delete channel.', 'error');
      }
    } catch {
      addToast('Failed to delete channel.', 'error');
    }
  };

  const handleTestChannel = async (ch: WebhookChannelRecord) => {
    setTestingChannelId(ch.id);
    try {
      const res = await fetch(`/api/siem/syslog/webhooks/${encodeURIComponent(ch.id)}/test`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Test delivery failed.', 'error');
      } else if (data.delivery?.status === 'sent') {
        addToast(`Test notification delivered to "${ch.name}" (${data.delivery.latencyMs}ms).`, 'success');
      } else {
        addToast(`Delivery to "${ch.name}" failed: ${data.delivery?.error || 'Check target endpoint'}`, 'warning');
      }
      loadWebhooks();
    } catch {
      addToast('Network error testing notification channel.', 'error');
    } finally {
      setTestingChannelId(null);
    }
  };

  const handleUpdateDevice = async (
    dev: MonitoredDeviceRecord,
    updates: { monitorEnabled?: boolean; expectedIntervalMinutes?: number }
  ) => {
    try {
      const res = await fetch(`/api/siem/syslog/devices/${encodeURIComponent(dev.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updates),
      });
      if (res.ok) {
        const data = await res.json();
        setDevices(data.devices || []);
        if (data.counts) setDeviceCounts(data.counts);
        onStatusUpdated?.();
        addToast(`Updated heartbeat settings for ${dev.hostname}.`, 'success');
      }
    } catch {
      addToast('Failed to update device heartbeat config.', 'error');
    }
  };

  const handleDeleteDevice = async (dev: MonitoredDeviceRecord) => {
    try {
      const res = await fetch(`/api/siem/syslog/devices/${encodeURIComponent(dev.id)}`, { method: 'DELETE' });
      if (res.ok) {
        const data = await res.json();
        setDevices(data.devices || []);
        if (data.counts) setDeviceCounts(data.counts);
        onStatusUpdated?.();
        addToast(`Removed ${dev.hostname} from monitored device inventory.`, 'info');
      }
    } catch {
      addToast('Failed to remove monitored device.', 'error');
    }
  };

  const handleCheckHeartbeats = async (forceAlertDeviceId?: string) => {
    setCheckingHeartbeats(true);
    try {
      const res = await fetch('/api/siem/syslog/devices/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(forceAlertDeviceId ? { forceAlertDeviceId } : {}),
      });
      const data = await res.json();
      if (res.ok) {
        setDevices(data.devices || []);
        if (data.counts) setDeviceCounts(data.counts);
        onStatusUpdated?.();
        const newly = data.newlySilent?.length || 0;
        addToast(
          newly > 0
            ? `Heartbeat watchdog flagged ${newly} silent device(s) and raised SIEM alert(s).`
            : `Checked ${data.checkedCount || 0} monitored device(s) — all active within threshold.`,
          newly > 0 ? 'warning' : 'success'
        );
      }
    } catch {
      addToast('Network error checking device heartbeats.', 'error');
    } finally {
      setCheckingHeartbeats(false);
    }
  };

  const handleSaveRetention = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRetention(true);
    try {
      const res = await authFetch('/api/siem/syslog/retention', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          retentionDays: Number(retentionDaysInput) || 30,
          maxEvents: Number(maxEventsInput) || 25000,
          autoPruneEnabled: autoPruneInput,
        }),
      });
      const data = await res.json();
      if (res.ok && data.policy) {
        setRetentionPolicy(data.policy);
        addToast('Log retention policy saved.', 'success');
        onStatusUpdated?.();
      } else {
        addToast(data.error || 'Failed to save retention policy.', 'error');
      }
    } catch {
      addToast('Network error saving retention policy.', 'error');
    } finally {
      setSavingRetention(false);
    }
  };

  const handleRunCleanupNow = async () => {
    setRunningCleanup(true);
    try {
      const res = await authFetch('/api/siem/syslog/retention/cleanup', { method: 'POST' });
      const data = await res.json();
      if (res.ok) {
        if (data.policy) setRetentionPolicy(data.policy);
        addToast(
          `Retention cleanup removed ${data.deletedEvents} old event(s) and ${data.deletedAlerts} resolved alert(s).`,
          'success'
        );
        onStatusUpdated?.();
      } else {
        addToast(data.error || 'Failed to run retention cleanup.', 'error');
      }
    } catch {
      addToast('Network error running retention cleanup.', 'error');
    } finally {
      setRunningCleanup(false);
    }
  };

  const targetPlaceholder: Record<WebhookChannelType, string> = {
    slack: 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX',
    teams: 'https://yourorg.webhook.office.com/webhookb2/...',
    discord: 'https://discord.com/api/webhooks/1234567890/...',
    webhook: 'https://siem-bridge.example.com/hooks/alerts',
    email: 'soc-oncall@example.com, netops@example.com',
  };

  return (
    <div data-testid="syslog-response-panel" className="space-y-5">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            data-testid="response-subtab-webhooks"
            onClick={() => setSection('webhooks')}
            className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold transition-colors ${
              section === 'webhooks'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/70 border border-transparent'
            }`}
          >
            <Bell className="w-3.5 h-3.5" />
            Outbound Webhooks & Email
            <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-950 text-slate-300">
              {channels.filter((c) => c.enabled).length}/{channels.length}
            </span>
          </button>

          <button
            type="button"
            data-testid="response-subtab-devices"
            onClick={() => setSection('devices')}
            className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold transition-colors ${
              section === 'devices'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/70 border border-transparent'
            }`}
          >
            <HeartPulse className="w-3.5 h-3.5" />
            Device Heartbeats
            {deviceCounts.silent > 0 ? (
              <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300">
                {deviceCounts.silent} silent
              </span>
            ) : (
              <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-950 text-slate-300">
                {deviceCounts.total}
              </span>
            )}
          </button>

          <button
            type="button"
            data-testid="response-subtab-retention"
            onClick={() => setSection('retention')}
            className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold transition-colors ${
              section === 'retention'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/70 border border-transparent'
            }`}
          >
            <HardDrive className="w-3.5 h-3.5" />
            Retention & Block Generator
          </button>
        </div>

        <button
          type="button"
          onClick={() => {
            loadWebhooks();
            loadDevices();
            loadRetention();
          }}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* SECTION 1: OUTBOUND WEBHOOKS & EMAIL */}
      {section === 'webhooks' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Webhook className="w-4 h-4 text-emerald-400" />
                  Outbound Alert Notification Channels
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Automatically dispatch real-time SIEM alerts, correlated attacks, IOC hits, and silent-device warnings to Slack, Teams, Discord, generic JSON webhooks, or SMTP Email.
                </p>
              </div>
              <button
                type="button"
                data-testid="add-webhook-channel-btn"
                onClick={() => setShowAddChannel((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                {showAddChannel ? 'Cancel' : 'Add Channel'}
              </button>
            </div>

            {showAddChannel && (
              <form
                onSubmit={handleCreateChannel}
                data-testid="add-webhook-form"
                className="p-4 rounded-xl bg-slate-950 border border-emerald-500/30 space-y-3"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Channel Name</label>
                    <input
                      type="text"
                      data-testid="webhook-name-input"
                      value={newName}
                      onChange={(e) => setNewName(e.target.value)}
                      placeholder="e.g. SOC Critical Slack"
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Channel Type</label>
                    <select
                      data-testid="webhook-type-select"
                      value={newType}
                      onChange={(e) => setNewType(e.target.value as WebhookChannelType)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    >
                      <option value="slack">Slack Incoming Webhook</option>
                      <option value="teams">Microsoft Teams Webhook</option>
                      <option value="discord">Discord Webhook</option>
                      <option value="webhook">Generic JSON Webhook</option>
                      <option value="email">SMTP Email Alert</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Minimum Severity</label>
                    <select
                      data-testid="webhook-severity-select"
                      value={newMinSeverity}
                      onChange={(e) => setNewMinSeverity(e.target.value as AutomationSeverity)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    >
                      <option value="Critical">Critical Only</option>
                      <option value="High">High & Critical</option>
                      <option value="Medium">Medium & Above</option>
                      <option value="Low">All Severities (Low+)</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-400 mb-1">
                    {newType === 'email' ? 'Recipient Email Address(es) (comma-separated)' : 'Webhook HTTPS Endpoint URL'}
                  </label>
                  <input
                    type="text"
                    data-testid="webhook-target-input"
                    value={newTarget}
                    onChange={(e) => setNewTarget(e.target.value)}
                    placeholder={targetPlaceholder[newType]}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                  {newType === 'email' && (
                    <p className="text-[11px] text-slate-400 mt-1">
                      Server SMTP status:{' '}
                      {smtpStatus.configured ? (
                        <span className="text-emerald-400 font-semibold">
                          Configured ({smtpStatus.host}:{smtpStatus.port})
                        </span>
                      ) : (
                        <span className="text-amber-300 font-semibold">
                          Set SIEM_SMTP_HOST, SIEM_SMTP_PORT, SIEM_SMTP_USER, SIEM_SMTP_PASS in your Docker .env
                        </span>
                      )}
                    </p>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Cooldown (seconds)</label>
                    <input
                      type="number"
                      min={0}
                      max={3600}
                      value={newCooldown}
                      onChange={(e) => setNewCooldown(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Quiet Hours Start (UTC 0-23, optional)</label>
                    <input
                      type="number"
                      min={0}
                      max={23}
                      value={newQuietStart}
                      onChange={(e) => setNewQuietStart(e.target.value)}
                      placeholder="Off"
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-400 mb-1">Quiet Hours End (UTC 0-23, optional)</label>
                    <input
                      type="number"
                      min={0}
                      max={23}
                      value={newQuietEnd}
                      onChange={(e) => setNewQuietEnd(e.target.value)}
                      placeholder="Off"
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300 pt-1">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={newOnAlert} onChange={(e) => setNewOnAlert(e.target.checked)} className="accent-emerald-500" />
                    Automated Rule Alerts
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={newOnCorrelation} onChange={(e) => setNewOnCorrelation(e.target.checked)} className="accent-emerald-500" />
                    Correlated Attack Chains
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={newOnIoc} onChange={(e) => setNewOnIoc(e.target.checked)} className="accent-emerald-500" />
                    IOC Database Matches
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={newOnSilent} onChange={(e) => setNewOnSilent(e.target.checked)} className="accent-emerald-500" />
                    Silent Device Watchdog
                  </label>
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowAddChannel(false)}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    data-testid="save-webhook-channel-btn"
                    disabled={savingChannel}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold disabled:opacity-50"
                  >
                    {savingChannel && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                    Save Channel
                  </button>
                </div>
              </form>
            )}

            {loadingWebhooks && channels.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-400">Loading notification channels...</div>
            ) : channels.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-950/60 border border-dashed border-slate-800 text-center space-y-2">
                <Bell className="w-6 h-6 mx-auto text-slate-500" />
                <div className="text-xs font-semibold text-slate-300">No Outbound Alert Channels Configured</div>
                <p className="text-xs text-slate-500 max-w-md mx-auto">
                  Add a Slack, Microsoft Teams, Discord, generic JSON webhook, or SMTP email channel to get real-time alerts even when nobody is watching the browser.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5">
                {channels.map((ch) => (
                  <div
                    key={ch.id}
                    data-testid={`webhook-channel-${ch.id}`}
                    className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs font-bold text-slate-100">{ch.name}</span>
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                          {ch.type}
                        </span>
                        <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                          Min: {ch.minSeverity}
                        </span>
                        <span
                          className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${
                            ch.enabled
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                              : 'bg-slate-800 text-slate-400 border-slate-700'
                          }`}
                        >
                          {ch.enabled ? 'Active' : 'Paused'}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate">{ch.maskedTarget}</div>
                      <div className="text-[11px] text-slate-500 flex flex-wrap items-center gap-x-3 gap-y-1">
                        <span>
                          Triggers:{' '}
                          {[
                            ch.onAlert && 'Alerts',
                            ch.onCorrelation && 'Correlations',
                            ch.onIocMatch && 'IOC Hits',
                            ch.onSilentDevice && 'Silent Devices',
                          ]
                            .filter(Boolean)
                            .join(', ') || 'None'}
                        </span>
                        <span>Sent: {ch.sentCount} · Failed: {ch.failureCount}</span>
                        {ch.lastStatus && <span className="font-mono text-slate-400">Last: {ch.lastStatus}</span>}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={testingChannelId === ch.id}
                        onClick={() => handleTestChannel(ch)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-200 transition-colors disabled:opacity-50"
                      >
                        {testingChannelId === ch.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Send className="w-3.5 h-3.5 text-emerald-400" />
                        )}
                        Send Test
                      </button>
                      <button
                        type="button"
                        onClick={() => handleToggleChannel(ch)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300 transition-colors"
                      >
                        <Power className="w-3.5 h-3.5" />
                        {ch.enabled ? 'Pause' : 'Enable'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteChannel(ch)}
                        aria-label={`Delete ${ch.name}`}
                        className="p-1.5 rounded-lg bg-slate-900 hover:bg-rose-950/60 border border-slate-800 hover:border-rose-500/40 text-slate-400 hover:text-rose-300 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Delivery Audit Log */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
              <Mail className="w-3.5 h-3.5 text-sky-400" />
              Recent Delivery Audit Log ({deliveries.length})
            </h4>
            {deliveries.length === 0 ? (
              <p className="text-xs text-slate-500">No outbound alert deliveries recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] text-slate-500 uppercase">
                      <th className="py-2 pr-3">Time</th>
                      <th className="py-2 pr-3">Channel</th>
                      <th className="py-2 pr-3">Event</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2">Latency / Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {deliveries.slice(0, 20).map((d) => (
                      <tr key={d.id} className="text-slate-300">
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                          {new Date(d.createdAt).toLocaleTimeString()}
                        </td>
                        <td className="py-2 pr-3 font-medium whitespace-nowrap">
                          {d.channelName}{' '}
                          <span className="text-[10px] font-mono text-slate-500 uppercase">({d.channelType})</span>
                        </td>
                        <td className="py-2 pr-3 max-w-xs truncate" title={d.title}>
                          {d.title}
                        </td>
                        <td className="py-2 pr-3 whitespace-nowrap">
                          <span
                            className={`text-[10px] font-semibold px-2 py-0.5 rounded border ${
                              d.status === 'sent'
                                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                            }`}
                          >
                            {d.status === 'sent' ? `SENT ${d.httpStatus ?? ''}` : 'FAILED'}
                          </span>
                        </td>
                        <td className="py-2 text-[11px] text-slate-400 truncate max-w-xs" title={d.error || ''}>
                          {d.latencyMs}ms{d.error ? ` · ${d.error}` : ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION 2: DEVICE HEARTBEATS & SILENT-SOURCE WATCHDOG */}
      {section === 'devices' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <HeartPulse className="w-4 h-4 text-emerald-400" />
                Syslog Source Inventory & Silent-Device Watchdog
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Every firewall, router, switch, and server forwarding logs is automatically tracked. If a monitored source stops logging beyond its expected heartbeat interval, a High SIEM alert and outbound notification fire automatically.
              </p>
            </div>
            <button
              type="button"
              data-testid="check-heartbeats-now-btn"
              disabled={checkingHeartbeats}
              onClick={() => handleCheckHeartbeats()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
            >
              {checkingHeartbeats ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
              Check Heartbeats Now
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-[11px] text-slate-400">Discovered Sources</div>
              <div className="text-lg font-bold text-slate-100 font-mono">{deviceCounts.total}</div>
            </div>
            <div className="p-3 rounded-xl bg-slate-950 border border-emerald-500/25">
              <div className="text-[11px] text-emerald-400">Online & Logging</div>
              <div className="text-lg font-bold text-emerald-300 font-mono">{deviceCounts.online}</div>
            </div>
            <div className="p-3 rounded-xl bg-slate-950 border border-rose-500/25">
              <div className="text-[11px] text-rose-400">Silent / Overdue</div>
              <div className="text-lg font-bold text-rose-300 font-mono">{deviceCounts.silent}</div>
            </div>
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-[11px] text-slate-400">Monitoring Paused</div>
              <div className="text-lg font-bold text-slate-300 font-mono">{deviceCounts.unmonitored}</div>
            </div>
          </div>

          {loadingDevices && devices.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-400">Loading discovered syslog sources...</div>
          ) : devices.length === 0 ? (
            <div className="p-6 rounded-xl bg-slate-950/60 border border-dashed border-slate-800 text-center space-y-2">
              <HeartPulse className="w-6 h-6 mx-auto text-slate-500" />
              <div className="text-xs font-semibold text-slate-300">No Syslog Devices Discovered Yet</div>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Once firewalls, routers, or test frames arrive over UDP, TCP, or HTTP, each source appears here with configurable heartbeat thresholds.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] text-slate-500 uppercase">
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Host / Source IP</th>
                    <th className="py-2 pr-3">Vendor & Type</th>
                    <th className="py-2 pr-3">Last Seen</th>
                    <th className="py-2 pr-3">Events</th>
                    <th className="py-2 pr-3">Heartbeat Threshold</th>
                    <th className="py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {devices.map((dev) => (
                    <tr key={dev.id} data-testid={`monitored-device-${dev.hostname}`} className="text-slate-200">
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        {dev.status === 'online' && (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                            <CheckCircle2 className="w-3 h-3" /> Online
                          </span>
                        )}
                        {dev.status === 'silent' && (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                            <AlertTriangle className="w-3 h-3" /> Silent
                          </span>
                        )}
                        {dev.status === 'unmonitored' && (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
                            Paused
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="font-semibold text-slate-100">{dev.hostname}</div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {dev.sourceIp} · {dev.protocol}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">
                        <div>{dev.vendor}</div>
                        <div className="text-[11px] text-slate-500 capitalize">{dev.deviceType}</div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        <div className="flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {formatAgeSeconds(dev.silentForSeconds)}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{dev.eventCount.toLocaleString()}</td>
                      <td className="py-2.5 pr-3">
                        <select
                          value={dev.expectedIntervalMinutes}
                          onChange={(e) =>
                            handleUpdateDevice(dev, { expectedIntervalMinutes: Number(e.target.value) })
                          }
                          className="px-2 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
                        >
                          <option value={5}>5 min</option>
                          <option value={15}>15 min</option>
                          <option value={30}>30 min</option>
                          <option value={60}>1 hour</option>
                          <option value={240}>4 hours</option>
                          <option value={1440}>24 hours</option>
                        </select>
                      </td>
                      <td className="py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleUpdateDevice(dev, { monitorEnabled: !dev.monitorEnabled })}
                            className="px-2 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300"
                          >
                            {dev.monitorEnabled ? 'Pause' : 'Monitor'}
                          </button>
                          <button
                            type="button"
                            title="Simulate silent-device alert for this source"
                            onClick={() => handleCheckHeartbeats(dev.id)}
                            className="px-2 py-1 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-[11px] text-amber-300"
                          >
                            Test Alert
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteDevice(dev)}
                            aria-label={`Delete ${dev.hostname}`}
                            className="p-1 rounded-lg bg-slate-950 hover:bg-rose-950/60 border border-slate-800 text-slate-400 hover:text-rose-300"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* SECTION 3: RETENTION CLEANUP & QUICK FIREWALL BLOCK GENERATOR */}
      {section === 'retention' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Retention Policy */}
          <form
            onSubmit={handleSaveRetention}
            data-testid="retention-policy-form"
            className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-emerald-400" />
                Scheduled Log Retention & Cleanup
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Keep your on-premise SQLite SIEM database fast and bounded with automatic hourly pruning by age and maximum event cap.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-400 mb-1">Retain Logs (Days: 1–365)</label>
                <input
                  type="number"
                  data-testid="retention-days-input"
                  min={1}
                  max={365}
                  value={retentionDaysInput}
                  onChange={(e) => setRetentionDaysInput(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-400 mb-1">Max Stored Events (500–250,000)</label>
                <input
                  type="number"
                  data-testid="retention-max-events-input"
                  min={500}
                  max={250000}
                  step={500}
                  value={maxEventsInput}
                  onChange={(e) => setMaxEventsInput(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={autoPruneInput}
                onChange={(e) => setAutoPruneInput(e.target.checked)}
                className="accent-emerald-500"
              />
              Enable automatic hourly background cleanup
            </label>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-2">
              <span>
                Last Cleanup:{' '}
                <strong className="text-slate-200">
                  {retentionPolicy.lastPrunedAt ? new Date(retentionPolicy.lastPrunedAt).toLocaleString() : 'Never run'}
                </strong>
              </span>
              <span>
                Last Pruned: <strong className="text-slate-200 font-mono">{retentionPolicy.lastPrunedCount}</strong>
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="submit"
                data-testid="save-retention-btn"
                disabled={savingRetention}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
              >
                {savingRetention && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                Save Retention Policy
              </button>
              <button
                type="button"
                data-testid="run-retention-cleanup-btn"
                disabled={runningCleanup}
                onClick={handleRunCleanupNow}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-semibold transition-colors disabled:opacity-50"
              >
                {runningCleanup ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5 text-amber-400" />}
                Run Cleanup Now
              </button>
            </div>
          </form>

          {/* Standalone One-Click Firewall Block Generator Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <ShieldBan className="w-4 h-4 text-rose-400" />
                Quick Firewall Block Rule Generator
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Generate copy-ready containment and rollback CLI commands for FortiGate, Cisco ASA/IOS, Palo Alto, pfSense, MikroTik, and Linux firewalls. You can also click &ldquo;Block IP&rdquo; directly on any live log, alert, or correlated incident.
              </p>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-400 mb-1">Attacker IPv4 or IPv6 Address</label>
                <input
                  type="text"
                  data-testid="manual-block-ip-input"
                  value={manualBlockIp}
                  onChange={(e) => setManualBlockIp(e.target.value)}
                  placeholder="e.g. 185.220.101.5"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-rose-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-400 mb-1">Containment Reason / Ticket Comment</label>
                <input
                  type="text"
                  value={manualBlockReason}
                  onChange={(e) => setManualBlockReason(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-rose-500"
                />
              </div>
              <button
                type="button"
                data-testid="generate-manual-block-btn"
                disabled={!manualBlockIp.trim()}
                onClick={() => onOpenBlockModal(manualBlockIp.trim(), manualBlockReason.trim())}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition-colors disabled:opacity-40"
              >
                <ShieldBan className="w-3.5 h-3.5" />
                Generate Vendor Block Commands
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
