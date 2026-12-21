import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Zap,
  ShieldBan,
  ShieldCheck,
  ShieldAlert,
  Grid3X3,
  Mail,
  Download,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Play,
  Plus,
  Trash2,
  Copy,
  Check,
  KeyRound,
  Lock,
  Unlock,
  Crosshair,
  AlertTriangle,
  Clock,
  Sparkles,
  Loader2,
  Send,
  Database,
  ArrowRight,
  Sliders,
  Pencil,
  FlaskConical,
  GitBranch,
} from 'lucide-react';
import { clsx } from 'clsx';
import { useSocAuth } from '../context/SocAuthContext';
import { useIpInspect } from '../context/IpInspectContext';
import { useToast } from './Toast';
import SoarPlaybookBuilder, {
  type SoarActionType,
  type SoarPlaybook,
  type SoarSeverity,
  type SoarTriggerType,
} from './SoarPlaybookBuilder';
import SoarTestSandbox, { type IncomingSandboxPayload } from './SoarTestSandbox';
import SoarDriftRuleEngine from './SoarDriftRuleEngine';

type SoarQueueStatus = 'pending' | 'executed' | 'rejected' | 'failed';

interface EdlEntry {
  id: string;
  ip: string;
  reason: string;
  source: string;
  severity: SoarSeverity;
  status: 'active' | 'revoked';
  addedBy: string;
  createdAt: string;
  expiresAt: string | null;
}

interface EdlAllowlistRule {
  id: string;
  cidrOrIp: string;
  label: string;
  createdBy: string;
  createdAt: string;
}

interface EdlFeedConfig {
  tokenRequired: boolean;
  feedToken: string;
  defaultTtlHours: number;
  includeComments: boolean;
  lastFetchedAt: string | null;
  fetchCount: number;
}

interface SoarQueueItem {
  id: string;
  playbookId: string;
  playbookName: string;
  status: SoarQueueStatus;
  triggerType: string;
  severity: SoarSeverity;
  title: string;
  summary: string;
  targetIp: string | null;
  targetHost: string | null;
  mitreTactic: string;
  actions: SoarActionType[];
  executionResults: Array<{ action: SoarActionType; status: 'ok' | 'skipped' | 'error'; detail: string }>;
  createdAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
}

interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  tacticOrder: number;
  description: string;
  status: 'active_hit' | 'covered' | 'gap';
  matchedRules: Array<{ id: string; name: string; hitCount: number }>;
  alertHits: number;
  correlationHits: number;
  caseHits: number;
  recommendedRule: {
    name: string;
    description: string;
    pattern: string;
    alertSeverity: SoarSeverity;
    category: string;
    thresholdCount: number;
    windowSeconds: number;
  };
}

interface MitreMatrix {
  generatedAt: string;
  summary: {
    totalTechniques: number;
    coveredCount: number;
    activeHitCount: number;
    gapCount: number;
    coveragePercent: number;
  };
  tactics: Array<{
    name: string;
    order: number;
    covered: number;
    activeHits: number;
    total: number;
    techniques: MitreTechnique[];
  }>;
}

interface DigestConfig {
  enabled: boolean;
  cadence: 'daily' | 'weekly';
  dayOfWeek: number;
  utcHour: number;
  recipients: string[];
  lastSentAt: string | null;
  lastStatus: string | null;
  lastError: string | null;
}

interface SmtpStatus {
  configured: boolean;
  host: string | null;
  port: number | null;
  from: string | null;
}

const ACTION_META: Record<SoarActionType, { label: string; short: string; color: string }> = {
  add_to_edl: {
    label: 'Add IP to Firewall EDL',
    short: 'Firewall EDL',
    color: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
  },
  create_case: {
    label: 'Open SOC Incident Case',
    short: 'Create Case',
    color: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  },
  enrich_ioc: {
    label: 'Enrich IP (GeoIP + rDNS + IOC DB)',
    short: 'Enrich IP',
    color: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  },
  notify_webhooks: {
    label: 'Dispatch Alert Webhooks',
    short: 'Notify Webhooks',
    color: 'bg-purple-500/15 text-purple-400 border-purple-500/30',
  },
};

const TRIGGER_LABELS: Record<SoarTriggerType, string> = {
  any: 'Any SIEM Event',
  alert: 'SIEM Rule Alert',
  correlation: 'Multi-Stage Correlation',
  ioc_match: 'IOC Threat Match',
};

const DAYS_OF_WEEK = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

function sevBadge(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'bg-rose-500/15 text-rose-500 dark:text-rose-400 border-rose-500/35';
  if (s === 'high') return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/35';
  if (s === 'medium') return 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/35';
  return 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/35';
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

interface SoarDefenseHubViewProps {
  incomingSandboxPayload?: IncomingSandboxPayload | null;
  onConsumeIncomingSandboxPayload?: () => void;
}

export default function SoarDefenseHubView({
  incomingSandboxPayload,
  onConsumeIncomingSandboxPayload,
}: SoarDefenseHubViewProps = {}) {
  const { authFetch } = useSocAuth();
  const { inspectIp } = useIpInspect();
  const { showToast } = useToast();

  const [subTab, setSubTab] = useState<'approvals' | 'drift_rules' | 'sandbox' | 'edl' | 'mitre' | 'ops'>(() =>
    incomingSandboxPayload ? 'sandbox' : 'approvals'
  );

  useEffect(() => {
    if (incomingSandboxPayload) {
      setSubTab('sandbox');
    }
  }, [incomingSandboxPayload]);
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // SOAR state
  const [playbooks, setPlaybooks] = useState<SoarPlaybook[]>([]);
  const [queueItems, setQueueItems] = useState<SoarQueueItem[]>([]);
  const [queueCounts, setQueueCounts] = useState({ pending: 0, executed: 0, rejected: 0, failed: 0 });
  const [queueFilter, setQueueFilter] = useState<'pending' | 'executed' | 'rejected' | 'all'>('pending');
  const [showNewPlaybook, setShowNewPlaybook] = useState(false);
  const [editingPlaybook, setEditingPlaybook] = useState<SoarPlaybook | null>(null);
  const [sandboxFocusPlaybookId, setSandboxFocusPlaybookId] = useState<string | null>(null);

  // EDL state
  const [edlEntries, setEdlEntries] = useState<EdlEntry[]>([]);
  const [edlAllowlist, setEdlAllowlist] = useState<EdlAllowlistRule[]>([]);
  const [edlConfig, setEdlConfig] = useState<EdlFeedConfig | null>(null);
  const [edlVendorTab, setEdlVendorTab] = useState<'fortigate' | 'paloalto' | 'pfsense' | 'mikrotik'>('fortigate');
  const [edlFilter, setEdlFilter] = useState<'active' | 'all'>('active');
  const [newEdlIp, setNewEdlIp] = useState('');
  const [newEdlSeverity, setNewEdlSeverity] = useState<SoarSeverity>('High');
  const [newEdlTtl, setNewEdlTtl] = useState('72');
  const [newEdlReason, setNewEdlReason] = useState('');
  const [newAllowCidr, setNewAllowCidr] = useState('');
  const [newAllowLabel, setNewAllowLabel] = useState('');

  // MITRE state
  const [mitre, setMitre] = useState<MitreMatrix | null>(null);
  const [mitreFilter, setMitreFilter] = useState<'all' | 'active_hit' | 'gap' | 'covered'>('all');
  const [selectedTechId, setSelectedTechId] = useState<string | null>(null);

  // Digest & Backup state
  const [digestConfig, setDigestConfig] = useState<DigestConfig | null>(null);
  const [smtpStatus, setSmtpStatus] = useState<SmtpStatus | null>(null);
  const [digestEnabled, setDigestEnabled] = useState(false);
  const [digestCadence, setDigestCadence] = useState<'daily' | 'weekly'>('weekly');
  const [digestDay, setDigestDay] = useState(1);
  const [digestHour, setDigestHour] = useState(8);
  const [digestRecipients, setDigestRecipients] = useState('');

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [edlRes, pbRes, qRes, mitreRes, digRes] = await Promise.all([
        fetch('/api/soar/edl'),
        fetch('/api/soar/playbooks'),
        fetch('/api/soar/queue?status=all'),
        fetch('/api/soar/mitre'),
        fetch('/api/soc/digest/config'),
      ]);

      if (edlRes.ok) {
        const d = await edlRes.json();
        setEdlEntries(d.entries || []);
        setEdlAllowlist(d.allowlist || []);
        setEdlConfig(d.config || null);
      }
      if (pbRes.ok) {
        const d = await pbRes.json();
        setPlaybooks(d.playbooks || []);
      }
      if (qRes.ok) {
        const d = await qRes.json();
        setQueueItems(d.items || []);
        setQueueCounts(d.counts || { pending: 0, executed: 0, rejected: 0, failed: 0 });
      }
      if (mitreRes.ok) {
        const d = (await mitreRes.json()) as MitreMatrix;
        setMitre(d);
      }
      if (digRes.ok) {
        const d = await digRes.json();
        const cfg = d.config as DigestConfig;
        setDigestConfig(cfg);
        setSmtpStatus(d.smtp || null);
        setDigestEnabled(Boolean(cfg.enabled));
        setDigestCadence(cfg.cadence || 'weekly');
        setDigestDay(typeof cfg.dayOfWeek === 'number' ? cfg.dayOfWeek : 1);
        setDigestHour(typeof cfg.utcHour === 'number' ? cfg.utcHour : 8);
        setDigestRecipients((cfg.recipients || []).join(', '));
      }
    } catch (err: any) {
      showToast(err?.message || 'Failed to load SOAR & Defense Hub data.', 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const copyText = async (key: string, text: string, label = 'Copied to clipboard.') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      showToast(label, 'success');
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      showToast('Clipboard copy failed.', 'error');
    }
  };

  const activeEdlCount = useMemo(
    () => edlEntries.filter((e) => e.status === 'active').length,
    [edlEntries]
  );

  const visibleQueueItems = useMemo(() => {
    if (queueFilter === 'all') return queueItems;
    return queueItems.filter((item) => item.status === queueFilter);
  }, [queueItems, queueFilter]);

  const visibleEdlEntries = useMemo(() => {
    if (edlFilter === 'all') return edlEntries;
    return edlEntries.filter((e) => e.status === 'active');
  }, [edlEntries, edlFilter]);

  const selectedTechnique = useMemo(() => {
    if (!mitre || !selectedTechId) return null;
    return mitre.tactics.flatMap((t) => t.techniques).find((t) => t.id === selectedTechId) || null;
  }, [mitre, selectedTechId]);

  const feedOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const plainFeedUrl = useMemo(() => {
    const base = `${feedOrigin}/api/siem/edl/blocklist.txt`;
    if (edlConfig?.tokenRequired && edlConfig.feedToken) {
      return `${base}?token=${encodeURIComponent(edlConfig.feedToken)}`;
    }
    return base;
  }, [feedOrigin, edlConfig]);

  const mikrotikFeedUrl = useMemo(() => {
    const base = `${feedOrigin}/api/siem/edl/blocklist.txt?format=mikrotik`;
    if (edlConfig?.tokenRequired && edlConfig.feedToken) {
      return `${base}&token=${encodeURIComponent(edlConfig.feedToken)}`;
    }
    return base;
  }, [feedOrigin, edlConfig]);

  const vendorEdlSnippets = useMemo(() => {
    return {
      fortigate: `# FortiGate Threat Feed (External Dynamic Blocklist)\nconfig system external-resource\n  edit "NetSec-SIEM-EDL"\n    set type address\n    set resource "${plainFeedUrl}"\n    set refresh-rate 5\n  next\nend\n\n# Reference "NetSec-SIEM-EDL" as Source Address in a WAN Deny policy`,
      paloalto: `# Palo Alto PAN-OS External Dynamic List\n# Objects -> External Dynamic Lists -> Add:\n#   Name:   NetSec-SIEM-EDL\n#   Type:   IP List\n#   Source: ${plainFeedUrl}\n#   Check for Updates: Five Minute\n\nset vsys vsys1 external-list NetSec-SIEM-EDL type ip url "${plainFeedUrl}"\nset vsys vsys1 external-list NetSec-SIEM-EDL type ip recurring five-minute\ncommit`,
      pfsense: `# pfSense / OPNsense Firewall Alias (URL Table IPs)\n# Firewall -> Aliases -> URLs -> Add:\n#   Name: NetSec_SIEM_EDL\n#   Type: URL Table (IPs)\n#   URL:  ${plainFeedUrl}\n#   Update Frequency: Every 1 day (or via pfBlockerNG every 15m)\n\n# Create a WAN Floating/Inbound Block rule using Source = NetSec_SIEM_EDL`,
      mikrotik: `# MikroTik RouterOS Scheduled EDL Sync\n/system scheduler add name="sync-netsec-edl" interval=10m on-event={\n  /tool fetch url="${mikrotikFeedUrl}" mode=http dst-path=netsec-edl.rsc;\n  :delay 2s;\n  /import file-name=netsec-edl.rsc;\n}\n\n# Drop packets from address-list=siem_edl_blocklist:\n/ip firewall filter add chain=forward src-address-list=siem_edl_blocklist action=drop comment="NetSec EDL Block"`,
    };
  }, [plainFeedUrl, mikrotikFeedUrl]);

  // --- Handlers ---

  const handleSimulateTrigger = async () => {
    setBusyKey('simulate');
    try {
      const resp = await authFetch('/api/soar/queue/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '185.220.101.44' }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Simulation failed.');
      setQueueItems(d.items || []);
      setQueueCounts(d.counts || { pending: 0, executed: 0, rejected: 0, failed: 0 });
      setSubTab('approvals');
      setQueueFilter('pending');
      showToast(
        d.triggeredCount > 0
          ? `Simulated critical SIEM alert matched ${d.triggeredCount} SOAR playbook(s) — ready for review.`
          : 'No enabled SOAR playbooks matched the simulated event.',
        d.triggeredCount > 0 ? 'success' : 'info'
      );
      await loadAll();
    } catch (err: any) {
      showToast(err?.message || 'Failed to simulate SOAR trigger.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleApproveQueue = async (id: string) => {
    setBusyKey(`approve-${id}`);
    try {
      const resp = await authFetch(`/api/soar/queue/${encodeURIComponent(id)}/approve`, {
        method: 'POST',
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Approval execution failed.');
      setQueueItems(d.items || []);
      setQueueCounts(d.counts || { pending: 0, executed: 0, rejected: 0, failed: 0 });
      showToast('SOAR playbook actions executed and recorded in Audit Log.', 'success');
      await loadAll();
    } catch (err: any) {
      showToast(err?.message || 'Failed to execute queued action.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleRejectQueue = async (id: string) => {
    setBusyKey(`reject-${id}`);
    try {
      const resp = await authFetch(`/api/soar/queue/${encodeURIComponent(id)}/reject`, {
        method: 'POST',
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Rejection failed.');
      setQueueItems(d.items || []);
      setQueueCounts(d.counts || { pending: 0, executed: 0, rejected: 0, failed: 0 });
      showToast('Proposed SOAR action rejected.', 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to reject queued action.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleTogglePlaybook = async (pb: SoarPlaybook, patch: Partial<SoarPlaybook>) => {
    setBusyKey(`pb-${pb.id}`);
    try {
      const resp = await authFetch(`/api/soar/playbooks/${encodeURIComponent(pb.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to update playbook.');
      setPlaybooks(d.playbooks || []);
      showToast(`Updated playbook "${pb.name}".`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to update playbook.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeletePlaybook = async (pb: SoarPlaybook) => {
    setBusyKey(`delpb-${pb.id}`);
    try {
      const resp = await authFetch(`/api/soar/playbooks/${encodeURIComponent(pb.id)}`, {
        method: 'DELETE',
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to delete playbook.');
      setPlaybooks(d.playbooks || []);
      showToast(`Deleted playbook "${pb.name}".`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete playbook.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddEdlEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEdlIp.trim()) return;
    setBusyKey('add-edl');
    try {
      const ttlNum = Number(newEdlTtl);
      const resp = await authFetch('/api/soar/edl/entries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: newEdlIp.trim(),
          severity: newEdlSeverity,
          ttlHours: Number.isFinite(ttlNum) ? ttlNum : 72,
          reason: newEdlReason.trim() || 'Manual perimeter blocklist entry',
          source: 'Manual',
        }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to add IP to EDL.');
      setEdlEntries(d.entries || []);
      setNewEdlIp('');
      setNewEdlReason('');
      showToast(`Added ${d.entry?.ip} to live Firewall EDL feed.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to add IP to EDL.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleEdlEntry = async (entry: EdlEntry) => {
    setBusyKey(`edl-${entry.id}`);
    try {
      const nextStatus = entry.status === 'active' ? 'revoked' : 'active';
      const resp = await authFetch(`/api/soar/edl/entries/${encodeURIComponent(entry.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to update EDL entry.');
      setEdlEntries(d.entries || []);
      showToast(`${nextStatus === 'revoked' ? 'Revoked' : 'Reactivated'} ${entry.ip} on EDL feed.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to update EDL entry.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteEdlEntry = async (entry: EdlEntry) => {
    setBusyKey(`deledl-${entry.id}`);
    try {
      const resp = await authFetch(`/api/soar/edl/entries/${encodeURIComponent(entry.id)}`, {
        method: 'DELETE',
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to delete EDL entry.');
      setEdlEntries(d.entries || []);
      showToast(`Removed ${entry.ip} from EDL history.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete EDL entry.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleUpdateEdlConfig = async (patch: Record<string, unknown>) => {
    setBusyKey('edl-config');
    try {
      const resp = await authFetch('/api/soar/edl/config', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to update EDL settings.');
      setEdlConfig(d.config);
      showToast(
        patch.rotateToken ? 'Rotated EDL feed access token.' : 'Updated Firewall EDL feed configuration.',
        'success'
      );
    } catch (err: any) {
      showToast(err?.message || 'Failed to update EDL settings.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAllowCidr.trim()) return;
    setBusyKey('add-allow');
    try {
      const resp = await authFetch('/api/soar/edl/allowlist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cidrOrIp: newAllowCidr.trim(), label: newAllowLabel.trim() || 'Protected Network' }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to add allowlist rule.');
      setEdlAllowlist(d.allowlist || []);
      setNewAllowCidr('');
      setNewAllowLabel('');
      showToast(`Protected ${d.rule?.cidrOrIp} in EDL safety allowlist.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to add allowlist rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteAllowlist = async (rule: EdlAllowlistRule) => {
    setBusyKey(`delallow-${rule.id}`);
    try {
      const resp = await authFetch(`/api/soar/edl/allowlist/${encodeURIComponent(rule.id)}`, {
        method: 'DELETE',
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to remove allowlist rule.');
      setEdlAllowlist(d.allowlist || []);
      showToast(`Removed ${rule.cidrOrIp} from allowlist.`, 'info');
    } catch (err: any) {
      showToast(err?.message || 'Failed to remove allowlist rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeployMitreRule = async (tech: MitreTechnique) => {
    setBusyKey(`mitre-${tech.id}`);
    try {
      const resp = await authFetch('/api/soar/mitre/deploy-rule', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ techniqueId: tech.id }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to deploy SIEM detection rule.');
      if (d.matrix) setMitre(d.matrix);
      showToast(`Deployed SIEM detection rule "${d.rule?.name}" for ${tech.id}.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to deploy SIEM rule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveDigest = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyKey('save-digest');
    try {
      const recipients = digestRecipients
        .split(/[\s,;]+/)
        .map((r) => r.trim())
        .filter(Boolean);
      const resp = await authFetch('/api/soc/digest/config', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: digestEnabled,
          cadence: digestCadence,
          dayOfWeek: digestDay,
          utcHour: digestHour,
          recipients,
        }),
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d?.error || 'Failed to save digest schedule.');
      setDigestConfig(d.config);
      setSmtpStatus(d.smtp || null);
      showToast('Saved Executive Digest email schedule.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save digest schedule.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSendDigestNow = async () => {
    setBusyKey('send-digest');
    try {
      const resp = await authFetch('/api/soc/digest/send-now', { method: 'POST' });
      const d = await resp.json();
      if (d.config) setDigestConfig(d.config);
      if (!resp.ok) throw new Error(d?.error || 'Digest send failed.');
      showToast('Executive Digest email dispatched successfully!', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to send digest email.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const handleExportBackup = async () => {
    setBusyKey('backup');
    try {
      const resp = await authFetch('/api/soc/backup/export');
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        throw new Error(errBody?.error || 'Backup export failed.');
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const stamp = new Date().toISOString().slice(0, 10);
      const a = document.createElement('a');
      a.href = url;
      a.download = `netsec-soc-backup-${stamp}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Downloaded full SOC & SIEM JSON backup snapshot.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Backup export failed.', 'error');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-500">
              <Zap size={18} />
            </div>
            <div>
              <h1 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
                SOAR Playbooks, Firewall EDL & MITRE ATT&CK Hub
              </h1>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Approve-first response automation, live firewall threat feeds, ATT&CK blind-spot detection, and backup operations
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setSubTab('sandbox')}
            className={clsx(
              'px-3 py-2 rounded-xl border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
              subTab === 'sandbox'
                ? 'bg-emerald-600 border-emerald-500 text-white'
                : 'bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
            )}
          >
            <FlaskConical size={13} />
            Playbook Test Sandbox
          </button>
          <button
            type="button"
            disabled={busyKey !== null}
            onClick={handleSimulateTrigger}
            className="px-3 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 whitespace-nowrap"
            title="Queues a live sample SOAR approval action in the Approval Queue"
          >
            {busyKey === 'simulate' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
            Simulate Live Trigger
          </button>
          <button
            type="button"
            disabled={busyKey !== null}
            onClick={handleExportBackup}
            className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            {busyKey === 'backup' ? <Loader2 size={13} className="animate-spin" /> : <Download size={13} />}
            Export SOC Backup
          </button>
          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={loading}
            className="p-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 transition-colors"
            title="Refresh all hub panels"
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <button
          type="button"
          onClick={() => setSubTab('approvals')}
          className={clsx(
            'text-left rounded-2xl border p-4 transition-colors',
            queueCounts.pending > 0
              ? 'border-amber-500/45 bg-amber-500/5 hover:bg-amber-500/10'
              : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 hover:border-zinc-300 dark:hover:border-zinc-700'
          )}
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center justify-between">
            <span>Pending Approvals</span>
            <Clock size={14} className={queueCounts.pending > 0 ? 'text-amber-500' : 'text-zinc-400'} />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              {queueCounts.pending}
            </span>
            <span className="text-xs text-zinc-500">
              {queueCounts.executed} executed · {playbooks.filter((p) => p.enabled).length} playbooks live
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('edl')}
          className="text-left rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 hover:border-zinc-300 dark:hover:border-zinc-700 p-4 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center justify-between">
            <span>Active Firewall EDL</span>
            <ShieldBan size={14} className="text-rose-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              {activeEdlCount}
            </span>
            <span className="text-xs text-zinc-500">
              blocked IPs · {edlConfig?.fetchCount ?? 0} firewall pulls
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('mitre')}
          className="text-left rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 hover:border-zinc-300 dark:hover:border-zinc-700 p-4 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center justify-between">
            <span>MITRE ATT&CK Coverage</span>
            <Grid3X3 size={14} className="text-emerald-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              {mitre ? `${mitre.summary.coveragePercent}%` : '—'}
            </span>
            <span className="text-xs text-zinc-500">
              {mitre ? `${mitre.summary.activeHitCount} active hits · ${mitre.summary.gapCount} gaps` : 'Loading...'}
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('ops')}
          className="text-left rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 hover:border-zinc-300 dark:hover:border-zinc-700 p-4 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500 flex items-center justify-between">
            <span>Executive Digest</span>
            <Mail size={14} className="text-sky-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-zinc-900 dark:text-zinc-100">
              {digestConfig?.enabled ? (digestConfig.cadence === 'daily' ? 'Daily' : 'Weekly') : 'Manual'}
            </span>
            <span className="text-xs text-zinc-500">
              {smtpStatus?.configured ? 'SMTP Ready' : 'SMTP Env Needed'}
            </span>
          </div>
        </button>
      </div>

      {/* Sub-tab navigation */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-zinc-200 dark:border-zinc-800 pb-2">
        {([
          { id: 'approvals', label: 'Approvals & SOAR Playbooks', icon: Zap, badge: queueCounts.pending },
          { id: 'drift_rules', label: 'Drift Routing Rules', icon: GitBranch, badge: 0 },
          { id: 'sandbox', label: 'Playbook Test Sandbox', icon: FlaskConical, badge: playbooks.filter((p) => !p.enabled).length },
          { id: 'edl', label: 'Firewall EDL Blocklist', icon: ShieldBan, badge: activeEdlCount },
          { id: 'mitre', label: 'MITRE ATT&CK Matrix', icon: Grid3X3, badge: mitre?.summary.gapCount || 0 },
          { id: 'ops', label: 'Digest Emails & Backups', icon: Mail, badge: 0 },
        ] as const).map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={clsx(
                'px-3.5 py-2 rounded-xl text-xs font-semibold inline-flex items-center gap-2 transition-colors border',
                active
                  ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                  : 'bg-transparent border-transparent text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800/60'
              )}
            >
              <Icon size={14} />
              <span>{t.label}</span>
              {t.badge > 0 && (
                <span
                  className={clsx(
                    'text-[10px] font-mono px-1.5 py-0.5 rounded-md',
                    active
                      ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-200'
                      : 'bg-zinc-200 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300'
                  )}
                >
                  {t.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* =================================================================== */}
      {/* TAB 1: APPROVALS & VISUAL IF-THEN SOAR PLAYBOOKS                    */}
      {/* =================================================================== */}
      {subTab === 'approvals' && (
        <div className="space-y-6">
          {/* Approval Queue */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
            <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <ShieldAlert size={16} className="text-amber-500" />
                  Analyst Response Approval Queue
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Matched SIEM alerts and correlations wait here for one-click analyst approval before modifying Firewall EDL or opening cases.
                </p>
              </div>
              <div className="flex items-center gap-1">
                {(['pending', 'executed', 'rejected', 'all'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setQueueFilter(f)}
                    className={clsx(
                      'px-2.5 py-1.5 rounded-lg text-xs font-semibold capitalize transition-colors border',
                      queueFilter === f
                        ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-transparent'
                        : 'bg-zinc-50 dark:bg-zinc-950 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-800'
                    )}
                  >
                    {f} {f !== 'all' ? `(${queueCounts[f]})` : ''}
                  </button>
                ))}
              </div>
            </div>

            {visibleQueueItems.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <CheckCircle2 size={28} className="mx-auto text-emerald-500/70" />
                <div className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
                  No {queueFilter === 'all' ? '' : queueFilter} SOAR actions in queue
                </div>
                <p className="text-xs text-zinc-500 max-w-md mx-auto">
                  When live SIEM rules or correlation engines trigger an enabled playbook, proposed containment actions appear here. Click &ldquo;Simulate SOAR Trigger&rdquo; above to test an end-to-end approval flow.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {visibleQueueItems.map((item) => (
                  <div key={item.id} className="p-4 sm:p-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                    <div className="space-y-2 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className={clsx('text-[10px] font-bold uppercase px-2 py-0.5 rounded border', sevBadge(item.severity))}>
                          {item.severity}
                        </span>
                        <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/25">
                          {item.playbookName}
                        </span>
                        <span className="text-[11px] text-zinc-500">{fmtDate(item.createdAt)}</span>
                        {item.status !== 'pending' && (
                          <span
                            className={clsx(
                              'text-[10px] font-bold uppercase px-2 py-0.5 rounded',
                              item.status === 'executed'
                                ? 'bg-emerald-500/15 text-emerald-500'
                                : item.status === 'rejected'
                                ? 'bg-zinc-500/15 text-zinc-400'
                                : 'bg-rose-500/15 text-rose-400'
                            )}
                          >
                            {item.status} {item.decidedBy ? `by ${item.decidedBy}` : ''}
                          </span>
                        )}
                      </div>

                      <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">{item.title}</div>
                      <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{item.summary}</p>

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {item.targetIp && (
                          <button
                            type="button"
                            onClick={() => inspectIp(item.targetIp!, `SOAR Queue: ${item.title}`)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/15 hover:text-emerald-500 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-800 dark:text-zinc-200 transition-colors"
                          >
                            <Crosshair size={12} />
                            {item.targetIp}
                          </button>
                        )}
                        {item.targetHost && (
                          <span className="text-[11px] font-mono text-zinc-500 px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800">
                            Host: {item.targetHost}
                          </span>
                        )}
                        {item.actions.map((act) => (
                          <span
                            key={act}
                            className={clsx('text-[10px] font-semibold px-2 py-1 rounded-lg border', ACTION_META[act]?.color)}
                          >
                            {ACTION_META[act]?.short || act}
                          </span>
                        ))}
                      </div>

                      {item.executionResults && item.executionResults.length > 0 && (
                        <div className="mt-2 pt-2 border-t border-zinc-200 dark:border-zinc-800/80 space-y-1">
                          {item.executionResults.map((res, idx) => (
                            <div key={`${item.id}-res-${idx}`} className="text-[11px] flex items-center gap-2">
                              <span
                                className={clsx(
                                  'font-bold uppercase text-[10px] px-1.5 py-0.5 rounded',
                                  res.status === 'ok'
                                    ? 'bg-emerald-500/15 text-emerald-500'
                                    : res.status === 'skipped'
                                    ? 'bg-amber-500/15 text-amber-500'
                                    : 'bg-rose-500/15 text-rose-500'
                                )}
                              >
                                {res.status}
                              </span>
                              <span className="font-semibold text-zinc-700 dark:text-zinc-300">
                                {ACTION_META[res.action]?.short || res.action}:
                              </span>
                              <span className="text-zinc-500 dark:text-zinc-400">{res.detail}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {item.status === 'pending' && (
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => void handleApproveQueue(item.id)}
                          className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
                        >
                          {busyKey === `approve-${item.id}` ? (
                            <Loader2 size={13} className="animate-spin" />
                          ) : (
                            <CheckCircle2 size={14} />
                          )}
                          Approve & Execute
                        </button>
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => void handleRejectQueue(item.id)}
                          className="px-3 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-rose-500/15 hover:text-rose-500 border border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50"
                        >
                          <XCircle size={14} />
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Visual If-Then SOAR Playbooks */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
            <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Sliders size={15} className="text-emerald-500" />
                  Visual If-Then SOAR Playbooks ({playbooks.length})
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Automatically evaluate live SIEM alerts, correlations, and IOC matches against response rules.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  if (showNewPlaybook) {
                    setShowNewPlaybook(false);
                    setEditingPlaybook(null);
                  } else {
                    setEditingPlaybook(null);
                    setShowNewPlaybook(true);
                  }
                }}
                className="px-3 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
              >
                <Plus size={14} />
                {showNewPlaybook ? 'Close Visual Builder' : 'New Visual Playbook'}
              </button>
            </div>

            {showNewPlaybook && (
              <SoarPlaybookBuilder
                editingPlaybook={editingPlaybook}
                onSaved={(updatedPlaybooks) => {
                  setPlaybooks(updatedPlaybooks);
                  setShowNewPlaybook(false);
                  setEditingPlaybook(null);
                }}
                onCancel={() => {
                  setShowNewPlaybook(false);
                  setEditingPlaybook(null);
                }}
                onLiveSimulated={() => void loadAll()}
              />
            )}

            <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
              {playbooks.map((pb) => (
                <div key={pb.id} className="p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="space-y-2 min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={clsx(
                          'w-2 h-2 rounded-full',
                          pb.enabled ? 'bg-emerald-500' : 'bg-zinc-400'
                        )}
                      />
                      <span className="text-sm font-bold text-zinc-900 dark:text-zinc-100">{pb.name}</span>
                      <span
                        className={clsx(
                          'text-[10px] font-bold uppercase px-2 py-0.5 rounded border',
                          pb.requireApproval
                            ? 'bg-amber-500/10 text-amber-600 dark:text-amber-300 border-amber-500/30'
                            : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-300 border-emerald-500/30'
                        )}
                      >
                        {pb.requireApproval ? 'Approve-First' : 'Auto-Execute'}
                      </span>
                      <span className="text-[11px] text-zinc-500">
                        {pb.hitCount} triggers {pb.lastTriggeredAt ? `· Last ${fmtDate(pb.lastTriggeredAt)}` : ''}
                      </span>
                    </div>
                    {pb.description && <p className="text-xs text-zinc-500">{pb.description}</p>}

                    {/* Visual IF -> THEN pipeline */}
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="font-bold uppercase text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-500">
                        WHEN
                      </span>
                      <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                        {TRIGGER_LABELS[pb.triggerType]}
                      </span>
                      <span className={clsx('px-2 py-0.5 rounded border font-semibold', sevBadge(pb.minSeverity))}>
                        ≥ {pb.minSeverity}
                      </span>
                      {pb.publicIpOnly && (
                        <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500">
                          Public IP Only
                        </span>
                      )}

                      {((Array.isArray(pb.conditions) && pb.conditions.length > 0) || pb.keywordFilter) && (
                        <>
                          <ArrowRight size={12} className="text-zinc-400 mx-0.5" />
                          <span className="font-bold uppercase text-[10px] px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-500">
                            IF {pb.conditions && pb.conditions.length > 1 ? pb.conditionLogic : ''}
                          </span>
                          {pb.keywordFilter && (
                            <span className="px-2 py-0.5 rounded bg-violet-500/10 border border-violet-500/25 font-mono text-violet-700 dark:text-violet-300">
                              keyword contains &ldquo;{pb.keywordFilter}&rdquo;
                            </span>
                          )}
                          {(pb.conditions || []).map((cond) => (
                            <span
                              key={cond.id}
                              className="px-2 py-0.5 rounded bg-violet-500/10 border border-violet-500/25 font-mono text-violet-700 dark:text-violet-300"
                            >
                              {cond.field} {cond.operator.replace(/_/g, ' ')} &ldquo;{cond.value}&rdquo;
                            </span>
                          ))}
                        </>
                      )}

                      <ArrowRight size={13} className="text-zinc-400 mx-0.5" />
                      <span className="font-bold uppercase text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-500">
                        THEN
                      </span>
                      {pb.actions.map((act) => (
                        <span
                          key={act}
                          className={clsx('px-2 py-0.5 rounded border font-semibold', ACTION_META[act]?.color)}
                        >
                          {ACTION_META[act]?.short || act}
                        </span>
                      ))}
                      {pb.actions.includes('create_case') && pb.actionConfig?.caseAssignee && (
                        <span className="px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/25 text-[10px] text-sky-600 dark:text-sky-300">
                          Owner: {pb.actionConfig.caseAssignee}
                        </span>
                      )}
                      {pb.actions.includes('enrich_ioc') && pb.actionConfig?.enrichVerdict && (
                        <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/25 text-[10px] text-amber-600 dark:text-amber-300">
                          {pb.actionConfig.enrichVerdict} · {pb.actionConfig.enrichConfidence ?? 90}%
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 flex-wrap">
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => {
                        setSandboxFocusPlaybookId(pb.id);
                        setSubTab('sandbox');
                      }}
                      className="px-2.5 py-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                    >
                      <FlaskConical size={11} />
                      Test in Sandbox
                    </button>
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => {
                        setEditingPlaybook(pb);
                        setShowNewPlaybook(true);
                      }}
                      className="px-2.5 py-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 hover:bg-sky-500/20 text-[11px] font-semibold text-sky-700 dark:text-sky-300 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                    >
                      <Pencil size={11} />
                      Edit Flow
                    </button>
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void handleTogglePlaybook(pb, { requireApproval: !pb.requireApproval })}
                      className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap"
                    >
                      {pb.requireApproval ? 'Switch to Auto' : 'Require Approval'}
                    </button>
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void handleTogglePlaybook(pb, { enabled: !pb.enabled })}
                      className={clsx(
                        'px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition-colors whitespace-nowrap',
                        pb.enabled
                          ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-600 dark:text-emerald-400'
                          : 'bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-500'
                      )}
                    >
                      {pb.enabled ? 'Enabled' : 'Paused'}
                    </button>
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void handleDeletePlaybook(pb)}
                      className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10 transition-colors"
                      title="Delete playbook"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 2: DRIFT INGESTION & CASE ROUTING CONFIGURATION RULE ENGINE     */}
      {/* =================================================================== */}
      {subTab === 'drift_rules' && (
        <SoarDriftRuleEngine
          playbooks={playbooks}
          onRefreshHub={loadAll}
        />
      )}

      {/* =================================================================== */}
      {/* TAB 3: PLAYBOOK TEST SANDBOX (DRY-RUN ALERT SIMULATOR)              */}
      {/* =================================================================== */}
      {subTab === 'sandbox' && (
        <SoarTestSandbox
          playbooks={playbooks}
          focusedPlaybookId={sandboxFocusPlaybookId}
          onClearFocus={() => setSandboxFocusPlaybookId(null)}
          onTogglePlaybook={handleTogglePlaybook}
          onEditPlaybook={(pb) => {
            setEditingPlaybook(pb);
            setShowNewPlaybook(true);
            setSubTab('approvals');
          }}
          busyKey={busyKey}
          incomingPayload={incomingSandboxPayload}
          onConsumeIncomingPayload={onConsumeIncomingSandboxPayload}
        />
      )}

      {/* =================================================================== */}
      {/* TAB 2: FIREWALL EDL (EXTERNAL DYNAMIC LIST) BLOCKLIST               */}
      {/* =================================================================== */}
      {subTab === 'edl' && (
        <div className="space-y-6">
          {/* Live Feed URL & Vendor Integration */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <ShieldBan size={16} className="text-rose-500" />
                  Live Perimeter Firewall EDL Feed
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Point FortiGate, Palo Alto PAN-OS, pfSense/OPNsense, or MikroTik RouterOS to this endpoint to automatically drop blocked IPs.
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs text-zinc-500">
                <span className="px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 font-mono">
                  Pulls: {edlConfig?.fetchCount ?? 0}
                </span>
                <span className="px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800">
                  Last pull: {fmtDate(edlConfig?.lastFetchedAt)}
                </span>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              <div className="flex-1 px-3.5 py-2.5 rounded-xl bg-zinc-950 text-emerald-400 font-mono text-xs border border-zinc-800 overflow-x-auto whitespace-nowrap">
                {plainFeedUrl}
              </div>
              <button
                type="button"
                onClick={() => void copyText('edl-url', plainFeedUrl, 'Copied plaintext EDL feed URL.')}
                className="px-3.5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 shrink-0"
              >
                {copiedKey === 'edl-url' ? <Check size={14} /> : <Copy size={14} />}
                Copy Feed URL
              </button>
              <button
                type="button"
                onClick={() => void copyText('edl-mt', mikrotikFeedUrl, 'Copied MikroTik RouterOS script URL.')}
                className="px-3 py-2.5 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 text-xs font-semibold inline-flex items-center justify-center gap-1.5 shrink-0"
              >
                {copiedKey === 'edl-mt' ? <Check size={14} /> : <Copy size={14} />}
                MikroTik URL
              </button>
            </div>

            {/* Feed Guardrail Controls */}
            {edlConfig && (
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="button"
                  disabled={busyKey === 'edl-config'}
                  onClick={() => void handleUpdateEdlConfig({ tokenRequired: !edlConfig.tokenRequired })}
                  className={clsx(
                    'px-3 py-1.5 rounded-xl text-xs font-semibold border inline-flex items-center gap-1.5 transition-colors',
                    edlConfig.tokenRequired
                      ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-600 dark:text-emerald-400'
                      : 'bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300'
                  )}
                >
                  {edlConfig.tokenRequired ? <Lock size={13} /> : <Unlock size={13} />}
                  Feed Token Auth: {edlConfig.tokenRequired ? 'Required' : 'Open (LAN/VLAN)'}
                </button>

                {edlConfig.tokenRequired && (
                  <button
                    type="button"
                    disabled={busyKey === 'edl-config'}
                    onClick={() => void handleUpdateEdlConfig({ rotateToken: true })}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-1.5"
                  >
                    <KeyRound size={13} />
                    Rotate Feed Token
                  </button>
                )}

                <div className="inline-flex items-center gap-2 text-xs text-zinc-500">
                  <span>Default Block TTL:</span>
                  <select
                    value={edlConfig.defaultTtlHours}
                    onChange={(e) => void handleUpdateEdlConfig({ defaultTtlHours: Number(e.target.value) })}
                    className="px-2.5 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-800 dark:text-zinc-200"
                  >
                    <option value={6}>6 hours</option>
                    <option value={24}>24 hours</option>
                    <option value={72}>72 hours (3 days)</option>
                    <option value={168}>168 hours (7 days)</option>
                    <option value={0}>Permanent (No expiry)</option>
                  </select>
                </div>
              </div>
            )}

            {/* Vendor Configuration Snippets */}
            <div className="pt-2 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {([
                    { id: 'fortigate', label: 'FortiGate' },
                    { id: 'paloalto', label: 'Palo Alto PAN-OS' },
                    { id: 'pfsense', label: 'pfSense / OPNsense' },
                    { id: 'mikrotik', label: 'MikroTik RouterOS' },
                  ] as const).map((v) => (
                    <button
                      key={v.id}
                      type="button"
                      onClick={() => setEdlVendorTab(v.id)}
                      className={clsx(
                        'px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors',
                        edlVendorTab === v.id
                          ? 'bg-rose-500/15 border-rose-500/35 text-rose-600 dark:text-rose-300'
                          : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 text-zinc-500'
                      )}
                    >
                      {v.label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() =>
                    void copyText('vendor-snippet', vendorEdlSnippets[edlVendorTab], 'Copied firewall EDL setup snippet.')
                  }
                  className="px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 text-xs font-semibold text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5"
                >
                  {copiedKey === 'vendor-snippet' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                  Copy Config
                </button>
              </div>
              <pre className="p-3.5 rounded-xl bg-zinc-950 border border-zinc-800 text-[11px] font-mono text-zinc-200 overflow-x-auto leading-relaxed">
                {vendorEdlSnippets[edlVendorTab]}
              </pre>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
            {/* Active Blocklist Entries */}
            <div className="xl:col-span-2 rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden">
              <div className="px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  Blocked IP Entries ({activeEdlCount} active)
                </h3>
                <div className="flex items-center gap-1">
                  {(['active', 'all'] as const).map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setEdlFilter(f)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-xs font-semibold capitalize border',
                        edlFilter === f
                          ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-transparent'
                          : 'border-zinc-200 dark:border-zinc-800 text-zinc-500'
                      )}
                    >
                      {f}
                    </button>
                  ))}
                </div>
              </div>

              {/* Add IP form */}
              <form
                onSubmit={handleAddEdlEntry}
                className="p-4 bg-zinc-50 dark:bg-zinc-950/60 border-b border-zinc-200 dark:border-zinc-800 grid grid-cols-1 sm:grid-cols-12 gap-2"
              >
                <input
                  type="text"
                  required
                  value={newEdlIp}
                  onChange={(e) => setNewEdlIp(e.target.value)}
                  placeholder="Public IP (e.g., 185.220.101.44)"
                  className="sm:col-span-3 px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                />
                <input
                  type="text"
                  value={newEdlReason}
                  onChange={(e) => setNewEdlReason(e.target.value)}
                  placeholder="Block reason"
                  className="sm:col-span-4 px-3 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
                <select
                  value={newEdlSeverity}
                  onChange={(e) => setNewEdlSeverity(e.target.value as SoarSeverity)}
                  className="sm:col-span-2 px-2.5 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                >
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
                <select
                  value={newEdlTtl}
                  onChange={(e) => setNewEdlTtl(e.target.value)}
                  className="sm:col-span-1 px-2 py-2 rounded-xl bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                >
                  <option value="24">24h</option>
                  <option value="72">72h</option>
                  <option value="168">7d</option>
                  <option value="0">∞</option>
                </select>
                <button
                  type="submit"
                  disabled={busyKey === 'add-edl'}
                  className="sm:col-span-2 px-3 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold inline-flex items-center justify-center gap-1"
                >
                  <Plus size={13} />
                  Block IP
                </button>
              </form>

              {visibleEdlEntries.length === 0 ? (
                <div className="p-8 text-center text-xs text-zinc-500">
                  No {edlFilter === 'active' ? 'active' : ''} IPs on the Firewall EDL blocklist yet.
                </div>
              ) : (
                <div className="divide-y divide-zinc-200 dark:divide-zinc-800 max-h-96 overflow-y-auto">
                  {visibleEdlEntries.map((entry) => (
                    <div key={entry.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <button
                            type="button"
                            onClick={() => inspectIp(entry.ip, `Firewall EDL: ${entry.reason}`)}
                            className="font-mono text-xs font-bold text-zinc-900 dark:text-zinc-100 hover:text-emerald-500 inline-flex items-center gap-1"
                          >
                            <Crosshair size={12} className="text-emerald-500" />
                            {entry.ip}
                          </button>
                          <span className={clsx('text-[10px] font-bold px-1.5 py-0.5 rounded border', sevBadge(entry.severity))}>
                            {entry.severity}
                          </span>
                          <span
                            className={clsx(
                              'text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded',
                              entry.status === 'active'
                                ? 'bg-rose-500/15 text-rose-500'
                                : 'bg-zinc-500/15 text-zinc-400'
                            )}
                          >
                            {entry.status}
                          </span>
                          <span className="text-[10px] text-zinc-500">{entry.source}</span>
                        </div>
                        <div className="text-xs text-zinc-600 dark:text-zinc-400 truncate">{entry.reason}</div>
                        <div className="text-[10px] text-zinc-500">
                          Added {fmtDate(entry.createdAt)} by {entry.addedBy} · Expires{' '}
                          {entry.expiresAt ? fmtDate(entry.expiresAt) : 'Never'}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => void handleToggleEdlEntry(entry)}
                          className="px-2.5 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 text-[11px] font-semibold text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                        >
                          {entry.status === 'active' ? 'Revoke' : 'Reactivate'}
                        </button>
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => void handleDeleteEdlEntry(entry)}
                          className="p-1.5 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10"
                          title="Delete entry"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Safety Allowlist Guardrails */}
            <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden flex flex-col">
              <div className="px-4 py-3.5 border-b border-zinc-200 dark:border-zinc-800">
                <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                  <ShieldCheck size={15} className="text-sky-500" />
                  Safety Allowlist Guardrails
                </h3>
                <p className="text-[11px] text-zinc-500 mt-0.5">
                  IPs matching these CIDRs are permanently rejected from EDL blocks to prevent self-lockout.
                </p>
              </div>

              <form onSubmit={handleAddAllowlist} className="p-3.5 border-b border-zinc-200 dark:border-zinc-800 space-y-2 bg-zinc-50 dark:bg-zinc-950/60">
                <input
                  type="text"
                  required
                  value={newAllowCidr}
                  onChange={(e) => setNewAllowCidr(e.target.value)}
                  placeholder="CIDR or IP (e.g., 203.0.113.10/32)"
                  className="w-full px-3 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                />
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={newAllowLabel}
                    onChange={(e) => setNewAllowLabel(e.target.value)}
                    placeholder="Label (e.g., HQ VPN Egress)"
                    className="flex-1 px-3 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                  />
                  <button
                    type="submit"
                    disabled={busyKey === 'add-allow'}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
                  >
                    Protect
                  </button>
                </div>
              </form>

              <div className="divide-y divide-zinc-200 dark:divide-zinc-800 flex-1 overflow-y-auto max-h-80">
                {edlAllowlist.map((rule) => (
                  <div key={rule.id} className="px-4 py-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-sky-600 dark:text-sky-400">
                        {rule.cidrOrIp}
                      </div>
                      <div className="text-[11px] text-zinc-500 truncate">{rule.label}</div>
                    </div>
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void handleDeleteAllowlist(rule)}
                      className="p-1 rounded-lg text-zinc-400 hover:text-rose-500 hover:bg-rose-500/10"
                      title="Remove allowlist rule"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 3: LIVE MITRE ATT&CK COVERAGE MATRIX                            */}
      {/* =================================================================== */}
      {subTab === 'mitre' && mitre && (
        <div className="space-y-5">
          {/* Summary Bar */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-3">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                  Live Enterprise MITRE ATT&CK Detection Coverage ({mitre.summary.coveragePercent}%)
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Mapped directly from your active SIEM detection rules, live alerts, correlations, and SOC cases. Click any blind spot to deploy a ready-to-run SIEM rule.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {([
                  { id: 'all', label: `All (${mitre.summary.totalTechniques})` },
                  { id: 'active_hit', label: `Active Hits (${mitre.summary.activeHitCount})` },
                  { id: 'gap', label: `Gaps (${mitre.summary.gapCount})` },
                  { id: 'covered', label: `Covered (${mitre.summary.coveredCount - mitre.summary.activeHitCount})` },
                ] as const).map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setMitreFilter(f.id)}
                    className={clsx(
                      'px-2.5 py-1.5 rounded-lg text-xs font-semibold border transition-colors',
                      mitreFilter === f.id
                        ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-transparent'
                        : 'border-zinc-200 dark:border-zinc-800 text-zinc-500'
                    )}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="h-2.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden flex">
              <div
                className="bg-rose-500 transition-all"
                style={{ width: `${(mitre.summary.activeHitCount / Math.max(1, mitre.summary.totalTechniques)) * 100}%` }}
                title="Active Threat Hits"
              />
              <div
                className="bg-emerald-500 transition-all"
                style={{
                  width: `${
                    ((mitre.summary.coveredCount - mitre.summary.activeHitCount) /
                      Math.max(1, mitre.summary.totalTechniques)) *
                    100
                  }%`,
                }}
                title="Covered by SIEM Rules"
              />
            </div>

            <div className="flex flex-wrap items-center gap-4 text-[11px] text-zinc-500">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-rose-500" /> Active Threat Hit
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> Covered by SIEM Rule (Quiet)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm border border-dashed border-amber-500 bg-amber-500/15" /> Detection Gap (Blind Spot)
              </span>
            </div>
          </div>

          {/* Selected Technique Inspector */}
          {selectedTechnique && (
            <div className="rounded-2xl border border-emerald-500/35 bg-white dark:bg-zinc-900 p-5 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-mono font-bold px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-800 dark:text-zinc-200">
                      {selectedTechnique.id}
                    </span>
                    <h3 className="text-sm font-bold text-zinc-900 dark:text-zinc-100">
                      {selectedTechnique.name}
                    </h3>
                    <span className="text-[11px] text-zinc-500">Tactic: {selectedTechnique.tactic}</span>
                  </div>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400">{selectedTechnique.description}</p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={busyKey === `mitre-${selectedTechnique.id}`}
                    onClick={() => void handleDeployMitreRule(selectedTechnique)}
                    className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                  >
                    {busyKey === `mitre-${selectedTechnique.id}` ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <Sparkles size={13} />
                    )}
                    Deploy Recommended SIEM Rule
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedTechId(null)}
                    className="px-2.5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-500"
                  >
                    Close
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                <div className="rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-1.5">
                  <div className="text-[11px] font-bold uppercase text-zinc-500">
                    Current SIEM Coverage ({selectedTechnique.matchedRules.length} rules)
                  </div>
                  {selectedTechnique.matchedRules.length === 0 ? (
                    <div className="text-xs text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                      <AlertTriangle size={13} />
                      No active SIEM rule currently detects {selectedTechnique.id}.
                    </div>
                  ) : (
                    <ul className="space-y-1 text-xs">
                      {selectedTechnique.matchedRules.map((r) => (
                        <li key={r.id} className="flex items-center justify-between text-zinc-700 dark:text-zinc-300">
                          <span>{r.name}</span>
                          <span className="font-mono text-[11px] text-zinc-500">{r.hitCount} hits</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="text-[11px] text-zinc-500 pt-1">
                    Live Telemetry: {selectedTechnique.alertHits} alerts · {selectedTechnique.correlationHits} correlations · {selectedTechnique.caseHits} cases
                  </div>
                </div>

                <div className="rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-1.5">
                  <div className="text-[11px] font-bold uppercase text-zinc-500">
                    Recommended Detection Rule Template
                  </div>
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                    {selectedTechnique.recommendedRule.name} ({selectedTechnique.recommendedRule.alertSeverity})
                  </div>
                  <code className="block text-[11px] font-mono text-emerald-600 dark:text-emerald-400 bg-zinc-900/5 dark:bg-zinc-900 p-2 rounded-lg break-all">
                    /{selectedTechnique.recommendedRule.pattern}/i
                  </code>
                  <div className="text-[10px] text-zinc-500">
                    Threshold: {selectedTechnique.recommendedRule.thresholdCount} matches / {selectedTechnique.recommendedRule.windowSeconds}s window
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Tactic Columns Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3.5">
            {mitre.tactics.map((tactic) => {
              const filteredTechs = tactic.techniques.filter((t) =>
                mitreFilter === 'all' ? true : t.status === mitreFilter
              );
              if (filteredTechs.length === 0) return null;
              return (
                <div
                  key={tactic.name}
                  className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 overflow-hidden flex flex-col"
                >
                  <div className="px-3.5 py-2.5 bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-zinc-900 dark:text-zinc-100 truncate">
                      {tactic.name}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-500 shrink-0">
                      {tactic.covered}/{tactic.total}
                    </span>
                  </div>
                  <div className="p-2.5 space-y-2 flex-1">
                    {filteredTechs.map((tech) => {
                      const isSelected = selectedTechId === tech.id;
                      const totalHits = tech.alertHits + tech.correlationHits + tech.caseHits;
                      return (
                        <button
                          key={tech.id}
                          type="button"
                          onClick={() => setSelectedTechId(isSelected ? null : tech.id)}
                          className={clsx(
                            'w-full text-left p-3 rounded-xl border transition-all space-y-1.5',
                            tech.status === 'active_hit' &&
                              'bg-rose-500/10 border-rose-500/40 hover:bg-rose-500/15',
                            tech.status === 'covered' &&
                              'bg-emerald-500/8 border-emerald-500/30 hover:bg-emerald-500/15',
                            tech.status === 'gap' &&
                              'bg-amber-500/5 border-dashed border-amber-500/45 hover:bg-amber-500/10',
                            isSelected && 'ring-2 ring-emerald-500'
                          )}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="text-[10px] font-mono font-bold text-zinc-600 dark:text-zinc-300">
                              {tech.id}
                            </span>
                            <span
                              className={clsx(
                                'text-[9px] font-bold uppercase px-1.5 py-0.5 rounded',
                                tech.status === 'active_hit' && 'bg-rose-500 text-white',
                                tech.status === 'covered' && 'bg-emerald-500/20 text-emerald-600 dark:text-emerald-300',
                                tech.status === 'gap' && 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                              )}
                            >
                              {tech.status === 'active_hit'
                                ? `${totalHits} Hits`
                                : tech.status === 'covered'
                                ? `${tech.matchedRules.length} Rules`
                                : 'Gap'}
                            </span>
                          </div>
                          <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 leading-snug">
                            {tech.name}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 4: SCHEDULED EXECUTIVE DIGEST EMAILS & FULL BACKUP OPS          */}
      {/* =================================================================== */}
      {subTab === 'ops' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Executive Digest Email Scheduler */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Mail size={16} className="text-sky-500" />
                  Scheduled Executive Digest Emails
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Automatically email leadership a concise daily or weekly summary of SIEM alerts, open SOC cases, MTTR, EDL blocks, and MITRE ATT&CK coverage.
                </p>
              </div>
              <span
                className={clsx(
                  'text-[10px] font-bold uppercase px-2 py-1 rounded-lg border shrink-0',
                  smtpStatus?.configured
                    ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-600 dark:text-emerald-400'
                    : 'bg-amber-500/15 border-amber-500/35 text-amber-600 dark:text-amber-300'
                )}
              >
                {smtpStatus?.configured ? 'SMTP Configured' : 'SMTP Env Needed'}
              </span>
            </div>

            {!smtpStatus?.configured && (
              <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2">
                <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                <span>
                  Set <code className="font-mono font-semibold">SIEM_SMTP_HOST</code>,{' '}
                  <code className="font-mono font-semibold">SIEM_SMTP_PORT</code>,{' '}
                  <code className="font-mono font-semibold">SIEM_SMTP_USER</code>,{' '}
                  <code className="font-mono font-semibold">SIEM_SMTP_PASS</code>, and{' '}
                  <code className="font-mono font-semibold">SIEM_SMTP_FROM</code> in your server environment to enable outbound email delivery.
                </span>
              </div>
            )}

            <form onSubmit={handleSaveDigest} className="space-y-3.5">
              <label className="flex items-center gap-2.5 text-xs font-semibold text-zinc-800 dark:text-zinc-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={digestEnabled}
                  onChange={(e) => setDigestEnabled(e.target.checked)}
                  className="rounded border-zinc-400"
                />
                Enable Automated Executive Digest Delivery
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] font-semibold text-zinc-500 mb-1">Cadence</label>
                  <select
                    value={digestCadence}
                    onChange={(e) => setDigestCadence(e.target.value as 'daily' | 'weekly')}
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                  >
                    <option value="weekly">Weekly</option>
                    <option value="daily">Daily</option>
                  </select>
                </div>

                {digestCadence === 'weekly' && (
                  <div>
                    <label className="block text-[11px] font-semibold text-zinc-500 mb-1">Day of Week (UTC)</label>
                    <select
                      value={digestDay}
                      onChange={(e) => setDigestDay(Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                    >
                      {DAYS_OF_WEEK.map((d, idx) => (
                        <option key={d} value={idx}>
                          {d}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div>
                  <label className="block text-[11px] font-semibold text-zinc-500 mb-1">Send Hour (UTC)</label>
                  <select
                    value={digestHour}
                    onChange={(e) => setDigestHour(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100"
                  >
                    {Array.from({ length: 24 }, (_, h) => (
                      <option key={h} value={h}>
                        {String(h).padStart(2, '0')}:00 UTC
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-zinc-500 mb-1">
                  Recipient Email Addresses (comma-separated)
                </label>
                <input
                  type="text"
                  value={digestRecipients}
                  onChange={(e) => setDigestRecipients(e.target.value)}
                  placeholder="ciso@company.local, soc-lead@company.local"
                  className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="submit"
                  disabled={busyKey !== null}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {busyKey === 'save-digest' ? <Loader2 size={13} className="animate-spin" /> : <Check size={14} />}
                  Save Schedule
                </button>
                <button
                  type="button"
                  disabled={busyKey !== null}
                  onClick={() => void handleSendDigestNow()}
                  className="px-3.5 py-2 rounded-xl bg-sky-600/15 hover:bg-sky-600/25 border border-sky-500/35 text-sky-600 dark:text-sky-300 text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
                >
                  {busyKey === 'send-digest' ? <Loader2 size={13} className="animate-spin" /> : <Send size={13} />}
                  Send Test Digest Now
                </button>
              </div>
            </form>

            {digestConfig && (digestConfig.lastSentAt || digestConfig.lastError) && (
              <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 text-xs space-y-1">
                {digestConfig.lastSentAt && (
                  <div className="text-zinc-500">
                    Last dispatched: <span className="font-mono text-zinc-700 dark:text-zinc-300">{fmtDate(digestConfig.lastSentAt)}</span> ({digestConfig.lastStatus})
                  </div>
                )}
                {digestConfig.lastError && (
                  <div className="text-rose-500">Last error: {digestConfig.lastError}</div>
                )}
              </div>
            )}
          </div>

          {/* Full On-Premise SOC & SIEM Backup Export */}
          <div className="rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-5 flex flex-col justify-between gap-4">
            <div className="space-y-4">
              <div>
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Database size={16} className="text-emerald-500" />
                  On-Premise Full SOC & SIEM Backup Export
                </h2>
                <p className="text-xs text-zinc-500 mt-0.5">
                  Download a complete, Admin-authenticated JSON snapshot of your SQLite operational state for disaster recovery, air-gapped archival, or migration.
                </p>
              </div>

              <div className="rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 p-4 space-y-2">
                <div className="text-[11px] font-bold uppercase tracking-wider text-zinc-500">
                  Included in Backup Snapshot
                </div>
                <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs text-zinc-700 dark:text-zinc-300">
                  {[
                    'SIEM Detection Rules & Custom Parsers',
                    'Saved Log Queries & Retention Policy',
                    'Monitored Devices & Webhook Channels',
                    'Local IOC Database & Synced Feeds',
                    'SOC Incident Cases & Timeline Notes',
                    'SOAR Playbooks & Action History',
                    'Firewall EDL Blocklist & Allowlist',
                    'MITRE ATT&CK Coverage & Audit Trail',
                  ].map((item) => (
                    <li key={item} className="flex items-center gap-1.5">
                      <CheckCircle2 size={13} className="text-emerald-500 shrink-0" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="rounded-xl bg-sky-500/10 border border-sky-500/25 p-3 text-xs text-sky-700 dark:text-sky-300">
                Sensitive credential hashes and active session tokens are automatically excluded from backup exports, and every download is logged in the SOC Audit Trail.
              </div>
            </div>

            <button
              type="button"
              disabled={busyKey === 'backup'}
              onClick={() => void handleExportBackup()}
              className="w-full py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 transition-colors"
            >
              {busyKey === 'backup' ? <Loader2 size={14} className="animate-spin" /> : <Download size={14} />}
              Download Full SOC & SIEM JSON Backup
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
