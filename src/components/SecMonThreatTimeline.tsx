import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Clock,
  Search,
  ArrowUpDown,
  Download,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  Check,
  Copy,
  Crosshair,
  Filter,
  FlaskConical,
  Briefcase,
  MessageSquarePlus,
  Trash2,
  X,
  FileJson,
  FileSpreadsheet,
  Shield,
  ChevronsUpDown,
  Globe,
} from 'lucide-react';
import {
  useSecurityMonitor,
  type SecurityAlert,
  type ImmediateMitigationStep,
} from '../context/SecurityMonitorContext';
import { useIpInspect } from '../context/IpInspectContext';
import { useToast } from './Toast';
import {
  getAllThreatLogs,
  appendThreatLogNote,
  deleteThreatLogNote,
  type ThreatLogEntry,
  type ThreatNoteItem,
} from '../utils/scanStorageIndexedDb';
import type {
  AttackSurfaceDriftEvent,
  DriftSoarSandboxPayload,
} from './SecMonDriftMonitorPanel';
import { getApiUrl } from '../utils/api';

type TimelineSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
type TimelineSourceChannel =
  | 'Live Alert'
  | 'Attack Surface Drift'
  | 'Scope Scan'
  | 'Archived Threat';

type TimeWindowPreset = '15m' | '1h' | '6h' | '24h' | '7d' | 'all';

interface ForensicTimelineEvent {
  id: string;
  occurredAtMs: number;
  isoTimestamp: string;
  severity: TimelineSeverity;
  channel: TimelineSourceChannel;
  sourceSubtype: string;
  title: string;
  summary: string;
  actorOrTarget: string;
  ipAddress: string | null;
  port: number | null;
  service: string | null;
  category: string;
  mitreTactic?: string;
  priorityRank?: string;
  priorityScore?: number;
  acknowledged: boolean;
  actionTaken: string;
  rawEvidence?: string;
  aiRationale?: string;
  mitigations: ImmediateMitigationStep[];
  notes: ThreatNoteItem[];
  socCaseNumber?: string | null;
  siemEventId?: number | null;
  soarPayload?: DriftSoarSandboxPayload;
  driftDiff?: AttackSurfaceDriftEvent['diff'];
  canAcknowledgeAlert?: boolean;
  backingArchiveEntry?: ThreatLogEntry;
}

interface SecMonThreatTimelineProps {
  compact?: boolean;
  onSendToSoarSandbox?: (payload: DriftSoarSandboxPayload) => void;
  onNavigateTab?: (tabId: string) => void;
}

const SEVERITY_RANK: Record<TimelineSeverity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

const TIME_WINDOW_MS: Record<Exclude<TimeWindowPreset, 'all'>, number> = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
};

function isIpv4Like(value: string | null | undefined): string | null {
  if (!value) return null;
  const match = value.match(
    /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/
  );
  return match ? match[0] : null;
}

function formatTimestamp(ms: number, useUtc: boolean): { time: string; date: string; full: string } {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) {
    return { time: '00:00:00', date: 'Unknown Date', full: 'Unknown' };
  }
  if (useUtc) {
    const iso = d.toISOString();
    return {
      time: `${iso.slice(11, 23)} UTC`,
      date: iso.slice(0, 10),
      full: iso,
    };
  }
  const pad2 = (n: number) => String(n).padStart(2, '0');
  const pad3 = (n: number) => String(n).padStart(3, '0');
  const dateStr = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  const timeStr = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}.${pad3(d.getMilliseconds())}`;
  return {
    time: timeStr,
    date: dateStr,
    full: `${dateStr} ${timeStr} Local`,
  };
}

function formatDateHeading(dateKey: string, useUtc: boolean): string {
  const now = new Date();
  const todayKey = useUtc
    ? now.toISOString().slice(0, 10)
    : `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
  const yesterday = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  const yesterdayKey = useUtc
    ? yesterday.toISOString().slice(0, 10)
    : `${yesterday.getFullYear()}-${String(yesterday.getMonth() + 1).padStart(2, '0')}-${String(yesterday.getDate()).padStart(2, '0')}`;

  if (dateKey === todayKey) return `Today · ${dateKey}`;
  if (dateKey === yesterdayKey) return `Yesterday · ${dateKey}`;
  return dateKey;
}

function formatElapsedDelta(deltaMs: number): string {
  const abs = Math.abs(deltaMs);
  if (abs < 1000) return `${abs}ms`;
  const secs = Math.floor(abs / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = secs % 60;
  if (mins < 60) return remSecs > 0 ? `${mins}m ${remSecs}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hrs < 24) return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
  const days = Math.floor(hrs / 24);
  const remHrs = hrs % 24;
  return remHrs > 0 ? `${days}d ${remHrs}h` : `${days}d`;
}

function severityTextClass(severity: TimelineSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-600 dark:text-red-400';
    case 'High':
      return 'text-orange-600 dark:text-orange-400';
    case 'Medium':
      return 'text-amber-600 dark:text-amber-400';
    case 'Low':
      return 'text-blue-600 dark:text-blue-400';
    case 'Info':
      return 'text-slate-600 dark:text-slate-400';
  }
}

function severityNodeClass(severity: TimelineSeverity, acknowledged: boolean): string {
  if (acknowledged) {
    return 'bg-slate-300 dark:bg-slate-600 ring-slate-200 dark:ring-slate-800';
  }
  switch (severity) {
    case 'Critical':
      return 'bg-red-600 ring-red-500/25';
    case 'High':
      return 'bg-orange-500 ring-orange-500/25';
    case 'Medium':
      return 'bg-amber-500 ring-amber-500/25';
    case 'Low':
      return 'bg-blue-500 ring-blue-500/25';
    case 'Info':
      return 'bg-slate-400 ring-slate-400/25';
  }
}

function severityBarClass(severity: TimelineSeverity | null): string {
  switch (severity) {
    case 'Critical':
      return 'bg-red-600 dark:bg-red-500';
    case 'High':
      return 'bg-orange-500';
    case 'Medium':
      return 'bg-amber-500';
    case 'Low':
      return 'bg-blue-500';
    case 'Info':
      return 'bg-slate-400 dark:bg-slate-500';
    default:
      return 'bg-slate-200 dark:bg-slate-800';
  }
}

async function computeSha256Hex(content: string): Promise<string> {
  try {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const data = new TextEncoder().encode(content);
      const digest = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    // Fallback if subtle crypto unavailable
  }
  return 'unavailable-in-context';
}

function csvEscape(value: string | number | null | undefined): string {
  const str = String(value ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export default function SecMonThreatTimeline({
  compact = false,
  onSendToSoarSandbox,
  onNavigateTab,
}: SecMonThreatTimelineProps) {
  const { alerts, scanHistory, acknowledgeAlert } = useSecurityMonitor();
  const { inspectIp } = useIpInspect();
  const { showToast } = useToast();

  // Secondary forensic sources
  const [archivedLogs, setArchivedLogs] = useState<ThreatLogEntry[]>([]);
  const [driftEvents, setDriftEvents] = useState<AttackSurfaceDriftEvent[]>([]);
  const [loadingSources, setLoadingSources] = useState<boolean>(true);
  const [lastSyncedAtMs, setLastSyncedAtMs] = useState<number>(() => Date.now());

  // Forensic query & presentation controls
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | TimelineSeverity>('ALL');
  const [channelFilter, setChannelFilter] = useState<'ALL' | TimelineSourceChannel>('ALL');
  const [statusFilter, setStatusFilter] = useState<'all' | 'unack' | 'ack'>('all');
  const [timeWindow, setTimeWindow] = useState<TimeWindowPreset>('all');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [useUtc, setUseUtc] = useState<boolean>(() => {
    try {
      const raw = localStorage.getItem('netsec_corporate_profile_v1');
      if (raw) {
        const parsed = JSON.parse(raw);
        if (typeof parsed?.utcClock === 'boolean') return parsed.utcClock;
      }
    } catch {
      // fallback to UTC default
    }
    return true;
  });
  const [pinnedEntityIp, setPinnedEntityIp] = useState<string | null>(null);
  const [selectedBucketRange, setSelectedBucketRange] = useState<{
    startMs: number;
    endMs: number;
  } | null>(null);

  // Expanded rows & forensic notes state
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [savingNoteId, setSavingNoteId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadForensicSources = useCallback(async (silent = false) => {
    if (!silent) setLoadingSources(true);
    try {
      const [idbLogs, driftRes] = await Promise.all([
        getAllThreatLogs().catch(() => [] as ThreatLogEntry[]),
        fetch(getApiUrl('/api/secmon/drift'), {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        }).catch(() => null),
      ]);

      setArchivedLogs(Array.isArray(idbLogs) ? idbLogs : []);

      if (driftRes && driftRes.ok) {
        const driftJson = await driftRes.json().catch(() => ({}));
        if (Array.isArray(driftJson.events)) {
          setDriftEvents(driftJson.events);
        }
      }
      setLastSyncedAtMs(Date.now());
    } finally {
      if (!silent) setLoadingSources(false);
    }
  }, []);

  useEffect(() => {
    loadForensicSources(false);
    const timer = setInterval(() => loadForensicSources(true), 20000);

    let es: EventSource | null = null;
    try {
      es = new EventSource(getApiUrl('/api/secmon/targets/stream'));
      const onLiveUpdate = () => {
        void loadForensicSources(true);
      };
      es.addEventListener('target_drift_detected', onLiveUpdate);
      es.addEventListener('target_scan_complete', onLiveUpdate);
    } catch {
      // Fallback to 20s polling if EventSource unavailable
    }

    return () => {
      clearInterval(timer);
      if (es) es.close();
    };
  }, [loadForensicSources]);

  // Build unified normalized chronological event ledger
  const unifiedEvents = useMemo<ForensicTimelineEvent[]>(() => {
    const items: ForensicTimelineEvent[] = [];
    const seenAlertIds = new Set<string>();
    const archiveById = new Map<string, ThreatLogEntry>(archivedLogs.map((l) => [l.id, l]));

    // 1. Live & ingested alerts from SecurityMonitorContext
    alerts.forEach((a: SecurityAlert) => {
      seenAlertIds.add(a.id);
      const archivedMatch = archiveById.get(a.id);
      const occurredAtMs =
        typeof a.createdAtMs === 'number' && Number.isFinite(a.createdAtMs)
          ? a.createdAtMs
          : Date.now();
      const extractedIp = isIpv4Like(a.sourceIp);
      items.push({
        id: a.id,
        occurredAtMs,
        isoTimestamp: new Date(occurredAtMs).toISOString(),
        severity: a.severity,
        channel: 'Live Alert',
        sourceSubtype: a.sourceType,
        title: a.signature,
        summary: a.details,
        actorOrTarget: a.sourceIp,
        ipAddress: extractedIp,
        port: a.port > 0 ? a.port : null,
        service: a.service || null,
        category: a.category,
        mitreTactic: a.mitreTactic,
        priorityRank: a.priorityRank,
        priorityScore: a.priorityScore,
        acknowledged: a.acknowledged,
        actionTaken: a.actionTaken,
        rawEvidence: a.rawLog,
        aiRationale: a.aiRationale,
        mitigations: a.immediateMitigations || [],
        notes: archivedMatch?.notes || [],
        canAcknowledgeAlert: true,
        backingArchiveEntry: archivedMatch || {
          id: a.id,
          timestamp: a.timestamp,
          createdAtMs: occurredAtMs,
          port: a.port,
          service: a.service,
          severity: a.severity,
          sourceIp: a.sourceIp,
          signature: a.signature,
          details: a.details,
          actionTaken: a.actionTaken,
          category: a.category,
          priorityScore: a.priorityScore,
          mitigationSteps: a.immediateMitigations.map((m) => m.step),
          acknowledged: a.acknowledged,
          notes: [],
        },
        soarPayload: {
          triggerType: 'alert',
          severity: a.severity,
          title: a.signature,
          summary: a.details,
          targetIp: extractedIp,
          targetHost: a.sourceIp,
          mitreTactic: a.mitreTactic || a.category || 'Initial Access',
        },
      });
    });

    // 2. Persisted IndexedDB archive logs not currently in active memory
    archivedLogs.forEach((entry) => {
      if (seenAlertIds.has(entry.id)) return;
      const occurredAtMs =
        typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
          ? entry.createdAtMs
          : Date.parse(entry.timestamp) || Date.now();
      const extractedIp = isIpv4Like(entry.sourceIp);
      items.push({
        id: entry.id,
        occurredAtMs,
        isoTimestamp: new Date(occurredAtMs).toISOString(),
        severity: entry.severity,
        channel: 'Archived Threat',
        sourceSubtype: 'IndexedDB Forensic Log',
        title: entry.signature,
        summary: entry.details,
        actorOrTarget: entry.sourceIp,
        ipAddress: extractedIp,
        port: entry.port > 0 ? entry.port : null,
        service: entry.service || null,
        category: entry.category || 'Historical Telemetry',
        priorityScore: entry.priorityScore,
        acknowledged: Boolean(entry.acknowledged),
        actionTaken: entry.actionTaken,
        mitigations: (entry.mitigationSteps || []).map((step) => ({
          step,
          urgency: 'Short-Term' as const,
        })),
        notes: entry.notes || [],
        backingArchiveEntry: entry,
        soarPayload:
          entry.severity !== 'Info'
            ? {
                triggerType: 'alert',
                severity: entry.severity,
                title: entry.signature,
                summary: entry.details,
                targetIp: extractedIp,
                targetHost: entry.sourceIp,
                mitreTactic: entry.category || 'Historical Alert',
              }
            : undefined,
      });
    });

    // 3. Attack Surface Drift Events from /api/secmon/drift
    driftEvents.forEach((drift) => {
      const occurredAtMs = Date.parse(drift.lastSeenAt || drift.firstSeenAt) || Date.now();
      const firstPort = drift.diff?.newOpenPorts?.[0];
      const extractedIp = drift.resolvedIp || isIpv4Like(drift.targetValue);
      items.push({
        id: `drift-${drift.id}`,
        occurredAtMs,
        isoTimestamp: new Date(occurredAtMs).toISOString(),
        severity: drift.severity,
        channel: 'Attack Surface Drift',
        sourceSubtype: drift.targetLabel || drift.targetHostname,
        title: drift.title,
        summary: drift.summary,
        actorOrTarget: drift.resolvedIp
          ? `${drift.targetHostname} (${drift.resolvedIp})`
          : drift.targetHostname || drift.targetValue,
        ipAddress: extractedIp,
        port: firstPort ? firstPort.port : null,
        service: firstPort ? firstPort.service : null,
        category: 'Attack Surface Drift',
        mitreTactic: drift.mitreTactic,
        acknowledged: drift.status !== 'open',
        actionTaken: drift.socCaseNumber
          ? `Routed to SOC Case ${drift.socCaseNumber}`
          : drift.siemIngested
          ? `Ingested to SIEM${drift.siemEventId ? ` (#${drift.siemEventId})` : ''}`
          : `Status: ${drift.status}`,
        socCaseNumber: drift.socCaseNumber,
        siemEventId: drift.siemEventId,
        driftDiff: drift.diff,
        soarPayload: drift.soarPayload,
        mitigations: [],
        notes: [],
      });
    });

    // 4. Perimeter Scope Scan Executions from scanHistory
    scanHistory.forEach((scan) => {
      const occurredAtMs = Date.parse(scan.completedAt || scan.startedAt) || Date.now();
      const sev: TimelineSeverity =
        scan.summary.highRiskOpenCount >= 3
          ? 'Critical'
          : scan.summary.highRiskOpenCount > 0
          ? 'High'
          : scan.summary.openPortsCount > 0
          ? 'Low'
          : 'Info';
      const firstHostIp = scan.hosts.find((h) => h.openCount > 0)?.ip || scan.hosts[0]?.ip || null;
      items.push({
        id: `scan-${scan.scanId}`,
        occurredAtMs,
        isoTimestamp: new Date(occurredAtMs).toISOString(),
        severity: sev,
        channel: 'Scope Scan',
        sourceSubtype: `${scan.scannedCidrs.length} CIDR(s)`,
        title: `Active Scope TCP Scan (${scan.summary.openPortsCount} open / ${scan.summary.highRiskOpenCount} high-risk)`,
        summary: `Probed ${scan.summary.totalHosts} host(s) across ${scan.summary.totalProbes} TCP probes in ${scan.durationMs}ms.`,
        actorOrTarget: scan.scannedCidrs.map((c) => c.cidr).join(', '),
        ipAddress: firstHostIp,
        port: scan.scannedPorts[0] ?? null,
        service: `${scan.scannedPorts.length} ports`,
        category: 'Perimeter Reconnaissance Audit',
        acknowledged: scan.summary.highRiskOpenCount === 0,
        actionTaken:
          scan.summary.highRiskOpenCount > 0
            ? 'High-risk open ports flagged for review'
            : 'Completed baseline scope audit',
        rawEvidence: JSON.stringify(
          {
            scanId: scan.scanId,
            durationMs: scan.durationMs,
            summary: scan.summary,
            scannedPorts: scan.scannedPorts,
          },
          null,
          2
        ),
        mitigations: [],
        notes: [],
      });
    });

    return items;
  }, [alerts, archivedLogs, driftEvents, scanHistory]);

  // Apply primary filters (before histogram bucket selection so histogram always reflects active query)
  const baseFilteredEvents = useMemo(() => {
    const nowMs = Date.now();
    const cutoffMs = timeWindow === 'all' ? 0 : nowMs - TIME_WINDOW_MS[timeWindow];
    const q = searchQuery.trim().toLowerCase();

    return unifiedEvents.filter((evt) => {
      if (cutoffMs > 0 && evt.occurredAtMs < cutoffMs) return false;
      if (severityFilter !== 'ALL' && evt.severity !== severityFilter) return false;
      if (channelFilter !== 'ALL' && evt.channel !== channelFilter) return false;
      if (statusFilter === 'unack' && evt.acknowledged) return false;
      if (statusFilter === 'ack' && !evt.acknowledged) return false;
      if (pinnedEntityIp && evt.ipAddress !== pinnedEntityIp && !evt.actorOrTarget.includes(pinnedEntityIp)) {
        return false;
      }
      if (q) {
        const haystack = [
          evt.id,
          evt.title,
          evt.summary,
          evt.actorOrTarget,
          evt.ipAddress || '',
          evt.port ? String(evt.port) : '',
          evt.service || '',
          evt.category,
          evt.mitreTactic || '',
          evt.channel,
          evt.sourceSubtype,
          evt.rawEvidence || '',
          evt.actionTaken,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [
    unifiedEvents,
    timeWindow,
    severityFilter,
    channelFilter,
    statusFilter,
    pinnedEntityIp,
    searchQuery,
  ]);

  // Compute 18-bucket activity density histogram over baseFilteredEvents
  const histogramBuckets = useMemo(() => {
    const bucketCount = 18;
    if (baseFilteredEvents.length === 0) return [];

    const times = baseFilteredEvents.map((e) => e.occurredAtMs);
    const maxTime = Math.max(...times, Date.now());
    const minDataTime = Math.min(...times);
    const minTime =
      timeWindow !== 'all'
        ? Math.min(minDataTime, maxTime - TIME_WINDOW_MS[timeWindow])
        : minDataTime === maxTime
        ? maxTime - 15 * 60 * 1000
        : minDataTime;

    const span = Math.max(maxTime - minTime, 60_000);
    const step = span / bucketCount;

    const buckets = Array.from({ length: bucketCount }, (_, i) => ({
      index: i,
      startMs: Math.floor(minTime + i * step),
      endMs: Math.ceil(minTime + (i + 1) * step),
      count: 0,
      maxSeverity: null as TimelineSeverity | null,
    }));

    baseFilteredEvents.forEach((evt) => {
      const idx = Math.min(
        bucketCount - 1,
        Math.max(0, Math.floor((evt.occurredAtMs - minTime) / step))
      );
      const b = buckets[idx];
      b.count += 1;
      if (!b.maxSeverity || SEVERITY_RANK[evt.severity] > SEVERITY_RANK[b.maxSeverity]) {
        b.maxSeverity = evt.severity;
      }
    });

    return buckets;
  }, [baseFilteredEvents, timeWindow]);

  const maxBucketCount = useMemo(
    () => Math.max(1, ...histogramBuckets.map((b) => b.count)),
    [histogramBuckets]
  );

  // Final chronologically sorted timeline events (including optional histogram slice)
  const timelineEvents = useMemo(() => {
    const sliced = selectedBucketRange
      ? baseFilteredEvents.filter(
          (e) =>
            e.occurredAtMs >= selectedBucketRange.startMs &&
            e.occurredAtMs <= selectedBucketRange.endMs
        )
      : baseFilteredEvents;

    return [...sliced].sort((a, b) =>
      sortOrder === 'desc'
        ? b.occurredAtMs - a.occurredAtMs
        : a.occurredAtMs - b.occurredAtMs
    );
  }, [baseFilteredEvents, selectedBucketRange, sortOrder]);

  // Group chronologically by date bucket while preserving sequence index for inter-event deltas
  const groupedEvents = useMemo(() => {
    const groups: Array<{
      dateKey: string;
      heading: string;
      entries: Array<{ event: ForensicTimelineEvent; deltaLabel: string | null }>;
    }> = [];

    timelineEvents.forEach((evt, idx) => {
      const { date } = formatTimestamp(evt.occurredAtMs, useUtc);
      const prev = idx > 0 ? timelineEvents[idx - 1] : null;
      let deltaLabel: string | null = null;
      if (prev) {
        const diff = evt.occurredAtMs - prev.occurredAtMs;
        if (Math.abs(diff) > 0) {
          deltaLabel =
            sortOrder === 'asc'
              ? `+${formatElapsedDelta(diff)}`
              : `-${formatElapsedDelta(diff)}`;
        }
      }

      const lastGroup = groups[groups.length - 1];
      if (lastGroup && lastGroup.dateKey === date) {
        lastGroup.entries.push({ event: evt, deltaLabel });
      } else {
        groups.push({
          dateKey: date,
          heading: formatDateHeading(date, useUtc),
          entries: [{ event: evt, deltaLabel }],
        });
      }
    });

    return groups;
  }, [timelineEvents, useUtc, sortOrder]);

  // Summary forensic counts
  const auditStats = useMemo(() => {
    let critical = 0;
    let high = 0;
    let unacknowledged = 0;
    const uniqueIps = new Set<string>();
    timelineEvents.forEach((e) => {
      if (e.severity === 'Critical') critical += 1;
      if (e.severity === 'High') high += 1;
      if (!e.acknowledged) unacknowledged += 1;
      if (e.ipAddress) uniqueIps.add(e.ipAddress);
    });
    const spanMs =
      timelineEvents.length >= 2
        ? Math.abs(
            timelineEvents[timelineEvents.length - 1].occurredAtMs -
              timelineEvents[0].occurredAtMs
          )
        : 0;
    return {
      total: timelineEvents.length,
      critical,
      high,
      unacknowledged,
      uniqueIps: uniqueIps.size,
      spanLabel: spanMs > 0 ? formatElapsedDelta(spanMs) : 'Single instant',
    };
  }, [timelineEvents]);

  const allExpanded =
    timelineEvents.length > 0 && timelineEvents.every((e) => Boolean(expandedIds[e.id]));

  const toggleExpandAll = () => {
    if (allExpanded) {
      setExpandedIds({});
    } else {
      const next: Record<string, boolean> = {};
      timelineEvents.forEach((e) => {
        next[e.id] = true;
      });
      setExpandedIds(next);
    }
  };

  const handleCopyText = async (key: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      showToast(`${label} copied to clipboard`, 'success');
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      showToast('Clipboard access unavailable', 'error');
    }
  };

  const handleAddAuditNote = async (evt: ForensicTimelineEvent) => {
    const draft = (noteDrafts[evt.id] || '').trim();
    if (!draft || !evt.backingArchiveEntry) return;
    setSavingNoteId(evt.id);
    try {
      const updated = await appendThreatLogNote(evt.backingArchiveEntry, draft);
      setArchivedLogs((prev) => {
        const exists = prev.some((item) => item.id === updated.id);
        return exists
          ? prev.map((item) => (item.id === updated.id ? updated : item))
          : [updated, ...prev];
      });
      setNoteDrafts((prev) => ({ ...prev, [evt.id]: '' }));
      showToast('Forensic audit note recorded', 'success');
    } catch {
      showToast('Unable to save forensic note', 'error');
    } finally {
      setSavingNoteId(null);
    }
  };

  const handleDeleteAuditNote = async (evt: ForensicTimelineEvent, noteId: string) => {
    if (!evt.backingArchiveEntry) return;
    try {
      const updated = await deleteThreatLogNote(evt.backingArchiveEntry, noteId);
      setArchivedLogs((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item))
      );
      showToast('Audit note removed', 'info');
    } catch {
      showToast('Unable to remove audit note', 'error');
    }
  };

  const handleExportAuditJson = async () => {
    if (timelineEvents.length === 0) {
      showToast('No timeline events match current filters to export', 'warning');
      return;
    }
    const serializedEvents = timelineEvents.map((e) => ({
      id: e.id,
      isoTimestamp: e.isoTimestamp,
      occurredAtMs: e.occurredAtMs,
      severity: e.severity,
      channel: e.channel,
      sourceSubtype: e.sourceSubtype,
      title: e.title,
      summary: e.summary,
      actorOrTarget: e.actorOrTarget,
      ipAddress: e.ipAddress,
      port: e.port,
      service: e.service,
      category: e.category,
      mitreTactic: e.mitreTactic || null,
      acknowledged: e.acknowledged,
      actionTaken: e.actionTaken,
      socCaseNumber: e.socCaseNumber || null,
      rawEvidence: e.rawEvidence || null,
      notes: e.notes,
    }));
    const digestHex = await computeSha256Hex(JSON.stringify(serializedEvents));
    const report = {
      schema: 'netsec.forensic.timeline.v1',
      exportedAtUtc: new Date().toISOString(),
      sortOrder,
      timeWindow,
      filters: {
        severity: severityFilter,
        channel: channelFilter,
        status: statusFilter,
        pinnedEntityIp,
        searchQuery: searchQuery.trim() || null,
      },
      integritySha256: digestHex,
      recordCount: serializedEvents.length,
      events: serializedEvents,
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `forensic-threat-timeline-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported ${serializedEvents.length} forensic event(s) with SHA-256 checksum`, 'success');
  };

  const handleExportAuditCsv = () => {
    if (timelineEvents.length === 0) {
      showToast('No timeline events match current filters to export', 'warning');
      return;
    }
    const headers = [
      'Event ID',
      'Timestamp (UTC ISO-8601)',
      'Severity',
      'Source Channel',
      'Origin',
      'IP / Target',
      'Port',
      'Service',
      'Category',
      'MITRE Tactic',
      'Status',
      'Title',
      'Action Taken',
      'Notes Count',
    ];
    const rows = timelineEvents.map((e) =>
      [
        e.id,
        e.isoTimestamp,
        e.severity,
        e.channel,
        e.sourceSubtype,
        e.actorOrTarget,
        e.port ?? '',
        e.service ?? '',
        e.category,
        e.mitreTactic ?? '',
        e.acknowledged ? 'Acknowledged' : 'Open',
        e.title,
        e.actionTaken,
        e.notes.length,
      ]
        .map(csvEscape)
        .join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `forensic-threat-timeline-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported ${timelineEvents.length} forensic event(s) to CSV`, 'success');
  };

  const clearAllFilters = () => {
    setSearchQuery('');
    setSeverityFilter('ALL');
    setChannelFilter('ALL');
    setStatusFilter('all');
    setTimeWindow('all');
    setPinnedEntityIp(null);
    setSelectedBucketRange(null);
  };

  const hasActiveFilters =
    searchQuery.trim() !== '' ||
    severityFilter !== 'ALL' ||
    channelFilter !== 'ALL' ||
    statusFilter !== 'all' ||
    timeWindow !== 'all' ||
    pinnedEntityIp !== null ||
    selectedBucketRange !== null;

  return (
    <div data-testid="secmon-threat-timeline" className="space-y-4">
      {/* Top Forensic Ledger Header & Export Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Chronological Forensic Audit Ledger
            </h4>
            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {auditStats.total} event{auditStats.total === 1 ? '' : 's'}
            </span>
            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Span: {auditStats.spanLabel}
            </span>
            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {auditStats.uniqueIps} unique IP{auditStats.uniqueIps === 1 ? '' : 's'}
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Correlates live alerts, attack-surface drift, scope scan runs, and archived IndexedDB logs in strict chronological sequence.
          </p>
        </div>

        <div className="flex items-center gap-1.5 flex-wrap shrink-0">
          <button
            type="button"
            onClick={() => setUseUtc((prev) => !prev)}
            data-testid="timeline-tz-toggle"
            className="px-2.5 py-1.5 rounded-md text-xs font-mono font-medium bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            title="Switch between UTC ISO-8601 and local operator time"
          >
            <Clock size={12} className="text-blue-600 dark:text-blue-400" />
            <span>{useUtc ? 'UTC ISO' : 'Local Time'}</span>
          </button>

          <button
            type="button"
            onClick={() => setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'))}
            data-testid="timeline-sort-toggle"
            className="px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            title="Toggle chronological direction for incident reconstruction"
          >
            <ArrowUpDown size={12} className="text-blue-600 dark:text-blue-400" />
            <span>{sortOrder === 'desc' ? 'Newest First' : 'Oldest First (Kill Chain)'}</span>
          </button>

          <button
            type="button"
            onClick={toggleExpandAll}
            disabled={timelineEvents.length === 0}
            className="px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 disabled:opacity-40 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <ChevronsUpDown size={12} />
            <span>{allExpanded ? 'Collapse All' : 'Expand All'}</span>
          </button>

          <button
            type="button"
            onClick={() => loadForensicSources(false)}
            className="p-1.5 rounded-md bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors"
            title={`Refresh forensic sources (last synced ${formatTimestamp(lastSyncedAtMs, useUtc).time})`}
          >
            <RefreshCw size={13} className={loadingSources ? 'animate-spin' : ''} />
          </button>

          <button
            type="button"
            onClick={handleExportAuditCsv}
            data-testid="timeline-export-csv"
            className="px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <FileSpreadsheet size={12} />
            <span>CSV</span>
          </button>

          <button
            type="button"
            onClick={handleExportAuditJson}
            data-testid="timeline-export-json"
            className="px-3 py-1.5 rounded-md text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          >
            <FileJson size={12} />
            <span>Export Audit JSON</span>
          </button>
        </div>
      </div>

      {/* Compact Forensic Metrics Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-slate-200/90 dark:border-slate-800">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Timeline Events
          </div>
          <div className="text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
            {auditStats.total}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {unifiedEvents.length} total across 4 sources
          </div>
        </div>

        <div className="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-slate-200/90 dark:border-slate-800">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Critical / High
          </div>
          <div className="text-lg font-bold font-mono tabular-nums mt-0.5 flex items-baseline gap-2">
            <span className={auditStats.critical > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-slate-100'}>
              {auditStats.critical}
            </span>
            <span className="text-xs font-normal text-slate-400">/</span>
            <span className={auditStats.high > 0 ? 'text-orange-600 dark:text-orange-400' : 'text-slate-700 dark:text-slate-300'}>
              {auditStats.high}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            High-priority audit findings
          </div>
        </div>

        <div className="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-slate-200/90 dark:border-slate-800">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Unacknowledged
          </div>
          <div
            className={`text-lg font-bold font-mono tabular-nums mt-0.5 ${
              auditStats.unacknowledged > 0
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-emerald-600 dark:text-emerald-400'
            }`}
          >
            {auditStats.unacknowledged}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            {auditStats.unacknowledged === 0 ? 'All entries reviewed' : 'Pending analyst sign-off'}
          </div>
        </div>

        <div className="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-slate-200/90 dark:border-slate-800">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Event Density Horizon
          </div>
          <div className="mt-1.5 flex items-end gap-0.5 h-7" aria-label="Threat event density histogram">
            {histogramBuckets.length === 0 ? (
              <div className="w-full h-full flex items-center text-[11px] text-slate-400">
                No activity in window
              </div>
            ) : (
              histogramBuckets.map((bucket) => {
                const heightPct = bucket.count === 0 ? 12 : Math.max(24, Math.round((bucket.count / maxBucketCount) * 100));
                const isSelected =
                  selectedBucketRange?.startMs === bucket.startMs &&
                  selectedBucketRange?.endMs === bucket.endMs;
                const startLabel = formatTimestamp(bucket.startMs, useUtc).time.slice(0, 8);
                const endLabel = formatTimestamp(bucket.endMs, useUtc).time.slice(0, 8);
                return (
                  <button
                    key={bucket.index}
                    type="button"
                    onClick={() => {
                      if (bucket.count === 0) return;
                      setSelectedBucketRange((prev) =>
                        prev?.startMs === bucket.startMs && prev?.endMs === bucket.endMs
                          ? null
                          : { startMs: bucket.startMs, endMs: bucket.endMs }
                      );
                    }}
                    title={`${startLabel} – ${endLabel}: ${bucket.count} event(s)${
                      bucket.maxSeverity ? ` (Peak: ${bucket.maxSeverity})` : ''
                    }`}
                    className={`flex-1 rounded-xs transition-opacity ${severityBarClass(
                      bucket.maxSeverity
                    )} ${
                      bucket.count === 0
                        ? 'opacity-40 cursor-default'
                        : isSelected
                        ? 'ring-2 ring-blue-500 opacity-100'
                        : selectedBucketRange
                        ? 'opacity-45 hover:opacity-90'
                        : 'opacity-85 hover:opacity-100'
                    }`}
                    style={{ height: `${heightPct}%` }}
                  />
                );
              })
            )}
          </div>
          <div className="text-[10px] text-slate-400 mt-1 flex items-center justify-between">
            <span>Click bar to slice window</span>
            {selectedBucketRange && (
              <button
                type="button"
                onClick={() => setSelectedBucketRange(null)}
                className="text-blue-600 dark:text-blue-400 font-medium hover:underline"
              >
                Clear slice
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Forensic Filter Controls Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-2.5 p-3 rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-slate-200/90 dark:border-slate-800">
        {/* Search Input */}
        <div className="relative flex-1 min-w-[220px]">
          <Search size={13} className="absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            data-testid="timeline-search-input"
            placeholder="Search event ID, IP, port, MITRE tactic, signature, or raw log..."
            className="w-full pl-8 pr-8 py-1.5 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-800 dark:text-slate-200 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              aria-label="Clear timeline search"
            >
              <X size={13} />
            </button>
          )}
        </div>

        {/* Time Window Segmented Control */}
        <div className="flex items-center gap-1 p-0.5 rounded-md bg-slate-200/70 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shrink-0 overflow-x-auto">
          {(
            [
              { id: '15m', label: '15m' },
              { id: '1h', label: '1h' },
              { id: '6h', label: '6h' },
              { id: '24h', label: '24h' },
              { id: '7d', label: '7d' },
              { id: 'all', label: 'All' },
            ] as Array<{ id: TimeWindowPreset; label: string }>
          ).map((w) => (
            <button
              key={w.id}
              type="button"
              onClick={() => {
                setTimeWindow(w.id);
                setSelectedBucketRange(null);
              }}
              className={`px-2 py-1 rounded text-[11px] font-mono font-medium transition-colors whitespace-nowrap ${
                timeWindow === w.id
                  ? 'bg-white dark:bg-slate-800 text-blue-700 dark:text-blue-400 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {w.label}
            </button>
          ))}
        </div>

        {/* Severity, Source Channel, and Review Status Selectors */}
        <div className="flex items-center gap-2 flex-wrap shrink-0">
          <div className="inline-flex items-center gap-1 text-xs">
            <Filter size={12} className="text-slate-400" />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'ALL' | TimelineSeverity)}
              data-testid="timeline-severity-filter"
              aria-label="Filter timeline by severity"
              className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700/80 rounded-md px-2 py-1.5 text-xs text-slate-700 dark:text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Info">Info</option>
            </select>
          </div>

          <select
            value={channelFilter}
            onChange={(e) => setChannelFilter(e.target.value as 'ALL' | TimelineSourceChannel)}
            data-testid="timeline-channel-filter"
            aria-label="Filter timeline by telemetry source"
            className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700/80 rounded-md px-2 py-1.5 text-xs text-slate-700 dark:text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="ALL">All Sources</option>
            <option value="Live Alert">Live Alerts</option>
            <option value="Attack Surface Drift">Attack Surface Drift</option>
            <option value="Scope Scan">Scope Scans</option>
            <option value="Archived Threat">Archived Threat Logs</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | 'unack' | 'ack')}
            aria-label="Filter timeline by review status"
            className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700/80 rounded-md px-2 py-1.5 text-xs text-slate-700 dark:text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="all">All Statuses</option>
            <option value="unack">Unacknowledged Only</option>
            <option value="ack">Reviewed / Acknowledged</option>
          </select>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearAllFilters}
              className="px-2.5 py-1.5 rounded-md text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-600/10 transition-colors whitespace-nowrap"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Pinned Entity Correlation Bar (when investigating a specific IP) */}
      {pinnedEntityIp && (
        <div
          data-testid="timeline-entity-pin-banner"
          className="px-3.5 py-2 rounded-lg bg-blue-600/10 border border-blue-500/30 flex items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-center gap-2 min-w-0">
            <Crosshair size={13} className="text-blue-600 dark:text-blue-400 shrink-0" />
            <span className="text-slate-700 dark:text-slate-200">
              Entity correlation active for{' '}
              <strong className="font-mono text-blue-700 dark:text-blue-300">
                {pinnedEntityIp}
              </strong>{' '}
              — showing {timelineEvents.length} chronological event{timelineEvents.length === 1 ? '' : 's'}.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => inspectIp(pinnedEntityIp, 'Forensic Threat Timeline')}
              className="text-blue-700 dark:text-blue-300 font-semibold hover:underline whitespace-nowrap"
            >
              Open IP Inspector
            </button>
            <button
              type="button"
              onClick={() => setPinnedEntityIp(null)}
              className="p-1 rounded text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              aria-label="Clear IP correlation filter"
            >
              <X size={13} />
            </button>
          </div>
        </div>
      )}

      {/* Chronological Event Spine */}
      {loadingSources && unifiedEvents.length === 0 ? (
        <div className="space-y-3 py-4">
          {[0, 1, 2].map((i) => (
            <div
              key={i}
              className="h-20 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 animate-pulse"
            />
          ))}
        </div>
      ) : groupedEvents.length === 0 ? (
        <div className="p-8 text-center rounded-lg bg-slate-50 dark:bg-[#0d1117] border border-dashed border-slate-300 dark:border-slate-800 space-y-2.5">
          <Clock size={22} className="mx-auto text-slate-400" />
          <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
            No threat events match the active forensic filters
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
            {hasActiveFilters
              ? 'Broaden your time window, clear the search query, or reset severity and source filters to inspect the full audit trail.'
              : 'Live alerts, scope scans, and attack-surface drift detections will appear here in strict chronological order.'}
          </p>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearAllFilters}
              className="px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition-colors"
            >
              Reset Forensic Filters
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-5 max-h-[720px] overflow-y-auto custom-scrollbar pr-1">
          {groupedEvents.map((group) => (
            <div key={group.dateKey} className="space-y-2.5">
              {/* Date Bucket Divider */}
              <div className="sticky top-0 z-10 flex items-center gap-3 py-1 bg-white/95 dark:bg-zinc-900/95 backdrop-blur-xs">
                <span className="text-xs font-semibold font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                  {group.heading}
                </span>
                <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
                <span className="text-[11px] font-mono tabular-nums text-slate-400 whitespace-nowrap">
                  {group.entries.length} event{group.entries.length === 1 ? '' : 's'}
                </span>
              </div>

              {/* Chronological Spine & Entries */}
              <div className="relative pl-5 sm:pl-6 space-y-2.5">
                {/* Vertical hairline rail */}
                <div
                  aria-hidden="true"
                  className="absolute left-[7px] sm:left-[9px] top-3 bottom-3 w-px bg-slate-200 dark:bg-slate-800"
                />

                {group.entries.map(({ event, deltaLabel }) => {
                  const ts = formatTimestamp(event.occurredAtMs, useUtc);
                  const isExpanded = Boolean(expandedIds[event.id]);

                  return (
                    <div
                      key={event.id}
                      data-testid={`timeline-event-${event.id}`}
                      className="relative"
                    >
                      {/* Inter-event elapsed delta marker */}
                      {deltaLabel && (
                        <div className="mb-1.5 flex items-center gap-2 text-[10px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
                          <span>Δ {deltaLabel}</span>
                        </div>
                      )}

                      {/* Timeline Node Marker */}
                      <span
                        aria-hidden="true"
                        className={`absolute -left-[18px] sm:-left-[20px] top-3.5 w-2.5 h-2.5 rounded-full ring-4 ${severityNodeClass(
                          event.severity,
                          event.acknowledged
                        )}`}
                      />

                      {/* Single-Elevation Forensic Entry Card */}
                      <div
                        className={`rounded-lg border transition-colors ${
                          event.acknowledged
                            ? 'bg-slate-50/70 dark:bg-[#0d1117]/70 border-slate-200/80 dark:border-slate-800/80'
                            : 'bg-white dark:bg-[#11161f] border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        {/* Primary Summary Row */}
                        <div
                          className={`${
                            compact ? 'px-3 py-2.5' : 'px-4 py-3'
                          } flex flex-col lg:flex-row lg:items-start justify-between gap-3`}
                        >
                          <div className="flex-1 min-w-0 space-y-1">
                            {/* Clean Unboxed Metadata Line (Zero-Pill Discipline) */}
                            <div className="flex items-center gap-2 flex-wrap text-xs">
                              <span className="font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                                {ts.time}
                              </span>
                              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                              <span className={`font-semibold ${severityTextClass(event.severity)}`}>
                                {event.severity}
                              </span>
                              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                              <span className="text-slate-600 dark:text-slate-300 font-medium">
                                {event.channel}
                              </span>
                              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                              <span className="text-slate-500 dark:text-slate-400">
                                {event.sourceSubtype}
                              </span>
                              {event.mitreTactic && (
                                <>
                                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                                  <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
                                    {event.mitreTactic}
                                  </span>
                                </>
                              )}
                              {event.acknowledged && (
                                <>
                                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                                    <CheckCircle2 size={11} />
                                    Reviewed
                                  </span>
                                </>
                              )}
                              {event.notes.length > 0 && (
                                <>
                                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                                  <span className="font-mono text-[11px] text-blue-600 dark:text-blue-400">
                                    {event.notes.length} note{event.notes.length === 1 ? '' : 's'}
                                  </span>
                                </>
                              )}
                            </div>

                            {/* Event Title */}
                            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                              {event.title}
                            </div>

                            {/* Event Summary */}
                            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                              {event.summary}
                            </p>

                            {/* Entity / Port / Action Reference Line */}
                            <div className="flex items-center gap-2 flex-wrap pt-0.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                              <span className="text-slate-700 dark:text-slate-300">
                                {event.actorOrTarget}
                              </span>
                              {event.port && (
                                <>
                                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">/</span>
                                  <span>
                                    Port {event.port}
                                    {event.service ? ` (${event.service})` : ''}
                                  </span>
                                </>
                              )}
                              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
                              <span className="font-sans text-slate-500 dark:text-slate-400">
                                {event.actionTaken}
                              </span>
                            </div>
                          </div>

                          {/* Right Action Controls */}
                          <div className="flex items-center gap-1.5 flex-wrap shrink-0">
                            {event.ipAddress && (
                              <button
                                type="button"
                                onClick={() =>
                                  setPinnedEntityIp((prev) =>
                                    prev === event.ipAddress ? null : event.ipAddress
                                  )
                                }
                                className={`px-2 py-1 rounded-md text-[11px] font-medium border inline-flex items-center gap-1 transition-colors whitespace-nowrap ${
                                  pinnedEntityIp === event.ipAddress
                                    ? 'bg-blue-600 text-white border-blue-600'
                                    : 'bg-slate-100 dark:bg-slate-800/90 hover:bg-blue-600/10 hover:text-blue-700 dark:hover:text-blue-400 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700/80'
                                }`}
                                title={`Correlate all timeline events for ${event.ipAddress}`}
                              >
                                <Crosshair size={11} />
                                <span>Correlate IP</span>
                              </button>
                            )}

                            {event.canAcknowledgeAlert && !event.acknowledged && (
                              <button
                                type="button"
                                onClick={() => acknowledgeAlert(event.id)}
                                className="px-2 py-1 rounded-md text-[11px] font-medium bg-slate-100 dark:bg-slate-800/90 hover:bg-emerald-600/10 hover:text-emerald-700 dark:hover:text-emerald-400 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700/80 transition-colors whitespace-nowrap"
                              >
                                Acknowledge
                              </button>
                            )}

                            <button
                              type="button"
                              onClick={() =>
                                setExpandedIds((prev) => ({ ...prev, [event.id]: !prev[event.id] }))
                              }
                              data-testid={`timeline-expand-${event.id}`}
                              className="px-2.5 py-1 rounded-md text-[11px] font-semibold bg-slate-100 dark:bg-slate-800/90 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700/80 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                            >
                              <span>{isExpanded ? 'Hide Audit' : 'Inspect'}</span>
                              {isExpanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                            </button>
                          </div>
                        </div>

                        {/* Expandable Forensic Audit Drawer */}
                        {isExpanded && (
                          <div className="px-4 py-3 border-t border-slate-200/80 dark:border-slate-800 bg-slate-50/80 dark:bg-[#0b0f15] space-y-3 text-xs">
                            {/* Chain-of-Custody Metadata Grid */}
                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 font-mono tabular-nums text-[11px]">
                              <div>
                                <div className="text-[10px] font-sans text-slate-500">Event Identifier</div>
                                <div className="text-slate-800 dark:text-slate-200 truncate">{event.id}</div>
                              </div>
                              <div>
                                <div className="text-[10px] font-sans text-slate-500">ISO-8601 UTC Timestamp</div>
                                <div className="text-slate-800 dark:text-slate-200">{event.isoTimestamp}</div>
                              </div>
                              <div>
                                <div className="text-[10px] font-sans text-slate-500">Classification / Category</div>
                                <div className="font-sans text-slate-800 dark:text-slate-200">
                                  {event.category}
                                  {event.priorityRank ? ` · ${event.priorityRank} (${event.priorityScore}/100)` : ''}
                                </div>
                              </div>
                              <div>
                                <div className="text-[10px] font-sans text-slate-500">Audit Status</div>
                                <div className="font-sans text-slate-800 dark:text-slate-200">
                                  {event.acknowledged ? 'Acknowledged / Reviewed' : 'Open — Requires Triage'}
                                </div>
                              </div>
                            </div>

                            {/* AI Rationale if present */}
                            {event.aiRationale && (
                              <div className="p-2.5 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300">
                                <span className="font-semibold text-slate-900 dark:text-slate-100">
                                  Triage Analysis:{' '}
                                </span>
                                {event.aiRationale}
                              </div>
                            )}

                            {/* Drift Diff Evidence */}
                            {event.driftDiff && (
                              <div className="space-y-1.5 p-2.5 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800">
                                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                  Detected Attack Surface Changes
                                </div>
                                {event.driftDiff.newOpenPorts.length > 0 && (
                                  <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                                    New open ports:{' '}
                                    {event.driftDiff.newOpenPorts
                                      .map((p) => `${p.port}/${p.service} (${p.risk})`)
                                      .join(', ')}
                                  </div>
                                )}
                                {event.driftDiff.newCves.length > 0 && (
                                  <div className="font-mono text-[11px] text-red-600 dark:text-red-400">
                                    New CVEs:{' '}
                                    {event.driftDiff.newCves
                                      .map((c) => `${c.cveId} (${c.severity})`)
                                      .join(', ')}
                                  </div>
                                )}
                                {event.driftDiff.newVulnerabilities.length > 0 && (
                                  <div className="text-[11px] text-amber-700 dark:text-amber-400">
                                    Vulnerabilities:{' '}
                                    {event.driftDiff.newVulnerabilities.map((v) => v.title).join('; ')}
                                  </div>
                                )}
                                {event.driftDiff.tlsRegressions.length > 0 && (
                                  <div className="text-[11px] text-orange-600 dark:text-orange-400">
                                    TLS regressions: {event.driftDiff.tlsRegressions.join('; ')}
                                  </div>
                                )}
                              </div>
                            )}

                            {/* Raw Forensic Evidence / Telemetry */}
                            {event.rawEvidence && (
                              <div className="space-y-1">
                                <div className="flex items-center justify-between">
                                  <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                                    Raw Telemetry / Forensic Evidence
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleCopyText(`raw-${event.id}`, event.rawEvidence!, 'Raw telemetry')
                                    }
                                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                                  >
                                    {copiedKey === `raw-${event.id}` ? <Check size={11} /> : <Copy size={11} />}
                                    <span>{copiedKey === `raw-${event.id}` ? 'Copied' : 'Copy Log'}</span>
                                  </button>
                                </div>
                                <pre className="p-2.5 rounded-md bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all">
                                  {event.rawEvidence}
                                </pre>
                              </div>
                            )}

                            {/* Immediate Mitigations */}
                            {event.mitigations.length > 0 && (
                              <div className="space-y-1.5">
                                <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
                                  <Shield size={12} className="text-blue-600 dark:text-blue-400" />
                                  <span>Recorded Remediation Steps</span>
                                </div>
                                <div className="space-y-1.5">
                                  {event.mitigations.map((m, idx) => {
                                    const cmdKey = `mit-${event.id}-${idx}`;
                                    return (
                                      <div
                                        key={idx}
                                        className="p-2 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 space-y-1"
                                      >
                                        <div className="flex items-center justify-between gap-2">
                                          <span className="text-slate-800 dark:text-slate-200">
                                            <strong className="font-mono text-blue-600 dark:text-blue-400 mr-1.5">
                                              {idx + 1}.
                                            </strong>
                                            {m.step}
                                          </span>
                                          <span className="text-[10px] font-mono text-slate-500 shrink-0">
                                            {m.urgency}
                                          </span>
                                        </div>
                                        {m.command && (
                                          <div className="flex items-center justify-between gap-2 bg-slate-950 text-emerald-400 rounded px-2.5 py-1 font-mono text-[11px]">
                                            <code className="truncate">{m.command}</code>
                                            <button
                                              type="button"
                                              onClick={() => handleCopyText(cmdKey, m.command!, 'Command')}
                                              className="text-slate-400 hover:text-white shrink-0"
                                              aria-label="Copy remediation command"
                                            >
                                              {copiedKey === cmdKey ? <Check size={11} /> : <Copy size={11} />}
                                            </button>
                                          </div>
                                        )}
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>
                            )}

                            {/* Persistent Forensic Audit Notes (for Alert / Archived events) */}
                            {event.backingArchiveEntry && (
                              <div className="space-y-2 pt-1 border-t border-slate-200/80 dark:border-slate-800">
                                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                  Analyst Audit Notes ({event.notes.length})
                                </div>
                                {event.notes.length > 0 && (
                                  <div className="space-y-1.5">
                                    {event.notes.map((n) => (
                                      <div
                                        key={n.id}
                                        className="px-2.5 py-1.5 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 flex items-start justify-between gap-2"
                                      >
                                        <div className="min-w-0">
                                          <p className="text-slate-800 dark:text-slate-200">{n.text}</p>
                                          <div className="text-[10px] font-mono tabular-nums text-slate-400 mt-0.5">
                                            {formatTimestamp(Date.parse(n.createdAt) || Date.now(), useUtc).full}
                                          </div>
                                        </div>
                                        <button
                                          type="button"
                                          onClick={() => handleDeleteAuditNote(event, n.id)}
                                          className="p-1 text-slate-400 hover:text-red-500 shrink-0"
                                          title="Delete audit note"
                                        >
                                          <Trash2 size={11} />
                                        </button>
                                      </div>
                                    ))}
                                  </div>
                                )}
                                <div className="flex items-center gap-2">
                                  <input
                                    type="text"
                                    value={noteDrafts[event.id] || ''}
                                    onChange={(e) =>
                                      setNoteDrafts((prev) => ({ ...prev, [event.id]: e.target.value }))
                                    }
                                    onKeyDown={(e) => {
                                      if (e.key === 'Enter') {
                                        e.preventDefault();
                                        handleAddAuditNote(event);
                                      }
                                    }}
                                    placeholder="Append timestamped forensic investigation note..."
                                    className="flex-1 px-2.5 py-1.5 rounded-md bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-500"
                                  />
                                  <button
                                    type="button"
                                    onClick={() => handleAddAuditNote(event)}
                                    disabled={savingNoteId === event.id || !(noteDrafts[event.id] || '').trim()}
                                    className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-45 text-white text-xs font-semibold inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                                  >
                                    <MessageSquarePlus size={12} />
                                    <span>Add Note</span>
                                  </button>
                                </div>
                              </div>
                            )}

                            {/* Cross-Module Forensic Pivot Actions */}
                            <div className="flex items-center justify-between gap-2 flex-wrap pt-2 border-t border-slate-200/80 dark:border-slate-800">
                              <div className="flex items-center gap-2 flex-wrap">
                                {event.ipAddress && (
                                  <button
                                    type="button"
                                    onClick={() => inspectIp(event.ipAddress!, 'Forensic Threat Timeline')}
                                    className="px-2.5 py-1 rounded-md bg-white dark:bg-[#11161f] hover:bg-blue-600/10 hover:text-blue-700 dark:hover:text-blue-400 border border-slate-200 dark:border-slate-700/80 text-slate-700 dark:text-slate-300 font-medium inline-flex items-center gap-1 transition-colors"
                                  >
                                    <Globe size={11} />
                                    <span>Inspect {event.ipAddress}</span>
                                  </button>
                                )}

                                {event.soarPayload && onSendToSoarSandbox && (
                                  <button
                                    type="button"
                                    onClick={() => onSendToSoarSandbox(event.soarPayload!)}
                                    className="px-2.5 py-1 rounded-md bg-white dark:bg-[#11161f] hover:bg-blue-600/10 hover:text-blue-700 dark:hover:text-blue-400 border border-slate-200 dark:border-slate-700/80 text-slate-700 dark:text-slate-300 font-medium inline-flex items-center gap-1 transition-colors"
                                  >
                                    <FlaskConical size={11} />
                                    <span>Replay in SOAR Sandbox</span>
                                  </button>
                                )}

                                {onNavigateTab && (
                                  <button
                                    type="button"
                                    onClick={() => onNavigateTab('soccases')}
                                    className="px-2.5 py-1 rounded-md bg-white dark:bg-[#11161f] hover:bg-blue-600/10 hover:text-blue-700 dark:hover:text-blue-400 border border-slate-200 dark:border-slate-700/80 text-slate-700 dark:text-slate-300 font-medium inline-flex items-center gap-1 transition-colors"
                                  >
                                    <Briefcase size={11} />
                                    <span>
                                      {event.socCaseNumber
                                        ? `Open Case ${event.socCaseNumber}`
                                        : 'SOC Cases'}
                                    </span>
                                  </button>
                                )}
                              </div>

                              <button
                                type="button"
                                onClick={() =>
                                  handleCopyText(
                                    `json-${event.id}`,
                                    JSON.stringify(
                                      {
                                        id: event.id,
                                        timestampUtc: event.isoTimestamp,
                                        severity: event.severity,
                                        channel: event.channel,
                                        actorOrTarget: event.actorOrTarget,
                                        port: event.port,
                                        title: event.title,
                                        summary: event.summary,
                                        actionTaken: event.actionTaken,
                                      },
                                      null,
                                      2
                                    ),
                                    'Forensic event record'
                                  )
                                }
                                className="text-[11px] text-slate-500 hover:text-blue-600 dark:hover:text-blue-400 inline-flex items-center gap-1 transition-colors"
                              >
                                {copiedKey === `json-${event.id}` ? <Check size={11} /> : <Download size={11} />}
                                <span>{copiedKey === `json-${event.id}` ? 'Record Copied' : 'Copy JSON Record'}</span>
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
