import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  ShieldAlert,
  Database,
  Search,
  Filter,
  Download,
  Trash2,
  Shield,
  Calendar,
  Clock,
  RefreshCw,
  Eye,
  Globe,
  Network,
  RotateCcw,
  X,
  CheckCircle2,
  Circle,
  ChevronDown,
  ChevronRight,
  History,
  Layers,
  StickyNote,
  Plus,
} from 'lucide-react';
import {
  ThreatLogEntry,
  getAllThreatLogs,
  clearAllThreatLogs,
  bulkDeleteThreatLogs,
  bulkAcknowledgeThreatLogs,
  appendThreatLogNote,
  deleteThreatLogNote,
} from '../utils/scanStorageIndexedDb';
import { useSecurityMonitor } from '../context/SecurityMonitorContext';
import { useToast } from './Toast';
import AddressUrlManager from './AddressUrlManager';
import SiemThreatTrendChart from './SiemThreatTrendChart';
import ThreatEventTimeline, { type ThreatTimelineLiveContext } from './ThreatEventTimeline';

type ThreatSeverityLevel = ThreatLogEntry['severity'];
type SeverityCountKey = 'ALL' | ThreatSeverityLevel;
type TimeRangePreset = 'all' | '15m' | '1h' | '24h' | '7d' | 'custom';

const SEVERITY_LEVELS: ThreatSeverityLevel[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

const TIME_PRESETS: Array<{ id: TimeRangePreset; label: string; windowMs?: number }> = [
  { id: 'all', label: 'All Time' },
  { id: '15m', label: 'Last 15m', windowMs: 15 * 60 * 1000 },
  { id: '1h', label: 'Last 1h', windowMs: 60 * 60 * 1000 },
  { id: '24h', label: 'Last 24h', windowMs: 24 * 60 * 60 * 1000 },
  { id: '7d', label: 'Last 7d', windowMs: 7 * 24 * 60 * 60 * 1000 },
  { id: 'custom', label: 'Custom Range' },
];

function parseThreatTimeMs(entry: ThreatLogEntry): number | null {
  if (typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs) && entry.createdAtMs > 0) {
    return entry.createdAtMs;
  }

  const direct = Date.parse(entry.timestamp);
  if (!Number.isNaN(direct)) {
    return direct;
  }

  const idEpoch = entry.id.match(/(\d{13})/);
  if (idEpoch) {
    const ms = Number(idEpoch[1]);
    if (Number.isFinite(ms)) return ms;
  }

  // Fallback for time-only strings like "1:15:42 AM" or "13:15:42"
  const timeMatch = entry.timestamp.trim().match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/i);
  if (timeMatch) {
    let hours = Number(timeMatch[1]);
    const minutes = Number(timeMatch[2]);
    const seconds = Number(timeMatch[3] || 0);
    const meridiem = timeMatch[4]?.toUpperCase();
    if (meridiem === 'PM' && hours < 12) hours += 12;
    if (meridiem === 'AM' && hours === 12) hours = 0;
    const today = new Date();
    today.setHours(hours, minutes, seconds, 0);
    return today.getTime();
  }

  return null;
}

function formatThreatTimestamp(entry: ThreatLogEntry): string {
  const ms = parseThreatTimeMs(entry);
  if (ms !== null) {
    return new Date(ms).toLocaleString([], {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  }
  return entry.timestamp;
}

function formatNoteTimestamp(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString([], {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export default function ThreatHistoryView() {
  const { alerts, acknowledgeAlert, dismissAlert } = useSecurityMonitor();
  const { showToast } = useToast();

  const [activeSubTab, setActiveSubTab] = useState<'entities' | 'siem_logs'>('entities');
  const [storedLogs, setStoredLogs] = useState<ThreatLogEntry[]>([]);
  const [loading, setLoading] = useState(true);

  // Search & Filter Bar State
  const [searchQuery, setSearchQuery] = useState('');
  const [sourceIpFilter, setSourceIpFilter] = useState('');
  const [selectedSeverities, setSelectedSeverities] = useState<ThreatSeverityLevel[]>([]);
  const [timePreset, setTimePreset] = useState<TimeRangePreset>('all');
  const [fromTimestamp, setFromTimestamp] = useState('');
  const [toTimestamp, setToTimestamp] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');

  const [selectedThreat, setSelectedThreat] = useState<ThreatLogEntry | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  // Multi-select bulk operations state
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [isBulkWorking, setIsBulkWorking] = useState(false);
  const selectAllCheckboxRef = useRef<HTMLInputElement | null>(null);

  // Inline vertical timeline expansion state per threat row
  const [expandedTimelineIds, setExpandedTimelineIds] = useState<string[]>([]);

  // Inline investigation notes draft & expansion state per threat row
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [savingNoteIds, setSavingNoteIds] = useState<Record<string, boolean>>({});
  const [expandedNotesIds, setExpandedNotesIds] = useState<string[]>([]);

  const loadThreats = useCallback(async () => {
    setLoading(true);
    try {
      const logs = await getAllThreatLogs();
      setStoredLogs(logs);
    } catch (e) {
      console.error('Error loading threat logs from IndexedDB:', e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadThreats();
  }, [loadThreats, alerts.length]);

  const liveAlertById = useMemo(() => {
    const map = new Map<string, (typeof alerts)[number]>();
    for (const a of alerts) {
      map.set(a.id, a);
    }
    return map;
  }, [alerts]);

  // Combine IndexedDB stored threat logs with live session alerts (deduplicated by ID)
  const threatLogs = useMemo<ThreatLogEntry[]>(() => {
    const byId = new Map<string, ThreatLogEntry>();
    for (const entry of storedLogs) {
      const liveAlert = liveAlertById.get(entry.id);
      byId.set(entry.id, {
        ...entry,
        acknowledged: Boolean(entry.acknowledged || liveAlert?.acknowledged),
      });
    }
    for (const alert of alerts) {
      if (!byId.has(alert.id)) {
        byId.set(alert.id, {
          id: alert.id,
          timestamp: alert.timestamp,
          createdAtMs: alert.createdAtMs,
          port: alert.port,
          service: alert.service,
          severity: alert.severity,
          sourceIp: alert.sourceIp,
          signature: alert.signature,
          details: alert.details,
          actionTaken: alert.actionTaken,
          category: alert.category,
          priorityScore: alert.priorityScore,
          mitigationSteps: alert.immediateMitigations.map((m) => m.step),
          acknowledged: alert.acknowledged,
        });
      }
    }
    return Array.from(byId.values());
  }, [storedLogs, alerts, liveAlertById]);

  const sourceIpCountMap = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of threatLogs) {
      const ip = t.sourceIp?.trim();
      if (!ip) continue;
      counts.set(ip, (counts.get(ip) || 0) + 1);
    }
    return counts;
  }, [threatLogs]);

  const getTimelineLiveContext = useCallback(
    (threatId: string): ThreatTimelineLiveContext | undefined => {
      const live = liveAlertById.get(threatId);
      if (!live) return undefined;
      return {
        sourceType: live.sourceType,
        mitreTactic: live.mitreTactic,
        aiRationale: live.aiRationale,
        triageStatus: live.triageStatus,
        priorityRank: live.priorityRank,
        rawLog: live.rawLog,
        immediateMitigations: live.immediateMitigations,
      };
    },
    [liveAlertById]
  );

  const distinctSourceIps = useMemo(() => {
    const set = new Set<string>();
    for (const t of threatLogs) {
      if (t.sourceIp && t.sourceIp.trim()) set.add(t.sourceIp.trim());
    }
    return Array.from(set).sort();
  }, [threatLogs]);

  const severityCounts = useMemo(() => {
    const counts: Record<SeverityCountKey, number> = {
      ALL: threatLogs.length,
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Info: 0,
    };
    for (const t of threatLogs) {
      if (t.severity in counts) {
        counts[t.severity] += 1;
      }
    }
    return counts;
  }, [threatLogs]);

  const isAllSeverities = selectedSeverities.length === 0;
  const isHighPriorityOnly =
    selectedSeverities.length === 2 &&
    selectedSeverities.includes('Critical') &&
    selectedSeverities.includes('High');

  const toggleSeverityLevel = (sev: ThreatSeverityLevel) => {
    setSelectedSeverities((prev) => {
      const next = prev.includes(sev) ? prev.filter((item) => item !== sev) : [...prev, sev];
      return next.length === SEVERITY_LEVELS.length ? [] : next;
    });
  };

  const toggleHighPriorityFilter = () => {
    setSelectedSeverities((prev) => {
      const alreadyHighPriority =
        prev.length === 2 && prev.includes('Critical') && prev.includes('High');
      return alreadyHighPriority ? [] : ['Critical', 'High'];
    });
  };

  const hasActiveFilters =
    searchQuery.trim().length > 0 ||
    sourceIpFilter.trim().length > 0 ||
    selectedSeverities.length > 0 ||
    timePreset !== 'all' ||
    fromTimestamp !== '' ||
    toTimestamp !== '';

  const handleResetFilters = () => {
    setSearchQuery('');
    setSourceIpFilter('');
    setSelectedSeverities([]);
    setTimePreset('all');
    setFromTimestamp('');
    setToTimestamp('');
  };

  const handleSelectTimePreset = (preset: TimeRangePreset) => {
    setTimePreset(preset);
    if (preset !== 'custom') {
      setFromTimestamp('');
      setToTimestamp('');
    }
  };

  const handleFromTimestampChange = (val: string) => {
    setFromTimestamp(val);
    setTimePreset(val || toTimestamp ? 'custom' : 'all');
  };

  const handleToTimestampChange = (val: string) => {
    setToTimestamp(val);
    setTimePreset(fromTimestamp || val ? 'custom' : 'all');
  };

  const handleClearHistory = async () => {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    await clearAllThreatLogs();
    setStoredLogs([]);
    setSelectedThreat(null);
    setSelectedIds([]);
    setExpandedTimelineIds([]);
    setConfirmClear(false);
  };

  const filteredThreats = useMemo(() => {
    const now = Date.now();
    const activePreset = TIME_PRESETS.find((p) => p.id === timePreset);
    const presetStartMs =
      timePreset !== 'all' && timePreset !== 'custom' && activePreset?.windowMs
        ? now - activePreset.windowMs
        : null;
    const customFromMs = fromTimestamp ? Date.parse(fromTimestamp) : null;
    const customToMs = toTimestamp ? Date.parse(toTimestamp) : null;

    const q = searchQuery.trim().toLowerCase();
    const ipQuery = sourceIpFilter.trim().toLowerCase();

    const items = threatLogs.filter((t) => {
      const matchesSearch =
        !q ||
        t.sourceIp.toLowerCase().includes(q) ||
        t.signature.toLowerCase().includes(q) ||
        t.service.toLowerCase().includes(q) ||
        t.port.toString().includes(q) ||
        t.details.toLowerCase().includes(q) ||
        t.actionTaken.toLowerCase().includes(q) ||
        (t.category || '').toLowerCase().includes(q) ||
        (t.notes || []).some((n) => n.text.toLowerCase().includes(q));

      const matchesIp = !ipQuery || t.sourceIp.toLowerCase().includes(ipQuery);

      const matchesSev = selectedSeverities.length === 0 || selectedSeverities.includes(t.severity);

      let matchesTime = true;
      if (presetStartMs !== null || (customFromMs !== null && !Number.isNaN(customFromMs)) || (customToMs !== null && !Number.isNaN(customToMs))) {
        const entryMs = parseThreatTimeMs(t);
        if (entryMs === null) {
          matchesTime = false;
        } else {
          if (presetStartMs !== null && entryMs < presetStartMs) {
            matchesTime = false;
          }
          if (customFromMs !== null && !Number.isNaN(customFromMs) && entryMs < customFromMs) {
            matchesTime = false;
          }
          if (customToMs !== null && !Number.isNaN(customToMs) && entryMs > customToMs) {
            matchesTime = false;
          }
        }
      }

      return matchesSearch && matchesIp && matchesSev && matchesTime;
    });

    return items.sort((a, b) => {
      const timeA = parseThreatTimeMs(a) ?? 0;
      const timeB = parseThreatTimeMs(b) ?? 0;
      return sortOrder === 'desc' ? timeB - timeA : timeA - timeB;
    });
  }, [threatLogs, searchQuery, sourceIpFilter, selectedSeverities, timePreset, fromTimestamp, toTimestamp, sortOrder]);

  // Prune stale selected & expanded IDs when threatLogs change
  useEffect(() => {
    const validIds = new Set(threatLogs.map((t) => t.id));
    setSelectedIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
    setExpandedTimelineIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [threatLogs]);

  const expandedTimelineIdSet = useMemo(() => new Set(expandedTimelineIds), [expandedTimelineIds]);

  const handleToggleRowTimeline = (threatId: string) => {
    setExpandedTimelineIds((prev) =>
      prev.includes(threatId) ? prev.filter((id) => id !== threatId) : [...prev, threatId]
    );
  };

  const handleAcknowledgeSingleThreat = useCallback(
    async (threat: ThreatLogEntry) => {
      try {
        const [updated] = await bulkAcknowledgeThreatLogs([threat]);
        if (!updated) return;
        setStoredLogs((prev) => {
          const exists = prev.some((p) => p.id === updated.id);
          return exists ? prev.map((p) => (p.id === updated.id ? updated : p)) : [updated, ...prev];
        });
        if (liveAlertById.has(threat.id)) {
          acknowledgeAlert(threat.id);
        }
        if (selectedThreat?.id === threat.id) {
          setSelectedThreat(updated);
        }
        showToast(`Acknowledged threat "${threat.signature}".`, 'success');
      } catch (err) {
        console.error('Failed to acknowledge threat:', err);
        showToast('Failed to acknowledge threat.', 'error');
      }
    },
    [liveAlertById, acknowledgeAlert, selectedThreat, showToast]
  );

  const handleAppendThreatNote = useCallback(
    async (threat: ThreatLogEntry, overrideText?: string) => {
      const rawText = overrideText !== undefined ? overrideText : noteDrafts[threat.id] || '';
      const trimmed = rawText.trim();
      if (!trimmed || savingNoteIds[threat.id]) return;

      setSavingNoteIds((prev) => ({ ...prev, [threat.id]: true }));
      try {
        const updated = await appendThreatLogNote(threat, trimmed);
        setStoredLogs((prev) => {
          const exists = prev.some((p) => p.id === updated.id);
          return exists ? prev.map((p) => (p.id === updated.id ? updated : p)) : [updated, ...prev];
        });
        if (selectedThreat?.id === threat.id) {
          setSelectedThreat(updated);
        }
        setNoteDrafts((prev) => ({ ...prev, [threat.id]: '' }));
        showToast('Investigation note appended.', 'success');
      } catch (err) {
        console.error('Failed to append investigation note:', err);
        showToast('Failed to save investigation note.', 'error');
      } finally {
        setSavingNoteIds((prev) => ({ ...prev, [threat.id]: false }));
      }
    },
    [noteDrafts, savingNoteIds, selectedThreat, showToast]
  );

  const handleDeleteThreatNote = useCallback(
    async (threat: ThreatLogEntry, noteId: string) => {
      if (savingNoteIds[threat.id]) return;
      setSavingNoteIds((prev) => ({ ...prev, [threat.id]: true }));
      try {
        const updated = await deleteThreatLogNote(threat, noteId);
        setStoredLogs((prev) => {
          const exists = prev.some((p) => p.id === updated.id);
          return exists ? prev.map((p) => (p.id === updated.id ? updated : p)) : [updated, ...prev];
        });
        if (selectedThreat?.id === threat.id) {
          setSelectedThreat(updated);
        }
        showToast('Investigation note removed.', 'info');
      } catch (err) {
        console.error('Failed to delete investigation note:', err);
        showToast('Failed to delete investigation note.', 'error');
      } finally {
        setSavingNoteIds((prev) => ({ ...prev, [threat.id]: false }));
      }
    },
    [savingNoteIds, selectedThreat, showToast]
  );

  const handleToggleExpandedNotes = (threatId: string) => {
    setExpandedNotesIds((prev) =>
      prev.includes(threatId) ? prev.filter((id) => id !== threatId) : [...prev, threatId]
    );
  };

  const selectedIdSet = useMemo(() => new Set(selectedIds), [selectedIds]);

  const selectedThreats = useMemo(
    () => threatLogs.filter((t) => selectedIdSet.has(t.id)),
    [threatLogs, selectedIdSet]
  );

  const selectedUnackThreats = useMemo(
    () => selectedThreats.filter((t) => !t.acknowledged),
    [selectedThreats]
  );

  const visibleSelectedCount = useMemo(
    () => filteredThreats.filter((t) => selectedIdSet.has(t.id)).length,
    [filteredThreats, selectedIdSet]
  );

  const allVisibleSelected =
    filteredThreats.length > 0 && visibleSelectedCount === filteredThreats.length;
  const someVisibleSelected =
    visibleSelectedCount > 0 && visibleSelectedCount < filteredThreats.length;

  useEffect(() => {
    if (selectAllCheckboxRef.current) {
      selectAllCheckboxRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  const handleToggleRowSelection = (threatId: string) => {
    setSelectedIds((prev) =>
      prev.includes(threatId) ? prev.filter((id) => id !== threatId) : [...prev, threatId]
    );
  };

  const handleToggleSelectAllVisible = () => {
    const visibleIds = filteredThreats.map((t) => t.id);
    if (allVisibleSelected) {
      const visibleSet = new Set(visibleIds);
      setSelectedIds((prev) => prev.filter((id) => !visibleSet.has(id)));
    } else {
      setSelectedIds((prev) => {
        const existing = new Set(prev);
        const toAdd = visibleIds.filter((id) => !existing.has(id));
        return [...prev, ...toAdd];
      });
    }
  };

  const handleBulkAcknowledge = async () => {
    if (selectedThreats.length === 0 || isBulkWorking) return;
    setIsBulkWorking(true);
    try {
      const updated = await bulkAcknowledgeThreatLogs(selectedThreats);
      const updatedMap = new Map(updated.map((u) => [u.id, u]));

      setStoredLogs((prev) => {
        const existingIds = new Set(prev.map((p) => p.id));
        const merged = prev.map((p) => updatedMap.get(p.id) || p);
        const newlyPersisted = updated.filter((u) => !existingIds.has(u.id));
        return [...newlyPersisted, ...merged];
      });

      const liveAlertIds = new Set(alerts.map((a) => a.id));
      selectedThreats.forEach((t) => {
        if (liveAlertIds.has(t.id)) {
          acknowledgeAlert(t.id);
        }
      });

      if (selectedThreat && updatedMap.has(selectedThreat.id)) {
        setSelectedThreat(updatedMap.get(selectedThreat.id) || null);
      }

      const count = selectedThreats.length;
      setSelectedIds([]);
      showToast(
        `Acknowledged ${count} threat history entr${count === 1 ? 'y' : 'ies'}.`,
        'success'
      );
    } catch (err) {
      console.error('Bulk acknowledge failed:', err);
      showToast('Failed to acknowledge selected threats.', 'error');
    } finally {
      setIsBulkWorking(false);
    }
  };

  const handleBulkDelete = async () => {
    if (selectedIds.length === 0 || isBulkWorking) return;
    setIsBulkWorking(true);
    const idsToDelete = [...selectedIds];
    const deleteSet = new Set(idsToDelete);
    try {
      await bulkDeleteThreatLogs(idsToDelete);
      setStoredLogs((prev) => prev.filter((entry) => !deleteSet.has(entry.id)));

      const liveAlertIds = new Set(alerts.map((a) => a.id));
      idsToDelete.forEach((id) => {
        if (liveAlertIds.has(id)) {
          dismissAlert(id);
        }
      });

      if (selectedThreat && deleteSet.has(selectedThreat.id)) {
        setSelectedThreat(null);
      }

      setSelectedIds([]);
      showToast(
        `Deleted ${idsToDelete.length} threat history entr${idsToDelete.length === 1 ? 'y' : 'ies'}.`,
        'info'
      );
    } catch (err) {
      console.error('Bulk delete failed:', err);
      showToast('Failed to delete selected threats.', 'error');
    } finally {
      setIsBulkWorking(false);
    }
  };

  const exportToJson = () => {
    const payload = hasActiveFilters ? filteredThreats : threatLogs;
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(payload, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute(
      'download',
      `siem_threat_history_${hasActiveFilters ? 'filtered_' : ''}${Date.now()}.json`
    );
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const criticalHighCount = threatLogs.filter((t) => t.severity === 'Critical' || t.severity === 'High').length;
  const topPort = useMemo(() => {
    if (threatLogs.length === 0) return 'None';
    const counts: Record<number, number> = {};
    threatLogs.forEach((t) => {
      counts[t.port] = (counts[t.port] || 0) + 1;
    });
    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    return `Port ${sorted[0][0]} (${sorted[0][1]} events)`;
  }, [threatLogs]);

  const getSeverityBadgeStyle = (sev: ThreatLogEntry['severity']) => {
    if (sev === 'Critical') return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30';
    if (sev === 'High') return 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/30';
    if (sev === 'Medium') return 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30';
    if (sev === 'Low') return 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/30';
    return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30';
  };

  return (
    <div className="space-y-6">
      {/* Top Segmented Tab Selector */}
      <div className="flex items-center gap-2 p-1.5 bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
        <button
          type="button"
          data-testid="threat-history-tab-entities"
          onClick={() => setActiveSubTab('entities')}
          className={`flex-1 py-2.5 px-4 rounded-xl text-xs font-bold transition-all flex items-center justify-center gap-2 ${
            activeSubTab === 'entities'
              ? 'bg-white dark:bg-zinc-800 text-emerald-600 dark:text-emerald-400 shadow-sm border border-zinc-200 dark:border-zinc-700'
              : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
          }`}
        >
          <Globe size={15} />
          Managed Addresses & URLs Entity Repository
        </button>

        <button
          type="button"
          data-testid="threat-history-tab-siem"
          onClick={() => setActiveSubTab('siem_logs')}
          className={`flex-1 py-2.5 px-4 rounded-xl text-xs font-bold transition-all flex items-center justify-center gap-2 ${
            activeSubTab === 'siem_logs'
              ? 'bg-white dark:bg-zinc-800 text-red-600 dark:text-red-400 shadow-sm border border-zinc-200 dark:border-zinc-700'
              : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
          }`}
        >
          <ShieldAlert size={15} />
          SIEM Threat History & Event Logs ({threatLogs.length})
        </button>
      </div>

      {/* Sub-Tab 1: Managed Addresses & URLs Entity Repository */}
      {activeSubTab === 'entities' && <AddressUrlManager />}

      {/* Sub-Tab 2: SIEM Port Threat Log History */}
      {activeSubTab === 'siem_logs' && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm space-y-6">
          {/* Header Banner */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-5">
            <div>
              <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20 flex items-center gap-1">
                  <ShieldAlert size={13} /> Persistent SIEM Threat Repository
                </span>
                <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 text-zinc-500 flex items-center gap-1">
                  <Database size={12} className="text-red-500" /> Max 50 IndexedDB Retention
                </span>
              </div>
              <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <Shield className="text-red-500" size={24} />
                SIEM Threat History & Event Analytics
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl leading-relaxed">
                Historical log table of detected port traffic spikes, brute-force anomalies, and unauthorized connection events saved in browser IndexedDB.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={loadThreats}
                className="px-3.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors border border-zinc-200 dark:border-zinc-700"
              >
                <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> Refresh
              </button>
              <button
                type="button"
                onClick={exportToJson}
                disabled={filteredThreats.length === 0}
                className="px-3.5 py-2 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors border border-zinc-200 dark:border-zinc-700 disabled:opacity-50"
              >
                <Download size={13} /> {hasActiveFilters ? 'Export Filtered JSON' : 'Export JSON'}
              </button>
              {confirmClear ? (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={handleClearHistory}
                    className="px-3 py-2 bg-red-600 hover:bg-red-500 text-white rounded-xl text-xs font-bold transition-colors"
                  >
                    Confirm Clear
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="px-2.5 py-2 bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded-xl text-xs font-semibold border border-zinc-200 dark:border-zinc-700"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={handleClearHistory}
                  disabled={storedLogs.length === 0}
                  className="px-3.5 py-2 bg-red-500/10 hover:bg-red-500/20 text-red-600 dark:text-red-400 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors border border-red-500/20 disabled:opacity-50"
                >
                  <Trash2 size={13} /> Clear Logs
                </button>
              )}
            </div>
          </div>

          {/* Summary Metrics */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="bg-zinc-50 dark:bg-zinc-800/60 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-center">
              <div className="text-zinc-400 font-bold uppercase text-[10px]">Total Stored Events</div>
              <div className="text-xl font-extrabold text-zinc-800 dark:text-zinc-100 mt-0.5 tabular-nums">
                {threatLogs.length}/50
              </div>
            </div>

            <button
              type="button"
              data-testid="siem-kpi-critical-high"
              onClick={toggleHighPriorityFilter}
              aria-pressed={isHighPriorityOnly}
              title="Toggle High Priority filter (Critical & High severity)"
              className={`p-3.5 rounded-xl border text-center transition-colors ${
                isHighPriorityOnly
                  ? 'bg-red-500/20 border-red-500 ring-1 ring-red-500/40'
                  : 'bg-red-500/10 border-red-500/20 hover:bg-red-500/15 hover:border-red-500/40'
              }`}
            >
              <div className="text-red-600 dark:text-red-400 font-bold uppercase text-[10px]">
                Critical / High Events
              </div>
              <div className="text-xl font-extrabold text-red-600 dark:text-red-400 mt-0.5 tabular-nums">
                {criticalHighCount}
              </div>
              <div className="text-[10px] font-medium text-red-500/80 dark:text-red-400/80 mt-0.5">
                {isHighPriorityOnly ? 'Priority Filter Active' : 'Click to Focus'}
              </div>
            </button>

            <div className="bg-amber-500/10 p-3.5 rounded-xl border border-amber-500/20 text-center">
              <div className="text-amber-500 font-bold uppercase text-[10px]">Top Target Port</div>
              <div className="text-sm font-bold text-amber-500 mt-1 truncate">{topPort}</div>
            </div>

            <div className="bg-emerald-500/10 p-3.5 rounded-xl border border-emerald-500/20 text-center">
              <div className="text-emerald-500 font-bold uppercase text-[10px]">Matching Results</div>
              <div className="text-xl font-extrabold text-emerald-500 mt-0.5 tabular-nums">
                {filteredThreats.length}
              </div>
            </div>
          </div>

          {/* Comprehensive Search & Filter Bar (Keyword, Source IP, Severity, Timestamp Range) */}
          <div
            data-testid="siem-filter-bar"
            className="bg-zinc-50 dark:bg-zinc-950/60 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 space-y-3.5 text-xs"
          >
            {/* Row 1: Keyword Search + Source IP Filter + Sort */}
            <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
              <div className="relative md:col-span-6">
                <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none" />
                <input
                  type="text"
                  data-testid="siem-search-input"
                  placeholder="Search signature, port, service, category, or details..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-9 pr-8 py-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                />
                {searchQuery && (
                  <button
                    type="button"
                    aria-label="Clear search query"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
                  >
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="relative md:col-span-4">
                <Network size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400 pointer-events-none" />
                <input
                  type="text"
                  list="siem-source-ip-options"
                  data-testid="siem-ip-filter"
                  placeholder="Filter by Source IP (e.g. 198.51.100.)"
                  value={sourceIpFilter}
                  onChange={(e) => setSourceIpFilter(e.target.value)}
                  className="w-full pl-9 pr-8 py-2 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 rounded-xl font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                />
                <datalist id="siem-source-ip-options">
                  {distinctSourceIps.map((ip) => (
                    <option key={ip} value={ip} />
                  ))}
                </datalist>
                {sourceIpFilter && (
                  <button
                    type="button"
                    aria-label="Clear source IP filter"
                    onClick={() => setSourceIpFilter('')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200"
                  >
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="md:col-span-2 flex items-center justify-end">
                <button
                  type="button"
                  data-testid="siem-sort-btn"
                  onClick={() => setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'))}
                  className="w-full px-3 py-2 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700 rounded-xl font-semibold transition-colors flex items-center justify-center gap-1.5"
                >
                  <Clock size={12} /> {sortOrder === 'desc' ? 'Newest First' : 'Oldest First'}
                </button>
              </div>
            </div>

            {/* Row 2: Severity Level Filter (Multi-select + High Priority Focus) */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
              <div
                role="group"
                aria-label="Filter SIEM threats by severity level"
                className="flex flex-wrap items-center gap-1.5"
              >
                <span className="inline-flex items-center gap-1 text-zinc-500 dark:text-zinc-400 font-semibold mr-1 whitespace-nowrap">
                  <Filter size={12} className="text-zinc-400" /> Severity:
                </span>

                <button
                  type="button"
                  data-testid="siem-sev-all"
                  aria-pressed={isAllSeverities}
                  onClick={() => setSelectedSeverities([])}
                  className={`px-2.5 py-1 rounded-lg font-semibold border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
                    isAllSeverities
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950 border-zinc-900 dark:border-zinc-100'
                      : 'bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                  }`}
                >
                  <span>All</span>
                  <span className="font-mono text-[10px] opacity-80 tabular-nums">
                    ({severityCounts.ALL})
                  </span>
                </button>

                <button
                  type="button"
                  data-testid="siem-sev-high-priority"
                  aria-pressed={isHighPriorityOnly}
                  onClick={toggleHighPriorityFilter}
                  title="Focus on Critical and High severity security incidents"
                  className={`px-2.5 py-1 rounded-lg font-semibold border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
                    isHighPriorityOnly
                      ? 'bg-red-600 text-white border-red-500 shadow-sm'
                      : 'bg-red-500/5 text-red-600 dark:text-red-400 border-red-500/25 hover:bg-red-500/15'
                  }`}
                >
                  <ShieldAlert size={11} />
                  <span>High Priority</span>
                  <span className="font-mono text-[10px] opacity-85 tabular-nums">
                    ({criticalHighCount})
                  </span>
                </button>

                <span
                  aria-hidden="true"
                  className="hidden sm:inline-block h-4 w-px bg-zinc-200 dark:bg-zinc-800 mx-0.5"
                />

                {SEVERITY_LEVELS.map((sev) => {
                  const isActive = selectedSeverities.includes(sev);
                  const activeColor =
                    sev === 'Critical'
                      ? 'bg-red-600 text-white border-red-500'
                      : sev === 'High'
                      ? 'bg-orange-600 text-white border-orange-500'
                      : sev === 'Medium'
                      ? 'bg-amber-600 text-white border-amber-500'
                      : sev === 'Low'
                      ? 'bg-sky-600 text-white border-sky-500'
                      : 'bg-emerald-600 text-white border-emerald-500';
                  const dotColor =
                    sev === 'Critical'
                      ? 'bg-red-500'
                      : sev === 'High'
                      ? 'bg-orange-500'
                      : sev === 'Medium'
                      ? 'bg-amber-500'
                      : sev === 'Low'
                      ? 'bg-sky-500'
                      : 'bg-emerald-500';

                  return (
                    <button
                      key={sev}
                      type="button"
                      data-testid={`siem-sev-${sev.toLowerCase()}`}
                      aria-pressed={isActive}
                      onClick={() => toggleSeverityLevel(sev)}
                      className={`px-2.5 py-1 rounded-lg font-semibold border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
                        isActive
                          ? activeColor
                          : 'bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                      }`}
                    >
                      <span
                        aria-hidden="true"
                        className={`w-1.5 h-1.5 rounded-full ${isActive ? 'bg-white' : dotColor}`}
                      />
                      <span>{sev}</span>
                      <span className="font-mono text-[10px] opacity-80 tabular-nums">
                        ({severityCounts[sev]})
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-2">
                {selectedSeverities.length > 0 && (
                  <span
                    data-testid="siem-active-severity-label"
                    className="text-[11px] font-semibold text-zinc-600 dark:text-zinc-300 whitespace-nowrap"
                  >
                    {selectedSeverities.join(' + ')}
                  </span>
                )}
                <span
                  data-testid="siem-filter-count"
                  className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400 tabular-nums whitespace-nowrap"
                >
                  Showing {filteredThreats.length} of {threatLogs.length}
                </span>
                {hasActiveFilters && (
                  <button
                    type="button"
                    data-testid="siem-clear-filters-btn"
                    onClick={handleResetFilters}
                    className="px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-zinc-200/80 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                  >
                    <RotateCcw size={11} /> Clear Filters
                  </button>
                )}
              </div>
            </div>

            {/* Row 3: Timestamp Range Presets & Custom Start/End Date-Time Pickers */}
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-2 border-t border-zinc-200/80 dark:border-zinc-800/80">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex items-center gap-1 text-zinc-500 font-semibold mr-1">
                  <Calendar size={12} className="text-zinc-400" /> Time Range:
                </span>
                {TIME_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    data-testid={`siem-time-preset-${preset.id}`}
                    onClick={() => handleSelectTimePreset(preset.id)}
                    className={`px-2.5 py-1 rounded-lg font-semibold border transition-colors ${
                      timePreset === preset.id
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
                        : 'bg-white dark:bg-zinc-900 text-zinc-600 dark:text-zinc-400 border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <label className="inline-flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400">
                  <span className="font-semibold">From</span>
                  <input
                    type="datetime-local"
                    data-testid="siem-time-from"
                    value={fromTimestamp}
                    onChange={(e) => handleFromTimestampChange(e.target.value)}
                    className="px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 font-mono text-[11px] focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                  />
                </label>
                <label className="inline-flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400">
                  <span className="font-semibold">To</span>
                  <input
                    type="datetime-local"
                    data-testid="siem-time-to"
                    value={toTimestamp}
                    onChange={(e) => handleToTimestampChange(e.target.value)}
                    className="px-2 py-1 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 font-mono text-[11px] focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                  />
                </label>
              </div>
            </div>
          </div>

          {/* Threat Activity Trend & Spike Analysis Line Chart */}
          <SiemThreatTrendChart
            threats={filteredThreats}
            parseThreatTimeMs={parseThreatTimeMs}
            hasActiveFilters={hasActiveFilters}
            onResetFilters={handleResetFilters}
          />

          {/* Dedicated Bulk Action Bar — visible only when multiple threats are selected */}
          {selectedIds.length > 1 && (
            <div
              role="region"
              aria-label="Bulk Action"
              data-testid="siem-bulk-action-bar"
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-2xl bg-zinc-50 dark:bg-zinc-950/90 border border-zinc-200 dark:border-zinc-700/80 border-l-4 border-l-emerald-500 shadow-sm text-xs"
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="inline-flex items-center gap-1.5 font-bold uppercase tracking-wider text-[11px] text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                  <Layers size={13} className="text-emerald-600 dark:text-emerald-400" />
                  Bulk Action
                </span>
                <span className="h-4 w-px bg-zinc-200 dark:bg-zinc-800" aria-hidden="true" />
                <span
                  data-testid="siem-bulk-selection-count"
                  className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 font-mono tabular-nums font-semibold text-emerald-700 dark:text-emerald-300 whitespace-nowrap"
                >
                  {selectedIds.length} selected
                </span>
                <span className="font-mono tabular-nums text-[11px] text-zinc-500 dark:text-zinc-400 whitespace-nowrap">
                  {selectedUnackThreats.length} unacknowledged
                </span>
                <button
                  type="button"
                  data-testid="siem-bulk-clear-btn"
                  onClick={() => setSelectedIds([])}
                  className="ml-0.5 text-[11px] font-medium text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 underline underline-offset-2 transition-colors whitespace-nowrap"
                >
                  Clear selection
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="siem-bulk-acknowledge-btn"
                  onClick={handleBulkAcknowledge}
                  disabled={isBulkWorking || selectedUnackThreats.length === 0}
                  title={
                    selectedUnackThreats.length === 0
                      ? 'All selected threats are already acknowledged'
                      : `Acknowledge ${selectedUnackThreats.length} unacknowledged threat${selectedUnackThreats.length === 1 ? '' : 's'}`
                  }
                  className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 disabled:pointer-events-none text-white font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <CheckCircle2 size={13} />
                  <span>Acknowledge All</span>
                  <span className="font-mono tabular-nums text-[10px] px-1.5 py-0.5 rounded-md bg-white/20">
                    {selectedUnackThreats.length}
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="siem-bulk-delete-btn"
                  onClick={handleBulkDelete}
                  disabled={isBulkWorking}
                  className="px-3.5 py-1.5 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-45 disabled:pointer-events-none text-white font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <Trash2 size={13} />
                  <span>Delete Selected</span>
                  <span className="font-mono tabular-nums text-[10px] px-1.5 py-0.5 rounded-md bg-white/20">
                    {selectedIds.length}
                  </span>
                </button>
              </div>
            </div>
          )}

          {/* Threat Logs Table */}
          {filteredThreats.length === 0 ? (
            <div className="p-8 text-center text-xs text-zinc-500 bg-zinc-50 dark:bg-zinc-800/40 rounded-2xl border border-zinc-200 dark:border-zinc-800 space-y-2">
              <div>No threat log entries found matching your filter criteria.</div>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors"
                >
                  Reset All Filters
                </button>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-2xl">
              {expandedTimelineIds.length > 0 && (
                <div className="px-4 py-2 bg-zinc-50/80 dark:bg-zinc-950/70 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                    {expandedTimelineIds.length} threat timeline{expandedTimelineIds.length === 1 ? '' : 's'} expanded
                  </span>
                  <button
                    type="button"
                    data-testid="siem-collapse-all-timelines-btn"
                    onClick={() => setExpandedTimelineIds([])}
                    className="font-medium text-zinc-600 dark:text-zinc-300 hover:text-zinc-900 dark:hover:text-zinc-100 underline underline-offset-2 transition-colors whitespace-nowrap"
                  >
                    Collapse all timelines
                  </button>
                </div>
              )}
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-zinc-50 dark:bg-zinc-800/80 border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase text-[10px]">
                    <th className="p-3 w-10 text-center">
                      <input
                        ref={selectAllCheckboxRef}
                        type="checkbox"
                        checked={allVisibleSelected}
                        onChange={handleToggleSelectAllVisible}
                        data-testid="siem-select-all-checkbox"
                        aria-label="Select all visible threat history entries"
                        className="w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-600 accent-emerald-600 cursor-pointer align-middle"
                      />
                    </th>
                    <th className="p-3 w-9 text-center" aria-label="Toggle timeline" />
                    <th className="p-3 font-semibold">Severity</th>
                    <th className="p-3 font-semibold">Status</th>
                    <th className="p-3 font-semibold">Timestamp</th>
                    <th className="p-3 font-semibold">Source IP</th>
                    <th className="p-3 font-semibold">Target Port</th>
                    <th className="p-3 font-semibold">Signature</th>
                    <th className="p-3 font-semibold">Automated Response Action</th>
                    <th className="p-3 font-semibold min-w-[240px]">Notes</th>
                    <th className="p-3 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
                  {filteredThreats.map((threat) => {
                    const isChecked = selectedIdSet.has(threat.id);
                    const isAck = Boolean(threat.acknowledged);
                    const isExpanded = expandedTimelineIdSet.has(threat.id);
                    const rowNotes = threat.notes || [];
                    const isNotesExpanded = expandedNotesIds.includes(threat.id);
                    const visibleNotes =
                      rowNotes.length > 2 && !isNotesExpanded ? rowNotes.slice(-2) : rowNotes;
                    const draftValue = noteDrafts[threat.id] || '';
                    const isSavingNote = Boolean(savingNoteIds[threat.id]);
                    return (
                      <React.Fragment key={threat.id}>
                        <tr
                          data-testid="siem-threat-row"
                          data-threat-id={threat.id}
                          data-acknowledged={isAck ? 'true' : 'false'}
                          className={`transition-colors ${
                            isChecked
                              ? 'bg-emerald-500/8 dark:bg-emerald-500/12'
                              : isExpanded
                              ? 'bg-zinc-50/90 dark:bg-zinc-800/50'
                              : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                          }`}
                        >
                          <td className="p-3 text-center">
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={() => handleToggleRowSelection(threat.id)}
                              data-testid={`siem-select-row-${threat.id}`}
                              aria-label={`Select threat ${threat.signature}`}
                              className="w-3.5 h-3.5 rounded border-zinc-300 dark:border-zinc-600 accent-emerald-600 cursor-pointer align-middle"
                            />
                          </td>
                          <td className="p-2 text-center">
                            <button
                              type="button"
                              data-testid={`siem-timeline-toggle-${threat.id}`}
                              aria-expanded={isExpanded}
                              aria-label={isExpanded ? `Collapse timeline for ${threat.signature}` : `Expand timeline for ${threat.signature}`}
                              onClick={() => handleToggleRowTimeline(threat.id)}
                              className={`p-1 rounded-md transition-colors ${
                                isExpanded
                                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                  : 'text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-700/60'
                              }`}
                            >
                              {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                            </button>
                          </td>
                          <td className="p-3">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-bold font-sans uppercase border ${getSeverityBadgeStyle(
                                threat.severity
                              )}`}
                            >
                              {threat.severity}
                            </span>
                          </td>
                          <td className="p-3 font-sans whitespace-nowrap">
                            {isAck ? (
                              <span
                                data-testid={`siem-row-status-${threat.id}`}
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400"
                              >
                                <CheckCircle2 size={12} className="shrink-0" />
                                Acknowledged
                              </span>
                            ) : (
                              <span
                                data-testid={`siem-row-status-${threat.id}`}
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-zinc-500 dark:text-zinc-400"
                              >
                                <Circle size={10} className="shrink-0 text-amber-500" />
                                Unacknowledged
                              </span>
                            )}
                          </td>
                          <td className="p-3 text-zinc-500 text-[11px] whitespace-nowrap tabular-nums">
                            {formatThreatTimestamp(threat)}
                          </td>
                          <td className="p-3 font-bold text-zinc-800 dark:text-zinc-200">
                            <button
                              type="button"
                              onClick={() => setSourceIpFilter(threat.sourceIp)}
                              title={`Filter history by ${threat.sourceIp}`}
                              className="hover:text-emerald-500 hover:underline transition-colors text-left"
                            >
                              {threat.sourceIp}
                            </button>
                          </td>
                          <td className="p-3">
                            <span className="px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-sans text-[11px] whitespace-nowrap">
                              Port {threat.port} ({threat.service})
                            </span>
                          </td>
                          <td className="p-3 font-sans font-semibold text-zinc-800 dark:text-zinc-200 truncate max-w-xs">
                            {threat.signature}
                          </td>
                          <td className="p-3 text-emerald-600 dark:text-emerald-400 font-sans text-[11px]">
                            {threat.actionTaken}
                          </td>
                          <td
                            data-testid={`siem-notes-cell-${threat.id}`}
                            className="p-2.5 font-sans align-top min-w-[240px] max-w-[300px]"
                          >
                            <div className="space-y-1.5">
                              {rowNotes.length > 0 && (
                                <div className="space-y-1">
                                  {rowNotes.length > 2 && (
                                    <button
                                      type="button"
                                      data-testid={`siem-notes-expand-${threat.id}`}
                                      onClick={() => handleToggleExpandedNotes(threat.id)}
                                      className="text-[10px] font-medium text-emerald-600 dark:text-emerald-400 hover:underline whitespace-nowrap"
                                    >
                                      {isNotesExpanded
                                        ? 'Show latest 2 notes'
                                        : `Show all ${rowNotes.length} notes`}
                                    </button>
                                  )}
                                  <ul
                                    data-testid={`siem-notes-list-${threat.id}`}
                                    className="space-y-1"
                                  >
                                    {visibleNotes.map((note) => (
                                      <li
                                        key={note.id}
                                        data-testid="siem-note-item"
                                        className="group flex items-start justify-between gap-1.5 px-2 py-1 rounded-lg bg-zinc-100/80 dark:bg-zinc-800/70 border border-zinc-200/80 dark:border-zinc-700/70 text-[11px]"
                                      >
                                        <div className="min-w-0 flex-1">
                                          <p className="text-zinc-800 dark:text-zinc-200 leading-snug break-words">
                                            {note.text}
                                          </p>
                                          <span className="block font-mono tabular-nums text-[9px] text-zinc-400 dark:text-zinc-500 mt-0.5">
                                            {formatNoteTimestamp(note.createdAt)}
                                          </span>
                                        </div>
                                        <button
                                          type="button"
                                          data-testid={`siem-note-delete-${note.id}`}
                                          aria-label="Delete investigation note"
                                          onClick={() => handleDeleteThreatNote(threat, note.id)}
                                          disabled={isSavingNote}
                                          className="p-0.5 text-zinc-400 hover:text-red-500 opacity-60 group-hover:opacity-100 focus:opacity-100 transition-opacity shrink-0"
                                        >
                                          <X size={11} />
                                        </button>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                              <form
                                onSubmit={(e) => {
                                  e.preventDefault();
                                  handleAppendThreatNote(threat);
                                }}
                                className="flex items-center gap-1"
                              >
                                <input
                                  type="text"
                                  data-testid={`siem-note-input-${threat.id}`}
                                  aria-label={`Add investigation note for ${threat.signature}`}
                                  placeholder={
                                    rowNotes.length > 0
                                      ? 'Append comment...'
                                      : 'Add investigation note...'
                                  }
                                  value={draftValue}
                                  onChange={(e) =>
                                    setNoteDrafts((prev) => ({
                                      ...prev,
                                      [threat.id]: e.target.value,
                                    }))
                                  }
                                  disabled={isSavingNote}
                                  className="w-full min-w-0 px-2 py-1 text-[11px] rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 placeholder:text-zinc-400 focus:outline-none focus:ring-1 focus:ring-emerald-500/70"
                                />
                                <button
                                  type="submit"
                                  data-testid={`siem-note-add-btn-${threat.id}`}
                                  disabled={isSavingNote || !draftValue.trim()}
                                  title="Append note"
                                  className="px-2 py-1 rounded-lg bg-zinc-900 dark:bg-zinc-100 hover:bg-emerald-600 dark:hover:bg-emerald-500 text-white dark:text-zinc-950 dark:hover:text-white disabled:opacity-35 disabled:pointer-events-none text-[11px] font-semibold inline-flex items-center gap-0.5 transition-colors shrink-0 whitespace-nowrap"
                                >
                                  <Plus size={11} />
                                  <span>Add</span>
                                </button>
                              </form>
                            </div>
                          </td>
                          <td className="p-3 text-right">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                data-testid={`siem-row-timeline-btn-${threat.id}`}
                                onClick={() => handleToggleRowTimeline(threat.id)}
                                className={`px-2 py-1.5 rounded-lg transition-colors inline-flex items-center gap-1 font-sans text-[11px] whitespace-nowrap border ${
                                  isExpanded
                                    ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-700 dark:text-emerald-300 font-semibold'
                                    : 'bg-zinc-100 dark:bg-zinc-800 border-transparent hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300'
                                }`}
                              >
                                <History size={12} /> Timeline
                              </button>
                              <button
                                type="button"
                                onClick={() => setSelectedThreat(threat)}
                                className="px-2 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg transition-colors inline-flex items-center gap-1 font-sans text-[11px] whitespace-nowrap"
                              >
                                <Eye size={12} /> Inspect
                              </button>
                            </div>
                          </td>
                        </tr>

                        {isExpanded && (
                          <tr
                            data-testid={`siem-timeline-row-${threat.id}`}
                            className="bg-zinc-50/70 dark:bg-zinc-950/60"
                          >
                            <td colSpan={11} className="px-6 py-5">
                              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-5">
                                <ThreatEventTimeline
                                  threat={threat}
                                  liveContext={getTimelineLiveContext(threat.id)}
                                  parsedTimeMs={parseThreatTimeMs(threat)}
                                  relatedSameIpCount={sourceIpCountMap.get(threat.sourceIp?.trim() || '') || 1}
                                  onAcknowledge={handleAcknowledgeSingleThreat}
                                />
                              </div>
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

          {/* Threat Detail Modal */}
          {selectedThreat && (
            <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 max-w-2xl w-full max-h-[85vh] overflow-y-auto shadow-2xl space-y-5">
                <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-3">
                  <h3 className="font-bold text-zinc-900 dark:text-zinc-100 text-sm flex items-center gap-2">
                    <ShieldAlert size={16} className="text-red-500" />
                    Threat Event Inspection &amp; Remediation Timeline
                  </h3>
                  <button
                    type="button"
                    onClick={() => setSelectedThreat(null)}
                    aria-label="Close threat inspection modal"
                    className="p-1 text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors"
                  >
                    <X size={16} />
                  </button>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-3.5">
                  <div>
                    <div className="text-[11px] text-zinc-500">Severity</div>
                    <div className="font-semibold text-red-500 mt-0.5">{selectedThreat.severity}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-zinc-500">Status</div>
                    <div
                      className={`font-semibold mt-0.5 ${
                        selectedThreat.acknowledged
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {selectedThreat.acknowledged ? 'Acknowledged' : 'Unacknowledged'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-zinc-500">Source IP</div>
                    <div className="font-mono font-semibold text-zinc-800 dark:text-zinc-200 mt-0.5">
                      {selectedThreat.sourceIp}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-zinc-500">Target Port</div>
                    <div className="font-mono text-zinc-800 dark:text-zinc-200 mt-0.5">
                      {selectedThreat.port} ({selectedThreat.service})
                    </div>
                  </div>
                </div>

                <ThreatEventTimeline
                  threat={selectedThreat}
                  liveContext={getTimelineLiveContext(selectedThreat.id)}
                  parsedTimeMs={parseThreatTimeMs(selectedThreat)}
                  relatedSameIpCount={sourceIpCountMap.get(selectedThreat.sourceIp?.trim() || '') || 1}
                  onAcknowledge={handleAcknowledgeSingleThreat}
                  compact
                />

                {/* Investigation Notes Log inside Inspection Modal */}
                <div className="border-t border-zinc-200 dark:border-zinc-800 pt-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <h4 className="font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                      <StickyNote size={14} className="text-emerald-500" />
                      Investigation Notes
                      <span className="font-mono tabular-nums text-[11px] text-zinc-500">
                        ({(selectedThreat.notes || []).length})
                      </span>
                    </h4>
                  </div>

                  {(selectedThreat.notes || []).length === 0 ? (
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      No investigation comments recorded for this incident yet.
                    </p>
                  ) : (
                    <ul className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                      {(selectedThreat.notes || []).map((note) => (
                        <li
                          key={note.id}
                          className="flex items-start justify-between gap-2 px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800"
                        >
                          <div className="min-w-0 flex-1">
                            <p className="text-zinc-800 dark:text-zinc-200 leading-relaxed break-words">
                              {note.text}
                            </p>
                            <span className="block font-mono tabular-nums text-[10px] text-zinc-400 mt-0.5">
                              {formatNoteTimestamp(note.createdAt)}
                            </span>
                          </div>
                          <button
                            type="button"
                            aria-label="Delete investigation note"
                            onClick={() => handleDeleteThreatNote(selectedThreat, note.id)}
                            disabled={Boolean(savingNoteIds[selectedThreat.id])}
                            className="p-1 text-zinc-400 hover:text-red-500 transition-colors shrink-0"
                          >
                            <X size={13} />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}

                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      handleAppendThreatNote(selectedThreat);
                    }}
                    className="flex items-center gap-2"
                  >
                    <input
                      type="text"
                      data-testid="siem-modal-note-input"
                      placeholder="Append investigation comment or incident detail..."
                      value={noteDrafts[selectedThreat.id] || ''}
                      onChange={(e) =>
                        setNoteDrafts((prev) => ({
                          ...prev,
                          [selectedThreat.id]: e.target.value,
                        }))
                      }
                      disabled={Boolean(savingNoteIds[selectedThreat.id])}
                      className="flex-1 px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                    />
                    <button
                      type="submit"
                      data-testid="siem-modal-note-add-btn"
                      disabled={
                        Boolean(savingNoteIds[selectedThreat.id]) ||
                        !(noteDrafts[selectedThreat.id] || '').trim()
                      }
                      className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 disabled:pointer-events-none text-white font-semibold inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                    >
                      <Plus size={13} /> Append Note
                    </button>
                  </form>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}


