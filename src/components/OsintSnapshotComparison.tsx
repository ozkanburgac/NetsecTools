import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Camera,
  Clock,
  Download,
  GitCompareArrows,
  History,
  MinusCircle,
  PlusCircle,
  RefreshCw,
  Trash2,
  TrendingUp,
} from 'lucide-react';
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { clsx } from 'clsx';
import type { OsintSnapshot, OsintType } from '../types/osint';
import { compareOsintSnapshots, formatTimeSpan } from '../utils/osintSnapshotDiff';
import { ENTITY_TYPE_META } from './OsintEntityGraph';

interface OsintSnapshotComparisonProps {
  snapshots: OsintSnapshot[];
  currentLiveSnapshot: OsintSnapshot | null;
  scopedEntityKey?: string | null;
  onSaveSnapshot?: (label?: string) => void;
  onDeleteSnapshot: (snapshotId: string) => void;
  onRerunEntity?: (query: string, type: OsintType) => void;
}

const LIVE_SENTINEL_ID = '__CURRENT_LIVE__';

function formatShortTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatSignedDelta(value: number): string {
  if (value > 0) return `+${value}`;
  if (value < 0) return `${value}`;
  return '0';
}

export default function OsintSnapshotComparison({
  snapshots,
  currentLiveSnapshot,
  scopedEntityKey,
  onSaveSnapshot,
  onDeleteSnapshot,
  onRerunEntity,
}: OsintSnapshotComparisonProps) {
  const [snapshotLabel, setSnapshotLabel] = useState('');
  const [selectedEntityKey, setSelectedEntityKey] = useState<string>(
    scopedEntityKey || currentLiveSnapshot?.entityKey || snapshots[0]?.entityKey || ''
  );
  const [baselineId, setBaselineId] = useState<string>('');
  const [comparisonId, setComparisonId] = useState<string>(LIVE_SENTINEL_ID);
  const [entityDiffFilter, setEntityDiffFilter] = useState<'all' | 'added' | 'removed' | 'risk'>('all');

  // Group saved entities so full workspace mode can switch between tracked entities
  const entityGroups = useMemo(() => {
    const map = new Map<
      string,
      { entityKey: string; query: string; detectedType: OsintType; count: number; latestAt: string }
    >();

    snapshots.forEach((snap) => {
      const existing = map.get(snap.entityKey);
      if (!existing) {
        map.set(snap.entityKey, {
          entityKey: snap.entityKey,
          query: snap.query,
          detectedType: snap.detectedType,
          count: 1,
          latestAt: snap.savedAt,
        });
      } else {
        existing.count += 1;
        if (snap.savedAt > existing.latestAt) existing.latestAt = snap.savedAt;
      }
    });

    if (currentLiveSnapshot && !map.has(currentLiveSnapshot.entityKey)) {
      map.set(currentLiveSnapshot.entityKey, {
        entityKey: currentLiveSnapshot.entityKey,
        query: currentLiveSnapshot.query,
        detectedType: currentLiveSnapshot.detectedType,
        count: 0,
        latestAt: currentLiveSnapshot.queriedAt,
      });
    }

    return Array.from(map.values()).sort((a, b) => b.latestAt.localeCompare(a.latestAt));
  }, [snapshots, currentLiveSnapshot]);

  // Keep selectedEntityKey synced with scopedEntityKey or available entities
  useEffect(() => {
    if (scopedEntityKey) {
      setSelectedEntityKey(scopedEntityKey);
      return;
    }
    if (!selectedEntityKey || !entityGroups.some((g) => g.entityKey === selectedEntityKey)) {
      const fallback = currentLiveSnapshot?.entityKey || entityGroups[0]?.entityKey || '';
      setSelectedEntityKey(fallback);
    }
  }, [scopedEntityKey, selectedEntityKey, entityGroups, currentLiveSnapshot]);

  const activeEntityKey = scopedEntityKey || selectedEntityKey;

  // All saved snapshots for the active entity (newest first)
  const entitySnapshots = useMemo(() => {
    return snapshots
      .filter((s) => s.entityKey === activeEntityKey)
      .sort((a, b) => b.savedAt.localeCompare(a.savedAt));
  }, [snapshots, activeEntityKey]);

  const liveMatchesActive = Boolean(
    currentLiveSnapshot && currentLiveSnapshot.entityKey === activeEntityKey
  );

  // Build ordered candidates list (newest first)
  const comparisonCandidates = useMemo(() => {
    const list: Array<{ id: string; label: string; snapshot: OsintSnapshot; isLive: boolean }> = [];
    if (liveMatchesActive && currentLiveSnapshot) {
      list.push({
        id: LIVE_SENTINEL_ID,
        label: `Current Live Query (${formatShortTimestamp(currentLiveSnapshot.queriedAt)})`,
        snapshot: currentLiveSnapshot,
        isLive: true,
      });
    }
    entitySnapshots.forEach((snap, idx) => {
      const tag = snap.label ? ` · ${snap.label}` : '';
      list.push({
        id: snap.id,
        label: `Snapshot #${entitySnapshots.length - idx} (${formatShortTimestamp(snap.savedAt)})${tag}`,
        snapshot: snap,
        isLive: false,
      });
    });
    return list;
  }, [entitySnapshots, liveMatchesActive, currentLiveSnapshot]);

  // Auto-select sensible default baseline (past snapshot) and comparison (live or newest snapshot)
  useEffect(() => {
    if (comparisonCandidates.length === 0) {
      setBaselineId('');
      setComparisonId('');
      return;
    }

    const validIds = new Set(comparisonCandidates.map((c) => c.id));
    let nextComp = validIds.has(comparisonId) ? comparisonId : comparisonCandidates[0].id;
    let nextBase = validIds.has(baselineId) ? baselineId : '';

    if (!nextBase || nextBase === nextComp) {
      const olderCandidate = comparisonCandidates.find((c) => c.id !== nextComp);
      nextBase = olderCandidate ? olderCandidate.id : comparisonCandidates[0].id;
    }

    setComparisonId(nextComp);
    setBaselineId(nextBase);
  }, [comparisonCandidates, baselineId, comparisonId]);

  const baselineSnapshot = useMemo(
    () => comparisonCandidates.find((c) => c.id === baselineId)?.snapshot || null,
    [comparisonCandidates, baselineId]
  );

  const comparisonSnapshot = useMemo(
    () => comparisonCandidates.find((c) => c.id === comparisonId)?.snapshot || null,
    [comparisonCandidates, comparisonId]
  );

  const diff = useMemo(() => {
    if (!baselineSnapshot || !comparisonSnapshot) return null;
    return compareOsintSnapshots(baselineSnapshot, comparisonSnapshot);
  }, [baselineSnapshot, comparisonSnapshot]);

  // Chronological time-series points for Recharts
  const chartData = useMemo(() => {
    const chronological = [...entitySnapshots].reverse();
    const points = chronological.map((snap, idx) => ({
      pointLabel: snap.label ? `${snap.label.slice(0, 14)}` : `Snap ${idx + 1}`,
      fullTimestamp: formatShortTimestamp(snap.savedAt),
      riskScore: snap.riskScore,
      entities: snap.entities.length,
      findings: snap.totalMatches,
      threatLevel: snap.threatLevel,
    }));

    if (liveMatchesActive && currentLiveSnapshot) {
      points.push({
        pointLabel: 'Current Live',
        fullTimestamp: formatShortTimestamp(currentLiveSnapshot.queriedAt),
        riskScore: currentLiveSnapshot.riskScore,
        entities: currentLiveSnapshot.entities.length,
        findings: currentLiveSnapshot.totalMatches,
        threatLevel: currentLiveSnapshot.threatLevel,
      });
    }
    return points;
  }, [entitySnapshots, liveMatchesActive, currentLiveSnapshot]);

  const handleSaveWithLabel = (e: React.FormEvent) => {
    e.preventDefault();
    if (!onSaveSnapshot) return;
    onSaveSnapshot(snapshotLabel.trim() || undefined);
    setSnapshotLabel('');
  };

  const handleExportDiff = () => {
    if (!diff) return;
    const blob = new Blob([JSON.stringify(diff, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const safeName = diff.comparison.query.replace(/[^a-zA-Z0-9]/g, '_');
    a.download = `OSINT_TimeSeries_Diff_${safeName}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getRiskTextClass = (level: string) => {
    switch (level) {
      case 'Critical':
        return 'text-red-600 dark:text-red-400 font-semibold';
      case 'High':
        return 'text-orange-600 dark:text-orange-400 font-semibold';
      case 'Medium':
        return 'text-amber-600 dark:text-amber-400 font-semibold';
      case 'Low':
        return 'text-sky-600 dark:text-sky-400 font-medium';
      default:
        return 'text-emerald-600 dark:text-emerald-400 font-medium';
    }
  };

  const hasComparisonPair = Boolean(
    diff && baselineId && comparisonId && baselineId !== comparisonId
  );

  return (
    <div data-testid="osint-snapshots-view" className="space-y-5">
      {/* Top Control Bar: Entity Switcher + Save Snapshot Form */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <History size={16} className="text-cyan-500" />
              Intelligence Snapshots &amp; Time-Series Comparison
            </h3>
            <p className="text-xs text-zinc-500">
              Capture point-in-time query snapshots and track risk shifts, new linked domains/IPs, and infrastructure changes over time.
            </p>
          </div>

          {/* Save Current Query Snapshot Form */}
          {onSaveSnapshot && currentLiveSnapshot && (
            <form onSubmit={handleSaveWithLabel} className="flex flex-wrap items-center gap-2 shrink-0">
              <input
                type="text"
                data-testid="osint-snapshot-label-input"
                value={snapshotLabel}
                onChange={(e) => setSnapshotLabel(e.target.value)}
                placeholder="Optional label (e.g. Baseline)..."
                className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:border-cyan-500 w-52"
              />
              <button
                type="submit"
                data-testid="osint-capture-snapshot-btn"
                className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
              >
                <Camera size={13} />
                Save Snapshot ({currentLiveSnapshot.query})
              </button>
            </form>
          )}
        </div>

        {/* Tracked Entity Selector (shown when not scoped to a single research dossier) */}
        {!scopedEntityKey && entityGroups.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800 text-xs">
            <span className="text-zinc-500 font-medium">Tracked Entities:</span>
            {entityGroups.map((grp) => {
              const active = grp.entityKey === activeEntityKey;
              return (
                <button
                  key={grp.entityKey}
                  type="button"
                  onClick={() => setSelectedEntityKey(grp.entityKey)}
                  className={clsx(
                    'px-2.5 py-1 rounded-lg font-mono text-xs transition-colors whitespace-nowrap',
                    active
                      ? 'bg-cyan-600 text-white font-medium'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
                  )}
                >
                  {grp.query} ({grp.count})
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Empty State when no snapshots exist yet for this entity */}
      {entitySnapshots.length === 0 ? (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-10 text-center space-y-3">
          <Camera size={28} className="mx-auto text-zinc-400" />
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              No Saved Snapshots Yet{activeEntityKey ? ` for "${activeEntityKey}"` : ''}
            </h4>
            <p className="text-xs text-zinc-500 max-w-md mx-auto">
              Save the current investigation as a baseline snapshot. Subsequent searches or snapshots for the same entity will unlock time-series trend charts and entity-level diff comparisons.
            </p>
          </div>
          {onSaveSnapshot && currentLiveSnapshot && (
            <button
              type="button"
              onClick={() => onSaveSnapshot('Initial Baseline')}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-xl text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
            >
              <Camera size={14} /> Capture Initial Baseline Snapshot
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Time-Series Trend Chart */}
          <div
            data-testid="osint-timeseries-chart-card"
            className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                  <TrendingUp size={14} className="text-cyan-500" />
                  Entity Intelligence Timeline · <span className="font-mono">{entitySnapshots[0]?.query}</span>
                </h4>
                <div className="text-[11px] text-zinc-500 font-mono tabular-nums">
                  {chartData.length} time point{chartData.length === 1 ? '' : 's'} tracked · Risk Score, Discovered Entities &amp; Findings
                </div>
              </div>
              {onRerunEntity && entitySnapshots[0] && (
                <button
                  type="button"
                  onClick={() => onRerunEntity(entitySnapshots[0].query, entitySnapshots[0].detectedType)}
                  className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                >
                  <RefreshCw size={12} /> Run Fresh Query
                </button>
              )}
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chartData} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#52525b" opacity={0.22} />
                  <XAxis
                    dataKey="pointLabel"
                    tick={{ fontSize: 11, fill: '#71717a' }}
                    axisLine={{ stroke: '#52525b', opacity: 0.3 }}
                  />
                  <YAxis
                    tick={{ fontSize: 11, fill: '#71717a' }}
                    axisLine={{ stroke: '#52525b', opacity: 0.3 }}
                    allowDecimals={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#18181b',
                      border: '1px solid #3f3f46',
                      borderRadius: '10px',
                      fontSize: '11px',
                      color: '#f4f4f5',
                    }}
                    labelFormatter={(_label, payload) => {
                      const item = payload?.[0]?.payload;
                      return item ? `${item.pointLabel} (${item.fullTimestamp})` : '';
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Line
                    type="monotone"
                    dataKey="riskScore"
                    name="Risk Score"
                    stroke="#ef4444"
                    strokeWidth={2.2}
                    dot={{ r: 4 }}
                    activeDot={{ r: 6 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="entities"
                    name="Linked Entities"
                    stroke="#06b6d4"
                    strokeWidth={2}
                    dot={{ r: 3.5 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="findings"
                    name="Total Findings"
                    stroke="#8b5cf6"
                    strokeWidth={2}
                    dot={{ r: 3.5 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Comparison Selector & Diff Panel */}
          <div
            data-testid="osint-snapshot-diff-panel"
            className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-5"
          >
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-zinc-200 dark:border-zinc-800">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                <GitCompareArrows size={15} className="text-cyan-500" />
                <span>Point-in-Time Snapshot Comparison</span>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <select
                  aria-label="Baseline past snapshot"
                  data-testid="snapshot-baseline-select"
                  value={baselineId}
                  onChange={(e) => setBaselineId(e.target.value)}
                  className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:border-cyan-500 max-w-xs"
                >
                  {comparisonCandidates.map((c) => (
                    <option key={c.id} value={c.id}>
                      Baseline: {c.label}
                    </option>
                  ))}
                </select>

                <ArrowRight size={14} className="text-zinc-400 shrink-0" />

                <select
                  aria-label="Comparison target snapshot"
                  data-testid="snapshot-comparison-select"
                  value={comparisonId}
                  onChange={(e) => setComparisonId(e.target.value)}
                  className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:border-cyan-500 max-w-xs"
                >
                  {comparisonCandidates.map((c) => (
                    <option key={c.id} value={c.id}>
                      Compare: {c.label}
                    </option>
                  ))}
                </select>

                <button
                  type="button"
                  onClick={handleExportDiff}
                  disabled={!hasComparisonPair}
                  className="px-2.5 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 disabled:opacity-40 text-zinc-700 dark:text-zinc-200 rounded-lg text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap"
                >
                  <Download size={12} /> Export Diff
                </button>
              </div>
            </div>

            {!hasComparisonPair ? (
              <div className="py-6 text-center text-xs text-zinc-500 space-y-1">
                <div className="font-medium text-zinc-700 dark:text-zinc-300">
                  Select two distinct snapshots (or a past snapshot and current live results) to inspect changes.
                </div>
                <p>
                  Run another search on this target or save a second snapshot later to compute time-series deltas.
                </p>
              </div>
            ) : (
              diff && (
                <div className="space-y-5">
                  {/* 4-Column Metric Delta Strip */}
                  <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-zinc-200 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden bg-zinc-50/50 dark:bg-zinc-950/60">
                    <div className="p-3.5 space-y-1">
                      <div className="text-[11px] text-zinc-500">Risk Score Change</div>
                      <div
                        data-testid="diff-risk-delta"
                        className="text-sm font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5"
                      >
                        <span>
                          {diff.baseline.riskScore} → {diff.comparison.riskScore}
                        </span>
                        <span
                          className={clsx(
                            'text-xs',
                            diff.riskScoreDelta > 0
                              ? 'text-red-600 dark:text-red-400'
                              : diff.riskScoreDelta < 0
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-zinc-500'
                          )}
                        >
                          ({formatSignedDelta(diff.riskScoreDelta)})
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        <span className={getRiskTextClass(diff.baseline.threatLevel)}>
                          {diff.baseline.threatLevel}
                        </span>{' '}
                        →{' '}
                        <span className={getRiskTextClass(diff.comparison.threatLevel)}>
                          {diff.comparison.threatLevel}
                        </span>
                      </div>
                    </div>

                    <div className="p-3.5 space-y-1">
                      <div className="text-[11px] text-zinc-500">Linked Entity Changes</div>
                      <div
                        data-testid="diff-entities-delta"
                        className="text-sm font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100"
                      >
                        <span className="text-emerald-600 dark:text-emerald-400">
                          +{diff.addedEntities.length} added
                        </span>{' '}
                        ·{' '}
                        <span className="text-red-600 dark:text-red-400">
                          -{diff.removedEntities.length} removed
                        </span>
                      </div>
                      <div className="text-[11px] font-mono tabular-nums text-zinc-500">
                        {diff.unchangedEntitiesCount} persistent · {diff.riskChangedEntities.length} risk shifts
                      </div>
                    </div>

                    <div className="p-3.5 space-y-1">
                      <div className="text-[11px] text-zinc-500">Total Source Findings</div>
                      <div className="text-sm font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                        {diff.baseline.totalMatches} → {diff.comparison.totalMatches}{' '}
                        <span className="text-xs text-zinc-500">
                          ({formatSignedDelta(diff.totalMatchesDelta)})
                        </span>
                      </div>
                      <div className="text-[11px] font-mono tabular-nums text-zinc-500">
                        Edges: {diff.baseline.edgesCount} → {diff.comparison.edgesCount}
                      </div>
                    </div>

                    <div className="p-3.5 space-y-1">
                      <div className="text-[11px] text-zinc-500">Elapsed Window</div>
                      <div className="text-sm font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                        {formatTimeSpan(diff.baseline.savedAt, diff.comparison.savedAt)}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 truncate">
                        {diff.attributeChanges.length} infrastructure change
                        {diff.attributeChanges.length === 1 ? '' : 's'}
                      </div>
                    </div>
                  </div>

                  {/* Entity & Indicator Diff Breakdown */}
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h5 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                        Discovered Entity &amp; Indicator Changes
                      </h5>
                      <div className="flex items-center gap-1 p-0.5 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg text-[11px]">
                        {(
                          [
                            { id: 'all', label: `All (${diff.addedEntities.length + diff.removedEntities.length + diff.riskChangedEntities.length})` },
                            { id: 'added', label: `Added (${diff.addedEntities.length})` },
                            { id: 'removed', label: `Removed (${diff.removedEntities.length})` },
                            { id: 'risk', label: `Risk Shifts (${diff.riskChangedEntities.length})` },
                          ] as const
                        ).map((tab) => (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setEntityDiffFilter(tab.id)}
                            className={clsx(
                              'px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap',
                              entityDiffFilter === tab.id
                                ? 'bg-white dark:bg-zinc-800 text-cyan-600 dark:text-cyan-400 shadow-xs'
                                : 'text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100'
                            )}
                          >
                            {tab.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    {diff.addedEntities.length === 0 &&
                    diff.removedEntities.length === 0 &&
                    diff.riskChangedEntities.length === 0 ? (
                      <div className="p-4 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs text-zinc-500">
                        No entity additions, removals, or risk changes detected between these two snapshots ({diff.unchangedEntitiesCount} entities identical).
                      </div>
                    ) : (
                      <div className="divide-y divide-zinc-100 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden max-h-64 overflow-y-auto">
                        {(entityDiffFilter === 'all' || entityDiffFilter === 'added') &&
                          diff.addedEntities.map((ent) => (
                            <div
                              key={`add-${ent.type}-${ent.value}`}
                              data-testid="diff-entity-added"
                              className="px-3.5 py-2.5 bg-emerald-500/5 flex items-center justify-between gap-3 text-xs"
                            >
                              <div className="flex items-center gap-2 min-w-0">
                                <PlusCircle size={14} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
                                <div className="min-w-0">
                                  <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                                    {ent.value}
                                  </div>
                                  <div className="text-[11px] text-zinc-500">
                                    {ENTITY_TYPE_META[ent.type]?.label || ent.type} · {ent.source}
                                  </div>
                                </div>
                              </div>
                              <span className="text-[11px] font-mono font-semibold text-emerald-600 dark:text-emerald-400 shrink-0">
                                + Added
                              </span>
                            </div>
                          ))}

                        {(entityDiffFilter === 'all' || entityDiffFilter === 'removed') &&
                          diff.removedEntities.map((ent) => (
                            <div
                              key={`rem-${ent.type}-${ent.value}`}
                              data-testid="diff-entity-removed"
                              className="px-3.5 py-2.5 bg-red-500/5 flex items-center justify-between gap-3 text-xs"
                            >
                              <div className="flex items-center gap-2 min-w-0">
                                <MinusCircle size={14} className="text-red-600 dark:text-red-400 shrink-0" />
                                <div className="min-w-0">
                                  <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate line-through opacity-80">
                                    {ent.value}
                                  </div>
                                  <div className="text-[11px] text-zinc-500">
                                    {ENTITY_TYPE_META[ent.type]?.label || ent.type} · {ent.source}
                                  </div>
                                </div>
                              </div>
                              <span className="text-[11px] font-mono font-semibold text-red-600 dark:text-red-400 shrink-0">
                                - Removed
                              </span>
                            </div>
                          ))}

                        {(entityDiffFilter === 'all' || entityDiffFilter === 'risk') &&
                          diff.riskChangedEntities.map((rc) => (
                            <div
                              key={`risk-${rc.entity.type}-${rc.entity.value}`}
                              className="px-3.5 py-2.5 bg-amber-500/5 flex items-center justify-between gap-3 text-xs"
                            >
                              <div className="min-w-0">
                                <div className="font-mono font-medium text-zinc-900 dark:text-zinc-100 truncate">
                                  {rc.entity.value}
                                </div>
                                <div className="text-[11px] text-zinc-500">
                                  {ENTITY_TYPE_META[rc.entity.type]?.label || rc.entity.type} · Risk level changed
                                </div>
                              </div>
                              <span className="text-[11px] font-mono shrink-0">
                                {rc.previousRisk} → <strong className={getRiskTextClass(rc.currentRisk)}>{rc.currentRisk}</strong>
                              </span>
                            </div>
                          ))}
                      </div>
                    )}
                  </div>

                  {/* Infrastructure & Attribute Changes */}
                  {diff.attributeChanges.length > 0 && (
                    <div className="space-y-2">
                      <h5 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                        Infrastructure Attribute Changes ({diff.attributeChanges.length})
                      </h5>
                      <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
                        <table className="w-full text-xs text-left">
                          <thead className="bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500">
                            <tr>
                              <th className="px-3.5 py-2 font-medium">Attribute</th>
                              <th className="px-3.5 py-2 font-medium">Baseline</th>
                              <th className="px-3.5 py-2 font-medium">Comparison</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800 font-mono">
                            {diff.attributeChanges.map((chg) => (
                              <tr key={chg.field}>
                                <td className="px-3.5 py-2 font-sans font-medium text-zinc-700 dark:text-zinc-300">
                                  {chg.field}
                                </td>
                                <td className="px-3.5 py-2 text-zinc-500 break-all">{chg.previousValue}</td>
                                <td className="px-3.5 py-2 text-cyan-600 dark:text-cyan-400 break-all">
                                  {chg.currentValue}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* Source-by-Source Delta Table */}
                  {diff.sourceDeltas.length > 0 && (
                    <div className="space-y-2">
                      <h5 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                        Source-by-Source Record Delta
                      </h5>
                      <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-x-auto">
                        <table className="w-full text-xs text-left">
                          <thead className="bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500">
                            <tr>
                              <th className="px-3.5 py-2 font-medium">Intelligence Source</th>
                              <th className="px-3.5 py-2 font-medium">Status</th>
                              <th className="px-3.5 py-2 font-medium text-right">Baseline</th>
                              <th className="px-3.5 py-2 font-medium text-right">Comparison</th>
                              <th className="px-3.5 py-2 font-medium text-right">Delta</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                            {diff.sourceDeltas.map((sd) => (
                              <tr key={sd.sourceId} className="hover:bg-zinc-50/70 dark:hover:bg-zinc-950/60">
                                <td className="px-3.5 py-2 font-medium text-zinc-800 dark:text-zinc-200">
                                  {sd.sourceName}
                                </td>
                                <td className="px-3.5 py-2 font-mono text-[11px] text-zinc-500">
                                  {sd.previousStatus === sd.currentStatus
                                    ? sd.currentStatus
                                    : `${sd.previousStatus} → ${sd.currentStatus}`}
                                </td>
                                <td className="px-3.5 py-2 font-mono tabular-nums text-right text-zinc-500">
                                  {sd.previousCount}
                                </td>
                                <td className="px-3.5 py-2 font-mono tabular-nums text-right text-zinc-900 dark:text-zinc-100">
                                  {sd.currentCount}
                                </td>
                                <td
                                  className={clsx(
                                    'px-3.5 py-2 font-mono tabular-nums text-right font-semibold',
                                    sd.countDelta > 0
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : sd.countDelta < 0
                                      ? 'text-red-600 dark:text-red-400'
                                      : 'text-zinc-400'
                                  )}
                                >
                                  {formatSignedDelta(sd.countDelta)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              )
            )}
          </div>

          {/* Saved Snapshots Archive List for Active Entity */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-3">
            <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
              <Clock size={14} className="text-cyan-500" />
              Saved Snapshots for <span className="font-mono">{entitySnapshots[0]?.query}</span> ({entitySnapshots.length})
            </h4>

            <div className="divide-y divide-zinc-100 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
              {entitySnapshots.map((snap, idx) => (
                <div
                  key={snap.id}
                  data-testid="osint-saved-snapshot-row"
                  className="px-4 py-3 bg-zinc-50/40 dark:bg-zinc-950/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
                >
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                        {snap.label || `Snapshot #${entitySnapshots.length - idx}`}
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-zinc-500">
                        · {formatShortTimestamp(snap.savedAt)} ·{' '}
                        <span className={getRiskTextClass(snap.threatLevel)}>
                          {snap.threatLevel} ({snap.riskScore}/100)
                        </span>
                      </span>
                    </div>
                    <div className="text-[11px] font-mono tabular-nums text-zinc-500">
                      {snap.entities.length} entities · {snap.edgesCount} relationships · {snap.totalMatches} findings across {snap.totalSourcesQueried} sources
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setBaselineId(snap.id)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-[11px] font-medium border transition-colors whitespace-nowrap',
                        baselineId === snap.id
                          ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-600 dark:text-cyan-400'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-cyan-500/40'
                      )}
                    >
                      Baseline
                    </button>
                    <button
                      type="button"
                      onClick={() => setComparisonId(snap.id)}
                      className={clsx(
                        'px-2.5 py-1 rounded-lg text-[11px] font-medium border transition-colors whitespace-nowrap',
                        comparisonId === snap.id
                          ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-600 dark:text-cyan-400'
                          : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-400 hover:border-cyan-500/40'
                      )}
                    >
                      Compare
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteSnapshot(snap.id)}
                      className="p-1.5 text-zinc-400 hover:text-red-500 rounded-lg"
                      title="Delete snapshot"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
