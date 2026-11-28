import React, { useMemo, useState } from 'react';
import {
  GitCompare,
  Plus,
  Minus,
  RefreshCw,
  Equal,
  Trash2,
  Download,
  Search,
  BookmarkPlus,
  CheckCircle2,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';
import { NmapDiffReport, PortDiffChange, SavedNmapSnapshot } from '../utils/nmapDiff';
import { downloadCsv, downloadJson } from '../utils/export';

type DiffFilter = 'changes' | 'added' | 'removed' | 'changed' | 'all';

interface NmapScanComparePanelProps {
  currentResult: {
    target: string;
    date: string;
    output: string;
  };
  savedSnapshots: SavedNmapSnapshot[];
  historySnapshots: SavedNmapSnapshot[];
  selectedBaselineId: string | null;
  onSelectBaseline: (id: string | null) => void;
  onDeleteSnapshot: (id: string) => void;
  onOpenSaveBaseline: () => void;
  diffReport: NmapDiffReport | null;
}

function formatShortDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

function formatServiceVersion(service?: string, version?: string): string {
  const svc = (service || '').trim();
  const ver = (version || '').trim();
  if (svc && ver) return `${svc} — ${ver}`;
  if (svc) return svc;
  if (ver) return ver;
  return 'unknown';
}

export default function NmapScanComparePanel({
  currentResult,
  savedSnapshots,
  historySnapshots,
  selectedBaselineId,
  onSelectBaseline,
  onDeleteSnapshot,
  onOpenSaveBaseline,
  diffReport,
}: NmapScanComparePanelProps) {
  const [filterMode, setFilterMode] = useState<DiffFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');

  const isSelectedSavedSnapshot = useMemo(
    () => Boolean(selectedBaselineId && savedSnapshots.some((s) => s.id === selectedBaselineId)),
    [selectedBaselineId, savedSnapshots]
  );

  const filteredEntries = useMemo(() => {
    if (!diffReport) return [];
    const q = searchTerm.trim().toLowerCase();

    return diffReport.allEntries.filter((entry) => {
      if (filterMode === 'changes' && entry.change === 'unchanged') return false;
      if (filterMode === 'added' && entry.change !== 'added') return false;
      if (filterMode === 'removed' && entry.change !== 'removed') return false;
      if (filterMode === 'changed' && entry.change !== 'changed') return false;

      if (!q) return true;
      return (
        entry.hostLabel.toLowerCase().includes(q) ||
        String(entry.port).includes(q) ||
        `${entry.port}/${entry.protocol}`.toLowerCase().includes(q) ||
        (entry.baselineService || '').toLowerCase().includes(q) ||
        (entry.baselineVersion || '').toLowerCase().includes(q) ||
        (entry.currentService || '').toLowerCase().includes(q) ||
        (entry.currentVersion || '').toLowerCase().includes(q)
      );
    });
  }, [diffReport, filterMode, searchTerm]);

  const totalDriftCount = diffReport
    ? diffReport.totalAdded + diffReport.totalRemoved + diffReport.totalChanged
    : 0;

  const handleExportDiffCsv = () => {
    if (!diffReport) return;
    const rows = diffReport.allEntries.map((entry) => ({
      Change: entry.change.toUpperCase(),
      Host: entry.hostLabel,
      Port: entry.port,
      Protocol: entry.protocol,
      BaselineService: entry.baselineService || (entry.change === 'added' ? 'Not open' : '-'),
      BaselineVersion: entry.baselineVersion || '-',
      CurrentService: entry.currentService || (entry.change === 'removed' ? 'Not open' : '-'),
      CurrentVersion: entry.currentVersion || '-',
    }));
    const safeTarget = currentResult.target.replace(/[^a-zA-Z0-9]/g, '_');
    downloadCsv(rows, `nmap-diff-${safeTarget}`);
  };

  const handleExportDiffJson = () => {
    if (!diffReport) return;
    const safeTarget = currentResult.target.replace(/[^a-zA-Z0-9]/g, '_');
    downloadJson(diffReport, `nmap-diff-${safeTarget}`);
  };

  const renderChangeBadge = (change: PortDiffChange) => {
    switch (change) {
      case 'added':
        return (
          <span
            data-testid="nmap-diff-badge-added"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-mono font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 whitespace-nowrap"
          >
            <Plus size={12} /> Added
          </span>
        );
      case 'removed':
        return (
          <span
            data-testid="nmap-diff-badge-removed"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-mono font-semibold bg-red-500/15 text-red-700 dark:text-red-300 border border-red-500/30 whitespace-nowrap"
          >
            <Minus size={12} /> Removed
          </span>
        );
      case 'changed':
        return (
          <span
            data-testid="nmap-diff-badge-changed"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-mono font-semibold bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30 whitespace-nowrap"
          >
            <RefreshCw size={11} /> Changed
          </span>
        );
      default:
        return (
          <span
            data-testid="nmap-diff-badge-unchanged"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-mono font-medium bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 border border-zinc-200 dark:border-zinc-700 whitespace-nowrap"
          >
            <Equal size={11} /> Unchanged
          </span>
        );
    }
  };

  const hasAnyBaselineOptions = savedSnapshots.length > 0 || historySnapshots.length > 0;

  return (
    <div data-testid="nmap-compare-panel" className="space-y-5">
      {/* Baseline Selector & Actions Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-zinc-200 dark:border-zinc-800">
        <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 flex-1 min-w-0">
          <label
            htmlFor="nmap-baseline-select"
            className="text-xs font-medium text-zinc-600 dark:text-zinc-400 whitespace-nowrap flex items-center gap-1.5"
          >
            <GitCompare size={14} className="text-emerald-500 shrink-0" />
            Compare against:
          </label>
          <select
            id="nmap-baseline-select"
            data-testid="nmap-baseline-select"
            value={selectedBaselineId || ''}
            onChange={(e) => onSelectBaseline(e.target.value || null)}
            className="flex-1 max-w-md bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-emerald-500"
          >
            <option value="">
              {hasAnyBaselineOptions ? 'Select a saved baseline or previous scan...' : 'No saved baselines available yet'}
            </option>
            {savedSnapshots.length > 0 && (
              <optgroup label="Saved Baselines">
                {savedSnapshots.map((snap) => (
                  <option key={snap.id} value={snap.id}>
                    {snap.label} — {snap.target} ({formatShortDate(snap.date)})
                  </option>
                ))}
              </optgroup>
            )}
            {historySnapshots.length > 0 && (
              <optgroup label="Recent Scan History">
                {historySnapshots.map((snap) => (
                  <option key={snap.id} value={snap.id}>
                    {snap.label} ({formatShortDate(snap.date)})
                  </option>
                ))}
              </optgroup>
            )}
          </select>

          {isSelectedSavedSnapshot && selectedBaselineId && (
            <button
              type="button"
              data-testid="nmap-delete-snapshot-btn"
              onClick={() => onDeleteSnapshot(selectedBaselineId)}
              className="px-2.5 py-2 text-xs text-red-600 dark:text-red-400 hover:bg-red-500/10 rounded-lg border border-red-500/20 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
              title="Delete this saved baseline"
            >
              <Trash2 size={13} /> Delete Baseline
            </button>
          )}

          {selectedBaselineId && (
            <button
              type="button"
              data-testid="nmap-clear-baseline-btn"
              onClick={() => onSelectBaseline(null)}
              className="px-2.5 py-2 text-xs text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1 whitespace-nowrap"
            >
              <X size={13} /> Clear
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onOpenSaveBaseline}
            className="px-3 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <BookmarkPlus size={13} /> Save Current as Baseline
          </button>
          {diffReport && (
            <>
              <button
                type="button"
                data-testid="nmap-export-diff-csv"
                onClick={handleExportDiffCsv}
                className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Download size={13} /> Diff CSV
              </button>
              <button
                type="button"
                data-testid="nmap-export-diff-json"
                onClick={handleExportDiffJson}
                className="px-2.5 py-1.5 text-xs text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Download size={13} /> Diff JSON
              </button>
            </>
          )}
        </div>
      </div>

      {/* Empty State when no baseline selected */}
      {!diffReport ? (
        <div className="py-10 px-6 text-center border border-dashed border-zinc-200 dark:border-zinc-800 rounded-xl space-y-3">
          <GitCompare size={24} className="mx-auto text-zinc-400" />
          <div className="space-y-1 max-w-md mx-auto">
            <h5 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              {hasAnyBaselineOptions ? 'Select a Baseline to Compare Open Ports' : 'No Saved Scan Baselines Yet'}
            </h5>
            <p className="text-xs text-zinc-500">
              {hasAnyBaselineOptions
                ? 'Choose a saved baseline or previous scan above to detect newly opened, closed/removed, or modified services.'
                : 'Save the current scan as a named baseline, then run another scan later to highlight added or removed open ports.'}
            </p>
          </div>

          {savedSnapshots.length > 0 ? (
            <div className="flex flex-wrap justify-center gap-2 pt-2">
              {savedSnapshots.slice(0, 4).map((snap) => (
                <button
                  key={snap.id}
                  type="button"
                  onClick={() => onSelectBaseline(snap.id)}
                  className="px-3 py-1.5 text-xs font-mono bg-zinc-50 dark:bg-zinc-950 hover:border-emerald-500/50 border border-zinc-200 dark:border-zinc-800 rounded-lg text-zinc-700 dark:text-zinc-300 transition-colors"
                >
                  Compare with &ldquo;{snap.label}&rdquo; ({snap.target})
                </button>
              ))}
            </div>
          ) : (
            <div className="pt-1">
              <button
                type="button"
                onClick={onOpenSaveBaseline}
                className="px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg transition-colors inline-flex items-center gap-1.5"
              >
                <BookmarkPlus size={14} /> Save Current Scan as Baseline
              </button>
            </div>
          )}
        </div>
      ) : (
        <>
          {/* Comparison Summary Metadata */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-500 font-mono">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span>
                Baseline:{' '}
                <strong className="text-zinc-800 dark:text-zinc-200">{diffReport.baselineLabel}</strong>{' '}
                <span>({formatShortDate(diffReport.baselineDate)})</span>
              </span>
              <span aria-hidden="true">→</span>
              <span>
                Current:{' '}
                <strong className="text-zinc-800 dark:text-zinc-200">{diffReport.currentTarget}</strong>{' '}
                <span>({formatShortDate(diffReport.currentDate)})</span>
              </span>
            </div>
            <div className="tabular-nums">
              {diffReport.hosts.length} {diffReport.hosts.length === 1 ? 'host' : 'hosts'} compared
            </div>
          </div>

          {/* 4-Card Drift KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <button
              type="button"
              onClick={() => setFilterMode(filterMode === 'added' ? 'all' : 'added')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                filterMode === 'added'
                  ? 'bg-emerald-500/10 border-emerald-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-emerald-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Added Open Ports</span>
                <Plus size={13} className="text-emerald-500" />
              </div>
              <div
                data-testid="nmap-diff-added-count"
                className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400 mt-1"
              >
                {diffReport.totalAdded}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setFilterMode(filterMode === 'removed' ? 'all' : 'removed')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                filterMode === 'removed'
                  ? 'bg-red-500/10 border-red-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-red-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Removed Open Ports</span>
                <Minus size={13} className="text-red-500" />
              </div>
              <div
                data-testid="nmap-diff-removed-count"
                className="text-2xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400 mt-1"
              >
                {diffReport.totalRemoved}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setFilterMode(filterMode === 'changed' ? 'all' : 'changed')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                filterMode === 'changed'
                  ? 'bg-amber-500/10 border-amber-500/40'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-amber-500/30'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Changed Services</span>
                <RefreshCw size={12} className="text-amber-500" />
              </div>
              <div
                data-testid="nmap-diff-changed-count"
                className="text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1"
              >
                {diffReport.totalChanged}
              </div>
            </button>

            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={clsx(
                'text-left rounded-xl p-3.5 border transition-colors',
                filterMode === 'all'
                  ? 'bg-zinc-100 dark:bg-zinc-800/80 border-zinc-300 dark:border-zinc-700'
                  : 'bg-zinc-50 dark:bg-zinc-950 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
              )}
            >
              <div className="text-xs text-zinc-500 flex items-center justify-between">
                <span>Unchanged Open</span>
                <Equal size={13} className="text-zinc-400" />
              </div>
              <div
                data-testid="nmap-diff-unchanged-count"
                className="text-2xl font-bold font-mono tabular-nums text-zinc-800 dark:text-zinc-200 mt-1"
              >
                {diffReport.totalUnchanged}
              </div>
            </button>
          </div>

          {/* Identical Banner when zero drift */}
          {totalDriftCount === 0 && (
            <div className="flex items-center gap-2.5 px-4 py-3 rounded-xl border border-emerald-500/25 bg-emerald-500/5 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 size={15} className="shrink-0" />
              <span>
                No open port drift detected. All {diffReport.totalUnchanged} open{' '}
                {diffReport.totalUnchanged === 1 ? 'port matches' : 'ports match'} the selected baseline.
              </span>
            </div>
          )}

          {/* Filter Bar */}
          <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center justify-between">
            <div className="relative flex-1">
              <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
              <input
                type="text"
                data-testid="nmap-diff-search"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter diff by host, port, service, or version..."
                className="w-full pl-9 pr-3 py-2 bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl text-xs">
              {(
                [
                  { id: 'all', label: `All (${diffReport.allEntries.length})` },
                  { id: 'changes', label: `Changes (${totalDriftCount})` },
                  { id: 'added', label: `Added (${diffReport.totalAdded})` },
                  { id: 'removed', label: `Removed (${diffReport.totalRemoved})` },
                  { id: 'changed', label: `Changed (${diffReport.totalChanged})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  data-testid={`nmap-diff-filter-${tab.id}`}
                  onClick={() => setFilterMode(tab.id)}
                  className={clsx(
                    'px-2.5 py-1 rounded-lg font-medium transition-colors whitespace-nowrap font-mono tabular-nums',
                    filterMode === tab.id
                      ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  )}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* Diff Table */}
          <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-x-auto">
            <table data-testid="nmap-diff-table" className="w-full text-xs text-left">
              <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 border-b border-zinc-200 dark:border-zinc-800">
                <tr>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Host</th>
                  <th className="px-4 py-3 font-medium">Port</th>
                  <th className="px-4 py-3 font-medium">Baseline Service / Version</th>
                  <th className="px-4 py-3 font-medium">Current Service / Version</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {filteredEntries.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-zinc-500">
                      {diffReport.allEntries.length === 0
                        ? 'Neither the baseline nor the current scan reported any open ports.'
                        : 'No port differences match your current filter.'}
                    </td>
                  </tr>
                ) : (
                  filteredEntries.map((entry) => (
                    <tr
                      key={`${entry.hostKey}-${entry.port}-${entry.protocol}`}
                      data-testid={`nmap-diff-row-${entry.change}`}
                      className={clsx(
                        'transition-colors',
                        entry.change === 'added' && 'bg-emerald-500/[0.04] hover:bg-emerald-500/[0.08]',
                        entry.change === 'removed' && 'bg-red-500/[0.04] hover:bg-red-500/[0.08]',
                        entry.change === 'changed' && 'bg-amber-500/[0.04] hover:bg-amber-500/[0.08]',
                        entry.change === 'unchanged' && 'hover:bg-zinc-50 dark:hover:bg-zinc-900/50'
                      )}
                    >
                      <td className="px-4 py-3 whitespace-nowrap">{renderChangeBadge(entry.change)}</td>
                      <td className="px-4 py-3 font-mono text-zinc-800 dark:text-zinc-200 whitespace-nowrap">
                        {entry.hostLabel}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums font-semibold text-zinc-900 dark:text-zinc-100 whitespace-nowrap">
                        {entry.port}/{entry.protocol}
                      </td>
                      <td className="px-4 py-3 font-mono text-zinc-600 dark:text-zinc-400">
                        {entry.change === 'added' ? (
                          <span className="text-zinc-400 italic">Not open in baseline</span>
                        ) : (
                          <span className={clsx(entry.change === 'removed' && 'line-through text-red-600/90 dark:text-red-400/90')}>
                            {formatServiceVersion(entry.baselineService, entry.baselineVersion)}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-zinc-800 dark:text-zinc-200">
                        {entry.change === 'removed' ? (
                          <span className="text-red-600 dark:text-red-400 italic">Closed / Not open</span>
                        ) : (
                          <span
                            className={clsx(
                              entry.change === 'added' && 'text-emerald-700 dark:text-emerald-300 font-semibold',
                              entry.change === 'changed' && 'text-amber-700 dark:text-amber-300 font-semibold'
                            )}
                          >
                            {formatServiceVersion(entry.currentService, entry.currentVersion)}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
