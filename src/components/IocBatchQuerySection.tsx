import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  FileUp,
  Layers,
  Loader2,
  Save,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { clsx } from 'clsx';

export type BatchIocType = 'ip' | 'domain' | 'url' | 'hash' | 'cve' | 'email';
export type BatchIocVerdict = 'Malicious' | 'Suspicious' | 'Benign' | 'Unknown';
export type BatchIocSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export interface BatchIocSourceFinding {
  name: string;
  channel: 'Internet' | 'Google' | 'AI' | 'Local DB';
  status: 'hit' | 'clean' | 'info' | 'unavailable' | 'error';
  summary: string;
  url?: string | null;
}

export interface BatchIocGroundingLink {
  title: string;
  uri: string;
  domain: string;
}

export interface BatchIocRecord {
  id: string;
  indicator: string;
  type: BatchIocType;
  verdict: BatchIocVerdict;
  severity: BatchIocSeverity;
  confidence: number;
  malwareFamily: string;
  threatActor: string;
  mitreTechniques: string[];
  tags: string[];
  summary: string;
  technicalDetails: Record<string, string>;
  sources: BatchIocSourceFinding[];
  groundingLinks: BatchIocGroundingLink[];
  recommendations: string[];
  relatedIndicators: string[];
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
  notes: string;
}

export interface BatchIocLookupResponse {
  indicator: string;
  normalizedIndicator: string;
  type: BatchIocType;
  queriedAt: string;
  modesExecuted: { internet: boolean; google: boolean; ai: boolean };
  matchedInDatabase: boolean;
  databaseRecordId: string | null;
  result: BatchIocRecord;
  searchQueries: string[];
  aiModel: string | null;
  aiError: string | null;
}

export interface IocBatchItemResult {
  input: string;
  normalizedIndicator: string;
  status: 'ok' | 'error';
  lookup?: BatchIocLookupResponse;
  error?: string;
}

export interface IocBatchLookupResponse {
  queriedAt: string;
  durationMs: number;
  modesExecuted: { internet: boolean; google: boolean; ai: boolean };
  totalRequested: number;
  totalProcessed: number;
  duplicatesRemoved: number;
  truncatedCount: number;
  summary: {
    succeeded: number;
    failed: number;
    malicious: number;
    suspicious: number;
    benign: number;
    unknown: number;
  };
  results: IocBatchItemResult[];
}

export const MAX_BATCH_INDICATORS = 25;
export const MAX_BATCH_FILE_BYTES = 512 * 1024; // 512 KB

const SAMPLE_BATCH_TEXT = [
  '# Sample IOC batch (supports defanged indicators, CSV rows, and mixed types)',
  '185[.]220[.]101[.]5',
  'CVE-2021-44228',
  '8.8.8.8',
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
].join('\n');

const CSV_HEADER_WORDS = new Set([
  'indicator',
  'indicators',
  'ioc',
  'iocs',
  'value',
  'observable',
  'artifact',
  'ip',
  'ip_address',
  'domain',
  'url',
  'hash',
  'sha256',
  'md5',
  'cve',
  'email',
]);

function refangClient(raw: string): string {
  return raw
    .trim()
    .replace(/^["']+|["']+$/g, '')
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]/g, '@')
    .trim();
}

function classifyIocToken(raw: string): BatchIocType | null {
  const val = refangClient(raw);
  if (!val || val.length > 512 || /\s/.test(val)) return null;
  if (/^CVE-\d{4}-\d{4,7}$/i.test(val)) return 'cve';
  if (/^[a-fA-F0-9]{32}$/.test(val) || /^[a-fA-F0-9]{40}$/.test(val) || /^[a-fA-F0-9]{64}$/.test(val)) {
    return 'hash';
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val)) return 'email';
  if (/^https?:\/\//i.test(val)) return 'url';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) return 'ip';
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}$/.test(val)) return 'domain';
  if (val.includes('/') && val.includes('.')) return 'url';
  return null;
}

export interface ParsedBatchPreview {
  uniqueIndicators: Array<{ raw: string; normalized: string; type: BatchIocType }>;
  duplicatesRemoved: number;
  skippedLines: number;
  overLimitCount: number;
  typeCounts: Record<BatchIocType, number>;
}

export function parseBatchIocText(rawText: string): ParsedBatchPreview {
  const lines = rawText.split(/\r?\n/);
  const seen = new Set<string>();
  const uniqueIndicators: Array<{ raw: string; normalized: string; type: BatchIocType }> = [];
  const typeCounts: Record<BatchIocType, number> = {
    ip: 0,
    domain: 0,
    url: 0,
    hash: 0,
    cve: 0,
    email: 0,
  };
  let duplicatesRemoved = 0;
  let skippedLines = 0;

  for (const rawLine of lines) {
    const trimmedLine = rawLine.trim();
    if (!trimmedLine) continue;
    if (trimmedLine.startsWith('#') || trimmedLine.startsWith('//')) {
      skippedLines++;
      continue;
    }

    // Split CSV / semicolon / tab delimiters while keeping single-token lines intact
    const cells = trimmedLine
      .split(/[,;\t]+/)
      .map((c) => c.trim().replace(/^["']+|["']+$/g, ''))
      .filter(Boolean);

    if (cells.length === 0) continue;

    // Skip CSV header rows (e.g. "indicator,type,verdict")
    if (CSV_HEADER_WORDS.has(cells[0].toLowerCase()) && !classifyIocToken(cells[0])) {
      skippedLines++;
      continue;
    }

    // Extract tokens that match recognizable IOC syntax; fallback to first cell if single-column
    const classifiedCells = cells
      .map((cell) => ({ raw: cell, type: classifyIocToken(cell) }))
      .filter((entry): entry is { raw: string; type: BatchIocType } => entry.type !== null);

    const candidates: Array<{ raw: string; type: BatchIocType }> =
      classifiedCells.length > 0
        ? classifiedCells
        : cells.length === 1 && !/\s/.test(cells[0])
        ? [{ raw: cells[0], type: 'domain' }]
        : [];

    if (candidates.length === 0) {
      skippedLines++;
      continue;
    }

    for (const candidate of candidates) {
      const refanged = refangClient(candidate.raw);
      const normalized =
        candidate.type === 'cve'
          ? refanged.toUpperCase()
          : candidate.type === 'hash' || candidate.type === 'domain' || candidate.type === 'email'
          ? refanged.toLowerCase()
          : refanged;

      if (seen.has(normalized)) {
        duplicatesRemoved++;
        continue;
      }
      seen.add(normalized);
      uniqueIndicators.push({ raw: candidate.raw, normalized, type: candidate.type });
      typeCounts[candidate.type]++;
    }
  }

  const overLimitCount = Math.max(0, uniqueIndicators.length - MAX_BATCH_INDICATORS);

  return {
    uniqueIndicators,
    duplicatesRemoved,
    skippedLines,
    overLimitCount,
    typeCounts,
  };
}

function escapeCsvCell(value: unknown): string {
  const str = String(value ?? '').replace(/\r?\n/g, ' ');
  // Neutralize spreadsheet formula prefixes (=, +, -, @, tab, CR)
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function defangDisplayVal(indicator: string, type: BatchIocType): string {
  if (type === 'hash' || type === 'cve') return indicator;
  return indicator
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}

function getVerdictBadgeClass(verdict: BatchIocVerdict): string {
  if (verdict === 'Malicious') return 'bg-red-500/12 text-red-600 dark:text-red-400 border-red-500/30';
  if (verdict === 'Suspicious') return 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/30';
  if (verdict === 'Benign') return 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 border-emerald-500/30';
  return 'bg-zinc-500/10 text-zinc-600 dark:text-zinc-300 border-zinc-400/30';
}

function getSeverityBadgeClass(severity: BatchIocSeverity): string {
  if (severity === 'Critical') return 'bg-red-600/15 text-red-600 dark:text-red-400 border-red-500/35';
  if (severity === 'High') return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/35';
  if (severity === 'Medium') return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/35';
  if (severity === 'Low') return 'bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/35';
  return 'bg-zinc-500/10 text-zinc-600 dark:text-zinc-400 border-zinc-400/25';
}

interface IocBatchQuerySectionProps {
  batchText: string;
  onBatchTextChange: (next: string) => void;
  uploadedFileName: string | null;
  onUploadedFileNameChange: (name: string | null) => void;
  autoSaveToDb: boolean;
  onAutoSaveToDbChange: (checked: boolean) => void;
  isRunning: boolean;
  batchError: string | null;
  batchResult: IocBatchLookupResponse | null;
  defangDisplay: boolean;
  isSavingAll: boolean;
  savingRowKey: string | null;
  onRunBatch: (indicators: string[]) => void;
  onClearBatchResult: () => void;
  onInspectLookup: (lookup: BatchIocLookupResponse) => void;
  onSaveSingleResult: (lookup: BatchIocLookupResponse) => void;
  onSaveAllResults: () => void;
  onToast: (message: string, type: 'success' | 'error' | 'info') => void;
}

export default function IocBatchQuerySection({
  batchText,
  onBatchTextChange,
  uploadedFileName,
  onUploadedFileNameChange,
  autoSaveToDb,
  onAutoSaveToDbChange,
  isRunning,
  batchError,
  batchResult,
  defangDisplay,
  isSavingAll,
  savingRowKey,
  onRunBatch,
  onClearBatchResult,
  onInspectLookup,
  onSaveSingleResult,
  onSaveAllResults,
  onToast,
}: IocBatchQuerySectionProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const [resultFilter, setResultFilter] = useState<'all' | 'Malicious' | 'Suspicious' | 'Benign' | 'error'>('all');

  const parsed = useMemo(() => parseBatchIocText(batchText), [batchText]);
  const effectiveCount = Math.min(parsed.uniqueIndicators.length, MAX_BATCH_INDICATORS);

  const typeSummaryParts = useMemo(() => {
    const labels: Array<[BatchIocType, string]> = [
      ['ip', 'IP'],
      ['domain', 'Domain'],
      ['url', 'URL'],
      ['hash', 'Hash'],
      ['cve', 'CVE'],
      ['email', 'Email'],
    ];
    return labels
      .filter(([key]) => parsed.typeCounts[key] > 0)
      .map(([key, label]) => `${parsed.typeCounts[key]} ${label}`);
  }, [parsed.typeCounts]);

  const handleFileObject = async (file: File | null | undefined) => {
    if (!file) return;
    if (file.size > MAX_BATCH_FILE_BYTES) {
      onToast('File exceeds the 512 KB limit for batch IOC uploads.', 'error');
      return;
    }
    try {
      const content = await file.text();
      if (!content.trim()) {
        onToast('The uploaded file is empty.', 'error');
        return;
      }
      onBatchTextChange(content);
      onUploadedFileNameChange(file.name);
      const preview = parseBatchIocText(content);
      onToast(
        `Loaded ${Math.min(preview.uniqueIndicators.length, MAX_BATCH_INDICATORS)} indicator(s) from ${file.name}.`,
        'info'
      );
    } catch {
      onToast('Unable to read the selected file.', 'error');
    }
  };

  const handleFileInputChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    await handleFileObject(file);
    e.target.value = '';
  };

  const handleDropFile = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingFile(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await handleFileObject(file);
    }
  };

  const handleSubmitBatch = (e: React.FormEvent) => {
    e.preventDefault();
    if (parsed.uniqueIndicators.length === 0) return;
    const toQuery = parsed.uniqueIndicators.slice(0, MAX_BATCH_INDICATORS).map((i) => i.raw);
    onRunBatch(toQuery);
  };

  const filteredBatchResults = useMemo(() => {
    if (!batchResult) return [];
    return batchResult.results.filter((item) => {
      if (resultFilter === 'all') return true;
      if (resultFilter === 'error') return item.status === 'error';
      return item.status === 'ok' && item.lookup?.result.verdict === resultFilter;
    });
  }, [batchResult, resultFilter]);

  const unsavedSuccessCount = useMemo(() => {
    if (!batchResult) return 0;
    return batchResult.results.filter((r) => r.status === 'ok' && r.lookup).length;
  }, [batchResult]);

  const handleExportBatchCsv = () => {
    if (!batchResult) return;
    const headers = [
      'Indicator',
      'Type',
      'Status',
      'Verdict',
      'Severity',
      'Confidence',
      'Malware Family',
      'Threat Actor',
      'In Local DB',
      'Summary',
    ];
    const rows = batchResult.results.map((item) => {
      if (item.status !== 'ok' || !item.lookup) {
        return [
          item.input,
          '',
          'Error',
          '',
          '',
          '',
          '',
          '',
          '',
          item.error || 'Lookup failed',
        ];
      }
      const rec = item.lookup.result;
      return [
        defangDisplay ? defangDisplayVal(rec.indicator, rec.type) : rec.indicator,
        rec.type.toUpperCase(),
        'OK',
        rec.verdict,
        rec.severity,
        `${rec.confidence}%`,
        rec.malwareFamily,
        rec.threatActor,
        item.lookup.matchedInDatabase ? 'Yes' : 'No',
        rec.summary,
      ];
    });

    const csv = [headers, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ioc_batch_results_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onToast(`Exported ${batchResult.results.length} batch results as CSV.`, 'success');
  };

  const handleExportBatchJson = () => {
    if (!batchResult) return;
    const blob = new Blob([JSON.stringify(batchResult, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ioc_batch_results_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onToast(`Exported ${batchResult.results.length} batch results as JSON.`, 'success');
  };

  return (
    <div data-testid="ioc-batch-section" className="space-y-4">
      <form onSubmit={handleSubmitBatch} className="space-y-3">
        {/* Batch Input Controls Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              data-testid="ioc-batch-file-input"
              accept=".txt,.csv,.ioc,.log,text/plain,text/csv"
              onChange={handleFileInputChange}
              className="hidden"
            />
            <button
              type="button"
              data-testid="ioc-batch-upload-btn"
              onClick={() => fileInputRef.current?.click()}
              disabled={isRunning}
              className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
            >
              <Upload size={13} />
              Upload File (.txt / .csv)
            </button>
            <button
              type="button"
              data-testid="ioc-batch-load-sample-btn"
              onClick={() => {
                onBatchTextChange(SAMPLE_BATCH_TEXT);
                onUploadedFileNameChange(null);
              }}
              disabled={isRunning}
              className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-600 dark:text-zinc-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
            >
              <FileText size={13} />
              Load Sample Batch
            </button>
            {batchText.trim().length > 0 && (
              <button
                type="button"
                data-testid="ioc-batch-clear-btn"
                onClick={() => {
                  onBatchTextChange('');
                  onUploadedFileNameChange(null);
                }}
                disabled={isRunning}
                className="px-2.5 py-1.5 rounded-lg text-xs text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800 inline-flex items-center gap-1 transition-colors whitespace-nowrap shrink-0"
              >
                <Trash2 size={12} />
                Clear
              </button>
            )}
          </div>

          {uploadedFileName && (
            <div
              data-testid="ioc-batch-file-label"
              className="inline-flex items-center gap-1.5 text-[11px] font-mono text-emerald-700 dark:text-emerald-400"
            >
              <FileUp size={12} className="shrink-0" />
              <span className="truncate max-w-[200px]">{uploadedFileName}</span>
              <button
                type="button"
                aria-label="Clear uploaded file label"
                onClick={() => onUploadedFileNameChange(null)}
                className="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
              >
                <X size={12} />
              </button>
            </div>
          )}
        </div>

        {/* Multi-line Paste & Drag-and-Drop Zone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            if (!isDraggingFile) setIsDraggingFile(true);
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node)) {
              setIsDraggingFile(false);
            }
          }}
          onDrop={handleDropFile}
          className={clsx(
            'relative rounded-xl border transition-colors',
            isDraggingFile
              ? 'border-emerald-500 bg-emerald-500/5 ring-2 ring-emerald-500/30'
              : 'border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950'
          )}
        >
          <textarea
            data-testid="ioc-batch-textarea"
            rows={5}
            value={batchText}
            onChange={(e) => onBatchTextChange(e.target.value)}
            disabled={isRunning}
            placeholder={
              'Paste multiple indicators (one per line or comma/CSV separated), or drop a .txt/.csv file here...\nExample:\n185[.]220[.]101[.]5\nCVE-2021-44228\n8.8.8.8'
            }
            className="w-full px-3.5 py-3 bg-transparent text-xs font-mono text-zinc-900 dark:text-zinc-100 placeholder:font-sans placeholder:text-zinc-400 focus:outline-none resize-y min-h-[112px]"
          />
          {isDraggingFile && (
            <div className="absolute inset-0 rounded-xl bg-emerald-500/10 backdrop-blur-[1px] flex items-center justify-center pointer-events-none">
              <div className="px-4 py-2 rounded-lg bg-white dark:bg-zinc-900 border border-emerald-500/50 text-xs font-semibold text-emerald-700 dark:text-emerald-300 inline-flex items-center gap-2 shadow-sm">
                <Upload size={14} />
                Drop .txt or .csv indicator list
              </div>
            </div>
          )}
        </div>

        {/* Clean Unboxed Parsed Summary & Submit Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div
            data-testid="ioc-batch-parsed-summary"
            className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400 tabular-nums"
          >
            <span>
              <strong className="text-zinc-800 dark:text-zinc-200">{parsed.uniqueIndicators.length}</strong> unique{' '}
              {parsed.uniqueIndicators.length === 1 ? 'indicator' : 'indicators'} detected
            </span>
            {typeSummaryParts.length > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span>{typeSummaryParts.join(', ')}</span>
              </>
            )}
            {parsed.duplicatesRemoved > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span>{parsed.duplicatesRemoved} duplicate{parsed.duplicatesRemoved === 1 ? '' : 's'} removed</span>
              </>
            )}
            <span aria-hidden="true">·</span>
            <span>Limit {MAX_BATCH_INDICATORS} per batch</span>
            {parsed.overLimitCount > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-amber-600 dark:text-amber-400 font-medium">
                  Only first {MAX_BATCH_INDICATORS} will be queried ({parsed.overLimitCount} skipped)
                </span>
              </>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <label className="inline-flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer select-none whitespace-nowrap">
              <input
                type="checkbox"
                data-testid="ioc-batch-autosave-checkbox"
                checked={autoSaveToDb}
                onChange={(e) => onAutoSaveToDbChange(e.target.checked)}
                disabled={isRunning}
                className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
              />
              Auto-save to IOC DB
            </label>

            <button
              type="submit"
              data-testid="ioc-run-batch-btn"
              disabled={isRunning || effectiveCount === 0}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap shrink-0"
            >
              {isRunning ? (
                <>
                  <Loader2 size={14} className="animate-spin" />
                  Querying {effectiveCount} IOC{effectiveCount === 1 ? '' : 's'}...
                </>
              ) : (
                <>
                  <Layers size={14} />
                  Run Batch Query{effectiveCount > 0 ? ` (${effectiveCount})` : ''}
                </>
              )}
            </button>
          </div>
        </div>

        {batchError && (
          <div
            role="alert"
            className="px-3 py-2 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-400 flex items-center gap-2"
          >
            <AlertTriangle size={14} className="shrink-0" />
            <span>{batchError}</span>
          </div>
        )}
      </form>

      {/* Batch Results Table Panel */}
      {batchResult && (
        <div
          data-testid="ioc-batch-results-panel"
          className="border-t border-zinc-200 dark:border-zinc-800 pt-5 space-y-4"
        >
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="space-y-1">
              <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Batch Query Results
              </h4>
              <div
                data-testid="ioc-batch-summary-metrics"
                className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-zinc-500 dark:text-zinc-400 tabular-nums"
              >
                <span>
                  <strong className="text-zinc-800 dark:text-zinc-200">{batchResult.totalProcessed}</strong> queried
                </span>
                <span aria-hidden="true">·</span>
                <span className="text-red-600 dark:text-red-400 font-medium">
                  {batchResult.summary.malicious} Malicious
                </span>
                <span aria-hidden="true">·</span>
                <span className="text-amber-700 dark:text-amber-300 font-medium">
                  {batchResult.summary.suspicious} Suspicious
                </span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                  {batchResult.summary.benign} Benign
                </span>
                {batchResult.summary.unknown > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>{batchResult.summary.unknown} Unknown</span>
                  </>
                )}
                {batchResult.summary.failed > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-red-500">{batchResult.summary.failed} Failed</span>
                  </>
                )}
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px]">
                  {(batchResult.durationMs / 1000).toFixed(2)}s
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                data-testid="ioc-batch-save-all-btn"
                onClick={onSaveAllResults}
                disabled={isSavingAll || unsavedSuccessCount === 0}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
              >
                {isSavingAll ? <Loader2 size={12} className="animate-spin" /> : <Save size={12} />}
                Save All to IOC DB ({unsavedSuccessCount})
              </button>
              <button
                type="button"
                data-testid="ioc-batch-export-csv-btn"
                onClick={handleExportBatchCsv}
                className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
              >
                <Download size={12} />
                Export CSV
              </button>
              <button
                type="button"
                data-testid="ioc-batch-export-json-btn"
                onClick={handleExportBatchJson}
                className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-700 dark:text-zinc-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
              >
                <Download size={12} />
                JSON
              </button>
              <button
                type="button"
                aria-label="Dismiss batch results"
                onClick={onClearBatchResult}
                className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                <X size={14} />
              </button>
            </div>
          </div>

          {/* Verdict Filter Bar */}
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 w-fit">
            {(
              [
                ['all', `All (${batchResult.results.length})`],
                ['Malicious', `Malicious (${batchResult.summary.malicious})`],
                ['Suspicious', `Suspicious (${batchResult.summary.suspicious})`],
                ['Benign', `Benign (${batchResult.summary.benign})`],
                ['error', `Errors (${batchResult.summary.failed})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                data-testid={`ioc-batch-filter-${key.toLowerCase()}`}
                onClick={() => setResultFilter(key)}
                className={clsx(
                  'px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums',
                  resultFilter === key
                    ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                )}
              >
                {label}
              </button>
            ))}
          </div>

          {/* High-Density Batch Results Table */}
          <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
            <table data-testid="ioc-batch-results-table" className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/80 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                  <th className="p-2.5">Indicator</th>
                  <th className="p-2.5">Type</th>
                  <th className="p-2.5">Verdict</th>
                  <th className="p-2.5">Severity</th>
                  <th className="p-2.5 text-right">Confidence</th>
                  <th className="p-2.5">Family / Attribution</th>
                  <th className="p-2.5">Sources</th>
                  <th className="p-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
                {filteredBatchResults.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-6 text-center text-zinc-500 text-xs">
                      No batch results match the selected filter.
                    </td>
                  </tr>
                ) : (
                  filteredBatchResults.map((item, idx) => {
                    if (item.status !== 'ok' || !item.lookup) {
                      return (
                        <tr
                          key={`${item.input}-${idx}`}
                          data-testid="ioc-batch-result-row"
                          className="bg-red-500/5"
                        >
                          <td className="p-2.5 font-mono font-semibold text-zinc-800 dark:text-zinc-200 max-w-[240px] truncate">
                            {item.input}
                          </td>
                          <td className="p-2.5 font-mono text-[10px] text-zinc-400">—</td>
                          <td className="p-2.5">
                            <span className="px-2 py-0.5 rounded-md border border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400 text-[10px] font-bold uppercase">
                              Error
                            </span>
                          </td>
                          <td colSpan={5} className="p-2.5 text-red-600 dark:text-red-400 text-[11px]">
                            {item.error || 'Lookup failed'}
                          </td>
                        </tr>
                      );
                    }

                    const lookup = item.lookup;
                    const rec = lookup.result;
                    const displayVal = defangDisplay ? defangDisplayVal(rec.indicator, rec.type) : rec.indicator;
                    const hitCount = rec.sources.filter((s) => s.status === 'hit').length;
                    const isRowSaving = savingRowKey === lookup.normalizedIndicator;

                    return (
                      <tr
                        key={`${lookup.normalizedIndicator}-${idx}`}
                        data-testid="ioc-batch-result-row"
                        data-ioc-indicator={lookup.normalizedIndicator}
                        className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
                      >
                        <td className="p-2.5 font-mono font-semibold text-zinc-900 dark:text-zinc-100 max-w-[240px]">
                          <button
                            type="button"
                            onClick={() => onInspectLookup(lookup)}
                            title={displayVal}
                            className="text-left truncate block max-w-full hover:text-emerald-600 dark:hover:text-emerald-400 hover:underline"
                          >
                            {displayVal}
                          </button>
                        </td>
                        <td className="p-2.5 font-mono uppercase text-[10px] text-zinc-500 whitespace-nowrap">
                          {rec.type}
                        </td>
                        <td className="p-2.5 whitespace-nowrap">
                          <span
                            className={clsx(
                              'px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase',
                              getVerdictBadgeClass(rec.verdict)
                            )}
                          >
                            {rec.verdict}
                          </span>
                        </td>
                        <td className="p-2.5 whitespace-nowrap">
                          <span
                            className={clsx(
                              'px-2 py-0.5 rounded-md border text-[10px] font-semibold',
                              getSeverityBadgeClass(rec.severity)
                            )}
                          >
                            {rec.severity}
                          </span>
                        </td>
                        <td className="p-2.5 text-right font-mono tabular-nums text-[11px] text-zinc-700 dark:text-zinc-300 whitespace-nowrap">
                          {rec.confidence}%
                        </td>
                        <td className="p-2.5 max-w-[200px]">
                          <div className="font-medium text-zinc-800 dark:text-zinc-200 truncate">
                            {rec.malwareFamily || 'None'}
                          </div>
                          <div className="text-[10px] text-zinc-500 truncate">
                            {rec.threatActor || 'Unknown'}
                          </div>
                        </td>
                        <td className="p-2.5 text-[11px] text-zinc-500 dark:text-zinc-400 whitespace-nowrap tabular-nums">
                          {rec.sources.length} checked
                          {hitCount > 0 ? ` · ${hitCount} hit${hitCount === 1 ? '' : 's'}` : ''}
                          {lookup.matchedInDatabase ? ' · In DB' : ''}
                        </td>
                        <td className="p-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              data-testid={`ioc-batch-inspect-btn-${idx}`}
                              onClick={() => onInspectLookup(lookup)}
                              className="px-2 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-200 text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap"
                            >
                              <Eye size={11} />
                              Inspect
                            </button>
                            <button
                              type="button"
                              data-testid={`ioc-batch-save-row-btn-${idx}`}
                              onClick={() => onSaveSingleResult(lookup)}
                              disabled={isRowSaving}
                              className={clsx(
                                'px-2 py-1 rounded-lg text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap transition-colors',
                                lookup.matchedInDatabase
                                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/20'
                                  : 'bg-zinc-100 dark:bg-zinc-800 hover:bg-emerald-500/15 text-zinc-700 dark:text-zinc-200 hover:text-emerald-700 dark:hover:text-emerald-300'
                              )}
                            >
                              {isRowSaving ? (
                                <Loader2 size={11} className="animate-spin" />
                              ) : lookup.matchedInDatabase ? (
                                <CheckCircle2 size={11} />
                              ) : (
                                <Check size={11} />
                              )}
                              {lookup.matchedInDatabase ? 'Saved' : 'Save'}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
