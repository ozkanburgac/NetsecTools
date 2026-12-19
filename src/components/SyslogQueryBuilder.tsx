import React, { useMemo, useState } from 'react';
import {
  Search,
  Regex,
  Clock,
  Filter,
  Bookmark,
  Plus,
  RotateCcw,
  Copy,
  Check,
  AlertTriangle,
  CheckCircle2,
  Database,
  Play,
  ChevronDown,
  ChevronUp,
  Sparkles,
  BarChart3,
  Calendar,
} from 'lucide-react';

export type SyslogRegexField = 'all' | 'message' | 'raw' | 'hostname' | 'app' | 'ip';
export type SyslogTimePreset = 'all' | '15m' | '1h' | '6h' | '24h' | '7d' | 'custom';

export interface SyslogAdvancedQueryState {
  search: string;
  regex: string;
  regexField: SyslogRegexField;
  regexCaseSensitive: boolean;
  regexNegate: boolean;
  severities: number[]; // empty = all severities (0-7)
  timePreset: SyslogTimePreset;
  fromLocal: string; // datetime-local value (YYYY-MM-DDTHH:mm)
  toLocal: string; // datetime-local value
  facility: string;
  protocol: string;
  deviceType: string;
  host: string;
  appName: string;
  action: string;
  alertsOnly: boolean;
  iocOnly: boolean;
}

export interface SyslogHistogramBucket {
  startMs: number;
  endMs: number;
  count: number;
  alertCount: number;
}

export interface SavedLogQueryItem {
  id: string;
  name: string;
  description: string;
  filters: {
    search?: string;
    regex?: string;
    regexField?: SyslogRegexField;
    regexCaseSensitive?: boolean;
    regexNegate?: boolean;
    severity?: string;
    severities?: number[];
    timePreset?: string;
    fromIso?: string;
    toIso?: string;
    facility?: string;
    protocol?: string;
    deviceType?: string;
    host?: string;
    appName?: string;
    action?: string;
    alertsOnly?: boolean;
    iocOnly?: boolean;
  };
  createdAt: string;
}

export const DEFAULT_SYSLOG_QUERY_STATE: SyslogAdvancedQueryState = {
  search: '',
  regex: '',
  regexField: 'all',
  regexCaseSensitive: false,
  regexNegate: false,
  severities: [],
  timePreset: 'all',
  fromLocal: '',
  toLocal: '',
  facility: 'all',
  protocol: 'all',
  deviceType: 'all',
  host: '',
  appName: '',
  action: 'all',
  alertsOnly: false,
  iocOnly: false,
};

const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*?{]/;

export function validateClientRegex(
  pattern: string,
  caseSensitive = false
): { valid: boolean; error: string | null; regex: RegExp | null } {
  const trimmed = pattern.trim();
  if (!trimmed) return { valid: true, error: null, regex: null };
  if (trimmed.length > 250) {
    return { valid: false, error: 'Pattern exceeds 250 characters.', regex: null };
  }
  if (NESTED_QUANTIFIER_RE.test(trimmed)) {
    return { valid: false, error: 'Unsafe nested quantifier (e.g. (a+)+) rejected.', regex: null };
  }
  try {
    return { valid: true, error: null, regex: new RegExp(trimmed, caseSensitive ? '' : 'i') };
  } catch (err: any) {
    return { valid: false, error: err?.message || 'Invalid regex syntax.', regex: null };
  }
}

export function resolveTimeWindowMs(state: Pick<SyslogAdvancedQueryState, 'timePreset' | 'fromLocal' | 'toLocal'>): {
  fromMs: number | null;
  toMs: number | null;
  rangeError: string | null;
} {
  const now = Date.now();
  switch (state.timePreset) {
    case '15m':
      return { fromMs: now - 15 * 60_000, toMs: null, rangeError: null };
    case '1h':
      return { fromMs: now - 60 * 60_000, toMs: null, rangeError: null };
    case '6h':
      return { fromMs: now - 6 * 60 * 60_000, toMs: null, rangeError: null };
    case '24h':
      return { fromMs: now - 24 * 60 * 60_000, toMs: null, rangeError: null };
    case '7d':
      return { fromMs: now - 7 * 24 * 60 * 60_000, toMs: null, rangeError: null };
    case 'custom': {
      const fromMs = state.fromLocal ? Date.parse(state.fromLocal) : null;
      const toMs = state.toLocal ? Date.parse(state.toLocal) : null;
      const validFrom = fromMs !== null && Number.isFinite(fromMs) ? fromMs : null;
      const validTo = toMs !== null && Number.isFinite(toMs) ? toMs : null;
      if (validFrom !== null && validTo !== null && validFrom > validTo) {
        return { fromMs: validFrom, toMs: validTo, rangeError: 'Start time must be earlier than end time.' };
      }
      return { fromMs: validFrom, toMs: validTo, rangeError: null };
    }
    case 'all':
    default:
      return { fromMs: null, toMs: null, rangeError: null };
  }
}

export function toDatetimeLocalValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function highlightRegexText(
  text: string,
  pattern: string,
  caseSensitive: boolean,
  negate: boolean
): React.ReactNode {
  if (!pattern.trim() || negate) return text;
  const check = validateClientRegex(pattern, caseSensitive);
  if (!check.valid || !check.regex) return text;
  try {
    const globalRe = new RegExp(pattern.trim(), caseSensitive ? 'g' : 'gi');
    const parts: React.ReactNode[] = [];
    let lastIdx = 0;
    let matchCount = 0;
    let m: RegExpExecArray | null;
    while ((m = globalRe.exec(text)) !== null && matchCount < 25) {
      if (m[0].length === 0) {
        globalRe.lastIndex += 1;
        continue;
      }
      if (m.index > lastIdx) {
        parts.push(text.slice(lastIdx, m.index));
      }
      parts.push(
        <mark
          key={`hl-${m.index}-${matchCount}`}
          className="bg-emerald-500/30 text-emerald-200 px-0.5 rounded font-semibold"
        >
          {m[0]}
        </mark>
      );
      lastIdx = m.index + m[0].length;
      matchCount += 1;
    }
    if (parts.length === 0) return text;
    if (lastIdx < text.length) parts.push(text.slice(lastIdx));
    return parts;
  } catch {
    return text;
  }
}

const SEVERITY_LEVELS = [
  { code: 0, short: '0 EMERG', name: 'Emergency', activeClass: 'bg-rose-600/25 border-rose-500/60 text-rose-200' },
  { code: 1, short: '1 ALERT', name: 'Alert', activeClass: 'bg-rose-500/25 border-rose-400/60 text-rose-200' },
  { code: 2, short: '2 CRIT', name: 'Critical', activeClass: 'bg-red-500/25 border-red-400/60 text-red-200' },
  { code: 3, short: '3 ERR', name: 'Error', activeClass: 'bg-orange-500/25 border-orange-400/60 text-orange-200' },
  { code: 4, short: '4 WARN', name: 'Warning', activeClass: 'bg-amber-500/25 border-amber-400/60 text-amber-200' },
  { code: 5, short: '5 NOTICE', name: 'Notice', activeClass: 'bg-sky-500/25 border-sky-400/60 text-sky-200' },
  { code: 6, short: '6 INFO', name: 'Info', activeClass: 'bg-emerald-500/20 border-emerald-400/50 text-emerald-200' },
  { code: 7, short: '7 DEBUG', name: 'Debug', activeClass: 'bg-slate-600/40 border-slate-400/60 text-slate-200' },
];

const TIME_PRESETS: Array<{ id: SyslogTimePreset; label: string }> = [
  { id: 'all', label: 'All Time' },
  { id: '15m', label: '15m' },
  { id: '1h', label: '1h' },
  { id: '6h', label: '6h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: 'custom', label: 'Custom' },
];

const REGEX_PRESETS: Array<{ label: string; pattern: string; field: SyslogRegexField }> = [
  { label: 'SSH Brute-Force', pattern: '(Failed password|Invalid user|authentication failure)', field: 'message' },
  { label: 'SQLi / XSS', pattern: '(UNION\\s+SELECT|<script|OR\\s+1=1|\\.\\./\\.\\./)', field: 'message' },
  { label: 'Sudo / PrivEsc', pattern: '(user not in sudoers|COMMAND=/bin/(ba)?sh|su:\\s+FAILED)', field: 'message' },
  { label: 'FW Deny / Drop', pattern: '\\b(DENY|DROP|BLOCK|REJECT|UFW BLOCK)\\b', field: 'message' },
  { label: 'HTTP 4xx / 5xx', pattern: '\\b(401|403|404|429|500|502|503)\\b', field: 'message' },
  { label: 'Public IPv4', pattern: '\\b(?!(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.))(\\d{1,3}\\.){3}\\d{1,3}\\b', field: 'ip' },
  { label: 'Config Tamper', pattern: '(%SYS-5-CONFIG_I|config(ure)?\\s+(changed|modified)|policy\\s+edit)', field: 'message' },
];

const FACILITIES_LIST = [
  'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'authpriv', 'cron',
  'audit', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
];

const SECURITY_ACTIONS = [
  { value: 'all', label: 'All Actions' },
  { value: 'deny', label: 'deny' },
  { value: 'drop', label: 'drop' },
  { value: 'block', label: 'block' },
  { value: 'alert', label: 'alert' },
  { value: 'auth_fail', label: 'auth_fail' },
  { value: 'privesc', label: 'privesc' },
  { value: 'config_change', label: 'config_change' },
  { value: 'allow', label: 'allow' },
  { value: 'auth_ok', label: 'auth_ok' },
];

interface SyslogQueryBuilderProps {
  query: SyslogAdvancedQueryState;
  onChange: (next: SyslogAdvancedQueryState) => void;
  onRunQuery: () => void;
  onReset: () => void;
  loading: boolean;
  matchedCount: number;
  visibleCount: number;
  serverError: string | null;
  histogram: SyslogHistogramBucket[];
  severityCounts: Array<{ severity: number; name: string; count: number }>;
  iocMatchesCount: number;
  savedQueries: SavedLogQueryItem[];
  onApplySavedQuery: (q: SavedLogQueryItem) => void;
  onSaveQuery: (name: string) => Promise<void>;
  onDeleteSavedQuery: (id: string, name: string) => void;
}

export default function SyslogQueryBuilder({
  query,
  onChange,
  onRunQuery,
  onReset,
  loading,
  matchedCount,
  visibleCount,
  serverError,
  histogram,
  severityCounts,
  iocMatchesCount,
  savedQueries,
  onApplySavedQuery,
  onSaveQuery,
  onDeleteSavedQuery,
}: SyslogQueryBuilderProps) {
  const [expanded, setExpanded] = useState(true);
  const [copiedDsl, setCopiedDsl] = useState(false);
  const [showSaveBox, setShowSaveBox] = useState(false);
  const [saveName, setSaveName] = useState('');

  const sevCountMap = useMemo(() => {
    const map = new Map<number, number>();
    for (const row of severityCounts) map.set(row.severity, row.count);
    return map;
  }, [severityCounts]);

  const regexValidation = useMemo(
    () => validateClientRegex(query.regex, query.regexCaseSensitive),
    [query.regex, query.regexCaseSensitive]
  );

  const timeWindow = useMemo(
    () => resolveTimeWindowMs(query),
    [query.timePreset, query.fromLocal, query.toLocal]
  );

  const compiledDsl = useMemo(() => {
    const parts: string[] = [];
    if (query.timePreset !== 'all') {
      if (query.timePreset === 'custom') {
        const fromStr = query.fromLocal ? query.fromLocal.replace('T', ' ') : '*';
        const toStr = query.toLocal ? query.toLocal.replace('T', ' ') : 'now';
        parts.push(`time:[${fromStr} .. ${toStr}]`);
      } else {
        parts.push(`time:last-${query.timePreset}`);
      }
    }
    if (query.severities.length > 0 && query.severities.length < 8) {
      parts.push(`sev:[${[...query.severities].sort((a, b) => a - b).join(',')}]`);
    }
    if (query.regex.trim()) {
      const op = query.regexNegate ? '!~' : '=~';
      const flags = query.regexCaseSensitive ? '' : 'i';
      parts.push(`${query.regexField} ${op} /${query.regex.trim()}/${flags}`);
    }
    if (query.search.trim()) parts.push(`search:"${query.search.trim()}"`);
    if (query.host.trim()) parts.push(`host:"${query.host.trim()}"`);
    if (query.appName.trim()) parts.push(`app:"${query.appName.trim()}"`);
    if (query.action !== 'all') parts.push(`action:${query.action}`);
    if (query.facility !== 'all') parts.push(`facility:${query.facility}`);
    if (query.protocol !== 'all') parts.push(`proto:${query.protocol}`);
    if (query.deviceType !== 'all') parts.push(`device:${query.deviceType}`);
    if (query.alertsOnly) parts.push('alerts_only:true');
    if (query.iocOnly) parts.push('ioc_match:true');
    return parts.length > 0 ? parts.join(' AND ') : '* (all ingested syslog events)';
  }, [query]);

  const activeFilterCount = useMemo(() => {
    let n = 0;
    if (query.regex.trim()) n += 1;
    if (query.severities.length > 0 && query.severities.length < 8) n += 1;
    if (query.timePreset !== 'all') n += 1;
    if (query.search.trim()) n += 1;
    if (query.host.trim()) n += 1;
    if (query.appName.trim()) n += 1;
    if (query.action !== 'all') n += 1;
    if (query.facility !== 'all') n += 1;
    if (query.protocol !== 'all') n += 1;
    if (query.deviceType !== 'all') n += 1;
    if (query.alertsOnly) n += 1;
    if (query.iocOnly) n += 1;
    return n;
  }, [query]);

  const maxBucketCount = useMemo(
    () => Math.max(1, ...histogram.map((b) => b.count)),
    [histogram]
  );

  const patch = (partial: Partial<SyslogAdvancedQueryState>) => {
    onChange({ ...query, ...partial });
  };

  const toggleSeverity = (code: number) => {
    const exists = query.severities.includes(code);
    const next = exists
      ? query.severities.filter((s) => s !== code)
      : [...query.severities, code].sort((a, b) => a - b);
    patch({ severities: next });
  };

  const handleSelectTimePreset = (preset: SyslogTimePreset) => {
    if (preset === 'custom') {
      const now = new Date();
      const oneHourAgo = new Date(now.getTime() - 60 * 60_000);
      patch({
        timePreset: 'custom',
        fromLocal: query.fromLocal || toDatetimeLocalValue(oneHourAgo),
        toLocal: query.toLocal || toDatetimeLocalValue(now),
      });
    } else {
      patch({ timePreset: preset });
    }
  };

  const handleCopyDsl = async () => {
    try {
      await navigator.clipboard.writeText(compiledDsl);
      setCopiedDsl(true);
      setTimeout(() => setCopiedDsl(false), 1600);
    } catch {}
  };

  const handleSaveSubmit = async () => {
    if (!saveName.trim()) return;
    await onSaveQuery(saveName.trim());
    setSaveName('');
    setShowSaveBox(false);
  };

  const formatBucketTime = (ms: number) => {
    const d = new Date(ms);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
      {/* Header Bar + Live Compiled Query Expression */}
      <div className="px-4 py-3 bg-slate-950/75 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex items-center gap-2 text-left group"
          >
            <div className="w-7 h-7 rounded-lg bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center text-emerald-400 shrink-0">
              <Regex className="w-3.5 h-3.5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-100">
                  Advanced Log Query Builder
                </span>
                {activeFilterCount > 0 && (
                  <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/35 text-emerald-300 text-[10px] font-mono font-bold">
                    {activeFilterCount} active
                  </span>
                )}
                {expanded ? (
                  <ChevronUp className="w-3.5 h-3.5 text-slate-500 group-hover:text-slate-300" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 text-slate-500 group-hover:text-slate-300" />
                )}
              </div>
              <div className="text-[11px] font-mono text-slate-400 truncate max-w-xl" title={compiledDsl}>
                {compiledDsl}
              </div>
            </div>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyDsl}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300 transition-colors"
            title="Copy compiled query expression"
          >
            {copiedDsl ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedDsl ? 'Copied' : 'Copy Query'}
          </button>

          {activeFilterCount > 0 && (
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300 hover:text-rose-300 transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset
            </button>
          )}

          <button
            type="button"
            onClick={onRunQuery}
            disabled={loading || !regexValidation.valid || Boolean(timeWindow.rangeError)}
            data-testid="syslog-run-query-btn"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold transition-colors"
          >
            <Play className="w-3.5 h-3.5" />
            {loading ? 'Querying...' : 'Run Query'}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="p-4 space-y-4">
          {/* ROW 1: CUSTOM REGEX BUILDER */}
          <div className="rounded-xl border border-emerald-500/25 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
                  <Regex className="w-3.5 h-3.5" />
                  Custom Regex Pattern
                </span>
                {query.regex.trim() && (
                  regexValidation.valid ? (
                    <span className="inline-flex items-center gap-1 text-[10px] font-semibold px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                      <CheckCircle2 className="w-3 h-3" />
                      Valid RegExp
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[10px] font-semibold px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                      <AlertTriangle className="w-3 h-3" />
                      {regexValidation.error}
                    </span>
                  )
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[10px] uppercase tracking-wider text-slate-500 mr-1 inline-flex items-center gap-1">
                  <Sparkles className="w-3 h-3 text-amber-400" />
                  Presets:
                </span>
                {REGEX_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => patch({ regex: preset.pattern, regexField: preset.field })}
                    className="px-2 py-0.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-emerald-500/40 text-[10px] text-slate-300 hover:text-emerald-300 transition-colors"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-col lg:flex-row gap-2">
              <div className="flex items-center flex-1 rounded-lg bg-slate-950 border border-slate-700 focus-within:border-emerald-500 overflow-hidden">
                <span className="pl-3 pr-1 text-emerald-400 font-mono text-sm select-none">/</span>
                <input
                  type="text"
                  data-testid="syslog-regex-input"
                  value={query.regex}
                  onChange={(e) => patch({ regex: e.target.value })}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      onRunQuery();
                    }
                  }}
                  placeholder="e.g., (Failed password|Invalid user).*from\\s+\\d+\\.\\d+"
                  className="flex-1 py-2 px-1 bg-transparent text-xs font-mono text-emerald-200 placeholder:text-slate-600 focus:outline-none"
                />
                <span className="pl-1 pr-3 text-emerald-400 font-mono text-sm select-none">
                  /{query.regexCaseSensitive ? '' : 'i'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={query.regexField}
                  onChange={(e) => patch({ regexField: e.target.value as SyslogRegexField })}
                  data-testid="syslog-regex-field"
                  className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value="all">Field: All Fields</option>
                  <option value="message">Field: Message</option>
                  <option value="raw">Field: Raw Packet</option>
                  <option value="hostname">Field: Hostname</option>
                  <option value="app">Field: App / Process</option>
                  <option value="ip">Field: IP Addresses</option>
                </select>

                <button
                  type="button"
                  onClick={() => patch({ regexCaseSensitive: !query.regexCaseSensitive })}
                  title="Toggle Case-Sensitive Matching"
                  className={`px-2.5 py-2 rounded-lg border text-xs font-mono font-bold transition-colors ${
                    query.regexCaseSensitive
                      ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300'
                      : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Aa
                </button>

                <button
                  type="button"
                  onClick={() => patch({ regexNegate: !query.regexNegate })}
                  data-testid="syslog-regex-negate"
                  title="Invert regex match (exclude matching events)"
                  className={`px-2.5 py-2 rounded-lg border text-xs font-mono font-semibold transition-colors ${
                    query.regexNegate
                      ? 'bg-rose-500/20 border-rose-500/50 text-rose-300'
                      : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {query.regexNegate ? '!~ Exclude' : '=~ Match'}
                </button>
              </div>
            </div>

            {serverError && (
              <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-1.5 flex items-center gap-2">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>{serverError}</span>
              </div>
            )}
          </div>

          {/* ROW 2: MULTI-SEVERITY MATRIX + TIME-RANGE PICKER */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
            {/* Multi-Select RFC 5424 Severities */}
            <div className="xl:col-span-7 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                  <Filter className="w-3.5 h-3.5 text-amber-400" />
                  RFC 5424 Severity Filter
                  <span className="font-normal text-slate-500 lowercase">
                    ({query.severities.length === 0 ? 'all levels' : `${query.severities.length} selected`})
                  </span>
                </span>
                <div className="flex flex-wrap items-center gap-1 text-[10px]">
                  <button
                    type="button"
                    onClick={() => patch({ severities: [] })}
                    className={`px-2 py-0.5 rounded border transition-colors ${
                      query.severities.length === 0
                        ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    All (0-7)
                  </button>
                  <button
                    type="button"
                    onClick={() => patch({ severities: [0, 1, 2] })}
                    className="px-2 py-0.5 rounded bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 transition-colors"
                  >
                    Crit+ (0-2)
                  </button>
                  <button
                    type="button"
                    onClick={() => patch({ severities: [0, 1, 2, 3] })}
                    className="px-2 py-0.5 rounded bg-orange-500/10 hover:bg-orange-500/20 border border-orange-500/30 text-orange-300 transition-colors"
                  >
                    Err+ (0-3)
                  </button>
                  <button
                    type="button"
                    onClick={() => patch({ severities: [0, 1, 2, 3, 4] })}
                    className="px-2 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 transition-colors"
                  >
                    Warn+ (0-4)
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                {SEVERITY_LEVELS.map((sev) => {
                  const selected = query.severities.includes(sev.code);
                  const count = sevCountMap.get(sev.code) ?? 0;
                  return (
                    <button
                      key={sev.code}
                      type="button"
                      data-testid={`syslog-sev-chip-${sev.code}`}
                      onClick={() => toggleSeverity(sev.code)}
                      className={`px-2.5 py-1.5 rounded-lg border text-left transition-all flex items-center justify-between gap-1 ${
                        selected
                          ? `${sev.activeClass} font-bold ring-1 ring-white/10`
                          : 'bg-slate-900/80 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                      }`}
                    >
                      <span className="text-[11px] font-mono">{sev.short}</span>
                      <span className="text-[10px] font-mono opacity-80">{count}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Time-Range Picker */}
            <div className="xl:col-span-5 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5 text-sky-400" />
                  Time Range Window
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  {Intl.DateTimeFormat().resolvedOptions().timeZone}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1">
                {TIME_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    data-testid={`syslog-time-${preset.id}`}
                    onClick={() => handleSelectTimePreset(preset.id)}
                    className={`px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                      query.timePreset === preset.id
                        ? 'bg-sky-500/20 border-sky-500/50 text-sky-200'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              {query.timePreset === 'custom' && (
                <div className="space-y-2 pt-1">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[10px] uppercase text-slate-500 mb-0.5 flex items-center gap-1">
                        <Calendar className="w-3 h-3" />
                        From (Start)
                      </label>
                      <input
                        type="datetime-local"
                        data-testid="syslog-time-from"
                        value={query.fromLocal}
                        onChange={(e) => patch({ fromLocal: e.target.value })}
                        className="w-full px-2 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-sky-500"
                      />
                    </div>
                    <div>
                      <div className="flex items-center justify-between mb-0.5">
                        <label className="text-[10px] uppercase text-slate-500 flex items-center gap-1">
                          <Calendar className="w-3 h-3" />
                          To (End)
                        </label>
                        <button
                          type="button"
                          onClick={() => patch({ toLocal: toDatetimeLocalValue(new Date()) })}
                          className="text-[10px] text-sky-400 hover:text-sky-300 font-semibold"
                        >
                          Set Now
                        </button>
                      </div>
                      <input
                        type="datetime-local"
                        data-testid="syslog-time-to"
                        value={query.toLocal}
                        onChange={(e) => patch({ toLocal: e.target.value })}
                        className="w-full px-2 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-sky-500"
                      />
                    </div>
                  </div>
                  {timeWindow.rangeError && (
                    <div className="text-[11px] text-rose-400 flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" />
                      {timeWindow.rangeError}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* ROW 3: STRUCTURED FILTERS */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-2">
            <div className="relative lg:col-span-3">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query.search}
                onChange={(e) => patch({ search: e.target.value })}
                placeholder="Quick keyword search..."
                className="w-full pl-8 pr-2.5 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="lg:col-span-2">
              <input
                type="text"
                value={query.host}
                onChange={(e) => patch({ host: e.target.value })}
                placeholder="Host or IP (e.g. fw-01)"
                className="w-full px-2.5 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="lg:col-span-2">
              <input
                type="text"
                value={query.appName}
                onChange={(e) => patch({ appName: e.target.value })}
                placeholder="App / Process (sshd, nginx)"
                className="w-full px-2.5 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="lg:col-span-1">
              <select
                value={query.action}
                onChange={(e) => patch({ action: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                {SECURITY_ACTIONS.map((act) => (
                  <option key={act.value} value={act.value}>
                    {act.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="lg:col-span-1">
              <select
                value={query.facility}
                onChange={(e) => patch({ facility: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                <option value="all">Facility</option>
                {FACILITIES_LIST.map((fac) => (
                  <option key={fac} value={fac}>
                    {fac}
                  </option>
                ))}
              </select>
            </div>

            <div className="lg:col-span-1">
              <select
                value={query.protocol}
                onChange={(e) => patch({ protocol: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                <option value="all">Proto</option>
                <option value="UDP">UDP</option>
                <option value="TCP">TCP</option>
                <option value="HTTP">HTTP</option>
              </select>
            </div>

            <div className="lg:col-span-2">
              <select
                value={query.deviceType}
                onChange={(e) => patch({ deviceType: e.target.value })}
                data-testid="syslog-device-type-filter"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                <option value="all">All Device Types</option>
                <option value="firewall">Firewalls</option>
                <option value="router">Routers</option>
                <option value="switch">Switches</option>
                <option value="ids_waf">IDS / WAF</option>
                <option value="server">Linux / Unix Servers</option>
                <option value="container">Containers / Docker</option>
              </select>
            </div>
          </div>

          {/* ROW 4: QUICK TOGGLES + MATCHED VOLUME HISTOGRAM */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => patch({ alertsOnly: !query.alertsOnly })}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                  query.alertsOnly
                    ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                    : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                }`}
              >
                <Filter className="w-3.5 h-3.5" />
                Alerts Only
              </button>

              <button
                type="button"
                data-testid="syslog-ioc-only-filter"
                onClick={() => patch({ iocOnly: !query.iocOnly })}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                  query.iocOnly
                    ? 'bg-amber-500/20 border-amber-500/40 text-amber-200'
                    : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                }`}
              >
                <Database className="w-3.5 h-3.5" />
                IOC Hits{iocMatchesCount > 0 ? ` (${iocMatchesCount})` : ''}
              </button>

              <span className="text-xs text-slate-400 pl-1">
                Showing <strong className="text-slate-100">{visibleCount}</strong> of{' '}
                <strong className="text-emerald-300">{matchedCount.toLocaleString()}</strong> matched events
              </span>
            </div>

            {histogram.length > 0 && (
              <div className="flex items-center gap-2.5 bg-slate-950/75 border border-slate-800 rounded-lg px-3 py-1.5">
                <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-slate-500 shrink-0">
                  <BarChart3 className="w-3 h-3 text-emerald-400" />
                  <span>{formatBucketTime(histogram[0].startMs)}</span>
                </div>
                <div className="flex items-end gap-0.5 h-6 w-44 sm:w-56">
                  {histogram.map((b, i) => {
                    const pct = b.count > 0 ? Math.max(14, Math.round((b.count / maxBucketCount) * 100)) : 4;
                    const hasAlert = b.alertCount > 0;
                    return (
                      <div
                        key={`hb-${i}`}
                        title={`${formatBucketTime(b.startMs)} – ${formatBucketTime(b.endMs)}: ${b.count} events (${b.alertCount} alerts)`}
                        style={{ height: `${pct}%` }}
                        className={`flex-1 rounded-t-sm transition-all ${
                          b.count === 0
                            ? 'bg-slate-800/60'
                            : hasAlert
                            ? 'bg-rose-500/85'
                            : 'bg-emerald-500/75'
                        }`}
                      />
                    );
                  })}
                </div>
                <span className="text-[10px] font-mono text-slate-500 shrink-0">
                  {formatBucketTime(histogram[histogram.length - 1].endMs)}
                </span>
              </div>
            )}
          </div>

          {/* ROW 5: SAVED LOG QUERIES */}
          <div className="flex flex-wrap items-center gap-2 pt-2.5 border-t border-slate-800/80 text-xs">
            <span className="inline-flex items-center gap-1 text-slate-500 font-semibold">
              <Bookmark className="w-3.5 h-3.5 text-emerald-400" />
              Saved Queries:
            </span>
            {savedQueries.map((q) => (
              <div
                key={q.id}
                className="inline-flex items-center rounded-lg bg-slate-950 border border-slate-800 overflow-hidden"
              >
                <button
                  type="button"
                  data-testid={`saved-query-${q.id}`}
                  onClick={() => onApplySavedQuery(q)}
                  title={q.description || 'Apply saved advanced log query'}
                  className="px-2.5 py-1 text-slate-300 hover:text-emerald-300 hover:bg-slate-900 transition-colors inline-flex items-center gap-1.5"
                >
                  <span>{q.name}</span>
                  {q.filters.regex && (
                    <span className="text-[9px] font-mono px-1 rounded bg-emerald-500/15 text-emerald-400">
                      /re/
                    </span>
                  )}
                  {q.filters.timePreset && q.filters.timePreset !== 'all' && (
                    <span className="text-[9px] font-mono px-1 rounded bg-sky-500/15 text-sky-400">
                      {q.filters.timePreset}
                    </span>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => onDeleteSavedQuery(q.id, q.name)}
                  aria-label={`Delete saved query ${q.name}`}
                  className="px-1.5 py-1 text-slate-500 hover:text-rose-400 hover:bg-slate-900 border-l border-slate-800"
                >
                  ×
                </button>
              </div>
            ))}
            {showSaveBox ? (
              <div className="inline-flex items-center gap-1.5">
                <input
                  type="text"
                  data-testid="save-query-name-input"
                  value={saveName}
                  onChange={(e) => setSaveName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleSaveSubmit();
                    }
                  }}
                  placeholder="Query name..."
                  className="px-2.5 py-1 rounded-lg bg-slate-950 border border-emerald-500/40 text-xs text-slate-100 focus:outline-none w-44"
                />
                <button
                  type="button"
                  data-testid="confirm-save-query-btn"
                  onClick={() => void handleSaveSubmit()}
                  className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
                >
                  Save
                </button>
                <button
                  type="button"
                  onClick={() => setShowSaveBox(false)}
                  className="px-2 py-1 rounded-lg bg-slate-800 text-slate-400 hover:text-slate-200"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                data-testid="open-save-query-btn"
                onClick={() => setShowSaveBox(true)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-dashed border-slate-700 text-slate-300 transition-colors"
              >
                <Plus className="w-3 h-3 text-emerald-400" />
                Save Advanced Query
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
