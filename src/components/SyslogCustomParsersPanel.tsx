import React, { useState, useEffect, useMemo } from 'react';
import {
  Braces,
  Play,
  Plus,
  Pencil,
  Trash2,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Sparkles,
  Send,
  RefreshCw,
  Search,
  ChevronDown,
  ChevronRight,
  Sliders,
  Code2,
} from 'lucide-react';
import { useToast } from './Toast';

export type CustomParserSyntax = 'grok' | 'regex';
export type SyslogDeviceType = 'firewall' | 'router' | 'switch' | 'ids_waf' | 'server' | 'container' | 'unknown';
export type NormalizedSecurityAction =
  | 'allow'
  | 'deny'
  | 'drop'
  | 'block'
  | 'alert'
  | 'auth_fail'
  | 'auth_ok'
  | 'privesc'
  | 'config_change'
  | 'other';

export interface CustomParserFieldMappings {
  srcIp?: string;
  dstIp?: string;
  srcPort?: string;
  dstPort?: string;
  netProto?: string;
  action?: string;
  hostname?: string;
  appName?: string;
}

export interface SyslogCustomParser {
  id: string;
  name: string;
  description: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  syntax: CustomParserSyntax;
  pattern: string;
  matchFilter: string;
  defaultAction: NormalizedSecurityAction;
  fieldMappings: CustomParserFieldMappings;
  sampleLog: string;
  priority: number;
  enabled: boolean;
  matchCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
}

export interface GrokTokenDefinition {
  name: string;
  regex: string;
  description: string;
  exampleUsage: string;
}

export interface CustomParserTemplate {
  id: string;
  label: string;
  vendor: string;
  deviceType: SyslogDeviceType;
  syntax: CustomParserSyntax;
  name: string;
  description: string;
  matchFilter: string;
  defaultAction: NormalizedSecurityAction;
  pattern: string;
  fieldMappings: CustomParserFieldMappings;
  sampleLog: string;
}

interface CustomParserTestResult {
  valid: boolean;
  matched: boolean;
  error?: string;
  compiledRegex?: string;
  durationMs: number;
  extractedFields: Record<string, string>;
  normalizedTelemetry: {
    deviceType: SyslogDeviceType;
    vendor: string;
    action: NormalizedSecurityAction;
    srcIp: string | null;
    dstIp: string | null;
    srcPort: number | null;
    dstPort: number | null;
    netProto: string | null;
  } | null;
  hostnameOverride: string | null;
  appNameOverride: string | null;
  preFilterPassed: boolean;
}

interface SyslogCustomParsersPanelProps {
  parsers: SyslogCustomParser[];
  grokPatterns: GrokTokenDefinition[];
  templates: CustomParserTemplate[];
  loading: boolean;
  initialSampleLog?: string | null;
  onClearInitialSampleLog?: () => void;
  onParsersChanged: () => void;
  onSendSampleToLiveSiem: (rawLog: string) => Promise<void>;
}

const DEVICE_TYPE_OPTIONS: Array<{ value: SyslogDeviceType; label: string }> = [
  { value: 'firewall', label: 'Firewall' },
  { value: 'router', label: 'Router' },
  { value: 'switch', label: 'Switch' },
  { value: 'ids_waf', label: 'IDS / WAF' },
  { value: 'server', label: 'Linux / Unix Server' },
  { value: 'container', label: 'Container / Docker' },
  { value: 'unknown', label: 'Generic Appliance' },
];

const ACTION_OPTIONS: Array<{ value: NormalizedSecurityAction; label: string }> = [
  { value: 'deny', label: 'Deny' },
  { value: 'drop', label: 'Drop' },
  { value: 'block', label: 'Block' },
  { value: 'allow', label: 'Allow' },
  { value: 'alert', label: 'Alert' },
  { value: 'auth_fail', label: 'Auth Failure' },
  { value: 'auth_ok', label: 'Auth Success' },
  { value: 'privesc', label: 'Privilege Escalation' },
  { value: 'config_change', label: 'Config Change' },
  { value: 'other', label: 'Other' },
];

const DEVICE_BADGE_MAP: Record<string, string> = {
  firewall: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  router: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  switch: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  ids_waf: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  server: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  container: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35',
  unknown: 'bg-slate-800 text-slate-300 border-slate-700',
};

const EMPTY_DRAFT = {
  name: '',
  description: '',
  vendor: '',
  deviceType: 'firewall' as SyslogDeviceType,
  syntax: 'grok' as CustomParserSyntax,
  pattern: '',
  matchFilter: '',
  defaultAction: 'deny' as NormalizedSecurityAction,
  fieldMappings: {
    srcIp: '',
    dstIp: '',
    srcPort: '',
    dstPort: '',
    netProto: '',
    action: '',
    hostname: '',
    appName: '',
  },
  sampleLog: '',
  priority: 50,
  enabled: true,
};

export default function SyslogCustomParsersPanel({
  parsers,
  grokPatterns,
  templates,
  loading,
  initialSampleLog,
  onClearInitialSampleLog,
  onParsersChanged,
  onSendSampleToLiveSiem,
}: SyslogCustomParsersPanelProps) {
  const { addToast } = useToast();

  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState(EMPTY_DRAFT);
  const [showFieldMappings, setShowFieldMappings] = useState(false);
  const [showGrokRef, setShowGrokRef] = useState(false);
  const [showCompiledRegex, setShowCompiledRegex] = useState(false);

  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [ingestingSample, setIngestingSample] = useState(false);
  const [testResult, setTestResult] = useState<CustomParserTestResult | null>(null);

  const [searchFilter, setSearchFilter] = useState('');
  const [syntaxFilter, setSyntaxFilter] = useState<'all' | 'grok' | 'regex'>('all');

  useEffect(() => {
    if (initialSampleLog) {
      setEditingId(null);
      setDraft({
        ...EMPTY_DRAFT,
        name: 'Custom Appliance Log Parser',
        vendor: 'Specialized Appliance',
        sampleLog: initialSampleLog,
      });
      setTestResult(null);
      onClearInitialSampleLog?.();
    }
  }, [initialSampleLog, onClearInitialSampleLog]);

  const filteredParsers = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    return parsers.filter((p) => {
      if (syntaxFilter !== 'all' && p.syntax !== syntaxFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.vendor.toLowerCase().includes(q) ||
        p.pattern.toLowerCase().includes(q) ||
        p.matchFilter.toLowerCase().includes(q)
      );
    });
  }, [parsers, searchFilter, syntaxFilter]);

  const cleanFieldMappingsForApi = (raw: typeof draft.fieldMappings): CustomParserFieldMappings => {
    const cleaned: CustomParserFieldMappings = {};
    (Object.keys(raw) as Array<keyof CustomParserFieldMappings>).forEach((key) => {
      const val = (raw[key] || '').trim();
      if (val) cleaned[key] = val;
    });
    return cleaned;
  };

  const runLiveTest = async (overrideDraft?: typeof draft) => {
    const target = overrideDraft || draft;
    if (!target.pattern.trim()) {
      addToast('Enter a Grok or Regex pattern before testing.', 'error');
      return;
    }
    if (!target.sampleLog.trim()) {
      addToast('Paste a sample syslog line to test the parser against.', 'error');
      return;
    }
    setTesting(true);
    try {
      const res = await fetch('/api/siem/syslog/parsers/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          syntax: target.syntax,
          pattern: target.pattern,
          matchFilter: target.matchFilter,
          vendor: target.vendor || 'Custom Appliance',
          deviceType: target.deviceType,
          defaultAction: target.defaultAction,
          fieldMappings: cleanFieldMappingsForApi(target.fieldMappings),
          sampleLog: target.sampleLog,
        }),
      });
      const data: CustomParserTestResult = await res.json();
      setTestResult(data);
    } catch {
      addToast('Network error running parser sandbox test.', 'error');
    } finally {
      setTesting(false);
    }
  };

  const handleLoadTemplate = (tpl: CustomParserTemplate) => {
    setEditingId(null);
    const nextDraft = {
      name: tpl.name,
      description: tpl.description,
      vendor: tpl.vendor,
      deviceType: tpl.deviceType,
      syntax: tpl.syntax,
      pattern: tpl.pattern,
      matchFilter: tpl.matchFilter,
      defaultAction: tpl.defaultAction,
      fieldMappings: {
        srcIp: tpl.fieldMappings.srcIp || '',
        dstIp: tpl.fieldMappings.dstIp || '',
        srcPort: tpl.fieldMappings.srcPort || '',
        dstPort: tpl.fieldMappings.dstPort || '',
        netProto: tpl.fieldMappings.netProto || '',
        action: tpl.fieldMappings.action || '',
        hostname: tpl.fieldMappings.hostname || '',
        appName: tpl.fieldMappings.appName || '',
      },
      sampleLog: tpl.sampleLog,
      priority: 50,
      enabled: true,
    };
    setDraft(nextDraft);
    runLiveTest(nextDraft);
  };

  const handleLoadExisting = (parser: SyslogCustomParser, forEdit: boolean) => {
    setEditingId(forEdit ? parser.id : null);
    const nextDraft = {
      name: parser.name,
      description: parser.description,
      vendor: parser.vendor,
      deviceType: parser.deviceType,
      syntax: parser.syntax,
      pattern: parser.pattern,
      matchFilter: parser.matchFilter,
      defaultAction: parser.defaultAction,
      fieldMappings: {
        srcIp: parser.fieldMappings.srcIp || '',
        dstIp: parser.fieldMappings.dstIp || '',
        srcPort: parser.fieldMappings.srcPort || '',
        dstPort: parser.fieldMappings.dstPort || '',
        netProto: parser.fieldMappings.netProto || '',
        action: parser.fieldMappings.action || '',
        hostname: parser.fieldMappings.hostname || '',
        appName: parser.fieldMappings.appName || '',
      },
      sampleLog: parser.sampleLog,
      priority: parser.priority,
      enabled: parser.enabled,
    };
    setDraft(nextDraft);
    if (parser.sampleLog.trim()) {
      runLiveTest(nextDraft);
    } else {
      setTestResult(null);
    }
  };

  const handleInsertGrokToken = (usage: string) => {
    setDraft((prev) => ({
      ...prev,
      syntax: 'grok',
      pattern: prev.pattern ? `${prev.pattern}${prev.pattern.endsWith(' ') ? '' : ' '}${usage}` : usage,
    }));
  };

  const handleSaveParser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft.name.trim() || !draft.vendor.trim() || !draft.pattern.trim()) {
      addToast('Parser name, vendor label, and pattern expression are required.', 'error');
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: draft.name.trim(),
        description: draft.description.trim(),
        vendor: draft.vendor.trim(),
        deviceType: draft.deviceType,
        syntax: draft.syntax,
        pattern: draft.pattern.trim(),
        matchFilter: draft.matchFilter.trim(),
        defaultAction: draft.defaultAction,
        fieldMappings: cleanFieldMappingsForApi(draft.fieldMappings),
        sampleLog: draft.sampleLog.trim(),
        priority: Number(draft.priority) || 50,
        enabled: draft.enabled,
      };

      const url = editingId
        ? `/api/siem/syslog/parsers/${encodeURIComponent(editingId)}`
        : '/api/siem/syslog/parsers';
      const method = editingId ? 'PATCH' : 'POST';

      const res = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to save custom parser.', 'error');
        return;
      }

      addToast(
        editingId
          ? `Updated custom parser "${data.parser.name}".`
          : `Saved custom parser "${data.parser.name}" — active on live syslog ingestion.`,
        'success'
      );
      setEditingId(null);
      setDraft(EMPTY_DRAFT);
      setTestResult(null);
      onParsersChanged();
    } catch {
      addToast('Network error saving custom parser.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleParser = async (parser: SyslogCustomParser) => {
    try {
      const res = await fetch(`/api/siem/syslog/parsers/${encodeURIComponent(parser.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !parser.enabled }),
      });
      const data = await res.json();
      if (!res.ok) {
        addToast(data.error || 'Failed to toggle custom parser.', 'error');
        return;
      }
      onParsersChanged();
      addToast(`${data.parser.enabled ? 'Enabled' : 'Disabled'} parser "${data.parser.name}".`, 'info');
    } catch {
      addToast('Network error toggling custom parser.', 'error');
    }
  };

  const handleDeleteParser = async (parser: SyslogCustomParser) => {
    try {
      const res = await fetch(`/api/siem/syslog/parsers/${encodeURIComponent(parser.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        addToast('Failed to delete custom parser.', 'error');
        return;
      }
      if (editingId === parser.id) {
        setEditingId(null);
        setDraft(EMPTY_DRAFT);
        setTestResult(null);
      }
      onParsersChanged();
      addToast(`Deleted custom parser "${parser.name}".`, 'info');
    } catch {
      addToast('Network error deleting custom parser.', 'error');
    }
  };

  const handleIngestSample = async () => {
    if (!draft.sampleLog.trim()) {
      addToast('Enter a sample raw syslog message first.', 'error');
      return;
    }
    setIngestingSample(true);
    try {
      await onSendSampleToLiveSiem(draft.sampleLog.trim());
      setTimeout(() => onParsersChanged(), 300);
    } finally {
      setIngestingSample(false);
    }
  };

  const quickGrokChips = [
    '%{IPV4:src_ip}',
    '%{PORT:src_port}',
    '%{IPV4:dst_ip}',
    '%{PORT:dst_port}',
    '%{PROTO:proto}',
    '%{FW_ACTION:action}',
    '%{IFACE:in_iface}',
    '%{USER:user}',
    '%{HOSTNAME:hostname}',
    '%{INT:bytes}',
    '%{WORD:policy}',
    '%{DATA:detail}',
  ];

  return (
    <div data-testid="syslog-parsers-panel" className="space-y-5">
      {/* Starter Templates Strip */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-indigo-400" />
              Specialized Firewall &amp; Router Parser Templates (Grok &amp; Named Regex)
            </h3>
            <p className="text-xs text-slate-400">
              Load a vendor template into the sandbox to inspect, customize, test live, or save custom extraction pipelines that feed directly into SIEM correlation.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setEditingId(null);
              setDraft(EMPTY_DRAFT);
              setTestResult(null);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            New Blank Parser
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {templates.map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              data-testid={`parser-template-${tpl.id}`}
              onClick={() => handleLoadTemplate(tpl)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-indigo-500/45 text-xs text-slate-200 transition-colors"
            >
              <span
                className={`px-1.5 py-0.5 rounded font-mono text-[9px] uppercase font-bold ${
                  tpl.syntax === 'grok'
                    ? 'bg-indigo-500/20 text-indigo-300'
                    : 'bg-amber-500/20 text-amber-300'
                }`}
              >
                {tpl.syntax}
              </span>
              {tpl.label}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Builder + Live Sandbox Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Parser Builder Form */}
        <form
          onSubmit={handleSaveParser}
          className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Braces className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                {editingId ? 'Edit Custom Log Parser' : 'Create Custom Regex / Grok Parser'}
              </h3>
            </div>

            <div className="inline-flex rounded-lg bg-slate-950 p-0.5 border border-slate-800">
              <button
                type="button"
                data-testid="parser-syntax-grok"
                onClick={() => setDraft((d) => ({ ...d, syntax: 'grok' }))}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors ${
                  draft.syntax === 'grok'
                    ? 'bg-indigo-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Grok Pattern
              </button>
              <button
                type="button"
                data-testid="parser-syntax-regex"
                onClick={() => setDraft((d) => ({ ...d, syntax: 'regex' }))}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors ${
                  draft.syntax === 'regex'
                    ? 'bg-amber-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                ECMA Regex
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Parser Name *</span>
              <input
                type="text"
                required
                data-testid="custom-parser-name-input"
                value={draft.name}
                onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))}
                placeholder="e.g., Juniper SRX RT_FLOW Deny"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Vendor / Appliance Label *</span>
              <input
                type="text"
                required
                data-testid="custom-parser-vendor-input"
                value={draft.vendor}
                onChange={(e) => setDraft((d) => ({ ...d, vendor: e.target.value }))}
                placeholder="e.g., Juniper SRX, WatchGuard, Huawei USG"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Device Type</span>
              <select
                value={draft.deviceType}
                onChange={(e) => setDraft((d) => ({ ...d, deviceType: e.target.value as SyslogDeviceType }))}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                {DEVICE_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Default Security Action</span>
              <select
                value={draft.defaultAction}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, defaultAction: e.target.value as NormalizedSecurityAction }))
                }
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                {ACTION_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Priority (Lower runs first)</span>
              <input
                type="number"
                min={1}
                max={1000}
                value={draft.priority}
                onChange={(e) => setDraft((d) => ({ ...d, priority: Number(e.target.value) || 50 }))}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block space-y-1">
              <span className="text-xs text-slate-400">
                Fast Pre-Filter Keyword <span className="text-slate-500">(optional, recommended)</span>
              </span>
              <input
                type="text"
                data-testid="custom-parser-filter-input"
                value={draft.matchFilter}
                onChange={(e) => setDraft((d) => ({ ...d, matchFilter: e.target.value }))}
                placeholder="e.g., RT_FLOW_SESSION_ or snwlid="
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs text-slate-400">Description</span>
              <input
                type="text"
                value={draft.description}
                onChange={(e) => setDraft((d) => ({ ...d, description: e.target.value }))}
                placeholder="Notes on appliance firmware or log format..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-300 font-medium">
                {draft.syntax === 'grok'
                  ? 'Grok Pattern Expression * (use %{TOKEN:field_name})'
                  : 'ECMA Regex Pattern * (use named groups (?<src_ip>...))'}
              </span>
              {draft.syntax === 'grok' && (
                <button
                  type="button"
                  onClick={() => setShowGrokRef((v) => !v)}
                  className="text-[11px] text-indigo-300 hover:text-indigo-200 underline"
                >
                  {showGrokRef ? 'Hide Full Grok Dictionary' : `View All ${grokPatterns.length} Grok Tokens`}
                </button>
              )}
            </div>

            <textarea
              rows={4}
              required
              data-testid="custom-parser-pattern-input"
              value={draft.pattern}
              onChange={(e) => setDraft((d) => ({ ...d, pattern: e.target.value }))}
              placeholder={
                draft.syntax === 'grok'
                  ? 'e.g., session %{FW_ACTION:action} %{IPV4:src_ip}/%{PORT:src_port}->%{IPV4:dst_ip}/%{PORT:dst_port} proto=%{PROTO:proto}'
                  : 'e.g., action=(?<action>\\w+).*?src=(?<src_ip>(?:\\d{1,3}\\.){3}\\d{1,3}):(?<src_port>\\d{1,5})'
              }
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-emerald-300 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500"
            />

            {draft.syntax === 'grok' && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[10px] uppercase tracking-wider text-slate-500 mr-1">Insert Token:</span>
                  {quickGrokChips.map((chip) => (
                    <button
                      key={chip}
                      type="button"
                      onClick={() => handleInsertGrokToken(chip)}
                      className="px-2 py-0.5 rounded bg-slate-950 hover:bg-indigo-500/20 border border-slate-800 hover:border-indigo-500/40 font-mono text-[10px] text-indigo-300 transition-colors"
                    >
                      {chip}
                    </button>
                  ))}
                </div>

                {showGrokRef && (
                  <div className="max-h-48 overflow-y-auto rounded-lg bg-slate-950 border border-slate-800 p-2.5 grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
                    {grokPatterns.map((tok) => (
                      <button
                        key={tok.name}
                        type="button"
                        onClick={() => handleInsertGrokToken(tok.exampleUsage)}
                        className="text-left p-1.5 rounded hover:bg-slate-900 border border-transparent hover:border-slate-800 transition-colors"
                      >
                        <div className="font-mono text-indigo-300 font-semibold">{tok.exampleUsage}</div>
                        <div className="text-[10px] text-slate-400">{tok.description}</div>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="border border-slate-800 rounded-lg bg-slate-950/60">
            <button
              type="button"
              onClick={() => setShowFieldMappings((v) => !v)}
              className="w-full px-3 py-2 flex items-center justify-between text-xs text-slate-300 hover:text-slate-100"
            >
              <span className="flex items-center gap-1.5 font-medium">
                <Sliders className="w-3.5 h-3.5 text-slate-400" />
                SIEM Canonical Field Mappings (optional — standard names auto-map)
              </span>
              {showFieldMappings ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
            {showFieldMappings && (
              <div className="px-3 pb-3 pt-1 border-t border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                {(
                  [
                    ['srcIp', 'Source IP group', 'src_ip'],
                    ['dstIp', 'Dest IP group', 'dst_ip'],
                    ['srcPort', 'Source Port group', 'src_port'],
                    ['dstPort', 'Dest Port group', 'dst_port'],
                    ['netProto', 'Protocol group', 'proto'],
                    ['action', 'Action group', 'action'],
                    ['hostname', 'Hostname override', 'hostname'],
                    ['appName', 'App Name override', 'app_name'],
                  ] as const
                ).map(([key, label, ph]) => (
                  <label key={key} className="block space-y-1">
                    <span className="text-[10px] text-slate-400">{label}</span>
                    <input
                      type="text"
                      value={draft.fieldMappings[key]}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          fieldMappings: { ...d.fieldMappings, [key]: e.target.value },
                        }))
                      }
                      placeholder={ph}
                      className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={draft.enabled}
                onChange={(e) => setDraft((d) => ({ ...d, enabled: e.target.checked }))}
                className="rounded border-slate-700 bg-slate-950 text-emerald-500"
              />
              Enable parser immediately on live UDP/TCP/HTTP ingestion
            </label>

            <div className="flex items-center gap-2">
              {editingId && (
                <button
                  type="button"
                  onClick={() => {
                    setEditingId(null);
                    setDraft(EMPTY_DRAFT);
                    setTestResult(null);
                  }}
                  className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 font-medium"
                >
                  Cancel Edit
                </button>
              )}
              <button
                type="submit"
                disabled={saving}
                data-testid="custom-parser-save-btn"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                {saving ? 'Saving...' : editingId ? 'Update Custom Parser' : 'Save Custom Parser'}
              </button>
            </div>
          </div>
        </form>

        {/* Right: Live Pattern Test Sandbox */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Code2 className="w-4 h-4 text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-100">Live Pattern Test Sandbox</h3>
            </div>
            <span className="text-[10px] font-mono text-slate-400">ReDoS-Safe Dry Run</span>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs text-slate-400">Sample Raw Firewall / Router Syslog Line</span>
            <textarea
              rows={4}
              data-testid="custom-parser-sample-input"
              value={draft.sampleLog}
              onChange={(e) => setDraft((d) => ({ ...d, sampleLog: e.target.value }))}
              placeholder='Paste a raw syslog frame (e.g., <14>Dec 17 11:15:02 jnpr-srx-01 RT_FLOW: ...)'
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
            />
          </label>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={testing}
              data-testid="custom-parser-test-btn"
              onClick={() => runLiveTest()}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {testing ? 'Evaluating...' : 'Test Pattern Live'}
            </button>
            <button
              type="button"
              disabled={ingestingSample || !draft.sampleLog.trim()}
              data-testid="custom-parser-ingest-btn"
              onClick={handleIngestSample}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition-colors disabled:opacity-40"
              title="Send this sample line into the live SIEM collector to test end-to-end ingestion & correlation"
            >
              <Send className="w-3.5 h-3.5" />
              {ingestingSample ? 'Sending...' : 'Ingest to SIEM'}
            </button>
          </div>

          {testResult ? (
            <div data-testid="custom-parser-test-result" className="space-y-3 flex-1">
              <div
                className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
                  !testResult.valid
                    ? 'bg-rose-500/10 border-rose-500/35 text-rose-200'
                    : testResult.matched
                      ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200'
                      : 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                }`}
              >
                {!testResult.valid ? (
                  <XCircle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" />
                ) : testResult.matched ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400 mt-0.5" />
                )}
                <div className="space-y-0.5 min-w-0">
                  <div className="font-semibold">
                    {!testResult.valid
                      ? 'Pattern Validation Failed'
                      : testResult.matched
                        ? `Matched (${Object.keys(testResult.extractedFields).length} fields extracted in ${testResult.durationMs}ms)`
                        : `No Match (${testResult.durationMs}ms)`}
                  </div>
                  {testResult.error && <div className="text-[11px] opacity-90">{testResult.error}</div>}
                </div>
              </div>

              {testResult.matched && testResult.normalizedTelemetry && (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
                    Normalized SIEM Telemetry Preview
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${
                        DEVICE_BADGE_MAP[testResult.normalizedTelemetry.deviceType] || DEVICE_BADGE_MAP.unknown
                      }`}
                    >
                      {testResult.normalizedTelemetry.vendor} ({testResult.normalizedTelemetry.deviceType})
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] uppercase text-amber-300">
                      action: {testResult.normalizedTelemetry.action}
                    </span>
                    {(testResult.normalizedTelemetry.srcIp || testResult.normalizedTelemetry.dstIp) && (
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-emerald-300">
                        {testResult.normalizedTelemetry.srcIp || '?'}
                        {testResult.normalizedTelemetry.srcPort ? `:${testResult.normalizedTelemetry.srcPort}` : ''} →{' '}
                        {testResult.normalizedTelemetry.dstIp || '?'}
                        {testResult.normalizedTelemetry.dstPort ? `:${testResult.normalizedTelemetry.dstPort}` : ''}
                        {testResult.normalizedTelemetry.netProto ? ` (${testResult.normalizedTelemetry.netProto})` : ''}
                      </span>
                    )}
                  </div>
                </div>
              )}

              {testResult.matched && Object.keys(testResult.extractedFields).length > 0 && (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
                    Extracted Named Capture Groups
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-48 overflow-y-auto">
                    {Object.entries(testResult.extractedFields).map(([k, v]) => (
                      <div
                        key={k}
                        className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-slate-900 border border-slate-800/80 text-[11px] font-mono"
                      >
                        <span className="text-indigo-300 truncate">{k}</span>
                        <span className="text-slate-100 truncate" title={v}>
                          {v}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {testResult.compiledRegex && (
                <div className="border border-slate-800 rounded-lg bg-slate-950">
                  <button
                    type="button"
                    onClick={() => setShowCompiledRegex((v) => !v)}
                    className="w-full px-3 py-1.5 flex items-center justify-between text-[11px] text-slate-400 hover:text-slate-200"
                  >
                    <span>Compiled Regex Preview</span>
                    {showCompiledRegex ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  </button>
                  {showCompiledRegex && (
                    <pre className="px-3 pb-2.5 text-[10px] font-mono text-slate-400 whitespace-pre-wrap break-all border-t border-slate-800 pt-2">
                      {testResult.compiledRegex}
                    </pre>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center p-6 rounded-lg bg-slate-950/60 border border-dashed border-slate-800 text-center space-y-1.5">
              <Braces className="w-7 h-7 text-slate-600" />
              <div className="text-xs font-medium text-slate-300">Ready to validate custom formats</div>
              <p className="text-[11px] text-slate-500 max-w-xs">
                Pick a specialized appliance template above or enter your own Grok / named-group Regex and click{' '}
                <strong className="text-slate-300">Test Pattern Live</strong>.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Saved Custom Parsers Library */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Active Custom Parsers Pipeline ({parsers.filter((p) => p.enabled).length} enabled / {parsers.length} total)
            </h3>
            <p className="text-xs text-slate-400">
              Evaluated in priority order ahead of generic syslog heuristics. Extracted 5-tuple and action fields feed directly into Cross-Source Correlation and Automated Alerts.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Filter parsers..."
                className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <select
              value={syntaxFilter}
              onChange={(e) => setSyntaxFilter(e.target.value as 'all' | 'grok' | 'regex')}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">All Syntaxes</option>
              <option value="grok">Grok Only</option>
              <option value="regex">Regex Only</option>
            </select>

            <button
              type="button"
              onClick={onParsersChanged}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>

        {filteredParsers.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400 bg-slate-950/60 rounded-lg border border-slate-800">
            No custom parsers match the current filter.
          </div>
        ) : (
          <div data-testid="custom-parsers-list" className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {filteredParsers.map((parser) => (
              <div
                key={parser.id}
                data-testid="custom-parser-card"
                className={`p-4 rounded-xl border transition-colors space-y-2.5 ${
                  parser.enabled
                    ? 'bg-slate-950 border-slate-800 hover:border-slate-700'
                    : 'bg-slate-950/40 border-slate-800/60 opacity-70'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs font-semibold text-slate-100">{parser.name}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded font-mono text-[9px] uppercase font-bold ${
                          parser.syntax === 'grok'
                            ? 'bg-indigo-500/20 text-indigo-300'
                            : 'bg-amber-500/20 text-amber-300'
                        }`}
                      >
                        {parser.syntax}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded border text-[9px] font-semibold ${
                          DEVICE_BADGE_MAP[parser.deviceType] || DEVICE_BADGE_MAP.unknown
                        }`}
                      >
                        {parser.vendor}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[9px] text-slate-400">
                        P{parser.priority}
                      </span>
                    </div>
                    {parser.description && (
                      <p className="text-[11px] text-slate-400 line-clamp-2">{parser.description}</p>
                    )}
                  </div>

                  <button
                    type="button"
                    onClick={() => handleToggleParser(parser)}
                    className={`px-2 py-1 rounded-md text-[10px] font-semibold border shrink-0 transition-colors ${
                      parser.enabled
                        ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/25'
                        : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {parser.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </div>

                <div className="p-2 rounded bg-slate-900/90 border border-slate-800 font-mono text-[10px] text-emerald-300/90 break-all line-clamp-2">
                  {parser.pattern}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <div className="flex flex-wrap items-center gap-2 text-slate-400 font-mono">
                    {parser.matchFilter && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] text-sky-300">
                        filter: {parser.matchFilter}
                      </span>
                    )}
                    <span className="text-[10px]">
                      hits: <strong className="text-slate-200">{parser.matchCount}</strong>
                    </span>
                    {parser.lastMatchedAt && (
                      <span className="text-[10px] text-slate-500">
                        last: {new Date(parser.lastMatchedAt).toLocaleTimeString()}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleLoadExisting(parser, false)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-sky-300"
                    >
                      <Play className="w-3 h-3" />
                      Test
                    </button>
                    <button
                      type="button"
                      onClick={() => handleLoadExisting(parser, true)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-slate-200"
                    >
                      <Pencil className="w-3 h-3" />
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteParser(parser)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-rose-950/70 border border-slate-800 hover:border-rose-500/40 text-[10px] text-slate-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3 h-3" />
                      Delete
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
