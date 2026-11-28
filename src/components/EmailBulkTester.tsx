import React, { useMemo, useState } from 'react';
import {
  Layers,
  Play,
  Loader2,
  Upload,
  Download,
  CheckCircle,
  XCircle,
  ShieldAlert,
  HelpCircle,
  AlertTriangle,
  Search,
  ChevronDown,
  ChevronUp,
  Mail,
  FileText,
  Trash2,
  ShieldCheck,
  Server,
  Globe,
  Filter,
  X,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import {
  EmailBulkRiskChart,
  BulkChartFilter,
  itemMatchesChartFilter,
} from './EmailBulkRiskChart';
import { getRemediationTipsForItem } from '../utils/emailRemediation';
import { EmailRemediationTips } from './EmailRemediationTips';

type BulkInputMode = 'auto' | 'addresses' | 'headers';

interface ParsedQueueItem {
  type: 'address' | 'headers';
  content: string;
  preview: string;
}

interface BulkResultItem {
  id: string;
  itemType: 'address' | 'headers';
  inputTarget: string;
  domain: string;
  subject: string;
  from: Array<{ address: string; name?: string }>;
  headers: Record<string, any>;
  authResults: {
    spf: { status: string; details: string };
    dkim: { status: string; details: string };
    dmarc: { status: string; details: string };
  };
  alignment: {
    headerFromDomain: string;
    envelopeFromDomain: string;
    dkimSigningDomain: string;
    spfAligned: boolean | null;
    dkimAligned: boolean | null;
    dmarcPolicy: string | null;
  };
  dmarcRecord: string | null;
  spfRecord: string | null;
  dkimRecord: string | null;
  dkimSelector: string;
  dkimDomain: string;
  spfDomain: string;
  dmarcDomain: string;
  mxRecords: Array<{ exchange: string; priority: number }>;
  spfQualifier: string | null;
  checkedIp: string | null;
  blacklistedOn: string[];
  securityScore: number | null;
  warnings: string[];
  statusTier: 'pass' | 'partial' | 'fail';
  durationMs: number;
  error?: string;
}

interface BulkSummary {
  total: number;
  passed: number;
  partial: number;
  failed: number;
  averageScore: number;
  totalDurationMs: number;
}

const SAMPLE_ADDRESSES = [
  'security@google.com',
  'support@github.com',
  'postmaster@cloudflare.com',
  'admin@openai.com',
  'noreply@example.com',
].join('\n');

const SAMPLE_HEADERS = [
  [
    'Return-Path: <bounce@google.com>',
    'Authentication-Results: mx.receiver.test;',
    '  dkim=pass header.i=@google.com header.s=20230601;',
    '  spf=pass smtp.mailfrom=bounce@google.com;',
    '  dmarc=pass header.from=google.com',
    'DKIM-Signature: v=1; a=rsa-sha256; d=google.com; s=20230601; h=from:subject; bh=abc; b=xyz',
    'From: Security Alert <security@google.com>',
    'Subject: Verified Google Security Notification',
  ].join('\n'),
  '---',
  [
    'Return-Path: <bounce@external-mailer.example>',
    'Authentication-Results: mx.receiver.test; spf=pass smtp.mailfrom=bounce@external-mailer.example; dkim=fail header.d=paypal.com; dmarc=fail header.from=paypal.com',
    'From: Billing <billing@paypal.com>',
    'Subject: Urgent Account Verification (Spoofed Alignment Test)',
  ].join('\n'),
  '---',
  [
    'Authentication-Results: mx.receiver.test; spf=none; dkim=none; dmarc=none',
    'From: user@example.com',
    'Subject: Unauthenticated Baseline Message',
  ].join('\n'),
].join('\n');

function looksLikeHeaderBlock(text: string): boolean {
  return /^(authentication-results|arc-authentication-results|received-spf|dkim-signature|return-path|received|message-id|mime-version|from|subject|to|reply-to)\s*:/im.test(
    text
  );
}

function splitHeaderBlocks(text: string): string[] {
  // Split on explicit --- or === delimiter lines first
  const delimiterSplit = text
    .split(/^\s*(?:---+|\*\*\*+|===+)\s*$/m)
    .map((chunk) => chunk.trim())
    .filter(Boolean);

  const blocks: string[] = [];
  for (const chunk of delimiterSplit) {
    // Also support mbox-style "From <addr> <timestamp>" separators
    const mboxParts = chunk
      .split(/\n(?=From\s+\S+@\S+\s+)/)
      .map((p) => p.trim())
      .filter(Boolean);
    blocks.push(...mboxParts);
  }
  return blocks;
}

function parseBulkInput(raw: string, mode: BulkInputMode): ParsedQueueItem[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (mode === 'addresses') {
    const tokens = trimmed
      .split(/[\n,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    const seen = new Set<string>();
    const items: ParsedQueueItem[] = [];
    for (const token of tokens) {
      const key = token.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      items.push({ type: 'address', content: token, preview: token });
      if (items.length >= 50) break;
    }
    return items;
  }

  if (mode === 'headers') {
    return splitHeaderBlocks(trimmed)
      .slice(0, 50)
      .map((block, idx) => {
        const subjMatch = block.match(/^subject\s*:\s*(.+)$/im);
        const fromMatch = block.match(/^from\s*:\s*(.+)$/im);
        const preview =
          subjMatch?.[1]?.trim() ||
          fromMatch?.[1]?.trim() ||
          `Header Block #${idx + 1}`;
        return { type: 'headers', content: block, preview };
      });
  }

  // Auto-detect mode
  const hasExplicitDelimiters = /^\s*(?:---+|\*\*\*+|===+)\s*$/m.test(trimmed);
  if (hasExplicitDelimiters) {
    const blocks = splitHeaderBlocks(trimmed);
    const results: ParsedQueueItem[] = [];
    const seenAddr = new Set<string>();

    for (const block of blocks) {
      if (looksLikeHeaderBlock(block)) {
        const subjMatch = block.match(/^subject\s*:\s*(.+)$/im);
        const fromMatch = block.match(/^from\s*:\s*(.+)$/im);
        results.push({
          type: 'headers',
          content: block,
          preview:
            fromMatch?.[1]?.trim() ||
            subjMatch?.[1]?.trim() ||
            `Header Block #${results.length + 1}`,
        });
      } else {
        const subTokens = block
          .split(/[\n,;]+/)
          .map((t) => t.trim())
          .filter(Boolean);
        for (const t of subTokens) {
          const k = t.toLowerCase();
          if (!seenAddr.has(k)) {
            seenAddr.add(k);
            results.push({ type: 'address', content: t, preview: t });
          }
        }
      }
      if (results.length >= 50) break;
    }
    return results.slice(0, 50);
  }

  if (looksLikeHeaderBlock(trimmed)) {
    return parseBulkInput(trimmed, 'headers');
  }
  return parseBulkInput(trimmed, 'addresses');
}

export const EmailBulkTester: React.FC = () => {
  const [inputMode, setInputMode] = useState<BulkInputMode>('auto');
  const [rawInput, setRawInput] = useState('');
  const [dkimSelectorsInput, setDkimSelectorsInput] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<BulkResultItem[]>([]);
  const [summary, setSummary] = useState<BulkSummary | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [tierFilter, setTierFilter] = useState<'all' | 'pass' | 'partial' | 'fail'>('all');
  const [chartFilter, setChartFilter] = useState<BulkChartFilter>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [showRawHeaders, setShowRawHeaders] = useState(false);

  const parsedQueue = useMemo(() => parseBulkInput(rawInput, inputMode), [rawInput, inputMode]);

  const queueCounts = useMemo(() => {
    const addresses = parsedQueue.filter((i) => i.type === 'address').length;
    const headers = parsedQueue.filter((i) => i.type === 'headers').length;
    return { total: parsedQueue.length, addresses, headers };
  }, [parsedQueue]);

  const filteredResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return results.filter((item) => {
      if (tierFilter !== 'all' && item.statusTier !== tierFilter) return false;
      if (chartFilter && !itemMatchesChartFilter(item, chartFilter)) return false;
      if (!q) return true;
      return (
        item.inputTarget.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        item.subject.toLowerCase().includes(q) ||
        (item.checkedIp && item.checkedIp.includes(q))
      );
    });
  }, [results, tierFilter, chartFilter, searchQuery]);

  const handleSelectChartFilter = (next: BulkChartFilter) => {
    setChartFilter(next);
    if (next) {
      const firstMatch = results.find(
        (item) =>
          (tierFilter === 'all' || item.statusTier === tierFilter) &&
          itemMatchesChartFilter(item, next)
      );
      const currentSelected = selectedId ? results.find((r) => r.id === selectedId) : undefined;
      if (firstMatch && (!currentSelected || !itemMatchesChartFilter(currentSelected, next))) {
        setSelectedId(firstMatch.id);
      }
    }
  };

  const selectedItem = useMemo(
    () => results.find((r) => r.id === selectedId) || null,
    [results, selectedId]
  );

  const handleBatchUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files: File[] = e.target.files ? Array.from(e.target.files) : [];
    if (files.length === 0) return;
    try {
      const contents = await Promise.all(
        files.slice(0, 25).map(
          (f) =>
            new Promise<string>((resolve) => {
              const reader = new FileReader();
              reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result.trim() : '');
              reader.onerror = () => resolve('');
              reader.readAsText(f);
            })
        )
      );
      const valid = contents.filter(Boolean);
      if (valid.length > 0) {
        const joined = valid.join('\n---\n');
        setRawInput((prev) => (prev.trim() ? `${prev.trim()}\n---\n${joined}` : joined));
      }
    } finally {
      e.target.value = '';
    }
  };

  const runBatchAudit = async () => {
    if (parsedQueue.length === 0) {
      setError('Paste at least one email address, domain, or RFC-822 header block first.');
      return;
    }
    setRunning(true);
    setError(null);
    setSelectedId(null);
    setChartFilter(null);
    setShowRawHeaders(false);

    try {
      const dkimSelectors = dkimSelectorsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      const res = await apiClient.post('/api/email-test/bulk', {
        items: parsedQueue.map((item) => ({ type: item.type, content: item.content })),
        dkimSelectors,
      });

      const list: BulkResultItem[] = Array.isArray(res.data?.results) ? res.data.results : [];
      setResults(list);
      setSummary(res.data?.summary || null);
      if (list.length > 0) {
        setSelectedId(list[0].id);
      }
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to execute bulk email security audit.');
    } finally {
      setRunning(false);
    }
  };

  const exportJson = () => {
    if (results.length === 0) return;
    const blob = new Blob([JSON.stringify({ summary, results }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `email-bulk-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    if (results.length === 0) return;
    const esc = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const headers = [
      'Target',
      'Mode',
      'Domain',
      'Checked IP',
      'DNSBL Blacklists',
      'SPF',
      'DKIM',
      'DMARC',
      'DMARC Policy',
      'MX Count',
      'Score',
      'Tier',
      'Warnings',
    ];
    const rows = results.map((r) => [
      esc(r.inputTarget),
      esc(r.itemType),
      esc(r.domain),
      esc(r.checkedIp || ''),
      esc((r.blacklistedOn || []).join('; ')),
      esc(r.authResults.spf.status),
      esc(r.authResults.dkim.status),
      esc(r.authResults.dmarc.status),
      esc(r.alignment?.dmarcPolicy || ''),
      esc(r.mxRecords?.length || 0),
      esc(r.securityScore ?? 0),
      esc(r.statusTier),
      esc(r.warnings.join(' | ')),
    ]);
    const csv = [headers.join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `email-bulk-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderStatusPill = (status: string) => {
    const s = (status || 'none').toLowerCase();
    if (s === 'pass') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 text-emerald-500 border border-emerald-500/20 text-[10px] font-mono font-bold uppercase">
          <CheckCircle size={11} /> pass
        </span>
      );
    }
    if (s === 'fail') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-red-500/10 text-red-500 border border-red-500/20 text-[10px] font-mono font-bold uppercase">
          <XCircle size={11} /> fail
        </span>
      );
    }
    if (s === 'softfail') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-amber-500/10 text-amber-500 border border-amber-500/20 text-[10px] font-mono font-bold uppercase">
          <ShieldAlert size={11} /> softfail
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-zinc-500/10 text-zinc-400 border border-zinc-500/20 text-[10px] font-mono font-bold uppercase">
        <HelpCircle size={11} /> {s}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Batch Input Configuration Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-blue-500/10 text-blue-500 rounded-xl shrink-0">
              <Layers size={20} />
            </div>
            <div>
              <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                Bulk Email &amp; Header Security Auditor
              </h3>
              <p className="text-xs text-zinc-500 mt-0.5">
                Paste a list of email addresses/domains for live DNS (SPF, DMARC, MX, DKIM) auditing, or paste multiple raw RFC-822 header blocks separated by <code className="px-1 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 font-mono">---</code>.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setInputMode('addresses');
                setRawInput(SAMPLE_ADDRESSES);
                setError(null);
              }}
              className="text-xs px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 font-medium transition-colors"
            >
              Sample Addresses
            </button>
            <button
              type="button"
              onClick={() => {
                setInputMode('headers');
                setRawInput(SAMPLE_HEADERS);
                setError(null);
              }}
              className="text-xs px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 font-medium transition-colors"
            >
              Sample Headers
            </button>
            <label className="cursor-pointer text-xs px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 font-medium flex items-center gap-1.5 transition-colors">
              <Upload size={13} />
              Upload .eml / .txt
              <input
                type="file"
                multiple
                accept=".eml,.txt,.csv,message/rfc822"
                onChange={handleBatchUpload}
                className="hidden"
              />
            </label>
          </div>
        </div>

        {/* Sub-mode + Optional DKIM Selectors */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-end">
          <div>
            <label className="block text-[11px] font-mono font-bold uppercase tracking-wider text-zinc-500 mb-1.5">
              Input Parsing Mode
            </label>
            <div className="inline-flex p-1 rounded-xl bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs font-medium">
              {([
                { id: 'auto', label: 'Auto-Detect' },
                { id: 'addresses', label: 'Email Addresses / Domains' },
                { id: 'headers', label: 'Raw Email Headers (---)' },
              ] as const).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setInputMode(tab.id)}
                  className={`px-3 py-1.5 rounded-lg transition-colors ${
                    inputMode === tab.id
                      ? 'bg-white dark:bg-zinc-800 text-blue-600 dark:text-blue-400 shadow-xs font-semibold'
                      : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-[11px] font-mono font-bold uppercase tracking-wider text-zinc-500 mb-1.5">
              DKIM Selectors to Probe (Optional, for Addresses/Domains)
            </label>
            <input
              type="text"
              value={dkimSelectorsInput}
              onChange={(e) => setDkimSelectorsInput(e.target.value)}
              placeholder="default, google, selector1, selector2, k1, s1, dkim"
              className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl px-3.5 py-2 text-xs font-mono focus:outline-none focus:border-blue-500 transition-colors"
            />
          </div>
        </div>

        {/* Batch Textarea */}
        <div className="space-y-2">
          <textarea
            rows={8}
            value={rawInput}
            onChange={(e) => setRawInput(e.target.value)}
            placeholder={
              inputMode === 'headers'
                ? 'Paste multiple raw email header blocks separated by --- on a new line...\n\nAuthentication-Results: mx.example.com; spf=pass ...\nFrom: sender@domain.com\n---\nAuthentication-Results: ...'
                : 'Paste multiple email addresses/domains (one per line or comma-separated), OR paste raw RFC-822 headers separated by ---'
            }
            className="w-full bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 text-xs font-mono leading-relaxed focus:outline-none focus:border-blue-500 transition-colors"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-zinc-500">
              <span className="px-2.5 py-1 rounded-lg bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-semibold text-zinc-700 dark:text-zinc-300">
                {queueCounts.total} / 50 queued
              </span>
              {queueCounts.addresses > 0 && (
                <span className="flex items-center gap-1 text-emerald-500">
                  <Mail size={12} /> {queueCounts.addresses} address{queueCounts.addresses === 1 ? '' : 'es'}
                </span>
              )}
              {queueCounts.headers > 0 && (
                <span className="flex items-center gap-1 text-blue-400">
                  <FileText size={12} /> {queueCounts.headers} header block{queueCounts.headers === 1 ? '' : 's'}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              {rawInput && (
                <button
                  type="button"
                  onClick={() => {
                    setRawInput('');
                    setResults([]);
                    setSummary(null);
                    setSelectedId(null);
                    setChartFilter(null);
                    setError(null);
                  }}
                  className="px-3.5 py-2 rounded-xl text-xs font-medium bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-600 dark:text-zinc-300 flex items-center gap-1.5 transition-colors"
                >
                  <Trash2 size={13} />
                  Clear
                </button>
              )}
              <button
                type="button"
                onClick={runBatchAudit}
                disabled={running || parsedQueue.length === 0}
                className="px-5 py-2 rounded-xl text-sm font-semibold bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-white dark:text-zinc-950 flex items-center gap-2 transition-colors shadow-sm"
              >
                {running ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
                {running ? `Auditing ${parsedQueue.length} items...` : `Run Batch Audit (${parsedQueue.length})`}
              </button>
            </div>
          </div>
        </div>

        {error && (
          <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/25 text-red-500 text-xs flex items-center gap-2">
            <AlertTriangle size={15} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Batch Summary + Filter Bar */}
      {summary && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl">
              <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Total Tested</div>
              <div className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100 mt-1">
                {summary.total}
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">{summary.totalDurationMs} ms</div>
            </div>
            <div className="p-4 bg-white dark:bg-zinc-900 border border-emerald-500/25 rounded-2xl">
              <div className="text-[10px] font-mono uppercase tracking-wider text-emerald-500">Strong / Pass</div>
              <div className="text-2xl font-bold font-mono text-emerald-500 mt-1">{summary.passed}</div>
            </div>
            <div className="p-4 bg-white dark:bg-zinc-900 border border-amber-500/25 rounded-2xl">
              <div className="text-[10px] font-mono uppercase tracking-wider text-amber-500">Partial / Warn</div>
              <div className="text-2xl font-bold font-mono text-amber-500 mt-1">{summary.partial}</div>
            </div>
            <div className="p-4 bg-white dark:bg-zinc-900 border border-red-500/25 rounded-2xl">
              <div className="text-[10px] font-mono uppercase tracking-wider text-red-500">Failed / Critical</div>
              <div className="text-2xl font-bold font-mono text-red-500 mt-1">{summary.failed}</div>
            </div>
            <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl col-span-2 sm:col-span-1">
              <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">Average Score</div>
              <div className="text-2xl font-bold font-mono text-blue-500 mt-1">{summary.averageScore}/100</div>
            </div>
          </div>

          {/* Risk Breakdown & Auth Outcomes Visualization */}
          <EmailBulkRiskChart
            results={results}
            chartFilter={chartFilter}
            onSelectChartFilter={handleSelectChartFilter}
          />

          {/* Filter & Export Controls */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {(['all', 'pass', 'partial', 'fail'] as const).map((tier) => (
                <button
                  key={tier}
                  type="button"
                  onClick={() => setTierFilter(tier)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold uppercase transition-colors ${
                    tierFilter === tier
                      ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200'
                  }`}
                >
                  {tier}
                </button>
              ))}
              <div className="relative ml-1">
                <Search size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter target or domain..."
                  className="pl-8 pr-3 py-1.5 text-xs bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-lg focus:outline-none focus:border-blue-500"
                />
              </div>
              {chartFilter && (
                <button
                  type="button"
                  onClick={() => setChartFilter(null)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-semibold bg-blue-500/10 text-blue-500 border border-blue-500/30 hover:bg-blue-500/20 transition-colors"
                >
                  <Filter size={12} />
                  <span>
                    {chartFilter.label} ({filteredResults.length})
                  </span>
                  <X size={12} />
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={exportCsv}
                className="px-3 py-1.5 rounded-lg text-xs font-mono font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 flex items-center gap-1.5 transition-colors"
              >
                <Download size={13} /> Export CSV
              </button>
              <button
                type="button"
                onClick={exportJson}
                className="px-3 py-1.5 rounded-lg text-xs font-mono font-semibold bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 flex items-center gap-1.5 transition-colors"
              >
                <Download size={13} /> Export JSON
              </button>
            </div>
          </div>

          {/* Results Table + Selected Inspector Split */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            {/* Table */}
            <div className="xl:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                      <th className="py-3 px-4">Target / Subject</th>
                      <th className="py-3 px-2.5">SPF</th>
                      <th className="py-3 px-2.5">DKIM</th>
                      <th className="py-3 px-2.5">DMARC</th>
                      <th className="py-3 px-2.5 text-right">Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
                    {filteredResults.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-10 text-center text-zinc-500">
                          No batch results match the current filter.
                        </td>
                      </tr>
                    ) : (
                      filteredResults.map((item) => {
                        const isSelected = selectedId === item.id;
                        const score = item.securityScore ?? 0;
                        return (
                          <tr
                            key={item.id}
                            onClick={() => {
                              setSelectedId(item.id);
                              setShowRawHeaders(false);
                            }}
                            className={`cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-blue-500/10'
                                : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                            }`}
                          >
                            <td className="py-3 px-4 max-w-[230px]">
                              <div className="flex items-center gap-2">
                                <span
                                  className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold uppercase shrink-0 ${
                                    item.itemType === 'headers'
                                      ? 'bg-blue-500/15 text-blue-400'
                                      : 'bg-emerald-500/15 text-emerald-400'
                                  }`}
                                >
                                  {item.itemType === 'headers' ? 'HDR' : 'DNS'}
                                </span>
                                <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                                  {item.inputTarget}
                                </span>
                              </div>
                              {(item.domain || (item.blacklistedOn && item.blacklistedOn.length > 0)) && (
                                <div className="text-[10px] font-mono text-zinc-500 truncate mt-0.5 pl-9 flex items-center gap-1.5">
                                  <span className="truncate">
                                    {item.domain}
                                    {item.warnings.length > 0 && ` • ${item.warnings.length} warning(s)`}
                                  </span>
                                  {item.blacklistedOn && item.blacklistedOn.length > 0 && (
                                    <span className="px-1 py-0.2 rounded bg-red-500/15 text-red-500 border border-red-500/30 text-[9px] font-bold uppercase shrink-0">
                                      DNSBL
                                    </span>
                                  )}
                                </div>
                              )}
                            </td>
                            <td className="py-3 px-2.5">{renderStatusPill(item.authResults.spf.status)}</td>
                            <td className="py-3 px-2.5">{renderStatusPill(item.authResults.dkim.status)}</td>
                            <td className="py-3 px-2.5">{renderStatusPill(item.authResults.dmarc.status)}</td>
                            <td className="py-3 px-2.5 text-right font-mono font-bold">
                              <span
                                className={
                                  score >= 70
                                    ? 'text-emerald-500'
                                    : score >= 35
                                      ? 'text-amber-500'
                                      : 'text-red-500'
                                }
                              >
                                {score}
                              </span>
                              <span className="text-zinc-500 font-normal">/100</span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Item Detail Panel */}
            <div className="xl:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
              {selectedItem ? (
                <>
                  <div className="flex items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-3">
                    <div className="min-w-0">
                      <div className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                        {selectedItem.itemType === 'headers' ? 'Header Block Inspection' : 'Domain DNS Posture'} • {selectedItem.durationMs}ms
                      </div>
                      <h4 className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 truncate mt-0.5">
                        {selectedItem.subject || selectedItem.inputTarget}
                      </h4>
                      <p className="text-xs font-mono text-zinc-500 truncate">
                        Target: {selectedItem.inputTarget}
                      </p>
                    </div>
                    <div className="text-right shrink-0">
                      <span
                        className={`px-2.5 py-1 rounded-lg font-mono text-xs font-bold ${
                          (selectedItem.securityScore ?? 0) >= 70
                            ? 'bg-emerald-500/15 text-emerald-500'
                            : (selectedItem.securityScore ?? 0) >= 35
                              ? 'bg-amber-500/15 text-amber-500'
                              : 'bg-red-500/15 text-red-500'
                        }`}
                      >
                        {selectedItem.securityScore ?? 0}/100
                      </span>
                    </div>
                  </div>

                  {/* Warnings */}
                  {selectedItem.warnings.length > 0 && (
                    <div className="space-y-1.5">
                      {selectedItem.warnings.map((w, idx) => (
                        <div
                          key={idx}
                          className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-600 dark:text-amber-300 text-xs flex items-start gap-2"
                        >
                          <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                          <span>{w}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Per-mechanism Details */}
                  <div className="space-y-2.5 text-xs">
                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold">SPF</span>
                        {renderStatusPill(selectedItem.authResults.spf.status)}
                      </div>
                      <p className="text-zinc-500">{selectedItem.authResults.spf.details}</p>
                      {selectedItem.spfRecord && (
                        <code className="block mt-1.5 p-2 rounded-lg bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-500 dark:text-zinc-400 break-all">
                          {selectedItem.spfRecord}
                        </code>
                      )}
                    </div>

                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold">DKIM</span>
                        {renderStatusPill(selectedItem.authResults.dkim.status)}
                      </div>
                      <p className="text-zinc-500">{selectedItem.authResults.dkim.details}</p>
                      {selectedItem.dkimRecord && (
                        <code className="block mt-1.5 p-2 rounded-lg bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-500 dark:text-zinc-400 break-all">
                          {selectedItem.dkimRecord}
                        </code>
                      )}
                    </div>

                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold">DMARC</span>
                        {renderStatusPill(selectedItem.authResults.dmarc.status)}
                      </div>
                      <p className="text-zinc-500">{selectedItem.authResults.dmarc.details}</p>
                      {selectedItem.dmarcRecord && (
                        <code className="block mt-1.5 p-2 rounded-lg bg-white dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-500 dark:text-zinc-400 break-all">
                          {selectedItem.dmarcRecord}
                        </code>
                      )}
                    </div>
                  </div>

                  {/* IP Reputation / DNSBL Check */}
                  <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 font-bold text-zinc-700 dark:text-zinc-300">
                        <Globe size={13} className="text-indigo-500" />
                        IP Reputation (DNSBL)
                      </span>
                      {selectedItem.blacklistedOn && selectedItem.blacklistedOn.length > 0 ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-red-500/10 text-red-500 border border-red-500/20 text-[10px] font-mono font-bold uppercase">
                          <XCircle size={11} /> blacklisted
                        </span>
                      ) : selectedItem.checkedIp ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 text-emerald-500 border border-emerald-500/20 text-[10px] font-mono font-bold uppercase">
                          <CheckCircle size={11} /> clean
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-zinc-500/10 text-zinc-400 border border-zinc-500/20 text-[10px] font-mono font-bold uppercase">
                          <HelpCircle size={11} /> n/a
                        </span>
                      )}
                    </div>
                    <p className="text-zinc-500 font-mono text-[11px]">
                      {selectedItem.checkedIp
                        ? selectedItem.blacklistedOn && selectedItem.blacklistedOn.length > 0
                          ? `IP ${selectedItem.checkedIp} listed on: ${selectedItem.blacklistedOn.join(', ')}`
                          : `IP ${selectedItem.checkedIp} is clean on Spamhaus ZEN & SpamCop.`
                        : 'No public IPv4 sender or MX exchanger IP resolved for DNSBL lookup.'}
                    </p>
                  </div>

                  {/* MX Exchangers (for DNS mode) */}
                  {selectedItem.itemType === 'address' && (
                    <div className="p-3 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 space-y-1.5 text-xs">
                      <div className="flex items-center gap-1.5 font-bold text-zinc-700 dark:text-zinc-300">
                        <Server size={13} className="text-blue-500" />
                        MX Mail Exchangers ({selectedItem.mxRecords.length})
                      </div>
                      {selectedItem.mxRecords.length > 0 ? (
                        <div className="space-y-1 font-mono text-[11px] text-zinc-500">
                          {selectedItem.mxRecords.slice(0, 4).map((mx, i) => (
                            <div key={i} className="flex justify-between">
                              <span className="truncate">{mx.exchange}</span>
                              <span className="text-zinc-400 shrink-0 ml-2">pri {mx.priority}</span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="text-zinc-500 italic">No MX records found.</p>
                      )}
                    </div>
                  )}

                  {/* Actionable Remediation Tips for Selected Target */}
                  <div className="pt-1">
                    <EmailRemediationTips
                      compact
                      title="Remediation Tips"
                      tips={getRemediationTipsForItem(selectedItem)}
                    />
                  </div>

                  {/* Headers Toggle (for Header Block mode) */}
                  {selectedItem.itemType === 'headers' && Object.keys(selectedItem.headers || {}).length > 0 && (
                    <div className="border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden">
                      <button
                        type="button"
                        onClick={() => setShowRawHeaders(!showRawHeaders)}
                        className="w-full flex items-center justify-between px-3.5 py-2.5 bg-zinc-50 dark:bg-zinc-950 text-xs font-mono font-bold text-zinc-500 uppercase"
                      >
                        <span className="flex items-center gap-1.5">
                          <ShieldCheck size={13} className="text-emerald-500" />
                          Parsed Headers ({Object.keys(selectedItem.headers).length})
                        </span>
                        {showRawHeaders ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                      </button>
                      {showRawHeaders && (
                        <div className="p-3 max-h-56 overflow-y-auto space-y-1.5 text-[11px] font-mono bg-white dark:bg-black/30 border-t border-zinc-200 dark:border-zinc-800">
                          {Object.entries(selectedItem.headers).map(([k, v]) => (
                            <div key={k} className="break-all">
                              <span className="text-zinc-400 font-bold">{k}: </span>
                              <span className="text-zinc-600 dark:text-zinc-300">{String(v)}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <div className="h-64 flex flex-col items-center justify-center text-zinc-400 text-xs text-center">
                  <ShieldCheck size={28} className="mb-2 opacity-30" />
                  Select any row in the batch results table to inspect its full SPF, DKIM, DMARC, and DNS posture.
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
