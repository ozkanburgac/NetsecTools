import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Download,
  Filter,
  Plus,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
} from 'lucide-react';
import { OWASP_TOP_10_GUIDELINES, type SupportedHttpMethod } from '../data/owaspGuidelines';

export type WafRuleTarget = 'payload' | 'user_agent' | 'path' | 'all';
export type WafMatchOperator = 'regex' | 'contains' | 'starts_with' | 'exact';
export type WafRuleAction = 'block' | 'log' | 'allow';

export interface CustomWafRule {
  id: string;
  ruleId: string;
  name: string;
  enabled: boolean;
  target: WafRuleTarget;
  operator: WafMatchOperator;
  pattern: string;
  caseInsensitive: boolean;
  paranoiaLevel: 1 | 2 | 3 | 4;
  anomalyScore: number;
  action: WafRuleAction;
  owaspCode: string;
  description: string;
}

interface SanitizerOption {
  id: string;
  label: string;
  category: 'normalize' | 'sanitize';
  description: string;
  apply: (input: string) => string;
}

interface DiagnosticPreset {
  id: string;
  label: string;
  kind: 'Diagnostic Canary' | 'Benign Baseline';
  payload: string;
  userAgent: string;
  requestPath: string;
  method: SupportedHttpMethod;
}

const STORAGE_KEY = 'netsec_custom_waf_rules_v1';

const DEFAULT_WAF_RULES: CustomWafRule[] = [
  {
    id: 'rule-sqli-942100',
    ruleId: '942100',
    name: 'SQL Tautology & Union Detection',
    enabled: true,
    target: 'payload',
    operator: 'regex',
    pattern: "('\\s*(or|and)\\s+['\"]?\\d+['\"]?\\s*=\\s*['\"]?\\d+|union\\s+select|--\\s)",
    caseInsensitive: true,
    paranoiaLevel: 1,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A03:2021',
    description: 'Detects SQL boolean tautologies, UNION SELECT clauses, and trailing comment injections.',
  },
  {
    id: 'rule-xss-941100',
    ruleId: '941100',
    name: 'XSS Script Tag & Event Handler Filter',
    enabled: true,
    target: 'payload',
    operator: 'regex',
    pattern: '(<script\\b|javascript:|on(error|load|focus|mouseover)\\s*=)',
    caseInsensitive: true,
    paranoiaLevel: 1,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A03:2021',
    description: 'Flags inline HTML script blocks, javascript: URIs, and DOM event handler attributes.',
  },
  {
    id: 'rule-lfi-930110',
    ruleId: '930110',
    name: 'Path Traversal Sequence Guard',
    enabled: true,
    target: 'all',
    operator: 'regex',
    pattern: '(\\.\\./|\\.\\.\\\\|/etc/passwd|win\\.ini)',
    caseInsensitive: true,
    paranoiaLevel: 1,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A01:2021',
    description: 'Blocks directory traversal sequences across query, body, and request paths.',
  },
  {
    id: 'rule-rce-932100',
    ruleId: '932100',
    name: 'Dynamic Interpreter & Shell Token Guard',
    enabled: true,
    target: 'payload',
    operator: 'regex',
    pattern: '\\b(system|shell_exec|passthru|eval|base64_decode)\\s*\\(|\\$\\{?IFS\\}?',
    caseInsensitive: true,
    paranoiaLevel: 2,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A03:2021',
    description: 'Identifies dynamic interpreter functions and shell IFS whitespace substitutions.',
  },
  {
    id: 'rule-ua-913100',
    ruleId: '913100',
    name: 'Automated Scanner User-Agent Policy',
    enabled: true,
    target: 'user_agent',
    operator: 'regex',
    pattern: '(sqlmap|nikto|nuclei|acunetix|dirbuster|gobuster)',
    caseInsensitive: true,
    paranoiaLevel: 1,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A05:2021',
    description: 'Detects known automated vulnerability scanner User-Agent fingerprints.',
  },
  {
    id: 'rule-proto-920270',
    ruleId: '920270',
    name: 'Double-Encoding & Null Byte Anomaly',
    enabled: true,
    target: 'all',
    operator: 'regex',
    pattern: '(%25[0-9a-f]{2}|%00|\\\\u00[0-9a-f]{2})',
    caseInsensitive: true,
    paranoiaLevel: 2,
    anomalyScore: 3,
    action: 'log',
    owaspCode: 'A03:2021',
    description: 'Flags double percent-encoding or escaped control characters that may evade naive parsers.',
  },
  {
    id: 'rule-pl4-920272',
    ruleId: '920272',
    name: 'Strict Metacharacter Allowlist (PL4)',
    enabled: true,
    target: 'payload',
    operator: 'regex',
    pattern: '[<>`$|;{}]',
    caseInsensitive: false,
    paranoiaLevel: 4,
    anomalyScore: 4,
    action: 'block',
    owaspCode: 'A03:2021',
    description: 'High-sensitivity PL4 check flagging raw shell or markup metacharacters.',
  },
];

const PIPELINE_STEPS: SanitizerOption[] = [
  {
    id: 'url_decode',
    label: 'Recursive URL Decode',
    category: 'normalize',
    description: 'Decodes single and double %XX percent-encoded sequences (up to 3 passes).',
    apply: (input: string) => {
      let current = input;
      for (let i = 0; i < 3; i++) {
        try {
          const decoded = decodeURIComponent(current);
          if (decoded === current) break;
          current = decoded;
        } catch {
          break;
        }
      }
      return current;
    },
  },
  {
    id: 'unicode_decode',
    label: 'JSON Unicode Unescape',
    category: 'normalize',
    description: 'Resolves \\u00XX escapes to canonical characters before signature checks.',
    apply: (input: string) =>
      input.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))),
  },
  {
    id: 'strip_sql_comments',
    label: 'Strip Inline Comments',
    category: 'normalize',
    description: 'Removes /*...*/ comment wrappers used to split SQL keywords.',
    apply: (input: string) => input.replace(/\/\*[\s\S]*?\*\//g, ' '),
  },
  {
    id: 'collapse_ws',
    label: 'Collapse Whitespace',
    category: 'normalize',
    description: 'Normalizes tabs, newlines, and repeated spaces into single spaces.',
    apply: (input: string) => input.replace(/\s+/g, ' ').trim(),
  },
  {
    id: 'html_escape',
    label: 'HTML Entity Encode',
    category: 'sanitize',
    description: 'Escapes &, <, >, ", and single quotes to neutralize HTML/XSS contexts.',
    apply: (input: string) =>
      input
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;'),
  },
  {
    id: 'path_canonicalize',
    label: 'Path Traversal Strip',
    category: 'sanitize',
    description: 'Removes ../, ..\\, and null-byte segments from file path inputs.',
    apply: (input: string) =>
      input
        .replace(/\0|%00/gi, '')
        .replace(/(\.\.\/|\.\.\\)+/g, '')
        .replace(/\/{2,}/g, '/'),
  },
  {
    id: 'shell_strip',
    label: 'Shell Metachar Strip',
    category: 'sanitize',
    description: 'Strips ; | & ` $ ( ) { } and ${IFS} tokens from command arguments.',
    apply: (input: string) => input.replace(/\$\{?IFS\}?/gi, ' ').replace(/[;|&`$(){}]/g, ''),
  },
  {
    id: 'sql_neutralize',
    label: 'SQL Token Neutralizer',
    category: 'sanitize',
    description: 'Demonstrates escaping quotes and stripping SQL comment markers (prefer parameterized queries).',
    apply: (input: string) =>
      input
        .replace(/--.*$/gm, '')
        .replace(/;/g, '')
        .replace(/'/g, "''"),
  },
];

const DIAGNOSTIC_PRESETS: DiagnosticPreset[] = [
  {
    id: 'preset-xss',
    label: 'Reflected XSS Canary',
    kind: 'Diagnostic Canary',
    payload: '<script>/*NETSEC_XSS_REFLECT_VERIFY*/</script>',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0',
    requestPath: '/search',
    method: 'GET',
  },
  {
    id: 'preset-sqli',
    label: 'SQLi Comment Split',
    kind: 'Diagnostic Canary',
    payload: "' /**/OR/**/ 1=1 -- ",
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0',
    requestPath: '/api/items',
    method: 'POST',
  },
  {
    id: 'preset-lfi',
    label: 'Double-Encoded Traversal',
    kind: 'Diagnostic Canary',
    payload: '%252e%252e%252f%252e%252e%252fetc/passwd',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0',
    requestPath: '/files/download',
    method: 'GET',
  },
  {
    id: 'preset-rce',
    label: 'Shell IFS Canary',
    kind: 'Diagnostic Canary',
    payload: 'system("id"); echo${IFS}WAF_CANARY',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0',
    requestPath: '/api/mock/waf-lab',
    method: 'POST',
  },
  {
    id: 'preset-scanner',
    label: 'Scanner User-Agent',
    kind: 'Diagnostic Canary',
    payload: 'status=health',
    userAgent: 'sqlmap/1.8.4#stable (https://sqlmap.org)',
    requestPath: '/api/mock/waf-lab',
    method: 'GET',
  },
  {
    id: 'preset-benign',
    label: 'Benign Customer Input (FP Check)',
    kind: 'Benign Baseline',
    payload: "O'Connor & Sons — Order #4419 (2 units, delivery before 5pm)",
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15',
    requestPath: '/checkout/notes',
    method: 'POST',
  },
];

interface RuleEvaluationHit {
  rule: CustomWafRule;
  matchedText: string;
  fieldMatched: string;
  error?: string;
}

function safeEvaluateRule(
  rule: CustomWafRule,
  fields: { payload: string; userAgent: string; path: string }
): RuleEvaluationHit | null {
  if (!rule.enabled || !rule.pattern.trim()) return null;

  const candidateFields: Array<{ label: string; value: string }> =
    rule.target === 'payload'
      ? [{ label: 'Payload', value: fields.payload }]
      : rule.target === 'user_agent'
      ? [{ label: 'User-Agent', value: fields.userAgent }]
      : rule.target === 'path'
      ? [{ label: 'Path', value: fields.path }]
      : [
          { label: 'Payload', value: fields.payload },
          { label: 'User-Agent', value: fields.userAgent },
          { label: 'Path', value: fields.path },
        ];

  const pattern = rule.pattern.slice(0, 300);

  for (const field of candidateFields) {
    const val = field.value.slice(0, 4000);
    const compareVal = rule.caseInsensitive ? val.toLowerCase() : val;
    const comparePat = rule.caseInsensitive ? pattern.toLowerCase() : pattern;

    if (rule.operator === 'contains') {
      const idx = compareVal.indexOf(comparePat);
      if (idx !== -1) {
        return { rule, matchedText: val.slice(idx, idx + pattern.length), fieldMatched: field.label };
      }
    } else if (rule.operator === 'starts_with') {
      if (compareVal.startsWith(comparePat)) {
        return { rule, matchedText: val.slice(0, pattern.length), fieldMatched: field.label };
      }
    } else if (rule.operator === 'exact') {
      if (compareVal === comparePat) {
        return { rule, matchedText: val, fieldMatched: field.label };
      }
    } else {
      try {
        const rx = new RegExp(pattern, rule.caseInsensitive ? 'i' : '');
        const match = rx.exec(val);
        if (match) {
          return { rule, matchedText: match[0].slice(0, 80), fieldMatched: field.label };
        }
      } catch (err: any) {
        return {
          rule,
          matchedText: '',
          fieldMatched: field.label,
          error: err?.message || 'Invalid regular expression',
        };
      }
    }
  }
  return null;
}

function generateExportCode(rules: CustomWafRule[], format: 'modsecurity' | 'nginx' | 'cloudflare' | 'json'): string {
  const active = rules.filter((r) => r.enabled);
  if (format === 'json') {
    return JSON.stringify(active, null, 2);
  }
  if (format === 'modsecurity') {
    return active
      .map((r) => {
        const variable =
          r.target === 'user_agent'
            ? 'REQUEST_HEADERS:User-Agent'
            : r.target === 'path'
            ? 'REQUEST_URI'
            : r.target === 'all'
            ? 'ARGS|REQUEST_URI|REQUEST_HEADERS:User-Agent'
            : 'ARGS|REQUEST_BODY';
        const op =
          r.operator === 'regex'
            ? `@rx ${r.pattern}`
            : r.operator === 'contains'
            ? `@contains ${r.pattern}`
            : r.operator === 'starts_with'
            ? `@beginsWith ${r.pattern}`
            : `@streq ${r.pattern}`;
        const actionStr =
          r.action === 'allow'
            ? 'pass,nolog'
            : r.action === 'log'
            ? `pass,log,setvar:'tx.anomaly_score_pl${r.paranoiaLevel}=+${r.anomalyScore}'`
            : `deny,status:403,log,setvar:'tx.anomaly_score_pl${r.paranoiaLevel}=+${r.anomalyScore}'`;
        return `SecRule ${variable} "${op.replace(/"/g, '\\"')}" \\\n  "id:${r.ruleId},phase:2,${actionStr},msg:'${r.name.replace(/'/g, '')}',tag:'OWASP-${r.owaspCode}',ver:'CUSTOM/1.0'"`;
      })
      .join('\n\n');
  }
  if (format === 'nginx') {
    const lines = ['# Generated Nginx defensive location filters'];
    active.forEach((r) => {
      const varName =
        r.target === 'user_agent'
          ? '$http_user_agent'
          : r.target === 'path'
          ? '$request_uri'
          : '$args';
      const op = r.caseInsensitive ? '~*' : '~';
      lines.push(`# Rule ${r.ruleId}: ${r.name} (${r.owaspCode})`);
      lines.push(`if (${varName} ${op} "${r.pattern.replace(/"/g, '\\"')}") { return ${r.action === 'block' ? '403' : '200'}; }`);
    });
    return lines.join('\n');
  }
  const exprs = active
    .filter((r) => r.action === 'block')
    .map((r) => {
      const field =
        r.target === 'user_agent'
          ? 'http.user_agent'
          : r.target === 'path'
          ? 'http.request.uri.path'
          : 'http.request.uri.query';
      const escaped = r.pattern.replace(/"/g, '\\"');
      return r.operator === 'regex' ? `(${field} matches "${escaped}")` : `(contains(${field}, "${escaped}"))`;
    });
  return exprs.length > 0 ? exprs.join('\n  or ') : '# No blocking rules enabled';
}

interface WafRuleBuilderBenchProps {
  paranoiaLevel: 1 | 2 | 3 | 4;
  onApplyParanoiaLevel: (level: 1 | 2 | 3 | 4) => void;
  onSendPayloadToScanner: (payload: string, method?: SupportedHttpMethod) => void;
}

export default function WafRuleBuilderBench({
  paranoiaLevel,
  onApplyParanoiaLevel,
  onSendPayloadToScanner,
}: WafRuleBuilderBenchProps) {
  const [rules, setRules] = useState<CustomWafRule[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // fallback to defaults
    }
    return DEFAULT_WAF_RULES;
  });

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(rules));
  }, [rules]);

  const [anomalyThreshold, setAnomalyThreshold] = useState<number>(5);
  const [selectedRuleId, setSelectedRuleId] = useState<string>(rules[0]?.id || '');
  const [exportFormat, setExportFormat] = useState<'modsecurity' | 'nginx' | 'cloudflare' | 'json'>('modsecurity');
  const [showExportPanel, setShowExportPanel] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [isCreatingRule, setIsCreatingRule] = useState(false);
  const [draftRule, setDraftRule] = useState<Omit<CustomWafRule, 'id'>>({
    ruleId: '990100',
    name: '',
    enabled: true,
    target: 'payload',
    operator: 'regex',
    pattern: '',
    caseInsensitive: true,
    paranoiaLevel: 2,
    anomalyScore: 5,
    action: 'block',
    owaspCode: 'A03:2021',
    description: '',
  });

  const [testPayload, setTestPayload] = useState<string>(DIAGNOSTIC_PRESETS[0].payload);
  const [testUserAgent, setTestUserAgent] = useState<string>(DIAGNOSTIC_PRESETS[0].userAgent);
  const [testPath, setTestPath] = useState<string>(DIAGNOSTIC_PRESETS[0].requestPath);
  const [testMethod, setTestMethod] = useState<SupportedHttpMethod>(DIAGNOSTIC_PRESETS[0].method);
  const [activePipelineIds, setActivePipelineIds] = useState<string[]>([
    'url_decode',
    'unicode_decode',
    'strip_sql_comments',
    'collapse_ws',
    'html_escape',
    'path_canonicalize',
  ]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const togglePipelineStep = (id: string) => {
    setActivePipelineIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]));
  };

  const pipelineTrace = useMemo(() => {
    let normalized = testPayload;
    const normSteps = PIPELINE_STEPS.filter((s) => s.category === 'normalize' && activePipelineIds.includes(s.id));
    for (const step of normSteps) {
      normalized = step.apply(normalized);
    }

    let sanitized = normalized;
    const sanSteps = PIPELINE_STEPS.filter((s) => s.category === 'sanitize' && activePipelineIds.includes(s.id));
    for (const step of sanSteps) {
      sanitized = step.apply(sanitized);
    }

    return {
      normalized,
      sanitized,
      normCount: normSteps.length,
      sanCount: sanSteps.length,
      changedByNormalize: normalized !== testPayload,
      changedBySanitize: sanitized !== normalized,
    };
  }, [testPayload, activePipelineIds]);

  const evaluateAgainstRules = (payloadStr: string) => {
    const activeForPl = rules.filter((r) => r.enabled && r.paranoiaLevel <= paranoiaLevel);
    const hits: RuleEvaluationHit[] = [];
    let score = 0;
    let hasAllowBypass = false;

    for (const rule of activeForPl) {
      const hit = safeEvaluateRule(rule, {
        payload: payloadStr,
        userAgent: testUserAgent,
        path: testPath,
      });
      if (hit) {
        hits.push(hit);
        if (!hit.error) {
          if (rule.action === 'allow') {
            hasAllowBypass = true;
          } else {
            score += rule.anomalyScore;
          }
        }
      }
    }

    const blocked = !hasAllowBypass && score >= anomalyThreshold;
    return { hits, score, blocked, evaluatedCount: activeForPl.length, hasAllowBypass };
  };

  const preSanitizeEval = useMemo(
    () => evaluateAgainstRules(pipelineTrace.normalized),
    [rules, paranoiaLevel, anomalyThreshold, pipelineTrace.normalized, testUserAgent, testPath]
  );

  const postSanitizeEval = useMemo(
    () => evaluateAgainstRules(pipelineTrace.sanitized),
    [rules, paranoiaLevel, anomalyThreshold, pipelineTrace.sanitized, testUserAgent, testPath]
  );

  const activeRule = rules.find((r) => r.id === selectedRuleId) || rules[0] || null;

  const updateRule = (id: string, patch: Partial<CustomWafRule>) => {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const handleSaveNewRule = () => {
    if (!draftRule.name.trim() || !draftRule.pattern.trim()) return;
    const newId = `rule-custom-${Date.now()}`;
    const created: CustomWafRule = {
      ...draftRule,
      id: newId,
      ruleId: draftRule.ruleId.trim() || String(990000 + rules.length + 1),
      name: draftRule.name.trim(),
      pattern: draftRule.pattern.trim(),
      description: draftRule.description.trim() || 'Custom WAF detection rule.',
    };
    setRules((prev) => [created, ...prev]);
    setSelectedRuleId(newId);
    setIsCreatingRule(false);
    setDraftRule({
      ruleId: String(990100 + rules.length + 2),
      name: '',
      enabled: true,
      target: 'payload',
      operator: 'regex',
      pattern: '',
      caseInsensitive: true,
      paranoiaLevel: 2,
      anomalyScore: 5,
      action: 'block',
      owaspCode: 'A03:2021',
      description: '',
    });
  };

  const handleDeleteRule = (id: string) => {
    setRules((prev) => {
      const next = prev.filter((r) => r.id !== id);
      if (selectedRuleId === id) {
        setSelectedRuleId(next[0]?.id || '');
      }
      return next;
    });
  };

  const handleResetDefaults = () => {
    setRules(DEFAULT_WAF_RULES);
    setSelectedRuleId(DEFAULT_WAF_RULES[0].id);
  };

  const exportedCode = useMemo(() => generateExportCode(rules, exportFormat), [rules, exportFormat]);

  const handleDownloadExport = () => {
    const ext = exportFormat === 'json' ? 'json' : exportFormat === 'nginx' ? 'conf' : 'txt';
    const blob = new Blob([exportedCode], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `waf_rules_${exportFormat}_${Date.now()}.${ext}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const patternValidationError = (operator: WafMatchOperator, pattern: string) => {
    if (operator !== 'regex' || !pattern.trim()) return null;
    try {
      new RegExp(pattern);
      return null;
    } catch (err: any) {
      return err?.message || 'Invalid regular expression';
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Sliders size={19} className="text-purple-500" />
              WAF Rule Builder & Payload Sanitizer Test Bench
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-2xl leading-relaxed">
              Author custom ModSecurity/CRS-style detection rules, run inputs through normalization and sanitization stages, measure anomaly score drops, and export rules for Nginx, ModSecurity, or Cloudflare.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsCreatingRule((v) => !v)}
              className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <Plus size={14} />
              {isCreatingRule ? 'Close Composer' : 'New Rule'}
            </button>
            <button
              type="button"
              onClick={() => setShowExportPanel((v) => !v)}
              className="px-3.5 py-2 rounded-xl bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <Code2 size={14} />
              {showExportPanel ? 'Hide Export' : 'Export Rules'}
            </button>
            <button
              type="button"
              onClick={handleResetDefaults}
              className="px-3 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <RotateCcw size={13} />
              Reset Defaults
            </button>
          </div>
        </div>

        <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-medium text-zinc-500 dark:text-zinc-400">Active Paranoia Level:</span>
            <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-800">
              {([1, 2, 3, 4] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => onApplyParanoiaLevel(lvl)}
                  className={`px-3 py-1 rounded-md text-xs font-semibold font-mono transition-colors whitespace-nowrap shrink-0 ${
                    paranoiaLevel === lvl
                      ? 'bg-white dark:bg-zinc-900 text-purple-600 dark:text-purple-400 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200'
                  }`}
                >
                  PL{lvl}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 text-zinc-600 dark:text-zinc-300">
              <span className="text-zinc-500 dark:text-zinc-400">Block Threshold:</span>
              <input
                type="number"
                min={1}
                max={20}
                value={anomalyThreshold}
                onChange={(e) => setAnomalyThreshold(Math.min(20, Math.max(1, Number(e.target.value) || 5)))}
                className="w-16 px-2.5 py-1 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono tabular-nums text-zinc-900 dark:text-zinc-100"
              />
            </label>
            <span className="text-zinc-400 font-mono tabular-nums">
              {rules.filter((r) => r.enabled && r.paranoiaLevel <= paranoiaLevel).length} / {rules.length} active at PL{paranoiaLevel}
            </span>
          </div>
        </div>
      </div>

      {isCreatingRule && (
        <div className="bg-white dark:bg-zinc-900 border border-purple-500/40 rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Create Custom WAF Rule</h4>
            <span className="text-xs text-zinc-500">Evaluates live in the bench immediately after saving</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs">
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Rule ID</label>
              <input
                type="text"
                value={draftRule.ruleId}
                onChange={(e) => setDraftRule({ ...draftRule, ruleId: e.target.value.replace(/[^0-9]/g, '').slice(0, 8) })}
                className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
              />
            </div>
            <div className="md:col-span-4">
              <label className="block text-zinc-500 mb-1">Rule Name</label>
              <input
                type="text"
                value={draftRule.name}
                onChange={(e) => setDraftRule({ ...draftRule, name: e.target.value })}
                placeholder="e.g. Block Template Expression Injection"
                className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-900 dark:text-zinc-100"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Inspect Field</label>
              <select
                value={draftRule.target}
                onChange={(e) => setDraftRule({ ...draftRule, target: e.target.value as WafRuleTarget })}
                className="w-full px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-900 dark:text-zinc-100"
              >
                <option value="payload">Query / Body</option>
                <option value="user_agent">User-Agent</option>
                <option value="path">Request Path</option>
                <option value="all">All Fields</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Operator</label>
              <select
                value={draftRule.operator}
                onChange={(e) => setDraftRule({ ...draftRule, operator: e.target.value as WafMatchOperator })}
                className="w-full px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-900 dark:text-zinc-100"
              >
                <option value="regex">Regex (@rx)</option>
                <option value="contains">Contains</option>
                <option value="starts_with">Starts With</option>
                <option value="exact">Exact Match</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">OWASP Ref</label>
              <select
                value={draftRule.owaspCode}
                onChange={(e) => setDraftRule({ ...draftRule, owaspCode: e.target.value })}
                className="w-full px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
              >
                {OWASP_TOP_10_GUIDELINES.map((g) => (
                  <option key={g.code} value={g.code}>
                    {g.code}
                  </option>
                ))}
              </select>
            </div>
            <div className="md:col-span-6">
              <label className="block text-zinc-500 mb-1">Detection Pattern</label>
              <input
                type="text"
                value={draftRule.pattern}
                onChange={(e) => setDraftRule({ ...draftRule, pattern: e.target.value })}
                placeholder="e.g. (\{\{.*\}\}|\$\{.*\})"
                className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
              />
              {patternValidationError(draftRule.operator, draftRule.pattern) && (
                <p className="text-[11px] text-red-500 mt-1">
                  {patternValidationError(draftRule.operator, draftRule.pattern)}
                </p>
              )}
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Paranoia Level</label>
              <select
                value={draftRule.paranoiaLevel}
                onChange={(e) => setDraftRule({ ...draftRule, paranoiaLevel: Number(e.target.value) as 1 | 2 | 3 | 4 })}
                className="w-full px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
              >
                <option value={1}>PL1</option>
                <option value={2}>PL2</option>
                <option value={3}>PL3</option>
                <option value={4}>PL4</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Anomaly Score</label>
              <input
                type="number"
                min={1}
                max={10}
                value={draftRule.anomalyScore}
                onChange={(e) => setDraftRule({ ...draftRule, anomalyScore: Math.min(10, Math.max(1, Number(e.target.value) || 5)) })}
                className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-zinc-500 mb-1">Action</label>
              <select
                value={draftRule.action}
                onChange={(e) => setDraftRule({ ...draftRule, action: e.target.value as WafRuleAction })}
                className="w-full px-2.5 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-900 dark:text-zinc-100"
              >
                <option value="block">Block (+Score)</option>
                <option value="log">Log Only (+Score)</option>
                <option value="allow">Allow / Exclusion</option>
              </select>
            </div>
          </div>

          <div className="flex items-center justify-between pt-2">
            <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={draftRule.caseInsensitive}
                onChange={(e) => setDraftRule({ ...draftRule, caseInsensitive: e.target.checked })}
                className="accent-purple-600"
              />
              Case-insensitive match
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setIsCreatingRule(false)}
                className="px-3.5 py-2 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleSaveNewRule}
                disabled={
                  !draftRule.name.trim() ||
                  !draftRule.pattern.trim() ||
                  Boolean(patternValidationError(draftRule.operator, draftRule.pattern))
                }
                className="px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-semibold"
              >
                Save Rule
              </button>
            </div>
          </div>
        </div>
      )}

      {showExportPanel && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-800">
              {(
                [
                  { id: 'modsecurity', label: 'ModSecurity CRS' },
                  { id: 'nginx', label: 'Nginx Config' },
                  { id: 'cloudflare', label: 'Cloudflare Expression' },
                  { id: 'json', label: 'JSON' },
                ] as const
              ).map((fmt) => (
                <button
                  key={fmt.id}
                  type="button"
                  onClick={() => setExportFormat(fmt.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-semibold whitespace-nowrap shrink-0 transition-colors ${
                    exportFormat === fmt.id
                      ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                  }`}
                >
                  {fmt.label}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy(exportedCode, 'export-rules')}
                className="px-3 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5"
              >
                {copiedKey === 'export-rules' ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                {copiedKey === 'export-rules' ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={handleDownloadExport}
                className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-1.5"
              >
                <Download size={13} />
                Download
              </button>
            </div>
          </div>
          <pre className="p-4 rounded-xl bg-zinc-950 text-emerald-300 font-mono text-[11px] overflow-x-auto max-h-64 border border-zinc-800 leading-relaxed">
            <code>{exportedCode}</code>
          </pre>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              WAF Ruleset ({rules.length})
            </h4>
            <span className="text-xs text-zinc-500">Click any rule to edit</span>
          </div>

          <div className="divide-y divide-zinc-200 dark:divide-zinc-800 border border-zinc-200 dark:border-zinc-800 rounded-xl overflow-hidden max-h-[360px] overflow-y-auto">
            {rules.map((rule) => {
              const isSelected = activeRule?.id === rule.id;
              const isTriggered = preSanitizeEval.hits.some((h) => h.rule.id === rule.id && !h.error);
              const inactiveByPl = rule.paranoiaLevel > paranoiaLevel;
              return (
                <div
                  key={rule.id}
                  onClick={() => setSelectedRuleId(rule.id)}
                  className={`px-3.5 py-3 cursor-pointer transition-colors flex items-start justify-between gap-3 ${
                    isSelected
                      ? 'bg-purple-500/5 dark:bg-purple-500/10'
                      : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                  }`}
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => updateRule(rule.id, { enabled: e.target.checked })}
                      className="mt-1 accent-purple-600 cursor-pointer"
                      aria-label={`Toggle rule ${rule.ruleId}`}
                    />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {rule.name}
                      </div>
                      <div className="text-[11px] text-zinc-500 font-mono tabular-nums mt-0.5 flex flex-wrap items-center gap-x-1.5">
                        <span>#{rule.ruleId}</span>
                        <span>·</span>
                        <span>PL{rule.paranoiaLevel}</span>
                        <span>·</span>
                        <span>+{rule.anomalyScore}</span>
                        <span>·</span>
                        <span>{rule.owaspCode}</span>
                        {inactiveByPl && <span className="text-amber-600 dark:text-amber-400">· Above PL{paranoiaLevel}</span>}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {isTriggered && (
                      <span className="text-[11px] font-semibold text-red-600 dark:text-red-400">Matched</span>
                    )}
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteRule(rule.id);
                      }}
                      className="p-1 text-zinc-400 hover:text-red-500 transition-colors"
                      title="Delete rule"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {activeRule && (
            <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                  Edit Rule #{activeRule.ruleId}
                </span>
                <span className="text-[11px] text-zinc-500 font-mono">
                  {activeRule.target} · {activeRule.operator}
                </span>
              </div>

              <div className="space-y-2.5">
                <div>
                  <label className="block text-[11px] text-zinc-500 mb-1">Pattern</label>
                  <input
                    type="text"
                    value={activeRule.pattern}
                    onChange={(e) => updateRule(activeRule.id, { pattern: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px] text-zinc-900 dark:text-zinc-100"
                  />
                  {patternValidationError(activeRule.operator, activeRule.pattern) && (
                    <p className="text-[11px] text-red-500 mt-1">
                      {patternValidationError(activeRule.operator, activeRule.pattern)}
                    </p>
                  )}
                </div>

                <div className="grid grid-cols-3 gap-2">
                  <div>
                    <label className="block text-[11px] text-zinc-500 mb-1">Field</label>
                    <select
                      value={activeRule.target}
                      onChange={(e) => updateRule(activeRule.id, { target: e.target.value as WafRuleTarget })}
                      className="w-full px-2 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-zinc-900 dark:text-zinc-100"
                    >
                      <option value="payload">Payload</option>
                      <option value="user_agent">User-Agent</option>
                      <option value="path">Path</option>
                      <option value="all">All</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-zinc-500 mb-1">Paranoia</label>
                    <select
                      value={activeRule.paranoiaLevel}
                      onChange={(e) => updateRule(activeRule.id, { paranoiaLevel: Number(e.target.value) as 1 | 2 | 3 | 4 })}
                      className="w-full px-2 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono text-zinc-900 dark:text-zinc-100"
                    >
                      <option value={1}>PL1</option>
                      <option value={2}>PL2</option>
                      <option value={3}>PL3</option>
                      <option value={4}>PL4</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-zinc-500 mb-1">Score</label>
                    <input
                      type="number"
                      min={1}
                      max={10}
                      value={activeRule.anomalyScore}
                      onChange={(e) =>
                        updateRule(activeRule.id, {
                          anomalyScore: Math.min(10, Math.max(1, Number(e.target.value) || 1)),
                        })
                      }
                      className="w-full px-2 py-1.5 rounded-lg bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 font-mono tabular-nums text-zinc-900 dark:text-zinc-100"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="xl:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 space-y-5">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Payload Sanitizer & Rule Evaluation Bench
              </h4>
              <button
                type="button"
                onClick={() => onSendPayloadToScanner(testPayload, testMethod)}
                className="text-xs font-semibold text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1 whitespace-nowrap shrink-0"
              >
                <Send size={12} />
                Send to Live Scanner
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {DIAGNOSTIC_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    setTestPayload(preset.payload);
                    setTestUserAgent(preset.userAgent);
                    setTestPath(preset.requestPath);
                    setTestMethod(preset.method);
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-[11px] font-medium text-zinc-700 dark:text-zinc-300 transition-colors whitespace-nowrap shrink-0"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label className="block text-zinc-500 mb-1">Test Input Payload (Query / Body)</label>
              <textarea
                rows={3}
                value={testPayload}
                onChange={(e) => setTestPayload(e.target.value)}
                placeholder="Enter a diagnostic canary or benign customer string..."
                className="w-full px-3 py-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 font-mono text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500"
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-zinc-500 mb-1">User-Agent Header</label>
                <input
                  type="text"
                  value={testUserAgent}
                  onChange={(e) => setTestUserAgent(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px] text-zinc-900 dark:text-zinc-100"
                />
              </div>
              <div>
                <label className="block text-zinc-500 mb-1">Request Path</label>
                <input
                  type="text"
                  value={testPath}
                  onChange={(e) => setTestPath(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-zinc-50 dark:bg-zinc-800/80 border border-zinc-200 dark:border-zinc-700 font-mono text-[11px] text-zinc-900 dark:text-zinc-100"
                />
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                <Filter size={13} className="text-purple-500" />
                Normalization & Sanitizer Pipeline
              </span>
              <span className="text-zinc-500 font-mono tabular-nums">
                {pipelineTrace.normCount} normalizers · {pipelineTrace.sanCount} sanitizers
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {PIPELINE_STEPS.map((step) => {
                const active = activePipelineIds.includes(step.id);
                return (
                  <button
                    key={step.id}
                    type="button"
                    onClick={() => togglePipelineStep(step.id)}
                    className={`p-2.5 rounded-xl border text-left transition-colors ${
                      active
                        ? 'border-purple-500/50 bg-purple-500/5 dark:bg-purple-500/10'
                        : 'border-zinc-200 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-zinc-900 dark:text-zinc-100">{step.label}</span>
                      <span className="text-[10px] font-mono text-zinc-500">
                        {step.category === 'normalize' ? 'WAF Decode' : 'Sanitize'}
                      </span>
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5 leading-snug">
                      {step.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-zinc-800 dark:text-zinc-200">1. WAF Normalized Input</span>
                <span
                  className={`font-mono font-semibold tabular-nums ${
                    preSanitizeEval.blocked
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {preSanitizeEval.blocked ? 'BLOCKED' : 'ALLOWED'} ({preSanitizeEval.score}/{anomalyThreshold})
                </span>
              </div>
              <pre className="p-3 rounded-xl bg-zinc-950 text-zinc-200 font-mono text-[11px] overflow-x-auto min-h-[72px] whitespace-pre-wrap break-all border border-zinc-800">
                {pipelineTrace.normalized || '(empty)'}
              </pre>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-zinc-800 dark:text-zinc-200">2. Sanitized Output</span>
                <span
                  className={`font-mono font-semibold tabular-nums ${
                    postSanitizeEval.blocked
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {postSanitizeEval.blocked ? 'STILL FLAGGED' : 'CLEAN'} ({postSanitizeEval.score}/{anomalyThreshold})
                </span>
              </div>
              <pre className="p-3 rounded-xl bg-zinc-950 text-emerald-300 font-mono text-[11px] overflow-x-auto min-h-[72px] whitespace-pre-wrap break-all border border-zinc-800">
                {pipelineTrace.sanitized || '(empty)'}
              </pre>
            </div>
          </div>

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-1.5">
                {preSanitizeEval.blocked ? (
                  <ShieldAlert size={14} className="text-red-500" />
                ) : (
                  <ShieldCheck size={14} className="text-emerald-500" />
                )}
                Rule Evaluation Trace ({preSanitizeEval.hits.length} matched out of {preSanitizeEval.evaluatedCount} active)
              </span>
              <span className="text-[11px] text-zinc-500 font-mono tabular-nums">
                Score reduction after sanitize: {Math.max(0, preSanitizeEval.score - postSanitizeEval.score)} pts
              </span>
            </div>

            {preSanitizeEval.hits.length === 0 ? (
              <div className="p-4 rounded-xl bg-zinc-50 dark:bg-zinc-800/40 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-500 flex items-center gap-2">
                <CheckCircle2 size={15} className="text-emerald-500 shrink-0" />
                No enabled rules triggered at Paranoia Level PL{paranoiaLevel}. Useful for confirming benign traffic passes without false positives.
              </div>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-zinc-200 dark:border-zinc-800">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="bg-zinc-50 dark:bg-zinc-800/60 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500 font-semibold">
                      <th className="py-2 px-3">Rule</th>
                      <th className="py-2 px-3">Field</th>
                      <th className="py-2 px-3">Matched Token</th>
                      <th className="py-2 px-3">OWASP</th>
                      <th className="py-2 px-3 text-right">Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800 font-mono text-[11px]">
                    {preSanitizeEval.hits.map((hit) => (
                      <tr key={hit.rule.id}>
                        <td className="py-2 px-3 font-sans">
                          <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                            #{hit.rule.ruleId} {hit.rule.name}
                          </div>
                          {hit.error && (
                            <div className="text-[11px] text-red-500 flex items-center gap-1 mt-0.5">
                              <AlertTriangle size={11} />
                              {hit.error}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 text-zinc-600 dark:text-zinc-300">{hit.fieldMatched}</td>
                        <td className="py-2 px-3 text-red-600 dark:text-red-400 break-all max-w-[180px]">
                          {hit.matchedText || '—'}
                        </td>
                        <td className="py-2 px-3 text-zinc-600 dark:text-zinc-300">{hit.rule.owaspCode}</td>
                        <td className="py-2 px-3 text-right tabular-nums font-semibold text-zinc-900 dark:text-zinc-100">
                          {hit.rule.action === 'allow' ? 'ALLOW' : `+${hit.rule.anomalyScore}`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
