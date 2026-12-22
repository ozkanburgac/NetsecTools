import React, { useEffect, useState, useCallback } from 'react';
import {
  FileCode2,
  Play,
  Save,
  Plus,
  Trash2,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
} from 'lucide-react';
import { useToast } from './Toast';

interface DetectionRuleRecord {
  id: string;
  engine: 'sigma' | 'yara';
  name: string;
  description: string;
  mitreTechnique: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  version: number;
  enabled: boolean;
  ruleContent: string;
  hitCount: number;
  lastMatchedAt: string | null;
  author: string;
  updatedAt: string;
}

interface TestResult {
  valid: boolean;
  syntaxSummary: string;
  matchedCount: number;
  matches: Array<{ source: string; excerpt: string; matchedTokens: string[] }>;
}

const DEFAULT_SIGMA_TEMPLATE = `title: Custom Enterprise Suspicious Activity
id: custom-sigma-001
status: experimental
logsource:
  category: authentication
detection:
  selection:
    keywords:
      - 'unauthorized'
      - 'privilege_escalation'
  condition: selection
level: high`;

const DEFAULT_YARA_TEMPLATE = `rule Custom_Suspicious_Artifact {
  meta:
    author = "Detection Engineering"
    severity = "High"
  strings:
    $s1 = "eval(base64_decode(" nocase
    $s2 = "/var/run/docker.sock"
  condition:
    any of them
}`;

export default function DetectionStudioView() {
  const { showToast } = useToast();
  const [rules, setRules] = useState<DetectionRuleRecord[]>([]);
  const [engineFilter, setEngineFilter] = useState<'all' | 'sigma' | 'yara'>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const [editor, setEditor] = useState({
    id: '' as string | undefined,
    engine: 'sigma' as 'sigma' | 'yara',
    name: '',
    description: '',
    mitreTechnique: 'T1059',
    severity: 'High' as DetectionRuleRecord['severity'],
    enabled: true,
    ruleContent: DEFAULT_SIGMA_TEMPLATE,
  });
  const [samplePayload, setSamplePayload] = useState(
    'BENIGN_BAS_DRILL mitre=T1110.003 probe_type=auth_burst failed password for admin from 10.0.10.25'
  );
  const [testResult, setTestResult] = useState<TestResult | null>(null);

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/detection/rules');
      if (!res.ok) throw new Error('Failed to load Sigma & YARA rules.');
      const data = await res.json();
      const list: DetectionRuleRecord[] = Array.isArray(data.rules) ? data.rules : [];
      setRules(list);
      if (list.length > 0 && !selectedId) {
        const first = list[0];
        setSelectedId(first.id);
        setEditor({
          id: first.id,
          engine: first.engine,
          name: first.name,
          description: first.description,
          mitreTechnique: first.mitreTechnique,
          severity: first.severity,
          enabled: first.enabled,
          ruleContent: first.ruleContent,
        });
      }
    } catch (err: any) {
      showToast(err?.message || 'Unable to load detection rules.', 'error');
    } finally {
      setLoading(false);
    }
  }, [selectedId, showToast]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const selectRule = (r: DetectionRuleRecord) => {
    setSelectedId(r.id);
    setEditor({
      id: r.id,
      engine: r.engine,
      name: r.name,
      description: r.description,
      mitreTechnique: r.mitreTechnique,
      severity: r.severity,
      enabled: r.enabled,
      ruleContent: r.ruleContent,
    });
    setTestResult(null);
  };

  const startNewRule = (engine: 'sigma' | 'yara') => {
    setSelectedId(null);
    setEditor({
      id: undefined,
      engine,
      name: engine === 'sigma' ? 'New Sigma SIEM Rule' : 'New YARA Artifact Signature',
      description: 'Custom enterprise detection rule',
      mitreTechnique: engine === 'sigma' ? 'T1059' : 'T1505.003',
      severity: 'High',
      enabled: true,
      ruleContent: engine === 'sigma' ? DEFAULT_SIGMA_TEMPLATE : DEFAULT_YARA_TEMPLATE,
    });
    setTestResult(null);
  };

  const handleSave = async () => {
    if (!editor.name.trim() || !editor.ruleContent.trim()) {
      showToast('Rule name and rule content are required.', 'error');
      return;
    }
    setSaving(true);
    try {
      const res = await fetch('/api/detection/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(editor),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Could not save rule.');
      setRules(Array.isArray(data.rules) ? data.rules : rules);
      if (data.rule?.id) {
        setSelectedId(data.rule.id);
        setEditor((prev) => ({ ...prev, id: data.rule.id }));
      }
      showToast(`Saved ${editor.engine.toUpperCase()} rule (v${data.rule?.version ?? 1}).`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to save detection rule.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    try {
      const res = await fetch('/api/detection/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          engine: editor.engine,
          ruleContent: editor.ruleContent,
          samplePayload,
        }),
      });
      const data = await res.json();
      setTestResult(data);
    } catch (err: any) {
      showToast(err?.message || 'Rule test failed.', 'error');
    } finally {
      setTesting(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      const res = await fetch(`/api/detection/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || 'Delete failed.');
      const next: DetectionRuleRecord[] = Array.isArray(data.rules) ? data.rules : [];
      setRules(next);
      if (selectedId === id) {
        if (next[0]) selectRule(next[0]);
        else startNewRule('sigma');
      }
      showToast('Deleted detection rule.', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Unable to delete rule.', 'error');
    }
  };

  const visibleRules = rules.filter((r) => engineFilter === 'all' || r.engine === engineFilter);

  return (
    <div data-testid="detection-studio-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <FileCode2 size={14} className="text-blue-600 dark:text-blue-400" />
            <span>Detection-as-Code Workbench</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {rules.filter((r) => r.engine === 'sigma' && r.enabled).length} Sigma ·{' '}
              {rules.filter((r) => r.engine === 'yara' && r.enabled).length} YARA active
            </span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Detection Engineering Studio (Sigma &amp; YARA)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
            Author, version, and validate Sigma rules directly against live Syslog SIEM streams and test YARA signatures against suspicious file artifacts before deploying to production.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => startNewRule('sigma')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1"
          >
            <Plus size={13} /> New Sigma
          </button>
          <button
            type="button"
            onClick={() => startNewRule('yara')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1"
          >
            <Plus size={13} /> New YARA
          </button>
        </div>
      </div>

      {/* Split Studio Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Rule Catalog */}
        <div className="xl:col-span-4 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
            <div className="flex items-center gap-1 text-xs">
              {(['all', 'sigma', 'yara'] as const).map((eng) => (
                <button
                  key={eng}
                  type="button"
                  onClick={() => setEngineFilter(eng)}
                  className={`px-2.5 py-1 rounded-md font-semibold uppercase ${
                    engineFilter === eng
                      ? 'bg-blue-600 text-white'
                      : 'bg-slate-100 dark:bg-slate-900 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {eng}
                </button>
              ))}
            </div>
            <button type="button" onClick={loadRules} className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[540px] overflow-y-auto custom-scrollbar">
            {visibleRules.map((r) => (
              <div
                key={r.id}
                onClick={() => selectRule(r)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => e.key === 'Enter' && selectRule(r)}
                className={`px-4 py-3 cursor-pointer transition-colors ${
                  selectedId === r.id
                    ? 'bg-blue-600/8 dark:bg-blue-600/15'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {r.name}
                  </span>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleDelete(r.id);
                    }}
                    className="p-1 text-slate-400 hover:text-red-500"
                    title="Delete rule"
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1 flex items-center justify-between">
                  <span>
                    {r.engine.toUpperCase()} · {r.mitreTechnique} · v{r.version}
                  </span>
                  <span className="tabular-nums">{r.hitCount} hits</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Rule Editor & Live Test Sandbox */}
        <div className="xl:col-span-8 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
            <input
              type="text"
              value={editor.name}
              onChange={(e) => setEditor({ ...editor, name: e.target.value })}
              placeholder="Rule Name"
              className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-semibold"
            />
            <input
              type="text"
              value={editor.mitreTechnique}
              onChange={(e) => setEditor({ ...editor, mitreTechnique: e.target.value })}
              placeholder="MITRE ID (e.g. T1110)"
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-mono"
            />
            <select
              value={editor.severity}
              onChange={(e) => setEditor({ ...editor, severity: e.target.value as any })}
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <textarea
            rows={12}
            value={editor.ruleContent}
            onChange={(e) => setEditor({ ...editor, ruleContent: e.target.value })}
            spellCheck={false}
            className="w-full p-3.5 rounded-lg bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed border border-slate-800 focus:outline-none focus:border-blue-500"
          />

          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-700 dark:text-slate-300 block">
              Test Sample Payload (Sigma tests both sample payload and recent live SIEM events)
            </label>
            <input
              type="text"
              value={samplePayload}
              onChange={(e) => setSamplePayload(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0d1118] border border-slate-200 dark:border-slate-700 font-mono text-xs"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={editor.enabled}
                onChange={(e) => setEditor({ ...editor, enabled: e.target.checked })}
              />
              <span>Rule active in live SIEM / artifact pipeline</span>
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTest}
                disabled={testing}
                className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
              >
                <Play size={13} className="text-blue-600 dark:text-blue-400" />
                <span>{testing ? 'Evaluating...' : 'Test Rule Now'}</span>
              </button>
              <button
                type="button"
                onClick={handleSave}
                disabled={saving}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Save size={13} />
                <span>{saving ? 'Deploying...' : 'Save & Deploy Rule'}</span>
              </button>
            </div>
          </div>

          {testResult && (
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1118] space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span
                  className={`font-semibold inline-flex items-center gap-1.5 ${
                    testResult.valid
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  {testResult.valid ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
                  {testResult.syntaxSummary}
                </span>
                <span className="font-mono tabular-nums font-semibold text-slate-700 dark:text-slate-200">
                  {testResult.matchedCount} match(es)
                </span>
              </div>
              {testResult.matches.slice(0, 5).map((m, idx) => (
                <div key={idx} className="pt-2 border-t border-slate-200 dark:border-slate-800 font-mono text-[11px]">
                  <div className="text-blue-600 dark:text-blue-400 font-semibold">
                    {m.source} · tokens: {m.matchedTokens.join(', ')}
                  </div>
                  <div className="text-slate-600 dark:text-slate-400 truncate mt-0.5">{m.excerpt}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
