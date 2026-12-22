import React, { useEffect, useState, useCallback } from 'react';
import { Code2, Play, UploadCloud, Save, Plus, CheckCircle2 } from 'lucide-react';
import { useToast } from './Toast';

interface DetectionRule {
  id: string;
  kind: 'sigma' | 'yara';
  title: string;
  mitreTechnique: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  version: number;
  status: 'draft' | 'validated' | 'deployed';
  sourceCode: string;
  compiledPattern: string;
  deployedSiemRuleId: string | null;
  lastTestMatches: number;
  author: string;
  updatedAt: string;
}

export default function DetectionStudioView() {
  const { showToast } = useToast();
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [kind, setKind] = useState<'sigma' | 'yara'>('sigma');
  const [title, setTitle] = useState('');
  const [mitreTechnique, setMitreTechnique] = useState('T1059');
  const [severity, setSeverity] = useState<'Critical' | 'High' | 'Medium' | 'Low'>('High');
  const [sourceCode, setSourceCode] = useState(
    `title: Custom Enterprise Sigma Rule\nlogsource:\n  product: linux\ndetection:\n  keywords:\n    - 'user not in sudoers'\n    - 'authentication failure'\n  condition: keywords`
  );
  const [samplePayload, setSamplePayload] = useState(
    'app-prod-01 sudo: www-data : user not in sudoers ; COMMAND=/bin/sh'
  );
  const [testResult, setTestResult] = useState<any>(null);

  const loadRules = useCallback(async () => {
    const res = await fetch('/api/detection-studio/rules');
    if (res.ok) {
      const data = await res.json();
      const list: DetectionRule[] = data.rules || [];
      setRules(list);
      if (list.length > 0 && !selectedId) {
        selectRule(list[0]);
      }
    }
  }, [selectedId]);

  const selectRule = (r: DetectionRule) => {
    setSelectedId(r.id);
    setKind(r.kind);
    setTitle(r.title);
    setMitreTechnique(r.mitreTechnique);
    setSeverity(r.severity);
    setSourceCode(r.sourceCode);
    setTestResult(null);
  };

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const handleNewDraft = (newKind: 'sigma' | 'yara') => {
    setSelectedId(null);
    setKind(newKind);
    setTitle(newKind === 'sigma' ? 'New Sigma Detection Rule' : 'New YARA Artifact Rule');
    setMitreTechnique(newKind === 'sigma' ? 'T1059' : 'T1505.003');
    setSeverity('High');
    setSourceCode(
      newKind === 'sigma'
        ? `title: New Sigma Rule\nlogsource:\n  product: linux\ndetection:\n  keywords:\n    - 'suspicious_keyword'\n  condition: keywords`
        : `rule Custom_Artifact_Check {\n  strings:\n    $a = "base64_decode(" ascii\n    $b = "eval($" ascii\n  condition:\n    any of them\n}`
    );
    setTestResult(null);
  };

  const handleSave = async () => {
    const res = await fetch('/api/detection-studio/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: selectedId || undefined, kind, title, mitreTechnique, severity, sourceCode }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Rule validation failed.', 'error');
      return;
    }
    setRules(data.rules || []);
    setSelectedId(data.id);
    showToast('Detection rule compiled & versioned.', 'success');
  };

  const handleTest = async () => {
    const res = await fetch('/api/detection-studio/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ruleId: selectedId || undefined, kind, sourceCode, samplePayload }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Test execution failed.', 'error');
      return;
    }
    setTestResult(data);
    showToast(`Rule matched ${data.totalMatches} payload/SIEM event(s).`, 'success');
  };

  const handleDeploy = async () => {
    if (!selectedId) {
      showToast('Save the rule first before promoting to live SIEM.', 'warning');
      return;
    }
    const res = await fetch(`/api/detection-studio/rules/${encodeURIComponent(selectedId)}/deploy`, {
      method: 'POST',
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data?.error || 'Failed to deploy to SIEM.', 'error');
      return;
    }
    setRules(data.rules || []);
    showToast('Detection rule promoted to active SIEM engine.', 'success');
  };

  return (
    <div data-testid="detection-studio-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Sigma YAML &amp; YARA Authoring · Live SIEM Telemetry Testing · One-Click Promotion
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
            <Code2 size={20} className="text-blue-600 dark:text-blue-400" />
            <span>Detection Engineering Studio</span>
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => handleNewDraft('sigma')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 font-semibold inline-flex items-center gap-1"
          >
            <Plus size={13} /> New Sigma
          </button>
          <button
            type="button"
            onClick={() => handleNewDraft('yara')}
            className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 font-semibold inline-flex items-center gap-1"
          >
            <Plus size={13} /> New YARA
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Rule Inventory */}
        <div className="xl:col-span-4 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-900 dark:text-slate-100">
            Versioned Detection Rules ({rules.length})
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {rules.map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => selectRule(r)}
                className={`w-full text-left px-4 py-3 transition-colors space-y-1 ${
                  selectedId === r.id
                    ? 'bg-blue-600/8'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="uppercase font-semibold text-blue-600 dark:text-blue-400">
                    {r.kind} v{r.version} · {r.mitreTechnique}
                  </span>
                  <span className={r.status === 'deployed' ? 'text-emerald-600 dark:text-emerald-400 font-semibold' : 'text-slate-400'}>
                    {r.status}
                  </span>
                </div>
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">{r.title}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Rule Editor & Live Tester */}
        <div className="xl:col-span-8 bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Rule title"
              className="sm:col-span-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <input
              type="text"
              value={mitreTechnique}
              onChange={(e) => setMitreTechnique(e.target.value)}
              placeholder="MITRE ID"
              className="px-3 py-2 rounded-lg font-mono bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as any)}
              className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <textarea
            rows={10}
            value={sourceCode}
            onChange={(e) => setSourceCode(e.target.value)}
            className="w-full p-3 rounded-lg font-mono text-xs bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100"
          />

          <div className="space-y-1.5">
            <label className="text-[11px] font-medium text-slate-500">Test Payload (evaluated alongside live stored SIEM logs)</label>
            <textarea
              rows={2}
              value={samplePayload}
              onChange={(e) => setSamplePayload(e.target.value)}
              className="w-full p-2.5 rounded-lg font-mono text-[11px] bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
            />
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={handleTest}
              className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold inline-flex items-center gap-1.5"
            >
              <Play size={13} /> Test Against Live SIEM
            </button>
            <button
              type="button"
              onClick={handleSave}
              className="px-3.5 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-semibold inline-flex items-center gap-1.5"
            >
              <Save size={13} /> Save Version
            </button>
            <button
              type="button"
              onClick={handleDeploy}
              className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1.5"
            >
              <UploadCloud size={13} /> Promote to Live SIEM
            </button>
          </div>

          {testResult && (
            <div className="p-4 rounded-lg border border-emerald-500/30 bg-emerald-500/5 space-y-2">
              <div className="flex items-center gap-2 font-semibold text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 size={14} />
                <span>
                  Compiled Regex: <code className="font-mono">{testResult.compiledPattern}</code> · {testResult.totalMatches} match(es)
                </span>
              </div>
              <div className="text-[11px] text-slate-600 dark:text-slate-400">
                Payload matches: {testResult.payloadMatches?.length || 0} · Stored SIEM log matches:{' '}
                {testResult.matchedSiemEvents?.length || 0}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
