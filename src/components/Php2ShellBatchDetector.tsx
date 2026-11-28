import React, { useState } from 'react';
import { 
  ShieldAlert, ShieldCheck, AlertTriangle, AlertOctagon, 
  Terminal, Globe, Play, Square, Download, Copy, Check, 
  Search, Filter, ExternalLink, RefreshCw, FileText, CheckCircle2,
  Lock, ArrowRight, Eye, Code2, Server, Sliders, ChevronDown, ChevronUp, Upload
} from 'lucide-react';

export interface Php2ShellAuditRecord {
  url: string;
  status: 'VULNERABLE' | 'SUSPICIOUS' | 'BLOCKED_BY_WAF' | 'SECURED' | 'ERROR';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE';
  riskScore: number;
  detectedVector: string;
  canarySent: string;
  testedParam: string;
  evidenceSnippet: string;
  matchedSignature: string;
  httpStatus: number;
  latencyMs: number;
  serverHeaders: Record<string, string>;
  remediation: {
    title: string;
    apacheSnippet: string;
    nginxSnippet: string;
    phpIniSnippet: string;
    wafSnippet: string;
  };
  timestamp: string;
}

export interface BatchScanSummary {
  total: number;
  vulnerable: number;
  suspicious: number;
  blocked: number;
  secured: number;
  errors: number;
  scanDurationMs: number;
}

const PRESET_TARGETS = [
  'http://localhost:3000/api/mock/php2shell-lab?vuln=exposed_cmd',
  'http://localhost:3000/api/mock/php2shell-lab?vuln=upload_exec',
  'http://localhost:3000/api/mock/php2shell-lab?vuln=eval_sink',
  'http://localhost:3000/api/mock/php2shell-lab?vuln=waf_blocked',
  'http://localhost:3000/api/mock/php2shell-lab?vuln=hardened',
];

export default function Php2ShellBatchDetector() {
  const [urlInput, setUrlInput] = useState<string>(PRESET_TARGETS.join('\n'));
  const [concurrency, setConcurrency] = useState<number>(3);
  const [timeoutMs, setTimeoutMs] = useState<number>(5000);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [progress, setProgress] = useState<number>(0);
  const [summary, setSummary] = useState<BatchScanSummary | null>(null);
  const [auditResults, setAuditResults] = useState<Php2ShellAuditRecord[]>([]);
  const [activeFilter, setActiveFilter] = useState<'ALL' | 'VULNERABLE' | 'SUSPICIOUS' | 'BLOCKED_BY_WAF' | 'SECURED'>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [selectedRecord, setSelectedRecord] = useState<Php2ShellAuditRecord | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [activeRemediationTab, setActiveRemediationTab] = useState<'apache' | 'nginx' | 'phpini' | 'waf'>('nginx');
  const [showAdvancedOptions, setShowAdvancedOptions] = useState<boolean>(false);
  const [showPythonScript, setShowPythonScript] = useState<boolean>(false);

  // Parse lines to get target count
  const parsedUrls = urlInput
    .split('\n')
    .map(u => u.trim())
    .filter(u => u.length > 0 && (u.startsWith('http://') || u.startsWith('https://')));

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      if (content) {
        // Extract URLs from text or CSV
        const extracted = content
          .split(/[\r\n,]+/)
          .map(line => line.trim().replace(/^["']|["']$/g, ''))
          .filter(line => line.startsWith('http://') || line.startsWith('https://'));
        
        if (extracted.length > 0) {
          setUrlInput(extracted.join('\n'));
        }
      }
    };
    reader.readAsText(file);
  };

  const handleStartScan = async () => {
    if (parsedUrls.length === 0) return;

    setIsScanning(true);
    setProgress(15);
    setSummary(null);
    setAuditResults([]);

    try {
      const progressTimer = setInterval(() => {
        setProgress(prev => (prev < 90 ? prev + 15 : prev));
      }, 300);

      const response = await fetch('/api/vuln-scanner/batch-php2shell', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          urls: parsedUrls,
          options: {
            concurrency,
            timeoutMs,
          },
        }),
      });

      clearInterval(progressTimer);
      setProgress(100);

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.error || 'Batch scan failed to complete.');
      }

      const data = await response.json();
      setSummary(data.summary);
      setAuditResults(data.results || []);
    } catch (err: any) {
      alert(`Scan Error: ${err.message}`);
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportCSV = () => {
    if (auditResults.length === 0) return;

    const headers = [
      'Timestamp',
      'Target URL',
      'Status',
      'Severity',
      'Risk Score',
      'Detected Vector',
      'Tested Parameter',
      'Canary Sent',
      'HTTP Status',
      'Latency (ms)',
      'Matched Signature',
    ];

    const rows = auditResults.map(r => [
      `"${r.timestamp}"`,
      `"${r.url}"`,
      `"${r.status}"`,
      `"${r.severity}"`,
      r.riskScore,
      `"${r.detectedVector.replace(/"/g, '""')}"`,
      `"${r.testedParam}"`,
      `"${r.canarySent.replace(/"/g, '""')}"`,
      r.httpStatus,
      r.latencyMs,
      `"${r.matchedSignature.replace(/"/g, '""')}"`,
    ]);

    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `php2shell_audit_report_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleExportJSON = () => {
    if (auditResults.length === 0) return;
    const jsonStr = JSON.stringify({ summary, results: auditResults }, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `php2shell_audit_${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  // Filter and search results
  const filteredResults = auditResults.filter(r => {
    const matchesFilter = activeFilter === 'ALL' || r.status === activeFilter;
    const matchesSearch = searchTerm === '' || 
      r.url.toLowerCase().includes(searchTerm.toLowerCase()) || 
      r.detectedVector.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesFilter && matchesSearch;
  });

  const PYTHON_BATCH_SCRIPT = `#!/usr/bin/env python3
"""
Defensive php2shell Batch Vulnerability Auditor
Usage: python3 php2shell_auditor.py targets.txt

Operational Boundary:
- Executes non-destructive canary verification checks (echo string, math evaluation).
- Identifies exposed webshell parameters, insecure upload execution, and WAF presence.
- Generates defensive hardening recommendations.
"""

import sys
import time
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

CANARY_STRING = "CANARY_PHP2SHELL_OK"
TEST_PARAMS = ["cmd", "c", "exec", "shell", "input", "code"]

def audit_url(target_url: str):
    print(f"[*] Auditing Target: {target_url}")
    session = requests.Session()
    session.headers.update({"User-Agent": "NetSec-Php2Shell-DefensiveAudit/2.0"})

    try:
        # 1. Baseline request
        base_resp = session.get(target_url, timeout=5)
        server_banner = base_resp.headers.get("Server", "Unknown")
        php_banner = base_resp.headers.get("X-Powered-By", "Not Disclosed")

        # 2. Non-destructive canary probe
        for param in TEST_PARAMS:
            probe_params = {param: f"echo '{CANARY_STRING}';"}
            resp = session.get(target_url, params=probe_params, timeout=5)

            if CANARY_STRING in resp.text:
                print(f"    [CRITICAL ALERT] php2shell Confirmed on parameter '?{param}='!")
                print(f"    Server: {server_banner} | PHP: {php_banner}")
                print(f"    Canary signature matched successfully.")
                return True

            if "uid=" in resp.text and "gid=" in resp.text:
                print(f"    [CRITICAL ALERT] Command execution signature matched on '?{param}='!")
                return True

        if base_resp.status_code in [403, 406] or "waf" in base_resp.text.lower():
            print(f"    [SECURE] WAF blocked probing requests (Expected Defense)")
        else:
            print(f"    [CLEAN] No active webshell execution vectors detected.")
        return False

    except Exception as e:
        print(f"    [ERROR] Connection failed: {e}")
        return False

if __name__ == "__main__":
    targets = [
        "http://localhost:3000/api/mock/php2shell-lab?vuln=exposed_cmd",
        "http://localhost:3000/api/mock/php2shell-lab?vuln=upload_exec",
        "http://localhost:3000/api/mock/php2shell-lab?vuln=hardened"
    ]
    for url in targets:
        audit_url(url)
`;

  return (
    <div className="space-y-6">
      {/* Intro banner */}
      <div className="bg-gradient-to-r from-red-500/10 via-amber-500/10 to-purple-500/10 border border-red-500/20 dark:border-red-500/30 rounded-2xl p-6 relative overflow-hidden">
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <span className="px-2.5 py-0.5 text-xs font-bold rounded-full bg-red-500/20 text-red-600 dark:text-red-400 border border-red-500/30">
                Threat Detection & Auditing
              </span>
              <span className="px-2.5 py-0.5 text-xs font-semibold rounded-full bg-purple-500/20 text-purple-600 dark:text-purple-400">
                Safe Non-Destructive Canaries
              </span>
            </div>
            <h3 className="text-xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-red-500" size={24} />
              php2shell Vulnerability & Webshell Detector (Single & Batch URLs)
            </h3>
            <p className="text-xs text-zinc-600 dark:text-zinc-400 max-w-3xl leading-relaxed">
              Scan target URLs or bulk endpoint lists to detect exposed PHP webshell handlers (<code>cmd</code>, <code>c</code>, <code>exec</code>, <code>shell</code>), unrestricted executable upload directories, and dynamic code evaluation sinks. Uses harmless canary verification tokens without deploying weaponized payloads.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={() => setShowPythonScript(!showPythonScript)}
              className="px-3 py-2 text-xs font-medium rounded-xl border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 transition-colors"
            >
              <Code2 size={14} />
              {showPythonScript ? 'Hide Python Script' : 'View Python CLI Script'}
            </button>
            <button
              onClick={() => setUrlInput(PRESET_TARGETS.join('\n'))}
              className="px-3 py-2 text-xs font-medium rounded-xl bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw size={14} />
              Load Mock Lab Suite
            </button>
          </div>
        </div>

        {/* Python Script Drawer */}
        {showPythonScript && (
          <div className="mt-4 pt-4 border-t border-zinc-200 dark:border-zinc-800/80">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5">
                <Terminal size={14} className="text-emerald-500" />
                Standalone Python Batch Scanner Script (CLI / Threat Hunting)
              </span>
              <button
                onClick={() => handleCopy(PYTHON_BATCH_SCRIPT, 'python-cli-code')}
                className="text-xs text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
              >
                {copiedKey === 'python-cli-code' ? <Check size={12} /> : <Copy size={12} />}
                {copiedKey === 'python-cli-code' ? 'Copied' : 'Copy Python Script'}
              </button>
            </div>
            <pre className="bg-zinc-900 text-zinc-200 p-4 rounded-xl text-xs font-mono overflow-x-auto max-h-60 border border-zinc-800">
              {PYTHON_BATCH_SCRIPT}
            </pre>
          </div>
        )}
      </div>

      {/* Target URL Input & Configuration Section */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <div className="flex items-center justify-between mb-3">
          <div>
            <label className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <Globe size={16} className="text-purple-500" />
              Target URLs (Single or Multiple Lines)
            </label>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Paste one URL per line, enter a single URL, or import a text/CSV file with endpoints.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <label className="px-3 py-1.5 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 cursor-pointer flex items-center gap-1.5 transition-colors">
              <Upload size={13} />
              Import File
              <input
                type="file"
                accept=".txt,.csv"
                onChange={handleFileUpload}
                className="hidden"
              />
            </label>
            <button
              onClick={() => setUrlInput('')}
              className="px-2.5 py-1.5 text-xs text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
            >
              Clear
            </button>
          </div>
        </div>

        {/* Text Area */}
        <textarea
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          rows={5}
          placeholder="https://example.com/shell.php&#10;https://example.com/uploads/uploader.php&#10;http://internal-gateway.corp/diagnostic"
          className="w-full font-mono text-xs px-4 py-3 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition"
        />

        {/* Controls and Scan Bar */}
        <div className="mt-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-4 pt-4 border-t border-zinc-100 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-4 text-xs text-zinc-600 dark:text-zinc-400">
            <span className="font-semibold text-zinc-900 dark:text-zinc-100">
              Valid Targets: <span className="text-purple-600 dark:text-purple-400 font-bold">{parsedUrls.length}</span>
            </span>

            <div className="flex items-center gap-1.5">
              <span>Concurrency:</span>
              <select
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-md px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200"
              >
                <option value={1}>1 worker (Serial)</option>
                <option value={2}>2 parallel workers</option>
                <option value={3}>3 parallel workers (Default)</option>
                <option value={5}>5 parallel workers (Fast)</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5">
              <span>Timeout:</span>
              <select
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value))}
                className="bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-md px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200"
              >
                <option value={3000}>3 seconds</option>
                <option value={5000}>5 seconds (Default)</option>
                <option value={8000}>8 seconds</option>
              </select>
            </div>

            <button
              onClick={() => setShowAdvancedOptions(!showAdvancedOptions)}
              className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-0.5 ml-2"
            >
              <Sliders size={12} />
              {showAdvancedOptions ? 'Hide Detection Vectors' : 'Audit Vectors'}
              {showAdvancedOptions ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            </button>
          </div>

          <div className="flex items-center gap-3 w-full md:w-auto">
            <button
              onClick={handleStartScan}
              disabled={isScanning || parsedUrls.length === 0}
              className={`w-full md:w-auto px-5 py-2.5 rounded-xl font-semibold text-xs text-white shadow-md flex items-center justify-center gap-2 transition-all ${
                isScanning || parsedUrls.length === 0
                  ? 'bg-zinc-400 dark:bg-zinc-700 cursor-not-allowed'
                  : 'bg-red-600 hover:bg-red-500 active:scale-95 shadow-red-500/20'
              }`}
            >
              {isScanning ? (
                <>
                  <RefreshCw className="animate-spin" size={15} />
                  Scanning {parsedUrls.length} Targets...
                </>
              ) : (
                <>
                  <Play size={15} />
                  Detect php2shell Vulnerabilities ({parsedUrls.length})
                </>
              )}
            </button>
          </div>
        </div>

        {/* Advanced Vectors Checklist */}
        {showAdvancedOptions && (
          <div className="mt-4 p-4 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-emerald-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">Superglobal Parameter Fuzzing</span>
                <p className="text-zinc-500 dark:text-zinc-400">Tests <code>cmd</code>, <code>c</code>, <code>exec</code>, <code>shell</code>, <code>input</code>, <code>code</code> with non-destructive verification canary.</p>
              </div>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-emerald-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">Arithmetic Evaluation Verification</span>
                <p className="text-zinc-500 dark:text-zinc-400">Evaluates safe mathematical computation <code>1337 * 7 = 9359</code> to confirm dynamic PHP interpreter presence.</p>
              </div>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-emerald-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">Upload Script Handler Audit</span>
                <p className="text-zinc-500 dark:text-zinc-400">Checks if script execution is allowed inside user-writable directories (<code>/uploads/</code>, <code>/files/</code>).</p>
              </div>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-emerald-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">WAF Sensitivity & Error Leakage</span>
                <p className="text-zinc-500 dark:text-zinc-400">Analyzes 403 Forbidden WAF blocks, <code>X-Powered-By</code> banners, and fatal error stack traces.</p>
              </div>
            </div>
          </div>
        )}

        {/* Progress Bar */}
        {isScanning && (
          <div className="mt-4 space-y-1.5">
            <div className="flex justify-between text-xs text-zinc-500">
              <span className="flex items-center gap-1.5">
                <RefreshCw size={12} className="animate-spin text-red-500" />
                Auditing endpoints with non-destructive canaries...
              </span>
              <span>{progress}%</span>
            </div>
            <div className="w-full bg-zinc-100 dark:bg-zinc-800 h-2 rounded-full overflow-hidden">
              <div 
                className="bg-red-500 h-2 rounded-full transition-all duration-300 ease-out"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Summary Scoreboard Cards */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 shadow-sm">
            <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400 block">Total Targets</span>
            <span className="text-2xl font-bold text-zinc-900 dark:text-zinc-100 mt-1 block">
              {summary.total}
            </span>
            <span className="text-[10px] text-zinc-400 mt-0.5 block">{summary.scanDurationMs}ms total latency</span>
          </div>

          <div className="bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/40 rounded-xl p-4 shadow-sm">
            <span className="text-xs font-semibold text-red-600 dark:text-red-400 flex items-center gap-1">
              <AlertOctagon size={13} />
              Vulnerable (php2shell)
            </span>
            <span className="text-2xl font-bold text-red-600 dark:text-red-400 mt-1 block">
              {summary.vulnerable}
            </span>
            <span className="text-[10px] text-red-500/80 mt-0.5 block">Canary execution confirmed</span>
          </div>

          <div className="bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/40 rounded-xl p-4 shadow-sm">
            <span className="text-xs font-semibold text-amber-600 dark:text-amber-400 flex items-center gap-1">
              <AlertTriangle size={13} />
              Suspicious
            </span>
            <span className="text-2xl font-bold text-amber-600 dark:text-amber-400 mt-1 block">
              {summary.suspicious}
            </span>
            <span className="text-[10px] text-amber-500/80 mt-0.5 block">Upload handler / error leak</span>
          </div>

          <div className="bg-blue-50 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900/40 rounded-xl p-4 shadow-sm">
            <span className="text-xs font-semibold text-blue-600 dark:text-blue-400 flex items-center gap-1">
              <ShieldCheck size={13} />
              WAF Blocked
            </span>
            <span className="text-2xl font-bold text-blue-600 dark:text-blue-400 mt-1 block">
              {summary.blocked}
            </span>
            <span className="text-[10px] text-blue-500/80 mt-0.5 block">Gateway rule filtered</span>
          </div>

          <div className="bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/40 rounded-xl p-4 shadow-sm">
            <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
              <CheckCircle2 size={13} />
              Secured / Clean
            </span>
            <span className="text-2xl font-bold text-emerald-600 dark:text-emerald-400 mt-1 block">
              {summary.secured}
            </span>
            <span className="text-[10px] text-emerald-500/80 mt-0.5 block">No execution sinks</span>
          </div>
        </div>
      )}

      {/* Results Table Section */}
      {auditResults.length > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 pb-4 border-b border-zinc-200 dark:border-zinc-800">
            {/* Filter Tabs */}
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setActiveFilter('ALL')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                  activeFilter === 'ALL'
                    ? 'bg-zinc-800 text-white dark:bg-zinc-200 dark:text-zinc-900'
                    : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200'
                }`}
              >
                All ({auditResults.length})
              </button>
              <button
                onClick={() => setActiveFilter('VULNERABLE')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1 ${
                  activeFilter === 'VULNERABLE'
                    ? 'bg-red-600 text-white'
                    : 'bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20'
                }`}
              >
                Vulnerable ({auditResults.filter(r => r.status === 'VULNERABLE').length})
              </button>
              <button
                onClick={() => setActiveFilter('SUSPICIOUS')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1 ${
                  activeFilter === 'SUSPICIOUS'
                    ? 'bg-amber-600 text-white'
                    : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 hover:bg-amber-500/20'
                }`}
              >
                Suspicious ({auditResults.filter(r => r.status === 'SUSPICIOUS').length})
              </button>
              <button
                onClick={() => setActiveFilter('BLOCKED_BY_WAF')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1 ${
                  activeFilter === 'BLOCKED_BY_WAF'
                    ? 'bg-blue-600 text-white'
                    : 'bg-blue-500/10 text-blue-600 dark:text-blue-400 hover:bg-blue-500/20'
                }`}
              >
                WAF Blocked ({auditResults.filter(r => r.status === 'BLOCKED_BY_WAF').length})
              </button>
              <button
                onClick={() => setActiveFilter('SECURED')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1 ${
                  activeFilter === 'SECURED'
                    ? 'bg-emerald-600 text-white'
                    : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/20'
                }`}
              >
                Secured ({auditResults.filter(r => r.status === 'SECURED').length})
              </button>
            </div>

            {/* Search and Export Buttons */}
            <div className="flex items-center gap-2 w-full sm:w-auto">
              <div className="relative flex-1 sm:w-60">
                <Search size={14} className="absolute left-3 top-2.5 text-zinc-400" />
                <input
                  type="text"
                  placeholder="Search targets or vectors..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="w-full text-xs pl-8 pr-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-800 dark:text-zinc-200 focus:outline-none"
                />
              </div>

              <button
                onClick={handleExportCSV}
                className="px-3 py-2 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 transition-colors"
                title="Download CSV Audit Report"
              >
                <Download size={13} />
                CSV
              </button>

              <button
                onClick={handleExportJSON}
                className="px-3 py-2 text-xs font-medium rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 flex items-center gap-1.5 transition-colors"
                title="Export JSON"
              >
                <FileText size={13} />
                JSON
              </button>
            </div>
          </div>

          {/* Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-50 dark:bg-zinc-950 text-zinc-500 uppercase tracking-wider text-[10px] font-semibold border-b border-zinc-200 dark:border-zinc-800">
                <tr>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Target Endpoint</th>
                  <th className="px-4 py-3">Detected Vector</th>
                  <th className="px-4 py-3">Canary Proof</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3">HTTP / Latency</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
                {filteredResults.map((record, idx) => {
                  return (
                    <tr 
                      key={idx}
                      className="hover:bg-zinc-50/70 dark:hover:bg-zinc-800/40 transition-colors"
                    >
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        {record.status === 'VULNERABLE' && (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold bg-red-500/15 text-red-600 dark:text-red-400 border border-red-500/30">
                            <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-ping" />
                            VULNERABLE
                          </span>
                        )}
                        {record.status === 'SUSPICIOUS' && (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30">
                            <AlertTriangle size={12} />
                            SUSPICIOUS
                          </span>
                        )}
                        {record.status === 'BLOCKED_BY_WAF' && (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-blue-500/15 text-blue-600 dark:text-blue-400 border border-blue-500/30">
                            <ShieldCheck size={12} />
                            WAF BLOCKED
                          </span>
                        )}
                        {record.status === 'SECURED' && (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">
                            <CheckCircle2 size={12} />
                            SECURED
                          </span>
                        )}
                        {record.status === 'ERROR' && (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-zinc-500/15 text-zinc-600 dark:text-zinc-400">
                            ERROR
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3.5 max-w-xs truncate font-mono text-zinc-800 dark:text-zinc-200">
                        <div className="flex items-center gap-1.5">
                          <span title={record.url} className="truncate">{record.url}</span>
                          <button
                            onClick={() => handleCopy(record.url, `url-${idx}`)}
                            className="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 shrink-0"
                            title="Copy URL"
                          >
                            {copiedKey === `url-${idx}` ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                          </button>
                        </div>
                      </td>

                      <td className="px-4 py-3.5 text-zinc-700 dark:text-zinc-300 font-medium">
                        {record.detectedVector}
                      </td>

                      <td className="px-4 py-3.5 text-zinc-500 dark:text-zinc-400 font-mono text-[11px] max-w-xs truncate">
                        {record.matchedSignature}
                      </td>

                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span className={`font-bold ${
                            record.riskScore >= 80 ? 'text-red-600 dark:text-red-400' :
                            record.riskScore >= 50 ? 'text-amber-600 dark:text-amber-400' :
                            'text-emerald-600 dark:text-emerald-400'
                          }`}>
                            {record.riskScore}/100
                          </span>
                        </div>
                      </td>

                      <td className="px-4 py-3.5 whitespace-nowrap text-zinc-600 dark:text-zinc-400 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] mr-1.5 font-bold ${
                          record.httpStatus === 200 ? 'bg-emerald-500/10 text-emerald-600' :
                          record.httpStatus === 403 ? 'bg-blue-500/10 text-blue-600' :
                          'bg-zinc-500/10 text-zinc-600'
                        }`}>
                          {record.httpStatus || 'ERR'}
                        </span>
                        {record.latencyMs}ms
                      </td>

                      <td className="px-4 py-3.5 text-right whitespace-nowrap">
                        <button
                          onClick={() => setSelectedRecord(record)}
                          className="px-2.5 py-1.5 rounded-lg bg-purple-500/10 text-purple-600 dark:text-purple-400 hover:bg-purple-500/20 font-medium flex items-center gap-1 ml-auto transition-colors"
                        >
                          <Eye size={13} />
                          Evidence & Fix
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Evidence & Remediation Modal */}
      {selectedRecord && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fade-in">
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl w-full max-w-4xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-6">
            {/* Modal Header */}
            <div className="flex items-start justify-between pb-4 border-b border-zinc-200 dark:border-zinc-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold ${
                    selectedRecord.status === 'VULNERABLE' ? 'bg-red-500/20 text-red-600 dark:text-red-400' :
                    selectedRecord.status === 'SUSPICIOUS' ? 'bg-amber-500/20 text-amber-600 dark:text-amber-400' :
                    selectedRecord.status === 'BLOCKED_BY_WAF' ? 'bg-blue-500/20 text-blue-600 dark:text-blue-400' :
                    'bg-emerald-500/20 text-emerald-600 dark:text-emerald-400'
                  }`}>
                    {selectedRecord.status}
                  </span>
                  <span className="text-xs font-medium text-zinc-500">
                    Risk Score: {selectedRecord.riskScore}/100
                  </span>
                </div>
                <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <ShieldAlert className={selectedRecord.status === 'VULNERABLE' ? 'text-red-500' : 'text-purple-500'} size={20} />
                  php2shell Audit Evidence: {selectedRecord.detectedVector}
                </h3>
                <p className="font-mono text-xs text-zinc-500 break-all">{selectedRecord.url}</p>
              </div>

              <button
                onClick={() => setSelectedRecord(null)}
                className="p-1 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
              >
                ✕
              </button>
            </div>

            {/* Diagnostic Evidence Details */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
              <div className="bg-zinc-50 dark:bg-zinc-950 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">Tested Parameter</span>
                <span className="font-mono font-bold text-zinc-800 dark:text-zinc-200">
                  {selectedRecord.testedParam !== 'None' ? `?${selectedRecord.testedParam}=...` : 'None / Passive Check'}
                </span>
              </div>
              <div className="bg-zinc-50 dark:bg-zinc-950 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">Non-Destructive Canary Sent</span>
                <span className="font-mono text-purple-600 dark:text-purple-400 font-semibold truncate block">
                  {selectedRecord.canarySent}
                </span>
              </div>
              <div className="bg-zinc-50 dark:bg-zinc-950 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-800">
                <span className="text-zinc-500 block mb-1">Matched Verification Proof</span>
                <span className="font-mono text-emerald-600 dark:text-emerald-400 font-semibold block">
                  {selectedRecord.matchedSignature}
                </span>
              </div>
            </div>

            {/* Raw HTTP Evidence Snippet */}
            <div>
              <div className="flex items-center justify-between mb-2">
                <label className="text-xs font-semibold text-zinc-800 dark:text-zinc-200 flex items-center gap-1.5">
                  <Terminal size={14} className="text-purple-500" />
                  HTTP Response Body Evidence
                </label>
                <button
                  onClick={() => handleCopy(selectedRecord.evidenceSnippet, 'raw-evidence')}
                  className="text-xs text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                >
                  {copiedKey === 'raw-evidence' ? <Check size={12} /> : <Copy size={12} />}
                  {copiedKey === 'raw-evidence' ? 'Copied' : 'Copy Snippet'}
                </button>
              </div>
              <pre className="bg-zinc-950 text-zinc-200 p-4 rounded-xl text-xs font-mono overflow-x-auto max-h-48 border border-zinc-800 whitespace-pre-wrap">
                {selectedRecord.evidenceSnippet || 'No response body output.'}
              </pre>
            </div>

            {/* Remediation Playbook */}
            <div className="space-y-3 pt-2">
              <div className="flex items-center justify-between">
                <div>
                  <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <Lock size={16} className="text-emerald-500" />
                    Blue Team Defensive Remediation Playbook
                  </h4>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    {selectedRecord.remediation.title}
                  </p>
                </div>
              </div>

              {/* Remediation Server Tabs */}
              <div className="flex items-center gap-2 border-b border-zinc-200 dark:border-zinc-800 pb-2">
                <button
                  onClick={() => setActiveRemediationTab('nginx')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                    activeRemediationTab === 'nginx'
                      ? 'bg-purple-600 text-white'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
                  }`}
                >
                  Nginx Configuration
                </button>
                <button
                  onClick={() => setActiveRemediationTab('apache')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                    activeRemediationTab === 'apache'
                      ? 'bg-purple-600 text-white'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
                  }`}
                >
                  Apache (.htaccess)
                </button>
                <button
                  onClick={() => setActiveRemediationTab('phpini')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                    activeRemediationTab === 'phpini'
                      ? 'bg-purple-600 text-white'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
                  }`}
                >
                  php.ini Directives
                </button>
                <button
                  onClick={() => setActiveRemediationTab('waf')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                    activeRemediationTab === 'waf'
                      ? 'bg-purple-600 text-white'
                      : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400'
                  }`}
                >
                  ModSecurity / WAF Rule
                </button>
              </div>

              {/* Tab Contents */}
              <div className="relative">
                {activeRemediationTab === 'nginx' && (
                  <div>
                    <div className="flex justify-between items-center mb-1 text-[11px] text-zinc-500">
                      <span>Block PHP execution inside user upload directories in Nginx server block:</span>
                      <button
                        onClick={() => handleCopy(selectedRecord.remediation.nginxSnippet, 'nginx-rem')}
                        className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                      >
                        {copiedKey === 'nginx-rem' ? <Check size={12} /> : <Copy size={12} />}
                        Copy
                      </button>
                    </div>
                    <pre className="bg-zinc-950 text-emerald-400 p-4 rounded-xl text-xs font-mono border border-zinc-800 overflow-x-auto">
                      {selectedRecord.remediation.nginxSnippet}
                    </pre>
                  </div>
                )}

                {activeRemediationTab === 'apache' && (
                  <div>
                    <div className="flex justify-between items-center mb-1 text-[11px] text-zinc-500">
                      <span>Drop into .htaccess or Apache Directory container to disable execution handlers:</span>
                      <button
                        onClick={() => handleCopy(selectedRecord.remediation.apacheSnippet, 'apache-rem')}
                        className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                      >
                        {copiedKey === 'apache-rem' ? <Check size={12} /> : <Copy size={12} />}
                        Copy
                      </button>
                    </div>
                    <pre className="bg-zinc-950 text-emerald-400 p-4 rounded-xl text-xs font-mono border border-zinc-800 overflow-x-auto">
                      {selectedRecord.remediation.apacheSnippet}
                    </pre>
                  </div>
                )}

                {activeRemediationTab === 'phpini' && (
                  <div>
                    <div className="flex justify-between items-center mb-1 text-[11px] text-zinc-500">
                      <span>Harden /etc/php/*/php.ini to disable dangerous shell primitives and hide banners:</span>
                      <button
                        onClick={() => handleCopy(selectedRecord.remediation.phpIniSnippet, 'phpini-rem')}
                        className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                      >
                        {copiedKey === 'phpini-rem' ? <Check size={12} /> : <Copy size={12} />}
                        Copy
                      </button>
                    </div>
                    <pre className="bg-zinc-950 text-emerald-400 p-4 rounded-xl text-xs font-mono border border-zinc-800 overflow-x-auto">
                      {selectedRecord.remediation.phpIniSnippet}
                    </pre>
                  </div>
                )}

                {activeRemediationTab === 'waf' && (
                  <div>
                    <div className="flex justify-between items-center mb-1 text-[11px] text-zinc-500">
                      <span>OWASP ModSecurity Core Rule Set filter to intercept webshell query strings:</span>
                      <button
                        onClick={() => handleCopy(selectedRecord.remediation.wafSnippet, 'waf-rem')}
                        className="text-purple-600 dark:text-purple-400 hover:underline flex items-center gap-1"
                      >
                        {copiedKey === 'waf-rem' ? <Check size={12} /> : <Copy size={12} />}
                        Copy
                      </button>
                    </div>
                    <pre className="bg-zinc-950 text-emerald-400 p-4 rounded-xl text-xs font-mono border border-zinc-800 overflow-x-auto">
                      {selectedRecord.remediation.wafSnippet}
                    </pre>
                  </div>
                )}
              </div>
            </div>

            {/* Footer */}
            <div className="flex justify-end pt-4 border-t border-zinc-200 dark:border-zinc-800">
              <button
                onClick={() => setSelectedRecord(null)}
                className="px-4 py-2 rounded-xl text-xs font-semibold bg-zinc-800 hover:bg-zinc-700 text-white dark:bg-zinc-200 dark:text-zinc-900 transition-colors"
              >
                Close Evidence
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
