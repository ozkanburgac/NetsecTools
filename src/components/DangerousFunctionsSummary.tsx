import React, { useState, useMemo } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Activity,
  Layers,
  Filter,
  Trash2,
  FileCode,
  ArrowUpRight,
  TrendingUp,
  RotateCcw,
  CheckCircle2,
  Lock,
  Download,
  FileSpreadsheet,
} from 'lucide-react';

export interface DangerousFunctionMeta {
  name: string;
  category: 'RCE / Command Execution' | 'Dynamic Evaluation' | 'Obfuscation & Unpacking' | 'Process Pipeline';
  regex: RegExp;
  color: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  description: string;
}

export const MONITORED_FUNCTIONS: DangerousFunctionMeta[] = [
  {
    name: 'eval',
    category: 'Dynamic Evaluation',
    regex: /\b(eval)\s*\(/gi,
    color: '#ef4444',
    severity: 'CRITICAL',
    description: 'Dynamic arbitrary PHP code evaluation',
  },
  {
    name: 'system',
    category: 'RCE / Command Execution',
    regex: /\b(system)\s*\(/gi,
    color: '#f97316',
    severity: 'CRITICAL',
    description: 'Direct OS shell command execution with output',
  },
  {
    name: 'shell_exec',
    category: 'RCE / Command Execution',
    regex: /\b(shell_exec)\s*\(/gi,
    color: '#f43f5e',
    severity: 'CRITICAL',
    description: 'Command execution returning output string',
  },
  {
    name: 'passthru',
    category: 'RCE / Command Execution',
    regex: /\b(passthru)\s*\(/gi,
    color: '#ea580c',
    severity: 'CRITICAL',
    description: 'Raw binary output command execution',
  },
  {
    name: 'exec',
    category: 'RCE / Command Execution',
    regex: /(?:^|[^a-zA-Z0-9_])(exec)\s*\(/gi,
    color: '#e11d48',
    severity: 'CRITICAL',
    description: 'Synchronous command execution',
  },
  {
    name: 'assert',
    category: 'Dynamic Evaluation',
    regex: /\b(assert)\s*\(/gi,
    color: '#eab308',
    severity: 'HIGH',
    description: 'Dynamic expression assertion execution',
  },
  {
    name: 'base64_decode',
    category: 'Obfuscation & Unpacking',
    regex: /\b(base64_decode)\s*\(/gi,
    color: '#8b5cf6',
    severity: 'HIGH',
    description: 'Decodes base64-encoded strings (webshell droppers)',
  },
  {
    name: 'gzinflate',
    category: 'Obfuscation & Unpacking',
    regex: /\b(gzinflate)\s*\(/gi,
    color: '#a855f7',
    severity: 'HIGH',
    description: 'Decompresses DEFLATE webshell stagers',
  },
  {
    name: 'proc_open',
    category: 'Process Pipeline',
    regex: /\b(proc_open|popen)\s*\(/gi,
    color: '#06b6d4',
    severity: 'HIGH',
    description: 'Bi-directional process pipeline creation',
  },
  {
    name: 'preg_replace (/e)',
    category: 'Dynamic Evaluation',
    regex: /preg_replace\s*\(\s*['"][^'"]*\/e['"]/gi,
    color: '#ec4899',
    severity: 'CRITICAL',
    description: 'Code execution via deprecated regex /e modifier',
  },
  {
    name: 'create_function',
    category: 'Dynamic Evaluation',
    regex: /\b(create_function)\s*\(/gi,
    color: '#d946ef',
    severity: 'HIGH',
    description: 'Dynamic anonymous function creation',
  },
];

export interface ScannedFileRecord {
  id: string;
  filename: string;
  timestamp: string;
  threatLevel: string;
  riskScore: number;
  payloadSnippet?: string;
  fullPayload?: string;
  functionCounts: Record<string, number>;
  totalDangerousCalls: number;
}

export function extractFunctionCounts(code: string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const fn of MONITORED_FUNCTIONS) {
    const matches = code.match(fn.regex);
    counts[fn.name] = matches ? matches.length : 0;
  }
  return counts;
}

interface DangerousFunctionsSummaryProps {
  scannedFiles: ScannedFileRecord[];
  onLoadFileToScanner: (filename: string, payload?: string) => void;
  onResetTelemetry: () => void;
  onScanAnother: () => void;
}

export default function DangerousFunctionsSummary({
  scannedFiles,
  onLoadFileToScanner,
  onResetTelemetry,
  onScanAnother,
}: DangerousFunctionsSummaryProps) {
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<'COUNT_DESC' | 'NAME_ASC'>('COUNT_DESC');
  const [chartOrientation, setChartOrientation] = useState<'VERTICAL' | 'HORIZONTAL'>('VERTICAL');
  const [selectedFunctionDetail, setSelectedFunctionDetail] = useState<string | null>(null);

  // Categories list
  const categories = ['ALL', 'RCE / Command Execution', 'Dynamic Evaluation', 'Obfuscation & Unpacking', 'Process Pipeline'];

  // Aggregate counts across all scanned files
  const aggregatedData = useMemo(() => {
    const map: Record<string, { count: number; filesDetectedIn: Set<string> }> = {};
    for (const fn of MONITORED_FUNCTIONS) {
      map[fn.name] = { count: 0, filesDetectedIn: new Set() };
    }

    for (const file of scannedFiles) {
      for (const [fnName, count] of Object.entries(file.functionCounts)) {
        if (map[fnName]) {
          map[fnName].count += count;
          if (count > 0) {
            map[fnName].filesDetectedIn.add(file.filename);
          }
        }
      }
    }

    let items = MONITORED_FUNCTIONS.map((meta) => {
      const stats = map[meta.name] || { count: 0, filesDetectedIn: new Set() };
      return {
        name: meta.name,
        category: meta.category,
        count: stats.count,
        filesCount: stats.filesDetectedIn.size,
        color: meta.color,
        severity: meta.severity,
        description: meta.description,
      };
    });

    // Filter by category
    if (selectedCategory !== 'ALL') {
      items = items.filter((item) => item.category === selectedCategory);
    }

    // Sort
    if (sortBy === 'COUNT_DESC') {
      items.sort((a, b) => b.count - a.count);
    } else {
      items.sort((a, b) => a.name.localeCompare(b.name));
    }

    return items;
  }, [scannedFiles, selectedCategory, sortBy]);

  // Overall Statistics
  const totalCalls = useMemo(() => {
    return aggregatedData.reduce((acc, curr) => acc + curr.count, 0);
  }, [aggregatedData]);

  const topFunction = useMemo(() => {
    if (aggregatedData.length === 0) return null;
    const sorted = [...aggregatedData].sort((a, b) => b.count - a.count);
    return sorted[0].count > 0 ? sorted[0] : null;
  }, [aggregatedData]);

  const filesWithThreatsCount = useMemo(() => {
    return scannedFiles.filter((f) => f.totalDangerousCalls > 0).length;
  }, [scannedFiles]);

  const highRiskRatio = scannedFiles.length > 0
    ? Math.round((filesWithThreatsCount / scannedFiles.length) * 100)
    : 0;

  // Custom Recharts Tooltip
  const CustomTooltip = ({ active, payload }: any) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload;
      const percentage = totalCalls > 0 ? ((data.count / totalCalls) * 100).toFixed(1) : 0;
      return (
        <div className="bg-zinc-900 border border-zinc-700/80 p-3.5 rounded-xl shadow-xl text-xs space-y-1.5 max-w-xs font-sans">
          <div className="flex items-center justify-between gap-2 border-b border-zinc-800 pb-1.5">
            <span className="font-mono font-bold text-sm text-zinc-100">{data.name}()</span>
            <span
              className="px-2 py-0.5 rounded text-[10px] font-bold uppercase"
              style={{ backgroundColor: `${data.color}25`, color: data.color }}
            >
              {data.severity}
            </span>
          </div>
          <div className="text-zinc-400 text-[11px]">{data.description}</div>
          <div className="pt-1 flex items-center justify-between text-zinc-300">
            <span>Detected Invocations:</span>
            <span className="font-mono font-bold text-white text-sm">{data.count}</span>
          </div>
          <div className="flex items-center justify-between text-zinc-400 text-[10px]">
            <span>Telemetry Share:</span>
            <span className="font-mono font-semibold">{percentage}% of all calls</span>
          </div>
          <div className="flex items-center justify-between text-zinc-400 text-[10px]">
            <span>Present In:</span>
            <span className="font-mono text-zinc-300">{data.filesCount} attachment(s)</span>
          </div>
        </div>
      );
    }
    return null;
  };

  const handleExportCSV = () => {
    const headers = ['Function Name', 'Category', 'Severity', 'Total Detected Invocations', 'Present In Files Count', 'Description'];
    const rows = aggregatedData.map((fn) => [
      `"${fn.name}()"`,
      `"${fn.category}"`,
      `"${fn.severity}"`,
      fn.count,
      fn.filesCount,
      `"${fn.description.replace(/"/g, '""')}"`,
    ]);

    const fileHeaders = ['Scan ID', 'Filename', 'Threat Level', 'Risk Score', 'Total Dangerous Calls', 'Detected Functions', 'Timestamp'];
    const fileRows = scannedFiles.map((file) => {
      const detected = Object.entries(file.functionCounts)
        .filter(([_, count]) => count > 0)
        .map(([fn, count]) => `${fn}:${count}`)
        .join('; ');
      return [
        `"${file.id}"`,
        `"${file.filename}"`,
        `"${file.threatLevel}"`,
        file.riskScore,
        file.totalDangerousCalls,
        `"${detected}"`,
        `"${file.timestamp}"`,
      ];
    });

    const csvContent = [
      '# DANGEROUS PHP FUNCTIONS AUDIT REPORT - MAIL GATEWAY DEFENSE',
      `# Generated: ${new Date().toISOString()}`,
      `# Total Scanned Attachments: ${scannedFiles.length}`,
      `# Total Dangerous Invocations: ${totalCalls}`,
      '',
      '=== AGGREGATED FUNCTION OCCURRENCES ===',
      headers.join(','),
      ...rows.map((r) => r.join(',')),
      '',
      '=== PER-ATTACHMENT AUDIT LOG ===',
      fileHeaders.join(','),
      ...fileRows.map((r) => r.join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `php_dangerous_functions_audit_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportJSON = () => {
    const exportData = {
      reportType: 'MAIL_GATEWAY_WEBSHELL_FUNCTION_TELEMETRY',
      generatedAt: new Date().toISOString(),
      summaryMetrics: {
        totalAttachmentsScanned: scannedFiles.length,
        totalDangerousCalls: totalCalls,
        topDetectedPrimitive: topFunction ? topFunction.name : null,
        threatContaminationRatePercent: highRiskRatio,
      },
      aggregatedFunctionMetrics: aggregatedData,
      scannedFiles,
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `php_dangerous_functions_audit_${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Top Header Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="px-2.5 py-1 text-xs font-semibold rounded-md bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20 flex items-center gap-1.5">
                <Activity size={12} />
                Dynamic Telemetry Panel
              </span>
              <span className="px-2.5 py-1 text-xs font-medium rounded-md bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400">
                11 Dangerous Sinks Monitored
              </span>
            </div>
            <h3 className="text-xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
              <ShieldAlert className="text-red-500" size={22} />
              Dangerous PHP Functions Detection Summary
            </h3>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl">
              Real-time aggregation of dangerous code execution primitives (e.g., <code>eval</code>, <code>system</code>, <code>shell_exec</code>, <code>passthru</code>) and unpacking routines detected across inspected email gateway attachments.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={handleExportCSV}
              className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors shadow-sm"
              title="Download CSV audit report of function counts and attachments"
            >
              <Download size={14} />
              Export CSV
            </button>
            <button
              onClick={handleExportJSON}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors border border-zinc-200 dark:border-zinc-700"
              title="Download full JSON telemetry export"
            >
              <FileSpreadsheet size={14} />
              Export JSON
            </button>
            <button
              onClick={onScanAnother}
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors shadow-sm"
            >
              <FileCode size={14} />
              Scan New Attachment
            </button>
            <button
              onClick={onResetTelemetry}
              className="px-3 py-1.5 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
              title="Reset to default gateway telemetry"
            >
              <RotateCcw size={14} />
              Reset Baseline
            </button>
          </div>
        </div>
      </div>

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Scanned Files */}
        <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between text-zinc-400 mb-1">
            <span className="text-xs font-medium">Scanned Attachments</span>
            <Layers size={16} className="text-blue-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
            {scannedFiles.length}
          </div>
          <div className="text-[11px] text-zinc-500 mt-1 flex items-center gap-1">
            <span>{filesWithThreatsCount} files flagged with threat calls</span>
          </div>
        </div>

        {/* Total Invocations */}
        <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between text-zinc-400 mb-1">
            <span className="text-xs font-medium">Dangerous Calls Detected</span>
            <ShieldAlert size={16} className="text-red-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-red-600 dark:text-red-400">
            {totalCalls}
          </div>
          <div className="text-[11px] text-zinc-500 mt-1 flex items-center gap-1">
            <span>Across all monitored categories</span>
          </div>
        </div>

        {/* Top Detected Primitive */}
        <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between text-zinc-400 mb-1">
            <span className="text-xs font-medium">Top Detected Primitive</span>
            <TrendingUp size={16} className="text-amber-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-500 truncate">
            {topFunction ? `${topFunction.name}()` : 'None'}
          </div>
          <div className="text-[11px] text-zinc-500 mt-1">
            {topFunction ? `${topFunction.count} calls (${topFunction.filesCount} files)` : 'No calls logged'}
          </div>
        </div>

        {/* High Risk Attachment Ratio */}
        <div className="p-4 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl shadow-sm">
          <div className="flex items-center justify-between text-zinc-400 mb-1">
            <span className="text-xs font-medium">RCE Contamination Rate</span>
            <AlertTriangle size={16} className="text-purple-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-purple-600 dark:text-purple-400">
            {highRiskRatio}%
          </div>
          <div className="text-[11px] text-zinc-500 mt-1">
            <span>{filesWithThreatsCount} of {scannedFiles.length} files contain sinks</span>
          </div>
        </div>
      </div>

      {/* Main Recharts BarChart Visualization Card */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
        {/* Controls Toolbar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800 pb-4">
          {/* Category Filter Pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-zinc-400 flex items-center gap-1 mr-1">
              <Filter size={12} />
              Filter:
            </span>
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setSelectedCategory(cat)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all ${
                  selectedCategory === cat
                    ? 'bg-emerald-600 text-white shadow-sm'
                    : 'bg-zinc-100 dark:bg-zinc-800/80 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          {/* Sort & Orientation Toggles */}
          <div className="flex items-center gap-2 text-xs">
            <div className="flex items-center bg-zinc-100 dark:bg-zinc-800 rounded-lg p-0.5 border border-zinc-200 dark:border-zinc-700">
              <button
                onClick={() => setSortBy('COUNT_DESC')}
                className={`px-2 py-1 rounded-md text-[11px] font-medium transition-colors ${
                  sortBy === 'COUNT_DESC' ? 'bg-white dark:bg-zinc-700 text-zinc-900 dark:text-zinc-100 shadow-xs' : 'text-zinc-500'
                }`}
              >
                Most Calls
              </button>
              <button
                onClick={() => setSortBy('NAME_ASC')}
                className={`px-2 py-1 rounded-md text-[11px] font-medium transition-colors ${
                  sortBy === 'NAME_ASC' ? 'bg-white dark:bg-zinc-700 text-zinc-900 dark:text-zinc-100 shadow-xs' : 'text-zinc-500'
                }`}
              >
                Name (A-Z)
              </button>
            </div>

            <button
              onClick={() => setChartOrientation(chartOrientation === 'VERTICAL' ? 'HORIZONTAL' : 'VERTICAL')}
              className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 border border-zinc-200 dark:border-zinc-700 rounded-lg text-[11px] font-medium text-zinc-700 dark:text-zinc-300 transition-colors"
            >
              {chartOrientation === 'VERTICAL' ? 'Horizontal Chart' : 'Vertical Chart'}
            </button>
          </div>
        </div>

        {/* HTML/CSS Bar Breakdown List */}
        <div className="w-full max-h-80 overflow-y-auto space-y-3 pt-2 pr-1">
          {aggregatedData.length > 0 ? (
            aggregatedData.map((entry: any, index: number) => {
              const maxCount = Math.max(...aggregatedData.map((d: any) => d.count), 1);
              const pct = Math.min(100, Math.max(10, (entry.count / maxCount) * 100));
              const isSelected = selectedFunctionDetail === entry.name;
              return (
                <div 
                  key={index}
                  onClick={() => setSelectedFunctionDetail(isSelected ? null : entry.name)}
                  className={`p-3 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                    isSelected ? 'bg-purple-500/15 border-purple-500/50 shadow-md' : 'bg-zinc-50 dark:bg-zinc-800/40 border-zinc-200 dark:border-zinc-800 hover:border-zinc-400'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <span className="w-3 h-3 rounded-full" style={{ backgroundColor: entry.color }} />
                      <span className="font-bold font-mono text-zinc-900 dark:text-zinc-100">{entry.name}</span>
                      <span className="text-[10px] text-zinc-400 uppercase bg-zinc-200 dark:bg-zinc-700 px-1.5 py-0.5 rounded">{entry.category}</span>
                    </div>
                    <span className="font-mono font-bold text-xs" style={{ color: entry.color }}>{entry.count} occurrences</span>
                  </div>
                  <div className="w-full bg-zinc-200 dark:bg-zinc-700 rounded-full h-2 overflow-hidden">
                    <div className="h-2 rounded-full transition-all" style={{ width: `${pct}%`, backgroundColor: entry.color }} />
                  </div>
                </div>
              );
            })
          ) : (
            <div className="h-full flex items-center justify-center text-zinc-400 text-xs py-10">
              No dangerous functions detected matching current filter.
            </div>
          )}
        </div>

        {/* Legend Ribbon */}
        <div className="flex flex-wrap items-center justify-between text-[11px] text-zinc-400 pt-2 border-t border-zinc-200 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
              Dynamic Eval (eval / assert)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
              RCE / Command (system / exec)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-purple-500" />
              Unpacking (base64 / gzinflate)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-cyan-500" />
              Process Pipeline (proc_open)
            </span>
          </div>
          <span className="text-[10px] italic">
            Tip: Click any bar to inspect specific function details
          </span>
        </div>
      </div>

      {/* Selected Function Deep-Dive Banner */}
      {selectedFunctionDetail && (
        <div className="p-4 bg-zinc-900 border border-zinc-700/80 rounded-2xl text-xs space-y-2">
          {(() => {
            const detail = aggregatedData.find((d) => d.name === selectedFunctionDetail);
            if (!detail) return null;
            return (
              <>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-3 h-3 rounded-full" style={{ backgroundColor: detail.color }} />
                    <span className="font-mono font-bold text-sm text-zinc-100">{detail.name}()</span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-zinc-800 text-zinc-300">
                      {detail.category}
                    </span>
                  </div>
                  <button
                    onClick={() => setSelectedFunctionDetail(null)}
                    className="text-zinc-400 hover:text-zinc-200 text-xs"
                  >
                    Close
                  </button>
                </div>
                <p className="text-zinc-300 text-[11px] leading-relaxed">{detail.description}</p>
                <div className="flex flex-wrap items-center gap-4 text-zinc-400 text-[11px] pt-1 border-t border-zinc-800">
                  <span>Total Invocations: <strong className="text-white font-mono">{detail.count}</strong></span>
                  <span>Observed in <strong className="text-white font-mono">{detail.filesCount}</strong> attachments</span>
                  <span>Threat Severity: <strong className="text-red-400 uppercase font-mono">{detail.severity}</strong></span>
                </div>
              </>
            );
          })()}
        </div>
      )}

      {/* Scanned Files Breakdown Table */}
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h4 className="font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2 text-sm">
              <FileCode size={16} className="text-emerald-500" />
              Scanned Files & Dangerous Function Breakdown ({scannedFiles.length})
            </h4>
            <p className="text-xs text-zinc-400 mt-0.5">
              Per-file telemetry audit showing granular function counts and one-click scanner reloading.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase font-mono text-[10px]">
                <th className="py-2.5 px-3">Scan ID</th>
                <th className="py-2.5 px-3">Attachment Filename</th>
                <th className="py-2.5 px-3">Threat Assessment</th>
                <th className="py-2.5 px-3">Detected Sinks & Functions</th>
                <th className="py-2.5 px-3">Total Calls</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
              {scannedFiles.map((file) => {
                const detectedEntries = Object.entries(file.functionCounts).filter(([_, count]) => count > 0);
                return (
                  <tr key={file.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors">
                    <td className="py-3 px-3 text-zinc-400 text-[11px]">{file.id}</td>
                    <td className="py-3 px-3 font-medium text-zinc-800 dark:text-zinc-200 font-sans max-w-[180px] truncate" title={file.filename}>
                      {file.filename}
                    </td>
                    <td className="py-3 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        file.threatLevel === 'CRITICAL' ? 'bg-red-500/15 text-red-500' :
                        file.threatLevel === 'HIGH' ? 'bg-orange-500/15 text-orange-500' :
                        file.threatLevel === 'MEDIUM' ? 'bg-amber-500/15 text-amber-500' :
                        'bg-emerald-500/15 text-emerald-500'
                      }`}>
                        {file.threatLevel} ({file.riskScore})
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      {detectedEntries.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {detectedEntries.map(([fn, count]) => {
                            const meta = MONITORED_FUNCTIONS.find((m) => m.name === fn);
                            return (
                              <span
                                key={fn}
                                className="px-1.5 py-0.5 rounded text-[10px] font-semibold flex items-center gap-1 border"
                                style={{
                                  backgroundColor: meta ? `${meta.color}15` : '#27272a',
                                  color: meta ? meta.color : '#e4e4e7',
                                  borderColor: meta ? `${meta.color}35` : '#3f3f46',
                                }}
                              >
                                {fn}
                                <span className="opacity-80">×{count}</span>
                              </span>
                            );
                          })}
                        </div>
                      ) : (
                        <span className="text-zinc-400 dark:text-zinc-500 font-sans text-[11px] italic">
                          None (Clean)
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3">
                      <span className={`font-bold ${file.totalDangerousCalls > 0 ? 'text-red-500' : 'text-emerald-500'}`}>
                        {file.totalDangerousCalls}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-sans">
                      <button
                        onClick={() => onLoadFileToScanner(file.filename, file.fullPayload || file.payloadSnippet)}
                        className="px-2.5 py-1 bg-zinc-100 dark:bg-zinc-800 hover:bg-zinc-200 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded text-[11px] font-medium transition-colors inline-flex items-center gap-1"
                      >
                        Inspect
                        <ArrowUpRight size={12} />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
