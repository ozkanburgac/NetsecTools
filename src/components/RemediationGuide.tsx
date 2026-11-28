import React, { useState, useEffect, useMemo } from 'react';
import { 
  Sparkles, ShieldCheck, ShieldAlert, CheckCircle2, Copy, Check, 
  ExternalLink, Download, RefreshCw, AlertTriangle, Terminal, 
  Layers, Lock, Filter, Search, ArrowRight, FileText, CheckSquare,
  Square, Shield, Cpu, Code2, AlertOctagon, ListOrdered, Server
} from 'lucide-react';
import type { ProbeResult } from './VulnerabilityScanner';

export interface RemediationGuideProps {
  vulnerabilities: ProbeResult[];
  targetContext?: {
    primaryUrl?: string;
    sensitivity?: string;
    totalScanned?: number;
  };
  onSwitchToScanner?: () => void;
}

export interface ActionPlanStep {
  stepNumber: number;
  phase: 'Immediate Mitigation (0-24h)' | 'Permanent Remediation (1-7d)' | 'Hardening & Continuous Monitoring';
  title: string;
  action: string;
  effort: 'Low' | 'Medium' | 'High';
  impact: 'Critical' | 'High' | 'Medium';
}

export interface VulnerabilityMitigationItem {
  id: string;
  targetUrl: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  vulnerabilityType: string;
  cveReference?: string;
  rootCause: string;
  immediateWorkaround: string;
  permanentFix: string;
  verificationCheck: string;
  codeSnippet?: {
    language: string;
    title: string;
    code: string;
  };
}

export interface WafRuleItem {
  id: string;
  system: 'ModSecurity (CRS)' | 'Nginx Ingress / Conf' | 'Cloudflare WAF Expression' | 'Apache .htaccess';
  title: string;
  description: string;
  rule: string;
}

export interface HardeningItem {
  category: string;
  title: string;
  description: string;
  snippet: string;
}

export interface RemediationData {
  success: boolean;
  generatedWithAi: boolean;
  modelUsed: string;
  timestamp: string;
  overallRiskLevel: 'Critical' | 'High' | 'Medium' | 'Low';
  executiveSummary: string;
  immediatePriorities: string[];
  actionPlan: ActionPlanStep[];
  vulnerabilityMitigations: VulnerabilityMitigationItem[];
  firewallWafRules: WafRuleItem[];
  configurationHardening: HardeningItem[];
}

export default function RemediationGuide({
  vulnerabilities,
  targetContext,
  onSwitchToScanner,
}: RemediationGuideProps) {
  const [loading, setLoading] = useState(false);
  const [remediation, setRemediation] = useState<RemediationData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'plan' | 'mitigations' | 'waf' | 'hardening'>('plan');
  const [completedSteps, setCompletedSteps] = useState<Record<number, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [searchFilter, setSearchFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'Critical' | 'High' | 'Medium' | 'Low'>('ALL');

  // Filter vulnerabilities to meaningful findings
  const actionableVulns = useMemo(() => {
    return vulnerabilities.filter(v => v.executionDetected || v.severity === 'Critical' || v.severity === 'High' || v.severity === 'Medium');
  }, [vulnerabilities]);

  const targetCount = vulnerabilities.length;

  const fetchRemediation = async (forceRefresh = false) => {
    if (vulnerabilities.length === 0) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch('/api/vulnerability-remediation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vulnerabilities: vulnerabilities.map(v => ({
            targetUrl: v.targetUrl,
            severity: v.severity,
            verdict: v.verdict,
            paramName: v.paramName,
            executionDetected: v.executionDetected,
            wafBlocked: v.wafBlocked,
            matchedSignature: v.matchedSignature,
            triggeredRule: v.triggeredRule,
            status: v.status,
            durationMs: v.durationMs,
            responseSnippet: v.responseSnippet,
            sensitivity: v.sensitivity,
            notes: v.notes,
          })),
          targetContext: {
            primaryUrl: targetContext?.primaryUrl || vulnerabilities[0]?.targetUrl,
            sensitivity: targetContext?.sensitivity || 'balanced',
            totalScanned: targetContext?.totalScanned || vulnerabilities.length,
          },
        }),
      });

      if (!response.ok) {
        throw new Error(`Server returned HTTP ${response.status}`);
      }

      const data: RemediationData = await response.json();
      setRemediation(data);
    } catch (err: any) {
      console.error('Failed to load remediation guide:', err);
      setError(err.message || 'Failed to generate mitigation strategies');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (vulnerabilities.length > 0 && !remediation) {
      fetchRemediation();
    }
  }, [vulnerabilities]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2200);
  };

  const toggleStep = (stepNumber: number) => {
    setCompletedSteps(prev => ({
      ...prev,
      [stepNumber]: !prev[stepNumber],
    }));
  };

  const handleExportMarkdown = () => {
    if (!remediation) return;

    let md = `# Application Security Remediation Guide\n\n`;
    md += `**Target URL:** ${targetContext?.primaryUrl || vulnerabilities[0]?.targetUrl || 'Audited Web System'}\n`;
    md += `**Overall Risk Level:** ${remediation.overallRiskLevel.toUpperCase()}\n`;
    md += `**Engine:** ${remediation.modelUsed} (${remediation.generatedWithAi ? 'AI Assisted' : 'Deterministic Heuristic'})\n`;
    md += `**Generated At:** ${new Date(remediation.timestamp).toUTCString()}\n\n`;
    
    md += `## Executive Summary\n${remediation.executiveSummary}\n\n`;
    
    md += `## Immediate Priorities\n`;
    remediation.immediatePriorities.forEach((p, i) => {
      md += `${i + 1}. ${p}\n`;
    });
    md += `\n`;

    md += `## Action Plan\n`;
    remediation.actionPlan.forEach(step => {
      const isDone = completedSteps[step.stepNumber] ? '[x]' : '[ ]';
      md += `- ${isDone} **Step ${step.stepNumber}: ${step.title}** (${step.phase})\n`;
      md += `  - Action: ${step.action}\n`;
      md += `  - Effort: ${step.effort} | Impact: ${step.impact}\n\n`;
    });

    md += `## Per-Vulnerability Mitigations\n`;
    remediation.vulnerabilityMitigations.forEach(m => {
      md += `### ${m.vulnerabilityType} [${m.severity.toUpperCase()}]\n`;
      md += `- **Target URL:** \`${m.targetUrl}\`\n`;
      if (m.cveReference) md += `- **Reference:** ${m.cveReference}\n`;
      md += `- **Root Cause:** ${m.rootCause}\n`;
      md += `- **Immediate Workaround:** ${m.immediateWorkaround}\n`;
      md += `- **Permanent Fix:** ${m.permanentFix}\n`;
      md += `- **Verification:** \`${m.verificationCheck}\`\n`;
      if (m.codeSnippet) {
        md += `\n\`\`\`${m.codeSnippet.language}\n// ${m.codeSnippet.title}\n${m.codeSnippet.code}\n\`\`\`\n`;
      }
      md += `\n`;
    });

    md += `## Web Application Firewall (WAF) Rules\n`;
    remediation.firewallWafRules.forEach(rule => {
      md += `### ${rule.title} (${rule.system})\n`;
      md += `${rule.description}\n\n`;
      md += `\`\`\`\n${rule.rule}\n\`\`\`\n\n`;
    });

    md += `## Hardening Recommendations\n`;
    remediation.configurationHardening.forEach(h => {
      md += `### ${h.title} [${h.category}]\n`;
      md += `${h.description}\n\n`;
      md += `\`\`\`\n${h.snippet}\n\`\`\`\n\n`;
    });

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `remediation-guide-${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  // Filtered mitigations
  const filteredMitigations = useMemo(() => {
    if (!remediation) return [];
    return remediation.vulnerabilityMitigations.filter(m => {
      if (severityFilter !== 'ALL' && m.severity !== severityFilter) return false;
      if (searchFilter) {
        const query = searchFilter.toLowerCase();
        return (
          m.vulnerabilityType.toLowerCase().includes(query) ||
          m.targetUrl.toLowerCase().includes(query) ||
          m.rootCause.toLowerCase().includes(query) ||
          (m.cveReference && m.cveReference.toLowerCase().includes(query))
        );
      }
      return true;
    });
  }, [remediation, severityFilter, searchFilter]);

  const totalSteps = remediation?.actionPlan.length || 0;
  const completedCount = Object.values(completedSteps).filter(Boolean).length;
  const progressPercent = totalSteps > 0 ? Math.round((completedCount / totalSteps) * 100) : 0;

  // Empty state if no scan was performed
  if (vulnerabilities.length === 0) {
    return (
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-10 text-center space-y-5 shadow-sm">
        <div className="w-16 h-16 rounded-2xl bg-purple-500/10 border border-purple-500/20 text-purple-600 dark:text-purple-400 flex items-center justify-center mx-auto shadow-inner">
          <Sparkles size={32} />
        </div>
        <div className="max-w-md mx-auto space-y-2">
          <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
            No Active Vulnerability Findings
          </h3>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
            The AI Remediation Guide analyzes findings from your target scans to generate step-by-step mitigation plans, code patches, and virtual patching rules.
          </p>
        </div>
        {onSwitchToScanner && (
          <button
            onClick={onSwitchToScanner}
            className="px-4 py-2.5 bg-purple-600 hover:bg-purple-500 text-white rounded-xl text-xs font-semibold inline-flex items-center gap-2 shadow-sm transition-colors"
          >
            <ArrowRight size={14} />
            Go to Scanner Dashboard to Run Audit
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Banner & AI Badge */}
      <div className="bg-gradient-to-r from-purple-900/40 via-zinc-900 to-zinc-900 border border-purple-500/30 rounded-2xl p-6 relative overflow-hidden shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2.5 py-1 text-xs font-bold rounded-md bg-purple-500/20 text-purple-300 border border-purple-500/30 flex items-center gap-1.5">
                <Sparkles size={13} className="text-purple-400 animate-pulse" />
                Gemini 3.8 Flash Remediation Engine
              </span>
              {remediation && (
                <span className={`px-2.5 py-1 text-xs font-bold rounded-md border ${
                  remediation.overallRiskLevel === 'Critical' ? 'bg-red-500/20 text-red-300 border-red-500/40' :
                  remediation.overallRiskLevel === 'High' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' :
                  'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                }`}>
                  Risk Level: {remediation.overallRiskLevel.toUpperCase()}
                </span>
              )}
              <span className="px-2 py-0.5 text-[11px] font-mono text-zinc-400 bg-zinc-800/80 rounded border border-zinc-700">
                {vulnerabilities.length} Finding{vulnerabilities.length === 1 ? '' : 's'} Analyzed
              </span>
            </div>

            <h3 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              <ShieldCheck className="text-purple-400" size={24} />
              AI Mitigation Strategies & Hardening Plan
            </h3>
            <p className="text-xs text-zinc-400 max-w-2xl leading-relaxed">
              Automated DevSecOps recommendations formulated by Gemini 3.8 Flash based on runtime execution indicators, WAF block signatures, and sensitivity heuristics.
            </p>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap shrink-0">
            <button
              onClick={() => fetchRemediation(true)}
              disabled={loading}
              className="px-3.5 py-2 bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white rounded-xl text-xs font-semibold flex items-center gap-2 transition-colors shadow-sm"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              {loading ? 'Analyzing with Gemini...' : 'Regenerate Plan'}
            </button>
            {remediation && (
              <button
                onClick={handleExportMarkdown}
                className="px-3.5 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700 rounded-xl text-xs font-semibold flex items-center gap-2 transition-colors"
              >
                <Download size={14} />
                Export Markdown
              </button>
            )}
          </div>
        </div>

        {/* Action Plan Progress Bar */}
        {remediation && totalSteps > 0 && (
          <div className="mt-5 pt-4 border-t border-zinc-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="text-xs text-zinc-300 font-medium">
                Remediation Progress: <span className="font-bold text-purple-400 font-mono">{completedCount} of {totalSteps}</span> steps completed
              </div>
              <span className="text-[11px] font-mono font-bold text-zinc-400">
                ({progressPercent}%)
              </span>
            </div>
            <div className="w-full sm:w-64 h-2 bg-zinc-800 rounded-full overflow-hidden border border-zinc-700">
              <div 
                className="h-full bg-gradient-to-r from-purple-500 to-emerald-500 transition-all duration-300" 
                style={{ width: `${progressPercent}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Loading Skeleton */}
      {loading && !remediation && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-8 space-y-6">
          <div className="flex items-center gap-3 text-purple-600 dark:text-purple-400 text-sm font-semibold animate-pulse">
            <Sparkles size={18} />
            Consulting Gemini 3.8 Flash for vulnerability mitigation strategies...
          </div>
          <div className="space-y-3">
            <div className="h-4 bg-zinc-100 dark:bg-zinc-800 rounded w-3/4 animate-pulse" />
            <div className="h-4 bg-zinc-100 dark:bg-zinc-800 rounded w-1/2 animate-pulse" />
            <div className="h-24 bg-zinc-100 dark:bg-zinc-800 rounded-xl animate-pulse" />
          </div>
        </div>
      )}

      {/* Error state */}
      {error && !remediation && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-600 dark:text-red-400 text-xs flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
          <button
            onClick={() => fetchRemediation(true)}
            className="px-3 py-1 bg-red-600 text-white rounded-lg font-semibold hover:bg-red-500"
          >
            Retry
          </button>
        </div>
      )}

      {/* Main Remediation Content */}
      {remediation && (
        <div className="space-y-6">
          {/* Executive Summary Card */}
          <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                <FileText size={17} className="text-purple-500" />
                Executive Mitigation Summary
              </h4>
              <button
                onClick={() => handleCopy(remediation.executiveSummary, 'exec-summary')}
                className="px-2.5 py-1 text-xs rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5 transition-colors"
              >
                {copiedKey === 'exec-summary' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                {copiedKey === 'exec-summary' ? 'Copied' : 'Copy Summary'}
              </button>
            </div>
            <p className="text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed font-sans">
              {remediation.executiveSummary}
            </p>

            {/* Immediate Priorities Checklist */}
            <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-purple-600 dark:text-purple-400 flex items-center gap-1">
                <AlertOctagon size={13} />
                Critical SecOps Immediate Priorities
              </span>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1">
                {remediation.immediatePriorities.map((priority, pIdx) => (
                  <div key={pIdx} className="p-2.5 rounded-xl bg-zinc-50 dark:bg-zinc-800/60 border border-zinc-200 dark:border-zinc-800 text-xs text-zinc-800 dark:text-zinc-200 flex items-start gap-2.5">
                    <span className="w-5 h-5 rounded-full bg-purple-500/15 text-purple-600 dark:text-purple-400 font-bold font-mono text-[10px] flex items-center justify-center shrink-0 mt-0.5">
                      {pIdx + 1}
                    </span>
                    <span className="leading-snug">{priority}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Section Navigation Tabs */}
          <div className="flex flex-wrap items-center gap-2 border-b border-zinc-200 dark:border-zinc-800 pb-2">
            <button
              onClick={() => setActiveTab('plan')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'plan'
                  ? 'bg-purple-600 text-white shadow-sm'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <ListOrdered size={14} />
              Action Plan Checklist ({remediation.actionPlan.length})
            </button>
            <button
              onClick={() => setActiveTab('mitigations')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'mitigations'
                  ? 'bg-purple-600 text-white shadow-sm'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Code2 size={14} />
              Vulnerability Fixes & Patches ({remediation.vulnerabilityMitigations.length})
            </button>
            <button
              onClick={() => setActiveTab('waf')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'waf'
                  ? 'bg-purple-600 text-white shadow-sm'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Shield size={14} />
              WAF Virtual Patching ({remediation.firewallWafRules.length})
            </button>
            <button
              onClick={() => setActiveTab('hardening')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-xl transition-all flex items-center gap-2 ${
                activeTab === 'hardening'
                  ? 'bg-purple-600 text-white shadow-sm'
                  : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700'
              }`}
            >
              <Server size={14} />
              Runtime Hardening ({remediation.configurationHardening.length})
            </button>
          </div>

          {/* TAB 1: Phased Action Plan Checklist */}
          {activeTab === 'plan' && (
            <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2">
                <div>
                  <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                    <CheckSquare size={17} className="text-purple-500" />
                    Interactive SecOps Action Plan
                  </h4>
                  <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
                    Click each step to track resolution progress as your team implements security controls.
                  </p>
                </div>
                <div className="text-xs text-zinc-400 font-mono">
                  {completedCount} / {totalSteps} Completed
                </div>
              </div>

              <div className="space-y-3">
                {remediation.actionPlan.map((step) => {
                  const isDone = !!completedSteps[step.stepNumber];
                  return (
                    <div
                      key={step.stepNumber}
                      onClick={() => toggleStep(step.stepNumber)}
                      className={`p-4 rounded-xl border transition-all cursor-pointer flex items-start gap-3.5 select-none ${
                        isDone
                          ? 'bg-emerald-500/5 dark:bg-emerald-950/20 border-emerald-500/30'
                          : 'bg-zinc-50/70 dark:bg-zinc-800/40 border-zinc-200 dark:border-zinc-800 hover:border-zinc-300 dark:hover:border-zinc-700'
                      }`}
                    >
                      <button
                        type="button"
                        className="mt-0.5 text-zinc-400 hover:text-purple-500 focus:outline-none"
                      >
                        {isDone ? (
                          <CheckCircle2 size={18} className="text-emerald-500" />
                        ) : (
                          <Square size={18} className="text-zinc-400" />
                        )}
                      </button>

                      <div className="flex-1 min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-mono text-xs font-bold text-purple-600 dark:text-purple-400">
                              Step {step.stepNumber}
                            </span>
                            <span className="font-bold text-sm text-zinc-900 dark:text-zinc-100" style={{ textDecoration: isDone ? 'line-through' : 'none' }}>
                              {step.title}
                            </span>
                          </div>

                          <div className="flex items-center gap-2">
                            <span className="px-2 py-0.5 text-[10px] font-semibold rounded bg-zinc-200 dark:bg-zinc-700 text-zinc-700 dark:text-zinc-300">
                              {step.phase}
                            </span>
                            <span className={`px-2 py-0.5 text-[10px] font-bold rounded ${
                              step.impact === 'Critical' ? 'bg-red-500/10 text-red-600 dark:text-red-400' :
                              step.impact === 'High' ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400' :
                              'bg-purple-500/10 text-purple-600'
                            }`}>
                              Impact: {step.impact}
                            </span>
                            <span className="px-2 py-0.5 text-[10px] font-medium rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500">
                              Effort: {step.effort}
                            </span>
                          </div>
                        </div>

                        <p className={`text-xs leading-relaxed ${isDone ? 'text-zinc-400 line-through' : 'text-zinc-600 dark:text-zinc-300'}`}>
                          {step.action}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* TAB 2: Per-Vulnerability Fixes & Code Patches */}
          {activeTab === 'mitigations' && (
            <div className="space-y-4">
              {/* Filter & Search Bar */}
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-sm">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs text-zinc-400 flex items-center gap-1 mr-1">
                    <Filter size={12} />
                    Filter:
                  </span>
                  {(['ALL', 'Critical', 'High', 'Medium', 'Low'] as const).map(sev => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-2.5 py-1 text-xs rounded-lg font-medium transition-colors ${
                        severityFilter === sev
                          ? 'bg-purple-600 text-white'
                          : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-700'
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>

                <div className="relative">
                  <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-400" />
                  <input
                    type="text"
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                    placeholder="Search by vulnerability type / URL..."
                    className="pl-8 pr-3 py-1.5 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-xs text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-1 focus:ring-purple-500 w-64"
                  />
                </div>
              </div>

              {/* Mitigation Cards */}
              <div className="space-y-4">
                {filteredMitigations.map((item) => (
                  <div
                    key={item.id}
                    className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-4"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase tracking-wider ${
                            item.severity === 'Critical' ? 'bg-red-500/15 text-red-600 border-red-500/30' :
                            item.severity === 'High' ? 'bg-amber-500/15 text-amber-600 border-amber-500/30' :
                            item.severity === 'Medium' ? 'bg-yellow-500/15 text-yellow-600 border-yellow-500/30' :
                            'bg-cyan-500/15 text-cyan-600 border-cyan-500/30'
                          }`}>
                            {item.severity}
                          </span>
                          <span className="font-bold text-sm text-zinc-900 dark:text-zinc-100">
                            {item.vulnerabilityType}
                          </span>
                          {item.cveReference && (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-zinc-100 dark:bg-zinc-800 text-zinc-500">
                              {item.cveReference}
                            </span>
                          )}
                        </div>
                        <div className="text-xs font-mono text-zinc-400 truncate max-w-xl">
                          Target: {item.targetUrl}
                        </div>
                      </div>

                      <button
                        onClick={() => handleCopy(JSON.stringify(item, null, 2), `mitig-${item.id}`)}
                        className="px-2.5 py-1 text-xs rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5 self-start sm:self-auto transition-colors"
                      >
                        {copiedKey === `mitig-${item.id}` ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                        {copiedKey === `mitig-${item.id}` ? 'Copied' : 'Copy'}
                      </button>
                    </div>

                    {/* Root Cause & Workaround Grid */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                      <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-800/40 border border-zinc-200 dark:border-zinc-800 space-y-1">
                        <span className="font-bold text-purple-600 dark:text-purple-400 block font-sans">Root Cause Analysis</span>
                        <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed font-sans">{item.rootCause}</p>
                      </div>

                      <div className="p-3.5 rounded-xl bg-zinc-50 dark:bg-zinc-800/40 border border-zinc-200 dark:border-zinc-800 space-y-1">
                        <span className="font-bold text-amber-600 dark:text-amber-400 block font-sans">Immediate Workaround (Perimeter)</span>
                        <p className="text-zinc-600 dark:text-zinc-300 leading-relaxed font-sans">{item.immediateWorkaround}</p>
                      </div>
                    </div>

                    {/* Permanent Fix */}
                    <div className="p-3.5 rounded-xl bg-purple-500/5 dark:bg-purple-950/20 border border-purple-500/20 text-xs space-y-1">
                      <span className="font-bold text-purple-700 dark:text-purple-300 block font-sans">Permanent Code / Architecture Fix</span>
                      <p className="text-zinc-700 dark:text-zinc-300 leading-relaxed font-sans">{item.permanentFix}</p>
                    </div>

                    {/* Code Snippet */}
                    {item.codeSnippet && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs text-zinc-400">
                          <span className="font-semibold text-zinc-500 dark:text-zinc-400 flex items-center gap-1.5">
                            <Code2 size={13} className="text-purple-500" />
                            {item.codeSnippet.title} ({item.codeSnippet.language})
                          </span>
                          <button
                            onClick={() => handleCopy(item.codeSnippet!.code, `code-${item.id}`)}
                            className="hover:text-purple-400 flex items-center gap-1 font-mono text-[11px]"
                          >
                            {copiedKey === `code-${item.id}` ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                            {copiedKey === `code-${item.id}` ? 'Copied' : 'Copy Code'}
                          </button>
                        </div>
                        <pre className="p-3.5 bg-zinc-950 text-emerald-400 rounded-xl font-mono text-xs overflow-x-auto border border-zinc-800">
                          <code>{item.codeSnippet.code}</code>
                        </pre>
                      </div>
                    )}

                    {/* Verification Command */}
                    <div className="p-3 bg-zinc-950 rounded-xl border border-zinc-800 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="font-mono text-zinc-300 truncate">
                        <span className="text-zinc-500 mr-2">$</span>
                        {item.verificationCheck}
                      </div>
                      <button
                        onClick={() => handleCopy(item.verificationCheck, `cmd-${item.id}`)}
                        className="px-2 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 rounded text-[11px] font-mono shrink-0 flex items-center gap-1"
                      >
                        {copiedKey === `cmd-${item.id}` ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                        {copiedKey === `cmd-${item.id}` ? 'Copied' : 'Copy Command'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 3: WAF Virtual Patching */}
          {activeTab === 'waf' && (
            <div className="space-y-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-2">
                <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Shield size={17} className="text-purple-500" />
                  Perimeter Web Application Firewall (WAF) Virtual Patches
                </h4>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
                  Apply these edge filtering rules immediately to neutralize exploit traffic without waiting for backend code deployments.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {remediation.firewallWafRules.map((waf) => (
                  <div
                    key={waf.id}
                    className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3 flex flex-col justify-between"
                  >
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="px-2.5 py-0.5 rounded text-[10px] font-bold bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20 uppercase tracking-wider">
                          {waf.system}
                        </span>
                        <button
                          onClick={() => handleCopy(waf.rule, `waf-${waf.id}`)}
                          className="px-2 py-1 text-xs rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-400 flex items-center gap-1.5 transition-colors"
                        >
                          {copiedKey === `waf-${waf.id}` ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                          {copiedKey === `waf-${waf.id}` ? 'Copied' : 'Copy Rule'}
                        </button>
                      </div>

                      <h5 className="font-bold text-sm text-zinc-900 dark:text-zinc-100">
                        {waf.title}
                      </h5>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        {waf.description}
                      </p>
                    </div>

                    <pre className="p-3 bg-zinc-950 text-purple-300 rounded-xl font-mono text-[11px] overflow-x-auto border border-zinc-800 max-h-40">
                      <code>{waf.rule}</code>
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 4: Runtime & Server Hardening */}
          {activeTab === 'hardening' && (
            <div className="space-y-4">
              <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm space-y-2">
                <h4 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Server size={17} className="text-purple-500" />
                  Runtime Configuration & Environment Hardening
                </h4>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
                  Systemic defenses against exploitation: disable unnecessary runtime capabilities, lock down headers, and sandbox processes.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {remediation.configurationHardening.map((item, idx) => (
                  <div
                    key={idx}
                    className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 shadow-sm space-y-3 flex flex-col justify-between"
                  >
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-700">
                          {item.category}
                        </span>
                        <button
                          onClick={() => handleCopy(item.snippet, `hard-${idx}`)}
                          className="hover:text-purple-500 text-zinc-400"
                        >
                          {copiedKey === `hard-${idx}` ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                        </button>
                      </div>
                      <h5 className="font-bold text-sm text-zinc-900 dark:text-zinc-100">
                        {item.title}
                      </h5>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
                        {item.description}
                      </p>
                    </div>

                    <pre className="p-3 bg-zinc-950 text-emerald-400 rounded-xl font-mono text-[11px] overflow-x-auto border border-zinc-800 max-h-48">
                      <code>{item.snippet}</code>
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
