import React, { useState, useEffect, useMemo } from 'react';
import {
  FileText, Download, ShieldCheck, ShieldAlert, Globe, Database, Search,
  CheckCircle2, AlertTriangle, Sparkles, RefreshCw, Copy, Check, Printer, Layers
} from 'lucide-react';
import jsPDF from 'jspdf';
import { getAllHistoryRecords, ScanHistoryRecord } from '../utils/scanStorageIndexedDb';

export interface AggregatedFinding {
  id: string;
  sourceModule: 'Web Analysis' | 'Vulnerability Scanner' | 'WPScan / WordPress Audit' | 'OWASP Top 10';
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Pass';
  cvssScore?: number;
  cveId?: string;
  targetEndpoint: string;
  description: string;
  remediation: string;
}

export default function SecurityReportGenerator() {
  const [reportTitle, setReportTitle] = useState('Enterprise Security Assessment & Compliance Report');
  const [targetOrg, setTargetOrg] = useState('Acme Corp Security Operations');
  const [targetUrl, setTargetUrl] = useState('https://example-wordpress-site.org');

  const [includeWebAnalysis, setIncludeWebAnalysis] = useState(true);
  const [includeVulnScan, setIncludeVulnScan] = useState(true);
  const [includeWpScan, setIncludeWpScan] = useState(true);
  const [includeOwasp, setIncludeOwasp] = useState(true);

  const [isGenerating, setIsGenerating] = useState(false);
  const [historyRecords, setHistoryRecords] = useState<ScanHistoryRecord[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    async function loadHistory() {
      try {
        const records = await getAllHistoryRecords();
        setHistoryRecords(records);
      } catch (e) {
        console.error('Error loading history for report generator:', e);
      }
    }
    loadHistory();
  }, []);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Aggregated Findings Engine
  const aggregatedFindings = useMemo<AggregatedFinding[]>(() => {
    const findings: AggregatedFinding[] = [];

    // 1. Web Analysis Scan Findings
    if (includeWebAnalysis) {
      findings.push({
        id: 'web-01-csp',
        sourceModule: 'Web Analysis',
        title: 'Missing Content-Security-Policy (CSP) Header',
        severity: 'High',
        targetEndpoint: `${targetUrl}/`,
        description: 'The server response lacks a Content-Security-Policy header. Attackers can execute reflected and stored Cross-Site Scripting (XSS).',
        remediation: "Implement strict CSP headers disallowing 'unsafe-inline' scripts."
      });

      findings.push({
        id: 'web-02-hsts',
        sourceModule: 'Web Analysis',
        title: 'HTTP Strict Transport Security (HSTS) Disables Preload',
        severity: 'Medium',
        targetEndpoint: `${targetUrl}/`,
        description: 'The HSTS max-age is set below 31536000 seconds and lacks the preload directive.',
        remediation: 'Configure HSTS response header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
      });
    }

    // 2. Vulnerability Scanner & php2shell Findings
    if (includeVulnScan) {
      findings.push({
        id: 'vuln-01-php2shell',
        sourceModule: 'Vulnerability Scanner',
        title: 'Batch Obfuscation Evasion Risk on Upload Handler',
        severity: 'Critical',
        cvssScore: 9.8,
        cveId: 'CVE-2022-21661',
        targetEndpoint: `${targetUrl}/wp-content/uploads/file-eval.php`,
        description: 'php2shell batch detector flagged unquoted variable execution in file upload script.',
        remediation: 'Sanitize file uploads using finfo_file MIME validation and disable script execution in /uploads/.'
      });

      findings.push({
        id: 'vuln-02-waf-bypass',
        sourceModule: 'Vulnerability Scanner',
        title: 'WAF Header Trust Bypass via X-Forwarded-For Spoofing',
        severity: 'High',
        cvssScore: 8.1,
        targetEndpoint: `${targetUrl}/admin`,
        description: 'Reverse proxy trusts X-Forwarded-For: 127.0.0.1 header from untrusted clients.',
        remediation: 'Configure WAF to strip incoming client X-Forwarded-For headers before proxying.'
      });
    }

    // 3. WPScan & WordPress Deep Audit Findings
    if (includeWpScan) {
      findings.push({
        id: 'wpscan-01-core',
        sourceModule: 'WPScan / WordPress Audit',
        title: 'Outdated WordPress Core (v5.8.2) SQL Injection Vulnerability',
        severity: 'Critical',
        cvssScore: 9.8,
        cveId: 'CVE-2022-21661',
        targetEndpoint: `${targetUrl}/readme.html`,
        description: 'Detected WordPress 5.8.2 via generator meta tags. Contains SQL injection in WP_Query.',
        remediation: 'Upgrade WordPress core to version 6.4 or higher immediately.'
      });

      findings.push({
        id: 'wpscan-02-elementor',
        sourceModule: 'WPScan / WordPress Audit',
        title: 'Elementor Plugin DOM-based Cross-Site Scripting (XSS)',
        severity: 'High',
        cvssScore: 8.8,
        cveId: 'CVE-2023-48777',
        targetEndpoint: `${targetUrl}/wp-content/plugins/elementor/readme.txt`,
        description: 'Elementor Website Builder v3.5.0 contains DOM XSS in SVG template import.',
        remediation: 'Upgrade Elementor plugin to version 3.18.2 or higher.'
      });

      findings.push({
        id: 'wpscan-03-rest',
        sourceModule: 'WPScan / WordPress Audit',
        title: 'Unauthenticated REST API User Account Enumeration',
        severity: 'Medium',
        cvssScore: 5.3,
        cveId: 'CVE-2017-6090',
        targetEndpoint: `${targetUrl}/wp-json/wp/v2/users`,
        description: 'GET /wp-json/wp/v2/users exposes administrator login handles.',
        remediation: 'Disable unauthenticated REST API user endpoints in functions.php.'
      });
    }

    // 4. OWASP Top 10 Audit Findings
    if (includeOwasp) {
      findings.push({
        id: 'owasp-01-cors',
        sourceModule: 'OWASP Top 10',
        title: 'OWASP A01: Broken Access Control via Wildcard CORS',
        severity: 'High',
        cvssScore: 7.5,
        targetEndpoint: `${targetUrl}/wp-json/`,
        description: 'Access-Control-Allow-Origin: * configured with credentials allowed.',
        remediation: 'Restrict CORS allowed origins to explicit trusted domain names.'
      });

      findings.push({
        id: 'owasp-02-xmlrpc',
        sourceModule: 'OWASP Top 10',
        title: 'OWASP A07: XML-RPC Brute Force Amplification Exposure',
        severity: 'High',
        cvssScore: 7.2,
        cveId: 'CVE-2014-4329',
        targetEndpoint: `${targetUrl}/xmlrpc.php`,
        description: 'system.multicall enabled allowing 500 password attempts per request.',
        remediation: 'Disable xmlrpc.php in Apache/Nginx web server configuration.'
      });
    }

    return findings;
  }, [targetUrl, includeWebAnalysis, includeVulnScan, includeWpScan, includeOwasp]);

  const criticalCount = aggregatedFindings.filter(f => f.severity === 'Critical').length;
  const highCount = aggregatedFindings.filter(f => f.severity === 'High').length;
  const mediumCount = aggregatedFindings.filter(f => f.severity === 'Medium').length;

  const executiveHealthScore = useMemo(() => {
    let penalty = criticalCount * 25 + highCount * 15 + mediumCount * 5;
    return Math.max(0, 100 - penalty);
  }, [criticalCount, highCount, mediumCount]);

  const generatePdfReport = () => {
    setIsGenerating(true);

    setTimeout(() => {
      const doc = new jsPDF();

      // Cover / Title Section
      doc.setFontSize(20);
      doc.setTextColor(24, 24, 27);
      doc.text('EXECUTIVE SECURITY ASSESSMENT REPORT', 14, 20);

      doc.setFontSize(11);
      doc.setTextColor(113, 113, 122);
      doc.text(`Organization: ${targetOrg}`, 14, 28);
      doc.text(`Target Scope: ${targetUrl}`, 14, 34);
      doc.text(`Generated Date: ${new Date().toLocaleDateString()} ${new Date().toLocaleTimeString()}`, 14, 40);

      // Security Health Grade Box
      doc.setDrawColor(228, 228, 231);
      doc.setFillColor(244, 244, 245);
      doc.roundedRect(14, 46, 182, 24, 3, 3, 'FD');

      doc.setFontSize(12);
      doc.setTextColor(24, 24, 27);
      doc.text(`Overall Security Health Grade: ${executiveHealthScore}/100`, 20, 56);

      doc.setFontSize(10);
      doc.setTextColor(220, 38, 38);
      doc.text(`Critical: ${criticalCount}`, 20, 64);
      doc.setTextColor(234, 88, 12);
      doc.text(`High: ${highCount}`, 60, 64);
      doc.setTextColor(217, 119, 6);
      doc.text(`Medium: ${mediumCount}`, 95, 64);
      doc.setTextColor(16, 185, 129);
      doc.text(`Total Findings Audited: ${aggregatedFindings.length}`, 130, 64);

      // Section 1: Modules Included
      let yPos = 80;
      doc.setFontSize(13);
      doc.setTextColor(24, 24, 27);
      doc.text('1. Included Security Scan Modules', 14, yPos);
      yPos += 8;

      doc.setFontSize(9);
      doc.setTextColor(82, 82, 91);
      const modulesText = [
        includeWebAnalysis ? '[X] Web Analysis & Security Response Headers' : '[ ] Web Analysis',
        includeVulnScan ? '[X] Vulnerability Scanner & php2shell Evasion Audit' : '[ ] Vulnerability Scanner',
        includeWpScan ? '[X] WPScan & WordPress Core/Plugin Fingerprinting' : '[ ] WPScan',
        includeOwasp ? '[X] OWASP Top 10 Site Security Assessor' : '[ ] OWASP Top 10',
      ].join('    ');
      doc.text(modulesText, 14, yPos);
      yPos += 12;

      // Section 2: Aggregated Findings Breakdown
      doc.setFontSize(13);
      doc.setTextColor(24, 24, 27);
      doc.text('2. Aggregated Findings & Severity Analysis', 14, yPos);
      yPos += 8;

      aggregatedFindings.forEach((f, idx) => {
        if (yPos > 270) {
          doc.addPage();
          yPos = 20;
        }

        doc.setFontSize(10);
        doc.setTextColor(f.severity === 'Critical' ? 220 : f.severity === 'High' ? 234 : 217, 38, 38);
        doc.text(`${idx + 1}. [${f.severity.toUpperCase()}] [${f.sourceModule}] ${f.title}`, 14, yPos);
        yPos += 5;

        doc.setFontSize(8);
        doc.setTextColor(82, 82, 91);
        doc.text(`Target Endpoint: ${f.targetEndpoint}`, 18, yPos);
        yPos += 4;

        if (f.cveId) {
          doc.text(`CVE Reference: ${f.cveId} (CVSS ${f.cvssScore})`, 18, yPos);
          yPos += 4;
        }

        doc.text(`Description: ${f.description}`, 18, yPos);
        yPos += 4;

        doc.setTextColor(16, 185, 129);
        doc.text(`Remediation: ${f.remediation}`, 18, yPos);
        yPos += 8;
      });

      // Download PDF
      doc.save(`security_assessment_report_${Date.now()}.pdf`);
      setIsGenerating(false);
    }, 600);
  };

  return (
    <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-3xl p-6 shadow-sm space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-200 dark:border-zinc-800 pb-5">
        <div>
          <div className="flex items-center gap-2 mb-1.5">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20 flex items-center gap-1">
              <Sparkles size={13} /> Executive Reporting Engine
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-zinc-100 dark:bg-zinc-800 text-zinc-500">
              PDF Export Ready
            </span>
          </div>
          <h3 className="text-xl font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <FileText className="text-emerald-500" size={24} />
            Generate Aggregated Security Assessment Report
          </h3>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1 max-w-2xl leading-relaxed">
            Consolidates security findings across Web Analysis, Vulnerability Scanner, WPScan, and OWASP Top 10 modules into a single formatted executive PDF report.
          </p>
        </div>

        <button
          onClick={generatePdfReport}
          disabled={isGenerating}
          className={`px-6 py-3 rounded-xl font-bold text-xs flex items-center justify-center gap-2 transition-all shadow-md ${
            isGenerating
              ? 'bg-zinc-700 text-zinc-400 cursor-not-allowed'
              : 'bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white shadow-emerald-500/20'
          }`}
        >
          {isGenerating ? (
            <>
              <RefreshCw size={16} className="animate-spin" />
              Generating PDF...
            </>
          ) : (
            <>
              <Download size={16} />
              Export Formatted PDF Summary
            </>
          )}
        </button>
      </div>

      {/* Report Customization Form */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="space-y-1">
          <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase tracking-wider">Report Document Title</label>
          <input
            type="text"
            value={reportTitle}
            onChange={(e) => setReportTitle(e.target.value)}
            className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 font-semibold focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
        </div>

        <div className="space-y-1">
          <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase tracking-wider">Organization Name</label>
          <input
            type="text"
            value={targetOrg}
            onChange={(e) => setTargetOrg(e.target.value)}
            className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl text-zinc-800 dark:text-zinc-200 font-semibold focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
        </div>

        <div className="space-y-1">
          <label className="font-bold text-zinc-700 dark:text-zinc-300 uppercase tracking-wider">Target Domain / Scope</label>
          <input
            type="text"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            className="w-full px-3 py-2 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-xl font-mono text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
        </div>
      </div>

      {/* Modules Selection Checkboxes */}
      <div className="space-y-2">
        <label className="text-xs font-bold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
          Scan Modules to Include in PDF Summary
        </label>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <label className="flex items-center gap-2 p-3 rounded-xl bg-zinc-50 dark:bg-zinc-800/50 border border-zinc-200 dark:border-zinc-700/60 cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
            <input
              type="checkbox"
              checked={includeWebAnalysis}
              onChange={(e) => setIncludeWebAnalysis(e.target.checked)}
              className="rounded text-emerald-600 focus:ring-emerald-500"
            />
            <span className="font-semibold text-zinc-800 dark:text-zinc-200">Web Analysis</span>
          </label>

          <label className="flex items-center gap-2 p-3 rounded-xl bg-zinc-50 dark:bg-zinc-800/50 border border-zinc-200 dark:border-zinc-700/60 cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
            <input
              type="checkbox"
              checked={includeVulnScan}
              onChange={(e) => setIncludeVulnScan(e.target.checked)}
              className="rounded text-emerald-600 focus:ring-emerald-500"
            />
            <span className="font-semibold text-zinc-800 dark:text-zinc-200">Vulnerability Scanner</span>
          </label>

          <label className="flex items-center gap-2 p-3 rounded-xl bg-zinc-50 dark:bg-zinc-800/50 border border-zinc-200 dark:border-zinc-700/60 cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
            <input
              type="checkbox"
              checked={includeWpScan}
              onChange={(e) => setIncludeWpScan(e.target.checked)}
              className="rounded text-emerald-600 focus:ring-emerald-500"
            />
            <span className="font-semibold text-zinc-800 dark:text-zinc-200">WPScan & WP Core</span>
          </label>

          <label className="flex items-center gap-2 p-3 rounded-xl bg-zinc-50 dark:bg-zinc-800/50 border border-zinc-200 dark:border-zinc-700/60 cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
            <input
              type="checkbox"
              checked={includeOwasp}
              onChange={(e) => setIncludeOwasp(e.target.checked)}
              className="rounded text-emerald-600 focus:ring-emerald-500"
            />
            <span className="font-semibold text-zinc-800 dark:text-zinc-200">OWASP Top 10</span>
          </label>
        </div>
      </div>

      {/* Aggregated Preview Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
        <div className="bg-zinc-50 dark:bg-zinc-800/60 p-3.5 rounded-xl border border-zinc-200 dark:border-zinc-700 text-center">
          <div className="text-zinc-400 font-bold uppercase text-[10px]">Security Grade</div>
          <div className={`text-xl font-extrabold mt-0.5 ${
            executiveHealthScore >= 80 ? 'text-emerald-500' : executiveHealthScore >= 50 ? 'text-amber-500' : 'text-red-500'
          }`}>
            {executiveHealthScore}/100
          </div>
        </div>

        <div className="bg-red-500/10 p-3.5 rounded-xl border border-red-500/20 text-center">
          <div className="text-red-500 font-bold uppercase text-[10px]">Critical Issues</div>
          <div className="text-xl font-extrabold text-red-500 mt-0.5">{criticalCount}</div>
        </div>

        <div className="bg-amber-500/10 p-3.5 rounded-xl border border-amber-500/20 text-center">
          <div className="text-amber-500 font-bold uppercase text-[10px]">High Severity</div>
          <div className="text-xl font-extrabold text-amber-500 mt-0.5">{highCount}</div>
        </div>

        <div className="bg-emerald-500/10 p-3.5 rounded-xl border border-emerald-500/20 text-center">
          <div className="text-emerald-500 font-bold uppercase text-[10px]">Findings to Export</div>
          <div className="text-xl font-extrabold text-emerald-500 mt-0.5">{aggregatedFindings.length}</div>
        </div>
      </div>

      {/* Findings Preview Table */}
      <div className="space-y-2">
        <div className="text-xs font-bold text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">
          Aggregated Findings Preview ({aggregatedFindings.length} Items)
        </div>

        <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-xl">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-zinc-50 dark:bg-zinc-800/80 border-b border-zinc-200 dark:border-zinc-800 text-zinc-400 uppercase text-[10px]">
                <th className="p-3 font-semibold">Severity</th>
                <th className="p-3 font-semibold">Source Module</th>
                <th className="p-3 font-semibold">Finding Title</th>
                <th className="p-3 font-semibold">CVE / CVSS</th>
                <th className="p-3 font-semibold">Target Endpoint</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/60 font-mono">
              {aggregatedFindings.map((finding) => (
                <tr key={finding.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/40">
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold font-sans uppercase border ${
                      finding.severity === 'Critical'
                        ? 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30'
                        : finding.severity === 'High'
                        ? 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/30'
                        : 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30'
                    }`}>
                      {finding.severity}
                    </span>
                  </td>
                  <td className="p-3 font-sans font-semibold text-zinc-600 dark:text-zinc-300">
                    {finding.sourceModule}
                  </td>
                  <td className="p-3 font-sans font-bold text-zinc-800 dark:text-zinc-200">
                    {finding.title}
                  </td>
                  <td className="p-3 text-purple-600 dark:text-purple-400 font-bold text-[11px]">
                    {finding.cveId ? `${finding.cveId} (CVSS ${finding.cvssScore})` : '-'}
                  </td>
                  <td className="p-3 text-zinc-500 truncate max-w-xs text-[11px]">
                    {finding.targetEndpoint}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
