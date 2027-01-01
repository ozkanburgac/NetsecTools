import React, { useState, useEffect, useCallback } from 'react';
import {
  FileText,
  Download,
  Printer,
  X,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Briefcase,
  Radio,
  Activity,
} from 'lucide-react';
import { apiClient } from '../utils/api';
import { useToast } from './Toast';

interface ExecutivePostureSnapshot {
  generatedAt: number;
  organizationName: string;
  overallScore: number;
  overallGrade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  riskLevel: 'Low' | 'Moderate' | 'Elevated' | 'High';
  smtp: {
    totalRuns: number;
    totalRecipients: number;
    defenseRate: number;
    blockRate: number;
    quarantineRate: number;
    openRate: number;
    clickThroughRate: number;
    credentialCaptureRate: number;
    reportRate: number;
    activeWebhookChannels: number;
    totalWebhookDeliveries: number;
    topExposedDepartments: Array<{
      department: string;
      recipients: number;
      ctr: number;
      captureRate: number;
      reportRate: number;
    }>;
    topCampaigns: Array<{
      campaignName: string;
      runs: number;
      recipients: number;
      defenseRate: number;
      clickThroughRate: number;
      credentialCaptureRate: number;
      reportRate: number;
      riskScore: number;
    }>;
  };
  soc: {
    totalCases: number;
    openCases: number;
    criticalOpen: number;
    highOpen: number;
    recentCases: Array<{
      id: string;
      caseNumber: string;
      title: string;
      severity: string;
      status: string;
      createdAt: string;
    }>;
  };
  siem: {
    totalStoredEvents: number;
    totalAlertsTriggered: number;
    openAlertsCount: number;
    listenersActive: number;
  };
  secmon: {
    totalTargets: number;
    enabledTargets: number;
    targetsWithFindings: number;
  };
  recommendations: Array<{
    priority: 'Critical' | 'High' | 'Medium' | 'Low';
    domain: string;
    title: string;
    rationale: string;
  }>;
}

interface ExecutivePostureReportModalProps {
  open: boolean;
  onClose: () => void;
  organizationName?: string;
  range?: '24h' | '7d' | '30d' | 'all';
  includeBaseline?: boolean;
}

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildPrintableExecutiveHtml(data: ExecutivePostureSnapshot): string {
  const dateStr = new Date(data.generatedAt).toLocaleString();
  const gradeColor =
    data.overallScore >= 85 ? '#059669' : data.overallScore >= 70 ? '#d97706' : '#dc2626';

  const deptRows = data.smtp.topExposedDepartments
    .map(
      (d) => `
      <tr>
        <td>${escapeHtml(d.department)}</td>
        <td class="num">${d.recipients}</td>
        <td class="num">${d.ctr.toFixed(1)}%</td>
        <td class="num">${d.captureRate.toFixed(1)}%</td>
        <td class="num">${d.reportRate.toFixed(1)}%</td>
      </tr>`
    )
    .join('');

  const campRows = data.smtp.topCampaigns
    .map(
      (c) => `
      <tr>
        <td>${escapeHtml(c.campaignName)}</td>
        <td class="num">${c.runs}</td>
        <td class="num">${c.defenseRate.toFixed(1)}%</td>
        <td class="num">${c.clickThroughRate.toFixed(1)}%</td>
        <td class="num">${c.credentialCaptureRate.toFixed(1)}%</td>
        <td class="num">${c.riskScore}/100</td>
      </tr>`
    )
    .join('');

  const caseRows =
    data.soc.recentCases.length > 0
      ? data.soc.recentCases
          .map(
            (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.caseNumber)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.severity)}</td>
        <td>${escapeHtml(c.status)}</td>
      </tr>`
          )
          .join('')
      : `<tr><td colspan="4" class="muted">No SOC cases logged.</td></tr>`;

  const recItems = data.recommendations
    .map(
      (r) => `
      <div class="rec-item">
        <div class="rec-head">
          <span class="prio prio-${escapeHtml(r.priority.toLowerCase())}">${escapeHtml(r.priority)}</span>
          <span class="domain">${escapeHtml(r.domain)}</span>
          <strong>${escapeHtml(r.title)}</strong>
        </div>
        <p>${escapeHtml(r.rationale)}</p>
      </div>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Executive Security Posture Report — ${escapeHtml(data.organizationName)}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #0f172a;
      background: #ffffff;
      margin: 0;
      padding: 32px 36px;
      line-height: 1.5;
      font-size: 13px;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 16px;
      margin-bottom: 24px;
    }
    .title { font-size: 22px; font-weight: 700; margin: 0 0 4px 0; }
    .meta { font-size: 12px; color: #475569; }
    .grade-box { text-align: right; }
    .grade { font-size: 32px; font-weight: 800; color: ${gradeColor}; line-height: 1; font-family: monospace; }
    .score { font-size: 12px; color: #475569; font-family: monospace; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 12px;
      margin-bottom: 24px;
    }
    .kpi {
      border: 1px solid #e2e8f0;
      border-radius: 6px;
      padding: 12px;
    }
    .kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 20px; font-weight: 700; font-family: monospace; margin: 4px 0; }
    .kpi-sub { font-size: 11px; color: #64748b; }
    h2 {
      font-size: 14px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #334155;
      border-bottom: 1px solid #e2e8f0;
      padding-bottom: 6px;
      margin: 22px 0 12px 0;
    }
    table { width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 12px; }
    th, td { padding: 7px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; }
    th { background: #f8fafc; color: #475569; font-weight: 600; font-size: 11px; }
    td.num, th.num { text-align: right; font-family: monospace; }
    td.mono { font-family: monospace; }
    td.muted { color: #64748b; text-align: center; padding: 14px; }
    .rec-item {
      border-left: 3px solid #cbd5e1;
      padding: 8px 12px;
      margin-bottom: 10px;
      background: #f8fafc;
    }
    .rec-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 4px; }
    .rec-item p { margin: 0; color: #475569; font-size: 12px; }
    .prio { font-weight: 700; font-size: 11px; text-transform: uppercase; }
    .prio-critical { color: #dc2626; }
    .prio-high { color: #d97706; }
    .prio-medium { color: #2563eb; }
    .prio-low { color: #059669; }
    .domain { color: #64748b; font-size: 11px; }
    .footer {
      margin-top: 28px;
      padding-top: 12px;
      border-top: 1px solid #e2e8f0;
      font-size: 11px;
      color: #64748b;
      display: flex;
      justify-content: space-between;
    }
    @media print {
      body { padding: 18px 20px; }
      .kpi-grid { break-inside: avoid; }
      table, .rec-item { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1 class="title">Executive Security Posture Report</h1>
      <div class="meta">${escapeHtml(data.organizationName)} · Generated ${escapeHtml(dateStr)}</div>
    </div>
    <div class="grade-box">
      <div class="grade">${escapeHtml(data.overallGrade)}</div>
      <div class="score">${data.overallScore}/100 · ${escapeHtml(data.riskLevel)} Risk</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Email Gateway Defense</div>
      <div class="kpi-val">${data.smtp.defenseRate.toFixed(1)}%</div>
      <div class="kpi-sub">${data.smtp.totalRuns} simulations · ${data.smtp.totalRecipients} recipients</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">CTR / Cred. Submission</div>
      <div class="kpi-val">${data.smtp.clickThroughRate.toFixed(1)}% / ${data.smtp.credentialCaptureRate.toFixed(1)}%</div>
      <div class="kpi-sub">Reported to SOC: ${data.smtp.reportRate.toFixed(1)}%</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">SOC Cases</div>
      <div class="kpi-val">${data.soc.openCases} open</div>
      <div class="kpi-sub">${data.soc.criticalOpen} Critical · ${data.soc.highOpen} High · ${data.soc.totalCases} total</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">SIEM &amp; Asset Monitor</div>
      <div class="kpi-val">${data.siem.openAlertsCount} alerts</div>
      <div class="kpi-sub">${data.siem.totalStoredEvents} events · ${data.secmon.totalTargets} assets monitored</div>
    </div>
  </div>

  <h2>Active Email Security Campaigns</h2>
  <table>
    <thead>
      <tr>
        <th>Campaign</th>
        <th class="num">Runs</th>
        <th class="num">Defense %</th>
        <th class="num">CTR %</th>
        <th class="num">Capture %</th>
        <th class="num">Risk Index</th>
      </tr>
    </thead>
    <tbody>${campRows || '<tr><td colspan="6" class="muted">No simulation campaigns recorded.</td></tr>'}</tbody>
  </table>

  <h2>Department Awareness Exposure</h2>
  <table>
    <thead>
      <tr>
        <th>Department</th>
        <th class="num">Recipients</th>
        <th class="num">Click-Through %</th>
        <th class="num">Cred. Capture %</th>
        <th class="num">Report %</th>
      </tr>
    </thead>
    <tbody>${deptRows || '<tr><td colspan="5" class="muted">No department records available.</td></tr>'}</tbody>
  </table>

  <h2>Recent SOC Incident Queue</h2>
  <table>
    <thead>
      <tr>
        <th>Case #</th>
        <th>Title</th>
        <th>Severity</th>
        <th>Status</th>
      </tr>
    </thead>
    <tbody>${caseRows}</tbody>
  </table>

  <h2>Prioritized Remediation Roadmap</h2>
  ${recItems}

  <div class="footer">
    <span>NetSec Unified Security Operations Platform</span>
    <span>Confidential — Executive Distribution</span>
  </div>
</body>
</html>`;
}

export default function ExecutivePostureReportModal({
  open,
  onClose,
  organizationName = 'Enterprise Security Operations',
  range = 'all',
  includeBaseline = true,
}: ExecutivePostureReportModalProps) {
  const { showToast } = useToast();
  const [data, setData] = useState<ExecutivePostureSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiClient.get('/api/reports/executive-posture', {
        params: {
          organizationName,
          range,
          includeBaseline: String(includeBaseline),
        },
      });
      setData(res.data);
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Could not compile executive posture snapshot.', 'error');
    } finally {
      setLoading(false);
    }
  }, [organizationName, range, includeBaseline, showToast]);

  useEffect(() => {
    if (open) {
      loadSnapshot();
    }
  }, [open, loadSnapshot]);

  if (!open) return null;

  const handleDownloadHtml = () => {
    if (!data) return;
    const html = buildPrintableExecutiveHtml(data);
    const blob = new Blob([html], { type: 'text/html;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `executive-security-posture-${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Downloaded standalone Executive Security Posture HTML report.', 'success');
  };

  const handlePrintPdf = () => {
    if (!data) return;
    const html = buildPrintableExecutiveHtml(data);
    const iframe = document.createElement('iframe');
    iframe.style.position = 'fixed';
    iframe.style.right = '0';
    iframe.style.bottom = '0';
    iframe.style.width = '0';
    iframe.style.height = '0';
    iframe.style.border = '0';
    document.body.appendChild(iframe);
    const doc = iframe.contentWindow?.document;
    if (doc) {
      doc.open();
      doc.write(html);
      doc.close();
      iframe.contentWindow?.focus();
      setTimeout(() => {
        iframe.contentWindow?.print();
        setTimeout(() => {
          document.body.removeChild(iframe);
        }, 1500);
      }, 250);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Executive Security Posture Report"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 ui-radius-sm shadow-2xl w-full max-w-4xl max-h-[88vh] flex flex-col overflow-hidden">
        {/* Modal Header */}
        <div className="px-5 py-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <FileText size={16} className="ui-accent-text shrink-0" />
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                Executive Security Posture Report
              </h3>
              <p className="text-[11px] text-slate-500 truncate">
                Live cross-module summary across SMTP Tester, SOC Cases, SIEM Collector, and Security Monitoring
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={loadSnapshot}
              disabled={loading}
              className="p-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Refresh live data"
              aria-label="Refresh report data"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            </button>
            <button
              type="button"
              onClick={handleDownloadHtml}
              disabled={!data}
              data-testid="download-exec-html-btn"
              className="px-3 py-1.5 ui-radius-sm border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              <Download size={12} />
              <span>Export HTML</span>
            </button>
            <button
              type="button"
              onClick={handlePrintPdf}
              disabled={!data}
              data-testid="print-exec-pdf-btn"
              className="px-3 py-1.5 ui-radius-sm ui-accent-solid text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
            >
              <Printer size={12} />
              <span>Save / Print PDF</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              aria-label="Close report preview"
            >
              <X size={15} />
            </button>
          </div>
        </div>

        {/* Report Body */}
        <div className="p-5 overflow-y-auto space-y-5 text-xs">
          {loading && !data ? (
            <div className="py-16 flex items-center justify-center gap-2 text-slate-500">
              <Loader2 size={15} className="animate-spin" />
              <span>Compiling cross-module security posture...</span>
            </div>
          ) : data ? (
            <>
              {/* Score Banner */}
              <div className="ui-surface-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  <div className="flex items-baseline gap-1.5">
                    <span
                      className={`text-3xl font-bold font-mono tabular-nums ${
                        data.overallScore >= 85
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : data.overallScore >= 70
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      {data.overallGrade}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500">
                      {data.overallScore}/100
                    </span>
                  </div>
                  <div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {data.organizationName}
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Overall Posture: {data.riskLevel} Risk · Generated {new Date(data.generatedAt).toLocaleString()}
                    </div>
                  </div>
                </div>
                <div className="text-[11px] font-mono tabular-nums text-slate-500">
                  {data.smtp.activeWebhookChannels} active webhook{data.smtp.activeWebhookChannels === 1 ? '' : 's'} · {data.smtp.totalWebhookDeliveries} deliveries
                </div>
              </div>

              {/* 4-Domain KPI Strip */}
              <div className="ui-surface-card grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/70 dark:divide-slate-800/80">
                <div className="p-3.5 space-y-1">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                    <ShieldCheck size={12} className="text-emerald-500" />
                    <span>Email Defense</span>
                  </div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                    {data.smtp.defenseRate.toFixed(1)}%
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400">
                    CTR {data.smtp.clickThroughRate.toFixed(1)}% · Sub {data.smtp.credentialCaptureRate.toFixed(1)}%
                  </div>
                </div>

                <div className="p-3.5 space-y-1">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                    <Briefcase size={12} className="text-amber-500" />
                    <span>SOC Cases</span>
                  </div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {data.soc.openCases} open
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400">
                    {data.soc.criticalOpen} Crit · {data.soc.highOpen} High · {data.soc.totalCases} total
                  </div>
                </div>

                <div className="p-3.5 space-y-1">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                    <Radio size={12} className="ui-accent-text" />
                    <span>SIEM Collector</span>
                  </div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {data.siem.openAlertsCount} alerts
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400">
                    {data.siem.totalStoredEvents} stored events
                  </div>
                </div>

                <div className="p-3.5 space-y-1">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                    <Activity size={12} className="text-emerald-500" />
                    <span>Security Monitor</span>
                  </div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {data.secmon.totalTargets} assets
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400">
                    {data.secmon.enabledTargets} active · {data.secmon.targetsWithFindings} flagged
                  </div>
                </div>
              </div>

              {/* Prioritized Remediation Actions */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Prioritized Remediation Roadmap ({data.recommendations.length})
                </div>
                <div className="ui-surface-card divide-y divide-slate-200/60 dark:divide-slate-800/60">
                  {data.recommendations.map((rec, idx) => {
                    const cls =
                      rec.priority === 'Critical'
                        ? 'text-red-600 dark:text-red-400'
                        : rec.priority === 'High'
                        ? 'text-amber-600 dark:text-amber-400'
                        : rec.priority === 'Medium'
                        ? 'text-blue-600 dark:text-blue-400'
                        : 'text-emerald-600 dark:text-emerald-400';
                    return (
                      <div key={idx} className="p-3.5 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`font-semibold ${cls}`}>{rec.priority}</span>
                          <span aria-hidden="true" className="text-slate-400">·</span>
                          <span className="text-slate-500">{rec.domain}</span>
                          <span aria-hidden="true" className="text-slate-400">·</span>
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {rec.title}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400">{rec.rationale}</p>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
