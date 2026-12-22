import { jsPDF } from 'jspdf';

export interface PdfCaseNote {
  id: string;
  author: string;
  noteType: string;
  content: string;
  createdAt: string;
}

export interface PdfCaseChecklistItem {
  id: string;
  phase: string;
  title: string;
  completed: boolean;
  completedBy: string | null;
  completedAt: string | null;
}

export interface PdfCaseEvidenceItem {
  id: string;
  artifactType: string;
  title: string;
  source: string;
  sha256: string;
  notes: string;
  collectedBy: string;
  collectedAt: string;
}

export interface PdfCaseApproval {
  id: string;
  actionType: string;
  status: string;
  reason: string;
  requestedBy: string;
  requestedAt: string;
  reviewedBy: string | null;
  reviewNote: string | null;
  reviewedAt: string | null;
}

export interface PdfCaseRecord {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  assignee: string;
  mitreTactic: string;
  sourceType: string;
  sourceId: string | null;
  sourceIps: string[];
  affectedHosts: string[];
  tags: string[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  acknowledgedAt?: string | null;
  mttdMinutes?: number | null;
  closedAt: string | null;
  mttrMinutes: number | null;
  escalationLevel?: number;
  sla?: {
    ackTargetMinutes: number;
    resolveTargetMinutes: number;
    ackStatus: string;
    resolveStatus: string;
    overallStatus: string;
  };
  notes?: PdfCaseNote[];
  checklist?: PdfCaseChecklistItem[];
  evidence?: PdfCaseEvidenceItem[];
  approvals?: PdfCaseApproval[];
}

export interface PdfBoardAuditPayload {
  generatedAt: string;
  sha256Digest?: string;
  slaOverview: {
    totalCases: number;
    activeCases: number;
    breachedCount: number;
    atRiskCount: number;
    healthyCount: number;
    complianceRatePct: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
    pendingApprovalsCount: number;
  };
  analysts: Array<{
    analyst: string;
    activeCount: number;
    criticalCount: number;
    breachedSlaCount: number;
    closedCount: number;
    avgMttdMinutes: number | null;
    avgMttrMinutes: number | null;
  }>;
  cases: PdfCaseRecord[];
  handoffs: Array<{
    shiftName: string;
    outgoingAnalyst: string;
    incomingAnalyst: string;
    summaryText: string;
    openCasesCount: number;
    breachedSlaCount: number;
    createdAt: string;
  }>;
}

export interface PdfExecutiveSummaryPayload {
  generatedAt: string;
  totals: {
    totalEvents: number;
    eventsLast24h: number;
    openAlerts: number;
    totalAlerts: number;
    openCorrelations: number;
    totalCorrelations: number;
    iocMatches: number;
    monitoredDevices: number;
    silentDevices: number;
    activeWebhooks: number;
  };
  severityBreakdown: Array<{ severity: string; count: number }>;
  topAttackers: Array<{
    ip: string;
    country: string;
    severity: string;
    eventCount: number;
    alertCount: number;
    iocMatched: boolean;
  }>;
  recentCriticalAlerts: Array<{
    id: string;
    ruleName: string;
    severity: string;
    sourceIp: string;
    hostname: string;
    matchCount: number;
    status: string;
    createdAt: string;
    summary: string;
  }>;
  recentCorrelations: Array<{
    id: string;
    playbookName: string;
    mitreTactic: string;
    severity: string;
    entityKey: string;
    eventCount: number;
    status: string;
    createdAt: string;
    stageSummary: string;
  }>;
  silentDeviceList: Array<{
    hostname: string;
    sourceIp: string;
    vendor: string;
    lastSeenAt: string;
    silentForSeconds: number;
  }>;
  cases?: {
    stats: {
      total: number;
      open: number;
      investigating: number;
      contained: number;
      closed: number;
      avgMttrMinutes: number | null;
    };
    recent: PdfCaseRecord[];
  };
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return 'N/A';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function formatMttr(mins: number | null | undefined): string {
  if (mins === null || mins === undefined) return 'In Progress';
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return `${h}h ${m}m`;
}

function ensurePageSpace(doc: jsPDF, y: number, needed: number): number {
  const pageHeight = doc.internal.pageSize.getHeight();
  if (y + needed > pageHeight - 16) {
    doc.addPage();
    return 18;
  }
  return y;
}

function addSectionTitle(doc: jsPDF, title: string, y: number): number {
  let nextY = ensurePageSpace(doc, y, 14);
  doc.setFillColor(24, 24, 27);
  doc.rect(14, nextY, 182, 7.5, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.text(title.toUpperCase(), 17, nextY + 5.2);
  doc.setTextColor(24, 24, 27);
  return nextY + 11.5;
}

function addPageFooters(doc: jsPDF, footerLabel: string) {
  const count = doc.getNumberOfPages();
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  for (let i = 1; i <= count; i++) {
    doc.setPage(i);
    doc.setDrawColor(228, 228, 231);
    doc.line(14, pageHeight - 11, pageWidth - 14, pageHeight - 11);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(113, 113, 122);
    doc.text(footerLabel, 14, pageHeight - 6.5);
    doc.text(`Page ${i} of ${count}`, pageWidth - 14, pageHeight - 6.5, { align: 'right' });
  }
}

export function exportIncidentCasePdf(caseRecord: PdfCaseRecord): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();

  // Header banner (Corporate Cobalt & Deep Slate)
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');
  doc.setFillColor(37, 99, 235);
  doc.rect(0, 34, pageWidth, 1.5, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('SOC INCIDENT CASE REPORT', 14, 14);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(191, 219, 254);
  doc.text(
    `${caseRecord.caseNumber}  |  Severity: ${caseRecord.severity.toUpperCase()}  |  Status: ${caseRecord.status.toUpperCase()}${
      caseRecord.escalationLevel ? `  |  Escalation Tier-${caseRecord.escalationLevel + 1}` : ''
    }`,
    14,
    22
  );
  doc.setFontSize(8.5);
  doc.setTextColor(203, 213, 225);
  doc.text(`Generated: ${fmtDate(new Date().toISOString())}`, 14, 29);

  let y = 43;
  doc.setTextColor(24, 24, 27);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  const titleLines = doc.splitTextToSize(caseRecord.title, 182);
  doc.text(titleLines, 14, y);
  y += titleLines.length * 6 + 4;

  // Metadata & SLA box
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(203, 213, 225);
  doc.roundedRect(14, y, 182, 34, 2, 2, 'FD');
  doc.setFontSize(8.4);
  doc.setFont('helvetica', 'bold');
  doc.text('Assignee:', 18, y + 6.5);
  doc.text('Created By:', 18, y + 13);
  doc.text('Opened At:', 18, y + 19.5);
  doc.text('MITRE Tactic:', 18, y + 26);
  doc.text('SLA Overall:', 18, y + 32);

  doc.text('Source Type:', 108, y + 6.5);
  doc.text('MTTD (Ack):', 108, y + 13);
  doc.text('MTTR (Resolve):', 108, y + 19.5);
  doc.text('Closed At:', 108, y + 26);
  doc.text('Last Updated:', 108, y + 32);

  doc.setFont('helvetica', 'normal');
  doc.text(caseRecord.assignee || 'Unassigned', 44, y + 6.5);
  doc.text(caseRecord.createdBy || 'SOC Analyst', 44, y + 13);
  doc.text(fmtDate(caseRecord.createdAt), 44, y + 19.5);
  doc.text(caseRecord.mitreTactic || 'Unspecified', 44, y + 26);
  doc.text(
    caseRecord.sla
      ? `${caseRecord.sla.overallStatus.toUpperCase()} (Targets: ${formatMttr(caseRecord.sla.ackTargetMinutes)} / ${formatMttr(caseRecord.sla.resolveTargetMinutes)})`
      : 'Standard Policy',
    44,
    y + 32
  );

  doc.text(caseRecord.sourceType.toUpperCase(), 138, y + 6.5);
  doc.text(
    `${formatMttr(caseRecord.mttdMinutes)}${caseRecord.sla ? ` [${caseRecord.sla.ackStatus.toUpperCase()}]` : ''}`,
    138,
    y + 13
  );
  doc.text(
    `${formatMttr(caseRecord.mttrMinutes)}${caseRecord.sla ? ` [${caseRecord.sla.resolveStatus.toUpperCase()}]` : ''}`,
    138,
    y + 19.5
  );
  doc.text(fmtDate(caseRecord.closedAt), 138, y + 26);
  doc.text(fmtDate(caseRecord.updatedAt), 138, y + 32);
  y += 40;

  // 1. Incident Summary
  y = addSectionTitle(doc, '1. Executive Incident Summary', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  const descText = caseRecord.description || 'No narrative summary recorded for this case.';
  const descLines = doc.splitTextToSize(descText, 182);
  y = ensurePageSpace(doc, y, descLines.length * 4.8 + 4);
  doc.text(descLines, 14, y);
  y += descLines.length * 4.8 + 6;

  // 2. Scope & Indicators
  y = addSectionTitle(doc, '2. Linked Attackers, Affected Hosts & Tags', y);
  doc.setFontSize(9);
  const indicatorRows = [
    ['Source / Attacker IPs', caseRecord.sourceIps.length > 0 ? caseRecord.sourceIps.join(', ') : 'None linked'],
    ['Affected Hosts / Sensors', caseRecord.affectedHosts.length > 0 ? caseRecord.affectedHosts.join(', ') : 'None linked'],
    ['Case Tags', caseRecord.tags.length > 0 ? caseRecord.tags.join(', ') : 'None'],
  ];
  for (const [label, value] of indicatorRows) {
    const valLines = doc.splitTextToSize(value, 134);
    y = ensurePageSpace(doc, y, valLines.length * 4.6 + 4);
    doc.setFont('helvetica', 'bold');
    doc.text(`${label}:`, 14, y);
    doc.setFont('helvetica', 'normal');
    doc.text(valLines, 60, y);
    y += valLines.length * 4.6 + 3.5;
  }
  y += 3;

  // 3. NIST Incident Response Checklist
  if (caseRecord.checklist && caseRecord.checklist.length > 0) {
    const done = caseRecord.checklist.filter((c) => c.completed).length;
    y = addSectionTitle(doc, `3. NIST IR Response Checklist (${done}/${caseRecord.checklist.length} Completed)`, y);
    for (const item of caseRecord.checklist) {
      const lineText = `[${item.completed ? 'X' : ' '}] (${item.phase.toUpperCase()}) ${item.title}`;
      const lines = doc.splitTextToSize(lineText, 180);
      y = ensurePageSpace(doc, y, lines.length * 4.4 + 4);
      doc.setFont('helvetica', item.completed ? 'normal' : 'bold');
      doc.setFontSize(8.6);
      doc.setTextColor(item.completed ? 71 : 15, item.completed ? 85 : 23, item.completed ? 105 : 42);
      doc.text(lines, 15, y);
      y += lines.length * 4.4 + 1.5;
      if (item.completed && item.completedBy) {
        doc.setFont('helvetica', 'italic');
        doc.setFontSize(7.6);
        doc.setTextColor(100, 116, 139);
        doc.text(`Verified by ${item.completedBy} at ${fmtDate(item.completedAt)}`, 20, y);
        y += 3.8;
      }
    }
    doc.setTextColor(24, 24, 27);
    y += 3;
  }

  // 4. Forensic Evidence Locker (Chain-of-Custody)
  if (caseRecord.evidence && caseRecord.evidence.length > 0) {
    y = addSectionTitle(doc, `4. Forensic Evidence Locker & SHA-256 Chain of Custody (${caseRecord.evidence.length})`, y);
    for (const ev of caseRecord.evidence) {
      y = ensurePageSpace(doc, y, 16);
      doc.setFillColor(248, 250, 252);
      doc.setDrawColor(203, 213, 225);
      doc.roundedRect(14, y, 182, 14, 1.5, 1.5, 'FD');
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.3);
      doc.setTextColor(37, 99, 235);
      doc.text(`[${ev.artifactType.toUpperCase()}] ${ev.title.slice(0, 75)}`, 17, y + 4.8);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(100, 116, 139);
      doc.text(`${ev.collectedBy} · ${fmtDate(ev.collectedAt)}`, 193, y + 4.8, { align: 'right' });
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.4);
      doc.setTextColor(30, 41, 59);
      doc.text(`SHA-256: ${ev.sha256}`, 17, y + 9.4);
      if (ev.source) {
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(7.4);
        doc.setTextColor(71, 85, 105);
        doc.text(`Source: ${ev.source.slice(0, 90)}`, 17, y + 12.8);
      }
      y += 16.5;
    }
    doc.setTextColor(24, 24, 27);
    y += 2;
  }

  // 5. Critical Governance Approvals
  if (caseRecord.approvals && caseRecord.approvals.length > 0) {
    y = addSectionTitle(doc, '5. Governance Escalation & Closure Approvals', y);
    for (const ap of caseRecord.approvals) {
      const reasonLines = doc.splitTextToSize(`Reason: ${ap.reason}${ap.reviewNote ? ` | Review: ${ap.reviewNote}` : ''}`, 176);
      y = ensurePageSpace(doc, y, reasonLines.length * 4.2 + 9);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.4);
      doc.text(
        `[${ap.status.toUpperCase()}] ${ap.actionType === 'close_critical' ? 'Critical Closure Sign-Off' : 'Critical Escalation Sign-Off'} — Requested by ${ap.requestedBy}`,
        14,
        y
      );
      y += 4.2;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(71, 85, 105);
      doc.text(reasonLines, 16, y);
      y += reasonLines.length * 4.2 + 1;
      if (ap.reviewedBy) {
        doc.text(`Reviewed by ${ap.reviewedBy} on ${fmtDate(ap.reviewedAt)}`, 16, y);
        y += 4.2;
      }
      doc.setTextColor(24, 24, 27);
      y += 2;
    }
  }

  // 6. Analyst Timeline & Notes
  y = addSectionTitle(doc, '6. Investigation Timeline & Analyst Notes', y);
  const notes = caseRecord.notes || [];
  if (notes.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No timeline entries recorded yet.', 14, y);
  } else {
    for (const note of notes) {
      const contentLines = doc.splitTextToSize(note.content, 174);
      y = ensurePageSpace(doc, y, contentLines.length * 4.5 + 12);
      doc.setFillColor(248, 250, 252);
      doc.setDrawColor(226, 232, 240);
      const boxH = contentLines.length * 4.5 + 9;
      doc.roundedRect(14, y, 182, boxH, 1.5, 1.5, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.2);
      doc.setTextColor(37, 99, 235);
      doc.text(`[${note.noteType.toUpperCase()}]  ${note.author}`, 18, y + 4.8);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(100, 116, 139);
      doc.text(fmtDate(note.createdAt), 192, y + 4.8, { align: 'right' });

      doc.setTextColor(24, 24, 27);
      doc.setFontSize(8.8);
      doc.text(contentLines, 18, y + 9.5);
      y += boxH + 3;
    }
  }

  addPageFooters(doc, `NetSec Corporate SOC · ${caseRecord.caseNumber} · Confidential Audit Record`);
  doc.save(`${caseRecord.caseNumber.toLowerCase()}_incident_report.pdf`);
}

export function exportBoardSocAuditPdf(data: PdfBoardAuditPayload): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();

  // Corporate Cobalt & Slate Banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 36, 'F');
  doc.setFillColor(37, 99, 235);
  doc.rect(0, 36, pageWidth, 1.8, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('EXECUTIVE SOC POSTURE & AUDIT REPORT', 14, 14);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(191, 219, 254);
  doc.text('Board-Ready SLA Compliance, Incident Governance, Analyst Workload & Shift Handoff Record', 14, 21.5);
  doc.setFontSize(8);
  doc.setTextColor(203, 213, 225);
  doc.text(`Generated: ${fmtDate(data.generatedAt)}`, 14, 28);
  if (data.sha256Digest) {
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.2);
    doc.text(`Package SHA-256: ${data.sha256Digest}`, 14, 33);
  }

  let y = 44;

  // 8-Tile Executive KPI Summary
  const kpis = [
    { label: 'SLA Compliance Rate', value: `${data.slaOverview.complianceRatePct}%` },
    { label: 'Active Incidents', value: String(data.slaOverview.activeCases) },
    { label: 'SLA Breached (Active)', value: String(data.slaOverview.breachedCount) },
    { label: 'SLA At-Risk (Active)', value: String(data.slaOverview.atRiskCount) },
    { label: 'Average MTTD', value: formatMttr(data.slaOverview.avgMttdMinutes) },
    { label: 'Average MTTR', value: formatMttr(data.slaOverview.avgMttrMinutes) },
    { label: 'Pending Approvals', value: String(data.slaOverview.pendingApprovalsCount) },
    { label: 'Total Tracked Cases', value: String(data.slaOverview.totalCases) },
  ];

  const tileW = 43.5;
  const tileH = 16;
  const gap = 2.6;
  for (let i = 0; i < kpis.length; i++) {
    const col = i % 4;
    const row = Math.floor(i / 4);
    const tx = 14 + col * (tileW + gap);
    const ty = y + row * (tileH + 3);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(tx, ty, tileW, tileH, 1.8, 1.8, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(kpis[i].value, tx + 3, ty + 8.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.4);
    doc.setTextColor(100, 116, 139);
    doc.text(kpis[i].label, tx + 3, ty + 13.5);
  }
  y += 42;

  // 1. Analyst Workload & SLA Performance
  y = addSectionTitle(doc, '1. Analyst Workload & SLA Performance Matrix', y);
  if (data.analysts.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No analyst workload records found.', 14, y);
    y += 8;
  } else {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.2);
    doc.text('Analyst', 15, y);
    doc.text('Active', 78, y);
    doc.text('Critical', 98, y);
    doc.text('Breached', 118, y);
    doc.text('Closed', 142, y);
    doc.text('Avg MTTD', 160, y);
    doc.text('Avg MTTR', 180, y);
    y += 2;
    doc.setDrawColor(203, 213, 225);
    doc.line(14, y, 196, y);
    y += 4.5;
    doc.setFont('helvetica', 'normal');
    for (const a of data.analysts.slice(0, 12)) {
      y = ensurePageSpace(doc, y, 6);
      doc.text(a.analyst.slice(0, 32), 15, y);
      doc.text(String(a.activeCount), 78, y);
      doc.text(String(a.criticalCount), 98, y);
      doc.text(String(a.breachedSlaCount), 118, y);
      doc.text(String(a.closedCount), 142, y);
      doc.text(formatMttr(a.avgMttdMinutes), 160, y);
      doc.text(formatMttr(a.avgMttrMinutes), 180, y);
      y += 5.4;
    }
    y += 4;
  }

  // 2. Active & Recent SOC Incident Portfolio
  y = addSectionTitle(doc, '2. Incident Case Portfolio & SLA Status', y);
  if (data.cases.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No SOC cases recorded.', 14, y);
    y += 8;
  } else {
    for (const c of data.cases.slice(0, 12)) {
      y = ensurePageSpace(doc, y, 10.5);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.4);
      doc.text(
        `${c.caseNumber} [${c.severity.toUpperCase()} · ${c.status.toUpperCase()}] — ${c.title.slice(0, 62)}`,
        14,
        y
      );
      y += 4.2;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.8);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `Assignee: ${c.assignee}  |  SLA: ${c.sla?.overallStatus?.toUpperCase() || 'N/A'}  |  MTTD: ${formatMttr(c.mttdMinutes)}  |  MTTR: ${formatMttr(c.mttrMinutes)}`,
        16,
        y
      );
      doc.setTextColor(24, 24, 27);
      y += 5.4;
    }
    y += 3;
  }

  // 3. Recent Shift Handoff Briefs
  y = addSectionTitle(doc, '3. Logged SOC Shift Handoffs', y);
  if (data.handoffs.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No shift handoff briefs logged yet.', 14, y);
  } else {
    for (const h of data.handoffs.slice(0, 5)) {
      const summaryLines = doc.splitTextToSize(h.summaryText, 176);
      y = ensurePageSpace(doc, y, summaryLines.length * 4.2 + 11);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.4);
      doc.text(`${h.shiftName} (${h.outgoingAnalyst} -> ${h.incomingAnalyst})`, 14, y);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.6);
      doc.setTextColor(100, 116, 139);
      doc.text(fmtDate(h.createdAt), 196, y, { align: 'right' });
      y += 4.4;
      doc.setTextColor(51, 65, 85);
      doc.setFontSize(8);
      doc.text(summaryLines, 16, y);
      doc.setTextColor(24, 24, 27);
      y += summaryLines.length * 4.2 + 4;
    }
  }

  addPageFooters(doc, 'NetSec Corporate SOC · Board-Ready Governance & SLA Audit Package');
  const stamp = new Date().toISOString().slice(0, 10);
  doc.save(`soc_board_audit_report_${stamp}.pdf`);
}

export function downloadSignedAuditJsonPackage(pkg: {
  scope: string;
  generatedAt: string;
  integrity?: { sha256Digest: string };
  [key: string]: unknown;
}, filenamePrefix = 'soc_audit_package'): void {
  const json = JSON.stringify(pkg, null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 10);
  const shortHash = pkg.integrity?.sha256Digest ? `_${pkg.integrity.sha256Digest.slice(0, 10)}` : '';
  a.href = url;
  a.download = `${filenamePrefix}_${stamp}${shortHash}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function exportSiemExecutiveDigestPdf(data: PdfExecutiveSummaryPayload): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();

  // Banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 34, pageWidth, 1.5, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('SIEM EXECUTIVE SECURITY DIGEST', 14, 14);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(167, 243, 208);
  doc.text('On-Premise Syslog Correlation, Threat Intelligence & Incident Response Overview', 14, 21.5);
  doc.setFontSize(8.5);
  doc.setTextColor(203, 213, 225);
  doc.text(`Generated: ${fmtDate(data.generatedAt)}`, 14, 28.5);

  let y = 42;

  // KPI Grid (8 tiles in 2 rows of 4)
  const kpis = [
    { label: 'Total Syslog Events', value: String(data.totals.totalEvents) },
    { label: 'Events (Last 24h)', value: String(data.totals.eventsLast24h) },
    { label: 'Open / Total Alerts', value: `${data.totals.openAlerts} / ${data.totals.totalAlerts}` },
    { label: 'Correlated Chains', value: `${data.totals.openCorrelations} / ${data.totals.totalCorrelations}` },
    { label: 'IOC Threat Hits', value: String(data.totals.iocMatches) },
    { label: 'Silent Devices', value: `${data.totals.silentDevices} / ${data.totals.monitoredDevices}` },
    { label: 'Active Cases', value: String((data.cases?.stats.open || 0) + (data.cases?.stats.investigating || 0)) },
    { label: 'Avg Case MTTR', value: formatMttr(data.cases?.stats.avgMttrMinutes) },
  ];

  const tileW = 43.5;
  const tileH = 16;
  const gap = 2.6;
  for (let i = 0; i < kpis.length; i++) {
    const col = i % 4;
    const row = Math.floor(i / 4);
    const tx = 14 + col * (tileW + gap);
    const ty = y + row * (tileH + 3);
    doc.setFillColor(244, 244, 245);
    doc.setDrawColor(212, 212, 216);
    doc.roundedRect(tx, ty, tileW, tileH, 1.8, 1.8, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(kpis[i].value, tx + 3, ty + 8.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(kpis[i].label, tx + 3, ty + 13.5);
  }
  y += 42;

  // Top Attackers
  y = addSectionTitle(doc, '1. Top Attacking Public IPs Observed in Syslog', y);
  if (data.topAttackers.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No public attacker IP origins recorded in current syslog history.', 14, y);
    y += 8;
  } else {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.2);
    doc.text('Source IP', 15, y);
    doc.text('Country', 54, y);
    doc.text('Severity', 104, y);
    doc.text('Events', 130, y);
    doc.text('Alerts', 150, y);
    doc.text('IOC DB', 170, y);
    y += 2;
    doc.setDrawColor(212, 212, 216);
    doc.line(14, y, 196, y);
    y += 4.5;

    doc.setFont('helvetica', 'normal');
    for (const att of data.topAttackers.slice(0, 10)) {
      y = ensurePageSpace(doc, y, 6.5);
      doc.text(att.ip, 15, y);
      doc.text(att.country.slice(0, 24), 54, y);
      doc.text(att.severity, 104, y);
      doc.text(String(att.eventCount), 130, y);
      doc.text(String(att.alertCount), 150, y);
      doc.text(att.iocMatched ? 'MATCH' : 'No', 170, y);
      y += 5.5;
    }
    y += 4;
  }

  // Correlated Attack Chains
  y = addSectionTitle(doc, '2. Multi-Stage Correlated Incidents', y);
  if (data.recentCorrelations.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No correlated multi-stage attack chains recorded.', 14, y);
    y += 8;
  } else {
    for (const corr of data.recentCorrelations.slice(0, 6)) {
      const lines = doc.splitTextToSize(`${corr.stageSummary} (Entity: ${corr.entityKey}, Events: ${corr.eventCount})`, 178);
      y = ensurePageSpace(doc, y, lines.length * 4.2 + 9);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.8);
      doc.text(`[${corr.severity.toUpperCase()}] ${corr.playbookName} — ${corr.mitreTactic}`, 14, y);
      y += 4.4;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.2);
      doc.setTextColor(71, 85, 105);
      doc.text(lines, 16, y);
      doc.setTextColor(24, 24, 27);
      y += lines.length * 4.2 + 3.5;
    }
  }

  // Recent Alerts
  y = addSectionTitle(doc, '3. Recent SIEM Threshold & IOC Alerts', y);
  if (data.recentCriticalAlerts.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No SIEM alerts currently recorded.', 14, y);
    y += 8;
  } else {
    for (const alert of data.recentCriticalAlerts.slice(0, 8)) {
      const lines = doc.splitTextToSize(
        `${alert.summary} (Source: ${alert.sourceIp}, Host: ${alert.hostname}, Hits: ${alert.matchCount}, Status: ${alert.status})`,
        178
      );
      y = ensurePageSpace(doc, y, lines.length * 4.2 + 9);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.6);
      doc.text(`[${alert.severity.toUpperCase()}] ${alert.ruleName}`, 14, y);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.8);
      doc.setTextColor(113, 113, 122);
      doc.text(fmtDate(alert.createdAt), 196, y, { align: 'right' });
      y += 4.2;
      doc.setTextColor(63, 63, 70);
      doc.setFontSize(8.2);
      doc.text(lines, 16, y);
      doc.setTextColor(24, 24, 27);
      y += lines.length * 4.2 + 3;
    }
  }

  // SOC Cases Snapshot
  if (data.cases && data.cases.recent.length > 0) {
    y = addSectionTitle(doc, '4. Tracked SOC Incident Cases', y);
    for (const c of data.cases.recent.slice(0, 8)) {
      y = ensurePageSpace(doc, y, 8);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.5);
      doc.text(`${c.caseNumber} [${c.severity} / ${c.status.toUpperCase()}] — ${c.title.slice(0, 65)}`, 14, y);
      y += 4.2;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(82, 82, 91);
      doc.text(`Assignee: ${c.assignee}  |  MTTR: ${formatMttr(c.mttrMinutes)}  |  IPs: ${c.sourceIps.join(', ') || 'None'}`, 16, y);
      doc.setTextColor(24, 24, 27);
      y += 5.5;
    }
  }

  // Silent Devices
  if (data.silentDeviceList.length > 0) {
    y = addSectionTitle(doc, '5. Silent / Disconnected Log Sources', y);
    for (const dev of data.silentDeviceList) {
      y = ensurePageSpace(doc, y, 6);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      const mins = Math.round(dev.silentForSeconds / 60);
      doc.text(
        `• ${dev.hostname} (${dev.sourceIp}) [${dev.vendor}] — Silent for ${mins}m (Last seen: ${fmtDate(dev.lastSeenAt)})`,
        15,
        y
      );
      y += 5.2;
    }
  }

  addPageFooters(doc, 'NetSec On-Premise SIEM · Executive Security Digest');
  const stamp = new Date().toISOString().slice(0, 10);
  doc.save(`siem_executive_digest_${stamp}.pdf`);
}
