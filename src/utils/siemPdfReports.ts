import { jsPDF } from 'jspdf';

export interface PdfCaseNote {
  id: string;
  author: string;
  noteType: string;
  content: string;
  createdAt: string;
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
  closedAt: string | null;
  mttrMinutes: number | null;
  notes?: PdfCaseNote[];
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

  // Header banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 34, pageWidth, 1.5, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('SOC INCIDENT CASE REPORT', 14, 14);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(167, 243, 208);
  doc.text(`${caseRecord.caseNumber}  |  Severity: ${caseRecord.severity.toUpperCase()}  |  Status: ${caseRecord.status.toUpperCase()}`, 14, 22);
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

  // Metadata box
  doc.setFillColor(244, 244, 245);
  doc.setDrawColor(212, 212, 216);
  doc.roundedRect(14, y, 182, 28, 2, 2, 'FD');
  doc.setFontSize(8.5);
  doc.setFont('helvetica', 'bold');
  doc.text('Assignee:', 18, y + 6.5);
  doc.text('Created By:', 18, y + 13);
  doc.text('Opened At:', 18, y + 19.5);
  doc.text('MITRE Tactic:', 18, y + 25.5);

  doc.text('Source Type:', 108, y + 6.5);
  doc.text('Closed At:', 108, y + 13);
  doc.text('MTTR:', 108, y + 19.5);
  doc.text('Last Updated:', 108, y + 25.5);

  doc.setFont('helvetica', 'normal');
  doc.text(caseRecord.assignee || 'Unassigned', 43, y + 6.5);
  doc.text(caseRecord.createdBy || 'SOC Analyst', 43, y + 13);
  doc.text(fmtDate(caseRecord.createdAt), 43, y + 19.5);
  doc.text(caseRecord.mitreTactic || 'Unspecified', 43, y + 25.5);

  doc.text(caseRecord.sourceType.toUpperCase(), 134, y + 6.5);
  doc.text(fmtDate(caseRecord.closedAt), 134, y + 13);
  doc.text(formatMttr(caseRecord.mttrMinutes), 134, y + 19.5);
  doc.text(fmtDate(caseRecord.updatedAt), 134, y + 25.5);
  y += 35;

  // Incident Summary
  y = addSectionTitle(doc, '1. Executive Incident Summary', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  const descText = caseRecord.description || 'No narrative summary recorded for this case.';
  const descLines = doc.splitTextToSize(descText, 182);
  y = ensurePageSpace(doc, y, descLines.length * 4.8 + 4);
  doc.text(descLines, 14, y);
  y += descLines.length * 4.8 + 6;

  // Scope & Indicators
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

  // Analyst Timeline & Notes
  y = addSectionTitle(doc, '3. Investigation Timeline & Analyst Notes', y);
  const notes = caseRecord.notes || [];
  if (notes.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.text('No timeline entries recorded yet.', 14, y);
  } else {
    for (const note of notes) {
      const contentLines = doc.splitTextToSize(note.content, 174);
      y = ensurePageSpace(doc, y, contentLines.length * 4.5 + 12);
      doc.setFillColor(250, 250, 250);
      doc.setDrawColor(228, 228, 231);
      const boxH = contentLines.length * 4.5 + 9;
      doc.roundedRect(14, y, 182, boxH, 1.5, 1.5, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.2);
      doc.setTextColor(16, 120, 86);
      doc.text(`[${note.noteType.toUpperCase()}]  ${note.author}`, 18, y + 4.8);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(113, 113, 122);
      doc.text(fmtDate(note.createdAt), 192, y + 4.8, { align: 'right' });

      doc.setTextColor(24, 24, 27);
      doc.setFontSize(8.8);
      doc.text(contentLines, 18, y + 9.5);
      y += boxH + 3;
    }
  }

  addPageFooters(doc, `NetSec On-Premise SIEM · ${caseRecord.caseNumber} · Confidential`);
  doc.save(`${caseRecord.caseNumber.toLowerCase()}_incident_report.pdf`);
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
