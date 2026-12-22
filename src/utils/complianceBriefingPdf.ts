import jsPDF from 'jspdf';

export interface BriefingPdfInput {
  id: string;
  title: string;
  audience: string;
  cadence: string;
  generatedBy: string;
  generatedAt: string;
  overallComplianceScore: number;
  avgAssetRiskScore: number;
  slaBreachedCount: number;
  openCriticalCases: number;
  auditChainValid: boolean;
  signatureSha256: string;
  payload: Record<string, any>;
}

export function exportExecutiveBriefingPdf(briefing: BriefingPdfInput): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 15;
  const contentWidth = pageWidth - margin * 2;
  let y = 16;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 16) {
      doc.addPage();
      y = 18;
    }
  };

  // Top Header Band
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text(briefing.title || 'Executive Security & Compliance Briefing', margin, 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(191, 219, 254);
  const orgName = String(briefing.payload?.organizationName || 'Enterprise Security Operations');
  doc.text(`${orgName}  |  Audience: ${briefing.audience}  |  Cadence: ${briefing.cadence.toUpperCase()}`, margin, 21);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Generated: ${new Date(briefing.generatedAt).toUTCString()}  |  Prepared By: ${briefing.generatedBy}  |  ID: ${briefing.id}`,
    margin,
    27
  );

  y = 42;

  // Executive KPI Strip (4 boxes)
  const summary = briefing.payload?.executiveSummary || {};
  const kpis = [
    {
      label: 'COMPLIANCE POSTURE',
      value: `${briefing.overallComplianceScore}%`,
      sub: String(summary.readinessGrade || 'Evaluated'),
    },
    {
      label: 'AVG ASSET RISK',
      value: `${briefing.avgAssetRiskScore}/100`,
      sub: `${summary.totalAssetsTracked ?? 0} assets (${summary.criticalRiskAssets ?? 0} critical)`,
    },
    {
      label: 'SLA & INCIDENTS',
      value: `${briefing.slaBreachedCount} Breached`,
      sub: `${briefing.openCriticalCases} critical · ${summary.slaComplianceRatePct ?? 100}% SLA met`,
    },
    {
      label: 'AUDIT HASH CHAIN',
      value: briefing.auditChainValid ? 'VERIFIED' : 'ALERT',
      sub: `${summary.auditChainCount ?? 0} SHA-256 links`,
    },
  ];

  const boxGap = 3.5;
  const boxW = (contentWidth - boxGap * 3) / 4;
  kpis.forEach((k, idx) => {
    const x = margin + idx * (boxW + boxGap);
    doc.setDrawColor(203, 213, 225);
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(x, y, boxW, 20, 2, 2, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7);
    doc.setTextColor(100, 116, 139);
    doc.text(k.label, x + 3, y + 5.5);
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(k.value, x + 3, y + 12.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7);
    doc.setTextColor(71, 85, 105);
    doc.text(k.sub, x + 3, y + 17.5, { maxWidth: boxW - 6 });
  });

  y += 28;

  // Section 1: Compliance Frameworks Breakdown
  const frameworks: any[] = Array.isArray(briefing.payload?.frameworks) ? briefing.payload.frameworks : [];
  if (frameworks.length > 0) {
    ensureSpace(34);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('1. Regulatory & Framework Readiness', margin, y);
    y += 5;

    doc.setFillColor(241, 245, 249);
    doc.rect(margin, y, contentWidth, 6.5, 'F');
    doc.setFontSize(8);
    doc.setTextColor(71, 85, 105);
    doc.text('Framework', margin + 2, y + 4.5);
    doc.text('Edition', margin + 48, y + 4.5);
    doc.text('Score', margin + 112, y + 4.5);
    doc.text('Pass / Warn / Fail', margin + 136, y + 4.5);
    y += 7;

    doc.setFont('helvetica', 'normal');
    for (const fw of frameworks) {
      ensureSpace(7);
      doc.setTextColor(15, 23, 42);
      doc.text(String(fw.name || fw.id), margin + 2, y + 4);
      doc.setTextColor(100, 116, 139);
      doc.text(String(fw.edition || ''), margin + 48, y + 4);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(fw.scorePct >= 80 ? 5 : fw.scorePct >= 60 ? 180 : 185, fw.scorePct >= 80 ? 150 : fw.scorePct >= 60 ? 83 : 28, fw.scorePct >= 80 ? 105 : fw.scorePct >= 60 ? 9 : 28);
      doc.text(`${fw.scorePct}%`, margin + 112, y + 4);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(51, 65, 85);
      doc.text(`${fw.passCount} pass / ${fw.warnCount} warn / ${fw.failCount} fail`, margin + 136, y + 4);
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, y + 6, margin + contentWidth, y + 6);
      y += 6.5;
    }
    y += 5;
  }

  // Section 2: Control Gaps & Remediation Priorities
  const failingControls: any[] = Array.isArray(briefing.payload?.failingControls)
    ? briefing.payload.failingControls
    : [];
  ensureSpace(22);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`2. Compliance Gaps & Remediation Priorities (${failingControls.length})`, margin, y);
  y += 5.5;

  if (failingControls.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(5, 150, 105);
    doc.text('All evaluated compliance controls are currently passing.', margin, y + 3);
    y += 9;
  } else {
    doc.setFontSize(8);
    for (const c of failingControls.slice(0, 12)) {
      ensureSpace(11);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(c.effectiveStatus === 'fail' ? 185 : 180, c.effectiveStatus === 'fail' ? 28 : 83, c.effectiveStatus === 'fail' ? 28 : 9);
      doc.text(`[${String(c.effectiveStatus || '').toUpperCase()}] ${c.frameworkName} ${c.code} — ${c.title}`, margin, y + 3.5);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(71, 85, 105);
      doc.text(`Signal: ${c.liveMetricLabel}  |  Action: ${c.remediationAction}`, margin + 2, y + 7.5, { maxWidth: contentWidth - 4 });
      y += 11;
    }
    y += 3;
  }

  // Section 3: Top Corporate Asset Risk Exposures
  const topAssets: any[] = Array.isArray(briefing.payload?.topRiskAssets) ? briefing.payload.topRiskAssets : [];
  ensureSpace(24);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`3. Top Corporate Asset Risk Exposures (${topAssets.length})`, margin, y);
  y += 5.5;

  if (topAssets.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    doc.text('No monitored or correlated assets recorded in this reporting window.', margin, y + 3);
    y += 9;
  } else {
    doc.setFillColor(241, 245, 249);
    doc.rect(margin, y, contentWidth, 6.5, 'F');
    doc.setFontSize(8);
    doc.setTextColor(71, 85, 105);
    doc.text('Asset', margin + 2, y + 4.5);
    doc.text('Tier', margin + 62, y + 4.5);
    doc.text('Owner', margin + 80, y + 4.5);
    doc.text('Signals', margin + 124, y + 4.5);
    doc.text('Risk', margin + 165, y + 4.5);
    y += 7;

    doc.setFont('helvetica', 'normal');
    for (const a of topAssets.slice(0, 10)) {
      ensureSpace(7);
      doc.setTextColor(15, 23, 42);
      doc.text(String(a.displayName || a.assetKey).slice(0, 30), margin + 2, y + 4);
      doc.text(String(a.criticalityTier || 'Tier-2'), margin + 62, y + 4);
      doc.setTextColor(71, 85, 105);
      doc.text(String(a.businessOwner || 'Unassigned').slice(0, 22), margin + 80, y + 4);
      const sig = a.signals || {};
      doc.text(
        `${sig.openSocCases || 0} case · ${sig.openDriftEvents || 0} drift · ${sig.cveFindings || 0} CVE`,
        margin + 124,
        y + 4
      );
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(a.riskScore >= 75 ? 185 : a.riskScore >= 50 ? 180 : 15, a.riskScore >= 75 ? 28 : a.riskScore >= 50 ? 83 : 23, a.riskScore >= 75 ? 28 : a.riskScore >= 50 ? 9 : 42);
      doc.text(`${a.riskScore}/100`, margin + 165, y + 4);
      doc.setFont('helvetica', 'normal');
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, y + 6, margin + contentWidth, y + 6);
      y += 6.5;
    }
    y += 5;
  }

  // Section 4: Cryptographic Integrity Seal
  ensureSpace(22);
  doc.setDrawColor(148, 163, 184);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y, contentWidth, 18, 2, 2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(15, 23, 42);
  doc.text('Cryptographic Briefing Signature & Audit Chain Verification Seal', margin + 3, y + 5.5);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7);
  doc.setTextColor(51, 65, 85);
  doc.text(`Briefing SHA-256: ${briefing.signatureSha256}`, margin + 3, y + 10.5);
  doc.text(
    `Audit Head Hash:  ${String(summary.auditHeadHash || 'N/A')} (${briefing.auditChainValid ? 'CHAIN VERIFIED' : 'INTEGRITY ALERT'})`,
    margin + 3,
    y + 15
  );

  const safeSlug = briefing.id.replace(/[^a-zA-Z0-9_-]/g, '_');
  doc.save(`Executive_Security_Briefing_${safeSlug}.pdf`);
}

export function exportExecutiveBriefingJson(briefing: BriefingPdfInput): void {
  const pkg = {
    briefingId: briefing.id,
    title: briefing.title,
    audience: briefing.audience,
    cadence: briefing.cadence,
    generatedBy: briefing.generatedBy,
    generatedAt: briefing.generatedAt,
    signatureSha256: briefing.signatureSha256,
    payload: briefing.payload,
  };
  const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `Executive_Briefing_${briefing.id}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
