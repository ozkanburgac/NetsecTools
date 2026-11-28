import React, { useState } from 'react';
import { FileText, Download, CheckCircle2 } from 'lucide-react';
import jsPDF from 'jspdf';

interface ReportsViewProps {
  pcapResult: any;
}

export default function ReportsView({ pcapResult }: ReportsViewProps) {
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const handleExportPdf = () => {
    if (!pcapResult) return;
    try {
      const doc = new jsPDF();
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(20);
      doc.setTextColor(16, 185, 129);
      doc.text('Network Forensics & Threat Intelligence Report', 14, 20);

      doc.setFontSize(10);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(100, 100, 100);
      doc.text(`Generated: ${new Date().toLocaleString()}`, 14, 28);
      doc.text(`File: ${pcapResult.fileName} | Packets: ${pcapResult.packetCount}`, 14, 34);

      let y = 45;
      doc.setFontSize(12);
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(50, 50, 50);
      doc.text('Executive Summary & Security Findings', 14, y);
      y += 8;

      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      if (pcapResult.findings && pcapResult.findings.length > 0) {
        pcapResult.findings.forEach((f: any) => {
          if (y > 270) {
            doc.addPage();
            y = 20;
          }
          doc.text(`[${f.severity}] ${f.type}: ${f.description}`, 14, y, { maxWidth: 180 });
          y += 12;
        });
      } else {
        doc.text('No security findings recorded.', 14, y);
      }

      doc.save(`Network_Forensics_Report_${Date.now()}.pdf`);
      setSuccessMsg('PDF Report exported successfully.');
      setTimeout(() => setSuccessMsg(null), 3000);
    } catch (e) {
      console.error(e);
    }
  };

  const handleExportJson = () => {
    if (!pcapResult) return;
    const dataStr = JSON.stringify(pcapResult, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `network_forensics_${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
    setSuccessMsg('JSON Report exported successfully.');
    setTimeout(() => setSuccessMsg(null), 3000);
  };

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 shadow-sm">
        <h2 className="text-lg font-bold flex items-center gap-2">
          <FileText className="text-emerald-500" size={20} />
          Professional Security Analysis Reports
        </h2>
        <p className="text-xs text-zinc-500 mt-0.5">
          Generate comprehensive forensic reports complete with threat telemetry, IP intelligence, and SOC alerts.
        </p>
      </div>

      {successMsg && (
        <div className="p-4 bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 rounded-xl text-xs flex items-center gap-2">
          <CheckCircle2 size={16} />
          {successMsg}
        </div>
      )}

      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6 space-y-4 shadow-sm">
        <h3 className="font-bold text-sm">Available Export Formats</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <button
            onClick={handleExportPdf}
            disabled={!pcapResult}
            className="p-5 rounded-xl border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500 bg-zinc-50 dark:bg-zinc-800/40 text-left space-y-2 transition-all disabled:opacity-50"
          >
            <div className="flex items-center justify-between">
              <span className="font-bold text-sm">PDF Executive Report</span>
              <Download size={18} className="text-emerald-500" />
            </div>
            <p className="text-xs text-zinc-500">Formatted forensic report suitable for SOC analysts, auditors, and executive stakeholders.</p>
          </button>

          <button
            onClick={handleExportJson}
            disabled={!pcapResult}
            className="p-5 rounded-xl border border-zinc-200 dark:border-zinc-800 hover:border-emerald-500 bg-zinc-50 dark:bg-zinc-800/40 text-left space-y-2 transition-all disabled:opacity-50"
          >
            <div className="flex items-center justify-between">
              <span className="font-bold text-sm">JSON Telemetry Export</span>
              <Download size={18} className="text-emerald-500" />
            </div>
            <p className="text-xs text-zinc-500">Raw structured packet analytics and findings data for SIEM ingestion and automated parsing.</p>
          </button>
        </div>
      </div>
    </div>
  );
}
