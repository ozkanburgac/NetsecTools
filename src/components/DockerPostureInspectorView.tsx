import React, { useEffect, useState, useCallback } from 'react';
import { Container, CheckCircle2, AlertTriangle, Upload, RefreshCw } from 'lucide-react';
import { useToast } from './Toast';

export default function DockerPostureInspectorView() {
  const { showToast } = useToast();
  const [posture, setPosture] = useState<any>(null);
  const [trivyInput, setTrivyInput] = useState('');
  const [importing, setImporting] = useState(false);

  const loadPosture = useCallback(async () => {
    const res = await fetch('/api/docker-posture/status');
    if (res.ok) setPosture(await res.json());
  }, []);

  useEffect(() => {
    loadPosture();
  }, [loadPosture]);

  const handleImportTrivy = async () => {
    setImporting(true);
    try {
      const sample =
        trivyInput.trim() ||
        JSON.stringify({
          SchemaVersion: 2,
          ArtifactName: 'corp-api-gateway:3.2.0',
          Results: [
            {
              Target: 'package-lock.json',
              Vulnerabilities: [
                { VulnerabilityID: 'CVE-2024-5535', PkgName: 'openssl', Severity: 'CRITICAL', InstalledVersion: '3.0.13', FixedVersion: '3.0.14' },
                { VulnerabilityID: 'CVE-2024-45296', PkgName: 'path-to-regexp', Severity: 'HIGH', InstalledVersion: '0.1.7', FixedVersion: '0.1.10' },
              ],
            },
          ],
        });
      const res = await fetch('/api/docker-posture/trivy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ trivyJson: sample }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data?.error || 'Invalid Trivy JSON.', 'error');
        return;
      }
      setPosture(data);
      setTrivyInput('');
      showToast('Trivy JSON container CVE report imported.', 'success');
    } finally {
      setImporting(false);
    }
  };

  return (
    <div data-testid="docker-posture-view" className="space-y-6">
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            CIS Docker Benchmark v1.6 Checks · Trivy JSON Container Image CVE Parser
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5 flex items-center gap-2">
            <Container size={20} className="text-blue-600 dark:text-blue-400" />
            <span>Docker &amp; Host Posture Inspector</span>
          </h2>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-right">
            <div className="text-[11px] text-slate-500">CIS Hardening Score</div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
              {posture?.cisScorePct ?? 100}%
            </div>
          </div>
          <button
            type="button"
            onClick={loadPosture}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300"
          >
            <RefreshCw size={14} />
          </button>
        </div>
      </div>

      {/* CIS Docker Benchmark Checks */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold text-slate-900 dark:text-slate-100">
          CIS Docker Benchmark Controls
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
          {(posture?.cisChecks || []).map((c: any) => (
            <div key={c.id} className="px-6 py-3.5 flex items-start justify-between gap-4">
              <div className="space-y-0.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  <span className="font-mono text-blue-600 dark:text-blue-400 mr-2">{c.id}</span>
                  {c.title}
                </div>
                <div className="text-slate-500">{c.detail}</div>
              </div>
              <span
                className={`inline-flex items-center gap-1 font-mono uppercase font-semibold shrink-0 ${
                  c.status === 'pass' ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                {c.status === 'pass' ? <CheckCircle2 size={13} /> : <AlertTriangle size={13} />}
                {c.status}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Trivy JSON Import & Scan Results */}
      <div className="bg-white dark:bg-[#11161f] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Trivy Container Vulnerability Scans ({posture?.trivyScans?.length || 0})
          </h3>
          <button
            type="button"
            onClick={handleImportTrivy}
            disabled={importing}
            className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold inline-flex items-center gap-1.5"
          >
            <Upload size={13} />
            <span>{importing ? 'Parsing...' : 'Parse Trivy JSON Report'}</span>
          </button>
        </div>

        <textarea
          rows={3}
          value={trivyInput}
          onChange={(e) => setTrivyInput(e.target.value)}
          placeholder="Paste output from `trivy image -f json <image>` (or leave blank and click Parse to import a sample container report)..."
          className="w-full p-3 rounded-lg font-mono text-[11px] bg-slate-50 dark:bg-[#0b0f15] border border-slate-200 dark:border-slate-800"
        />

        <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          {(posture?.trivyScans || []).map((s: any) => (
            <div key={s.id} className="p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {s.imageName} <span className="font-normal text-slate-400">· {s.scannerVersion}</span>
                </div>
                <div className="font-mono tabular-nums space-x-3">
                  <span className="text-red-600 dark:text-red-400 font-semibold">CRIT {s.criticalCount}</span>
                  <span className="text-orange-600 dark:text-orange-400 font-semibold">HIGH {s.highCount}</span>
                  <span className="text-amber-600 dark:text-amber-400">MED {s.mediumCount}</span>
                  <span className="text-slate-500">LOW {s.lowCount}</span>
                </div>
              </div>
              {Array.isArray(s.topCves) && s.topCves.length > 0 && (
                <div className="text-[11px] font-mono text-slate-500 space-y-0.5">
                  {s.topCves.slice(0, 4).map((c: any, idx: number) => (
                    <div key={idx}>
                      {c.cveId} · {c.pkg} ({c.installed} → {c.fixed}) · {c.severity}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
