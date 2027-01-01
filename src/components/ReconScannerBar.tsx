import React from 'react';
import { Activity, Terminal, Globe, ShieldCheck, ArrowRight, Radar, Grid3X3 } from 'lucide-react';

interface ReconScannerBarProps {
  activeTool: 'secmon' | 'nmap' | 'zmap' | 'easm';
  target?: string | null;
  onPivotTool?: (toolId: string, target?: string) => void;
}

export default function ReconScannerBar({
  activeTool,
  target,
  onPivotTool,
}: ReconScannerBarProps) {
  if (!onPivotTool) return null;

  const cleanTarget = (target || '').trim();
  const isLikelyDomain =
    Boolean(cleanTarget) &&
    /[a-z]/i.test(cleanTarget) &&
    cleanTarget.includes('.') &&
    !cleanTarget.includes('/');

  const tools: Array<{ id: 'secmon' | 'easm' | 'nmap' | 'zmap'; label: string; icon: any }> = [
    { id: 'secmon', label: 'Security Monitoring', icon: Activity },
    { id: 'easm', label: 'Exposure Matrix', icon: Grid3X3 },
    { id: 'nmap', label: 'Nmap Scanner', icon: Terminal },
    { id: 'zmap', label: 'ZMap Scanner', icon: Globe },
  ];

  return (
    <div
      data-testid="recon-scanner-handoff-bar"
      className="flex flex-wrap items-center justify-between gap-2 pb-2.5 mb-3 border-b border-slate-200/70 dark:border-slate-800/80 text-xs"
    >
      <div className="flex items-center gap-1 flex-wrap">
        <span className="text-[11px] font-medium text-slate-400 mr-1.5 whitespace-nowrap">
          Recon Suite:
        </span>
        {tools.map((t) => {
          const Icon = t.icon;
          const isActive = activeTool === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => !isActive && onPivotTool(t.id, cleanTarget || undefined)}
              className={`px-2.5 py-1 ui-radius-sm inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                isActive
                  ? 'ui-accent-soft font-semibold'
                  : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/70 dark:hover:bg-slate-800/60'
              }`}
            >
              <Icon size={12} />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {cleanTarget && (
        <div className="flex items-center gap-2 text-[11px] flex-wrap">
          <span className="text-slate-400 hidden sm:inline">Pivot</span>
          <code className="px-1.5 py-0.5 ui-radius-sm bg-slate-100 dark:bg-slate-800/80 font-mono text-slate-700 dark:text-slate-300 max-w-[180px] truncate">
            {cleanTarget}
          </code>
          <ArrowRight size={11} className="text-slate-400" />
          <button
            type="button"
            onClick={() => onPivotTool('dossier', cleanTarget)}
            className="inline-flex items-center gap-1 font-semibold ui-accent-text hover:underline whitespace-nowrap"
          >
            <Radar size={11} />
            <span>360° Dossier</span>
          </button>
          <button
            type="button"
            onClick={() => onPivotTool('dns', cleanTarget)}
            className="text-slate-600 dark:text-slate-300 hover:ui-accent-text hover:underline whitespace-nowrap"
          >
            DNS Lookup
          </button>
          {isLikelyDomain && (
            <button
              type="button"
              onClick={() => onPivotTool('smtp:posture', cleanTarget)}
              className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 hover:underline whitespace-nowrap"
            >
              <ShieldCheck size={11} />
              <span>Email Posture</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}
