import React, { useState } from 'react';
import { Wrench, CheckCircle2, Copy, Check } from 'lucide-react';
import { RemediationTip } from '../utils/emailRemediation';

interface EmailRemediationTipsProps {
  tips: RemediationTip[];
  title?: string;
  emptyMessage?: string;
  compact?: boolean;
}

const SEVERITY_BADGE_STYLES: Record<RemediationTip['severity'], string> = {
  Critical: 'bg-red-500/15 text-red-500 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-500 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-500 border-amber-500/30',
  Low: 'bg-indigo-500/15 text-indigo-400 border-indigo-500/30',
};

const SEVERITY_CARD_BORDERS: Record<RemediationTip['severity'], string> = {
  Critical: 'border-red-500/25 bg-red-500/[0.04]',
  High: 'border-orange-500/25 bg-orange-500/[0.04]',
  Medium: 'border-amber-500/25 bg-amber-500/[0.04]',
  Low: 'border-indigo-500/25 bg-indigo-500/[0.04]',
};

export const EmailRemediationTips: React.FC<EmailRemediationTipsProps> = ({
  tips,
  title = 'Remediation Tips',
  emptyMessage = 'No remediation required — all evaluated authentication and reputation controls look healthy.',
  compact = false,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  if (tips.length === 0) {
    return (
      <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/20 text-emerald-600 dark:text-emerald-400 text-xs flex items-center gap-2.5">
        <CheckCircle2 size={16} className="shrink-0" />
        <span>{emptyMessage}</span>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h5 className="font-bold text-xs text-zinc-500 dark:text-zinc-400 uppercase tracking-widest flex items-center gap-2">
          <Wrench size={14} className="text-blue-500" />
          {title} ({tips.length})
        </h5>
      </div>

      <div className="space-y-2.5">
        {tips.map((tip) => (
          <div
            key={tip.riskKey}
            className={`rounded-xl border ${SEVERITY_CARD_BORDERS[tip.severity]} ${
              compact ? 'p-3.5' : 'p-4'
            } space-y-2`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-xs text-zinc-900 dark:text-zinc-100">
                {tip.title}
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-[10px] font-mono text-zinc-500">
                  {tip.riskLabel}
                </span>
                <span
                  className={`px-1.5 py-0.5 rounded border text-[9px] font-mono font-bold uppercase ${
                    SEVERITY_BADGE_STYLES[tip.severity]
                  }`}
                >
                  {tip.severity}
                </span>
              </div>
            </div>

            <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
              {tip.summary}
            </p>

            <ul className="space-y-1 text-[11px] text-zinc-700 dark:text-zinc-300 list-disc pl-4">
              {tip.steps.map((step, idx) => (
                <li key={idx} className="leading-relaxed">
                  {step}
                </li>
              ))}
            </ul>

            {tip.recommendedRecord && (
              <div className="mt-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800/80 space-y-1">
                <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500">
                  <span>Suggested DNS Record ({tip.recommendedRecord.label})</span>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopy(tip.riskKey, tip.recommendedRecord!.value)
                    }
                    className="inline-flex items-center gap-1 text-blue-500 hover:text-blue-400 font-semibold transition-colors"
                  >
                    {copiedKey === tip.riskKey ? (
                      <>
                        <Check size={11} /> Copied
                      </>
                    ) : (
                      <>
                        <Copy size={11} /> Copy
                      </>
                    )}
                  </button>
                </div>
                <code className="block p-2 rounded-lg bg-white/80 dark:bg-black/40 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-700 dark:text-zinc-300 break-all">
                  {tip.recommendedRecord.value}
                </code>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
