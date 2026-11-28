import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { ShieldAlert, BarChart3, CheckCircle2, X } from 'lucide-react';
import {
  BULK_RISK_DEFINITIONS,
  RiskCategoryKey,
  AuthControlKey,
  AuthOutcomeKey,
  BulkChartFilter,
  RiskAnalyzableItem,
  itemMatchesChartFilter,
  getRemediationTipForRisk,
} from '../utils/emailRemediation';
import { EmailRemediationTips } from './EmailRemediationTips';

export type {
  RiskCategoryKey,
  AuthControlKey,
  AuthOutcomeKey,
  BulkChartFilter,
  RiskAnalyzableItem as BulkRiskAnalyzableItem,
};
export { BULK_RISK_DEFINITIONS, itemMatchesChartFilter };

interface RiskTooltipProps {
  active?: boolean;
  payload?: Array<{
    value?: number;
    name?: string;
    color?: string;
    payload?: {
      key?: RiskCategoryKey;
      label?: string;
      severity?: string;
      count?: number;
      pct?: number;
      color?: string;
      control?: string;
    };
  }>;
  label?: string;
  mode: 'risk' | 'outcome';
}

const EmailRiskTooltip: React.FC<RiskTooltipProps> = ({ active, payload, label, mode }) => {
  if (!active || !payload || payload.length === 0) return null;

  if (mode === 'risk') {
    const row = payload[0]?.payload;
    if (!row) return null;
    const tipTitle = row.key ? getRemediationTipForRisk(row.key).title : null;
    return (
      <div className="bg-zinc-950/95 backdrop-blur-md border border-zinc-700/80 text-zinc-100 rounded-xl shadow-2xl px-3.5 py-2.5 text-xs space-y-1.5 max-w-[260px]">
        <div className="flex items-center justify-between gap-3">
          <span className="font-semibold text-zinc-100">{row.label}</span>
          <span
            className="text-[10px] font-mono font-bold uppercase px-1.5 py-0.5 rounded shrink-0"
            style={{
              backgroundColor: `${row.color}22`,
              color: row.color,
            }}
          >
            {row.severity}
          </span>
        </div>
        <div className="font-mono text-zinc-300 flex items-center justify-between pt-1 border-t border-zinc-800">
          <span className="text-zinc-400">Affected Targets:</span>
          <span className="font-bold text-white">
            {row.count} ({row.pct}%)
          </span>
        </div>
        {tipTitle && (
          <div className="text-[10px] text-blue-400 pt-0.5 leading-snug">
            Tip: {tipTitle}
          </div>
        )}
        <div className="text-[10px] text-zinc-400">Click bar to filter &amp; view remediation</div>
      </div>
    );
  }

  return (
    <div className="bg-zinc-950/95 backdrop-blur-md border border-zinc-700/80 text-zinc-100 rounded-xl shadow-2xl px-3.5 py-2.5 text-xs space-y-1.5 min-w-[185px]">
      <div className="font-mono font-bold text-zinc-100 border-b border-zinc-800 pb-1">
        {label} Outcomes
      </div>
      {payload.map((entry) => (
        <div key={entry.name} className="flex items-center justify-between gap-4 font-mono">
          <span className="flex items-center gap-1.5 text-zinc-300">
            <span
              className="w-2 h-2 rounded-full inline-block"
              style={{ backgroundColor: entry.color }}
            />
            {entry.name}
          </span>
          <span className="font-bold text-white">{entry.value ?? 0}</span>
        </div>
      ))}
      <div className="text-[10px] text-zinc-400 pt-0.5 border-t border-zinc-800">
        Click any segment to filter batch list
      </div>
    </div>
  );
};

interface EmailBulkRiskChartProps {
  results: RiskAnalyzableItem[];
  chartFilter: BulkChartFilter;
  onSelectChartFilter: (filter: BulkChartFilter) => void;
}

const OUTCOME_SERIES: Array<{
  outcome: AuthOutcomeKey;
  dataKey: string;
  color: string;
  radius?: [number, number, number, number];
}> = [
  { outcome: 'pass', dataKey: 'Pass', color: '#10b981' },
  { outcome: 'softfail', dataKey: 'Softfail', color: '#f59e0b' },
  { outcome: 'fail', dataKey: 'Fail', color: '#ef4444' },
  {
    outcome: 'none',
    dataKey: 'None / Unknown',
    color: '#71717a',
    radius: [4, 4, 0, 0],
  },
];

export const EmailBulkRiskChart: React.FC<EmailBulkRiskChartProps> = ({
  results,
  chartFilter,
  onSelectChartFilter,
}) => {
  const total = results.length;

  const riskChartData = useMemo(() => {
    if (total === 0) return [];
    return BULK_RISK_DEFINITIONS.map((def) => {
      const count = results.reduce((acc, item) => (def.matches(item) ? acc + 1 : acc), 0);
      return {
        key: def.key,
        label: def.label,
        shortLabel: def.shortLabel,
        severity: def.severity,
        color: def.color,
        count,
        pct: Math.round((count / total) * 100),
      };
    })
      .filter((d) => d.count > 0)
      .sort((a, b) => b.count - a.count);
  }, [results, total]);

  const authOutcomeData = useMemo(() => {
    const controls: AuthControlKey[] = ['spf', 'dkim', 'dmarc'];
    return controls.map((ctrl) => {
      let pass = 0;
      let softfail = 0;
      let fail = 0;
      let none = 0;
      for (const item of results) {
        const s = (item.authResults[ctrl]?.status || 'none').toLowerCase();
        if (s === 'pass') pass++;
        else if (s === 'softfail') softfail++;
        else if (s === 'fail') fail++;
        else none++;
      }
      return {
        controlKey: ctrl,
        control: ctrl.toUpperCase(),
        Pass: pass,
        Softfail: softfail,
        Fail: fail,
        'None / Unknown': none,
      };
    });
  }, [results]);

  const selectedRiskTip = useMemo(() => {
    if (chartFilter?.kind === 'risk') {
      return [getRemediationTipForRisk(chartFilter.riskKey)];
    }
    if (chartFilter?.kind === 'outcome' && chartFilter.outcome !== 'pass') {
      const mapping: Record<AuthControlKey, RiskCategoryKey[]> = {
        spf: chartFilter.outcome === 'fail' ? ['spf_fail'] : ['spf_missing_permissive'],
        dkim: chartFilter.outcome === 'fail' ? ['dkim_fail'] : ['dkim_missing'],
        dmarc:
          chartFilter.outcome === 'fail'
            ? ['dmarc_fail']
            : chartFilter.outcome === 'softfail'
              ? ['dmarc_none_policy']
              : ['dmarc_missing'],
      };
      return mapping[chartFilter.control].map((k) => getRemediationTipForRisk(k));
    }
    return null;
  }, [chartFilter]);

  const topBatchTips = useMemo(() => {
    if (selectedRiskTip) return selectedRiskTip;
    return riskChartData.slice(0, 2).map((d) => getRemediationTipForRisk(d.key));
  }, [selectedRiskTip, riskChartData]);

  if (total === 0) return null;

  const activeRiskKey = chartFilter?.kind === 'risk' ? chartFilter.riskKey : null;
  const activeOutcome = chartFilter?.kind === 'outcome' ? chartFilter : null;

  const handleRiskBarClick = (barData: any, index: number) => {
    const row = barData?.payload ?? riskChartData[index];
    const clickedKey = (row?.key ?? barData?.key) as RiskCategoryKey | undefined;
    if (!clickedKey) return;
    if (activeRiskKey === clickedKey) {
      onSelectChartFilter(null);
    } else {
      const label = row?.label || clickedKey;
      onSelectChartFilter({ kind: 'risk', riskKey: clickedKey, label });
    }
  };

  const handleOutcomeSegmentClick = (
    outcome: AuthOutcomeKey,
    seriesLabel: string,
    barData: any,
    index: number
  ) => {
    const row = barData?.payload ?? authOutcomeData[index];
    const controlKey = (row?.controlKey ??
      row?.control?.toLowerCase()) as AuthControlKey | undefined;
    if (!controlKey) return;
    if (
      activeOutcome &&
      activeOutcome.control === controlKey &&
      activeOutcome.outcome === outcome
    ) {
      onSelectChartFilter(null);
    } else {
      onSelectChartFilter({
        kind: 'outcome',
        control: controlKey,
        outcome,
        label: `${controlKey.toUpperCase()}: ${seriesLabel}`,
      });
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Identified Risks Breakdown */}
        <div className="xl:col-span-7 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <div className="p-2 rounded-lg bg-red-500/10 text-red-500">
                <ShieldAlert size={16} />
              </div>
              <div>
                <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                  Identified Risks Breakdown
                </h4>
                <p className="text-[11px] text-zinc-500">
                  Click any risk bar to filter the batch list &amp; inspect remediation steps
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {chartFilter?.kind === 'risk' && (
                <button
                  type="button"
                  onClick={() => onSelectChartFilter(null)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-[11px] font-mono font-semibold hover:bg-red-500/20 transition-colors"
                >
                  <span>{chartFilter.label}</span>
                  <X size={12} />
                </button>
              )}
              <div className="hidden sm:flex items-center gap-2 text-[10px] font-mono text-zinc-500">
                <span className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-red-500" /> Critical
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-orange-500" /> High
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-amber-500" /> Medium
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full bg-indigo-500" /> Low
                </span>
              </div>
            </div>
          </div>

          {riskChartData.length === 0 ? (
            <div className="h-64 flex flex-col items-center justify-center rounded-xl bg-emerald-500/5 border border-emerald-500/20 text-emerald-500 text-xs text-center p-6">
              <CheckCircle2 size={28} className="mb-2 opacity-80" />
              <p className="font-semibold">
                Zero Security Risks Detected Across {total} Target{total === 1 ? '' : 's'}
              </p>
              <p className="text-[11px] text-emerald-500/80 mt-1">
                All scanned domains and headers passed SPF, DKIM, DMARC enforcement, MX, and DNSBL checks.
              </p>
            </div>
          ) : (
            <div className="w-full h-[300px] min-h-[300px] min-w-0">
              <ResponsiveContainer
                width="100%"
                height={300}
                minWidth={0}
                minHeight={300}
                initialDimension={{ width: 520, height: 300 }}
              >
                <BarChart
                  data={riskChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 6, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: '#a1a1aa', fontSize: 11, fontFamily: 'monospace' }}
                    axisLine={{ stroke: '#3f3f46' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="shortLabel"
                    width={118}
                    tick={{ fill: '#e4e4e7', fontSize: 11, fontFamily: 'monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                    wrapperStyle={{ outline: 'none', zIndex: 50 }}
                    content={<EmailRiskTooltip mode="risk" />}
                  />
                  <Bar
                    dataKey="count"
                    radius={[0, 6, 6, 0]}
                    barSize={20}
                    className="cursor-pointer"
                    onClick={handleRiskBarClick}
                  >
                    {riskChartData.map((entry, idx) => {
                      const isDimmed =
                        chartFilter !== null && activeRiskKey !== entry.key;
                      return (
                        <Cell
                          key={entry.key}
                          fill={entry.color}
                          fillOpacity={isDimmed ? 0.28 : 0.94}
                          stroke={activeRiskKey === entry.key ? '#ffffff' : 'none'}
                          strokeWidth={activeRiskKey === entry.key ? 1.5 : 0}
                          className="cursor-pointer"
                          onClick={() => handleRiskBarClick({ payload: entry }, idx)}
                        />
                      );
                    })}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Right: Auth Control Outcomes (SPF / DKIM / DMARC) */}
        <div className="xl:col-span-5 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <div className="p-2 rounded-lg bg-blue-500/10 text-blue-500">
                <BarChart3 size={16} />
              </div>
              <div>
                <h4 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                  Control Posture Distribution
                </h4>
                <p className="text-[11px] text-zinc-500">
                  Click any bar segment to filter by SPF, DKIM, or DMARC status
                </p>
              </div>
            </div>

            {chartFilter?.kind === 'outcome' && (
              <button
                type="button"
                onClick={() => onSelectChartFilter(null)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-400 text-[11px] font-mono font-semibold hover:bg-blue-500/20 transition-colors"
              >
                <span>{chartFilter.label}</span>
                <X size={12} />
              </button>
            )}
          </div>

          <div className="w-full h-[300px] min-h-[300px] min-w-0">
            <ResponsiveContainer
              width="100%"
              height={300}
              minWidth={0}
              minHeight={300}
              initialDimension={{ width: 380, height: 300 }}
            >
              <BarChart
                data={authOutcomeData}
                margin={{ top: 8, right: 12, left: -12, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                <XAxis
                  dataKey="control"
                  tick={{ fill: '#e4e4e7', fontSize: 11, fontFamily: 'monospace' }}
                  axisLine={{ stroke: '#3f3f46' }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#a1a1aa', fontSize: 11, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                  wrapperStyle={{ outline: 'none', zIndex: 50 }}
                  content={<EmailRiskTooltip mode="outcome" />}
                />
                <Legend
                  wrapperStyle={{ fontSize: '11px', fontFamily: 'monospace', paddingTop: '6px' }}
                />
                {OUTCOME_SERIES.map((series) => (
                  <Bar
                    key={series.dataKey}
                    dataKey={series.dataKey}
                    stackId="auth"
                    fill={series.color}
                    radius={series.radius}
                    barSize={38}
                    className="cursor-pointer"
                    onClick={(barData, idx) =>
                      handleOutcomeSegmentClick(series.outcome, series.dataKey, barData, idx)
                    }
                  >
                    {authOutcomeData.map((row, idx) => {
                      const isSelected =
                        activeOutcome?.control === row.controlKey &&
                        activeOutcome?.outcome === series.outcome;
                      const isDimmed = chartFilter !== null && !isSelected;
                      return (
                        <Cell
                          key={`${row.controlKey}-${series.outcome}`}
                          fill={series.color}
                          fillOpacity={isDimmed ? 0.28 : 0.94}
                          stroke={isSelected ? '#ffffff' : 'none'}
                          strokeWidth={isSelected ? 1.5 : 0}
                          className="cursor-pointer"
                          onClick={() =>
                            handleOutcomeSegmentClick(
                              series.outcome,
                              series.dataKey,
                              { payload: row },
                              idx
                            )
                          }
                        />
                      );
                    })}
                  </Bar>
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Contextual Remediation Tips for Selected Chart Risk or Top Batch Risks */}
      {topBatchTips.length > 0 && (
        <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-5">
          <EmailRemediationTips
            compact
            title={
              chartFilter
                ? `Remediation Tips for Selected Risk (${chartFilter.label})`
                : 'Top Batch Remediation Tips'
            }
            tips={topBatchTips}
          />
        </div>
      )}
    </div>
  );
};
