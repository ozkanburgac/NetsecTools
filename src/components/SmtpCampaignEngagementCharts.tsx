import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';

export interface ActiveCampaignStat {
  campaignName: string;
  runs: number;
  recipients: number;
  blocked: number;
  quarantined: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  openRate: number;
  ctr: number;
  captureRate: number;
  reportRate: number;
  defenseRate: number;
  lastRunAt: number;
}

export interface EngagementFunnelStage {
  stage: string;
  key: string;
  count: number;
  rateOfSent: number;
  conversionFromPrev: number;
}

interface SmtpCampaignEngagementChartsProps {
  activeCampaigns: ActiveCampaignStat[];
  engagementFunnel: EngagementFunnelStage[];
  selectedCampaign: string;
  onSelectCampaign: (campaign: string) => void;
  openToClickRate: number;
  clickToSubmitRate: number;
}

function CampaignChartTooltip({ active, payload, label }: any) {
  if (!active || !Array.isArray(payload) || payload.length === 0) return null;
  const row = payload[0]?.payload;
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 ui-radius-sm shadow-lg px-3 py-2 text-xs space-y-1">
      <div className="font-semibold text-slate-900 dark:text-slate-100 pb-1 border-b border-slate-100 dark:border-slate-800">
        {row?.fullName || label}
      </div>
      {row && (
        <div className="text-[11px] font-mono tabular-nums text-slate-400">
          {row.recipients} recipients · {row.runs} run{row.runs === 1 ? '' : 's'}
        </div>
      )}
      {payload.map((entry: any) => (
        <div
          key={entry.dataKey || entry.name}
          className="flex items-center justify-between gap-4 font-mono tabular-nums text-[11px]"
        >
          <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
            <span
              className="w-2 h-2 rounded-xs shrink-0"
              style={{ backgroundColor: entry.color || entry.fill }}
            />
            {entry.name}
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            {entry.value}%
          </span>
        </div>
      ))}
    </div>
  );
}

const STAGE_STYLES: Record<string, { bar: string; text: string }> = {
  sent: { bar: 'bg-slate-500 dark:bg-slate-400', text: 'text-slate-700 dark:text-slate-300' },
  opened: { bar: 'bg-blue-500', text: 'text-blue-600 dark:text-blue-400' },
  clicked: { bar: 'bg-amber-500', text: 'text-amber-600 dark:text-amber-400' },
  submitted: { bar: 'bg-red-500', text: 'text-red-600 dark:text-red-400' },
  reported: { bar: 'bg-emerald-500', text: 'text-emerald-600 dark:text-emerald-400' },
};

export default function SmtpCampaignEngagementCharts({
  activeCampaigns,
  engagementFunnel,
  selectedCampaign,
  onSelectCampaign,
  openToClickRate,
  clickToSubmitRate,
}: SmtpCampaignEngagementChartsProps) {
  const campaignChartData = useMemo(() => {
    return activeCampaigns.slice(0, 8).map((c) => ({
      shortName: c.campaignName.length > 18 ? `${c.campaignName.slice(0, 17)}…` : c.campaignName,
      fullName: c.campaignName,
      runs: c.runs,
      recipients: c.recipients,
      'Click-Through %': c.ctr,
      'Cred. Submit %': c.captureRate,
      'Reported %': c.reportRate,
    }));
  }, [activeCampaigns]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
      {/* Active Campaigns CTR & Credential Submission Metrics */}
      <div className="ui-surface-card p-5 space-y-4 xl:col-span-7">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Active Campaigns: Click-Through &amp; Credential Submission Rates
            </h4>
            <p className="text-xs text-slate-500">
              Compare live CTR, simulated credential submission, and security report rates across active campaigns. Click a campaign to filter.
            </p>
          </div>
          {selectedCampaign !== 'All' && (
            <button
              type="button"
              onClick={() => onSelectCampaign('All')}
              className="text-[11px] ui-accent-text hover:underline whitespace-nowrap"
            >
              Show All
            </button>
          )}
        </div>

        <div className="h-[265px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart
              data={campaignChartData}
              margin={{ top: 8, right: 12, left: -12, bottom: 10 }}
              onClick={(state: any) => {
                const fullName = state?.activePayload?.[0]?.payload?.fullName;
                if (fullName) {
                  onSelectCampaign(selectedCampaign === fullName ? 'All' : fullName);
                }
              }}
            >
              <CartesianGrid
                strokeDasharray="3 3"
                vertical={false}
                stroke="currentColor"
                className="text-slate-200 dark:text-slate-800"
              />
              <XAxis
                dataKey="shortName"
                tick={{ fontSize: 10, fill: '#94a3b8' }}
                axisLine={false}
                tickLine={false}
                interval={0}
                angle={-15}
                textAnchor="end"
                height={42}
              />
              <YAxis
                unit="%"
                domain={[0, 100]}
                tick={{ fontSize: 11, fill: '#94a3b8' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip content={<CampaignChartTooltip />} />
              <Legend wrapperStyle={{ fontSize: '11px' }} />
              <Bar
                dataKey="Click-Through %"
                fill="#f59e0b"
                radius={[3, 3, 0, 0]}
                cursor="pointer"
                maxBarSize={26}
              />
              <Bar
                dataKey="Cred. Submit %"
                fill="#ef4444"
                radius={[3, 3, 0, 0]}
                cursor="pointer"
                maxBarSize={26}
              />
              <Line
                type="monotone"
                dataKey="Reported %"
                stroke="#10b981"
                strokeWidth={2}
                dot={{ r: 3, fill: '#10b981' }}
                activeDot={{ r: 5 }}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recipient Engagement Funnel & Conversion Pipeline */}
      <div className="ui-surface-card p-5 space-y-4 xl:col-span-5 flex flex-col justify-between">
        <div className="space-y-1">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Recipient Engagement Pipeline
          </h4>
          <div className="flex items-center gap-2 text-xs text-slate-500 flex-wrap font-mono tabular-nums">
            <span>Open→Click: {openToClickRate.toFixed(1)}%</span>
            <span aria-hidden="true">·</span>
            <span>Click→Submit: {clickToSubmitRate.toFixed(1)}%</span>
          </div>
        </div>

        <div className="space-y-3 my-auto py-1">
          {engagementFunnel.map((stage) => {
            const style = STAGE_STYLES[stage.key] || STAGE_STYLES.sent;
            const widthPct = Math.max(stage.count > 0 ? 3 : 0, Math.min(100, stage.rateOfSent));
            return (
              <div key={stage.key} className="space-y-1">
                <div className="flex items-baseline justify-between gap-2 text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    {stage.stage}
                  </span>
                  <div className="flex items-baseline gap-2 font-mono tabular-nums text-[11px]">
                    <span className={`font-semibold ${style.text}`}>
                      {stage.count}
                    </span>
                    <span className="text-slate-400">
                      ({stage.rateOfSent.toFixed(1)}%)
                    </span>
                  </div>
                </div>
                <div className="h-2 w-full bg-slate-100 dark:bg-slate-800/80 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${style.bar}`}
                    style={{ width: `${widthPct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>

        <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 text-[11px] text-slate-500 flex items-center justify-between gap-2">
          <span>Click any run&apos;s quick telemetry actions below to stream live updates</span>
        </div>
      </div>
    </div>
  );
}
