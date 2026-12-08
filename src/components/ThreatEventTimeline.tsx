import React, { useMemo, useState, useEffect } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Radar,
  Shield,
  Terminal,
  Wrench,
  Zap,
} from 'lucide-react';
import type { ThreatLogEntry } from '../utils/scanStorageIndexedDb';
import type { ImmediateMitigationStep } from '../context/SecurityMonitorContext';

export interface ThreatTimelineLiveContext {
  sourceType?: string;
  mitreTactic?: string;
  aiRationale?: string;
  triageStatus?: 'pending' | 'triaging' | 'triaged' | 'error';
  priorityRank?: string;
  rawLog?: string;
  immediateMitigations?: ImmediateMitigationStep[];
}

interface ThreatEventTimelineProps {
  threat: ThreatLogEntry;
  liveContext?: ThreatTimelineLiveContext;
  parsedTimeMs: number | null;
  relatedSameIpCount?: number;
  onAcknowledge?: (threat: ThreatLogEntry) => void;
  compact?: boolean;
}

interface TimelineRemediationStep {
  id: string;
  label: string;
  urgency: 'Immediate' | 'Short-Term';
  command?: string;
}

const COMPLETED_STEPS_STORAGE_KEY = 'netsec_threat_timeline_remediation_v1';

type CompletedStepsMap = Record<string, Record<string, string>>;

function loadCompletedStepsMap(): CompletedStepsMap {
  try {
    const raw = localStorage.getItem(COMPLETED_STEPS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as CompletedStepsMap;
    }
  } catch {
    // ignore storage errors
  }
  return {};
}

function saveCompletedStepsMap(map: CompletedStepsMap): void {
  try {
    localStorage.setItem(COMPLETED_STEPS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

function formatStepClock(ms: number | null, offsetMs = 0): string {
  if (ms === null || !Number.isFinite(ms)) return '--:--:--';
  return new Date(ms + offsetMs).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function formatIsoClock(iso?: string): string {
  if (!iso) return 'Recorded';
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso;
  return new Date(parsed).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function buildFallbackRemediationSteps(threat: ThreatLogEntry): TimelineRemediationStep[] {
  const ip = threat.sourceIp || '0.0.0.0';
  const svc = (threat.service || '').toUpperCase();
  const port = threat.port;

  if (port === 22 || svc === 'SSH') {
    return [
      {
        id: 'rem-ssh-block',
        label: `Verify edge firewall / Fail2ban drop rule for ${ip} on TCP/22`,
        urgency: 'Immediate',
        command: `ufw insert 1 deny from ${ip} to any port 22 proto tcp`,
      },
      {
        id: 'rem-ssh-audit',
        label: 'Audit SSH authentication logs for accepted keys or privilege escalation',
        urgency: 'Short-Term',
        command: `grep "${ip}" /var/log/auth.log | tail -n 30`,
      },
    ];
  }

  if (port === 3389 || svc === 'RDP') {
    return [
      {
        id: 'rem-rdp-block',
        label: `Isolate source ${ip} and restrict TCP/3389 to VPN gateway subnets`,
        urgency: 'Immediate',
        command: `netsh advfirewall firewall add rule name="Block_${ip}" dir=in action=block remoteip=${ip}`,
      },
      {
        id: 'rem-rdp-nla',
        label: 'Enforce Network Level Authentication (NLA) and review failed lockout events',
        urgency: 'Short-Term',
      },
    ];
  }

  if (port === 445 || svc === 'SMB') {
    return [
      {
        id: 'rem-smb-block',
        label: `Block external SMB traffic from ${ip} and confirm SMBv1 is disabled`,
        urgency: 'Immediate',
        command: `iptables -I INPUT -s ${ip} -p tcp --dport 445 -j DROP`,
      },
      {
        id: 'rem-smb-lateral',
        label: 'Inspect internal east-west IPC$ and named-pipe telemetry for lateral movement',
        urgency: 'Short-Term',
      },
    ];
  }

  if (port === 6379 || svc === 'REDIS') {
    return [
      {
        id: 'rem-redis-bind',
        label: `Drop external traffic from ${ip} on TCP/6379 and bind Redis to loopback`,
        urgency: 'Immediate',
        command: `iptables -I INPUT -s ${ip} -p tcp --dport 6379 -j DROP`,
      },
      {
        id: 'rem-redis-auth',
        label: 'Verify requirepass / ACL policies and check crontabs for unauthorized writes',
        urgency: 'Short-Term',
      },
    ];
  }

  if (port === 3306 || svc === 'MYSQL') {
    return [
      {
        id: 'rem-mysql-acl',
        label: `Revoke network access for ${ip} on port 3306 and review slow/general query logs`,
        urgency: 'Immediate',
        command: `iptables -I INPUT -s ${ip} -p tcp --dport 3306 -j DROP`,
      },
      {
        id: 'rem-mysql-priv',
        label: 'Audit database user privileges and confirm parameterized queries on web tier',
        urgency: 'Short-Term',
      },
    ];
  }

  if (port === 80 || port === 443 || svc === 'HTTP' || svc === 'HTTPS') {
    return [
      {
        id: 'rem-web-waf',
        label: `Apply WAF rate-limit or temporary IP ban for ${ip} on port ${port}`,
        urgency: 'Immediate',
      },
      {
        id: 'rem-web-logs',
        label: 'Inspect reverse proxy access logs for anomalous URIs, status 403/500 bursts, or JA3 matches',
        urgency: 'Short-Term',
      },
    ];
  }

  return [
    {
      id: 'rem-gen-contain',
      label: `Confirm perimeter rate-limiting or containment policy for ${ip}${port ? ` (Port ${port})` : ''}`,
      urgency: 'Immediate',
    },
    {
      id: 'rem-gen-correlate',
      label: 'Correlate source activity across SIEM logs and confirm baseline recovery',
      urgency: 'Short-Term',
    },
  ];
}

export default function ThreatEventTimeline({
  threat,
  liveContext,
  parsedTimeMs,
  relatedSameIpCount = 0,
  onAcknowledge,
  compact = false,
}: ThreatEventTimelineProps) {
  const [completedMap, setCompletedMap] = useState<Record<string, string>>(() => {
    const all = loadCompletedStepsMap();
    return all[threat.id] || {};
  });
  const [copiedStepId, setCopiedStepId] = useState<string | null>(null);

  useEffect(() => {
    const all = loadCompletedStepsMap();
    setCompletedMap(all[threat.id] || {});
  }, [threat.id]);

  const remediationSteps = useMemo<TimelineRemediationStep[]>(() => {
    if (liveContext?.immediateMitigations && liveContext.immediateMitigations.length > 0) {
      return liveContext.immediateMitigations.map((m, idx) => ({
        id: `ai-mit-${idx}`,
        label: m.step,
        urgency: m.urgency || 'Immediate',
        command: m.command,
      }));
    }
    if (threat.mitigationSteps && threat.mitigationSteps.length > 0) {
      return threat.mitigationSteps.map((step, idx) => ({
        id: `stored-mit-${idx}`,
        label: step,
        urgency: idx === 0 ? 'Immediate' : 'Short-Term',
      }));
    }
    return buildFallbackRemediationSteps(threat);
  }, [threat, liveContext?.immediateMitigations]);

  const completedCount = useMemo(
    () => remediationSteps.filter((s) => Boolean(completedMap[s.id])).length,
    [remediationSteps, completedMap]
  );

  const handleToggleStepCompleted = (stepId: string) => {
    setCompletedMap((prev) => {
      const next = { ...prev };
      if (next[stepId]) {
        delete next[stepId];
      } else {
        next[stepId] = new Date().toISOString();
      }
      const all = loadCompletedStepsMap();
      all[threat.id] = next;
      saveCompletedStepsMap(all);
      return next;
    });
  };

  const handleCopyCommand = (stepId: string, cmd: string) => {
    try {
      navigator.clipboard?.writeText(cmd);
      setCopiedStepId(stepId);
      setTimeout(() => {
        setCopiedStepId((curr) => (curr === stepId ? null : curr));
      }, 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  const severityDotColor =
    threat.severity === 'Critical'
      ? 'bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/40'
      : threat.severity === 'High'
      ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/40'
      : threat.severity === 'Medium'
      ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/40'
      : 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/40';

  const sourceLabel = liveContext?.sourceType || 'SIEM Sensor';
  const categoryLabel = threat.category || 'Network Intrusion Telemetry';
  const isAiTriaged = liveContext?.triageStatus === 'triaged' && Boolean(liveContext?.aiRationale);

  return (
    <div
      data-testid={`siem-threat-timeline-${threat.id}`}
      className={`font-sans ${compact ? 'space-y-3' : 'space-y-4'}`}
    >
      {/* Timeline Header Summary */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-zinc-200 dark:border-zinc-800">
        <div className="space-y-0.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
              Incident Sequence &amp; Remediation Timeline
            </h4>
            <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
              · {remediationSteps.length + 3} events
            </span>
          </div>
          <div className="text-[11px] text-zinc-500 dark:text-zinc-400 flex flex-wrap items-center gap-1.5">
            <span>{sourceLabel}</span>
            <span aria-hidden="true">·</span>
            <span>{categoryLabel}</span>
            {liveContext?.mitreTactic && (
              <>
                <span aria-hidden="true">·</span>
                <span>MITRE {liveContext.mitreTactic}</span>
              </>
            )}
            {relatedSameIpCount > 1 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {relatedSameIpCount} total events from {threat.sourceIp}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400 shrink-0">
          <span data-testid={`siem-timeline-progress-${threat.id}`}>
            Remediation {completedCount}/{remediationSteps.length} complete
          </span>
        </div>
      </div>

      {/* Vertical Timeline Spine & Ordered Nodes */}
      <ol className="relative space-y-4 pl-7" aria-label={`Event timeline for ${threat.signature}`}>
        {/* Continuous vertical rail */}
        <span
          aria-hidden="true"
          className="absolute left-[11px] top-3 bottom-3 w-px bg-zinc-200 dark:bg-zinc-800"
        />

        {/* Step 1: Initial Threat Detection */}
        <li data-testid="timeline-node-detection" className="relative">
          <span
            aria-hidden="true"
            className={`absolute -left-7 top-0.5 w-6 h-6 rounded-full border flex items-center justify-center bg-white dark:bg-zinc-900 ${severityDotColor}`}
          >
            <Radar size={12} />
          </span>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                1. Threat Detected — {threat.signature}
              </div>
              <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                {formatStepClock(parsedTimeMs, 0)}
              </span>
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono tabular-nums">
              Source {threat.sourceIp} · Target Port {threat.port} ({threat.service}) · Severity {threat.severity}
            </div>
            <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">
              {threat.details}
            </p>
            {liveContext?.rawLog && (
              <div className="mt-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-300 overflow-x-auto">
                {liveContext.rawLog}
              </div>
            )}
          </div>
        </li>

        {/* Step 2: Classification & Risk Triage */}
        <li data-testid="timeline-node-triage" className="relative">
          <span
            aria-hidden="true"
            className="absolute -left-7 top-0.5 w-6 h-6 rounded-full border border-sky-500/40 bg-white dark:bg-zinc-900 text-sky-600 dark:text-sky-400 flex items-center justify-center"
          >
            <Shield size={12} />
          </span>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                2. Classification &amp; Risk Assessment
              </div>
              <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                {formatStepClock(parsedTimeMs, 1000)}
              </span>
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono tabular-nums">
              {categoryLabel}
              {typeof threat.priorityScore === 'number' ? ` · Risk Score ${threat.priorityScore}/100` : ''}
              {liveContext?.priorityRank ? ` · ${liveContext.priorityRank}` : ''}
              {isAiTriaged ? ' · AI Triaged' : ' · Rule Engine'}
            </div>
            <p className="text-xs text-zinc-600 dark:text-zinc-300 leading-relaxed">
              {isAiTriaged
                ? liveContext?.aiRationale
                : `Indexed to persistent SIEM repository and categorized under ${categoryLabel} for prioritized defense tracking.`}
            </p>
          </div>
        </li>

        {/* Step 3: Automated Containment / Response Action */}
        <li data-testid="timeline-node-response" className="relative">
          <span
            aria-hidden="true"
            className="absolute -left-7 top-0.5 w-6 h-6 rounded-full border border-emerald-500/40 bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 flex items-center justify-center"
          >
            <Zap size={12} />
          </span>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                3. Automated Response Executed
              </div>
              <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                {formatStepClock(parsedTimeMs, 2000)}
              </span>
            </div>
            <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400 leading-relaxed">
              {threat.actionTaken}
            </p>
          </div>
        </li>

        {/* Step 4+: Remediation Steps (Interactive Checkable Nodes) */}
        {remediationSteps.map((step, idx) => {
          const completedAtIso = completedMap[step.id];
          const isDone = Boolean(completedAtIso);
          return (
            <li
              key={step.id}
              data-testid={`timeline-node-remediation-${idx}`}
              data-completed={isDone ? 'true' : 'false'}
              className="relative"
            >
              <span
                aria-hidden="true"
                className={`absolute -left-7 top-0.5 w-6 h-6 rounded-full border flex items-center justify-center bg-white dark:bg-zinc-900 transition-colors ${
                  isDone
                    ? 'border-emerald-500/50 text-emerald-600 dark:text-emerald-400'
                    : 'border-amber-500/40 text-amber-600 dark:text-amber-400'
                }`}
              >
                {isDone ? <Check size={12} /> : <Wrench size={11} />}
              </span>

              <div className="space-y-1.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`text-xs font-semibold ${
                          isDone
                            ? 'text-zinc-500 dark:text-zinc-400 line-through'
                            : 'text-zinc-900 dark:text-zinc-100'
                        }`}
                      >
                        {idx + 4}. Remediation — {step.urgency}
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                        · {isDone ? `Completed ${formatIsoClock(completedAtIso)}` : 'Pending verification'}
                      </span>
                    </div>
                    <p
                      className={`text-xs leading-relaxed ${
                        isDone
                          ? 'text-zinc-500 dark:text-zinc-400'
                          : 'text-zinc-700 dark:text-zinc-300'
                      }`}
                    >
                      {step.label}
                    </p>
                  </div>

                  <button
                    type="button"
                    data-testid={`timeline-remediation-toggle-${threat.id}-${idx}`}
                    onClick={() => handleToggleStepCompleted(step.id)}
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border transition-colors inline-flex items-center gap-1 whitespace-nowrap shrink-0 ${
                      isDone
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/15'
                        : 'bg-white dark:bg-zinc-900 border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                    }`}
                  >
                    <Check size={11} />
                    {isDone ? 'Completed' : 'Mark Done'}
                  </button>
                </div>

                {step.command && (
                  <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-emerald-300">
                    <span className="inline-flex items-center gap-1.5 truncate min-w-0">
                      <Terminal size={11} className="text-zinc-500 shrink-0" />
                      <code className="truncate">{step.command}</code>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyCommand(step.id, step.command!)}
                      aria-label="Copy remediation command"
                      className="px-1.5 py-0.5 rounded text-[10px] font-sans text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 inline-flex items-center gap-1 shrink-0 whitespace-nowrap"
                    >
                      {copiedStepId === step.id ? (
                        <>
                          <Check size={10} className="text-emerald-400" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy size={10} /> Copy
                        </>
                      )}
                    </button>
                  </div>
                )}
              </div>
            </li>
          );
        })}

        {/* Final Node: Analyst Review & Sign-Off */}
        <li data-testid="timeline-node-signoff" className="relative">
          <span
            aria-hidden="true"
            className={`absolute -left-7 top-0.5 w-6 h-6 rounded-full border flex items-center justify-center bg-white dark:bg-zinc-900 ${
              threat.acknowledged
                ? 'border-emerald-500/50 text-emerald-600 dark:text-emerald-400'
                : 'border-zinc-300 dark:border-zinc-700 text-zinc-500 dark:text-zinc-400'
            }`}
          >
            {threat.acknowledged ? (
              <CheckCircle2 size={12} />
            ) : threat.severity === 'Critical' || threat.severity === 'High' ? (
              <AlertTriangle size={11} />
            ) : (
              <Clock size={12} />
            )}
          </span>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                {remediationSteps.length + 4}. Analyst Review &amp; Acknowledgement
              </div>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                {threat.acknowledged
                  ? `Threat reviewed and acknowledged${
                      threat.acknowledgedAt ? ` at ${formatIsoClock(threat.acknowledgedAt)}` : ''
                    }.`
                  : 'Awaiting analyst confirmation once containment and remediation steps are verified.'}
              </p>
            </div>

            {!threat.acknowledged && onAcknowledge && (
              <button
                type="button"
                data-testid={`timeline-ack-btn-${threat.id}`}
                onClick={() => onAcknowledge(threat)}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
              >
                <CheckCircle2 size={12} />
                Acknowledge Threat
              </button>
            )}
          </div>
        </li>
      </ol>
    </div>
  );
}
