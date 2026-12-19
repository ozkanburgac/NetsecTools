import React, { useMemo, useState } from 'react';
import {
  Check,
  AlertCircle,
  Loader2,
  Minus,
  StopCircle,
  Radar,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Clock,
} from 'lucide-react';
import { clsx } from 'clsx';

export type PortScanMode = 'common' | 'custom' | 'all';
export type ScanStepId = 'resolve' | 'ports' | 'http_tls' | 'cve' | 'finalize';
export type ScanStepStatus = 'pending' | 'running' | 'completed' | 'skipped' | 'failed';

export interface ScanStepProgress {
  id: ScanStepId;
  label: string;
  status: ScanStepStatus;
  detail: string;
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
}

export interface TargetScanProgress {
  targetId: string;
  scanId: string;
  phase: 'running' | 'completed' | 'failed' | 'cancelled';
  percent: number;
  currentStepId: ScanStepId | null;
  message: string;
  startedAt: string;
  updatedAt: string;
  portScanMode: PortScanMode;
  portsScanned: number;
  totalPorts: number;
  openPortsFound: number;
  recentOpenPorts: number[];
  portsPerSec: number;
  steps: ScanStepProgress[];
}

interface SecMonTargetProgressVisualProps {
  status: 'idle' | 'scanning' | 'ok' | 'warning' | 'critical' | 'error';
  enabled: boolean;
  portScanMode: PortScanMode;
  configuredPortCount: number;
  enablePortScan: boolean;
  enableVulnScan: boolean;
  enableCveScan: boolean;
  liveProgress: TargetScanProgress | null;
  persistedSteps?: ScanStepProgress[];
  persistedPortsScanned?: number;
  persistedDurationMs?: number;
  persistedOpenPorts?: number;
  persistedCancelled?: boolean;
  onCancelScan?: () => void;
  cancelling?: boolean;
}

function formatDurationCompact(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(sec >= 10 ? 0 : 1)}s`;
  const m = Math.floor(sec / 60);
  const rem = Math.round(sec % 60);
  return `${m}m ${rem}s`;
}

function buildFallbackSteps(
  status: SecMonTargetProgressVisualProps['status'],
  portScanMode: PortScanMode,
  configuredPortCount: number,
  enablePortScan: boolean,
  enableVulnScan: boolean,
  enableCveScan: boolean
): ScanStepProgress[] {
  const doneState: ScanStepStatus =
    status === 'idle' ? 'pending' : status === 'error' ? 'failed' : 'completed';
  const portScopeLabel =
    portScanMode === 'all'
      ? 'All 65,535 TCP ports'
      : portScanMode === 'custom'
      ? `${configuredPortCount} custom ports`
      : '16 common ports';
  return [
    {
      id: 'resolve',
      label: 'Resolve & Guard',
      status: doneState,
      detail: status === 'idle' ? 'Waiting for initial DNS lookup & SSRF check' : 'Public IP & routing guard evaluated',
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: 'ports',
      label: 'Active Ports',
      status: !enablePortScan ? 'skipped' : status === 'error' ? 'skipped' : doneState,
      detail: !enablePortScan ? 'Disabled for this target' : `Scope: ${portScopeLabel}`,
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: 'http_tls',
      label: 'Posture & TLS',
      status: !enableVulnScan ? 'skipped' : status === 'error' ? 'skipped' : doneState,
      detail: !enableVulnScan ? 'Disabled for this target' : 'HTTP security headers & TLS inspection',
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: 'cve',
      label: 'CVE Advisories',
      status: !enableCveScan ? 'skipped' : status === 'error' ? 'skipped' : doneState,
      detail: !enableCveScan ? 'Disabled for this target' : 'Passive banner-to-NVD CVE matching',
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
    {
      id: 'finalize',
      label: 'Snapshot & Score',
      status: status === 'error' ? 'failed' : doneState,
      detail: status === 'idle' ? 'Ready to record snapshot' : 'Posture snapshot stored',
      startedAt: null,
      completedAt: null,
      durationMs: null,
    },
  ];
}

export default function SecMonTargetProgressVisual({
  status,
  enabled,
  portScanMode,
  configuredPortCount,
  enablePortScan,
  enableVulnScan,
  enableCveScan,
  liveProgress,
  persistedSteps,
  persistedPortsScanned,
  persistedDurationMs,
  persistedOpenPorts,
  persistedCancelled,
  onCancelScan,
  cancelling = false,
}: SecMonTargetProgressVisualProps) {
  const [selectedStepId, setSelectedStepId] = useState<ScanStepId | null>(null);

  const isScanning = status === 'scanning' || liveProgress?.phase === 'running';

  const steps = useMemo<ScanStepProgress[]>(() => {
    if (liveProgress && liveProgress.steps.length > 0) {
      return liveProgress.steps;
    }
    if (persistedSteps && persistedSteps.length > 0) {
      return persistedSteps;
    }
    return buildFallbackSteps(
      status,
      portScanMode,
      configuredPortCount,
      enablePortScan,
      enableVulnScan,
      enableCveScan
    );
  }, [
    liveProgress,
    persistedSteps,
    status,
    portScanMode,
    configuredPortCount,
    enablePortScan,
    enableVulnScan,
    enableCveScan,
  ]);

  const completedStepsCount = steps.filter((s) => s.status === 'completed' || s.status === 'skipped').length;
  const percent = isScanning
    ? Math.max(4, Math.min(99, liveProgress?.percent ?? 8))
    : status === 'idle'
    ? 0
    : 100;

  // SVG circular gauge math
  const radius = 22;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference * (1 - percent / 100);

  const gaugeTone = useMemo(() => {
    if (isScanning) {
      return {
        stroke: 'stroke-sky-500',
        text: 'text-sky-600 dark:text-sky-400',
        label: 'Scanning',
      };
    }
    if (!enabled) {
      return {
        stroke: 'stroke-zinc-400 dark:stroke-zinc-600',
        text: 'text-zinc-500 dark:text-zinc-400',
        label: 'Paused',
      };
    }
    if (persistedCancelled) {
      return {
        stroke: 'stroke-amber-500',
        text: 'text-amber-600 dark:text-amber-400',
        label: 'Stopped',
      };
    }
    switch (status) {
      case 'ok':
        return {
          stroke: 'stroke-emerald-500',
          text: 'text-emerald-600 dark:text-emerald-400',
          label: 'Nominal',
        };
      case 'warning':
        return {
          stroke: 'stroke-amber-500',
          text: 'text-amber-600 dark:text-amber-400',
          label: 'Warning',
        };
      case 'critical':
        return {
          stroke: 'stroke-rose-500',
          text: 'text-rose-600 dark:text-rose-400',
          label: 'Critical',
        };
      case 'error':
        return {
          stroke: 'stroke-rose-500',
          text: 'text-rose-600 dark:text-rose-400',
          label: 'Error',
        };
      default:
        return {
          stroke: 'stroke-zinc-300 dark:stroke-zinc-700',
          text: 'text-zinc-500 dark:text-zinc-400',
          label: 'Queued',
        };
    }
  }, [isScanning, enabled, status, persistedCancelled]);

  const activeStep = useMemo(() => {
    if (selectedStepId) {
      return steps.find((s) => s.id === selectedStepId) || null;
    }
    if (isScanning && liveProgress?.currentStepId) {
      return steps.find((s) => s.id === liveProgress.currentStepId) || null;
    }
    const failed = steps.find((s) => s.status === 'failed');
    if (failed) return failed;
    return steps[steps.length - 1] || null;
  }, [steps, selectedStepId, isScanning, liveProgress?.currentStepId]);

  const portSweepRatio =
    isScanning && liveProgress && liveProgress.totalPorts > 0
      ? Math.max(0.01, Math.min(1, liveProgress.portsScanned / liveProgress.totalPorts))
      : 0;

  const portScopeSummary =
    portScanMode === 'all'
      ? 'All Ports (1–65,535)'
      : portScanMode === 'custom'
      ? `Custom (${configuredPortCount} ports)`
      : 'Common (16 ports)';

  return (
    <div
      data-testid="target-scan-progress-visual"
      className="border-t border-zinc-200/80 dark:border-zinc-800/90 bg-zinc-50/70 dark:bg-zinc-950/45 px-4 py-3.5 space-y-3"
    >
      <div className="flex flex-col lg:flex-row lg:items-center gap-4">
        {/* Radial Progress Gauge & Status Readout */}
        <div className="flex items-center gap-3 shrink-0 min-w-[168px]">
          <div className="relative w-14 h-14 shrink-0 flex items-center justify-center">
            <svg className="w-14 h-14 -rotate-90" viewBox="0 0 56 56" aria-hidden="true">
              <circle
                cx="28"
                cy="28"
                r={radius}
                fill="none"
                strokeWidth="4"
                className="stroke-zinc-200 dark:stroke-zinc-800"
              />
              <circle
                cx="28"
                cy="28"
                r={radius}
                fill="none"
                strokeWidth="4"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                className={clsx(gaugeTone.stroke, 'transition-[stroke-dashoffset] duration-300 ease-out')}
              />
            </svg>
            <div className="absolute inset-0 flex items-center justify-center">
              {isScanning ? (
                <span className="text-[11px] font-mono font-bold tabular-nums text-sky-600 dark:text-sky-400">
                  {percent}%
                </span>
              ) : status === 'ok' ? (
                <ShieldCheck size={17} className="text-emerald-500" />
              ) : status === 'critical' ? (
                <ShieldAlert size={17} className="text-rose-500" />
              ) : status === 'warning' ? (
                <AlertTriangle size={16} className="text-amber-500" />
              ) : status === 'error' ? (
                <AlertCircle size={17} className="text-rose-500" />
              ) : (
                <Clock size={16} className="text-zinc-400" />
              )}
            </div>
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className={clsx('text-xs font-semibold', gaugeTone.text)}>{gaugeTone.label}</span>
              <span className="text-zinc-400 text-[11px]" aria-hidden="true">
                ·
              </span>
              <span className="text-[11px] font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                {completedStepsCount}/{steps.length} steps
              </span>
            </div>
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate max-w-[165px]">
              {portScopeSummary}
            </div>
            {!isScanning && persistedDurationMs !== undefined && (
              <div className="text-[11px] font-mono tabular-nums text-zinc-500">
                {formatDurationCompact(persistedDurationMs)}
                {persistedPortsScanned ? ` · ${persistedPortsScanned.toLocaleString()} ports` : ''}
              </div>
            )}
          </div>
        </div>

        {/* 5-Step Pipeline Stepper */}
        <div className="flex-1 min-w-0">
          <div className="grid grid-cols-5 gap-1.5 sm:gap-2">
            {steps.map((step, index) => {
              const isSelected = activeStep?.id === step.id;
              const isRunning = step.status === 'running';
              const isDone = step.status === 'completed';
              const isFailed = step.status === 'failed';
              const isSkipped = step.status === 'skipped';

              const prevStep = index > 0 ? steps[index - 1] : null;
              const connectorFilled =
                prevStep && (prevStep.status === 'completed' || prevStep.status === 'skipped');

              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => setSelectedStepId((prev) => (prev === step.id ? null : step.id))}
                  title={`${step.label}: ${step.detail}`}
                  className={clsx(
                    'group relative flex flex-col items-center text-center rounded-lg px-1.5 py-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/50',
                    isSelected
                      ? 'bg-zinc-200/70 dark:bg-zinc-800/80'
                      : 'hover:bg-zinc-200/40 dark:hover:bg-zinc-800/40'
                  )}
                >
                  {/* Horizontal connector line to previous step */}
                  {index > 0 && (
                    <span
                      aria-hidden="true"
                      className={clsx(
                        'hidden sm:block absolute top-[18px] -left-1/2 w-full h-[2px] -z-0 transition-colors',
                        connectorFilled
                          ? isRunning
                            ? 'bg-sky-500/70'
                            : 'bg-emerald-500/60'
                          : 'bg-zinc-200 dark:bg-zinc-800'
                      )}
                    />
                  )}

                  {/* Step Node Circle */}
                  <span
                    className={clsx(
                      'relative z-10 w-6 h-6 rounded-full flex items-center justify-center border text-[10px] font-mono font-semibold transition-colors',
                      isRunning &&
                        'bg-sky-500/15 border-sky-500 text-sky-600 dark:text-sky-300 ring-4 ring-sky-500/15',
                      isDone && 'bg-emerald-500 border-emerald-500 text-white',
                      isFailed && 'bg-rose-500/15 border-rose-500 text-rose-600 dark:text-rose-400',
                      isSkipped &&
                        'bg-zinc-100 dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 text-zinc-400',
                      step.status === 'pending' &&
                        'bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 text-zinc-500'
                    )}
                  >
                    {isRunning ? (
                      <Loader2 size={12} className="animate-spin" />
                    ) : isDone ? (
                      <Check size={12} strokeWidth={2.75} />
                    ) : isFailed ? (
                      <AlertCircle size={12} />
                    ) : isSkipped ? (
                      <Minus size={11} />
                    ) : (
                      index + 1
                    )}
                  </span>

                  <span
                    className={clsx(
                      'mt-1.5 text-[11px] font-medium leading-tight truncate w-full',
                      isRunning
                        ? 'text-sky-700 dark:text-sky-300 font-semibold'
                        : isDone
                        ? 'text-zinc-800 dark:text-zinc-200'
                        : isFailed
                        ? 'text-rose-600 dark:text-rose-400 font-semibold'
                        : 'text-zinc-500 dark:text-zinc-500'
                    )}
                  >
                    {step.label}
                  </span>

                  <span className="text-[10px] font-mono tabular-nums text-zinc-400 dark:text-zinc-500">
                    {isRunning
                      ? 'Active'
                      : isSkipped
                      ? 'Skipped'
                      : step.durationMs !== null
                      ? formatDurationCompact(step.durationMs)
                      : '—'}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Cancel Scan Action (only while scanning) */}
        {isScanning && onCancelScan && (
          <div className="shrink-0 flex items-center justify-end">
            <button
              type="button"
              disabled={cancelling}
              onClick={onCancelScan}
              className="px-3 py-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-50 text-rose-600 dark:text-rose-400 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              {cancelling ? <Loader2 size={13} className="animate-spin" /> : <StopCircle size={13} />}
              Stop Scan
            </button>
          </div>
        )}
      </div>

      {/* Live Port Sweep Bar (active during scan) OR Step Detail Readout */}
      {isScanning && liveProgress ? (
        <div className="space-y-1.5 pt-1 border-t border-zinc-200/70 dark:border-zinc-800/70">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="flex items-center gap-2 text-zinc-700 dark:text-zinc-300 min-w-0">
              <Radar size={13} className="text-sky-500 shrink-0 animate-spin" />
              <span className="truncate font-medium">{liveProgress.message}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums text-zinc-500 dark:text-zinc-400 shrink-0">
              {liveProgress.totalPorts > 0 && (
                <span>
                  {liveProgress.portsScanned.toLocaleString()} / {liveProgress.totalPorts.toLocaleString()} ports
                </span>
              )}
              {liveProgress.portsPerSec > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{liveProgress.portsPerSec.toLocaleString()} ports/s</span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                {liveProgress.openPortsFound} open
              </span>
            </div>
          </div>

          {/* Smooth compositor-animated sweep track */}
          <div className="h-1.5 w-full rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
            <div
              className="h-full w-full rounded-full bg-gradient-to-r from-sky-500 to-emerald-500 transition-transform duration-200 ease-out"
              style={{
                transform: `scaleX(${
                  liveProgress.currentStepId === 'ports' && liveProgress.totalPorts > 0
                    ? portSweepRatio
                    : Math.max(0.05, percent / 100)
                })`,
                transformOrigin: 'left center',
              }}
            />
          </div>

          {liveProgress.recentOpenPorts.length > 0 && (
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono tabular-nums flex flex-wrap items-center gap-1.5">
              <span>Discovered open TCP ports:</span>
              <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                {liveProgress.recentOpenPorts.map((p) => `TCP/${p}`).join(' · ')}
              </span>
            </div>
          )}
        </div>
      ) : (
        activeStep && (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-zinc-200/70 dark:border-zinc-800/70 text-[11px] text-zinc-500 dark:text-zinc-400">
            <div className="flex items-center gap-2 min-w-0">
              <span className="font-semibold text-zinc-700 dark:text-zinc-300 shrink-0">
                {activeStep.label}:
              </span>
              <span className="truncate">{activeStep.detail}</span>
            </div>
            {persistedOpenPorts !== undefined && persistedPortsScanned !== undefined && persistedPortsScanned > 0 && (
              <span className="font-mono tabular-nums shrink-0 text-zinc-500">
                {persistedOpenPorts} open of {persistedPortsScanned.toLocaleString()} checked
              </span>
            )}
          </div>
        )
      )}
    </div>
  );
}
